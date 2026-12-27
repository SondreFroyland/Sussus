"""A server that sends everyone from its address to its own name: the checks ask again by that
name, the report says what nobody asked, and ``diff`` closes nothing it did not look at."""

from __future__ import annotations

import csv
import io
from collections.abc import Callable, Mapping
from contextlib import closing
from fnmatch import fnmatch
from html import unescape
from pathlib import Path
from typing import Any

import httpx
import pytest

from sussus.discovery.models import Host, Service
from sussus.engagement.web import WebConfig
from sussus.findings.models import CheckRun, Confidence, Evidence, Finding, Severity
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.net.http import GuardedHttpClient
from sussus.plugins.api import Plugin, landing, own_path
from sussus.plugins.context import LiveProbeContext, RecordingContext, port_answers
from sussus.plugins.engine import MAX_SITES, NO_SITE, CheckEngine, HostResult
from sussus.plugins.loader import load_plugins
from sussus.plugins.replay import ReplayContext, transcript
from sussus.plugins_builtin.prometheus_no_auth import route_prefix
from sussus.report.diff import (
    Change,
    DiffEntry,
    ScanSnapshot,
    diff_scans,
    gaps_of,
    sites_not_asked,
)
from sussus.report.exports import report_to_dict, to_csv
from sussus.report.html import render_html
from sussus.report.i18n import t
from sussus.report.model import Lang, build_report
from sussus.store.db import EngagementStore, ScanRecord
from tests.helpers import NOW, FakeBackend, make_guard, make_net

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
A = "10.20.0.5"
WWW, APEX, OTHER = "www.site.test", "site.test", "blog.site.test"
IDN = "xn--blbr-roah.test"
HTTP = Service(port=80, name="http")
HTTPS = Service(port=443, name="http", tls=True)
GIT = "ref: refs/heads/main\n"
PLUGINS = load_plugins()
CHECKS = ("http-exposed-git", "http-security-headers", "https-hsts-missing")

type Site = Callable[[httpx.Request], httpx.Response]


def open_site(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/.git/HEAD":
        return httpx.Response(200, text=GIT)
    return httpx.Response(200 if request.url.path == "/" else 404, text="<html>shop</html>")


def fixed_site(request: httpx.Request) -> httpx.Response:
    return httpx.Response(404 if request.url.path.startswith("/.git") else 200, text="<html>")


def gone(request: httpx.Request) -> httpx.Response:
    return httpx.Response(404)


def silent(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectTimeout("no answer")


def to(url: str, status: int = 301) -> Site:
    """A redirect; ``$uri`` stands for the path asked for."""
    return lambda request: httpx.Response(
        status,
        headers=[(b"Location", url.replace("$uri", request.url.raw_path.decode()).encode())],
    )


class Server:
    """Name-based sites on one address: (port, Host) -> site; "" is the default server."""

    def __init__(self, sites: Mapping[tuple[int, str], Site]) -> None:
        self.sites = sites
        self.asked: list[tuple[int, str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        name = httpx.URL(f"http://{request.headers['host']}").host
        self.asked.append((port, name, request.url.path))
        return self.sites.get((port, name), self.sites.get((port, ""), gone))(request)

    def names(self, port: int) -> set[str]:
        return {name for at, name, _ in self.asked if at == port}


async def scan(
    server: Server,
    *,
    names: tuple[str, ...] = (WWW, APEX),
    services: tuple[Service, ...] = (HTTP, HTTPS),
    checks: tuple[str, ...] = CHECKS,
    web: Mapping[str, Any] | None = None,
    known: tuple[tuple[int, str], ...] = (),
    told: list[tuple[int, str, str]] | None = None,
) -> tuple[HostResult, ScanSnapshot]:
    guard = make_guard([A, WWW, APEX, OTHER, IDN])
    net = make_net(guard, FakeBackend(handler=server))
    http = GuardedHttpClient(net, UA)
    exclusions = WebConfig.model_validate(web or {})

    def context(host: Host, service: Service, plugin: Plugin, site: str = "") -> LiveProbeContext:
        return LiveProbeContext(
            net,
            http,
            host.address,
            service,
            plugin.meta.id,
            hostname=guard.listed_name(host.hostnames),
            names=host.hostnames,
            site=site,
            web_exclude=exclusions.excluded_at({A, *host.hostnames}, service.port, site),
        )

    async def answers(host: Host, service: Service, site: str = "") -> bool:
        return await port_answers(net, http, host, service, site)

    def on_site(host: Host, service: Service, name: str, why: str, skipped: str) -> None:
        if told is not None:
            told.append((service.port, name, skipped or why))

    engine = CheckEngine(
        [p for p in PLUGINS if any(fnmatch(p.meta.id, check) for check in checks)],
        context,
        nmap_available=False,
        clock=lambda: NOW,
        port_answers=answers,
        known_sites=lambda host: known,
        on_site=on_site,
    )
    host = Host(address=A, hostnames=names, services=services)
    result = await engine.check_host(host)
    return result, snapshot(result.findings, result.checks, host)


def snapshot(findings: list[Finding], runs: list[CheckRun], host: Host) -> ScanSnapshot:
    record = ScanRecord("s", "LAB", "sha", "t", "nmap", "completed", NOW.isoformat(), None)
    info = {"checks_enabled": True, "ports": "80,443", "checked_names": {A: host.hostnames[0]}}
    return ScanSnapshot(record, info, [host], findings, runs)


def git(result: HostResult) -> dict[int | None, tuple[str, ...]]:
    """Where /.git/HEAD was found: port -> the names it was found by."""
    return {f.port: f.sites for f in result.findings if f.plugin_id == "http-exposed-git"}


def entry(old: ScanSnapshot, new: ScanSnapshot, port: int, check: str = CHECKS[0]) -> DiffEntry:
    (one,) = [
        e
        for e in diff_scans(old, new).entries
        if (e.finding.port, e.finding.plugin_id) == (port, check)
    ]
    return one


BY_ADDRESS = Server({(80, ""): open_site, (443, ""): open_site})


# --- what is asked ----------------------------------------------------------


@pytest.mark.parametrize(
    "location",
    [
        f"https://{WWW}$uri",
        f"https://{WWW}/",
        f"https://{WWW.upper()}.:443$uri",
        f"https://user:pw@{WWW}/no$uri",
        f"//{WWW}:443$uri",
    ],
)
async def test_the_site_is_asked_by_its_name(location: str) -> None:
    server = Server({(443, ""): to(location), (443, WWW): open_site})
    told: list[tuple[int, str, str]] = []
    result, _ = await scan(server, services=(HTTPS,), told=told)
    assert git(result) == {443: (WWW,)}
    assert told == [(443, WWW, f"port 443 -> https://{WWW}:443")]
    # The redirect is not the site: what it lacks says nothing about what visitors get.
    assert {f.sites for f in result.findings} == {(WWW,)}
    by_address = [r for r in result.checks if not r.site]
    assert {(r.status, r.moved_to) for r in by_address} == {("ran", f"https://{WWW}:443")}
    assert {(r.plugin_id, r.status) for r in result.checks if r.site == WWW} == {
        (check, "ran") for check in CHECKS
    }


async def test_a_name_written_with_norwegian_letters_is_the_listed_one() -> None:
    server = Server({(80, ""): to("http://blåbær.test$uri"), (80, "blåbær.test"): open_site})
    result, _ = await scan(server, names=(IDN,), services=(HTTP,))
    assert git(result) == {80: (IDN,)}


async def test_the_port_that_sends_on_and_the_port_it_names_are_both_asked() -> None:
    server = Server(
        {(80, ""): to(f"https://{WWW}$uri"), (80, WWW): open_site, (443, WWW): open_site}
    )
    result, _ = await scan(server)
    assert git(result) == {80: (WWW,), 443: (WWW,)}


async def test_one_name_leads_to_the_next_and_a_loop_ends() -> None:
    server = Server(
        {
            (80, ""): to(f"http://{APEX}$uri"),
            (80, APEX): to(f"http://{WWW}$uri"),
            (80, WWW): open_site,
        }
    )
    result, _ = await scan(server, services=(HTTP,))
    assert git(result) == {80: (WWW,)}
    server.sites = {**server.sites, (80, WWW): to(f"http://{APEX}$uri")}
    result, new = await scan(server, services=(HTTP,))
    assert result.findings == []
    old = (await scan(BY_ADDRESS, services=(HTTP,)))[1]
    assert entry(old, new, 80).reason == "name_not_checked"


async def test_a_default_server_that_answers_nobody_without_the_name() -> None:
    server = Server({(80, ""): to(f"https://{WWW}$uri"), (443, ""): silent, (443, WWW): open_site})
    checks = ("http-*", "https-*", "elmah*", "web-*")
    result, snap = await scan(server, checks=checks)
    assert git(result) == {443: (WWW,)}
    asked = {r.plugin_id for r in result.checks if (r.port, r.site) == (443, WWW)}
    assert asked == {r.plugin_id for r in result.checks if (r.port, r.site) == (443, "")}
    # The address answers nothing, but the site was asked: no gap, and it can close.
    assert gaps_of(result.checks) == []
    server.sites = {**server.sites, (443, WWW): fixed_site}
    assert entry(snap, (await scan(server, checks=checks))[1], 443).change is Change.CLOSED


async def test_a_dead_site_is_a_gap_and_does_not_cost_the_host() -> None:
    ports = tuple(Service(port=8000 + n, name="http") for n in range(5))
    sites = {(p.port, ""): to(f"http://{WWW}:{p.port}$uri") for p in ports}
    server = Server({**sites, **{(p.port, WWW): silent for p in ports}})
    result, snap = await scan(server, services=ports)
    assert not result.degraded
    assert [name for _, name, _ in server.asked].count(WWW) == len(ports)  # one HEAD each
    named = [r for r in result.checks if r.site]
    assert {(r.status, r.detail) for r in named} == {("no_result", NO_SITE)}
    assert gaps_of(result.checks) == named
    old = (await scan(Server({(8000, ""): open_site}), services=ports))[1]
    assert entry(old, snap, 8000).change is Change.NOT_RETESTED


async def test_the_number_of_sites_per_host_is_limited() -> None:
    ports = tuple(Service(port=8000 + n, name="http") for n in range(MAX_SITES + 2))
    server = Server(
        {(p.port, ""): to(f"http://{WWW}:{p.port}$uri") for p in ports}
        | {(p.port, WWW): open_site for p in ports}
    )
    told: list[tuple[int, str, str]] = []
    result, _ = await scan(server, services=ports, told=told)
    assert len(git(result)) == MAX_SITES
    assert [why for _, _, why in told[MAX_SITES:]] == [
        f"more than {MAX_SITES} sites on the host"
    ] * 2
    assert [port for _, port, _ in sites_not_asked(result.checks)] == [p.port for p in ports[-2:]]


async def test_only_names_of_this_host_are_asked() -> None:
    """In scope is not enough: the name has to lead to this address."""
    server = Server({(80, ""): to(f"http://{OTHER}$uri"), (80, OTHER): open_site})
    result, _ = await scan(server, services=(HTTP,))
    assert server.names(80) == {A}
    assert sites_not_asked(result.checks) == [(A, 80, f"http://{OTHER}:80")]


async def test_excluded_paths_are_not_requested_by_name() -> None:
    server = Server({(443, ""): to(f"https://{WWW}$uri"), (443, WWW): open_site})
    # Written for http: the application is the same one on https.
    target = {
        "url": f"http://{WWW}/",
        "environment": "test",
        "exclude": ["/.git/config", "/backup"],
    }
    result, _ = await scan(server, services=(HTTPS,), web={"targets": [target]})
    paths = {path for _, name, path in server.asked if name == WWW}
    assert "/.git/HEAD" in paths
    assert "/.git/config" not in paths
    assert git(result) == {443: (WWW,)}  # what the other path showed stands
    (run,) = [r for r in result.checks if r.site and r.plugin_id == "http-exposed-git"]
    assert (run.status, run.detail) == ("no_result", "/.git/config is excluded by the engagement")


async def test_a_site_an_earlier_scan_asked_is_asked_again() -> None:
    """The default server got fixed and names no site any more; the site is still there."""
    server = Server({(80, ""): gone, (80, WWW): open_site})
    result, _ = await scan(server, services=(HTTP,), known=((80, WWW), (443, WWW)))
    assert git(result) == {80: (WWW,)}


# --- what both show ---------------------------------------------------------


async def test_a_finding_of_both_is_one_and_needs_both_to_close() -> None:
    both = {(80, ""): open_site, (80, WWW): open_site}

    def pages_move(request: httpx.Request) -> httpx.Response:
        return (to(f"http://{WWW}$uri") if request.url.path == "/" else open_site)(request)

    result, old = await scan(Server({**both, (80, ""): pages_move}), services=(HTTP,))
    assert git(result) == {80: ("", WWW)}
    # The address is fixed and points nowhere: nobody asked the site.
    new = (await scan(Server({**both, (80, ""): gone}), services=(HTTP,)))[1]
    changed = entry(old, new, 80)
    assert (changed.reason, changed.detail) == ("name_not_checked", f"{WWW}; checked: {A}")
    # Asked, and fixed too.
    server = Server({(80, ""): gone, (80, WWW): fixed_site})
    new = (await scan(server, services=(HTTP,), known=((80, WWW),)))[1]
    assert entry(old, new, 80).change is Change.CLOSED


async def test_the_worse_of_two_is_reported() -> None:
    def reflects(credentials: bool, site: Site) -> Site:
        def answer(request: httpx.Request) -> httpx.Response:
            response = site(request)
            if origin := request.headers.get("origin"):
                response.headers["Access-Control-Allow-Origin"] = origin
                if credentials:
                    response.headers["Access-Control-Allow-Credentials"] = "true"
            return response

        return answer

    def mixed(request: httpx.Request) -> httpx.Response:
        return (open_site if request.url.path == "/" else to(f"http://{WWW}$uri"))(request)

    for address, site in ((False, True), (True, False)):
        server = Server({(80, ""): reflects(address, mixed), (80, WWW): reflects(site, open_site)})
        checks = ("http-cors-misconfig", "http-exposed-git")
        result, _ = await scan(server, services=(HTTP,), checks=checks)
        (cors,) = [f for f in result.findings if f.plugin_id == "http-cors-misconfig"]
        assert cors.sites == ("", WWW)
        assert max(c.base_score for c in cors.cvss) > 6


# --- a name nobody asked ----------------------------------------------------

UNASKED = "www.elsewhere.test"


def dotfiles_denied(request: httpx.Request) -> httpx.Response:
    if request.url.path.startswith("/."):
        return httpx.Response(403)
    return to(f"https://{UNASKED}$uri")(request)


@pytest.mark.parametrize(
    ("site", "closes"),
    [
        (to(f"https://{UNASKED}$uri"), False),
        (to(f"https://{UNASKED}/"), False),
        (to(f"https://{UNASKED}"), False),
        (to(f"https://{UNASKED}/no$uri", 302), False),
        (lambda r: to(f"https://{UNASKED}{r.url.path[1:]}")(r), False),  # Apache, no final slash
        (to("https://_$uri"), False),
        (dotfiles_denied, False),
        # A login service in front: the page is not there any more.
        (to("https://login.idp.test/?rd=http://10.20.0.5$uri", 302), True),
        (to("https://login.idp.test/realms/x/auth", 302), True),
        (to("/login"), True),
        (gone, True),
    ],
)
async def test_a_redirect_to_a_name_nobody_asked_closes_nothing(site: Site, closes: bool) -> None:
    old = (await scan(BY_ADDRESS, services=(HTTP,)))[1]
    server = Server({(80, ""): site})
    result, new = await scan(server, services=(HTTP,))
    assert server.names(80) == {A}
    changed = entry(old, new, 80)
    assert (changed.change is Change.CLOSED) is closes, changed
    if not closes:
        assert changed.reason == "name_not_checked"
        assert sites_not_asked(result.checks)


async def test_a_port_that_refuses_what_another_port_sends_there() -> None:
    old = (await scan(BY_ADDRESS))[1]
    forbidden: Site = lambda request: httpx.Response(403)  # noqa: E731
    server = Server({(80, ""): to(f"https://{UNASKED}$uri"), (443, ""): forbidden})
    new = (await scan(server))[1]
    assert entry(old, new, 443).reason == "name_not_checked"
    # Nothing leads there: a plain 403 is what it was, an answer.
    new = (await scan(Server({(80, ""): gone, (443, ""): forbidden})))[1]
    assert entry(old, new, 443).change is Change.CLOSED


# --- diff -------------------------------------------------------------------


async def test_the_scan_that_started_this() -> None:
    """The address stops serving the site and sends everyone to the name."""
    old = (await scan(BY_ADDRESS))[1]
    sends = {(80, ""): to(f"https://{WWW}$uri"), (443, ""): to(f"https://{WWW}$uri")}
    new = (await scan(Server({**sends, (443, WWW): open_site})))[1]
    assert entry(old, new, 443).change is Change.UNCHANGED
    new = (await scan(Server({**sends, (443, WWW): fixed_site})))[1]
    assert entry(old, new, 443).change is Change.CLOSED
    # In clear text the name serves nothing of its own: judged by where it leads.
    new = (await scan(Server({**sends, (80, WWW): sends[80, ""], (443, WWW): fixed_site})))[1]
    assert entry(old, new, 80).change is Change.CLOSED
    new = (await scan(Server({**sends, (80, WWW): sends[80, ""], (443, WWW): silent})))[1]
    assert entry(old, new, 80).change is Change.NOT_RETESTED


async def test_a_site_that_was_asked_is_judged_by_its_own_name() -> None:
    """``checked_names`` holds the first name of the host, which the sites do not follow."""
    sends = {(80, ""): to(f"http://{WWW}$uri")}
    old = (await scan(Server({**sends, (80, WWW): open_site}), services=(HTTP,)))[1]
    server = Server({**sends, (80, WWW): lambda request: httpx.Response(404)})
    new = (await scan(server, services=(HTTP,), names=(APEX, WWW)))[1]
    assert entry(old, new, 80, "http-security-headers").change is Change.CLOSED


@pytest.mark.parametrize(
    ("seen_by", "closes"), [(("", WWW), True), ((WWW,), True), ((), False), (("", APEX), False)]
)
async def test_a_version_is_read_again_by_the_same_name(
    seen_by: tuple[str, ...], closes: bool
) -> None:
    result, snap = await scan(
        Server({(80, ""): to(f"http://{WWW}$uri"), (80, WWW): open_site}), services=(HTTP,)
    )
    base = next(f for f in result.findings if f.plugin_id == "http-exposed-git")
    via = {"via": "http-exposed-git", "component": "wordpress", "sites": (WWW,)}
    match = base.model_copy(update={"id": "m", "plugin_id": MATCH_PLUGIN_ID, **via})
    matched = CheckRun(host=A, port=80, plugin_id=MATCH_PLUGIN_ID, status="ran")
    old = snapshot([match], [*result.checks, matched], snap.hosts[0])
    now = base.model_copy(update={"component": "wordpress", "sites": seen_by})
    new = snapshot([now], [*result.checks, matched], snap.hosts[0])
    changed = entry(old, new, 80, MATCH_PLUGIN_ID)
    assert (changed.change is Change.CLOSED) is closes, changed


def test_runs_by_name_are_stored_apart_from_those_by_address(tmp_path: Path) -> None:
    def run(site: str, status: Any = "ran", moved_to: str = "", check: str = "c") -> CheckRun:
        return CheckRun(
            host=A, port=80, plugin_id=check, status=status, site=site, moved_to=moved_to
        )

    url = f"http://{WWW}:80"
    runs = [run("", moved_to=url), run("", check="plain"), run(WWW, "no_result")]
    with closing(EngagementStore(tmp_path / "e.sqlite")) as store:
        scan_id = store.create_scan(
            engagement_id="LAB", engagement_sha256="sha", operator="t", engine="nmap"
        )
        store.save_check_runs(scan_id, runs)
        assert store.check_runs(scan_id) == runs
        assert store.asked_sites(A) == [(80, WWW)]
        assert store.asked_sites("10.20.0.6") == []
        # Other runs of the host leave them, the same check again replaces them.
        store.save_check_runs(scan_id, [run("", check="later")])
        assert run(WWW, "no_result") in store.check_runs(scan_id)
        store.save_check_runs(scan_id, [run("")])
        assert store.check_runs(scan_id) == [
            run(""),
            run("", check="later"),
            run("", check="plain"),
        ]


@pytest.mark.parametrize("lang", ["nb", "en"])
def test_the_report_names_the_sites(lang: Lang, tmp_path: Path) -> None:
    sent = [
        CheckRun(host=A, port=80, plugin_id=f"c{n}", status="ran", moved_to=f"http://{name}:80")
        for n, name in enumerate(("a.test", "b.test", "c.test", "d.test", "e.test"))
    ]
    refused = CheckRun(
        host=A, port=443, plugin_id="c0", status="no_result", moved_to=f"https://{WWW}:443"
    )
    named = CheckRun(host=A, port=443, plugin_id="c0", status="no_result", detail="x", site=WWW)
    found = Finding(
        id="f",
        host=A,
        hostname=WWW,
        port=443,
        proto="tcp",
        plugin_id="c1",
        title="t",
        severity=Severity.HIGH,
        severity_source="plugin",
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary="s"),
        sites=("", WWW),
        first_seen=NOW,
        last_seen=NOW,
    )
    with closing(EngagementStore(tmp_path / "e.sqlite")) as store:
        scan_id = store.create_scan(
            engagement_id="LAB", engagement_sha256="sha", operator="t", engine="nmap"
        )
        store.save_host(scan_id, Host(address=A, services=(HTTP, HTTPS)))
        store.save_check_runs(scan_id, [*sent, refused, named])
        store.save_findings(scan_id, [found])
        report = build_report(store, scan_id, lang=lang, plugins={}, now=NOW)
    page = unescape(render_html(report))
    urls = "http://a.test:80, http://b.test:80, http://c.test:80"
    shown = t(lang, "gaps_site_more", urls=urls, n=2)
    assert t(lang, "gaps_site", target=f"{A}:80/tcp", urls=shown) in page
    assert t(lang, "gaps_site_scope") in page
    assert "d.test" not in page.partition(t(lang, "gaps_site_scope"))[0]
    # The one gap is the site's. The address refused, and that site was asked.
    assert t(lang, "risk_gaps", n=1) in page
    assert f"{A}:443/tcp ({WWW})" in page
    assert f">{A}, {WWW}<" in page
    data = report_to_dict(report)
    assert len(data["scan"]["sites_not_asked"]) == 5
    assert data["scan"]["sites_not_asked"][0] == {"host": A, "port": 80, "url": "http://a.test:80"}
    assert data["findings"][0]["sites"] == ["", WWW]
    (row,) = csv.DictReader(io.StringIO(to_csv(report)))
    assert row["sites"] == f"{A}, {WWW}"


# --- the pieces -------------------------------------------------------------


def context(server: Server, site: str, service: Service = HTTP) -> LiveProbeContext:
    net = make_net(make_guard([A, WWW]), FakeBackend(handler=server))
    http = GuardedHttpClient(net, UA)
    return LiveProbeContext(net, http, A, service, "c", hostname=WWW, names=(WWW,), site=site)


async def test_the_start_page_is_followed_on_the_site_that_was_asked() -> None:
    server = Server(
        {
            (80, ""): to(f"http://{WWW}/"),
            (80, WWW): lambda r: (open_site if r.url.path != "/" else to(f"http://{WWW}/login"))(r),
        }
    )
    # By address the redirect ends the list, and is no gap: the site is asked by itself.
    answers, why = await landing(context(server, ""))
    assert ([path for path, _ in answers], why) == (["/"], "")
    answers, why = await landing(context(server, WWW))
    assert ([path for path, _ in answers], why) == (["/", "/login"], "")
    # Back to the address is another site.
    server.sites = {(80, WWW): to(f"http://{A}/")}
    answers, why = await landing(context(server, WWW))
    assert ([path for path, _ in answers], why) == (["/"], "")
    # A script's address is not a redirect: either name gets it from this server.
    assert own_path(context(server, ""), f"http://{WWW}/a.js") == "/a.js"


def test_prometheus_recognises_its_prefix_under_the_name_asked() -> None:
    def prefix(location: str, site: str = WWW, port: int = 9090) -> str | None:
        return route_prefix(302, [location], tls=False, address=A, port=port, site=site)

    assert prefix(f"http://{WWW}:9090/prom/") == "/prom"
    assert prefix(f"http://{WWW}/prom", port=80) == "/prom"
    assert prefix("/prom") == "/prom"
    for location in (f"http://{WWW}/prom", f"http://{A}:9090/prom", f"https://{WWW}:9090/prom"):
        assert prefix(location) is None


async def test_a_recording_holds_the_name_asked() -> None:
    server = Server({(80, WWW): to(f"http://{WWW}/login")})
    live = RecordingContext(context(server, WWW))
    await landing(live)
    data = transcript("c", A, live.hostname, HTTP, live.events, site=live.site)
    replayed = ReplayContext(data)
    assert replayed.site == WWW
    await landing(replayed)
    replayed.finish()
