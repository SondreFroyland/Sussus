"""A host in scope only through a name is reached by every engine, check and crawl,
and the name that authorises its address authorises no other address."""

from __future__ import annotations

import base64
import json
from collections.abc import Awaitable, Callable
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from sussus.audit.log import AuditLog
from sussus.cli.main import app
from sussus.discovery.base import ScanTarget
from sussus.discovery.models import Host, Service
from sussus.discovery.nmap_scanner import NmapScanner
from sussus.engagement.web import WebLimits, WebPlan
from sussus.net.backend import NmapCommand, ProcessResult
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient, _PermitTransport
from sussus.net.nmap import NmapInfo
from sussus.plugins.context import LiveProbeContext, port_answers
from sussus.scan.plan import parse_ports
from sussus.scope.addresses import normalize_ip
from sussus.scope.guard import OutOfScopeError, PermitError, Reason
from sussus.store.db import EngagementStore
from sussus.web.stage import WebStage
from tests.helpers import FakeBackend, engagement_dict, fast_limiter, make_guard
from tests.scope.test_dry_run import audit_records
from tests.scope.test_nmap_scope import (
    LIMITS,
    everything_is_up,
    host_element,
    nmap_xml,
    ok,
    open_port,
)

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
NAME = "db.lab.test"
ADDRESS = "10.30.0.5"  # in scope only because db.lab.test is
NEIGHBOUR = "10.30.0.6"  # not in scope
EXCLUDED = "10.30.0.66"  # in scope.exclude, whatever name resolves to it
LISTED = "10.20.0.5"  # in scope by address
NMAP = NmapInfo("/usr/bin/nmap", (7, 95), "7.95", privileged=False)
COMMAND = NmapCommand("nmap", ("-n",))


def net_for(backend: FakeBackend) -> GuardedNet:
    return GuardedNet(make_guard([NAME, LISTED], [EXCLUDED]), fast_limiter(), backend)


def nmap_backend() -> FakeBackend:
    backend = FakeBackend()
    backend.nmap_handler = everything_is_up
    return backend


def target(address: str, name: str | None = None) -> ScanTarget:
    return ScanTarget(normalize_ip(address), name)


async def test_nmap_finds_and_scans_the_host() -> None:
    backend = nmap_backend()
    scanner = NmapScanner(net_for(backend), NMAP, LIMITS)
    assert await scanner.discover([target(ADDRESS, NAME)]) == {ADDRESS: "syn-ack"}
    assert set(await scanner.discover([target(ADDRESS, NAME), target(LISTED)])) == {ADDRESS, LISTED}
    host = await scanner.scan_host(target(ADDRESS, NAME), parse_ports("top-100"))
    assert host.complete and host.services and host.hostnames == (NAME,)
    # Nmap gets addresses, never the name.
    assert {t for _, targets in backend.nmap_runs for t in targets} == {ADDRESS, LISTED}
    assert not any(NAME in option for options, _ in backend.nmap_runs for option in options)


async def test_a_name_authorises_only_its_own_address_for_nmap() -> None:
    backend = nmap_backend()
    net = net_for(backend)
    names = {ADDRESS: NAME}
    await net.run_nmap(COMMAND, [ADDRESS, NEIGHBOUR], run_timeout=5, hostnames=names)
    assert backend.nmap_runs[-1][1] == (ADDRESS,)
    refused: list[tuple[str, dict[str, str] | None]] = [
        (ADDRESS, None),
        (ADDRESS, {ADDRESS: "other.lab.test"}),  # not listed in scope
        (NEIGHBOUR, names),
        (EXCLUDED, {EXCLUDED: NAME}),
        ("203.0.113.7", {"203.0.113.7": NAME}),  # public
    ]
    for address, given in refused:
        with pytest.raises(OutOfScopeError):
            await net.run_nmap(COMMAND, [address], run_timeout=5, hostnames=given)
    assert len(backend.nmap_runs) == 1


@pytest.mark.parametrize("scheme", ["http", "https"])
async def test_http_to_the_address_is_authorised_by_the_name_without_sending_it(
    scheme: str,
) -> None:
    backend = FakeBackend()
    http = GuardedHttpClient(net_for(backend), UA)
    with pytest.raises(OutOfScopeError):
        await http.get(f"{scheme}://{ADDRESS}/")
    result = await http.request("GET", f"{scheme}://{ADDRESS}/", scope_name=NAME)
    assert result.status == 200
    (request,) = backend.http_requests
    assert request.url.host == request.headers["host"] == ADDRESS
    assert "sni_hostname" not in request.extensions


@pytest.mark.parametrize(
    ("location", "reached", "blocked"),
    [
        (f"http://{ADDRESS}/in", [ADDRESS, ADDRESS], None),
        (f"http://{ADDRESS}:8080/in", [ADDRESS, ADDRESS], None),
        (f"http://{LISTED}/in", [ADDRESS, LISTED], None),
        (f"http://{NEIGHBOUR}/in", [ADDRESS], "DENIED_NOT_IN_SCOPE"),
        ("http://203.0.113.7/in", [ADDRESS], "DENIED_NOT_IN_SCOPE"),
        ("http://other.lab.test/in", [ADDRESS], "DENIED_HOSTNAME_NOT_LISTED"),
    ],
)
async def test_a_redirect_cannot_take_the_name_to_another_address(
    location: str, reached: list[str], blocked: str | None
) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/in":
            return httpx.Response(200)
        return httpx.Response(302, headers={"location": location})

    backend = FakeBackend(dns={"other.lab.test": [NEIGHBOUR]}, handler=answer)
    http = GuardedHttpClient(net_for(backend), UA)
    result = await http.request("GET", f"http://{ADDRESS}/", scope_name=NAME)
    assert [r.url.host for r in backend.http_requests] == reached
    assert (result.blocked_redirect and result.blocked_redirect.reason) == blocked
    assert backend.lookups == []


async def test_the_name_does_not_come_back_through_a_listed_address() -> None:
    hops = {ADDRESS: LISTED, LISTED: NEIGHBOUR}
    backend = FakeBackend(
        handler=lambda r: httpx.Response(302, headers={"location": f"http://{hops[r.url.host]}/"})
    )
    http = GuardedHttpClient(net_for(backend), UA)
    result = await http.request("GET", f"http://{ADDRESS}/", scope_name=NAME)
    assert [r.url.host for r in backend.http_requests] == [ADDRESS, LISTED]
    assert result.blocked_redirect is not None
    assert result.blocked_redirect.reason == "DENIED_NOT_IN_SCOPE"


SITE = "www.lab.test"
UNLISTED = "shop.example.com"


@pytest.mark.parametrize("scheme", ["http", "https"])
async def test_a_site_is_asked_for_by_name_at_the_scanned_address(
    scheme: str, tmp_path: Path
) -> None:
    backend = FakeBackend(dns={SITE: [NEIGHBOUR]})
    with AuditLog(tmp_path / "audit.jsonl") as audit:
        net = GuardedNet(make_guard([NAME, SITE]), fast_limiter(), backend, audit)
        http = GuardedHttpClient(net, UA)

        await http.request(
            "GET",
            f"{scheme}://{SITE}:8443/.git/HEAD",
            follow_redirects=False,
            address=ADDRESS,
            scope_name=NAME,
        )
        (request,) = backend.http_requests
        assert (request.url.host, request.url.port) == (ADDRESS, 8443)
        assert request.headers["host"] == f"{SITE}:8443"
        assert request.extensions.get("sni_hostname") == (SITE if scheme == "https" else None)
    assert backend.lookups == []
    (sent,) = [r for r in audit_records(tmp_path / "audit.jsonl") if r["event"] == "http_request"]
    assert (sent["data"]["ip"], httpx.URL(sent["data"]["url"]).host) == (ADDRESS, SITE)


@pytest.mark.parametrize(
    ("scheme", "host", "sni"),
    [
        ("http", UNLISTED, None),
        ("https", UNLISTED, UNLISTED),
        ("https", SITE, None),
        ("https", SITE, NAME),
        ("http", SITE, SITE),
        ("https", ADDRESS, SITE),
        ("http", NEIGHBOUR, None),
        ("http", "", None),
    ],
)
async def test_the_transport_refuses_a_name_out_of_scope(
    scheme: str, host: str, sni: str | None
) -> None:
    """The last line of defence, whatever built the request."""
    backend = FakeBackend()
    net = GuardedNet(make_guard([NAME, SITE]), fast_limiter(), backend)
    permit = net.authorize(ADDRESS, 443 if scheme == "https" else 80, hostname=NAME)
    extensions: dict[str, object] = {"sussus_permit": permit}
    if sni is not None:
        extensions["sni_hostname"] = sni
    request = httpx.Request(
        "GET", f"{scheme}://{ADDRESS}/", headers={"Host": host}, extensions=extensions
    )
    with pytest.raises(PermitError):
        await _PermitTransport(net.http_transport(), net).handle_async_request(request)
    assert backend.http_requests == []


WEB = Service(port=80, name="http")
SSH = Service(port=22, name="ssh")
HOST = Host(address=ADDRESS, hostnames=("seen.elsewhere.test", NAME), services=(WEB, SSH))


async def test_a_check_reaches_the_host_every_way_it_can() -> None:
    backend = FakeBackend()
    net = net_for(backend)
    http = GuardedHttpClient(net, UA)
    scripts: list[tuple[str, int, str | None]] = []

    async def nse(
        address: str, port: int, names: tuple[str, ...], check: str, hostname: str | None
    ) -> dict[str, str]:
        scripts.append((address, port, hostname))
        return {}

    name = net.guard.listed_name(HOST.hostnames)
    assert name == NAME  # not the first name, which is not in scope
    ctx = LiveProbeContext(net, http, ADDRESS, WEB, "check", hostnames=(name,), nse=nse)
    assert (await ctx.http("GET", "/")).status == 200
    assert (await ctx.http("GET", "/", hostname=NAME)).status == 200
    assert [r.headers["host"] for r in backend.http_requests] == [ADDRESS, NAME]
    await ctx.nse(("http-title",))
    assert scripts == [(ADDRESS, 80, NAME)]
    for attempt in (ctx.tls, ctx.tcp().__aenter__):
        call: Callable[[], Awaitable[object]] = attempt
        with pytest.raises(ConnectionRefusedError):  # the fake backend's answer
            await call()
    assert backend.contacted_hosts == {ADDRESS}


async def test_the_port_probe_reaches_the_host() -> None:
    backend = FakeBackend()
    net = net_for(backend)
    http = GuardedHttpClient(net, UA)
    assert await port_answers(net, http, HOST, WEB)
    assert not await port_answers(net, http, HOST, SSH)  # the fake backend refuses TCP
    assert backend.tcp_connects == [(ADDRESS, 22)]
    unnamed = HOST.model_copy(update={"hostnames": ("seen.elsewhere.test",)})
    for service in (WEB, SSH):
        with pytest.raises(OutOfScopeError) as refused:
            await port_answers(net, http, unnamed, service)
        assert refused.value.decision.reason is Reason.DENIED_NOT_IN_SCOPE


@pytest.mark.parametrize("service", [WEB, WEB.model_copy(update={"port": 443, "tls": True}), SSH])
async def test_a_check_sends_nothing_to_an_excluded_address_behind_the_name(
    service: Service,
) -> None:
    backend = FakeBackend(dns={NAME: [EXCLUDED]})
    net = net_for(backend)
    http = GuardedHttpClient(net, UA)
    ctx = LiveProbeContext(net, http, EXCLUDED, service, "check", hostnames=(NAME,))
    attempts: list[Callable[[], Awaitable[object]]] = [
        lambda: ctx.http("GET", "/"),
        ctx.tls,
        ctx.tcp().__aenter__,
        lambda: port_answers(net, http, HOST.model_copy(update={"address": EXCLUDED}), service),
    ]
    for attempt in attempts:
        with pytest.raises(OutOfScopeError) as refused:
            await attempt()
        assert refused.value.decision.reason is Reason.DENIED_EXCLUDED
    assert backend.contacted_hosts == set()


async def test_a_web_service_found_on_the_host_is_crawled() -> None:
    backend = FakeBackend(
        handler=lambda r: httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text=f'<a href="/about">a</a><a href="http://{NEIGHBOUR}/">n</a>',
        )
    )
    net = net_for(backend)
    plan = WebPlan(level="passive", intrusive=False, browser=False, auto_targets=True, targets=())
    stage = WebStage(plan, WebLimits(), GuardedHttpClient(net, UA), net)
    (found,) = stage.targets([HOST])
    outcome = await stage.run(found)
    assert found.auto and found.label == f"http://{ADDRESS}/"
    assert [page["url"] for page in outcome.pages] == [
        f"http://{ADDRESS}/",
        f"http://{ADDRESS}/about",
    ]
    assert backend.contacted_hosts == {ADDRESS}


def whole_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    backend: FakeBackend,
    include: tuple[str, ...] = (NAME,),
    options: tuple[str, ...] = (),
    *,
    targets: tuple[dict[str, Any], ...] = (),
    nmap_saw: str = "",
) -> list[dict[str, Any]]:
    """``sussus scan`` of the name alone, through the composition root: Nmap, checks over
    HTTP and over NSE, and the web stage. Returns the audit records."""

    def nmap(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
        if "-sn" in command.options:
            return everything_is_up(command, run_targets)
        ports = open_port(80) + open_port(3389, name="ms-wbt-server")
        saw = f'<hostname name="{nmap_saw}" type="PTR"/>' if nmap_saw else ""
        body = f"<hostnames>{saw}</hostnames><ports>{ports}</ports>"
        return ok(nmap_xml([host_element(run_targets[0], reason="user-set", body=body)]))

    script_db = tmp_path / "script.db"
    script_db.write_text(
        'Entry { filename = "rdp-enum-encryption.nse", categories = { "discovery", "safe", } }\n'
    )

    async def found() -> NmapInfo:
        return replace(NMAP, script_db=script_db)

    backend.nmap_handler = nmap
    monkeypatch.setattr("sussus.service.scan.LiveBackend", lambda guard: backend)
    monkeypatch.setattr("sussus.service.scan.find_nmap", found)
    data = engagement_dict(
        list(include), [EXCLUDED], web={"level": "passive", "targets": list(targets)}
    )
    now = datetime.now(UTC)
    data["limits"] = {"per_host_rps": 100, "global_rps": 1000}
    data["engagement"]["window"] = {
        "start": (now - timedelta(hours=1)).isoformat(),
        "end": (now + timedelta(hours=1)).isoformat(),
    }
    engagement = tmp_path / "engagement.yaml"
    engagement.write_text(yaml.safe_dump(data), encoding="utf-8")
    result = CliRunner().invoke(
        app,
        [
            *("scan", str(engagement), "--ports", "80,3389", "--operator", "t"),
            *("--confirm-authorization", "LAB-2026-001", "--db", str(tmp_path / "none.sqlite")),
            *("--data-dir", str(tmp_path / "data"), "--audit-dir", str(tmp_path / "audit")),
            *options,
        ],
    )
    assert result.exit_code == 0, result.output
    (log,) = (tmp_path / "audit").rglob("*.jsonl")
    return [json.loads(line) for line in log.read_text("utf-8").splitlines()]


def senders(records: list[dict[str, Any]]) -> set[str]:
    """What sent traffic: the check ids and the Nmap purposes in the audit log."""
    sent = [r["data"] for r in records if r["event"] in ("nmap_start", "http_request")]
    return {str(r.get("purpose") or r["check"]) for r in sent}


def test_a_whole_scan_covers_a_host_in_scope_only_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend(dns={NAME: [ADDRESS]})
    records = whole_scan(tmp_path, monkeypatch, backend)
    assert not [r for r in records if r["event"] == "scope_denied"]
    assert {"check rdp-no-nla", "http-security-headers", "web-crawl"} <= senders(records)
    assert backend.contacted_hosts == {ADDRESS}
    assert backend.lookups and set(backend.lookups) == {NAME}


def test_a_whole_scan_leaves_an_excluded_address_behind_the_name_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The name leads to two machines, one of them excluded, and the other one's site
    points at the excluded one in every way a page can."""

    def site(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/":
            return httpx.Response(302, headers={"location": f"http://{EXCLUDED}/"})
        page = f'<a href="http://{EXCLUDED}/a">a</a><script src="http://{EXCLUDED}/s.js"></script>'
        return httpx.Response(200, headers={"content-type": "text/html"}, text=page)

    backend = FakeBackend(dns={NAME: [EXCLUDED, ADDRESS]}, handler=site)
    records = whole_scan(tmp_path, monkeypatch, backend)
    # The checks did run, on the machine that is in scope.
    assert {"check rdp-no-nla", "http-security-headers", "web-crawl"} <= senders(records)
    assert backend.contacted_hosts == {ADDRESS}
    denied = [r["data"] for r in records if r["event"] == "scope_denied"]
    assert {(d["ip"], d["reason"]) for d in denied} == {(EXCLUDED, "DENIED_EXCLUDED")}


def test_a_whole_scan_of_a_name_that_leads_only_to_an_excluded_address_sends_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend(dns={NAME: [EXCLUDED]})
    records = whole_scan(tmp_path, monkeypatch, backend)
    assert backend.lookups == [NAME]
    assert backend.contacted_hosts == set() and senders(records) == set()


def test_a_whole_scan_asks_the_site_that_the_address_sends_everyone_to(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both names lead to one address, which sends everyone to one of them."""
    redirects = True

    def server(request: httpx.Request) -> httpx.Response:
        if request.headers["host"].split(":")[0] == SITE:
            head = request.url.path == "/.git/HEAD"
            return httpx.Response(200 if head else 404, text="ref: refs/heads/main\n")
        if not redirects:
            return httpx.Response(404)
        return httpx.Response(301, headers={"Location": f"http://{SITE}{request.url.path}"})

    backend = FakeBackend(dns={NAME: [ADDRESS], SITE: [ADDRESS]}, handler=server)
    recordings = tmp_path / "recordings"
    options = ("--record-dir", str(recordings))
    records = whole_scan(tmp_path, monkeypatch, backend, (SITE, NAME), options)
    assert not [r for r in records if r["event"] == "scope_denied"]
    assert backend.contacted_hosts == {ADDRESS}
    (told,) = [r["data"] for r in records if r["event"] == "check_site"]
    assert told == {
        "ip": ADDRESS,
        "port": 80,
        "name": SITE,
        "because": f"port 80 -> http://{SITE}:80",
        "in_scope_as": NAME,
        "not_asked": "",
    }
    sent = [r["data"] for r in records if r["event"] == "http_request"]
    hosts = {httpx.URL(r["url"]).host for r in sent if r["check"] == "http-exposed-git"}
    assert hosts == {ADDRESS, SITE}
    by_name = f"http-exposed-git__{ADDRESS}_80_{SITE}.json"
    assert json.loads((recordings / by_name).read_text("utf-8"))["site"] == SITE
    assert (recordings / f"http-exposed-git__{ADDRESS}_80.json").is_file()

    # The redirect goes away. The site is still there, so the next scan asks it all the same.
    redirects = False
    whole_scan(tmp_path, monkeypatch, backend, (SITE, NAME))
    (database,) = (tmp_path / "data").rglob("engagement.sqlite")
    with closing(EngagementStore(database)) as store:
        scans = [s.id for s in store.scans()]
        assert len(scans) == 2
        for scan_id in scans:
            (found,) = [f for f in store.findings(scan_id) if f.plugin_id == "http-exposed-git"]
            assert (found.sites, found.hostname) == ((SITE,), SITE)


GRAFANA = (
    "<html><title>Grafana</title><script>window.grafanaBootData = "
    '{"settings":{"apiKey":"sk_live_KEY","buildInfo":{"version":"10.0.1"}}}</script>'
)


@pytest.mark.parametrize("lost", [0, 1])
def test_a_recording_leaves_out_the_pages_of_a_program_nobody_recognised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lost: int
) -> None:
    """The one request of web-product to the site got no answer; the other checks were sent
    there, and got the page that can hold a key."""
    left = [lost]

    def server(request: httpx.Request) -> httpx.Response:
        if request.headers["host"].split(":")[0] != SITE:
            return httpx.Response(301, headers={"Location": f"http://{SITE}{request.url.path}"})
        if left[0]:
            left[0] -= 1
            raise httpx.ReadTimeout("no answer")
        return httpx.Response(200 if request.url.path == "/" else 404, html=GRAFANA)

    backend = FakeBackend(dns={NAME: [ADDRESS], SITE: [ADDRESS]}, handler=server)
    recordings = tmp_path / "recordings"
    options = ("--record-dir", str(recordings))
    whole_scan(tmp_path, monkeypatch, backend, (SITE, NAME), options)
    product = json.loads((recordings / f"web-product__{ADDRESS}_80.json").read_text("utf-8"))
    failed = [e for e in product["events"] if e.get("hostname") == SITE and "error" in e]
    assert len(failed) == lost
    by_name = [*recordings.glob(f"*__{ADDRESS}_80_{SITE}.json")]
    assert by_name
    for file in recordings.glob("*.json"):
        bodies = [
            base64.b64decode(e["response"]["body"])
            for e in json.loads(file.read_text("utf-8"))["events"]
            if "response" in e
        ]
        assert not [body for body in bodies if b"sk_live_KEY" in body], file.name


def test_an_exclusion_holds_for_the_name_and_the_port_it_was_written_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``/login`` of an application on another port of the site is not that of the address."""

    def server(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(302, headers={"Location": "/login"})
        return httpx.Response(200 if request.url.path == "/login" else 404, html=GRAFANA)

    target = {"url": f"https://{SITE}:8443/", "environment": "test", "exclude": ["/login"]}
    backend = FakeBackend(dns={NAME: [ADDRESS], SITE: [ADDRESS]}, handler=server)
    records = whole_scan(tmp_path, monkeypatch, backend, (SITE, NAME), targets=(target,))
    sent = [r["data"] for r in records if r["event"] == "http_request"]
    asked = {
        httpx.URL(r["url"]).host
        for r in sent
        if r["check"] == "web-product" and httpx.URL(r["url"]).path == "/login"
    }
    assert asked == {ADDRESS, NAME}
    (database,) = (tmp_path / "data").rglob("engagement.sqlite")
    with closing(EngagementStore(database)) as store:
        (scan,) = store.scans()
        programs = {p.site: p.program for p in store.programs(scan.id)}
    assert programs == {"": "Grafana", NAME: "Grafana", SITE: ""}


OWN_CHECK = """
from sussus.plugins.api import (AppliesTo, Confidence, Observation, Plugin, PluginMeta,
    ProbeContext, Severity, path_refusal)

class Own(Plugin):
    meta = PluginMeta(id="own-admin-open", name="Open", category="web", severity=Severity.INFO,
        description="It is open.", remediation="Close it now.",
        applies_to=AppliesTo(services=("http",)))

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        for name in ctx.hostnames:
            if path_refusal(ctx, "/user/sign_up", name) is None:
                await ctx.http("GET", "/user/sign_up", hostname=name)
        return []

PLUGIN = Own()
"""


def test_no_check_that_asks_by_name_asks_for_what_that_name_excludes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nor an operator's own, which got the exclusions of the address for every name."""

    def server(request: httpx.Request) -> httpx.Response:
        host = request.headers["host"].split(":")[0]
        version = {SITE: "1.22.0", NAME: "1.22.1"}.get(host, "1.22.2")
        page = f"<title>Gitea</title>Powered by Gitea<footer>Version: {version}</footer>"
        return httpx.Response(200 if request.url.path in ("/", "/user/sign_up") else 404, html=page)

    own = tmp_path / "own"
    own.mkdir()
    (own / "own_admin.py").write_text(OWN_CHECK, encoding="utf-8")
    url = f"https://{SITE}:8443/"
    target = {"url": url, "environment": "test", "exclude": ["/user/sign_up"]}
    backend = FakeBackend(dns={NAME: [ADDRESS], SITE: [ADDRESS]}, handler=server)
    options = ("--plugin-dir", str(own), "--trust-plugin-code")
    records = whole_scan(tmp_path, monkeypatch, backend, (SITE, NAME), options, targets=(target,))
    asked: dict[str, set[str]] = {}
    for sent in (r["data"] for r in records if r["event"] == "http_request"):
        if httpx.URL(sent["url"]).path == "/user/sign_up":
            asked.setdefault(httpx.URL(sent["url"]).host, set()).add(sent["check"])
    assert SITE not in asked
    assert "own-admin-open" in asked[NAME] and any("gitea" in check for check in asked[NAME])


def test_a_site_of_an_earlier_scan_is_asked_only_while_it_is_the_hosts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def server(request: httpx.Request) -> httpx.Response:
        if request.headers["host"].split(":")[0] == SITE:
            return httpx.Response(404)
        return httpx.Response(301, headers={"Location": f"http://{SITE}{request.url.path}"})

    def asked_here(records: list[dict[str, Any]]) -> int:
        told = [r["data"] for r in records if r["event"] == "check_site"]
        return len([d for d in told if d["ip"] == ADDRESS and not d["not_asked"]])

    dns = {NAME: [ADDRESS], SITE: [ADDRESS]}
    both = (SITE, NAME)
    records = whole_scan(tmp_path, monkeypatch, FakeBackend(dns=dns, handler=server), both)
    assert asked_here(records) == 1
    # The audit log holds every scan: the site left the scope, then it leads elsewhere.
    moved = {NAME: [ADDRESS], SITE: ["10.20.0.6"]}
    for names, include in ((dns, (NAME,)), (moved, both)):
        backend = FakeBackend(dns=names, handler=server)
        assert asked_here(whole_scan(tmp_path, monkeypatch, backend, include)) == 1


def test_a_name_that_only_nmap_saw_is_not_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = "seen.elsewhere.test"
    asked: list[str] = []

    def server(request: httpx.Request) -> httpx.Response:
        asked.append(request.headers["host"])
        return httpx.Response(301, headers={"Location": f"http://{seen}{request.url.path}"})

    backend = FakeBackend(dns={NAME: [ADDRESS]}, handler=server)
    records = whole_scan(tmp_path, monkeypatch, backend, nmap_saw=seen)
    assert asked and not [name for name in asked if seen in name]
    assert not [r for r in records if r["event"] == "check_site"]


@pytest.mark.parametrize("excluded", ["/.git/config", "/"])
def test_an_excluded_path_is_not_requested_by_name_on_any_port(
    excluded: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = {"url": f"https://{SITE}/", "environment": "test", "exclude": [excluded]}
    asked: list[tuple[str, str]] = []

    def server(request: httpx.Request) -> httpx.Response:
        name = request.headers["host"].split(":")[0]
        asked.append((name, request.url.path))
        if name == SITE:
            return httpx.Response(404)
        return httpx.Response(301, headers={"Location": f"http://{SITE}{request.url.path}"})

    backend = FakeBackend(dns={NAME: [ADDRESS], SITE: [ADDRESS]}, handler=server)
    whole_scan(tmp_path, monkeypatch, backend, (SITE, NAME), targets=(target,))
    # The crawler reads robots.txt whatever the target excludes; no check asks for it.
    paths = {path for name, path in asked if name == SITE} - {"/robots.txt"}
    assert ("/.git/HEAD" in paths) is (excluded != "/")
    assert not [path for path in paths if path.startswith(excluded)]
