"""A server that sends everyone from its address to its own name: the checks ask again by that
name, the report says what nobody asked, and ``diff`` closes nothing it did not look at."""

from __future__ import annotations

import base64
import csv
import io
import json
import sqlite3
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import closing
from dataclasses import replace
from fnmatch import fnmatch
from html import unescape
from pathlib import Path
from typing import Any, cast

import httpx
import pytest

from sussus.discovery.models import Host, Service
from sussus.engagement.web import WebConfig
from sussus.findings.models import (
    REST,
    CheckRun,
    ComponentSeen,
    Confidence,
    Evidence,
    Finding,
    Severity,
)
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.plugins.api import (
    AppliesTo,
    Component,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    excluded_gap,
    landing,
    own_path,
)
from sussus.plugins.context import LiveProbeContext, RecordingContext, port_answers
from sussus.plugins.engine import MAX_SITES, NO_SITE, CheckEngine, ComponentHook, HostResult
from sussus.plugins.loader import load_plugins
from sussus.plugins.programs import PRODUCT_CHECK
from sussus.plugins.replay import ReplayContext, transcript
from sussus.plugins_builtin.prometheus_no_auth import route_prefix
from sussus.ratelimit.limiter import HostDegradedError
from sussus.report.diff import (
    Change,
    DiffEntry,
    ScanSnapshot,
    diff_scans,
    gaps_of,
    render_diff_text,
    sites_not_asked,
)
from sussus.report.exports import report_to_dict, to_csv
from sussus.report.html import render_html
from sussus.report.i18n import t
from sussus.report.model import Lang, build_report
from sussus.store.db import EngagementStore, ScanRecord, TriageRecord, decision_on
from tests.helpers import NOW, FakeBackend, make_guard, make_net, program_check

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
A = "10.20.0.5"
WWW, APEX, OTHER = "www.site.test", "site.test", "blog.site.test"
IDN = "xn--blbr-roah.test"
UNASKED = "www.elsewhere.test"
HTTP = Service(port=80, name="http")
HTTPS = Service(port=443, name="http", tls=True)
GIT = "ref: refs/heads/main\n"
PLUGINS = load_plugins()
CHECKS = ("http-exposed-git", "http-security-headers", "https-hsts-missing")

RECORDINGS = Path(__file__).parents[1] / "fixtures" / "plugins"

type Site = Callable[[httpx.Request], httpx.Response]


def open_site(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/.git/HEAD":
        return httpx.Response(200, text=GIT)
    return httpx.Response(200 if request.url.path == "/" else 404, text="<html>shop</html>")


def fixed_site(request: httpx.Request) -> httpx.Response:
    return httpx.Response(404 if request.url.path.startswith("/.git") else 200, text="<html>")


def gone(request: httpx.Request) -> httpx.Response:
    return httpx.Response(404)


def open_page(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="<html>")


def secure_page(request: httpx.Request) -> httpx.Response:
    headers = {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Strict-Transport-Security": "max-age=31536000",
    }
    return httpx.Response(200, text="<html>", headers=headers)


def silent(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectTimeout("no answer")


def answers(status: int) -> Site:
    return lambda _: httpx.Response(status)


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
    extra: tuple[Plugin, ...] = (),
    on_component: ComponentHook | None = None,
    nets: list[GuardedNet] | None = None,
) -> tuple[HostResult, ScanSnapshot]:
    guard = make_guard([A, WWW, APEX, OTHER, IDN])
    net = make_net(guard, FakeBackend(handler=server))
    if nets is not None:
        nets.append(net)
    http = GuardedHttpClient(net, UA)
    exclusions = WebConfig.model_validate(web or {})

    def context(host: Host, service: Service, plugin: Plugin, site: str = "") -> LiveProbeContext:
        return LiveProbeContext(
            net,
            http,
            host.address,
            service,
            plugin.meta.id,
            hostnames=host.hostnames,
            site=site,
            web_exclude=exclusions.excluded_at({A, *host.hostnames}, service.port, site),
            exclude_by_name={
                name: exclusions.excluded_at({A, *host.hostnames}, service.port, name)
                for name in host.hostnames
            },
        )

    async def answers(host: Host, service: Service, site: str = "") -> bool:
        return await port_answers(net, http, host, service, site)

    def on_site(host: Host, service: Service, name: str, why: str, skipped: str) -> None:
        if told is not None:
            told.append((service.port, name, skipped or why))

    engine = CheckEngine(
        sorted(
            [*(p for p in PLUGINS if any(fnmatch(p.meta.id, check) for check in checks)), *extra],
            key=lambda plugin: plugin.meta.id,
        ),
        context,
        nmap_available=False,
        clock=lambda: NOW,
        on_component=on_component,
        port_answers=answers,
        known_sites=lambda host: known,
        on_site=on_site,
    )
    host = Host(address=A, hostnames=names, services=services)
    result = await engine.check_host(host)
    return result, replace(
        snapshot(result.findings, result.checks, host, result.components), programs=result.programs
    )


def snapshot(
    findings: list[Finding],
    runs: list[CheckRun],
    host: Host,
    components: Sequence[ComponentSeen] = (),
) -> ScanSnapshot:
    record = ScanRecord("s", "LAB", "sha", "t", "nmap", "completed", NOW.isoformat(), None)
    info = {"checks_enabled": True, "ports": "80,443", "checked_names": {A: host.hostnames[0]}}
    return ScanSnapshot(record, info, [host], findings, runs, components=[*components])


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


type Run = Callable[[ProbeContext], Awaitable[list[Observation]]]


def custom(id: str, run: Run, services: tuple[str, ...] = ("http",), **meta: Any) -> Plugin:
    """A check of an operator's own."""

    class Custom(Plugin):
        async def run(self, ctx: ProbeContext) -> list[Observation]:
            return await run(ctx)

    Custom.meta = PluginMeta(
        id=id,
        name="Custom check",
        category=meta.pop("category", "web"),
        severity=Severity.INFO,
        description="A custom check for this test.",
        remediation="Nothing to do here.",
        applies_to=AppliesTo(services=services),
        **meta,
    )
    return Custom()


def forbidden(request: httpx.Request) -> httpx.Response:
    return httpx.Response(403)


def paths(sites: Mapping[str, Site], rest: Site) -> Site:
    """A site with an answer of its own for some paths."""
    return lambda request: sites.get(request.url.path, rest)(request)


def listing(request: httpx.Request) -> httpx.Response:
    text = "<title>Index of /uploads/</title><h1>Index of /uploads/</h1>"
    return httpx.Response(200, text=text + '<hr><pre><a href="../">../</a><a href="a">a</a>')


def script_page(src: str) -> Site:
    return lambda _: httpx.Response(200, text=f'<script src="{src}"></script>')


def jquery(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="/*! jQuery v1.12.4 | (c) jQuery Foundation */")


def finding(id: str, **values: Any) -> Finding:
    plain: dict[str, Any] = {
        "host": A,
        "port": 80,
        "proto": "tcp",
        "plugin_id": "c1",
        "title": "t",
        "severity": Severity.HIGH,
        "severity_source": "plugin",
        "confidence": Confidence.CONFIRMED,
        "evidence": Evidence(summary="s"),
        "first_seen": NOW,
        "last_seen": NOW,
    }
    return Finding(id=id, **{**plain, **values})


LISTING = "http-directory-listing"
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
    assert {r.status for r in by_address} == {"ran"}
    if "/no" not in location:
        assert all(r.moved_to == {REST: f"https://{WWW}:443"} for r in by_address)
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
    # web-product asked by every name in its one run.
    assert asked | {PRODUCT_CHECK} == {
        r.plugin_id for r in result.checks if (r.port, r.site) == (443, "")
    }
    # The address answers nothing, but the site was asked: no gap, and it can close.
    # (web-product has one run for all names, and what the address shows is still unknown.)
    assert [r.plugin_id for r in gaps_of(result.checks)] == [PRODUCT_CHECK]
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


@pytest.mark.parametrize("lists", ["/uploads/", "/static/"])
async def test_an_excluded_path_keeps_no_other_finding_open(lists: str) -> None:
    """The exclusion stays, so a gap that counted for every path would never let one close."""
    sends = {(443, ""): to(f"https://{WWW}$uri")}
    site = paths({lists: listing}, gone)
    old = (await scan(Server({**sends, (443, WWW): site}), checks=(LISTING,)))[1]
    target = {"url": f"https://{WWW}/", "environment": "test", "exclude": ["/static/", "/files"]}
    web = {"targets": [target]}
    new = (await scan(Server({**sends, (443, WWW): gone}), checks=(LISTING,), web=web))[1]
    (run,) = [r for r in new.check_runs if (r.port, r.site) == (443, WWW)]
    detail = "/static/ ; /files/ is excluded by the engagement"
    assert (run.status, sorted(run.detail)) == ("no_result", sorted(detail))
    changed = entry(old, new, 443, LISTING)
    assert (changed.change is Change.CLOSED) is (lists == "/uploads/")
    # What the site did not answer is a gap for every path.
    limited = paths({"/backup/": lambda _: httpx.Response(429)}, gone)
    new = (await scan(Server({**sends, (443, WWW): limited}), checks=(LISTING,), web=web))[1]
    assert entry(old, new, 443, LISTING).reason == "check_not_run"


async def test_a_script_that_the_engagement_excludes_is_not_a_library_that_was_updated() -> None:
    """Nobody looked in /js/app.js the second time; the page itself was read."""
    check = "web-js-libraries"
    site = paths({"/": script_page("/js/app.js"), "/js/app.js": jquery}, gone)
    sites = {(80, ""): to(f"http://{WWW}$uri"), (80, WWW): site}
    old = (await scan(Server(sites), services=(HTTP,), checks=(check,)))[1]
    for origin in (f"http://{WWW}/", f"http://{A}/"):
        target = {"url": origin, "environment": "test", "exclude": ["/js/"]}
        server = Server(sites)
        web = {"targets": [target]}
        new = (await scan(server, services=(HTTP,), checks=(check,), web=web))[1]
        assert (80, WWW, "/js/app.js") not in server.asked
        changed = entry(old, new, 80, check)
        assert changed.reason == "check_not_run"
        assert changed.detail == "no_result: /js/app.js is excluded by the engagement"


async def test_a_start_page_that_leads_to_an_excluded_page_was_asked_all_the_same() -> None:
    """The cookie came with the redirect to /login, which is excluded in every scan."""
    check = "http-insecure-cookie"

    def start(cookie: str) -> Site:
        headers = {"Location": "/login", "Set-Cookie": f"session=0123456789abcdef; {cookie}"}
        return paths({"/": lambda _: httpx.Response(302, headers=headers)}, gone)

    web = {"targets": [{"url": f"http://{A}/", "environment": "test", "exclude": ["/login"]}]}
    one: dict[str, Any] = {"services": (HTTP,), "checks": (check,), "web": web}
    old = (await scan(Server({(80, ""): start("Path=/")}), **one))[1]
    assert entry(old, old, 80, check).change is Change.UNCHANGED
    fixed = Server({(80, ""): start("Path=/; Secure; HttpOnly; SameSite=Lax")})
    result, new = await scan(fixed, **one)
    assert [r.detail for r in result.checks] == ["/login is excluded by the engagement"]
    assert entry(old, new, 80, check).change is Change.CLOSED


@pytest.mark.parametrize("busy", [None, 503])
async def test_a_profiler_that_the_engagement_excludes_is_not_gone(busy: int | None) -> None:
    def page(request: httpx.Request) -> httpx.Response:
        link = "http://10.20.0.5/app/_profiler/a1b2c3"
        headers = {"X-Debug-Token": "a1b2c3", "X-Debug-Token-Link": link}
        return httpx.Response(200, text="<html>", headers=headers)

    def home(request: httpx.Request) -> httpx.Response:
        where = f"{request.url.path}empty/search/results?limit=10"
        return httpx.Response(302, headers={"Location": where})

    check = "symfony-profiler-exposed"
    sites: dict[str, Site] = {"/": page, "/app/_profiler/": home}
    server = Server({(80, ""): paths(sites, gone)})
    old = (await scan(server, services=(HTTP,), checks=(check,)))[1]
    target = {"url": f"http://{A}/", "environment": "test", "exclude": ["/app/_profiler"]}
    if busy:
        sites["/_profiler/"] = lambda _: httpx.Response(busy)
    result, new = await scan(server, services=(HTTP,), checks=(check,), web={"targets": [target]})
    (changed,) = [e for e in diff_scans(old, new).entries if e.finding.id == old.findings[0].id]
    assert changed.reason == "check_not_run"
    # A gap that is wider than the exclusion is told instead of it.
    why = "HTTP 503 to 1 of 2 requests" if busy else "/app/_profiler/ is excluded by the engagement"
    assert [r.detail for r in result.checks] == [why]


async def test_every_excluded_path_is_in_the_gap() -> None:
    async def run(ctx: ProbeContext) -> list[Observation]:
        await ctx.http("GET", "/one")
        raise NoResult(excluded_gap(["/two;id=1?q=2", "/two"]))

    target = {"url": f"http://{WWW}/", "environment": "test", "exclude": ["/one"]}
    server = Server({(80, ""): to(f"http://{WWW}$uri")})
    extra = (custom("acme-two", run),)
    web = {"targets": [target]}
    result, _ = await scan(server, services=(HTTP,), checks=(), extra=extra, web=web)
    assert [r.detail for r in result.checks if r.site] == [
        "/one ; /two is excluded by the engagement"
    ]


async def test_a_query_that_cannot_be_read_hides_no_exclusion() -> None:
    async def run(ctx: ProbeContext) -> list[Observation]:
        await ctx.http("GET", "/admin/list?name=%ff")
        return []

    target = {"url": f"http://{WWW}/", "environment": "test", "exclude": ["/admin"]}
    server = Server({(80, ""): to(f"http://{WWW}$uri")})
    extra = (custom("acme-admin", run),)
    await scan(server, services=(HTTP,), checks=(), extra=extra, web={"targets": [target]})
    assert {name for _, name, path in server.asked if path == "/admin/list"} == {A}


async def test_a_site_an_earlier_scan_asked_is_asked_again() -> None:
    """The default server got fixed and names no site any more; the site is still there."""
    server = Server({(80, ""): gone, (80, WWW): open_site})
    result, _ = await scan(server, services=(HTTP,), known=((80, WWW), (443, WWW)))
    assert git(result) == {80: (WWW,)}


async def test_the_limit_is_a_note_and_costs_no_check_its_run() -> None:
    ports = tuple(Service(port=8000 + n, name="http") for n in range(MAX_SITES + 1))
    server = Server(
        {(p.port, ""): to(f"http://{WWW}:{p.port}$uri") for p in ports}
        | {(p.port, WWW): open_site for p in ports}
    )
    result, _ = await scan(server, services=ports, checks=CHECKS[:1])
    last = f"{A}:{ports[-1].port}"
    assert result.notes == [f"{last}: {WWW} not asked: more than {MAX_SITES} sites on the host"]
    assert result.runs == len(ports) + MAX_SITES


async def test_only_checks_that_send_http_ask_again() -> None:
    ran: list[str] = []

    async def run(ctx: ProbeContext) -> list[Observation]:
        ran.append(ctx.site)
        return []

    redis = Service(port=6379, name="redis")
    server = Server(
        {
            (80, ""): paths({"/": to(f"http://{WWW}:6379/")}, to(f"http://{WWW}$uri")),
            (80, WWW): open_site,
        }
    )
    told: list[tuple[int, str, str]] = []
    raw = custom("acme-raw", run, ("http", "redis"))
    await scan(server, services=(HTTP, redis), told=told, extra=(raw,))
    assert ran == ["", ""]
    assert [(port, name) for port, name, _ in told] == [(80, WWW)]


async def test_a_tls_check_that_sends_http_asks_again() -> None:
    async def run(ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("GET", "/")
        return [Observation(summary="open")] if response.status == 200 else []

    server = Server({(443, ""): to(f"https://{WWW}$uri"), (443, WWW): open_site})
    check = custom("acme-tls", run, category="tls")
    result, _ = await scan(server, services=(HTTPS,), checks=(), extra=(check,))
    assert [(f.plugin_id, f.sites) for f in result.findings] == [("acme-tls", (WWW,))]


async def test_a_plain_redirect_to_a_tls_port_is_not_the_site_there() -> None:
    told: list[tuple[int, str, str]] = []
    server = Server({(80, ""): to(f"http://{WWW}:443$uri"), (443, ""): gone})
    await scan(server, told=told)
    assert [(port, name) for port, name, _ in told] == [(80, WWW)]


async def test_dead_sites_leave_the_host_usable() -> None:
    dead = tuple(Service(port=port, name="http") for port in (7001, 7002))
    live = tuple(Service(port=8000 + n, name="http") for n in range(6))
    server = Server(
        {(p.port, ""): silent for p in dead}
        | {(p.port, ""): to(f"http://{WWW}:{p.port}$uri") for p in live}
        | {(p.port, WWW): silent for p in live}
    )
    nets: list[GuardedNet] = []
    await scan(server, services=(*dead, *live), checks=("http-*",), nets=nets)
    assert not nets[0].limiter.is_degraded(A)


async def test_a_site_that_goes_silent_is_given_up_like_a_port() -> None:
    asked = 0

    def dies(request: httpx.Request) -> httpx.Response:
        nonlocal asked
        asked += 1
        return open_site(request) if asked <= 3 else silent(request)

    server = Server({(80, ""): to(f"http://{WWW}$uri"), (80, WWW): dies})
    await scan(server, services=(HTTP,), checks=("http-*", "elmah*", "web-*"))
    assert asked <= 8


async def test_a_site_that_drops_head_is_asked() -> None:
    def get_only(request: httpx.Request) -> httpx.Response:
        return silent(request) if request.method == "HEAD" else open_site(request)

    server = Server({(80, ""): to(f"http://{WWW}$uri"), (80, WWW): get_only})
    result, _ = await scan(server, services=(HTTP,))
    assert git(result) == {80: (WWW,)}


async def test_an_excluded_path_is_no_answer_of_the_site() -> None:
    target = {"url": f"https://{WWW}/", "environment": "test", "exclude": ["/"]}
    server = Server({(443, ""): to(f"https://{WWW}$uri"), (443, WWW): open_site})
    result, _ = await scan(server, services=(HTTPS,), web={"targets": [target]})
    assert not [f for f in result.findings if f.sites]
    named = {(r.status, r.detail) for r in result.checks if r.site and r.plugin_id != CHECKS[0]}
    assert named == {("no_result", "/ is excluded by the engagement")}


async def test_the_address_is_asked_for_a_path_that_only_the_site_excludes() -> None:
    target = {"url": f"http://{WWW}/", "environment": "test", "exclude": ["/.git/config"]}
    server = Server({(80, ""): gone})
    await scan(server, services=(HTTP,), web={"targets": [target]})
    assert (80, A, "/.git/config") in server.asked


async def test_a_redirect_is_not_followed_by_name() -> None:
    """The client would look the name up; the site it leads to is asked in its own round."""

    async def run(ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("GET", "/", follow_redirects=bool(ctx.site))
        return [Observation(summary=f"status {response.status}")] if ctx.site else []

    login = paths({"/": to("/login", 302)}, open_site)
    server = Server({(80, ""): to(f"http://{WWW}$uri"), (80, WWW): login})
    result, _ = await scan(
        server, services=(HTTP,), checks=(), extra=(custom("acme-follows", run),)
    )
    assert [f.evidence.summary for f in result.findings] == ["status 302"]


async def test_a_name_too_long_for_dns_is_not_kept() -> None:
    long = ".".join(["a" * 60] * 5)
    result, _ = await scan(Server({(80, ""): to(f"http://{long}$uri")}), services=(HTTP,))
    assert sites_not_asked(result.checks) == []


async def test_notes_and_runs_of_a_site_name_it() -> None:
    async def run(ctx: ProbeContext) -> list[Observation]:
        await ctx.http("GET", "/")
        if ctx.site:
            raise RuntimeError("bug")
        return []

    server = Server({(80, ""): to(f"http://{WWW}$uri"), (80, WWW): open_site})
    result, _ = await scan(server, services=(HTTP,), extra=(custom("acme-bug", run),))
    assert result.notes == [f"acme-bug on {A}:80 as {WWW}: plugin error (RuntimeError)"]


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


async def test_what_the_address_shows_itself_stays() -> None:
    mixed = paths({"/.git/HEAD": open_site}, to(f"http://{WWW}$uri"))
    server = Server({(80, ""): mixed, (80, WWW): fixed_site})
    result, _ = await scan(server, services=(HTTP,))
    assert git(result) == {80: ()}


async def test_a_redirect_to_another_party_is_an_answer() -> None:
    async def run(ctx: ProbeContext) -> list[Observation]:
        await ctx.http("GET", "/")
        login = (await ctx.http("GET", "/x")).header("location") or ""
        return [Observation(summary="open redirect")] if "login.idp.test" in login else []

    sends = paths({"/": to(f"http://{WWW}/")}, to("https://login.idp.test/auth"))
    server = Server({(80, ""): sends, (80, WWW): open_site})
    result, _ = await scan(server, services=(HTTP,), checks=(), extra=(custom("acme-idp", run),))
    assert [(f.plugin_id, f.sites) for f in result.findings] == [("acme-idp", ())]


async def test_the_redirect_stands_for_a_dead_site() -> None:
    server = Server({(443, ""): to(f"https://{WWW}$uri"), (443, WWW): silent})
    result, _ = await scan(server, services=(HTTPS,))
    assert [f.plugin_id for f in result.findings] == ["https-hsts-missing"]


async def test_the_redirect_to_a_dead_site_stands_when_another_site_answers() -> None:
    server = Server(
        {(443, ""): to(f"https://{WWW}$uri"), (443, WWW): silent, (443, APEX): fixed_site}
    )
    result, _ = await scan(server, services=(HTTPS,), known=((443, APEX),))
    (hsts,) = [f for f in result.findings if f.plugin_id == "https-hsts-missing"]
    assert hsts.sites == ("", APEX)


async def test_a_cookie_that_the_redirect_sets_is_reported() -> None:
    def sends(request: httpx.Request) -> httpx.Response:
        headers = {"Location": f"https://{WWW}/", "Set-Cookie": "sessionid=abc123; Path=/"}
        return httpx.Response(301, headers=headers)

    sites = {(80, ""): sends, (80, WWW): to(f"https://{WWW}$uri"), (443, WWW): open_page}
    result, _ = await scan(Server(sites), checks=("http-insecure-cookie",))
    assert [(f.port, f.sites) for f in result.findings] == [(80, ())]


async def test_a_clean_site_removes_nothing_that_the_next_one_showed() -> None:
    """The address sends one folder to one site and the rest to another."""
    sends = paths({"/uploads/": to(f"http://{APEX}$uri")}, to(f"http://{WWW}$uri"))
    for open_, clean in ((APEX, WWW), (WWW, APEX)):
        server = Server({(80, ""): sends, (80, open_): listing, (80, clean): gone})
        result, _ = await scan(server, services=(HTTP,), checks=(LISTING,))
        assert {f.sites for f in result.findings} == {(open_,)}


async def test_a_clean_site_removes_nothing_from_other_sites_and_ports() -> None:
    server = Server(
        {
            (80, ""): to(f"http://{APEX}$uri"),
            (80, APEX): open_site,
            (80, WWW): fixed_site,
            (443, ""): open_site,
        }
    )
    result, _ = await scan(server, known=((80, WWW),))
    assert git(result) == {80: (APEX,), 443: ()}


async def test_software_that_named_itself_on_the_redirect_is_reported() -> None:
    def match(host: Host, service: Service, part: Component) -> list[Finding]:
        found = finding("m", plugin_id=MATCH_PLUGIN_ID, hostname=host.hostnames[0])
        return [found.model_copy(update={"port": service.port})]

    def php(site: Site) -> Site:
        def answer(request: httpx.Request) -> httpx.Response:
            response = site(request)
            response.headers["X-Powered-By"] = "PHP/7.0.1"
            return response

        return answer

    async def found(
        sites: Mapping[tuple[int, str], Site],
    ) -> set[tuple[str, str | None, tuple[str, ...]]]:
        result, _ = await scan(
            Server(sites), services=(HTTP,), checks=("web-app-versions",), on_component=match
        )
        return {(f.plugin_id, f.hostname, f.sites) for f in result.findings}

    sends = to(f"http://{APEX}$uri")
    both = ("web-app-versions", MATCH_PLUGIN_ID)
    # On the redirect alone: the site hides it, or did not answer.
    for site in (fixed_site, silent):
        assert await found({(80, ""): php(sends), (80, APEX): site}) == {
            (check, WWW, ()) for check in both
        }
    # What is derived from a finding is about the same name as the finding.
    assert await found({(80, ""): sends, (80, APEX): php(fixed_site)}) == {
        (check, APEX, (APEX,)) for check in both
    }


async def test_a_finding_of_two_names_rests_on_the_pages_of_both() -> None:
    """The address loads /one.js and www loads /two.js, both with the same library."""
    check = "web-js-libraries"
    pages = {
        "/": script_page("/one.js"),
        "/one.js": jquery,
        "/assets.js": to(f"http://{WWW}$uri"),
    }
    www = paths({"/": script_page("/two.js"), "/two.js": jquery}, gone)
    known = ((80, WWW),)
    server = Server({(80, ""): paths(pages, gone), (80, WWW): www})
    old = (await scan(server, services=(HTTP,), checks=(check,), known=known))[1]
    (library,) = old.findings
    assert library.sites == ("", WWW)
    assert set(library.evidence.request.split(" ; ")) == {"GET /", "GET /one.js", "GET /two.js"}
    pages["/one.js"] = to(f"https://{UNASKED}$uri")
    server = Server({(80, ""): paths(pages, gone), (80, WWW): paths({"/": open_page}, gone)})
    new = (await scan(server, services=(HTTP,), checks=(check,), known=known))[1]
    assert entry(old, new, 80, check).reason == "name_not_checked"


async def test_the_confirmed_one_of_two_is_kept_and_a_site_is_named_once() -> None:
    def check(confirmed_by: str) -> Plugin:
        async def run(ctx: ProbeContext) -> list[Observation]:
            await ctx.http("GET", "/")
            sure = Confidence.CONFIRMED if ctx.site == confirmed_by else Confidence.PROBABLE
            seen = Observation(summary=f"as {ctx.site}", confidence=sure)
            return [seen] * (2 if ctx.site else 1)

        return custom("acme-both", run)

    server, known = Server({(80, ""): open_site}), ((80, WWW),)
    for confirmed_by in ("", WWW):
        extra = (check(confirmed_by),)
        result, _ = await scan(server, services=(HTTP,), checks=(), extra=extra, known=known)
        assert {(f.confidence, f.evidence.summary, f.sites) for f in result.findings} == {
            (Confidence.CONFIRMED, f"as {confirmed_by}", ("", WWW))
        }


async def test_a_check_that_answers_once_per_host_asks_the_site_too() -> None:
    async def run(ctx: ProbeContext) -> list[Observation]:
        await ctx.http("GET", "/")
        return [Observation(summary="seen")]

    server = Server({(80, ""): to(f"http://{WWW}$uri"), (80, WWW): open_site})
    extra = (custom("acme-host", run, per_host=True),)
    result, _ = await scan(server, services=(HTTP,), checks=(), extra=extra)
    assert [f.sites for f in result.findings] == [(WWW,)]


# --- a name nobody asked ----------------------------------------------------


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


async def test_one_lost_answer_is_not_a_port_that_answers_nobody() -> None:
    """Everything but one path leads to a clean site; that one listed a folder before."""
    sends = to(f"http://{WWW}$uri")
    sites: dict[tuple[int, str], Site] = {(80, WWW): fixed_site}
    before = Server({**sites, (80, ""): paths({"/uploads/": listing}, sends)})
    old = (await scan(before, services=(HTTP,), checks=(LISTING,)))[1]
    for lost in (silent, lambda _: httpx.Response(503)):
        after = Server({**sites, (80, ""): paths({"/uploads/": lost}, sends)})
        new = (await scan(after, services=(HTTP,), checks=(LISTING,)))[1]
        assert entry(old, new, 80, LISTING).reason == "check_not_run"
        assert [(r.plugin_id, r.site) for r in gaps_of(new.check_runs)] == [(LISTING, "")]


async def test_a_refusal_with_a_lost_answer_is_still_a_gap() -> None:
    """The path that listed a folder got no answer, and only the others a 403."""
    folder = paths({"/uploads/": listing}, open_site)
    old = (await scan(Server({(443, ""): folder}), services=(HTTPS,), checks=(LISTING,)))[1]
    www = to(f"https://{WWW}$uri")
    for lost in (silent, lambda _: httpx.Response(503)):
        refuses = paths({"/uploads/": lost}, forbidden)
        sites = {(80, ""): www, (80, WWW): www, (443, ""): refuses, (443, WWW): fixed_site}
        new = (await scan(Server(sites), checks=(LISTING,)))[1]
        assert entry(old, new, 443, LISTING).reason == "check_not_run"
        assert [(r.port, r.site) for r in gaps_of(new.check_runs)] == [(443, "")]


async def test_a_check_that_sends_no_http_is_not_sent_on() -> None:
    async def run(ctx: ProbeContext) -> list[Observation]:
        raise TimeoutError

    sites = {(80, ""): to(f"https://{WWW}$uri"), (443, ""): silent, (443, WWW): fixed_site}
    result, _ = await scan(Server(sites), extra=(custom("acme-raw", run),))
    raw = [r for r in result.checks if (r.port, r.plugin_id) == (443, "acme-raw")]
    assert [(r.site, r.status, r.moved_to) for r in raw] == [("", "no_result", {})]


@pytest.mark.parametrize("busy", [429, 503])
async def test_a_busy_answer_is_not_the_ports_own(busy: int) -> None:
    """The default server refuses everything, and the rate limit hit one request."""
    old = (await scan(BY_ADDRESS))[1]
    refuses = paths({"/": lambda _: httpx.Response(busy)}, forbidden)
    sites = {(80, ""): to(f"https://{UNASKED}$uri"), (443, ""): refuses}
    new = (await scan(Server(sites)))[1]
    assert entry(old, new, 443).reason == "name_not_checked"


async def test_a_ports_own_redirects_say_best_where_its_site_is() -> None:
    old = (await scan(BY_ADDRESS))[1]
    www = to(f"https://{WWW}$uri")
    sites = {(80, ""): www, (443, ""): dotfiles_denied, (443, WWW): fixed_site}
    new = (await scan(Server(sites)))[1]
    changed = entry(old, new, 443)
    assert changed.detail == f"sent to https://{UNASKED}:443, not asked there"
    # The start page is refused too, and nothing else tells.
    files = paths({"/robots.txt": to(f"https://{UNASKED}$uri")}, forbidden)

    async def run(ctx: ProbeContext) -> list[Observation]:
        await ctx.http("GET", "/robots.txt")
        return []

    sites = {(80, ""): gone, (443, ""): files}
    new = (await scan(Server(sites), extra=(custom("acme-robots", run),)))[1]
    assert entry(old, new, 443).detail == changed.detail


async def test_files_on_another_name_do_not_say_where_the_site_is() -> None:
    """Port 443 refuses everything, port 80 leads to its clean site, and some files to a
    name nobody asked: only a finding in those files stays open."""
    www, files = to(f"https://{WWW}$uri"), to(f"https://{UNASKED}$uri")
    folders = paths({"/static/": listing, "/uploads/": listing}, open_site)

    async def asks_first(ctx: ProbeContext) -> list[Observation]:
        await ctx.http("GET", "/static/")
        return []

    checks = (*CHECKS, LISTING)
    extra = (custom("a-files", asks_first),)
    old = (await scan(Server({(443, ""): folders}), services=(HTTPS,), checks=checks))[1]
    sites = {(80, ""): paths({"/static/": files}, www), (80, WWW): www, (443, ""): forbidden}
    server = Server({**sites, (443, WWW): fixed_site})
    new = (await scan(server, checks=checks, extra=extra))[1]
    assert entry(old, new, 443).change is Change.CLOSED
    folder = {
        e.finding.evidence.request: e.change
        for e in diff_scans(old, new).entries
        if e.finding.plugin_id == LISTING
    }
    assert folder == {"GET /static/": Change.NOT_RETESTED, "GET /uploads/": Change.CLOSED}
    # The site refuses everything itself: that is its answer, by its own name.
    named = {(80, ""): sites[80, ""], (80, WWW): www, (443, ""): www}
    old = (await scan(Server({**named, (443, WWW): open_site}), checks=checks))[1]
    new = (await scan(Server({**named, (443, WWW): forbidden}), checks=checks))[1]
    assert entry(old, new, 443).change is Change.CLOSED


async def test_a_site_that_goes_silent_is_a_gap_of_its_own() -> None:
    """www answers the first request and then nothing. The address leads to a clean site."""
    sends = {(80, ""): to(f"http://{APEX}$uri"), (80, APEX): fixed_site}
    old = (await scan(Server({**sends, (80, WWW): open_site}), known=((80, WWW),)))[1]
    left = [1]

    def fades(request: httpx.Request) -> httpx.Response:
        if not left:
            raise httpx.ConnectTimeout("no answer")
        return httpx.Response(204, text="", headers={"X-Left": str(left.pop())})

    server = Server({**sends, (80, WWW): fades})
    new = (await scan(server, services=(HTTP,), known=((80, WWW),)))[1]
    assert not left
    assert entry(old, new, 80).reason == "check_not_run"
    assert {r.site for r in gaps_of(new.check_runs)} == {WWW}


@pytest.mark.parametrize("status", [400, 421])
async def test_a_server_that_wants_a_name_can_say_so_with_other_codes(status: int) -> None:
    """IIS and Django answer 400 to a host they do not know, HTTP/2 servers 421."""
    old = (await scan(BY_ADDRESS))[1]
    refuses: Site = lambda _: httpx.Response(status)  # noqa: E731
    sites = {(80, ""): to(f"https://{UNASKED}$uri"), (443, ""): refuses}
    new = (await scan(Server(sites)))[1]
    assert entry(old, new, 443).reason == "name_not_checked"


@pytest.mark.parametrize("first", [WWW, UNASKED])
@pytest.mark.parametrize("refusal", [forbidden, silent])
async def test_of_two_sites_the_one_nobody_asked_counts(first: str, refusal: Site) -> None:
    """Ports 80 and 8080 lead to 443 by two names, in either order."""
    old = (await scan(Server({(443, ""): paths({"/uploads/": listing}, open_site)})))[1]
    second = UNASKED if first == WWW else WWW
    sites: dict[tuple[int, str], Site] = {
        (80, ""): to(f"https://{first}$uri"),
        (8080, ""): to(f"https://{second}$uri"),
        (443, ""): refusal,
        (443, WWW): fixed_site,
    }
    services = (HTTP, HTTPS, Service(port=8080, name="http"))
    new = (await scan(Server(sites), services=services))[1]
    assert entry(old, new, 443).detail == f"sent to https://{UNASKED}:443, not asked there"
    # Also for a check that the other ports were not asked, as they have no TLS.
    check = "https-hsts-missing"
    old = (await scan(Server({(443, ""): open_site}), services=(HTTPS,), checks=(check,)))[1]
    if refusal is silent:
        server = Server({**sites, (443, WWW): paths({"/": secure_page}, gone)})
        new = (await scan(server, services=services, checks=(*CHECKS, check)))[1]
        assert entry(old, new, 443, check).reason == "name_not_checked"
    old = (await scan(Server({(443, ""): open_site}), services=(HTTPS,)))[1]
    # Asked, but without an answer: the other one's answer is not its own.
    sites = {**sites, (80, ""): to(f"https://{WWW}$uri"), (8080, ""): to(f"https://{APEX}$uri")}
    for quiet, clean in ((WWW, APEX), (APEX, WWW)):
        server = Server({**sites, (443, quiet): silent, (443, clean): fixed_site})
        new = (await scan(server, services=services))[1]
        assert entry(old, new, 443).reason == "check_not_run"


async def test_of_two_sites_for_one_path_the_one_nobody_asked_counts() -> None:
    folder = paths({"/uploads/": listing}, open_site)
    checks = (*CHECKS, LISTING)
    old = (await scan(Server({(443, ""): folder}), services=(HTTPS,), checks=checks))[1]
    www = to(f"https://{WWW}$uri")
    splits = paths({"/uploads/": to(f"https://{UNASKED}$uri")}, www)
    services = (HTTP, HTTPS, Service(port=8080, name="http"))
    for one, other in ((www, splits), (splits, www)):
        sites = {(80, ""): one, (8080, ""): other, (443, ""): forbidden, (443, WWW): fixed_site}
        new = (await scan(Server(sites), services=services, checks=checks))[1]
        assert entry(old, new, 443, LISTING).reason == "name_not_checked"
        assert entry(old, new, 443).change is Change.CLOSED
    # A port that leads every path to one site counts for this path too.
    splits = paths({"/uploads/": www}, to(f"https://{APEX}$uri"))
    for one, other in (
        (to(f"https://{UNASKED}$uri"), splits),
        (splits, to(f"https://{UNASKED}$uri")),
    ):
        sites = {(80, ""): one, (8080, ""): other, (443, ""): forbidden}
        sites |= {(443, WWW): fixed_site, (443, APEX): fixed_site}
        new = (await scan(Server(sites), services=services, checks=checks))[1]
        assert entry(old, new, 443, LISTING).reason == "name_not_checked"


async def test_only_the_start_pages_of_the_other_ports_say_where_a_site_is() -> None:
    """Port 80 leads visitors to www, a folder to a server of files, and one to port 80."""
    folder = paths({"/uploads/": listing}, open_site)
    checks = (*CHECKS, LISTING, "https-hsts-missing")
    old = (await scan(Server({(443, ""): folder}), services=(HTTPS,), checks=checks))[1]
    leads = {
        "/files/": to(f"https://{UNASKED}$uri"),
        "/uploads/": to(f"http://{UNASKED}$uri"),
    }
    secure = paths({"/": secure_page}, gone)
    sites = {
        (80, ""): paths(leads, to(f"https://{WWW}$uri")),
        (443, ""): silent,
        (443, WWW): secure,
    }
    new = (await scan(Server(sites), checks=checks))[1]
    for check in ("https-hsts-missing", LISTING):
        assert entry(old, new, 443, check).change is Change.CLOSED


async def test_a_udp_service_does_not_take_the_place_of_the_web_server() -> None:
    web = Service(port=2049, name="http")
    old = (await scan(Server({(2049, ""): open_site}), services=(web,)))[1]
    services = (web, Service(port=2049, proto="udp", name="nfs"))
    new = (await scan(Server({(2049, ""): to(f"https://{UNASKED}$uri")}), services=services))[1]
    assert entry(old, new, 2049).reason == "name_not_checked"
    assert sites_not_asked(new.check_runs) == [(A, 2049, f"https://{UNASKED}:443")]


async def test_slashes_do_not_make_another_page() -> None:
    """return 301 https://www.site.test/$request_uri: "//.git/HEAD" is "/.git/HEAD"."""
    folder = paths({"/uploads/": listing}, open_site)
    checks = (*CHECKS, LISTING)
    old = (await scan(Server({(80, ""): folder}), services=(HTTP,), checks=checks))[1]
    for where in (f"https://{WWW}/$uri", f"https://{WWW}//$uri"):
        new = (await scan(Server({(80, ""): to(where), (443, ""): fixed_site}), checks=checks))[1]
        assert entry(old, new, 80).change is Change.CLOSED
        assert entry(old, new, 80, LISTING).change is Change.CLOSED
        still = (await scan(Server({(80, ""): to(where), (443, ""): folder}), checks=checks))[1]
        assert entry(old, still, 80, LISTING).detail == f"still reported at {WWW}:443"
    for name in (WWW, UNASKED):  # the last slash is gone

        def bare(request: httpx.Request, name: str = name) -> httpx.Response:
            return to(f"https://{name}{request.url.path.rstrip('/')}")(request)

        new = (await scan(Server({(80, ""): bare, (443, ""): fixed_site}), checks=checks))[1]
        assert (entry(old, new, 80, LISTING).change is Change.CLOSED) is (name == WWW)


async def test_a_login_page_under_another_name_is_not_the_site() -> None:
    """The start page of a server leads to a login service. Its refusals are its own."""
    login = to("https://login.idp.test/realms/x/auth", 302)
    www = to(f"https://{WWW}$uri")
    old = (await scan(BY_ADDRESS))[1]
    sites = {(80, ""): to(f"https://{UNASKED}$uri"), (443, ""): paths({"/": login}, forbidden)}
    new = (await scan(Server(sites)))[1]
    assert entry(old, new, 443).change is Change.CLOSED
    assert {port for _, port, _ in sites_not_asked(new.check_runs)} == {80}
    # A query with the way back is a login's, also where another port is the login service.
    back = paths({"/": to(f"https://{UNASKED}/login?next=%2F")}, gone)
    new = (await scan(Server({(80, ""): sites[80, ""], (443, ""): back})))[1]
    assert entry(old, new, 443, "http-security-headers").change is Change.CLOSED
    # Where another port leads to that name too, the page is its start page.
    welcome = paths({"/": to(f"https://{UNASKED}/en/")}, forbidden)
    new = (await scan(Server({(80, ""): sites[80, ""], (443, ""): welcome})))[1]
    assert entry(old, new, 443).reason == "name_not_checked"
    # And where other paths do.
    start = paths({"/": to(f"https://{UNASKED}/welcome")}, to(f"https://{UNASKED}$uri"))
    new = (await scan(Server({(80, ""): www, (443, ""): start})))[1]
    assert entry(old, new, 443, "http-security-headers").reason == "name_not_checked"


async def test_a_site_under_a_path_of_its_own_name_was_not_asked_there() -> None:
    """Redirect / http://www/app/: the checks ask for /.git/HEAD, not /app/.git/HEAD."""
    old = (await scan(BY_ADDRESS, services=(HTTP,)))[1]
    for name, port in ((WWW, 80), (UNASKED, 80)):
        server = Server({(80, ""): to(f"http://{name}/app$uri"), (80, WWW): fixed_site})
        new = (await scan(server, services=(HTTP,)))[1]
        changed = entry(old, new, 80)
        assert changed.reason == "name_not_checked"
        assert changed.detail == f"sent to http://{name}:{port}/app/.git/HEAD, not asked there"
    assert sites_not_asked(new.check_runs) == [(A, 80, f"http://{UNASKED}:80")]
    # The server chose what is in front.
    server = Server({(80, ""): to(f"http://{WWW}/<b>{'x' * 5000}$uri")})
    new = (await scan(server, services=(HTTP,)))[1]
    detail = entry(old, new, 80).detail
    assert detail.startswith(f"sent to http://{WWW}:80/%3Cb%3Exxx") and len(detail) < 600


async def test_a_start_page_under_a_path_was_asked_when_the_site_leads_to_it() -> None:
    """Redirect / https://www/shop/: whoever asks www for / may get another page."""
    check = "http-security-headers"
    old = (await scan(Server({(80, ""): open_page}), services=(HTTP,)))[1]
    shop = paths({"/": to("/shop/", 302), "/shop/": secure_page}, gone)
    chain = paths({"/": to("/en", 302), "/en": to("/shop/", 302), "/shop/": secure_page}, gone)

    async def only_the_first(ctx: ProbeContext) -> list[Observation]:
        await ctx.http("GET", "/")
        return []

    extra = (custom("acme-start", only_the_first),)  # it runs before the others
    for site, closes in ((shop, True), (chain, True), (secure_page, False)):
        for start in ("/shop/", "/shop"):
            sends = paths({"/": to(f"https://{WWW}{start}")}, to(f"https://{WWW}$uri"))
            new = (await scan(Server({(80, ""): sends, (443, ""): site}), extra=extra))[1]
            changed = entry(old, new, 80, check)
            assert (changed.change is Change.CLOSED) is closes
            if not closes:
                what = f"sent to https://{WWW}:443{start}, not asked there"
                assert (changed.reason, changed.detail) == ("name_not_checked", what)


@pytest.mark.parametrize("where", ["/app$uri", "/$uri", "$uri"])
async def test_a_silent_default_server_is_no_gap_wherever_the_redirect_leads(where: str) -> None:
    """The site was asked: that the redirect names other pages of it is for ``diff``."""
    sends = to(f"https://{WWW}{where}")
    sites = {(80, ""): sends, (443, ""): silent, (443, WWW): fixed_site}
    new = (await scan(Server(sites)))[1]
    assert {r.status for r in new.check_runs if (r.port, r.site) == (443, "")} == {"no_result"}
    assert gaps_of(new.check_runs) == []


@pytest.mark.parametrize("status", [401, 403])
async def test_a_port_that_refuses_everything_speaks_for_no_site(status: int) -> None:
    old = (await scan(BY_ADDRESS))[1]
    sites: dict[tuple[int, str], Site] = {
        (80, ""): to(f"https://{UNASKED}$uri"),
        (443, ""): lambda request: httpx.Response(status),
    }
    new = (await scan(Server(sites)))[1]
    assert entry(old, new, 443).reason == "name_not_checked"
    # With one answer of its own it speaks for itself: a refusal is the usual fix.
    sites[443, ""] = paths({"/": open_site}, sites[443, ""])
    new = (await scan(Server(sites)))[1]
    assert entry(old, new, 443).change is Change.CLOSED
    assert {port for _, port, _ in sites_not_asked(new.check_runs)} == {80}


@pytest.mark.parametrize("has_pages", [True, False])
@pytest.mark.parametrize("refusal", [forbidden, silent])
async def test_a_site_speaks_for_itself_where_redirects_to_it_lead_elsewhere(
    refusal: Site, has_pages: bool
) -> None:
    """The address sends one path to a clean site, and the rest to one that refuses."""
    sends = paths({"/.env": to(f"http://{APEX}$uri")}, to(f"http://{WWW}$uri"))
    sites: dict[tuple[int, str], Site] = {(80, ""): sends, (80, APEX): fixed_site}
    checks = (*CHECKS, "http-exposed-env")
    old = (await scan(Server({**sites, (80, WWW): open_site}), services=(HTTP,), checks=checks))[1]
    dotfiles = {"/.git/HEAD": refusal, "/.git/config": refusal}
    denies = paths(dotfiles, open_site if has_pages else forbidden)
    new = (await scan(Server({**sites, (80, WWW): denies}), services=(HTTP,), checks=checks))[1]
    changed = entry(old, new, 80)
    if refusal is forbidden:
        assert changed.change is Change.CLOSED
    else:
        assert (changed.reason, changed.detail) == ("check_not_run", "no_result: ConnectionError")
        assert [(r.plugin_id, r.site) for r in gaps_of(new.check_runs)] == [(CHECKS[0], WWW)]
    assert sites_not_asked(new.check_runs) == []


async def test_a_site_that_refuses_a_path_before_it_sends_visitors_to_https() -> None:
    """Only port 80 is scanned: what it refuses under its own name was not sent on."""
    sends = to(f"http://{WWW}$uri")
    old = (await scan(Server({(80, ""): sends, (80, WWW): open_site}), services=(HTTP,)))[1]
    dotfiles = {"/.git/HEAD": forbidden, "/.git/config": forbidden}
    denies = paths(dotfiles, to(f"https://{WWW}$uri"))
    new = (await scan(Server({(80, ""): sends, (80, WWW): denies}), services=(HTTP,)))[1]
    assert entry(old, new, 80).change is Change.CLOSED


async def test_a_site_renamed_to_a_name_nobody_asked_is_not_gone() -> None:
    sends = to(f"https://{WWW}$uri")
    old = (await scan(Server({(80, ""): sends, (443, ""): sends, (443, WWW): open_site})))[1]
    renamed = Server({(80, ""): to(f"https://{UNASKED}$uri"), (443, ""): forbidden})
    new = (await scan(renamed, known=((443, WWW),)))[1]
    assert entry(old, new, 443).reason == "name_not_checked"


@pytest.mark.parametrize(
    "site",
    [
        to(f"http://{UNASKED}$uri", 404),
        to(f"http://{UNASKED}$uri", 200),
        to("http://10.20.0.9$uri"),
        to("http://[2001:db8::1]$uri"),
        to(f"ftp://{UNASKED}$uri"),
    ],
)
async def test_what_is_no_redirect_to_a_name_is_an_answer(site: Site) -> None:
    old = (await scan(BY_ADDRESS, services=(HTTP,)))[1]
    result, new = await scan(Server({(80, ""): site}), services=(HTTP,))
    assert entry(old, new, 80).change is Change.CLOSED
    assert sites_not_asked(result.checks) == []


# --- some paths only --------------------------------------------------------


@pytest.mark.parametrize("elsewhere", [f"https://{UNASKED}$uri", f"http://{WWW}$uri"])
@pytest.mark.parametrize("status", [404, 503])
async def test_one_path_that_leads_elsewhere_says_nothing_of_the_others(
    elsewhere: str, status: int
) -> None:
    async def seen(uploads: Site) -> ScanSnapshot:
        site = paths({"/uploads/": uploads, "/static/": to(elsewhere)}, fixed_site)
        server = Server({(80, ""): site, (80, WWW): fixed_site})
        return (await scan(server, services=(HTTP,), checks=(LISTING,)))[1]

    old, new = await seen(listing), await seen(lambda request: httpx.Response(status))
    changed = entry(old, new, 80, LISTING)
    if status == 404:
        assert changed.change is Change.CLOSED
    else:
        assert changed.detail == "no_result: HTTP 503 to 1 of 6 requests"
        assert [r.plugin_id for r in gaps_of(new.check_runs)] == [LISTING]


async def test_each_path_is_followed_to_its_own_site() -> None:
    old = (await scan(Server({(80, ""): listing}), services=(HTTP,), checks=(LISTING,)))[1]
    sends = paths({"/uploads/": to(f"https://{UNASKED}$uri")}, to(f"http://{WWW}$uri"))
    server = Server({(80, ""): sends, (80, WWW): fixed_site})
    new = (await scan(server, services=(HTTP,), checks=(LISTING,)))[1]
    by_request = {
        e.finding.evidence.request: (e.change, e.reason) for e in diff_scans(old, new).entries
    }
    assert by_request["GET /uploads/"] == (Change.NOT_RETESTED, "name_not_checked")
    assert by_request["GET /files/"] == (Change.CLOSED, "check_ran")


@pytest.mark.parametrize("had_login", [True, False])
async def test_a_page_whose_login_moved_to_another_name_is_not_fixed(had_login: bool) -> None:
    def seen(login: Site) -> Server:
        return Server({(80, ""): paths({"/": to("/login", 302), "/login": login}, gone)})

    check = "http-security-headers"
    before = seen(open_page) if had_login else Server({(80, ""): open_page})
    old = (await scan(before, services=(HTTP,)))[1]
    new = (await scan(seen(to(f"https://{UNASKED}/")), services=(HTTP,)))[1]
    changed = entry(old, new, 80, check)
    assert (changed.reason, changed.detail) == (
        "name_not_checked",
        f"sent to https://{UNASKED}:443, not asked there",
    )


async def test_folders_that_lead_to_a_start_page_elsewhere_are_not_gone() -> None:
    """/uploads/ -> / -> another name: as if it had been sent there at once."""
    folders = paths({"/uploads/": listing, "/static/": listing}, gone)
    old = (await scan(Server({(80, ""): folders}), services=(HTTP,), checks=(LISTING,)))[1]
    start = {"/": to(f"https://{UNASKED}/"), "/static/": to("/%73tart"), "/start": to("/")}
    server = Server({(80, ""): paths(start, to(f"http://{A}/"))})
    new = (await scan(server, services=(HTTP,), checks=(LISTING,)))[1]
    changes = {e.finding.evidence.request: e.reason for e in diff_scans(old, new).entries}
    # Nobody asked for /start.
    assert changes == {"GET /uploads/": "name_not_checked", "GET /static/": "check_ran"}

    async def asks_first(ctx: ProbeContext) -> list[Observation]:
        for path in ("/uploads/", "/static/", "/start", "/"):
            await ctx.http("GET", path)
        return []

    checks = (custom("acme-folders", asks_first),)
    result, _ = await scan(server, services=(HTTP,), checks=(), extra=checks)
    assert [r.moved_to for r in result.checks] == [{REST: f"https://{UNASKED}:443"}]


async def test_a_loop_on_the_server_itself_leads_nowhere() -> None:
    server = Server({(80, ""): paths({"/": to("/uploads/")}, to("/"))})
    result, _ = await scan(server, services=(HTTP,), checks=(LISTING,))
    assert [(r.status, r.moved_to) for r in result.checks] == [("ran", {})]


async def test_a_redirect_is_told_by_the_path_without_its_query() -> None:
    async def run(ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("GET", "/x?wt=json")
        await ctx.http("GET", "/y")
        found = Observation(summary="open", request="GET /x?wt=json")
        return [found] if response.status == 200 else []

    extra = (custom("acme-query", run),)

    async def seen(x: Site) -> ScanSnapshot:
        server = Server({(80, ""): paths({"/x": x}, fixed_site)})
        return (await scan(server, services=(HTTP,), checks=(), extra=extra))[1]

    old, new = await seen(open_page), await seen(to(f"https://{UNASKED}$uri"))
    assert entry(old, new, 80, "acme-query").reason == "name_not_checked"


# --- a host that stops answering --------------------------------------------


@pytest.mark.parametrize("dies_as", ["", WWW])
async def test_a_host_that_stops_keeps_where_it_was_sent(dies_as: str) -> None:
    async def run(ctx: ProbeContext) -> list[Observation]:
        await ctx.http("GET", "/")
        if ctx.site == dies_as:
            raise HostDegradedError("gone")
        return []

    last = f"http://{WWW if dies_as else UNASKED}:80"
    server = Server({(80, ""): to(f"{last}$uri"), (80, WWW): to(f"http://{UNASKED}:80$uri")})
    old = (await scan(BY_ADDRESS, services=(HTTP,)))[1]
    result, new = await scan(server, services=(HTTP,), extra=(custom("zz-dies", run),))
    assert result.degraded
    by_address = [r for r in result.checks if not r.site and r.plugin_id in CHECKS]
    assert {r.moved_to[REST] for r in by_address} == {last}
    changed = entry(old, new, 80)
    assert (changed.reason, changed.detail) == (
        "name_not_checked",
        f"sent to http://{UNASKED}:80, not asked there",
    )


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
    read = ComponentSeen(
        host=A,
        port=80,
        product="wordpress",
        version="6.8",
        plugin_id="http-exposed-git",
        sites=seen_by,
    )
    new = snapshot([], [*result.checks, matched], snap.hosts[0], [read])
    changed = entry(old, new, 80, MATCH_PLUGIN_ID)
    assert (changed.change is Change.CLOSED) is closes, changed


async def test_a_version_is_read_again_where_the_site_moved() -> None:
    def shows(version: str) -> Site:
        page = f'<html><meta name="generator" content="WordPress {version}">'
        return lambda request: httpx.Response(200 if request.url.path == "/" else 404, text=page)

    check = "web-app-versions"
    sends = to(f"http://{WWW}$uri")
    server = Server({(80, ""): sends, (80, WWW): shows("6.3.1")})
    result, snap = await scan(server, services=(HTTP,), checks=(check,))
    (seen,) = result.findings
    match = seen.model_copy(update={"id": "m", "plugin_id": MATCH_PLUGIN_ID, "via": check})
    matched = CheckRun(host=A, port=80, plugin_id=MATCH_PLUGIN_ID, status="ran")
    old = snapshot([seen, match], [*result.checks, matched], snap.hosts[0])
    moved = Server({(80, ""): sends, (80, WWW): to(f"http://{APEX}$uri"), (80, APEX): shows("6.8")})
    now, snap = await scan(moved, services=(HTTP,), checks=(check,))
    new = snapshot(now.findings, [*now.checks, matched], snap.hosts[0], now.components)
    assert entry(old, new, 80, MATCH_PLUGIN_ID).change is Change.CLOSED


async def test_a_version_on_the_redirect_is_read_again_there() -> None:
    def sends(version: str) -> Server:
        headers = {"Location": f"http://{WWW}/", "X-Powered-By": f"PHP/{version}"}
        redirect = httpx.Response(301, headers=headers)
        return Server({(80, ""): lambda request: redirect, (80, WWW): fixed_site})

    check = "web-app-versions"
    matched = CheckRun(host=A, port=80, plugin_id=MATCH_PLUGIN_ID, status="ran")
    before, snap = await scan(sends("7.0.1"), services=(HTTP,), checks=(check,))
    (seen,) = before.findings
    match = seen.model_copy(update={"id": "m", "plugin_id": MATCH_PLUGIN_ID, "via": check})
    old = snapshot([seen, match], [*before.checks, matched], snap.hosts[0])
    now, snap = await scan(sends("8.3.1"), services=(HTTP,), checks=(check,))
    new = snapshot(now.findings, [*now.checks, matched], snap.hosts[0], now.components)
    assert entry(old, new, 80, MATCH_PLUGIN_ID).change is Change.CLOSED


async def test_a_weakness_that_moved_with_the_site_is_not_fixed() -> None:
    old = (await scan(BY_ADDRESS, services=(HTTP,)))[1]
    sites = {(80, ""): to(f"https://{WWW}$uri"), (443, ""): gone, (443, WWW): open_site}
    new = (await scan(Server(sites)))[1]
    changed = entry(old, new, 80)
    assert (changed.change, changed.detail) == (
        Change.NOT_RETESTED,
        f"still reported at {WWW}:443",
    )


async def test_a_page_that_moved_and_leads_to_its_login_is_the_same_page() -> None:
    old = (await scan(Server({(80, ""): open_page}), services=(HTTP,)))[1]
    login = paths({"/": to("/login", 302)}, open_page)
    sites = {(80, ""): to(f"https://{WWW}$uri"), (443, ""): gone, (443, WWW): login}
    new = (await scan(Server(sites)))[1]
    changed = entry(old, new, 80, "http-security-headers")
    assert changed.detail == f"still reported at {WWW}:443"


async def test_a_script_that_moved_is_not_a_library_that_was_updated() -> None:
    """The page names no version: the check read it in /js/app.js."""
    page = script_page("/js/app.js;jsessionid=0A1B2C3D?v=2")
    check = "web-js-libraries"
    server = Server({(80, ""): paths({"/": page, "/js/app.js;jsessionid=0A1B2C3D": jquery}, gone)})
    old = (await scan(server, services=(HTTP,), checks=(check,)))[1]
    assert old.findings[0].evidence.request == "GET / ; GET /js/app.js"
    assert "0A1B2C3D" not in old.findings[0].model_dump_json()
    moved = to(f"https://{UNASKED}$uri")
    server = Server({(80, ""): paths({"/": page}, moved)})
    new = (await scan(server, services=(HTTP,), checks=(check,)))[1]
    assert entry(old, new, 80, check).reason == "name_not_checked"
    # Updated in place.
    server = Server({(80, ""): paths({"/": page}, open_page)})
    new = (await scan(server, services=(HTTP,), checks=(check,)))[1]
    assert entry(old, new, 80, check).change is Change.CLOSED


@pytest.mark.parametrize("path", ["/..;/manager/html", "/%7Ebackup/", "/a;b=1/c", "/x?y=1"])
async def test_a_path_is_compared_as_it_was_asked(path: str) -> None:
    async def run(ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("GET", path)
        seen = Observation(summary="An open page.", request=f"GET {path}")
        return [seen] if response.status == 200 else []

    extra = (custom("acme-page", run),)
    old = (await scan(Server({(80, ""): open_page}), services=(HTTP,), extra=extra))[1]
    asked = path.partition("?")[0]
    # Only this path leads elsewhere: the run names it, and the finding has to match.
    away = to(f"https://{UNASKED}/")
    server = Server(
        {(80, ""): lambda r: (away if r.url.raw_path.decode() != "/" else open_page)(r)}
    )

    async def both(ctx: ProbeContext) -> list[Observation]:
        await ctx.http("GET", "/")
        return await run(ctx)

    new = (await scan(server, services=(HTTP,), extra=(custom("acme-page", both),)))[1]
    (moved,) = [r.moved_to for r in new.check_runs if r.plugin_id == "acme-page"]
    assert len(moved) == 1 and REST not in moved, asked
    assert entry(old, new, 80, "acme-page").reason == "name_not_checked"


async def test_a_check_left_out_by_the_profile_is_not_a_name_left_out() -> None:
    sends = {(443, ""): to(f"https://{WWW}$uri")}
    old = (await scan(Server({**sends, (443, WWW): open_site}), services=(HTTPS,)))[1]
    new = (
        await scan(Server({**sends, (443, WWW): fixed_site}), services=(HTTPS,), checks=CHECKS[1:])
    )[1]
    changed = entry(old, new, 443)
    assert (changed.reason, changed.detail) == ("check_not_run", f"no run recorded as {WWW}")


async def test_the_port_that_sent_it_on_has_to_answer_too() -> None:
    old = (await scan(BY_ADDRESS))[1]
    sends = to(f"https://{WWW}$uri")
    sites = {(80, ""): sends, (443, ""): sends, (443, WWW): fixed_site}
    new = (await scan(Server({**sites, (80, WWW): silent})))[1]
    assert entry(old, new, 80).change is Change.NOT_RETESTED
    # Over the limit, the sending port was never asked by the name.
    runs = [r for r in new.check_runs if (r.port, r.site) != (80, WWW)]
    changed = entry(old, snapshot(new.findings, runs, new.hosts[0]), 80)
    assert (changed.reason, changed.detail) == (
        "name_not_checked",
        f"sent to {WWW}:80, not asked there",
    )


async def test_a_site_that_sends_everyone_to_its_login_has_answered() -> None:
    login = paths({"/login": open_page}, to(f"https://{WWW}/login", 302))
    sends = {(443, ""): to(f"https://{WWW}$uri")}
    old = (await scan(Server({**sends, (443, WWW): open_site}), services=(HTTPS,)))[1]
    new = (await scan(Server({**sends, (443, WWW): login}), services=(HTTPS,)))[1]
    assert entry(old, new, 443).change is Change.CLOSED
    assert sites_not_asked(new.check_runs) == []


async def test_a_site_that_a_check_does_not_apply_to_was_asked_all_the_same() -> None:
    """https-hsts-missing has no run on a port without TLS, and other checks have."""
    server = Server({(443, ""): to(f"http://{WWW}$uri"), (80, WWW): fixed_site})
    result, _ = await scan(server)
    assert sites_not_asked(result.checks) == []


async def test_the_text_of_a_new_finding_names_the_site() -> None:
    clean = (await scan(Server({(80, ""): gone}), services=(HTTP,)))[1]
    server = Server({(80, ""): to(f"http://{WWW}$uri"), (80, WWW): open_site})
    seen = (await scan(server, services=(HTTP,)))[1]
    assert f"{A}:80/tcp ({WWW})" in render_diff_text(diff_scans(clean, seen))


# --- together with web-product, which asks by every name itself ---------------


def gitea(version: str = "") -> Site:
    """Gitea's start page, and ``/explore`` for a check of its own."""
    page = "<html><title>Gitea</title>Powered by Gitea"
    page += f"<footer>Version: {version}</footer>" if version else ""
    return paths(
        {path: lambda _: httpx.Response(200, html=page) for path in ("/", "/explore")}, gone
    )


GITEA_OPEN = program_check(
    program="Gitea",
    ask=["/explore"],
    weak=["at", "/explore", ["status", 200]],
    safe=["at", "/explore", ["status", 403]],
)


async def test_web_product_and_the_checks_of_a_program_run_once() -> None:
    sends = to(f"http://{WWW}$uri")
    server = Server({(80, ""): sends, (80, WWW): gitea("1.22.0"), (80, APEX): gone})
    result, snap = await scan(
        server, services=(HTTP,), checks=(PRODUCT_CHECK, CHECKS[1]), extra=(GITEA_OPEN,)
    )
    assert [(r.plugin_id, r.site) for r in result.checks] == [
        (PRODUCT_CHECK, ""),
        ("example-no-login", ""),
        ("http-security-headers", ""),
        ("http-security-headers", WWW),
    ]
    assert server.asked.count((80, WWW, "/explore")) == 1
    (weak,) = [f for f in result.findings if f.plugin_id == "example-no-login"]
    assert weak.sites == (WWW,)
    assert {(c.product, c.version, c.sites) for c in result.components} == {
        ("gitea:gitea", "1.22.0", ())
    }
    assert gaps_of(result.checks) == [] and sites_not_asked(result.checks) == []
    assert entry(snap, snap, 80, "example-no-login").change is Change.UNCHANGED


async def test_a_program_is_judged_by_the_names_web_product_asked() -> None:
    """Its one run was sent to www, and there is no run of web-product under that name."""
    one: dict[str, Any] = {
        "services": (HTTP,), "checks": (PRODUCT_CHECK,), "extra": (GITEA_OPEN,),
    }  # fmt: skip
    sends = to(f"http://{WWW}$uri")
    server = Server({(80, ""): sends, (80, WWW): gitea("1.22.0"), (80, APEX): gone})
    result, snap = await scan(server, **one)
    (seen,) = [f for f in result.findings if f.plugin_id == PRODUCT_CHECK]
    about = {"via": PRODUCT_CHECK, "component": "gitea:gitea"}
    match = seen.model_copy(update={"id": "m", "plugin_id": MATCH_PLUGIN_ID, **about})
    matched = CheckRun(host=A, port=80, plugin_id=MATCH_PLUGIN_ID, status="ran")
    old = replace(snap, findings=[*result.findings, match], check_runs=[*result.checks, matched])

    async def then(site: Site, names: tuple[str, ...] = (WWW, APEX)) -> ScanSnapshot:
        now = Server({(80, ""): sends, (80, WWW): site, (80, APEX): gone})
        again, new = await scan(now, names=names, **one)
        return replace(new, check_runs=[*again.checks, matched])

    updated = await then(gitea("1.24.0"))
    assert entry(old, updated, 80, MATCH_PLUGIN_ID).change is Change.CLOSED
    assert entry(old, updated, 80, "example-no-login").change is Change.UNCHANGED
    for site, reason in ((gitea(), "check_not_run"), (silent, "check_not_run")):
        assert entry(old, await then(site), 80, MATCH_PLUGIN_ID).reason == reason
    # The address leads to a name that does not answer; www still told a version again.
    away = Server(
        {(80, ""): to(f"http://{APEX}$uri"), (80, WWW): gitea("1.24.0"), (80, APEX): silent}
    )
    again, new = await scan(away, **one)
    assert [r.plugin_id for r in gaps_of(again.checks)] == [PRODUCT_CHECK]
    new = replace(new, check_runs=[*again.checks, matched])
    assert entry(old, new, 80, MATCH_PLUGIN_ID).change is Change.CLOSED
    closed = await then(paths({"/explore": lambda _: httpx.Response(403)}, gitea("1.22.0")))
    assert entry(old, closed, 80, "example-no-login").change is Change.CLOSED
    removed = await then(gone)
    assert entry(old, removed, 80, "example-no-login").reason == "program_not_seen"
    # www is no name of the host any more: nobody asked there.
    moved = await then(gone, names=(APEX,))
    for check in (MATCH_PLUGIN_ID, "example-no-login"):
        assert entry(old, moved, 80, check).change is Change.NOT_RETESTED, check


async def test_an_address_that_went_silent_says_nothing_about_its_programs() -> None:
    """The site that answers by its name is another one."""
    one: dict[str, Any] = {
        "services": (HTTP,), "names": (WWW,),
        "checks": (PRODUCT_CHECK,), "extra": (GITEA_OPEN,),
    }  # fmt: skip
    old = (await scan(Server({(80, ""): gitea("1.22.0"), (80, WWW): gone}), **one))[1]
    result, new = await scan(Server({(80, ""): silent, (80, WWW): gone}), **one)
    assert [r.plugin_id for r in gaps_of(result.checks)] == [PRODUCT_CHECK]
    for check in (PRODUCT_CHECK, "example-no-login"):
        assert entry(old, new, 80, check).change is Change.NOT_RETESTED, check


@pytest.mark.parametrize("url", [f"http://{WWW}/", f"https://{WWW}:8443/"])
async def test_a_program_check_does_not_ask_for_an_excluded_path_by_name(url: str) -> None:
    exclude = {"url": url, "environment": "test", "exclude": ["/explore"]}
    server = Server({(80, ""): gone, (80, WWW): gitea("1.22.0")})
    result, _ = await scan(
        server,
        names=(WWW,),
        services=(HTTP,),
        checks=(PRODUCT_CHECK,),
        extra=(GITEA_OPEN,),
        web={"targets": [exclude]},
    )
    assert {path for _, name, path in server.asked if name == WWW} <= {"/", "/favicon.ico"}
    assert [(p.site, p.version, p.checks) for p in result.programs if p.program] == [
        (WWW, "1.22.0", {"example-no-login": "cannot_tell"})
    ]
    (run,) = [r for r in result.checks if r.plugin_id == "example-no-login"]
    assert "not asked: /explore is excluded by the engagement" in run.detail
    assert not [f for f in result.findings if f.plugin_id == "example-no-login"]
    # The start page itself is excluded: nothing says what is there.
    server.asked.clear()
    exclude["exclude"] = ["/"]
    result, _ = await scan(
        server, names=(WWW,), services=(HTTP,), checks=(PRODUCT_CHECK,), web={"targets": [exclude]}
    )
    assert {name for _, name, _ in server.asked} == {A}
    (run,) = result.checks
    assert (run.status, run.detail) == ("no_result", "/ is excluded by the engagement")


async def test_an_ordinary_finding_is_new_at_a_name_only_if_it_was_clean_there() -> None:
    sends = to(f"http://{WWW}$uri")

    async def one(address: Site, www: Site) -> ScanSnapshot:
        return (await scan(Server({(80, ""): address, (80, WWW): www}), services=(HTTP,)))[1]

    before = await one(open_site, open_site)  # nothing led to www, so nobody asked there
    both = paths({"/": sends}, open_site)
    after = await one(both, open_site)
    (seen,) = [f for f in after.findings if f.plugin_id == CHECKS[0]]
    assert seen.sites == ("", WWW)
    assert entry(before, after, 80).change is Change.UNCHANGED
    before = await one(both, fixed_site)
    changed = entry(before, after, 80)
    assert (changed.change, changed.reason, changed.detail) == (
        Change.NEW,
        "weak_at_new_name",
        WWW,
    )
    assert entry(await one(both, silent), after, 80).change is Change.UNCHANGED


async def with_match(
    server: Server, services: tuple[Service, ...] = (HTTP,), **more: Any
) -> ScanSnapshot:
    """What web-product saw, and on each port a CVE match on a version of Gitea it read."""
    result, snap = await scan(server, services=services, checks=(PRODUCT_CHECK,), **more)
    matches = {
        part.port: finding(
            f"cve-{part.port}",
            port=part.port,
            plugin_id=MATCH_PLUGIN_ID,
            via=PRODUCT_CHECK,
            component=part.product,
        )
        for part in result.components
        if "" < part.version < "1.23"
    }
    matched = [
        CheckRun(host=A, port=service.port, plugin_id=MATCH_PLUGIN_ID, status="ran")
        for service in services
    ]
    return replace(
        snap,
        findings=[*result.findings, *matches.values()],
        check_runs=[*result.checks, *matched],
    )


async def test_an_icon_does_not_say_where_the_site_is() -> None:
    """Its answer is the web server's, or a CDN's, and no other check asks for it."""
    checks = (PRODUCT_CHECK, CHECKS[0])
    # nginx knows no icon, and Django behind it refuses everyone who does not ask by its name.
    refuses = paths({"/favicon.ico": gone}, lambda _: httpx.Response(400))
    sends = to(f"https://{UNASKED}$uri")
    old = (await scan(BY_ADDRESS, checks=checks))[1]
    new = (await scan(Server({(80, ""): sends, (443, ""): refuses}), checks=checks))[1]
    assert entry(old, new, 443).reason == "name_not_checked"
    # The CDN is no site of the host that nobody asked, and keeps nothing open.
    for rest in (fixed_site, forbidden):
        site = paths({"/favicon.ico": to("https://cdn.test/favicon.ico")}, rest)
        result, new = await scan(Server({(80, ""): site, (443, ""): site}), checks=checks)
        assert sites_not_asked(result.checks, result.programs) == []
        assert entry(old, new, 80).change is Change.CLOSED
    # Nor does an icon under a name of the host make every check ask there.
    server = Server(
        {(80, ""): paths({"/favicon.ico": to(f"http://{WWW}/i.png")}, open_page), (80, WWW): gone}
    )
    result, _ = await scan(server, services=(HTTP,), checks=checks)
    assert {r.site for r in result.checks} == {""}


async def test_only_a_site_that_is_asked_again_takes_a_seat() -> None:
    """web-product alone looks at these ports, and it has asked by the name already."""
    ports = (5050, 7878, 8096, 8989, 9696, 8384)
    assert len(ports) == MAX_SITES
    last = Service(port=9443, name="http", tls=True)
    sites: dict[tuple[int, str], Site] = {
        (port, ""): to(f"http://{WWW}:{port}$uri") for port in ports
    }
    sites |= {(9443, ""): to(f"https://{WWW}:9443$uri"), (9443, WWW): open_site}
    services = (*(Service(port=port) for port in ports), last)
    result, _ = await scan(
        Server(sites), services=services, checks=(PRODUCT_CHECK, CHECKS[0]), names=(WWW,)
    )
    assert git(result) == {9443: (WWW,)}
    assert sites_not_asked(result.checks, result.programs) == []


async def test_a_site_that_web_product_alone_asked_is_not_named(tmp_path: Path) -> None:
    server = Server({(3001, ""): to(f"http://{WWW}:3001$uri"), (3001, WWW): gitea("1.22.0")})
    result, snap = await scan(server, services=(Service(port=3001),), checks=(PRODUCT_CHECK,))
    with closing(EngagementStore(tmp_path / "e.sqlite")) as store:
        scan_id = store.create_scan(
            engagement_id="LAB", engagement_sha256="sha", operator="t", engine="nmap"
        )
        store.save_host(scan_id, snap.hosts[0])
        store.save_check_runs(scan_id, result.checks)
        store.save_programs(scan_id, result.programs)
        report = build_report(store, scan_id, lang="en", plugins={}, now=NOW)
    assert report.sites_not_asked == []
    assert [p.site for p in result.programs if p.program] == [WWW]
    assert sites_not_asked(result.checks)
    assert sites_not_asked(result.checks, result.programs) == []
    # Another check was sent there too, and did not ask.
    sent = {"plugin_id": CHECKS[0], "moved_to": {REST: f"http://{WWW}:3001"}}
    other = result.checks[0].model_copy(update=sent)
    assert sites_not_asked([*result.checks, other], result.programs) == [
        (A, 3001, f"http://{WWW}:3001")
    ]


@pytest.mark.parametrize("leads", [f"http://{WWW}$uri", f"https://{UNASKED}$uri"])
async def test_a_program_at_a_name_is_not_judged_by_where_the_address_leads(leads: str) -> None:
    async def one(site: Site) -> ScanSnapshot:
        server = Server({(80, ""): to(leads), (80, WWW): site})
        return await with_match(server, names=(WWW,))

    old = await one(gitea("1.22.0"))
    updated, removed = await one(gitea("1.24.0")), await one(gone)
    assert entry(old, updated, 80, MATCH_PLUGIN_ID).change is Change.CLOSED
    assert entry(old, removed, 80, PRODUCT_CHECK).change is Change.CLOSED
    # The version was not read again: the match may still hold.
    assert entry(old, removed, 80, MATCH_PLUGIN_ID).change is Change.NOT_RETESTED
    for unclear in (silent, lambda _: httpx.Response(503)):
        new = await one(unclear)
        assert entry(old, new, 80, PRODUCT_CHECK).change is Change.NOT_RETESTED
        assert entry(old, new, 80, MATCH_PLUGIN_ID).change is Change.NOT_RETESTED


async def test_a_name_that_is_never_asked_keeps_no_program_of_the_address_open() -> None:
    web = {"targets": [{"url": f"http://{WWW}/", "environment": "test", "exclude": ["/"]}]}

    async def one(address: Site, **more: Any) -> ScanSnapshot:
        return await with_match(
            Server({(80, ""): address, (80, WWW): gitea("1.20.0")}), names=(WWW,), **more
        )

    old = await one(gitea("1.22.0"), web=web)
    (run,) = [r for r in old.check_runs if r.plugin_id == PRODUCT_CHECK]
    assert (run.status, run.detail) == ("no_result", "/ is excluded by the engagement")
    updated, removed = await one(gitea("1.24.0"), web=web), await one(gone, web=web)
    assert entry(old, updated, 80, MATCH_PLUGIN_ID).change is Change.CLOSED
    assert entry(old, removed, 80, PRODUCT_CHECK).change is Change.CLOSED
    for unclear in (silent, lambda _: httpx.Response(503), lambda _: httpx.Response(500)):
        new = await one(unclear, web=web)
        assert entry(old, new, 80, PRODUCT_CHECK).change is Change.NOT_RETESTED
    # Seen at the name before the exclusion was written: nobody asked there again.
    seen = await one(gone)
    assert entry(seen, removed, 80, PRODUCT_CHECK).reason == "site_not_asked"


SHOP = '<link rel="icon" href="/static/i.png">a shop'


def grafana(request: httpx.Request) -> httpx.Response:
    page = "<title>Grafana</title><script>window.grafanaBootData = {}</script>"
    return httpx.Response(200, html=page) if request.url.path == "/" else gone(request)


def shop(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, html=SHOP) if request.url.path == "/" else gone(request)


@pytest.mark.parametrize("path", ["/", "/static"])
@pytest.mark.parametrize("name", [WWW, ""])
async def test_an_exclusion_does_not_hide_that_another_name_failed(path: str, name: str) -> None:
    """The run said only what is excluded, and Gitea, which nobody saw again, was closed."""
    if (path, name) == ("/", ""):
        return  # an exclusion for the address leaves its start page alone
    url = f"https://{WWW}:8443/" if name else f"http://{A}/"
    web = {"targets": [{"url": url, "environment": "test", "exclude": [path]}]}

    async def one(apex: Site) -> ScanSnapshot:
        others = {(80, ""): gone, (80, WWW): gone} | {(80, name): shop}
        return await with_match(Server(others | {(80, APEX): apex}), web=web)

    old = await one(gitea("1.22.0"))
    for unclear in (silent, to("/install"), *map(answers, (500, 503, 520))):
        new = await one(unclear)
        assert entry(old, new, 80, PRODUCT_CHECK).change is Change.NOT_RETESTED
    (run,) = [r for r in new.check_runs if r.plugin_id == PRODUCT_CHECK]
    assert run.detail == "the start page answered 520"
    assert entry(old, await one(gone), 80, PRODUCT_CHECK).change is Change.CLOSED


@pytest.mark.parametrize("paths_left_out", [["/static"], ["/"], ["/", "/static"]])
async def test_what_a_name_excludes_keeps_no_program_of_another_name_open(
    paths_left_out: list[str],
) -> None:
    """Another program is still on the port, so the run names each gap."""
    web = {
        "targets": [
            {"url": f"https://{name}:8443/", "environment": "test", "exclude": [path]}
            for name, path in zip((WWW, OTHER), paths_left_out, strict=False)
        ]
    }

    async def one(address: Site) -> ScanSnapshot:
        sites = {(80, ""): address, (80, WWW): shop, (80, OTHER): shop}
        names = (WWW, OTHER, APEX)
        return await with_match(Server(sites | {(80, APEX): grafana}), names=names, web=web)

    old = await one(gitea("1.22.0"))
    (run,) = [r for r in old.check_runs if r.plugin_id == PRODUCT_CHECK]
    left_out = {"/static": "/static/i.png"}
    said = " ; ".join(left_out.get(path, path) for path in paths_left_out)
    assert (run.status, run.detail) == ("no_result", f"{said} is excluded by the engagement")
    new = await one(gone)
    changes = {e.finding.title: e.change for e in diff_scans(old, new).entries}
    assert changes["Gitea 1.22.0 recognised"] is Change.CLOSED
    assert changes["Grafana recognised"] is Change.UNCHANGED
    updated = await one(gitea("1.24.0"))
    assert entry(old, updated, 80, MATCH_PLUGIN_ID).change is Change.CLOSED


def prometheus_icon() -> bytes:
    recording = json.loads((RECORDINGS / "web-product" / "alertmanager.json").read_text("utf-8"))
    (icon,) = [
        base64.b64decode(e["response"]["body"])
        for e in recording["events"]
        if e["path"] == "/favicon.ico" and e["response"]["status"] == 200
    ]
    return icon


@pytest.mark.parametrize("others", [{}, {(80, APEX): grafana}])
async def test_an_icon_that_named_a_program_at_one_name_only_is_remembered(
    others: dict[tuple[int, str], Site],
) -> None:
    """The address shows the program by another icon, so both are what its finding rests on."""

    def shows(path: str) -> Site:
        page = httpx.Response(200, html=f'<link rel="icon" href="{path}">Welcome')
        return paths(
            {"/": lambda _: page, path: lambda _: httpx.Response(200, content=prometheus_icon())},
            gone,
        )

    async def one(address: Site, web: dict[str, Any] | None = None) -> ScanSnapshot:
        server = Server({(80, ""): address, (80, WWW): shows("/static/i.png")} | others)
        names = (WWW, APEX) if others else (WWW,)
        checks = (PRODUCT_CHECK,)
        return (await scan(server, services=(HTTP,), names=names, checks=checks, web=web))[1]

    old = await one(shows("/favicon.ico"))
    where = {f.title: f.evidence.request for f in old.findings}
    assert where["Prometheus recognised"] == "GET /, GET /favicon.ico, GET /static/i.png"
    target = {"url": f"https://{WWW}:8443/", "environment": "test", "exclude": ["/static"]}
    new = await one(gone, {"targets": [target]})
    changes = {e.finding.title: e.change for e in diff_scans(old, new).entries}
    assert changes["Prometheus recognised"] is Change.NOT_RETESTED


@pytest.mark.parametrize("port", [80, 443])
@pytest.mark.parametrize(
    ("now", "change"),
    [("1.24.0", Change.CLOSED), ("", Change.NOT_RETESTED), ("1.22.0", Change.UNCHANGED)],
)
async def test_a_program_updated_where_its_address_now_leads_is_updated(
    port: int, now: str, change: Change
) -> None:
    url = f"http{'s' if port == 443 else ''}://{WWW}$uri"

    async def one(address: Site, www: Site) -> ScanSnapshot:
        sites = {(80, ""): address, (port, WWW): www}
        return await with_match(
            Server({(80, WWW): to(url)} | sites), names=(WWW,), services=(HTTP, HTTPS)
        )

    old = await one(gitea("1.22.0"), gone)
    new = await one(to(url), gitea(now))
    if port == 443 and change is Change.UNCHANGED:
        change = Change.NOT_RETESTED  # the same weakness on the other port is a finding there
    assert entry(old, new, 80, MATCH_PLUGIN_ID).change is change


@pytest.mark.parametrize("sent_on", [False, True])
async def test_another_check_does_not_tell_the_version_a_site_hides(sent_on: bool) -> None:
    """``web-app-versions`` read one of the two sites, and does not ask about the other."""
    www = to(f"http://{WWW}$uri") if sent_on else gitea()
    old = await with_match(Server({(80, ""): gitea("1.22.0"), (80, WWW): gone}), names=(WWW,))
    new = await with_match(Server({(80, ""): www, (80, WWW): gitea()}), names=(WWW,))
    (part,) = new.components
    read = part.model_copy(update={"plugin_id": "web-app-versions", "version": "1.24.0"})
    seen = entry(old, replace(new, components=[part, read]), 80, MATCH_PLUGIN_ID)
    assert (seen.change, seen.detail) == (
        Change.NOT_RETESTED,
        "web-product: no version of gitea:gitea read (by address)",
    )


async def test_an_exclusion_is_for_the_name_it_was_written_for() -> None:
    """``/login`` of the application at www, and the Gitea at the address leads there."""
    page = gitea("1.22.0")
    start = httpx.Request("GET", "http://a.test/")
    login = paths({"/": to("/login"), "/login": lambda _: page(start)}, gone)
    web = {
        "targets": [{"url": f"https://{WWW}:8443/", "environment": "test", "exclude": ["/login"]}]
    }
    server = Server({(80, ""): login, (80, WWW): login, (80, APEX): login})
    result, _ = await scan(server, services=(HTTP,), checks=(PRODUCT_CHECK,), web=web)
    assert [(p.site, p.program) for p in result.programs] == [
        ("", "Gitea"),
        (WWW, ""),
        (APEX, "Gitea"),
    ]
    assert (80, WWW, "/login") not in server.asked
    assert {(80, A, "/login"), (80, APEX, "/login")} <= {*server.asked}


@pytest.mark.parametrize("path", ["/static/i.ico", "/favicon.ico"])
@pytest.mark.parametrize("name", [WWW, ""])
@pytest.mark.parametrize("sent_on", [False, True])
async def test_an_icon_that_the_engagement_excludes_is_a_gap(
    path: str, name: str, sent_on: bool
) -> None:
    start = f'<link rel="icon" href="{path}">Welcome'
    shown = {
        "/": lambda _: httpx.Response(200, html=start),
        path: lambda _: httpx.Response(200, content=prometheus_icon()),
    }
    asked = f"GET {path}"
    if sent_on:  # the icon itself is at the excluded path
        shown |= {path: to("/files/i.ico"), "/files/i.ico": shown[path]}
        path = "/files/i.ico"
        asked += f", GET {path}"
    site = paths(shown, gone)
    server = Server({(80, ""): gone, (80, name): site})
    url = f"http://{name or A}/"
    web = {"targets": [{"url": url, "environment": "test", "exclude": [path]}]}
    one: dict[str, Any] = {"services": (HTTP,), "names": (WWW,), "checks": (PRODUCT_CHECK,)}
    if not name:
        server.sites = {(80, ""): site, (80, WWW): gone}
    result, old = await scan(server, **one)
    (seen,) = result.findings
    host = f" (Host: {name})" if name else ""
    assert seen.evidence.request == f"GET /, {asked}{host}"
    result, new = await scan(server, **one, web=web)
    assert not result.findings
    (run,) = result.checks
    assert (run.status, run.detail) == ("no_result", f"{path} is excluded by the engagement")
    assert entry(old, new, 80, PRODUCT_CHECK).reason == "check_not_run"


async def test_a_program_that_moved_with_its_site_is_not_gone() -> None:
    old = (await scan(Server({(80, ""): gitea("1.22.0")}), checks=(PRODUCT_CHECK,)))[1]
    moved = Server(
        {(80, ""): to(f"https://{WWW}$uri"), (443, ""): gone, (443, WWW): gitea("1.22.0")}
    )
    new = (await scan(moved, checks=(PRODUCT_CHECK,)))[1]
    gone_entry = entry(old, new, 80, PRODUCT_CHECK)
    assert (gone_entry.change, gone_entry.detail) == (
        Change.NOT_RETESTED,
        f"still reported at {WWW}:443",
    )


@pytest.mark.parametrize(
    "request_", ["GET /, GET /health", "GET /, GET /health (Host: a.test)", "GET / ; GET /health"]
)
def test_the_paths_of_a_finding_are_read_from_its_request(request_: str) -> None:
    host = Host(address=A, hostnames=(WWW,), services=(HTTP,))
    old = snapshot([finding("f", evidence=Evidence(summary="s", request=request_))], [], host)
    for path, change in (
        ("/", Change.NOT_RETESTED),
        ("/health", Change.NOT_RETESTED),
        ("/x", Change.CLOSED),
    ):
        run = CheckRun(
            host=A, port=80, plugin_id="c1", status="ran", moved_to={path: f"http://{UNASKED}:80"}
        )
        assert entry(old, snapshot([], [run], host), 80, "c1").change is change, path


async def test_a_weakness_that_opens_at_the_address_is_new_and_no_older_decision_holds() -> None:
    """The same finding was open at www only, and somebody accepted it there."""
    sends = to(f"https://{WWW}$uri")

    async def one(address: Site, www: Site) -> ScanSnapshot:
        server = Server({(80, ""): sends, (443, ""): address, (443, WWW): www})
        return (await scan(server, names=(WWW,), checks=(CHECKS[0],)))[1]

    old, new = await one(fixed_site, open_site), await one(open_site, fixed_site)
    (before,), (after,) = old.findings, new.findings
    assert (before.id, before.sites, after.sites) == (after.id, (WWW,), ())
    told = entry(old, new, 443)
    assert (told.change, told.reason, told.detail) == (Change.NEW, "weak_at_new_name", "by address")
    decided = TriageRecord(before.id, "accepted_risk", "why", None, "o", NOW.isoformat(), (WWW,))
    assert decision_on(after, {before.id: decided}) is None
    assert decision_on(before, {before.id: decided}) is decided
    both, everywhere = decided.replace(sites=("", WWW)), decided.replace(sites=())
    for record in (both, everywhere):
        assert decision_on(after, {before.id: record}) is record


@pytest.mark.parametrize("exclude", [(), ("/backup/",)])
async def test_a_weakness_is_new_at_a_name_whatever_the_check_met_on_other_paths(
    exclude: tuple[str, ...],
) -> None:
    web = {"targets": [{"url": f"http://{WWW}/", "environment": "test", "exclude": [*exclude]}]}
    leads = {"/": to(f"http://{WWW}/"), "/uploads/": listing}
    www: dict[str, Site] = {"/static/": to(f"https://{UNASKED}$uri")}

    async def one(more: Mapping[str, Site]) -> ScanSnapshot:
        server = Server({(80, ""): paths(leads, gone), (80, WWW): paths(www | {**more}, gone)})
        return (await scan(server, names=(WWW,), services=(HTTP,), checks=(LISTING,), web=web))[1]

    old, new = await one({}), await one({"/uploads/": listing})
    told = entry(old, new, 80, LISTING)
    assert (told.change, told.detail) == (Change.NEW, WWW)
    # The older check was sent away from this very path: it could not see.
    away = await one({"/uploads/": to(f"https://{UNASKED}$uri")})
    assert entry(away, new, 80, LISTING).change is Change.UNCHANGED


async def test_the_version_of_a_site_is_stored_with_its_name(tmp_path: Path) -> None:
    page = '<html><meta name="generator" content="WordPress 6.3.1">'
    server = Server(
        {
            (80, ""): to(f"http://{WWW}$uri"),
            (80, WWW): lambda r: httpx.Response(200 if r.url.path == "/" else 404, text=page),
        }
    )
    result, _ = await scan(server, services=(HTTP,), checks=("web-app-versions",))
    (seen,) = result.components
    assert (seen.product, seen.version, seen.sites) == ("wordpress:wordpress", "6.3.1", (WWW,))
    path = tmp_path / "e.sqlite"
    with closing(EngagementStore(path)) as store:
        scan_id = store.create_scan(
            engagement_id="LAB", engagement_sha256="sha", operator="t", engine="nmap"
        )
        store.save_host(scan_id, Host(address=A, services=(HTTP,)))
        store.save_components(scan_id, [seen])
        store.save_check_runs(scan_id, result.checks)
        assert store.components(scan_id) == [seen]
        assert [r.site for r in store.check_runs(scan_id)] == ["", WWW]
    # As schema 9 left it.
    with closing(sqlite3.connect(path)) as raw:
        raw.execute("DROP TABLE site_runs")
        raw.execute("ALTER TABLE components DROP COLUMN sites")
        raw.execute("UPDATE meta SET value = '9' WHERE key = 'schema_version'")
        raw.commit()
    bare = seen.model_copy(update={"sites": ()})
    for opened in (EngagementStore.read_only, EngagementStore):
        with closing(opened(path)) as store:
            assert store.components(scan_id) == [bare]
            assert [r.site for r in store.check_runs(scan_id)] == [""]
    with closing(EngagementStore(path)) as store:
        store.save_components(scan_id, [seen])
        assert store.components(scan_id) == [seen]


def test_a_gap_that_the_site_answered_is_none(tmp_path: Path) -> None:
    runs = [
        CheckRun(
            host=A,
            port=443,
            plugin_id="c0",
            status="no_result",
            moved_to={REST: f"https://{WWW}:443"},
        ),
        CheckRun(host=A, port=443, plugin_id="c0", status="ran", site=WWW),
    ]
    with closing(EngagementStore(tmp_path / "e.sqlite")) as store:
        scan_id = store.create_scan(
            engagement_id="LAB", engagement_sha256="sha", operator="t", engine="nmap"
        )
        store.save_host(scan_id, Host(address=A, services=(HTTPS,)))
        store.save_check_runs(scan_id, runs)
        report = build_report(store, scan_id, lang="en", plugins={}, now=NOW)
    assert t("en", "gaps_none") in unescape(render_html(report))
    assert report.verdicts[0].suggested.level == "likely_not_vulnerable"


def test_runs_by_name_are_stored_apart_from_those_by_address(tmp_path: Path) -> None:
    def run(
        site: str, status: Any = "ran", moved_to: Mapping[str, str] = {}, check: str = "c"
    ) -> CheckRun:
        return CheckRun(
            host=A, port=80, plugin_id=check, status=status, site=site, moved_to=dict(moved_to)
        )

    url = f"http://{WWW}:80"
    some = {"/": f"http://{APEX}:80", "/x": f"https://{APEX}:443"}
    runs = [run("", moved_to={REST: url}), run("", check="plain"), run(WWW, "no_result", some)]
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
        assert run(WWW, "no_result", some) in store.check_runs(scan_id)
        store.save_check_runs(scan_id, [run("")])
        assert store.check_runs(scan_id) == [
            run(""),
            run("", check="later"),
            run("", check="plain"),
        ]


@pytest.mark.parametrize("lang", ["nb", "en"])
def test_the_report_names_the_sites(lang: Lang, tmp_path: Path) -> None:
    sent = [
        CheckRun(
            host=A, port=80, plugin_id=f"c{n}", status="ran", moved_to={REST: f"http://{name}:80"}
        )
        for n, name in enumerate(("a.test", "b.test", "c.test", "d.test", "e.test"))
    ]
    refused = CheckRun(
        host=A, port=443, plugin_id="c0", status="no_result", moved_to={REST: f"https://{WWW}:443"}
    )
    named = CheckRun(host=A, port=443, plugin_id="c0", status="no_result", detail="x", site=WWW)
    found = finding("f", hostname=WWW, port=443, sites=("", WWW))
    with closing(EngagementStore(tmp_path / "e.sqlite")) as store:
        scan_id = store.create_scan(
            engagement_id="LAB", engagement_sha256="sha", operator="t", engine="nmap"
        )
        store.save_host(scan_id, Host(address=A, services=(HTTP, HTTPS)))
        store.save_check_runs(scan_id, [*sent, refused, named])
        store.save_findings(scan_id, [found])
        report = build_report(store, scan_id, lang=lang, plugins={}, now=NOW)
        # In scope all of them, and over the limit of sites: no advice to list them.
        store.update_scan_info(
            scan_id, resolved_names={f"{letter}.test": [A] for letter in "abcde"}
        )
        listed = unescape(render_html(build_report(store, scan_id, lang=lang, plugins={}, now=NOW)))
    page = unescape(render_html(report))
    urls = "http://a.test:80, http://b.test:80, http://c.test:80"
    shown = t(lang, "gaps_site_more", urls=urls, n=2)
    assert t(lang, "gaps_site", target=f"{A}:80/tcp", urls=shown) in page
    assert shown in listed
    assert t(lang, "gaps_site_scope") in page and t(lang, "gaps_site_scope") not in listed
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
    return LiveProbeContext(net, http, A, service, "c", hostnames=(WWW,), site=site)


async def test_tls_keeps_the_hosts_own_name() -> None:
    asked: list[object] = []

    class Net:
        async def tls_handshake(
            self, address: str, port: int, *, hostname: str, check: str
        ) -> None:
            asked.append(hostname)

    ctx = LiveProbeContext(
        cast(GuardedNet, Net()),
        cast(GuardedHttpClient, None),
        A,
        HTTPS,
        "c",
        hostnames=(APEX, WWW),
        site=WWW,
    )
    await ctx.tls()
    assert asked == [APEX]


async def test_prometheus_follows_its_prefix_on_the_site() -> None:
    site = paths({"/": to(f"http://{WWW}:9090/prom/", 302)}, gone)
    server = Server({(9090, WWW): site})
    (check,) = [p for p in PLUGINS if p.meta.id == "prometheus-no-auth"]
    await check.run(context(server, WWW, Service(port=9090, name="http")))
    assert any(path.startswith("/prom/") for _, _, path in server.asked)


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
    data = transcript("c", A, live.hostnames, HTTP, live.events, site=live.site)
    replayed = ReplayContext(data)
    assert replayed.site == WWW
    await landing(replayed)
    replayed.finish()


async def test_a_recording_holds_what_each_name_excludes() -> None:
    page = '<link rel="icon" href="/static/i.png"><title>Uptime Kuma</title>'
    site = paths({"/": lambda _: httpx.Response(200, html=page)}, gone)
    server = Server({(80, ""): site, (80, WWW): site})
    net = make_net(make_guard([A, WWW]), FakeBackend(handler=server))
    ctx = RecordingContext(
        LiveProbeContext(
            net,
            GuardedHttpClient(net, UA),
            A,
            HTTP,
            PRODUCT_CHECK,
            hostnames=(WWW,),
            exclude_by_name={WWW: ("/static",)},
        )
    )
    (check,) = [p for p in PLUGINS if p.meta.id == PRODUCT_CHECK]
    live = await check.run(ctx)
    assert (80, A, "/static/i.png") in server.asked
    assert (80, WWW, "/static/i.png") not in server.asked
    data = transcript(
        *(PRODUCT_CHECK, A, (WWW,), HTTP, ctx.events, ctx.web_exclude, ctx.site),
        ctx.exclude_by_name,
    )
    assert data["exclude_by_name"] == {WWW: ["/static"]}
    again = ReplayContext(json.loads(json.dumps(data)))
    assert await check.run(again) == live
    again.finish()
