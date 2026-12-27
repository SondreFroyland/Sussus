"""A host in scope only through a name is reached by every engine, check and crawl,
and the name that authorises its address authorises no other address."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from sussus.cli.main import app
from sussus.discovery.base import ScanTarget
from sussus.discovery.models import Host, Service
from sussus.discovery.nmap_scanner import NmapScanner
from sussus.engagement.web import WebLimits, WebPlan
from sussus.net.backend import NmapCommand, ProcessResult
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.net.nmap import NmapInfo
from sussus.plugins.context import LiveProbeContext, port_answers
from sussus.scan.plan import parse_ports
from sussus.scope.addresses import normalize_ip
from sussus.scope.guard import OutOfScopeError, Reason
from sussus.web.stage import WebStage
from tests.helpers import FakeBackend, engagement_dict, fast_limiter, make_guard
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
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: FakeBackend
) -> list[dict[str, Any]]:
    """``sussus scan`` of the name alone, through the composition root: Nmap, checks over
    HTTP and over NSE, and the web stage. Returns the audit records."""

    def nmap(command: NmapCommand, run_targets: tuple[str, ...]) -> ProcessResult:
        if "-sn" in command.options:
            return everything_is_up(command, run_targets)
        ports = open_port(80) + open_port(3389, name="ms-wbt-server")
        body = f"<ports>{ports}</ports>"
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
    data = engagement_dict([NAME], [EXCLUDED], web={"level": "passive"})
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
