"""Scan runner: stages, clean stop, time window and resume."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

import pytest

from sussus.audit.log import AuditLog, verify_audit_log
from sussus.discovery.base import PortProgress, ScanTarget
from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun, ComponentSeen, Confidence, Evidence, Finding, Severity
from sussus.plugins.engine import HostResult
from sussus.scan.plan import PortSpec, build_plan, parse_ports
from sussus.scan.runner import ScanRunner, ScanSummary
from sussus.scope.guard import ScopeGuard
from sussus.store.db import EngagementStore
from tests.helpers import NOW, WINDOW_END, FakeBackend, load, make_net


class FakeScanner:
    tcp_ports = ""
    engine: Literal["nmap", "connect"] = "connect"

    def __init__(self, up: Sequence[str], guard: ScopeGuard | None = None) -> None:
        self.up = set(up)
        self.guard = guard
        self.discover_calls: list[list[str]] = []
        self.scanned: list[tuple[str, str | None]] = []
        self.block: dict[str, asyncio.Event] = {}
        self.started: dict[str, asyncio.Event] = {}
        self.finished: dict[str, asyncio.Event] = {}
        self.fail: set[str] = set()
        self.cancelled: list[str] = []
        self.budget_shared_over: list[int] = []

    def share_port_budget(self, hosts: int) -> float:
        self.budget_shared_over.append(hosts)
        return 300 / hosts

    def describe(self) -> str:
        return "fake scanner"

    async def discover(self, targets: Sequence[ScanTarget]) -> dict[str, str]:
        self.discover_calls.append([str(t.address) for t in targets])
        return {str(t.address): "syn-ack" for t in targets if str(t.address) in self.up}

    async def scan_host(
        self, target: ScanTarget, ports: PortSpec, progress: PortProgress | None = None
    ) -> Host:
        address = str(target.address)
        if self.guard is not None:
            self.guard.authorize(target.address, None)  # a real engine checks scope here
        self.started.setdefault(address, asyncio.Event()).set()
        try:
            if address in self.block:
                await self.block[address].wait()
        except asyncio.CancelledError:
            self.cancelled.append(address)
            raise
        if address in self.fail:
            raise RuntimeError("engine crashed")
        self.scanned.append((address, target.hostname))
        self.finished.setdefault(address, asyncio.Event()).set()
        return Host(
            address=address,
            hostnames=(target.hostname,) if target.hostname else (),
            services=(Service(port=22, name="ssh", product="OpenSSH", version="9.2p1"),),
            engine="connect",
            up_reason="syn-ack",
        )


class Harness:
    def __init__(
        self,
        tmp_path: Path,
        include: Sequence[str],
        exclude: Sequence[str] = (),
        *,
        up: Sequence[str] = (),
        now: datetime = NOW,
        dns: dict[str, list[str]] | None = None,
    ) -> None:
        self.loaded = load(include, exclude)
        self.now = now
        self.guard = ScopeGuard(self.loaded.engagement, self.loaded.sha256, clock=lambda: self.now)
        self.backend = FakeBackend(dns=dns)
        self.net = make_net(self.guard, self.backend)
        self.scanner = FakeScanner(up)
        self.store = EngagementStore(tmp_path / "engagement.sqlite")
        self.audit_path = tmp_path / "audit.jsonl"
        self.stop = asyncio.Event()
        self.ports = parse_ports("22,80")
        self.scan_id = self.store.create_scan(
            engagement_id="LAB-2026-001",
            engagement_sha256=self.loaded.sha256,
            operator="test",
            engine="fake",
        )

    async def run(
        self,
        *,
        resume: bool = False,
        skip_discovery: bool = False,
        checks: Callable[[Host], Awaitable[HostResult]] | None = None,
    ) -> ScanSummary:
        plan = build_plan(self.guard, self.loaded.sha256, self.ports, now_state="open")
        with AuditLog(self.audit_path) as audit:
            runner = ScanRunner(
                scan_id=self.scan_id,
                guard=self.guard,
                net=self.net,
                scanner=self.scanner,
                store=self.store,
                audit=audit,
                plan=plan,
                ports=self.ports,
                stop=self.stop,
                skip_discovery=skip_discovery,
                clock=lambda: self.now,
                checks=checks,
            )
            return await runner.run(resume=resume)

    def events(self) -> list[str]:
        lines = self.audit_path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line)["event"] for line in lines]


async def test_full_scan(tmp_path: Path) -> None:
    h = Harness(tmp_path, ["10.20.0.0/29"], ["10.20.0.1"], up=["10.20.0.2", "10.20.0.3"])
    h.scanner.tcp_ports = "1,3-4"
    summary = await h.run()
    assert summary.status == "completed"
    assert h.store.scan_info(h.scan_id)["port_numbers"] == {"connect": "1,3-4"}
    assert summary.targets == 7  # /29 minus the excluded address
    assert summary.hosts_up == 2
    assert [host.address for host in summary.hosts] == ["10.20.0.2", "10.20.0.3"]
    assert "10.20.0.1" not in h.scanner.discover_calls[0]
    assert sorted(a for a, _ in h.scanner.scanned) == ["10.20.0.2", "10.20.0.3"]
    assert h.events() == [
        "scan_start",
        "discovery_done",
        "port_budget",
        "host_scanned",
        "host_scanned",
        "scan_end",
    ]
    assert h.scanner.budget_shared_over == [2]  # the hosts up, not the 7 addresses
    assert verify_audit_log(h.audit_path).ok
    scan = h.store.get_scan(h.scan_id)
    assert scan is not None
    assert scan.status == "completed"
    assert scan.finished_at is not None


async def test_stop_cancels_work_in_flight_and_resume_finishes_it(tmp_path: Path) -> None:
    h = Harness(tmp_path, ["10.20.0.2", "10.20.0.3"], up=["10.20.0.2", "10.20.0.3"])
    h.scanner.block["10.20.0.3"] = asyncio.Event()  # this host never finishes on its own
    h.scanner.started["10.20.0.3"] = asyncio.Event()
    h.scanner.finished["10.20.0.2"] = asyncio.Event()

    run = asyncio.create_task(h.run())
    await h.scanner.started["10.20.0.3"].wait()
    await h.scanner.finished["10.20.0.2"].wait()
    h.stop.set()  # what the first Ctrl+C does
    summary = await run

    assert summary.status == "interrupted"
    assert summary.pending == 1
    assert h.scanner.cancelled == ["10.20.0.3"]  # the engine was cancelled, not abandoned
    assert [host.address for host in summary.hosts] == ["10.20.0.2"]

    h.stop = asyncio.Event()
    del h.scanner.block["10.20.0.3"]
    resumed = await h.run(resume=True)
    assert resumed.status == "completed"
    assert len(h.scanner.discover_calls) == 1  # discovery is not repeated
    assert [a for a, _ in h.scanner.scanned] == ["10.20.0.2", "10.20.0.3"]  # .2 not rescanned
    assert [host.address for host in resumed.hosts] == ["10.20.0.2", "10.20.0.3"]
    assert "scan_resume" in h.events()
    assert h.scanner.budget_shared_over == [2, 1]  # the resume has one host left


async def test_window_closing_mid_scan_pauses_and_cancels(tmp_path: Path) -> None:
    h = Harness(
        tmp_path,
        ["10.20.0.2"],
        up=["10.20.0.2"],
        now=WINDOW_END - timedelta(milliseconds=150),
    )
    h.scanner.block["10.20.0.2"] = asyncio.Event()
    summary = await asyncio.wait_for(h.run(), timeout=5)
    assert summary.status == "paused"
    assert summary.pending == 1
    assert h.scanner.cancelled == ["10.20.0.2"]
    assert h.scanner.scanned == []


@pytest.mark.parametrize("offset", [timedelta(hours=-3), timedelta(hours=11)])
async def test_outside_window_nothing_is_started(tmp_path: Path, offset: timedelta) -> None:
    h = Harness(tmp_path, ["10.20.0.2"], up=["10.20.0.2"], now=NOW + offset)
    summary = await h.run()
    assert summary.status == "paused"
    assert h.scanner.discover_calls == []
    assert h.scanner.scanned == []
    assert h.backend.contacted_hosts == set()


async def test_hostname_targets_are_resolved_and_authorised(tmp_path: Path) -> None:
    h = Harness(
        tmp_path,
        ["10.20.0.2", "www.lab.test", "ext.lab.test", "gone.lab.test"],
        up=["10.20.0.2", "10.30.0.9"],
        dns={"www.lab.test": ["10.30.0.9", "203.0.113.7"], "ext.lab.test": ["198.51.100.4"]},
    )
    summary = await h.run()
    assert summary.status == "completed"
    probed = h.scanner.discover_calls[0]
    assert sorted(probed) == ["10.20.0.2", "10.30.0.9"]
    assert ("10.30.0.9", "www.lab.test") in h.scanner.scanned
    assert any("ext.lab.test" in note and "outside scope" in note for note in summary.notes)
    assert any("gone.lab.test" in note for note in summary.notes)
    # The public and unresolved addresses never reached the engine.
    assert "203.0.113.7" not in probed
    assert "198.51.100.4" not in probed


async def test_names_that_share_an_address_all_reach_the_checks(tmp_path: Path) -> None:
    names = ["a.lab.test", "b.lab.test", "c.lab.test"]
    dns = {"a.lab.test": ["10.30.0.9"], "b.lab.test": ["10.30.0.9"], "c.lab.test": ["10.30.0.8"]}
    h = Harness(tmp_path, names, up=["10.30.0.9", "10.30.0.8"], dns=dns)
    checked: dict[str, tuple[str, ...]] = {}

    async def checks(host: Host) -> HostResult:
        checked[host.address] = host.hostnames
        seen = ComponentSeen(
            host=host.address, port=22, product="a:b", version="1.2", plugin_id="x"
        )
        return HostResult(components=[seen])

    h.scanner.block = {address: asyncio.Event() for address in ("10.30.0.9", "10.30.0.8")}
    first = asyncio.create_task(h.run(checks=checks))
    await h.scanner.started.setdefault("10.30.0.9", asyncio.Event()).wait()
    h.stop.set()
    assert (await first).pending == 2 and checked == {}
    h.scanner.block, h.stop = {}, asyncio.Event()
    h.backend.dns.clear()  # the resolver no longer answers: the names were kept
    assert (await h.run(resume=True, checks=checks)).status == "completed"
    assert {a: sorted(n) for a, n in checked.items()} == {
        "10.30.0.9": ["a.lab.test", "b.lab.test"],
        "10.30.0.8": ["c.lab.test"],
    }
    assert {c.host for c in h.store.components(h.scan_id)} == {"10.30.0.9", "10.30.0.8"}


async def test_skip_discovery_scans_every_target(tmp_path: Path) -> None:
    h = Harness(tmp_path, ["10.20.0.2", "10.20.0.3"])
    summary = await h.run(skip_discovery=True)
    assert h.scanner.discover_calls == []
    assert sorted(a for a, _ in h.scanner.scanned) == ["10.20.0.2", "10.20.0.3"]
    assert summary.hosts_up == 2


async def test_one_failing_host_does_not_stop_the_scan(tmp_path: Path) -> None:
    h = Harness(tmp_path, ["10.20.0.2", "10.20.0.3"], up=["10.20.0.2", "10.20.0.3"])
    h.scanner.fail.add("10.20.0.2")
    summary = await h.run()
    assert summary.status == "completed"
    assert [host.address for host in summary.hosts] == ["10.20.0.3"]
    assert any("10.20.0.2" in note and "failed" in note for note in summary.notes)
    failed = h.store.tasks(h.scan_id, "failed")
    assert [(t.target, t.stage) for t in failed] == [("10.20.0.2", "ports")]


async def test_engine_scope_denial_is_recorded_as_skipped(tmp_path: Path) -> None:
    h = Harness(tmp_path, ["10.20.0.2", "10.20.0.3"], up=["10.20.0.2", "10.20.0.3"])
    # The engine uses a stricter guard: it models a target that became
    # unscannable between planning and scanning (e.g. it is the scanner's own
    # address). The runner must skip it, not crash and not retry forever.
    stricter = load(["10.20.0.2", "10.20.0.3"], ["10.20.0.3"])
    h.scanner.guard = ScopeGuard(stricter.engagement, stricter.sha256, clock=lambda: NOW)
    summary = await h.run()
    assert summary.status == "completed"
    assert [host.address for host in summary.hosts] == ["10.20.0.2"]
    assert [t.target for t in h.store.tasks(h.scan_id, "skipped")] == ["10.20.0.3"]


async def test_stop_before_hostnames_are_resolved_is_not_completed(tmp_path: Path) -> None:
    # A Ctrl+C before any task was registered must not leave a "completed"
    # scan of nothing: the resume registers the scope and scans it.
    h = Harness(
        tmp_path,
        ["a.lab.test", "b.lab.test"],
        up=["10.30.0.1", "10.30.0.2"],
        dns={"a.lab.test": ["10.30.0.1"], "b.lab.test": ["10.30.0.2"]},
    )
    h.stop.set()
    summary = await h.run()
    assert summary.status == "interrupted"
    assert h.backend.contacted_hosts == set()

    h.stop = asyncio.Event()
    resumed = await h.run(resume=True)
    assert resumed.status == "completed"
    assert sorted(h.scanner.scanned) == [("10.30.0.1", "a.lab.test"), ("10.30.0.2", "b.lab.test")]


async def test_resume_under_a_narrowed_scope_skips_the_removed_host(tmp_path: Path) -> None:
    h = Harness(tmp_path, ["10.20.0.2", "10.20.0.3"], up=["10.20.0.2", "10.20.0.3"])
    h.stop.set()  # stopped before discovery: both discovery tasks pending
    assert (await h.run()).pending == 2

    # The engagement file now excludes .3; the operator resumed with
    # --accept-scope-change.
    h.loaded = load(["10.20.0.2", "10.20.0.3"], ["10.20.0.3"])
    h.guard = ScopeGuard(h.loaded.engagement, h.loaded.sha256, clock=lambda: h.now)
    h.net = make_net(h.guard, h.backend)
    h.stop = asyncio.Event()
    resumed = await h.run(resume=True)

    assert resumed.status == "completed"
    assert h.scanner.discover_calls == [["10.20.0.2"]]
    assert h.scanner.scanned == [("10.20.0.2", None)]
    assert [(t.target, t.stage) for t in h.store.tasks(h.scan_id, "skipped")] == [
        ("10.20.0.3", "discovery")
    ]
    assert "scope_denied" in h.events()
    assert any("10.20.0.3" in note for note in resumed.notes)


async def test_the_name_the_checks_asked_about_is_stored_per_address(tmp_path: Path) -> None:
    """The diff compares it: a resume can change a host's names after its checks ran."""
    dns = {"db.lab.test": ["10.30.0.5"], "web.lab.test": ["10.30.0.5"]}
    include = ["db.lab.test", "web.lab.test", "10.30.0.6"]
    h = Harness(tmp_path, include, up=["10.30.0.5", "10.30.0.6"], dns=dns)

    async def checks(host: Host) -> HostResult:
        return HostResult(findings=[], runs=0, checks=[], degraded=False)

    assert (await h.run(checks=checks)).status == "completed"
    # The last listed name is the one the checks use for SNI (names per address, 2026-12-26).
    asked = h.guard.listed_name(h.store.hosts(h.scan_id)[0].hostnames)
    assert asked is not None
    assert h.store.scan_info(h.scan_id)["checked_names"] == {
        "10.30.0.5": asked, "10.30.0.6": None,
    }  # fmt: skip


async def test_resume_scans_a_host_through_the_name_still_in_scope(tmp_path: Path) -> None:
    dns = {"db.lab.test": ["10.30.0.5"], "web.lab.test": ["10.30.0.5"]}
    h = Harness(tmp_path, ["db.lab.test", "web.lab.test"], up=["10.30.0.5"], dns=dns)
    h.scanner.block["10.30.0.5"] = asyncio.Event()
    started = h.scanner.started.setdefault("10.30.0.5", asyncio.Event())
    run = asyncio.create_task(h.run())
    await started.wait()
    h.stop.set()
    assert (await run).status == "interrupted"

    # web.lab.test left the scope (--accept-scope-change). It named the task, but the
    # address is still in scope through db.lab.test.
    h.loaded = load(["db.lab.test"])
    h.guard = ScopeGuard(h.loaded.engagement, h.loaded.sha256, clock=lambda: h.now)
    h.net = make_net(h.guard, h.backend)
    del h.scanner.block["10.30.0.5"]
    h.stop = asyncio.Event()
    resumed = await h.run(resume=True)

    assert resumed.status == "completed"
    assert h.scanner.scanned == [("10.30.0.5", "db.lab.test")]
    assert [host.hostnames for host in resumed.hosts] == [("db.lab.test",)]
    assert h.store.tasks(h.scan_id, "skipped") == []


async def test_a_host_skipped_out_of_scope_is_scanned_when_another_name_lists_it(
    tmp_path: Path,
) -> None:
    dns = {"db.lab.test": ["10.30.0.5"], "web.lab.test": ["10.30.0.5"]}
    h = Harness(tmp_path, ["web.lab.test"], up=["10.30.0.5"], dns=dns)
    h.store.add_tasks(h.scan_id, [("10.30.0.5", "discovery", "web.lab.test")])
    h.store.mark_task(h.scan_id, "10.30.0.5", "discovery", "web.lab.test", "skipped")
    h.loaded = load(["db.lab.test"])
    h.guard = ScopeGuard(h.loaded.engagement, h.loaded.sha256, clock=lambda: h.now)
    h.net = make_net(h.guard, h.backend)
    assert (await h.run(resume=True)).status == "completed"
    assert h.scanner.scanned == [("10.30.0.5", "db.lab.test")]


async def test_a_host_that_stops_answering_keeps_its_earlier_findings(tmp_path: Path) -> None:
    h = Harness(tmp_path, ["10.20.0.2"], up=["10.20.0.2"])
    finding = Finding(
        id="f1",
        host="10.20.0.2",
        port=22,
        plugin_id="early-check",
        title="found before the host stopped answering",
        severity=Severity.HIGH,
        severity_source="test",
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary="seen"),
        first_seen=NOW,
        last_seen=NOW,
    )

    async def checks(host: Host) -> HostResult:
        return HostResult(
            findings=[finding],
            runs=2,
            checks=[
                CheckRun(host=host.address, port=22, plugin_id="early-check", status="ran"),
                CheckRun(
                    host=host.address,
                    port=22,
                    plugin_id="late-check",
                    status="no_result",
                    detail="host stopped answering",
                ),
            ],
            degraded=True,
        )

    summary = await h.run(checks=checks)
    assert [f.id for f in h.store.findings(h.scan_id)] == ["f1"]
    assert [(r.plugin_id, r.status) for r in h.store.check_runs(h.scan_id)] == [
        ("early-check", "ran"),
        ("late-check", "no_result"),
    ]
    (task,) = [t for t in h.store.tasks(h.scan_id) if t.stage == "checks"]
    assert (task.status, task.detail) == (
        "skipped",
        "host stopped answering after 2 check(s), 1 finding(s)",
    )
    assert "10.20.0.2: stopped answering during checks; remaining skipped" in summary.notes
