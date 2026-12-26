"""The runner's SSH stage: tasks, one login per host, stop and resume."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import asyncssh
import yaml

from sussus.audit.log import AuditLog
from sussus.engagement.models import parse_engagement
from sussus.net.guarded import GuardedNet
from sussus.net.ssh import Command, CommandOutput, GuardedSsh, SshAuth, SshFailure
from sussus.scan.plan import build_plan, parse_ports
from sussus.scan.runner import STAGE_SSH, ScanRunner, ScanSummary
from sussus.scope.guard import ScopeGuard
from sussus.ssh.stage import SshStage
from sussus.store.db import EngagementStore
from tests.helpers import NOW, FakeBackend, FakeSshConnection, engagement_dict, fast_limiter
from tests.unit.test_runner import FakeScanner
from tests.unit.test_ssh_windows import recorded

FIXTURES = Path(__file__).parents[1] / "fixtures" / "ssh"
HOST_KEY = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
AUTH = SshAuth("ops", "key", "ssh-ed25519 SHA256:test")
DEBIAN = {
    "os-release": (FIXTURES / "debian12" / "os-release").read_bytes(),
    "uname": b"Linux 6.1.0-18-amd64 x86_64\n",
    "dpkg": (FIXTURES / "debian12" / "packages").read_bytes(),
}


class Harness:
    def __init__(self, tmp_path: Path, up: Sequence[str], level: str = "inventory") -> None:
        data = engagement_dict(["10.20.0.0/29"], ())
        data["ssh"] = {
            "level": level,
            "targets": [
                {"hosts": ["10.20.0.0/29"], "user": "scan", "credential": "ops",
                 "host_keys": [HOST_KEY]}
            ],
        }  # fmt: skip
        self.loaded = parse_engagement(yaml.safe_dump(data).encode(), Path("e.yaml"))
        self.backend = FakeBackend()
        self.scanner = FakeScanner(up)
        self.store = EngagementStore(tmp_path / "engagement.sqlite")
        self.audit_path = tmp_path / "audit.jsonl"
        self.stop = asyncio.Event()
        self.ports = parse_ports("22")
        self.scan_id = self.store.create_scan(
            engagement_id="LAB-2026-001",
            engagement_sha256=self.loaded.sha256,
            operator="test",
            engine="fake",
        )
        self.connect: Callable[[str], Any] = lambda ip: FakeSshConnection(DEBIAN)
        self.backend.ssh_handler = lambda permit, *_: self.connect(str(permit.ip))

    async def run(self, *, resume: bool = False) -> ScanSummary:
        # Each run is a new process in real life: a new guard, so a new login budget.
        eng = self.loaded.engagement
        guard = ScopeGuard(eng, self.loaded.sha256, clock=lambda: NOW)
        plan = build_plan(guard, self.loaded.sha256, self.ports, now_state="open")
        with AuditLog(self.audit_path) as audit:
            net = GuardedNet(guard, fast_limiter(), self.backend, audit)
            ssh = GuardedSsh(net, eng.ssh.plan(), {"ops": AUTH})
            return await ScanRunner(
                scan_id=self.scan_id,
                guard=guard,
                net=net,
                scanner=self.scanner,
                store=self.store,
                audit=audit,
                plan=plan,
                ports=self.ports,
                stop=self.stop,
                clock=lambda: NOW,
                ssh=SshStage(ssh, eng.scope.include_hostnames),
            ).run(resume=resume)

    def records(self, event: str) -> list[dict[str, Any]]:
        lines = self.audit_path.read_text(encoding="utf-8").splitlines()
        return [r["data"] for r in map(json.loads, lines) if r["event"] == event]

    def ssh_tasks(self) -> dict[str, str]:
        return {t.target: t.status for t in self.store.tasks(self.scan_id) if t.stage == STAGE_SSH}


async def test_inventory_and_failed_login_are_stored(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=["10.20.0.2", "10.20.0.3", "10.20.0.4"])

    def connect(ip: str) -> FakeSshConnection:
        if ip == "10.20.0.3":
            raise SshFailure("auth_failed")
        if ip == "10.20.0.4":
            raise SshFailure("timeout", "login")
        return FakeSshConnection(DEBIAN)

    h.connect = connect
    summary = await h.run()
    assert summary.status == "completed"
    # Auth failure is a result (done); a transport failure is a failed task.
    assert h.ssh_tasks() == {"10.20.0.2": "done", "10.20.0.3": "done", "10.20.0.4": "failed"}
    hosts = {r["host"]: r for r in h.store.ssh_hosts(h.scan_id)}
    assert hosts["10.20.0.2"]["status"] == "ok" and len(hosts["10.20.0.2"]["packages"]) == 88
    assert hosts["10.20.0.2"]["os"]["id"] == "debian"
    assert hosts["10.20.0.3"]["status"] == "auth_failed"
    assert hosts["10.20.0.4"]["status"] == "timeout"
    # One login attempt per host, and the audit says what happened to each.
    assert sorted(ip for ip, *_ in h.backend.ssh_logins) == ["10.20.0.2", "10.20.0.3", "10.20.0.4"]
    results = {r["ip"]: r["result"] for r in h.records("ssh_login")}
    assert results == {"10.20.0.2": "ok", "10.20.0.3": "auth_failed", "10.20.0.4": "timeout"}
    assert {r["ip"] for r in h.records("ssh_host_done")} == set(results)
    assert any("10.20.0.3: ssh login not done (auth_failed)" in n for n in summary.notes)


async def test_windows_hosts_are_results(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=["10.20.0.2", "10.20.0.3"], level="config")
    windows = recorded("server2025")

    def connect(ip: str) -> FakeSshConnection:
        if ip == "10.20.0.3":
            raise SshFailure("account_refused", "Connection lost")
        return FakeSshConnection(windows, platform="windows")

    h.connect = connect
    summary = await h.run()
    # A refused account is a result, not a failure: the login is not tried again.
    assert summary.status == "completed"
    assert h.ssh_tasks() == {"10.20.0.2": "done", "10.20.0.3": "done"}
    stored = {r["host"]: r for r in h.store.ssh_hosts(h.scan_id)}
    assert stored["10.20.0.2"]["windows"]["build"] == 26100
    assert stored["10.20.0.2"]["platform"] == "windows"
    assert stored["10.20.0.3"]["status"] == "account_refused"
    # Level config judged nothing: no sshd_config finding, and none to close.
    assert h.store.findings(h.scan_id) == []
    assert len(h.backend.ssh_logins) == 2


async def test_level_config_findings_are_stored_during_the_scan(tmp_path: Path) -> None:
    from tests.unit.test_ssh_stage import recorded_config

    h = Harness(tmp_path, up=["10.20.0.2"], level="config")
    h.connect = lambda ip: FakeSshConnection(DEBIAN | recorded_config("lab180"))
    summary = await h.run()
    assert summary.status == "completed"
    # No vulnerability database is involved: the runner stores them itself.
    found = {f.plugin_id for f in h.store.findings(h.scan_id)}
    assert found == {
        "sshd-permit-root-login", "sshd-password-auth", "sshd-empty-passwords",
        "world-writable-system-path",
    }  # fmt: skip
    (record,) = h.store.ssh_hosts(h.scan_id)
    assert record["config"]["sshd"]["checked"] and record["config"]["world_writable"]["checked"]
    commands = [r["command"] for r in h.records("ssh_command")]
    assert commands[-3:] == ["sshd-config", "sshd-config-d", "world-writable"]


class Blocking(FakeSshConnection):
    def __init__(self) -> None:
        super().__init__(DEBIAN)
        self.started = asyncio.Event()
        self.release = asyncio.Event()

    async def run(self, command: Command, seconds: float, max_output: int) -> CommandOutput:
        if command.id == "dpkg":
            self.started.set()
            await self.release.wait()
        return await super().run(command, seconds, max_output)


async def test_stop_during_the_ssh_stage_and_resume(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=["10.20.0.2"])
    blocking = Blocking()
    h.connect = lambda ip: blocking
    run = asyncio.create_task(h.run())
    await blocking.started.wait()
    h.stop.set()
    summary = await run
    assert summary.status == "interrupted" and summary.pending == 1
    assert blocking.closed  # the connection is closed when the host is cancelled
    assert h.store.ssh_hosts(h.scan_id) == []

    # A resume redoes the host as a whole: a new run, so one new login.
    h.stop = asyncio.Event()
    h.connect = lambda ip: FakeSshConnection(DEBIAN)
    resumed = await h.run(resume=True)
    assert resumed.status == "completed"
    assert h.ssh_tasks() == {"10.20.0.2": "done"}
    assert len(h.backend.ssh_logins) == 2
    assert h.store.ssh_hosts(h.scan_id)[0]["status"] == "ok"


async def test_finished_hosts_are_not_logged_in_again_on_resume(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=["10.20.0.2"])
    h.connect = lambda ip: (_ for _ in ()).throw(SshFailure("auth_failed"))
    assert (await h.run()).status == "completed"
    h.store.set_scan_status(h.scan_id, "interrupted")
    await h.run(resume=True)
    assert len(h.backend.ssh_logins) == 1
