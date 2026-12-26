"""The runner's SSH stage: tasks, one login per host, stop and resume."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import asyncssh
import pytest
import yaml

from sussus.audit.log import AuditError, AuditLog
from sussus.discovery.models import Host
from sussus.engagement.models import parse_engagement
from sussus.net.guarded import GuardedNet
from sussus.net.ssh import Command, CommandOutput, GuardedSsh, SshAuth, SshFailure
from sussus.plugins.engine import HostResult
from sussus.report.verdict import host_verdicts, scan_ssh_gaps
from sussus.scan.plan import build_plan, parse_ports
from sussus.scan.runner import STAGE_SSH, ScanRunner, ScanSummary
from sussus.scope.guard import ScopeGuard
from sussus.ssh.stage import SshStage
from sussus.store.db import EngagementStore
from tests.helpers import NOW, FakeBackend, FakeSshConnection, engagement_dict, fast_limiter
from tests.unit.test_runner import FakeScanner

FIXTURES = Path(__file__).parents[1] / "fixtures" / "ssh"
HOST_KEY = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
AUTH = SshAuth("ops", "key", "ssh-ed25519 SHA256:test")
DEBIAN = {
    "os-release": (FIXTURES / "debian12" / "os-release").read_bytes(),
    "uname": b"Linux 6.1.0-18-amd64 x86_64\n",
    "dpkg": (FIXTURES / "debian12" / "packages").read_bytes(),
}


class Harness:
    def __init__(
        self,
        tmp_path: Path,
        up: Sequence[str],
        level: str = "inventory",
        hosts: Sequence[str] = ("10.20.0.0/29",),
        names: Sequence[str] = (),
    ) -> None:
        data = engagement_dict(["10.20.0.0/29", *names], ())
        data["ssh"] = {
            "level": level,
            "targets": [
                {"hosts": list(hosts), "user": "scan", "credential": "ops",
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
        # As service.scan does before the scan starts.
        self.store.update_scan_info(
            self.scan_id, ssh={"plan": self.loaded.engagement.ssh.plan().record()}
        )
        self.checks: Callable[[Host], Any] | None = None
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
                checks=self.checks,
                ssh=SshStage(ssh, eng.scope.include_hostnames),
            ).run(resume=resume)

    def records(self, event: str) -> list[dict[str, Any]]:
        lines = self.audit_path.read_text(encoding="utf-8").splitlines()
        return [r["data"] for r in map(json.loads, lines) if r["event"] == event]

    def assessment(self) -> dict[str, tuple[str, list[tuple[str, tuple[str, ...]]]]]:
        return {
            v.host.address: (v.level, [(r.key, r.examples) for r in v.suggested.reasons])
            for v in host_verdicts(self.store, self.scan_id, NOW.date())
        }

    def gaps(self) -> list[tuple[str, str, str]]:
        store, scan = self.store, self.scan_id
        gaps = scan_ssh_gaps(
            store.ssh_hosts(scan), store.tasks(scan), store.hosts(scan), store.scan_info(scan)
        )
        return [(g.host, g.key, g.reason) for g in gaps]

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


async def test_a_scan_that_dies_before_the_ssh_stage_leaves_a_gap(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=["10.20.0.2"])

    async def checks(host: Host) -> HostResult:
        raise AuditError("disk full")

    h.checks = checks
    with pytest.raises(AuditError):
        await h.run()
    # No login was queued yet; the plan stored with the scan says there should be one.
    assert h.ssh_tasks() == {} and h.store.ssh_hosts(h.scan_id) == []
    # The checks it died in did not finish either.
    unfinished = [("checks_incomplete", ("pending",)), ("ssh_incomplete", ("no_result",))]
    assert h.assessment() == {"10.20.0.2": ("somewhat_vulnerable", unfinished)}


async def test_a_listed_host_that_is_down_is_a_gap(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=["10.20.0.2"], hosts=["10.20.0.2", "10.20.0.3"])
    assert (await h.run()).status == "completed"
    assert h.gaps() == [("10.20.0.3", "ssh_no_login", "not_in_scan")]
    assert h.assessment() == {"10.20.0.2": ("likely_not_vulnerable", [])}
    # In a network most addresses are unused: only the hosts that are up count.
    (tmp_path / "net").mkdir()
    h = Harness(tmp_path / "net", up=["10.20.0.2"])
    assert (await h.run()).status == "completed" and h.gaps() == []


@pytest.mark.parametrize(
    ("hosts", "logins", "gaps"),
    [
        # Both names are listed: the login is done under the name that was kept.
        (["db.lab.test", "www.lab.test"], 1, []),
        (["10.20.0.5", "db.lab.test"], 1, []),
        (["www.lab.test"], 1, []),
        # Only the dropped name is listed: no login, which the host's level must show.
        (["db.lab.test"], 0, [("10.20.0.5", "ssh_incomplete", "no_result")]),
        # A name that does not resolve, and one whose host is down.
        (
            ["www.lab.test", "gone.lab.test", "off.lab.test"],
            1,
            [
                ("gone.lab.test", "ssh_no_login", "not_in_scan"),
                ("off.lab.test", "ssh_no_login", "not_in_scan"),
            ],
        ),
    ],
)
async def test_two_names_of_one_address(
    tmp_path: Path, hosts: list[str], logins: int, gaps: list[tuple[str, str, str]]
) -> None:
    names = ["db.lab.test", "www.lab.test", "gone.lab.test", "off.lab.test"]
    h = Harness(tmp_path, up=["10.20.0.5"], hosts=hosts, names=names)
    h.backend.dns = {
        "db.lab.test": ["10.20.0.5"],
        "www.lab.test": ["10.20.0.5"],
        "off.lab.test": ["10.20.0.6"],
    }
    assert (await h.run()).status == "completed"
    assert len(h.store.ssh_hosts(h.scan_id)) == logins
    assert h.gaps() == gaps
    level = "likely_not_vulnerable" if logins else "somewhat_vulnerable"
    assert h.assessment()["10.20.0.5"][0] == level
    # A resume resolves the names again and forgets none of them.
    h.backend.dns = {}
    await h.run(resume=True)
    assert h.gaps() == gaps


async def test_every_machine_of_a_listed_name_counts(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=["10.20.0.5"], hosts=["db.lab.test"], names=["db.lab.test"])
    # Two machines, one of them down, and an IPv6 address the scan could not reach: that
    # is normally the machine at .5, which was read.
    h.backend.dns = {"db.lab.test": ["10.20.0.5", "10.20.0.6", "fd00:20::5"]}
    assert (await h.run()).status == "completed"
    assert h.gaps() == [("db.lab.test (10.20.0.6)", "ssh_no_login", "not_in_scan")]


async def test_a_live_host_in_a_listed_network_counts_without_a_port_scan(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=["10.20.0.2", "10.20.0.3"])
    h.scanner.fail = {"10.20.0.3"}
    assert (await h.run()).status == "completed"
    assert h.gaps() == [("10.20.0.3", "ssh_no_login", "not_in_scan")]
    # Without discovery every address counts as up, and most of them are unused.
    h.store.update_scan_info(h.scan_id, skip_discovery=True)
    assert h.gaps() == []


async def test_a_scan_that_dies_while_resolving_names_misses_them_all(tmp_path: Path) -> None:
    hosts = ["10.20.0.5", "db.lab.test"]
    h = Harness(tmp_path, up=["10.20.0.5"], hosts=hosts, names=["db.lab.test"])

    async def dies(hostname: str) -> list[Any]:
        raise AuditError("disk full")

    h.backend.resolve = dies  # type: ignore[method-assign]
    with pytest.raises(AuditError):
        await h.run()
    assert h.gaps() == [(host, "ssh_no_login", "not_in_scan") for host in hosts]


def test_an_older_scan_makes_no_claim_about_a_name_it_did_not_store(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=[], hosts=["db.lab.test", "off.lab.test"],
                names=["db.lab.test", "off.lab.test"])  # fmt: skip
    h.store.save_host(h.scan_id, Host(address="10.20.0.5", hostnames=("www.lab.test",)))
    h.store.add_tasks(h.scan_id, [("10.20.0.6", "discovery", "off.lab.test")])
    # db.lab.test may be another name of 10.20.0.5; off.lab.test was looked for at .6.
    assert h.gaps() == [("off.lab.test", "ssh_no_login", "not_in_scan")]


@pytest.mark.parametrize(
    ("answer", "gap"),
    [
        ((FIXTURES / "alma8-nodejs20" / "rpm-modules").read_bytes(), None),
        ((1, b""), "module_streams"),
        ((None, b""), "module_streams"),
        (b"cut at the limit " * 100_000, "module_streams"),
        (SshFailure("timeout", "rpm-modules"), "rpm-modules: timeout"),
    ],
)
async def test_module_streams_not_read_are_a_gap(
    tmp_path: Path, answer: Any, gap: str | None
) -> None:
    lab = FIXTURES / "alma8-nodejs20"
    h = Harness(tmp_path, up=["10.20.0.2"])
    h.connect = lambda ip: FakeSshConnection(
        {
            "os-release": (lab / "os-release").read_bytes(),
            "uname": b"Linux 4.18.0-553.el8_10.x86_64 x86_64\n",
            "rpm": (lab / "packages").read_bytes(),
            "rpm-modules": answer,
        }
    )
    await h.run()
    assert h.gaps() == ([] if gap is None else [("10.20.0.2", "ssh_incomplete", gap)])


async def test_a_windows_host_is_a_result_without_findings(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=["10.20.0.2"], level="config")

    def windows(ip: str) -> FakeSshConnection:
        raise SshFailure("windows_not_supported")

    h.connect = windows
    summary = await h.run()
    # A result, not a failure: not among the tasks that did not finish.
    assert summary.status == "completed" and h.ssh_tasks() == {"10.20.0.2": "done"}
    (record,) = h.store.ssh_hosts(h.scan_id)
    assert record["status"] == "windows_not_supported" and record["commands"] == []
    assert h.store.findings(h.scan_id) == []
    assert any("ssh login not done (windows_not_supported)" in n for n in summary.notes)
    # Nothing was read there, which the assessment says.
    assert h.assessment()["10.20.0.2"] == (
        "somewhat_vulnerable", [("ssh_no_login", ("windows_not_supported",))]
    )  # fmt: skip


async def test_a_host_not_read_to_the_end_is_never_most_likely_not_vulnerable(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path, up=[f"10.20.0.{n}" for n in range(1, 7)])

    def connect(ip: str) -> FakeSshConnection:
        if ip == "10.20.0.1":  # Windows behind another SSH server: stops after uname
            return FakeSshConnection({"uname": b"MSYS_NT-10.0-20348 3.6.4 x86_64\n"})
        if ip == "10.20.0.3":
            raise SshFailure("auth_failed")
        if ip == "10.20.0.4":
            return FakeSshConnection(DEBIAN | {"dpkg": SshFailure("timeout", "dpkg")})
        if ip == "10.20.0.5":
            return FakeSshConnection({"os-release": b"ID=plan9\n", "uname": DEBIAN["uname"]})
        if ip == "10.20.0.6":
            raise RuntimeError("a bug in the SSH layer: the task fails without a record")
        return FakeSshConnection(DEBIAN)

    h.connect = connect
    assert (await h.run()).status == "completed"
    assert h.assessment() == {
        "10.20.0.1": ("somewhat_vulnerable", [("ssh_incomplete", ("package_list",))]),
        "10.20.0.2": ("likely_not_vulnerable", []),
        "10.20.0.3": ("somewhat_vulnerable", [("ssh_no_login", ("auth_failed",))]),
        "10.20.0.4": ("somewhat_vulnerable", [("ssh_incomplete", ("dpkg: timeout",))]),
        "10.20.0.5": ("somewhat_vulnerable", [("ssh_incomplete", ("package_list",))]),
        "10.20.0.6": ("somewhat_vulnerable", [("ssh_incomplete", ("no_result",))]),
    }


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
    assert h.assessment()["10.20.0.2"] == (
        "somewhat_vulnerable", [("ssh_incomplete", ("no_result",))]
    )  # fmt: skip

    # A resume redoes the host as a whole: a new run, so one new login.
    h.stop = asyncio.Event()
    h.connect = lambda ip: FakeSshConnection(DEBIAN)
    resumed = await h.run(resume=True)
    assert resumed.status == "completed"
    assert h.ssh_tasks() == {"10.20.0.2": "done"}
    assert len(h.backend.ssh_logins) == 2
    assert h.store.ssh_hosts(h.scan_id)[0]["status"] == "ok"
    assert h.assessment()["10.20.0.2"] == ("likely_not_vulnerable", [])


async def test_finished_hosts_are_not_logged_in_again_on_resume(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=["10.20.0.2"])
    h.connect = lambda ip: (_ for _ in ()).throw(SshFailure("auth_failed"))
    assert (await h.run()).status == "completed"
    h.store.set_scan_status(h.scan_id, "interrupted")
    await h.run(resume=True)
    assert len(h.backend.ssh_logins) == 1
