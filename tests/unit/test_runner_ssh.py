"""The runner's SSH stage: tasks, one login per host, stop and resume."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Mapping, Sequence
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
from sussus.scan.runner import STAGE_DISCOVERY, STAGE_SSH, ScanRunner, ScanSummary
from sussus.scope.addresses import IPAddress
from sussus.scope.guard import ScopeGuard
from sussus.ssh.stage import SshStage
from sussus.store.db import EngagementStore
from tests.helpers import (
    NOW,
    FakeBackend,
    FakeSshConnection,
    engagement_dict,
    fast_limiter,
    match_packages,
)
from tests.unit.test_runner import FakeScanner
from tests.unit.test_ssh_windows import recorded, recorded_settings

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
        *,
        include: Sequence[str] = ("10.20.0.0/29",),
        more: Mapping[str, Sequence[str]] | None = None,  # user -> hosts of a further entry
        dns: dict[str, list[str]] | None = None,
    ) -> None:
        data = engagement_dict(include, ())
        data["ssh"] = {
            "level": level,
            "targets": [
                {"hosts": list(entry), "user": user, "credential": "ops",
                 "host_keys": [HOST_KEY]}
                for user, entry in {"scan": hosts, **(more or {})}.items()
            ],
        }  # fmt: skip
        self.loaded = parse_engagement(yaml.safe_dump(data).encode(), Path("e.yaml"))
        self.backend = FakeBackend(dns=dns)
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
        self.match = True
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
            summary = await ScanRunner(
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
        if self.match:
            match_packages(self.store, self.scan_id)  # as every caller does after a run
        return summary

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
    ("hosts", "gaps"),
    [
        # One login, whichever of the host's names the entry lists.
        (["db.lab.test", "www.lab.test"], []),
        (["10.20.0.5", "db.lab.test"], []),
        (["www.lab.test"], []),
        (["db.lab.test"], []),
        # A name that does not resolve, and one whose host is down.
        (
            ["www.lab.test", "gone.lab.test", "off.lab.test"],
            [
                ("gone.lab.test", "ssh_no_login", "not_in_scan"),
                ("off.lab.test", "ssh_no_login", "not_in_scan"),
            ],
        ),
    ],
)
async def test_two_names_of_one_address(
    tmp_path: Path, hosts: list[str], gaps: list[tuple[str, str, str]]
) -> None:
    names = ["db.lab.test", "www.lab.test", "gone.lab.test", "off.lab.test"]
    h = Harness(tmp_path, up=["10.20.0.5"], hosts=hosts, include=["10.20.0.0/29", *names])
    h.backend.dns = {
        "db.lab.test": ["10.20.0.5"],
        "www.lab.test": ["10.20.0.5"],
        "off.lab.test": ["10.20.0.6"],
    }
    assert (await h.run()).status == "completed"
    assert len(h.store.ssh_hosts(h.scan_id)) == len(h.backend.ssh_logins) == 1
    assert h.gaps() == gaps
    assert h.assessment()["10.20.0.5"][0] == "likely_not_vulnerable"
    # A resume resolves the names again and forgets none of them.
    h.backend.dns = {}
    await h.run(resume=True)
    assert h.gaps() == gaps


async def test_every_machine_of_a_listed_name_counts(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=["10.20.0.5"], hosts=["db.lab.test"], include=[NET, DB])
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
    h = Harness(tmp_path, up=["10.20.0.5"], hosts=hosts, include=[NET, DB])

    async def dies(hostname: str) -> list[Any]:
        raise AuditError("disk full")

    h.backend.resolve = dies  # type: ignore[method-assign]
    with pytest.raises(AuditError):
        await h.run()
    assert h.gaps() == [(host, "ssh_no_login", "not_in_scan") for host in hosts]


def test_an_older_scan_makes_no_claim_about_a_name_it_did_not_store(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=[], hosts=["db.lab.test", "off.lab.test"],
                include=["10.20.0.0/29", "db.lab.test", "off.lab.test"])  # fmt: skip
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


async def test_windows_hosts_are_results(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=["10.20.0.2", "10.20.0.3"], level="config")
    windows = recorded("server2025") | recorded_settings("server2025")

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
    # None of the Linux checks of level config, and nothing weak in this host's settings.
    assert h.store.findings(h.scan_id) == []
    assert len(h.backend.ssh_logins) == 2
    # No database was there to judge the updates, which the assessment says.
    unjudged = ("windows-update-missing", "windows-dotnet-missing", "windows-program-outdated")
    assert h.assessment() == {
        "10.20.0.2": ("somewhat_vulnerable", [("check_gaps", unjudged)]),
        "10.20.0.3": ("somewhat_vulnerable", [("ssh_no_login", ("account_refused",))]),
    }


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


# -- two in-scope names for one address -------------------------------------------------

DB, WEB, NET, ADDRESS = "db.lab.test", "web.lab.test", "10.20.0.0/29", "10.20.0.5"
SHARED = {DB: [ADDRESS], WEB: [ADDRESS]}


def login_done(h: Harness) -> None:
    """One login as the entry of ``db.lab.test`` says, and nothing left to report."""
    assert h.backend.ssh_logins == [(ADDRESS, 22, "scan", "ops")]
    assert h.ssh_tasks() == {ADDRESS: "done"}
    (record,) = h.store.ssh_hosts(h.scan_id)
    assert (record["host"], record["status"]) == (ADDRESS, "ok")
    assert h.gaps() == []
    assert h.assessment() == {ADDRESS: ("likely_not_vulnerable", [])}


@pytest.mark.parametrize("scope", [[NET], []], ids=["network in scope", "names only"])
@pytest.mark.parametrize("names", [[DB, WEB], [WEB, DB]])
async def test_the_login_does_not_depend_on_the_order_of_the_names(
    tmp_path: Path, names: list[str], scope: list[str]
) -> None:
    h = Harness(tmp_path, up=[ADDRESS], hosts=[DB], include=[*names, *scope], dns=SHARED)
    summary = await h.run()
    assert summary.status == "completed" and summary.hosts_up == 1
    login_done(h)
    # The engine, SNI and Host still get the name listed last; the other one comes after it.
    assert h.scanner.scanned == [(ADDRESS, names[-1])]
    assert [host.hostnames for host in summary.hosts] == [(names[-1], names[0])]


@pytest.mark.parametrize("other", [WEB, ADDRESS])
@pytest.mark.parametrize("names", [[DB, WEB], [WEB, DB]])
async def test_a_host_two_entries_name_gets_no_login(
    tmp_path: Path, names: list[str], other: str
) -> None:
    # Two accounts for one host: choosing one would be guessing (design 2.2).
    h = Harness(
        tmp_path, up=[ADDRESS], hosts=[DB], more={"www": [other]},
        include=[*names, NET], dns=SHARED,
    )  # fmt: skip
    summary = await h.run()
    assert h.backend.ssh_logins == []
    assert [r["status"] for r in h.store.ssh_hosts(h.scan_id)] == ["ambiguous_target"]
    assert h.gaps() == [(ADDRESS, "ssh_no_login", "ambiguous_target")]
    assert h.assessment()[ADDRESS][0] == "somewhat_vulnerable"
    assert any(f"2 ssh target entries name this host ({DB}; {other})" in n for n in summary.notes)


async def test_two_names_in_one_entry_are_one_login(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=[ADDRESS], hosts=[DB, WEB], include=[DB, WEB, NET], dns=SHARED)
    await h.run()
    login_done(h)


def stop_after_lookup(h: Harness, monkeypatch: pytest.MonkeyPatch, count: int) -> None:
    """The operator stops the scan when ``count`` names have been resolved."""
    resolve = h.backend.resolve

    async def stopping(hostname: str) -> list[IPAddress]:
        found = await resolve(hostname)
        if len(h.backend.lookups) == count:
            h.stop.set()
        return found

    monkeypatch.setattr(h.backend, "resolve", stopping)


@pytest.mark.parametrize("ambiguous", [False, True])
@pytest.mark.parametrize("resolved", [1, 2])
@pytest.mark.parametrize("names", [[DB, WEB], [WEB, DB]])
async def test_a_stop_while_names_are_resolved_changes_nothing_after_the_resume(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    names: list[str],
    resolved: int,
    ambiguous: bool,
) -> None:
    more = {"www": [WEB]} if ambiguous else None
    h = Harness(tmp_path, up=[ADDRESS], hosts=[DB], more=more, include=[*names, NET], dns=SHARED)
    stop_after_lookup(h, monkeypatch, resolved)
    first = await h.run()
    assert first.status == "interrupted" and h.backend.ssh_logins == []

    h.stop = asyncio.Event()
    resumed = await h.run(resume=True)
    assert resumed.status == "completed"
    # The address is one target, whether its names were known at the stop or not.
    assert (resumed.targets, resumed.hosts_up) == (8, 1)
    assert h.scanner.scanned == [(ADDRESS, names[-1])]
    assert [host.hostnames for host in resumed.hosts] == [(names[-1], names[0])]
    if ambiguous:
        assert h.backend.ssh_logins == []
        assert h.gaps() == [(ADDRESS, "ssh_no_login", "ambiguous_target")]
    else:
        login_done(h)


async def test_a_name_that_no_longer_resolves_on_the_resume_still_counts(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=[ADDRESS], hosts=[DB], include=[DB, WEB, NET], dns=dict(SHARED))
    h.scanner.block[ADDRESS] = asyncio.Event()
    started = h.scanner.started.setdefault(ADDRESS, asyncio.Event())
    run = asyncio.create_task(h.run())
    await started.wait()
    h.stop.set()
    assert (await run).status == "interrupted"

    del h.backend.dns[DB], h.scanner.block[ADDRESS]
    h.stop = asyncio.Event()
    assert (await h.run(resume=True)).status == "completed"
    login_done(h)


async def test_a_name_first_resolved_on_the_resume_reaches_a_scanned_host(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=[ADDRESS], hosts=[DB], include=[DB, WEB, NET], dns={WEB: [ADDRESS]})

    async def checks(host: Host) -> HostResult:
        h.stop.set()
        await asyncio.sleep(60)
        raise AssertionError("not cancelled")

    h.checks = checks
    assert (await h.run()).status == "interrupted"
    assert [host.hostnames for host in h.store.hosts(h.scan_id)] == [(WEB,)]

    async def done(host: Host) -> HostResult:
        return HostResult()

    h.backend.dns, h.checks, h.stop = SHARED, done, asyncio.Event()
    await h.run(resume=True)
    login_done(h)
    assert h.scanner.scanned == [(ADDRESS, WEB)]  # not port-scanned again


async def test_a_scan_an_older_version_began_is_resumed_with_every_name(tmp_path: Path) -> None:
    # It kept one name, as the task's key, or registered the address twice after a
    # stop while names were resolved. That name need not resolve any more.
    h = Harness(tmp_path, up=[ADDRESS], hosts=[DB], include=[DB, WEB, NET], dns={DB: [ADDRESS]})
    h.store.add_tasks(h.scan_id, [(ADDRESS, STAGE_DISCOVERY, ""), (ADDRESS, STAGE_DISCOVERY, WEB)])
    resumed = await h.run(resume=True)
    assert resumed.status == "completed" and resumed.pending == 0
    assert h.scanner.scanned == [(ADDRESS, WEB)]
    login_done(h)


# -- a resume after DNS has changed -----------------------------------------------------

OTHER = "10.20.0.6"
REMOTE, REMOTE_NEW = "10.30.0.5", "10.30.0.6"  # in scope through the name only


async def stop_in_the_checks(h: Harness) -> None:
    """The operator stops the scan during the checks: the logins are still to come."""

    async def stopping(host: Host) -> HostResult:
        h.stop.set()
        await asyncio.sleep(60)
        raise AssertionError("not cancelled")

    async def done(host: Host) -> HostResult:
        return HostResult()

    h.checks = stopping
    assert (await h.run()).status == "interrupted"
    assert h.backend.ssh_logins == [] and set(h.ssh_tasks().values()) == {"pending"}
    h.checks = done


async def resume(h: Harness, dns: dict[str, list[str]]) -> ScanSummary:
    h.stop, h.backend.dns = asyncio.Event(), dns
    return await h.run(resume=True)


def task(h: Harness, stage: str, address: str) -> tuple[str, str]:
    (found,) = [t for t in h.store.tasks(h.scan_id) if (t.stage, t.target) == (stage, address)]
    return found.status, found.detail


@pytest.mark.parametrize("scope", [[NET, DB], [DB]], ids=["network in scope", "name only"])
@pytest.mark.parametrize("dns", [{}, {DB: [ADDRESS]}], ids=["DNS fails", "DNS answers"])
async def test_a_resume_logs_in_once_whether_dns_answers_or_not(
    tmp_path: Path, scope: list[str], dns: dict[str, list[str]]
) -> None:
    address = ADDRESS if NET in scope else REMOTE
    dns = {name: [address] for name in dns}
    h = Harness(tmp_path, up=[address], hosts=[DB], include=scope, dns={DB: [address]})
    await stop_in_the_checks(h)
    summary = await resume(h, dns)
    assert summary.status == "completed" and summary.pending == 0
    assert h.backend.ssh_logins == [(address, 22, "scan", "ops")]
    assert h.ssh_tasks() == {address: "done"} and h.gaps() == []
    assert h.scanner.scanned == [(address, DB)]  # not port-scanned again
    assert [host.hostnames for host in summary.hosts] == [(DB,)]
    used = f"{DB}: does not resolve; used as resolved earlier in the scan ({address})"
    assert (used in summary.notes) == (not dns)


async def test_resumes_without_dns_and_then_with_it_never_log_in_twice(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=[ADDRESS], hosts=[DB], include=[NET, DB], dns={DB: [ADDRESS]})
    await stop_in_the_checks(h)
    for dns in ({}, {}, {}, {DB: [ADDRESS]}):
        assert (await resume(h, dns)).status == "completed"
    assert h.scanner.scanned == [(ADDRESS, DB)]
    login_done(h)


async def test_a_moved_name_logs_in_at_its_new_address_only(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=[ADDRESS, OTHER], hosts=[DB], include=[NET, DB], dns={DB: [ADDRESS]})
    await stop_in_the_checks(h)
    summary = await resume(h, {DB: [OTHER]})
    assert summary.status == "completed" and summary.pending == 0
    assert h.backend.ssh_logins == [(OTHER, 22, "scan", "ops")]
    # The old address is in scope by itself: its checks go on, without the name.
    assert task(h, "checks", ADDRESS)[0] == "done"
    assert task(h, "ssh", ADDRESS) == (
        "skipped",
        f"no ssh.targets entry names this host any more ({DB} no longer resolves to it)",
    )
    assert {x.address: x.hostnames for x in summary.hosts} == {ADDRESS: (), OTHER: (DB,)}
    assert h.gaps() == [(ADDRESS, "ssh_incomplete", "no_result")]
    assert f"{DB}: resolved to {ADDRESS} earlier in the scan, now to {OTHER}" in summary.notes
    (moved,) = h.records("name_moved")
    assert (moved["hostname"], moved["left"], moved["now"]) == (DB, [ADDRESS], [OTHER])


@pytest.mark.parametrize("now", [[REMOTE_NEW], ["203.0.113.5"]], ids=["moved", "out of scope"])
async def test_the_old_address_of_a_moved_name_is_not_touched(
    tmp_path: Path, now: list[str]
) -> None:
    # Only the name is in scope. The guard would allow the old address with it, but the
    # address may belong to another machine by now.
    h = Harness(tmp_path, up=[REMOTE, REMOTE_NEW], hosts=[DB], include=[DB], dns={DB: [REMOTE]})
    await stop_in_the_checks(h)
    checked: list[str] = []

    async def checks(host: Host) -> HostResult:
        checked.append(host.address)
        return HostResult()

    h.checks = checks
    new = [a for a in now if a == REMOTE_NEW]
    summary = await resume(h, {DB: now})
    assert summary.status == "completed" and summary.pending == 0
    assert [ip for ip, *_ in h.backend.ssh_logins] == checked == new
    assert h.scanner.scanned == [(a, DB) for a in (REMOTE, *new)]
    reason = f"denied: not listed in scope.include ({DB} no longer resolves to it)"
    assert task(h, "checks", REMOTE) == task(h, "ssh", REMOTE) == ("skipped", reason)
    assert (REMOTE, "ssh_incomplete", "no_result") in h.gaps()


async def test_a_name_that_moved_before_the_port_scan_is_not_scanned_there(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=[REMOTE, REMOTE_NEW], hosts=[DB], include=[DB], dns={DB: [REMOTE]})
    h.scanner.block[REMOTE] = asyncio.Event()
    started = h.scanner.started.setdefault(REMOTE, asyncio.Event())
    run = asyncio.create_task(h.run())
    await started.wait()
    h.stop.set()
    assert (await run).status == "interrupted"
    del h.scanner.block[REMOTE]

    # Stopped again after the lookup: the move is remembered when DNS then fails.
    h.stop, h.backend.dns = asyncio.Event(), {DB: [REMOTE_NEW]}
    h.scanner.block[REMOTE_NEW] = asyncio.Event()
    started = h.scanner.started.setdefault(REMOTE_NEW, asyncio.Event())
    run = asyncio.create_task(h.run(resume=True))
    await started.wait()
    h.stop.set()
    assert (await run).status == "interrupted"
    del h.scanner.block[REMOTE_NEW]

    assert (await resume(h, {})).status == "completed"
    assert h.scanner.scanned == [(REMOTE_NEW, DB)]
    assert h.backend.ssh_logins == [(REMOTE_NEW, 22, "scan", "ops")]
    assert task(h, "ports", REMOTE)[0] == "skipped"


async def test_a_login_cut_off_by_the_stop_is_not_redone_where_the_name_was(tmp_path: Path) -> None:
    h = Harness(tmp_path, up=[ADDRESS, OTHER], hosts=[DB], include=[NET, DB], dns={DB: [ADDRESS]})
    blocking = Blocking()
    h.connect = lambda ip: blocking
    run = asyncio.create_task(h.run())
    await blocking.started.wait()
    h.stop.set()
    assert (await run).status == "interrupted"
    h.connect = lambda ip: FakeSshConnection(DEBIAN)
    assert (await resume(h, {DB: [OTHER]})).status == "completed"
    assert [ip for ip, *_ in h.backend.ssh_logins] == [ADDRESS, OTHER]


async def test_a_host_read_before_its_name_moved_is_not_logged_in_to_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Two listed machines: one is finished at the stop, the other is not.
    h = Harness(
        tmp_path, up=[ADDRESS, OTHER], hosts=[DB, WEB], include=[NET, DB, WEB],
        dns={DB: [ADDRESS], WEB: [OTHER]},
    )  # fmt: skip
    blocking = Blocking()
    h.connect = lambda ip: blocking if ip == OTHER else FakeSshConnection(DEBIAN)
    finished, mark = asyncio.Event(), h.store.mark_task

    def marking(scan_id: str, target: str, stage: str, *rest: Any) -> None:
        mark(scan_id, target, stage, *rest)
        if (target, stage) == (ADDRESS, STAGE_SSH):
            finished.set()

    monkeypatch.setattr(h.store, "mark_task", marking)
    run = asyncio.create_task(h.run())
    await blocking.started.wait()
    await finished.wait()
    h.stop.set()
    assert (await run).status == "interrupted"
    h.connect = lambda ip: FakeSshConnection(DEBIAN)
    # The two names swap addresses. The entry still names both machines.
    assert (await resume(h, {DB: [OTHER], WEB: [ADDRESS]})).status == "completed"
    assert sorted(ip for ip, *_ in h.backend.ssh_logins) == [ADDRESS, OTHER, OTHER]
    assert h.gaps() == []


async def test_a_task_an_older_version_left_without_its_name_is_finished(tmp_path: Path) -> None:
    # Its resume without DNS scanned the host again and dropped the name.
    h = Harness(tmp_path, up=[ADDRESS], hosts=[DB], include=[NET, DB], dns={DB: [ADDRESS]})
    await stop_in_the_checks(h)
    (host,) = h.store.hosts(h.scan_id)
    h.store.save_host(h.scan_id, host.model_copy(update={"hostnames": ()}))
    h.store.update_scan_info(h.scan_id, resolved_names={})
    assert (await resume(h, {})).status == "completed"
    login_done(h)
