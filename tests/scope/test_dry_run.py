"""--dry-run shows the plan and provably sends nothing."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import select
import shlex
import socket
import subprocess
import sys
import threading
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, NoReturn

import httpx
import pytest
import yaml
from typer.testing import CliRunner, Result

from sussus.audit.log import AuditLog, verify_audit_log
from sussus.cli.main import _os_user, _shell_argument, app
from sussus.scan.plan import PlanError, build_plan, parse_ports
from tests.helpers import engagement_dict, make_guard

if sys.platform == "win32":
    from asyncio import windows_events

runner = CliRunner()


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Make reaching the network or starting a process fail loudly, and record the attempt.

    The returned list is the real check: code that swallows the exception is
    still caught by ``assert no_network == []``.

    Patched at the lowest layer Python code passes through, so the APIs built
    on top are covered without naming each of them:

    - ``socket.socket.connect`` / ``connect_ex`` / ``sendto`` (/ ``sendmsg``):
      blocking code and selector event loops, which is how
      ``loop.create_connection``, ``loop.sock_connect``,
      ``loop.create_datagram_endpoint``, ``asyncio.open_connection`` and
      httpx/anyio connect on Linux.
    - ``IocpProactor.connect`` / ``sendto``: the Windows proactor loop, which
      connects with overlapped I/O and never calls ``socket.connect``.
    - ``socket.getaddrinfo`` and the other resolver calls, also behind
      ``loop.getaddrinfo`` and ``socket.create_connection``.
    - ``subprocess.Popen`` and ``os.system``: every child process, including
      asyncio's subprocess transports on both platforms.

    Not covered: extension modules that call the operating system directly
    and ``os.exec*`` / ``os.spawn*`` / ``os.fork``. ``TestNoNetworkFixture``
    proves every claim above on the platform the tests run on.
    """
    attempts: list[str] = []

    def explode(name: str) -> Callable[..., NoReturn]:
        def _raise(*args: object, **kwargs: object) -> NoReturn:
            attempts.append(name)
            raise AssertionError(f"network access attempted via {name}")

        return _raise

    # Windows has no native socketpair(): the standard library builds one from
    # two loopback sockets, and every event loop needs one for its self-pipe.
    # That is not traffic, so connect() is let through inside that call only.
    real_connect = socket.socket.connect
    real_socketpair = socket.socketpair
    building_pair = threading.local()

    def socketpair(*args: Any, **kwargs: Any) -> tuple[socket.socket, socket.socket]:
        building_pair.active = True
        try:
            return real_socketpair(*args, **kwargs)
        finally:
            building_pair.active = False

    def connect(sock: socket.socket, address: Any) -> None:
        if getattr(building_pair, "active", False):
            real_connect(sock, address)
            return
        explode("socket.connect")()

    monkeypatch.setattr(socket, "socketpair", socketpair)
    monkeypatch.setattr(socket.socket, "connect", connect)
    for name in ("connect_ex", "sendto", "sendmsg"):
        if hasattr(socket.socket, name):
            monkeypatch.setattr(socket.socket, name, explode(f"socket.{name}"))
    if sys.platform == "win32":
        for name in ("connect", "sendto"):
            monkeypatch.setattr(windows_events.IocpProactor, name, explode(f"IocpProactor.{name}"))
    for name in (
        "getaddrinfo",
        "gethostbyname",
        "gethostbyname_ex",
        "gethostbyaddr",
        "getnameinfo",
    ):
        monkeypatch.setattr(socket, name, explode(f"socket.{name}"))
    monkeypatch.setattr(subprocess.Popen, "__init__", explode("subprocess.Popen"))
    monkeypatch.setattr(os, "system", explode("os.system"))
    return attempts


class Loopback:
    """A TCP and a UDP socket on 127.0.0.1 that only notice whether anything reaches them.

    ``marker`` is a file that the child process of a spawn probe would create.
    """

    def __init__(self, marker: Path) -> None:
        self.marker = marker
        self._tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._tcp.bind(("127.0.0.1", 0))
        self._tcp.listen()
        self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._udp.bind(("127.0.0.1", 0))
        self.tcp: int = self._tcp.getsockname()[1]
        self.udp: int = self._udp.getsockname()[1]

    def reached(self, wait: float) -> bool:
        """True if a connection or a datagram arrives within ``wait`` seconds."""
        readable, _, _ = select.select([self._tcp, self._udp], [], [], wait)
        return bool(readable)

    def close(self) -> None:
        self._tcp.close()
        self._udp.close()


@pytest.fixture
def loopback(tmp_path: Path) -> Iterator[Loopback]:
    target = Loopback(tmp_path / "child-process-ran")
    try:
        yield target
    finally:
        target.close()


def _child(target: Loopback) -> list[str]:
    return [sys.executable, "-c", "import sys; open(sys.argv[1], 'w').close()", str(target.marker)]


def _shell(target: Loopback) -> str:
    return f'echo x > "{target.marker}"'


def _tcp_connect(target: Loopback) -> None:
    with socket.socket() as sock:
        sock.settimeout(5)
        sock.connect(("127.0.0.1", target.tcp))


def _tcp_connect_ex(target: Loopback) -> None:
    with socket.socket() as sock:
        sock.settimeout(5)
        sock.connect_ex(("127.0.0.1", target.tcp))


def _udp_sendto(target: Loopback) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(b"x", ("127.0.0.1", target.udp))


if sys.platform != "win32":  # sockets have no sendmsg() on Windows

    def _udp_sendmsg(target: Loopback) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendmsg([b"x"], [], 0, ("127.0.0.1", target.udp))


def _create_connection(target: Loopback) -> None:
    socket.create_connection(("127.0.0.1", target.tcp), timeout=5).close()


def _getaddrinfo(target: Loopback) -> None:
    socket.getaddrinfo("127.0.0.1", target.tcp)


def _gethostbyname(target: Loopback) -> None:
    socket.gethostbyname("127.0.0.1")


def _subprocess_run(target: Loopback) -> None:
    subprocess.run(_child(target), check=True)


def _popen(target: Loopback) -> None:
    subprocess.Popen(_child(target)).wait()


def _os_system(target: Loopback) -> None:
    os.system(_shell(target))


async def _loop_create_connection(target: Loopback) -> None:
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_connection(asyncio.Protocol, "127.0.0.1", target.tcp)
    transport.close()


async def _open_connection(target: Loopback) -> None:
    _, writer = await asyncio.open_connection("127.0.0.1", target.tcp)
    writer.close()


async def _loop_sock_connect(target: Loopback) -> None:
    with socket.socket() as sock:
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", target.tcp))


async def _httpx_get(target: Loopback) -> None:
    # The client library the scanner's HTTP layer is built on. The listener
    # never answers, so an unblocked request ends in a read timeout after the
    # connection was made. trust_env=False: no proxy from the environment.
    async with httpx.AsyncClient(timeout=0.5, trust_env=False) as client:
        with contextlib.suppress(httpx.TimeoutException):
            await client.get(f"http://127.0.0.1:{target.tcp}/")


async def _datagram_connected(target: Loopback) -> None:
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        asyncio.DatagramProtocol, remote_addr=("127.0.0.1", target.udp)
    )
    transport.sendto(b"x")
    await asyncio.sleep(0.05)
    transport.close()


async def _datagram_sendto(target: Loopback) -> None:
    # The transport swallows a failing send, so only the attempts list shows it.
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0)
    )
    transport.sendto(b"x", ("127.0.0.1", target.udp))
    await asyncio.sleep(0.05)
    transport.close()


async def _loop_getaddrinfo(target: Loopback) -> None:
    await asyncio.get_running_loop().getaddrinfo("127.0.0.1", target.tcp)


async def _create_subprocess_exec(target: Loopback) -> None:
    process = await asyncio.create_subprocess_exec(*_child(target))
    await process.wait()


async def _create_subprocess_shell(target: Loopback) -> None:
    process = await asyncio.create_subprocess_shell(_shell(target))
    await process.wait()


LOOPS: dict[str, Callable[[], asyncio.AbstractEventLoop]] = {"selector": asyncio.SelectorEventLoop}
if sys.platform == "win32":
    LOOPS["proactor"] = asyncio.ProactorEventLoop


def _run_on(loop_name: str, probe: Callable[[Loopback], Awaitable[None]], target: Loopback) -> None:
    # Each loop type is created here, inside the test, so that the fixture's
    # socketpair exemption is exercised as well.
    loop = LOOPS[loop_name]()
    try:
        loop.run_until_complete(asyncio.wait_for(probe(target), 20))
    finally:
        loop.run_until_complete(loop.shutdown_default_executor())
        loop.close()


@dataclass(frozen=True)
class Case:
    effect: str  # what the probe does when nothing stops it: tcp, udp, resolve or process
    blocked_by: str  # the label no_network must record
    run: Callable[[Loopback], None]


def _cases() -> list[Any]:
    cases = [
        pytest.param(Case("tcp", "socket.connect", _tcp_connect), id="socket.connect"),
        pytest.param(Case("tcp", "socket.connect_ex", _tcp_connect_ex), id="socket.connect_ex"),
        pytest.param(Case("udp", "socket.sendto", _udp_sendto), id="socket.sendto"),
        pytest.param(
            Case("tcp", "socket.getaddrinfo", _create_connection), id="socket.create_connection"
        ),
        pytest.param(Case("resolve", "socket.getaddrinfo", _getaddrinfo), id="socket.getaddrinfo"),
        pytest.param(
            Case("resolve", "socket.gethostbyname", _gethostbyname), id="socket.gethostbyname"
        ),
        pytest.param(Case("process", "subprocess.Popen", _subprocess_run), id="subprocess.run"),
        pytest.param(Case("process", "subprocess.Popen", _popen), id="subprocess.Popen"),
        pytest.param(Case("process", "os.system", _os_system), id="os.system"),
    ]
    if sys.platform != "win32":
        cases.append(pytest.param(Case("udp", "socket.sendmsg", _udp_sendmsg), id="socket.sendmsg"))
    # (name, effect, probe, label recorded on a selector loop)
    async_probes: list[tuple[str, str, Callable[[Loopback], Awaitable[None]], str]] = [
        ("loop.create_connection", "tcp", _loop_create_connection, "socket.connect"),
        ("asyncio.open_connection", "tcp", _open_connection, "socket.connect"),
        ("loop.sock_connect", "tcp", _loop_sock_connect, "socket.connect"),
        ("httpx", "tcp", _httpx_get, "socket.connect"),
        ("loop.create_datagram_endpoint", "udp", _datagram_connected, "socket.connect"),
        ("datagram.sendto", "udp", _datagram_sendto, "socket.sendto"),
        ("loop.getaddrinfo", "resolve", _loop_getaddrinfo, "socket.getaddrinfo"),
        ("asyncio.create_subprocess_exec", "process", _create_subprocess_exec, "subprocess.Popen"),
        (
            "asyncio.create_subprocess_shell",
            "process",
            _create_subprocess_shell,
            "subprocess.Popen",
        ),
    ]
    for loop_name in LOOPS:
        for name, effect, probe, label in async_probes:
            if effect == "process" and loop_name == "selector" and sys.platform == "win32":
                continue  # the Windows selector loop cannot start processes at all
            if loop_name == "proactor" and effect in ("tcp", "udp"):
                # The proactor never reaches socket.connect/sendto: it has its own.
                label = label.replace("socket.", "IocpProactor.")
            cases.append(
                pytest.param(
                    Case(effect, label, partial(_run_on, loop_name, probe)),
                    id=f"{loop_name}:{name}",
                )
            )
    return cases


class TestNoNetworkFixture:
    """A guard that cannot fail proves nothing, so every claim of no_network is exercised."""

    @pytest.mark.parametrize("case", _cases())
    def test_fixture_stops_and_records_the_attempt(
        self, case: Case, loopback: Loopback, no_network: list[str]
    ) -> None:
        with contextlib.suppress(AssertionError):
            case.run(loopback)
        assert case.blocked_by in no_network
        assert not loopback.reached(0.1)
        assert not loopback.marker.exists()

    @pytest.mark.parametrize("case", _cases())
    def test_same_probe_gets_through_without_the_fixture(
        self, case: Case, loopback: Loopback
    ) -> None:
        # Control for the test above: each probe really connects, sends or
        # spawns when nothing stops it. Traffic stays on 127.0.0.1.
        case.run(loopback)
        if case.effect in ("tcp", "udp"):
            assert loopback.reached(5)
        if case.effect == "process":
            assert loopback.marker.exists()


def write_engagement(tmp_path: Path, **kwargs: Any) -> Path:
    path = tmp_path / "engagement.yaml"
    include = kwargs.pop("include", ["10.20.0.0/29", "www.lab.test"])
    exclude = kwargs.pop("exclude", ["10.20.0.1"])
    path.write_text(yaml.safe_dump(engagement_dict(include, exclude, **kwargs)), encoding="utf-8")
    return path


def audit_records(log: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


def assert_clean_error(result: Result, fragment: str) -> None:
    """Exit code 2 with one ``error:`` line; an uncaught exception would be exit code 1."""
    assert result.exit_code == 2, result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert "Traceback" not in result.output
    assert "error:" in result.stderr
    assert fragment in result.stderr


class TestPlan:
    def plan(self, include: list[str], exclude: list[str] | None = None) -> Any:
        guard = make_guard(include, exclude or [])
        return build_plan(guard, "0" * 64, parse_ports("top-1000"), now_state="open")

    def test_expands_every_address_of_a_cidr(self) -> None:
        plan = self.plan(["10.20.0.0/29"], ["10.20.0.1"])
        assert [t.address for t in plan.targets] == [f"10.20.0.{n}" for n in (0, 2, 3, 4, 5, 6, 7)]
        assert [(s.address, s.reason) for s in plan.skipped] == [
            ("10.20.0.1", "denied: listed in scope.exclude")
        ]

    def test_overlapping_entries_are_deduplicated(self) -> None:
        plan = self.plan(["10.20.0.0/30", "10.20.0.1-10.20.0.2", "10.20.0.2"])
        assert [t.address for t in plan.targets] == [f"10.20.0.{n}" for n in range(4)]

    def test_range_entry_keeps_every_address(self) -> None:
        # Regression: ranges are summarised into CIDR blocks internally, and
        # the first/last address of each block must not be dropped.
        plan = self.plan(["10.20.1.10-10.20.1.20"])
        assert [t.address for t in plan.targets] == [f"10.20.1.{n}" for n in range(10, 21)]

    def test_hostnames_are_not_resolved(self) -> None:
        plan = self.plan(["www.lab.test", "10.20.0.5"])
        assert [t.address for t in plan.targets] == ["10.20.0.5"]
        assert plan.deferred[0].entry == "www.lab.test"

    def test_huge_ipv6_range_is_scope_only(self) -> None:
        plan = self.plan(["fd00:20::/64", "fd00:20::10"])
        assert [t.address for t in plan.targets] == ["fd00:20::10"]
        assert "too large to enumerate" in plan.deferred[0].note

    def test_small_ipv6_range_is_enumerated(self) -> None:
        plan = self.plan(["fd00:20::10/126"])
        assert len(plan.targets) == 4

    def test_too_many_ipv4_addresses(self) -> None:
        with pytest.raises(PlanError, match="more than"):
            self.plan(["10.0.0.0/8"])

    def test_plan_ignores_window_but_says_so(self) -> None:
        guard = make_guard(["10.20.0.5"])
        plan = build_plan(guard, "0" * 64, parse_ports("22,80"), now_state="ended")
        assert len(plan.targets) == 1
        assert plan.window_state == "ended"

    @pytest.mark.parametrize("raw", ["top-0", "0", "70000", "80-22", "abc", "22,,80", "top-99999"])
    def test_invalid_ports(self, raw: str) -> None:
        with pytest.raises(PlanError):
            parse_ports(raw)

    def test_port_list(self) -> None:
        assert parse_ports("443, 22,8000-8002,22").ports == (22, 443, 8000, 8001, 8002)


class TestCli:
    def test_dry_run_sends_nothing_and_lists_targets(
        self, tmp_path: Path, no_network: list[str]
    ) -> None:
        engagement = write_engagement(tmp_path)
        audit_dir = tmp_path / "audit"
        result = runner.invoke(
            app, ["scan", str(engagement), "--dry-run", "--audit-dir", str(audit_dir), "--json"]
        )
        assert result.exit_code == 0, result.output
        assert no_network == []
        plan = json.loads(result.stdout)
        assert [t["address"] for t in plan["targets"]] == [
            f"10.20.0.{n}" for n in (0, 2, 3, 4, 5, 6, 7)
        ]
        assert [s["address"] for s in plan["skipped"]] == ["10.20.0.1"]
        assert plan["deferred"][0]["entry"] == "www.lab.test"

        log = audit_dir / "LAB-2026-001.jsonl"
        assert verify_audit_log(log).ok
        record = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
        assert record["event"] == "dry_run"
        assert record["data"]["engagement_sha256"] == plan["engagement_sha256"]
        assert record["data"]["targets"] == [t["address"] for t in plan["targets"]]

    def test_dry_run_human_output(self, tmp_path: Path, no_network: list[str]) -> None:
        engagement = write_engagement(tmp_path)
        result = runner.invoke(
            app, ["scan", str(engagement), "--dry-run", "--audit-dir", str(tmp_path / "a")]
        )
        assert result.exit_code == 0, result.output
        assert "DRY RUN" in result.output
        assert "10.20.0.2" in result.output
        assert "denied: listed in scope.exclude" in result.output
        assert no_network == []

    def test_scan_refuses_without_engagement_file(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["scan", str(tmp_path / "missing.yaml"), "--dry-run"])
        assert result.exit_code == 2
        assert "cannot read engagement file" in result.output
        assert runner.invoke(app, ["scan"]).exit_code == 2

    def test_scan_refuses_invalid_engagement_file(self, tmp_path: Path) -> None:
        engagement = write_engagement(tmp_path, include=["8.8.8.0/24"])
        result = runner.invoke(app, ["scan", str(engagement), "--dry-run"])
        assert result.exit_code == 2
        assert "allow_public" in result.output

    def test_scope_validate(self, tmp_path: Path, no_network: list[str]) -> None:
        result = runner.invoke(app, ["scope", "validate", str(write_engagement(tmp_path))])
        assert result.exit_code == 0, result.output
        assert "OK: engagement file is valid." in result.output
        assert "private, 8 address(es)" in result.output
        assert no_network == []

    def test_scope_validate_warns_about_public(self, tmp_path: Path) -> None:
        engagement = write_engagement(tmp_path, include=["203.0.113.10"], allow_public=True)
        result = runner.invoke(app, ["scope", "validate", str(engagement)])
        assert result.exit_code == 0
        assert "PUBLIC" in result.output

    def test_audit_verify(self, tmp_path: Path) -> None:
        engagement = write_engagement(tmp_path)
        audit_dir = tmp_path / "audit"
        runner.invoke(app, ["scan", str(engagement), "--dry-run", "--audit-dir", str(audit_dir)])
        log = audit_dir / "LAB-2026-001.jsonl"
        assert runner.invoke(app, ["audit", "verify", str(log)]).exit_code == 0
        anchor = ["--expect-records", "1", "--expect-hash", verify_audit_log(log).last_hash]

        # Nothing in the file covers its last record, so an edit of it leaves
        # the chain intact. Only the head that was kept elsewhere shows it.
        log.write_bytes(log.read_bytes().replace(b"dry_run", b"nothing"))
        assert audit_records(log)[0]["event"] == "nothing"
        assert runner.invoke(app, ["audit", "verify", str(log)]).exit_code == 0
        assert_clean_error(runner.invoke(app, ["audit", "verify", str(log), *anchor]), log.name)

        # A line that does not continue the chain is seen from the file alone.
        log.write_bytes(log.read_bytes() + b'{"seq":2}\n')
        assert_clean_error(runner.invoke(app, ["audit", "verify", str(log)]), log.name)

    @pytest.mark.parametrize("command", ["report", "diff"])
    def test_report_and_diff_need_a_valid_engagement_and_scans(
        self, command: str, tmp_path: Path
    ) -> None:
        bad = tmp_path / "bad.yaml"
        bad.write_text("engagement: {id: x}\n", encoding="utf-8")
        assert_clean_error(runner.invoke(app, [command, str(bad)]), "invalid engagement file")
        engagement = write_engagement(tmp_path)
        data = tmp_path / "data"
        result = runner.invoke(app, [command, str(engagement), "--data-dir", str(data)])
        assert_clean_error(result, "no scans for engagement LAB-2026-001")
        assert not data.exists()  # no empty database was created


class TestDryRunAuditRecord:
    """ARCHITECTURE.md section 6: operator (OS user + --operator) and every skip with reason."""

    def test_record_keeps_os_user_and_whole_plan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # --operator must add to the OS account, never replace it, and the
        # record must cover everything the operator was shown.
        monkeypatch.setattr("sussus.cli.main._os_user", lambda: "os-account-bob")
        engagement = write_engagement(
            tmp_path,
            include=["intranet.acme.example", "10.20.0.0/30", "fd00:20::/64"],
            exclude=["10.20.0.1"],
        )
        audit_dir = tmp_path / "audit"
        result = runner.invoke(
            app,
            [
                "scan",
                str(engagement),
                "--dry-run",
                "--operator",
                "alice",
                "--audit-dir",
                str(audit_dir),
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output
        plan = json.loads(result.stdout)

        log = audit_dir / "LAB-2026-001.jsonl"
        assert verify_audit_log(log).ok
        data = audit_records(log)[0]["data"]
        assert data["operator"] == "alice"
        assert data["os_user"] == "os-account-bob"
        assert data["targets"] == ["10.20.0.0", "10.20.0.2", "10.20.0.3"]
        assert data["skipped"] == [
            {"address": s["address"], "reason": s["reason"]} for s in plan["skipped"]
        ]
        assert {"address": "10.20.0.1", "reason": "denied: listed in scope.exclude"} in data[
            "skipped"
        ]
        assert data["deferred"] == [d["entry"] for d in plan["deferred"]]
        assert {"intranet.acme.example", "fd00:20::/64"} <= set(data["deferred"])
        assert data["engine"] == plan["engine"]
        assert data["window_state"] == plan["window_state"]

    def test_operator_defaults_to_os_user(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("sussus.cli.main._os_user", lambda: "os-account-bob")
        engagement = write_engagement(tmp_path, include=["10.20.0.5"], exclude=[])
        audit_dir = tmp_path / "audit"
        result = runner.invoke(
            app, ["scan", str(engagement), "--dry-run", "--audit-dir", str(audit_dir)]
        )
        assert result.exit_code == 0, result.output
        data = audit_records(audit_dir / "LAB-2026-001.jsonl")[0]["data"]
        assert data["os_user"] == "os-account-bob"
        assert data["operator"] == "os-account-bob"

    @pytest.mark.parametrize(
        ("given", "recorded"),
        [("", "os-account-bob"), ("   ", "os-account-bob"), (" alice ", "alice")],
    )
    def test_blank_operator_is_the_os_user_and_a_name_is_stripped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, given: str, recorded: str
    ) -> None:
        monkeypatch.setattr("sussus.cli.main._os_user", lambda: "os-account-bob")
        engagement = write_engagement(tmp_path)
        audit_dir = tmp_path / "audit"
        result = runner.invoke(
            app,
            [
                "scan",
                str(engagement),
                "--dry-run",
                "--operator",
                given,
                "--audit-dir",
                str(audit_dir),
            ],
        )
        assert result.exit_code == 0, result.output
        data = audit_records(audit_dir / "LAB-2026-001.jsonl")[0]["data"]
        assert data["operator"] == recorded
        assert data["os_user"] == "os-account-bob"

    def test_os_user_does_not_follow_the_environment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # These variables are set by whoever starts the process. LOGNAME=kari
        # used to attribute the run to kari, with the real account nowhere.
        for name in ("LOGNAME", "USER", "LNAME", "USERNAME"):
            monkeypatch.setenv(name, "someone-else")
        engagement = write_engagement(tmp_path)
        audit_dir = tmp_path / "audit"
        args = ["scan", str(engagement), "--dry-run", "--audit-dir", str(audit_dir)]
        assert runner.invoke(app, args).exit_code == 0
        assert runner.invoke(app, [*args, "--operator", "alice"]).exit_code == 0
        first, second = (r["data"] for r in audit_records(audit_dir / "LAB-2026-001.jsonl"))
        assert first["os_user"].strip() not in ("", "someone-else")
        assert first["operator"] == first["os_user"]
        assert (second["os_user"], second["operator"]) == (first["os_user"], "alice")
        if sys.platform != "win32":
            assert first["os_user"] == f"uid:{os.getuid()}"

    def test_unknown_os_user_does_not_stop_the_dry_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Windows can fail to name the account. The run is then recorded with
        # what is known, never stopped and never filled in from the environment.
        def no_such_user() -> NoReturn:
            raise OSError("no user name")

        monkeypatch.setattr("sussus.cli.main.os.getlogin", no_such_user)
        monkeypatch.setenv("USERNAME", "someone-else")
        engagement = write_engagement(tmp_path)
        audit_dir = tmp_path / "audit"
        args = ["scan", str(engagement), "--dry-run", "--audit-dir", str(audit_dir)]
        assert runner.invoke(app, args).exit_code == 0
        assert runner.invoke(app, [*args, "--operator", "alice"]).exit_code == 0
        first, second = (r["data"] for r in audit_records(audit_dir / "LAB-2026-001.jsonl"))
        if sys.platform == "win32":
            assert first["os_user"] == "unknown"
        else:
            assert first["os_user"] == f"uid:{os.getuid()}"
        assert first["operator"] == first["os_user"]
        assert second["os_user"] == first["os_user"]
        assert second["operator"] == "alice"

    def test_os_user_on_posix_is_the_numeric_id(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # The target runtime is Linux; this branch is simulated where the tests
        # run on Windows. The kernel's id cannot be renamed by a variable.
        monkeypatch.setattr("sussus.cli.main.sys.platform", "linux")
        monkeypatch.setattr("sussus.cli.main.os.getuid", lambda: 1234, raising=False)
        for name in ("LOGNAME", "USER", "LNAME", "USERNAME"):
            monkeypatch.setenv(name, "someone-else")
        assert _os_user() == "uid:1234"

    @pytest.mark.parametrize(
        ("uid", "sudo_user", "sudo_uid", "expected"),
        [
            # The home-network scan read "Performed by: uid:0" (2026-12-05).
            (0, "alice", "1000", "uid:0 (sudo from alice, uid:1000)"),
            (0, None, None, "uid:0"),  # root itself, not through sudo
            (0, "ser dnos<b>", "1000", "uid:0"),  # not a plain account name
            (0, "alice", "\uff11\uff10\uff10\uff10", "uid:0"),  # fullwidth, not ASCII
            (1234, "alice", "1000", "uid:1234"),  # only root's environment is sudo's
        ],
    )
    def test_os_user_under_sudo_names_the_caller_beside_root(
        self,
        monkeypatch: pytest.MonkeyPatch,
        uid: int,
        sudo_user: str | None,
        sudo_uid: str | None,
        expected: str,
    ) -> None:
        monkeypatch.setattr("sussus.cli.main.sys.platform", "linux")
        monkeypatch.setattr("sussus.cli.main.os.getuid", lambda: uid, raising=False)
        for name, value in (("SUDO_USER", sudo_user), ("SUDO_UID", sudo_uid)):
            if value is None:
                monkeypatch.delenv(name, raising=False)
            else:
                monkeypatch.setenv(name, value)
        assert _os_user() == expected

    def test_no_network_address_refuses_the_scan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # After a reboot WSL fell back to "networkingMode None" (2026-12-05): only
        # loopback, so a scan would have reported "0 hosts up" like a real result.
        monkeypatch.setattr("sussus.service.scan.local_addresses", frozenset)
        audit_dir = tmp_path / "audit"
        result = runner.invoke(
            app,
            ["scan", str(write_engagement(tmp_path)), "--dry-run", "--audit-dir", str(audit_dir)],
        )
        assert_clean_error(result, "no network address")
        assert not audit_dir.exists()

    def test_no_network_address_is_fine_for_a_loopback_scope(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("sussus.service.scan.local_addresses", frozenset)
        engagement = write_engagement(tmp_path, include=["127.0.0.1"], exclude=[])
        args = ["scan", str(engagement), "--dry-run", "--audit-dir", str(tmp_path / "audit")]
        assert runner.invoke(app, args).exit_code == 0

    def test_operator_with_non_utf8_bytes_is_recorded(self, tmp_path: Path) -> None:
        # Linux hands a non-UTF-8 argv byte to Python as a lone surrogate.
        engagement = write_engagement(tmp_path)
        audit_dir = tmp_path / "audit"
        result = runner.invoke(
            app,
            [
                "scan",
                str(engagement),
                "--dry-run",
                "--operator",
                "ol\udce5",
                "--audit-dir",
                str(audit_dir),
            ],
        )
        assert result.exit_code == 0, result.output
        log = audit_dir / "LAB-2026-001.jsonl"
        assert verify_audit_log(log).ok
        assert json.loads(log.read_bytes())["data"]["operator"] == "ol\udce5"


def _drop(*path: str) -> Callable[[dict[str, Any]], None]:
    def edit(data: dict[str, Any]) -> None:
        node = data
        for key in path[:-1]:
            node = node[key]
        del node[path[-1]]

    return edit


def _set(value: object, *path: str) -> Callable[[dict[str, Any]], None]:
    def edit(data: dict[str, Any]) -> None:
        node = data
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value

    return edit


# Engagement files that parse as YAML but must not authorise anything, and the
# words the error has to contain.
BAD_CONTENT: dict[str, Callable[[dict[str, Any]], None]] = {
    "no authoriser": _drop("engagement", "authorized_by"),
    "blank authoriser": _set(" ", "engagement", "authorized_by", "name"),
    "no agreement reference": _drop("engagement", "agreement_ref"),
    "public without allow_public": _set(["10.20.0.1", "8.8.8.8"], "scope", "include"),
    "large public range": lambda data: data["scope"].update(
        include=["8.0.0.0/16"], allow_public=True
    ),
    "window ends before it starts": _set(
        {"start": "2026-12-06T06:00:00+00:00", "end": "2026-12-05T18:00:00+00:00"},
        "engagement",
        "window",
    ),
}
BAD_CONTENT_SAYS = {
    "no authoriser": "authorized_by",
    "blank authoriser": "name",
    "no agreement reference": "agreement_ref",
    "public without allow_public": "allow_public",
    "large public range": "allow_large_public_ranges",
    "window ends before it starts": "after",
}


class TestCliErrors:
    """Every expected failure ends as ``error: ...`` with exit code 2, never a traceback."""

    @staticmethod
    def bad_engagement(tmp_path: Path, kind: str) -> Path:
        path = tmp_path / "engagement.yaml"
        if kind == "directory":
            path.mkdir()
        elif kind == "not UTF-8":
            path.write_bytes(b"engagement:\n  id: \xff\xfe\n")
        elif kind == "nested too deeply":
            # A line each: on one line PyYAML's scanner alone takes most of a second.
            path.write_bytes(b"a: " + b"[\n" * 5000 + b"]" * 5000 + b"\n")
        elif kind == "empty":
            path.write_bytes(b"")
        elif kind == "YAML syntax error":
            path.write_bytes(b"engagement: [unclosed\n")
        elif kind == "duplicate key":
            text = yaml.safe_dump(engagement_dict(["10.20.0.0/29"]))
            path.write_text(text + "scope: {include: [10.99.0.0/16]}\n", encoding="utf-8")
        elif kind == "merge key":
            path.write_bytes(b"base: &b {include: [10.20.0.1]}\nscope:\n  <<: *b\n")
        elif kind == "python tag":
            path.write_bytes(b"engagement: !!python/object/apply:os.system ['true']\n")
        elif kind in BAD_CONTENT:
            data = engagement_dict(["10.20.0.0/29"])
            BAD_CONTENT[kind](data)
            path.write_text(yaml.safe_dump(data), encoding="utf-8")
        return path

    @pytest.mark.parametrize(
        "kind",
        [
            "missing",
            "directory",
            "not UTF-8",
            "nested too deeply",
            "empty",
            "YAML syntax error",
            "duplicate key",
            "merge key",
            "python tag",
            *BAD_CONTENT,
        ],
    )
    @pytest.mark.parametrize(
        "command",
        [
            ["scope", "validate"],
            ["scan", "--dry-run"],
            ["scan", "--confirm-authorization", "LAB-2026-001"],
            ["scan", "--confirm-authorization", "LAB-2026-001", "--resume", "abc"],
            ["report"],
            ["diff"],
        ],
        ids=["validate", "dry-run", "scan", "resume", "report", "diff"],
    )
    def test_unusable_engagement_file(
        self, tmp_path: Path, command: list[str], kind: str, no_network: list[str]
    ) -> None:
        path = self.bad_engagement(tmp_path, kind)
        audit_dir, data_dir = tmp_path / "audit", tmp_path / "data"
        verb = 2 if command[0] == "scope" else 1
        args = [*command[:verb], str(path), *command[verb:]]
        if command[0] == "scan":
            args += ["--audit-dir", str(audit_dir), "--engine", "connect"]
        if command[0] in ("scan", "report", "diff"):
            args += ["--data-dir", str(data_dir)]
        result = runner.invoke(app, args)
        assert_clean_error(result, "engagement.yaml")
        assert BAD_CONTENT_SAYS.get(kind, "") in result.stderr
        assert result.stdout == ""
        assert not audit_dir.exists()
        assert not data_dir.exists()
        assert no_network == []

    @pytest.mark.parametrize(
        "kind",
        ["directory is a file", "log is a directory", "damaged", "nested too deeply", "in use"],
    )
    def test_dry_run_prints_no_plan_when_the_audit_record_cannot_be_written(
        self, tmp_path: Path, kind: str
    ) -> None:
        engagement = write_engagement(tmp_path)
        audit_dir = tmp_path / "audit"
        log = audit_dir / "LAB-2026-001.jsonl"
        args = ["scan", str(engagement), "--dry-run", "--audit-dir", str(audit_dir)]
        if kind == "directory is a file":
            audit_dir.write_text("not a directory", encoding="utf-8")
        elif kind == "log is a directory":
            log.mkdir(parents=True)
        elif kind == "damaged":
            audit_dir.mkdir()
            log.write_bytes(b"not an audit record\n")
        elif kind == "nested too deeply":
            audit_dir.mkdir()
            log.write_bytes(b"[" * 200_000 + b"\n")

        if kind == "in use":
            with AuditLog(log):
                result = runner.invoke(app, args)
        else:
            result = runner.invoke(app, args)
        assert_clean_error(result, "cannot write audit log")
        # The plan is only shown once the dry run is on record.
        assert result.stdout == ""

    def test_dry_run_refuses_when_own_addresses_cannot_be_listed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The plan must not be built without the scanner's own addresses: they
        # are what keeps the scanner from listing itself as a target.
        def unreadable() -> NoReturn:
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr("sussus.service.scan.local_addresses", unreadable)
        audit_dir = tmp_path / "audit"
        result = runner.invoke(
            app,
            ["scan", str(write_engagement(tmp_path)), "--dry-run", "--audit-dir", str(audit_dir)],
        )
        assert_clean_error(result, "network addresses")
        assert result.stdout == ""
        assert not audit_dir.exists()

    def test_audit_verify_unreadable_or_damaged_log(self, tmp_path: Path) -> None:
        assert_clean_error(
            runner.invoke(app, ["audit", "verify", str(tmp_path / "missing.jsonl")]), "cannot read"
        )
        assert_clean_error(runner.invoke(app, ["audit", "verify", str(tmp_path)]), "cannot read")
        deep = tmp_path / "deep.jsonl"
        deep.write_bytes(b"[" * 200_000 + b"\n")
        assert_clean_error(runner.invoke(app, ["audit", "verify", str(deep)]), "deep.jsonl")
        binary = tmp_path / "binary.jsonl"
        binary.write_bytes(b"\xff\xfe\x00\n")
        assert_clean_error(runner.invoke(app, ["audit", "verify", str(binary)]), "binary.jsonl")

    def test_output_that_the_terminal_encoding_cannot_represent(self, tmp_path: Path) -> None:
        # Redirected output on Windows uses the ANSI code page: a client name
        # outside it used to end the command with UnicodeEncodeError after the
        # audit record had already been written.
        data = engagement_dict(["10.20.0.0/30"])
        data["engagement"]["client"] = "Łódź Sp."
        engagement = tmp_path / "engagement.yaml"
        engagement.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
        ansi_runner = CliRunner(charset="cp1252")

        result = ansi_runner.invoke(app, ["scope", "validate", str(engagement)])
        assert result.exit_code == 0, repr(result.exception)
        assert "OK: engagement file is valid." in result.stdout
        result = ansi_runner.invoke(
            app, ["scan", str(engagement), "--dry-run", "--audit-dir", str(tmp_path / "audit")]
        )
        assert result.exit_code == 0, repr(result.exception)
        assert "DRY RUN" in result.stdout


class TestAuditHead:
    """The head (record count, last hash) is shown so it can be kept off the scan host."""

    @staticmethod
    def dry_run(tmp_path: Path, *extra: str) -> Result:
        engagement = write_engagement(tmp_path)
        result = runner.invoke(
            app,
            ["scan", str(engagement), "--dry-run", "--audit-dir", str(tmp_path / "audit"), *extra],
        )
        assert result.exit_code == 0, result.output
        return result

    def test_dry_run_prints_audit_log_and_head(self, tmp_path: Path) -> None:
        result = self.dry_run(tmp_path)
        log = tmp_path / "audit" / "LAB-2026-001.jsonl"
        head = verify_audit_log(log)
        assert head.records == 1
        assert f"Audit log  : {log}" in result.stdout
        assert f"Audit head : 1 record(s), last hash {head.last_hash}" in result.stdout
        assert "outside the scan host" in result.stdout
        assert f"--expect-records 1 --expect-hash {head.last_hash}" in result.stdout

    @pytest.mark.parametrize("directory", ["audit", "my audit", "r&d", "o'brien"])
    def test_printed_verify_command_works_as_printed(self, tmp_path: Path, directory: str) -> None:
        # The operator is told to keep this line and run it later. With a space
        # in the path it used to fall apart into two arguments.
        result = runner.invoke(
            app,
            [
                "scan",
                str(write_engagement(tmp_path)),
                "--dry-run",
                "--audit-dir",
                str(tmp_path / directory),
            ],
        )
        assert result.exit_code == 0, result.output
        command = result.stdout.split("Check it later with: ", 1)[1].splitlines()[0]
        assert command.startswith("sussus audit verify ")
        # Through the platform's shell (sh or cmd), which is what pasting does.
        entry = f'"{sys.executable}" -c "from sussus.cli.main import app; app()"'
        pasted = subprocess.run(
            command.replace("sussus", entry, 1), shell=True, capture_output=True, timeout=120
        )
        assert pasted.returncode == 0, pasted.stderr
        assert b"anchor matched" in pasted.stdout

    @pytest.mark.parametrize(
        "directory", ["audit", "my audit", "r&d", "o'brien", "a;b", "$HOME", "`id`", 'say "hi"']
    )
    def test_path_in_the_verify_command_is_one_sh_argument(
        self, monkeypatch: pytest.MonkeyPatch, directory: str
    ) -> None:
        # The quoting used on Linux, checked against sh's rules also where the
        # tests run on Windows (the test above only reaches the local shell).
        monkeypatch.setattr("sussus.cli.main.sys.platform", "linux")
        path = Path("base") / directory / "LAB-2026-001.jsonl"
        assert shlex.split(_shell_argument(path)) == [str(path)]

    def test_dry_run_json_keeps_stdout_machine_readable(self, tmp_path: Path) -> None:
        result = self.dry_run(tmp_path, "--json")
        log = tmp_path / "audit" / "LAB-2026-001.jsonl"
        assert json.loads(result.stdout)["engagement_id"] == "LAB-2026-001"
        assert f"Audit log  : {log}" in result.stderr
        assert verify_audit_log(log).last_hash in result.stderr

    def test_audit_verify_prints_head_and_says_when_it_is_not_anchored(
        self, tmp_path: Path
    ) -> None:
        self.dry_run(tmp_path)
        self.dry_run(tmp_path)
        log = tmp_path / "audit" / "LAB-2026-001.jsonl"
        head = verify_audit_log(log)
        result = runner.invoke(app, ["audit", "verify", str(log)])
        assert result.exit_code == 0, result.output
        assert f"head: 2 {head.last_hash}" in result.stdout
        assert "outside the scan host" in result.stdout
        # OK must not read as "nothing was removed".
        assert "not anchored" in result.stderr

    def test_audit_verify_checks_a_head_kept_elsewhere(self, tmp_path: Path) -> None:
        self.dry_run(tmp_path)
        self.dry_run(tmp_path)
        log = tmp_path / "audit" / "LAB-2026-001.jsonl"
        head = verify_audit_log(log)
        anchor = ["--expect-records", str(head.records), "--expect-hash", head.last_hash]

        result = runner.invoke(app, ["audit", "verify", str(log), *anchor])
        assert result.exit_code == 0, result.output
        assert "not anchored" not in result.output
        # An upper-case copy of the hash is the same hash.
        upper = ["--expect-records", "2", "--expect-hash", head.last_hash.upper()]
        assert runner.invoke(app, ["audit", "verify", str(log), *upper]).exit_code == 0

        # The log may grow after the head was noted.
        self.dry_run(tmp_path)
        assert runner.invoke(app, ["audit", "verify", str(log), *anchor]).exit_code == 0

        # Cutting the tail leaves a valid chain; only the stored head shows it.
        first_line = log.read_bytes().splitlines(keepends=True)[0]
        log.write_bytes(first_line)
        assert runner.invoke(app, ["audit", "verify", str(log)]).exit_code == 0
        assert_clean_error(runner.invoke(app, ["audit", "verify", str(log), *anchor]), log.name)

    def test_audit_verify_rejects_a_wrong_or_malformed_head(self, tmp_path: Path) -> None:
        self.dry_run(tmp_path)
        log = tmp_path / "audit" / "LAB-2026-001.jsonl"
        wrong = ["--expect-records", "1", "--expect-hash", "0" * 63 + "1"]
        assert_clean_error(runner.invoke(app, ["audit", "verify", str(log), *wrong]), log.name)
        malformed = ["--expect-records", "1", "--expect-hash", "not-a-hash"]
        assert_clean_error(runner.invoke(app, ["audit", "verify", str(log), *malformed]), log.name)
        # Count 0 with the all-zero start value would "match" any log at all.
        for count in ("0", "-1", "many"):
            head = ["--expect-records", count, "--expect-hash", "0" * 64]
            result = runner.invoke(app, ["audit", "verify", str(log), *head])
            assert result.exit_code == 2
            assert isinstance(result.exception, SystemExit)
            assert "anchor matched" not in result.output

    def test_audit_verify_uses_the_record_count_of_the_head(self, tmp_path: Path) -> None:
        self.dry_run(tmp_path)
        log = tmp_path / "audit" / "LAB-2026-001.jsonl"
        first = verify_audit_log(log).last_hash
        self.dry_run(tmp_path)
        second = verify_audit_log(log).last_hash
        # Both hashes are in the log, so only the count can decide these two:
        # more records than there are, and the right hash at the wrong position.
        beyond = ["--expect-records", "3", "--expect-hash", second]
        assert_clean_error(runner.invoke(app, ["audit", "verify", str(log), *beyond]), log.name)
        moved = ["--expect-records", "2", "--expect-hash", first]
        assert_clean_error(runner.invoke(app, ["audit", "verify", str(log), *moved]), log.name)

    def test_audit_verify_refuses_half_a_head(self, tmp_path: Path) -> None:
        self.dry_run(tmp_path)
        self.dry_run(tmp_path)
        log = tmp_path / "audit" / "LAB-2026-001.jsonl"
        last = verify_audit_log(log).last_hash
        log.write_bytes(log.read_bytes().splitlines(keepends=True)[0])  # tail removed: 2 -> 1
        # A count alone is met by any log that is long enough, and a hash alone
        # by the all-zero start of every chain: neither may end as "anchor matched".
        halves = (["--expect-records", "1"], ["--expect-hash", "0" * 64], ["--expect-hash", last])
        for half in halves:
            result = runner.invoke(app, ["audit", "verify", str(log), *half])
            assert_clean_error(result, "together")
            assert result.stdout == ""
        # With a count next to it the start value is the hash of no record.
        start = ["--expect-records", "1", "--expect-hash", "0" * 64]
        assert_clean_error(runner.invoke(app, ["audit", "verify", str(log), *start]), log.name)

    def test_audit_verify_rejects_an_emptied_log(self, tmp_path: Path) -> None:
        self.dry_run(tmp_path)
        log = tmp_path / "audit" / "LAB-2026-001.jsonl"
        log.write_bytes(b"")
        assert_clean_error(runner.invoke(app, ["audit", "verify", str(log)]), "empty")
