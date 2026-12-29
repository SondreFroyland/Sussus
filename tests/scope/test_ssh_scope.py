"""Authenticated SSH against a real asyncssh server on 127.0.0.1.

The server records what reaches it: every authentication attempt with the key
or password offered, every exec request with its command, whether a terminal
was asked for and which environment was sent. That is what the design
promises a target (docs/ssh-auth-scanning.md sections 4 and 5).
"""

from __future__ import annotations

import asyncio
import functools
import json
import struct
import sys
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import asyncssh
import pytest

from sussus.audit.log import AuditLog
from sussus.engagement.ssh import parse_host_key
from sussus.net import ssh as net_ssh
from sussus.net.backend import DryRunBackend, DryRunViolationError, LiveBackend
from sussus.net.guarded import GuardedNet
from sussus.net.ssh import (
    COMMANDS,
    Command,
    GuardedSsh,
    KnownHosts,
    SshAuth,
    SshFailure,
    agent_credential,
    load_key_file,
    open_ssh,
    password_credential,
    table_digest,
)
from sussus.ratelimit.limiter import RateLimiter
from sussus.scope.addresses import normalize_ip
from sussus.scope.guard import OutOfScopeError, PermitError, ScopeGuard
from tests.helpers import FakeBackend, FakeSshConnection, fast_limiter, make_guard

PASSWORD = "lab-only-Pa55word!"


@dataclass
class Seen:
    auth: list[tuple[str, str, str]] = field(default_factory=list)  # (method, user, detail)
    commands: list[str] = field(default_factory=list)
    terminals: list[str | None] = field(default_factory=list)
    envs: list[dict[Any, Any]] = field(default_factory=list)
    connections: int = 0
    client_versions: list[str] = field(default_factory=list)


@dataclass
class Lab:
    port: int
    host_key: asyncssh.SSHKey
    user_key: asyncssh.SSHKey
    seen: Seen
    output: bytes = b'ID=debian\nVERSION_ID="12"\n'
    errors: bytes = b""
    exit_status: int = 0
    login: str = ""  # "drop": close the connection at the user's key; "stall": never answer

    @property
    def host_line(self) -> str:
        return self.host_key.export_public_key().decode().strip()


@pytest.fixture
async def lab(request: pytest.FixtureRequest) -> AsyncIterator[Lab]:
    """An SSH server on 127.0.0.1; parametrize it (indirect) with the name it gives itself."""
    seen = Seen()
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    user_key = asyncssh.generate_private_key("ssh-ed25519")
    state = Lab(0, host_key, user_key, seen)

    class Server(asyncssh.SSHServer):
        def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
            seen.connections += 1
            self._conn = conn

        def begin_auth(self, username: str) -> bool:
            seen.client_versions.append(str(self._conn.get_extra_info("client_version")))
            return True

        def public_key_auth_supported(self) -> bool:
            return True

        async def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
            seen.auth.append(("publickey", username, key.get_fingerprint()))
            if state.login == "drop":
                self._conn.abort()
            if state.login == "stall":
                await asyncio.sleep(30)
            return key.public_data == user_key.public_data

        def password_auth_supported(self) -> bool:
            return True

        def validate_password(self, username: str, password: str) -> bool:
            seen.auth.append(("password", username, "right" if password == PASSWORD else "wrong"))
            return password == PASSWORD

        def kbdint_auth_supported(self) -> bool:
            return False

    async def handle(process: asyncssh.SSHServerProcess[bytes]) -> None:
        seen.commands.append(str(process.command))
        seen.terminals.append(process.get_terminal_type())
        seen.envs.append(dict(process.env))
        process.stdout.write(state.output)
        if state.errors:
            process.stderr.write(state.errors)
        process.exit(state.exit_status)

    server = await asyncssh.create_server(
        Server,
        "127.0.0.1",
        0,
        server_host_keys=[host_key],
        process_factory=handle,
        encoding=None,
        server_version=getattr(request, "param", ()),
    )
    state.port = server.sockets[0].getsockname()[1]
    try:
        yield state
    finally:
        server.close()
        await server.wait_closed()


def section(lab: Lab, **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "hosts": ["127.0.0.1"],
        "port": lab.port,
        "user": "sussus-scan",
        "credential": "ops",
        "host_keys": [lab.host_line],
    }
    entry.update(extra.pop("target", {}))
    return {"level": "inventory", "targets": [entry], **extra}


def guard_for(lab: Lab, **extra: Any) -> ScopeGuard:
    return make_guard(["127.0.0.1"], ssh=section(lab, **extra))


@pytest.fixture
def audit_path(tmp_path: Path) -> Iterator[Path]:
    yield tmp_path / "audit.jsonl"


def records(path: Path, event: str) -> list[dict[str, Any]]:
    out = []
    for line in path.read_text("utf-8").splitlines():
        rec = json.loads(line)
        if rec.get("event") == event:
            out.append(rec.get("data", rec))
    return out


def key_auth(lab: Lab) -> SshAuth:
    return SshAuth("ops", "key", "ssh-ed25519 test", key=lab.user_key)


def ssh_for(guard: ScopeGuard, audit: AuditLog | None, auth: SshAuth, **kw: Any) -> GuardedSsh:
    net = GuardedNet(guard, fast_limiter(), LiveBackend(guard), audit)
    return GuardedSsh(net, guard.engagement.ssh.plan(), {"ops": auth}, **kw)


async def test_key_login_runs_only_the_table_command(lab: Lab, audit_path: Path) -> None:
    guard = guard_for(lab)
    with AuditLog(audit_path) as audit:
        ssh = ssh_for(guard, audit, key_auth(lab))
        target = guard.engagement.ssh.targets[0]
        async with ssh.login("127.0.0.1", target) as session:
            out = await session.run("os-release")
    assert out.exit_status == 0
    assert out.stdout.startswith(b"ID=debian")
    assert lab.seen.commands == [COMMANDS["os-release"].text]
    assert lab.seen.terminals == [None]  # no PTY
    assert lab.seen.envs == [{}]  # no environment sent
    assert lab.seen.client_versions[0].startswith("SSH-2.0-Sussus_")
    # One identity: only the operator's key was ever offered.
    offered = {detail for method, _, detail in lab.seen.auth}
    assert offered == {lab.user_key.get_fingerprint()}
    assert {method for method, _, _ in lab.seen.auth} == {"publickey"}
    login = records(audit_path, "ssh_login")
    assert login[0]["result"] == "ok"
    assert login[0]["host_key"] == lab.host_key.get_fingerprint()
    assert records(audit_path, "ssh_command")[0]["command"] == "os-release"


async def test_host_in_scope_only_by_name_runs_commands() -> None:
    # Scope and ssh target list the name only; the address came from resolving it.
    # Every command re-authorises the address, with that name.
    lab_key = asyncssh.generate_private_key("ssh-ed25519")
    host_line = lab_key.export_public_key().decode().strip()
    entry = {"hosts": ["db1.lab.test"], "user": "u", "credential": "ops", "host_keys": [host_line]}
    guard = make_guard(["db1.lab.test"], ssh={"level": "inventory", "targets": [entry]})
    backend = FakeBackend()
    conn = FakeSshConnection({"os-release": b"ID=debian\n", "uname": b"Linux 6.1 x86_64\n"})
    backend.ssh_handler = lambda *_: conn
    auth = SshAuth("ops", "password", "password", password="x")
    net = GuardedNet(guard, fast_limiter(), backend)
    ssh = GuardedSsh(net, guard.engagement.ssh.plan(), {"ops": auth})
    target = guard.engagement.ssh.targets[0]
    with pytest.raises(OutOfScopeError):
        async with ssh.login("10.20.0.5", target):
            pass
    async with ssh.login("10.20.0.5", target, hostname="db1.lab.test") as session:
        await session.run("os-release")
        await session.run("uname")
    assert conn.ran == ["os-release", "uname"] and conn.closed


async def test_untrusted_host_key_sends_no_credential(lab: Lab, audit_path: Path) -> None:
    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    guard = guard_for(lab, target={"host_keys": [other.strip()]})
    with AuditLog(audit_path) as audit:
        ssh = ssh_for(guard, audit, key_auth(lab))
        with pytest.raises(SshFailure) as caught:
            async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]):
                pass
    assert caught.value.code == "host_key_mismatch"
    assert caught.value.detail == lab.host_key.get_fingerprint()
    assert lab.seen.auth == []
    assert records(audit_path, "ssh_login")[0]["offered"] == lab.host_key.get_fingerprint()


# Names seen on GitHub's Windows machines and in Microsoft's Server images.
WINDOWS_NAMES = ["OpenSSH_for_Windows_9.5", "OpenSSH_for_Windows_8.1 addendum"]


UBR = b"\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\r\n    UBR"


@pytest.mark.parametrize("lab", WINDOWS_NAMES, indirect=True)
@pytest.mark.parametrize("kind", ["key", "password"])
async def test_a_windows_server_gets_only_windows_commands(
    lab: Lab, audit_path: Path, kind: str
) -> None:
    lab.output = UBR
    guard = guard_for(lab, level="config", sudo=True)
    auth = key_auth(lab) if kind == "key" else password_credential("ops", PASSWORD)
    posix = [c.id for c in COMMANDS.values() if c.platform == "posix"]
    windows = [c.id for c in COMMANDS.values() if c.platform == "windows"]
    with AuditLog(audit_path) as audit:
        async with ssh_for(guard, audit, auth).login(
            "127.0.0.1", guard.engagement.ssh.targets[0]
        ) as session:
            assert session.platform == "windows"
            for command in posix:
                with pytest.raises(SshFailure, match="is not for a windows server"):
                    await session.run(command)
            for command in windows:
                assert (await session.run(command)).stdout == UBR
    assert len(windows) == 24 and lab.seen.commands == [COMMANDS[c].text for c in windows]
    assert all(c.startswith("C:\\Windows\\System32\\reg.exe query ") for c in lab.seen.commands)
    assert records(audit_path, "ssh_login")[0]["platform"] == "windows"
    assert [r["command"] for r in records(audit_path, "ssh_command")] == windows


@pytest.mark.parametrize("lab", WINDOWS_NAMES[:1], indirect=True)
async def test_an_untrusted_key_is_refused_before_a_windows_login(lab: Lab) -> None:
    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    guard = guard_for(lab, target={"host_keys": [other.strip()]})
    with pytest.raises(SshFailure, match="host_key_mismatch"):
        async with ssh_for(guard, None, key_auth(lab)).login(
            "127.0.0.1", guard.engagement.ssh.targets[0]
        ):
            pass
    assert lab.seen.auth == []


# Windows drops the connection when the key is right and the account may not log on
# (measured: disabled, expired, network logon denied); the same drop from another
# server says nothing about an account.
@pytest.mark.parametrize(
    ("lab", "result"),
    [(WINDOWS_NAMES[0], "account_refused"), ("OpenSSH_9.6p1", "protocol_error")],
    indirect=["lab"],
)
async def test_a_connection_dropped_during_the_login(
    lab: Lab, audit_path: Path, result: str
) -> None:
    lab.login = "drop"
    guard = guard_for(lab)
    with AuditLog(audit_path) as audit, pytest.raises(SshFailure) as caught:
        async with ssh_for(guard, audit, key_auth(lab)).login(
            "127.0.0.1", guard.engagement.ssh.targets[0]
        ):
            pass
    assert caught.value.code == result
    assert lab.seen.connections == 1 and lab.seen.commands == []  # not retried
    platform = "windows" if result == "account_refused" else "posix"
    assert caught.value.platform == platform
    assert [(r["result"], r["platform"]) for r in records(audit_path, "ssh_login")] == [
        (result, platform)
    ]


@pytest.mark.parametrize("lab", WINDOWS_NAMES[:1], indirect=True)
async def test_a_wrong_key_at_a_windows_server_is_an_authentication_failure(lab: Lab) -> None:
    guard = guard_for(lab)
    other = SshAuth("ops", "key", "x", key=asyncssh.generate_private_key("ssh-ed25519"))
    with pytest.raises(SshFailure, match="auth_failed"):
        async with ssh_for(guard, None, other).login("127.0.0.1", guard.engagement.ssh.targets[0]):
            pass


@pytest.mark.parametrize("lab", WINDOWS_NAMES[:1], indirect=True)
async def test_a_windows_login_that_never_ends_is_a_timeout(lab: Lab) -> None:
    lab.login = "stall"
    guard = guard_for(lab)
    permit = guard.authorize(normalize_ip("127.0.0.1"), lab.port, "tcp")
    login = guard.authorize_login(permit, "sussus-scan", "ops")
    trusted = guard.engagement.ssh.targets[0].host_keys
    with pytest.raises(SshFailure) as caught:
        await open_ssh(permit, login, key_auth(lab), trusted, connect_timeout=5, login_timeout=0.3)
    assert caught.value.code == "timeout"


@pytest.mark.parametrize("lab", ["OpenSSH_9.6p1 Ubuntu-3ubuntu13.14"], indirect=True)
async def test_a_server_of_another_name_gets_no_windows_command(lab: Lab) -> None:
    guard = guard_for(lab)
    async with ssh_for(guard, None, key_auth(lab)).login(
        "127.0.0.1", guard.engagement.ssh.targets[0]
    ) as session:
        assert session.platform == "posix"
        with pytest.raises(SshFailure, match="win-build is not for a posix server"):
            await session.run("win-build")
        await session.run("os-release")
    assert lab.seen.commands == [COMMANDS["os-release"].text]


async def test_no_trusted_key_means_no_connection(lab: Lab, tmp_path: Path) -> None:
    known = tmp_path / "known_hosts"
    known.write_text("10.9.9.9 " + lab.host_line + "\n")
    guard = guard_for(lab, target={"host_keys": []}, known_hosts=str(known))
    ssh = ssh_for(guard, None, key_auth(lab), known_hosts=KnownHosts.read(known))
    with pytest.raises(SshFailure, match="host_key_unknown"):
        async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]):
            pass
    assert lab.seen.connections == 0


async def test_known_hosts_entry_is_trusted(lab: Lab, tmp_path: Path) -> None:
    known = tmp_path / "known_hosts"
    known.write_text(f"[127.0.0.1]:{lab.port} {lab.host_line}\n")
    guard = guard_for(lab, target={"host_keys": []}, known_hosts=str(known))
    ssh = ssh_for(guard, None, key_auth(lab), known_hosts=KnownHosts.read(known))
    async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]) as session:
        assert session.host_key == lab.host_key.get_fingerprint()


async def test_wrong_password_is_one_attempt_and_final(lab: Lab, audit_path: Path) -> None:
    guard = guard_for(lab, target={"credential": "ops"})
    with AuditLog(audit_path) as audit:
        ssh = ssh_for(guard, audit, password_credential("ops", "wrong-password"))
        target = guard.engagement.ssh.targets[0]
        with pytest.raises(SshFailure, match="auth_failed"):
            async with ssh.login("127.0.0.1", target):
                pass
        assert lab.seen.auth == [("password", "sussus-scan", "wrong")]
        # A second login to the same host in the same scan is refused before
        # any traffic, whatever the credential.
        with pytest.raises(SshFailure, match="refused"):
            async with ssh.login("127.0.0.1", target):
                pass
    assert lab.seen.connections == 1
    text = "".join(json.dumps(r) for r in records(audit_path, "ssh_login"))
    assert "wrong-password" not in text and PASSWORD not in text


async def test_right_password_logs_in(lab: Lab) -> None:
    guard = guard_for(lab)
    ssh = ssh_for(guard, None, password_credential("ops", PASSWORD))
    async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]) as session:
        await session.run("uname")
    assert [m for m, _, _ in lab.seen.auth] == ["password"]


# -- an ssh-agent ---------------------------------------------------------------------

LIST_KEYS, SIGN = 11, 13  # what a client asks an agent


def ssh_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


@dataclass
class Agent:
    """The part of ssh-agent a login uses: list the keys, sign with one of them."""

    keys: list[asyncssh.SSHKey] = field(default_factory=list)
    requests: list[int] = field(default_factory=list)  # message types, in order
    mute: bool = False  # take the connection and the requests, never answer

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while head := await reader.read(4):
                request = await reader.readexactly(int.from_bytes(head))
                self.requests.append(request[0])
                if self.mute:
                    continue
                writer.write(ssh_string(self.answer(request)))
        finally:
            writer.close()

    def answer(self, request: bytes) -> bytes:
        if request[0] == LIST_KEYS:
            listed = [ssh_string(k.public_data) + ssh_string(b"a comment") for k in self.keys]
            return b"\x0c" + struct.pack(">I", len(listed)) + b"".join(listed)
        assert request[0] == SIGN
        size = int.from_bytes(request[1:5])
        blob, rest = request[5 : 5 + size], request[5 + size :]
        data = rest[4 : 4 + int.from_bytes(rest[:4])]
        (key,) = [k for k in self.keys if k.public_data == blob]
        return b"\x0e" + ssh_string(key.sign(data, key.algorithm))


@pytest.fixture
async def agent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Agent]:
    if sys.platform == "win32":
        pytest.skip("no Unix sockets in asyncio")
    state = Agent()
    path = str(tmp_path / "agent.sock")
    server = await asyncio.start_unix_server(state.serve, path)
    monkeypatch.setenv("SSH_AUTH_SOCK", path)
    try:
        yield state
    finally:
        server.close()


@pytest.mark.parametrize("lab", ["OpenSSH_9.6p1 Ubuntu-3ubuntu13.14"], indirect=True)
async def test_agent_login_offers_only_the_chosen_key(
    lab: Lab, agent: Agent, audit_path: Path
) -> None:
    agent.keys = [asyncssh.generate_private_key("ssh-ed25519"), lab.user_key]
    chosen = lab.user_key.get_fingerprint()
    guard = guard_for(lab)
    with AuditLog(audit_path) as audit:
        ssh = ssh_for(guard, audit, agent_credential("ops", chosen))
        async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]) as session:
            await session.run("os-release")
    assert lab.seen.commands == [COMMANDS["os-release"].text]
    assert {(method, detail) for method, _, detail in lab.seen.auth} == {("publickey", chosen)}
    assert agent.requests == [LIST_KEYS, SIGN]
    (login,) = records(audit_path, "ssh_login")
    assert login["result"] == "ok" and login["identity"] == f"agent {chosen}"


async def test_agent_without_the_key_sends_no_credential(
    lab: Lab, agent: Agent, audit_path: Path
) -> None:
    # The server would accept the key the agent does hold: it is not the one named.
    agent.keys = [lab.user_key]
    wanted = asyncssh.generate_private_key("ssh-ed25519").get_fingerprint()
    guard = guard_for(lab)
    with AuditLog(audit_path) as audit:
        ssh = ssh_for(guard, audit, agent_credential("ops", wanted))
        with pytest.raises(SshFailure, match="credential_unavailable"):
            async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]):
                pass
    assert lab.seen.auth == [] and agent.requests == [LIST_KEYS]
    assert [r["result"] for r in records(audit_path, "ssh_login")] == ["credential_unavailable"]


async def test_agent_that_never_answers_does_not_hold_the_scan(
    lab: Lab, agent: Agent, audit_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent.mute = True
    monkeypatch.setattr(net_ssh, "AGENT_TIMEOUT", 0.3)
    guard = guard_for(lab)
    with AuditLog(audit_path) as audit:
        ssh = ssh_for(guard, audit, agent_credential("ops", lab.user_key.get_fingerprint()))
        with pytest.raises(SshFailure, match="credential_unavailable"):
            async with (
                asyncio.timeout(5),
                ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]),
            ):
                pass
    assert lab.seen.auth == [] and agent.requests == [LIST_KEYS]
    assert [r["result"] for r in records(audit_path, "ssh_login")] == ["credential_unavailable"]


@pytest.mark.parametrize("lab", ["OpenSSH_for_Windows_9.5"], indirect=True)
async def test_agent_login_to_a_windows_server(lab: Lab, agent: Agent, audit_path: Path) -> None:
    agent.keys = [asyncssh.generate_private_key("ssh-ed25519"), lab.user_key]
    chosen = lab.user_key.get_fingerprint()
    guard = guard_for(lab)
    with AuditLog(audit_path) as audit:
        ssh = ssh_for(guard, audit, agent_credential("ops", chosen))
        async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]) as session:
            assert session.platform == "windows"
            await session.run("win-build")
    assert lab.seen.commands == [COMMANDS["win-build"].text]
    assert {(method, detail) for method, _, detail in lab.seen.auth} == {("publickey", chosen)}
    assert agent.requests == [LIST_KEYS, SIGN]
    assert [r["result"] for r in records(audit_path, "ssh_login")] == ["ok"]


# -- a login that gets no answer --------------------------------------------------------


@pytest.mark.parametrize(
    ("greeting", "closes", "result"),
    [
        (b"", False, "timeout"),
        (b"SSH-2.0-OpenSSH_9.6\r\n", False, "timeout"),  # a name, then no key exchange
        (b"", True, "protocol_error"),  # an answer of a kind: the host did not hang
    ],
)
async def test_a_login_that_hangs_is_a_timeout(
    monkeypatch: pytest.MonkeyPatch, audit_path: Path, greeting: bytes, closes: bool, result: str
) -> None:
    hung_up = asyncio.Event()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(greeting)
        await reader.readline()  # the client's name
        if not closes:
            await reader.read()  # until the client gives up
            hung_up.set()
        writer.close()

    monkeypatch.setattr(net_ssh, "open_ssh", functools.partial(net_ssh.open_ssh, login_timeout=0.3))
    user_key = asyncssh.generate_private_key("ssh-ed25519")
    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        lab = Lab(server.sockets[0].getsockname()[1], user_key, user_key, Seen())
        guard = guard_for(lab)
        limiter = RateLimiter(
            global_rps=1000, per_host_rps=1000, per_host_concurrency=4,
            failure_threshold=1, max_trips=0,
        )  # fmt: skip
        with AuditLog(audit_path) as audit:
            net = GuardedNet(guard, limiter, LiveBackend(guard), audit)
            ssh = GuardedSsh(net, guard.engagement.ssh.plan(), {"ops": key_auth(lab)})
            with pytest.raises(SshFailure) as caught:
                async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]):
                    pass
        if not closes:
            await asyncio.wait_for(hung_up.wait(), 5)  # the connection is not left open
    assert caught.value.code == result
    assert [r["result"] for r in records(audit_path, "ssh_login")] == [result]
    assert limiter.is_degraded("127.0.0.1") is (result == "timeout")


async def test_level_and_unknown_commands_are_refused(lab: Lab) -> None:
    guard = guard_for(lab)
    ssh = ssh_for(guard, None, key_auth(lab))
    async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]) as session:
        with pytest.raises(SshFailure, match="needs level config"):
            await session.run("sshd-config")
        with pytest.raises(SshFailure, match="unknown command"):
            await session.run("rm -rf /")
        # A Command equal to a table entry but not the entry itself never runs.
        forged = Command("uname", "inventory", "touch /tmp/x")
        with pytest.raises(SshFailure, match="not a command from the table"):
            await session._conn.run(forged, 5, 1024)
    assert lab.seen.commands == []


async def test_sudo_commands_need_the_sudo_switch(lab: Lab) -> None:
    guard = guard_for(lab, level="config")
    ssh = ssh_for(guard, None, key_auth(lab))
    async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]) as session:
        for command in ("sshd-effective", "sudoers"):
            with pytest.raises(SshFailure, match=r"needs ssh\.sudo"):
                await session.run(command)
    assert lab.seen.commands == []


@pytest.mark.parametrize(
    ("command", "status", "errors", "refused"),
    [
        ("sshd-effective", 1, b"sudo: a password is required\n", True),
        ("sudoers", 1, b"sudo: a password is required\n", True),
        # sshd's own failure, sudo missing, success: not a refusal by sudo
        ("sshd-effective", 255, b"/etc/ssh/sshd_config line 3: Bad\n", False),
        ("sshd-effective", 127, b"sh: 1: sudo: not found\n", False),
        ("sshd-effective", 0, b"sudo: unable to resolve host x\n", False),
        # a command that is not a sudo command is never flagged
        ("uname", 1, b"sudo: a password is required\n", False),
    ],
)  # fmt: skip
async def test_sudo_refusal_is_one_flag(
    lab: Lab, audit_path: Path, command: str, status: int, errors: bytes, refused: bool
) -> None:
    lab.errors, lab.exit_status = errors, status
    guard = guard_for(lab, level="config", sudo=True)
    with AuditLog(audit_path) as audit:
        ssh = ssh_for(guard, audit, key_auth(lab))
        async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]) as session:
            out = await session.run(command)
    assert out.exit_status == status and out.sudo_refused is refused
    (rec,) = records(audit_path, "ssh_command")
    assert rec.get("sudo_refused", False) is refused
    assert "password" not in json.dumps(rec)  # stderr itself is never kept
    if command != "uname":
        assert lab.seen.commands[0].startswith("sudo -n /usr/")


@pytest.mark.parametrize("lab", ["OpenSSH_for_Windows_9.5"], indirect=True)
async def test_an_error_text_leaves_as_a_number(lab: Lab, audit_path: Path) -> None:
    """The texts are in the host's language and can name what the account may not see. Only
    which of the login's different texts it was leaves ``net/ssh.py``."""
    absent, refused = "ERREUR : clé introuvable\r\n".encode(), b"ERREUR : Acc\xe8s refus\xe9.\r\n"
    # A text that is only partly read cannot be compared.
    texts = [b"", absent, refused, absent, b"x" * (net_ssh.STDERR_CAP + 1), refused, b""]
    lab.output, lab.exit_status = b"", 1
    seen = []
    with AuditLog(audit_path) as audit:
        for _ in range(2):  # the numbers belong to one login
            guard = guard_for(lab, level="config")
            ssh = ssh_for(guard, audit, key_auth(lab))
            async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]) as session:
                for text in texts:
                    lab.errors = text
                    out = await session.run("win-lsa-protection")
                    assert (out.exit_status, out.stdout) == (1, b"")
                    assert "ERREUR" not in repr(out)
                    seen.append(out.error_text)
    assert seen == [0, 1, 2, 1, None, 2, 0] * 2
    assert not any("ERREUR" in json.dumps(r) for r in records(audit_path, "ssh_command"))


async def test_output_is_capped(lab: Lab) -> None:
    lab.output = b"x" * 200_000
    guard = guard_for(lab)
    ssh = ssh_for(guard, None, key_auth(lab))
    async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]) as session:
        out = await session.run("os-release")  # capped at 64 KiB by the table
    assert out.truncated and len(out.stdout) == 64 * 1024 and out.exit_status is None


async def test_home_ssh_directory_and_config_are_never_read(
    lab: Lab, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A default key the server would accept, and a config that would redirect.
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    lab.user_key.write_private_key(str(home / ".ssh" / "id_ed25519"))
    (home / ".ssh" / "config").write_text("Host *\n  User root\n  ProxyCommand false\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    guard = guard_for(lab)
    other = SshAuth("ops", "key", "x", key=asyncssh.generate_private_key("ssh-ed25519"))
    ssh = ssh_for(guard, None, other)
    with pytest.raises(SshFailure, match="auth_failed"):
        async with ssh.login("127.0.0.1", guard.engagement.ssh.targets[0]):
            pass
    users = {user for _, user, _ in lab.seen.auth}
    offered = {detail for _, _, detail in lab.seen.auth}
    assert users == {"sussus-scan"}  # not the config's root
    assert lab.user_key.get_fingerprint() not in offered  # the ~/.ssh key never offered


async def test_host_not_listed_gets_no_login(lab: Lab) -> None:
    guard = make_guard(["127.0.0.0/30"], ssh=section(lab))
    net = GuardedNet(guard, fast_limiter(), FakeBackend(), None)
    ssh = GuardedSsh(net, guard.engagement.ssh.plan(), {"ops": key_auth(lab)})
    with pytest.raises(SshFailure, match="no ssh target lists this host"):
        async with ssh.login("127.0.0.2", guard.engagement.ssh.targets[0]):
            pass
    with pytest.raises(OutOfScopeError):
        async with ssh.login("127.0.0.9", guard.engagement.ssh.targets[0]):
            pass


def one_target() -> dict[str, Any]:
    key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
    return {
        "level": "inventory",
        "targets": [
            {"hosts": ["10.20.0.10"], "user": "scan", "credential": "a", "host_keys": [key]}
        ],
    }


async def test_login_permit_checks() -> None:
    config = one_target()
    guard = make_guard(["10.20.0.0/24"], ssh=config)
    permit = guard.authorize(normalize_ip("10.20.0.10"), 22, "tcp")
    with pytest.raises(PermitError, match="another port, account or credential"):
        guard.authorize_login(permit, "scan", "b")
    login = guard.authorize_login(permit, "scan", "a")
    guard.verify_login(login, permit)
    with pytest.raises(PermitError, match="already permitted"):
        guard.authorize_login(permit, "scan", "a")
    other = guard.authorize(normalize_ip("10.20.0.11"), 22, "tcp")
    with pytest.raises(PermitError, match="another host"):
        guard.verify_login(login, other)
    forged = type(login)(login.ip, login.port, "root", login.credential, login.expires_at,
                         login.engagement_sha256, login.tag)  # fmt: skip
    with pytest.raises(PermitError, match="not issued"):
        guard.verify_login(forged, permit)
    # A guard of another scan (another key) does not accept it either.
    again = make_guard(["10.20.0.0/24"], ssh=config)
    with pytest.raises(PermitError):
        again.verify_login(login, again.authorize(normalize_ip("10.20.0.10"), 22, "tcp"))


async def test_dry_run_backend_cannot_log_in() -> None:
    guard = make_guard(["10.20.0.0/24"], ssh=one_target())
    net = GuardedNet(guard, fast_limiter(), DryRunBackend(), None)
    auth = SshAuth("a", "key", "x", key=asyncssh.generate_private_key("ssh-ed25519"))
    ssh = GuardedSsh(net, guard.engagement.ssh.plan(), {"a": auth})
    with pytest.raises(DryRunViolationError):
        async with ssh.login("10.20.0.10", guard.engagement.ssh.targets[0]):
            pass


def test_key_file_loading(tmp_path: Path) -> None:
    key = asyncssh.generate_private_key("ssh-ed25519")
    plain = tmp_path / "plain"
    key.write_private_key(str(plain))
    loaded = load_key_file("ops", plain, None)
    assert loaded.kind == "key" and loaded.label.startswith("ssh-ed25519 SHA256:")
    locked = tmp_path / "locked"
    key.write_private_key(str(locked), passphrase="open sesame", rounds=16, ignore_few_rounds=True)
    with pytest.raises(ValueError, match="passphrase") as caught:
        load_key_file("ops", locked, None)
    assert getattr(caught.value, "needs_passphrase", False)
    assert load_key_file("ops", locked, "open sesame").label == loaded.label
    (tmp_path / "junk").write_text("not a key")
    with pytest.raises(ValueError, match="not a private key"):
        load_key_file("ops", tmp_path / "junk", None)


def test_host_key_lines_round_trip() -> None:
    key = asyncssh.generate_private_key("ssh-ed25519")
    line = key.export_public_key().decode()
    assert parse_host_key(line).fingerprint == key.get_fingerprint()


def test_command_table_is_pinned() -> None:
    # Changing a command is a reviewed design decision (docs section 5.2):
    # update the digest only together with the design document.
    assert table_digest() == "91143b4aaef9507223753544f8dc43b39bd6f11d0a02f22c1a812e9c27dbba42"


async def test_host_key_fetch_is_guarded_and_audited(tmp_path: Path) -> None:
    guard = make_guard(["10.20.0.0/24"])
    backend = FakeBackend()
    key_line = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    backend.host_key = parse_host_key(key_line)
    path = tmp_path / "audit.jsonl"
    with AuditLog(path) as audit:
        net = GuardedNet(guard, fast_limiter(), backend, audit)
        with pytest.raises(OutOfScopeError):
            await net.ssh_host_key("10.30.0.5", 22)
        assert backend.contacted_hosts == set()
        key = await net.ssh_host_key("10.20.0.5", 2222)
        with pytest.raises(DryRunViolationError):
            await DryRunBackend().ssh_host_key(guard.authorize("10.20.0.5", 22), 1.0)
    assert key == backend.host_key
    assert backend.contacted_hosts == {"10.20.0.5"}
    (record,) = records(path, "ssh_host_key")
    assert record == {
        "ip": "10.20.0.5", "port": 2222, "type": "ssh-ed25519", "fingerprint": key.fingerprint
    }  # fmt: skip
