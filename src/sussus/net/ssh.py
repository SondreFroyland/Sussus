"""Authenticated SSH (docs/ssh-auth-scanning.md): the only code that logs in.

Three barriers, each in one place:

* ``COMMANDS`` is the whole list of what may run on a target: constant
  strings, chosen by id, level and platform. Nothing from the target or the
  operator is ever put into one. The live connection runs only an object that *is* an
  entry of this table (identity, not equality), so a command built anywhere
  else is refused. ``tests/unit/test_ssh_net.py`` pins the table by hash.
* A login needs a :class:`~sussus.scope.guard.LoginPermit` (one per host per
  scan) beside the TCP permit, and exactly one identity: one key, one agent
  key chosen by fingerprint, or one password. Nothing is read from
  ``~/.ssh`` or an OpenSSH config, no other agent key is offered, and an
  authentication failure is final for the scan.
* The host key is checked against the engagement's pins and the known_hosts
  file before any credential is sent. There is no accept-any mode.

A server that names itself OpenSSH for Windows gets only the commands marked
``windows``, and no other server gets those (docs/ssh-windows.md 3.1).

Every failure leaves this module as a fixed reason code (:data:`REASONS`):
asyncssh's own messages can quote paths, key comments or server banners, so
they never reach a log, the store or the audit.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import os
import socket
import warnings
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, Literal, Protocol

from cryptography.utils import CryptographyDeprecationWarning

with warnings.catch_warnings():
    # asyncssh still names DSA types at import; Sussus never uses DSA keys, and
    # the warning would otherwise be printed by every command of the CLI.
    warnings.simplefilter("ignore", CryptographyDeprecationWarning)
    import asyncssh

from sussus import __version__
from sussus.engagement.ssh import (
    HostKey,
    SshLevel,
    SshPlan,
    SshPlatform,
    SshTarget,
    level_rank,
    parse_host_key,
)
from sussus.net.guarded import GuardedNet
from sussus.scope.addresses import IPAddress
from sussus.scope.guard import LoginPermit, Permit, PermitError

CLIENT_VERSION = f"Sussus_{__version__} authorized-security-scan"
STDERR_CAP = 64 * 1024
# sudo's own messages start so (seen: "sudo: a password is required");
# docs/data-sources.md, "sudo, sshd -T and cvtsudoers".
SUDO_PREFIX = b"sudo: "
LOGIN_TIMEOUT = 30.0
AGENT_TIMEOUT = 10.0  # to list the agent's keys; signing counts in the login's time
MAX_KNOWN_HOSTS = 4 * 1024 * 1024
MAX_KEY_FILE = 64 * 1024
# How Microsoft's OpenSSH server starts its name; no setting removes it
# (docs/data-sources.md, "Windows over SSH").
WINDOWS_SERVER = "OpenSSH_for_Windows_"

REASONS: Final = frozenset(
    {
        "host_key_unknown",  # no pin and no known_hosts entry: nothing was sent
        "host_key_mismatch",  # the server's key is not a trusted one: no credential sent
        "auth_failed",
        "connect_failed",
        "timeout",
        "protocol_error",
        "credential_unavailable",  # the agent key was not in the agent
        "refused",  # no login permit (scope, window, a second attempt)
        # OpenSSH for Windows dropped the connection during the login: how it
        # turns away an account Windows itself does not let in.
        "account_refused",
    }
)


@dataclass(frozen=True, slots=True)
class Command:
    id: str
    level: SshLevel
    text: str
    max_output: int | None = None  # bytes kept; None: the engagement's limit
    # Runs as ``sudo -n`` and only with the plan's ``sudo`` switch (docs/ssh-sudo.md).
    sudo: bool = False
    platform: SshPlatform = "posix"  # the only kind of server that gets it


def _windows(command_id: str, key: str, search: str = "", max_output: int = 64 * 1024) -> Command:
    """``reg.exe query`` of one constant registry key (docs/ssh-windows.md 3.2): in the
    64-bit view, whatever shell the server starts."""
    text = rf"C:\Windows\System32\reg.exe query {key}{search} /reg:64"
    return Command(command_id, "inventory", text, max_output, platform="windows")


def _setting(command_id: str, key: str, value: str) -> Command:
    """One named value (docs/ssh-windows-config.md 3.1), never a whole key: the keys here
    hold a logon notice, the names of servers, and in one case a password."""
    text = rf"C:\Windows\System32\reg.exe query {key} /v {value} /reg:64"
    return Command(command_id, "config", text, 64 * 1024, platform="windows")


def _programs(command_id: str, value: str, view: str) -> Command:
    """One named value of every entry in Windows' list of installed programs
    (docs/ssh-windows-programs.md, section 3), never a whole entry: it can hold the name of
    the user who installed the program, a serial number and folders."""
    key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    text = rf"C:\Windows\System32\reg.exe query {key} /s /v {value} /reg:{view}"
    return Command(command_id, "inventory", text, 1024 * 1024, platform="windows")


_NT = r'"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"'
_CBS = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing"
_SYSTEM = r"HKLM\SYSTEM\CurrentControlSet"
_POLICY = r"HKLM\SOFTWARE\Policies\Microsoft"
_RDP = rf"{_SYSTEM}\Control\Terminal Server"
_RDP_POLICY = rf'"{_POLICY}\Windows NT\Terminal Services"'


def _table(*commands: Command) -> Mapping[str, Command]:
    return MappingProxyType({c.id: c for c in commands})


# The reviewed list. Changing it is a design decision (docs section 5.2).
COMMANDS: Final[Mapping[str, Command]] = _table(
    Command("os-release", "inventory", "cat /etc/os-release", 64 * 1024),
    Command("usr-os-release", "inventory", "cat /usr/lib/os-release", 64 * 1024),
    Command("uname", "inventory", "uname -s -r -m", 4 * 1024),
    Command(
        "dpkg",
        "inventory",
        "dpkg-query -W -f '${db:Status-Abbrev}\\t${binary:Package}\\t${Version}"
        "\\t${source:Package}\\t${source:Version}\\n'",
    ),
    Command(
        "rpm",
        "inventory",
        "rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}"
        "\\t%{SOURCERPM}\\n'",
    ),
    # Run only when the rpm list holds a module build (docs/ssh-rpm.md section 3):
    # rpm 4.11 (CentOS 7) refuses the whole query for the unknown tag.
    Command(
        "rpm-modules", "inventory", "rpm -qa --qf '%{NAME}\\t%{MODULARITYLABEL}\\n'", 1024 * 1024
    ),
    Command("apk", "inventory", "cat /lib/apk/db/installed"),
    Command("sshd-config", "config", "cat /etc/ssh/sshd_config", 1024 * 1024),
    Command(
        "sshd-config-d",
        "config",
        # Each readable drop-in after a marker line, in glob (sshd's) order; a
        # directory or file the account cannot read is named, so that "no
        # drop-ins" and "cannot see them" stay apart (docs/data-sources.md).
        "d=/etc/ssh/sshd_config.d; "
        'if [ -d "$d" ] && ! { [ -r "$d" ] && [ -x "$d" ]; }; '
        'then echo "#sussus-unreadable $d"; fi; '
        'for f in "$d"/*.conf; do if [ -f "$f" ]; then '
        'if [ -r "$f" ]; then echo "#sussus-file $f"; cat "$f"; echo; '
        'else echo "#sussus-unreadable $f"; fi; fi; done; true',
        1024 * 1024,
    ),
    Command(
        "world-writable",
        "config",
        "nice -n 19 find /etc /usr /bin /sbin -xdev "
        "\\( -type f -o -type d \\) -perm -0002 ! -perm -1000 -print0",
        256 * 1024,
    ),
    # docs/ssh-sudo.md: the target's sudoers rule names exactly these two texts
    # after "sudo -n "; no argument holds "," or "=", which a rule must escape.
    Command("sshd-effective", "config", "sudo -n /usr/sbin/sshd -T", 1024 * 1024, sudo=True),
    Command(
        "sudoers",
        "config",
        "sudo -n /usr/bin/cvtsudoers -f json /etc/sudoers",
        4 * 1024 * 1024,
        sudo=True,
    ),
    # docs/ssh-windows.md 3.2: named values and key names only. The whole
    # CurrentVersion key also holds the product key.
    _windows("win-build", _NT, " /v CurrentBuildNumber"),
    _windows("win-ubr", _NT, " /v UBR"),
    _windows("win-type", _NT, " /v InstallationType"),
    _windows("win-edition", _NT, " /v EditionID"),
    _windows("win-packages", rf'"{_CBS}\Packages"', " /f Package_for_ /k", 1024 * 1024),
    _windows(
        "win-dotnet",
        r'"HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"',
        " /v Release",
    ),
    _windows("win-openssh", rf'"{_CBS}\Packages"', " /f OpenSSH-Server-Package /k", 1024 * 1024),
    _windows("win-restart", rf'"{_CBS}\RebootPending"', "", 64 * 1024),
    # docs/ssh-windows-config.md 3.1: SMBv1, Remote Desktop's login first (NLA), and the
    # protection of the process that checks logins (LSA).
    _setting("win-smb1-driver", rf"{_SYSTEM}\Services\srv", "Start"),
    _setting("win-smb1", rf"{_SYSTEM}\Services\LanmanServer\Parameters", "SMB1"),
    _setting("win-smb-service", rf"{_SYSTEM}\Services\LanmanServer", "Start"),
    _setting("win-rdp", f'"{_RDP}"', "fDenyTSConnections"),
    _setting("win-rdp-policy", _RDP_POLICY, "fDenyTSConnections"),
    _setting("win-rdp-service", rf"{_SYSTEM}\Services\TermService", "Start"),
    _setting("win-nla", rf'"{_RDP}\WinStations\RDP-Tcp"', "UserAuthentication"),
    _setting("win-nla-policy", _RDP_POLICY, "UserAuthentication"),
    _setting("win-lsa-protection", rf"{_SYSTEM}\Control\Lsa", "RunAsPPL"),
    _setting("win-lsa-policy", rf"{_POLICY}\Windows\System", "RunAsPPL"),
    # Last in the login: Windows' own updates and settings are answered by then.
    _programs("win-programs-64", "DisplayName", "64"),
    _programs("win-versions-64", "DisplayVersion", "64"),
    _programs("win-programs-32", "DisplayName", "32"),
    _programs("win-versions-32", "DisplayVersion", "32"),
    # What the list does not show: the build of each instance of SQL Server, and Office's.
    _windows(
        "win-sql-builds",
        r'"HKLM\SOFTWARE\Microsoft\Microsoft SQL Server"',
        " /s /v PatchLevel",
        1024 * 1024,
    ),
    _windows(
        "win-office-build",
        r"HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Inventory",
        " /s /v OfficePackageVersion",
        64 * 1024,
    ),
)


def table_digest() -> str:
    """SHA-256 over the table, for the test that pins it."""
    text = "\n".join(
        f"{c.id}|{c.platform}|{c.level}|{c.max_output}|{c.text}" + ("|sudo" if c.sudo else "")
        for c in COMMANDS.values()
    )
    return hashlib.sha256(text.encode()).hexdigest()


class SshFailure(Exception):
    """A login or command failed. ``code`` is one of :data:`REASONS`; the
    message is fixed text, never the library's. ``platform`` is what the server's
    name said, when the login had begun."""

    platform: SshPlatform | None = None

    def __init__(self, code: str, detail: str = "") -> None:
        assert code in REASONS
        super().__init__(code if not detail else f"{code}: {detail}")
        self.code = code
        self.detail = detail


class SshCredentialError(ValueError):
    """A credential cannot be loaded. The message holds no secret and no path content."""


@dataclass(frozen=True, slots=True)
class SshAuth:
    """The one identity for the hosts of one credential name."""

    name: str
    kind: Literal["key", "agent", "password"]
    label: str  # "ssh-ed25519 SHA256:..." or "password": safe to record
    key: Any = field(default=None, repr=False)  # an asyncssh private key (kind "key")
    agent_fingerprint: str = ""  # kind "agent": the one agent key to offer
    password: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class CommandOutput:
    exit_status: int | None  # None when the channel closed without one
    stdout: bytes = field(repr=False)
    truncated: bool
    seconds: float
    # A sudo command that sudo itself refused (stderr began with "sudo: "). With
    # ``error_text`` this is all that is kept of stderr, which never leaves this module.
    sudo_refused: bool = False
    # Windows commands: which of the error texts seen in this login the command printed, as
    # a number from 1 (0: none). The texts are in the host's language, so they are compared
    # and not read (docs/ssh-windows-config.md 3.2). None: not kept, or not all of it came.
    error_text: int | None = None


class SshConnection(Protocol):
    host_key: str  # fingerprint of the key the server proved
    platform: SshPlatform

    async def run(self, command: Command, seconds: float, max_output: int) -> CommandOutput: ...

    async def close(self) -> None: ...


# -- credentials (composition root) ------------------------------------------------


def _fingerprint(key: Any) -> str:
    return str(key.get_fingerprint("sha256"))


def _agent_fingerprint(pair: Any) -> str:
    """The same for a key in an agent: asyncssh's object for one has only the public blob."""
    digest = hashlib.sha256(pair.key_public_data).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def load_key_file(name: str, path: Path, passphrase: str | None) -> SshAuth:
    """Load one private key. ``SshCredentialError`` with ``needs_passphrase`` set
    when the key is encrypted and no (or a wrong) passphrase was given."""
    try:
        if path.stat().st_size > MAX_KEY_FILE:
            raise SshCredentialError(f"credential {name}: the key file is too large")
        data = path.read_bytes()
    except OSError as exc:
        raise SshCredentialError(
            f"credential {name}: cannot read the key file ({exc.strerror or 'error'})"
        ) from None
    try:
        key = asyncssh.import_private_key(data, passphrase)
    except (asyncssh.KeyImportError, asyncssh.KeyEncryptionError, ValueError) as exc:
        # The library's text is read here to tell the cases apart, never passed on.
        text = str(exc).lower()
        encrypted = "passphrase" in text or "decrypt" in text or "encrypt" in text
        error = SshCredentialError(
            f"credential {name}: "
            + ("wrong or missing passphrase" if encrypted else "not a private key Sussus can read")
        )
        error.needs_passphrase = encrypted  # type: ignore[attr-defined]
        raise error from None
    return SshAuth(name, "key", f"{key.get_algorithm()} {_fingerprint(key)}", key=key)


def agent_credential(name: str, fingerprint: str) -> SshAuth:
    """An agent key chosen by fingerprint; fetched from the agent at each login."""
    return SshAuth(name, "agent", f"agent {fingerprint}", agent_fingerprint=fingerprint)


def password_credential(name: str, password: str) -> SshAuth:
    return SshAuth(name, "password", "password", password=password)


# -- the live connection (LiveBackend.ssh_connect) ------------------------------------


def _platform(conn: asyncssh.SSHClientConnection | None) -> SshPlatform:
    """What the name the server sent before the login says it is."""
    version = "" if conn is None else str(conn.get_extra_info("server_version") or "")
    name = version.split("-", 2)[-1]  # "SSH-2.0-<name>"
    return "windows" if name.startswith(WINDOWS_SERVER) else "posix"


class _Client(asyncssh.SSHClient):
    """Remembers the key a server offered when it was not trusted, and what kind of
    server the login began at (None: it did not begin)."""

    def __init__(self) -> None:
        self.offered = ""
        self.platform: SshPlatform | None = None
        self._conn: asyncssh.SSHClientConnection | None = None

    def connection_made(self, conn: asyncssh.SSHClientConnection) -> None:
        self._conn = conn

    def begin_auth(self, username: str) -> None:
        # Called when the host key is verified, before the user name is sent.
        self.platform = _platform(self._conn)

    def validate_host_public_key(self, host: str, addr: str, port: int, key: Any) -> bool:
        self.offered = _fingerprint(key)
        return False


class _LiveConnection:
    def __init__(self, conn: Any, host_key: str) -> None:
        self._conn = conn
        self.host_key = host_key
        self.platform = _platform(conn)
        self._error_texts: dict[bytes, int] = {}  # digest: its number in this login

    async def run(self, command: Command, seconds: float, max_output: int) -> CommandOutput:
        # Identity, not equality: only an object from the table itself runs.
        if COMMANDS.get(command.id) is not command:
            raise SshFailure("refused", "not a command from the table")
        loop = asyncio.get_running_loop()
        started = loop.time()
        kept = bytearray()
        truncated = False
        try:
            async with asyncio.timeout(seconds):
                process = await self._conn.create_process(
                    command.text,
                    stdin=asyncssh.DEVNULL,
                    encoding=None,
                    request_pty=False,
                    term_type=None,
                    env={},
                    send_env=(),
                )

                head = bytearray()
                digest = hashlib.sha256()
                printed = 0
                whole = False

                async def drain_stderr() -> None:
                    nonlocal printed, whole
                    while chunk := await process.stderr.read(65536):
                        if len(head) < len(SUDO_PREFIX):
                            head.extend(chunk[: len(SUDO_PREFIX) - len(head)])
                        digest.update(chunk)
                        printed += len(chunk)
                        if printed > STDERR_CAP:
                            return
                    whole = True

                stderr = asyncio.create_task(drain_stderr())
                try:
                    while chunk := await process.stdout.read(65536):
                        room = max_output - len(kept)
                        kept += chunk[:room]
                        if len(chunk) > room:
                            truncated = True
                            break
                    if truncated:
                        process.close()
                    else:
                        if command.sudo or command.platform == "windows":
                            # Both streams end together. The drain reads stderr first:
                            # ``wait`` takes what is left of it.
                            with contextlib.suppress(TimeoutError):
                                await asyncio.wait_for(asyncio.shield(stderr), 2)
                        await process.wait()
                finally:
                    stderr.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await stderr
        except TimeoutError:
            raise SshFailure("timeout", command.id) from None
        except (asyncssh.Error, OSError) as exc:
            raise SshFailure("protocol_error", f"{command.id}: {type(exc).__name__}") from None
        status = None if truncated else process.exit_status
        refused = command.sudo and status not in (None, 0) and bytes(head) == SUDO_PREFIX
        error_text = None
        if command.platform == "windows" and whole:
            known = self._error_texts
            error_text = known.setdefault(digest.digest(), len(known) + 1) if printed else 0
        return CommandOutput(
            status, bytes(kept), truncated, loop.time() - started, refused, error_text
        )

    async def close(self) -> None:
        self._conn.close()
        with contextlib.suppress(Exception):
            async with asyncio.timeout(5):
                await self._conn.wait_closed()


async def open_ssh(
    permit: Permit,
    login: LoginPermit,
    auth: SshAuth,
    trusted: tuple[HostKey, ...],
    *,
    connect_timeout: float,
    login_timeout: float = LOGIN_TIMEOUT,
) -> SshConnection:
    """Connect to the permit's IP literal and log in once. The caller has
    verified both permits; this only does the I/O."""
    if not trusted:
        # Never pass an empty trust list: asyncssh would read None as "accept any".
        raise SshFailure("host_key_unknown")
    keys = [asyncssh.import_public_key(k.line) for k in trusted]
    family = socket.AF_INET6 if permit.ip.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setblocking(False)
    loop = asyncio.get_running_loop()
    try:
        async with asyncio.timeout(connect_timeout):
            await loop.sock_connect(sock, (str(permit.ip), login.port))
    except TimeoutError:
        sock.close()
        raise SshFailure("timeout", "connect") from None
    except OSError as exc:
        sock.close()
        raise SshFailure("connect_failed", type(exc).__name__) from None

    client_keys: list[Any] | None = None
    agent: Any = None
    try:
        if auth.kind == "key":
            client_keys = [auth.key]
        elif auth.kind == "agent":
            agent_path = os.environ.get("SSH_AUTH_SOCK", "")
            if not agent_path:
                raise SshFailure("credential_unavailable", "SSH_AUTH_SOCK is not set")
            try:
                async with asyncio.timeout(AGENT_TIMEOUT):
                    agent = await asyncssh.connect_agent(agent_path)
                    offered = await agent.get_keys() if agent is not None else []
            except (asyncssh.Error, OSError, ValueError):  # TimeoutError is an OSError
                raise SshFailure("credential_unavailable", "the agent did not answer") from None
            chosen = [k for k in offered if _agent_fingerprint(k) == auth.agent_fingerprint]
            if len(chosen) != 1:
                raise SshFailure("credential_unavailable", "the agent does not hold the key")
            client_keys = chosen
    except BaseException:
        sock.close()
        if agent is not None:
            agent.close()
        raise

    client = _Client()
    options: dict[str, Any] = {
        # Nothing from ~/.ssh, an OpenSSH config, GSSAPI, X.509 or PKCS#11.
        "config": None,
        "known_hosts": (keys, [], []),
        "x509_trusted_certs": None,
        "x509_trusted_cert_paths": [],
        "gss_host": None,
        "gss_kex": False,
        "gss_auth": False,
        "host_based_auth": False,
        "client_host_keysign": False,
        "pkcs11_provider": None,
        "canonicalize_hostname": False,
        "proxy_command": None,
        # Exactly one identity, and one method for it.
        "username": login.user,
        "client_keys": client_keys,
        "passphrase": None,
        "ignore_encrypted": False,
        "agent_path": None,
        "agent_identities": None,
        "password": auth.password if auth.kind == "password" else None,
        "public_key_auth": auth.kind != "password",
        "password_auth": auth.kind == "password",
        "kbdint_auth": False,
        "preferred_auth": ["password"] if auth.kind == "password" else ["publickey"],
        # No forwarding, no terminal, no environment.
        "agent_forwarding": False,
        "x11_forwarding": False,
        "request_pty": False,
        "env": {},
        "send_env": (),
        "client_version": CLIENT_VERSION,
        "login_timeout": login_timeout,
        "keepalive_interval": 0,
    }
    try:
        # asyncssh's own login timer ends in a ConnectionLost, which reads like a
        # server that hung up. This one starts first, so a silent host is a timeout.
        async with asyncio.timeout(login_timeout):
            conn = await asyncssh.connect(sock=sock, client_factory=lambda: client, **options)
    except (asyncssh.Error, OSError, ValueError) as exc:  # TimeoutError is an OSError
        failure = _login_failure(exc, client)
        failure.platform = client.platform
        raise failure from None
    finally:
        if agent is not None:
            agent.close()
    host_key = conn.get_server_host_key()
    return _LiveConnection(conn, _fingerprint(host_key) if host_key is not None else "")


def _login_failure(exc: Exception, client: _Client) -> SshFailure:
    """What ``asyncssh.connect`` or the login timeout raised, as one of our results."""
    if isinstance(exc, asyncssh.HostKeyNotVerifiable):
        return SshFailure("host_key_mismatch", client.offered)
    if isinstance(exc, asyncssh.PermissionDenied):
        return SshFailure("auth_failed")
    if isinstance(exc, TimeoutError):
        return SshFailure("timeout", "login")
    if client.platform == "windows" and isinstance(exc, asyncssh.ConnectionLost | ConnectionError):
        return SshFailure("account_refused", "login")
    if isinstance(exc, asyncssh.Error):
        return SshFailure("protocol_error", type(exc).__name__)
    return SshFailure("connect_failed", type(exc).__name__)


async def fetch_host_key(permit: Permit, *, connect_timeout: float) -> HostKey:
    """Complete key exchange with the permit's IP literal and return the host
    key it offered. No authentication is attempted and no credential exists
    here; nothing is read from ~/.ssh or an OpenSSH config."""
    family = socket.AF_INET6 if permit.ip.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setblocking(False)
    loop = asyncio.get_running_loop()
    try:
        async with asyncio.timeout(connect_timeout):
            await loop.sock_connect(sock, (str(permit.ip), permit.port or 22))
    except TimeoutError:
        sock.close()
        raise SshFailure("timeout", "connect") from None
    except OSError as exc:
        sock.close()
        raise SshFailure("connect_failed", type(exc).__name__) from None
    try:
        options = asyncssh.SSHClientConnectionOptions(
            config=None,
            client_keys=None,
            agent_path=None,
            gss_host=None,
            gss_kex=False,
            gss_auth=False,
            pkcs11_provider=None,
            client_version=CLIENT_VERSION,
            connect_timeout=connect_timeout,
        )
        async with asyncio.timeout(LOGIN_TIMEOUT):
            key = await asyncssh.get_server_host_key(sock=sock, config=None, options=options)
    except TimeoutError:
        sock.close()
        raise SshFailure("timeout", "key exchange") from None
    except (asyncssh.Error, OSError, ValueError) as exc:
        sock.close()
        raise SshFailure("protocol_error", type(exc).__name__) from None
    if key is None:
        raise SshFailure("protocol_error", "no host key offered")
    try:
        return parse_host_key(key.export_public_key().decode("ascii"))
    except ValueError:
        raise SshFailure("protocol_error", "host key type not supported") from None


# -- known_hosts ------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class KnownHosts:
    """An OpenSSH known_hosts file, read once (its hash goes into ``scan_authorized``)."""

    sha256: str
    _parsed: Any = field(repr=False)

    @classmethod
    def read(cls, path: Path) -> KnownHosts:
        try:
            if path.stat().st_size > MAX_KNOWN_HOSTS:
                raise SshCredentialError("the known_hosts file is too large")
            data = path.read_bytes()
        except OSError as exc:
            raise SshCredentialError(
                f"cannot read the known_hosts file ({exc.strerror or 'error'})"
            ) from None
        try:
            parsed = asyncssh.import_known_hosts(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, asyncssh.Error):
            raise SshCredentialError("the known_hosts file cannot be read") from None
        return cls(hashlib.sha256(data).hexdigest(), parsed)

    def keys_for(self, ip: IPAddress, hostname: str | None, port: int) -> tuple[HostKey, ...]:
        """Plain host keys listed for the host (CA lines and revoked keys are not trusted)."""
        trusted, _, revoked, *_ = self._parsed.match(hostname or "", str(ip), port)
        found: list[HostKey] = []
        for key in trusted:
            if key in revoked:
                continue
            with contextlib.suppress(ValueError):
                found.append(parse_host_key(key.export_public_key().decode("ascii")))
        return tuple(found)


# -- the guarded entry point --------------------------------------------------------


class SshSession:
    """One logged-in host. The only thing it can do is run a table command."""

    def __init__(
        self,
        net: GuardedNet,
        conn: SshConnection,
        ip: str,
        port: int,
        hostname: str | None,
        plan: SshPlan,
        check: str,
    ) -> None:
        self._net = net
        self._conn = conn
        self._ip = ip
        self._port = port
        self._hostname = hostname
        self._plan = plan
        self._check = check
        self.host_key = conn.host_key
        self.platform = conn.platform

    async def run(self, command_id: str) -> CommandOutput:
        command = COMMANDS.get(command_id)
        if command is None:
            raise SshFailure("refused", f"unknown command {command_id[:40]!r}")
        if command.platform != self.platform:
            raise SshFailure("refused", f"{command.id} is not for a {self.platform} server")
        if level_rank(command.level) > level_rank(self._plan.level):
            raise SshFailure("refused", f"{command.id} needs level {command.level}")
        if command.sudo and not self._plan.sudo:
            raise SshFailure("refused", f"{command.id} needs ssh.sudo")
        # The window may close between commands: re-check the address (with the
        # listed name it came from, for a host in scope only through that name).
        self._net.guard.authorize(self._ip, self._port, "tcp", hostname=self._hostname)
        cap = command.max_output or self._plan.limits.max_output
        record: dict[str, Any] = {"ip": self._ip, "command": command.id, "check": self._check}
        try:
            output = await self._conn.run(command, self._plan.limits.command_timeout, cap)
        except SshFailure as exc:
            self._net.audit("ssh_command", {**record, "error": exc.code})
            raise
        self._net.audit(
            "ssh_command",
            {
                **record,
                "exit_status": output.exit_status,
                "bytes": len(output.stdout),
                "truncated": output.truncated,
                "seconds": round(output.seconds, 3),
                **({"sudo_refused": True} if output.sudo_refused else {}),
            },
        )
        return output


class GuardedSsh:
    """Logs in to hosts of the scan's SSH plan. Built by the composition roots
    only, with the credentials the operator supplied; the SSH stage sees it as
    its own ``Login`` protocol."""

    def __init__(
        self,
        net: GuardedNet,
        plan: SshPlan,
        credentials: Mapping[str, SshAuth],
        known_hosts: KnownHosts | None = None,
    ) -> None:
        self._net = net
        self._plan = plan
        self._credentials = dict(credentials)
        self._known_hosts = known_hosts

    @property
    def plan(self) -> SshPlan:
        return self._plan

    def identity(self, credential: str) -> str:
        """What may be recorded about a credential: key type and fingerprint, or "password"."""
        auth = self._credentials.get(credential)
        return "" if auth is None else auth.label

    def trusted_keys(
        self, target: SshTarget, ip: IPAddress, hostname: str | None
    ) -> tuple[HostKey, ...]:
        keys = list(target.host_keys)
        if self._known_hosts is not None:
            listed = self._known_hosts.keys_for(ip, hostname, target.port)
            keys += [k for k in listed if k not in keys]
        return tuple(keys)

    @asynccontextmanager
    async def login(
        self, ip: str | IPAddress, target: SshTarget, *, hostname: str | None = None
    ) -> AsyncIterator[SshSession]:
        """Log in once to ``ip`` as ``target`` says, or raise ``SshFailure``."""
        check = "ssh"
        permit = self._net.authorize(ip, target.port, "tcp", hostname=hostname)
        host = str(permit.ip)
        record: dict[str, Any] = {
            "ip": host,
            "port": target.port,
            "user": target.user,
            "credential": target.credential,
        }
        auth = self._credentials.get(target.credential)
        if auth is None:
            self._net.audit("ssh_login", {**record, "result": "credential_unavailable"})
            raise SshFailure("credential_unavailable", "no such credential")
        record["identity"] = auth.label
        trusted = self.trusted_keys(target, permit.ip, hostname)
        if not trusted:
            self._net.audit("ssh_login", {**record, "result": "host_key_unknown"})
            raise SshFailure("host_key_unknown")
        conn: SshConnection | None = None
        async with self._net.limiter.slot(host):
            permit = self._net.authorize(ip, target.port, "tcp", hostname=hostname)
            try:
                login = self._net.guard.authorize_login(permit, target.user, target.credential)
            except PermitError as exc:
                self._net.audit("ssh_login", {**record, "result": "refused", "reason": str(exc)})
                raise SshFailure("refused", str(exc)) from None
            try:
                conn = await self._net.ssh_connect(permit, login, auth, trusted)
            except SshFailure as exc:
                if exc.code in ("timeout", "connect_failed"):
                    self._net.limiter.record_failure(host)
                else:
                    self._net.limiter.record_success(host)
                extra = {"offered": exc.detail} if exc.code == "host_key_mismatch" else {}
                if exc.platform is not None:
                    extra["platform"] = exc.platform
                self._net.audit("ssh_login", {**record, "result": exc.code, **extra})
                raise
            self._net.limiter.record_success(host)
            self._net.audit(
                "ssh_login",
                {**record, "result": "ok", "host_key": conn.host_key, "platform": conn.platform},
            )
            try:
                yield SshSession(
                    self._net, conn, host, target.port, permit.hostname, self._plan, check
                )
            finally:
                await conn.close()
                self._net.audit("ssh_logout", {"ip": host})
