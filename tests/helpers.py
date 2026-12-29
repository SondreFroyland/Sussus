"""Shared test helpers. Nothing here ever touches the network."""

from __future__ import annotations

import hashlib
import inspect
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import yaml

from sussus.engagement.models import LoadedEngagement, parse_engagement
from sussus.engagement.ssh import HostKey, SshPlatform
from sussus.matching.distro import HostMatch
from sussus.net.backend import NmapCommand, ProcessResult, TcpStream
from sussus.net.guarded import GuardedNet
from sussus.net.session import TlsResult
from sussus.net.ssh import CommandOutput, SshAuth, SshConnection, SshFailure
from sussus.net.sync_client import (
    Download,
    SyncClient,
    SyncHttpError,
    SyncNotModified,
    SyncResponse,
)
from sussus.plugins.api import Plugin
from sussus.plugins.loader import BUILTIN_DIR, load_dir
from sussus.plugins.programs import ProgramCheck, ProgramSpec
from sussus.ratelimit.limiter import RateLimiter
from sussus.scope.addresses import IPAddress, normalize_ip
from sussus.scope.guard import LoginPermit, Permit, ScopeDecision, ScopeGuard
from sussus.ssh.inventory import LOGGED_IN
from sussus.store.db import EngagementStore

WINDOW_START = datetime(2026, 12, 5, 18, 0, tzinfo=UTC)
WINDOW_END = datetime(2026, 12, 6, 6, 0, tzinfo=UTC)
NOW = datetime(2026, 12, 5, 20, 0, tzinfo=UTC)

# For ``serve_forever``: ``shutdown()`` returns at the server's next poll, so with the
# default of 0.5 s every test with a loopback server waited up to that long at its end.
SERVER_POLL_S = 0.01
# For a scan of 127.0.0.1 in a test that is not about pacing. With the default limits
# such a scan mostly waits: 5 requests a second, and 2 s for a banner that a web server
# never sends (the read timeout caps it). Pacing is tested in test_ratelimit.py and
# test_connect_scanner.py; the CLI and the web UI each keep an end-to-end scan with the
# default limits (test_live_scan_end_to_end, test_start_scan_progress_and_report).
LOOPBACK_LIMITS: dict[str, float] = {"global_rps": 1000, "per_host_rps": 100, "read_timeout_s": 1}


def engagement_dict(
    include: Sequence[str],
    exclude: Sequence[str] = (),
    *,
    allow_public: bool = False,
    allow_large_public_ranges: bool = False,
    web: Mapping[str, Any] | None = None,
    ssh: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "engagement": {
            "id": "LAB-2026-001",
            "client": "Lab AS",
            "authorized_by": {"name": "Kari Nordmann", "role": "CISO", "contact": "kari@lab.test"},
            "agreement_ref": "SoW LAB-2026-001",
            "operator_contact": "security@scanner.test",
            "window": {"start": WINDOW_START.isoformat(), "end": WINDOW_END.isoformat()},
        },
        "scope": {
            "include": list(include),
            "exclude": list(exclude),
            "allow_public": allow_public,
            "allow_large_public_ranges": allow_large_public_ranges,
        },
    }
    if web is not None:
        data["web"] = dict(web)
    if ssh is not None:
        data["ssh"] = dict(ssh)
    return data


def load(
    include: Sequence[str],
    exclude: Sequence[str] = (),
    *,
    allow_public: bool = False,
    allow_large_public_ranges: bool = False,
    web: Mapping[str, Any] | None = None,
    ssh: Mapping[str, Any] | None = None,
) -> LoadedEngagement:
    data = engagement_dict(
        include,
        exclude,
        allow_public=allow_public,
        allow_large_public_ranges=allow_large_public_ranges,
        web=web,
        ssh=ssh,
    )
    return parse_engagement(yaml.safe_dump(data).encode(), Path("engagement.yaml"))


def make_guard(
    include: Sequence[str],
    exclude: Sequence[str] = (),
    *,
    allow_public: bool = False,
    now: datetime = NOW,
    own: Iterable[str] = (),
    decisions: list[ScopeDecision] | None = None,
    web: Mapping[str, Any] | None = None,
    ssh: Mapping[str, Any] | None = None,
) -> ScopeGuard:
    loaded = load(include, exclude, allow_public=allow_public, web=web, ssh=ssh)
    return ScopeGuard(
        loaded.engagement,
        loaded.sha256,
        own_addresses=[normalize_ip(a) for a in own],
        clock=lambda: now,
        on_decision=decisions.append if decisions is not None else None,
    )


class FakeBackend:
    """Records every attempted network action instead of performing it."""

    def __init__(
        self,
        dns: dict[str, list[str]] | None = None,
        handler: Callable[[httpx.Request], httpx.Response] | None = None,
    ) -> None:
        self.dns = dns or {}
        self.handler = handler or (lambda request: httpx.Response(200, text="ok"))
        self.http_requests: list[httpx.Request] = []
        self.tcp_connects: list[tuple[str, int | None]] = []
        self.lookups: list[str] = []
        self.tls_handshakes: list[tuple[str, int | None, str | None]] = []
        # Each entry: (options, targets) of one simulated Nmap run.
        self.nmap_runs: list[tuple[tuple[str, ...], tuple[str, ...]]] = []
        # Set to a function returning the XML Nmap would have printed.
        self.nmap_handler: Callable[[NmapCommand, tuple[str, ...]], ProcessResult] | None = None
        # Each entry: (ip, port, user, credential) of one attempted SSH login.
        self.ssh_logins: list[tuple[str, int | None, str, str]] = []
        # Set to a function returning the connection a login gets.
        self.ssh_handler: Callable[..., Any] | None = None
        # The key ``ssh_host_key`` offers (``sussus ssh fingerprints``).
        self.host_key: HostKey | None = None

    async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
        self.tcp_connects.append((str(permit.ip), permit.port))
        raise ConnectionRefusedError("fake backend")

    async def tls_handshake(
        self, permit: Permit, sni: str | None, handshake_timeout: float
    ) -> TlsResult:
        self.tls_handshakes.append((str(permit.ip), permit.port, sni))
        raise ConnectionRefusedError("fake backend")

    async def run_nmap(
        self,
        command: NmapCommand,
        permits: Sequence[Permit],
        run_timeout: float,
        on_output: Callable[[bytes], None] | None = None,
    ) -> ProcessResult:
        targets = tuple(str(p.ip) for p in permits)
        self.nmap_runs.append((command.options, targets))
        if self.nmap_handler is None:
            return ProcessResult(1, b"", b"fake backend: no nmap handler")
        result = self.nmap_handler(command, targets)
        if on_output is not None:
            on_output(result.stdout)
        return result

    async def ssh_connect(
        self,
        permit: Permit,
        login: LoginPermit,
        auth: SshAuth,
        trusted: tuple[HostKey, ...],
        connect_timeout: float,
    ) -> SshConnection:
        self.ssh_logins.append((str(permit.ip), permit.port, login.user, login.credential))
        if self.ssh_handler is None:
            raise SshFailure("connect_failed", "fake backend")
        result: SshConnection = self.ssh_handler(permit, login, auth, trusted)
        return result

    async def ssh_host_key(self, permit: Permit, connect_timeout: float) -> HostKey:
        self.ssh_logins.append((str(permit.ip), permit.port, "", ""))  # traffic, no login
        if self.host_key is None:
            raise SshFailure("connect_failed", "fake backend")
        return self.host_key

    async def resolve(self, hostname: str) -> list[IPAddress]:
        self.lookups.append(hostname)
        return [normalize_ip(a) for a in self.dns.get(hostname, [])]

    def http_transport(self) -> httpx.AsyncBaseTransport:
        def record(request: httpx.Request) -> httpx.Response:
            self.http_requests.append(request)
            return self.handler(request)

        return httpx.MockTransport(record)

    @property
    def contacted_hosts(self) -> set[str]:
        """Every IP that any traffic was addressed to."""
        return (
            {r.url.host for r in self.http_requests}
            | {ip for ip, _ in self.tcp_connects}
            | {ip for ip, _, _ in self.tls_handshakes}
            | {ip for _, targets in self.nmap_runs for ip in targets}
            | {ip for ip, _, _, _ in self.ssh_logins}
        )


class FakeSshConnection:
    """A logged-in host for FakeBackend: canned output per command id.

    ``outputs`` maps a command id to stdout (exit 0), to ``(exit status,
    stdout)``, to ``(exit status, stdout, True)`` for a sudo command sudo
    refused, to ``(exit status, stdout, stderr)`` (bytes: the connection numbers
    each different text, as the live one does), or to an ``SshFailure`` to raise. An
    unlisted command exits 127 with no output, as a shell does for a missing program.
    """

    def __init__(
        self,
        outputs: Mapping[str, Any],
        host_key: str = "SHA256:fake",
        platform: SshPlatform = "posix",
    ) -> None:
        self.outputs = dict(outputs)
        self.host_key = host_key
        self.platform = platform
        self.ran: list[str] = []
        self.closed = False
        self._error_texts: dict[bytes, int] = {}

    async def run(self, command: Any, seconds: float, max_output: int) -> CommandOutput:
        self.ran.append(command.id)
        value = self.outputs.get(command.id, (127, b""))
        if isinstance(value, SshFailure):
            raise value
        status, data, *more = (0, value) if isinstance(value, bytes) else value
        cut, number = len(data) > max_output, None
        if more and isinstance(more[0], bytes):
            text = more.pop(0)
            number = self._error_texts.setdefault(text, len(self._error_texts) + 1) if text else 0
        refused = bool(more and more[0])
        return CommandOutput(status, data[:max_output], cut, 0.01, refused, error_text=number)

    async def close(self) -> None:
        self.closed = True


# An SSH host record's ``matching`` when its packages were compared with advisories.
MATCHED = HostMatch(release="debian:12", data=True).record()


def match_packages(store: EngagementStore, scan_id: str) -> None:
    """What ``service.scan.finalize_findings`` adds to the SSH host records after a scan,
    with a database that has advisories for every host read to the end."""
    for record in store.ssh_hosts(scan_id):
        if record["status"] == LOGGED_IN:
            matching = MATCHED if record["inventory_complete"] else HostMatch().record()
            store.save_ssh_host(scan_id, record["host"], record | {"matching": matching})


def fast_limiter() -> RateLimiter:
    return RateLimiter(global_rps=1000, per_host_rps=1000, per_host_concurrency=4)


def make_net(guard: ScopeGuard, backend: FakeBackend) -> GuardedNet:
    return GuardedNet(guard, fast_limiter(), backend)


class FakeSyncClient(SyncClient):
    """Serves canned bodies for ``db sync`` adapters; records every request.

    ``routes`` maps a URL to bytes (status 200) or to (status, headers, bytes).
    An unknown URL answers 404, like a real server.
    """

    def __init__(
        self, routes: dict[str, bytes | tuple[int, dict[str, str], bytes]] | None = None
    ) -> None:
        self.routes = routes or {}
        self.requests: list[tuple[str, dict[str, str]]] = []

    def _lookup(self, url: str, headers: Mapping[str, str] | None) -> SyncResponse:
        self.requests.append((url, dict(headers or {})))
        entry = self.routes.get(url, (404, {}, b""))
        status, response_headers, body = entry if isinstance(entry, tuple) else (200, {}, entry)
        return SyncResponse(url, status, {k.lower(): v for k, v in response_headers.items()}, body)

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        max_bytes: int = 64 * 1024 * 1024,
    ) -> SyncResponse:
        response = self._lookup(url, headers)
        if len(response.body) > max_bytes:
            raise SyncHttpError(f"{url}: body larger than {max_bytes} bytes")
        return response

    def download(
        self,
        url: str,
        dest: Path,
        *,
        max_bytes: int,
        headers: Mapping[str, str] | None = None,
    ) -> Download:
        response = self._lookup(url, headers)
        if response.status == 304 and headers:
            raise SyncNotModified(f"{url}: not modified")
        if response.status != 200:
            raise SyncHttpError(f"{url}: HTTP {response.status}")
        if len(response.body) > max_bytes:
            raise SyncHttpError(f"{url}: body larger than {max_bytes} bytes")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(response.body)
        digest = hashlib.sha256(response.body).hexdigest()
        return Download(url, dest, len(response.body), digest, response.headers)

    def close(self) -> None:
        pass


def builtin_plugins(*patterns: str) -> dict[str, Plugin]:
    """Built-in plugins whose file name matches one of ``patterns`` (e.g. ``"tls_*.py"``)."""
    return {
        p.meta.id: p
        for p in load_dir(BUILTIN_DIR, trusted=True)
        if any(Path(inspect.getfile(type(p))).match(pattern) for pattern in patterns)
    }


def program_spec(**changes: Any) -> ProgramSpec:
    """A row for a check of a recognised web program (``sussus/plugins/programs.py``)."""
    text = "A long enough text about the check."
    row: dict[str, Any] = {
        "id": "example-no-login",
        "program": "Example",
        "name": "Example asks for no login",
        "severity": "critical",
        "cvss_v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "description": text,
        "remediation": text,
        "nb": {"name": "Example ber ikke om innlogging", "description": text, "remediation": text},
        "access": "open",
        "summary": "Example opens without a login.",
        "weak": ["has", "title", "Example"],
        "safe": ["has", "title", "Login"],
    }
    return ProgramSpec.model_validate(row | changes)


def program_check(**changes: Any) -> ProgramCheck:
    return ProgramCheck(program_spec(**changes))
