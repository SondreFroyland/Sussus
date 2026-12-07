"""Network backends: the only code that actually opens sockets.

``LiveBackend`` talks to the network. ``DryRunBackend`` raises on every call,
which is how ``--dry-run`` guarantees that not a single packet is sent: the
planning code runs against a backend that cannot do I/O.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import ssl
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

import httpx

from sussus.net.session import TlsResult
from sussus.scope.addresses import InvalidAddressError, IPAddress, normalize_ip
from sussus.scope.guard import LoginPermit, Permit, ScopeGuard

if TYPE_CHECKING:
    from sussus.engagement.ssh import HostKey
    from sussus.net.ssh import SshAuth, SshConnection

# Larger than any real scan of one batch; the XML parser has the same limit.
MAX_NMAP_OUTPUT = 64 * 1024 * 1024

type TcpStream = tuple[asyncio.StreamReader, asyncio.StreamWriter]
# Sees Nmap's stdout as it arrives (progress only; the result is ProcessResult).
type OutputListener = Callable[[bytes], None]


class DryRunViolationError(RuntimeError):
    """Something tried to do network I/O during a dry run. Always a bug."""


@dataclass(frozen=True, slots=True)
class NmapCommand:
    """An Nmap invocation without targets.

    Built only by ``sussus.net.nmap.build_command`` from an allow-list of
    options. Targets are never part of it: the backend appends the IP literals
    of the permits it is given, so Nmap can only be pointed at authorised
    addresses.
    """

    executable: str
    options: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ProcessResult:
    returncode: int
    stdout: bytes
    stderr: bytes


class NetBackend(Protocol):
    async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream: ...

    async def resolve(self, hostname: str) -> list[IPAddress]: ...

    async def tls_handshake(
        self, permit: Permit, sni: str | None, handshake_timeout: float
    ) -> TlsResult: ...

    def http_transport(self) -> httpx.AsyncBaseTransport: ...

    async def run_nmap(
        self,
        command: NmapCommand,
        permits: Sequence[Permit],
        run_timeout: float,
        on_output: OutputListener | None = None,
    ) -> ProcessResult: ...

    async def ssh_connect(
        self,
        permit: Permit,
        login: LoginPermit,
        auth: SshAuth,
        trusted: tuple[HostKey, ...],
        connect_timeout: float,
    ) -> SshConnection: ...

    async def ssh_host_key(self, permit: Permit, connect_timeout: float) -> HostKey: ...


async def _read_capped(
    stream: asyncio.StreamReader, limit: int, on_output: OutputListener | None = None
) -> bytes:
    """Read to EOF but keep at most ``limit`` bytes; the rest is discarded."""
    kept = bytearray()
    while chunk := await stream.read(65536):
        if on_output is not None and len(kept) < limit:
            try:
                on_output(chunk)
            except Exception:  # progress must never break a scan
                on_output = None
        if len(kept) < limit:
            kept += chunk[: limit - len(kept)]
    return bytes(kept)


async def _stop_process(process: asyncio.subprocess.Process) -> None:
    """Ask the process to exit, then make sure it is gone."""
    if process.returncode is not None:
        return
    with contextlib.suppress(ProcessLookupError):
        process.terminate()
    try:
        async with asyncio.timeout(5):
            await process.wait()
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            process.kill()
        await process.wait()


class LiveBackend:
    def __init__(self, guard: ScopeGuard) -> None:
        # The lowest layer checks permits itself, so a forged or expired one
        # fails here even if a caller skipped GuardedNet.
        self._guard = guard

    async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
        if permit.proto != "tcp" or permit.port is None:
            raise ValueError("permit is not for a TCP port")
        self._guard.verify(permit)
        async with asyncio.timeout(connect_timeout):
            # Connect to the authorised IP literal: no second DNS lookup can
            # send us somewhere else.
            return await asyncio.open_connection(str(permit.ip), permit.port)

    async def tls_handshake(
        self, permit: Permit, sni: str | None, handshake_timeout: float
    ) -> TlsResult:
        if permit.proto != "tcp" or permit.port is None:
            raise ValueError("permit is not for a TCP port")
        self._guard.verify(permit)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # We observe the server, we do not trust it: no verification, and no
        # local policy that would abort the handshake on a weak key or old
        # protocol before we can see it. Certificate checks are done on the DER.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        with contextlib.suppress(ssl.SSLError):
            # Anonymous suites excluded: a server preferring one would send no
            # certificate, and the certificate checks would silently see nothing.
            context.set_ciphers("ALL:!aNULL:@SECLEVEL=0")
        async with asyncio.timeout(handshake_timeout):
            # SNI only for a hostname from scope; an IP literal gets none.
            _, writer = await asyncio.open_connection(
                str(permit.ip), permit.port, ssl=context, server_hostname=sni or ""
            )
        try:
            tls = writer.get_extra_info("ssl_object")
            assert isinstance(tls, ssl.SSLObject)
            name, _, bits = tls.cipher() or ("", "", 0)
            return TlsResult(tls.version() or "", name, int(bits or 0), tls.getpeercert(True))
        finally:
            writer.close()
            with contextlib.suppress(OSError, ssl.SSLError, TimeoutError):
                async with asyncio.timeout(2):
                    await writer.wait_closed()

    async def resolve(self, hostname: str) -> list[IPAddress]:
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError):
            # UnicodeError: the IDNA encoder rejects empty or over-long labels.
            return []
        addresses: list[IPAddress] = []
        for info in infos:
            try:
                ip = normalize_ip(str(info[4][0]))
            except InvalidAddressError:
                continue  # e.g. link-local with a zone id
            if ip not in addresses:
                addresses.append(ip)
        return addresses

    def http_transport(self) -> httpx.AsyncBaseTransport:
        # Certificate verification is off on purpose: targets routinely have
        # expired or self-signed certificates, and those are reported as
        # findings by the TLS checks rather than aborting the scan.
        # No keep-alive: a pooled TLS connection would be reused for another
        # hostname on the same IP, i.e. sent with the wrong SNI.
        return httpx.AsyncHTTPTransport(
            verify=False,
            trust_env=False,
            retries=0,
            limits=httpx.Limits(max_keepalive_connections=0),
        )

    async def run_nmap(
        self,
        command: NmapCommand,
        permits: Sequence[Permit],
        run_timeout: float,
        on_output: OutputListener | None = None,
    ) -> ProcessResult:
        if not permits:
            raise ValueError("nmap needs at least one authorised target")
        # No shell, and the only positional arguments are authorised IP
        # literals. "--" is not used because Nmap does not treat it as an
        # end-of-options marker; an IP literal cannot be mistaken for an option.
        for permit in permits:
            self._guard.verify(permit)
        targets = [str(permit.ip) for permit in permits]
        process = await asyncio.create_subprocess_exec(
            command.executable,
            *command.options,
            *targets,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            async with asyncio.timeout(run_timeout):
                assert process.stdout is not None and process.stderr is not None
                # Bounded reads: a runaway Nmap must not exhaust our memory.
                stdout, stderr = await asyncio.gather(
                    _read_capped(process.stdout, MAX_NMAP_OUTPUT, on_output),
                    _read_capped(process.stderr, 64 * 1024),
                )
                await process.wait()
        finally:
            # Also runs on timeout and on cancellation (Ctrl+C): Nmap must
            # never be left scanning after Sussus has stopped.
            await asyncio.shield(_stop_process(process))
        return ProcessResult(process.returncode or 0, stdout, stderr)

    async def ssh_connect(
        self,
        permit: Permit,
        login: LoginPermit,
        auth: SshAuth,
        trusted: tuple[HostKey, ...],
        connect_timeout: float,
    ) -> SshConnection:
        if permit.proto != "tcp" or permit.port is None:
            raise ValueError("permit is not for a TCP port")
        self._guard.verify_login(login, permit)
        # Imported here: sussus.net.ssh builds on GuardedNet, which imports this module.
        from sussus.net.ssh import open_ssh

        return await open_ssh(permit, login, auth, trusted, connect_timeout=connect_timeout)

    async def ssh_host_key(self, permit: Permit, connect_timeout: float) -> HostKey:
        if permit.proto != "tcp" or permit.port is None:
            raise ValueError("permit is not for a TCP port")
        self._guard.verify(permit)
        from sussus.net.ssh import fetch_host_key

        return await fetch_host_key(permit, connect_timeout=connect_timeout)


class _RefusingTransport(httpx.AsyncBaseTransport):
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        raise DryRunViolationError(f"HTTP request to {request.url} attempted during dry run")


class DryRunBackend:
    async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
        raise DryRunViolationError(f"TCP connect to {permit.ip}:{permit.port} during dry run")

    async def resolve(self, hostname: str) -> list[IPAddress]:
        raise DryRunViolationError(f"DNS lookup of {hostname} during dry run")

    async def tls_handshake(
        self, permit: Permit, sni: str | None, handshake_timeout: float
    ) -> TlsResult:
        raise DryRunViolationError(f"TLS handshake with {permit.ip}:{permit.port} during dry run")

    def http_transport(self) -> httpx.AsyncBaseTransport:
        return _RefusingTransport()

    async def run_nmap(
        self,
        command: NmapCommand,
        permits: Sequence[Permit],
        run_timeout: float,
        on_output: OutputListener | None = None,
    ) -> ProcessResult:
        raise DryRunViolationError("Nmap run attempted during dry run")

    async def ssh_connect(
        self,
        permit: Permit,
        login: LoginPermit,
        auth: SshAuth,
        trusted: tuple[HostKey, ...],
        connect_timeout: float,
    ) -> SshConnection:
        raise DryRunViolationError(f"SSH login to {permit.ip}:{permit.port} during dry run")

    async def ssh_host_key(self, permit: Permit, connect_timeout: float) -> HostKey:
        raise DryRunViolationError(f"SSH key exchange with {permit.ip}:{permit.port} in dry run")
