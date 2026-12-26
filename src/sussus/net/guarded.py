"""Guarded network access: scope check, rate limit, audit, then I/O.

Everything above this layer (discovery, plugins) uses ``GuardedNet`` and never
sees a raw socket API.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

import httpx

from sussus.audit.log import AuditLog
from sussus.net.backend import NetBackend, NmapCommand, OutputListener, ProcessResult, TcpStream
from sussus.net.session import DEFAULT_READ_TIMEOUT, TcpSession, TlsResult
from sussus.ratelimit.limiter import RateLimiter
from sussus.scope.addresses import IPAddress
from sussus.scope.guard import LoginPermit, OutOfScopeError, Permit, Proto, Reason, ScopeGuard

if TYPE_CHECKING:
    from sussus.engagement.ssh import HostKey
    from sussus.net.ssh import SshAuth, SshConnection

WINDOW_REASONS = (Reason.DENIED_WINDOW_ENDED, Reason.DENIED_WINDOW_NOT_STARTED)


class UnresolvableHostError(Exception):
    """A hostname did not resolve to any usable address."""


class GuardedNet:
    def __init__(
        self,
        guard: ScopeGuard,
        limiter: RateLimiter,
        backend: NetBackend,
        audit: AuditLog | None = None,
        *,
        connect_timeout: float = 5.0,
    ) -> None:
        self.guard = guard
        self.limiter = limiter
        # Private on purpose: a backend does I/O for any permit, without rate
        # limit or audit. Everything outside this class goes through the methods.
        self._backend = backend
        self._audit = audit
        self._connect_timeout = connect_timeout

    def audit(self, event: str, data: Mapping[str, Any]) -> None:
        if self._audit is not None:
            self._audit.write(event, data)

    def _require_audit(self) -> None:
        # Rule 4: traffic that cannot be recorded is not sent.
        if self._audit is not None:
            self._audit.ensure_writable()

    def http_transport(self) -> httpx.AsyncBaseTransport:
        """Transport for ``GuardedHttpClient``, which wraps it in a permit check."""
        return self._backend.http_transport()

    def verify(self, permit: Permit) -> None:
        """Re-check a permit immediately before it is used."""
        self.guard.verify(permit)

    def in_scope(self, ip: str | IPAddress, *, hostname: str | None = None) -> bool:
        """Whether an address is in scope, ignoring the time window. Mints nothing."""
        return self.guard.check(ip, None, "tcp", hostname=hostname, ignore_window=True).allowed

    def authorize(
        self,
        ip: str | IPAddress,
        port: int | None,
        proto: Proto = "tcp",
        *,
        hostname: str | None = None,
    ) -> Permit:
        self._require_audit()
        return self.guard.authorize(ip, port, proto, hostname=hostname)

    async def authorize_hostname(
        self, hostname: str, port: int | None, proto: Proto = "tcp"
    ) -> list[Permit]:
        """Resolve ``hostname`` and authorise every address separately.

        Returns permits for the in-scope addresses. Raises ``OutOfScopeError``
        when the name resolves only to addresses outside scope.
        """
        # A DNS query is traffic too, and the name may come from a target (a
        # redirect). Only names listed in scope are ever sent to a resolver.
        self._require_audit()
        hostname = self.guard.authorize_lookup(hostname)
        addresses = await self._backend.resolve(hostname)
        self.audit("dns_resolve", {"hostname": hostname, "addresses": [str(a) for a in addresses]})
        if not addresses:
            raise UnresolvableHostError(hostname)
        permits: list[Permit] = []
        denial: OutOfScopeError | None = None
        for address in addresses:
            try:
                permits.append(self.guard.authorize(address, port, proto, hostname=hostname))
            except OutOfScopeError as exc:
                denial = denial or exc
        if not permits:
            assert denial is not None
            raise denial
        return permits

    async def run_nmap(
        self,
        command: NmapCommand,
        targets: Sequence[str | IPAddress],
        *,
        run_timeout: float,
        purpose: str = "",
        on_output: OutputListener | None = None,
        hostnames: Mapping[str, str] | None = None,
    ) -> ProcessResult:
        """Run Nmap against in-scope addresses only.

        Every target is authorised first. Out-of-scope targets are dropped
        (and reported by the guard); if none remain, ``OutOfScopeError`` is
        raised and Nmap is not started. ``hostnames`` gives, per address, the
        in-scope name it was resolved from; Nmap itself only gets addresses.
        """
        self._require_audit()
        permits: list[Permit] = []
        denial: OutOfScopeError | None = None
        for target in targets:
            try:
                name = (hostnames or {}).get(str(target))
                permits.append(self.guard.authorize(target, None, "tcp", hostname=name))
            except OutOfScopeError as exc:
                # A closed time window outranks other reasons: the caller
                # uses it to pause the whole scan.
                if denial is None or exc.decision.reason in WINDOW_REASONS:
                    denial = exc
        if not permits:
            if denial is not None:
                raise denial
            raise ValueError("no targets given")
        record: dict[str, Any] = {
            "purpose": purpose,
            "options": list(command.options),
            "targets": [str(p.ip) for p in permits],
        }
        self.audit("nmap_start", record)
        outcome: dict[str, Any] = {"error": "cancelled"}
        try:
            result = await self._backend.run_nmap(command, permits, run_timeout, on_output)
            outcome = {"returncode": result.returncode}
            return result
        except Exception as exc:
            outcome = {"error": type(exc).__name__}
            raise
        finally:
            # Every start has an end record, also on timeout and Ctrl+C.
            self.audit("nmap_exit", {**record, **outcome})

    async def ssh_connect(
        self,
        permit: Permit,
        login: LoginPermit,
        auth: SshAuth,
        trusted: tuple[HostKey, ...],
    ) -> SshConnection:
        """Log in over SSH. Only ``sussus.net.ssh.GuardedSsh`` calls this, inside
        the host's rate-limit slot, with the audit records around it."""
        self._require_audit()
        self.guard.verify_login(login, permit)
        return await self._backend.ssh_connect(permit, login, auth, trusted, self._connect_timeout)

    async def ssh_host_key(
        self, ip: str | IPAddress, port: int, *, hostname: str | None = None
    ) -> HostKey:
        """The host key an SSH server offers: key exchange only, no credential sent.
        Raises ``SshFailure`` (fixed reason codes) or ``OutOfScopeError``."""
        host = str(self.guard.authorize(ip, port, "tcp", hostname=hostname).ip)
        async with self.limiter.slot(host):
            self._require_audit()
            permit = self.guard.authorize(ip, port, "tcp", hostname=hostname)
            record: dict[str, Any] = {"ip": host, "port": port}
            try:
                key = await self._backend.ssh_host_key(permit, self._connect_timeout)
            except Exception as exc:
                code = getattr(exc, "code", type(exc).__name__)
                self.limiter.record_failure(host)
                self.audit("ssh_host_key", {**record, "error": code})
                raise
            self.limiter.record_success(host)
            self.audit("ssh_host_key", {**record, "type": key.type, "fingerprint": key.fingerprint})
            return key

    async def connect_tcp(
        self,
        ip: str | IPAddress,
        port: int,
        *,
        hostname: str | None = None,
        check: str = "",
    ) -> TcpStream:
        """Open a TCP connection to an in-scope address or raise ``OutOfScopeError``."""
        # Fail fast on out-of-scope targets, then authorise again once the
        # rate limiter lets us through: the wait can outlive a permit, and the
        # time window may have closed meanwhile.
        host = str(self.guard.authorize(ip, port, "tcp", hostname=hostname).ip)
        async with self.limiter.slot(host):
            self._require_audit()
            permit = self.guard.authorize(ip, port, "tcp", hostname=hostname)
            try:
                stream = await self._backend.open_tcp(permit, self._connect_timeout)
            except ConnectionRefusedError:
                # A refusal is a healthy answer ("port closed"), not a sign
                # that the host is struggling, so it must not trip the breaker.
                self.limiter.record_success(host)
                self.audit(
                    "tcp_connect", {"ip": host, "port": port, "check": check, "refused": True}
                )
                raise
            except (OSError, TimeoutError) as exc:
                self.limiter.record_failure(host)
                self.audit(
                    "tcp_connect",
                    {"ip": host, "port": port, "check": check, "error": type(exc).__name__},
                )
                raise
            self.limiter.record_success(host)
            self.audit("tcp_connect", {"ip": host, "port": port, "check": check, "ok": True})
            return stream

    @asynccontextmanager
    async def tcp_session(
        self,
        ip: str | IPAddress,
        port: int,
        *,
        hostname: str | None = None,
        check: str = "",
        read_timeout: float = DEFAULT_READ_TIMEOUT,
    ) -> AsyncIterator[TcpSession]:
        """A bounded TCP conversation for a check.

        Unlike :meth:`connect_tcp`, the per-host slot is held until the
        session ends, so ``per_host_concurrency`` limits open connections.
        """
        host = str(self.guard.authorize(ip, port, "tcp", hostname=hostname).ip)
        async with self.limiter.slot(host):
            self._require_audit()
            permit = self.guard.authorize(ip, port, "tcp", hostname=hostname)
            try:
                reader, writer = await self._backend.open_tcp(permit, self._connect_timeout)
            except ConnectionRefusedError:
                self.limiter.record_success(host)
                self.audit(
                    "tcp_session", {"ip": host, "port": port, "check": check, "refused": True}
                )
                raise
            except (OSError, TimeoutError) as exc:
                self.limiter.record_failure(host)
                self.audit(
                    "tcp_session",
                    {"ip": host, "port": port, "check": check, "error": type(exc).__name__},
                )
                raise
            self.limiter.record_success(host)
            session = TcpSession(reader, writer, read_timeout=read_timeout)
            try:
                yield session
            finally:
                await session.close()
                self.audit(
                    "tcp_session",
                    {
                        "ip": host,
                        "port": port,
                        "check": check,
                        "sent": session.sent,
                        "received": session.received,
                    },
                )

    async def tls_handshake(
        self,
        ip: str | IPAddress,
        port: int,
        *,
        hostname: str | None = None,
        check: str = "",
        handshake_timeout: float = 10.0,
    ) -> TlsResult:
        """Complete one TLS handshake and report what was negotiated."""
        host = str(self.guard.authorize(ip, port, "tcp", hostname=hostname).ip)
        async with self.limiter.slot(host):
            self._require_audit()
            permit = self.guard.authorize(ip, port, "tcp", hostname=hostname)
            record: dict[str, Any] = {"ip": host, "port": port, "check": check}
            try:
                result = await self._backend.tls_handshake(
                    permit, permit.hostname, handshake_timeout
                )
            except (OSError, TimeoutError) as exc:
                # A failed handshake is an answer, not a struggling host.
                self.limiter.record_success(host)
                self.audit("tls_handshake", {**record, "error": type(exc).__name__})
                raise
            self.limiter.record_success(host)
            self.audit("tls_handshake", {**record, "version": result.version})
            return result
