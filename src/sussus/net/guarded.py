"""Guarded network access: scope check, rate limit, audit, then I/O.

Everything above this layer (discovery, plugins) uses ``GuardedNet`` and never
sees a raw socket API.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from sussus.audit.log import AuditLog
from sussus.net.backend import NetBackend, TcpStream
from sussus.ratelimit.limiter import RateLimiter
from sussus.scope.addresses import IPAddress
from sussus.scope.guard import OutOfScopeError, Permit, Proto, ScopeGuard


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
        self.backend = backend
        self._audit = audit
        self._connect_timeout = connect_timeout

    def audit(self, event: str, data: Mapping[str, Any]) -> None:
        if self._audit is not None:
            self._audit.write(event, data)

    def authorize(
        self,
        ip: str | IPAddress,
        port: int | None,
        proto: Proto = "tcp",
        *,
        hostname: str | None = None,
    ) -> Permit:
        return self.guard.authorize(ip, port, proto, hostname=hostname)

    async def authorize_hostname(
        self, hostname: str, port: int | None, proto: Proto = "tcp"
    ) -> list[Permit]:
        """Resolve ``hostname`` and authorise every address separately.

        Returns permits for the in-scope addresses. Raises ``OutOfScopeError``
        when the name resolves only to addresses outside scope.
        """
        addresses = await self.backend.resolve(hostname)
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

    async def connect_tcp(
        self,
        ip: str | IPAddress,
        port: int,
        *,
        hostname: str | None = None,
        check: str = "",
    ) -> TcpStream:
        """Open a TCP connection to an in-scope address or raise ``OutOfScopeError``."""
        permit = self.guard.authorize(ip, port, "tcp", hostname=hostname)
        host = str(permit.ip)
        async with self.limiter.slot(host):
            self.guard.verify(permit)
            try:
                stream = await self.backend.open_tcp(permit, self._connect_timeout)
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
