"""The live probe context, and a wrapper that records what it saw.

``LiveProbeContext`` binds one plugin run to one service and sends everything
through ``GuardedNet`` / ``GuardedHttpClient``, so scope, rate limits and the
audit log apply to checks exactly as to discovery. The plugin id is the
audit ``check`` field: the log shows which check sent what.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Any, Literal

from sussus.audit.log import AuditError
from sussus.discovery.models import Host, Service
from sussus.net.guarded import GuardedNet
from sussus.net.http import TRANSPORT_ERRORS, GuardedHttpClient, HttpResult
from sussus.net.session import TlsResult
from sussus.plugins.api import HttpResponse, Session, WebVisit, http_gap
from sussus.ratelimit.limiter import HostDegradedError
from sussus.scope.guard import OutOfScopeError, PermitError

type Method = Literal["GET", "HEAD", "OPTIONS"]
# Runs NSE scripts against (address, port), given the scripts, the check and the
# in-scope name of the address; built by the CLI, which owns Nmap.
type NseRunner = Callable[[str, int, tuple[str, ...], str, str | None], Awaitable[dict[str, str]]]


# Names under which a service gets the web checks' requests (as in web/stage.py).
WEB_SERVICE_NAMES = frozenset({"http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"})
PORT_PROBE_CHECK = "port-probe"


async def port_answers(
    net: GuardedNet, http: GuardedHttpClient, host: Host, service: Service
) -> bool:
    """Whether a port that gave several checks no answer answers at all.

    A web service gets one ``HEAD /`` (any HTTP status counts), anything else
    one TCP connect. Scope, rate limit and audit apply as to every check; the
    audit ``check`` field is ``port-probe``.
    """
    name = net.guard.listed_name(host.hostnames)
    try:
        if service.name in WEB_SERVICE_NAMES:
            scheme = "https" if service.tls else "http"
            authority = f"[{host.address}]" if ":" in host.address else host.address
            await http.request(
                "HEAD",
                f"{scheme}://{authority}:{service.port}/",
                follow_redirects=False,
                max_body=0,
                check=PORT_PROBE_CHECK,
                scope_name=name,
            )
        else:
            _, writer = await net.connect_tcp(
                host.address, service.port, hostname=name, check=PORT_PROBE_CHECK
            )
            writer.close()
    except (OutOfScopeError, AuditError, PermitError, HostDegradedError):
        raise
    except TRANSPORT_ERRORS:
        return False  # no HTTP answer
    except OSError:
        return False  # refused, reset or timed out
    return True


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def check_path(path: str) -> str:
    """A request path is absolute, plain ASCII, without fragment or whitespace."""
    if (
        not path.startswith("/")
        or path.startswith("//")
        or len(path) > 512
        or not path.isascii()
        or any(c.isspace() or c == "#" for c in path)
    ):
        raise ValueError(f"invalid request path for a check: {path!r}")
    return path


def _response(result: HttpResult) -> HttpResponse:
    blocked = result.blocked_redirect.location if result.blocked_redirect else None
    return HttpResponse(
        result.url, result.status, result.headers, result.body, result.truncated, blocked
    )


class LiveProbeContext:
    def __init__(
        self,
        net: GuardedNet,
        http: GuardedHttpClient,
        address: str,
        service: Service,
        check: str,
        *,
        hostnames: tuple[str, ...] = (),
        nse: NseRunner | None = None,
        web_exclude: tuple[str, ...] = (),
    ) -> None:
        self.web_exclude = web_exclude  # path prefixes never requested because an answer says so
        self._net = net
        self._nse = nse
        self._http = http
        self._address = address
        self._service = service
        self._check = check
        self._hostnames = hostnames
        self._visit = WebVisit()
        self._statuses: list[int] = []

    def for_check(self, check: str) -> LiveProbeContext:
        other = LiveProbeContext(
            self._net,
            self._http,
            self._address,
            self._service,
            check,
            hostnames=self._hostnames,
            nse=self._nse,
            web_exclude=self.web_exclude,
        )
        other._visit = self._visit
        return other

    @property
    def visit(self) -> WebVisit:
        return self._visit

    @property
    def http_gap(self) -> str:
        return http_gap(self._statuses, self._visit.own_statuses)

    @property
    def address(self) -> str:
        return self._address

    @property
    def hostname(self) -> str | None:
        return self._hostnames[0] if self._hostnames else None

    @property
    def hostnames(self) -> tuple[str, ...]:
        return self._hostnames

    @property
    def service(self) -> Service:
        return self._service

    def tcp(self) -> AbstractAsyncContextManager[Session]:
        return self._net.tcp_session(
            self._address, self._service.port, hostname=self.hostname, check=self._check
        )

    async def http(
        self,
        method: Method,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
        max_body: int = 65536,
        enough: int | None = None,
        hostname: str | None = None,
    ) -> HttpResponse:
        # Without ``hostname`` the request goes to the IP literal, so Host is the
        # IP and HTTPS sends no SNI. With it, the same address is contacted.
        if hostname is not None and hostname not in self._hostnames:
            raise ValueError("a check may only ask by a name of the host that is in scope")
        scheme = "https" if self._service.tls else "http"
        authority = f"[{self._address}]" if ":" in self._address else self._address
        authority = hostname or authority
        url = f"{scheme}://{authority}:{self._service.port}{check_path(path)}"
        try:
            result = await self._http.request(
                method,
                url,
                headers=headers,
                follow_redirects=follow_redirects,
                max_body=max_body,
                enough=enough,
                check=self._check,
                address=None if hostname is None else self._address,
                scope_name=self.hostname,
            )
        except TRANSPORT_ERRORS as exc:
            # Refused, reset, malformed answer (e.g. plain HTTP sent to a TLS
            # port): the check got no usable answer, like a failed TCP session.
            raise ConnectionError(type(exc).__name__) from exc
        self._statuses.append(result.status)
        return _response(result)

    async def tls(self) -> TlsResult:
        return await self._net.tls_handshake(
            self._address, self._service.port, hostname=self.hostname, check=self._check
        )

    async def nse(self, scripts: tuple[str, ...]) -> dict[str, str]:
        if self._nse is None:
            raise RuntimeError("Nmap is not available for this scan")
        return await self._nse(
            self._address, self._service.port, scripts, self._check, self.hostname
        )


# The engine's time limit cancels the call it hits: live that is a TimeoutError.
_FAILURES = (OSError, asyncio.CancelledError)


def _failure_name(exc: BaseException) -> str:
    return "TimeoutError" if isinstance(exc, asyncio.CancelledError) else type(exc).__name__


class _RecordingSession:
    def __init__(self, inner: Session, steps: list[dict[str, Any]]) -> None:
        self._inner = inner
        self._steps = steps

    @property
    def timed_out(self) -> bool:
        return self._inner.timed_out

    async def _record(self, step: dict[str, Any], call: Awaitable[bytes | None]) -> bytes | None:
        # A failure (reset, timeout) is recorded on the step it hit, so that
        # replay raises it at the same point.
        self._steps.append(step)
        try:
            data = await call
        except _FAILURES as exc:
            step["error"] = _failure_name(exc)
            raise
        if data is not None:
            step["data"] = _b64(data)
            if self._inner.timed_out:
                step["timed_out"] = True
        return data

    async def send(self, data: bytes) -> None:
        await self._record({"op": "send", "data": _b64(data)}, self._inner.send(data))

    async def read(self, max_bytes: int = 4096, *, wait: float | None = None) -> bytes:
        step = {"op": "read", "max": max_bytes}
        return await self._record(step, self._inner.read(max_bytes, wait=wait)) or b""

    async def read_exactly(self, count: int, *, wait: float | None = None) -> bytes:
        step = {"op": "read_exactly", "max": count}
        return await self._record(step, self._inner.read_exactly(count, wait=wait)) or b""

    async def read_until(
        self, marker: bytes, max_bytes: int = 65536, *, wait: float | None = None
    ) -> bytes:
        step = {"op": "read_until", "marker": _b64(marker), "max": max_bytes}
        call = self._inner.read_until(marker, max_bytes, wait=wait)
        return await self._record(step, call) or b""


class RecordingContext:
    """Passes every call through to a live context and keeps a replayable transcript."""

    def __init__(self, inner: LiveProbeContext) -> None:
        self._inner = inner
        self.web_exclude = inner.web_exclude
        self.events: list[dict[str, Any]] = []
        self._check = ""  # set for a check of a recognised program: its events say so

    def for_check(self, check: str) -> RecordingContext:
        other = RecordingContext(self._inner.for_check(check))
        other.events, other._check = self.events, check
        return other

    @property
    def visit(self) -> WebVisit:
        return self._inner.visit

    @property
    def http_gap(self) -> str:
        return self._inner.http_gap

    @property
    def address(self) -> str:
        return self._inner.address

    @property
    def hostname(self) -> str | None:
        return self._inner.hostname

    @property
    def hostnames(self) -> tuple[str, ...]:
        return self._inner.hostnames

    @property
    def service(self) -> Service:
        return self._inner.service

    @asynccontextmanager
    async def _session(self) -> AsyncIterator[Session]:
        event: dict[str, Any] = {"type": "tcp", "steps": []}
        self.events.append(event)
        try:
            async with self._inner.tcp() as session:
                yield _RecordingSession(session, event["steps"])
        except _FAILURES as exc:
            if not event["steps"]:
                event["error"] = _failure_name(exc)
            raise

    def tcp(self) -> AbstractAsyncContextManager[Session]:
        return self._session()

    async def http(
        self,
        method: Method,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
        max_body: int = 65536,
        enough: int | None = None,
        hostname: str | None = None,
    ) -> HttpResponse:
        event: dict[str, Any] = {
            "type": "http",
            "method": method,
            "path": path,
            "headers": dict(headers or {}),
            "follow_redirects": follow_redirects,
        }
        if hostname is not None:
            event["hostname"] = hostname
        if self._check:
            event["check"] = self._check
        self.events.append(event)
        try:
            response = await self._inner.http(
                method,
                path,
                headers=headers,
                follow_redirects=follow_redirects,
                max_body=max_body,
                enough=enough,
                hostname=hostname,
            )
        except _FAILURES as exc:
            event["error"] = _failure_name(exc)
            raise
        event["response"] = {
            "url": response.url,
            "status": response.status,
            "headers": [list(pair) for pair in response.headers],
            "body": _b64(response.body),
            "truncated": response.truncated,
            "blocked_redirect": response.blocked_redirect,
        }
        return response

    async def tls(self) -> TlsResult:
        event: dict[str, Any] = {"type": "tls"}
        self.events.append(event)
        try:
            result = await self._inner.tls()
        except _FAILURES as exc:
            event["error"] = _failure_name(exc)
            raise
        event["result"] = {
            "version": result.version,
            "cipher": result.cipher,
            "bits": result.bits,
            "cert_der": _b64(result.cert_der) if result.cert_der else None,
        }
        return result

    async def nse(self, scripts: tuple[str, ...]) -> dict[str, str]:
        event: dict[str, Any] = {"type": "nse", "scripts": list(scripts)}
        self.events.append(event)
        event["result"] = await self._inner.nse(scripts)
        return event["result"]  # type: ignore[no-any-return]
