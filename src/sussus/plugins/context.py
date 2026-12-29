"""The live probe context, and a wrapper that records what it saw.

``LiveProbeContext`` binds one plugin run to one service and sends everything
through ``GuardedNet`` / ``GuardedHttpClient``, so scope, rate limits and the
audit log apply to checks exactly as to discovery. The plugin id is the
audit ``check`` field: the log shows which check sent what.
"""

from __future__ import annotations

import asyncio
import base64
import re
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field, replace
from typing import Any, Literal

from sussus.audit.log import AuditError
from sussus.discovery.models import Host, Service
from sussus.net.guarded import GuardedNet
from sussus.net.http import TRANSPORT_ERRORS, GuardedHttpClient, HttpResult, redirect_target
from sussus.net.session import TlsResult
from sussus.plugins.api import (
    NOT_SERVED,
    REDIRECTS,
    HttpResponse,
    Session,
    WebVisit,
    excluded_gap,
    http_gap,
    path_refusal,
    plain_path,
)
from sussus.ratelimit.limiter import HostDegradedError
from sussus.scope.guard import OutOfScopeError, PermitError
from sussus.scope.targets import is_address

type Method = Literal["GET", "HEAD", "OPTIONS"]
# Runs NSE scripts against (address, port), given the scripts, the check and the
# in-scope name of the address; built by the CLI, which owns Nmap.
type NseRunner = Callable[[str, int, tuple[str, ...], str, str | None], Awaitable[dict[str, str]]]


# Names under which a service gets the web checks' requests (as in web/stage.py).
WEB_SERVICE_NAMES = frozenset({"http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"})
PORT_PROBE_CHECK = "port-probe"


async def port_answers(
    net: GuardedNet, http: GuardedHttpClient, host: Host, service: Service, site: str = ""
) -> bool:
    """Whether a port that gave several checks no answer answers at all.

    A web service gets one ``HEAD /`` (any HTTP status counts), asked for as ``site`` when
    the checks were, anything else one TCP connect. Scope, rate limit and audit apply as to
    every check; the audit ``check`` field is ``port-probe``.
    """
    name = net.guard.listed_name(host.hostnames)
    try:
        if service.name in WEB_SERVICE_NAMES:
            scheme = "https" if service.tls else "http"
            authority = f"[{host.address}]" if ":" in host.address else host.address
            await http.request(
                "GET" if site else "HEAD",  # some sites drop every HEAD
                f"{scheme}://{site or authority}:{service.port}/",
                follow_redirects=False,
                max_body=0,
                check=PORT_PROBE_CHECK,
                address=host.address if site else None,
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


@dataclass(frozen=True, slots=True)
class Pointer:
    """A redirect to a site by name: what a check was told, not a path it asks for."""

    tls: bool
    port: int
    name: str
    own: bool  # one of the names in scope that the address was resolved from
    # The page there, when it is the path asked for with something in front ("/app/.env", or
    # "/app/" for "/"). The checks ask the site for their fixed paths, so none looks at it.
    path: str = ""

    @property
    def site(self) -> Pointer:
        return replace(self, path="")

    @property
    def url(self) -> str:
        return f"{'https' if self.tls else 'http'}://{self.name}:{self.port}{self.path}"


@dataclass(slots=True)
class Trail:
    """What the HTTP requests of one check met, for the engine's rounds by name. The paths
    are those of ``api.plain_path``."""

    paths: set[str] = field(default_factory=set)  # asked for
    own: set[str] = field(default_factory=set)  # answered, and not SHUT_OUT or NOT_SERVED
    moved: dict[str, Pointer] = field(default_factory=dict)  # sent on
    via: dict[str, str] = field(default_factory=dict)  # sent to another path of the service
    start: Pointer | None = None  # "/" led to another page of a name that is not the host's
    answers: int = 0
    pointed: int = 0  # answers that were redirects to an own name
    refused: bool = False  # an answer was one of SHUT_OUT

    def follow(self) -> None:
        """What led to another path of the service was sent on if that path was."""
        for path in self.via:
            at, seen = path, {path}
            while at not in self.moved and (at := self.via.get(at, path)) not in seen:
                seen.add(at)
            if at in self.moved:
                self.moved[path] = self.moved[at]

    def only_the_start_page(self) -> None:
        """Forget what other pages than "/", and those it leads to, met: an icon that a CDN
        or the web server in front answers for says nothing of where the site is."""
        self.follow()
        keep, at = {"/"}, "/"
        while (at := self.via.get(at, "/")) not in keep:
            keep.add(at)
        self.moved = {path: to for path, to in self.moved.items() if path in keep}
        self.via = {path: to for path, to in self.via.items() if path in keep}
        self.own &= keep
        self.paths &= keep

    @property
    def only_pointed(self) -> bool:
        """Every answer sent the check on to a name of the host: none is the site's own."""
        return self.answers > 0 and self.pointed == self.answers


# What a server answers to a request without the name it wants, next to 401: 400 (IIS,
# Django), 403, 421.
SHUT_OUT = (400, 401, 403, 421)
_SLASHES = re.compile(r"/{2,}")

# The target can write longer ones.
MAX_NAME = 253  # the longest DNS has
MAX_PATH = 500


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
        site: str = "",
        exclude_by_name: Mapping[str, tuple[str, ...]] | None = None,
    ) -> None:
        """``hostnames``: the names in scope that the address was resolved from. With ``site``,
        one of them, :meth:`http` asks for the site of that name."""
        # Path prefixes never requested because an answer says so, nor with ``site`` at all.
        self.web_exclude = web_exclude
        # The same for each name that the check itself asks by (``web-product``, the checks of
        # one program, an operator's own).
        self.exclude_by_name = dict(exclude_by_name or {})
        self.site = site
        self.trail = Trail()
        self._net = net
        self._nse = nse
        self._http = http
        self._address = address
        self._service = service
        self._check = check
        self._hostnames = hostnames
        # Authorises the address, where only a name of it is in scope (``listed_name``).
        self._scope_name = hostnames[0] if hostnames else None
        self._visit = WebVisit()
        self._statuses: list[int] = []
        self._excluded: list[str] = []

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
            site=self.site,
            exclude_by_name=self.exclude_by_name,
        )
        other._visit = self._visit
        return other

    @property
    def visit(self) -> WebVisit:
        return self._visit

    @property
    def http_gap(self) -> str:
        return http_gap(self._statuses, self._visit.own_statuses) or excluded_gap(self._excluded)

    @property
    def address(self) -> str:
        return self._address

    @property
    def hostname(self) -> str | None:
        return self.site or self._scope_name

    @property
    def hostnames(self) -> tuple[str, ...]:
        return self._hostnames

    @property
    def service(self) -> Service:
        return self._service

    def tcp(self) -> AbstractAsyncContextManager[Session]:
        return self._net.tcp_session(
            self._address, self._service.port, hostname=self._scope_name, check=self._check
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
        # By address, Host is the IP and HTTPS sends no SNI. By name, the same address is
        # contacted, and Host and SNI have the name.
        name = hostname or self.site
        if name and name not in self._hostnames:
            raise ValueError("a check may only ask by a name of the host that is in scope")
        scheme = "https" if self._service.tls else "http"
        authority = name or (f"[{self._address}]" if ":" in self._address else self._address)
        url = f"{scheme}://{authority}:{self._service.port}{check_path(path)}"
        asked, _, query = path.partition("?")
        shown = plain_path(asked)
        # ``web-product`` asks by every name itself: only what it met by address leads on.
        trail = self.trail if hostname is None else Trail()
        trail.paths.add(shown)
        # Without the query: one that cannot be read must not hide the exclusion.
        if name and path_refusal(self, asked, name) == "excluded":
            # The engagement wrote ``exclude`` for the application behind this name. The
            # stand-in is one of ``api.NOT_SERVED``: not the application's answer.
            self._excluded.append(asked)
            return HttpResponse(url, 503, (), b"")
        try:
            result = await self._http.request(
                method,
                url,
                headers=headers,
                # A site's own redirects lead to its name, which the client would look up.
                follow_redirects=follow_redirects and not name,
                max_body=max_body,
                enough=enough,
                check=self._check,
                address=self._address if name else None,
                scope_name=self._scope_name,
            )
        except TRANSPORT_ERRORS as exc:
            # Refused, reset, malformed answer (e.g. plain HTTP sent to a TLS
            # port): the check got no usable answer, like a failed TCP session.
            raise ConnectionError(type(exc).__name__) from exc
        self._statuses.append(result.status)
        trail.answers += 1
        if result.status in SHUT_OUT:
            trail.refused = True
        elif result.status not in NOT_SERVED:
            trail.own.add(shown)
        self._read_redirect(trail, result, asked, query)
        return _response(result)

    def _read_redirect(
        self, trail: Trail, result: HttpResult, asked: str, asked_query: str
    ) -> None:
        """Note the site a redirect names. The target chose the text, so what is sent later is
        the name of the host that it equals, never the text itself."""
        location = result.header("location")
        if result.status not in REDIRECTS or not location:
            return
        target = redirect_target(result.url, location)
        if target is None:
            return
        tls, name, port, there, query = target
        same_port = (tls, port) == (self._service.tls, self._service.port)
        if same_port and name == (self.site or self._address):
            trail.via[plain_path(asked)] = plain_path(there or "/")
            return
        if is_address(name) or len(name) > MAX_NAME:
            return
        own = name in self._hostnames
        trail.pointed += own
        to = Pointer(tls, port, name, own)
        # "//x" is "/x" to a web server, and "/x/" without its last slash the same page.
        there = _SLASHES.sub("/", there)
        page, wanted = there.rstrip("/"), asked.rstrip("/")
        if page and not wanted and not own:
            trail.start = None if query else to
            return
        # Under another's name only the page asked for, or its start page, is this server's
        # own site: a login service gets another path, or a query with the way back.
        same = not page or f"{name}{page}".endswith(wanted.lstrip("/"))
        if own or (same and query in ("", asked_query)):
            if page != wanted and page.endswith(wanted):
                to = replace(to, path=plain_path(there)[:MAX_PATH])
            trail.moved[plain_path(asked)] = to

    async def tls(self) -> TlsResult:
        return await self._net.tls_handshake(
            self._address, self._service.port, hostname=self._scope_name, check=self._check
        )

    async def nse(self, scripts: tuple[str, ...]) -> dict[str, str]:
        if self._nse is None:
            raise RuntimeError("Nmap is not available for this scan")
        return await self._nse(
            self._address, self._service.port, scripts, self._check, self._scope_name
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
        self.exclude_by_name = inner.exclude_by_name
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
    def site(self) -> str:
        return self._inner.site

    @property
    def trail(self) -> Trail:
        return self._inner.trail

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
