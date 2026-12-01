"""HTTP client that cannot leave scope.

Differences from a normal HTTP client, all deliberate:

* Only ``GET``, ``HEAD`` and ``OPTIONS`` exist. Nothing that changes state.
* Redirects are never followed by the HTTP library. Each hop is parsed,
  resolved and authorised here first; an out-of-scope hop is recorded and not
  requested.
* The request is sent to the authorised IP literal, with the hostname only in
  the ``Host`` header and TLS SNI, so there is no second DNS lookup.
* Proxy and other environment settings are ignored (``trust_env=False``).
* The User-Agent identifies the tool, the engagement and a contact address.
* Response bodies are capped.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace

import httpx

from sussus.net.guarded import GuardedNet, UnresolvableHostError
from sussus.scope.addresses import InvalidAddressError, normalize_ip
from sussus.scope.guard import OutOfScopeError, Permit, PermitError, ScopeGuard

ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DEFAULT_MAX_BODY = 64 * 1024
_PERMIT_KEY = "sussus_permit"


class ForbiddenMethodError(ValueError):
    """An HTTP method outside the read-only allow-list was requested."""


@dataclass(frozen=True, slots=True)
class Hop:
    url: str
    ip: str
    status: int


@dataclass(frozen=True, slots=True)
class BlockedRedirect:
    location: str
    reason: str


@dataclass(frozen=True, slots=True)
class HttpResult:
    url: str
    ip: str
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    truncated: bool
    hops: tuple[Hop, ...] = ()
    blocked_redirect: BlockedRedirect | None = None

    def header_values(self, name: str) -> list[str]:
        wanted = name.lower()
        return [v for k, v in self.headers if k.lower() == wanted]

    def header(self, name: str) -> str | None:
        values = self.header_values(name)
        return values[0] if values else None


def _default_port(url: httpx.URL) -> int:
    return url.port or (443 if url.scheme == "https" else 80)


class _PermitTransport(httpx.AsyncBaseTransport):
    """Last line of defence: refuses any request whose destination does not
    match a valid permit, even if a bug higher up built the wrong URL."""

    def __init__(self, inner: httpx.AsyncBaseTransport, guard: ScopeGuard) -> None:
        self._inner = inner
        self._guard = guard

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        permit = request.extensions.get(_PERMIT_KEY)
        if not isinstance(permit, Permit):
            raise PermitError("HTTP request without a scope permit")
        self._guard.verify(permit)
        try:
            destination = normalize_ip(request.url.host)
        except InvalidAddressError as exc:
            raise PermitError("HTTP request must target an IP literal") from exc
        if destination != permit.ip or _default_port(request.url) != permit.port:
            raise PermitError("HTTP request destination does not match its permit")
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


class GuardedHttpClient:
    def __init__(
        self,
        net: GuardedNet,
        user_agent: str,
        *,
        connect_timeout: float = 5.0,
        read_timeout: float = 10.0,
    ) -> None:
        self._net = net
        self._user_agent = user_agent
        self._client = httpx.AsyncClient(
            transport=_PermitTransport(net.backend.http_transport(), net.guard),
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(read_timeout, connect=connect_timeout),
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def get(
        self, url: str, *, check: str = "", max_body: int = DEFAULT_MAX_BODY
    ) -> HttpResult:
        return await self.request("GET", url, check=check, max_body=max_body)

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = True,
        max_redirects: int = 5,
        max_body: int = DEFAULT_MAX_BODY,
        check: str = "",
    ) -> HttpResult:
        method = method.upper()
        if method not in ALLOWED_METHODS:
            raise ForbiddenMethodError(f"{method} is not allowed: Sussus only sends read requests")
        current = httpx.URL(url)
        if current.scheme not in ("http", "https"):
            raise ValueError(f"unsupported URL scheme: {current.scheme!r}")

        hops: list[Hop] = []
        last: HttpResult | None = None
        for _ in range(max_redirects + 1):
            try:
                permit = await self._authorize(current)
            except (OutOfScopeError, UnresolvableHostError) as exc:
                if last is None:
                    raise  # the first URL itself is out of scope
                reason = (
                    exc.decision.reason.name
                    if isinstance(exc, OutOfScopeError)
                    else "UNRESOLVABLE_HOST"
                )
                self._net.audit(
                    "http_redirect_blocked",
                    {"from": last.url, "location": str(current), "reason": reason, "check": check},
                )
                return replace(last, blocked_redirect=BlockedRedirect(str(current), reason))

            result = await self._send(method, current, permit, headers, max_body, check)
            hops.append(Hop(result.url, result.ip, result.status))
            last = replace(result, hops=tuple(hops))

            location = last.header("location")
            if (
                not follow_redirects
                or method == "OPTIONS"
                or last.status not in REDIRECT_STATUSES
                or not location
            ):
                return last
            try:
                target = current.join(location)
            except httpx.InvalidURL:
                return replace(last, blocked_redirect=BlockedRedirect(location, "INVALID_URL"))
            if target.scheme not in ("http", "https"):
                return replace(
                    last, blocked_redirect=BlockedRedirect(str(target), "UNSUPPORTED_SCHEME")
                )
            current = target

        assert last is not None
        return replace(last, blocked_redirect=BlockedRedirect(str(current), "TOO_MANY_REDIRECTS"))

    async def _authorize(self, url: httpx.URL) -> Permit:
        port = _default_port(url)
        try:
            ip = normalize_ip(url.host)
        except InvalidAddressError:
            permits = await self._net.authorize_hostname(url.host, port)
            return permits[0]
        return self._net.authorize(ip, port)

    async def _send(
        self,
        method: str,
        url: httpx.URL,
        permit: Permit,
        headers: Mapping[str, str] | None,
        max_body: int,
        check: str,
    ) -> HttpResult:
        ip = str(permit.ip)
        pinned = url.copy_with(host=ip)
        request_headers = dict(headers or {})
        # Set last so a caller can never override identification or routing.
        request_headers.update(
            {
                "Host": url.netloc.decode("ascii"),
                "User-Agent": self._user_agent,
                "Accept": "*/*",
                "Accept-Encoding": "identity",
            }
        )
        extensions: dict[str, object] = {_PERMIT_KEY: permit}
        if url.scheme == "https" and permit.hostname is not None:
            extensions["sni_hostname"] = permit.hostname
        request = self._client.build_request(
            method, pinned, headers=request_headers, extensions=extensions
        )

        async with self._net.limiter.slot(ip):
            try:
                response = await self._client.send(request, stream=True)
                try:
                    chunks: list[bytes] = []
                    size = 0
                    truncated = False
                    async for chunk in response.aiter_bytes():
                        chunks.append(chunk)
                        size += len(chunk)
                        if size >= max_body:
                            truncated = size > max_body or not response.is_stream_consumed
                            break
                finally:
                    await response.aclose()
            except httpx.TransportError as exc:
                self._net.limiter.record_failure(ip)
                self._net.audit(
                    "http_request",
                    {
                        "method": method,
                        "url": str(url),
                        "ip": ip,
                        "check": check,
                        "error": type(exc).__name__,
                    },
                )
                raise
            self._net.limiter.record_success(ip)

        self._net.audit(
            "http_request",
            {
                "method": method,
                "url": str(url),
                "ip": ip,
                "status": response.status_code,
                "check": check,
            },
        )
        return HttpResult(
            url=str(url),
            ip=ip,
            status=response.status_code,
            headers=tuple(response.headers.multi_items()),
            body=b"".join(chunks)[:max_body],
            truncated=truncated,
        )
