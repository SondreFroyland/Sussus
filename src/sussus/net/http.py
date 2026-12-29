"""HTTP client that cannot leave scope.

Differences from a normal HTTP client, all deliberate:

* Only ``GET``, ``HEAD`` and ``OPTIONS`` exist. Nothing that changes state.
  The one exception is ``GuardedFormSubmitter`` (``sussus.net.forms``): a
  form ``POST`` that the transport sends only with a valid
  ``SubmissionPermit`` for that path (web level ``full``).
* Redirects are never followed by the HTTP library, and the library never even
  sees the ``Location`` header. Each hop is parsed, resolved and authorised
  here first; an out-of-scope or malformed hop is recorded and not requested.
* The request is sent to the authorised IP literal, with the hostname only in
  the ``Host`` header and TLS SNI, so there is no second DNS lookup. The same
  ASCII (A-label) form of the name is used for the lookup, ``Host`` and SNI.
* No credentials: URLs with ``user:password@`` are refused, and a check may
  only set a small allow-list of request headers.
* Stateless: no cookie jar, no connection reuse (``Connection: close``).
* Proxy and other environment settings are ignored (``trust_env=False``).
* The User-Agent identifies the tool, the engagement and a contact address.
* Response bodies are capped on the raw bytes received, and every request has
  a total deadline.
* Every request handed to the transport leaves exactly one audit record.
"""

from __future__ import annotations

import asyncio
import re
import ssl
import sys
from collections.abc import Mapping
from dataclasses import dataclass, replace
from http.cookiejar import DefaultCookiePolicy

import httpx

from sussus.net.guarded import GuardedNet, UnresolvableHostError
from sussus.scope.addresses import InvalidAddressError, IPAddress, normalize_ip
from sussus.scope.guard import OutOfScopeError, Permit, PermitError, SubmissionPermit
from sussus.scope.targets import is_valid_hostname

ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DEFAULT_MAX_BODY = 64 * 1024
DEFAULT_TOTAL_TIMEOUT = 30.0
# The only request headers a check may set (compared case-insensitively).
# Everything else, including Host, User-Agent, Authorization and the
# method-override headers, is refused before any traffic is sent.
CALLER_HEADERS = frozenset(
    {
        "accept",
        "accept-language",
        "cache-control",
        "cookie",
        "if-modified-since",
        "if-none-match",
        "origin",
        "pragma",
        "range",
        "referer",
        "x-requested-with",
    }
)
_PERMIT_KEY = "sussus_permit"
_SUBMIT_KEY = "sussus_submission_permit"
FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"
_HEADERS_KEY = "sussus_response_headers"
# "user:password@" wherever a browser would read an authority: after two or
# more slashes or backslashes, and after http:, https:, ftp:, ws: or wss:
# however many slashes follow. Wider than httpx's own parsing on purpose: this
# only decides what is hidden in a log, never where a request goes. The
# possessive quantifiers keep a long run of backslashes linear.
_USERINFO = re.compile(
    r"^(\s*(?:(?:[a-z][a-z0-9+.-]*:)?[/\\]{2,}+|(?:https?|ftp|wss?):[/\\]*+))[^/?#]*@",
    re.IGNORECASE,
)
# What a browser drops before it parses a URL: C0 controls and spaces at both
# ends, and every tab, CR and LF wherever it stands.
_URL_EDGE_JUNK = "".join(map(chr, range(0x21)))
_URL_IGNORED = str.maketrans("", "", "\t\r\n")

type _HeaderList = tuple[tuple[str, str], ...]


def redirect_target(url: str, location: str) -> tuple[bool, str, int, str, str] | None:
    """Where a redirect from ``url`` leads: https or not, the host (as DNS and ``Host`` write
    it), the port, the path and the query. None for what is not a web address."""
    try:
        target = httpx.URL(url).join(location.strip())
        host = target.raw_host.decode("ascii").lower().rstrip(".")
    except (httpx.InvalidURL, ValueError):
        return None
    if target.scheme not in ("http", "https") or not host:
        return None
    path, _, query = target.raw_path.decode("ascii").partition("?")
    return target.scheme == "https", host, _effective_port(target), path, query


class ForbiddenMethodError(ValueError):
    """An HTTP method outside the read-only allow-list was requested."""


# What a request raises when the server gave no usable HTTP answer. Callers
# outside sussus.net catch these without importing httpx.
TRANSPORT_ERRORS: tuple[type[Exception], ...] = (httpx.TransportError,)


def unreadable_header(exc: Exception) -> bool:
    """Whether the server did answer, with a header line that is not HTTP.

    A value the application writes into a header with its line breaks does this. Every
    other transport error may also be no answer at all."""
    return isinstance(exc, httpx.RemoteProtocolError) and str(exc).startswith("illegal header line")


# How long the rest of an answer is waited for, when the caller has ``enough`` of it.
REST_TIMEOUT = 5.0


class HttpDeadlineError(TimeoutError):
    """The total deadline for one request (send and body read) expired."""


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
    """One response. ``body`` holds the bytes as received, cut at the cap.

    The body is never content-decoded: a server that ignores our
    ``Accept-Encoding: identity`` gets its compressed bytes reported as they
    are, with its ``Content-Encoding`` header in ``headers``.
    """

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


class _UrlRejectedError(Exception):
    """A URL this client refuses to request. Never carries the URL itself,
    because the URL may hold credentials."""

    def __init__(self, reason: str, text: str) -> None:
        super().__init__(text)
        self.reason = reason
        self.text = text


@dataclass(frozen=True, slots=True)
class _Endpoint:
    """Where one hop goes.

    ``host`` is the ASCII form of the URL host and the single source for the
    DNS lookup, the ``Host`` header and SNI, so the name that is resolved is
    always the name that is requested.

    ``scope_name`` is the in-scope name an address literal was resolved from. It
    only authorises the address and is never sent.
    """

    host: str
    port: int
    literal: IPAddress | None
    scope_name: str | None = None

    @property
    def hostname(self) -> str | None:
        return None if self.literal is not None else self.host

    @property
    def authorised_by(self) -> str | None:
        return self.scope_name if self.literal is not None else self.host


@dataclass(frozen=True, slots=True)
class _Exchange:
    status: int
    headers: _HeaderList
    body: bytes
    truncated: bool


def _effective_port(url: httpx.URL) -> int:
    # Compared with None on purpose: port 0 is a port, not "no port given".
    if url.port is not None:
        return url.port
    return 443 if url.scheme == "https" else 80


def _endpoint(url: httpx.URL) -> _Endpoint:
    """Validate a URL before anything is resolved or sent."""
    if url.scheme not in ("http", "https"):
        raise _UrlRejectedError(
            "UNSUPPORTED_SCHEME", "unsupported URL scheme: only http and https are allowed"
        )
    if url.userinfo:
        # httpx would turn this into an Authorization header. Sussus never
        # logs in, least of all with credentials picked by a redirect.
        raise _UrlRejectedError(
            "USERINFO_IN_URL",
            "URLs with embedded credentials (user:password@host) are not allowed",
        )
    port = _effective_port(url)
    if not 1 <= port <= 65535:
        raise _UrlRejectedError("INVALID_URL", "URL port must be between 1 and 65535")
    host = url.raw_host.decode("ascii")
    try:
        literal: IPAddress | None = normalize_ip(host)
    except InvalidAddressError:
        literal = None
        # Checked before the resolver sees it: an empty or malformed name
        # (percent-escapes, backslashes, zone ids) is never looked up.
        if not is_valid_hostname(host):
            raise _UrlRejectedError("INVALID_URL", "URL host is not a valid hostname") from None
    return _Endpoint(host, port, literal)


def _loggable_raw(location: str) -> str:
    """A redirect target for the audit log and the result, without credentials."""
    # Matched on the text as a browser reads it: a leading control character
    # or a tab inside "http://" makes it no URL for httpx, but a browser still
    # finds the credentials.
    as_browser = location.strip(_URL_EDGE_JUNK).translate(_URL_IGNORED)
    redacted = _USERINFO.sub(r"\1", as_browser)
    # Nothing to hide: the log shows exactly what the target sent.
    return location if redacted == as_browser else redacted


def _loggable(url: httpx.URL) -> str:
    # Through the pattern as well: a backslash authority holds no userinfo
    # for httpx, but a browser would read credentials in it.
    return _loggable_raw(str(url.copy_with(userinfo=b"") if url.userinfo else url))


def _clean_header_value(value: str) -> bool:
    # Printable ASCII and tab only: no CR/LF/NUL to split or smuggle a header.
    # No blank at either end: the wire encoder refuses that, but only after
    # the connection to the target has been opened.
    return value == value.strip(" \t") and all(char == "\t" or " " <= char <= "~" for char in value)


def _checked_caller_headers(headers: Mapping[str, str] | None) -> _HeaderList:
    """Refuse every caller header that is not on the allow-list."""
    checked: dict[str, tuple[str, str]] = {}
    for name, value in (headers or {}).items():
        key = name.lower()
        # ASCII only: a name spelled with the Kelvin sign lower-cases to
        # "cookie" as well, and the wire encoder cannot send it.
        if not name.isascii() or key not in CALLER_HEADERS:
            raise ValueError(f"request header {name!r} may not be set by a check")
        if key in checked:
            raise ValueError(f"request header {name!r} is given more than once")
        if not _clean_header_value(value):
            raise ValueError(f"request header {name!r} has a value with forbidden characters")
        checked[key] = (name, value)
    return tuple(checked.values())


def _was_refused(exc: BaseException, handled_by_caller: BaseException | None) -> bool:
    """True when the cause of a connect error is a TCP refusal (RST to our SYN).

    ``handled_by_caller`` is the exception that was already being handled when
    the request started. Python links it as implicit context to whatever fails
    inside the request, so the walk stops there: a refusal the caller is
    recovering from says nothing about this request.
    """
    cause: BaseException | None = exc
    for _ in range(8):
        if cause is None or cause is handled_by_caller:
            return False
        if isinstance(cause, ConnectionRefusedError):
            return True
        # httpcore re-raises without "from", so the refusal is only reachable
        # through the implicit context.
        cause = cause.__cause__ or cause.__context__
    return False


def _tls_alert(exc: BaseException, handled_by_caller: BaseException | None) -> bool:
    """True when the peer ended the TLS conversation with an alert.

    A server that requires a client certificate (Consul ``verify_incoming``,
    Go's ``RequireAndVerifyClientCert``) sends "certificate required" or
    "handshake failure": the host answered, so this is no sign of a host that
    is struggling. An EOF or a reset during the handshake is not an alert and
    still counts, and so does a timeout: a read that waits for TLS data is
    cancelled inside an ``ssl.SSLWantReadError`` handler, so the walk stops at
    the first timeout or cancellation. Only a plain ``ssl.SSLError`` (or a
    certificate verification error) is an alert. The walk is the one in
    ``_was_refused``.
    """
    if isinstance(exc, httpx.TimeoutException):
        return False
    cause: BaseException | None = exc
    for _ in range(8):
        if cause is None or cause is handled_by_caller:
            return False
        if isinstance(cause, TimeoutError | asyncio.CancelledError):
            return False
        if isinstance(cause, ssl.SSLError):
            return type(cause) in (ssl.SSLError, ssl.SSLCertVerificationError)
        cause = cause.__cause__ or cause.__context__
    return False


def _counts_against_host(exc: BaseException) -> bool:
    """Timeouts and resets feed the circuit breaker; our own errors do not."""
    if isinstance(exc, httpx.PoolTimeout):
        return False  # our own connection pool was busy, the host did nothing
    return isinstance(
        exc, httpx.TimeoutException | httpx.NetworkError | httpx.RemoteProtocolError | OSError
    )


def _check_submission(request: httpx.Request, net: GuardedNet) -> None:
    """A request that is not a read: only a form POST with a valid submission
    permit for its own path."""
    submission = request.extensions.get(_SUBMIT_KEY)
    if request.method != "POST" or not isinstance(submission, SubmissionPermit):
        raise PermitError(f"{request.method} request without a submission permit")
    net.guard.verify_submission(submission)
    # The path as it goes on the wire: httpx's ``url.path`` is decoded, and it
    # removes dot segments, so only the raw form is compared, byte for byte.
    raw_path = request.url.raw_path.split(b"?", 1)[0].decode("ascii")
    if raw_path != submission.path:
        raise PermitError("form POST path does not match its submission permit")
    # The URL holds the address; the origin is in the scheme and Host header.
    scheme, _, host = submission.origin.partition("://")
    if request.url.scheme != scheme or request.headers.get("host") != host:
        raise PermitError("form POST origin does not match its submission permit")
    if request.headers.get("content-type") != FORM_CONTENT_TYPE:
        raise PermitError("form POST must be application/x-www-form-urlencoded")


def _check_name(request: httpx.Request, permit: Permit, net: GuardedNet) -> None:
    """The name a request is asked by (``Host``, SNI) is its address or a name in scope."""
    asked = httpx.URL(f"http://{request.headers.get('host', '')}").raw_host.decode("ascii")
    sni = request.extensions.get("sni_hostname")
    try:
        named = normalize_ip(asked) != permit.ip or sni is not None
    except InvalidAddressError:
        secure = request.url.scheme == "https"
        named = net.guard.listed_name((asked,)) is None or sni != (asked if secure else None)
    if named:
        raise PermitError("HTTP request is asked by a name that is not in scope")


class _PermitTransport(httpx.AsyncBaseTransport):
    """Last line of defence: refuses any request whose destination does not
    match a valid permit, even if a bug higher up built the wrong URL."""

    def __init__(self, inner: httpx.AsyncBaseTransport, net: GuardedNet) -> None:
        self._inner = inner
        self._net = net

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        permit = request.extensions.get(_PERMIT_KEY)
        if not isinstance(permit, Permit):
            raise PermitError("HTTP request without a scope permit")
        self._net.verify(permit)
        try:
            destination = normalize_ip(request.url.host)
        except InvalidAddressError as exc:
            raise PermitError("HTTP request must target an IP literal") from exc
        if destination != permit.ip or _effective_port(request.url) != permit.port:
            raise PermitError("HTTP request destination does not match its permit")
        _check_name(request, permit, self._net)
        if request.url.userinfo or "authorization" in request.headers:
            raise PermitError("HTTP request must not carry credentials")
        if request.method not in ALLOWED_METHODS:
            _check_submission(request, self._net)
        response = await self._inner.handle_async_request(request)
        # httpx parses Location itself, even with follow_redirects=False, and
        # raises when it cannot. Redirects are this module's job, so httpx
        # never sees the header; the full header list is handed over here.
        response.extensions[_HEADERS_KEY] = tuple(response.headers.multi_items())
        if "location" in response.headers:
            del response.headers["location"]
        return response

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
        total_timeout: float = DEFAULT_TOTAL_TIMEOUT,
    ) -> None:
        if not user_agent or not _clean_header_value(user_agent):
            raise ValueError("User-Agent must be printable ASCII")
        if total_timeout <= 0:
            raise ValueError("total_timeout must be positive")
        self._net = net
        self._user_agent = user_agent
        self._total_timeout = total_timeout
        self._timeout = httpx.Timeout(read_timeout, connect=connect_timeout)
        self._client = httpx.AsyncClient(
            transport=_PermitTransport(net.http_transport(), net),
            follow_redirects=False,
            trust_env=False,
            timeout=self._timeout,
        )
        # Stateless on purpose: requests are pinned to the IP, so a jar would
        # replay one vhost's Set-Cookie to other vhosts, ports and checks.
        self._client.cookies.jar.set_policy(DefaultCookiePolicy(allowed_domains=[]))

    @property
    def response_timeout(self) -> float:
        """Seconds a server may wait before it answers: the shorter of the read
        and the total timeout."""
        read = self._timeout.read
        return self._total_timeout if read is None else min(read, self._total_timeout)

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
        enough: int | None = None,
        check: str = "",
        address: str | None = None,
        scope_name: str | None = None,
    ) -> HttpResult:
        """Send one read request and follow in-scope redirects.

        ``headers`` may only hold names from ``CALLER_HEADERS``. They are sent
        to the scheme, host and port of ``url`` only: a redirect to another
        host or port, or between https and http, gets our own headers and
        nothing else.

        ``address`` contacts that address instead of resolving the name in
        ``url``, which goes into ``Host`` and SNI: one of several sites on a server
        that was scanned by address. The name must be listed in scope, and the
        address in scope by itself or through ``scope_name``; nothing is resolved,
        and no redirect is followed.

        ``scope_name``: the in-scope name that the address (in ``url``, or
        ``address``) was resolved from, for a host in scope only through that name.
        It counts for that address alone, so a redirect cannot carry it to another
        one, and it changes neither ``Host`` nor SNI.

        ``enough``: once this many bytes of the body are read, the rest is waited for
        ``REST_TIMEOUT`` seconds. An answer that is slower, never ends or breaks off
        then is cut there (``truncated``) and not lost.

        Raises ``ValueError`` (before any traffic) for a URL or header this
        client refuses. The message never repeats the URL.
        """
        method = method.upper()
        if method not in ALLOWED_METHODS:
            raise ForbiddenMethodError(f"{method} is not allowed: Sussus only sends read requests")
        if max_body < 0:
            raise ValueError("max_body must not be negative")
        if address is not None and follow_redirects:
            raise ValueError("a request to a given address follows no redirect")
        caller_headers = _checked_caller_headers(headers)
        try:
            current = httpx.URL(url)
            endpoint = replace(_endpoint(current), scope_name=scope_name)
        except _UrlRejectedError as exc:
            raise ValueError(exc.text) from None
        except (httpx.InvalidURL, ValueError):
            # "from None" and a fixed text: the URL may hold credentials.
            raise ValueError("not a valid URL") from None
        named_address = endpoint.literal
        # The scheme is part of the origin: the target must not be able to
        # move a cookie that was given for https onto a clear-text connection.
        origin = (current.scheme, endpoint.host, endpoint.port)

        hops: list[Hop] = []
        last: HttpResult | None = None
        for _ in range(max_redirects + 1):
            # Headers a check supplied (a cookie, say) belong to the origin it
            # named. The target decides where a redirect goes, we do not.
            same_origin = (current.scheme, endpoint.host, endpoint.port) == origin
            try:
                ip = await self._resolve(endpoint, address)
                result = await self._send(
                    method,
                    current,
                    endpoint,
                    ip,
                    caller_headers if same_origin else (),
                    max_body,
                    check,
                    enough=enough,
                )
            except (OutOfScopeError, UnresolvableHostError) as exc:
                if last is None:
                    raise  # the first URL itself is out of scope
                reason = (
                    exc.decision.reason.name
                    if isinstance(exc, OutOfScopeError)
                    else "UNRESOLVABLE_HOST"
                )
                return self._blocked(last, _loggable(current), reason, check)

            hops.append(Hop(result.url, result.ip, result.status))
            last = replace(result, hops=tuple(hops))

            locations = last.header_values("location")
            if (
                not follow_redirects
                or method == "OPTIONS"
                or last.status not in REDIRECT_STATUSES
                or not locations
                or not locations[0]
            ):
                return last
            location = locations[0]
            if len(set(locations)) > 1:
                # Two different answers to "where next?": refuse to pick one.
                return self._blocked(last, _loggable_raw(location), "INVALID_URL", check)
            try:
                target = current.join(location)
            except (httpx.InvalidURL, ValueError):
                return self._blocked(last, _loggable_raw(location), "INVALID_URL", check)
            try:
                endpoint = _endpoint(target)
            except _UrlRejectedError as exc:
                return self._blocked(last, _loggable(target), exc.reason, check)
            if endpoint.literal is not None and endpoint.literal == named_address:
                endpoint = replace(endpoint, scope_name=scope_name)
            current = target

        assert last is not None
        return self._blocked(last, _loggable(current), "TOO_MANY_REDIRECTS", check)

    async def _submit_form(
        self,
        url: str,
        body: bytes,
        submission: SubmissionPermit,
        *,
        headers: Mapping[str, str] | None = None,
        max_body: int = DEFAULT_MAX_BODY,
        check: str = "",
    ) -> HttpResult:
        """One form POST, for ``GuardedFormSubmitter`` only (the architecture
        test refuses this name outside ``sussus.net``). Redirects are not
        followed: the answer is the submission's own."""
        caller_headers = _checked_caller_headers(headers)
        try:
            current = httpx.URL(url)
            endpoint = _endpoint(current)
        except _UrlRejectedError as exc:
            raise ValueError(exc.text) from None
        except (httpx.InvalidURL, ValueError):
            raise ValueError("not a valid URL") from None
        ip = await self._resolve(endpoint)
        result = await self._send(
            "POST",
            current,
            endpoint,
            ip,
            caller_headers,
            max_body,
            check,
            (body, submission),
        )
        return replace(result, hops=(Hop(result.url, result.ip, result.status),))

    def _blocked(self, last: HttpResult, location: str, reason: str, check: str) -> HttpResult:
        """Record a redirect that is not followed. ``location`` holds no credentials."""
        self._net.audit(
            "http_redirect_blocked",
            {"from": last.url, "location": location, "reason": reason, "check": check},
        )
        return replace(last, blocked_redirect=BlockedRedirect(location, reason))

    async def _resolve(self, endpoint: _Endpoint, address: str | None = None) -> IPAddress:
        """Pick the address to contact. Raises before queueing when out of scope."""
        if address is not None:
            # In scope without the name in the URL: nothing here says that it leads there.
            # And the rule for a name sent to a resolver: listed in scope, or not sent.
            self._net.authorize(address, endpoint.port, hostname=endpoint.scope_name)
            name = self._net.guard.authorize_lookup(endpoint.host)
            return self._net.authorize(address, endpoint.port, hostname=name).ip
        if endpoint.literal is not None:
            return self._net.authorize(
                endpoint.literal, endpoint.port, hostname=endpoint.authorised_by
            ).ip
        permits = await self._net.authorize_hostname(endpoint.host, endpoint.port)
        return permits[0].ip

    def _build_request(
        self,
        method: str,
        url: httpx.URL,
        endpoint: _Endpoint,
        permit: Permit,
        caller_headers: _HeaderList,
        form: tuple[bytes, SubmissionPermit] | None = None,
    ) -> httpx.Request:
        # Built from parts so nothing but scheme, port and path survives from
        # the URL: the destination is the authorised IP literal.
        pinned = httpx.URL(
            scheme=url.scheme, host=str(permit.ip), port=url.port, raw_path=url.raw_path
        )
        # Not built with the client's build_request: that would merge httpx's
        # default headers (keep-alive, its own User-Agent) and the cookie jar.
        headers = httpx.Headers(
            [
                ("Host", url.netloc.decode("ascii")),
                ("User-Agent", self._user_agent),
                ("Accept", "*/*"),
                ("Accept-Encoding", "identity"),
                # One connection per request: a pooled TLS connection would be
                # reused for another vhost on the same IP, with the wrong SNI.
                ("Connection", "close"),
            ]
        )
        for name, value in caller_headers:
            headers[name] = value  # allow-listed names only; replaces "Accept"
        extensions: dict[str, object] = {
            _PERMIT_KEY: permit,
            "timeout": self._timeout.as_dict(),
        }
        if url.scheme == "https" and endpoint.hostname is not None:
            extensions["sni_hostname"] = endpoint.hostname
        if form is None:
            return httpx.Request(method, pinned, headers=headers, extensions=extensions)
        body, submission = form
        headers["Content-Type"] = FORM_CONTENT_TYPE
        extensions[_SUBMIT_KEY] = submission
        return httpx.Request(method, pinned, headers=headers, content=body, extensions=extensions)

    async def _send(
        self,
        method: str,
        url: httpx.URL,
        endpoint: _Endpoint,
        address: IPAddress,
        caller_headers: _HeaderList,
        max_body: int,
        check: str,
        form: tuple[bytes, SubmissionPermit] | None = None,
        enough: int | None = None,
    ) -> HttpResult:
        ip = str(address)
        handled_by_caller = sys.exception()
        async with self._net.limiter.slot(ip):
            # Authorised here, not before queueing: the wait for a slot can
            # outlive a permit, and the time window may have closed meanwhile.
            permit = self._net.authorize(address, endpoint.port, hostname=endpoint.authorised_by)
            request = self._build_request(method, url, endpoint, permit, caller_headers, form)
            record = {
                "method": method,
                "url": str(url),
                "ip": ip,
                "port": endpoint.port,
                "check": check,
            }
            # From here the request is in the transport's hands, so every way
            # out (also cancellation) writes exactly one audit record.
            try:
                exchange = await self._exchange(request, max_body, enough)
            except BaseException as exc:
                refused = isinstance(
                    exc, httpx.ConnectError | ConnectionRefusedError
                ) and _was_refused(exc, handled_by_caller)
                alert = not refused and _tls_alert(exc, handled_by_caller)
                if refused or alert:
                    # "Port closed" is a healthy answer, as for a plain TCP
                    # connect, and so is a TLS alert (a client certificate
                    # required): neither may push the host towards "degraded".
                    self._net.limiter.record_success(ip)
                elif _counts_against_host(exc):
                    self._net.limiter.record_failure(ip)
                outcome: dict[str, object] = {"error": type(exc).__name__}
                if refused:
                    outcome["refused"] = True
                if alert:
                    outcome["tls_alert"] = True
                self._net.audit("http_request", {**record, **outcome})
                raise
            self._net.limiter.record_success(ip)
            self._net.audit("http_request", {**record, "status": exchange.status})

        return HttpResult(
            url=str(url),
            ip=ip,
            status=exchange.status,
            headers=exchange.headers,
            body=exchange.body,
            truncated=exchange.truncated,
        )

    async def _exchange(
        self, request: httpx.Request, max_body: int, enough: int | None = None
    ) -> _Exchange:
        """Send ``request`` and read at most ``max_body`` raw body bytes."""
        # The httpx timeouts are per socket operation, so a server dripping
        # one byte at a time would hold a host slot for days without this.
        deadline = asyncio.timeout(self._total_timeout)
        has_enough = False
        try:
            async with deadline:
                response = await self._client.send(request, stream=True)
                try:
                    chunks: list[bytes] = []
                    size = 0
                    truncated = False
                    # Raw bytes straight from the transport: httpx's
                    # Content-Encoding decoders have no output limit, so a
                    # small compressed body could fill the memory.
                    stream = response.stream
                    assert isinstance(stream, httpx.AsyncByteStream)
                    async for chunk in stream:
                        room = max_body - size
                        if len(chunk) > room:
                            chunks.append(chunk[:room])
                            truncated = True
                            break
                        chunks.append(chunk)
                        size += len(chunk)
                        if enough is not None and size >= enough and not has_enough:
                            has_enough = True
                            rest = asyncio.get_running_loop().time() + REST_TIMEOUT
                            deadline.reschedule(min(rest, deadline.when() or rest))
                finally:
                    await response.aclose()
        except (TimeoutError, httpx.TransportError) as exc:
            if has_enough:
                truncated = True
            elif deadline.expired():
                raise HttpDeadlineError(
                    f"no complete response within {self._total_timeout:g} s"
                ) from exc
            else:
                raise
        headers: _HeaderList = response.extensions.get(
            _HEADERS_KEY, tuple(response.headers.multi_items())
        )
        return _Exchange(response.status_code, headers, b"".join(chunks), truncated)
