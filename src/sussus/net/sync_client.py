"""HTTP client for ``sussus db sync``: public data sources only.

This is the counterpart of the scan client. The scan client can reach only
in-scope targets; this one can reach only the data-source hosts below, with
GET only. Neither can do the other's job, so vulnerability lookups can never
send target data anywhere, and a sync can never touch a target.

What it refuses, always before any traffic: a host that is not a key of
``ALLOWED_HOSTS``, an IP literal, anything but https on the default port, and
credentials in a URL. Redirects are checked here hop by hop; the HTTP library
follows none. Proxy settings, netrc and cookies are not used.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import zlib
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import httpx

# Hosts a sync may contact, each with the hosts it may be redirected to.
# A redirect anywhere else is an error, never followed.
ALLOWED_HOSTS: Mapping[str, frozenset[str]] = {
    "api.github.com": frozenset(),
    "github.com": frozenset({"release-assets.githubusercontent.com"}),
    "release-assets.githubusercontent.com": frozenset(),
    "raw.githubusercontent.com": frozenset(),
    "nvd.nist.gov": frozenset(),
    "services.nvd.nist.gov": frozenset(),
    "www.cisa.gov": frozenset(),
    "epss.empiricalsecurity.com": frozenset({"epss.empiricalsecurity.com"}),
    "endoflife.date": frozenset(),
    # OSV.dev exports: npm, Debian, Alpine (docs/data-sources.md, "OSV").
    "storage.googleapis.com": frozenset(),
    # Canonical's Ubuntu OSV tarball (docs/data-sources.md, "OSV (distribution advisories)").
    "security-metadata.canonical.com": frozenset(),
    # Microsoft's Security Update Guide (docs/data-sources.md, "MSRC (Windows updates)").
    "api.msrc.microsoft.com": frozenset(),
}

MAX_REDIRECTS = 3
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
# Set by this client on every request; a caller may not send its own.
_OWN_HEADERS = frozenset({"accept-encoding", "host", "range", "user-agent"})
_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+")
_CONTENT_RANGE = re.compile(r"bytes (\d{1,18})-\d{1,18}/(\d{1,18}|\*)")


class SyncHttpError(Exception):
    """Transport failure, disallowed host or redirect, or a body over the size cap."""


class SyncNotModified(SyncHttpError):
    """The file is still the one the caller has (304)."""


@dataclass(frozen=True, slots=True)
class SyncResponse:
    url: str  # final URL after allowed redirects
    status: int
    headers: Mapping[str, str]  # lower-case names
    body: bytes


@dataclass(frozen=True, slots=True)
class Download:
    url: str  # final URL after allowed redirects
    path: Path
    size: int
    sha256: str  # hex digest of the complete file
    headers: Mapping[str, str]


def _clean(value: str) -> bool:
    # Printable ASCII with no blank at either end: nothing that can split a
    # header, and nothing the wire encoder would refuse by quoting the value.
    return value == value.strip(" \t") and all(c == "\t" or " " <= c <= "~" for c in value)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _host(url: httpx.URL) -> str:
    # The name as it is connected to. ``url.host`` decodes punycode and raises on
    # a label that is not valid IDNA, which a Location header may well contain.
    return url.raw_host.decode("ascii")


def _refusal(url: httpx.URL) -> str | None:
    """Why ``url`` may not be requested, or None. Decided before any traffic."""
    host = _host(url)
    if url.scheme != "https":
        return "only https is allowed"
    if url.userinfo:
        return "credentials in a URL are not allowed"
    if _is_ip(host):
        # Also when someone lists one: a data source is a name, a target is an address.
        return "an IP address is not a data source"
    if host not in ALLOWED_HOSTS:
        return f"host {host[:80]!r} is not a data source"
    if url.port is not None:  # httpx reads ":443" as no port
        return "only the default port is allowed"
    return None


def _parse(url: str) -> httpx.URL:
    try:
        parsed = httpx.URL(url)
    except (httpx.InvalidURL, ValueError):
        # Fixed text and "from None": the URL may hold credentials.
        raise SyncHttpError("refused: not a valid URL") from None
    reason = _refusal(parsed)
    if reason is not None:
        raise SyncHttpError(f"{'URL' if parsed.userinfo else url}: refused, {reason}")
    return parsed


def _redirect_target(url: str, origin: str, current: httpx.URL, locations: list[str]) -> httpx.URL:
    """Where an allowed redirect leads. Raises before anything is sent there."""
    # Messages name the URL the caller asked for and never quote Location: it is
    # text chosen by the server, and a signed asset URL carries a token.
    try:
        (location,) = set(locations)  # two different targets: refuse to pick one
        target = current.join(location)
    except (httpx.InvalidURL, ValueError):
        raise SyncHttpError(f"{url}: redirect with an unusable Location") from None
    reason = _refusal(target)
    host = _host(target)
    if reason is None and host != _host(current) and host not in ALLOWED_HOSTS[origin]:
        reason = f"{origin} may not redirect to {host}"
    if reason is not None:
        raise SyncHttpError(f"{url}: redirect refused, {reason}")
    return target


def _caller_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    for name, value in (headers or {}).items():
        if not _HEADER_NAME.fullmatch(name) or name.lower() in _OWN_HEADERS:
            raise ValueError(f"request header {name!r} may not be set by the caller")
        if not _clean(value):
            # The value is not repeated: it may be the API key.
            raise ValueError(f"request header {name!r} has a value with forbidden characters")
    return dict(headers or {})


def _raw(response: httpx.Response) -> Iterator[bytes]:
    # The bytes as received. httpx's own iterators decode Content-Encoding with
    # no output limit, so one small chunk could inflate past any cap.
    stream = response.stream
    assert isinstance(stream, httpx.SyncByteStream)
    return iter(stream)


def _encoding(response: httpx.Response) -> str:
    value: str = response.headers.get("content-encoding", "identity")
    return value.strip().lower()


def _body(url: str, response: httpx.Response, max_bytes: int) -> bytes:
    """Read and decode the body; stops as soon as it is larger than ``max_bytes``."""
    encoding = _encoding(response)
    if encoding not in ("identity", "gzip"):
        raise SyncHttpError(f"{url}: content encoding other than gzip")
    inflater = zlib.decompressobj(wbits=31) if encoding == "gzip" else None
    body = bytearray()
    received = 0
    for chunk in _raw(response):
        received += len(chunk)
        if inflater is not None:
            try:
                # One byte more than fits is enough to know the cap is exceeded.
                chunk = inflater.decompress(chunk, max_bytes + 1 - len(body))
            except zlib.error:
                raise SyncHttpError(f"{url}: body is not valid gzip") from None
            if inflater.unused_data:
                raise SyncHttpError(f"{url}: data after the end of the gzip body")
        body += chunk
        if len(body) > max_bytes:
            raise SyncHttpError(f"{url}: body larger than {max_bytes} bytes")
    if inflater is not None and received and not inflater.eof:
        raise SyncHttpError(f"{url}: gzip body ends early")
    return bytes(body)


class SyncClient:
    def __init__(
        self,
        user_agent: str,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 60.0,
    ) -> None:
        if not user_agent or not _clean(user_agent):
            raise ValueError("User-Agent must be printable ASCII")
        self._user_agent = user_agent
        self._client = httpx.Client(
            transport=transport,
            timeout=timeout,
            follow_redirects=False,  # every hop is checked in _open first
            trust_env=False,  # no proxy, netrc or CA file from the environment
        )

    @contextmanager
    def _open(
        self, url: str, caller: Mapping[str, str] | None, own: Mapping[str, str]
    ) -> Iterator[httpx.Response]:
        """GET ``url`` through allowed redirects; yields the final response, body unread."""
        current = _parse(url)
        origin = _host(current)
        extra = _caller_headers(caller)
        try:
            for _ in range(MAX_REDIRECTS + 1):
                headers = httpx.Headers({"Accept": "*/*"})
                if _host(current) == origin:
                    # A caller's headers (the NVD key) are for the host it named only.
                    headers.update(extra)
                headers.update({**own, "User-Agent": self._user_agent})
                # Built here, not by the client: no default headers, no cookies.
                request = httpx.Request("GET", current, headers=headers)
                try:
                    response = self._client.send(request, stream=True)
                except (httpx.InvalidURL, ValueError):
                    # httpx parses Location although it follows nothing, and lets
                    # URL and IDNA errors out as they are. It has closed the response.
                    raise SyncHttpError(f"{url}: redirect with an unusable Location") from None
                try:
                    locations = response.headers.get_list("location")
                    if response.status_code not in _REDIRECT_STATUSES or not locations:
                        yield response
                        return
                    current = _redirect_target(url, origin, current, locations)
                finally:
                    response.close()
        except httpx.TransportError as exc:
            # Type only, and no chaining: the message can quote bytes a server or
            # proxy sent, and the exception holds the request with its headers.
            raise SyncHttpError(f"{url}: {type(exc).__name__}") from None
        raise SyncHttpError(f"{url}: more than {MAX_REDIRECTS} redirects")

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        max_bytes: int = 64 * 1024 * 1024,
    ) -> SyncResponse:
        """GET a small resource into memory.

        Returns the response whatever its status (200, 304, 404, 429, ...); the
        caller decides. Raises :class:`SyncHttpError` for a host outside
        ``ALLOWED_HOSTS``, a redirect to a host not allowed for the origin, a
        non-https URL, a transport error, or a body larger than ``max_bytes``
        (measured after content decoding).
        """
        if max_bytes < 0:
            raise ValueError("max_bytes must not be negative")
        with self._open(url, headers, {"Accept-Encoding": "gzip"}) as response:
            body = _body(url, response, max_bytes)
            return SyncResponse(
                str(response.url), response.status_code, dict(response.headers.items()), body
            )

    def download(
        self,
        url: str,
        dest: Path,
        *,
        max_bytes: int,
        headers: Mapping[str, str] | None = None,
    ) -> Download:
        """Stream a large file to ``dest`` (no content decoding), resuming a partial file.

        A partial download is kept as ``dest`` + ".part" and continued with a
        Range request when the server supports it; ``dest`` appears only when
        the file is complete. Raises :class:`SyncHttpError` on any status other
        than 200/206, and for the same reasons as :meth:`get`; :class:`SyncNotModified`
        when ``headers`` held a condition and the server answered 304.

        A resumed part is not checked against the remote file (no If-Range), so
        ``dest`` must name one version of it and the caller must verify the
        returned digest: a part of an older version yields a spliced file.
        """
        if max_bytes < 0:
            raise ValueError("max_bytes must not be negative")
        part = dest.with_name(dest.name + ".part")
        dest.parent.mkdir(parents=True, exist_ok=True)
        for retried in (False, True):
            offset = part.stat().st_size if part.exists() else 0
            own = {"Accept-Encoding": "identity"}
            if offset:
                own["Range"] = f"bytes={offset}-"
            with self._open(url, headers, own) as response:
                status = response.status_code
                if status == 416 and offset and not retried:
                    part.unlink()  # the part does not fit the remote file: start over, once
                    continue
                span = _CONTENT_RANGE.fullmatch(response.headers.get("content-range", ""))
                if status == 200:
                    offset = 0  # no Range was sent, or the server ignored it
                    expected = response.headers.get("content-length", "*")
                elif status == 304 and headers:
                    raise SyncNotModified(f"{url}: not modified")
                elif status != 206:
                    raise SyncHttpError(f"{url}: HTTP {status}")
                elif not offset or span is None or int(span[1]) != offset:
                    raise SyncHttpError(f"{url}: 206 that does not continue at byte {offset}")
                else:
                    expected = span[2]
                if _encoding(response) != "identity":
                    # Saving it would put another file than the one asked for on disk.
                    raise SyncHttpError(f"{url}: content encoding on a download")
                digest = hashlib.sha256()
                if offset:
                    with part.open("rb") as existing:
                        while block := existing.read(1024 * 1024):
                            digest.update(block)
                size = offset
                with part.open("ab" if offset else "wb") as out:
                    for chunk in _raw(response):
                        size += len(chunk)
                        if size > max_bytes:
                            break
                        out.write(chunk)
                        digest.update(chunk)
                if size > max_bytes:
                    part.unlink()  # never a file we accept, so nothing worth resuming
                    raise SyncHttpError(f"{url}: body larger than {max_bytes} bytes")
                if expected.isdecimal() and size != int(expected):
                    # The part stays: the next call continues from it.
                    raise SyncHttpError(f"{url}: incomplete, {size} of {expected} bytes")
                part.replace(dest)
                return Download(
                    str(response.url),
                    dest,
                    size,
                    digest.hexdigest(),
                    dict(response.headers.items()),
                )
        raise AssertionError("unreachable: the second pass returns or raises")

    def close(self) -> None:
        self._client.close()
