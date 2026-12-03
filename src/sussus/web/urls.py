"""URLs the crawler may request: normalisation, the origin lock and the deny list.

Everything here is a pure function of strings. ``normalize`` is the single
gate: a URL that comes back ``None`` is never requested, whatever its source
(a link, a form, a redirect, robots.txt).
"""

from __future__ import annotations

import ipaddress
import re
import string
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit

from sussus.engagement.web import Origin
from sussus.scope.targets import is_valid_hostname

MAX_REQUEST_TARGET = 512  # path and query together, as for the per-service checks
MAX_URL = 2048  # longer links are not even parsed

# Words in a path segment or a parameter name that mark a link which may change
# state when fetched (docs/web-app-testing.md section 3.3).
DENY_WORDS = frozenset(
    {
        "logout",
        "logoff",
        "signout",
        "signoff",
        "delete",
        "remove",
        "destroy",
        "drop",
        "purge",
        "reset",
        "unsubscribe",
        "cancel",
        "revoke",
        "disable",
        "approve",
        "confirm",
        "activate",
        "install",
        "uninstall",
        "upgrade",
        "restart",
        "reboot",
        "shutdown",
        "checkout",
        "pay",
        "purchase",
        "order",
        "transfer",
        "send",
    }
)
# Two-word forms written with a separator ("log-out", "sign_out").
DENY_PAIRS = frozenset({("log", "out"), ("log", "off"), ("sign", "out"), ("sign", "off")})
# Skip reasons that are audited one by one and listed in the report.
AUDITED_SKIPS = frozenset({"deny_list", "excluded", "debug_endpoint"})
# Parameters whose *value* names an action.
ACTION_PARAMS = frozenset({"action", "cmd", "command", "do", "op", "method", "mode", "task"})

# Debug and diagnostics endpoints that hand out other users' requests, secrets
# or memory, or change state when fetched (a heap dump is written on the server
# for every GET or HEAD of /actuator/heapdump; Trace.axd?clear=1 wipes the trace
# log). The crawler, the probes, the form submitter and the contained browser
# never request them; the dedicated checks (spring-boot-actuator-exposed,
# symfony-profiler-exposed, aspnet-trace-exposed) send their own fixed requests.
# Matched case-insensitively against every segment, as written and as a lenient
# server reads it, and with an extension dropped (Spring MVC's suffix match
# serves /heapdump.json as /heapdump) (docs/plugins.md, "Debug endpoints").
DEBUG_SEGMENTS = frozenset(
    {
        "heapdump",
        "threaddump",
        "jolokia",
        "httptrace",
        "httpexchanges",
        "logfile",
        "_profiler",
        "_wdt",
        "trace.axd",
        "elmah.axd",
        "elmah",  # ELMAH.MVC's default route
    }
)
# Spring Boot 1.x serves its endpoints at the root of the management path, which
# may sit below a servlet context path or a management.context-path (/app/env,
# /manage/trace): refused as the last segment at any depth, and as the segment
# before a property name (/env/<name> reads one property).
DEBUG_LAST_SEGMENTS = frozenset({"env", "configprops", "dump", "trace", "heapdump", "jolokia"})
# Boot 2+ endpoints with management.endpoints.web.base-path=/ (other users'
# sessions and audit events): refused at the root only.
DEBUG_ROOT_PATHS = frozenset({"sessions", "auditevents"})
# Below /actuator/ only the discovery page itself may be fetched.
ACTUATOR_SEGMENT = "actuator"

# Files that are never HTML and never worth a request.
SKIP_EXTENSIONS = frozenset(
    {
        "7z", "avi", "bin", "bmp", "bz2", "css", "dmg", "doc", "docx", "eot", "exe", "flac",
        "gif", "gz", "ico", "iso", "jar", "jpeg", "jpg", "m4a", "mov", "mp3", "mp4", "mpeg",
        "msi", "odt", "ogg", "otf", "pdf", "png", "ppt", "pptx", "rar", "svg", "tar", "tgz",
        "tif", "tiff", "ttf", "wav", "webm", "webp", "woff", "woff2", "xls", "xlsx", "zip",
    }
)  # fmt: skip

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SPLIT = re.compile(r"[^a-z0-9]+")


def words(text: str) -> list[str]:
    """Lower-case words of a path segment or name: ``deleteUser`` -> delete, user."""
    return [w for w in _SPLIT.split(_CAMEL.sub(" ", text).lower()) if w]


def _denied_words(text: str) -> bool:
    found = words(text)
    if any(w in DENY_WORDS for w in found):
        return True
    return any((found[i], found[i + 1]) in DENY_PAIRS for i in range(len(found) - 1))


_UNRESERVED = frozenset(string.ascii_letters + string.digits + "-._~")
_PATH_SAFE = frozenset("/:@!$&'()*+,;=")
_HEX = frozenset(string.hexdigits)


def denied_name(text: str) -> bool:
    """Whether a name (a form field, say) names a state-changing action."""
    return _denied_words(text)


def _normalize_path(path: str) -> str:
    """One spelling per path (RFC 3986 section 6.2.2): unreserved characters
    decoded, other escapes upper-cased and kept (``%2F`` stays a byte of a
    segment, not a separator), everything else percent-encoded as UTF-8."""
    out: list[str] = []
    i = 0
    while i < len(path):
        c = path[i]
        if c == "%" and len(path) >= i + 3 and path[i + 1] in _HEX and path[i + 2] in _HEX:
            char = chr(int(path[i + 1 : i + 3], 16))
            out.append(char if char in _UNRESERVED else "%" + path[i + 1 : i + 3].upper())
            i += 3
            continue
        out.append(c if c in _UNRESERVED or c in _PATH_SAFE else quote(c, safe=""))
        i += 1
    return "".join(out)


def _remove_dot_segments(path: str) -> str:
    """RFC 3986 section 5.2.4."""
    output: list[str] = []
    segments = path.split("/")
    for i, segment in enumerate(segments):
        last = i == len(segments) - 1
        if segment == ".":
            if last:
                output.append("")
            continue
        if segment == "..":
            if len(output) > 1:
                output.pop()
            if last:
                output.append("")
            continue
        output.append(segment)
    result = "/".join(output)
    return result if result.startswith("/") else "/" + result


def _host_of(netloc_host: str) -> str | None:
    try:
        return ipaddress.ip_address(netloc_host).compressed
    except ValueError:
        pass
    if not netloc_host.isascii():
        return None
    name = netloc_host.lower().rstrip(".")
    return name if is_valid_hostname(name) else None


_SEPARATOR = re.compile(r"%2f|%5c|\\", re.IGNORECASE)
_PROFILER_SEGMENTS = frozenset({"_profiler", "_wdt"})


def mask_profile_tokens(path: str) -> str:
    """``/_profiler/1c3375?..`` -> ``/_profiler/<token>``: the segment after
    ``/_profiler/`` or ``/_wdt/`` is a Symfony profile token. Also when the
    separator is encoded (``/_profiler%2F1c3375``: Symfony's router matches the
    decoded path) or the name is (``/%5Fwdt/...``); such a path is shown with
    plain slashes. ``sussus.net.browser`` applies the same rule."""
    parts = _SEPARATOR.sub("/", path).split("/")
    found = False
    for i in range(1, len(parts)):
        name = unquote(parts[i - 1].split(";", 1)[0]).lower()
        if name in _PROFILER_SEGMENTS and parts[i]:
            parts[i] = "<token>"
            found = True
    return "/".join(parts) if found else path


@dataclass(frozen=True, slots=True)
class WebUrl:
    """A normalised absolute URL: ``origin`` plus ``target`` (path and query)."""

    origin: Origin
    path: str
    query: tuple[tuple[str, str], ...]

    @property
    def target(self) -> str:
        if not self.query:
            return self.path
        return f"{self.path}?{urlencode(self.query, quote_via=quote)}"

    def __str__(self) -> str:
        return f"{self.origin}{self.target}"

    @property
    def masked(self) -> str:
        """For reports and the store: parameter names kept, values masked, and a
        Symfony profile token in the path masked too (it opens that profile)."""
        path = mask_profile_tokens(self.path)
        if not self.query:
            return f"{self.origin}{path}"
        pairs = "&".join(f"{quote(k)}=<{len(v)}>" for k, v in self.query)
        return f"{self.origin}{path}?{pairs}"

    @property
    def shape(self) -> tuple[str, tuple[str, ...]]:
        """Path and sorted parameter names: URLs of one shape differ in values only."""
        return self.path, tuple(sorted({k for k, _ in self.query}))

    def with_param(self, name: str, value: str) -> WebUrl:
        """This URL with one parameter's value replaced (or added)."""
        replaced = False
        query: list[tuple[str, str]] = []
        for key, old in self.query:
            if key == name and not replaced:
                query.append((key, value))
                replaced = True
            elif key != name:
                query.append((key, old))
        if not replaced:
            query.append((name, value))
        return WebUrl(self.origin, self.path, tuple(query))


def normalize(raw: str, base: str | None = None) -> WebUrl | None:
    """Resolve ``raw`` against ``base`` and normalise it; ``None`` when unusable.

    Unusable: not http(s), credentials, an invalid host or port, non-ASCII after
    percent-encoding, or a path and query longer than ``MAX_REQUEST_TARGET``.
    The fragment is dropped, dot segments are removed, the query is sorted.
    """
    text = raw.strip()
    if not text or len(text) > MAX_URL or any(c in text for c in "\r\n\t\x00"):
        return None
    try:
        absolute = urljoin(base, text) if base else text
        parts = urlsplit(absolute)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or "@" in parts.netloc or not parts.hostname:
        return None
    host = _host_of(parts.hostname)
    if host is None or port == 0:
        return None
    default = 443 if scheme == "https" else 80
    origin = Origin(scheme, host, port or default)  # type: ignore[arg-type]
    path = _remove_dot_segments(_normalize_path(parts.path or "/"))
    try:
        pairs = parse_qsl(parts.query, keep_blank_values=True, errors="strict")
    except (ValueError, UnicodeDecodeError):
        return None
    url = WebUrl(origin, path, tuple(sorted(pairs)))
    target = url.target
    if len(target) > MAX_REQUEST_TARGET or not target.isascii():
        return None
    return url


def inside(url: WebUrl, origin: Origin, base_path: str) -> bool:
    """The origin lock: same scheme, host and port, under the base path."""
    return url.origin == origin and url.path.startswith(base_path)


_PERCENT_U = re.compile(r"%u([0-9a-f]{4})", re.IGNORECASE)


def _lenient(path: str) -> str:
    """The path as a lenient server may read it: IIS's ``%uXXXX`` escapes
    decoded, path parameters dropped (``/app/..;/admin`` is ``/admin`` to
    Tomcat), encoded separators decoded, then dot segments removed. Excludes
    are matched against this too."""
    path = _PERCENT_U.sub(lambda m: quote(chr(int(m[1], 16)), safe=""), path)
    segments = [s.split(";", 1)[0] for s in path.split("/")]
    joined = "/".join(segments)
    for escape in ("%2F", "%2f", "%5C", "%5c"):
        joined = joined.replace(escape, "/")
    joined = joined.replace("\\", "/")
    while "//" in joined:
        joined = joined.replace("//", "/")
    return _remove_dot_segments(joined)


def _names(segment: str) -> set[str]:
    """A segment as a server may match it: as written, without trailing dots
    and spaces (Windows drops them), and without an extension."""
    plain = segment.rstrip(". ")
    return {segment, plain, plain.split(".", 1)[0]} - {""}


def debug_endpoint(path: str) -> bool:
    """Whether ``path`` is a debug endpoint no part of the web stage may request
    (``DEBUG_SEGMENTS``, anything below ``/actuator/``, a Spring Boot 1.x
    endpoint, ``DEBUG_ROOT_PATHS`` at the root). Both the path as written and
    as a lenient server reads it count."""
    for candidate in (path, _lenient(path)):
        segments = [_names(unquote(s).lower()) for s in candidate.split("/") if s]
        if any(names & DEBUG_SEGMENTS for names in segments):
            return True
        if segments and segments[-1] & DEBUG_LAST_SEGMENTS:
            return True
        if len(segments) >= 2 and "env" in segments[-2]:
            return True  # /env/<name>
        if len(segments) == 1 and segments[0] & DEBUG_ROOT_PATHS:
            return True
        for i, names in enumerate(segments[:-1]):
            if ACTUATOR_SEGMENT in names and any(segments[i + 1 :]):
                return True
    return False


def deny_reason(url: WebUrl, exclude: Iterable[str] = ()) -> str | None:
    """Why the crawler must not request ``url``, or ``None``.

    ``excluded``: under a path prefix the engagement excludes.
    ``debug_endpoint``: a debug or diagnostics endpoint (``debug_endpoint``).
    ``deny_list``: a path segment or parameter name names a state-changing
    action, or an action parameter's value does.
    """
    if any(p.startswith(prefix) for p in (url.path, _lenient(url.path)) for prefix in exclude):
        return "excluded"
    if debug_endpoint(url.path):
        return "debug_endpoint"
    for segment in url.path.split("/"):
        if segment and _denied_words(unquote(segment)):
            return "deny_list"
    for key, value in url.query:
        if _denied_words(key):
            return "deny_list"
        if key.lower() in ACTION_PARAMS and _denied_words(value):
            return "deny_list"
    return None


def request_refusal(raw: str, exclude: Iterable[str] = ()) -> str | None:
    """``deny_reason`` for a URL a page asks for in the contained browser.

    The browser forwards the URL as the page wrote it, so a URL ``normalize``
    cannot use (too long, invalid UTF-8 in the query) is refused as
    ``invalid``, and the path as written is held against the debug endpoints
    too (``/trace.%u0061xd`` is ``/trace.axd`` to IIS). The browser's origin
    lock stays in ``sussus.net.browser``."""
    url = normalize(raw)
    if url is None:
        return "invalid"
    reason = deny_reason(url, exclude)
    if reason is not None:
        return reason
    try:
        written = urlsplit(raw).path
    except ValueError:
        return "invalid"
    return "debug_endpoint" if debug_endpoint(written) else None


def skipped_extension(url: WebUrl) -> bool:
    last = url.path.rsplit("/", 1)[-1]
    if "." not in last:
        return False
    return last.rsplit(".", 1)[-1].lower() in SKIP_EXTENSIONS
