"""URLs the crawler may request: normalisation, the origin lock and the deny list.

Everything here is a pure function of strings. ``normalize`` is the single
gate: a URL that comes back ``None`` is never requested, whatever its source
(a link, a form, a redirect, robots.txt).
"""

from __future__ import annotations

import ipaddress
import re
import string
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit

from sussus.engagement.web import Origin
from sussus.scope.targets import is_valid_hostname

MAX_REQUEST_TARGET = 512  # path and query together, as for the per-service checks
MAX_URL = 2048  # longer links are not even parsed

# Words in a path segment or a parameter name that mark a link which may change
# state, or log in, when fetched (docs/web-app-testing.md section 3.3).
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
        "guestlogin",
        "guestauth",
    }
)
# Two-word forms: with a separator ("log-out", "sign_out") or in camel case.
# A guest login is a login: TeamCity's /guestLogin.html?guest=1 (linked from its login
# page) and /guestAuth/ give the visitor a guest session.
DENY_PAIRS = frozenset(
    {
        ("log", "out"),
        ("log", "off"),
        ("sign", "out"),
        ("sign", "off"),
        ("guest", "login"),
        ("guest", "auth"),
    }
)
# Whole segments, one after the other, of GET requests that were seen to change something
# or log in (docs/web-app-testing.md section 3.3). Compared in lower case, without an
# extension, as written and as a lenient server reads the path.
DENY_SEQUENCES: tuple[tuple[str, ...], ...] = (
    ("startup", "user"),  # Jellyfin before its set-up: makes an administrator
    ("startup", "firstuser"),  # the same handler
    ("api", "message"),  # ActiveMQ: takes a message off the queue
    ("rest", "login"),  # n8n before 2.x without an owner: hands out the owner's session
    ("wizard",),  # a set-up wizard, like "install"; SABnzbd's stores a language on Windows
)
# The last segment "new" usually shows an empty form (/posts/new), but HedgeDoc
# and CodiMD create a note for every GET of it. See _creates_new.
NEW_SEGMENT = "new"
# Skip reasons that are audited one by one and listed in the report.
AUDITED_SKIPS = frozenset({"deny_list", "excluded", "debug_endpoint"})
# Parameters whose *value* names an action.
ACTION_PARAMS = frozenset({"action", "cmd", "command", "do", "op", "method", "mode", "task"})

# Debug and diagnostics endpoints that hand out other users' requests, secrets
# or memory, or change state when fetched (a heap dump is written on the server
# for every GET or HEAD of /actuator/heapdump; Trace.axd?clear=1 wipes the trace
# log; Go's /debug/pprof/profile runs a CPU profile for 30 seconds, and the
# Prometheus, Consul and etcd indexes link to it). The crawler, the probes, the
# form submitter, the contained browser and web-js-libraries (for the scripts a
# page names) never request them; the dedicated checks
# (spring-boot-actuator-exposed, symfony-profiler-exposed, aspnet-trace-exposed,
# elmah-log-exposed) send their own fixed requests.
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
        "pprof",  # Go's net/http/pprof (/debug/pprof/profile, trace, heap)
    }
)
# Spring Boot 1.x serves its endpoints at the root of the management path, which
# may sit below a servlet context path or a management.context-path (/app/env,
# /manage/trace): refused as the last segment at any depth, and as the segment
# before a selector (/env/<name> reads one property, /configprops/<prefix>).
# auditevents lists logins with their session ids (checked on Boot 1.5.22 under
# management.context-path=/manage).
DEBUG_LAST_SEGMENTS = frozenset(
    {"env", "configprops", "dump", "trace", "heapdump", "jolokia", "auditevents"}
)
# Static-file extensions: /assets/env.js is a script, not /env by Spring MVC's
# suffix match. Only DEBUG_LAST_SEGMENTS are judged this way: a heap dump,
# jolokia or a profiler is refused whatever its extension.
STATIC_EXTENSIONS = frozenset(
    {"js", "mjs", "css", "map", "html", "htm", "txt", "md", "png", "jpg", "jpeg", "gif",
     "svg", "ico", "webp", "woff", "woff2", "ttf"}
)  # fmt: skip
# Boot 2+ with management.endpoints.web.base-path=/: sessions (other users'
# sessions) is refused at the root, and at any depth when asked with a
# username, as Actuator's sessions endpoint is (deny_reason).
DEBUG_ROOT_PATHS = frozenset({"sessions"})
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
_PERCENT_U = re.compile(r"%u([0-9a-f]{4})", re.IGNORECASE)
_LOCATION_HEAD = re.compile(r"^([a-z][a-z0-9+.-]*:)?([/\\]*)", re.IGNORECASE)
_C0_AND_SPACE = "".join(chr(c) for c in range(0x21))
# WHATWG's special schemes: a backslash separates like a slash.
_SPECIAL_SCHEMES = frozenset({"http:", "https:", "ws:", "wss:", "ftp:", "file:"})


def _percent_u(match: re.Match[str]) -> str:
    code = int(match[1], 16)
    if 0xD800 <= code <= 0xDFFF:
        return match[0]  # a lone surrogate: no character, left as written
    return quote(chr(code), safe="")


def _decode_percent_u(path: str) -> str:
    """IIS's ``%uXXXX`` escapes, re-escaped as ordinary percent-escapes."""
    return _PERCENT_U.sub(_percent_u, path)


def _mask_view(text: str) -> str | None:
    parts = text.split("/")
    for i, part in enumerate(parts):
        # A segment may hold the token itself behind a separator or a path
        # parameter once decoded ("_wdt.\\c0ffee" as a lenient server reads it).
        pieces = re.split(r"[/\\;]", unquote(part).lower())
        found = _names(pieces[0]) & _PROFILER_SEGMENTS
        if not found:
            continue
        rest = ["<token>" if p else p for p in parts[i + 1 :]]
        if any(pieces[1:]):
            return "/".join([*parts[:i], min(found), "<token>", *rest])
        if any(rest):
            return "/".join(parts[: i + 1] + rest)
        return None  # "/_profiler/", "/_profiler.php": no token
    return None


def mask_profile_tokens(path: str) -> str:
    """``/_profiler/1c3375`` -> ``/_profiler/<token>``: what follows a segment
    that names Symfony's profiler or toolbar holds a profile token, which opens
    that profile. The segment is read as ``debug_endpoint`` reads it (encoded
    names and separators, ``%u`` escapes, path parameters, trailing dots, an
    extension), and every non-empty segment after it is masked. A path with
    something masked is shown with plain slashes; one found only as a lenient
    server reads it (``%255Fwdt``) is shown that way. ``sussus.net.browser``
    uses this too."""
    for view in (_SEPARATOR.sub("/", _decode_percent_u(path)), _lenient(path)):
        masked = _mask_view(view)
        if masked is not None:
            return masked
    return path


def masked_location(location: str) -> str:
    """A ``Location`` header as stored: no query or fragment (an OAuth callback
    carries its token in either), no credentials, profile tokens masked.

    Credentials are dropped the way a browser finds them: tabs and newlines
    removed, control characters trimmed; after a scheme, or after two or more
    slashes and backslashes, comes an authority, and an ``@`` in it ends the
    credentials (``http:\\\\user:pw@h/``, ``https:user:pw@h/``). ``/@alice`` is a
    path. Only the path is masked, so scheme and host stay as sent."""
    text = location.translate({9: None, 10: None, 13: None}).strip(_C0_AND_SPACE)
    text = re.split(r"[?#]", text, maxsplit=1)[0]
    head = _LOCATION_HEAD.match(text)
    scheme, slashes = (head[1] or "", head[2]) if head else ("", "")
    if not scheme and len(slashes) < 2:
        return mask_profile_tokens(text)[:300]
    rest = text[len(scheme) + len(slashes) :]
    special = not scheme or scheme.lower() in _SPECIAL_SCHEMES
    authority = re.split(r"[/\\]" if special else "/", rest, maxsplit=1)[0]
    path = rest[len(authority) :]
    if "@" in authority:
        authority = authority[authority.rindex("@") + 1 :]
    return (scheme + slashes + authority + mask_profile_tokens(path))[:300]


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


def normalize(
    raw: str, base: str | None = None, *, max_target: int | None = MAX_REQUEST_TARGET
) -> WebUrl | None:
    """Resolve ``raw`` against ``base`` and normalise it; ``None`` when unusable.

    Unusable: not http(s), credentials, an invalid host or port, non-ASCII after
    percent-encoding, or a path and query longer than ``max_target``
    (``MAX_REQUEST_TARGET``; ``None`` for no cap, to judge a URL the browser was
    asked for). The fragment is dropped, dot segments are removed, the query is
    sorted.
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
    if (max_target is not None and len(target) > max_target) or not target.isascii():
        return None
    return url


def inside(url: WebUrl, origin: Origin, base_path: str) -> bool:
    """The origin lock: same scheme, host and port, under the base path."""
    return url.origin == origin and url.path.startswith(base_path)


def _lenient(path: str) -> str:
    """The path as a lenient server may read it: IIS's ``%uXXXX`` escapes
    decoded, then every percent-escape decoded once (nginx decodes before it
    proxies: ``/actuator%3Bx/env`` reaches Tomcat as ``/actuator;x/env``), path
    parameters dropped (``/app/..;/admin`` is ``/admin`` to Tomcat), backslashes
    read as slashes, empty segments collapsed, then dot segments removed.
    Excludes are matched against this too."""
    decoded = unquote(_decode_percent_u(path)).replace("\\", "/")
    joined = "/".join(s.split(";", 1)[0] for s in decoded.split("/"))
    while "//" in joined:
        joined = joined.replace("//", "/")
    return _remove_dot_segments(joined)


def _names(segment: str) -> set[str]:
    """A decoded segment as a server may match it: as written, without path
    parameters, without trailing dots and spaces (Windows drops them), and
    without an extension (Spring MVC's suffix match)."""
    bare = segment.split(";", 1)[0]
    plain = bare.rstrip(". ")
    return {segment, bare, plain, plain.split(".", 1)[0]} - {""}


def _spring_names(segment: str) -> set[str]:
    """``_names`` for the Spring Boot 1.x rule: a static file's name is not
    read without its extension (``env.js`` stays ``env.js``)."""
    names = _names(segment)
    plain = segment.split(";", 1)[0].rstrip(". ")
    if "." in plain and plain.rsplit(".", 1)[1] in STATIC_EXTENSIONS:
        names.discard(plain.split(".", 1)[0])
    return names


def _readings(path: str) -> Iterator[list[str]]:
    """The segments of ``path``, decoded and in lower case: as written, and as a
    lenient server reads it."""
    for candidate in (path, _lenient(path)):
        yield [unquote(s).lower() for s in candidate.split("/") if s]


def debug_endpoint(path: str) -> bool:
    """Whether ``path`` is a debug endpoint no part of the web stage may request
    (``DEBUG_SEGMENTS``, anything below ``/actuator/``, a Spring Boot 1.x
    endpoint, ``DEBUG_ROOT_PATHS`` at the root). Both the path as written and
    as a lenient server reads it count."""
    for decoded in _readings(path):
        segments = [_names(d) for d in decoded]
        if any(names & DEBUG_SEGMENTS for names in segments):
            return True
        spring = [_spring_names(d) for d in decoded[-2:]]
        if spring and spring[-1] & DEBUG_LAST_SEGMENTS:
            return True
        if len(spring) == 2 and spring[0] & DEBUG_LAST_SEGMENTS:
            return True  # a selector: /env/<name>, /configprops/<prefix>
        if len(segments) == 1 and segments[0] & DEBUG_ROOT_PATHS:
            return True
        for i, names in enumerate(segments[:-1]):
            if ACTUATOR_SEGMENT in names and any(segments[i + 1 :]):
                return True
    return False


def ends_in_new(path: str) -> bool:
    return any(segments[-1:] == [NEW_SEGMENT] for segments in _readings(path))


def _creates_new(path: str, base: str, creators: Iterable[str]) -> bool:
    """Whether ``path`` is a ``new`` that no part of the web stage requests:
    directly below ``base`` or below one of ``creators``. Deeper ("/users/new")
    it is a form by convention, and worth crawling. ``base`` itself is the
    operator's choice and never one."""
    if not ends_in_new(path):
        return False
    *_, below = _readings(base)
    apps = [segments for creator in creators for segments in _readings(creator)]
    return any(
        segments[-1:] == [NEW_SEGMENT]
        and segments != below
        and (len(segments) <= len(below) + 1 or segments[:-1] in apps)
        for segments in _readings(path)
    )


def _changes_by_get(
    path: str, query: Iterable[tuple[str, str]], base: str, creators: Iterable[str]
) -> bool:
    """The known GET requests that change something and have no telling word in them."""
    if _creates_new(path, base, creators):
        return True
    for decoded in _readings(path):
        segments = [_names(d) for d in decoded]
        for sequence in DENY_SEQUENCES:
            for start in range(len(segments) - len(sequence) + 1):
                if all(w in segments[start + i] for i, w in enumerate(sequence)):
                    return True
        # FreshRSS's installer (/i/?step=5 removes what marks it as unfinished, for good).
        at = segments[-2:] if segments and "index" in segments[-1] else segments[-1:]
        if at and "i" in at[0] and any(key.lower() == "step" for key, _ in query):
            return True
    return False


def deny_reason(
    url: WebUrl,
    exclude: Iterable[str] = (),
    base: str = "/",
    creators: Iterable[str] = (),
) -> str | None:
    """Why the crawler must not request ``url``, or ``None``.

    ``excluded``: under a path prefix the engagement excludes.
    ``debug_endpoint``: a debug or diagnostics endpoint (``debug_endpoint``).
    ``deny_list``: a path segment or parameter name names an action that
    changes something or logs in, an action parameter's value does, or the
    request is one that is known to change something (``_changes_by_get``).
    ``base`` is the path the application lives under, ``creators`` the paths of
    applications the crawl saw that create something at ``new``. For a target of
    a scan, ask ``CrawlTarget.refusal``.
    """
    lenient = _lenient(url.path)
    for prefix in exclude:
        if url.path.startswith(prefix) or lenient.startswith(prefix):
            return "excluded"
        # An exclude written with escapes (/my%20files/), decoded the same way.
        # Not read leniently: "/..;/" would become "/" and exclude everything.
        if lenient.startswith(unquote(_decode_percent_u(prefix))):
            return "excluded"
    if debug_endpoint(url.path):
        return "debug_endpoint"
    last = lenient.rstrip("/").rsplit("/", 1)[-1].lower()
    if last == "sessions" and any(k.lower() == "username" for k, _ in url.query):
        return "debug_endpoint"  # Actuator's sessions endpoint, at any base path
    for segment in url.path.split("/"):
        if segment and _denied_words(unquote(segment)):
            return "deny_list"
    for key, value in url.query:
        if _denied_words(key):
            return "deny_list"
        if key.lower() in ACTION_PARAMS and _denied_words(value):
            return "deny_list"
    return "deny_list" if _changes_by_get(url.path, url.query, base, creators) else None


def request_refusal(
    raw: str,
    exclude: Iterable[str] = (),
    base: str = "/",
    creators: Iterable[str] = (),
) -> str | None:
    """``deny_reason`` for a URL a page asks for in the contained browser.

    The browser forwards the URL as the page wrote it, so a URL ``normalize``
    cannot read even without the length cap (invalid UTF-8 in the query, say)
    is refused as ``invalid``, and the path as written is held against the
    debug endpoints too (``/trace.%u0061xd`` is ``/trace.axd`` to IIS), and against
    the excludes and the deny list: ``/logout/%2e%2e/x`` is ``/x`` once normalised,
    but a server that routes by prefix sees ``/logout/``. The browser's origin
    lock stays in ``sussus.net.browser``."""
    url = normalize(raw, max_target=None)
    if url is None:
        return "invalid"
    reason = deny_reason(url, exclude, base, creators)
    if reason is not None:
        return reason
    try:
        written = urlsplit(raw).path
    except ValueError:
        return "invalid"
    if debug_endpoint(written):
        return "debug_endpoint"
    if any(written.startswith(prefix) for prefix in exclude):
        return "excluded"
    if any(_denied_words(unquote(segment)) for segment in written.split("/")):
        return "deny_list"
    return "deny_list" if _changes_by_get(written, url.query, base, creators) else None


def skipped_extension(url: WebUrl) -> bool:
    last = url.path.rsplit("/", 1)[-1]
    if "." not in last:
        return False
    return last.rsplit(".", 1)[-1].lower() in SKIP_EXTENSIONS
