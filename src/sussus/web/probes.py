"""Level 2: active probes with GET (docs/web-app-testing.md section 5).

Every probe is a GET to a URL the crawl found, with one query parameter
changed. Parameters come from the crawled pages' own URLs and from their
``method=get`` forms (the fields as a browser would send them). Path
segments, headers and cookies are never probed.

Per parameter, in order, each step only when the one before says so:

* ``web-xss-reflected``: a marker; then ``M2'"<>M3`` and the contexts it lands
  in; then an inert element or attribute that an HTML parser must find
  (confirmed) or not (probable). A marker at the start of ``href``/``src``
  gets one ``javascript:`` probe (probable).
* ``web-crlf-injection``: when the marker came back in a response header.
* ``web-open-redirect``: for redirect-like names and URL-like values.
* ``web-sqli-error``: the value plus one ``'``; a database error the baseline
  did not show (probable).
* ``web-path-traversal``: for file-like names and values, ``./v``, ``M/../v``
  and ``M.x`` compared with the baseline (probable).
* ``web-file-inclusion``: an include error in any probe answer (probable).
* ``web-xss-stored-indicator``: after all probes, the crawled pages are
  fetched once more; a marker in any answer to a request that did not carry
  it was stored (possible).

The engine takes a ``ProbeFetcher`` (in a scan, a ``WebContext`` with the
target's active budget), so it is tested without a socket. At web level
``full`` the same probes run on the free-text fields of allowed POST forms
(``sussus.web.postform.FormParam``), sent through a ``FormPoster``; reflected
XSS there is ``web-xss-reflected-post``. Three 5xx answers
in a row stop a target's probes, unless the parameter's original value still
gets a good answer (rechecked at most ten times per parameter).

A parameter is ``probed`` only when the application answered every probe of it. No
answer, a 429, 502, 503 or 504 (``api.NOT_SERVED``: a proxy or a rate limiter) and,
with a session, an answer that the session is over say nothing about the parameter;
``sussus diff`` closes a finding only on a probed one. A 403 is an answer.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Protocol

from sussus.findings.models import Confidence
from sussus.net.http import HttpResult, unreadable_header
from sussus.plugins.api import NOT_SERVED, PluginMeta, Severity
from sussus.web.checks import ERROR_SIGNATURES, Seen, web_meta
from sussus.web.crawl import REDIRECTS, CrawlTarget
from sussus.web.html import decode_body
from sussus.web.model import HTML_TYPES, Form, Page, media_type
from sussus.web.postform import XSS_POST, FormParam, FormRequest
from sussus.web.reflect import (
    PROBE_CHARS,
    attribute_value_starts,
    breakable,
    confirm_probe,
    confirmed_attribute,
    confirmed_element,
    excerpt,
    locate,
    new_marker,
    reflections,
)
from sussus.web.session import session_ended
from sussus.web.urls import ACTION_PARAMS, WebUrl, deny_reason, inside, skipped_extension

PROBE_BODY = 512 * 1024
MAX_PARAMS = 500  # parameters collected per target
SERVER_ERROR_STOP = 3  # 5xx answers in a row that stop a target's probes ...
MAX_RECHECKS = 10  # ... unless the parameter's original value still answers (per parameter)
SIMILAR = 0.98  # visible-text similarity that counts as "the same answer"

REDIRECT_NAMES = frozenset(
    {
        "next", "url", "uri", "redirect", "redirect_uri", "redirect_url", "redirecturl",
        "return", "returnto", "return_to", "returnurl", "return_url", "continue", "dest",
        "destination", "goto", "forward", "target", "to", "out", "callback",
    }
)  # fmt: skip
FILE_NAMES = frozenset(
    {
        "file", "filename", "path", "filepath", "page", "doc", "document", "template", "tpl",
        "include", "inc", "lang", "language", "dir", "folder", "view", "load", "read",
    }
)  # fmt: skip
# Form fields a browser does not send as typed values, or that Sussus never sends.
_UNSENT_TYPES = frozenset({"submit", "button", "image", "reset", "file", "password"})
# A relative or absolute path, or a name with an extension; not a URL or a number.
_FILE_VALUE = re.compile(
    r"^(?![a-z][a-z0-9+.-]*:|//)(?:[\w.-]*/|[\w-][\w.-]*\.[a-z][a-z0-9]{0,4}$)", re.I
)
_URL_VALUE = re.compile(r"^(?:https?:)?//|^/", re.IGNORECASE)
_MARKER = re.compile(r"sus[a-z2-7]{10}")
_SQL_NAMES = frozenset(
    {"MySQL error", "PostgreSQL error", "SQLite error", "Oracle error", "SQL Server error"}
)
_SQL_ERRORS = tuple((name, pattern) for name, pattern in ERROR_SIGNATURES if name in _SQL_NAMES)
_INCLUDE_ERROR = re.compile(
    r"\b(?:include|require)(?:_once)?\([^)\n]{0,300}\): [Ff]ailed|"
    r"[Ff]ailed to open stream|Failed opening (?:required )?'"
)
_META_REFRESH = re.compile(r"<meta[^>]{0,300}http-equiv\s*=\s*[\"']?refresh[^>]{0,500}>", re.I)
_TAGS = re.compile(r"<script\b.*?</script\s*>|<style\b.*?</style\s*>|<[^>]*>", re.I | re.S)

XSS = "web-xss-reflected"
REDIRECT = "web-open-redirect"
CRLF = "web-crlf-injection"
SQLI = "web-sqli-error"
TRAVERSAL = "web-path-traversal"
INCLUSION = "web-file-inclusion"
STORED = "web-xss-stored-indicator"


class ProbeFetcher(Protocol):
    async def fetch(self, url: WebUrl, *, max_body: int = ..., check: str = ...) -> HttpResult: ...


class FormPoster(Protocol):
    async def post(self, request: FormRequest, *, max_body: int, check: str) -> HttpResult: ...


@dataclass(frozen=True, slots=True)
class Param:
    """One query parameter of one URL: the request with its original values."""

    url: WebUrl
    name: str

    @property
    def value(self) -> str:
        return next((v for k, v in self.url.query if k == self.name), "")

    @property
    def key(self) -> str:
        return f"{self.url.path}?{self.name}"

    def with_value(self, value: str) -> WebUrl:
        return self.url.with_param(self.name, value)

    @property
    def original(self) -> WebUrl:
        return self.url

    @property
    def location(self) -> str:
        return self.url.masked

    @property
    def request_line(self) -> str:
        return f"GET {self.url.masked}"


type AnyParam = Param | FormParam
type ProbeRequest = WebUrl | FormRequest


def _form_url(form: Form) -> WebUrl | None:
    if form.action is None or form.method != "get":
        return None
    pairs = sorted(
        (f.name, f.value)
        for f in form.fields
        if f.name and f.tag != "button" and f.type not in _UNSENT_TYPES
    )
    return WebUrl(form.action.origin, form.action.path, tuple(pairs)) if pairs else None


def collect_params(pages: Sequence[Page], target: CrawlTarget) -> list[Param]:
    """Every probe-able parameter once (by path and name), breadth first."""
    found: dict[str, Param] = {}
    for page in sorted(pages, key=lambda p: p.depth):
        urls = [page.url, *(u for f in page.forms if (u := _form_url(f)) is not None)]
        for url in urls:
            if (
                not inside(url, target.origin, target.base_path)
                or deny_reason(url, target.exclude, target.base_path) is not None
                or skipped_extension(url)
            ):
                continue
            for name, _ in url.query:
                param = Param(url, name)
                if name.lower() in ACTION_PARAMS or param.key in found:
                    continue
                found[param.key] = param
                if len(found) >= MAX_PARAMS:
                    return list(found.values())
    return list(found.values())


def _text(result: HttpResult) -> str:
    return decode_body(result.body[:PROBE_BODY], result.header("content-type"))


def _is_html(result: HttpResult) -> bool:
    return media_type(result.header("content-type")) in HTML_TYPES


def visible_words(text: str, drop: Sequence[str] = ()) -> list[str]:
    for value in drop:
        if value:
            text = text.replace(value, " ")
    return _TAGS.sub(" ", text).split()


def similarity(a: Sequence[str], b: Sequence[str]) -> float:
    """2 * common words / all words (as difflib's ratio, over word multisets)."""
    if not a and not b:
        return 1.0
    counts: dict[str, int] = {}
    for word in a:
        counts[word] = counts.get(word, 0) + 1
    common = 0
    for word in b:
        if counts.get(word, 0) > 0:
            counts[word] -= 1
            common += 1
    return 2 * common / (len(a) + len(b))


def same_answer(a: HttpResult, b: HttpResult, drop: Sequence[str] = ()) -> bool:
    if a.status != b.status:
        return False
    if a.body == b.body:
        return True
    return similarity(visible_words(_text(a), drop), visible_words(_text(b), drop)) >= SIMILAR


_RANK = {Confidence.POSSIBLE: 0, Confidence.PROBABLE: 1, Confidence.CONFIRMED: 2}


class StopProbes(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(slots=True)
class ProbeResult:
    seen: dict[str, list[Seen]] = field(default_factory=dict)  # check id -> observations
    probed: list[str] = field(default_factory=list)  # parameter keys probed to the end
    params: int = 0
    requests: int = 0
    errors: int = 0
    stopped: str = ""  # "", "budget", "server_errors"
    refetched: int = 0
    not_refetched: int = 0  # pages that gave no usable answer after the probes
    unanswered: int = 0  # parameters with a probe the application did not answer
    # Parameter key -> the masked page it was probed on. A key is a path and a name, and
    # with a front controller (/index.php?page=...) several pages share one.
    probed_on: dict[str, str] = field(default_factory=dict)

    def summary(self) -> dict[str, object]:
        return {
            "params": self.params,
            "probed": self.probed,
            "probed_on": self.probed_on,
            "not_probed": self.params - len(self.probed),
            "requests": self.requests,
            "errors": self.errors,
            "stopped": self.stopped,
            "refetched": self.refetched,
            "not_refetched": self.not_refetched,
            "unanswered": self.unanswered,
        }


class Tally:
    """Which parameter keys were probed to the end: with every parameter that has the key
    (two forms can post the same field to one path)."""

    def __init__(self, params: Sequence[AnyParam]) -> None:
        self._left: dict[str, int] = {}
        for param in params:
            self._left[param.key] = self._left.get(param.key, 0) + 1

    def done(self, param: AnyParam) -> bool:
        """Count one parameter as answered; whether its key is finished."""
        self._left[param.key] -= 1
        return self._left[param.key] == 0


@dataclass(slots=True)
class Stored:
    """Where a marker sent in ``param`` came back later."""

    param: AnyParam
    pages: list[WebUrl] = field(default_factory=list)  # empty: only in answers to a POST


class Prober:
    def __init__(
        self,
        fetcher: ProbeFetcher,
        target: CrawlTarget,
        pages: Sequence[Page],
        *,
        transport_errors: tuple[type[Exception], ...],
        budget_error: type[Exception],
        stop_errors: tuple[type[Exception], ...] = (),
        poster: FormPoster | None = None,
        session: bool = False,
    ) -> None:
        """``stop_errors``: what ends the probes but keeps what they found (the
        rate limiter giving up on a host that stopped answering). ``poster``
        sends the probes of form fields; without one they send nothing.
        ``session``: the requests carry a login that can end meanwhile."""
        self._fetcher = fetcher
        self._poster = poster
        self._target = target
        self._pages = list(pages)
        self._transport_errors = transport_errors
        self._budget_error = budget_error
        self._stop_errors = stop_errors
        self._session = session
        self._baselines: dict[ProbeRequest, HttpResult] = {
            p.url: p.result for p in pages if p.status and self._served(p.result)
        }
        self._issued: dict[str, AnyParam] = {}  # marker -> the parameter it was sent in
        self.stored: dict[str, Stored] = {}  # by the discriminator of a STORED observation
        self._server_errors = 0
        self._current: AnyParam | None = None  # the parameter being probed
        self._rechecks = 0
        self._gap = False  # a request since the last reset got no usable answer
        # check id -> discriminator -> index in result.seen[check]
        self._keys: dict[str, dict[str, int]] = {}
        self.reflected: set[str] = set()  # parameter keys whose first marker came back
        self.result = ProbeResult()

    # -- plumbing -----------------------------------------------------------------------

    def _served(self, response: HttpResult) -> bool:
        """Whether the application itself answered, and still knew the session."""
        if response.status in NOT_SERVED:
            return False
        return not (self._session and session_ended(response))

    def _add(self, check: str, seen: Seen) -> None:
        """One observation per check and discriminator; a later one replaces an
        earlier one only with a higher confidence (a probable path traversal
        that a file read confirmed)."""
        keys = self._keys.setdefault(check, {})
        observations = self.result.seen.setdefault(check, [])
        index = keys.get(seen.discriminator)
        if index is None:
            keys[seen.discriminator] = len(observations)
            observations.append(seen)
        elif _RANK[seen.confidence] > _RANK[observations[index].confidence]:
            observations[index] = seen

    def found(self, check: str, key: str) -> Confidence | None:
        """The confidence of what ``check`` saw for this discriminator, if anything."""
        index = self._keys.get(check, {}).get(key)
        return None if index is None else self.result.seen[check][index].confidence

    def _found(
        self,
        check: str,
        param: AnyParam,
        summary: str,
        *,
        excerpt: str,
        confidence: Confidence = Confidence.CONFIRMED,
        cvss: str = "",
    ) -> None:
        self._add(
            check,
            Seen(
                param.key,
                param.location,
                summary,
                excerpt,
                confidence,
                param.name,
                cvss,
                request=param.request_line,
            ),
        )

    def _marker(self, param: AnyParam) -> str:
        marker = new_marker()
        self._issued[marker] = param
        return marker

    async def _request(self, request: ProbeRequest, check: str, max_body: int) -> HttpResult:
        """A GET, or a form POST through the poster. ``ValueError`` (nothing
        sent) for a form without a poster."""
        if isinstance(request, FormRequest):
            if self._poster is None:
                raise ValueError("no form poster: form fields are not probed")
            return await self._poster.post(request, max_body=max_body, check=check)
        return await self._fetcher.fetch(request, max_body=max_body, check=check)

    async def _send(
        self, url: ProbeRequest, check: str, *, line_break: bool = False
    ) -> HttpResult | None:
        """``line_break``: the value sent has one, so a header the answer cannot be read
        for is the application's answer to it (it wrote the value there), not a gap."""
        try:
            response = await self._request(url, check, PROBE_BODY)
        except self._transport_errors as exc:
            self.result.errors += 1
            if not (line_break and unreadable_header(exc)):
                self._gap = True
            return None
        except ValueError:  # a URL the client refuses: nothing was sent
            self._gap = True
            return None
        self.result.requests += 1
        if not self._served(response):
            self._gap = True
        if response.status >= 500:
            self._server_errors += 1
            if self._server_errors >= SERVER_ERROR_STOP and not await self._still_up():
                raise StopProbes("server_errors")
        else:
            self._server_errors = 0
        self._look_for_stored(url, response)
        return response

    async def _get(self, param: AnyParam, value: str, check: str) -> HttpResult | None:
        line_break = "\n" in value or "\r" in value
        response = await self._send(param.with_value(value), check, line_break=line_break)
        if response is not None and _INCLUDE_ERROR.search(_text(response)):
            base = self._baselines.get(param.original)
            if base is None or not _INCLUDE_ERROR.search(_text(base)):
                self._found(
                    INCLUSION,
                    param,
                    f"A probe of the parameter {param.name!r} got an include error "
                    f"(HTTP {response.status}): the value is used as a file to include.",
                    excerpt="signature: include error",
                    confidence=Confidence.PROBABLE,
                )
        return response

    def _start(self, param: AnyParam) -> None:
        self._current, self._rechecks, self._gap = param, 0, False

    async def _still_up(self) -> bool:
        """Whether to go on after three server errors in a row. A value that
        breaks a statement may well get a 500 (a number column given text); go
        on while the parameter's original value still gets a good answer, at
        most ``MAX_RECHECKS`` times per parameter."""
        param = self._current
        if param is None or self._rechecks >= MAX_RECHECKS:
            return False
        self._rechecks += 1
        try:
            response = await self._request(param.original, "web-probe-baseline", PROBE_BODY)
        except self._transport_errors:
            self.result.errors += 1
            return False
        except ValueError:  # refused before sending
            return False
        self.result.requests += 1
        if response.status >= 500:
            return False
        self._server_errors = 0
        return True

    def _look_for_stored(self, url: ProbeRequest, response: HttpResult) -> None:
        sent = str(url)
        for marker in set(_MARKER.findall(_text(response))):
            param = self._issued.get(marker)
            if param is None or marker in sent:
                continue
            discriminator = f"{param.key} -> {_path(url)}"
            stored = self.stored.setdefault(discriminator, Stored(param))
            if isinstance(url, WebUrl) and url not in stored.pages:
                stored.pages.append(url)
            self._add(
                STORED,
                Seen(
                    discriminator,
                    param.location,
                    f"A marker sent in the parameter {param.name!r} of {param.location} "
                    f"came back in a later answer for {_masked(url)}: the input was stored.",
                    excerpt=f"seen on: {_masked(url)}",
                    confidence=Confidence.POSSIBLE,
                    parameter=param.name,
                    request=param.request_line,
                ),
            )

    async def _baseline(self, param: AnyParam) -> HttpResult | None:
        """The answer to the original request: the crawl's, or asked for again when that one
        was a 429 or the like. ``None`` (and a gap) when there still is none to compare with."""
        original = param.original
        if original not in self._baselines:
            response = await self._send(original, "web-probe-baseline")
            if response is None or not self._served(response):
                return None
            self._baselines[original] = response
        return self._baselines[original]

    # -- the run ------------------------------------------------------------------------

    async def run(self, params: Sequence[AnyParam]) -> ProbeResult:
        self.result.params = len(params)
        self.result.probed_on = {p.key: p.location for p in params if isinstance(p, Param)}
        tally = Tally(params)
        try:
            for param in params:
                self._start(param)
                await self._probe(param)
                if self._gap:
                    self.result.unanswered += 1
                elif tally.done(param):
                    self.result.probed.append(param.key)
            await self._refetch()
        except StopProbes as stop:
            self.result.stopped = stop.reason
        except Exception as exc:
            self.result.stopped = self._stop_reason(exc)
        return self.result

    def _stop_reason(self, exc: Exception) -> str:
        """Why a run ended early; anything unexpected is raised again."""
        if isinstance(exc, self._budget_error):
            return "budget"
        if isinstance(exc, self._stop_errors):
            return "host_degraded"
        raise exc

    async def _refetch(self) -> None:
        for page in self._pages:
            if page.html is not None and page.status < 400:
                self._gap = False
                await self._send(page.url, STORED)
                if self._gap:
                    self.result.not_refetched += 1
                else:
                    self.result.refetched += 1

    async def _probe(self, param: AnyParam) -> None:
        first = self._marker(param)
        response = await self._get(param, first, _xss_id(param))
        if response is None:
            return
        text = _text(response)
        if first in text:
            self.reflected.add(param.key)
        if _is_html(response) and first in text:
            await self._xss(param, text, first)
        if any(first in value for _, value in response.headers):
            await self._crlf(param)
        if param.name.lower() in REDIRECT_NAMES or _URL_VALUE.search(param.value):
            await self._redirect(param)
        await self._sqli(param)
        if param.name.lower() in FILE_NAMES or _FILE_VALUE.search(param.value):
            await self._traversal(param)

    # -- the probes ---------------------------------------------------------------------

    async def _xss(self, param: AnyParam, first_text: str, first: str) -> None:
        xss = _xss_id(param)
        m2, m3 = self._marker(param), self._marker(param)
        response = await self._get(param, m2 + PROBE_CHARS + m3, xss)
        found = []
        if response is not None and _is_html(response):
            text = _text(response)
            found = [(c, raw) for c, raw in reflections(text, m2, m3) if breakable(c, raw)]
        if found:
            # Prefer a context a parser can confirm.
            ctx, raw = next(((c, r) for c, r in found if confirm_probe(c, "", "")), found[0])
            m4, m5 = self._marker(param), self._marker(param)
            probe = confirm_probe(ctx, m4, m5)
            confirmed = False
            if probe is not None:
                third = await self._get(param, probe, xss)
                if third is not None and _is_html(third):
                    t3 = _text(third)
                    if ctx.kind == "text":
                        confirmed = confirmed_element(t3, m4)
                    else:
                        confirmed = confirmed_attribute(t3, m5)
            chars = " ".join(sorted(raw)) or "none needed"
            how = (
                "an injected inert element or attribute was parsed as markup"
                if confirmed
                else "the characters to leave it came back unencoded"
            )
            self._found(
                xss,
                param,
                f"The parameter {param.name!r} is reflected in {ctx.describe()}; {how} "
                f"(raw: {chars}).",
                excerpt=excerpt(text, m2),
                confidence=Confidence.CONFIRMED if confirmed else Confidence.PROBABLE,
            )
            return
        starts = [
            c for _, c in locate(first_text, first) if c.kind == "url_attribute" and c.at_start
        ]
        if not starts:
            return
        m6 = self._marker(param)
        response = await self._get(param, f"javascript:{m6}", xss)
        if response is None or not _is_html(response):
            return
        text = _text(response)
        if attribute_value_starts(text, starts[0].attribute, f"javascript:{m6}"):
            self._found(
                xss,
                param,
                f"The parameter {param.name!r} sets the start of a {starts[0].attribute} "
                "attribute, and a javascript: URL is kept as it is.",
                excerpt=excerpt(text, m6),
                confidence=Confidence.PROBABLE,
            )

    async def _crlf(self, param: AnyParam) -> None:
        m8, m9 = self._marker(param), self._marker(param)
        response = await self._get(param, f"{m8}\r\nSus-Probe: {m9}", CRLF)
        if response is None:
            return
        if any(m9 in value for value in response.header_values("sus-probe")):
            self._found(
                CRLF,
                param,
                f"A CR LF in the parameter {param.name!r} started a new response header "
                "(Sus-Probe) in the answer.",
                excerpt=f"Sus-Probe: {m9}",
            )

    async def _redirect(self, param: AnyParam) -> None:
        host = f"{self._marker(param)}.example.invalid"
        response = await self._get(param, f"https://{host}/", REDIRECT)
        if response is None:
            return
        location = (response.header("location") or "").strip().lower()
        refresh = (response.header("refresh") or "").lower()
        how = ""
        if response.status in REDIRECTS and location.startswith((f"https://{host}", f"//{host}")):
            how = f"a {response.status} redirect"
        elif host in refresh:
            how = "a Refresh header"
        elif _is_html(response) and any(
            host in m.group(0).lower() for m in _META_REFRESH.finditer(_text(response))
        ):
            how = "a meta refresh"
        if how:
            self._found(
                REDIRECT,
                param,
                f"The parameter {param.name!r} sends the visitor to any site: an "
                f"outside URL came back as {how}.",
                excerpt=f"redirect to: https://{host}/",
            )

    async def _sqli(self, param: AnyParam) -> None:
        base = await self._baseline(param)
        response = await self._get(param, param.value + "'", SQLI)
        if base is None or response is None:
            return
        before, after = _text(base), _text(response)
        for name, pattern in _SQL_ERRORS:
            if pattern.search(after) and not pattern.search(before):
                self._found(
                    SQLI,
                    param,
                    f"A single quote added to the parameter {param.name!r} produced a "
                    f"{name} (HTTP {response.status}) that the original request did not.",
                    excerpt=f"signature: {name}",
                    confidence=Confidence.PROBABLE,
                )
                return

    async def _traversal(self, param: AnyParam) -> None:
        value = param.value
        if not value:
            return
        base = await self._baseline(param)
        if base is None or base.status >= 400:
            return
        marker = self._marker(param)
        if value.startswith("/"):
            dot, up = "/." + value, f"/{marker}/.." + value
        else:
            dot, up = "./" + value, f"{marker}/../{value}"
        missing = f"{marker}.x"
        drop = (value, dot, up, missing)
        for probe in (dot, up):
            response = await self._get(param, probe, TRAVERSAL)
            if response is None or not same_answer(base, response, drop):
                return
        response = await self._get(param, missing, TRAVERSAL)
        if response is None or same_answer(base, response, drop):
            return
        self._found(
            TRAVERSAL,
            param,
            f"The parameter {param.name!r} is resolved as a path: './' and a '..' step "
            "give the same answer as the original value, a missing name does not.",
            excerpt=f"probes: ./<value>, <marker>/../<value>, <marker>.x (HTTP {base.status})",
            confidence=Confidence.PROBABLE,
        )


def _xss_id(param: AnyParam) -> str:
    return XSS_POST if isinstance(param, FormParam) else XSS


def _masked(request: ProbeRequest) -> str:
    return request.masked if isinstance(request, WebUrl) else f"POST {request.form.action.masked}"


def _path(request: ProbeRequest) -> str:
    return request.path if isinstance(request, WebUrl) else request.form.path


# -- metadata -------------------------------------------------------------------------------

_XSS_CVSS = "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
_READ_CVSS = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"

PROBE_METAS: tuple[PluginMeta, ...] = (
    web_meta(
        XSS,
        "Reflected cross-site scripting (XSS)",
        Severity.MEDIUM,
        _XSS_CVSS,
        "CWE-79",
        "A query parameter is written back into the page without the encoding its place in "
        "the page needs, so a link can make the page run script in a visitor's browser. Sussus "
        "sends only inert markers: confirmed means an injected harmless element or attribute "
        "was parsed as markup; probable means the characters needed to break out came back "
        "unencoded but the last step was filtered.",
        "Encode output for its context (HTML text, attribute, URL, JavaScript) with the "
        "template engine's auto-escaping, validate input, and send a Content-Security-Policy.",
        (
            "Reflektert cross-site scripting (XSS)",
            "En query-parameter skrives tilbake i siden uten kodingen stedet i siden krever, "
            "så en lenke kan få siden til å kjøre skript i en besøkendes nettleser. Sussus "
            "sender bare uskadelige markører: bekreftet betyr at et injisert ufarlig element "
            "eller attributt ble tolket som markup; sannsynlig betyr at tegnene som trengs for "
            "å bryte ut, kom tilbake ukodet, men at siste steg ble filtrert.",
            "Kod utdata etter kontekst (HTML-tekst, attributt, URL, JavaScript) med "
            "malmotorens automatiske escaping, valider input, og send en "
            "Content-Security-Policy.",
        ),
        ("https://owasp.org/www-community/attacks/xss/",),
    ),
    web_meta(
        REDIRECT,
        "Open redirect",
        Severity.MEDIUM,
        _XSS_CVSS,
        "CWE-601",
        "A parameter sends the visitor to any URL it is given, also on other sites. A link "
        "on this trusted domain can then lead to a phishing page. Sussus sent a URL on a "
        "reserved .invalid name and did not follow the redirect.",
        "Redirect only to relative paths or to an allow-list of destinations; map an id to "
        "the URL on the server instead of taking the URL from the request.",
        (
            "Åpen videresending (open redirect)",
            "En parameter sender den besøkende til hvilken som helst URL den får, også på "
            "andre nettsteder. En lenke på dette pålitelige domenet kan da føre til en "
            "phishing-side. Sussus sendte en URL med et reservert .invalid-navn og fulgte ikke "
            "videresendingen.",
            "Send bare videre til relative stier eller til en liste over tillatte mål; slå "
            "opp URL-en på serveren fra en id i stedet for å ta den fra forespørselen.",
        ),
        (
            "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
        ),
    ),
    web_meta(
        CRLF,
        "HTTP response header injection (CRLF)",
        Severity.MEDIUM,
        _XSS_CVSS,
        "CWE-113",
        "A parameter that is copied into a response header keeps carriage return and line "
        "feed, so a link can add headers (cookies, a redirect) or a body to the response. "
        "Sussus added a harmless header named Sus-Probe.",
        "Reject or encode CR and LF in any value written to a header; use the framework's "
        "header API, which refuses them.",
        (
            "Injeksjon i HTTP-svarheadere (CRLF)",
            "En parameter som kopieres inn i en svarheader, beholder vognretur og linjeskift, "
            "så en lenke kan legge til headere (cookies, en videresending) eller en kropp i "
            "svaret. Sussus la til en ufarlig header som heter Sus-Probe.",
            "Avvis eller kod CR og LF i alle verdier som skrives til en header; bruk "
            "rammeverkets API for headere, som avviser dem.",
        ),
    ),
    web_meta(
        SQLI,
        "SQL error after a quote in a parameter (possible SQL injection)",
        Severity.MEDIUM,
        _READ_CVSS,
        "CWE-89",
        "One added single quote in a parameter made the application show a database error "
        "it did not show for the original value. The value is probably put into an SQL "
        "statement as text. The error proves broken quoting, not that data can be read; "
        "the intrusive probes test that.",
        "Use parameterised queries (prepared statements) for every value, and show a generic "
        "error page instead of database errors.",
        (
            "SQL-feil etter et anførselstegn i en parameter (mulig SQL-injeksjon)",
            "Ett ekstra enkelt anførselstegn i en parameter fikk applikasjonen til å vise en "
            "databasefeil den ikke viste for den opprinnelige verdien. Verdien settes trolig "
            "inn i en SQL-setning som tekst. Feilen viser ødelagt sitering, ikke at data kan "
            "leses; de inngripende probene tester det.",
            "Bruk parameteriserte spørringer (prepared statements) for alle verdier, og vis en "
            "generell feilside i stedet for databasefeil.",
        ),
    ),
    web_meta(
        TRAVERSAL,
        "Parameter resolved as a file path (possible path traversal)",
        Severity.MEDIUM,
        _READ_CVSS,
        "CWE-22",
        "A parameter that names a file gives the same answer for './name' and for "
        "'x/../name', and a different one for a name that does not exist: the server "
        "resolves '..' in it. Sussus named no file outside the application; reading a known "
        "file is an intrusive probe.",
        "Map the parameter to an allow-list of files, or take the base name only and check "
        "that the resolved path stays under the intended directory.",
        (
            "Parameter tolkes som filsti (mulig path traversal)",
            "En parameter som navngir en fil, gir samme svar for './navn' og for "
            "'x/../navn', og et annet for et navn som ikke finnes: serveren tolker '..' i "
            "den. Sussus navnga ingen fil utenfor applikasjonen; å lese en kjent fil er en "
            "inngripende probe.",
            "Slå opp parameteren i en liste over tillatte filer, eller bruk bare filnavnet og "
            "sjekk at den løste stien holder seg i riktig katalog.",
        ),
    ),
    web_meta(
        INCLUSION,
        "Include error for a parameter value (possible file inclusion)",
        Severity.MEDIUM,
        _READ_CVSS,
        "CWE-98",
        "A probe value in a parameter produced an error from include or require: the "
        "application uses the value as the name of a file to include, which may let a "
        "visitor read local files or run code.",
        "Never build include paths from request values; map the value to a fixed list of "
        "files, and turn off allow_url_include.",
        (
            "Include-feil for en parameterverdi (mulig filinkludering)",
            "En probeverdi i en parameter ga en feil fra include eller require: "
            "applikasjonen bruker verdien som navnet på en fil som skal inkluderes, noe som "
            "kan la en besøkende lese lokale filer eller kjøre kode.",
            "Bygg aldri include-stier fra verdier i forespørselen; slå opp verdien i en fast "
            "liste over filer, og slå av allow_url_include.",
        ),
    ),
    web_meta(
        STORED,
        "Input stored and shown on another page (possible stored XSS)",
        Severity.MEDIUM,
        _XSS_CVSS,
        "CWE-79",
        "A marker that Sussus sent in one request came back in the answer to a later request "
        "that did not carry it: the application stored the input and shows it again "
        "(search history, recent lists, logs). If it is shown without encoding, any visitor "
        "of that page runs script planted by someone else.",
        "Encode stored values when they are shown, as for reflected values, and keep a "
        "Content-Security-Policy.",
        (
            "Input lagres og vises på en annen side (mulig lagret XSS)",
            "En markør som Sussus sendte i én forespørsel, kom tilbake i svaret på en senere "
            "forespørsel som ikke hadde den: applikasjonen lagret input og viser den igjen "
            "(søkehistorikk, lister over siste, logger). Vises den uten koding, kjører alle "
            "som besøker siden, skript som noen andre har lagt inn.",
            "Kod lagrede verdier når de vises, som for reflekterte verdier, og behold en "
            "Content-Security-Policy.",
        ),
    ),
)


def probe_metas() -> dict[str, PluginMeta]:
    return {meta.id: meta for meta in PROBE_METAS}
