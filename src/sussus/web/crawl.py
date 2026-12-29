"""The crawl of one web target: frontier, policy and the fetch loop.

The loop takes a ``Fetcher`` (in a scan, ``WebContext``), so the policy is
tested without a socket. Every URL passes ``Frontier.offer`` before it can be
fetched: normalisation, the origin lock, the base path, the engagement's
``exclude`` list, the built-in deny list, the depth limit and the cap on
query variants (docs/web-app-testing.md sections 3.2 and 3.3).

Redirects are not followed by the HTTP client here. A ``Location`` is offered
to the frontier like a link, so a redirect to ``/logout`` or to another origin
meets the same rules as a link to it.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from typing import Protocol

from sussus.engagement.web import Origin, WebLimits, WebTarget
from sussus.net.http import HttpResult
from sussus.web.html import decode_body, parse_html
from sussus.web.model import HTML_TYPES, Page, media_type, resolve_forms
from sussus.web.urls import (
    AUDITED_SKIPS,
    WebUrl,
    deny_reason,
    ends_in_new,
    inside,
    normalize,
    skipped_extension,
)

MAX_VARIANTS = 3  # query-value variants per path and parameter-name set
MAX_SKIPS = 2000  # skip records kept per target (all are counted)
MAX_SEEDS = 200  # paths taken from robots.txt and sitemap.xml
PAGE_BODY = 512 * 1024  # bytes read of one page
REDIRECTS = frozenset({301, 302, 303, 307, 308})
# HedgeDoc and CodiMD name themselves in the title of every page ("Features -
# HedgeDoc"). Both create a note for each GET of /new below their own root,
# which may be any path of the target (CMD_URL_PATH behind a reverse proxy).
_NOTE_APP = re.compile(r"\b(?:hedgedoc|codimd)\b", re.IGNORECASE)

# Reasons a URL is not fetched. Only those in AUDITED_SKIPS ("deny_list",
# "excluded", "debug_endpoint") are audited one by one; the others are counted
# for the report.
type SkipReason = str


@dataclass(frozen=True, slots=True)
class CrawlTarget:
    """One web target of a scan: listed in the engagement, or an HTTP service found."""

    label: str
    origin: Origin
    base_path: str
    environment: str  # production, staging, test; "unknown" for an auto target
    max_pages: int
    max_depth: int
    exclude: tuple[str, ...] = ()
    auto: bool = False
    forms_allow: tuple[str, ...] = ()  # level "full": form action paths to submit
    session: str = "none"  # "cookie": the operator gives a session at run time
    scope_name: str | None = None  # auto target: the in-scope name of its address
    # Learned by the crawl: applications that create something for a GET of "new"
    # directly below these paths.
    creators: frozenset[str] = frozenset()

    @property
    def start(self) -> WebUrl:
        return WebUrl(self.origin, self.base_path, ())

    def refusal(self, url: WebUrl) -> str | None:
        """``deny_reason`` for this target: the one rule for every part of the
        web stage that chooses a URL (the crawler, the probes, the forms)."""
        return deny_reason(url, self.exclude, self.base_path, self.creators)

    @classmethod
    def listed(cls, target: WebTarget) -> CrawlTarget:
        return cls(
            label=target.label,
            origin=target.origin,
            base_path=target.base_path,
            environment=target.environment,
            max_pages=target.max_pages,
            max_depth=target.max_depth,
            exclude=target.exclude,
            forms_allow=target.forms.allow,
            session=target.session,
        )

    @classmethod
    def found(cls, origin: Origin, limits: WebLimits, scope_name: str | None = None) -> CrawlTarget:
        return cls(
            label=f"{origin}/",
            origin=origin,
            base_path="/",
            environment="unknown",
            max_pages=limits.auto_target_pages,
            max_depth=2,
            auto=True,
            scope_name=scope_name,
        )

    def record(self) -> dict[str, object]:
        return {
            "label": self.label,
            "origin": str(self.origin),
            "base_path": self.base_path,
            "environment": self.environment,
            "auto": self.auto,
        }


class Tally(dict[str, int]):
    """Counts by key; a missing key counts 0."""

    def __missing__(self, key: str) -> int:
        return 0

    def add(self, key: str) -> None:
        self[key] = self[key] + 1


@dataclass(frozen=True, slots=True)
class Skip:
    url: str  # masked: parameter values are never kept
    reason: SkipReason


@dataclass(slots=True)
class Frontier:
    target: CrawlTarget
    queue: list[tuple[WebUrl, int]] = field(default_factory=list)
    head: int = 0  # queue[head:] is still to be fetched
    seen: set[WebUrl] = field(default_factory=set)
    read: set[str] = field(default_factory=set)  # paths of HTML pages read, no last slash
    variants: dict[tuple[str, tuple[str, ...]], int] = field(default_factory=dict)
    skips: list[Skip] = field(default_factory=list)
    skip_counts: Tally = field(default_factory=Tally)
    other_origins: Tally = field(default_factory=Tally)

    def _skip(self, url: WebUrl | None, reason: SkipReason) -> SkipReason:
        self.skip_counts.add(reason)
        if url is not None and len(self.skips) < MAX_SKIPS:
            self.skips.append(Skip(url.masked, reason))
        return reason

    def offer(self, raw: str, base: str | None, depth: int) -> SkipReason | None:
        """Queue ``raw`` (resolved against ``base``) at ``depth``.

        Returns why it was not queued, or ``None`` (queued, or seen before).
        """
        url = normalize(raw, base)
        if url is None:
            return self._skip(None, "invalid")
        return self.offer_url(url, depth)

    def offer_url(self, url: WebUrl, depth: int) -> SkipReason | None:
        if url in self.seen:
            return None
        # Breadth first: the first offer of a URL is at its smallest depth, so
        # a URL refused once is refused for good and counted once.
        self.seen.add(url)
        reason = self._refusal(url, depth)
        if reason is not None:
            return self._skip(None if reason == "other_origin" else url, reason)
        if url.query:
            self.variants[url.shape] = self.variants.get(url.shape, 0) + 1
        if ends_in_new(url.path):
            # The page above it says whether it belongs to an application that
            # creates something there (``learn``). Queued first, read first.
            above = url.path.rstrip("/").rsplit("/", 1)[0]
            if above not in self.read:
                self.offer_url(WebUrl(url.origin, above + "/", ()), depth)
        self.queue.append((url, depth))
        return None

    def _refusal(self, url: WebUrl, depth: int) -> SkipReason | None:
        target = self.target
        if url.origin != target.origin:
            self.other_origins.add(url.origin.host)
            return "other_origin"
        if not inside(url, target.origin, target.base_path):
            return "outside_base"
        reason = target.refusal(url)
        if reason is not None:
            return reason
        if skipped_extension(url):
            return "extension"
        if depth > target.max_depth:
            return "too_deep"
        if url.query and self.variants.get(url.shape, 0) >= MAX_VARIANTS:
            return "variants"
        return None

    def may_fetch_source(self, url: WebUrl) -> bool:
        """Whether a link source the crawler asks for on its own (robots.txt, a
        sitemap) may be fetched: same origin, and nothing ``refusal``
        refuses, the engagement's ``exclude`` included. A refusal is counted
        and audited like a link's."""
        if url.origin != self.target.origin or url in self.seen:
            return False
        reason = self.target.refusal(url)
        if reason is not None:
            self.seen.add(url)
            self._skip(url, reason)
        return reason is None

    def may_fetch_sitemap(self, url: WebUrl) -> bool:
        """``may_fetch_source`` for a sitemap named in robots.txt (or the
        default), which must also have a path ending in ``.xml``
        (``Sitemap: /actuator/heapdump;.xml`` would write a heap dump)."""
        return self.may_fetch_source(url) and url.path.lower().endswith(".xml")

    def learn(self, page: Page) -> None:
        """A page of HedgeDoc or CodiMD: from here on ``new`` directly below it is
        refused, also where it is queued already."""
        if page.html is None or page.status >= 400:
            return
        self.read.add(page.url.path.rstrip("/"))
        if not _NOTE_APP.search(page.html.title):
            return
        self.target = replace(self.target, creators=self.target.creators | {page.url.path})
        waiting = self.queue[self.head :]
        del self.queue[self.head :]
        for url, depth in waiting:
            reason = self.target.refusal(url)
            if reason is None:
                self.queue.append((url, depth))
            else:
                self._skip(url, reason)

    def pop(self) -> tuple[WebUrl, int] | None:
        if self.head >= len(self.queue):
            return None
        self.head += 1
        return self.queue[self.head - 1]

    def push_back(self) -> None:
        """Undo the last ``pop``."""
        self.head -= 1

    @property
    def pending(self) -> int:
        return len(self.queue) - self.head


class Fetcher(Protocol):
    async def fetch(self, url: WebUrl, *, max_body: int = ...) -> HttpResult: ...


@dataclass(slots=True)
class CrawlResult:
    target: CrawlTarget  # with what the crawl learned (creators)
    frontier: Frontier
    pages: list[Page] = field(default_factory=list)
    frontier_left: int = 0  # URLs queued but not fetched (page or request budget)
    errors: int = 0  # requests that got no HTTP answer
    stopped: str = ""  # "", "page_limit", "budget", or a stop_on reason


_SITEMAP_LOC = re.compile(r"<loc>\s*([^<\s]{1,2048})\s*</loc>", re.IGNORECASE)


def robots_paths(text: str) -> list[str]:
    """Paths and sitemaps named in robots.txt, as link sources only.

    ``Allow`` and ``Disallow`` paths are cut at the first wildcard; robots.txt
    never limits the crawl (the engagement does).
    """
    found: list[str] = []
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key = key.strip().lower()
        value = value.split("#", 1)[0].strip()
        if key in ("allow", "disallow"):
            value = value.split("*", 1)[0].split("$", 1)[0]
            if value.startswith("/") and value != "/":
                found.append(value)
        elif key == "sitemap" and value:
            found.append(value)
        if len(found) >= MAX_SEEDS:
            break
    return found


def sitemap_urls(text: str) -> list[str]:
    return [m.group(1) for m in _SITEMAP_LOC.finditer(text[: 512 * 1024])][:MAX_SEEDS]


type PageHook = Callable[[Page], Awaitable[None]]
type ErrorTypes = tuple[type[Exception], ...]


async def crawl(
    fetcher: Fetcher,
    target: CrawlTarget,
    *,
    transport_errors: ErrorTypes,
    on_page: PageHook | None = None,
    on_skip: Callable[[Skip], None] | None = None,
    budget_error: type[Exception] | None = None,
    stop_on: Callable[[HttpResult], str] | None = None,
) -> CrawlResult:
    """Breadth-first crawl of ``target`` through ``fetcher``.

    ``on_skip`` sees each audited skip (``AUDITED_SKIPS``) once.
    ``budget_error`` is the exception the fetcher raises when its request
    budget is spent; the crawl then ends with ``stopped="budget"``.
    ``stop_on`` sees each answer; a non-empty reason it returns ends the crawl
    after that page, with ``stopped`` set to the reason ("session_ended").
    """
    frontier = Frontier(target)
    result = CrawlResult(target, frontier)
    audited = 0

    def report_skips() -> None:
        nonlocal audited
        if on_skip is not None:
            for skip in frontier.skips[audited:]:
                if skip.reason in AUDITED_SKIPS:
                    on_skip(skip)
        audited = len(frontier.skips)

    async def get(url: WebUrl, max_body: int = PAGE_BODY) -> HttpResult | None:
        try:
            return await fetcher.fetch(url, max_body=max_body)
        except transport_errors:
            result.errors += 1
            return None

    frontier.offer_url(target.start, 0)
    report_skips()
    if target.base_path == "/":
        await _seed_from_well_known(frontier, get)
        report_skips()

    try:
        while (item := frontier.pop()) is not None:
            if len(result.pages) >= target.max_pages:
                frontier.push_back()
                result.stopped = "page_limit"
                break
            url, depth = item
            response = await get(url)
            if response is None:
                continue
            page = _page(url, depth, response)
            result.pages.append(page)
            reason = stop_on(response) if stop_on is not None else ""
            if reason:
                result.stopped = reason
                break
            frontier.learn(page)
            next_depth = depth if response.status in REDIRECTS else depth + 1
            for link in _links_of(page, response):
                frontier.offer(link, page.base or str(url), next_depth)
            report_skips()
            if on_page is not None:
                await on_page(page)
    except Exception as exc:
        if budget_error is None or not isinstance(exc, budget_error):
            raise
        result.stopped = "budget"
    result.target = frontier.target
    result.frontier_left = frontier.pending
    return result


async def _seed_from_well_known(
    frontier: Frontier, get: Callable[[WebUrl, int], Awaitable[HttpResult | None]]
) -> None:
    origin = frontier.target.origin
    seeds: list[str] = []
    robots_url = WebUrl(origin, "/robots.txt", ())
    robots = await get(robots_url, 64 * 1024) if frontier.may_fetch_source(robots_url) else None
    if robots is not None and robots.status == 200:
        seeds += robots_paths(decode_body(robots.body, robots.header("content-type")))
    sitemaps = [s for s in seeds if s.endswith(".xml")] or ["/sitemap.xml"]
    for sitemap in sitemaps[:3]:
        url = normalize(sitemap, str(origin) + "/")
        if url is None or not frontier.may_fetch_sitemap(url):
            continue
        response = await get(url, 512 * 1024)
        if response is not None and response.status == 200:
            seeds += sitemap_urls(decode_body(response.body, response.header("content-type")))
    for seed in seeds[:MAX_SEEDS]:
        if not seed.endswith(".xml"):
            frontier.offer(seed, str(origin) + "/", 1)


def _page(url: WebUrl, depth: int, response: HttpResult) -> Page:
    kind = media_type(response.header("content-type"))
    if response.status in REDIRECTS or kind not in HTML_TYPES:
        return Page(url, depth, response)
    text = decode_body(response.body, response.header("content-type"))
    html = parse_html(text)
    base = str(url)
    if html.base_href:
        # <base href> only counts when it stays in this origin.
        resolved = normalize(html.base_href, base)
        if resolved is not None and resolved.origin == url.origin:
            base = str(resolved)
    forms = resolve_forms(url, base, html.forms)
    links = tuple(link for raw in html.links if (link := normalize(raw, base)) is not None)
    return Page(url, depth, response, text=text, html=html, forms=forms, links=links, base=base)


def _links_of(page: Page, response: HttpResult) -> list[str]:
    """Links to offer, as written: redirect target, links, and GET form actions.

    Offered raw so that unusable links are counted as ``invalid``.
    """
    if response.status in REDIRECTS:
        location = response.header("location")
        return [location] if location else []
    if page.html is None:
        return []
    found = list(page.html.links)
    found += [str(f.action) for f in page.forms if f.action and f.method == "get"]
    return found
