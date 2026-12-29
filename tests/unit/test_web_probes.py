"""Level 2 probes (sussus.web.probes) against a simulated application.

``App`` answers like a small site with one planted weakness per path; with
``hard=True`` every weakness is fixed (the safe twin), and nothing may be
found. No socket: the fetcher calls the app directly.
"""

from __future__ import annotations

import dataclasses
import html
import posixpath
from collections.abc import Callable
from dataclasses import dataclass, field, replace

import pytest

from sussus.engagement.web import Origin
from sussus.findings.models import Confidence
from sussus.net.http import HttpResult
from sussus.report import diff
from sussus.web.crawl import CrawlTarget, _page
from sussus.web.model import Page
from sussus.web.probes import (
    CRLF,
    INCLUSION,
    REDIRECT,
    SQLI,
    STORED,
    TRAVERSAL,
    XSS,
    Param,
    Prober,
    ProbeResult,
    collect_params,
    probe_metas,
    similarity,
    visible_words,
)
from sussus.web.urls import WebUrl, normalize

ORIGIN = Origin("http", "app.lab.test", 80)
TARGET = CrawlTarget("http://app.lab.test/app/", ORIGIN, "/app/", "test", 50, 3, ("/app/private/",))


class Budget(Exception):
    pass


class Transport(Exception):
    pass


type Answer = tuple[int, dict[str, str], str]


@dataclass
class App:
    hard: bool = False
    searches: list[str] = field(default_factory=list)
    sent: list[WebUrl] = field(default_factory=list)

    def esc(self, value: str) -> str:
        return html.escape(value, quote=True)

    def answer(self, url: WebUrl) -> Answer:
        q = dict(url.query)
        weak = not self.hard
        page: Callable[[str], Answer] = lambda body: (200, {}, f"<html><body>{body}</body></html>")  # noqa: E731
        path = url.path
        if path == "/app/":
            recent = ", ".join(self.esc(s) for s in self.searches[-5:])
            return page(f"<p>Recent search: {recent}</p><a href='/app/search?q=shoes'>s</a>")
        if path == "/app/search":
            value = q.get("q", "")
            if weak:
                self.searches.append(value)  # "recent searches"
            return page(f"<p>Results for {value if weak else self.esc(value)}</p>")
        if path == "/app/attr":
            v = q.get("v", "")
            return page(f'<input name="v" value="{v if weak else self.esc(v)}">')
        if path == "/app/single":
            v = q.get("v", "")
            return page(f"<input name='v' value='{v if weak else self.esc(v)}'>")
        if path == "/app/unquoted":
            v = q.get("v", "")
            return page(f"<input name=v value={v if weak else self.esc(v).replace(' ', '&#32;')}>")
        if path == "/app/link":
            u = q.get("u", "")
            if self.hard and not u.startswith("/"):
                u = "/app/"
            return page(f'<a href="{self.esc(u)}">back</a>')
        if path == "/app/js":
            v = q.get("v", "")
            safe = v.replace("\\", "\\\\").replace("'", "\\'").replace("<", "\\x3c")
            return page(f"<script>var v = '{v if weak else safe}';</script>")
        if path == "/app/area":
            v = q.get("v", "")
            return page(f"<textarea>{v if weak else self.esc(v)}</textarea>")
        if path == "/app/go":
            target = q.get("next", "/app/")
            if self.hard and (not target.startswith("/") or target.startswith("//")):
                target = "/app/"
            return 302, {"location": target}, ""
        if path == "/app/lang":
            value = q.get("l", "en")
            if weak and "\r\n" in value:
                first, _, rest = value.partition("\r\n")
                name, _, extra = rest.partition(": ")
                return 200, {"set-cookie": f"lang={first}", name: extra}, "<p>ok</p>"
            return (
                200,
                {"set-cookie": f"lang={value.replace(chr(13), '').replace(chr(10), '')}"},
                "<p>ok</p>",
            )
        if path == "/app/item":
            item = q.get("id", "")
            if weak and "'" in item:
                return page("You have an error in your SQL syntax near ''' at line 1")
            return page(f"<p>Item {self.esc(item)}</p>")
        if path == "/app/view":
            name = q.get("file", "")
            resolved = posixpath.normpath(name) if weak else name
            if resolved == "intro.txt":
                return page("<p>Welcome to the lab shop. We sell shoes and hats.</p>")
            return 404, {}, "<p>No such file</p>"
        if path == "/app/inc":
            name = q.get("page", "")
            if name in ("home", "about"):
                return page(f"<p>{name} page</p>")
            if weak:
                return page(f"Warning: include({self.esc(name)}.php): Failed to open stream")
            return 404, {}, "<p>Not found</p>"
        if path == "/app/picky":  # a number column: anything else is a 500
            return (200, {}, "<p>Seven</p>") if q.get("n") == "7" else (500, {}, "error")
        if path == "/app/boom":
            return 500, {}, "error"
        return 404, {}, "not found"

    def result(self, url: WebUrl) -> HttpResult:
        status, headers, body = self.answer(url)
        all_headers = [("content-type", "text/html; charset=utf-8"), *headers.items()]
        return HttpResult(str(url), "10.20.0.5", status, tuple(all_headers), body.encode(), False)


@dataclass
class Fetcher:
    app: App
    budget: int = 1000
    fail: set[str] = field(default_factory=set)  # paths that get no answer

    async def fetch(self, url: WebUrl, *, max_body: int = 0, check: str = "") -> HttpResult:
        if len(self.app.sent) >= self.budget:
            raise Budget
        self.app.sent.append(url)
        if url.path in self.fail:
            raise Transport
        return self.app.result(url)


PATHS = (
    "/app/?",
    "/app/search?q=shoes",
    "/app/attr?v=1",
    "/app/single?v=1",
    "/app/unquoted?v=1",
    "/app/link?u=/app/",
    "/app/js?v=1",
    "/app/area?v=1",
    "/app/go?next=/app/",
    "/app/lang?l=en",
    "/app/item?id=7",
    "/app/view?file=intro.txt",
    "/app/inc?page=home",
)


def crawled(app: App, paths: tuple[str, ...] = PATHS) -> list[Page]:
    pages = []
    for depth, raw in enumerate(paths):
        url = normalize("http://app.lab.test" + raw.rstrip("?"))
        assert url is not None
        pages.append(_page(url, min(depth, 1), app.result(url)))
    return pages


async def probe(app: App, paths: tuple[str, ...] = PATHS, **kw: object) -> ProbeResult:
    pages = crawled(app, paths)
    fetcher = Fetcher(app, **kw)  # type: ignore[arg-type]
    prober = Prober(fetcher, TARGET, pages, transport_errors=(Transport,), budget_error=Budget)
    return await prober.run(collect_params(pages, TARGET))


def by_key(result: ProbeResult, check: str) -> dict[str, Confidence]:
    return {s.discriminator: s.confidence for s in result.seen.get(check, [])}


async def test_every_planted_case_is_found() -> None:
    result = await probe(App())
    assert by_key(result, XSS) == {
        "/app/search?q": Confidence.CONFIRMED,
        "/app/attr?v": Confidence.CONFIRMED,
        "/app/single?v": Confidence.CONFIRMED,
        "/app/unquoted?v": Confidence.CONFIRMED,
        "/app/js?v": Confidence.PROBABLE,  # a script string: no element to parse
        "/app/area?v": Confidence.PROBABLE,  # RCDATA: we never send the end tag
        "/app/link?u": Confidence.PROBABLE,  # javascript: kept in href
    }
    assert by_key(result, REDIRECT) == {"/app/go?next": Confidence.CONFIRMED}
    assert by_key(result, CRLF) == {"/app/lang?l": Confidence.CONFIRMED}
    assert by_key(result, SQLI) == {"/app/item?id": Confidence.PROBABLE}
    assert by_key(result, TRAVERSAL) == {"/app/view?file": Confidence.PROBABLE}
    assert by_key(result, INCLUSION) == {"/app/inc?page": Confidence.PROBABLE}
    # The search page stores the last query and the index shows it.
    assert by_key(result, STORED) == {"/app/search?q -> /app/": Confidence.POSSIBLE}
    [stored] = result.seen[STORED]
    shown = diff._SHOWN_ON.search(stored.excerpt)  # the diff reads the page from it (rule 0)
    assert shown is not None and shown[2] == "http://app.lab.test/app/"
    assert result.stopped == "" and len(result.probed) == result.params == 12
    assert result.refetched == len(PATHS) - 1  # the redirect is not refetched


async def test_the_safe_twin_is_silent() -> None:
    result = await probe(App(hard=True))
    assert result.seen == {}
    assert len(result.probed) == result.params == 12


async def test_only_get_and_only_one_parameter_changed() -> None:
    app = App()
    await probe(app)
    originals = {u.path: dict(u.query) for p in PATHS if (u := normalize("http://x" + p))}
    for url in app.sent:
        assert url.origin == ORIGIN and url.path.startswith("/app/")
        changed = {k for k, v in url.query if originals[url.path].get(k) != v}
        assert len(changed) <= 1, url


async def test_probes_are_inert() -> None:
    app = App()
    await probe(app)
    values = [v for url in app.sent for _, v in url.query]
    for value in values:
        lowered = value.lower()
        assert "</" not in value and "<script" not in lowered and "onerror" not in lowered
        assert "etc/passwd" not in lowered and ".." not in value.replace("/../", "")
    assert any(v.startswith("javascript:sus") for v in values)


async def test_the_budget_stops_the_probes() -> None:
    app = App()
    result = await probe(app, budget=len(PATHS) + 10)  # the crawl's own requests are not sent
    assert result.stopped == "budget"
    assert len(app.sent) == len(PATHS) + 10
    assert 0 < len(result.probed) < result.params
    assert result.summary()["not_probed"] == result.params - len(result.probed)


async def test_three_server_errors_in_a_row_stop_the_probes() -> None:
    paths = ("/app/boom?a=1", "/app/boom?b=1", "/app/search?q=x")
    result = await probe(App(), paths)
    assert result.stopped == "server_errors"
    assert "/app/search?q" not in result.probed


async def test_server_errors_go_on_while_the_original_value_answers() -> None:
    app = App()
    result = await probe(app, ("/app/picky?n=7", "/app/search?q=x"))
    assert result.stopped == ""
    assert result.probed == ["/app/picky?n", "/app/search?q"]
    rechecks = [u for u in app.sent if u.path == "/app/picky" and dict(u.query)["n"] == "7"]
    assert rechecks  # the original value was asked again


async def test_transport_errors_are_counted_and_skipped() -> None:
    result = await probe(App(), ("/app/search?q=x", "/app/attr?v=1"), fail={"/app/search"})
    assert result.errors >= 1 and result.stopped == ""
    assert "/app/attr?v" in by_key(result, XSS)
    # A dropped connection (a firewall that closes on a payload) is not a clean answer.
    assert result.probed == ["/app/attr?v"] and result.unanswered == 1
    assert (result.refetched, result.not_refetched) == (1, 1)


async def with_answers(
    answer: Callable[[WebUrl], Answer | None], *, session: bool = False
) -> ProbeResult:
    """Probe two parameters of an application that crawled fine and then answers differently."""
    paths = ("/app/search?q=x", "/app/attr?v=1")

    class Changed(App):
        def answer(self, url: WebUrl) -> Answer:
            return answer(url) or super().answer(url)

    pages = crawled(App(), paths)
    prober = Prober(
        Fetcher(Changed()),
        TARGET,
        pages,
        transport_errors=(Transport,),
        budget_error=Budget,
        session=session,
    )
    return await prober.run(collect_params(pages, TARGET))


@pytest.mark.parametrize("status", [429, 502, 503, 504])
async def test_a_proxys_answer_does_not_count_as_a_probed_parameter(status: int) -> None:
    """nginx' limit_req: every probe got a 429, and the older scan's XSS was "closed"."""

    def limited(url: WebUrl) -> Answer | None:
        marked = dict(url.query).get("q", "x") != "x"
        return (status, {}, "<h1>slow down</h1>") if marked else None

    result = await with_answers(limited)
    assert result.stopped == ""
    assert result.probed == ["/app/attr?v"] and result.unanswered == 1
    assert result.summary()["not_probed"] == 1
    # The pages themselves answered when they were fetched again.
    assert (result.refetched, result.not_refetched) == (2, 0)


@pytest.mark.parametrize(
    ("status", "headers", "session"), [(429, {}, False), (503, {}, False), (401, {}, True)]
)
async def test_a_crawl_answer_that_was_no_answer_is_no_baseline(
    status: int, headers: dict[str, str], session: bool
) -> None:
    """Only the crawl's request for the page got a 429, and nothing compared with it."""
    paths = ("/app/view?file=intro.txt", "/app/item?id=7")
    app = App()
    pages = crawled(app, paths)
    for i, bad in enumerate(pages):
        busy = dataclasses.replace(bad.result, status=status, body=b"<h1>slow down</h1>")
        pages[i] = _page(bad.url, 1, busy)

    async def probed(app: App) -> tuple[Prober, ProbeResult]:
        prober = Prober(
            Fetcher(app),
            TARGET,
            pages,
            transport_errors=(Transport,),
            budget_error=Budget,
            session=session,
        )
        return prober, await prober.run(collect_params(pages, TARGET))

    _, result = await probed(app)
    assert by_key(result, TRAVERSAL) == {"/app/view?file": Confidence.PROBABLE}
    assert by_key(result, SQLI) == {"/app/item?id": Confidence.PROBABLE}
    assert result.probed == ["/app/view?file", "/app/item?id"]
    # It was asked for once more, and only once.
    assert [str(u).split("/app/")[1] for u in app.sent].count("view?file=intro.txt") == 1

    class Still(App):  # the original request is still refused: nothing to compare with
        def answer(self, url: WebUrl) -> Answer:
            original = dict(url.query) in ({"file": "intro.txt"}, {"id": "7"})
            return (status, headers, "") if original else super().answer(url)

    _, result = await probed(Still())
    assert result.probed == [] and result.unanswered == 2


async def test_a_front_controller_says_which_page_a_parameter_was_probed_on() -> None:
    paths = ("/app/attr?page=help&v=1", "/app/attr?page=search&v=1")
    result = await probe(App(), paths)
    where = "http://app.lab.test/app/attr?page=<4>&v=<1>"
    assert result.summary()["probed_on"] == {"/app/attr?page": where, "/app/attr?v": where}


async def test_a_firewalls_403_is_an_answer() -> None:
    result = await with_answers(lambda url: (403, {}, "blocked"))
    assert len(result.probed) == result.params == 2 and result.unanswered == 0


@pytest.mark.parametrize("answer", [(302, {"location": "/login?next=/app/"}, ""), (401, {}, "")])
async def test_a_session_that_ends_during_the_probes_proves_nothing(answer: Answer) -> None:
    result = await with_answers(lambda url: answer, session=True)
    assert result.probed == [] and result.unanswered == 2 and result.not_refetched == 2
    # Without a login the same answer is the application's: the page asks for one now.
    result = await with_answers(lambda url: answer)
    assert len(result.probed) == 2


def test_parameters_come_from_urls_and_get_forms_once_and_never_from_denied_ones() -> None:
    body = (
        '<form method="get" action="/app/find"><input name="q" value="a">'
        '<input type="password" name="pw"><input type="submit" name="go" value="Go">'
        '<input type="hidden" name="cat" value="2"></form>'
        '<form method="post" action="/app/post"><input name="x"></form>'
        '<form method="get" action="/app/private/x"><input name="y"></form>'
        '<form method="get" action="http://other.test/"><input name="z"></form>'
    )
    result = HttpResult(
        "u", "10.20.0.5", 200, (("content-type", "text/html"),), body.encode(), False
    )
    pages = [
        _page(normalize("http://app.lab.test/app/?a=1&action=delete")  # type: ignore[arg-type]
              , 0, result),
        _page(normalize("http://app.lab.test/app/list?page=2&mode=view")  # type: ignore[arg-type]
              , 1, result),
        _page(normalize("http://app.lab.test/app/list?page=3&mode=view")  # type: ignore[arg-type]
              , 1, result),
    ]  # fmt: skip
    keys = [p.key for p in collect_params(pages, TARGET)]
    # The index URL is denied (action=delete); "mode" is an action parameter.
    assert keys == ["/app/find?cat", "/app/find?q", "/app/list?page"]
    (find,) = [p for p in collect_params(pages, TARGET) if p.key == "/app/find?q"]
    assert dict(find.url.query) == {"cat": "2", "q": "a"}


def test_param_helpers() -> None:
    url = normalize("http://app.lab.test/app/x?a=1&b=2")
    assert url is not None
    param = Param(url, "b")
    assert param.value == "2" and param.key == "/app/x?b"
    assert dict(param.with_value("z").query) == {"a": "1", "b": "z"}


def test_similarity() -> None:
    a = visible_words("<p>Welcome <b>to</b> the shop</p><script>var x = 1;</script>")
    assert a == ["Welcome", "to", "the", "shop"]
    assert similarity(a, a) == 1.0
    assert similarity([], []) == 1.0
    assert similarity(a, ["Welcome", "to", "the", "store"]) == pytest.approx(0.75)
    assert visible_words("file intro.txt here", ["intro.txt"]) == ["file", "here"]


def test_probe_metas_have_norwegian_text() -> None:
    metas = probe_metas()
    assert set(metas) == {XSS, REDIRECT, CRLF, SQLI, TRAVERSAL, INCLUSION, STORED}
    for meta in metas.values():
        nb = meta.translations["nb"]
        assert nb.name != meta.name and nb.description != meta.description


def test_parameters_of_links_that_create_something_or_log_in_are_left_alone() -> None:
    body = "".join(
        f'<form method="get" action="{action}"><input name="q" value="a"></form>'
        for action in (
            "/app/new",
            "/app/rest/login",
            "/app/guestAuth/x",
            "/app/pad/new",
            "/app/posts/new",
        )
    )
    result = HttpResult(
        "u", "10.20.0.5", 200, (("content-type", "text/html"),), body.encode(), False
    )
    start = normalize("http://app.lab.test/app/")
    assert start is not None
    pages = [_page(start, 0, result)]
    assert [p.key for p in collect_params(pages, TARGET)] == [
        "/app/pad/new?q",
        "/app/posts/new?q",
    ]
    learned = replace(TARGET, creators=frozenset({"/app/pad/"}))
    assert [p.key for p in collect_params(pages, learned)] == ["/app/posts/new?q"]
