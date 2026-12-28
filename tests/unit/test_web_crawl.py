"""The crawl policy and loop against an in-memory site (sussus.web.crawl)."""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from sussus.engagement.web import Origin, WebLimits
from sussus.net.http import HttpResult
from sussus.web.crawl import (
    CrawlTarget,
    Frontier,
    Skip,
    crawl,
    robots_paths,
    sitemap_urls,
)
from sussus.web.urls import WebUrl, normalize

ORIGIN = Origin("http", "10.20.0.5", 80)


class Unreachable(Exception):
    pass


class Spent(Exception):
    pass


@dataclass
class Site:
    """Path+query -> (status, content type, body, extra headers)."""

    pages: dict[str, tuple[int, str, str, dict[str, str]]]
    budget: int = 1000
    fetched: list[str] = field(default_factory=list)

    async def fetch(self, url: WebUrl, *, max_body: int = 0) -> HttpResult:
        assert url.origin == ORIGIN, "the crawl asked for another origin"
        if len(self.fetched) >= self.budget:
            raise Spent
        self.fetched.append(url.target)
        if url.target == "/down":
            raise Unreachable
        status, kind, body, headers = self.pages.get(url.target, (404, "text/html", "nope", {}))
        return HttpResult(
            url=str(url),
            ip=ORIGIN.host,
            status=status,
            headers=(("content-type", kind), *headers.items()),
            body=body.encode(),
            truncated=False,
        )


def html(body: str, status: int = 200) -> tuple[int, str, str, dict[str, str]]:
    return status, "text/html; charset=utf-8", body, {}


def target(base: str = "/", **kw: object) -> CrawlTarget:
    values: dict[str, object] = {
        "label": f"{ORIGIN}{base}",
        "origin": ORIGIN,
        "base_path": base,
        "environment": "test",
        "max_pages": 100,
        "max_depth": 3,
    }
    return CrawlTarget(**(values | kw))  # type: ignore[arg-type]


async def run(site: Site, t: CrawlTarget, skips: list[Skip] | None = None):  # type: ignore[no-untyped-def]
    return await crawl(
        site,
        t,
        transport_errors=(Unreachable,),
        on_skip=skips.append if skips is not None else None,
        budget_error=Spent,
    )


async def test_breadth_first_inside_the_origin() -> None:
    site = Site(
        {
            "/": html(
                '<a href="/a">a</a><a href="http://10.20.0.6/x">other host</a>'
                '<a href="https://10.20.0.5/">other scheme</a><a href="/img.png">i</a>'
                '<a href="javascript:x()">js</a><a href="/a#again">dup</a>'
            ),
            "/a": html('<a href="/b">b</a><form action="/search"><input name=q></form>'),
            "/b": html("end"),
            "/search": html("results"),
        }
    )
    result = await run(site, target())
    assert site.fetched == ["/robots.txt", "/sitemap.xml", "/", "/a", "/b", "/search"]
    assert [p.depth for p in result.pages] == [0, 1, 2, 2]
    f = result.frontier
    assert f.skip_counts["other_origin"] == 2 and f.other_origins["10.20.0.6"] == 1
    assert f.skip_counts["extension"] == 1 and f.skip_counts["invalid"] == 1


async def test_deny_list_and_exclude_are_never_fetched_and_are_audited() -> None:
    site = Site(
        {
            "/": html(
                '<a href="/logout">x</a><a href="/user/deleteAccount?id=1">x</a>'
                '<a href="/admin/panel">x</a><a href="/ok?action=remove">x</a><a href="/ok">ok</a>'
            ),
            "/ok": html("fine"),
        }
    )
    skips: list[Skip] = []
    await run(site, target(exclude=("/admin/",)), skips)
    assert site.fetched[2:] == ["/", "/ok"]
    assert sorted((s.url, s.reason) for s in skips) == [
        ("http://10.20.0.5/admin/panel", "excluded"),
        ("http://10.20.0.5/logout", "deny_list"),
        ("http://10.20.0.5/ok?action=<6>", "deny_list"),
        ("http://10.20.0.5/user/deleteAccount?id=<1>", "deny_list"),
    ]


async def test_redirects_are_links_not_followed() -> None:
    site = Site(
        {
            "/": (302, "text/html", "", {"location": "/logout"}),
        }
    )
    skips: list[Skip] = []
    result = await run(site, target(), skips)
    assert site.fetched[2:] == ["/"]
    assert [s.reason for s in skips] == ["deny_list"]
    assert result.pages[0].html is None  # a redirect is recorded, not parsed

    out = Site({"/": (301, "text/html", "", {"location": "http://evil.test/"})})
    result = await run(out, target())
    assert out.fetched[2:] == ["/"]
    assert result.frontier.other_origins == {"evil.test": 1}

    inside = Site({"/": (302, "", "", {"location": "/home"}), "/home": html("hi")})
    result = await run(inside, target(max_depth=0))
    assert inside.fetched[2:] == ["/", "/home"]  # same depth: a redirect is not a click


async def test_base_path_lock() -> None:
    site = Site(
        {
            "/app/": html('<a href="/app/x">x</a><a href="/other">o</a><a href="../up">u</a>'),
            "/app/x": html(""),
        }
    )
    result = await run(site, target("/app/"))
    assert site.fetched == ["/app/", "/app/x"]  # no robots.txt outside the base path
    assert result.frontier.skip_counts["outside_base"] == 2


async def test_page_and_depth_limits() -> None:
    chain = {f"/{i}": html(f'<a href="/{i + 1}">n</a>') for i in range(10)}
    chain["/"] = html('<a href="/0">0</a>')
    site = Site(chain)
    result = await run(site, target(max_depth=2))
    assert [p.url.path for p in result.pages] == ["/", "/0", "/1"]
    assert result.frontier.skip_counts["too_deep"] == 1

    site = Site(chain)
    result = await run(site, target(max_pages=4, max_depth=10))
    assert len(result.pages) == 4 and result.stopped == "page_limit"
    assert result.frontier_left == 1


async def test_query_variants_are_capped() -> None:
    links = "".join(f'<a href="/cal?day={d}">d</a>' for d in range(20))
    links += '<a href="/cal?day=1&view=week">w</a>'
    site = Site({"/": html(links)})
    result = await run(site, target())
    fetched = [p for p in site.fetched if p.startswith("/cal")]
    assert fetched == ["/cal?day=0", "/cal?day=1", "/cal?day=2", "/cal?day=1&view=week"]
    assert result.frontier.skip_counts["variants"] == 17


async def test_budget_and_errors() -> None:
    site = Site({"/": html('<a href="/down">d</a><a href="/a">a</a><a href="/b">b</a>')}, budget=5)
    result = await run(site, target())
    assert result.errors == 1
    assert result.stopped == "budget" and site.fetched[-1] == "/a"


async def test_base_href_only_inside_the_origin() -> None:
    site = Site(
        {
            "/": html('<base href="http://evil.test/"><a href="x">x</a>'),
            "/x": html(""),
            "/d/": html('<base href="/d/sub/"><a href="y">y</a>'),
        }
    )
    await run(site, target())
    assert "/x" in site.fetched

    site = Site({"/": html('<a href="/d/">d</a>'), "/d/": site.pages["/d/"]})
    await run(site, target())
    assert "/d/sub/y" in site.fetched


async def test_robots_and_sitemap_are_link_sources() -> None:
    site = Site(
        {
            "/robots.txt": (
                200,
                "text/plain",
                "User-agent: *\nDisallow: /private/\nDisallow: /logout\n"
                "Allow: /pub*.html\nSitemap: /maps/s.xml\nSitemap: http://evil.test/s.xml\n",
                {},
            ),
            "/maps/s.xml": (
                200,
                "application/xml",
                "<urlset><url><loc>http://10.20.0.5/from-map</loc></url></urlset>",
                {},
            ),
        }
    )
    skips: list[Skip] = []
    await run(site, target(), skips)
    assert site.fetched[:2] == ["/robots.txt", "/maps/s.xml"]
    assert {"/private/", "/pub", "/from-map"} <= set(site.fetched)
    assert "/logout" not in site.fetched and [s.reason for s in skips] == ["deny_list"]


def test_robots_parser() -> None:
    text = "Disallow: /a*b\nDisallow: /\nDisallow: /x$ # c\nallow: rel\nnoise\nSitemap: /s.xml"
    assert robots_paths(text) == ["/a", "/x", "/s.xml"]
    assert sitemap_urls("<loc> /a </loc><LOC>/b</LOC><loc></loc>") == ["/a", "/b"]


def test_frontier_counts_each_url_once() -> None:
    f = Frontier(target())
    base = "http://10.20.0.5/"
    assert f.offer("/logout", base, 1) == "deny_list"
    assert f.offer("/logout", base, 1) is None  # seen: not counted again
    assert f.skip_counts["deny_list"] == 1 and len(f.skips) == 1


def test_auto_target() -> None:
    t = CrawlTarget.found(Origin("https", "10.20.0.7", 8443), WebLimits(auto_target_pages=7))
    assert (t.label, t.base_path, t.max_pages, t.auto) == ("https://10.20.0.7:8443/", "/", 7, True)
    assert t.start == normalize("https://10.20.0.7:8443/")


@pytest.mark.parametrize("raw", ["/a?x=%ff", "javascript:1"])
def test_invalid_links_are_counted_not_kept(raw: str) -> None:
    f = Frontier(target())
    assert f.offer(raw, "http://10.20.0.5/", 1) == "invalid"
    assert f.skips == []


HEDGEDOC = "<title>HedgeDoc - Ideas grow better together</title>"


async def test_links_that_create_something_or_log_in_are_not_followed() -> None:
    """By link, by redirect and by a GET form's action; each is in the skip list."""
    site = Site(
        {
            "/": html(
                '<a href="/new">new note</a><a href="/guestLogin.html?guest=1">guest</a>'
                '<a href="/i/?step=5">finish</a><a href="/posts">posts</a><a href="/go">go</a>'
                '<form action="/rest/login"><input name="u"></form>'
            ),
            "/posts": html('<a href="/posts/new">write one</a>'),
            "/posts/new": html('<form method="post" action="/posts"><input name="t"></form>'),
            "/go": (302, "text/html", "", {"location": "/new"}),
        }
    )
    skips: list[Skip] = []
    result = await run(site, target(), skips)
    assert site.fetched[2:] == ["/", "/posts", "/go", "/posts/new"]
    assert sorted((s.url, s.reason) for s in skips) == [
        ("http://10.20.0.5/guestLogin.html?guest=<1>", "deny_list"),
        ("http://10.20.0.5/i/?step=<1>", "deny_list"),
        ("http://10.20.0.5/new", "deny_list"),
        ("http://10.20.0.5/rest/login", "deny_list"),
    ]
    assert not result.target.creators


async def test_new_is_refused_where_the_page_above_is_hedgedoc() -> None:
    """HedgeDoc below a path of the target: the portal links to its /pad/new
    before any page of it is read, and its own pages link there again."""
    site = Site(
        {
            "/": html(
                '<a href="/pad/">pad</a><a href="/pad/new">note</a><a href="/posts/new">p</a>'
            ),
            "/pad/": html(HEDGEDOC + '<a href="/pad/new">new</a><a href="/pad/features">f</a>'),
            "/posts/new": html(""),
            "/pad/features": html("<title>Features - HedgeDoc</title>"),
        }
    )
    skips: list[Skip] = []
    result = await run(site, target(), skips)
    assert site.fetched[2:] == ["/", "/pad/", "/posts/", "/posts/new", "/pad/features"]
    assert [(s.url, s.reason) for s in skips] == [("http://10.20.0.5/pad/new", "deny_list")]
    assert result.frontier.skip_counts["deny_list"] == 1  # counted once
    assert result.target.creators == {"/pad/", "/pad/features"} and result.frontier_left == 0


@pytest.mark.parametrize(
    "links",
    [
        '<a href="/pad/new">note</a>',  # a portal that links nowhere else
        '<a href="/pad/new">note</a><a href="/pad/">pad</a>',
        '<a href="/pad">pad</a><a href="/pad/new/">note</a>',  # /pad redirects to /pad/
    ],
)
async def test_the_page_above_a_new_is_read_before_it(links: str) -> None:
    pages = {
        "/": html(links),
        "/pad": (301, "text/html", "", {"location": "/pad/"}),
        "/pad/": html(HEDGEDOC),
    }
    site = Site(pages)
    skips: list[Skip] = []
    await run(site, target(), skips)
    assert "/pad/" in site.fetched and not any("new" in p for p in site.fetched)
    assert [s.reason for s in skips] == ["deny_list"]

    # robots.txt names it before any page is read.
    pages = {"/": html(""), "/pad/": html(HEDGEDOC)}
    site = Site(pages | {"/robots.txt": (200, "text/plain", "Disallow: /pad/new", {})})
    await run(site, target())
    assert site.fetched == ["/robots.txt", "/sitemap.xml", "/", "/pad/"]


async def test_an_ordinary_new_costs_no_request_when_its_list_was_read() -> None:
    site = Site(
        {
            "/": html('<a href="/posts">p</a><a href="/users/new">u</a>'),
            "/posts": html('<a href="/posts/new">n</a>'),
        }
    )
    await run(site, target())
    assert site.fetched[2:] == ["/", "/posts", "/users/", "/users/new", "/posts/new"]


async def test_an_ordinary_title_teaches_the_crawl_nothing() -> None:
    site = Site(
        {
            "/": html('<title>Hedge documents</title><a href="/posts/new">n</a>'),
            "/posts/new": html(""),
        }
    )
    result = await run(site, target())
    assert "/posts/new" in site.fetched and not result.target.creators
