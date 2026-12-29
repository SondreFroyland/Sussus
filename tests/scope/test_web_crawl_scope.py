"""The crawler's traffic, end to end through ``WebContext`` and ``GuardedHttpClient``.

Every request ends in ``FakeBackend``: these tests show which requests the
crawler sends, and that nothing outside the target's origin is sent at all.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import httpx
import pytest

from sussus.audit.log import AuditLog
from sussus.engagement.web import Origin
from sussus.net.guarded import GuardedNet
from sussus.net.http import TRANSPORT_ERRORS, GuardedHttpClient
from sussus.scope.guard import OutOfScopeError
from sussus.web.context import WebBudgetError, WebContext, WebOriginError, WebRefusedError
from sussus.web.crawl import CrawlTarget, crawl
from sussus.web.urls import WebUrl, normalize
from tests.helpers import FakeBackend, fast_limiter, make_guard

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
IN_SCOPE = ["10.20.0.0/24", "www.lab.test", "api.lab.test"]
DNS = {"www.lab.test": ["10.20.0.5"], "api.lab.test": ["10.20.0.6"]}

SITE: dict[str, tuple[int, dict[str, str], str]] = {
    "/": (
        200,
        {"content-type": "text/html"},
        '<a href="/shop/">shop</a>'
        '<a href="http://api.lab.test/v1">in scope, other origin</a>'
        '<a href="http://10.20.0.6/">in scope, other origin</a>'
        '<a href="http://www.lab.test:8080/">other port</a>'
        '<a href="https://www.lab.test/">other scheme</a>'
        '<a href="http://10.99.0.1/">out of scope</a>'
        '<a href="/%6Cog%2Dout">encoded logout</a>'
        '<a href="/shop/item?id=1&amp;action=delete">delete</a>'
        '<a href="/go">redirect</a><a href="/go-home">redirect</a>',
    ),
    "/shop/": (200, {"content-type": "text/html"}, '<a href="item?id=1">item</a>'),
    "/shop/item?id=1": (200, {"content-type": "text/html"}, "item"),
    "/go": (302, {"location": "http://api.lab.test/"}, ""),
    "/go-home": (302, {"location": "/home"}, ""),
    "/home": (200, {"content-type": "text/html"}, "home"),
}


def handler(request: httpx.Request) -> httpx.Response:
    target = request.url.raw_path.decode()
    status, headers, body = SITE.get(target, (404, {"content-type": "text/plain"}, "no"))
    return httpx.Response(status, headers=headers, text=body)


def setup(tmp_path: Path, budget: int = 100) -> tuple[FakeBackend, WebContext, AuditLog]:
    backend = FakeBackend(dns=DNS, handler=handler)
    audit = AuditLog(tmp_path / "audit.jsonl")
    net = GuardedNet(make_guard(IN_SCOPE), fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    origin = Origin("http", "www.lab.test", 80)
    return (
        backend,
        WebContext(http, net, origin, label="http://www.lab.test/", budget=budget),
        audit,
    )


def events(path: Path, event: str) -> list[dict[str, Any]]:
    records = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    return [r["data"] for r in records if r["event"] == event]


def site_target(**kw: Any) -> CrawlTarget:
    values: dict[str, Any] = {
        "label": "http://www.lab.test/",
        "origin": Origin("http", "www.lab.test", 80),
        "base_path": "/",
        "environment": "test",
        "max_pages": 50,
        "max_depth": 3,
    }
    return CrawlTarget(**(values | kw))


async def test_the_crawl_stays_in_its_origin(tmp_path: Path) -> None:
    backend, ctx, audit = setup(tmp_path)
    result = await crawl(
        ctx,
        site_target(),
        transport_errors=TRANSPORT_ERRORS,
        on_skip=ctx.audit_skip,
        budget_error=WebBudgetError,
    )
    audit.close()

    # Every request went to the one address of the one host, port 80, plain GET.
    assert backend.contacted_hosts == {"10.20.0.5"}
    assert {(r.method, r.url.port or 80, r.headers["host"]) for r in backend.http_requests} == {
        ("GET", 80, "www.lab.test")
    }
    assert backend.lookups and set(backend.lookups) == {"www.lab.test"}
    paths = [r.url.raw_path.decode() for r in backend.http_requests]
    assert paths == [
        "/robots.txt",
        "/sitemap.xml",
        "/",
        "/shop/",
        "/go",
        "/go-home",
        "/shop/item?id=1",  # breadth first: queued by /shop/ before /home
        "/home",
    ]
    assert not any("log" in p.lower() or "%6c" in p.lower() for p in paths)
    assert result.frontier.other_origins == {
        "api.lab.test": 2,
        "10.20.0.6": 1,
        "www.lab.test": 2,
        "10.99.0.1": 1,
    }

    skipped = events(tmp_path / "audit.jsonl", "web_link_skipped")
    assert sorted((s["url"], s["reason"]) for s in skipped) == [
        ("http://www.lab.test/log-out", "deny_list"),  # decoded, then judged
        ("http://www.lab.test/shop/item?action=<6>&id=<1>", "deny_list"),
    ]
    requests = events(tmp_path / "audit.jsonl", "http_request")
    assert {r["check"] for r in requests} == {"web-crawl"}
    assert len(requests) == len(backend.http_requests)


async def test_another_origin_is_refused_before_any_traffic(tmp_path: Path) -> None:
    backend, ctx, audit = setup(tmp_path)
    for raw in ["http://api.lab.test/", "https://www.lab.test/", "http://www.lab.test:81/"]:
        url = normalize(raw)
        assert url is not None
        with pytest.raises(WebOriginError):
            await ctx.fetch(url)
    audit.close()
    assert backend.http_requests == [] and backend.lookups == []


async def test_the_budget_is_a_hard_stop(tmp_path: Path) -> None:
    backend, ctx, audit = setup(tmp_path, budget=4)
    result = await crawl(
        ctx, site_target(), transport_errors=TRANSPORT_ERRORS, budget_error=WebBudgetError
    )
    audit.close()
    assert len(backend.http_requests) == 4 and result.stopped == "budget"
    url = normalize("http://www.lab.test/")
    assert url is not None
    with pytest.raises(WebBudgetError):
        await ctx.fetch(url)
    assert len(backend.http_requests) == 4


async def test_an_out_of_scope_origin_sends_nothing(tmp_path: Path) -> None:
    backend = FakeBackend(dns=DNS, handler=handler)
    audit = AuditLog(tmp_path / "audit.jsonl")
    net = GuardedNet(make_guard(IN_SCOPE), fast_limiter(), backend, audit)
    origin = Origin("http", "10.99.0.1", 80)
    ctx = WebContext(GuardedHttpClient(net, UA), net, origin, label="x", budget=10)
    target = site_target(origin=origin, label="x")
    with pytest.raises(OutOfScopeError):
        await crawl(ctx, target, transport_errors=TRANSPORT_ERRORS, budget_error=WebBudgetError)
    audit.close()
    assert backend.http_requests == [] and backend.contacted_hosts == set()


async def test_an_ipv6_origin_is_crawled_with_a_bracketed_host(tmp_path: Path) -> None:
    backend = FakeBackend(handler=handler)
    audit = AuditLog(tmp_path / "audit.jsonl")
    net = GuardedNet(make_guard(["fd00:28::120"]), fast_limiter(), backend, audit)
    origin = Origin("http", "fd00:28::120", 80)
    label = "http://[fd00:28::120]/"
    ctx = WebContext(GuardedHttpClient(net, UA), net, origin, label=label, budget=50)
    result = await crawl(
        ctx,
        site_target(origin=origin, label=label),
        transport_errors=TRANSPORT_ERRORS,
        budget_error=WebBudgetError,
    )
    audit.close()
    assert backend.contacted_hosts == {"fd00:28::120"} and backend.lookups == []
    assert {r.headers["host"] for r in backend.http_requests} == {"[fd00:28::120]"}
    assert [p.url.masked for p in result.pages][:2] == [
        "http://[fd00:28::120]/",
        "http://[fd00:28::120]/shop/",
    ]


DEBUG_SITE: dict[str, tuple[int, dict[str, str], str]] = {
    "/robots.txt": (
        200,
        {"content-type": "text/plain"},
        "User-agent: *\nDisallow: /actuator/heapdump\nDisallow: /_profiler/\nAllow: /docs\n"
        # Sitemaps whose paths a server reads as something else (Tomcat drops
        # ";.xml"; the query is no part of the path).
        "Sitemap: /actuator/heapdump;.xml\nSitemap: /Trace.axd?clear=1&x=.xml\n"
        "Sitemap: /logout?.xml\n",
    ),
    "/": (
        200,
        {"content-type": "text/html"},
        '<a href="/actuator">discovery</a><a href="/actuator/heapdump">dump</a>'
        '<a href="/actuator/env">env</a><a href="/Trace.axd">trace</a>'
        '<a href="/trace.axd?clear=1">clear</a><a href="/trace.axd?id=0">first</a>'
        '<a href="/_profiler/latest">latest</a><a href="/_wdt/a1b2c3">toolbar</a>'
        '<a href="/elmah.axd">errors</a><a href="/env">1.x env</a><a href="/docs">docs</a>',
    ),
    "/actuator": (200, {"content-type": "application/json"}, '{"_links":{}}'),
    "/docs": (200, {"content-type": "text/html"}, '<a href="/app/actuator/heapdump">x</a>'),
}


def debug_handler(request: httpx.Request) -> httpx.Response:
    status, headers, body = DEBUG_SITE.get(
        request.url.raw_path.decode(), (404, {"content-type": "text/plain"}, "no")
    )
    return httpx.Response(status, headers=headers, text=body)


async def test_debug_endpoints_are_never_requested(tmp_path: Path) -> None:
    """Links, robots.txt lines and robots.txt sitemaps to a heap dump, a
    profiler or the trace log are refused and audited; the debug checks alone
    send their fixed requests."""
    backend = FakeBackend(dns=DNS, handler=debug_handler)
    audit = AuditLog(tmp_path / "audit.jsonl")
    net = GuardedNet(make_guard(IN_SCOPE), fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    ctx = WebContext(http, net, Origin("http", "www.lab.test", 80), label="t", budget=100)
    await crawl(
        ctx,
        site_target(),
        transport_errors=TRANSPORT_ERRORS,
        on_skip=ctx.audit_skip,
        budget_error=WebBudgetError,
    )
    await http.aclose()
    audit.close()

    paths = sorted(r.url.raw_path.decode() for r in backend.http_requests)
    # robots.txt names sitemaps, so the default /sitemap.xml is not asked for.
    assert paths == ["/", "/actuator", "/docs", "/robots.txt"]
    skipped = events(tmp_path / "audit.jsonl", "web_link_skipped")
    # Each URL once, robots.txt lines and sitemaps included.
    assert Counter(s["reason"] for s in skipped) == {"debug_endpoint": 13, "deny_list": 1}
    assert {s["url"] for s in skipped} >= {
        "http://www.lab.test/actuator/heapdump;.xml",
        "http://www.lab.test/Trace.axd?clear=<1>&x=<4>",
        "http://www.lab.test/logout?.xml=<0>",
    }


@pytest.mark.parametrize(
    "path",
    [
        "/actuator/heapdump",
        "/actuator/heapdump;.xml",
        "/actuator%3Bx/heapdump%3Bx",
        "/Trace.axd",
        "/app/_wdt/a1b2c3",
    ],
)
async def test_the_context_never_sends_a_debug_endpoint(tmp_path: Path, path: str) -> None:
    """The last line: whatever a caller builds, ``WebContext.fetch`` refuses a
    debug endpoint before a request exists, and spends no budget on it."""
    backend = FakeBackend(dns=DNS, handler=debug_handler)
    audit = AuditLog(tmp_path / "audit.jsonl")
    net = GuardedNet(make_guard(IN_SCOPE), fast_limiter(), backend, audit)
    origin = Origin("http", "www.lab.test", 80)
    ctx = WebContext(GuardedHttpClient(net, UA), net, origin, label="t", budget=10)
    with pytest.raises(WebRefusedError):
        await ctx.fetch(WebUrl(origin, path, ()))
    audit.close()
    assert backend.http_requests == [] and ctx.requests == 0


SITEMAP_SITE: dict[str, tuple[int, dict[str, str], str]] = {
    "/robots.txt": (
        200,
        {"content-type": "text/plain"},
        # nginx decodes %3B before it proxies, and Tomcat then drops ";x": a heap
        # dump. "/docs?.xml" is no sitemap path. "/real.xml" is a sitemap.
        "Sitemap: /actuator%3Bx/heapdump%3Bx.xml\nSitemap: /docs?.xml\nSitemap: /real.xml\n",
    ),
    "/real.xml": (
        200,
        {"content-type": "application/xml"},
        "<urlset><url><loc>http://www.lab.test/docs</loc></url></urlset>",
    ),
    "/": (200, {"content-type": "text/html"}, "<p>home</p>"),
    "/docs": (200, {"content-type": "text/html"}, "<p>docs</p>"),
}


def sitemap_handler(request: httpx.Request) -> httpx.Response:
    status, headers, body = SITEMAP_SITE.get(
        request.url.raw_path.decode(), (404, {"content-type": "text/plain"}, "no")
    )
    return httpx.Response(status, headers=headers, text=body)


async def test_robots_sitemaps_are_judged_like_links(tmp_path: Path) -> None:
    """Only a sitemap whose path ends in .xml and that nothing refuses is
    fetched; a refused one is audited (review of the debug-endpoint fixes)."""
    backend = FakeBackend(dns=DNS, handler=sitemap_handler)
    audit = AuditLog(tmp_path / "audit.jsonl")
    net = GuardedNet(make_guard(IN_SCOPE), fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    ctx = WebContext(http, net, Origin("http", "www.lab.test", 80), label="t", budget=100)
    await crawl(
        ctx,
        site_target(),
        transport_errors=TRANSPORT_ERRORS,
        on_skip=ctx.audit_skip,
        budget_error=WebBudgetError,
    )
    await http.aclose()
    audit.close()
    paths = sorted(r.url.raw_path.decode() for r in backend.http_requests)
    assert paths == ["/", "/docs", "/real.xml", "/robots.txt"]
    skipped = events(tmp_path / "audit.jsonl", "web_link_skipped")
    assert [(s["url"], s["reason"]) for s in skipped] == [
        ("http://www.lab.test/actuator%3Bx/heapdump%3Bx.xml", "debug_endpoint")
    ]


@pytest.mark.parametrize(
    ("exclude", "sent", "refused"),
    [
        # The default sitemap is still asked for: nothing excludes it.
        (("/robots.txt",), ["/sitemap.xml", "/"], ["/robots.txt"]),
        (("/robots",), ["/sitemap.xml", "/"], ["/robots.txt"]),
        (("/%72obots.txt",), ["/sitemap.xml", "/"], ["/robots.txt"]),
        (("/robots.txt", "/sitemap.xml"), ["/"], ["/robots.txt", "/sitemap.xml"]),
        # The whole origin: nothing at all is sent.
        (("/",), [], ["/", "/robots.txt", "/sitemap.xml"]),
        # Another path excluded: robots.txt is read as before.
        (("/go",), ["/robots.txt", "/sitemap.xml", "/"], ["/go", "/go-home"]),
    ],
)
async def test_an_excluded_robots_txt_is_never_requested(
    tmp_path: Path, exclude: tuple[str, ...], sent: list[str], refused: list[str]
) -> None:
    """The crawler asks for robots.txt on its own, not because a page linked to
    it. The engagement's ``exclude`` holds there too, and the skip is audited."""
    backend, ctx, audit = setup(tmp_path)
    await crawl(
        ctx,
        site_target(exclude=exclude, max_depth=0),
        transport_errors=TRANSPORT_ERRORS,
        on_skip=ctx.audit_skip,
        budget_error=WebBudgetError,
    )
    audit.close()
    assert [r.url.raw_path.decode() for r in backend.http_requests] == sent
    skipped = events(tmp_path / "audit.jsonl", "web_link_skipped")
    assert sorted(s["url"] for s in skipped if s["reason"] == "excluded") == [
        f"http://www.lab.test{path}" for path in refused
    ]
