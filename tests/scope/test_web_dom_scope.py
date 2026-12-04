"""DOM-based XSS (``sussus.web.dom``) in the contained browser, against ``FakeBackend``.

Each page uses one source and one sink; the safe twins use ``textContent`` or
encode. Needs a contained browser, as ``test_browser_containment.py``:
skipped without one, except with ``SUSSUS_REQUIRE_BROWSER=1`` (CI).
"""

from __future__ import annotations

import os
from pathlib import Path

import httpx
import pytest

from sussus.audit.log import AuditLog
from sussus.engagement.web import Origin
from sussus.net.browser import BrowserInfo, BrowserSession, BrowserUnavailableError, find_browser
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient, HttpResult
from sussus.web.crawl import CrawlTarget, _page
from sussus.web.dom import SINK_HOOKS, dom_xss
from sussus.web.urls import WebUrl, normalize
from tests.helpers import FakeBackend, fast_limiter, make_guard

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
SITE = "http://www.lab.test"
TARGET = CrawlTarget(SITE + "/app/", Origin("http", "www.lab.test", 80), "/app/", "test", 50, 3)

OUT = "<p id='o'></p><script>const o = document.getElementById('o');\n"
PAGES = {
    "/app/hash": OUT + "o.innerHTML = decodeURIComponent(location.hash.slice(1));</script>",
    "/app/hash-safe": OUT + "o.textContent = decodeURIComponent(location.hash.slice(1));</script>",
    "/app/query": OUT + "o.innerHTML = new URLSearchParams(location.search).get('x');</script>",
    "/app/referrer": OUT + "document.write(decodeURIComponent(document.referrer));</script>",
    "/app/name": OUT + "eval(\"var n = '\" + window.name.replace(/'/g, '') + \"';\");</script>",
    "/app/encoded": OUT
    + "o.innerHTML = decodeURIComponent(location.hash.slice(1)).replace(/</g, '&lt;');</script>",
    "/app/static": "<p>no script here</p>",
}


@pytest.fixture(scope="module")
def info() -> BrowserInfo:
    try:
        return find_browser()
    except BrowserUnavailableError as exc:
        if os.environ.get("SUSSUS_REQUIRE_BROWSER") == "1":
            pytest.fail(f"contained browser required but unavailable: {exc}")
        pytest.skip(f"no contained browser here: {exc}")


def handler(request: httpx.Request) -> httpx.Response:
    body = PAGES.get(request.url.path)
    if body is None:
        return httpx.Response(404, text="no")
    return httpx.Response(200, headers={"content-type": "text/html"}, text=f"<html>{body}</html>")


async def _get(http: GuardedHttpClient, url: WebUrl) -> HttpResult:
    return await http.request("GET", str(url), follow_redirects=False, check="web-crawl")


async def test_dom_xss_sources_and_sinks(info: BrowserInfo, tmp_path: Path) -> None:
    backend = FakeBackend(dns={"www.lab.test": ["10.20.0.5"]}, handler=handler)
    audit = AuditLog(tmp_path / "audit.jsonl")
    net = GuardedNet(make_guard(["10.20.0.0/24", "www.lab.test"]), fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    pages = []
    for path in PAGES:
        url = normalize(SITE + path + ("?x=1" if path == "/app/query" else ""))
        assert url is not None
        pages.append(_page(url, 1, await _get(http, url)))
    async with BrowserSession(
        info, http, net, SITE, label=TARGET.label, user_agent=UA, init_scripts=(SINK_HOOKS,)
    ) as browser:
        result = await dom_xss(browser, pages, TARGET, request_budget=200)
    await http.aclose()
    audit.close()

    found = {s.discriminator: s.confidence.value for s in result.seen}
    assert found == {
        "/app/hash#fragment": "confirmed",
        "/app/query#query parameter x": "confirmed",
        "/app/referrer#referrer": "confirmed",
        "/app/name#window.name": "probable",  # a code sink: no element to find
    }, result
    assert result.errors == 0 and result.stopped == ""
    # Every page with script, and only those, was loaded and finished.
    assert len(result.visited) == len(PAGES) - 1
    assert {r.method for r in backend.http_requests} == {"GET"}
    assert backend.contacted_hosts == {"10.20.0.5"}


async def test_budget_and_visit_caps(info: BrowserInfo, tmp_path: Path) -> None:
    backend = FakeBackend(dns={"www.lab.test": ["10.20.0.5"]}, handler=handler)
    audit = AuditLog(tmp_path / "audit.jsonl")
    net = GuardedNet(make_guard(["10.20.0.0/24", "www.lab.test"]), fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    url = normalize(SITE + "/app/hash")
    assert url is not None
    page = _page(url, 1, await _get(http, url))
    async with BrowserSession(
        info, http, net, SITE, label=TARGET.label, user_agent=UA, init_scripts=(SINK_HOOKS,)
    ) as browser:
        capped = await dom_xss(browser, [page, page], TARGET, request_budget=200, max_visits=1)
        spent = await dom_xss(browser, [page, page], TARGET, request_budget=1)
    await http.aclose()
    audit.close()
    assert capped.stopped == "visits" and capped.visits == 1 and len(capped.visited) == 1
    assert spent.stopped == "budget" and spent.visits == 1
