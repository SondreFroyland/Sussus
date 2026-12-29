"""DOM-based XSS: which page loads count (``sussus.web.dom`` with a stand-in browser).

What the hooks see in a real page is tested with Chromium in the lab.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import pytest

from sussus.engagement.web import WebTarget
from sussus.net.http import HttpResult
from sussus.web.crawl import CrawlTarget, _page
from sussus.web.dom import dom_xss
from sussus.web.model import Page
from sussus.web.urls import normalize

TARGET = CrawlTarget.listed(WebTarget(url="http://10.0.0.5/app/", environment="test"))
NOTHING = json.dumps({"sinks": [], "elements": []})


@dataclass
class Visit:
    status: int | None = 200
    fetched: int = 3
    refused: dict[str, int] = field(default_factory=dict)
    ran_on: list[int] = field(default_factory=lambda: [200, 200])
    error: str = ""
    inspected: Any = NOTHING


@dataclass
class Browser:
    """Gives the visits in turn, then ordinary ones."""

    visits: list[Visit]
    urls: list[str] = field(default_factory=list)

    async def visit(self, url: str, **kwargs: Any) -> Visit:
        self.urls.append(url)
        return self.visits.pop(0) if self.visits else Visit()


def page(path: str) -> Page:
    url = normalize(path, "http://10.0.0.5/")
    assert url is not None
    headers = (("content-type", "text/html"),)
    body = b"<script>document.title = location.hash</script>"
    return _page(url, 1, HttpResult(str(url), "10.0.0.5", 200, headers, body, False))


@pytest.mark.parametrize(
    "broken",
    [
        Visit(error="TimeoutError", inspected=None),  # 90 thumbnails at 5 requests per second
        Visit(inspected=""),  # the page broke JSON or answered too much
        Visit(status=429, ran_on=[429]),  # loads fine, and is the rate limiter's page
        Visit(status=503, ran_on=[503]),
        Visit(ran_on=[200, 503]),  # the script that holds the sink was not served
        Visit(ran_on=[200, 429, 200]),
        Visit(ran_on=[200, 0], refused={"failed": 1}),
        Visit(refused={"budget": 4}),  # some of its scripts were never fetched
    ],
)
@pytest.mark.parametrize("load", [0, 1])  # the fragment's visit, the query parameter's
async def test_a_page_counts_only_when_every_load_of_it_said_something(
    broken: Visit, load: int
) -> None:
    pages = [page("/app/gallery?q=1"), page("/app/other")]
    browser = Browser([*[Visit()] * load, broken])
    result = await dom_xss(browser, pages, TARGET, request_budget=1000)
    assert len(browser.urls) == 3
    assert result.visited == ["http://10.0.0.5/app/other"]
    assert result.summary()["not_loaded"] == 1 and result.stopped == ""


async def test_pages_that_loaded_are_visited_whatever_their_pictures_did() -> None:
    fine = Visit(refused={"other_origin": 9, "failed": 1})
    result = await dom_xss(Browser([fine]), [page("/app/a")], TARGET, request_budget=1000)
    assert result.visited == ["http://10.0.0.5/app/a"] and result.not_loaded == 0
    # A script the application itself has no file for is its own answer.
    fine = Visit(ran_on=[200, 404, 500, 401])
    result = await dom_xss(Browser([fine]), [page("/app/a")], TARGET, request_budget=1000)
    assert result.visited == ["http://10.0.0.5/app/a"]


async def test_a_401_with_a_session_is_a_session_that_ended() -> None:
    for session, visited in ((True, []), (False, ["http://10.0.0.5/app/a"])):
        browser = Browser([Visit(status=401, ran_on=[401])])
        result = await dom_xss(
            browser, [page("/app/a")], TARGET, request_budget=1000, session=session
        )
        assert result.visited == visited


async def test_two_pages_with_one_masked_url_count_only_together() -> None:
    pages = [page("/app/item?id=1"), page("/app/item?id=2")]
    result = await dom_xss(Browser([]), pages, TARGET, request_budget=1000)
    assert set(result.visited) == {"http://10.0.0.5/app/item?id=<1>"}
    for broken in (0, 2):  # two visits per page
        browser = Browser([*[Visit()] * broken, Visit(status=503, ran_on=[503])])
        result = await dom_xss(browser, pages, TARGET, request_budget=1000)
        assert result.visited == [] and result.not_loaded == 1
