"""web-product fetches what a page names, and a page can name anything: nothing
outside the service that answered is asked for."""

from __future__ import annotations

import httpx
import pytest

from sussus.discovery.models import Service
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.plugins.context import LiveProbeContext
from sussus.plugins_builtin.web_product import PLUGIN
from tests.helpers import FakeBackend, fast_limiter, make_guard

ICON = '<title>InfluxDB</title><link rel="icon" href="{}">'


async def asked(
    answers: dict[str, httpx.Response], missing: httpx.Response | None = None
) -> list[tuple[str, str]]:
    def site(request: httpx.Request) -> httpx.Response:
        path = request.url.raw_path.decode()
        return answers.get(path) or missing or httpx.Response(404)

    backend = FakeBackend(handler=site)
    net = GuardedNet(make_guard(["10.20.0.0/24"], ["10.20.0.66"]), fast_limiter(), backend, None)
    http = GuardedHttpClient(net, "test")
    service = Service(port=3000, proto="tcp", state="open", name="http")
    await PLUGIN.run(LiveProbeContext(net, http, "10.20.0.5", service, "web-product"))
    assert {r.method for r in backend.http_requests} == {"GET"}
    assert backend.contacted_hosts == {"10.20.0.5"} and backend.lookups == []
    assert {r.url.port for r in backend.http_requests} == {3000}
    return [(r.method, r.url.raw_path.decode()) for r in backend.http_requests]


@pytest.mark.parametrize(
    "target",
    [
        "http://10.20.0.6:3000/",  # in scope, but another host
        "http://10.20.0.66:3000/",
        "https://10.20.0.5:3000/",
        "http://10.20.0.5/",
        "//evil.example/",
        "http://10.20.0.5:3000@evil.example/",
        "/logout",
        "/install",
        "/elmah.axd/test",
    ],
)
async def test_a_page_cannot_send_the_check_elsewhere(target: str) -> None:
    moved = httpx.Response(302, headers={"location": target})
    only = [("GET", "/"), ("GET", "/favicon.ico")]
    assert await asked({"/": moved}) == only
    assert await asked({"/": httpx.Response(200, html=ICON.format(target))}) == only
    assert await asked({"/favicon.ico": moved}) == only


async def test_a_site_that_moves_everything_costs_eight_requests() -> None:
    def hop(path: str, body: str = "") -> httpx.Response:
        return httpx.Response(302, headers={"location": path}, html=body)

    found = await asked(
        {
            "/": hop("/1"),
            "/1": hop("/2"),
            "/2": hop("/3"),
            "/3": hop("/4", ICON.format("/i")),
            "/i": hop("/i1"),
            "/favicon.ico": hop("/f1"),
        },
        missing=hop("/more"),
    )
    assert [path for _, path in found] == [
        *("/", "/1", "/2", "/3"),
        *("/i", "/i1"),
        *("/favicon.ico", "/f1"),
    ]
