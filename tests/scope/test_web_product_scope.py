"""web-product fetches what a page names, and a page can name anything: nothing
outside the service that answered is asked for."""

from __future__ import annotations

from contextlib import suppress

import httpx
import pytest

from sussus.discovery.models import Host, Service
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.plugins.api import NoResult
from sussus.plugins.context import LiveProbeContext
from sussus.plugins.engine import CheckEngine
from sussus.plugins_builtin.web_product import PLUGIN
from sussus.scope.guard import OutOfScopeError
from tests.helpers import NOW, FakeBackend, fast_limiter, make_guard, program_check

ICON = '<title>Uptime Kuma</title><link rel="icon" href="{}">'


async def asked(
    answers: dict[str, httpx.Response],
    missing: httpx.Response | None = None,
    exclude: tuple[str, ...] = (),
) -> list[tuple[str, str]]:
    def site(request: httpx.Request) -> httpx.Response:
        path = request.url.raw_path.decode()
        return answers.get(path) or missing or httpx.Response(404)

    backend = FakeBackend(handler=site)
    net = GuardedNet(make_guard(["10.20.0.0/24"], ["10.20.0.66"]), fast_limiter(), backend, None)
    http = GuardedHttpClient(net, "test")
    service = Service(port=3000, proto="tcp", state="open", name="http")
    with suppress(NoResult):  # a start page it did not read
        await PLUGIN.run(
            LiveProbeContext(net, http, "10.20.0.5", service, "web-product", web_exclude=exclude)
        )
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


async def test_a_page_cannot_send_the_check_to_a_path_the_engagement_excludes() -> None:
    def answers(case: str) -> dict[str, httpx.Response]:
        if case == "names an icon":
            return {"/": httpx.Response(200, html=ICON.format("/app/icon.png"))}
        return {case: httpx.Response(302, headers={"location": "/app/start"})}

    only = [("GET", "/"), ("GET", "/favicon.ico")]
    for case in ("/", "/favicon.ico", "names an icon"):
        assert await asked(answers(case), exclude=("/app/",)) == only
        assert len(await asked(answers(case), exclude=("/other/",))) == 3  # the control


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


async def test_a_name_goes_to_the_address_of_the_host_and_is_never_looked_up() -> None:
    backend = FakeBackend(
        dns={"www.lab.test": ["10.20.0.99"]},
        handler=lambda request: httpx.Response(200, html=str(request.headers["host"])),
    )
    guard = make_guard(["10.20.0.0/24", "www.lab.test"])
    http = GuardedHttpClient(GuardedNet(guard, fast_limiter(), backend, None), "test")
    net = GuardedNet(guard, fast_limiter(), backend, None)
    service = Service(port=3000, proto="tcp", state="open", name="http")
    names = ("www.lab.test", "not-listed.test")
    ctx = LiveProbeContext(net, http, "10.20.0.5", service, "web-product", hostnames=names)
    answer = await ctx.http("GET", "/", hostname="www.lab.test")
    assert answer.body == b"www.lab.test:3000" and answer.url == "http://www.lab.test:3000/"
    assert backend.contacted_hosts == {"10.20.0.5"} and backend.lookups == []
    # The context got a name it should not have: the guard still refuses it.
    with pytest.raises(OutOfScopeError):
        await ctx.http("GET", "/", hostname="not-listed.test")
    with pytest.raises(ValueError, match="a name of the host"):
        await ctx.http("GET", "/", hostname="other.test")
    assert len(backend.http_requests) == 1


async def test_a_pinned_address_must_itself_be_in_scope() -> None:
    backend = FakeBackend()
    guard = make_guard(["10.20.0.0/24", "www.lab.test"], ["10.20.0.66"])
    http = GuardedHttpClient(GuardedNet(guard, fast_limiter(), backend, None), "test")
    # A private address that nothing lists: that the name is listed does not cover it.
    for address in ("10.20.0.66", "192.0.2.1", "192.168.77.7"):
        with pytest.raises(OutOfScopeError):
            await http.request(
                "GET", "http://www.lab.test/", address=address, follow_redirects=False
            )
    with pytest.raises(ValueError, match="redirect"):
        await http.request(
            "GET", "http://www.lab.test/", address="10.20.0.5", follow_redirects=True
        )
    assert backend.http_requests == [] and backend.lookups == []


async def test_a_host_in_scope_only_through_a_name_is_asked_by_name_too() -> None:
    backend = FakeBackend()
    guard = make_guard(["www.lab.test", "git.lab.test"], ["10.20.0.66"])
    http = GuardedHttpClient(GuardedNet(guard, fast_limiter(), backend, None), "test")

    async def ask(url_name: str, address: str, scope_name: str | None) -> int:
        result = await http.request(
            "GET",
            f"http://{url_name}/",
            address=address,
            scope_name=scope_name,
            follow_redirects=False,
        )
        return result.status

    assert await ask("git.lab.test", "10.20.0.5", "www.lab.test") == 200
    (request,) = backend.http_requests
    assert (request.url.host, request.headers["host"]) == ("10.20.0.5", "git.lab.test")
    for refused in (
        ("git.lab.test", "10.20.0.5", None),  # the name in the URL vouches for no address
        ("git.lab.test", "10.20.0.5", "other.test"),
        ("git.lab.test", "10.20.0.66", "www.lab.test"),  # excluded
        ("git.lab.test", "192.0.2.1", "www.lab.test"),  # public
        ("other.test", "10.20.0.5", "www.lab.test"),  # a name out of scope is not sent
    ):
        with pytest.raises(OutOfScopeError):
            await ask(*refused)
    assert len(backend.http_requests) == 1 and backend.lookups == []


async def test_the_checks_of_a_program_stay_at_the_address_it_was_seen_at() -> None:
    def site(request: httpx.Request) -> httpx.Response:
        if request.url.raw_path == b"/":
            return httpx.Response(200, html=f"<title>Uptime Kuma</title>{request.headers['host']}")
        return httpx.Response(302, headers={"location": "http://10.20.0.6/key"})

    backend = FakeBackend(dns={"www.lab.test": ["10.20.0.99"]}, handler=site)
    guard = make_guard(["10.20.0.0/24", "www.lab.test"])
    net = GuardedNet(guard, fast_limiter(), backend, None)
    http = GuardedHttpClient(net, "test")
    row = program_check(
        program="Uptime Kuma",
        ask=["/config", "HEAD /metrics"],
        weak=["any", ["status", 200], ["at", "HEAD /metrics", ["status", 200]]],
        safe=["status", 401],
    )
    engine = CheckEngine(
        [row, PLUGIN],
        lambda host, service, plugin: LiveProbeContext(
            net, http, host.address, service, plugin.meta.id, hostnames=host.hostnames
        ),
        nmap_available=False,
        clock=lambda: NOW,
    )
    service = Service(port=3000, name="http")
    host = Host(address="10.20.0.5", hostnames=("www.lab.test",), services=(service,))
    result = await engine.check_host(host)

    assert backend.contacted_hosts == {"10.20.0.5"} and backend.lookups == []
    asked = [
        (r.method, r.headers["host"], r.url.raw_path.decode())
        for r in backend.http_requests
        if r.url.raw_path != b"/favicon.ico"
    ]
    # The redirect is an answer, not an address to go to.
    assert asked == [
        *(("GET", name, "/") for name in ("10.20.0.5:3000", "www.lab.test:3000")),
        *(
            request
            for name in ("10.20.0.5:3000", "www.lab.test:3000")
            for request in (("GET", name, "/config"), ("HEAD", name, "/metrics"))
        ),
    ]
    assert [p.checks for p in result.programs] == [{"example-no-login": "cannot_tell"}] * 2
    assert result.findings == [f for f in result.findings if f.plugin_id == "web-product"]
