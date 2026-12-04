"""Debug-endpoint family: the cases the lab recordings do not cover."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

from sussus.plugins.replay import ReplayContext
from sussus.plugins_builtin.aspnet_trace_exposed import PLUGIN as TRACE
from sussus.plugins_builtin.aspnet_trace_exposed import trace_list
from sussus.plugins_builtin.spring_actuator_exposed import LOW_CVSS, discovery_links, endpoint_ids
from sussus.plugins_builtin.spring_actuator_exposed import PLUGIN as ACTUATOR
from sussus.plugins_builtin.symfony_profiler_exposed import PLUGIN as PROFILER
from sussus.plugins_builtin.symfony_profiler_exposed import is_profiler_home, profiler_prefix

FIXTURES = Path(__file__).parents[1] / "fixtures" / "plugins"
V3 = "application/vnd.spring-boot.actuator.v3+json"


def links(**named: dict[str, Any]) -> bytes:
    return json.dumps({"_links": {"self": {"href": "http://h/actuator"}, **named}}).encode()


def test_the_discovery_page_is_told_from_lookalikes() -> None:
    page = links(env={"href": "http://h/actuator/env", "templated": False})
    # Spring Boot 2.x with the application's ObjectMapper may drop templated:false.
    assert discovery_links(V3, page) == {"self": False, "env": False}
    assert discovery_links(V3 + ";charset=UTF-8", page) is not None
    # Under plain application/json every link must say templated.
    assert discovery_links("application/json", page) is None
    full = json.dumps(
        {
            "_links": {
                "self": {"href": "x", "templated": False},
                "env": {"href": "y", "templated": False},
            }
        }
    ).encode()
    assert discovery_links("application/json", full) == {"self": False, "env": False}
    assert discovery_links("application/hal+json", full) is None  # Spring Data REST, HATEOAS
    assert discovery_links("text/html", full) is None
    # HAL from Spring HATEOAS: more keys in a link, or more than _links at the top.
    assert discovery_links(V3, links(env={"href": "y", "title": "Env"})) is None
    assert discovery_links(V3, json.dumps({"_links": {}, "page": 1}).encode()) is None
    assert discovery_links(V3, json.dumps({"_links": {"env": {"href": "y"}}}).encode()) is None
    assert discovery_links(V3, links(env={"href": "y", "templated": "no"})) is None
    assert discovery_links(V3, b"<html>") is None


def test_selector_links_fold_into_their_endpoint() -> None:
    found = {
        "self": False,
        "env": False,
        "env-toMatch": True,
        "health": False,
        "health-path": True,
        "loggers-name": True,  # its endpoint is not listed: kept as it is
        "custom-endpoint": False,  # a hyphen in an id is not a selector
        "bad id<script>": False,
    }
    assert endpoint_ids(found) == ["custom-endpoint", "env", "health", "loggers-name"]


def _replay(path: Path, edit: Any = None) -> ReplayContext:
    data = copy.deepcopy(json.loads(path.read_text(encoding="utf-8")))
    if edit is not None:
        edit(data["events"])
    return ReplayContext(data)


def _body(event: dict[str, Any], body: bytes) -> None:
    event["response"]["body"] = base64.b64encode(body).decode()


async def test_only_operational_endpoints_are_medium() -> None:
    def operational(events: list[dict[str, Any]]) -> None:
        _body(events[0], links(beans={"href": "b", "templated": False}, health={"href": "h"}))

    ctx = _replay(FIXTURES / "spring-boot-actuator-exposed" / "172.28.0.140_8080.json", operational)
    [observation] = await ACTUATOR.run(ctx)
    ctx.finish()
    assert observation.cvss_v31 == LOW_CVSS
    assert observation.title == "Spring Boot Actuator lists internal endpoints"
    assert "1 Actuator endpoint exposed" in observation.summary


async def test_a_server_answering_every_path_alike_is_not_actuator() -> None:
    def catch_all(events: list[dict[str, Any]]) -> None:
        events[1]["response"] = copy.deepcopy(events[0]["response"])

    ctx = _replay(FIXTURES / "spring-boot-actuator-exposed" / "172.28.0.140_8080.json", catch_all)
    assert await ACTUATOR.run(ctx) == []
    ctx.finish()


def test_the_profiler_prefix_comes_from_its_own_link_only() -> None:
    assert profiler_prefix("http://h:8080/_profiler/1c3375") == "/_profiler"
    assert profiler_prefix("https://h/app/_profiler/1c3375") == "/app/_profiler"
    assert profiler_prefix("/admin/x/_profiler/abcdef") == "/admin/x/_profiler"
    assert profiler_prefix("http://h/a/../_profiler/abcdef") is None
    assert profiler_prefix("http://h/_profiler/abcdef?x=1") is None
    assert profiler_prefix("http://h/elsewhere/abcdef") is None
    assert profiler_prefix(None) is None


def test_the_profiler_home_redirect() -> None:
    location = "/_profiler/empty/search/results?limit=10"
    assert is_profiler_home(302, location, "/_profiler")
    assert is_profiler_home(302, "http://h:8080" + location, "/_profiler")
    assert is_profiler_home(302, "/app/_profiler/empty/search/results?limit=10", "/app/_profiler")
    assert not is_profiler_home(301, location, "/_profiler")
    assert not is_profiler_home(302, "/login", "/_profiler")
    assert not is_profiler_home(302, "/_profiler/empty/search/results?limit=100", "/_profiler")
    assert not is_profiler_home(302, "/x/_profiler/empty/search/results?limit=10", "/_profiler")
    assert not is_profiler_home(302, None, "/_profiler")


async def test_a_redirect_on_every_path_is_not_a_profiler() -> None:
    def catch_all(events: list[dict[str, Any]]) -> None:
        events[2]["response"] = copy.deepcopy(events[1]["response"])

    ctx = _replay(FIXTURES / "symfony-profiler-exposed" / "172.28.0.142_8080.json", catch_all)
    assert await PROFILER.run(ctx) == []
    ctx.finish()


async def test_a_redirect_built_from_any_path_is_not_a_profiler() -> None:
    """A catch-all that answers ``<path>empty/search/results?limit=10`` for any
    ``*/_profiler/``: the control is held against its own prefix too."""

    def mirror(events: list[dict[str, Any]]) -> None:
        events[2]["response"] = copy.deepcopy(events[1]["response"])
        events[2]["response"]["headers"] = [
            ["location", "/sussus-no-such-path/_profiler/empty/search/results?limit=10"]
            if k.lower() == "location"
            else [k, v]
            for k, v in events[2]["response"]["headers"]
        ]

    ctx = _replay(FIXTURES / "symfony-profiler-exposed" / "172.28.0.142_8080.json", mirror)
    assert await PROFILER.run(ctx) == []
    ctx.finish()


async def test_the_profiler_token_never_reaches_the_evidence() -> None:
    path = FIXTURES / "symfony-profiler-exposed" / "172.28.0.142_8080.json"
    events = json.loads(path.read_text(encoding="utf-8"))["events"]
    token = dict(events[0]["response"]["headers"])["x-debug-token"]
    ctx = _replay(path)
    [observation] = await PROFILER.run(ctx)
    ctx.finish()
    assert token not in observation.summary + observation.excerpt + observation.request
    assert "X-Debug-Token-Link: /_profiler/{token}" in observation.excerpt


# The list page as Microsoft's TraceHandler.ShowRequests writes it (reference
# source, English resources), shortened.
MS_LIST = (
    b'<html>\r\n<head>\r\n<style type="text/css">span.tracecontent b { color:white }</style>'
    b'</head>\r\n<body>\r\n<span class="tracecontent">\r\n<table><tr><td><h1>Application Trace'
    b'</h1></td><td>[ <a href="Trace.axd?clear=1" class="link">clear current trace</a> ]</td>'
    b"</tr><tr><td>Physical Directory:&nbsp</td></tr></table><table><tr><th><h3><b>Requests to "
    b"this Application</b></h3></th><th>Remaining: 7</th></tr>"
    b'<tr><td>1</td><td><a href="Trace.axd?id=0" class="link">View Details</a></td></tr>'
    b'<tr><td>2</td><td><a href="Trace.axd?id=1" class="link">View Details</a></td></tr>'
    b"</table></span></body></html>"
)


def test_the_trace_list_markers_are_code_literals_of_both_implementations() -> None:
    assert trace_list(MS_LIST) == {"rows": 2, "remaining": 7, "physical_path": False}
    mono = MS_LIST.replace(b"Physical Directory:&nbsp", b"<b>Physical Directory:</b>/srv/app/")
    assert trace_list(mono) == {"rows": 2, "remaining": 7, "physical_path": True}
    # A page about trace.axd (a blog post, a soft 404) has the link text but not the class.
    blog = b"<p>Never leave <code>trace.axd?clear=1</code> reachable: class names, tracecontent</p>"
    assert trace_list(blog) is None
    assert trace_list(MS_LIST.replace(b"clear=1", b"")) is None


async def test_a_trace_answer_must_be_a_200() -> None:
    def error_page(events: list[dict[str, Any]]) -> None:
        events[0]["response"]["status"] = 500  # markers leaking into an error page
        del events[1:]  # no control is sent for a page that is not the trace

    ctx = _replay(FIXTURES / "aspnet-trace-exposed" / "172.28.0.145_8080.json", error_page)
    assert await TRACE.run(ctx) == []
    ctx.finish()


async def test_the_trace_evidence_holds_counts_only() -> None:
    path = FIXTURES / "aspnet-trace-exposed" / "172.28.0.145_8080.json"
    ctx = _replay(path)
    [observation] = await TRACE.run(ctx)
    ctx.finish()
    assert "/srv/app" not in observation.excerpt and "Default.aspx" not in observation.excerpt
    assert "physical path shown: yes (withheld)" in observation.excerpt
    assert observation.redacted


async def test_a_server_answering_every_path_with_the_trace_is_not_reported() -> None:
    def catch_all(events: list[dict[str, Any]]) -> None:
        events[1]["response"] = copy.deepcopy(events[0]["response"])

    ctx = _replay(FIXTURES / "aspnet-trace-exposed" / "172.28.0.145_8080.json", catch_all)
    assert await TRACE.run(ctx) == []
    ctx.finish()
