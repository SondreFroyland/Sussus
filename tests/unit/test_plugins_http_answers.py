"""HTTP checks against answers that used to read as "not there".

Each test is a false "nothing found" that was reproduced against a running server or a
stand-in (decision log, "More checks that called something else a no", 2026-12-27).
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from typing import Any

import httpx
import pytest
import yaml

from sussus.discovery.models import Service
from sussus.net.http import HttpResult
from sussus.plugins.loader import BUILTIN_DIR, load_plugins
from sussus.plugins.yaml_plugin import YamlPlugin, YamlSpec
from sussus.plugins_builtin import web_js_libraries
from tests.unit.test_plugins_silence import ADDRESS, Net, check

PLUGINS = {plugin.meta.id: plugin for plugin in load_plugins()}
type Page = tuple[int, dict[str, str], bytes]
HTML = {"content-type": "text/html"}


class Site:
    """Answers each path with one page; 404 for the rest, silence for ``None``."""

    def __init__(self, pages: Mapping[str, Page | None], missing: Page = (404, HTML, b"")) -> None:
        self.pages: dict[str, Page | None] = dict(pages)
        self.missing = missing
        self.asked: list[str] = []

    async def request(self, method: str, url: str, **kwargs: Any) -> HttpResult:
        path = "/" + url.split("/", 3)[3]
        self.asked.append(path)
        page = self.pages.get(path, self.missing)
        if page is None:
            raise httpx.ReadTimeout("no answer")
        status, headers, body = page
        size = kwargs["max_body"]
        return HttpResult(
            url, ADDRESS, status, tuple(headers.items()), body[:size], len(body) > size
        )


async def ask(
    plugin_id: str,
    site: Site,
    port: int = 8080,
    name: str | None = None,
    exclude: tuple[str, ...] = (),
) -> tuple[str, str, list[Any]]:
    service = Service(port=port, proto="tcp", state="open", name="http", detection="probed")
    result = await check(PLUGINS[plugin_id], service, Net("silent"), site, name, exclude)  # type: ignore[arg-type]
    return result.checks[-1].status, result.checks[-1].detail, result.findings


def pod_list(count: int, kind: str = "PodList") -> bytes:
    items = [
        {"metadata": {"namespace": "shop", "name": f"web-{i}"}, "spec": "x" * 3200}
        for i in range(count)
    ]
    return json.dumps({"kind": kind, "apiVersion": "v1", "items": items}).encode()


async def test_kubelet_with_more_than_a_few_pods() -> None:
    status, _, [finding] = await ask(
        "kubernetes-anonymous-access", Site({"/pods": (200, {}, pod_list(110))}), 10250
    )
    assert status == "ran" and "PodList of 110 objects" in finding.evidence.summary
    assert finding.severity == "critical"


async def test_kubelet_list_longer_than_the_check_reads() -> None:
    site = Site({"/pods": (200, {}, pod_list(1500))})
    status, _, [finding] = await ask("kubernetes-anonymous-access", site, 10255)
    assert status == "ran" and "more than 4 MB" in finding.evidence.summary
    # JSON of the same length that names no pod list, and a page that is not JSON.
    other = Site({"/pods": (200, {}, json.dumps({"x": "y" * 5_000_000}).encode())})
    assert (await ask("kubernetes-anonymous-access", other, 10255))[:1] == ("ran",)
    unknown = await check(
        PLUGINS["kubernetes-anonymous-access"],
        Service(port=10255, proto="tcp", state="open", name="unknown"),
        Net("silent"),
        other,  # type: ignore[arg-type]
        None,
    )
    assert unknown.checks[-1].detail == "the answer to GET /pods was too long to read"
    page = Site({"/pods": (200, HTML, b"<html>" + b"x" * 5_000_000)})
    assert (await ask("kubernetes-anonymous-access", page, 10255))[0::2] == ("ran", [])


async def test_jenkins_with_many_jobs() -> None:
    def root(count: int) -> Page:
        jobs = [{"name": f"job-{i}", "url": "x" * 120} for i in range(count)]
        body = json.dumps({"_class": "hudson.model.Hudson", "jobs": jobs, "useSecurity": False})
        return 200, {"X-Jenkins": "2.580.3"}, body.encode()

    status, _, [finding] = await ask("jenkins-anonymous-read", Site({"/api/json": root(900)}))
    assert status == "ran" and finding.severity == "critical"
    status, detail, findings = await ask("jenkins-anonymous-read", Site({"/api/json": root(40000)}))
    assert (status, findings) == ("no_result", []) and "too many to read" in detail


LOGIN = {
    "/": (302, {"location": "/login"}, b""),
    "/login": (
        200,
        HTML
        | {
            "Set-Cookie": "SID=abc123; Path=/",
            "Access-Control-Allow-Origin": "https://sussus-cors-check.invalid",
            "Access-Control-Allow-Credentials": "true",
        },
        b"<form>",
    ),
}
START_PAGE_CHECKS = ("http-security-headers", "http-insecure-cookie", "http-cors-misconfig")


async def test_quoted_headers_do_not_give_away_the_session() -> None:
    secret = "4b1d0c9e2f7a"
    cookies = {"Set-Cookie": f"sid={secret}; Path=/app/", "set-cookie": secret}
    for headers, shown in (
        (cookies, ["Set-Cookie: sid=<12 chars masked>; Path=/app/", "<12 chars masked>"]),
        ({"Location": f"https://sso.test/in;jsessionid={secret}?t={secret}"}, ["https://sso.test/in"]),
        ({"Refresh": f"0; url=/in?t={secret}"}, ["Refresh: "]),
    ):  # fmt: skip
        page = Site({"/": (200, HTML | headers, b"")})
        # Of a header that the row does not ask about only the name.
        _, _, [finding] = await ask("http-security-headers", page)
        assert secret not in finding.model_dump_json()
        assert finding.evidence.excerpt.splitlines()[1:] == [*(HTML | headers)]
        # A row that asks for it shows its value, without the session.
        row = yaml.safe_load(
            (BUILTIN_DIR / "http-security-headers.yaml").read_text(encoding="utf-8")
        )
        row["match"] = {"status": [200], "present_headers": [min(headers).lower()]}
        plugin = YamlPlugin(YamlSpec.model_validate(row))
        service = Service(port=8080, proto="tcp", state="open", name="http", detection="probed")
        [about] = (await check(plugin, service, Net("silent"), page, None)).findings  # type: ignore[arg-type]
        assert secret not in about.model_dump_json()
        assert all(text in about.evidence.excerpt for text in shown)


@pytest.mark.parametrize("plugin_id", START_PAGE_CHECKS)
async def test_a_start_page_that_sends_everyone_to_the_login(plugin_id: str) -> None:
    site = Site(LOGIN)
    status, _, [finding] = await ask(plugin_id, site)
    assert status == "ran" and site.asked == ["/", "/login"]
    assert "GET /login" in finding.evidence.summary
    assert finding.evidence.request.startswith("GET / ; GET /login")
    # The same finding as when / was the page itself.
    direct = Site({"/": LOGIN["/login"]})
    assert (await ask(plugin_id, direct))[2][0].id == finding.id


@pytest.mark.parametrize("plugin_id", START_PAGE_CHECKS)
@pytest.mark.parametrize(
    ("location", "why"),
    [
        ("/logout", "GET / redirects to /logout, which a check does not request"),
        ("/trace.axd?clear=1", "which a check does not request"),
        ("/", "GET / redirects back to /"),
        ("/slow", "no answer to GET /slow (ConnectionError)"),
    ],
)
async def test_a_redirect_the_check_cannot_follow_is_a_gap(
    plugin_id: str, location: str, why: str
) -> None:
    site = Site({"/": (302, {"location": location}, b""), "/slow": None})
    status, detail, findings = await ask(plugin_id, site)
    assert (status, findings) == ("no_result", []) and why in detail
    assert "/logout" not in site.asked and "/trace.axd?clear=1" not in site.asked


@pytest.mark.parametrize("plugin_id", START_PAGE_CHECKS)
@pytest.mark.parametrize(
    "location",
    [
        "https://192.0.2.10/",
        "http://192.0.2.10/",  # port 80, not the 8080 asked
        "http://other.example.test:8080/",
        "//evil.example/",
        "http://192.0.2.10:8080//evil",
        "http://[::1/",
        "mailto:x@example.test",
    ],
)
async def test_a_redirect_to_another_service_is_not_followed(plugin_id: str, location: str) -> None:
    site = Site({"/": (302, {"location": location}, b"")})
    assert (await ask(plugin_id, site))[0::2] == ("ran", []) and site.asked == ["/"]


async def test_a_path_the_engagement_excludes_is_not_asked_for() -> None:
    """``web.targets[].exclude``: "path prefixes never requested", also by a check that
    follows an answer. The fixed paths of a check are not affected."""
    legacy = ("/legacy/",)
    for plugin_id in START_PAGE_CHECKS:
        site = Site({"/": (302, {"location": "/legacy/start?open=1"}, b"")})
        status, detail, _ = await ask(plugin_id, site, exclude=legacy)
        assert (status, site.asked) == ("no_result", ["/"])
        assert detail == "/legacy/start is excluded by the engagement"
    site = Site({"/": (302, {"location": "/actuator/env?a=1"}, b"")})
    _, detail, _ = await ask(START_PAGE_CHECKS[0], site)
    assert detail == "GET / redirects to /actuator/env?a=<1>, which a check does not request"
    site = Site({"/": (200, HTML, b'<script src="/legacy/jquery-1.12.4.min.js">')})
    _, _, [finding] = await ask("web-js-libraries", site, exclude=legacy)
    assert site.asked == ["/"] and "by the script path" in finding.evidence.summary
    site = Site({"/": (302, {"location": "/legacy/graph"}, b"")})
    status, detail, _ = await ask("prometheus-no-auth", site, 9090, exclude=legacy)
    assert status == "no_result" and "which the engagement excludes" in detail
    assert site.asked == ["/api/v1/status/buildinfo", "/"]
    site = Site({"/": (200, link("/legacy/_profiler"), b"")})
    await ask("symfony-profiler-exposed", site, exclude=legacy)
    assert site.asked == ["/", "/_profiler/"]


@pytest.mark.parametrize(
    ("location", "shown"),
    [
        ("/login;jsessionid=9F2C11AA77?code=SECRET&state=abc", "/login?code=<6>&state=<3>"),
        ("/a;v=SECRET/b", "/a/b"),
        ("/login", "/login"),
    ],
)
async def test_what_a_redirect_carries_is_masked(location: str, shown: str) -> None:
    site = Site({"/": (302, {"location": location}, b""), location: LOGIN["/login"]})
    for plugin_id in START_PAGE_CHECKS:
        _, _, [finding] = await ask(plugin_id, site)
        assert f"GET {shown}" in finding.evidence.request
        assert "SECRET" not in finding.model_dump_json()
        assert "9F2C" not in finding.model_dump_json()
    assert site.asked == ["/", location] * 3  # asked for as the server wrote it


async def test_the_reason_for_a_gap_shows_no_token() -> None:
    for location, shown in (
        ("/password/reset?token=SECRET", "/password/reset?token=<6>"),
        ("/_profiler/a1b2c3", "/_profiler/<token>"),
    ):
        site = Site({"/": (302, {"location": location}, b"")})
        status, detail, _ = await ask("http-security-headers", site)
        assert status == "no_result" and f"redirects to {shown}, which" in detail


async def test_a_cookie_on_the_redirect_itself_still_counts() -> None:
    site = Site(LOGIN | {"/": (302, {"location": "/login", "Set-Cookie": "J=1; Path=/"}, b"")})
    _, _, [finding] = await ask("http-insecure-cookie", site)
    assert "GET / answered 302, GET /login answered 200 and set 2 cookie(s)" in (
        finding.evidence.summary
    )
    refused = Site({"/": (302, {"location": "/logout", "Set-Cookie": "J=1; Path=/"}, b"")})
    status, _, findings = await ask("http-insecure-cookie", refused)
    assert status == "no_result" and len(findings) == 1


async def test_redirects_are_followed_three_times_at_most() -> None:
    site = Site({f"/{'x' * i}": (302, {"location": f"/{'x' * (i + 1)}"}, b"") for i in range(9)})
    status, detail, _ = await ask("http-security-headers", site)
    assert status == "no_result" and detail == "more than 3 redirects from GET /"
    assert site.asked == ["/", "/x", "/xx", "/xxx"]


async def test_the_worst_cors_answer_is_reported() -> None:
    lax = {"location": "/login", "Access-Control-Allow-Origin": "https://sussus-cors-check.invalid"}
    _, _, [finding] = await ask("http-cors-misconfig", Site(LOGIN | {"/": (302, lax, b"")}))
    assert finding.severity == "medium" and "allows credentials" in finding.evidence.summary


ENV = b"APP_ENV=prod\n# passord byttet p\xe5 nytt\nDB_HOST=db\nDB_PASSWORD=hunter2\n"


async def test_env_file_with_a_comment_in_windows_1252() -> None:
    status, _, [finding] = await ask("http-exposed-env", Site({"/.env": (200, {}, ENV)}))
    assert status == "ran" and "hunter2" not in finding.model_dump_json()


async def test_env_file_shows_nothing_from_inside_a_quote() -> None:
    """A line outside UTF-8 can open the quote of a key that runs over many lines."""
    pairs = b"".join(b"KEY_%d=x\n" % i for i in range(12))
    key = b'TLS_KEY="passord p\xe5 n\xf8kkel\nU3VwZXJTZWNyZXRQcml2YXRlS2V5==\n"\n'
    site = Site({"/.env": (200, {}, pairs + key + b"LAST=1\n")})
    _, _, [finding] = await ask("http-exposed-env", site)
    assert "U3Vw" not in finding.model_dump_json() and "13 KEY=value" in finding.evidence.summary
    assert "LAST=" in finding.evidence.excerpt


async def test_web_config_with_a_comment_before_the_root_element() -> None:
    config = (
        b'<?xml version="1.0"?>\n<!--\n  For more information on how to configure your ASP.NET\n'
        b"  application, please visit ...\n  -->\n<!-- two --><configuration>\n"
    )
    pages: dict[str, Page | None] = {"/web.config.bak": (200, {}, config)}
    _, _, [finding] = await ask("http-exposed-backup", Site(pages))
    assert "/web.config.bak" in finding.evidence.summary
    for body in (b"<!-- never closed <configuration>", b"<!-- x --><html><configuration>"):
        pages["/web.config.bak"] = (200, {}, body)
        assert (await ask("http-exposed-backup", Site(pages)))[2] == []


TOKEN = {"X-Debug-Token": "a1b2c3"}


def link(prefix: str) -> dict[str, str]:
    return TOKEN | {"X-Debug-Token-Link": f"http://192.0.2.10:8080{prefix}/a1b2c3"}


async def test_symfony_behind_a_server_that_answers_the_start_page() -> None:
    home = {"location": "/admin/_profiler/empty/search/results?limit=10"}
    site = Site(
        {
            "/": (200, HTML, b"static"),
            "/_profiler/": (404, link("/admin/_profiler"), b""),
            "/admin/_profiler/": (302, home, b""),
        }
    )
    status, _, [finding] = await ask("symfony-profiler-exposed", site)
    assert status == "ran" and finding.severity == "high"
    assert finding.evidence.request == "GET / ; GET /_profiler/ ; GET /admin/_profiler/"
    assert "GET /_profiler/ carried a profiler token" in finding.evidence.summary
    assert "a1b2c3" not in finding.model_dump_json()
    # The same finding as when / names the prefix itself.
    direct = Site(site.pages | {"/": (200, link("/admin/_profiler"), b"")})
    assert (await ask("symfony-profiler-exposed", direct))[2][0].id == finding.id
    # A token and no profiler pages: debug mode.
    bare = Site({"/": (200, HTML, b"static"), "/_profiler/": (404, TOKEN, b"")})
    _, _, [finding] = await ask("symfony-profiler-exposed", bare)
    assert finding.severity == "medium"
    assert "GET /_profiler/ carried an X-Debug-Token" in finding.evidence.summary


JQUERY: Page = (200, {}, b"/*! jQuery v1.12.4 | (c) jQuery Foundation */")


@pytest.mark.parametrize(
    "tag",
    [
        b'<script src="http://www.example.test:8080/js/jquery.min.js?ver=1.12.4">',
        b'<script src="//www.example.test:8080/js/jquery.min.js?ver=1.12.4">',
        b"<script src=/js/jquery.min.js?ver=1.12.4>",
        b"<script defer src=/js/jquery.min.js?ver=1.12.4 async>",
        b'<script async data-loader="/t?src=foo" src="/js/jquery.min.js?ver=1.12.4">',
        b"<script onerror=\"this.src='/x.js'\" src='/js/jquery.min.js?ver=1.12.4'>",
        b'<script data-src=/lazy.js\nsrc="/js/jquery.min.js?ver=1.12.4">',
        b"x" * 300_000 + b'<script src="/js/jquery.min.js?ver=1.12.4">',
    ],
)
async def test_js_library_however_the_page_names_the_script(tag: bytes) -> None:
    site = Site({"/": (200, HTML, tag), "/js/jquery.min.js?ver=1.12.4": JQUERY})
    status, _, [finding] = await ask("web-js-libraries", site, name="www.example.test")
    assert status == "ran" and finding.title == "JavaScript library jquery 1.12.4"
    assert site.asked == ["/", "/js/jquery.min.js?ver=1.12.4"]


@pytest.mark.parametrize(
    "unit", ["<script ", '<script "', '"' + "<script " * 222, '<script src="', "<script '\""]
)
def test_a_page_of_script_tags_is_read_in_linear_time(unit: str) -> None:
    page = (unit * (1_000_000 // len(unit)))[:1_000_000]
    before = time.process_time()
    web_js_libraries._SCRIPT_SRC.findall(page)
    assert time.process_time() - before < 2  # 0.03 s here; once per tag it was minutes


async def test_js_libraries_of_a_page_that_was_cut_off() -> None:
    body = b'<script src="/js/jquery.min.js"></script>' + b"x" * 2_000_000
    site = Site({"/": (200, HTML, body), "/js/jquery.min.js": JQUERY})
    status, detail, findings = await ask("web-js-libraries", site)
    assert status == "no_result" and detail == "GET / is longer than the 1 MB read"
    assert len(findings) == 1


async def test_a_clean_run_can_say_what_it_leaves_open() -> None:
    kestrel = Site({"/": (404, {"server": "Kestrel"}, b"")})
    assert await ask("http-ms15-034", kestrel, 5985) == (
        "ran",
        "not HTTP.sys: another web server answered",
        [],
    )
    hidden = Site({"/": (416, {}, b"<h2>Requested Range Not Satisfiable</h2>")})
    status, detail, findings = await ask("http-ms15-034", hidden, 80)
    assert (status, findings) == ("no_result", []) and "no Server header" in detail
    both = {"Server": "edge", "server": "Microsoft-IIS/8.5"}
    iis = Site({"/": (416, both, b"Requested Range Not Satisfiable")})
    _, _, [finding] = await ask("http-ms15-034", iis, 80)
    assert "(server: edge, Microsoft-IIS/8.5)" in finding.evidence.summary
    hidden = Site({"/": (200, {}, b"<html>welcome</html>")})
    assert await ask("http-ms15-034", hidden, 80) == (
        "ran",
        "the web server does not say what it is (no Server header)",
        [],
    )
    welcome = {"couchdb": "Welcome", "version": "3.5.1"}
    closed = Site(
        {
            "/": (200, {"server": "CouchDB/3.5.1"}, json.dumps(welcome).encode()),
            "/_session": (200, {}, b'{"ok":true,"userCtx":{"name":null,"roles":[]}}'),
            "/_all_dbs?limit=100": (401, {}, b'{"error":"unauthorized"}'),
        }
    )
    assert await ask("couchdb-no-auth", closed, 5984) == (
        "ran",
        "the database list is closed, so no database was asked for",
        [],
    )
    # A proxy that did not reach CouchDB is still a gap.
    closed.pages["/_all_dbs?limit=100"] = (503, {}, b"")
    assert (await ask("couchdb-no-auth", closed, 5984))[0] == "no_result"
