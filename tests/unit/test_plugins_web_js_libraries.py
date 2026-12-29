"""web-js-libraries: the page decides which scripts it names, never which debug
endpoints or state-changing paths Sussus requests."""

from __future__ import annotations

import asyncio

import pytest

from sussus.plugins.api import HttpResponse, NoResult
from sussus.plugins_builtin.web_js_libraries import PLUGIN, refused

REFUSED = (
    "/elmah.axd/test",  # writes an ELMAH TestException even when remote access is denied
    "/elmah/test",  # the same through Elmah.MVC's route
    "/Trace.axd?clear=1",  # wipes the trace log
    "/actuator/heapdump",  # writes a heap dump
    "/ELMAH.AXD/Test",
    "/elm%61h.axd/test",
    "/logout.js",
    "/%6Cogout.js",  # an escaped deny word
    "/js/app.js?action=delete",
    "/manage/sessions?username=admin",  # Actuator's sessions endpoint at any base path
)


class Ctx:
    address = "192.0.2.1"
    hostname = None
    service = None

    def __init__(self, page: bytes) -> None:
        self.page = page
        self.paths: list[str] = []

    async def http(
        self,
        method: str,
        path: str,
        *,
        headers: object = None,
        follow_redirects: bool = False,
        max_body: int = 65536,
    ) -> HttpResponse:
        self.paths.append(path)
        if path == "/":
            return HttpResponse(
                f"http://192.0.2.1:8080{path}",
                200,
                (("content-type", "text/html"),),
                self.page,
                False,
                None,
            )
        body = b"/*! jQuery v3.4.1 | (c) JS Foundation */" if path.endswith("jquery.js") else b""
        return HttpResponse(
            f"http://192.0.2.1:8080{path}",
            200 if body else 404,
            (("content-type", "application/javascript"),),
            body,
            False,
            None,
        )


@pytest.mark.parametrize("path", REFUSED)
def test_refused_paths(path: str) -> None:
    assert refused(Ctx(b""), path)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "path",
    [
        "/js/jquery.js",
        "/scripts/app.min.js?v=3",
        "/lib/elmahish.js",
        "/js/trace.js",
        "/js/app.js?v=reset",  # values count only for action parameters, as in the web stage
        "/js/sessions.js?username=x",
    ],
)
def test_ordinary_scripts_are_fetched(path: str) -> None:
    assert not refused(Ctx(b""), path)  # type: ignore[arg-type]


def test_a_page_cannot_steer_the_check_to_a_debug_endpoint() -> None:
    page = b"<html><head>" + b"".join(b'<script src="%s"></script>' % p.encode() for p in REFUSED)
    page += b'<script src="/js/jquery.js"></script></head></html>'
    ctx = Ctx(page)
    found = asyncio.run(PLUGIN.run(ctx))  # type: ignore[arg-type]
    assert ctx.paths == ["/", "/js/jquery.js"]
    assert [o.discriminator for o in found] == ["jquery@3.4.1"]


def test_a_script_that_is_not_answered_keeps_the_others() -> None:
    class Drops(Ctx):
        async def http(self, method: str, path: str, **kwargs: object) -> HttpResponse:
            if path == "/js/slow.js":
                raise ConnectionError("ReadTimeout")
            return await super().http(method, path)

    ctx = Drops(
        b'<script src="/js/jquery.js"></script><script src="/js/slow.js"></script>'
        b'<script src="/js/bootstrap-3.3.7.min.js"></script>'
    )
    with pytest.raises(NoResult, match=r"no answer to GET /js/slow\.js") as raised:
        asyncio.run(PLUGIN.run(ctx))  # type: ignore[arg-type]
    found = [o.discriminator for o in raised.value.observations]
    assert found == ["bootstrap@3.3.7", "jquery@3.4.1"]
    # The host stopped answering, so the third script is named by its path, not fetched.
    assert ctx.paths == ["/", "/js/jquery.js"]
