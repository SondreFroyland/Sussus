"""http-ms15-034: which services it asks, the one request it sends, and its verdicts.

The synthetic recordings (vulnerable IIS, patched WinRM, an unreadable answer)
are replayed by test_plugin_recordings.py.
"""

from __future__ import annotations

import sys
from types import ModuleType

import pytest

from sussus.discovery.models import Service
from sussus.plugins.api import HttpResponse, Plugin
from tests.helpers import builtin_plugins

PLUGIN: Plugin = builtin_plugins("http_ms15_034.py")["http-ms15-034"]
M: ModuleType = sys.modules[type(PLUGIN).__module__]


def response(status: int, server: str, body: str) -> HttpResponse:
    return HttpResponse("http://192.0.2.1/", status, (("Server", server),), body.encode())


@pytest.mark.parametrize(
    ("service", "asked"),
    [
        (Service(port=80, name="http", product="Microsoft IIS httpd"), True),
        (Service(port=5985, name="http", product="Microsoft HTTPAPI httpd"), True),
        (Service(port=8080, name="http"), True),  # connect engine: no product
        (Service(port=47001, name="unknown"), True),
        (Service(port=80, name="http", product="Apache httpd"), False),
        (Service(port=443, name="https", product="nginx"), False),
        (Service(port=445, name="microsoft-ds", product="Microsoft Windows"), False),
    ],
)
def test_asks_only_servers_that_can_be_http_sys(service: Service, asked: bool) -> None:
    assert PLUGIN.applies(service) is asked


def test_the_range_starts_at_zero() -> None:
    # The denial-of-service variant starts later; only 0-(2^64-1) is ever sent.
    expected = f"bytes=0-{2**64 - 1}"
    assert expected == M.RANGE


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (
            response(416, "Microsoft-IIS/7.5", "<h2>Requested Range Not Satisfiable</h2>"),
            "vulnerable",
        ),
        (response(416, "Microsoft-HTTPAPI/2.0", "Requested Range Not Satisfiable"), "vulnerable"),
        (
            response(400, "Microsoft-HTTPAPI/2.0", "The request has an invalid header name."),
            "patched",
        ),
        # Apache answers 416 too: not HTTP.sys.
        (response(416, "Apache/2.4.62", "Requested Range Not Satisfiable"), "other server"),
        # Hidden, so it can be either.
        (response(416, "", "Requested Range Not Satisfiable"), "unnamed server"),
        (
            HttpResponse("http://192.0.2.1/", 416, (), b"Requested Range Not Satisfiable"),
            "unnamed server",
        ),
        (response(416, "", "range"), "other server"),
        (response(200, "", "Requested Range Not Satisfiable"), "other server"),
        (response(400, "", "The request has an invalid header name."), "patched"),
        (response(200, "Microsoft-IIS/10.0", "<html>welcome</html>"), "unknown"),
        (response(416, "Microsoft-IIS/10.0", "range"), "unknown"),
    ],
)
def test_verdict(answer: HttpResponse, expected: str) -> None:
    assert M.verdict(answer) == expected
