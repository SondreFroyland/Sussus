"""Plain request and response values for the web UI. No I/O here.

The listening socket lives in ``sussus.net.ui_server``; it turns each HTTP
request into a :class:`UiRequest` and writes back the :class:`UiResponse`
that the application returns. Everything between is testable without a
socket.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 1024 * 1024  # forms only: an engagement file is a few kilobytes


@dataclass(frozen=True, slots=True)
class UiRequest:
    method: str
    target: str  # path and query as sent, e.g. "/scans?x=1"
    headers: Mapping[str, str]  # lower-case names
    body: bytes = b""

    @property
    def path(self) -> str:
        return urlsplit(self.target).path or "/"

    @property
    def query(self) -> dict[str, str]:
        return {k: v[-1] for k, v in parse_qs(urlsplit(self.target).query).items()}

    def form(self) -> dict[str, list[str]]:
        if not self.headers.get("content-type", "").startswith("application/x-www-form-urlencoded"):
            return {}
        return parse_qs(self.body.decode("utf-8", "replace"), keep_blank_values=True)

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    def cookies(self) -> dict[str, str]:
        jar: dict[str, str] = {}
        for part in self.header("cookie").split(";"):
            name, sep, value = part.strip().partition("=")
            if sep:
                jar[name] = value
        return jar


@dataclass(slots=True)
class UiResponse:
    status: int
    body: bytes = b""
    headers: list[tuple[str, str]] = field(default_factory=list)

    def header(self, name: str) -> str | None:
        wanted = name.lower()
        return next((v for k, v in self.headers if k.lower() == wanted), None)


def html(body: str, status: int = 200) -> UiResponse:
    return UiResponse(status, body.encode("utf-8"), [("Content-Type", "text/html; charset=utf-8")])


def json_response(data: Any, status: int = 200) -> UiResponse:
    return UiResponse(
        status,
        json.dumps(data, ensure_ascii=False).encode("utf-8"),
        [("Content-Type", "application/json; charset=utf-8")],
    )


def redirect(location: str, status: int = 303) -> UiResponse:
    # Same-site paths only: a location is never taken from a request unchecked.
    if not location.startswith("/") or location.startswith("//"):
        location = "/"
    return UiResponse(status, b"", [("Location", location)])


def text(body: str, status: int = 200) -> UiResponse:
    return UiResponse(status, body.encode("utf-8"), [("Content-Type", "text/plain; charset=utf-8")])
