"""The web UI listener: loopback only, and it opens only its own address."""

from __future__ import annotations

import socket
import urllib.request
import webbrowser

import pytest

from sussus.net.ui_server import LOOPBACK, UiServer, open_browser
from sussus.ui.http import UiRequest, UiResponse


def _app(request: UiRequest) -> UiResponse:
    return UiResponse(200, f"{request.method} {request.path}".encode(), [])


def test_listens_on_loopback_only() -> None:
    server = UiServer(_app, 0)
    try:
        server.start()
        host, port = server._server.server_address[:2]
        assert host == LOOPBACK == "127.0.0.1"
        assert port == server.port > 0
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/x") as response:
            assert response.read() == b"GET /x"
    finally:
        server.close()


def test_no_option_to_bind_elsewhere() -> None:
    import inspect

    assert list(inspect.signature(UiServer).parameters) == ["app", "port"]


def test_oversized_body_is_refused() -> None:
    server = UiServer(_app, 0)
    try:
        server.start()
        with socket.create_connection(("127.0.0.1", server.port), timeout=5) as sock:
            sock.sendall(b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999\r\n\r\n")
            assert sock.recv(64).startswith(b"HTTP/1.1 413 ")
    finally:
        server.close()


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.example/",
        "https://127.0.0.1:1/",
        "file:///etc/passwd",
        "http://127.0.0.1.evil.example:80/",
        "http://localhost:80/",
        "http://127.0.0.1:80@evil.example/",
        "http://127.0.0.1/",
    ],
)
def test_open_browser_refuses_other_urls(url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []
    monkeypatch.setattr(webbrowser, "open", lambda u, *a, **k: opened.append(u))
    with pytest.raises(ValueError):
        open_browser(url)
    assert opened == []


def test_open_browser_opens_the_ui(monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []
    monkeypatch.setattr(webbrowser, "open", lambda u, *a, **k: opened.append(u))
    open_browser("http://127.0.0.1:8765/?token=abc")
    assert opened == ["http://127.0.0.1:8765/?token=abc"]
