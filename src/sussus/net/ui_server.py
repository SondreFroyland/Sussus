"""The web UI's listening socket: loopback only. (The other listener, for the
intrusive web probes, is sussus.net.callback.)

The address is fixed to 127.0.0.1 in code; there is no option to bind it
anywhere else, so the UI is never reachable from the network. Other users
of the same machine can reach the port, which is why the application asks
for a secret token before it answers (see ``sussus.ui.security``).

This module only moves bytes: it hands each request to the application as a
:class:`~sussus.ui.http.UiRequest` and writes back its response.
"""

from __future__ import annotations

import threading
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import structlog

from sussus.ui.http import MAX_BODY, UiRequest, UiResponse

log = structlog.get_logger(__name__)

LOOPBACK = "127.0.0.1"

type Handler = Callable[[UiRequest], UiResponse]


def _request_handler(app: Handler) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        server_version = "Sussus-UI"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def _serve(self) -> None:
            length_text = self.headers.get("Content-Length", "0") or "0"
            try:
                length = int(length_text)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:
                self.close_connection = True  # the body is left unread
                self._write(UiResponse(413, b"request too large\n"))
                return
            body = self.rfile.read(length) if length else b""
            request = UiRequest(
                method=self.command,
                target=self.path,
                headers={k.lower(): v for k, v in self.headers.items()},
                body=body,
            )
            try:
                response = app(request)
            except Exception:
                log.exception("ui_request_failed", path=request.path)
                response = UiResponse(500, b"internal error; see the terminal\n")
            self._write(response)

        def _write(self, response: UiResponse) -> None:
            self.send_response(response.status)
            for name, value in response.headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(response.body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(response.body)

        do_GET = _serve
        do_POST = _serve
        do_HEAD = _serve

        def log_message(self, format: str, *args: object) -> None:
            log.debug("ui_request", line=format % args)

    return _Handler


class UiServer:
    """An HTTP server on 127.0.0.1. ``port`` 0 picks a free port."""

    def __init__(self, app: Handler, port: int = 0) -> None:
        self._server = ThreadingHTTPServer((LOOPBACK, port), _request_handler(app))
        self._server.daemon_threads = True
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    def serve_forever(self) -> None:
        self._server.serve_forever(poll_interval=0.2)

    def start(self) -> None:
        """Serve in a background thread (tests, embedding)."""
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        if self._thread is not None:
            self._server.shutdown()
            self._thread.join(timeout=5)
        self._server.server_close()


def open_browser(url: str) -> bool:
    """Open the UI in the operator's browser. Only URLs of this server are opened."""
    parts = urlsplit(url)
    if (
        parts.scheme != "http"
        or parts.hostname != LOOPBACK
        or parts.username is not None
        or parts.port is None
    ):
        raise ValueError("only the local UI address may be opened")
    try:
        return webbrowser.open(url)
    except webbrowser.Error:
        return False
