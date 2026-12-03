"""STUB of the Docker Engine API (lab only). It is NOT a Docker daemon.

The /version body uses the example values of the SystemVersion schema in the
Engine API specification (docs.docker.com/reference/api/engine/version/v1.45.yaml),
so the check sees the shape a real daemon sends. Read-only: every request is
answered from constants.
"""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION: dict[str, object] = {
    "Platform": {"Name": "Docker Engine - Community (lab stub)"},
    "Components": [{"Name": "Engine", "Version": "19.03.12", "Details": {}}],
    "Version": "19.03.12",
    "ApiVersion": "1.40",
    "MinAPIVersion": "1.12",
    "GitCommit": "48a66213fe",
    "GoVersion": "go1.13.14",
    "Os": "linux",
    "Arch": "amd64",
    "KernelVersion": "4.19.76-linuxkit",
}
MODE = os.environ.get("STUB_MODE", "open")


class Handler(BaseHTTPRequestHandler):
    server_version = "Docker/19.03.12"
    sys_version = "(linux)"

    def _answer(self, status: int, body: dict[str, object]) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if MODE == "open":
            self.send_header("Api-Version", "1.40")
            self.send_header("Ostype", "linux")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self) -> None:
        if MODE != "open":
            self._answer(401, {"message": "authorization required (lab stub)"})
        elif self.path == "/version":
            self._answer(200, VERSION)
        else:
            self._answer(404, {"message": "page not found"})

    do_HEAD = do_GET


if __name__ == "__main__":
    # Listens on the lab network only (no ports are published to the host).
    ThreadingHTTPServer(("0.0.0.0", 2375), Handler).serve_forever()  # noqa: S104
