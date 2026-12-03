"""STUB of a kubelet and a Kubernetes API server (lab only). It is NOT Kubernetes.

The list bodies follow the PodList and NamespaceList objects of the
Kubernetes API reference (apiVersion, kind, metadata, items) and the denial
follows its Status object. Read-only: every request is answered from
constants.

* 10250 (TLS): kubelet. open: GET /pods -> PodList; denied: 401 (anonymous off).
* 10255: kubelet read-only port, open mode only (0, disabled, when denied).
* 6443 (TLS): API server. open: GET /api/v1/namespaces -> NamespaceList;
  denied: 403 Status for system:anonymous.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODE = os.environ.get("STUB_MODE", "open")
PODS = {
    "kind": "PodList",
    "apiVersion": "v1",
    "metadata": {},
    "items": [
        {"metadata": {"name": "lab-planted-web", "namespace": "default"}, "spec": {}},
        {"metadata": {"name": "lab-planted-db", "namespace": "default"}, "spec": {}},
    ],
}
NAMESPACES = {
    "kind": "NamespaceList",
    "apiVersion": "v1",
    "metadata": {"resourceVersion": "1"},
    "items": [
        {"metadata": {"name": name}, "spec": {}, "status": {"phase": "Active"}}
        for name in ("default", "kube-system", "lab-planted")
    ],
}
FORBIDDEN = {
    "kind": "Status",
    "apiVersion": "v1",
    "metadata": {},
    "status": "Failure",
    "message": 'namespaces is forbidden: User "system:anonymous" cannot list resource '
    '"namespaces" in API group "" at the cluster scope',
    "reason": "Forbidden",
    "details": {"kind": "namespaces"},
    "code": 403,
}


# What Go's net/http (kubelet, API server) writes when plain HTTP reaches its
# TLS listener (src/net/http/server.go, conn.serve), then it closes.
PLAIN_ON_TLS = b"HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n"
TLS_HANDSHAKE = 0x16  # first byte of a TLS handshake record


def handler(
    routes: dict[str, tuple[int, object]], context: ssl.SSLContext | None
) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        timeout = 30  # a silent client holds only its own thread, and not for long
        plain_on_tls = False

        def setup(self) -> None:
            # TLS per connection, in the request's own thread: a client that
            # connects and stays silent (a banner grab) must not stall accept().
            if context is not None:
                self.request.settimeout(self.timeout)
                if self.request.recv(1, socket.MSG_PEEK) == bytes([TLS_HANDSHAKE]):
                    self.request = context.wrap_socket(self.request, server_side=True)
                else:
                    self.plain_on_tls = True
            super().setup()

        def handle(self) -> None:
            if self.plain_on_tls:
                self.wfile.write(PLAIN_ON_TLS)
            else:
                super().handle()

        def do_GET(self) -> None:
            status, body = routes.get(self.path, (404, "404 page not found\n"))
            if MODE != "open":
                status, body = routes["*denied*"]
            is_json = not isinstance(body, str)
            data = (json.dumps(body) if is_json else str(body)).encode()
            self.send_response(status)
            ctype = "application/json" if is_json else "text/plain; charset=utf-8"
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_HEAD = do_GET

    return Handler


def serve(port: int, routes: dict[str, tuple[int, object]], tls: bool) -> None:
    context = None
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain("/stub.crt", "/stub.key")
    server = ThreadingHTTPServer(("0.0.0.0", port), handler(routes, context))  # noqa: S104
    server.serve_forever()


KUBELET = {"/pods": (200, PODS), "*denied*": (401, "Unauthorized\n")}
API = {"/api/v1/namespaces": (200, NAMESPACES), "*denied*": (403, FORBIDDEN)}

if __name__ == "__main__":
    # Listens on the lab network only (no ports are published to the host).
    listeners = [(10250, KUBELET, True), (6443, API, True)]
    if MODE == "open":
        listeners.append((10255, KUBELET, False))
    for port, routes, tls in listeners:
        threading.Thread(target=serve, args=(port, routes, tls), daemon=True).start()
    threading.Event().wait()
