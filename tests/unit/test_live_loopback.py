"""The real backend, exercised against servers on 127.0.0.1 only.

Loopback is listed explicitly in the test engagement, which is the only way
it can ever be in scope. Nothing here leaves the machine.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import ssl
import threading
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest

from sussus.discovery.models import Host, Service
from sussus.net.backend import LiveBackend
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.plugins.api import Plugin, ProbeContext
from sussus.plugins.context import LiveProbeContext
from sussus.plugins.engine import NO_ANSWER_DETAIL, SILENT_PORT_LIMIT, CheckEngine
from sussus.plugins.loader import load_plugins
from sussus.scope.guard import OutOfScopeError
from tests.helpers import NOW, fast_limiter, make_guard
from tests.unit.test_net_session import self_signed

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"


@pytest.fixture
async def http_server() -> AsyncIterator[tuple[int, list[bytes]]]:
    seen: list[bytes] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        request = await reader.readuntil(b"\r\n\r\n")
        seen.append(request)
        if request.startswith(b"GET /away"):
            writer.write(b"HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1/\r\n")
            writer.write(b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        else:
            body = b"hello from the lab"
            writer.write(b"HTTP/1.1 200 OK\r\nServer: lab/1.0\r\n")
            writer.write(f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode())
            writer.write(body)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        yield port, seen


def live_net() -> GuardedNet:
    guard = make_guard(["127.0.0.1"])
    return GuardedNet(guard, fast_limiter(), LiveBackend(guard), connect_timeout=2)


async def test_tcp_connect_and_banner(http_server: tuple[int, list[bytes]]) -> None:
    port, _ = http_server
    reader, writer = await live_net().connect_tcp("127.0.0.1", port)
    writer.write(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    await writer.drain()
    assert (await reader.readline()).startswith(b"HTTP/1.1 200")
    writer.close()


async def test_http_get_sends_identifying_user_agent(http_server: tuple[int, list[bytes]]) -> None:
    port, seen = http_server
    client = GuardedHttpClient(live_net(), UA)
    result = await client.get(f"http://127.0.0.1:{port}/")
    await client.aclose()
    assert result.status == 200
    assert result.body == b"hello from the lab"
    assert result.header("server") == "lab/1.0"
    assert f"User-Agent: {UA}".encode() in seen[0]
    assert f"Host: 127.0.0.1:{port}".encode() in seen[0]


async def test_real_redirect_out_of_scope_is_not_followed(
    http_server: tuple[int, list[bytes]],
) -> None:
    port, seen = http_server
    client = GuardedHttpClient(live_net(), UA)
    result = await client.get(f"http://127.0.0.1:{port}/away")
    await client.aclose()
    assert result.status == 302
    assert result.blocked_redirect is not None
    assert result.blocked_redirect.location == "http://192.0.2.1/"
    assert len(seen) == 1


async def test_other_loopback_address_is_out_of_scope(http_server: tuple[int, list[bytes]]) -> None:
    port, seen = http_server
    with pytest.raises(OutOfScopeError):
        await live_net().connect_tcp("127.0.0.2", port)
    assert seen == []


@contextlib.contextmanager
def mtls_port(tmp_path: Path, maximum: ssl.TLSVersion) -> Iterator[int]:
    """A TLS listener that requires a client certificate, as Consul's
    ``verify_incoming`` does. A blocking server, unlike asyncio's, sends the
    alert before it closes."""
    cert_path, key_path, _ = self_signed(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    context.load_verify_locations(cert_path)
    context.verify_mode = ssl.CERT_REQUIRED
    context.maximum_version = maximum
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.05)
    stop = threading.Event()

    def run() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            with conn:
                conn.settimeout(5)
                with contextlib.suppress(OSError), context.wrap_socket(conn, server_side=True):
                    pass

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join(5)
        listener.close()


@pytest.mark.parametrize("maximum", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
async def test_a_port_that_demands_a_client_certificate_does_not_degrade_the_host(
    maximum: ssl.TLSVersion, tmp_path: Path
) -> None:
    limiter = fast_limiter()
    guard = make_guard(["127.0.0.1"])
    client = GuardedHttpClient(
        GuardedNet(guard, limiter, LiveBackend(guard), connect_timeout=2), UA
    )
    with mtls_port(tmp_path, maximum) as port:
        for _ in range(13):  # 3 failures x 4 trips = 12 would degrade it
            with pytest.raises((OSError, httpx.TransportError)):
                await client.get(f"https://127.0.0.1:{port}/")
    await client.aclose()
    assert not limiter.is_degraded("127.0.0.1")


async def test_an_mtls_port_does_not_cost_the_findings_on_another_port(
    http_server: tuple[int, list[bytes]], tmp_path: Path
) -> None:
    # Under TLS 1.3 about half the rejections arrive as a reset, not as an
    # alert (our request is still unread when the server closes), so the
    # client alone cannot tell them from a struggling host. The check engine
    # stops sending to the port instead; seen live, Consul's verify_incoming
    # once took every finding of its host with it.
    plain_port, _ = http_server
    limiter = fast_limiter()
    guard = make_guard(["127.0.0.1"])
    net = GuardedNet(guard, limiter, LiveBackend(guard), connect_timeout=2)
    client = GuardedHttpClient(net, UA)
    plugins = load_plugins()

    def context(host: Host, service: Service, plugin: Plugin) -> ProbeContext:
        return LiveProbeContext(net, client, host.address, service, plugin.meta.id)

    checks = CheckEngine(plugins, context, nmap_available=False, clock=lambda: NOW)
    with mtls_port(tmp_path, ssl.TLSVersion.TLSv1_3) as mtls:
        host = Host(
            address="127.0.0.1",
            services=(
                Service(port=mtls, name="https", tls=True),
                Service(port=plain_port, name="http"),
            ),
        )
        result = await checks.check_host(host)
    await client.aclose()

    assert not result.degraded
    assert not limiter.is_degraded("127.0.0.1")
    on_mtls = [r for r in result.checks if r.port == mtls]
    assert len(on_mtls) > SILENT_PORT_LIMIT  # enough checks apply that the limit matters
    assert {r.status for r in on_mtls} <= {"no_result", "ran", "not_run"}
    assert sum(r.detail == NO_ANSWER_DETAIL for r in on_mtls) > 0
    # The TLS 1.3 handshake itself completes, so the certificate checks still run.
    handshake_only = {r.plugin_id: r.status for r in on_mtls if r.plugin_id.startswith("tls-")}
    assert handshake_only
    assert set(handshake_only.values()) == {"ran"}
    # The plain port was checked in full: the lab server sends no security headers.
    assert any(f.port == plain_port for f in result.findings)
    assert all(r.status == "ran" for r in result.checks if r.port == plain_port)
