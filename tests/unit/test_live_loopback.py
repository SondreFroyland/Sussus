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
from sussus.net.http import TRANSPORT_ERRORS, GuardedHttpClient, unreadable_header
from sussus.plugins.api import Plugin, ProbeContext
from sussus.plugins.context import LiveProbeContext, port_answers
from sussus.plugins.engine import NO_ANSWER_DETAIL, SILENT_PORT_LIMIT, CheckEngine
from sussus.plugins.loader import load_plugins
from sussus.ratelimit.limiter import HostDegradedError, RateLimiter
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


@pytest.mark.parametrize(
    ("answer", "answered"),
    [
        (b"HTTP/1.1 302 Found\r\nLocation: /\necho sus1x\r\nContent-Length: 0\r\n\r\n", True),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 90\r\n\r\nhalf", False),  # cut off
        (b"", False),
        (b"220 ftp ready\r\n\r\n", False),  # no HTTP at all
    ],
)
async def test_a_header_with_a_line_of_its_own_is_told_from_no_answer(
    answer: bytes, answered: bool
) -> None:
    """``unreadable_header`` reads the HTTP library's own words, so ask the library."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(answer)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    client = GuardedHttpClient(live_net(), UA)
    async with server:
        with pytest.raises(TRANSPORT_ERRORS) as error:
            await client.get(f"http://127.0.0.1:{port}/")
    await client.aclose()
    assert unreadable_header(error.value) is answered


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


async def test_a_port_that_demands_a_client_certificate_does_not_degrade_the_host(
    tmp_path: Path,
) -> None:
    # TLS 1.2: the alert ends the handshake, so every rejection is an alert.
    # Under TLS 1.3 a rejection often arrives as a reset instead (on Windows
    # more often than on Linux), which the client must count; the check
    # engine's port probe handles that case (tests below).
    maximum = ssl.TLSVersion.TLSv1_2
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


def quick_breaker() -> RateLimiter:
    """The real circuit breaker with backoffs short enough for a unit test."""
    return RateLimiter(
        global_rps=1000, per_host_rps=1000, per_host_concurrency=4, backoff_base_s=0.01
    )


def live_engine(
    tmp_path: Path, *, hostname: str | None = None
) -> tuple[CheckEngine, GuardedHttpClient, RateLimiter]:
    """The check engine as ``sussus scan`` builds it, with every built-in check."""
    limiter = quick_breaker()
    guard = make_guard(["127.0.0.1", *([hostname] if hostname else [])])
    net = GuardedNet(guard, limiter, LiveBackend(guard), connect_timeout=2)
    client = GuardedHttpClient(net, UA, read_timeout=2)

    def context(host: Host, service: Service, plugin: Plugin) -> ProbeContext:
        return LiveProbeContext(
            net,
            client,
            host.address,
            service,
            plugin.meta.id,
            hostnames=(hostname,) if hostname else (),
        )

    checks = CheckEngine(
        load_plugins(),
        context,
        nmap_available=False,
        clock=lambda: NOW,
        port_answers=lambda host, service: port_answers(net, client, host, service),
    )
    return checks, client, limiter


async def test_an_mtls_port_does_not_cost_the_findings_on_another_port(
    http_server: tuple[int, list[bytes]], tmp_path: Path
) -> None:
    # Under TLS 1.3 about half the rejections arrive as a reset, not as an
    # alert (our request is still unread when the server closes), so the
    # client alone cannot tell them from a struggling host. The check engine
    # stops sending to the port instead; seen live, Consul's verify_incoming
    # once took every finding of its host with it.
    plain_port, _ = http_server
    checks, client, limiter = live_engine(tmp_path)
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
    assert handshake_only.pop("tls-cert-hostname-mismatch") == "not_run"  # no name in scope
    assert handshake_only and set(handshake_only.values()) == {"ran"}
    # The plain port was checked in full: the lab server sends no security headers.
    assert any(f.port == plain_port for f in result.findings)
    assert all(r.status == "ran" for r in result.checks if r.port == plain_port)


@pytest.fixture
async def drops_probe_paths() -> AsyncIterator[int]:
    """A web server behind something that drops every path but ``/`` without an
    answer (a WAF that resets on a signature, nginx's ``return 444``)."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(OSError, asyncio.IncompleteReadError):
            request = await reader.readuntil(b"\r\n\r\n")
            if request.split(b" ", 2)[1] == b"/":
                writer.write(
                    b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=1\r\nContent-Length: 0\r\n"
                    b"Connection: close\r\n\r\n"
                )
                await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    async with server:
        yield server.sockets[0].getsockname()[1]


async def test_a_port_that_drops_only_probe_paths_keeps_its_checks(
    drops_probe_paths: int, tmp_path: Path
) -> None:
    checks, client, _ = live_engine(tmp_path)
    host = Host(address="127.0.0.1", services=(Service(port=drops_probe_paths, name="http"),))
    result = await checks.check_host(host)
    await client.aclose()

    # The first checks ask for /trace.axd, /v2/ and /elmah.axd and get nothing;
    # the port probe's HEAD / is answered, so the rest still run.
    assert not any(r.detail == NO_ANSWER_DETAIL for r in result.checks)
    assert {"http-security-headers", "http-insecure-cookie"} <= {
        f.plugin_id for f in result.findings
    }


async def test_tls_checks_run_on_a_tls12_port_that_wants_a_client_certificate(
    tmp_path: Path,
) -> None:
    # Under TLS 1.2 the full handshake ends in an alert, but the protocol and
    # cipher checks only need the ServerHello: they must not be skipped.
    checks, client, limiter = live_engine(tmp_path, hostname="lab.test")
    with mtls_port(tmp_path, ssl.TLSVersion.TLSv1_2) as mtls:
        host = Host(
            address="127.0.0.1",
            hostnames=("lab.test",),
            services=(Service(port=mtls, name="https", tls=True),),
        )
        result = await checks.check_host(host)
    await client.aclose()

    handshake_only = {r.plugin_id: r for r in result.checks if r.plugin_id.startswith("tls-")}
    assert {"tls-legacy-protocol", "tls-weak-cipher"} <= handshake_only.keys()
    assert all(r.detail != NO_ANSWER_DETAIL for r in handshake_only.values())
    assert handshake_only["tls-legacy-protocol"].status == "ran"
    assert handshake_only["tls-weak-cipher"].status == "ran"
    assert not limiter.is_degraded("127.0.0.1")


@contextlib.contextmanager
def hung_tls_port(tmp_path: Path) -> Iterator[int]:
    """Completes the TLS handshake and then never answers."""
    cert_path, key_path, _ = self_signed(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.05)
    stop = threading.Event()
    held: list[socket.socket] = []

    def run() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            conn.settimeout(5)
            with contextlib.suppress(OSError):
                held.append(context.wrap_socket(conn, server_side=True))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join(5)
        for conn in held:
            conn.close()
        listener.close()


async def test_a_tls_port_that_hangs_still_trips_the_breaker(tmp_path: Path) -> None:
    # A read that waits for TLS data is cancelled inside an SSLWantReadError
    # handler: that timeout is not a TLS alert and must count against the host.
    limiter = quick_breaker()
    guard = make_guard(["127.0.0.1"])
    net = GuardedNet(guard, limiter, LiveBackend(guard), connect_timeout=2)
    client = GuardedHttpClient(net, UA, read_timeout=0.3)
    sent = 0
    with hung_tls_port(tmp_path) as port:
        for _ in range(20):
            try:
                await client.get(f"https://127.0.0.1:{port}/")
            except HostDegradedError:
                break
            except (OSError, httpx.TransportError):
                sent += 1
    await client.aclose()
    assert limiter.is_degraded("127.0.0.1")
    assert sent == 12  # 3 failures x 4 trips
