"""The connect scanner against real servers on 127.0.0.1, and against fakes.

The loopback tests go through the real backend and a real scope guard in
which 127.0.0.1 is listed explicitly. Nothing here leaves the machine. Each
test server records every byte it receives, which is how the tests prove that
the scanner only ever writes its one HTTP request, and only where allowed.
"""

from __future__ import annotations

import asyncio
import contextlib
import math
import socket
import ssl
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Collection, Iterator
from pathlib import Path
from typing import cast

import pytest

from sussus.discovery.banners import MAX_HTTP_HEAD_BYTES
from sussus.discovery.base import Scanner, ScanTarget
from sussus.discovery.connect_scanner import (
    DISCOVERY_PORTS,
    MAX_BANNER_BYTES,
    MAX_PORT_WORKERS,
    PORT_CONNECT_TIMEOUT_S,
    ConnectScanner,
    port_connect_timeout,
    port_scan_limiter,
)
from sussus.discovery.cpe import service_cpes
from sussus.discovery.models import MAX_BANNER_CHARS, Service
from sussus.discovery.ports import COMMON_TCP_PORTS, PLAIN_HTTP_PORTS
from sussus.engagement.models import Limits
from sussus.net.backend import LiveBackend, TcpStream
from sussus.net.guarded import GuardedNet
from sussus.ratelimit.limiter import RateLimiter
from sussus.scan.plan import PortSpec, parse_ports
from sussus.scope.addresses import normalize_ip
from sussus.scope.guard import Permit
from tests.helpers import FakeBackend, fast_limiter, make_guard, make_net
from tests.unit.test_net_session import self_signed

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
LOOPBACK = ScanTarget(normalize_ip("127.0.0.1"))
LAB_HOST = ScanTarget(normalize_ip("10.20.0.5"))
# Short waits keep the suite fast; one second is still ample on loopback.
LIMITS = Limits(read_timeout_s=1, port_scan_pps=10000)

SSH_GREETING = b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"
HTTP_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Date: Tue, 01 Dec 2026 10:00:00 GMT\r\n"
    b"Server: Apache/2.4.57 (Debian)\r\n"
    b"Set-Cookie: session=secret-value\r\n"
    b"Content-Type: text/html\r\n"
    b"Connection: close\r\n\r\n"
)

type Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


class Recorder:
    """Everything one test server received, one entry per finished connection."""

    def __init__(self) -> None:
        self.received: list[bytes] = []
        self._changed = asyncio.Event()

    def add(self, data: bytes) -> None:
        self.received.append(data)
        self._changed.set()

    async def wait_for(self, connections: int) -> None:
        """Wait until the server has seen this many connections end."""
        async with asyncio.timeout(5):
            while len(self.received) < connections:
                self._changed.clear()
                await self._changed.wait()


async def read_until_peer_closes(reader: asyncio.StreamReader) -> bytes:
    data = bytearray()
    with contextlib.suppress(OSError):
        async with asyncio.timeout(5):
            while chunk := await reader.read(65536):
                data += chunk
    return bytes(data)


@contextlib.asynccontextmanager
async def serve(handler: Handler) -> AsyncIterator[int]:
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port: int = server.sockets[0].getsockname()[1]
    try:
        yield port
    finally:
        server.close()
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(5):
                await server.wait_closed()


def greeter(recorder: Recorder, greeting: bytes) -> Handler:
    """A server that speaks first, like SSH, then records what it is sent."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(OSError):
            writer.write(greeting)
            await writer.drain()
        recorder.add(await read_until_peer_closes(reader))
        writer.close()

    return handle


def http_server(recorder: Recorder, response: bytes = HTTP_RESPONSE) -> Handler:
    """A server that waits for a request, like HTTP, and records it."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        request = b""
        try:
            async with asyncio.timeout(5):
                request = await reader.readuntil(b"\r\n\r\n")
        except asyncio.IncompleteReadError as exc:
            request = exc.partial
        except OSError:
            pass
        recorder.add(request)
        if request:
            with contextlib.suppress(OSError):
                writer.write(response)
                await writer.drain()
        writer.close()

    return handle


def silent(recorder: Recorder) -> Handler:
    """A server that never says anything and records whatever arrives."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        recorder.add(await read_until_peer_closes(reader))
        writer.close()

    return handle


async def closed_port() -> int:
    """A loopback port that was just released, so nothing listens on it."""
    async with serve(silent(Recorder())) as port:
        return port


def live_net() -> GuardedNet:
    # The connect timeout is long because Windows takes about two seconds to
    # report a refused loopback connection.
    guard = make_guard(["127.0.0.1"])
    return GuardedNet(guard, fast_limiter(), LiveBackend(guard), connect_timeout=5)


def ports(*numbers: int) -> PortSpec:
    return parse_ports(",".join(str(number) for number in numbers))


class TimeoutBackend(FakeBackend):
    """Every connection attempt times out, as against a host that drops packets."""

    async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
        self.tcp_connects.append((str(permit.ip), permit.port))
        raise TimeoutError("fake backend: no answer")


def patient_limiter() -> RateLimiter:
    """A limiter whose circuit breaker never trips, so tests do not sleep."""
    return RateLimiter(
        global_rps=1000, per_host_rps=1000, per_host_concurrency=4, failure_threshold=10_000
    )


def impatient_limiter() -> RateLimiter:
    """A limiter that gives up on a host after its first timeout."""
    return RateLimiter(
        global_rps=1000,
        per_host_rps=1000,
        per_host_concurrency=4,
        failure_threshold=1,
        max_trips=0,
    )


def unpaced_limiter(per_host_concurrency: int = 16) -> RateLimiter:
    """A limiter that never sleeps.

    Any finite rate makes the limiter sleep between requests, and a sleep of
    a millisecond takes up to 16 ms on Windows. Tests that count overlapping
    connections or measure the scanner's own pacing must not depend on that.
    """
    return RateLimiter(
        global_rps=math.inf,
        per_host_rps=math.inf,
        per_host_concurrency=per_host_concurrency,
        failure_threshold=10_000,
    )


def unpaced_net(backend: FakeBackend) -> GuardedNet:
    return GuardedNet(make_guard(["10.20.0.0/24"]), unpaced_limiter(), backend)


class FakeTime:
    """A clock that only moves when the limiter sleeps."""

    def __init__(self) -> None:
        self.now = 0.0

    def clock(self) -> float:
        return self.now

    async def sleep(self, delay: float) -> None:
        self.now += delay
        await asyncio.sleep(0)


class RecordingWriter:
    """Stands in for the write side of a connection and records its use."""

    def __init__(self) -> None:
        self.written = bytearray()
        self.closed = 0

    def write(self, data: bytes) -> None:
        self.written += data

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed += 1

    async def wait_closed(self) -> None:
        return None


class StreamBackend(FakeBackend):
    """A host behind a packet-dropping firewall, without any network.

    Ports in ``open_ports`` (every port when it is None) accept and send
    ``payload``; ports in ``closed_ports`` refuse; all others time out.
    """

    def __init__(
        self,
        payload: bytes = b"",
        *,
        open_ports: Collection[int] | None = None,
        closed_ports: Collection[int] = (),
        hang_up: bool = True,
    ) -> None:
        super().__init__()
        self.payload = payload
        self.open_ports = open_ports
        self.closed_ports = closed_ports
        self.hang_up = hang_up
        self.writers: list[RecordingWriter] = []

    async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
        self.tcp_connects.append((str(permit.ip), permit.port))
        if permit.port in self.closed_ports:
            raise ConnectionRefusedError("fake backend: closed")
        if self.open_ports is not None and permit.port not in self.open_ports:
            raise TimeoutError("fake backend: dropped")
        reader = asyncio.StreamReader()
        reader.feed_data(self.payload)
        if self.hang_up:
            reader.feed_eof()
        writer = RecordingWriter()
        self.writers.append(writer)
        return reader, cast("asyncio.StreamWriter", writer)


class HoldingBackend(FakeBackend):
    """Refuses every connection, but only after holding the attempt open.

    ``peak`` is the largest number of attempts that were in flight together.
    """

    def __init__(self, hold_s: float = 0.1) -> None:
        super().__init__()
        self.hold_s = hold_s
        self.active = 0
        self.peak = 0

    async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            await asyncio.sleep(self.hold_s)
        finally:
            self.active -= 1
        return await super().open_tcp(permit, connect_timeout)


class RecordingScanner(ConnectScanner):
    """Records the raw bytes that were read from each open port."""

    def __init__(
        self, net: GuardedNet, limits: Limits, http_ports: Collection[int] = PLAIN_HTTP_PORTS
    ) -> None:
        super().__init__(net, limits, UA, http_ports=http_ports)
        self.read: list[tuple[int, bytes, bytes | None]] = []

    def _service(
        self, port: int, banner: bytes, http_head: bytes | None, *, tls: bool = False
    ) -> Service:
        self.read.append((port, banner, http_head))
        return super()._service(port, banner, http_head, tls=tls)


class TestLoopbackScan:
    async def test_open_ports_are_identified_and_closed_ports_left_out(self) -> None:
        ssh, web, quiet = Recorder(), Recorder(), Recorder()
        async with (
            serve(greeter(ssh, SSH_GREETING)) as ssh_port,
            serve(http_server(web)) as web_port,
            serve(silent(quiet)) as quiet_port,
        ):
            dead_port = await closed_port()
            scanner = ConnectScanner(live_net(), LIMITS, UA, http_ports={web_port})
            counts: list[tuple[int, int]] = []
            host = await scanner.scan_host(
                LOOPBACK,
                ports(ssh_port, web_port, quiet_port, dead_port),
                progress=lambda done, total: counts.append((done, total)),
            )
            await ssh.wait_for(1)
            await web.wait_for(1)
            await quiet.wait_for(1)

        assert host.address == "127.0.0.1"
        assert host.engine == "connect"
        assert host.complete is True
        assert host.note == ""
        assert host.up_reason == "syn-ack"
        # One count before the first probe and one per port checked.
        assert counts == [(0, 4), (1, 4), (2, 4), (3, 4), (4, 4)]
        assert [s.port for s in host.services] == sorted([ssh_port, web_port, quiet_port])
        by_port = {s.port: s for s in host.services}
        assert all(s.state == "open" and s.proto == "tcp" for s in host.services)
        # Nothing here speaks TLS, and nothing may be claimed to.
        assert all(s.tls is False for s in host.services)

        ssh_service = by_port[ssh_port]
        assert ssh_service.name == "ssh"
        assert ssh_service.product == "OpenSSH"
        assert ssh_service.version == "9.2p1"
        assert ssh_service.os_hint == "Debian"
        assert ssh_service.detection == "banner"
        assert ssh_service.banner == "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"
        assert ssh_service.cpe23 == service_cpes((), "OpenSSH", "9.2p1")
        assert ssh_service.cpe23 != ()

        web_service = by_port[web_port]
        assert web_service.name == "http"
        assert web_service.product == "Apache httpd"
        assert web_service.version == "2.4.57"
        assert web_service.os_hint == "Debian"
        assert web_service.banner == "HTTP/1.1 200 OK Server: Apache/2.4.57 (Debian)"
        assert web_service.cpe23 == service_cpes((), "Apache httpd", "2.4.57")

        # An ephemeral port has no conventional name: nothing is claimed.
        quiet_service = by_port[quiet_port]
        assert quiet_service.name == ""
        assert quiet_service.product == ""
        assert quiet_service.banner == ""
        assert quiet_service.detection == "table"
        assert quiet_service.confidence == 0
        assert quiet_service.cpe23 == ()

        # The HTTP port got exactly one request, identifying the scan.
        assert len(web.received) == 1
        request = web.received[0]
        assert request.startswith(b"HEAD / HTTP/1.0\r\n")
        assert f"User-Agent: {UA}\r\n".encode() in request
        assert f"Host: 127.0.0.1:{web_port}\r\n".encode() in request
        # Nothing at all was written to the other ports.
        assert ssh.received == [b""]
        assert quiet.received == [b""]

    async def test_nothing_is_sent_to_a_port_outside_the_http_set(self) -> None:
        # This server would answer an HTTP request, but its port is not one of
        # the plain-HTTP ports, so the scanner must stay silent.
        web, quiet = Recorder(), Recorder()
        async with serve(http_server(web)) as web_port, serve(silent(quiet)) as quiet_port:
            scanner = ConnectScanner(live_net(), LIMITS, UA)
            host = await scanner.scan_host(LOOPBACK, ports(web_port, quiet_port))
            await web.wait_for(1)
            await quiet.wait_for(1)

        assert [s.port for s in host.services] == sorted([web_port, quiet_port])
        assert all(s.banner == "" and s.product == "" for s in host.services)
        assert web.received == [b""]
        assert quiet.received == [b""]

    async def test_no_http_request_when_the_server_speaks_first(self) -> None:
        ssh = Recorder()
        async with serve(greeter(ssh, SSH_GREETING)) as ssh_port:
            scanner = ConnectScanner(live_net(), LIMITS, UA, http_ports={ssh_port})
            host = await scanner.scan_host(LOOPBACK, ports(ssh_port))
            await ssh.wait_for(1)

        assert host.services[0].name == "ssh"
        assert ssh.received == [b""]

    async def test_hostname_is_reported_and_used_in_the_host_header(self) -> None:
        web = Recorder()
        target = ScanTarget(normalize_ip("127.0.0.1"), hostname="www.lab.test")
        async with serve(http_server(web)) as web_port:
            scanner = ConnectScanner(live_net(), LIMITS, UA, http_ports={web_port})
            host = await scanner.scan_host(target, ports(web_port))
            await web.wait_for(1)

        assert host.hostnames == ("www.lab.test",)
        assert f"Host: www.lab.test:{web_port}\r\n".encode() in web.received[0]

    async def test_endless_banner_is_read_only_up_to_the_cap(self) -> None:
        async def firehose(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            with contextlib.suppress(OSError, TimeoutError):
                async with asyncio.timeout(5):
                    while True:
                        writer.write(b"\x1b[2J" + b"A" * 65536)
                        await writer.drain()
            writer.close()

        async with serve(firehose) as port:
            scanner = RecordingScanner(live_net(), LIMITS, {port})
            async with asyncio.timeout(4):
                host = await scanner.scan_host(LOOPBACK, ports(port))

        ((_, banner, http_head),) = scanner.read
        assert 0 < len(banner) <= MAX_BANNER_BYTES
        assert http_head is None
        (service,) = host.services
        assert 0 < len(service.banner) <= min(MAX_BANNER_BYTES, MAX_BANNER_CHARS)
        assert "\x1b" not in service.banner

    async def test_endless_http_headers_are_read_only_up_to_the_cap(self) -> None:
        async def endless(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            with contextlib.suppress(OSError, TimeoutError, asyncio.IncompleteReadError):
                async with asyncio.timeout(5):
                    await reader.readuntil(b"\r\n\r\n")
                    writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n")
                    while True:
                        writer.write(b"X-Padding: " + b"p" * 4096 + b"\r\n")
                        await writer.drain()
            writer.close()

        async with serve(endless) as port:
            scanner = RecordingScanner(live_net(), LIMITS, {port})
            async with asyncio.timeout(4):
                host = await scanner.scan_host(LOOPBACK, ports(port))

        ((_, banner, http_head),) = scanner.read
        assert banner == b""
        assert http_head is not None
        assert 0 < len(http_head) <= MAX_HTTP_HEAD_BYTES
        (service,) = host.services
        assert (service.name, service.product, service.version) == ("http", "nginx", "1.24.0")
        assert service.banner == "HTTP/1.1 200 OK Server: nginx/1.24.0"

    async def test_greeting_that_only_arrives_after_the_probe_is_not_called_http(self) -> None:
        # A mail server on an HTTP-looking port that is slower than the banner
        # wait: the HEAD request goes out, and what comes back is its greeting.
        mail = Recorder()
        greeting = b"220 mail.lab.test ESMTP Postfix\r\n"
        async with serve(http_server(mail, greeting)) as port:
            scanner = ConnectScanner(live_net(), LIMITS, UA, http_ports={port})
            host = await scanner.scan_host(LOOPBACK, ports(port))
            await mail.wait_for(1)

        (service,) = host.services
        assert (service.name, service.product) == ("smtp", "Postfix smtpd")
        assert service.detection == "banner"
        assert service.banner == "220 mail.lab.test ESMTP Postfix"

    async def test_host_with_only_closed_ports_is_up_but_has_no_services(self) -> None:
        dead_port = await closed_port()
        scanner = ConnectScanner(live_net(), LIMITS, UA)
        host = await scanner.scan_host(LOOPBACK, ports(dead_port))
        assert host.services == ()
        assert host.up_reason == "conn-refused"
        assert host.complete is True


GO_TLS_REFUSAL = (
    b"HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n"
)
# What nginx answers to HEAD on its TLS port: a 400 without the 497 page.
NGINX_HEAD_REFUSAL = (
    b"HTTP/1.1 400 Bad Request\r\nServer: nginx/1.27.3\r\nContent-Type: text/html\r\n"
    b"Content-Length: 255\r\nConnection: close\r\n\r\n"
)


@contextlib.contextmanager
def tls_port(context: ssl.SSLContext, plain_reply: bytes) -> Iterator[tuple[int, list[str]]]:
    """A TLS listener that answers plain HTTP the way Go and nginx do.

    It peeks at the first bytes of each connection: an HTTP request gets
    ``plain_reply``, anything else a TLS handshake. The list says, per
    connection, which of the two happened ("plain", "tls" or "error").
    """
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.05)
    seen: list[str] = []
    stop = threading.Event()

    def peek(conn: socket.socket) -> bytes:
        deadline = time.monotonic() + 5
        first = b""
        while len(first) < 5 and time.monotonic() < deadline:
            first = conn.recv(5, socket.MSG_PEEK)
            if not first:
                break
            if len(first) < 5:
                time.sleep(0.01)
        return first

    def answer(conn: socket.socket) -> None:
        conn.settimeout(5)
        try:
            first = peek(conn)
            if first.startswith(b"HEAD "):
                request = b""
                while b"\r\n\r\n" not in request and (chunk := conn.recv(4096)):
                    request += chunk
                seen.append("plain")
                conn.sendall(plain_reply)
            elif first:
                with context.wrap_socket(conn, server_side=True):
                    seen.append("tls")
        except OSError:
            seen.append("error")

    def run() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            with conn:
                answer(conn)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1], seen
    finally:
        stop.set()
        thread.join(5)
        listener.close()


def server_context(tmp_path: Path) -> ssl.SSLContext:
    cert_path, key_path, _ = self_signed(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return context


class TestLoopbackTlsDetection:
    async def test_go_refusal_is_enough_and_nothing_else_is_sent(self, tmp_path: Path) -> None:
        with tls_port(server_context(tmp_path), GO_TLS_REFUSAL) as (port, seen):
            scanner = ConnectScanner(live_net(), LIMITS, UA, http_ports={port})
            host = await scanner.scan_host(LOOPBACK, ports(port))

        (service,) = host.services
        assert (service.name, service.tls) == ("http", True)
        assert service.banner == "HTTP/1.0 400 Bad Request"
        assert seen == ["plain"]

    async def test_bare_400_from_a_tls_port_is_confirmed_by_a_real_handshake(
        self, tmp_path: Path
    ) -> None:
        with tls_port(server_context(tmp_path), NGINX_HEAD_REFUSAL) as (port, seen):
            scanner = ConnectScanner(live_net(), LIMITS, UA, http_ports={port})
            host = await scanner.scan_host(LOOPBACK, ports(port))

        (service,) = host.services
        assert (service.name, service.product, service.version) == ("http", "nginx", "1.27.3")
        assert service.tls is True
        assert seen == ["plain", "tls"]

    async def test_silent_https_port_is_confirmed_by_a_handshake_alone(
        self, tmp_path: Path
    ) -> None:
        with tls_port(server_context(tmp_path), b"") as (port, seen):
            scanner = ConnectScanner(live_net(), LIMITS, UA, http_ports=(), tls_ports={port})
            host = await scanner.scan_host(LOOPBACK, ports(port))

        (service,) = host.services
        assert service.tls is True
        assert service.banner == ""
        # One connection for the banner wait (nothing sent), one handshake.
        assert seen == ["tls"]

    async def test_silent_plain_port_on_the_https_list_stays_plain(self) -> None:
        quiet = Recorder()
        async with serve(silent(quiet)) as port:
            scanner = ConnectScanner(live_net(), LIMITS, UA, http_ports=(), tls_ports={port})
            host = await scanner.scan_host(LOOPBACK, ports(port))
            await quiet.wait_for(2)

        assert host.services[0].tls is False
        # Nothing on the first connection; a ClientHello on the second.
        assert quiet.received[0] == b""
        assert quiet.received[1].startswith(b"\x16\x03")

    async def test_bare_400_from_a_plain_http_server_stays_plain(self) -> None:
        web = Recorder()
        bad_request = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"
        async with serve(http_server(web, bad_request)) as port:
            scanner = ConnectScanner(live_net(), LIMITS, UA, http_ports={port})
            host = await scanner.scan_host(LOOPBACK, ports(port))
            await web.wait_for(2)

        (service,) = host.services
        assert (service.name, service.tls) == ("http", False)
        # The HEAD request, then the handshake attempt, and nothing more.
        assert web.received[0].startswith(b"HEAD / HTTP/1.0\r\n")
        assert web.received[1].startswith(b"\x16\x03")
        assert len(web.received) == 2


class TestLoopbackDiscovery:
    async def test_accepted_connection_means_up_and_sends_nothing(self) -> None:
        quiet = Recorder()
        async with serve(silent(quiet)) as port:
            scanner = ConnectScanner(live_net(), LIMITS, UA, discovery_ports=(port,))
            assert await scanner.discover([LOOPBACK]) == {"127.0.0.1": "syn-ack"}
            await quiet.wait_for(1)
        assert quiet.received == [b""]

    async def test_refusal_is_decisive_and_later_ports_are_not_tried(self) -> None:
        quiet = Recorder()
        dead_port = await closed_port()
        async with serve(silent(quiet)) as port:
            scanner = ConnectScanner(live_net(), LIMITS, UA, discovery_ports=(dead_port, port))
            assert await scanner.discover([LOOPBACK]) == {"127.0.0.1": "conn-refused"}
        assert quiet.received == []


class TestWithoutNetwork:
    def test_satisfies_the_scanner_protocol(self) -> None:
        scanner: Scanner = ConnectScanner(
            make_net(make_guard(["10.20.0.0/24"]), FakeBackend()), LIMITS, UA
        )
        assert scanner.engine == "connect"

    def test_description_states_the_limits(self) -> None:
        scanner = ConnectScanner(make_net(make_guard(["10.20.0.0/24"]), FakeBackend()), LIMITS, UA)
        text = scanner.describe()
        assert "connect scan" in text
        assert "TLS is recognised only on those ports" in text
        assert "no UDP" in text
        assert "curated" in text
        assert "\n" not in text

    async def test_description_reports_the_number_of_ports_scanned(self) -> None:
        scanner = ConnectScanner(make_net(make_guard(["10.20.0.0/24"]), FakeBackend()), LIMITS, UA)
        await scanner.scan_host(LAB_HOST, ports(22, 80, 443))
        assert "connect scan of 3 ports" in scanner.describe()

    @pytest.mark.parametrize("port", [9100, 9101, 9107, 515])
    def test_print_ports_cannot_be_made_http_probe_ports(self, port: int) -> None:
        net = make_net(make_guard(["10.20.0.0/24"]), FakeBackend())
        with pytest.raises(ValueError, match="never be written to"):
            ConnectScanner(net, LIMITS, UA, http_ports={80, port})
        with pytest.raises(ValueError, match="never be written to"):
            ConnectScanner(net, LIMITS, UA, tls_ports={443, port})

    @pytest.mark.parametrize(
        "user_agent", ["", "Sussus\r\nX-Injected: 1", "Sussus\x00", "x" * 2000]
    )
    def test_user_agent_that_could_break_the_request_is_rejected(self, user_agent: str) -> None:
        net = make_net(make_guard(["10.20.0.0/24"]), FakeBackend())
        with pytest.raises(ValueError, match="user agent"):
            ConnectScanner(net, LIMITS, user_agent)

    def test_request_is_one_fixed_head_request(self) -> None:
        scanner = ConnectScanner(make_net(make_guard(["10.20.0.0/24"]), FakeBackend()), LIMITS, UA)
        request = scanner._head_request(LAB_HOST, 80)
        assert request == (
            b"HEAD / HTTP/1.0\r\n"
            b"Host: 10.20.0.5\r\n"
            b"User-Agent: " + UA.encode() + b"\r\n"
            b"Accept: */*\r\n"
            b"Connection: close\r\n\r\n"
        )

    def test_unsafe_hostname_never_reaches_the_request(self) -> None:
        scanner = ConnectScanner(make_net(make_guard(["10.20.0.0/24"]), FakeBackend()), LIMITS, UA)
        target = ScanTarget(normalize_ip("10.20.0.5"), hostname="www.lab.test\r\nX-Injected: 1")
        request = scanner._head_request(target, 8080)
        assert b"X-Injected" not in request
        assert b"Host: 10.20.0.5:8080\r\n" in request

    def test_ipv6_literal_is_bracketed_in_the_host_header(self) -> None:
        scanner = ConnectScanner(make_net(make_guard(["fd00:20::/64"]), FakeBackend()), LIMITS, UA)
        request = scanner._head_request(ScanTarget(normalize_ip("fd00:20::5")), 8080)
        assert b"Host: [fd00:20::5]:8080\r\n" in request

    async def test_top_n_beyond_the_curated_list_is_scanned_and_said_out_loud(self) -> None:
        backend = FakeBackend()
        scanner = ConnectScanner(make_net(make_guard(["10.20.0.0/24"]), backend), LIMITS, UA)
        host = await scanner.scan_host(LAB_HOST, parse_ports("top-1000"))

        assert sorted(port or 0 for _, port in backend.tcp_connects) == sorted(COMMON_TCP_PORTS)
        assert backend.contacted_hosts == {"10.20.0.5"}
        assert host.services == ()
        assert host.up_reason == "conn-refused"
        assert host.complete is True
        assert "top-1000" in host.note
        assert str(len(COMMON_TCP_PORTS)) in host.note

    async def test_top_n_within_the_list_tries_exactly_the_first_n(self) -> None:
        backend = FakeBackend()
        scanner = ConnectScanner(make_net(make_guard(["10.20.0.0/24"]), backend), LIMITS, UA)
        host = await scanner.scan_host(LAB_HOST, parse_ports("top-20"))
        assert sorted(port or 0 for _, port in backend.tcp_connects) == sorted(
            COMMON_TCP_PORTS[:20]
        )
        assert host.note == ""

    async def test_unanswered_ports_give_no_services_and_no_up_reason(self) -> None:
        backend = TimeoutBackend()
        net = GuardedNet(make_guard(["10.20.0.0/24"]), patient_limiter(), backend)
        host = await ConnectScanner(net, LIMITS, UA).scan_host(LAB_HOST, ports(22, 80, 443))
        assert len(backend.tcp_connects) == 3
        assert host.services == ()
        assert host.up_reason == ""
        assert host.complete is True

    async def test_degraded_host_is_reported_incomplete_and_left_alone(self) -> None:
        backend = TimeoutBackend()
        net = GuardedNet(make_guard(["10.20.0.0/24"]), impatient_limiter(), backend)
        host = await ConnectScanner(net, LIMITS, UA).scan_host(LAB_HOST, parse_ports("top-100"))

        assert host.complete is False
        assert "circuit breaker" in host.note
        assert "of 100 ports were checked" in host.note
        # Workers already past the limiter may finish; nobody starts anew.
        assert 1 <= len(backend.tcp_connects) <= MAX_PORT_WORKERS

    async def test_host_timeout_cuts_the_scan_short_and_says_so(self) -> None:
        class HangingBackend(FakeBackend):
            async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
                self.tcp_connects.append((str(permit.ip), permit.port))
                await asyncio.sleep(3600)
                raise AssertionError("unreachable")

        backend = HangingBackend()
        # Limits refuses such a short host timeout; the copy skips validation.
        limits = LIMITS.model_copy(update={"host_timeout_s": 0.2})
        net = GuardedNet(make_guard(["10.20.0.0/24"]), patient_limiter(), backend)
        async with asyncio.timeout(5):
            host = await ConnectScanner(net, limits, UA).scan_host(LAB_HOST, parse_ports("top-50"))

        assert host.complete is False
        assert "host timeout" in host.note
        assert "0 of 50 ports were checked" in host.note
        assert len(backend.tcp_connects) < 50

    async def test_discovery_stops_at_the_first_decisive_port(self) -> None:
        backend = FakeBackend()
        scanner = ConnectScanner(make_net(make_guard(["10.20.0.0/24"]), backend), LIMITS, UA)
        targets = [ScanTarget(normalize_ip(f"10.20.0.{n}")) for n in (5, 6, 7)]
        assert await scanner.discover(targets) == {
            "10.20.0.5": "conn-refused",
            "10.20.0.6": "conn-refused",
            "10.20.0.7": "conn-refused",
        }
        assert sorted(backend.tcp_connects) == [
            ("10.20.0.5", DISCOVERY_PORTS[0]),
            ("10.20.0.6", DISCOVERY_PORTS[0]),
            ("10.20.0.7", DISCOVERY_PORTS[0]),
        ]

    async def test_discovery_probes_a_duplicated_target_once(self) -> None:
        backend = FakeBackend()
        scanner = ConnectScanner(make_net(make_guard(["10.20.0.0/24"]), backend), LIMITS, UA)
        assert await scanner.discover([LAB_HOST, LAB_HOST]) == {"10.20.0.5": "conn-refused"}
        assert backend.tcp_connects == [("10.20.0.5", DISCOVERY_PORTS[0])]

    async def test_discovery_of_nothing_sends_nothing(self) -> None:
        backend = FakeBackend()
        scanner = ConnectScanner(make_net(make_guard(["10.20.0.0/24"]), backend), LIMITS, UA)
        assert await scanner.discover([]) == {}
        assert backend.tcp_connects == []

    async def test_silent_host_is_not_reported_after_trying_every_discovery_port(self) -> None:
        backend = TimeoutBackend()
        net = GuardedNet(make_guard(["10.20.0.0/24"]), patient_limiter(), backend)
        assert await ConnectScanner(net, LIMITS, UA).discover([LAB_HOST]) == {}
        assert backend.tcp_connects == [("10.20.0.5", port) for port in DISCOVERY_PORTS]

    async def test_discovery_leaves_a_degraded_host_alone(self) -> None:
        backend = TimeoutBackend()
        net = GuardedNet(make_guard(["10.20.0.0/24"]), impatient_limiter(), backend)
        assert await ConnectScanner(net, LIMITS, UA).discover([LAB_HOST]) == {}
        assert backend.tcp_connects == [("10.20.0.5", DISCOVERY_PORTS[0])]

    async def test_discovery_probes_exactly_max_hosts_parallel_hosts_at_a_time(self) -> None:
        # Nothing sleeps before the backend is reached (see unpaced_limiter),
        # so every worker is inside its first connection attempt before any
        # attempt ends: the peak is the number of workers, exactly. Without
        # the bound it would be 12.
        backend = HoldingBackend()
        limits = Limits(max_hosts_parallel=3, port_scan_pps=10000)
        scanner = ConnectScanner(unpaced_net(backend), limits, UA)
        targets = [ScanTarget(normalize_ip(f"10.20.0.{n}")) for n in range(10, 22)]
        assert len(await scanner.discover(targets)) == 12
        assert backend.peak == 3

    async def test_port_scan_holds_exactly_max_port_workers_connections(self) -> None:
        # The limiter would allow 16 at once; the scanner's own bound is 8.
        backend = HoldingBackend()
        port_list = ports(*range(7100, 7100 + 2 * MAX_PORT_WORKERS))
        await ConnectScanner(unpaced_net(backend), LIMITS, UA).scan_host(LAB_HOST, port_list)
        assert len(backend.tcp_connects) == 2 * MAX_PORT_WORKERS
        assert backend.peak == MAX_PORT_WORKERS

    async def test_port_scan_is_paced_by_the_port_scan_budget(self) -> None:
        # 30 probes at 20 per second: the bucket lets two go at once and
        # spaces the other 28 by 50 ms, whatever limiter the net layer has.
        limits = Limits(port_scan_pps=20)
        backend = FakeBackend()
        scanner = ConnectScanner(unpaced_net(backend), limits, UA)
        loop = asyncio.get_running_loop()
        started = loop.time()
        await scanner.scan_host(LAB_HOST, ports(*range(7100, 7130)))
        elapsed = loop.time() - started
        assert len(backend.tcp_connects) == 30
        assert elapsed >= 1.3

    async def test_discovery_shares_the_port_scan_budget(self) -> None:
        limits = Limits(port_scan_pps=20, max_hosts_parallel=10)
        backend = FakeBackend()
        scanner = ConnectScanner(unpaced_net(backend), limits, UA)
        targets = [ScanTarget(normalize_ip(f"10.20.0.{n}")) for n in range(10, 22)]
        loop = asyncio.get_running_loop()
        started = loop.time()
        assert len(await scanner.discover(targets)) == 12
        # Twelve probes: two at once, ten spaced by 50 ms.
        assert loop.time() - started >= 0.45


class TestConnectionsAreClosed:
    """Every opened connection is closed exactly once, and nothing is written."""

    async def test_after_a_port_scan(self) -> None:
        backend = StreamBackend(SSH_GREETING)
        scanner = ConnectScanner(unpaced_net(backend), LIMITS, UA)
        host = await scanner.scan_host(LAB_HOST, ports(22, 2222, 3306, 8022, 9100))
        assert len(host.services) == 5
        assert [writer.closed for writer in backend.writers] == [1] * 5
        assert all(writer.written == b"" for writer in backend.writers)

    async def test_after_discovery(self) -> None:
        backend = StreamBackend()
        scanner = ConnectScanner(unpaced_net(backend), LIMITS, UA)
        targets = [ScanTarget(normalize_ip(f"10.20.0.{n}")) for n in (5, 6, 7)]
        assert len(await scanner.discover(targets)) == 3
        assert [writer.closed for writer in backend.writers] == [1] * 3
        assert all(writer.written == b"" for writer in backend.writers)

    async def test_when_the_host_timeout_interrupts_the_banner_wait(self) -> None:
        # The servers accept and then stay silent without hanging up, so
        # every worker is waiting for a banner when the host timeout fires.
        backend = StreamBackend(hang_up=False)
        limits = LIMITS.model_copy(update={"host_timeout_s": 0.2})
        scanner = ConnectScanner(unpaced_net(backend), limits, UA)
        async with asyncio.timeout(5):
            host = await scanner.scan_host(LAB_HOST, ports(*range(7100, 7120)))
        assert host.complete is False
        assert len(backend.writers) == MAX_PORT_WORKERS
        assert [writer.closed for writer in backend.writers] == [1] * MAX_PORT_WORKERS

    async def test_banner_is_read_only_up_to_the_cap_even_when_more_is_waiting(self) -> None:
        # 64 KiB are already in the buffer when the scanner reads.
        backend = StreamBackend(b"A" * 65536)
        scanner = RecordingScanner(unpaced_net(backend), LIMITS)
        await scanner.scan_host(LAB_HOST, ports(22))
        assert scanner.read == [(22, b"A" * MAX_BANNER_BYTES, None)]
        assert [writer.closed for writer in backend.writers] == [1]


class TestPortScanLimiter:
    """The limiter and timeout the composition root must give this engine."""

    def port_scan_net(self, limits: Limits, backend: FakeBackend, fake: FakeTime) -> GuardedNet:
        return GuardedNet(
            make_guard(["10.20.0.0/24"]),
            port_scan_limiter(limits, clock=fake.clock, sleep=fake.sleep),
            backend,
            connect_timeout=port_connect_timeout(limits),
        )

    async def test_firewalled_host_is_scanned_to_the_last_port(self) -> None:
        # A typical Windows host behind a drop-policy firewall: 445 refuses,
        # 3389 is open, everything else is silently dropped. With the
        # engagement's general limiter the breaker gave up after about ten
        # ports and 3389 was never tried.
        limits = Limits()  # what an engagement file without a limits section gives
        fake = FakeTime()
        backend = StreamBackend(open_ports={3389}, closed_ports={445})
        scanner = ConnectScanner(self.port_scan_net(limits, backend, fake), limits, UA)

        assert await scanner.discover([LAB_HOST]) == {"10.20.0.5": "conn-refused"}
        probes = [port for _, port in backend.tcp_connects]
        assert probes == [22, 80, 443, 445]

        host = await scanner.scan_host(LAB_HOST, parse_ports("top-1000"))
        scanned = [port or 0 for _, port in backend.tcp_connects[len(probes) :]]
        assert sorted(scanned) == sorted(COMMON_TCP_PORTS)
        assert host.complete is True
        assert [service.port for service in host.services] == [3389]
        assert host.up_reason == "syn-ack"
        assert "stopped early" not in host.note

    async def test_dead_address_costs_one_probe_per_discovery_port_and_no_backoff(self) -> None:
        limits = Limits()
        fake = FakeTime()
        backend = StreamBackend(open_ports=())
        scanner = ConnectScanner(self.port_scan_net(limits, backend, fake), limits, UA)

        assert await scanner.discover([LAB_HOST]) == {}
        assert [port for _, port in backend.tcp_connects] == list(DISCOVERY_PORTS)
        # Eleven gaps at the per-host rate, and none of the breaker's
        # 2 + 4 + 8 seconds of backoff.
        per_host_rate = limits.port_scan_pps / limits.max_hosts_parallel
        assert fake.now == pytest.approx(11 / per_host_rate, rel=0.05)

    async def test_one_host_gets_its_share_of_the_port_scan_budget(self) -> None:
        limits = Limits(port_scan_pps=100, max_hosts_parallel=4)
        fake = FakeTime()
        backend = FakeBackend()
        scanner = ConnectScanner(self.port_scan_net(limits, backend, fake), limits, UA)
        await scanner.scan_host(LAB_HOST, ports(*range(7100, 7111)))
        assert len(backend.tcp_connects) == 11
        # 25 probes per second to this host: ten gaps of 40 ms.
        assert fake.now == pytest.approx(0.4, rel=0.05)

    async def test_the_budget_is_shared_by_the_hosts_that_are_up(self) -> None:
        limits = Limits(port_scan_pps=100, max_hosts_parallel=4)
        fake = FakeTime()
        backend = FakeBackend()
        scanner = ConnectScanner(self.port_scan_net(limits, backend, fake), limits, UA)
        # Discovery creates the host's bucket at the planned rate (25 per second).
        assert await scanner.discover([LAB_HOST]) == {"10.20.0.5": "conn-refused"}
        assert scanner.share_port_budget(1) == 100
        before = fake.now
        await scanner.scan_host(LAB_HOST, ports(*range(7100, 7121)))
        # The due time from discovery (40 ms), then 20 gaps of 10 ms.
        assert fake.now - before == pytest.approx(0.24, rel=0.05)

    async def test_the_limiter_for_checks_is_never_raised(self) -> None:
        scanner = ConnectScanner(unpaced_net(FakeBackend()), LIMITS, UA)
        with pytest.raises(ValueError, match="fixed"):
            scanner.share_port_budget(1)

    async def test_real_refusal_arrives_within_the_port_connect_timeout(self) -> None:
        # Windows reports a refused loopback connection only after about two
        # seconds. The shorter port-scan timeout must not turn that "closed"
        # into "no answer", which would lose the proof that the host is up.
        limits = Limits(read_timeout_s=1)
        guard = make_guard(["127.0.0.1"])
        net = GuardedNet(
            guard,
            port_scan_limiter(limits),
            LiveBackend(guard),
            connect_timeout=port_connect_timeout(limits),
        )
        dead_port = await closed_port()
        host = await ConnectScanner(net, limits, UA).scan_host(LOOPBACK, ports(dead_port))
        assert host.up_reason == "conn-refused"
        assert host.complete is True

    def test_connect_timeout_is_capped_for_port_scanning(self) -> None:
        assert port_connect_timeout(Limits()) == PORT_CONNECT_TIMEOUT_S
        assert port_connect_timeout(Limits(connect_timeout_s=1)) == 1
