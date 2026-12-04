"""The connect scanner cannot send traffic outside scope or outside the window.

``FakeBackend`` records every connection attempt that got past the scope
guard and then refuses it, so "``tcp_connects`` does not mention the address"
means that no packet would have been sent to it.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import cast

import pytest

from sussus.discovery.base import ScanTarget
from sussus.discovery.connect_scanner import DISCOVERY_PORTS, ConnectScanner
from sussus.engagement.models import Limits
from sussus.net.backend import TcpStream
from sussus.net.guarded import GuardedNet
from sussus.net.session import TlsResult
from sussus.ratelimit.limiter import RateLimiter
from sussus.scan.plan import parse_ports
from sussus.scope.addresses import normalize_ip
from sussus.scope.guard import OutOfScopeError, Permit, Reason, ScopeDecision, ScopeGuard
from tests.helpers import (
    NOW,
    WINDOW_END,
    WINDOW_START,
    FakeBackend,
    load,
    make_guard,
    make_net,
)

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
LIMITS = Limits(port_scan_pps=10000)
INCLUDE = ["10.20.0.0/24", "fd00:20::/64"]
EXCLUDE = ["10.20.0.66"]
PORTS = parse_ports("22,80,443")


def target(address: str, hostname: str | None = None) -> ScanTarget:
    return ScanTarget(normalize_ip(address), hostname)


def scanner_for(
    backend: FakeBackend,
    *,
    now: datetime = NOW,
    decisions: list[ScopeDecision] | None = None,
) -> ConnectScanner:
    guard = make_guard(INCLUDE, EXCLUDE, now=now, decisions=decisions)
    return ConnectScanner(make_net(guard, backend), LIMITS, UA)


class TestScanHost:
    async def test_in_scope_host_is_the_only_address_contacted(self) -> None:
        backend = FakeBackend()
        host = await scanner_for(backend).scan_host(target("10.20.0.5"), PORTS)
        assert host.address == "10.20.0.5"
        assert sorted(backend.tcp_connects) == [
            ("10.20.0.5", 22),
            ("10.20.0.5", 80),
            ("10.20.0.5", 443),
        ]
        assert backend.contacted_hosts == {"10.20.0.5"}

    @pytest.mark.parametrize(
        ("address", "reason"),
        [
            ("10.21.0.5", Reason.DENIED_NOT_IN_SCOPE),
            ("8.8.8.8", Reason.DENIED_NOT_IN_SCOPE),
            ("127.0.0.1", Reason.DENIED_NOT_IN_SCOPE),
            ("169.254.169.254", Reason.DENIED_NOT_IN_SCOPE),
            ("224.0.0.1", Reason.DENIED_FORBIDDEN),
            ("fd00:21::5", Reason.DENIED_NOT_IN_SCOPE),
            ("10.20.0.66", Reason.DENIED_EXCLUDED),
        ],
    )
    async def test_out_of_scope_or_excluded_host_raises_and_is_never_attempted(
        self, address: str, reason: Reason
    ) -> None:
        backend = FakeBackend()
        with pytest.raises(OutOfScopeError) as excinfo:
            await scanner_for(backend).scan_host(target(address), PORTS)
        assert excinfo.value.decision.reason is reason
        assert backend.tcp_connects == []

    async def test_ipv4_mapped_form_of_an_excluded_address_is_not_a_way_around(self) -> None:
        backend = FakeBackend()
        with pytest.raises(OutOfScopeError):
            await scanner_for(backend).scan_host(target("::ffff:10.20.0.66"), PORTS)
        assert backend.tcp_connects == []

    async def test_in_scope_hostname_does_not_authorise_an_out_of_scope_address(self) -> None:
        backend = FakeBackend()
        guard = make_guard(["10.20.0.0/24", "www.lab.test"])
        scanner = ConnectScanner(make_net(guard, backend), LIMITS, UA)
        with pytest.raises(OutOfScopeError) as excinfo:
            await scanner.scan_host(target("93.184.216.34", "www.lab.test"), PORTS)
        assert excinfo.value.decision.reason is Reason.DENIED_HOSTNAME_OUT_OF_SCOPE
        assert backend.tcp_connects == []

    @pytest.mark.parametrize(
        ("now", "reason"),
        [
            (WINDOW_START - timedelta(seconds=1), Reason.DENIED_WINDOW_NOT_STARTED),
            (WINDOW_END, Reason.DENIED_WINDOW_ENDED),
            (WINDOW_END + timedelta(days=1), Reason.DENIED_WINDOW_ENDED),
        ],
    )
    async def test_nothing_is_attempted_outside_the_time_window(
        self, now: datetime, reason: Reason
    ) -> None:
        backend = FakeBackend()
        with pytest.raises(OutOfScopeError) as excinfo:
            await scanner_for(backend, now=now).scan_host(target("10.20.0.5"), PORTS)
        assert excinfo.value.decision.reason is reason
        assert backend.tcp_connects == []

    async def test_window_closing_mid_scan_stops_it_with_out_of_scope_error(self) -> None:
        clock = [NOW]

        class WindowClosesAfterThree(FakeBackend):
            async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
                if len(self.tcp_connects) == 2:
                    clock[0] = WINDOW_END + timedelta(seconds=1)
                return await super().open_tcp(permit, connect_timeout)

        backend = WindowClosesAfterThree()
        loaded = load(INCLUDE, EXCLUDE)
        guard = ScopeGuard(loaded.engagement, loaded.sha256, clock=lambda: clock[0])
        scanner = ConnectScanner(make_net(guard, backend), LIMITS, UA)

        with pytest.raises(OutOfScopeError) as excinfo:
            await scanner.scan_host(target("10.20.0.5"), parse_ports("top-100"))
        assert excinfo.value.decision.reason is Reason.DENIED_WINDOW_ENDED
        assert len(backend.tcp_connects) == 3

    async def test_permit_expiring_in_the_limiter_queue_ends_as_out_of_scope(self) -> None:
        # The window closes while a probe that already holds a permit waits
        # for the rate limiter. The stale permit is rejected by the net
        # layer; the scanner must turn that into the clean "out of scope"
        # stop signal, not send anything and not fail with a permit error.
        guard_clock = [NOW]
        limiter_clock = [0.0]

        async def sleep_past_the_window(delay: float) -> None:
            limiter_clock[0] += delay
            guard_clock[0] = WINDOW_END + timedelta(seconds=1)

        backend = FakeBackend()
        loaded = load(INCLUDE, EXCLUDE)
        guard = ScopeGuard(loaded.engagement, loaded.sha256, clock=lambda: guard_clock[0])
        limiter = RateLimiter(
            global_rps=1000,
            per_host_rps=1,
            per_host_concurrency=1,
            clock=lambda: limiter_clock[0],
            sleep=sleep_past_the_window,
        )
        scanner = ConnectScanner(GuardedNet(guard, limiter, backend), LIMITS, UA)

        with pytest.raises(OutOfScopeError) as excinfo:
            await scanner.scan_host(target("10.20.0.5"), PORTS)
        assert excinfo.value.decision.reason is Reason.DENIED_WINDOW_ENDED
        assert len(backend.tcp_connects) == 1

    async def test_queue_longer_than_a_permit_lives_still_scans_every_port(self) -> None:
        # Limits so slow that a probe waits 100 s for its turn, while a
        # permit lives 60 s. GuardedNet authorises again once the limiter
        # lets the probe through, so a slow scan inside an open window is
        # complete and no probe is ever sent on an expired permit.
        backend = FakeBackend()
        host = await slow_queue_scanner(backend).scan_host(target("10.20.0.5"), PORTS)
        assert host.complete
        assert len(backend.tcp_connects) == len(PORTS.ports)


class NoAnswerBackend(FakeBackend):
    async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
        self.tcp_connects.append((str(permit.ip), permit.port))
        raise TimeoutError("fake backend: no answer")


def slow_queue_scanner(backend: FakeBackend) -> ConnectScanner:
    """A scanner whose limiter spaces probes to one host 100 s apart.

    The guard and the limiter share one clock that only moves when the
    limiter sleeps; the engagement window stays open for hours.
    """
    elapsed = [0.0]

    async def sleep(delay: float) -> None:
        elapsed[0] += delay

    loaded = load(INCLUDE, EXCLUDE)
    guard = ScopeGuard(
        loaded.engagement, loaded.sha256, clock=lambda: NOW + timedelta(seconds=elapsed[0])
    )
    limiter = RateLimiter(
        global_rps=1000,
        per_host_rps=0.01,
        per_host_concurrency=1,
        failure_threshold=10_000,
        clock=lambda: elapsed[0],
        sleep=sleep,
    )
    return ConnectScanner(GuardedNet(guard, limiter, backend), LIMITS, UA)


class TestDiscover:
    async def test_queue_longer_than_a_permit_lives_still_probes_every_discovery_port(
        self,
    ) -> None:
        # Nothing answers, and each probe waits longer than a permit lives.
        # Every discovery port is still tried, and the host is not claimed up.
        backend = NoAnswerBackend()
        found = await slow_queue_scanner(backend).discover([target("10.20.0.5")])
        assert found == {}
        assert [port for _, port in backend.tcp_connects] == list(DISCOVERY_PORTS)

    async def test_in_scope_targets_are_probed(self) -> None:
        backend = FakeBackend()
        found = await scanner_for(backend).discover([target("10.20.0.5"), target("fd00:20::5")])
        assert found == {"10.20.0.5": "conn-refused", "fd00:20::5": "conn-refused"}
        assert backend.contacted_hosts == {"10.20.0.5", "fd00:20::5"}

    @pytest.mark.parametrize("outsider", ["10.21.0.5", "8.8.8.8", "10.20.0.66", "169.254.169.254"])
    async def test_one_out_of_scope_target_stops_discovery_before_any_traffic(
        self, outsider: str
    ) -> None:
        # Design decision: discover() does not drop such a target and carry
        # on. The runner only passes planned targets, so this means plan and
        # scope disagree; the error is raised before the first connection,
        # including to the targets that are in scope.
        backend = FakeBackend()
        decisions: list[ScopeDecision] = []
        scanner = scanner_for(backend, decisions=decisions)
        targets = [target("10.20.0.5"), target(outsider), target("10.20.0.6")]

        with pytest.raises(OutOfScopeError) as excinfo:
            await scanner.discover(targets)

        assert excinfo.value.decision.target == outsider
        assert backend.tcp_connects == []
        # Not silent: the denial went through the guard's decision hook,
        # which is what feeds the audit log.
        assert [d.target for d in decisions if not d.allowed] == [outsider]

    @pytest.mark.parametrize("now", [WINDOW_START - timedelta(hours=1), WINDOW_END])
    async def test_nothing_is_attempted_outside_the_time_window(self, now: datetime) -> None:
        backend = FakeBackend()
        with pytest.raises(OutOfScopeError):
            await scanner_for(backend, now=now).discover([target("10.20.0.5")])
        assert backend.tcp_connects == []

    async def test_window_closing_mid_discovery_propagates(self) -> None:
        clock = [NOW]

        class WindowClosesAfterOne(FakeBackend):
            async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
                clock[0] = WINDOW_END + timedelta(seconds=1)
                return await super().open_tcp(permit, connect_timeout)

        backend = WindowClosesAfterOne()
        loaded = load(INCLUDE, EXCLUDE)
        guard = ScopeGuard(loaded.engagement, loaded.sha256, clock=lambda: clock[0])
        limits = Limits(max_hosts_parallel=1, port_scan_pps=10000)
        scanner = ConnectScanner(make_net(guard, backend), limits, UA)

        with pytest.raises(OutOfScopeError):
            await scanner.discover([target("10.20.0.5"), target("10.20.0.6")])
        assert backend.tcp_connects == [("10.20.0.5", DISCOVERY_PORTS[0])]


# --- TLS recognised from the answer to the HEAD request ----------------------------

GO_REFUSAL = b"HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n"
# nginx on its TLS port answers HEAD with a 400 and no body (see banners.py).
BARE_400 = b"HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nConnection: close\r\n\r\n"
PLAIN_200 = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nConnection: close\r\n\r\n"
WEB_PORT = 8080
# Short banner wait: these servers are silent until they get a request.
TLS_LIMITS = Limits(read_timeout_s=0.05, port_scan_pps=10000)


class _AnsweringWriter:
    """The write side of a fake connection: the first write gets ``reply``."""

    def __init__(self, reader: asyncio.StreamReader, reply: bytes, on_write: Callable[[], None]):
        self._reader = reader
        self._reply = reply
        self._on_write = on_write
        self.written = bytearray()

    def write(self, data: bytes) -> None:
        if not self.written:
            self._on_write()
            self._reader.feed_data(self._reply)
            self._reader.feed_eof()
        self.written += data

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        return None

    async def wait_closed(self) -> None:
        return None


class HttpReplyBackend(FakeBackend):
    """Every port is open and silent; a request is answered with ``reply``.

    TLS handshakes are recorded like every other attempt and complete when
    ``tls_ok`` is set. ``after_request`` runs when the HEAD request is written.
    """

    def __init__(
        self,
        reply: bytes,
        *,
        tls_ok: bool = True,
        after_request: Callable[[], None] = lambda: None,
    ) -> None:
        super().__init__()
        self.reply = reply
        self.tls_ok = tls_ok
        self.after_request = after_request
        self.writers: list[_AnsweringWriter] = []

    async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
        self.tcp_connects.append((str(permit.ip), permit.port))
        reader = asyncio.StreamReader()
        writer = _AnsweringWriter(reader, self.reply, self.after_request)
        self.writers.append(writer)
        return reader, cast("asyncio.StreamWriter", writer)

    async def tls_handshake(
        self, permit: Permit, sni: str | None, handshake_timeout: float
    ) -> TlsResult:
        self.tls_handshakes.append((str(permit.ip), permit.port, sni))
        if not self.tls_ok:
            raise ConnectionResetError("fake backend: not TLS")
        return TlsResult(
            version="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256", bits=128, cert_der=None
        )


def tls_scanner(backend: FakeBackend, guard: ScopeGuard | None = None) -> ConnectScanner:
    guard = guard or make_guard(INCLUDE, EXCLUDE)
    return ConnectScanner(make_net(guard, backend), TLS_LIMITS, UA, http_ports={WEB_PORT})


class TestTlsDetection:
    async def test_go_refusal_marks_tls_without_any_further_traffic(self) -> None:
        backend = HttpReplyBackend(GO_REFUSAL)
        host = await tls_scanner(backend).scan_host(target("10.20.0.5"), parse_ports("8080"))
        assert [(s.port, s.name, s.tls) for s in host.services] == [(WEB_PORT, "http", True)]
        assert backend.tcp_connects == [("10.20.0.5", WEB_PORT)]
        assert backend.tls_handshakes == []
        assert bytes(backend.writers[0].written).startswith(b"HEAD / HTTP/1.0\r\n")

    async def test_bare_400_is_confirmed_by_one_handshake_to_the_same_port(self) -> None:
        backend = HttpReplyBackend(BARE_400)
        guard = make_guard([*INCLUDE, "www.lab.test"], EXCLUDE)
        host = await tls_scanner(backend, guard).scan_host(
            target("10.20.0.5", "www.lab.test"), parse_ports("8080")
        )
        assert host.services[0].tls is True
        assert host.services[0].product == "nginx"
        assert backend.tls_handshakes == [("10.20.0.5", WEB_PORT, "www.lab.test")]
        assert backend.contacted_hosts == {"10.20.0.5"}

    async def test_bare_400_without_tls_stays_plain(self) -> None:
        backend = HttpReplyBackend(BARE_400, tls_ok=False)
        host = await tls_scanner(backend).scan_host(target("10.20.0.5"), parse_ports("8080"))
        assert host.services[0].tls is False
        assert backend.tls_handshakes == [("10.20.0.5", WEB_PORT, None)]

    async def test_ordinary_answer_sends_no_handshake(self) -> None:
        backend = HttpReplyBackend(PLAIN_200)
        host = await tls_scanner(backend).scan_host(target("10.20.0.5"), parse_ports("8080"))
        assert host.services[0].tls is False
        assert backend.tls_handshakes == []

    async def test_port_in_neither_set_gets_neither_request_nor_handshake(self) -> None:
        backend = HttpReplyBackend(BARE_400)
        host = await tls_scanner(backend).scan_host(target("10.20.0.5"), parse_ports("8444"))
        assert host.services[0].tls is False
        assert backend.writers[0].written == b""
        assert backend.tls_handshakes == []

    @pytest.mark.parametrize("port", [443, 8443, 6443, 6984, 8501, 10250])
    async def test_silent_https_port_gets_one_handshake_and_no_bytes_of_http(
        self, port: int
    ) -> None:
        backend = HttpReplyBackend(BARE_400)
        host = await tls_scanner(backend).scan_host(target("10.20.0.5"), parse_ports(str(port)))
        (service,) = host.services
        assert (service.name, service.tls) == ("https", True)
        assert backend.writers[0].written == b""
        assert backend.tls_handshakes == [("10.20.0.5", port, None)]
        assert backend.contacted_hosts == {"10.20.0.5"}

    async def test_silent_https_port_without_tls_stays_plain(self) -> None:
        backend = HttpReplyBackend(BARE_400, tls_ok=False)
        host = await tls_scanner(backend).scan_host(target("10.20.0.5"), parse_ports("443"))
        assert host.services[0].tls is False
        assert backend.tls_handshakes == [("10.20.0.5", 443, None)]

    async def test_https_port_that_speaks_first_gets_no_handshake(self) -> None:
        class Greeting(HttpReplyBackend):
            async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
                reader, writer = await super().open_tcp(permit, connect_timeout)
                reader.feed_data(b"SSH-2.0-OpenSSH_9.6\r\n")
                return reader, writer

        backend = Greeting(BARE_400)
        host = await tls_scanner(backend).scan_host(target("10.20.0.5"), parse_ports("443"))
        assert (host.services[0].name, host.services[0].tls) == ("ssh", False)
        assert backend.tls_handshakes == []

    async def test_window_closing_before_the_handshake_of_a_silent_port_stops_it(
        self,
    ) -> None:
        clock = [NOW]

        class WindowClosesAfterConnect(HttpReplyBackend):
            async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
                stream = await super().open_tcp(permit, connect_timeout)
                clock[0] = WINDOW_END + timedelta(seconds=1)
                return stream

        backend = WindowClosesAfterConnect(BARE_400)
        loaded = load(INCLUDE, EXCLUDE)
        guard = ScopeGuard(loaded.engagement, loaded.sha256, clock=lambda: clock[0])
        with pytest.raises(OutOfScopeError) as excinfo:
            await tls_scanner(backend, guard).scan_host(target("10.20.0.5"), parse_ports("443"))
        assert excinfo.value.decision.reason is Reason.DENIED_WINDOW_ENDED
        assert backend.tls_handshakes == []

    async def test_window_closing_after_the_request_stops_before_the_handshake(self) -> None:
        clock = [NOW]

        def close_window() -> None:
            clock[0] = WINDOW_END + timedelta(seconds=1)

        backend = HttpReplyBackend(BARE_400, after_request=close_window)
        loaded = load(INCLUDE, EXCLUDE)
        guard = ScopeGuard(loaded.engagement, loaded.sha256, clock=lambda: clock[0])
        with pytest.raises(OutOfScopeError) as excinfo:
            await tls_scanner(backend, guard).scan_host(target("10.20.0.5"), parse_ports("8080"))
        assert excinfo.value.decision.reason is Reason.DENIED_WINDOW_ENDED
        assert backend.tcp_connects == [("10.20.0.5", WEB_PORT)]
        assert backend.tls_handshakes == []
