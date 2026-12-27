"""Fallback discovery engine: a plain asyncio TCP connect scanner.

Used only when Nmap is not installed. It is deliberately modest, and what it
cannot do is stated in ``describe()`` and in host notes instead of being
papered over:

* a full TCP handshake per port (no SYN scan), TCP only,
* services are recognised from what they say first (see
  ``sussus.discovery.banners``), otherwise only named after the port number,
* TLS is only recognised on the ports that get one of the two probes below
  (see ``_detect_tls``); a TLS port elsewhere stays ``tls=False``,
* "top-N" is the first N ports of a curated list, not Nmap's frequency data.

Safety rules this module is built around:

* Every connection goes through ``GuardedNet.connect_tcp``, which authorises
  the address with the scope guard, applies the rate limiter and writes the
  audit record. There is no other way to reach the network from here.
* The scanner listens. It sends nothing at all, with two exceptions, both
  only to a silent port from a fixed set:
  - on a conventional plain-HTTP port (``PLAIN_HTTP_PORTS``), a single
    ``HEAD / HTTP/1.0`` request carrying the engagement User-Agent, and, when
    that is answered with a bare ``400``, one TLS handshake;
  - on a conventional HTTPS port (``TLS_HTTP_PORTS``), one TLS handshake.
  Handshakes go through ``GuardedNet.tls_handshake``, like every check's.
  Arbitrary bytes can upset fragile services, and raw-print ports put
  whatever they receive on paper.
* Everything read from a target is capped in size and bounded in time.

The ``GuardedNet`` this engine is given must carry a limiter made by
``port_scan_limiter`` (and the connect timeout from ``port_connect_timeout``).
The engagement's general limiter treats every unanswered connection as a
failing host and gives up on it after a few; behind a firewall that drops
packets, most ports are unanswered, and the scan would end after a dozen
ports. It would say so (``complete=False`` and a note), but it would not be
a port scan.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections.abc import Callable, Collection, Coroutine, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Final, Literal

from sussus.discovery.banners import (
    MAX_HTTP_HEAD_BYTES,
    http_summary,
    identify,
    is_bad_request,
    plain_http_refusal,
    sanitize_banner,
)
from sussus.discovery.base import PortProgress, ScanTarget
from sussus.discovery.cpe import service_cpes
from sussus.discovery.models import Host, Service
from sussus.discovery.ports import (
    COMMON_TCP_PORTS,
    NEVER_SEND_PORTS,
    PLAIN_HTTP_PORTS,
    TLS_HTTP_PORTS,
    resolve_ports,
)
from sussus.engagement.models import Limits
from sussus.net.guarded import GuardedNet
from sussus.ratelimit.limiter import Clock, HostDegradedError, RateLimiter, Sleep, TokenBucket
from sussus.scan.plan import PortSpec, port_rate_per_host
from sussus.scope.guard import PERMIT_TTL, PermitError

# The label on every audit record this engine causes.
CHECK: Final = "connect-scan"

# Tried in order during host discovery until one port gives a decisive answer.
DISCOVERY_PORTS: Final[tuple[int, ...]] = (22, 80, 443, 445, 3389, 135, 139, 21, 23, 25, 53, 8080)

# Sockets held open to one host at the same time (connecting or waiting for a
# banner). The rate limiter below this caps the connection rate; this caps
# how many half-idle connections a small device has to hold.
MAX_PORT_WORKERS: Final = 8

# Longest wait for a greeting. Servers that greet do so at once; a longer
# wait would mostly be spent on ports that never speak first.
BANNER_WAIT_S: Final = 2.0
HTTP_WAIT_S: Final = 5.0
MAX_BANNER_BYTES: Final = 1024
_CLOSE_WAIT_S: Final = 1.0

# Longest wait for one port to answer. The general connect timeout is sized
# for services that are known to listen; here most probes of a filtered host
# run into it, eight at a time. Three seconds leaves room for the first
# retransmission of a lost SYN (after one second on Linux), and for the
# roughly two seconds a Windows client takes to report a refused connection.
PORT_CONNECT_TIMEOUT_S: Final = 3.0

# More consecutive failures than any port list has ports, so the breaker of
# the port-scan limiter never trips (see ``port_scan_limiter``).
_BREAKER_OFF: Final = 65_536

# Tries per probe when the scope permit expires in the rate limiter's queue.
_PERMIT_ATTEMPTS: Final = 2

_SAFE_HOSTNAME: Final = re.compile(r"[A-Za-z0-9._-]{1,253}")
_MAX_USER_AGENT_CHARS: Final = 512

type _Outcome = Literal["open", "closed", "filtered"]


def port_scan_limiter(
    limits: Limits,
    *,
    port_rate: float = 0.0,
    clock: Clock = time.monotonic,
    sleep: Sleep = asyncio.sleep,
) -> RateLimiter:
    """The rate limiter for the ``GuardedNet`` that a ``ConnectScanner`` uses.

    Port scanning has its own budget in the engagement file
    (``port_scan_pps``, shared by the hosts scanned in parallel, the same
    split the Nmap engine makes), and it needs a different idea of failure:
    an unanswered port is a result ("filtered"), not a host in trouble. The
    circuit breaker is therefore effectively off. What keeps the scan gentle
    instead is that the work is bounded up front: every port is tried once
    and never retried, at no more than the budgeted rate, with at most
    ``MAX_PORT_WORKERS`` connections to a host, inside the host timeout.

    ``port_rate`` is the plan's share per host (``ScanPlan.port_rate``: the
    budget over the hosts that can be scanned at once); 0 splits it over
    ``max_hosts_parallel``. It holds during discovery; after that
    ``ConnectScanner.share_port_budget`` splits the budget over the hosts
    that are up, which is why this limiter is adjustable.

    Only the composition root can build the ``GuardedNet`` itself, because
    that takes the raw backend.
    """
    return RateLimiter(
        global_rps=limits.port_scan_pps,
        per_host_rps=port_rate or limits.port_scan_pps / limits.max_hosts_parallel,
        per_host_concurrency=MAX_PORT_WORKERS,
        failure_threshold=_BREAKER_OFF,
        adjustable=True,
        clock=clock,
        sleep=sleep,
    )


def port_connect_timeout(limits: Limits) -> float:
    """The connect timeout for the ``GuardedNet`` that a ``ConnectScanner`` uses."""
    return min(limits.connect_timeout_s, PORT_CONNECT_TIMEOUT_S)


class _PermitOutlivedError(Exception):
    """A probe was not sent: its scope permit expired in the limiter queue, twice."""


@dataclass(slots=True)
class _Sweep:
    """Running result of the port sweep of one host."""

    services: list[Service] = field(default_factory=list)
    checked: int = 0
    closed: int = 0
    filtered: int = 0
    # Why the sweep was given up before the last port, when it was.
    stopped: str = ""
    total: int = 0
    progress: PortProgress | None = None

    def report(self) -> None:
        if self.progress is not None:
            self.progress(self.checked, self.total)


async def _close(writer: asyncio.StreamWriter) -> None:
    writer.close()
    # A peer that never acknowledges the close must not hold the scan up, and
    # a reset while closing is not an error worth reporting.
    with contextlib.suppress(OSError, TimeoutError):
        async with asyncio.timeout(_CLOSE_WAIT_S):
            await writer.wait_closed()


async def _run_workers(count: int, make: Callable[[], Coroutine[None, None, None]]) -> None:
    """Run ``count`` workers to completion.

    The first exception stops all of them and is re-raised unchanged (not
    wrapped in an ExceptionGroup), because the runner relies on catching
    ``OutOfScopeError`` itself. Workers are always cancelled and awaited on
    the way out so that no connection outlives the call.
    """
    tasks = [asyncio.create_task(make()) for _ in range(count)]
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


class ConnectScanner:
    """The ``Scanner`` implementation used when Nmap is missing."""

    engine: Literal["nmap", "connect"] = "connect"

    def __init__(
        self,
        net: GuardedNet,
        limits: Limits,
        user_agent: str,
        *,
        http_ports: Collection[int] = PLAIN_HTTP_PORTS,
        tls_ports: Collection[int] = TLS_HTTP_PORTS,
        discovery_ports: Sequence[int] = DISCOVERY_PORTS,
    ) -> None:
        if (
            not user_agent
            or len(user_agent) > _MAX_USER_AGENT_CHARS
            or not user_agent.isprintable()
        ):
            # A line break here would let the configured value inject extra
            # header lines into the one request this engine sends.
            raise ValueError("user agent must be a short, printable, single-line string")
        forbidden = NEVER_SEND_PORTS & (frozenset(http_ports) | frozenset(tls_ports))
        if forbidden:
            raise ValueError(f"ports that must never be written to: {sorted(forbidden)}")
        self._net = net
        self.tcp_ports = ""
        self._limits = limits
        self._user_agent = user_agent
        self._http_ports = frozenset(http_ports)
        self._tls_ports = frozenset(tls_ports)
        self._discovery_ports = tuple(discovery_ports)
        self._banner_wait = min(limits.read_timeout_s, BANNER_WAIT_S)
        self._http_wait = min(limits.read_timeout_s, HTTP_WAIT_S)
        # The engagement's port-scan budget (probes per second over all
        # hosts) is enforced here as well as by the limiter inside the net
        # layer, so the budget holds whichever limiter that layer was given.
        self._pace = TokenBucket(limits.port_scan_pps, burst=max(1.0, limits.port_scan_pps / 10))
        self._last_port_count: int | None = None

    def describe(self) -> str:
        count = (
            f"{self._last_port_count} ports"
            if self._last_port_count is not None
            else f"up to {len(COMMON_TCP_PORTS)} ports"
        )
        return (
            f"asyncio TCP connect scan of {count} with passive banner identification "
            "and one HTTP HEAD request on silent plain-HTTP ports, one TLS handshake on "
            "silent HTTPS ports "
            "(fallback engine for when Nmap is not installed: TLS is recognised only on "
            "those ports; no UDP, no OS detection; "
            f"'top-N' means the first N of a curated list of {len(COMMON_TCP_PORTS)} ports, "
            "not Nmap's frequency data)"
        )

    # --- host discovery ------------------------------------------------------

    async def discover(self, targets: Sequence[ScanTarget]) -> dict[str, str]:
        """Find which targets answer on TCP.

        A host is up when any discovery port accepts ("syn-ack") or refuses
        ("conn-refused") a connection. A host that answers on none of them is
        not returned; it may still be up behind a filter that drops
        everything, which this engine cannot tell apart from a dead address.

        Out-of-scope targets are never skipped silently: every target is
        authorised before the first packet is sent, and one target outside
        scope (or a closed time window) raises ``OutOfScopeError`` with no
        traffic sent to any target. The runner only passes planned, in-scope
        targets, so such a target means the plan and the scope disagree, and
        stopping is the safe answer.
        """
        unique: dict[str, ScanTarget] = {}
        for target in targets:
            unique.setdefault(str(target.address), target)
        for target in unique.values():
            self._net.authorize(target.address, None, hostname=target.hostname)

        up: dict[str, str] = {}
        queue = iter(unique.items())

        async def worker() -> None:
            for address, target in queue:
                reason = await self._probe_host(target)
                if reason is not None:
                    up[address] = reason

        await _run_workers(min(self._limits.max_hosts_parallel, len(unique)), worker)
        self._net.audit(
            "connect_discovery",
            {"check": CHECK, "targets": len(unique), "up": len(up), "ports": self._discovery_ports},
        )
        return up

    async def _probe_host(self, target: ScanTarget) -> str | None:
        for port in self._discovery_ports:
            try:
                _, writer = await self._connect(target, port)
            except ConnectionRefusedError:
                return "conn-refused"
            except HostDegradedError:
                # The circuit breaker gave up on this address after repeated
                # timeouts. More probes would be exactly the hammering the
                # breaker exists to prevent.
                self._net.audit(
                    "connect_discovery_stopped",
                    {"ip": str(target.address), "check": CHECK, "reason": "host degraded"},
                )
                return None
            except _PermitOutlivedError:
                # Not an answer from the host and not a reason to fail the
                # whole discovery: this host stays unconfirmed, on record.
                self._net.audit(
                    "connect_discovery_stopped",
                    {
                        "ip": str(target.address),
                        "check": CHECK,
                        "reason": "scope permit expired in the rate limiter queue",
                    },
                )
                return None
            except OSError:
                # Timeout or unreachable on this port says nothing final: a
                # firewall may drop one port and answer on the next.
                continue
            await _close(writer)
            return "syn-ack"
        return None

    # --- port scan -----------------------------------------------------------

    def share_port_budget(self, hosts: int) -> float:
        rate = port_rate_per_host(self._limits, hosts, deferred=False)
        self._net.limiter.set_per_host_rps(rate)
        return rate

    async def scan_host(
        self, target: ScanTarget, ports: PortSpec, progress: PortProgress | None = None
    ) -> Host:
        port_list = resolve_ports(ports)
        if ports.top is not None:  # an explicit list is in the scan's plan already
            self.tcp_ports = ",".join(str(port) for port in port_list)
        self._last_port_count = len(port_list)
        address = str(target.address)
        # One scope decision before any worker starts: an out-of-scope target
        # or a closed window fails here, with nothing sent.
        self._net.authorize(target.address, None, hostname=target.hostname)

        sweep = _Sweep(total=len(port_list), progress=progress)
        sweep.report()
        queue = iter(port_list)
        timed_out = False
        try:
            async with asyncio.timeout(self._limits.host_timeout_s) as deadline:
                await _run_workers(
                    min(MAX_PORT_WORKERS, len(port_list)),
                    lambda: self._port_worker(target, queue, sweep),
                )
        except TimeoutError:
            if not deadline.expired():
                raise
            timed_out = True

        notes: list[str] = []
        if ports.top is not None and ports.top > len(COMMON_TCP_PORTS):
            notes.append(
                f"top-{ports.top} was requested, but the connect engine only has a curated "
                f"list of {len(COMMON_TCP_PORTS)} ports"
            )
        checked = f"{sweep.checked} of {len(port_list)} ports were checked"
        if sweep.stopped:
            notes.append(f"scan stopped early: {sweep.stopped}; {checked}")
        if timed_out:
            notes.append(
                f"scan stopped early: host timeout of {self._limits.host_timeout_s:g} s "
                f"reached; {checked}"
            )
        if sweep.services:
            up_reason = "syn-ack"
        elif sweep.closed:
            up_reason = "conn-refused"
        else:
            up_reason = ""
        complete = not (sweep.stopped or timed_out)
        self._net.audit(
            "connect_scan_host",
            {
                "ip": address,
                "check": CHECK,
                "ports": len(port_list),
                "checked": sweep.checked,
                "open": len(sweep.services),
                "closed": sweep.closed,
                "no_response": sweep.filtered,
                "complete": complete,
            },
        )
        return Host(
            address=address,
            hostnames=(target.hostname,) if target.hostname else (),
            services=tuple(sorted(sweep.services, key=lambda service: service.port)),
            engine="connect",
            up_reason=up_reason,
            complete=complete,
            note="; ".join(notes),
        )

    async def _port_worker(self, target: ScanTarget, queue: Iterator[int], sweep: _Sweep) -> None:
        for port in queue:
            if sweep.stopped:
                return
            try:
                outcome, service = await self._probe_port(target, port)
            except HostDegradedError:
                sweep.stopped = (
                    "the host stopped answering and was backed off by the circuit breaker"
                )
                return
            except _PermitOutlivedError:
                sweep.stopped = (
                    "probes waited for the rate limiter longer than a scope permit is valid "
                    f"({PERMIT_TTL.total_seconds():g} s) and were not sent"
                )
                return
            sweep.checked += 1
            sweep.report()
            if service is not None:
                sweep.services.append(service)
            elif outcome == "closed":
                sweep.closed += 1
            else:
                sweep.filtered += 1

    async def _probe_port(self, target: ScanTarget, port: int) -> tuple[_Outcome, Service | None]:
        try:
            reader, writer = await self._connect(target, port)
        except ConnectionRefusedError:
            return "closed", None
        except OSError:
            # Timeout, reset or unreachable: no answer that proves a listener.
            return "filtered", None
        try:
            banner, peer_closed = await self._read_banner(reader)
            silent = not banner and not peer_closed
            http_head: bytes | None = None
            if silent and port in self._http_ports:
                http_head = await self._http_head(reader, writer, target, port)
        finally:
            await _close(writer)
        tls = False
        if http_head:
            tls = await self._detect_tls(target, port, http_head)
        elif silent and port in self._tls_ports:
            tls = await self._handshake_decides(target, port, "silent HTTPS port")
        return "open", self._service(port, banner, http_head, tls=tls)

    async def _connect(
        self, target: ScanTarget, port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        await self._pace.acquire()
        for _ in range(_PERMIT_ATTEMPTS):
            try:
                return await self._net.connect_tcp(
                    target.address, port, hostname=target.hostname, check=CHECK
                )
            except PermitError:
                # The permit expired while this probe waited for the rate
                # limiter (permits are short-lived and never outlast the time
                # window). Asking again runs the full scope check: inside the
                # window it yields a fresh permit, outside it raises
                # OutOfScopeError, which is the signal the runner needs to
                # stop cleanly.
                continue
        # Expired again, so the queue is simply longer than a permit lives
        # and further tries would end the same way. One last scope check
        # tells a closed window (OutOfScopeError, raised here) from limits
        # that are too slow for this engine; the latter must not surface as
        # a permit error, which callers would take for a broken scan.
        self._net.authorize(target.address, port, hostname=target.hostname)
        raise _PermitOutlivedError(f"{target.address}:{port}")

    async def _read_banner(self, reader: asyncio.StreamReader) -> tuple[bytes, bool]:
        """What the server says unprompted, and whether it hung up on us."""
        try:
            async with asyncio.timeout(self._banner_wait):
                data = await reader.read(MAX_BANNER_BYTES)
        except TimeoutError:
            return b"", False
        except OSError:
            return b"", True
        return data, not data

    async def _http_head(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target: ScanTarget,
        port: int,
    ) -> bytes | None:
        """Send the one request this engine ever sends and read a bounded answer."""
        self._net.audit(
            "http_probe",
            {
                "ip": str(target.address),
                "port": port,
                "check": CHECK,
                "method": "HEAD",
                "path": "/",
            },
        )
        received = bytearray()
        try:
            async with asyncio.timeout(self._http_wait):
                writer.write(self._head_request(target, port))
                await writer.drain()
                while len(received) < MAX_HTTP_HEAD_BYTES and not (
                    # A 400 is read to its end (the server closes after it):
                    # its body may say that the port wanted TLS.
                    _headers_complete(received) and not is_bad_request(received)
                ):
                    chunk = await reader.read(MAX_HTTP_HEAD_BYTES - len(received))
                    if not chunk:
                        break
                    received += chunk
        except OSError:
            # Timeout or reset: whatever arrived before it is still evidence.
            pass
        return bytes(received) or None

    async def _detect_tls(self, target: ScanTarget, port: int, http_head: bytes) -> bool:
        """Whether the answer to plain HTTP shows that ``port`` speaks TLS.

        A known "plain HTTP sent to an HTTPS port" answer (Go, Apache mod_ssl,
        nginx with a body) is the server saying so: no further traffic. A bare
        ``400`` is what nginx sends to a HEAD request on its TLS port, but also
        what any HTTP server may say, so it is only believed when one TLS
        handshake to the port completes.
        """
        refusal = plain_http_refusal(http_head)
        if refusal is not None:
            self._audit_tls(target, port, True, f"plain HTTP refused ({refusal})")
            return True
        if is_bad_request(http_head):
            return await self._handshake_decides(target, port, "plain HTTP answered 400")
        return False

    async def _handshake_decides(self, target: ScanTarget, port: int, why: str) -> bool:
        """One TLS handshake settles whether ``port`` speaks TLS; audited."""
        tls = await self._tls_handshake(target, port)
        self._audit_tls(
            target, port, tls, f"{why}; TLS handshake " + ("completed" if tls else "failed")
        )
        return tls

    def _audit_tls(self, target: ScanTarget, port: int, tls: bool, evidence: str) -> None:
        self._net.audit(
            "tls_detect",
            {
                "ip": str(target.address),
                "port": port,
                "check": CHECK,
                "tls": tls,
                "evidence": evidence,
            },
        )

    async def _tls_handshake(self, target: ScanTarget, port: int) -> bool:
        """One TLS handshake to ``port``; True when it completed."""
        await self._pace.acquire()
        for _ in range(_PERMIT_ATTEMPTS):
            try:
                await self._net.tls_handshake(
                    target.address,
                    port,
                    hostname=target.hostname,
                    check=CHECK,
                    handshake_timeout=self._http_wait,
                )
            except PermitError:
                # Expired in the limiter queue, as in ``_connect``.
                continue
            except OSError:
                # Refused, reset, timed out or not TLS (ssl.SSLError is an
                # OSError): no TLS was seen.
                return False
            return True
        # As in ``_connect``: a closed window must still surface as
        # OutOfScopeError; otherwise the port is simply left unconfirmed.
        self._net.authorize(target.address, port, hostname=target.hostname)
        return False

    def _head_request(self, target: ScanTarget, port: int) -> bytes:
        address = target.address
        host = f"[{address}]" if address.version == 6 else str(address)
        # The hostname goes into a header line, so it is only used when it
        # cannot contain anything but hostname characters.
        if target.hostname and _SAFE_HOSTNAME.fullmatch(target.hostname):
            host = target.hostname
        if port != 80:
            host = f"{host}:{port}"
        request = (
            "HEAD / HTTP/1.0\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: {self._user_agent}\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n"
            "\r\n"
        )
        return request.encode("utf-8")

    def _service(
        self, port: int, banner: bytes, http_head: bytes | None, *, tls: bool = False
    ) -> Service:
        found = identify(port, banner, http_head)
        if banner:
            text = sanitize_banner(banner)
        elif http_head:
            text = http_summary(http_head)
        else:
            text = ""
        return Service(
            port=port,
            proto="tcp",
            state="open",
            name=found.name,
            product=found.product,
            version=found.version,
            extra_info=found.extra_info,
            os_hint=found.os_hint,
            banner=text,
            # Only from the HEAD answer or a handshake; see ``_probe_port``.
            tls=tls,
            cpe23=service_cpes((), found.product, found.version) if found.product else (),
            detection=found.detection,
            confidence=found.confidence,
        )


def _headers_complete(received: bytearray) -> bool:
    return b"\r\n\r\n" in received or b"\n\n" in received
