"""The callback listener of the intrusive web probes (SSRF, remote inclusion).

The second listener in Sussus, after the web UI's. It exists only while a
web target's intrusive probes run, on the scanner's own address on the route
to the target (or ``web.callback.address``), on an ephemeral port unless
``web.callback.port`` names one. One listener per address is shared by the
targets that run at the same time and closed when the last one is done.

It serves nothing but a fixed text: ``GET /<marker>`` gets ``ok`` and
``GET /<marker>.txt`` gets ``<marker>-rfi-ok`` (inert, no ``<?php``), and only
for a marker a probe announced with ``expect``. Anything else gets a 404 or
400 and is not read past 1 KiB or 5 seconds. At most 200 connections are
open at once, and one source address is served at most 50 times over the
listener's life, so a hostile host cannot use up the listener for the
others. Each connection is one audit record: ``web_callback`` (listener,
source address, marker, known, status) when served, ``web_callback_refused``
(listener, source, reason) when not, the latter for the first 100 refusals
only; ``refused`` counts them all, and the web stage reports it, because a
refused callback may be a missed finding. A raw path is never recorded.

With ``address: auto`` the listener takes the scanner's address on the route
to the target, and refuses (``CallbackError``) when that address is not a
global one but the target's is: behind NAT the target would be sent to fetch
a private address inside its own network.

Only the composition root creates a ``CallbackPool``; web code sees the
``sussus.web.intrusive.Callback`` protocol.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sussus.net.guarded import GuardedNet

MAX_CONNECTIONS = 200  # open at the same time
MAX_PER_SOURCE = 50  # served per source address over a listener's life
MAX_REFUSAL_RECORDS = 100
MAX_REQUEST = 1024  # bytes of request line and headers read
IDLE_SECONDS = 5.0
_PATH = re.compile(r"/(sus[a-z2-7]{10})(\.txt)?")


class CallbackError(OSError):
    """No listener could be set up (no route, address in use, ...)."""


def route_source(target: str) -> str:
    """This machine's address on the route to ``target``. A UDP ``connect``
    only picks a route; no packet is sent."""
    address = ipaddress.ip_address(target)
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.connect((str(address), 9))
            return str(probe.getsockname()[0])
    except OSError as exc:
        raise CallbackError(f"no route to {target}: {exc.strerror or exc}") from exc


def auto_address(target: str) -> str:
    """The listener address for ``target`` with ``address: auto``."""
    source = route_source(target)
    if ipaddress.ip_address(target).is_global and not ipaddress.ip_address(source).is_global:
        raise CallbackError(
            f"this scanner's address on the route to {target} is {source}, which a public "
            "target cannot reach (NAT); set web.callback.address"
        )
    return source


class CallbackListener:
    def __init__(self, net: GuardedNet, address: str, port: int = 0) -> None:
        self._net = net
        self.address = str(ipaddress.ip_address(address))
        self._port = port
        self._server: asyncio.Server | None = None
        self._bound = 0
        self._events: dict[str, asyncio.Event] = {}
        self._sources: dict[str, str] = {}
        self._served: dict[str, int] = {}
        self._active = 0
        self.connections = 0
        self.refused = 0

    @property
    def port(self) -> int:
        """The bound port, fixed at start (it outlives ``close``)."""
        if not self._bound:
            raise RuntimeError("the listener is not started")
        return self._bound

    @property
    def base(self) -> str:
        host = f"[{self.address}]" if ":" in self.address else self.address
        return f"http://{host}:{self.port}/"

    async def start(self) -> None:
        try:
            self._server = await asyncio.start_server(
                self._serve, host=self.address, port=self._port, limit=MAX_REQUEST
            )
        except OSError as exc:
            raise CallbackError(
                f"cannot listen on {self.address}:{self._port}: {exc.strerror or exc}"
            ) from exc
        self._bound = int(self._server.sockets[0].getsockname()[1])
        self._net.audit("web_callback_listening", {"listener": self.base})

    async def close(self) -> None:
        if self._server is None:
            return
        listener = self.base
        self._server.close()
        await self._server.wait_closed()
        self._server = None
        self._net.audit(
            "web_callback_closed",
            {"listener": listener, "connections": self.connections, "refused": self.refused},
        )

    # -- the probe side (sussus.web.intrusive.Callback) ------------------------------------

    def url(self, marker: str, suffix: str = "") -> str:
        return f"{self.base}{marker}{suffix}"

    def answer(self, marker: str) -> str:
        return f"{marker}-rfi-ok"

    def expect(self, marker: str) -> None:
        if not _PATH.fullmatch(f"/{marker}"):
            raise ValueError("not a marker")
        self._events.setdefault(marker, asyncio.Event())

    async def wait_for(self, marker: str, seconds: float) -> str | None:
        event = self._events.get(marker)
        if event is None:
            return None
        try:
            async with asyncio.timeout(seconds):
                await event.wait()
        except TimeoutError:
            return None
        return self._sources.get(marker)

    # -- the network side -----------------------------------------------------------------

    def _refuse(self, source: str, reason: str) -> None:
        self.refused += 1
        if self.refused <= MAX_REFUSAL_RECORDS:
            self._net.audit(
                "web_callback_refused", {"listener": self.base, "source": source, "reason": reason}
            )

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        source = str(peer[0]) if peer else ""
        if self._active >= MAX_CONNECTIONS:
            self._refuse(source, "too_many_open")
            writer.close()
            return
        if self._served.get(source, 0) >= MAX_PER_SOURCE:
            self._refuse(source, "source_limit")
            writer.close()
            return
        self._active += 1
        self._served[source] = self._served.get(source, 0) + 1
        self.connections += 1
        try:
            status, body, marker = await self._read(reader)
            known = marker in self._events
            if status == 200 and not known:
                status, body = 404, b"not found\n"
            if status == 200:
                self._sources.setdefault(marker, source)
                self._events[marker].set()
            self._net.audit(
                "web_callback",
                {
                    "listener": self.base,
                    "source": source,
                    "marker": marker,
                    "known": known,
                    "status": status,
                },
            )
            if status:
                head = (
                    f"HTTP/1.0 {status} {'OK' if status == 200 else 'Error'}\r\n"
                    f"Content-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
                    "Connection: close\r\n\r\n"
                )
                writer.write(head.encode() + body)
                async with asyncio.timeout(IDLE_SECONDS):
                    await writer.drain()
        except (OSError, TimeoutError):
            pass
        finally:
            self._active -= 1
            writer.close()

    async def _read(self, reader: asyncio.StreamReader) -> tuple[int, bytes, str]:
        """(status, body, marker): 0 when nothing should be answered."""
        total = 0
        lines: list[bytes] = []
        try:
            async with asyncio.timeout(IDLE_SECONDS):
                while True:
                    line = await reader.readline()
                    total += len(line)
                    if not line or total > MAX_REQUEST:
                        return 0, b"", ""
                    lines.append(line)
                    if line in (b"\r\n", b"\n"):
                        break
        except (OSError, TimeoutError, ValueError, asyncio.LimitOverrunError):
            # A reset or a broken request: still one audit record (status 0).
            return 0, b"", ""
        parts = lines[0].decode("latin-1").split()
        if len(parts) != 3 or parts[0] != "GET" or not parts[2].startswith("HTTP/1."):
            return 400, b"bad request\n", ""
        match = _PATH.fullmatch(parts[1])
        if match is None:
            return 404, b"not found\n", ""
        marker = match.group(1)
        body = self.answer(marker) if match.group(2) else "ok"
        return 200, (body + "\n").encode(), marker


class CallbackPool:
    """One listener per local address, shared while targets use it."""

    def __init__(self, net: GuardedNet, *, address: str = "auto", port: int = 0) -> None:
        self._net = net
        self._address = address
        self._port = port
        self._locks: dict[str, asyncio.Lock] = {}
        self._open: dict[str, tuple[CallbackListener, int]] = {}
        self._closing: dict[str, asyncio.Future[None]] = {}

    @asynccontextmanager
    async def open(self, target: str) -> AsyncIterator[CallbackListener]:
        """The listener for ``target``; raises ``CallbackError`` without one."""
        address = auto_address(target) if self._address == "auto" else self._address
        # One lock per address: a slow close on one address never holds up another.
        async with self._locks.setdefault(address, asyncio.Lock()):
            closing = self._closing.get(address)
            if closing is not None:
                await asyncio.shield(closing)  # its port may be the one we bind
            listener, users = self._open.get(address, (None, 0))
            if listener is None:
                listener = CallbackListener(self._net, address, self._port)
                await listener.start()
            self._open[address] = (listener, users + 1)
        try:
            yield listener
        finally:
            # No await before the bookkeeping is done, so a second cancellation
            # cannot skip it; the close runs as its own task, shielded from it.
            listener, users = self._open[address]
            if users <= 1:
                del self._open[address]
                task = asyncio.ensure_future(listener.close())
                self._closing[address] = task
                task.add_done_callback(lambda _: self._closing.pop(address, None))
                await asyncio.shield(task)
            else:
                self._open[address] = (listener, users - 1)
