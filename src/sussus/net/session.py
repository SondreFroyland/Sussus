"""A bounded TCP conversation for checks, and the result of a TLS handshake.

Checks talk to a service through a :class:`TcpSession` that ``GuardedNet``
opens after the scope and rate-limit checks. Every read has a timeout and a
size cap, and the whole session has a total cap: a hostile service cannot
make a check hang or eat memory.
"""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass

DEFAULT_READ_TIMEOUT = 5.0
MAX_SESSION_BYTES = 1024 * 1024
MAX_READ = 256 * 1024


@dataclass(frozen=True, slots=True)
class TlsResult:
    """What a completed TLS handshake showed. ``cert_der`` is the leaf certificate."""

    version: str  # as OpenSSL names it, e.g. "TLSv1.3"
    cipher: str
    bits: int
    cert_der: bytes | None


class TcpSession:
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        read_timeout: float = DEFAULT_READ_TIMEOUT,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._timeout = read_timeout
        self.sent = 0
        self.received = 0
        # Whether the last read stopped because its time ran out. A short answer looks
        # the same when the peer closed the connection, which is an answer; silence is not.
        self.timed_out = False

    def _budget(self, wanted: int) -> int:
        self.timed_out = False
        if not 1 <= wanted <= MAX_READ:
            raise ValueError(f"read size must be between 1 and {MAX_READ}")
        return min(wanted, MAX_SESSION_BYTES - self.received)

    def _count(self, data: bytes) -> bytes:
        self.received += len(data)
        return data

    async def send(self, data: bytes) -> None:
        self._writer.write(data)
        async with asyncio.timeout(self._timeout):
            await self._writer.drain()
        self.sent += len(data)

    async def read(self, max_bytes: int = 4096, *, wait: float | None = None) -> bytes:
        """Whatever arrives first, up to ``max_bytes``. ``b""`` on EOF or timeout
        (``timed_out`` tells which)."""
        budget = self._budget(max_bytes)
        if budget <= 0:
            return b""
        try:
            async with asyncio.timeout(wait or self._timeout):
                return self._count(await self._reader.read(budget))
        except TimeoutError:
            self.timed_out = True
            return b""

    async def read_exactly(self, count: int, *, wait: float | None = None) -> bytes:
        """``count`` bytes, or fewer if the peer stops sending (EOF or timeout;
        ``timed_out`` tells which)."""
        budget = self._budget(count)
        data = bytearray()
        try:
            async with asyncio.timeout(wait or self._timeout):
                while len(data) < budget:
                    chunk = await self._reader.read(budget - len(data))
                    if not chunk:
                        break
                    data += chunk
        except TimeoutError:
            self.timed_out = True
        except ConnectionResetError:
            if not data:
                raise
            # What arrived before the reset is still the answer.
        return self._count(bytes(data))

    async def read_until(
        self, marker: bytes, max_bytes: int = 65536, *, wait: float | None = None
    ) -> bytes:
        """Read until ``marker`` (included), ``max_bytes``, EOF or timeout."""
        budget = self._budget(max_bytes)
        data = bytearray()
        try:
            async with asyncio.timeout(wait or self._timeout):
                while len(data) < budget and marker not in data:
                    chunk = await self._reader.read(min(4096, budget - len(data)))
                    if not chunk:
                        break
                    data += chunk
        except TimeoutError:
            self.timed_out = True
        except ConnectionResetError:
            if not data:
                raise
            # What arrived before the reset is still the answer.
        return self._count(bytes(data))

    async def close(self) -> None:
        self._writer.close()
        with contextlib.suppress(OSError, TimeoutError):
            async with asyncio.timeout(2):
                await self._writer.wait_closed()
