"""Rate limiting, per-host concurrency and backoff.

Three mechanisms keep the scanner gentle:

* a global token bucket (total requests per second),
* a token bucket and a semaphore per host,
* a per-host circuit breaker that backs off exponentially after consecutive
  failures and finally gives up on the host instead of hammering it.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass

type Clock = Callable[[], float]
type Sleep = Callable[[float], Awaitable[None]]


class HostDegradedError(Exception):
    """The host failed too often; remaining work for it is skipped."""


class TokenBucket:
    def __init__(
        self,
        rate: float,
        burst: float | None = None,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        self._rate = rate
        self._capacity = max(1.0, burst if burst is not None else rate)
        self._tokens = self._capacity
        self._clock = clock
        self._sleep = sleep
        self._updated = clock()
        self._lock = asyncio.Lock()

    def _refill(self) -> None:
        now = self._clock()
        self._tokens = min(self._capacity, self._tokens + (now - self._updated) * self._rate)
        self._updated = now

    async def acquire(self) -> None:
        # Waiters queue on the lock, so tokens are handed out in arrival order.
        async with self._lock:
            self._refill()
            while self._tokens < 1.0:
                await self._sleep((1.0 - self._tokens) / self._rate)
                self._refill()
            self._tokens -= 1.0


@dataclass(slots=True)
class _HostState:
    bucket: TokenBucket
    semaphore: asyncio.Semaphore
    failures: int = 0
    trips: int = 0
    open_until: float = 0.0
    degraded: bool = False


class RateLimiter:
    def __init__(
        self,
        *,
        global_rps: float,
        per_host_rps: float,
        per_host_concurrency: int,
        failure_threshold: int = 3,
        backoff_base_s: float = 2.0,
        backoff_max_s: float = 60.0,
        max_trips: int = 3,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self._clock = clock
        self._sleep = sleep
        self._global = TokenBucket(global_rps, clock=clock, sleep=sleep)
        self._per_host_rps = per_host_rps
        self._per_host_concurrency = per_host_concurrency
        self._failure_threshold = failure_threshold
        self._backoff_base = backoff_base_s
        self._backoff_max = backoff_max_s
        self._max_trips = max_trips
        self._hosts: dict[str, _HostState] = {}

    def _state(self, host: str) -> _HostState:
        state = self._hosts.get(host)
        if state is None:
            state = _HostState(
                bucket=TokenBucket(self._per_host_rps, clock=self._clock, sleep=self._sleep),
                semaphore=asyncio.Semaphore(self._per_host_concurrency),
            )
            self._hosts[host] = state
        return state

    def is_degraded(self, host: str) -> bool:
        return self._state(host).degraded

    @asynccontextmanager
    async def slot(self, host: str) -> AsyncIterator[None]:
        """Wait for permission to send one request to ``host``."""
        state = self._state(host)
        if state.degraded:
            raise HostDegradedError(host)
        async with state.semaphore:
            remaining = state.open_until - self._clock()
            if remaining > 0:
                await self._sleep(remaining)
            if state.degraded:
                raise HostDegradedError(host)
            await state.bucket.acquire()
            await self._global.acquire()
            yield

    def record_success(self, host: str) -> None:
        state = self._state(host)
        state.failures = 0

    def record_failure(self, host: str) -> None:
        """Count a timeout/reset. Trips the breaker after consecutive failures."""
        state = self._state(host)
        state.failures += 1
        if state.failures < self._failure_threshold:
            return
        state.failures = 0
        state.trips += 1
        if state.trips > self._max_trips:
            state.degraded = True
            return
        delay = min(self._backoff_max, self._backoff_base * 2 ** (state.trips - 1))
        state.open_until = self._clock() + delay
