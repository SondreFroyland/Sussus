"""Rate limiting, per-host concurrency and backoff.

Three mechanisms keep the scanner gentle:

* a global token bucket (total requests per second),
* a token bucket and a semaphore per host,
* a per-host circuit breaker that backs off exponentially after consecutive
  failures and finally gives up on the host instead of hammering it.

Guarantees of ``RateLimiter`` (each has a test in ``tests/unit/test_ratelimit.py``):

* Strict spacing. Both buckets hold a single token, so two requests are never
  released less than ``1 / global_rps`` apart, and two requests to one host never
  less than ``1 / per_host_rps`` apart. There is no start-up burst and no burst
  after an idle period. The per-host spacing is measured between the moments the
  requests are actually released, so it also holds while requests queue for the
  global bucket.
* A slot is only handed out while the breaker is closed. The breaker is checked
  last, after every wait, with no suspension point between the check and the
  moment the caller may send.
* One batch, one step. The breaker moves at most one backoff level per group of
  requests that were in flight together: an outcome reported for a request that
  was released before the most recent trip is ignored, because the breaker has
  already reacted to that episode. Reaching the next level takes
  ``failure_threshold`` failures among requests released after the backoff.
"""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

type Clock = Callable[[], float]
type Sleep = Callable[[float], Awaitable[None]]

# Waits shorter than this are treated as over: a nanosecond is far below any
# rate we enforce, and it keeps float rounding from producing endless tiny sleeps.
_TIME_TOLERANCE_S = 1e-9


def _remaining(deadline: float, now: float) -> float:
    """Seconds still to wait for ``deadline``; 0.0 when it has been reached.

    ``now + (deadline - now)`` can land one float step short of ``deadline``.
    Comparing the two directly would then ask for a sleep too small to move the
    clock at all, so the wait is considered over within a small tolerance.
    """
    remaining = deadline - now
    tolerance = max(_TIME_TOLERANCE_S, 4 * math.ulp(max(abs(deadline), abs(now))))
    return remaining if remaining > tolerance else 0.0


class HostDegradedError(Exception):
    """The host failed too often; remaining work for it is skipped."""


class TokenBucket:
    """Token bucket that hands out one token per ``1 / rate`` seconds.

    ``burst`` is the bucket size. The default of one token means strict spacing:
    nothing is saved up while the bucket is idle. A larger burst must be asked
    for explicitly.

    A rate of ``math.inf`` never waits. It exists for tests that are not about
    pacing; rates from an engagement file are bounded by the engagement model.
    """

    def __init__(
        self,
        rate: float,
        burst: float = 1.0,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        # Written so that NaN is refused too: every comparison with NaN is false,
        # and a NaN interval would make each wait look finished (no limit at all).
        if not rate > 0:
            raise ValueError("rate must be positive")
        if not math.isfinite(burst):
            raise ValueError("burst must be finite")
        self._interval = 1.0 / rate
        # How far ahead of the steady schedule a request may run: a full bucket
        # of ``burst`` tokens lets ``burst - 1`` extra requests through at once.
        self._slack = (max(1.0, burst) - 1.0) * self._interval
        self._clock = clock
        self._sleep = sleep
        # Time at which the bucket is full again. Tracking a due time instead of
        # a fractional token count means there is no accumulated float to compare
        # against 1.0, which is what used to make ``acquire`` spin.
        self._full_at = clock()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        # Waiters queue on the lock, so tokens are handed out in arrival order.
        async with self._lock:
            while True:
                now = self._clock()
                wait = _remaining(self._full_at - self._slack, now)
                if wait <= 0.0:
                    break
                # Re-read the clock after sleeping instead of trusting the sleep:
                # timers may fire early, and a token must never be handed out early.
                await self._sleep(wait)
            self._full_at = max(self._full_at, now) + self._interval

    def set_rate(self, rate: float) -> None:
        """Hand out tokens at ``rate`` from now on. A token already due stays due."""
        if not rate > 0:
            raise ValueError("rate must be positive")
        interval = 1.0 / rate
        self._slack *= interval / self._interval if self._interval else 0.0
        self._interval = interval

    def restart(self) -> None:
        """Empty the bucket: the next token is due one full interval from now."""
        self._full_at = self._clock() + self._interval + self._slack


@dataclass(slots=True)
class _HostState:
    bucket: TokenBucket
    semaphore: asyncio.Semaphore
    # Serialises the token waits of one host, see ``RateLimiter._take_tokens``.
    pace: asyncio.Lock = field(default_factory=asyncio.Lock)
    failures: int = 0
    trips: int = 0
    open_until: float = 0.0
    degraded: bool = False


@dataclass(frozen=True, slots=True)
class _Ticket:
    """Identifies the slot a task is in: the host and the breaker level at release."""

    host: str
    trips: int


# The slot the current task holds. ``record_failure``/``record_success`` are called
# with a host name only, so this is how an outcome is matched to its request.
_current_ticket: ContextVar[_Ticket | None] = ContextVar("sussus_ratelimit_ticket", default=None)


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
        adjustable: bool = False,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self._adjustable = adjustable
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

    def set_per_host_rps(self, rate: float) -> None:
        """Change the rate per host, for hosts already contacted too.

        Only for a limiter built with ``adjustable=True`` (the port scan's,
        whose share per host depends on how many hosts are up). The limiter
        for checks and web requests keeps the engagement's ``per_host_rps``.
        """
        if not self._adjustable:
            raise ValueError("this limiter's rate per host is fixed")
        for state in self._hosts.values():
            state.bucket.set_rate(rate)
        self._per_host_rps = rate

    def is_degraded(self, host: str) -> bool:
        return self._state(host).degraded

    def _breaker_closed(self, state: _HostState) -> bool:
        return not state.degraded and _remaining(state.open_until, self._clock()) <= 0.0

    async def _take_tokens(self, state: _HostState) -> None:
        """Wait for a host token and a global token, in that order.

        Returns early, without both tokens, once the breaker is no longer closed:
        the caller checks the breaker again anyway, and there is no point in
        queueing (or spending global tokens) for a host that must not be contacted.
        """
        # One request per host at a time: without the lock, several requests would
        # take their host tokens 1/per_host_rps apart, queue for the global bucket
        # and then leave it almost together.
        async with state.pace:
            if not self._breaker_closed(state):
                return
            await state.bucket.acquire()
            if not self._breaker_closed(state):
                return
            await self._global.acquire()
            # Count the host interval from now, the moment of release, not from
            # when the host token was taken before the wait for the global bucket.
            state.bucket.restart()

    @asynccontextmanager
    async def slot(self, host: str) -> AsyncIterator[None]:
        """Wait for permission to send one request to ``host``.

        Raises ``HostDegradedError`` if the host is, or becomes while waiting,
        degraded. Report the outcome with ``record_success``/``record_failure``
        from inside the ``async with`` block.
        """
        state = self._state(host)
        if state.degraded:
            raise HostDegradedError(host)
        async with state.semaphore:
            while True:
                if state.degraded:
                    raise HostDegradedError(host)
                backoff = _remaining(state.open_until, self._clock())
                if backoff > 0.0:
                    await self._sleep(backoff)
                    continue  # re-read: the breaker may have tripped again meanwhile
                await self._take_tokens(state)
                # Final check. Nothing below suspends before the caller runs, so
                # the breaker cannot change between this check and the request.
                # Tokens taken in vain are lost, which only makes us slower.
                if self._breaker_closed(state):
                    break
            previous = _current_ticket.get()
            _current_ticket.set(_Ticket(host, state.trips))
            try:
                yield
            finally:
                _current_ticket.set(previous)

    def _is_stale(self, host: str, state: _HostState) -> bool:
        """True if the caller's request was released before the latest trip.

        A call from outside any slot for ``host`` cannot be matched to a request
        and is counted: when in doubt the breaker moves towards backing off.
        """
        ticket = _current_ticket.get()
        return ticket is not None and ticket.host == host and ticket.trips != state.trips

    def record_success(self, host: str) -> None:
        state = self._state(host)
        if self._is_stale(host, state):
            # An answer to a request sent before the trip says nothing about how
            # the host copes after the backoff, so it must not clear new failures.
            return
        state.failures = 0

    def record_failure(self, host: str) -> None:
        """Count a timeout/reset. Trips the breaker after consecutive failures."""
        state = self._state(host)
        if self._is_stale(host, state):
            return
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
