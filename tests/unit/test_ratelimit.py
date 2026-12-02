"""Rate limiter: token buckets, per-host limits, backoff."""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import math
import selectors
from collections.abc import Callable, Coroutine
from typing import Any

import pytest

from sussus.net.backend import TcpStream
from sussus.net.guarded import GuardedNet
from sussus.ratelimit.limiter import HostDegradedError, RateLimiter, TokenBucket
from sussus.scope.guard import Permit
from tests.helpers import FakeBackend, make_guard

HOST = "10.0.0.1"


class FakeTime:
    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds
        # This sleep never suspends, so a caller that loops on it cannot be
        # stopped by a timeout. Fail instead of hanging the test run.
        assert len(self.slept) < 100_000, "sleep is being called endlessly"


class HookedTime(FakeTime):
    """FakeTime where something can happen while the caller is asleep."""

    def __init__(self, hook_min_s: float = 0.0) -> None:
        super().__init__()
        self.during_sleep: Callable[[], None] | None = None
        # The hook runs during the first sleep that is at least this long.
        self.hook_min_s = hook_min_s

    async def sleep(self, seconds: float) -> None:
        await super().sleep(seconds)
        if self.during_sleep is not None and seconds >= self.hook_min_s:
            hook, self.during_sleep = self.during_sleep, None
            hook()


class _JumpingSelector(selectors.SelectSelector):
    """Selector that advances a virtual clock instead of blocking."""

    # Far more loop iterations than any test needs between two clock steps.
    MAX_ITERATIONS_WITHOUT_PROGRESS = 100_000

    def __init__(self) -> None:
        super().__init__()
        self.now = 0.0
        self._stalled = 0

    def select(self, timeout: float | None = None) -> list[tuple[selectors.SelectorKey, int]]:
        events = super().select(0)
        if events:
            return events
        if timeout is None:
            # Nothing is runnable and no timer is pending: the test would hang.
            raise RuntimeError("virtual time: every task is blocked and no timer is pending")
        if timeout > 0:
            self._stalled = 0
            self.now += timeout
            return events
        # Tasks are runnable, so the clock stands still. If they stay runnable
        # for ever (waiters that wake each other without time passing), fail
        # instead of hanging the test run.
        self._stalled += 1
        if self._stalled > self.MAX_ITERATIONS_WITHOUT_PROGRESS:
            raise RuntimeError("virtual time: tasks keep running but the clock does not advance")
        return events


class VirtualLoop(asyncio.SelectorEventLoop):
    """Event loop whose clock jumps straight to the next timer.

    Tasks really suspend in ``asyncio.sleep`` and interleave as in production,
    but no wall-clock time passes, and a timer fires when it is due, on every
    platform: the schedule a test sees is the same on Windows and on Linux.
    """

    def __init__(self) -> None:
        self._selector_clock = _JumpingSelector()
        super().__init__(self._selector_clock)
        # asyncio fires every timer due within the resolution of the host's
        # clock: 15.6 ms on Windows, 1 ns on Linux. With 15.6 ms, timers fire
        # early without the virtual clock moving; the limiter (rightly) sleeps
        # again, and two such waiters keep each other runnable for ever.
        self._clock_resolution = 1e-9

    def time(self) -> float:
        return self._selector_clock.now


def run_virtual[T](main: Callable[[VirtualLoop], Coroutine[Any, Any, T]]) -> T:
    loop = VirtualLoop()
    try:
        return loop.run_until_complete(main(loop))
    finally:
        loop.close()


def busiest_second(times: list[float]) -> int:
    """Largest number of sends inside any window [t, t + 1 s)."""
    # The margin keeps a send exactly one interval after the window start, which
    # float arithmetic may place a hair early, out of the window it does not belong to.
    times = sorted(times)
    return max(sum(1 for t in times if start <= t < start + 1.0 - 1e-6) for start in times)


def smallest_gap(times: list[float]) -> float:
    times = sorted(times)
    return min(later - earlier for earlier, later in itertools.pairwise(times))


class StampingBackend(FakeBackend):
    """FakeBackend that also notes *when* each connection would have been opened."""

    def __init__(self, clock: Callable[[], float]) -> None:
        super().__init__()
        self._clock = clock
        self.sent_at: list[tuple[float, str]] = []

    async def open_tcp(self, permit: Permit, connect_timeout: float) -> TcpStream:
        self.sent_at.append((self._clock(), str(permit.ip)))
        return await super().open_tcp(permit, connect_timeout)


async def _connect(net: GuardedNet, ip: str, port: int) -> None:
    # FakeBackend always answers "closed".
    with contextlib.suppress(ConnectionRefusedError):
        await net.connect_tcp(ip, port, check="rate-test")


class TestTokenBucket:
    async def test_token_bucket_spaces_requests(self) -> None:
        fake = FakeTime()
        bucket = TokenBucket(rate=2, burst=1, clock=fake.clock, sleep=fake.sleep)
        for _ in range(5):
            await bucket.acquire()
        # First token is free, the other four wait 0.5 s each at 2 req/s.
        assert fake.now == pytest.approx(2.0)

    async def test_default_is_strict_spacing_without_burst(self) -> None:
        fake = FakeTime()
        bucket = TokenBucket(rate=10, clock=fake.clock, sleep=fake.sleep)
        await bucket.acquire()
        assert fake.now == 0
        await bucket.acquire()
        assert fake.now == pytest.approx(0.1)
        fake.now += 60.0  # idling does not save up tokens
        await bucket.acquire()
        await bucket.acquire()
        assert fake.now == pytest.approx(60.2)

    async def test_burst_then_steady_rate(self) -> None:
        fake = FakeTime()
        # A burst has to be asked for; the default bucket holds a single token.
        bucket = TokenBucket(rate=10, burst=10, clock=fake.clock, sleep=fake.sleep)
        for _ in range(10):
            await bucket.acquire()
        assert fake.now == 0
        await bucket.acquire()
        assert fake.now == pytest.approx(0.1)

    @pytest.mark.parametrize("rate", [0.3, 3, 5, 7, 50, 1000])
    @pytest.mark.parametrize("burst", [1.0, 4.0])
    async def test_acquire_terminates_when_the_clock_moves_by_exactly_the_sleep(
        self, rate: float, burst: float
    ) -> None:
        # ``now + (deadline - now)`` can land one float step short of the deadline.
        # The old loop then asked for a sleep too small to move the clock, forever.
        fake = FakeTime()
        bucket = TokenBucket(rate, burst, clock=fake.clock, sleep=fake.sleep)
        acquisitions = 400
        for _ in range(acquisitions):
            await bucket.acquire()
        assert len(fake.slept) <= acquisitions
        assert min(fake.slept) > 1e-6  # no degenerate sleeps
        assert fake.now == pytest.approx((acquisitions - burst) / rate)

    async def test_acquire_terminates_on_a_clock_with_a_large_reading(self) -> None:
        # At 1e9 s one float step is about 1e-7 s, far above a fixed tolerance.
        fake = FakeTime()
        fake.now = 1e9
        bucket = TokenBucket(rate=3, clock=fake.clock, sleep=fake.sleep)
        for _ in range(200):
            await bucket.acquire()
        assert len(fake.slept) <= 200
        assert fake.now - 1e9 == pytest.approx(199 / 3, rel=1e-6)

    async def test_a_sleep_that_returns_early_does_not_release_a_token_early(self) -> None:
        fake = FakeTime()

        async def short_sleep(seconds: float) -> None:
            await fake.sleep(seconds / 2)  # a timer firing early

        bucket = TokenBucket(rate=1, clock=fake.clock, sleep=short_sleep)
        await bucket.acquire()
        await bucket.acquire()
        assert fake.now >= 1.0 - 1e-6

    @pytest.mark.parametrize("rate", [0.3, 3, 7, 1000])
    @pytest.mark.parametrize("start", [0.0, 12345.678, 1e9])
    async def test_a_sleep_that_ends_one_float_step_early_is_not_repeated(
        self, rate: float, start: float
    ) -> None:
        # What is left of the wait is then too small to move the clock, so
        # sleeping for it again would never end. It counts as over instead.
        fake = FakeTime()
        fake.now = start

        async def one_step_short(seconds: float) -> None:
            fake.slept.append(seconds)
            assert len(fake.slept) < 10_000, "sleep is being called endlessly"
            fake.now = math.nextafter(fake.now + seconds, -math.inf)

        bucket = TokenBucket(rate, clock=fake.clock, sleep=one_step_short)
        acquisitions = 200
        for _ in range(acquisitions):
            await bucket.acquire()
        assert len(fake.slept) == acquisitions - 1  # one sleep per token, never a second
        assert min(fake.slept) > 0.9 / rate
        # The steps that were accepted do not add up: the schedule is kept, to
        # within the rounding of a clock that reads ``start``.
        assert fake.now - start == pytest.approx(
            (acquisitions - 1) / rate, rel=1e-9, abs=acquisitions * math.ulp(fake.now)
        )

    @pytest.mark.parametrize("rate", [0, -1, math.nan])
    def test_a_rate_that_would_not_limit_anything_is_refused(self, rate: float) -> None:
        # NaN compares false with everything; it used to pass ``rate <= 0`` and
        # would then never make anyone wait.
        with pytest.raises(ValueError, match="rate"):
            TokenBucket(rate)

    @pytest.mark.parametrize("burst", [math.nan, math.inf])
    def test_a_burst_without_a_size_is_refused(self, burst: float) -> None:
        with pytest.raises(ValueError, match="burst"):
            TokenBucket(5, burst)

    async def test_an_infinite_rate_never_waits(self) -> None:
        # What test helpers use when a test is not about pacing: a finite "fast"
        # rate still sleeps, and one sleep is 15 ms on a Windows event loop.
        fake = FakeTime()
        limiter = RateLimiter(
            global_rps=math.inf,
            per_host_rps=math.inf,
            per_host_concurrency=1,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        for _ in range(50):
            async with limiter.slot(HOST):
                pass
        assert fake.slept == []


class TestRateLimiter:
    async def test_per_host_rate_is_independent_of_other_hosts(self) -> None:
        fake = FakeTime()
        limiter = RateLimiter(
            global_rps=1024,
            per_host_rps=1,
            per_host_concurrency=1,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        async with limiter.slot("10.0.0.1"):
            pass
        async with limiter.slot("10.0.0.2"):
            pass
        # The second host waits for the global spacing only, not for the first
        # host's one-second interval.
        assert fake.now == pytest.approx(1 / 1024)
        async with limiter.slot("10.0.0.1"):
            pass
        assert fake.now == pytest.approx(1.0)

    async def test_global_rate_applies_across_hosts(self) -> None:
        fake = FakeTime()
        limiter = RateLimiter(
            global_rps=1,
            per_host_rps=100,
            per_host_concurrency=1,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        for host in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
            async with limiter.slot(host):
                pass
        assert fake.now == pytest.approx(2.0)

    async def test_backoff_grows_then_host_is_given_up(self) -> None:
        fake = FakeTime()
        # Rates are powers of two so the fake clock stays exact and the backoff
        # sleeps can be compared with ``in``.
        limiter = RateLimiter(
            global_rps=1024,
            per_host_rps=1024,
            per_host_concurrency=1,
            failure_threshold=2,
            backoff_base_s=2,
            max_trips=2,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        host = "10.0.0.1"

        async def fail_twice() -> None:
            for _ in range(2):
                async with limiter.slot(host):
                    limiter.record_failure(host)

        await fail_twice()  # trip 1 -> 2 s backoff
        async with limiter.slot(host):
            pass
        assert 2.0 in fake.slept
        limiter.record_failure(host)
        limiter.record_failure(host)  # trip 2 -> 4 s backoff
        async with limiter.slot(host):
            pass
        assert 4.0 in fake.slept
        limiter.record_failure(host)
        limiter.record_failure(host)  # trip 3 > max_trips -> degraded
        assert limiter.is_degraded(host)
        with pytest.raises(HostDegradedError):
            async with limiter.slot(host):
                pass
        assert not limiter.is_degraded("10.0.0.2")

    async def test_success_resets_failure_count(self) -> None:
        fake = FakeTime()
        limiter = RateLimiter(
            global_rps=1024,
            per_host_rps=1024,
            per_host_concurrency=1,
            failure_threshold=2,
            backoff_base_s=2,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        limiter.record_failure("h")
        limiter.record_success("h")
        limiter.record_failure("h")  # one failure since the success: below the threshold
        async with limiter.slot("h"):
            pass
        assert fake.slept == []  # the breaker did not trip, so there was no backoff
        assert fake.now == 0

    async def test_failures_without_a_success_in_between_do_trip(self) -> None:
        # Negative control for the test above: same calls minus the success.
        fake = FakeTime()
        limiter = RateLimiter(
            global_rps=1024,
            per_host_rps=1024,
            per_host_concurrency=1,
            failure_threshold=2,
            backoff_base_s=2,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        limiter.record_failure("h")
        limiter.record_failure("h")
        async with limiter.slot("h"):
            pass
        assert fake.slept == [2.0]


class TestRateLimitHoldsInEveryOneSecondWindow:
    # Rates are powers of two so the fake clock stays exact (0.25 s / 0.125 s steps).

    async def test_per_host_rps_is_never_exceeded_in_any_second(self) -> None:
        fake = FakeTime()
        backend = StampingBackend(fake.clock)
        limiter = RateLimiter(
            global_rps=1024,
            per_host_rps=4,
            per_host_concurrency=2,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        net = GuardedNet(make_guard(["10.20.0.0/24"]), limiter, backend)

        for port in range(1000, 1012):
            await _connect(net, "10.20.0.5", port)
        fake.now += 10.0  # an idle period must not buy a burst either
        for port in range(2000, 2012):
            await _connect(net, "10.20.0.5", port)

        assert len(backend.tcp_connects) == 24
        times = [t for t, _ in backend.sent_at]
        # Was 7 with a full-second burst (four at t=0, then 0.25, 0.5, 0.75).
        assert busiest_second(times) <= 4
        assert smallest_gap(times) >= 0.25

    async def test_global_rps_is_never_exceeded_in_any_second(self) -> None:
        fake = FakeTime()
        backend = StampingBackend(fake.clock)
        limiter = RateLimiter(
            global_rps=8,
            per_host_rps=64,
            per_host_concurrency=2,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        net = GuardedNet(make_guard(["10.20.0.0/24"]), limiter, backend)

        for last_octet in range(1, 41):  # 40 different hosts, one request each
            await _connect(net, f"10.20.0.{last_octet}", 443)

        assert len(backend.contacted_hosts) == 40
        times = [t for t, _ in backend.sent_at]
        # Was 15 with a full-second burst (eight at t=0, then seven more before t=1).
        assert busiest_second(times) <= 8
        assert smallest_gap(times) >= 0.125

    def test_concurrent_tasks_get_neither_a_global_nor_a_per_host_burst(self) -> None:
        async def scenario(loop: VirtualLoop) -> list[tuple[float, str]]:
            limiter = RateLimiter(
                global_rps=64, per_host_rps=4, per_host_concurrency=4, clock=loop.time
            )
            sent: list[tuple[float, str]] = []

            async def request(host: str) -> None:
                async with limiter.slot(host):
                    sent.append((loop.time(), host))
                    await asyncio.sleep(0.02)  # the request is in flight for a while

            hosts = [f"10.20.0.{n}" for n in range(1, 33)]
            await asyncio.gather(*(request(host) for host in hosts for _ in range(6)))
            await asyncio.sleep(10.0)  # idle, then a second wave
            await asyncio.gather(*(request(host) for host in hosts for _ in range(6)))
            return sent

        sent = run_virtual(scenario)
        assert len(sent) == 2 * 32 * 6
        assert busiest_second([t for t, _ in sent]) <= 64
        for host in {h for _, h in sent}:
            times = [t for t, h in sent if h == host]
            assert busiest_second(times) <= 4, host
            assert smallest_gap(times) >= 0.25 - 1e-6, host

    def test_per_host_rps_holds_while_the_global_bucket_is_congested(self) -> None:
        # Requests of one host used to take their host tokens 1/per_host_rps apart,
        # queue behind other hosts for the global bucket and then leave it almost
        # together: three requests within 1/16 s against per_host_rps=4.
        async def scenario(loop: VirtualLoop) -> list[tuple[float, str]]:
            limiter = RateLimiter(
                global_rps=32, per_host_rps=4, per_host_concurrency=4, clock=loop.time
            )
            sent: list[tuple[float, str]] = []

            async def request(host: str) -> None:
                async with limiter.slot(host):
                    sent.append((loop.time(), host))

            others = [request(f"10.20.1.{n}") for n in range(1, 61)]  # queue up first
            mine = [request("10.20.0.5") for _ in range(10)]
            await asyncio.gather(*others, *mine)
            return sent

        sent = run_virtual(scenario)
        assert len(sent) == 70
        mine = [t for t, host in sent if host == "10.20.0.5"]
        assert len(mine) == 10
        assert smallest_gap(mine) >= 0.25 - 1e-6
        assert busiest_second(mine) <= 4
        assert busiest_second([t for t, _ in sent]) <= 32


class TestVirtualLoop:
    """The helper itself: tests in virtual time must not depend on the host."""

    @pytest.mark.parametrize(
        ("global_rps", "per_host_rps", "hosts", "per_host"),
        [(200, 100, 2, 2), (1000, 100, 2, 3), (1000, 100, 3, 4), (500, 250, 4, 5)],
    )
    def test_rates_above_the_windows_timer_resolution_finish_on_schedule(
        self, global_rps: float, per_host_rps: float, hosts: int, per_host: int
    ) -> None:
        # Intervals below 15.6 ms: with the host's timer resolution the loop
        # never finished here on Windows (two waiters woke each other without
        # the clock moving), and ran another schedule than on Linux.
        async def scenario(loop: VirtualLoop) -> list[tuple[float, str]]:
            limiter = RateLimiter(
                global_rps=global_rps,
                per_host_rps=per_host_rps,
                per_host_concurrency=4,
                clock=loop.time,
            )
            sent: list[tuple[float, str]] = []

            async def request(host: str) -> None:
                async with limiter.slot(host):
                    sent.append((loop.time(), host))

            await asyncio.gather(
                *(request(f"10.20.0.{n}") for n in range(hosts) for _ in range(per_host))
            )
            return sent

        sent = run_virtual(scenario)
        assert len(sent) == hosts * per_host
        assert smallest_gap([t for t, _ in sent]) >= 1 / global_rps - 1e-9
        for host in {h for _, h in sent}:
            assert smallest_gap([t for t, h in sent if h == host]) >= 1 / per_host_rps - 1e-9
        # Nothing waits longer than the limits ask for.
        longest = max(per_host - 1, 0) / per_host_rps + hosts * per_host / global_rps
        assert max(t for t, _ in sent) <= longest + 1e-9

    def test_a_timer_does_not_fire_before_it_is_due(self) -> None:
        async def scenario(loop: VirtualLoop) -> list[tuple[str, float]]:
            woke: list[tuple[str, float]] = []

            async def sleeper(name: str, seconds: float) -> None:
                await asyncio.sleep(seconds)
                woke.append((name, loop.time()))

            # 5 ms apart: inside one tick of the Windows clock.
            await asyncio.gather(sleeper("b", 0.010), sleeper("a", 0.005), sleeper("c", 0.015))
            return woke

        woke = run_virtual(scenario)
        assert [name for name, _ in woke] == ["a", "b", "c"]
        assert [at for _, at in woke] == pytest.approx([0.005, 0.010, 0.015])

    def test_tasks_that_never_let_the_clock_advance_fail_instead_of_hanging(self) -> None:
        async def scenario(loop: VirtualLoop) -> None:
            deadline = loop.time() + 1.0
            # Waiting for time to pass without ever sleeping is the point here.
            while loop.time() < deadline:  # noqa: ASYNC110
                await asyncio.sleep(0)

        with pytest.raises(RuntimeError, match="clock does not advance"):
            run_virtual(scenario)


class TestBreakerIsRecheckedAfterWaiting:
    @pytest.mark.parametrize(("global_rps", "per_host_rps"), [(1024, 1), (1, 1024)])
    async def test_host_degraded_while_waiting_for_a_token_is_not_contacted(
        self, global_rps: float, per_host_rps: float
    ) -> None:
        # The hook fires during the long wait: for the host token in the first
        # case, for the global token in the second.
        fake = HookedTime(hook_min_s=0.5)
        limiter = RateLimiter(
            global_rps=global_rps,
            per_host_rps=per_host_rps,
            per_host_concurrency=2,
            failure_threshold=1,
            max_trips=0,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        async with limiter.slot(HOST):
            pass  # uses the only token: the next caller waits 1 s for a token
        # A request already in flight fails during that wait -> host degraded.
        fake.during_sleep = lambda: limiter.record_failure(HOST)
        sent: list[float] = []
        with pytest.raises(HostDegradedError):
            async with limiter.slot(HOST):
                sent.append(fake.now)
        assert sent == []
        assert limiter.is_degraded(HOST)
        assert sum(fake.slept) == pytest.approx(1.0)

    async def test_backoff_extended_while_waiting_is_honoured(self) -> None:
        fake = HookedTime()
        limiter = RateLimiter(
            global_rps=1024,
            per_host_rps=1024,
            per_host_concurrency=2,
            failure_threshold=1,
            backoff_base_s=2,
            max_trips=5,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        limiter.record_failure(HOST)  # trip 1 at t=0 -> open until t=2
        # An in-flight request fails just as the waiter wakes: trip 2 at t=2
        # -> open until t=6.
        fake.during_sleep = lambda: limiter.record_failure(HOST)
        async with limiter.slot(HOST):
            sent_at = fake.now
        assert sent_at >= 6.0

    async def test_backoff_started_while_waiting_for_a_token_is_honoured(self) -> None:
        fake = HookedTime()
        limiter = RateLimiter(
            global_rps=1024,
            per_host_rps=1,
            per_host_concurrency=2,
            failure_threshold=1,
            backoff_base_s=2,
            max_trips=5,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        async with limiter.slot(HOST):
            pass  # uses the only token
        # Trip 1 at t=1, while the next caller waits for its token -> open until t=3.
        fake.during_sleep = lambda: limiter.record_failure(HOST)
        async with limiter.slot(HOST):
            sent_at = fake.now
        assert sent_at >= 3.0

    def test_queued_requests_are_not_sent_once_the_host_is_degraded(self) -> None:
        # Four requests queue for host tokens; the first one fails while the
        # others wait and that failure degrades the host. None of the waiting
        # requests may be sent (they used to go out at 0.25 s intervals).
        async def scenario(loop: VirtualLoop) -> tuple[list[float], list[float]]:
            limiter = RateLimiter(
                global_rps=1024,
                per_host_rps=4,
                per_host_concurrency=4,
                failure_threshold=1,
                max_trips=0,
                clock=loop.time,
            )
            sent: list[float] = []
            skipped: list[float] = []

            async def request(fails: bool) -> None:
                try:
                    async with limiter.slot(HOST):
                        sent.append(loop.time())
                        await asyncio.sleep(0.05)
                        if fails:
                            limiter.record_failure(HOST)
                except HostDegradedError:
                    skipped.append(loop.time())

            await asyncio.gather(request(True), request(False), request(False), request(False))
            return sent, skipped

        sent, skipped = run_virtual(scenario)
        assert sent == [0.0]
        assert len(skipped) == 3
        # They are told so at once instead of each waiting out its own token.
        assert max(skipped) <= 0.25 + 1e-6

    def test_no_request_leaves_while_the_breaker_is_open(self) -> None:
        # A host that never answers, more slots than the breaker threshold and a
        # timeout longer than the first backoff: in-flight requests keep tripping
        # the breaker while others wait on a deadline that is already stale.
        async def scenario(loop: VirtualLoop) -> list[tuple[float, float]]:
            limiter = RateLimiter(
                global_rps=1024,
                per_host_rps=4,
                per_host_concurrency=8,
                failure_threshold=3,
                backoff_base_s=2,
                max_trips=3,
                clock=loop.time,
            )
            state = limiter._state(HOST)
            sent: list[tuple[float, float]] = []  # (send time, breaker open until)

            async def request() -> None:
                try:
                    async with limiter.slot(HOST):
                        sent.append((loop.time(), state.open_until))
                        await asyncio.sleep(5.0)  # connect timeout
                        limiter.record_failure(HOST)
                except HostDegradedError:
                    pass

            await asyncio.gather(*(request() for _ in range(60)))
            assert limiter.is_degraded(HOST)
            return sent

        sent = run_virtual(scenario)
        assert sent
        for sent_at, open_until in sent:
            assert sent_at >= open_until - 1e-6


class TestOneBatchOfFailuresIsOneBreakerStep:
    @pytest.mark.parametrize("in_flight", [3, 8, 16])
    async def test_requests_in_flight_together_trip_the_breaker_once(self, in_flight: int) -> None:
        fake = FakeTime()
        limiter = RateLimiter(
            global_rps=1024,
            per_host_rps=1024,
            per_host_concurrency=in_flight,
            failure_threshold=3,
            backoff_base_s=2,
            max_trips=3,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        timeout_fires = asyncio.Event()
        all_in_flight = asyncio.Event()
        started = 0

        async def request() -> None:
            nonlocal started
            async with limiter.slot(HOST):
                started += 1
                if started == in_flight:
                    all_in_flight.set()
                await timeout_fires.wait()  # the request is in flight ...
                limiter.record_failure(HOST)  # ... and times out

        tasks = [asyncio.create_task(request()) for _ in range(in_flight)]
        async with asyncio.timeout(10):
            await all_in_flight.wait()
        fake.slept.clear()
        timeout_fires.set()  # every request of the batch fails at the same moment
        await asyncio.gather(*tasks)

        # 16 failures used to count as five trips: straight to "degraded".
        assert not limiter.is_degraded(HOST)
        async with limiter.slot(HOST):
            pass
        # Exactly the first backoff level (2 s), not 4 s or 8 s.
        assert [s for s in fake.slept if s >= 1.0] == [2.0]

    async def test_late_answer_from_before_the_trip_does_not_clear_new_failures(self) -> None:
        fake = FakeTime()
        limiter = RateLimiter(
            global_rps=1024,
            per_host_rps=1024,
            per_host_concurrency=2,
            failure_threshold=2,
            backoff_base_s=2,
            max_trips=3,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        late_answer = asyncio.Event()
        in_slot = asyncio.Event()

        async def slow_request() -> None:
            async with limiter.slot(HOST):
                in_slot.set()
                await late_answer.wait()
                limiter.record_success(HOST)

        slow = asyncio.create_task(slow_request())
        await in_slot.wait()
        for _ in range(2):  # trip 1 while the slow request is still in flight
            async with limiter.slot(HOST):
                limiter.record_failure(HOST)
        async with limiter.slot(HOST):  # waits out the 2 s backoff
            limiter.record_failure(HOST)  # first failure after the backoff
        late_answer.set()
        await slow  # its success belongs to the time before the trip
        fake.slept.clear()
        async with limiter.slot(HOST):
            limiter.record_failure(HOST)  # second failure after the backoff -> trip 2
        async with limiter.slot(HOST):
            pass
        assert [s for s in fake.slept if s >= 1.0] == [4.0]

    def test_each_backoff_level_needs_failures_from_after_the_previous_backoff(self) -> None:
        # End to end in virtual time: a host that drops everything, 16 slots.
        # The breaker must walk through every level (2 s, 4 s, 8 s) before it
        # gives up, and every level must be preceded by fresh requests.
        async def scenario(loop: VirtualLoop) -> tuple[list[float], list[float]]:
            limiter = RateLimiter(
                global_rps=1024,
                per_host_rps=64,
                per_host_concurrency=16,
                failure_threshold=3,
                backoff_base_s=2,
                max_trips=3,
                clock=loop.time,
            )
            state = limiter._state(HOST)
            sent: list[float] = []
            trips: list[float] = []

            async def request() -> None:
                try:
                    async with limiter.slot(HOST):
                        sent.append(loop.time())
                        await asyncio.sleep(5.0)  # connect timeout
                        before = state.trips
                        limiter.record_failure(HOST)
                        if state.trips != before:
                            trips.append(loop.time())
                except HostDegradedError:
                    pass

            await asyncio.gather(*(request() for _ in range(200)))
            assert limiter.is_degraded(HOST)
            return sent, trips

        sent, trips = run_virtual(scenario)
        assert len(trips) == 4  # three backoff levels, then degraded
        for earlier, later in itertools.pairwise(trips):
            fresh = [t for t in sent if earlier < t < later]
            assert len(fresh) >= 3, (earlier, later)
        # Level n is only reached after the level n-1 backoff has run out.
        assert trips[1] - trips[0] >= 2.0
        assert trips[2] - trips[1] >= 4.0
        assert trips[3] - trips[2] >= 8.0
        # Far fewer than the 200 queued requests reach a host that never answers.
        assert len(sent) < 100

    async def test_outcome_reported_outside_a_slot_is_counted(self) -> None:
        # Without a slot there is nothing to match the outcome to; it must then
        # move the breaker towards backing off, never be dropped.
        fake = FakeTime()
        limiter = RateLimiter(
            global_rps=1024,
            per_host_rps=1024,
            per_host_concurrency=1,
            failure_threshold=1,
            backoff_base_s=2,
            max_trips=1,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        async with limiter.slot("10.0.0.2"):
            limiter.record_failure(HOST)  # a slot for another host does not count
        limiter.record_failure(HOST)
        assert limiter.is_degraded(HOST)
        assert not limiter.is_degraded("10.0.0.2")
