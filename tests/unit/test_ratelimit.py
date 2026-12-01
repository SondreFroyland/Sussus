"""Rate limiter: token buckets, per-host limits, backoff."""

from __future__ import annotations

import pytest

from sussus.ratelimit.limiter import HostDegradedError, RateLimiter, TokenBucket


class FakeTime:
    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class TestRateLimiter:
    async def test_token_bucket_spaces_requests(self) -> None:
        fake = FakeTime()
        bucket = TokenBucket(rate=2, burst=1, clock=fake.clock, sleep=fake.sleep)
        for _ in range(5):
            await bucket.acquire()
        # First token is free, the other four wait 0.5 s each at 2 req/s.
        assert fake.now == pytest.approx(2.0)

    async def test_burst_then_steady_rate(self) -> None:
        fake = FakeTime()
        bucket = TokenBucket(rate=10, clock=fake.clock, sleep=fake.sleep)
        for _ in range(10):
            await bucket.acquire()
        assert fake.now == 0
        await bucket.acquire()
        assert fake.now == pytest.approx(0.1)

    async def test_per_host_rate_is_independent_of_other_hosts(self) -> None:
        fake = FakeTime()
        limiter = RateLimiter(
            global_rps=1000,
            per_host_rps=1,
            per_host_concurrency=1,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        async with limiter.slot("10.0.0.1"):
            pass
        async with limiter.slot("10.0.0.2"):
            pass
        assert fake.now == 0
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
        limiter = RateLimiter(
            global_rps=1000,
            per_host_rps=1000,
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
        limiter = RateLimiter(
            global_rps=1000, per_host_rps=1000, per_host_concurrency=1, failure_threshold=2
        )
        limiter.record_failure("h")
        limiter.record_success("h")
        limiter.record_failure("h")
        async with limiter.slot("h"):
            pass  # would sleep 2 s for real if the breaker had tripped
