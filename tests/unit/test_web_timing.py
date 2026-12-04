"""The timing engine (sussus.web.timing) with simulated response times."""

from __future__ import annotations

from collections.abc import Callable

from sussus.web.timing import (
    Baseline,
    Measure,
    TimeBudget,
    baseline,
    fits_timeout,
    median,
    try_template,
)


def server(delay_of: Callable[[str], float | None], base: float = 0.1) -> tuple[list[str], Measure]:
    sent: list[str] = []

    async def measure(value: str) -> float | None:
        sent.append(value)
        extra = delay_of(value)
        return None if extra is None else base + extra

    return sent, measure


def sleeps(value: str) -> float:
    """A vulnerable server: 'sleep N' in the value delays the answer by N seconds."""
    return float(value.split("sleep ", 1)[1]) if "sleep " in value else 0.0


def template(delay: int) -> str:
    return f"7;sleep {delay}"


BASE = Baseline((0.1, 0.12, 0.11))


def test_median() -> None:
    assert median([3, 1, 2]) == 2
    assert median([4, 1, 2, 3]) == 2.5


async def test_a_real_delay_is_confirmed_by_control_and_repeat() -> None:
    sent, measure = server(sleeps)
    budget = TimeBudget(120)
    verdict = await try_template(measure, template, BASE, budget)
    assert verdict is not None and verdict.positive and verdict.reason == "delayed"
    assert sent == ["7;sleep 2", "7;sleep 0", "7;sleep 4"]
    assert 5.5 < budget.spent < 6.5


async def test_no_delay_costs_one_request() -> None:
    sent, measure = server(lambda v: 0.0)
    verdict = await try_template(measure, template, BASE, TimeBudget(120))
    assert verdict is not None and not verdict.positive and verdict.reason == "no_delay"
    assert sent == ["7;sleep 2"]


async def test_a_slow_control_is_no_finding() -> None:
    # A server that is slow for anything odd, delay or not.
    sent, measure = server(lambda v: 3.0 if ";" in v else 0.0)
    verdict = await try_template(measure, template, BASE, TimeBudget(120))
    assert verdict is not None and verdict.reason == "control_slow"
    assert len(sent) == 2


async def test_a_repeat_that_does_not_scale_is_no_finding() -> None:
    _, measure = server(lambda v: 2.0 if "sleep 2" in v or "sleep 4" in v else 0.0)
    verdict = await try_template(measure, template, BASE, TimeBudget(120))
    assert verdict is not None and verdict.reason == "repeat_fast"


async def test_no_answer_is_inconclusive() -> None:
    _, measure = server(lambda v: None)
    verdict = await try_template(measure, template, BASE, TimeBudget(120))
    assert verdict is not None and not verdict.positive and verdict.reason == "no_answer"


async def test_the_time_budget_sends_nothing_it_cannot_afford() -> None:
    sent, measure = server(sleeps)
    budget = TimeBudget(5)  # less than 3d = 6 s
    assert await try_template(measure, template, BASE, budget) is None
    assert sent == []


async def test_baseline() -> None:
    times = iter([0.1, 0.2, 0.15])
    _, measure = server(lambda v: next(times) - 0.1)
    found = await baseline(measure, "7")
    assert isinstance(found, Baseline) and found.median == 0.15 and found.slowest == 0.2
    times = iter([0.1, 2.0, 0.1])
    _, measure = server(lambda v: next(times))
    assert await baseline(measure, "7") == "unstable"
    _, measure = server(lambda v: None)
    assert await baseline(measure, "7") == "no_answer"


def test_fits_timeout() -> None:
    assert fits_timeout(BASE, read_timeout=10)
    assert not fits_timeout(Baseline((0.1, 0.2, 5.6)), read_timeout=10)
