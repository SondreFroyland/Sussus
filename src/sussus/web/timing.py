"""The timing engine of the intrusive probes (docs/web-app-testing.md section 5.8.4).

Pure decision logic: the caller supplies ``measure(value)``, which sends one
request and returns how long the answer took in seconds (``None`` when no
answer came). Nothing here sends or sleeps.

Per parameter: a baseline of three measurements of the original value
(skipped when they spread more than 1.5 s). Per template, a probe with delay
``d`` must take at least ``median + d - 0.5``; only then are the control
(delay 0, must stay within the slowest baseline plus 0.5 s) and the repeat
(delay ``2d``, at least ``median + 2d - 0.5``) sent. Anything else is no
finding. The induced delay of every probe is charged to the target's time
budget; a template whose worst case (``3d``) would not fit is not sent.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

DELAY = 2  # seconds; an int, so templates print "SLEEP(2)", not "SLEEP(2.0)"
MAX_SPREAD = 1.5
MARGIN = 0.5

type Measure = Callable[[str], Awaitable[float | None]]
type Template = Callable[[int], str]  # delay -> the value to send


def median(values: Sequence[float]) -> float:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


@dataclass(slots=True)
class TimeBudget:
    """Seconds of delay the probes may still induce on one target."""

    seconds: float
    spent: float = 0.0

    def fits(self, seconds: float) -> bool:
        return self.spent + seconds <= self.seconds

    def charge(self, seconds: float) -> None:
        self.spent += max(0.0, seconds)


@dataclass(frozen=True, slots=True)
class Baseline:
    times: tuple[float, ...]

    @property
    def median(self) -> float:
        return median(self.times)

    @property
    def slowest(self) -> float:
        return max(self.times)

    @property
    def spread(self) -> float:
        return max(self.times) - min(self.times)


@dataclass(frozen=True, slots=True)
class Verdict:
    """``positive`` only when probe, control and repeat all agreed."""

    positive: bool
    reason: str  # "delayed", or why not: "no_delay", "control_slow", "repeat_fast", ...
    probe: float | None = None
    control: float | None = None
    repeat: float | None = None


async def baseline(measure: Measure, original: str) -> Baseline | str:
    """Three measurements of the original value, or why there is no usable one."""
    times = []
    for _ in range(3):
        elapsed = await measure(original)
        if elapsed is None:
            return "no_answer"
        times.append(elapsed)
    found = Baseline(tuple(times))
    if found.spread > MAX_SPREAD:
        return "unstable"
    return found


def fits_timeout(base: Baseline, read_timeout: float, delay: int = DELAY) -> bool:
    """The repeat (``2d``) plus the slowest baseline must answer before the
    client's read timeout, or a true delay would look like no answer."""
    return base.slowest + 2 * delay + MARGIN <= read_timeout


async def try_template(
    measure: Measure,
    template: Template,
    base: Baseline,
    budget: TimeBudget,
    delay: int = DELAY,
) -> Verdict | None:
    """Probe, control and repeat for one template; ``None`` when the time
    budget cannot take its worst case (nothing was sent)."""
    if not budget.fits(3 * delay):
        return None
    probe = await measure(template(delay))
    if probe is None:
        return Verdict(False, "no_answer")
    budget.charge(probe - base.median)
    if probe < base.median + delay - MARGIN:
        return Verdict(False, "no_delay", probe)
    control = await measure(template(0))
    if control is None:
        return Verdict(False, "no_answer", probe)
    budget.charge(control - base.median)
    if control > base.slowest + MARGIN:
        return Verdict(False, "control_slow", probe, control)
    repeat = await measure(template(2 * delay))
    if repeat is None:
        return Verdict(False, "no_answer", probe, control)
    budget.charge(repeat - base.median)
    if repeat < base.median + 2 * delay - MARGIN:
        return Verdict(False, "repeat_fast", probe, control, repeat)
    return Verdict(True, "delayed", probe, control, repeat)
