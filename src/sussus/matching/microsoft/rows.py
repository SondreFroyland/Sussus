"""Microsoft's rows about one of its programs, as the family modules get and give them."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, timedelta

from sussus.matching.program_flaws import VENDOR, Answer, Line, Span, Why
from sussus.matching.windows_programs import Program, numbers
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import CveRecord, ProgramCve, ProgramFix


@dataclass(frozen=True, slots=True)
class Rows:
    """What the database has of one program."""

    db: VulnDb
    program: Program
    fixes: Mapping[str, list[ProgramFix]]  # by CVE
    records: Mapping[str, CveRecord]  # the same CVEs; Microsoft's own title where NVD has none
    said: Mapping[str, ProgramCve]  # what Microsoft's documents say of each
    lines: Mapping[str, Line]  # of the end-of-life data, by its names

    def day(self, cve_id: str) -> str:
        """The day the flaw came out. NVD's day is often another one."""
        own = self.said.get(cve_id)
        return own.published if own and own.published else self.records[cve_id].published[:10]

    def title(self, cve_id: str) -> str:
        return self.said[cve_id].title if cve_id in self.said else ""


@dataclass(slots=True)
class Reading:
    """What a family module makes of them."""

    spans: dict[str, list[Span]] = field(default_factory=dict)  # by CVE, settled answers
    releases: set[str] = field(default_factory=set)  # the versions that are known to be out
    lines: dict[str, Line] = field(default_factory=dict)  # by the program's names for them
    updates: dict[str, str] = field(default_factory=dict)  # release -> KB
    extended: Callable[[str], bool] | None = None  # ``ProgramData.extended``
    only_support: frozenset[str] = frozenset()  # ``ProgramData.only_support``

    def add(self, cve_id: str, spans: Iterable[Span]) -> None:
        self.spans.setdefault(cve_id, []).extend(spans)


def span(
    end: str,
    *,
    start: str = "",
    line: str = "",
    answer: Answer = "affected",
    why: Why | None = None,
) -> Span:
    """The versions from ``start`` up to ``end``, which has the fix."""
    return Span(VENDOR, start=start, end=end, line=line, answer=answer, why=why)


def open_span(why: Why, *, line: str = "", start: str = "", end: str = "") -> Span:
    return Span(VENDOR, start=start, end=end, line=line, answer="not_settled", why=why)


def lowest(builds: Iterable[str]) -> str:
    return min(builds, key=numbers)


def highest(builds: Iterable[str]) -> str:
    return max(builds, key=numbers)


def update_day(month: str) -> str:
    """The second Tuesday of a month, when Microsoft's updates come: "2026-12-08"."""
    first = date.fromisoformat(f"{month}-01")
    return (first + timedelta(days=(1 - first.weekday()) % 7 + 7)).isoformat()


def next_month(month: str) -> str:
    year, number = int(month[:4]), int(month[5:7])
    return f"{year + number // 12}-{number % 12 + 1:02d}"


def bound(months: Mapping[str, str], month: str, day: str = "") -> str:
    """The first build that surely has a fix that Microsoft names without its build, "" while
    there is none. ``months``: the highest build that each month's document names for the same
    line. ``month`` and ``day``: the flaw's document, and the day the flaw came out. After the
    month's update day, that month's own build was out before the flaw was known: CVE-2026-21509
    is of 26 January 2026."""
    since = next_month(month) if day and day > update_day(month) else month
    later = [build for one, build in months.items() if one >= since]
    return lowest(later) if later else ""
