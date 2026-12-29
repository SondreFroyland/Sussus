"""Which release an installed program should be updated to (``docs/ssh-windows-programs.md``,
section 2).

The advice is the lowest release of the same version line without a known flaw. When the
line is out of support it is the next line that is not, and among those one with long-term
support when there is one: from MySQL 9.1 to 9.7, not to 26.10. When even the newest release
has known flaws, it is the newest, and what is left stands beside it.

A release is one that the data calls a fix, or that the end-of-life data has as the newest of
its line. A fix after that one is not out yet.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from sussus.matching.program_flaws import ProgramData, Span, in_order
from sussus.matching.program_verdict import Why, judge
from sussus.matching.versions import compare
from sussus.matching.windows_programs import Installed, Program, at, digits, numbers


@dataclass(frozen=True, slots=True)
class Advice:
    version: str
    # The data names no release without the flaws, only the last one that is known to have
    # them: look for a later one at the vendor.
    later_than: bool = False
    line: str = ""
    left: frozenset[str] = frozenset()  # the known flaws of the newest release that is known
    maybe: frozenset[str] = frozenset()  # and its possible ones


@dataclass(frozen=True, slots=True)
class _Score:
    affected: frozenset[str]
    possible: frozenset[str]
    not_named: int  # flaws that Mozilla does not say whether the line has
    ends: tuple[str, ...]  # the last releases that are known to have what is left


@dataclass(slots=True)
class Advisor:
    """Gives advice on one program. Keep it for all hosts: a release is judged once."""

    data: ProgramData
    today: str  # the day of the scan, as an ISO date
    _scores: dict[Installed, _Score] = field(default_factory=dict)

    def is_newest(self, installed: Installed) -> bool:
        """Whether it is the newest release of a supported line, by the end-of-life data."""
        known = self.data.line(installed.line)
        latest = self.data.latest(installed.line)
        if known is None or not latest or known.over(self.today):
            return False
        return compare(installed.version, latest) in (0, 1)

    def advise(self, installed: Installed) -> Advice | None:
        """None when no later release is known that would help."""
        if self.is_newest(installed):
            return None
        pool = self._newer(installed)
        known = self.data.line(installed.line)
        own = [pool.pop(installed.line)] if installed.line in pool else []
        if known is not None and not known.over(self.today):
            lines = own
        else:
            lines = [pool[line] for line in self._lines_above(installed, pool)]
            if known is None:  # nobody says whether the line still gets fixes
                lines = own + lines
        best = min(lines or own, key=self._what_is_left, default=None)
        return self._nothing_newer(installed) if best is None else self._in_line(best)

    # -- the releases -----------------------------------------------------------------------

    def _newer(self, installed: Installed) -> dict[str, list[Installed]]:
        """The later releases of the same edition, by line and in order."""
        pool: dict[str, list[Installed]] = {}
        for version in self.data.releases:
            release = at(self.data.program, version)
            latest = self.data.latest(release.line)
            if release.esr != installed.esr or _is_only_a_line(release):
                continue
            if latest and compare(version, latest) == 1:
                continue  # named as a fix, and not out yet
            if release.line == installed.line and compare(version, installed.version) != 1:
                continue
            pool.setdefault(release.line, []).append(release)
        return pool

    def _lines_above(self, installed: Installed, pool: Iterable[str]) -> list[str]:
        """The lines to go to, the best first: the nearest one that is supported. When no data
        says which are, the newest."""
        program, own = self.data.program, installed.line
        lines = [line for line in pool if _leads_to(program, own, line)]
        if self.data.lines:  # one that it does not have is not out: Wireshark's odd numbers
            lines = [
                line
                for line in lines
                if (known := self.data.line(line)) is not None and known.alive(self.today)
            ]
            lines = [line for line in lines if self.data.is_long_term(line)] or lines
            return sorted(lines, key=digits)
        return sorted(lines, key=digits, reverse=True)

    # -- the choice within a line -----------------------------------------------------------

    def _what_is_left(self, releases: Sequence[Installed]) -> tuple[int, int, int]:
        """How many flaws the newest release has, of how many nobody says, and how many it may
        have. The last counts only where nobody says which lines are supported: Acrobat 2020
        may have all that is fixed in 2024."""
        score = self._score(releases[-1])
        return len(score.affected), score.not_named, 0 if self.data.lines else len(score.possible)

    def _in_line(self, releases: Sequence[Installed]) -> Advice:
        newest = releases[-1]
        end = self._score(newest)
        if end.affected:
            return self._still_affected(newest, end)
        lowest = newest
        for release in reversed(releases[:-1]):
            score = self._score(release)
            if (score.affected, score.possible) != (end.affected, end.possible):
                break
            lowest = release
        return Advice(lowest.version, line=lowest.line, maybe=end.possible)

    def _still_affected(self, newest: Installed, end: _Score) -> Advice:
        """The newest release that is known has flaws too. Without a list of releases there
        may be a later one: then the last one that is named as affected is what is known."""
        version, later_than = newest.version, False
        if not self.data.latest(newest.line) and end.ends:
            last = in_order((version, *end.ends))[-1]
            later_than = compare(last, version) in (0, 1)
            version = last
        return Advice(version, later_than, newest.line, end.affected, end.possible)

    def _nothing_newer(self, installed: Installed) -> Advice | None:
        """No later release is known. The flaws say up to where they are known."""
        score = self._score(installed)
        if not score.affected and not score.possible:
            return None
        last = in_order((installed.version, *score.ends))[-1]
        return Advice(last, True, installed.line, score.affected, score.possible)

    def _score(self, release: Installed) -> _Score:
        found = self._scores.get(release)
        if found is None:
            found = self._scores[release] = self._judge(release)
        return found

    def _judge(self, release: Installed) -> _Score:
        affected, possible, ends, not_named = set(), set(), [], 0
        for flaw in self.data.flaws:
            verdict = judge(self.data, release, flaw)
            if verdict.answer == "affected":
                affected.add(flaw.cve_id)
                ends += _last(verdict.span)
            elif verdict.answer == "possible":
                possible.add(flaw.cve_id)
            elif verdict.why is Why.LINE_NOT_NAMED:
                not_named += 1
        return _Score(frozenset(affected), frozenset(possible), not_named, tuple(ends))


def _is_only_a_line(release: Installed) -> bool:
    """Tomcat's "before 9.0" names where a line starts, and no release."""
    parts = release.line.count(".") + 1 if release.line else 0
    return len(numbers(release.version)) <= parts


def _last(span: Span | None) -> list[str]:
    """The last release that a span calls affected, when that is all it says."""
    return [span.end] if span is not None and span.with_end and span.end else []


def _leads_to(program: Program, own: str, other: str) -> bool:
    """Whether one can go from a line to another: upwards, and not to one of another kind."""
    if other == own or own in program.kept or other in program.kept or not own:
        return False
    if program.tracks:  # Acrobat's classic track to a later classic one, or to the continuous
        return not other or digits(other) > digits(own)
    if not digits(own) or not digits(other):
        return False  # Jenkins' weekly releases, and to them
    return digits(other) > digits(own)
