"""Which release an installed program should be updated to (``docs/ssh-windows-programs.md``,
section 2).

The advice is the lowest release of the same version line without a known flaw, or the newest
one for a program of Microsoft's: its installers and update tools give no other. When the
line is out of support it is the next line that is not, and among those one with long-term
support when there is one: from MySQL 9.1 to 9.7, not to 26.10. When even the newest release
has known flaws, it is the newest, and what is left stands beside it.

A release is one that the data calls a fix, or that the end-of-life data has as the newest of
its line. A fix after that one is not out yet.

A line that gets no more installers for Windows (Python 3.12 since April 2025) is out of
support here, although its flaws are still fixed in the sources.

Some programs have two channels, and the list does not show which one an installation follows.
A build of Edge's Extended Stable gets another of the same channel. The long-term lines of
Visual Studio 2026 are no way on from a monthly one, and a release that both channels had gets
both answers (``Advice.otherwise``).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace

from sussus.matching.program_flaws import Line, ProgramData, Span, Why, in_order
from sussus.matching.program_verdict import judge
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
    otherwise: str = ""  # the release to update to when the program follows the other channel


@dataclass(frozen=True, slots=True)
class _Score:
    affected: frozenset[str]
    possible: frozenset[str]
    not_named: int  # flaws that Mozilla does not say whether the line has
    ends: tuple[str, ...]  # the last releases that are known to have what is left
    maybe_ends: tuple[str, ...]  # and those that may have it
    maybe_fixes: tuple[str, ...]  # the fixes that are named for what it may have
    not_ruled_out: frozenset[str]  # what it has, may have, or nobody says whether it has


@dataclass(slots=True)
class Advisor:
    """Gives advice on one program. Keep it for all hosts: a release is judged once."""

    data: ProgramData
    today: str  # the day of the scan, as an ISO date
    _scores: dict[Installed, _Score] = field(default_factory=dict)

    def is_newest(self, installed: Installed) -> bool:
        """Whether it is the newest release of a supported line, by the end-of-life data."""
        if not installed.line:  # Notepad++ and the ordinary Firefox have rows there, and one line
            newest = self.data.newest_of_each()
            later = any(compare(installed.version, version) == -1 for version in newest)
            return bool(newest) and not later and not self._newer(installed)
        known = self.data.line(installed.line)
        latest = self.data.latest(installed.line)
        if known is None or not latest or self._over(known):
            return False
        return compare(installed.version, latest) in (0, 1)

    def fixed_later(
        self, installed: Installed, used: frozenset[str] = frozenset()
    ) -> tuple[str, frozenset[str]] | None:
        """For a release that no later one of its line helps: the newest release of the later
        line that has the fewest of its flaws, and those that it does not have, the possible
        ones too. One that the later release may have, or where nobody says, is not among them.
        None when there are none. ``used``: the flaws that count most, because they are
        exploited."""
        own = self._score(installed)
        counted = own.affected or own.possible
        pool = self._newer(installed)
        above = self._lines_above(installed, pool)
        if installed.line in self.data.program.kept:  # it runs where the ordinary ones do too
            own_version = installed.version
            above = [one for one in pool if compare(pool[one][-1].version, own_version) == 1]
        lines = [pool[line][-1] for line in above]

        def left(release: Installed) -> tuple[int, int]:
            stays = self._score(release).not_ruled_out
            return len(used & stays), len(counted & stays)

        best = min(lines, key=left, default=None)
        if best is None:
            return None
        gone = (own.affected | own.possible) - self._score(best).not_ruled_out
        return (best.version, gone) if gone else None

    def may_have(self, release: Installed, flaws: frozenset[str]) -> frozenset[str]:
        """Those of the flaws that the data does not say that a release is without."""
        return flaws & self._score(release).not_ruled_out

    def advise(self, installed: Installed) -> Advice | None:
        """None when no later release is known that would help."""
        if self.is_newest(installed):
            return None
        pool = self._newer(installed)
        known = self.data.line(installed.line)
        own = [pool.pop(installed.line)] if installed.line in pool else []
        if known is not None and not self._over(known):
            lines = own
        else:
            lines = [pool[line] for line in self._lines_above(installed, pool)]
            if self.data.program.eol and not self.data.lines:
                lines = []  # that data is missing, and nobody else says which lines are out
            if known is None:  # nobody says whether the line still gets fixes
                lines = own + lines
        best = min(lines or own, key=self._what_is_left, default=None)
        if best is None:
            return self._nothing_newer(installed)
        advice = self._in_line(best)
        own_line = advice.line == installed.line
        if own_line and self.data.program.channels and self.data.is_long_term(installed.line):
            other = next(iter(self._lines_above(installed, pool)), "")
            return replace(advice, otherwise=pool[other][-1].version if other else "")
        return advice

    def way_on(self, installed: Installed) -> str:
        """The version line to go to from one that is out of support: "9.0", "" when no data
        says which are supported."""
        lines = self._supported(
            line for line in self.data.lines if _leads_to(self.data.program, installed.line, line)
        )
        return lines[0] if lines else ""

    def _over(self, line: Line) -> bool:
        """Whether no more releases of a line can be installed."""
        sources_only = self.data.program.sources_only_at_the_end and line.sources_only(self.today)
        return sources_only or line.over(self.today)

    # -- the releases -----------------------------------------------------------------------

    def _newer(self, installed: Installed) -> dict[str, list[Installed]]:
        """The later releases of the same edition, by line and in order."""
        pool: dict[str, list[Installed]] = {}
        extended = self.data.is_extended(installed.version)
        for version in self.data.releases:
            release = at(self.data.program, version)
            if installed.parts:  # the flaws of a part that is not installed are left out
                parts = tuple((part, version) for part, _ in installed.parts)
                release = replace(release, parts=parts)
            if self.data.is_extended(version) != extended:
                continue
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
        lines.sort(key=digits, reverse=True)
        if self.data.lines:  # one that it does not have is not out: Wireshark's odd numbers
            known = [line for line in lines if self.data.line(line) is not None]
            # None is supported when the data has not been fetched for a long time.
            return self._supported(known) or known[:1]
        return lines

    def _supported(self, lines: Iterable[str]) -> list[str]:
        """Those that are not out of support, the nearest first, and with long-term support
        when one has it. Where those are another channel, the newest of the ordinary ones."""
        alive = [
            line
            for line in lines
            if (known := self.data.line(line)) is not None
            and known.alive(self.today)
            and not self._over(known)
        ]
        long_term = [line for line in alive if self.data.is_long_term(line)]
        if self.data.program.channels:
            ordinary = [line for line in alive if line not in long_term]
            return sorted(ordinary or alive, key=digits, reverse=True)
        return sorted(long_term or alive, key=digits)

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
        if self.data.program.microsoft:  # its installers and update tools give the newest
            return Advice(newest.version, line=newest.line, maybe=end.possible)
        for release in reversed(releases[:-1]):
            score = self._score(release)
            if (score.affected, score.possible) != (end.affected, end.possible):
                break
            lowest = release
        return Advice(lowest.version, line=lowest.line, maybe=end.possible)

    def _still_affected(self, newest: Installed, end: _Score) -> Advice:
        """The newest release that is known has flaws too. Without a list of releases there
        may be a later one: then the last one that is named as affected is what is known."""
        if not self.data.latest(newest.line) and end.ends:
            return self._later_than(newest, end.ends)
        return Advice(newest.version, False, newest.line, end.affected, end.possible)

    def _later_than(self, release: Installed, ends: Sequence[str]) -> Advice:
        """After the last release that is named as affected. That one was released too, and can
        have fewer flaws than those before it, or one that is known for longer."""
        line, last = release.line, release.version
        while compare(end := in_order((last, *ends))[-1], last) == 1:
            last = end
            ends = self._score(at(self.data.program, last)).ends
        score = self._score(at(self.data.program, last))
        return Advice(last, True, line, score.affected, score.possible)

    def _nothing_newer(self, installed: Installed) -> Advice | None:
        """No later release is known. The flaws say up to where they are known."""
        score = self._score(installed)
        ends = score.ends if score.affected else score.maybe_ends
        if score.affected or ends:
            return self._later_than(installed, ends)
        # Named for another system only, or in a line that one cannot go to.
        fixes = [one for one in score.maybe_fixes if self._is_later(one, installed)]
        if not fixes:
            return None
        return self._in_line([at(self.data.program, in_order(fixes)[-1])])

    def _is_later(self, version: str, installed: Installed) -> bool:
        line = at(self.data.program, version).line
        return line == installed.line and compare(version, installed.version) == 1

    def _score(self, release: Installed) -> _Score:
        found = self._scores.get(release)
        if found is None:
            found = self._scores[release] = self._judge(release)
        return found

    def _judge(self, release: Installed) -> _Score:
        affected, possible, ends, not_named = set(), set(), [], 0
        not_settled: set[str] = set()
        maybe_ends: list[str] = []
        maybe_fixes: list[str] = []
        extended = self.data.is_extended(release.version)
        for flaw in self.data.flaws:
            verdict = judge(self.data, release, flaw, extended=extended)
            if verdict.answer == "not_settled":
                not_settled.add(flaw.cve_id)
            if verdict.answer == "affected":
                affected.add(flaw.cve_id)
                ends += _last(verdict.span)
            elif verdict.answer == "possible":
                possible.add(flaw.cve_id)
                maybe_ends += _last(verdict.span)
                if verdict.span is not None and verdict.span.end and not verdict.span.with_end:
                    maybe_fixes.append(verdict.span.end)
            elif verdict.why is Why.LINE_NOT_NAMED:
                not_named += 1
        return _Score(
            frozenset(affected),
            frozenset(possible),
            not_named,
            tuple(ends),
            tuple(maybe_ends),
            tuple(maybe_fixes),
            frozenset(affected | possible | not_settled),
        )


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
    if program.leads is not None:
        return program.leads(own, other)
    if program.tracks:  # Acrobat's classic track to a later classic one, or to the continuous
        return not other or digits(other) > digits(own)
    if not digits(own) or not digits(other):
        return False  # Jenkins' weekly releases, and to them
    return digits(other) > digits(own)
