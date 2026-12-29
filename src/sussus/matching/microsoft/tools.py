""".NET, Visual Studio 2022 and 2026, and PowerShell 7: programs with a number per line.

Microsoft names the fixed release of each line that it supports. It says nothing of the
others, and not always so of a supported one: its own list of .NET's releases has fixes for
10.0 that these documents leave out. So a line that is not named is "not settled" for the
releases from before the flaw was known, and only for those.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace

from sussus.matching.microsoft.rows import Reading, Rows, open_span, span
from sussus.matching.program_flaws import Line, Span, Why
from sussus.matching.windows_programs import numbers
from sussus.vulndb.models import FIXED, NAMED, UNKNOWN_NAME, Affected, ProgramFix

type Number = tuple[int, int, int]

ASPNETCORE = "aspnetcore"  # ``Span.part``: a part of .NET with an installer of its own
_ASPNETCORE = re.compile(r"(?:Microsoft )?ASP\.NET Core\b")  # a title that begins with it
_PACKAGE = "dotnet-package:"
_SDK = 100  # the third number of an SDK starts here; a runtime's never came that far


def three(text: str) -> Number:
    have = (*numbers(text), 0, 0, 0)
    return have[0], have[1], have[2]


def _text(number: Number) -> str:
    return ".".join(map(str, number))


def _after(number: Number) -> Number:
    return number[0], number[1], number[2] + 1


@dataclass(frozen=True, slots=True)
class _Row:
    line: str  # "8.0"
    month: str
    state: str
    number: Number | None  # None: a fix without a number, or with an SDK's that says nothing
    unread: bool  # there is a number, and it is an SDK's
    kb: str
    part: str  # ASPNETCORE, or "" for the program itself


@dataclass(slots=True)
class _Lines:
    """What is known of each line's releases."""

    by_month: dict[str, dict[str, set[Number]]] = field(default_factory=dict)
    first_day: dict[str, dict[Number, str]] = field(default_factory=dict)

    def add(self, row: _Row, day: str) -> None:
        if row.number is None or row.state != FIXED:
            return
        self.by_month.setdefault(row.line, {}).setdefault(row.month, set()).add(row.number)
        days = self.first_day.setdefault(row.line, {})
        days[row.number] = min(day, days.get(row.number, day))

    def around(self, line: str, first: str, last: str) -> tuple[Number | None, Number | None]:
        """The highest number from before the first month and the lowest from after the last."""
        months = self.by_month.get(line, {})
        before = [n for month, some in months.items() if month < first for n in some]
        after = [n for month, some in months.items() if month > last for n in some]
        return max(before, default=None), min(after, default=None)

    def up_to(self, line: str, month: str) -> Number | None:
        months = self.by_month.get(line, {})
        return max((n for one, some in months.items() if one <= month for n in some), default=None)

    def since(self, line: str, day: str) -> Number | None:
        """The first release that Microsoft named on that day or later: it came with or after
        what was known by then."""
        days = self.first_day.get(line, {})
        return min((number for number, first in days.items() if first >= day), default=None)


# -- the programs ---------------------------------------------------------------------------


def visual_studio(rows: Rows) -> Reading:
    """NVD has no flaw in it that Microsoft's documents lack, and wrong ends for some."""
    major = {"visual-studio-2022": "17.", "visual-studio-2026": "18."}[rows.program.key]
    lines = {name: line for name, line in rows.lines.items() if name.startswith(major)}
    return _read(replace(rows, lines=lines), {}, nvd={})


def powershell(rows: Rows) -> Reading:
    return _read(rows, {}, nvd=_nvd(rows))


def dotnet(rows: Rows) -> Reading:
    nvd = _nvd(rows)
    return _read(rows, _runtime_numbers(rows, nvd), nvd=nvd)


def _nvd(rows: Rows) -> dict[str, list[Affected]]:
    """NVD's rows for Windows. They decide nothing that Microsoft's documents say."""
    found = {}
    for cve_id, own in rows.db.affected_by_name(rows.program.names).items():
        some = [
            row
            for row in own
            if row.source == "nvd" and (not row.platforms or "windows" in row.platforms)
        ]
        if some:
            found[cve_id] = some
    return found


# -- SDK numbers ----------------------------------------------------------------------------


def _runtime_numbers(
    rows: Rows, nvd: Mapping[str, Iterable[Affected]]
) -> dict[tuple[str, str], Number]:
    """The runtime that came with an update, by line and KB. Microsoft often names the SDK
    alone (8.0.126), whose number says nothing of the runtime's. Its other rows for the same
    update do, and without one NVD's most common end for that update's flaws: the highest
    would be too high for three of the seventy updates where both are known."""
    by_kb: dict[tuple[str, str], set[Number]] = {}
    unknown: dict[tuple[str, str], list[tuple[str, str]]] = {}
    lines = _Lines()
    for cve_id, own in rows.fixes.items():
        for fix in own:
            if fix.state != FIXED or not fix.build or fix.program.startswith(_PACKAGE):
                continue
            number, key = three(fix.build), (fix.line, fix.kb)
            if number[2] < _SDK:
                by_kb.setdefault(key, set()).add(number)
                lines.add(_row(fix, {}, ""), rows.day(cve_id))
            elif fix.kb and number[2] > _SDK:
                unknown.setdefault(key, []).append((cve_id, fix.month))
    found = {key: max(some) for key, some in by_kb.items() if key[1]}
    for key, some in unknown.items():
        if key in found:
            continue
        months = [month for _, month in some]
        low, high = lines.around(key[0], min(months), max(months))
        latest = _latest(rows, key[0])
        ends = [
            end
            for cve_id in {cve_id for cve_id, _ in some}
            for end in _ends(nvd.get(cve_id, ()), key[0])
            if (low is None or end > low) and (high is None or end < high)
            if latest is None or end <= latest
        ]
        if ends:
            found[key] = max(ends, key=lambda end: (ends.count(end), end))
    return found


def _latest(rows: Rows, line: str) -> Number | None:
    known = rows.lines.get(line) or rows.lines.get(line.removesuffix(".0"))
    return three(known.release.latest) if known and known.release.latest else None


def _ends(nvd: Iterable[Affected], line: str) -> set[Number]:
    """Where NVD's ranges end within a line."""
    ends = {three(row.end_excl) for row in nvd if row.end_excl}
    ends |= {_after(three(row.end_incl)) for row in nvd if row.end_incl}
    return {end for end in ends if end[:2] == three(line)[:2] and end[2]}


def _row(fix: ProgramFix, runtimes: Mapping[tuple[str, str], Number], title: str) -> _Row:
    number = three(fix.build) if fix.build else None
    unread = False
    if number is not None and fix.program.startswith(("dotnet", ASPNETCORE)) and number[2] >= _SDK:
        if number[2] == _SDK:
            number = (number[0], number[1], 0)
        else:
            number = runtimes.get((fix.line, fix.kb)) if fix.kb else None
            unread = number is None
    line = fix.line or (".".join(map(str, number[:2])) if number else "")
    of_dotnet = fix.program.startswith("dotnet")  # the row often names .NET, and the title its part
    part = ASPNETCORE if of_dotnet and _ASPNETCORE.match(title) else ""
    part = ASPNETCORE if fix.program == ASPNETCORE else part
    return _Row(line, fix.month, fix.state, number, unread, fix.kb, part)


# -- the answers ----------------------------------------------------------------------------


def _read(
    rows: Rows,
    runtimes: Mapping[tuple[str, str], Number],
    *,
    nvd: Mapping[str, Sequence[Affected]],
) -> Reading:
    reading = Reading()
    named: dict[str, list[_Row]] = {}
    packages: dict[str, list[ProgramFix]] = {}
    known = _Lines()
    # A flaw that .NET Framework has too is not in ASP.NET Core, whatever its title says: the
    # runtime has the same code, and Microsoft names that (CVE-2026-96233).
    shared = rows.db.framework_flaws() if rows.program.key == "dotnet" else frozenset()
    for cve_id, own in rows.fixes.items():
        for fix in own:
            if fix.program.startswith(UNKNOWN_NAME):
                reading.add(cve_id, [open_span(Why.NOT_READ)])
            elif fix.program.startswith(_PACKAGE):
                packages.setdefault(cve_id, []).append(fix)
            else:
                row = _row(fix, runtimes, "" if cve_id in shared else rows.title(cve_id))
                named.setdefault(cve_id, []).append(row)
                known.add(row, rows.day(cve_id))
    born = {_line(name): line.release.release_date for name, line in rows.lines.items()}
    also = {row.line for own_rows in named.values() for row in own_rows if row.line}
    lines = sorted({*born, *known.by_month, *also}, key=numbers)

    # A line that is later than those the end-of-life data has came when it was first named.
    known_until = max(map(numbers, born), default=None)
    for line in lines:
        if line not in born and known_until is not None and numbers(line) > known_until:
            born[line] = min(
                rows.day(cve_id)
                for cve_id, own_rows in named.items()
                if any(row.line == line for row in own_rows)
            )

    def from_before(line: str, day: str) -> bool:
        return not born.get(line) or born[line] < day

    for cve_id, own_rows in named.items():
        day = rows.day(cve_id)
        for line in lines:
            of_line = [row for row in own_rows if row.line == line]
            if of_line:
                ends = _ends(nvd.get(cve_id, ()), line)
                reading.add(cve_id, _in_line(line, of_line, known, day, ends))
                continue
            unfixed = all(row.state == NAMED for row in own_rows)
            if unfixed or from_before(line, day):
                since = None if unfixed else known.since(line, day)
                reading.add(cve_id, [_not_named(line, own_rows, since)])
    for cve_id, own in packages.items():
        if cve_id in named:
            continue
        for fix in own:
            end = known.up_to(fix.line, fix.month)
            if end is not None:
                unsaid = open_span(Why.NO_BUILD, line=fix.line, end=_text(end))
                reading.add(cve_id, [unsaid])
        day = rows.day(cve_id)
        for line in set(lines) - {fix.line for fix in own}:
            if from_before(line, day):
                reading.add(cve_id, [_not_named(line, [], known.since(line, day))])
    for cve_id, by_nvd in nvd.items():
        if cve_id not in rows.fixes:
            reading.add(cve_id, _by_nvd(by_nvd))
    reading.releases = {_text(n) for days in known.first_day.values() for n in days}
    reading.lines = {name: _up_to_date(name, line, known) for name, line in rows.lines.items()}
    return reading


def _up_to_date(name: str, line: Line, known: _Lines) -> Line:
    """The line with its newest release. The end-of-life data can be a release behind, and
    would make the fix that Microsoft names one that is not out yet. What came after the end of
    a line is not for all of it: ASP.NET Core 2.1 got a fix two years later, and .NET did not."""
    release = line.release
    latest, end = three(release.latest), release.eol_from
    named = [
        number
        for number, day in known.first_day.get(_line(name), {}).items()
        if number[:2] == latest[:2] and (not end or day <= end)
    ]
    newest = max(named, default=latest)
    if not release.latest or newest <= latest:
        return line
    return replace(line, release=replace(release, latest=_text(newest)))


def _line(name: str) -> str:
    return name if "." in name else f"{name}.0"  # endoflife.date: "8" and "3.1"


def _in_line(
    line: str, rows: Iterable[_Row], known: _Lines, day: str, ends: Iterable[Number]
) -> list[Span]:
    spans: list[Span] = []
    for part in sorted({row.part for row in rows}):
        own = [row for row in rows if row.part == part]
        spans += [replace(one, part=part) for one in _of_part(line, own, known, day, ends)]
    return spans


def _of_part(
    line: str, rows: list[_Row], known: _Lines, day: str, ends: Iterable[Number]
) -> list[Span]:
    fixed = [row for row in rows if row.state == FIXED]
    if not fixed:
        given = any(row.state != NAMED for row in rows)  # in a test version, before the first
        return [] if given else [open_span(Why.NO_FIX_NAMED, line=line)]
    found = [row.number for row in fixed if row.number is not None]
    spans = [span(_text(max(found)), line=line)] if found else []
    if any(row.unread for row in fixed):
        months = [row.month for row in rows]
        low, high = known.around(line, min(months), max(months))
        if low is not None:
            spans.append(span(_text(_after(low)), line=line))
        spans.append(open_span(Why.NO_BUILD, line=line, end=_text(high) if high else ""))
    elif not found:
        if ends:
            return [span(_text(max(ends)), line=line)]
        since = known.since(line, day)
        spans.append(open_span(Why.NO_BUILD, line=line, end=_text(since) if since else ""))
    return spans


def _not_named(line: str, rows: list[_Row], since: Number | None) -> Span:
    """Microsoft names other lines only. A release from after the flaw was known (``since``)
    has the fix or never needed it. Of the older ones it says nothing."""
    part = ASPNETCORE if {row.part for row in rows} == {ASPNETCORE} else ""
    unsaid = open_span(Why.LINE_NOT_NAMED, line=line, end=_text(since) if since else "")
    return replace(unsaid, part=part)


def _by_nvd(rows: Iterable[Affected]) -> list[Span]:
    """A flaw that Microsoft's documents do not name the program for. NVD copies much of them,
    and gives .NET one that they give to a library (CVE-2026-58641)."""
    spans = []
    for row in rows:
        start = row.start_incl
        if row.version:
            start, end = row.version, _after(three(row.version))
        elif row.end_excl:
            end = three(row.end_excl)
        elif row.end_incl:
            end = _after(three(row.end_incl))
        else:
            continue
        if row.start_excl:
            start = _text(_after(three(row.start_excl)))
        spans.append(span(_text(end), start=start, answer="possible", why=Why.ONLY_NVD))
    return spans
