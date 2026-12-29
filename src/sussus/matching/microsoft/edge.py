"""Edge, and the WebView2 runtime that is built from the same code.

Microsoft names the builds of two channels under one product name: the ordinary one, with a
new major version every few weeks, and Extended Stable, which stays on some of them longer
and gets the fixes there. So a flaw can have a fix in two majors (CVE-2026-141683:
156.0.4314.140 and 158.0.4370.61), and between them the ordinary builds still have it.

Most of the flaws are Chromium's. Where Microsoft names no build, NVD knows the number of
Chrome's fix, and other flaws with the same number say which Edge build has it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace

from sussus.matching.microsoft.rows import Reading, Rows, bound, next_month, open_span, span
from sussus.matching.program_flaws import EXTENDED, ORDINARY, Span, Why, given_elsewhere
from sussus.matching.program_verdict import on_another
from sussus.matching.windows_programs import numbers
from sussus.vulndb.models import FIXED, UNKNOWN_NAME, Affected, ProgramFix

type Build = tuple[int, ...]  # four numbers, or the major alone

_EXTENDED_LINE = "Extended Stable"
_CHROME = "google:chrome"
_NOT_A_CHROME = 10_000  # a third number that no Chrome has: NVD's "9999" stands for "any"
# Fixes that Microsoft's release notes name and its rows do not
# (https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnotes-security). 109 is the
# last Edge for Windows 7, 8.1, Server 2012 and 2012 R2, and got some fixes of its own.
_FROM_THE_NOTES: Mapping[str, Build] = {
    "CVE-2023-0941": (109, 0, 1518, 95),
    "CVE-2023-2033": (109, 0, 1518, 100),
    "CVE-2023-2136": (109, 0, 1518, 100),
    "CVE-2023-3079": (109, 0, 1518, 115),
    "CVE-2023-4863": (109, 0, 1518, 140),
    "CVE-2026-87491": (152, 0, 4191, 66),
}
_ON_ANOTHER = re.compile(r"\bon (?:Mac|macOS|Linux|Android|iOS)$", re.IGNORECASE)
_UNSURE = -1  # behind the four numbers of a build: the fix is in this one or a later one


def is_slow(major: int) -> bool:
    """Whether Extended Stable has the major: the even ones from 94 on, and every fourth from
    152 on (https://learn.microsoft.com/en-us/deployedge/microsoft-edge-channels)."""
    return major >= 94 and major % (2 if major <= 152 else 4) == 0


def _slow_before(major: int) -> int:
    return next((m for m in range(major - 1, 93, -1) if is_slow(m)), 0)


def _slow_after(major: int) -> int:
    return next(m for m in range(max(major, 93) + 1, major + 95) if is_slow(m))


@dataclass(slots=True)
class _Flaw:
    builds: set[Build] = field(default_factory=set)
    slow: set[Build] = field(default_factory=set)  # those named under Extended Stable
    majors: set[int] = field(default_factory=set)  # where no build can be read
    chrome: Build = ()  # Chrome's fix
    month: str = ""  # Microsoft's first document about it


@dataclass(slots=True)
class Channels:
    """Which builds are Extended Stable's. The version alone does not say it."""

    named: dict[int, set[Build]] = field(default_factory=dict)  # by major
    first: dict[int, Build] = field(default_factory=dict)  # Extended Stable's first, by major

    def is_extended(self, version: str) -> bool:
        """It has a major that a later one has followed, and a build that Microsoft names for
        Extended Stable, or one more than one above every ordinary build that is named."""
        have = numbers(version)
        major = have[0] if have else 0
        if len(have) != 4 or not is_slow(major) or major not in self.named:
            return False
        if max(self.named) <= major:
            return False
        first = self.first.get(major)
        if first is not None and have >= first:
            return True
        ordinary = [build for build in self.named[major] if first is None or build < first]
        return bool(ordinary) and have > _next(max(ordinary))


def edge(rows: Rows) -> Reading:
    return _read(rows)


def webview2(rows: Rows) -> Reading:
    """Microsoft names Edge and not WebView2, which lacks some of Edge's parts. So a flaw is
    possible, except the two that name WebView2. It has one channel."""
    reading = _read(rows)
    for cve_id, spans in reading.spans.items():
        spans[:] = [one for one in spans if one.line != EXTENDED]
        if "webview2" not in rows.title(cve_id).lower():
            spans[:] = [_possible(one, Why.EDGE_IS_NAMED) for one in spans]
    reading.extended = None
    return reading


def _possible(one: Span, why: Why) -> Span:
    return replace(one, answer="possible", why=why) if one.answer == "affected" else one


def _read(rows: Rows) -> Reading:
    flaws: dict[str, _Flaw] = {}
    chrome = rows.db.affected_by_name((_CHROME,))
    for cve_id, own in rows.fixes.items():
        nvd = [row for row in chrome.get(cve_id, ()) if row.source == "nvd"]
        if not _of_another_system(rows, cve_id, nvd):
            flaws[cve_id] = _flaw(own, nvd)
    _drop_misprints(flaws)
    channels = _channels(flaws)
    fixes = {cve_id: _by_major(flaw, channels) for cve_id, flaw in flaws.items()}
    by_chrome, at_least = _edge_of_chrome(flaws, fixes)
    months = _months(flaws)
    reading = Reading(extended=channels.is_extended)
    for cve_id, flaw in flaws.items():
        major = flaw.chrome[0] if flaw.chrome in at_least else 0
        fix = dict(fixes[cve_id])
        if major:
            fix[major] = (*at_least[flaw.chrome], _UNSURE)
        if (noted := _FROM_THE_NOTES.get(cve_id)) is not None:
            fix[noted[0]] = noted
        spans = _spans(fix, noted) + _after(fix, flaw.chrome, channels, by_chrome)
        if not spans:
            spans = [open_span(Why.NO_BUILD, end=bound(months, next_month(flaw.month)))]
        if any(one.program.startswith(UNKNOWN_NAME) for one in rows.fixes[cve_id]):
            spans.append(open_span(Why.NOT_READ))
        if on_another(rows.records[cve_id].description):
            spans = [_possible(one, Why.ANOTHER_SYSTEM) for one in spans]
        reading.add(cve_id, [part for one in spans for part in _by_channel(one)])
    reading.releases = {
        _text(build)
        for builds in channels.named.values()
        for build in builds
        if _before(build) not in builds
    }
    return reading


def _text(build: Build) -> str:
    return ".".join(map(str, build))


def _next(build: Build) -> Build:
    return (*build[:3], build[3] + 1)


def _before(build: Build) -> Build:
    return (*build[:3], build[3] - 1)


# -- reading the rows -----------------------------------------------------------------------


def _flaw(own: Iterable[ProgramFix], nvd: Iterable[Affected]) -> _Flaw:
    own = list(own)
    flaw = _Flaw(month=min(fix.month for fix in own))
    for fix in own:
        build = numbers(fix.build) if fix.state == FIXED else ()
        if len(build) == 4:
            flaw.builds.add(build)
            if fix.line == _EXTENDED_LINE:
                flaw.slow.add(build)
        elif build:
            flaw.majors.add(build[0])
    ends = [numbers(row.end_excl) for row in nvd] + [numbers(row.end_incl)[:1] for row in nvd]
    whole = [end for end in ends if _is_whole(end)]
    flaw.chrome = max(whole or [end[:1] for end in ends if end], default=())
    return flaw


def _is_whole(chrome: Build) -> bool:
    return len(chrome) == 4 and chrome[2] < _NOT_A_CHROME


def _of_another_system(rows: Rows, cve_id: str, nvd: Iterable[Affected]) -> bool:
    """Whether the flaw is for another system than Windows only, by Chrome's text, or by
    Microsoft's own title (CVE-2025-24201: "Out of bounds write in GPU on Mac")."""
    if _ON_ANOTHER.search(rows.title(cve_id)):
        return True
    systems = [set(row.platforms.split("|")) for row in nvd]
    for_windows = [some for some in systems if "microsoft:windows" in some]
    apart = len(for_windows) < len(systems) or any(len(some) == 1 for some in for_windows)
    if for_windows and apart:
        return False  # NVD gives Windows an end of its own (CVE-2025-14174)
    return given_elsewhere(rows.records[cve_id].description, rows.program)


def _drop_misprints(flaws: Mapping[str, _Flaw]) -> None:
    """The third number is the same in a whole major. "96.0.1954.29" is a misprint of 1054:
    then only the major is known."""
    usual: dict[int, int] = {}
    for flaw in flaws.values():
        for build in flaw.builds:
            usual[build[0]] = min(build[2], usual.get(build[0], build[2]))
    for flaw in flaws.values():
        misprints = {build for build in flaw.builds if build[2] != usual[build[0]]}
        flaw.builds -= misprints
        flaw.slow -= misprints
        flaw.majors |= {build[0] for build in misprints}


def _channels(flaws: Mapping[str, _Flaw]) -> Channels:
    found = Channels()
    for flaw in flaws.values():
        newest = max(flaw.builds, default=())
        for build in flaw.builds:
            major = build[0]
            found.named.setdefault(major, set()).add(build)
            earlier = major < newest[0] or major < (flaw.chrome or (0,))[0]
            if is_slow(major) and (earlier or build in flaw.slow):
                found.first[major] = min(build, found.first.get(major, build))
    return found


def _months(flaws: Mapping[str, _Flaw]) -> dict[str, str]:
    """The newest build that each month's document names."""
    found: dict[str, Build] = {}
    for flaw in flaws.values():
        found[flaw.month] = max(found.get(flaw.month, ()), *flaw.builds, ())
    return {month: _text(build) for month, build in found.items() if build}


def _by_major(flaw: _Flaw, channels: Channels) -> dict[int, Build]:
    """The fix in each major. Phones often get a build one above the desktop's."""
    fix: dict[int, Build] = {}
    for build in flaw.builds:
        major = build[0]
        own = _before(build) if _before(build) in channels.named[major] else build
        fix[major] = min(own, fix.get(major, own))
    return {major: (major,) for major in flaw.majors} | fix


def _edge_of_chrome(
    flaws: Mapping[str, _Flaw], fixes: Mapping[str, Mapping[int, Build]]
) -> tuple[dict[Build, Build], dict[Build, Build]]:
    """The Edge build that has a Chrome fix, by what most flaws with that fix name. The second
    part: for a build that must be a misprint, the one that it is at least. A later Chrome fix
    cannot be in an earlier Edge: 126.0.6478.126 has ".8" for ".81"."""
    named: dict[Build, list[Build]] = {}  # an Edge build for each flaw
    for cve_id, flaw in flaws.items():
        build = fixes[cve_id].get(flaw.chrome[0], ()) if len(flaw.chrome) == 4 else ()
        if len(build) == 4:
            named.setdefault(flaw.chrome, []).append(build)
    usual = {
        chrome: max(set(builds), key=lambda build: (builds.count(build), build))
        for chrome, builds in named.items()
    }
    at_least: dict[Build, Build] = {}
    for chrome, build in usual.items():
        above = [
            usual[other]
            for other in usual
            if other[0] == chrome[0] and other < chrome and usual[other] > build
            if len(named[other]) > 1
        ]
        if above:
            at_least[chrome] = max(above)
    return {c: build for c, build in usual.items() if c not in at_least}, at_least


# -- the answers ----------------------------------------------------------------------------


def _spans(fix: Mapping[int, Build], noted: Build | None) -> list[Span]:
    """Up to the first fix, and from the next major on after one of Extended Stable, which the
    ordinary builds after it do not have. After another fix, nobody says."""
    spans: list[Span] = []
    start = 0
    for major in sorted(fix):
        end = fix[major]
        sure = not start or is_slow(start - 1) or (noted is not None and start - 1 == noted[0])
        first = str(start) if start else ""
        if len(end) == 1:
            spans += _up_to(first, str(major), sure=sure)
            spans.append(open_span(Why.NO_BUILD, start=str(major), end=str(major + 1)))
        elif len(end) == 5:
            spans += _up_to(first, _text(end[:4]), sure=sure)
            spans.append(open_span(Why.NO_BUILD, start=_text(end[:4]), end=str(major + 1)))
        else:
            spans += _up_to(first, _text(end), sure=sure)
        start = major + 1
    return spans


def _up_to(start: str, end: str, *, sure: bool) -> list[Span]:
    if start == end:
        return []
    if sure:
        return [span(end, start=start)]
    return [open_span(Why.LINE_NOT_NAMED, start=start, end=end)]


def _after(
    fix: Mapping[int, Build], chrome: Build, channels: Channels, by_chrome: Mapping[Build, Build]
) -> list[Span]:
    """When Microsoft names no build, or only Extended Stable's: up to the Edge build that has
    Chrome's fix. Without that number, up to the next major of Extended Stable, nobody says."""
    start = ""
    if fix:
        major = max(fix)
        first = channels.first.get(major)
        if first is None or len(fix[major]) != 4 or fix[major] < first:
            return []
        if chrome and chrome[0] <= major:
            return []
        start = str(major + 1)
        if not chrome:
            return [open_span(Why.LINE_NOT_NAMED, start=start, end=str(_slow_after(major)))]
    if not chrome:
        return []
    if build := by_chrome.get(chrome):
        return [span(_text(build), start=start, answer="possible", why=Why.CHROMES_FIX)]
    end, after = str(chrome[0]), str(chrome[0] + 1)
    spans = [span(end, start=start, answer="possible", why=Why.CHROMES_FIX)] if start != end else []
    return [*spans, open_span(Why.NO_BUILD, start=end, end=after)]


def _by_channel(one: Span) -> list[Span]:
    """Extended Stable stays on a major after the ordinary Edge has left it. A flaw whose fix
    is named only for a major between it and its next one is not settled there: that build may
    have got the fix, and Microsoft's rows do not say so."""
    end = numbers(one.end)
    if one.answer == "not_settled" or not end or is_slow(end[0]):
        return [one]
    slow = _slow_before(end[0])
    if slow < (numbers(one.start) or (0,))[0] or not slow:
        return [one]
    parts = [replace(one, line=ORDINARY)]
    if one.start != str(slow):
        parts.append(replace(one, end=str(slow), line=EXTENDED))
    not_said = open_span(Why.LINE_NOT_NAMED, line=EXTENDED, start=str(slow), end=str(slow + 1))
    return [*parts, not_said]
