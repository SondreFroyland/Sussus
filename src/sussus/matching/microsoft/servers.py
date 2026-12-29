"""SQL Server, by year and branch, and Office LTSC (docs/ssh-windows-programs.md, section 9).

SQL Server has two branches a year: security updates alone (GDR), and cumulative updates
(CU). A server cannot go back from the second to the first. The build says which one it is
on. A flaw has a build of its own in each, so a server is compared with its own branch only:
NVD's ranges for the cumulative updates start right after the other branch's fix, and would
accuse every updated GDR server (CVE-2024-21303).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import replace

from sussus.matching.microsoft.rows import (
    Reading,
    Rows,
    bound,
    highest,
    lowest,
    open_span,
    span,
)
from sussus.matching.program_flaws import Line, Span, Why
from sussus.matching.windows_programs import office_line, sql_line, sql_number
from sussus.vulndb.models import FIXED, UNKNOWN_NAME, ProgramFix

# The updates of the years when Microsoft's rows had no build, by the number of the update,
# from Microsoft's lists of SQL Server's builds.
_BUILD_OF_KB: Mapping[str, str] = {
    "4583458": "15.0.2080.9",
    "4583459": "15.0.4083.2",
    "4293803": "14.0.2002.14",
    "4494351": "14.0.2014.14",
    "4505224": "14.0.2027.2",
    "4583456": "14.0.2037.2",
    "4293805": "14.0.3035.2",
    "4494352": "14.0.3103.1",
    "4505225": "14.0.3192.2",
    "4583457": "14.0.3370.1",
    "4293802": "13.0.5081.1",
    "4505220": "13.0.5101.9",
    "4532097": "13.0.5102.14",
    "4583460": "13.0.5103.6",
    "4458621": "13.0.5201.2",
    "4505222": "13.0.5366.0",
    "4535706": "13.0.5622.0",
    "4583461": "13.0.5865.1",
    "4019089": "13.0.4206.0",
    "4458842": "13.0.4224.16",
    "4505219": "13.0.4259.0",
    "4293808": "13.0.4522.0",
    "4505221": "13.0.4604.0",
    "3194716": "13.0.1722.0",
    "3194717": "13.0.2186.6",
}
# In no list of builds: the row's update, KB5026806, is CU5.
_MISPRINTS: Mapping[str, str] = {"16.0.4053.3": "16.0.4045.3"}
# In Reporting Services or Analysis Services, by their texts. Those are parts of their own.
_IN_A_PART = frozenset({"CVE-2020-0618", "CVE-2019-1332", "CVE-2019-0819"})
_SP3 = ("2016 SP3 GDR", "2016 SP3 Azure Connect")

_BRANCHES: Mapping[str, tuple[str, ...]] = {
    "2016": (
        "2016 GDR",
        "2016 CU",
        "2016 SP1 GDR",
        "2016 SP1 CU",
        "2016 SP2 GDR",
        "2016 SP2 CU",
        *_SP3,
    ),
    **{year: (f"{year} GDR", f"{year} CU") for year in ("2017", "2019", "2022", "2025")},
}
# The end-of-life data's name for each line. ``sql_line`` makes the lines of builds.
_SUPPORT: Mapping[str, str] = {
    "2008": "10.00",
    "2008 SP1": "10.00-sp1",
    "2008 SP2": "10.00-sp2",
    "2008 SP3": "10.00-sp3",
    "2008 SP4": "10.0-sp4",
    "2008 R2": "10.50-r2",
    "2008 R2 SP1": "10.50-sp1",
    "2008 R2 SP2": "10.50-sp2",
    "2008 R2 SP3": "10.50-sp3",
    "2012": "11.0",
    "2012 SP1": "11.0-sp1",
    "2012 SP2": "11.0-sp2",
    "2012 SP3": "11.0-sp3",
    "2012 SP4": "11.0-sp4",
    "2014": "12.0",
    "2014 SP1": "12.0-sp1",
    "2014 SP2": "12.0-sp2",
    "2014 SP3": "12.0-sp3",
    "2016 GDR": "13.0",
    "2016 CU": "13.0",
    "2016 SP1 GDR": "13.0-sp1",
    "2016 SP1 CU": "13.0-sp1",
    "2016 SP2 GDR": "13.0-sp2",
    "2016 SP2 CU": "13.0-sp2",
    "2016 SP3 GDR": "13.0-sp3",
    "2016 SP3 Azure Connect": "13.0-sp3-acp",
    "2017 GDR": "14.0",
    "2017 CU": "14.0",
    "2019 GDR": "15.0",
    "2019 CU": "15.0",
    "2022 GDR": "16.0",
    "2022 CU": "16.0",
    "2025 GDR": "17.0",
    "2025 CU": "17.0",
}


# Microsoft's rows about these years are not read (vulndb/sources/msrc_programs.py).
_TOO_OLD = frozenset(line for line in _SUPPORT if line[:4] not in _BRANCHES)


def sql_server(rows: Rows) -> Reading:
    reading = Reading()
    builds: dict[str, dict[str, set[str]]] = {}  # CVE -> branch -> its builds
    named: dict[str, dict[str, set[tuple[str, str]]]] = {}  # CVE -> year -> its documents
    unread: set[str] = set()
    months: dict[str, dict[str, str]] = {}  # branch -> month -> its highest build
    for cve_id, own in rows.fixes.items():
        for fix in own:
            if fix.program.startswith(UNKNOWN_NAME):
                unread.add(cve_id)
                continue
            year = fix.program.removeprefix("sql-server-")
            named.setdefault(cve_id, {}).setdefault(year, set()).add((fix.month, fix.document))
            build = _sql_build(fix)
            if not build:
                continue
            branch = sql_line(build)
            builds.setdefault(cve_id, {}).setdefault(branch, set()).add(build)
            of_branch = months.setdefault(branch, {})
            of_branch[fix.month] = highest((build, of_branch.get(fix.month, build)))
            reading.releases.add(build)
            if fix.kb:
                reading.updates[build] = f"KB{fix.kb}"
    for cve_id, years in named.items():
        for year, documents in years.items():
            for branch in _BRANCHES.get(year, ()):
                own_builds = builds.get(cve_id, {}).get(branch, set())
                month = min(documents)[0]
                spans = (
                    _of_branch(branch, own_builds)
                    if own_builds
                    else _without_build(
                        branch,
                        {b for b in builds.get(cve_id, {}) if b.startswith(year)},
                        bound(months.get(branch, {}), month, rows.day(cve_id)),
                    )
                )
                reading.add(cve_id, _in_a_part(spans) if cve_id in _IN_A_PART else spans)
    for cve_id in unread:
        reading.add(cve_id, [open_span(Why.NOT_READ)])
    reading.lines = _sql_support(rows.lines, months)
    reading.only_support = _TOO_OLD
    return reading


def _sql_build(fix: ProgramFix) -> str:
    build = fix.build if fix.state == FIXED else ""
    build = build or _BUILD_OF_KB.get(fix.kb, "")
    return sql_number(_MISPRINTS.get(build, build)) if build else ""


def _of_branch(branch: str, builds: Iterable[str]) -> list[Span]:
    """Below the lowest build the flaw is there, and from the highest on it is not. Between
    them Microsoft names a second update for it, without saying why."""
    low, high = lowest(builds), highest(builds)
    spans = [span(low, line=branch)]
    if low != high:
        spans.append(span(high, start=low, line=branch, answer="possible", why=Why.LATER_UPDATE))
    return spans


def _without_build(branch: str, elsewhere: Iterable[str], fixed_by: str) -> list[Span]:
    """A flaw of the same year that is not named for the branch."""
    if branch in _SP3 and elsewhere and not set(elsewhere) & set(_SP3):
        return []  # Service Pack 3 came after the last flaw that only older packs are named for
    if branch.startswith("2016 ") and branch not in _SP3:
        return [open_span(Why.LINE_NOT_NAMED, line=branch)]
    return [open_span(Why.NO_BUILD, line=branch, end=fixed_by)]


def _in_a_part(spans: Iterable[Span]) -> list[Span]:
    return [
        replace(one, answer="possible", why=Why.PART_OF_IT) if one.answer == "affected" else one
        for one in spans
    ]


def _sql_support(
    known: Mapping[str, Line], months: Mapping[str, Mapping[str, str]]
) -> dict[str, Line]:
    """The support dates of each line. "Latest" there is the newest cumulative update only: a
    server on the other branch would look old. So it is the newest that Microsoft's rows have."""
    lines = {}
    for line, name in _SUPPORT.items():
        if name in known:
            lines[line] = _with_newest(known[name], months.get(line, {}))
    return lines


def _with_newest(line: Line, months: Mapping[str, str]) -> Line:
    """The line, with the newest update that Microsoft's rows have: month -> build."""
    latest = highest(months.values()) if months else ""
    # A later document can point to the same update for a new flaw, and so can one from before
    # it: 2024-01 names the updates of September 2025 for CVE-2024-21907. The update came
    # after the one below it.
    named = [month for month, build in months.items() if build == latest]
    others = [build for build in months.values() if build != latest]
    below = highest(others) if others else ""
    since = min((month for month, build in months.items() if build == below), default="")
    first = min((month for month in named if month >= since), default=max(named, default=""))
    return Line(replace(line.release, latest=latest), first)


# -- Office LTSC ----------------------------------------------------------------------------

_OFFICE_SUPPORT: Mapping[str, str] = {"2021": "2021", "2024": "2024-ltsc"}
_YEAR = re.compile(r"office-ltsc-([0-9]{4})")


def office_ltsc(rows: Rows) -> Reading:
    """Microsoft's rows have builds from September 2026 on. Before that they have a web address:
    those flaws are not settled below the first build that is named after them."""
    reading = Reading()
    months: dict[str, dict[str, str]] = {}
    for own in rows.fixes.values():
        for fix in own:
            if fix.state == FIXED and fix.build:
                of_year = months.setdefault(office_line(fix.build), {})
                of_year[fix.month] = highest((fix.build, of_year.get(fix.month, fix.build)))
                reading.releases.add(fix.build)
    for cve_id, own in rows.fixes.items():
        by_year: dict[str, list[ProgramFix]] = {}
        for fix in own:
            if m := _YEAR.fullmatch(fix.program):
                by_year.setdefault(m[1], []).append(fix)
            else:
                reading.add(cve_id, [open_span(Why.NOT_READ)])
        for year, named in by_year.items():
            builds = {fix.build for fix in named if fix.state == FIXED and fix.build}
            if builds:
                reading.add(cve_id, _of_branch(year, builds))
                continue
            month = min(fix.month for fix in named)
            fixed_by = bound(months.get(year, {}), month, rows.day(cve_id))
            reading.add(cve_id, [open_span(Why.NO_BUILD, line=year, end=fixed_by)])
    for year, name in _OFFICE_SUPPORT.items():
        if name in rows.lines:
            reading.lines[year] = _with_newest(rows.lines[name], months.get(year, {}))
    return reading
