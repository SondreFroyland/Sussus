"""What a Windows host's answers say together, for programs whose version is not simply an
entry's number (docs/ssh-windows-programs.md, section 9): SQL Server and Office, which have a
command of their own, and .NET, which is installed in parts."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import replace

from sussus.matching.windows_programs import (
    MAIN_PART,
    MAX_VERSIONS,
    SQL_FIRST,
    Installed,
    Known,
    numbers,
    office_line,
    program_named,
    sql_number,
    sql_year,
    with_line,
    with_year,
)


def settled(result: Known) -> Known:
    """What the parts of a list say together. A version that the list does not show is no gap
    when its own command read it. And .NET's parts are installed one by one, for each kind of
    processor: a program runs with the newest patch of a line, so older ones beside it do not
    count, and a line is one installation."""
    have = {
        with_year(i.program, i.program.year(i.version)) for i in result.installed if i.program.year
    }
    result.not_compared = {
        name: why
        for name, why in result.not_compared.items()
        if why != "elsewhere" or name not in have
    }
    whole = [one for one in result.installed if not one.part]
    lines: dict[tuple[str, str], dict[str, Installed]] = {}
    for one in result.installed:
        if one.part:
            parts = lines.setdefault((one.program.key, one.line), {})
            other = parts.get(one.part)
            if other is None or numbers(one.version) > numbers(other.version):
                parts[one.part] = one
    for parts in lines.values():
        kinds: dict[str, str] = {}
        for part, one in parts.items():
            kind = part.split(" ")[0]
            if kind not in kinds or numbers(one.version) < numbers(kinds[kind]):
                kinds[kind] = one.version
        any_one = next(iter(parts.values()))
        first = f"{any_one.line}.0"
        if MAIN_PART not in kinds and set(kinds.values()) == {first}:
            # The runtime beside it says "11.0.0 RC 2", and this one only "11.0.0".
            result.not_compared.setdefault(with_line(any_one.program, any_one.line), "test_version")
            continue
        lowest = min(kinds.values(), key=numbers)
        whole.append(
            replace(
                any_one,
                version=lowest,
                part="",
                parts=tuple(sorted(kinds.items())),
                processor=_behind(parts, lowest),
                processors=_by_processor(parts),
            )
        )
    result.installed = whole
    return result


def _by_processor(parts: Mapping[str, Installed]) -> tuple[tuple[str, str], ...]:
    """The lowest version for each kind of processor that the names say."""
    lowest: dict[str, str] = {}
    for part, one in parts.items():
        processor = part.partition(" ")[2]
        if processor and numbers(one.version) < numbers(lowest.get(processor, "99999")):
            lowest[processor] = one.version
    return tuple(sorted(lowest.items()))


def _behind(parts: Mapping[str, Installed], lowest: str) -> str:
    """The kinds of processor that a part has the lowest version for ("x86"), when it has a
    later one for another: each is updated by itself, and the list shows both."""
    old: dict[str, set[str]] = {}
    later: set[str] = set()
    for part, one in parts.items():
        kind, _, processor = part.partition(" ")
        if one.version == lowest:
            old.setdefault(kind, set()).add(processor)
        else:
            later.add(kind)
    named = set[str]().union(*old.values()) - {""}
    return " and ".join(sorted(named)) if later.intersection(old) else ""


# -- SQL Server's instances and Office's build, which the list does not show ------------------

# An instance's name. In the code pages of Japan and Taiwan the second byte of some letters is a
# backslash, which then follows something that is not one of ASCII's letters.
_NAME = r"((?:[^\\]|(?<=[^\x00-\x7f])\\)+)"
_SQL_INSTANCE = re.compile(rf"MSSQL(1[0-9])(?:_([0-9]{{1,2}}))?\.{_NAME}\\Setup", re.IGNORECASE)
# Windows' own database, for WSUS and others.
_WINDOWS_DATABASE = re.compile(r".*##WID|SQLWID", re.IGNORECASE)
_SQL_PARTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SQL Server LocalDB", re.compile(r"MSSQL1[0-9]E\.LOCALDB\\Setup", re.IGNORECASE)),
    (
        "SQL Server Analysis Services",
        re.compile(rf"MSAS1[0-9](?:_[0-9]{{1,2}})?\.{_NAME}\\Setup", re.IGNORECASE),
    ),
    (
        "SQL Server Reporting Services",
        re.compile(rf"MSRS1[0-9](?:_[0-9]{{1,2}})?\.{_NAME}\\Setup", re.IGNORECASE),
    ),
    ("SQL Server 2005 or older", re.compile(r"MSSQL\.[0-9]+\\Setup", re.IGNORECASE)),
)


def sql_instances(levels: Mapping[str, str]) -> Known:
    """The instances of SQL Server, by the keys below its own one and their ``PatchLevel``.
    The customer chose an instance's name, so the key is not kept. Below an instance's key,
    and beside it, are parts whose numbers stay behind after an update."""
    result, program = Known(), program_named("sql-server")
    for key, level in levels.items():
        if word := next((w for w, pattern in _SQL_PARTS if pattern.fullmatch(key)), ""):
            result.not_compared[word] = "no_builds"
        found = _SQL_INSTANCE.fullmatch(key)
        if found is None or _WINDOWS_DATABASE.fullmatch(found[3]):
            continue
        have = numbers(version := sql_number(level.strip()))
        year = sql_year(f"{found[1]}.{found[2] or 0}")
        name = with_year(program, year) if year else program.name
        if not have or have[0] != int(found[1]) or sql_year(version) != year:
            result.not_compared[name] = "not_read"
        elif not year:
            result.not_compared[name] = "other_generation"
        elif have < SQL_FIRST.get(have[0], have):
            result.not_compared[name] = "test_version"
        else:
            one = Installed(program, version, program.line(version))
            if one in result.installed:
                continue
            if len(result.installed) == MAX_VERSIONS:
                result.not_compared[program.name] = "too_many"
                break
            result.installed.append(one)
    return result


def office_builds(versions: Iterable[str], named: Iterable[str]) -> Known:
    """Office's own number, for the LTSC editions that the list names ("Microsoft Office LTSC
    2024"). All that Click-to-Run installs has one number. That of another update channel says
    nothing of the fixes in this one."""
    result, program = Known(), program_named("office-ltsc")
    found = {version for text in versions if len(numbers(version := text.strip())) == 4}
    for name in (one for one in named if one.startswith(program.name)):
        mine = {one for one in found if with_year(program, office_line(one)) == name}
        for version in sorted(mine):
            result.installed.append(Installed(program, version, office_line(version)))
        if found and not mine:
            result.not_compared[name] = "no_builds"
    return result
