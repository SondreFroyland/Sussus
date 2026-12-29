"""Windows' list of installed programs (docs/ssh-windows-programs.md, section 3).

Four ``reg.exe query`` commands: the names and the versions, in the 64-bit view and in the
32-bit one. Two more read what the list does not show: the build of each instance of SQL
Server, and Office's own. An answer names each entry's key on a line of its own, and the
value below it::

    HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\7-Zip
        DisplayName    REG_SZ    7-Zip 26.06 (x64)

    End of search: 1 match(es) found.

The number in the last line must be that of the value lines, or the list counts as not read:
an answer that broke off looks whole otherwise, and a name with a line break in it could
invent an entry. Only the number is read, because the words are in the host's language.

The list can say something about a person. So it is read into memory, compared with the table
in ``matching/windows_programs.py``, and dropped: a host's record holds the programs of that
table and the number of the rest (section 8 of the note).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from sussus.matching.program_builds import office_builds, settled, sql_instances
from sussus.matching.windows_programs import MAIN_PART, Entry, Known, known, stored

# The two lists, and the commands that read the names and the versions of each.
VIEWS: dict[str, tuple[str, str]] = {
    "64": ("win-programs-64", "win-versions-64"),
    "32": ("win-programs-32", "win-versions-32"),
}
# What a program's own command reads, by the program it is about.
SQL, OFFICE = "sql", "office"
BUILDS: dict[str, str] = {SQL: "win-sql-builds", OFFICE: "win-office-build"}
OWN_COMMAND = {"sql-server": SQL, "office-ltsc": OFFICE}  # by the program's key
PROGRAM_COMMANDS = (*(command for pair in VIEWS.values() for command in pair), *BUILDS.values())

_KEY = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\"
_SQL_KEY = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Microsoft SQL Server\\"
_OFFICE_KEY = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Office\\ClickToRun\\Inventory\\"
_NAME, _VERSION = "DisplayName", "DisplayVersion"
_TEXT = frozenset({"REG_SZ", "REG_EXPAND_SZ"})


@dataclass(slots=True)
class ListAnswer:
    """What one command gave. ``error``: the code of ``net/ssh.py`` when it broke off."""

    text: str = ""
    exit_status: int | None = None
    truncated: bool = False
    error: str | None = None
    error_text: int | None = 0  # ``CommandOutput.error_text``


@dataclass(slots=True)
class ProgramView:
    """One of the two lists. ``reason``: why it was not read, "" when it was."""

    reason: str = ""
    entries: int = 0
    known: Known = field(default_factory=Known)


@dataclass(slots=True)
class ProgramList:
    views: dict[str, ProgramView]
    # The answers of a program's own command. Most hosts have neither program, and then the
    # command fails like one that may not read. So a reason here is no gap by itself: an entry
    # in the lists whose version was not found is.
    builds: dict[str, ProgramView] = field(default_factory=dict)

    @property
    def read(self) -> bool:
        """Whether both lists were read to the end."""
        return not any(view.reason for view in self.views.values())

    @property
    def answers(self) -> dict[str, ProgramView]:
        """The lists, and the programs' own commands."""
        return {**self.views, **self.builds}

    @property
    def unread(self) -> dict[str, str]:
        """What was not read whole, and why. That a program's own command found nothing is no
        failure."""
        found = {name: view.reason for name, view in self.views.items() if view.reason}
        return found | {
            name: view.reason
            for name, view in self.builds.items()
            if view.reason not in ("", "no_answer")
        }

    @property
    def entries(self) -> int:
        return sum(view.entries for view in self.views.values())

    def whole(self) -> Known:
        """What they all say. A program that one of them has is not one another resembles."""
        result = Known()
        for view in self.answers.values():
            result.installed += [i for i in view.known.installed if i not in result.installed]
            for name, why in view.known.not_compared.items():
                if result.not_compared.get(name, "elsewhere") == "elsewhere":
                    result.not_compared[name] = why  # what a program's own command says of it
            result.resembling += [n for n in view.known.resembling if n not in result.resembling]
            result.unknown += view.known.unknown
        result = settled(result)
        if not self.read:
            result.installed = [
                replace(i, main_unread=True) if i.parts and MAIN_PART not in dict(i.parts) else i
                for i in result.installed
            ]
        seen = {i.program.name for i in result.installed} | set(result.not_compared)
        result.resembling = [name for name in result.resembling if name not in seen]
        return result

    def record(self) -> dict[str, Any]:
        return {
            name: {"reason": view.reason}
            if view.reason
            else {
                "reason": "",
                "entries": view.entries,
                "installed": [
                    [i.program.key, i.version, *(["esr"] if i.esr else []), *_part(i.part)]
                    for i in view.known.installed
                ],
                "not_compared": dict(view.known.not_compared),
                "resembling": list(view.known.resembling),
                "unknown": view.known.unknown,
            }
            for name, view in self.answers.items()
        }

    @classmethod
    def load(cls, data: Mapping[str, Any]) -> ProgramList:
        views: dict[str, ProgramView] = {}
        builds: dict[str, ProgramView] = {}
        for name, one in data.items():
            rows = [
                stored(key, version, "esr" in rest, next((r for r in rest if r != "esr"), ""))
                for key, version, *rest in _rows(one)
            ]
            (builds if name in BUILDS else views)[name] = ProgramView(
                one["reason"],
                one.get("entries", 0),
                Known(
                    [row for row in rows if row is not None],
                    dict(one.get("not_compared") or {}),
                    list(one.get("resembling") or []),
                    one.get("unknown", 0),
                ),
            )
        return cls(views, builds)


def _part(part: str) -> list[str]:
    return [part] if part else []


def _rows(view: Mapping[str, Any]) -> Iterable[list[str]]:
    return view.get("installed") or []


def not_run() -> ProgramList:
    """The record of a login that ended before the list."""
    return read_lists({})


def read_lists(answers: Mapping[str, ListAnswer]) -> ProgramList:
    # What the shell itself prints on the error stream stands in the whole answers too.
    usual = {0, *(a.error_text for a in answers.values() if a.exit_status == 0)} - {None}
    views = {name: _view(answers, usual, *pair) for name, pair in VIEWS.items()}
    named = {name for view in views.values() for name in view.known.not_compared}
    return ProgramList(
        views,
        {
            SQL: _builds(answers, usual, SQL, "PatchLevel", _SQL_KEY, sql_instances),
            OFFICE: _builds(
                answers,
                usual,
                OFFICE,
                "OfficePackageVersion",
                _OFFICE_KEY,
                lambda found: office_builds(found.values(), named),
            ),
        },
    )


def _builds(
    answers: Mapping[str, ListAnswer],
    usual: Collection[int | None],
    name: str,
    value: str,
    below: str,
    read: Callable[[Mapping[str, str]], Known],
) -> ProgramView:
    answer = answers.get(BUILDS[name])
    reason = _unread(answer, usual)
    values = None if answer is None or reason else read_values(answer.text, value, below)
    return ProgramView(reason or "count") if values is None else ProgramView("", 0, read(values))


def _view(
    answers: Mapping[str, ListAnswer], usual: Collection[int | None], names: str, versions: str
) -> ProgramView:
    read: list[dict[str, str]] = []
    for command, value in ((names, _NAME), (versions, _VERSION)):
        answer = answers.get(command)
        reason = _unread(answer, usual)
        values = None if answer is None or reason else read_values(answer.text, value)
        if values is None:
            return ProgramView(reason or "count")
        read.append(values)
    by_name, by_version = read
    entries = [Entry(name, by_version.get(key, ""), key) for key, name in by_name.items()]
    return ProgramView("", len(entries), known(entries))


def _unread(answer: ListAnswer | None, usual: Collection[int | None]) -> str:
    if answer is None:
        return "not_run"
    if answer.error is not None:
        return answer.error
    if answer.truncated:
        return "cut"
    # 1: nothing was found, which the last line says too, or the command failed. Then it has an
    # error text of its own, and the last line can be one that the shell prints before it.
    if answer.exit_status == 1 and answer.error_text not in usual:
        return "no_answer"
    return "" if answer.exit_status in (0, 1) and answer.text.strip() else "no_answer"


def read_values(text: str, value: str, below: str = _KEY) -> dict[str, str] | None:
    """The value of each entry, by the entry's key. None when the answer is not whole."""
    lines = re.split(r"\r?\n", text.rstrip())
    last = lines.pop()
    counted = re.findall(r"[0-9]+", last)
    if len(counted) != 1 or len(counted[0]) > 9 or last.startswith((" ", "HKEY_")):
        return None  # int() raises on thousands of digits
    line_of_value = re.compile(
        rf" {{4}}{value} {{4}}(REG_[A-Z_0-9]+)(?: {{4}}(.*))?", re.IGNORECASE
    )
    found: dict[str, str] = {}
    key, count = "", 0
    for line in lines:
        if line[: len(below)].upper() == below.upper():
            key = line[len(below) :]
        elif match := line_of_value.fullmatch(line):
            count += 1
            if key and match[1].upper() in _TEXT and (match[2] or "").strip():
                found[key] = match[2].strip()
    return found if count == int(counted[0]) else None


def list_of(record: Mapping[str, Any]) -> ProgramList | None:
    """The list in a host's stored SSH record. None: the scan was not to read one."""
    programs = record.get("programs")
    return ProgramList.load(programs) if isinstance(programs, dict) else None
