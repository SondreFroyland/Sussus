"""Compare Sussus's list of a Windows machine's programs with what the machine itself says.

usage: windows_programs.py PROGRAMS.json REPORT.json [--expect-outdated PROGRAM]

PROGRAMS.json is windows_programs.ps1's answer, read as an administrator, without Sussus and
without the ``reg.exe`` it uses. REPORT.json is the report of a scan over SSH
(docs/ssh-windows-programs.md).

Exit status 1, the run fails, when

- Sussus did not read one of the two lists to the end, or did not judge the programs;
- a list has another number of entries with a name than Sussus counted;
- Sussus gives a program a version that no file of the program gives;
- Sussus has no version of a program that is there: its name in the list has a new form;
- fewer than MIN_COMPARED programs could be compared, so the check shows nothing any more.

``--expect-outdated``: the program (Sussus's own word for it, ``python``) is known to be there in
a version with known flaws. It fails unless Sussus calls it outdated.

Otherwise 0. A version that only the machine has is shown: Python's folder, and .NET's, can hold
one that no installer wrote into the list.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

# Of the fourteen that windows_programs.ps1 can find on one machine: it has one of the two
# versions of Visual Studio.
MIN_COMPARED = 11

# "git version 2.56.1.windows.2", "Python 3.13.17", "v22.24.0", "db version v7.0.50",
# "postgres (PostgreSQL) 17.12", "PowerShell 7.6.11", "159.0.8154.59", and MySQL's, which begins
# with its own path: "C:\Program Files\MySQL\MySQL Server 8.4\bin\mysqld.exe  Ver 8.4.13 for
# Win64 ...".
_SAID = re.compile(
    r"(?:^|version |Python |PowerShell |\) |  Ver )v?([0-9]+(?:\.(?:[0-9]+|windows))+)"
)


def numbers(version: str) -> tuple[int, ...]:
    """The numbers of a version, without the zeros at its end: 22.01 is 22.1.0.0."""
    found = [int(part) for part in re.findall(r"[0-9]+", version)]
    while found and not found[-1]:
        found.pop()
    return tuple(found)


def own_versions(machine: Mapping[str, Any]) -> tuple[dict[str, list[str]], list[str]]:
    """What the programs say of themselves, by program, and the answers with no version."""
    versions: dict[str, list[str]] = {}
    unread = []
    for one in machine["programs"]:
        said = _SAID.search(one["said"])
        if said is None:
            unread.append(f"{one['file']} gave no version: {one['said'][:200]!r}")
        elif said[1] not in (known := versions.setdefault(one["program"], [])):
            known.append(said[1])
    return versions, unread


def compare(
    machine: Mapping[str, Any],
    report: Mapping[str, Any],
    label: str,
    expect_outdated: Sequence[str] = (),
) -> tuple[bool, str]:
    """Whether Sussus read the programs as the machine has them, and the summary."""
    (host,) = report["ssh_hosts"]
    lists = host.get("programs") or {}
    judged = (host.get("matching") or {}).get("programs") or {}
    findings = [
        f
        for f in report["findings"]
        if f["host"] == host["host"] and f["plugin_id"].startswith("windows-program-")
    ]
    lines, wrong = [f"### {label}: installed programs", ""], []
    if host.get("status") != "ok":
        wrong.append(f"login status {host.get('status')}")
    for view, count in machine["names"].items():
        one = lists.get(view) or {"reason": "no record"}
        if one["reason"]:
            wrong.append(f"the {view}-bit list was not read: {one['reason']}")
            continue
        lines.append(
            f"- {view}-bit list: {one['entries']} names, {len(one['installed'])} compared"
            " with the vulnerability data"
        )
        if one["entries"] != count:
            wrong.append(f"{view}-bit list: Sussus counts {one['entries']} names, Windows {count}")
    if not judged.get("checked"):
        wrong.append(f"the programs were not judged: {judged.get('reason') or 'no record'}")
    wrong += _versions(machine, lists, lines)
    lines += [f"- Sussus: {f['title']}" for f in findings]
    outdated = {f["component"] for f in findings if f["plugin_id"] == "windows-program-outdated"}
    for program in expect_outdated:
        if not any(c.startswith(f"installed:{program}/") for c in outdated):
            wrong.append(f"{program} is there in an old version, and Sussus does not say so")
    lines += [f"- **fail**: {w}" for w in wrong]
    return not wrong, "\n".join([*lines, ""])


def _versions(machine: Mapping[str, Any], lists: Mapping[str, Any], lines: list[str]) -> list[str]:
    """What is wrong with the versions. Adds a line to the summary for each program."""
    own, wrong = own_versions(machine)
    read: dict[str, list[str]] = {}
    for one in lists.values():
        for program, version, *_ in one.get("installed") or ():
            read.setdefault(program, []).append(version)
    compared = sorted(own.keys() & read.keys())
    for program in compared:
        theirs = {numbers(v) for v in own[program]}
        ours = {numbers(v) for v in read[program]}
        lines.append(f"- `{program}`: {', '.join(sorted(set(read[program])))}")
        wrong += [
            f"{program}: Sussus reads {version}, its own files say {', '.join(own[program])}"
            for version in sorted(set(read[program]))
            if numbers(version) not in theirs
        ]
        only_there = [v for v in own[program] if numbers(v) not in ours]
        if only_there:
            lines.append(f"  - not in the list: {', '.join(only_there)}")
    wrong += [
        f"{program} {', '.join(own[program])} is on the machine, and Sussus has no version of it"
        for program in sorted(own.keys() - read.keys())
    ]
    if len(compared) < MIN_COMPARED:
        wrong.append(f"only {len(compared)} programs could be compared, {MIN_COMPARED} are needed")
    return wrong


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("machine", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--expect-outdated", action="append", default=[])
    parser.add_argument("--label", default="")
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args()
    machine, report = (
        json.loads(path.read_text(encoding="utf-8")) for path in (args.machine, args.report)
    )
    passed, text = compare(machine, report, args.label, args.expect_outdated)
    print(text)  # noqa: T201
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as out:
            out.write(text + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
