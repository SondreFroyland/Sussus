"""Write answers.json for winssh.py from recordings of a real Windows host.

    uv run python lab/sshauth/winssh/make_answers.py

The recording (tests/fixtures/ssh/windows/server2022.json) is what a Server 2022 host with
every update of December 2026 answered over SSH. ``updated`` is that recording, keyed by
the exact command texts of sussus.net.ssh.COMMANDS. ``behind`` is SYNTHETIC: the same
answers with the build and the package names of the updates before December's, Windows'
from November and .NET Framework 4.8.1's from October (the servicing stack's own package
is left as it was: Sussus does not read it). Every value that is replaced must
be in the recording, or nothing is written.

The settings of level ``config`` were recorded on the same kind of host
(tests/fixtures/ssh/windows/settings/server2022.json). ``updated`` has them as that host
was, ``behind`` as it answered when weak values had been set there. Two weak values could not
be recorded and are written here (PLANTED): the driver of the SMBv1 server, which Server 2022
does not have, and the protection of LSA switched off by hand.

The list of installed programs (docs/ssh-windows-programs.md) is SYNTHETIC in both states: a
few entries of PROGRAMS, in the form that reg.exe prints them. The entries of 7-Zip,
PostgreSQL, WinSCP 6.1.1 and Edge's updater were read on GitHub's machines in December 2026
(docs/data-sources.md, "Names and versions seen in the list"); WinSCP 6.7.2 is a later release
in the same form. The others are made up, to show that they reach neither the store nor a
report: a program whose name says something about a person, one that Sussus only tells of,
whose name has a script and control characters in it, and a known one with a script for a
version. MADE_UP stands in each of them, in the key too.

tests/unit/test_lab_winssh.py checks that the committed file equals this output.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sussus.net.ssh import COMMANDS

REPO = Path(__file__).resolve().parents[3]
ANSWERS = Path(__file__).with_name("answers.json")
RECORDING = "tests/fixtures/ssh/windows/server2022.json"
SETTINGS = "tests/fixtures/ssh/windows/settings/server2022.json"
# (command, what the recording says, what the host said before December's updates)
OLDER = (
    ("win-ubr", "0x1783", "0x16ee"),  # 6019 -> 5870
    ("win-packages", "~~20348.6019.1.", "~~20348.5870.1."),
    ("win-packages", "Package_for_DotNetRollup_481~31bf3856ad364e35~amd64~~10.0.9366.",
     "Package_for_DotNetRollup_481~31bf3856ad364e35~amd64~~10.0.9363."),
    ("win-packages",  # December's update of .NET Framework by its KB number
     r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing"
     r"\Packages\Package_for_KB5137284_GM~31bf3856ad364e35~amd64~~10.0.9366.1" "\r\n", ""),
    ("win-packages", "End of search: 6 match", "End of search: 5 match"),
)  # fmt: skip
# (command, the key and the value that reg.exe then names)
PLANTED = (
    ("win-smb1-driver", r"SYSTEM\CurrentControlSet\Services\srv", "Start", 2),
    ("win-lsa-protection", r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL", 0),
)

MADE_UP = "sussus-lab-made-up"
_SCRIPT = f"<script>alert('{MADE_UP}')</script>"
_ANY_STATE = (
    (f"{MADE_UP}-1", f"Blood Sugar Diary {MADE_UP}", "4.1"),
    (f"{MADE_UP}-2", f"PaperCut NG {_SCRIPT}\x1b[2J\x07", f"25.0 {MADE_UP}"),
    (f"{MADE_UP}-3", "VLC media player", _SCRIPT),
)
_UPDATER = ("Microsoft Edge Update", "", "1.3.327.25")  # a version and no name, as Windows has it
# state -> view -> (the entry's key, its name, its version)
PROGRAMS: dict[str, dict[str, tuple[tuple[str, str, str], ...]]] = {
    "behind": {
        "64": (
            ("7-Zip", "7-Zip 22.01 (x64)", "22.01"),
            ("PostgreSQL 14", "PostgreSQL 14 ", "14.25-2"),
            *_ANY_STATE,
        ),
        "32": (_UPDATER, ("winscp3_is1", "WinSCP 6.1.1", "6.1.1")),
    },
    "updated": {
        "64": (
            ("7-Zip", "7-Zip 26.06 (x64)", "26.06"),
            ("PostgreSQL 17", "PostgreSQL 17 ", "17.12-4"),
            *_ANY_STATE,
        ),
        "32": (_UPDATER, ("winscp3_is1", "WinSCP 6.7.2", "6.7.2")),
    },
}
_UNINSTALL = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"


def program_answers(state: str) -> dict[str, dict[str, Any]]:
    """The answers to the four commands that read the list."""
    answers = {}
    for view, entries in PROGRAMS[state].items():
        names = [(key, name) for key, name, _ in entries if name]
        versions = [(key, version) for key, _, version in entries if version]
        answers[f"win-programs-{view}"] = _listed("DisplayName", names)
        answers[f"win-versions-{view}"] = _listed("DisplayVersion", versions)
    return answers


def _listed(value: str, rows: list[tuple[str, str]]) -> dict[str, Any]:
    """What ``reg.exe query <key> /s /v <value>`` prints."""
    lines = [
        f"\r\n{_UNINSTALL}\\{key}\r\n    {value}    REG_SZ    {text}\r\n" for key, text in rows
    ]
    said = "".join(lines) + f"\r\nEnd of search: {len(rows)} match(es) found.\r\n"
    return {"exit": 0, "stdout": said, "stderr": ""}


def build() -> dict[str, Any]:
    recorded = json.loads((REPO / RECORDING).read_text(encoding="utf-8"))["commands"]
    settings = json.loads((REPO / SETTINGS).read_text(encoding="utf-8"))["states"]
    windows = [c for c in COMMANDS.values() if c.platform == "windows"]
    states = {
        "behind": recorded | settings["weak"] | program_answers("behind"),
        "updated": recorded | settings["default"] | program_answers("updated"),
    }
    if any({c.id for c in windows} != set(answers) for answers in states.values()):
        raise ValueError("the command table and the answers name different commands")
    updated = {c.text: states["updated"][c.id] for c in windows}
    behind = {c.text: dict(states["behind"][c.id]) for c in windows}
    for command, key, name, value in PLANTED:
        shown = f"\r\nHKEY_LOCAL_MACHINE\\{key}\r\n    {name}    REG_DWORD    {value:#x}\r\n\r\n"
        behind[COMMANDS[command].text] = {"exit": 0, "stdout": shown, "stderr": ""}
    for command, new, old in OLDER:
        answer = behind[COMMANDS[command].text]
        if answer["stdout"].count(new) != 1:
            raise ValueError(f"{command}: {new!r} is not once in the recording")
        answer["stdout"] = answer["stdout"].replace(new, old)
    return {
        "source": f"SYNTHETIC, from {RECORDING}, {SETTINGS} and a list of programs written in"
        " lab/sshauth/winssh/make_answers.py, which made this file",
        "states": {"behind": behind, "updated": updated},
    }


if __name__ == "__main__":
    ANSWERS.write_text(json.dumps(build(), indent=1) + "\n", encoding="utf-8", newline="\n")
