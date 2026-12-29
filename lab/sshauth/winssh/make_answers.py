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


def build() -> dict[str, Any]:
    recorded = json.loads((REPO / RECORDING).read_text(encoding="utf-8"))["commands"]
    settings = json.loads((REPO / SETTINGS).read_text(encoding="utf-8"))["states"]
    windows = [c for c in COMMANDS.values() if c.platform == "windows"]
    if {c.id for c in windows} != set(recorded) | set(settings["default"]):
        raise ValueError("the command table and the recordings name different commands")
    updated = {c.text: (recorded | settings["default"])[c.id] for c in windows}
    behind = {c.text: dict((recorded | settings["weak"])[c.id]) for c in windows}
    for command, key, name, value in PLANTED:
        shown = f"\r\nHKEY_LOCAL_MACHINE\\{key}\r\n    {name}    REG_DWORD    {value:#x}\r\n\r\n"
        behind[COMMANDS[command].text] = {"exit": 0, "stdout": shown, "stderr": ""}
    for command, new, old in OLDER:
        answer = behind[COMMANDS[command].text]
        if answer["stdout"].count(new) != 1:
            raise ValueError(f"{command}: {new!r} is not once in the recording")
        answer["stdout"] = answer["stdout"].replace(new, old)
    return {
        "source": f"SYNTHETIC, from {RECORDING} and {SETTINGS}"
        " by lab/sshauth/winssh/make_answers.py",
        "states": {"behind": behind, "updated": updated},
    }


if __name__ == "__main__":
    ANSWERS.write_text(json.dumps(build(), indent=1) + "\n", encoding="utf-8", newline="\n")
