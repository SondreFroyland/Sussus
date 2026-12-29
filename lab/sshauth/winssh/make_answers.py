"""Write answers.json for winssh.py from a recording of a real Windows host.

    uv run python lab/sshauth/winssh/make_answers.py

The recording (tests/fixtures/ssh/windows/server2022.json) is what a Server 2022 host with
every update of December 2026 answered over SSH. ``updated`` is that recording, keyed by
the exact command texts of sussus.net.ssh.COMMANDS. ``behind`` is SYNTHETIC: the same
answers with the build and the package names of the updates before December's, Windows'
from November and .NET Framework 4.8.1's from October (the servicing stack's own package
is left as it was: Sussus does not read it). Every value that is replaced must
be in the recording, or nothing is written. tests/unit/test_lab_winssh.py checks that the
committed file equals this output.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sussus.net.ssh import COMMANDS

REPO = Path(__file__).resolve().parents[3]
ANSWERS = Path(__file__).with_name("answers.json")
RECORDING = "tests/fixtures/ssh/windows/server2022.json"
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


def build() -> dict[str, Any]:
    recorded = json.loads((REPO / RECORDING).read_text(encoding="utf-8"))["commands"]
    windows = [c for c in COMMANDS.values() if c.platform == "windows"]
    if {c.id for c in windows} != set(recorded):
        raise ValueError("the command table and the recording name different commands")
    updated = {c.text: recorded[c.id] for c in windows}
    behind = {text: dict(answer) for text, answer in updated.items()}
    for command, new, old in OLDER:
        answer = behind[COMMANDS[command].text]
        if answer["stdout"].count(new) != 1:
            raise ValueError(f"{command}: {new!r} is not once in the recording")
        answer["stdout"] = answer["stdout"].replace(new, old)
    return {
        "source": f"SYNTHETIC, from {RECORDING} by lab/sshauth/winssh/make_answers.py",
        "states": {"behind": behind, "updated": updated},
    }


if __name__ == "__main__":
    ANSWERS.write_text(json.dumps(build(), indent=1) + "\n", encoding="utf-8", newline="\n")
