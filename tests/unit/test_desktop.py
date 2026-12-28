"""The commands for Windows Task Scheduler (``net/desktop.py``). Nothing is started."""

from __future__ import annotations

import shutil
import subprocess
from typing import Any

import pytest

from sussus.net import desktop

PATHS = ["/home/kari/sussus/data", "/mnt/c/Min mappe/data", "/srv/å & b/$x`y", '/srv/a"b']


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
@pytest.mark.parametrize("path", PATHS)
def test_the_printed_line_means_the_same_in_the_shell_that_shows_it(path: str) -> None:
    command = ["wsl.exe", "-d", "Debian", "--", "/usr/bin/sussus", "--data-dir", path]
    try:
        task = desktop.task_arguments("Sussus\\watch", (), "06:40", command)
    except ValueError:
        assert '"' in path  # refused: Windows cannot take it
        return
    for words, line in (
        (["schtasks.exe", *task], desktop.windows_line(["schtasks.exe", *task])),
        (command, desktop.shell_line(command)),
    ):
        shown = subprocess.run(
            ["sh", "-c", f"printf '%s\\n' {line}"],
            capture_output=True,
            encoding="utf-8",
            check=True,
        )
        assert shown.stdout.splitlines() == words


def test_a_task_of_the_same_name_is_replaced_and_nothing_is_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[tuple[list[str], dict[str, Any]]] = []

    def run(command: list[str], **how: Any) -> subprocess.CompletedProcess[str]:
        seen.append((command, how))
        return subprocess.CompletedProcess(command, 0, "SUCCESS", "")

    monkeypatch.setattr(desktop, "_windows_tool", lambda name, path: "/mnt/c/schtasks.exe")
    monkeypatch.setattr("sussus.net.desktop.subprocess.run", run)
    task = desktop.task_arguments("Sussus\\watch", (), "06:40", ["wsl.exe", "--", "sussus"])
    assert desktop.register_task(task) == (True, "SUCCESS")
    ((command, how),) = seen
    assert command[1:3] == ["/Create", "/F"] and how["stdin"] is subprocess.DEVNULL
