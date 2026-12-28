"""The owner's Windows desktop, reached from WSL (docs/scheduled-scans.md sections 4-5).

Two processes, both on this machine and never toward a target:

* ``desktop_notice``: a Windows toast notification through ``powershell.exe`` with a
  fixed script. The title and text travel in environment variables (``WSLENV`` passes
  them from WSL to Windows), never on a command line, so they cannot become code.
* ``register_task``: ``schtasks.exe /Create`` for one schedule, with the arguments
  built here from checked parts.

Not verified on Windows from a cloud session (no Windows there): the toast API and the
``schtasks`` call are written from Microsoft's documented interfaces and must be tried
on the owner's machine. Both are no-ops returning False where Windows is not reachable.
Composition roots only (tests/scope/test_architecture.py).
"""

from __future__ import annotations

import base64
import os
import re
import shlex
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

_TIMEOUT = 60
_POWERSHELL = Path("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")
_SCHTASKS = Path("/mnt/c/Windows/System32/schtasks.exe")
# The AppUserModelID of Windows PowerShell, so the toast shows without a registered app.
_TOAST = "\n".join(
    (
        "$ErrorActionPreference = 'Stop'",
        "$manager = [Windows.UI.Notifications.ToastNotificationManager, "
        "Windows.UI.Notifications, ContentType = WindowsRuntime]",
        "$template = [Windows.UI.Notifications.ToastTemplateType]::ToastText02",
        "$xml = $manager::GetTemplateContent($template)",
        "$texts = $xml.GetElementsByTagName('text')",
        "$texts.Item(0).AppendChild($xml.CreateTextNode($env:SUSSUS_NOTICE_TITLE)) > $null",
        "$texts.Item(1).AppendChild($xml.CreateTextNode($env:SUSSUS_NOTICE_BODY)) > $null",
        "$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)",
        r"$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'",
        "$manager::CreateToastNotifier($app).Show($toast)",
    )
)
_TASK_NAME = re.compile(r"Sussus\\[A-Za-z0-9._-]{1,100}")
_DAYS = {"mon": "MON", "tue": "TUE", "wed": "WED", "thu": "THU", "fri": "FRI", "sat": "SAT",
         "sun": "SUN"}  # fmt: skip
_CLOCK = re.compile(r"([01][0-9]|2[0-3]):[0-5][0-9]")


def on_wsl() -> bool:
    if os.environ.get("WSL_DISTRO_NAME"):
        return True
    try:
        return "microsoft" in Path("/proc/sys/kernel/osrelease").read_text("ascii").lower()
    except OSError:
        return False


def _windows_tool(name: str, fallback: Path) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    return str(fallback) if on_wsl() and fallback.exists() else None


def desktop_notice(title: str, body: str) -> bool:
    """Show a toast on the Windows desktop; False when it could not be shown."""
    exe = _windows_tool("powershell.exe", _POWERSHELL)
    if exe is None:
        return False
    script = base64.b64encode(_TOAST.encode("utf-16-le")).decode("ascii")
    env = dict(os.environ)
    env["SUSSUS_NOTICE_TITLE"] = title[:200]
    env["SUSSUS_NOTICE_BODY"] = body[:400]
    shared = [p for p in env.get("WSLENV", "").split(":") if p]
    env["WSLENV"] = ":".join([*shared, "SUSSUS_NOTICE_TITLE", "SUSSUS_NOTICE_BODY"])
    try:
        done = subprocess.run(  # noqa: S603  # fixed executable and script
            [exe, "-NoProfile", "-NonInteractive", "-EncodedCommand", script],
            env=env,
            capture_output=True,
            timeout=_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def task_arguments(name: str, days: Sequence[str], at: str, command: Sequence[str]) -> list[str]:
    """``schtasks.exe /Create`` arguments for a task that runs ``command`` (a WSL
    command line: ``wsl.exe -d <distro> -- ...``). Days empty: daily."""
    if not _TASK_NAME.fullmatch(name):
        raise ValueError(f"task name {name!r}")
    if not _CLOCK.fullmatch(at):
        raise ValueError(f"time {at!r}")
    for part in command:
        if '"' in part or "\n" in part:
            raise ValueError("a task command part may not hold a quote or a line break")
    action = " ".join(f'"{part}"' if " " in part else part for part in command)
    schedule = (
        ["/SC", "DAILY"] if not days else ["/SC", "WEEKLY", "/D", ",".join(_DAYS[d] for d in days)]
    )
    # /F: a task of that name is replaced. Without it schtasks asks, and nobody sees it.
    return ["/Create", "/F", "/TN", name, *schedule, "/ST", at, "/TR", action]


def shell_line(words: Sequence[str]) -> str:
    """A command as the operator can paste it into a shell on Linux."""
    return shlex.join(words)


def windows_line(words: Sequence[str]) -> str:
    """A Windows command for the WSL shell that shows it, and for ``cmd.exe``: both read
    double quotes with ``\\"`` inside, and only the first drops a bare backslash."""

    def quoted(word: str) -> str:
        if re.fullmatch(r"[\w./:=+,-]+", word, re.ASCII):
            return word
        return '"' + re.sub(r'([$`"])', r"\\\1", word) + '"'

    return " ".join(quoted(word) for word in words)


def register_task(arguments: Sequence[str]) -> tuple[bool, str]:
    """Run ``schtasks.exe`` with arguments from :func:`task_arguments`."""
    exe = _windows_tool("schtasks.exe", _SCHTASKS)
    if exe is None:
        return False, "schtasks.exe was not found (not WSL or Windows)"
    if list(arguments[:1]) != ["/Create"]:
        raise ValueError("register_task creates tasks only")
    try:
        done = subprocess.run(  # noqa: S603  # fixed executable, checked arguments
            [exe, *arguments],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    return done.returncode == 0, (done.stdout + done.stderr).strip()
