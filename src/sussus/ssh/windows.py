"""Reader for the Windows commands of the SSH command table (docs/ssh-windows.md 3.2).

Each command is ``reg.exe query``. Its answer names the key on a line of its own
and, for a value, the value on the next line, indented::

    HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion
        UBR    REG_DWORD    0x1783

Only those lines are read. ``reg``'s messages are translated on a Windows in another
language, and a shell can print text of its own first (cmd's ``AutoRun``): both are
skipped. Checked on Windows Server 2022, 2025 and Windows 11 with cmd, Windows
PowerShell and PowerShell 7 as the server's shell (docs/data-sources.md, "Windows
over SSH").

The text is untrusted, as everything a target sends: a value that does not look like
what Windows writes there counts as no answer.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

MAX_LISTED = 5000  # key names kept per command (Microsoft's images have 3 or 4)
# The commands this module reads, in the order they run: level ``inventory``. Those of
# level ``config`` are in ``ssh/windows_settings.py``.
INVENTORY = (
    "win-build",
    "win-ubr",
    "win-type",
    "win-edition",
    "win-packages",
    "win-dotnet",
    "win-openssh",
    "win-restart",
)
# What every Windows host has an answer to, and the command that asks. The others can be
# silent for a reason: no .NET Framework, no OpenSSH package, no restart pending.
NEEDED = {
    "win-build": "build",
    "win-ubr": "revision",
    "win-type": "installation_type",
    "win-edition": "edition",
    "win-packages": "packages",
}

_NT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
_CBS = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing"
_DOTNET = r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"


def _value(key: str, name: str, kind: str, data: str) -> re.Pattern[str]:
    return re.compile(
        rf"^HKEY_LOCAL_MACHINE\\{re.escape(key)}\r?\n {{4}}{name} {{4}}{kind} {{4}}({data})\r?$",
        re.MULTILINE | re.IGNORECASE,
    )


_BUILD = _value(_NT, "CurrentBuildNumber", "REG_SZ", r"[1-9][0-9]{3,5}")
_REVISION = _value(_NT, "UBR", "REG_DWORD", r"0x[0-9a-f]{1,8}")
_TYPE = _value(_NT, "InstallationType", "REG_SZ", r"[A-Za-z][A-Za-z ]{0,39}")
_EDITION = _value(_NT, "EditionID", "REG_SZ", r"[A-Za-z][A-Za-z0-9]{0,63}")
_RELEASE = _value(_DOTNET, "Release", "REG_DWORD", r"0x[0-9a-f]{1,8}")
_PACKAGE = re.compile(
    rf"^HKEY_LOCAL_MACHINE\\{re.escape(_CBS)}\\Packages\\([A-Za-z0-9_.~-]{{1,200}})\r?$",
    re.MULTILINE | re.IGNORECASE,
)


def _last(pattern: re.Pattern[str], text: str) -> str | None:
    """The last answer in the text: what a shell printed comes before it."""
    found = pattern.findall(text)
    return str(found[-1]) if found else None


def parse_build(text: str) -> int | None:
    value = _last(_BUILD, text)
    return None if value is None else int(value)


def parse_revision(text: str) -> int | None:
    value = _last(_REVISION, text)
    return None if value is None else int(value, 16)


def parse_installation_type(text: str) -> str | None:
    return _last(_TYPE, text)


def parse_edition(text: str) -> str | None:
    return _last(_EDITION, text)


def parse_dotnet_release(text: str) -> int | None:
    value = _last(_RELEASE, text)
    return None if value is None else int(value, 16)


def parse_packages(text: str) -> tuple[str, ...]:
    """The package names listed, in ``reg``'s order, each once."""
    return tuple(dict.fromkeys(_PACKAGE.findall(text)))[:MAX_LISTED]


@dataclass(slots=True)
class WindowsInfo:
    """What a Windows host's registry said. None: the command gave no answer."""

    build: int  # 20348
    revision: int | None = None  # 6019: the installed update
    installation_type: str | None = None  # "Client", "Server", "Server Core"
    edition: str | None = None  # "ServerDatacenter", "Professional", "EnterpriseS"
    # Package_for_... names of the servicing store: updates, also ones waiting for a restart.
    packages: tuple[str, ...] | None = None
    dotnet_release: int | None = None  # 533509 is .NET Framework 4.8.1
    openssh_packages: tuple[str, ...] | None = None
    # True: an update waits for a restart. None: no sign of it, which proves nothing (a key
    # the account may not see looks the same as one that is absent).
    restart_pending: Literal[True] | None = None

    @property
    def version(self) -> str:
        return f"{self.build}" if self.revision is None else f"{self.build}.{self.revision}"

    def record(self) -> dict[str, Any]:
        return {
            "build": self.build,
            "revision": self.revision,
            "installation_type": self.installation_type,
            "edition": self.edition,
            "packages": None if self.packages is None else list(self.packages),
            "dotnet_release": self.dotnet_release,
            "openssh_packages": (
                None if self.openssh_packages is None else list(self.openssh_packages)
            ),
            "restart_pending": self.restart_pending,
        }

    @classmethod
    def load(cls, data: Mapping[str, Any]) -> WindowsInfo:
        packages, openssh = data.get("packages"), data.get("openssh_packages")
        return cls(
            build=data["build"],
            revision=data.get("revision"),
            installation_type=data.get("installation_type"),
            edition=data.get("edition"),
            packages=None if packages is None else tuple(packages),
            dotnet_release=data.get("dotnet_release"),
            openssh_packages=None if openssh is None else tuple(openssh),
            restart_pending=data.get("restart_pending"),
        )
