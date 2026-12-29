"""Level ``config`` on Windows: what the settings say (docs/ssh-windows-config.md).

Each command of the table reads one named registry value with ``reg.exe query``. This
module turns the answers of one login into the record that the host keeps, under
``SshHostResult.config["settings"]``, one entry per command:

* ``{"state": "set", "value": 1}``;
* ``{"state": "absent", "missing": "value"}`` or ``"key"``: nobody has set it, which is
  not the same as safe;
* ``{"state": "not_read", "reason": ...}``: the account may not read it (``refused``), the
  answer cannot be told (``unclear``), the output was cut (``cut``), the login ended before
  its turn (``not_run``), or the command broke off (the code of ``net/ssh.py``).

``reg.exe`` ends with 1 in all but the first case, and its messages are in the host's
language. What it prints tells the cases apart (section 3.2 of the note, measured on
Windows Server 2022, 2025 and Windows 11 with cmd, Windows PowerShell and PowerShell 7):
with the key read and the value absent an empty line and an error text; with the key absent
nothing and the same error text; with the key refused nothing and another text.

``judge`` reads the record: for each check whether the setting is weak, and if it cannot
tell, why. ``matching/windows_settings.py`` makes the findings.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from sussus.ssh.inventory import CommandRun

SMB1_PLUGIN_ID = "windows-smb1-on"
NLA_PLUGIN_ID = "windows-nla-off"
LSA_PLUGIN_ID = "windows-lsa-protection-off"

_SERVICES = r"SYSTEM\CurrentControlSet\Services"
_CONTROL = r"SYSTEM\CurrentControlSet\Control"
_POLICY = r"SOFTWARE\Policies\Microsoft"
# Command id: the key and the value it asks for, as reg.exe names them in its answer.
SETTINGS: dict[str, tuple[str, str]] = {
    "win-smb1-driver": (rf"{_SERVICES}\srv", "Start"),
    "win-smb1": (rf"{_SERVICES}\LanmanServer\Parameters", "SMB1"),
    "win-smb-service": (rf"{_SERVICES}\LanmanServer", "Start"),
    "win-rdp": (rf"{_CONTROL}\Terminal Server", "fDenyTSConnections"),
    "win-rdp-policy": (rf"{_POLICY}\Windows NT\Terminal Services", "fDenyTSConnections"),
    "win-rdp-service": (rf"{_SERVICES}\TermService", "Start"),
    "win-nla": (rf"{_CONTROL}\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication"),
    "win-nla-policy": (rf"{_POLICY}\Windows NT\Terminal Services", "UserAuthentication"),
    "win-lsa-protection": (rf"{_CONTROL}\Lsa", "RunAsPPL"),
    "win-lsa-policy": (rf"{_POLICY}\Windows\System", "RunAsPPL"),
}
_DISABLED = 4  # a service's Start: never started
# An absent value: reg.exe names no key, only ends its empty heading.
_NO_VALUE = "\r\n\r\n"
# What it begins a value with. A shell that prints something of its own first, empty lines
# included, gives something else: then no absent value or key can be told.
_A_KEY = "\r\nHKEY_LOCAL_MACHINE\\"
_ROOTS = (_SERVICES, _CONTROL, _POLICY)


@dataclass(frozen=True, slots=True)
class Answer:
    """What one command of a login gave."""

    run: CommandRun
    text: str = ""
    error_text: int | None = None  # ``CommandOutput.error_text``


def settings_record(answers: Mapping[str, Answer], shown: str = "") -> dict[str, dict[str, Any]]:
    """The record of one login, once its last command has run: an absent key is known from
    the error text of an absent value, which can come later. ``shown``: a value that ``reg.exe``
    gave earlier in the login. The first settings are absent on most hosts, and a login that
    ends there has no other answer to tell the shell by."""
    values = [shown] if shown else []
    values += [a.text for a in answers.values() if a.run.exit_status == 0 and a.run.error is None]
    only_reg = bool(values) and all(text.upper().startswith(_A_KEY) for text in values)
    absent = {
        a.error_text
        for a in answers.values()
        if only_reg and a.run.exit_status == 1 and a.text == _NO_VALUE and a.error_text
    }
    return {command: _setting(command, answers.get(command), absent) for command in SETTINGS}


def value_name(command: str) -> str:
    """The value a command asks for, as an administrator finds it in the registry."""
    key, value = SETTINGS[command]
    for root in _ROOTS:
        key = key.removeprefix(root + "\\")
    return f"{key}\\{value}"


def not_run() -> dict[str, dict[str, Any]]:
    """The record of a login that ended before the settings."""
    return settings_record({})


def _not_read(reason: str) -> dict[str, Any]:
    return {"state": "not_read", "reason": reason}


def _setting(command: str, answer: Answer | None, absent: set[int]) -> dict[str, Any]:
    if answer is None:
        return _not_read("not_run")
    run = answer.run
    if run.error is not None:
        return _not_read(run.error)
    if run.truncated:
        return _not_read("cut")
    if run.exit_status == 0:
        found = _PATTERNS[command].findall(answer.text)
        return {"state": "set", "value": int(found[-1], 16)} if found else _not_read("unclear")
    if run.exit_status != 1 or not answer.error_text:
        return _not_read("unclear")
    if not absent or answer.text not in ("", _NO_VALUE):
        return _not_read("unclear")
    if answer.text:
        return {"state": "absent", "missing": "value"}
    if answer.error_text in absent:
        return {"state": "absent", "missing": "key"}
    return _not_read("refused")


_PATTERNS = {
    command: re.compile(
        rf"^HKEY_LOCAL_MACHINE\\{re.escape(key)}\r?\n"
        rf" {{4}}{value} {{4}}REG_DWORD {{4}}0x([0-9a-f]{{1,8}})\r?$",
        re.MULTILINE | re.IGNORECASE,
    )
    for command, (key, value) in SETTINGS.items()
}


# -- what the values mean (section 2.1 of the note) -----------------------------------

type Verdict = Literal[
    "weak",  # a finding, unless the network check answered (matching/windows_settings.py)
    "not_weak",
    "not_set",  # nobody has set it, and Sussus does not say what Windows then does
    "unclear",  # every value was read, and they do not say
    "not_read",  # one of the values that decide was not read
]


@dataclass(frozen=True, slots=True)
class Judged:
    verdict: Verdict
    why: str = ""  # a code, for a text: which value took the weakness away
    not_read: tuple[str, ...] = ()  # the commands, for the verdict ``not_read``

    @property
    def gap(self) -> bool:
        """Whether the scan was to tell and could not."""
        return self.verdict in ("unclear", "not_read")


class _Values:
    """The record of one host, read value by value."""

    def __init__(self, record: Mapping[str, Any]) -> None:
        self._record = record
        self.not_read: list[str] = []

    def get(self, command: str) -> int | None:
        """The value; None when it is absent, and when it was not read (then it is noted)."""
        entry = self._record.get(command)
        entry = entry if isinstance(entry, dict) else {}
        value = entry.get("value")
        if entry.get("state") == "set" and isinstance(value, int):
            return value
        if entry.get("state") != "absent":
            self.not_read.append(command)
        return None

    def policy_or(self, policy: str, command: str) -> int | None:
        """The policy's value when there is one, else the local one. When the policy was not
        read the local value does not count, but it is noted when it was not read either."""
        value = self.get(policy)
        if value is not None:
            return value
        local = self.get(command)
        return None if policy in self.not_read else local

    def service_off(self, command: str) -> bool:
        """The service is disabled or not installed."""
        start = self.get(command)
        return start == _DISABLED or (start is None and command not in self.not_read)


def _smb1(values: _Values) -> Judged:
    # The driver first: Server 2019 and later do not have it unless somebody installed it,
    # and then the value SMB1 says nothing.
    driver = values.get("win-smb1-driver")
    if driver is None and "win-smb1-driver" not in values.not_read:
        return Judged("not_weak", "not_installed")
    if driver == _DISABLED or values.get("win-smb1") == 0:
        return Judged("not_weak", "switched_off")
    if values.service_off("win-smb-service"):
        return Judged("not_weak", "no_file_sharing")
    return _weak_unless_unread(values)


def _nla(values: _Values) -> Judged:
    denied = values.policy_or("win-rdp-policy", "win-rdp")
    if denied or values.service_off("win-rdp-service"):
        return Judged("not_weak", "rdp_off")
    asks = values.policy_or("win-nla-policy", "win-nla")
    if asks:
        return Judged("not_weak", "nla_on")
    if values.not_read:
        return _weak_unless_unread(values)
    if denied is None or asks is None:
        return Judged("not_set")  # Microsoft's pages do not agree on the default
    return Judged("weak")


def _lsa(values: _Values) -> Judged:
    both = {values.get("win-lsa-protection"), values.get("win-lsa-policy")} - {None}
    if values.not_read:
        return _weak_unless_unread(values)
    if not both:
        return Judged("not_set")
    if 0 not in both:
        return Judged("not_weak", "lsa_set")
    return Judged("unclear", "contradictory") if len(both) > 1 else Judged("weak")


def _weak_unless_unread(values: _Values) -> Judged:
    if values.not_read:
        return Judged("not_read", not_read=tuple(values.not_read))
    return Judged("weak")


CHECKS: dict[str, Callable[[_Values], Judged]] = {
    SMB1_PLUGIN_ID: _smb1,
    NLA_PLUGIN_ID: _nla,
    LSA_PLUGIN_ID: _lsa,
}
SETTINGS_PLUGIN_IDS = tuple(CHECKS)


def settings_of(record: Mapping[str, Any]) -> dict[str, Any] | None:
    """The settings in a host's stored record (``SshHostResult.record``); None when the scan
    was not to read them: another level, no login, a Linux host, or before phase W4."""
    config = record.get("config")
    settings = config.get("settings") if isinstance(config, dict) else None
    return settings if isinstance(settings, dict) else None


def judge(settings: Mapping[str, Any]) -> dict[str, Judged]:
    """The verdict of every check on one host."""
    return {plugin_id: check(_Values(settings)) for plugin_id, check in CHECKS.items()}
