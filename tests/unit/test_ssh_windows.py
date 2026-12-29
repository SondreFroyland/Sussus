"""Windows hosts over SSH (docs/ssh-windows.md): the parser, the stage, the end of support.

The recordings in ``tests/fixtures/ssh/windows`` are ``reg.exe``'s answers to the
table's commands; ``server2016-image`` and ``server2019-image`` are derived from the
registry of Microsoft's images (README there).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from sussus.net.ssh import COMMANDS, SshFailure
from sussus.ssh.checks import CONFIG_PLUGIN_IDS, ONLY_LINUX, check_state, config_findings
from sussus.ssh.inventory import SshHostResult
from sussus.ssh.stage import SshStage
from sussus.ssh.windows import (
    INVENTORY,
    WindowsInfo,
    parse_build,
    parse_edition,
    parse_installation_type,
    parse_packages,
    parse_revision,
)
from sussus.ssh.windows_programs import PROGRAM_COMMANDS
from tests.helpers import NOW, FakeSshConnection
from tests.unit.test_ssh_stage import entry, host, stage_for

RECORDINGS = Path(__file__).parents[1] / "fixtures" / "ssh" / "windows"
WINDOWS_COMMANDS = [
    c.id for c in COMMANDS.values() if c.platform == "windows" and c.level == "inventory"
]


def recorded(name: str) -> dict[str, Any]:
    data = json.loads((RECORDINGS / f"{name}.json").read_text("utf-8"))["commands"]
    return {k: (v["exit"], v["stdout"].encode("utf-8")) for k, v in data.items()}


def recorded_settings(name: str, state: str = "default") -> dict[str, Any]:
    """What a real host answered to the commands of level ``config``."""
    data = json.loads((RECORDINGS / "settings" / f"{name}.json").read_text("utf-8"))["states"]
    return {
        k: (v["exit"], v["stdout"].encode("utf-8"), v["stderr"].encode("utf-8"))
        for k, v in data[state].items()
    }


def recorded_packages(name: str) -> tuple[str, ...]:
    text = recorded(name)["win-openssh"][1].decode()
    return tuple(line.split("\\")[-1] for line in text.splitlines() if "OpenSSH-Server" in line)


def windows_stage(
    outputs: dict[str, Any], level: str = "inventory"
) -> tuple[SshStage, FakeSshConnection]:
    stage, backend, _ = stage_for(entry("10.20.0.5"), level=level)
    conn = FakeSshConnection(outputs, platform="windows")
    backend.ssh_handler = lambda *_: conn
    return stage, conn


@pytest.mark.parametrize(
    ("name", "version", "kind", "edition", "os", "newest", "openssh"),
    [
        ("server2016-image", "14393.9784", "Server Core", "ServerDatacenter",
         "Windows Server 2016 Datacenter (Server Core), build 14393.9784",
         "Package_for_RollupFix~31bf3856ad364e35~amd64~~14393.9784.1.1", 0),
        ("server2019-image", "17763.9625", "Server Core", "ServerDatacenter",
         "Windows Server 2019 Datacenter (Server Core), build 17763.9625",
         "Package_for_RollupFix~31bf3856ad364e35~amd64~~17763.9625.1.1", 0),
        ("server2022", "20348.6019", "Server", "ServerDatacenter",
         "Windows Server 2022 Datacenter, build 20348.6019",
         "Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.6019.1.1", 1),
        ("server2025", "26100.34034", "Server", "ServerDatacenter",
         "Windows Server 2025 Datacenter, build 26100.34034",
         "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.34034.1.1", 4),
        # The package keeps the build of the system files it shares with 24H2.
        ("win11-25h2", "26200.10251", "Client", "Enterprise",
         "Windows 11 version 25H2 Enterprise, build 26200.10251",
         "Package_for_RollupFix~31bf3856ad364e35~arm64~~26100.10251.1.1", 5),
    ],
)  # fmt: skip
async def test_a_recorded_host_is_read(
    name: str, version: str, kind: str, edition: str, os: str, newest: str, openssh: int
) -> None:
    stage, conn = windows_stage(recorded(name))
    result = await stage.run(host())
    assert conn.ran == WINDOWS_COMMANDS and conn.closed
    info = result.windows
    assert info is not None and result.platform == "windows" and result.notes == []
    assert (info.version, info.installation_type, info.edition) == (version, kind, edition)
    assert info.packages is not None and newest in info.packages
    assert info.openssh_packages is not None and len(info.openssh_packages) == openssh
    assert info.restart_pending is None
    assert result.os is not None and result.os.pretty_name == os
    assert result.inventory_complete and result.packages == [] and result.kernel is None
    record = result.record()
    assert json.loads(json.dumps(record)) == record  # JSON-native, as the store needs
    assert SshHostResult.load(record).record() == record


def test_every_recording_says_where_it_comes_from() -> None:
    files = sorted(RECORDINGS.glob("*.json"))
    assert len(files) == 5
    for path in files:
        data = json.loads(path.read_text("utf-8"))
        assert re.search(r"20\d\d-\d\d-\d\d", data["source"]), path.name
        # They are from before Sussus read the installed programs (test_ssh_windows_programs.py).
        assert tuple(data["commands"]) == INVENTORY, path.name


async def test_the_linux_checks_say_nothing_of_a_windows_host() -> None:
    assert tuple(WINDOWS_COMMANDS) == (*INVENTORY, *PROGRAM_COMMANDS)
    stage, conn = windows_stage(recorded("server2025"), level="config")
    result = await stage.run(host())
    # Level config adds the settings (test_windows_settings.py) and nothing of the Linux checks.
    assert tuple(conn.ran[: len(INVENTORY)]) == INVENTORY and result.inventory_complete
    assert all(COMMANDS[c].platform == "windows" for c in conn.ran)
    assert config_findings(result, NOW) == []
    for plugin_id in CONFIG_PLUGIN_IDS:
        if plugin_id != "sudo-nopasswd-all":  # its record exists only with ssh.sudo
            assert check_state(result.record(), plugin_id) == (False, ONLY_LINUX)


@pytest.mark.parametrize("answer", [(127, b""), (0, b""), (0, b"Welcome to SRV1\r\n")])
async def test_a_shell_that_does_not_run_the_commands_ends_the_run(answer: Any) -> None:
    # Git Bash as the server's shell loses the backslashes: exit 127 (measured).
    # A forced command answers everything with its own text.
    stage, conn = windows_stage(dict.fromkeys(WINDOWS_COMMANDS, answer), level="config")
    result = await stage.run(host())
    assert conn.ran == ["win-build"] and conn.closed
    assert result.status == "ok" and result.windows is None and result.os is None
    assert not result.inventory_complete
    (note,) = result.notes
    assert note == (
        f"win-build gave no build number (exit status {answer[0]}): Sussus reads Windows when the"
        " SSH server's shell is cmd or PowerShell; remaining commands skipped"
    )
    assert SshHostResult.load(result.record()).platform == "windows"


async def test_missing_answers_are_named() -> None:
    outputs = recorded("server2025") | {"win-type": (1, b""), "win-packages": (1, b"")}
    stage, conn = windows_stage(outputs)
    result = await stage.run(host())
    assert conn.ran == WINDOWS_COMMANDS and not result.inventory_complete
    assert result.notes == ["no answer from win-type, win-packages"]
    assert result.windows is not None and result.windows.packages is None
    # The same key: "none found" there says nothing when the updates could not be read.
    assert result.windows.openssh_packages == recorded_packages("server2025")
    stage, _ = windows_stage(outputs | {"win-openssh": (1, b"")})
    windows = (await stage.run(host())).windows
    assert windows is not None and windows.openssh_packages is None
    # Without the type, 26100 can be Windows Server 2025 or Windows 11 24H2.
    assert result.os is not None
    assert result.os.pretty_name == "Windows Datacenter, build 26100.34034"


async def test_a_long_text_before_the_answer() -> None:
    long = b"Welcome.\r\n" * 6000  # 60 kB, printed by the shell before every answer
    outputs = {k: (code, long + out) for k, (code, out) in recorded("server2025").items()}
    stage, _ = windows_stage(outputs)
    result = await stage.run(host())
    assert result.windows is not None and result.windows.version == "26100.34034"
    longer = {k: (code, long + out) for k, (code, out) in outputs.items()}
    stage, _ = windows_stage(longer)
    result = await stage.run(host())
    assert result.windows is None
    assert result.notes == [
        "win-build gave no build number (the output was cut); remaining commands skipped"
    ]


@pytest.mark.parametrize("platform", ["windows", None])
async def test_a_failed_login_keeps_what_the_server_said_it_is(platform: Any) -> None:
    stage, backend, _ = stage_for(entry("10.20.0.5"))
    failure = SshFailure("account_refused" if platform else "connect_failed")
    failure.platform = platform

    def refuse(*_: Any) -> FakeSshConnection:
        raise failure

    backend.ssh_handler = refuse
    result = await stage.run(host())
    assert (result.status, result.platform) == (failure.code, platform)
    assert result.record()["platform"] == platform


async def test_a_command_that_times_out_keeps_what_was_read() -> None:
    outputs = recorded("server2025") | {"win-edition": SshFailure("timeout", "win-edition")}
    stage, conn = windows_stage(outputs)
    result = await stage.run(host())
    assert conn.ran == WINDOWS_COMMANDS[:4] and not result.inventory_complete
    assert result.notes == ["command win-edition: timeout; remaining commands skipped"]
    assert (
        result.os is not None and result.os.pretty_name == "Windows Server 2025, build 26100.34034"
    )


async def test_a_pending_restart_is_seen_only_when_the_key_is() -> None:
    # Windows 11 with an update installed: exit 0 and an empty line (measured).
    stage, _ = windows_stage(recorded("server2025") | {"win-restart": (0, b"\r\n")})
    result = await stage.run(host())
    assert result.windows is not None and result.windows.restart_pending is True


NT = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\r\n"


def test_text_a_shell_prints_first_is_skipped() -> None:
    text = f"hello from autorun\r\n\r\n{NT}    UBR    REG_DWORD    0x1783\r\n\r\n"
    assert parse_revision(text) == 6019
    # The answer comes last: an earlier look-alike does not count.
    assert parse_revision(f"{NT}    UBR    REG_DWORD    0x1\r\n{text}") == 6019


@pytest.mark.parametrize(
    "text",
    [
        "",
        "    UBR    REG_DWORD    0x1783\r\n",  # no key line before it
        f"{NT}    UBR    REG_SZ    0x1783\r\n",  # another type
        f"{NT}    UBR    REG_DWORD    0x\r\n",
        f"{NT}    UBR    REG_DWORD    0x112345678\r\n",
        f"{NT}    UBR    REG_DWORD    6019\r\n",
        NT.replace("Windows NT", "Windows") + "    UBR    REG_DWORD    0x1783\r\n",
    ],
)
def test_what_is_not_the_answer_is_no_answer(text: str) -> None:
    assert parse_revision(text) is None


def test_values_that_windows_does_not_write_are_refused() -> None:
    assert parse_build(f"{NT}    CurrentBuildNumber    REG_SZ    20348\r\n") == 20348
    assert parse_build(f"{NT}    CurrentBuildNumber    REG_SZ    20348; x\r\n") is None
    assert parse_edition(f"{NT}    EditionID    REG_SZ    <b>Pro</b>\r\n") is None
    assert parse_edition(f"{NT}    EditionID    REG_SZ    {'A' * 65}\r\n") is None
    assert parse_installation_type(f"{NT}    InstallationType    REG_SZ    Server Core\r\n") == (
        "Server Core"
    )
    listing = (
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\"
        "Component Based Servicing\\Packages\\Package_for_{}\r\n"
    )
    names = parse_packages("".join(listing.format(n) for n in ("a~~1.1", "\x1b[31m", "a~~1.1")))
    assert names == ("Package_for_a~~1.1",)


def test_a_record_without_optional_answers_loads() -> None:
    info = WindowsInfo(20348)
    assert WindowsInfo.load(info.record()) == info and info.version == "20348"
