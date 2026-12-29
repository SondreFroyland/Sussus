"""Level ``config`` on Windows (docs/ssh-windows-config.md): what ``reg.exe`` answers, what the
values mean, the findings beside the network checks, the diff, the report, the schedules.

The recordings in ``tests/fixtures/ssh/windows/settings`` are from three real machines. The
values per release (``DEFAULTS``) are from ``docs/data-sources.md``, "Windows settings"."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pytest
from markupsafe import escape

from sussus.cli.main import _report_findings
from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun, Confidence, Evidence, Finding, Severity
from sussus.matching.windows import RDP_CHECK, SMBV1_CHECK, VIA_PLUGIN_ID
from sussus.matching.windows_gaps import settings_gaps, windows_gaps
from sussus.matching.windows_settings import TRANSLATIONS, settings_findings
from sussus.net.ssh import COMMANDS, SshFailure
from sussus.report.diff import Change, DiffEntry, ScanSnapshot, diff_scans, shown_gone
from sussus.report.html import render_html
from sussus.report.i18n import t
from sussus.report.model import Lang, build_report
from sussus.report.verdict import host_verdicts
from sussus.report.windows import open_windows_hosts, unread_settings_hosts
from sussus.scan.runner import ScanSummary
from sussus.schedule import model
from sussus.service.scan import NOT_COMPARED, finalize_findings
from sussus.service.schedule import HELD_BACK, _news
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.ssh.windows import INVENTORY, WindowsInfo
from sussus.ssh.windows_programs import PROGRAM_COMMANDS
from sussus.ssh.windows_settings import (
    CHECKS,
    LSA_PLUGIN_ID,
    NLA_PLUGIN_ID,
    SETTINGS,
    SETTINGS_PLUGIN_IDS,
    SMB1_PLUGIN_ID,
    Answer,
    judge,
    not_run,
    settings_of,
    settings_record,
    value_name,
)
from sussus.store.db import EngagementStore, ScanRecord
from sussus.vulndb.db import VulnDb
from tests.unit.test_ssh_stage import host
from tests.unit.test_ssh_windows import (
    RECORDINGS,
    recorded,
    recorded_settings,
    windows_stage,
)
from tests.unit.test_windows_missing import fill

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
ADDRESS = "192.0.2.10"
MACHINES = ("server2022", "server2025", "win11-25h2")


def test_the_settings_are_the_table_s_commands_of_level_config() -> None:
    ours = [c for c in COMMANDS.values() if c.platform == "windows" and c.level == "config"]
    assert [c.id for c in ours] == list(SETTINGS)
    for command in ours:
        key, value = SETTINGS[command.id]
        program = r"C:\Windows\System32\reg.exe"
        path = rf'"HKLM\{key}"' if " " in key else rf"HKLM\{key}"
        assert command.text == rf"{program} query {path} /v {value} /reg:64"


# -- what reg.exe answers ---------------------------------------------------------------


def answers(outputs: Mapping[str, Any]) -> dict[str, Answer]:
    """One login's answers; its error texts are numbered as ``net/ssh.py`` does."""
    numbers: dict[bytes, int] = {}
    found = {}
    for command, (status, out, err) in outputs.items():
        number = numbers.setdefault(err, len(numbers) + 1) if err else 0
        found[command] = Answer(CommandRun(command, status, len(out)), out.decode(), number)
    return found


@pytest.mark.parametrize("name", MACHINES)
def test_the_recorded_defaults_and_weak_values(name: str) -> None:
    absent = {"state": "absent", "missing": "value"}
    default = settings_record(answers(recorded_settings(name)))
    assert list(default) == list(SETTINGS)
    client = name == "win11-25h2"
    assert default == {
        "win-smb1-driver": {"state": "absent", "missing": "key"},
        "win-smb1": absent,
        "win-smb-service": {"state": "set", "value": 2},
        "win-rdp": {"state": "set", "value": 0},
        "win-rdp-policy": absent,
        "win-rdp-service": {"state": "set", "value": 3},
        "win-nla": {"state": "set", "value": 1},
        "win-nla-policy": absent,
        "win-lsa-protection": {"state": "set", "value": 2} if client else absent,
        "win-lsa-policy": absent,
    }
    assert {k: v.verdict for k, v in judge(default).items()} == {
        SMB1_PLUGIN_ID: "not_weak",
        NLA_PLUGIN_ID: "not_weak",
        LSA_PLUGIN_ID: "not_weak" if client else "not_set",
    }
    weak = settings_record(answers(recorded_settings(name, "weak")))
    assert weak["win-smb1"] == {"state": "set", "value": 1}
    verdicts = judge(weak)
    assert verdicts[NLA_PLUGIN_ID].verdict == "weak"
    # The value SMB1 alone says nothing where the server's driver is not installed.
    assert (verdicts[SMB1_PLUGIN_ID].verdict, verdicts[SMB1_PLUGIN_ID].why) == (
        "not_weak",
        "not_installed",
    )


@pytest.mark.parametrize("name", MACHINES)
def test_a_refused_value_is_told_from_an_absent_one(name: str) -> None:
    data = json.loads((RECORDINGS / "settings" / f"{name}.json").read_text("utf-8"))
    assert "20" in data["source"] and "GitHub" in data["source"]
    refused = data["controls"]["refused-value"]
    outputs = recorded_settings(name)
    outputs["win-lsa-protection"] = (
        refused["exit"],
        refused["stdout"].encode(),
        refused["stderr"].encode(),
    )
    record = settings_record(answers(outputs))
    assert record["win-lsa-protection"] == {"state": "not_read", "reason": "refused"}
    lsa = judge(record)[LSA_PLUGIN_ID]
    assert (lsa.verdict, lsa.not_read, lsa.gap) == ("not_read", ("win-lsa-protection",), True)


ABSENT = (1, b"\r\n\r\n", b"no such key or value\r\n")
NO_KEY = (1, b"", b"no such key or value\r\n")
START = (
    0,
    b"\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\r\n"
    b"    Start    REG_DWORD    0x2\r\n\r\n",
    b"",
)


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (ABSENT, {"state": "absent", "missing": "value"}),
        (NO_KEY, {"state": "absent", "missing": "key"}),
        ((1, b"", b"another text\r\n"), {"state": "not_read", "reason": "refused"}),
        # Nothing at all, or a text of the shell's own: it cannot be told.
        ((1, b"", b""), {"state": "not_read", "reason": "unclear"}),
        ((1, b"\r\n\r\n", b""), {"state": "not_read", "reason": "unclear"}),
        ((1, b"Welcome\r\n\r\n\r\n", b"no such key or value\r\n"),
         {"state": "not_read", "reason": "unclear"}),
        ((9009, b"", b"no such key or value\r\n"), {"state": "not_read", "reason": "unclear"}),
        # A value of another kind, or of another key.
        ((0, b"\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa\r\n"
             b"    RunAsPPL    REG_SZ    0\r\n\r\n", b""),
         {"state": "not_read", "reason": "unclear"}),
        ((0, b"\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\Other\r\n    RunAsPPL    REG_DWORD    0x0\r\n",
          b""), {"state": "not_read", "reason": "unclear"}),
        # A shell that prints a text of its own before the answer: what is there can be read.
        ((0, b"Welcome\r\n\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa\r\n"
             b"    RunAsPPL    REG_DWORD    0x0\r\n\r\n", b""), {"state": "set", "value": 0}),
    ],
)  # fmt: skip
def test_one_answer(answer: Any, expected: dict[str, Any]) -> None:
    outputs = dict.fromkeys(SETTINGS, ABSENT) | {"win-smb-service": START}
    outputs["win-lsa-protection"] = answer
    assert settings_record(answers(outputs))["win-lsa-protection"] == expected


@pytest.mark.parametrize("banner", [b"\r\n", b"\r\n\r\n", b"Welcome\r\n"])
def test_a_shell_that_prints_something_first_leaves_absent_and_refused_open(banner: bytes) -> None:
    """Two empty lines before the answer to a refused key look like an absent value, which is
    "on" for SMB1 and "not installed" for the driver."""
    outputs = recorded_settings("server2022", "weak")
    outputs["win-smb1-driver"] = (1, b"", b"Access is denied.\r\n")
    said = {k: (status, banner + out, err) for k, (status, out, err) in outputs.items()}
    record = settings_record(answers(said))
    assert record["win-smb1-driver"] == {"state": "not_read", "reason": "unclear"}
    assert record["win-lsa-policy"] == {"state": "not_read", "reason": "unclear"}
    assert record["win-nla"] == {"state": "set", "value": 0}
    assert judge(record)[SMB1_PLUGIN_ID].verdict == "not_read"


def test_nothing_is_absent_when_no_value_shows_how_the_shell_answers() -> None:
    record = settings_record(answers(dict.fromkeys(SETTINGS, ABSENT)))
    assert {v.verdict for v in judge(record).values()} == {"not_read"}


def test_a_value_is_named_as_an_administrator_finds_it() -> None:
    assert [value_name(c) for c in ("win-smb1", "win-smb-service", "win-lsa-policy")] == [
        r"LanmanServer\Parameters\SMB1",
        r"LanmanServer\Start",
        r"Windows\System\RunAsPPL",
    ]
    assert len({value_name(command) for command in SETTINGS}) == len(SETTINGS)


def test_without_an_absent_value_nothing_says_which_text_is_which() -> None:
    record = settings_record(answers(dict.fromkeys(SETTINGS, NO_KEY)))
    assert set(map(str, record.values())) == {str({"state": "not_read", "reason": "unclear"})}
    assert {v.verdict for v in judge(record).values()} == {"not_read"}


# -- the stage --------------------------------------------------------------------------


async def test_level_config_reads_the_settings_after_the_inventory() -> None:
    outputs = recorded("server2025") | recorded_settings("server2025", "weak")
    stage, conn = windows_stage(outputs, level="config")
    result = await stage.run(host())
    assert conn.ran == [*INVENTORY, *SETTINGS, *PROGRAM_COMMANDS] and conn.closed
    assert result.inventory_complete and result.notes == []
    record = result.record()
    assert json.loads(json.dumps(record)) == record
    assert SshHostResult.load(record).record() == record
    settings = settings_of(record)
    assert settings is not None and settings["win-nla"] == {"state": "set", "value": 0}
    stage, conn = windows_stage(outputs)  # level inventory
    assert settings_of((await stage.run(host())).record()) is None
    assert conn.ran == [*INVENTORY, *PROGRAM_COMMANDS]


@pytest.mark.parametrize("name", MACHINES)
@pytest.mark.parametrize("banner", [b"", b"\r\n"])
async def test_a_login_cut_before_the_first_value_keeps_what_it_read(
    name: str, banner: bytes
) -> None:
    """The driver and SMB1 are absent on these machines, so the login ends with no setting that
    has a value. The build number, read before them, shows that the shell adds nothing."""
    outputs: dict[str, Any] = recorded(name) | recorded_settings(name)
    status, said, *more = outputs["win-build"]
    outputs["win-build"] = (status, banner + said, *more)
    outputs["win-smb-service"] = SshFailure("timeout", "win-smb-service")
    stage, _ = windows_stage(outputs, level="config")
    record = (await stage.run(host())).record()
    read = settings_of(record)
    assert read is not None and read["win-smb-service"]["reason"] == "timeout"
    if banner:
        assert read["win-smb1-driver"] == {"state": "not_read", "reason": "unclear"}
    else:
        assert read["win-smb1-driver"]["state"] == read["win-smb1"]["state"] == "absent"
        assert judge(read)[SMB1_PLUGIN_ID].why == "not_installed"


async def test_a_settings_command_that_breaks_off_leaves_the_updates_judged() -> None:
    outputs = recorded("server2025") | recorded_settings("server2025")
    outputs["win-rdp-policy"] = SshFailure("timeout", "win-rdp-policy")
    stage, conn = windows_stage(outputs, level="config")
    result = await stage.run(host())
    assert conn.ran[-1] == "win-rdp-policy" and result.inventory_complete
    settings = settings_of(result.record())
    assert settings is not None and settings["win-rdp"] == {"state": "set", "value": 0}
    assert settings["win-rdp-policy"] == {"state": "not_read", "reason": "timeout"}
    assert settings["win-nla"] == {"state": "not_read", "reason": "not_run"}
    assert settings_gaps(result.record()) == (NLA_PLUGIN_ID, LSA_PLUGIN_ID)
    # The login that ended before: every setting says so, and the updates are open too.
    outputs["win-ubr"] = SshFailure("timeout", "win-ubr")
    stage, _ = windows_stage(outputs, level="config")
    result = await stage.run(host())
    assert settings_of(result.record()) == not_run() and not result.inventory_complete
    assert settings_gaps(result.record()) == SETTINGS_PLUGIN_IDS


# -- what the values mean ---------------------------------------------------------------

UNREAD = "unread"


def settings(**values: int | str | None) -> dict[str, dict[str, Any]]:
    """A record with an ordinary updated server's values, but for ``values``."""
    plain: dict[str, int | str | None] = {
        "smb1_driver": None, "smb1": None, "smb_service": 2, "rdp": 1, "rdp_policy": None,
        "rdp_service": 3, "nla": 1, "nla_policy": None, "lsa_protection": None,
        "lsa_policy": None,
    }  # fmt: skip
    assert set(values) <= set(plain)
    record: dict[str, dict[str, Any]] = {}
    for name, value in (plain | values).items():
        command = "win-" + name.replace("_", "-")
        if value is None:
            record[command] = {"state": "absent", "missing": "value"}
        elif isinstance(value, str):
            record[command] = {"state": "not_read", "reason": "refused"}
        else:
            record[command] = {"state": "set", "value": value}
    assert list(record) == list(SETTINGS)
    return record


# What a freshly installed, updated host has, by release: the findings to expect there.
DEFAULTS: dict[str, tuple[dict[str, Any], set[str]]] = {
    "Server 2016": ({"smb1_driver": 2}, {SMB1_PLUGIN_ID}),
    "Server 2019": ({}, set()),
    "Server 2022, Remote Desktop on": ({"rdp": 0}, set()),
    "Server 2025, Remote Desktop on": ({"rdp": 0}, set()),
    "Windows 10": ({}, set()),
    "Windows 11": ({"lsa_protection": 2}, set()),
}


@pytest.mark.parametrize("release", DEFAULTS)
def test_an_untouched_host_has_only_what_microsoft_ships(release: str) -> None:
    values, expected = DEFAULTS[release]
    found = settings_findings([windows(settings(**values))], [], [], NOW).changed
    assert {f.plugin_id for f in found} == expected


WEAK_SMB1: dict[str, Any] = {"smb1_driver": 2}
WEAK_NLA: dict[str, Any] = {"rdp": 0, "nla": 0}


@pytest.mark.parametrize(
    ("check", "values", "verdict", "why"),
    [
        (SMB1_PLUGIN_ID, WEAK_SMB1, "weak", ""),
        (SMB1_PLUGIN_ID, WEAK_SMB1 | {"smb1": 1}, "weak", ""),
        (SMB1_PLUGIN_ID, WEAK_SMB1 | {"smb1": 0}, "not_weak", "switched_off"),
        (SMB1_PLUGIN_ID, {"smb1_driver": 4}, "not_weak", "switched_off"),
        (SMB1_PLUGIN_ID, {"smb1": 1}, "not_weak", "not_installed"),
        (SMB1_PLUGIN_ID, WEAK_SMB1 | {"smb_service": 4}, "not_weak", "no_file_sharing"),
        (SMB1_PLUGIN_ID, WEAK_SMB1 | {"smb_service": None}, "not_weak", "no_file_sharing"),
        # What was read can rule it out alone; what was not read can not.
        (SMB1_PLUGIN_ID, {"smb1_driver": UNREAD, "smb1": 0}, "not_weak", "switched_off"),
        (SMB1_PLUGIN_ID, {"smb1_driver": UNREAD}, "not_read", ""),
        (SMB1_PLUGIN_ID, WEAK_SMB1 | {"smb1": UNREAD}, "not_read", ""),
        (SMB1_PLUGIN_ID, WEAK_SMB1 | {"smb_service": UNREAD}, "not_read", ""),
        (NLA_PLUGIN_ID, WEAK_NLA, "weak", ""),
        (NLA_PLUGIN_ID, WEAK_NLA | {"nla_policy": 1}, "not_weak", "nla_on"),
        (NLA_PLUGIN_ID, {"rdp": 0, "nla": 1, "nla_policy": 0}, "weak", ""),
        (NLA_PLUGIN_ID, WEAK_NLA | {"rdp_policy": 1}, "not_weak", "rdp_off"),
        (NLA_PLUGIN_ID, WEAK_NLA | {"rdp": 1, "rdp_policy": 0}, "weak", ""),
        (NLA_PLUGIN_ID, WEAK_NLA | {"rdp_service": 4}, "not_weak", "rdp_off"),
        # Microsoft's pages do not agree on what an absent value means.
        (NLA_PLUGIN_ID, {"rdp": 0, "nla": None}, "not_set", ""),
        (NLA_PLUGIN_ID, WEAK_NLA | {"rdp": None}, "not_set", ""),
        (NLA_PLUGIN_ID, WEAK_NLA | {"nla_policy": UNREAD}, "not_read", ""),
        (NLA_PLUGIN_ID, WEAK_NLA | {"rdp_policy": UNREAD}, "not_read", ""),
        (NLA_PLUGIN_ID, WEAK_NLA | {"rdp_service": UNREAD}, "not_read", ""),
        # A policy that was not read may say something else than the local value.
        (NLA_PLUGIN_ID, {"rdp": 0, "nla": 1, "nla_policy": UNREAD}, "not_read", ""),
        (NLA_PLUGIN_ID, WEAK_NLA | {"rdp": 1, "rdp_policy": UNREAD}, "not_read", ""),
        (LSA_PLUGIN_ID, {"lsa_protection": 0}, "weak", ""),
        (LSA_PLUGIN_ID, {"lsa_policy": 0}, "weak", ""),
        (LSA_PLUGIN_ID, {"lsa_protection": 0, "lsa_policy": 0}, "weak", ""),
        (LSA_PLUGIN_ID, {"lsa_protection": 1}, "not_weak", "lsa_set"),
        (LSA_PLUGIN_ID, {"lsa_protection": 1, "lsa_policy": 0}, "unclear", "contradictory"),
        (LSA_PLUGIN_ID, {"lsa_protection": 0, "lsa_policy": UNREAD}, "not_read", ""),
        (LSA_PLUGIN_ID, {"lsa_protection": 1, "lsa_policy": UNREAD}, "not_read", ""),
        (LSA_PLUGIN_ID, {}, "not_set", ""),
    ],
)
def test_the_rules(check: str, values: dict[str, Any], verdict: str, why: str) -> None:
    judged = judge(settings(**values))[check]
    assert (judged.verdict, judged.why) == (verdict, why)
    assert judged.gap is (verdict in ("not_read", "unclear"))
    assert bool(judged.not_read) is (verdict == "not_read")


# -- findings, beside the network checks --------------------------------------------------


def windows(
    record: dict[str, Any] | None, *, address: str = ADDRESS, build: int = 20348
) -> dict[str, Any]:
    result = SshHostResult(
        address,
        "ok",
        platform="windows",
        windows=WindowsInfo(build, 6019, "Server", "ServerDatacenter", packages=()),
        commands=[CommandRun(c, 0, 10) for c in INVENTORY],
        config=None if record is None else {"settings": record},
    )
    return dict(result.record())


def network(check: str, address: str = ADDRESS, port: int | None = None) -> Finding:
    port = port or (445 if check == SMBV1_CHECK else 3389)
    return Finding(
        id=Finding.new_id(address, "tcp", port, check), host=address, port=port,
        plugin_id=check, title="Seen from the network", severity=Severity.MEDIUM,
        severity_source="test", confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary="The server took it."), description="d", remediation="r",
        first_seen=NOW, last_seen=NOW,
    )  # fmt: skip


def version(build: int) -> Finding:
    return network(VIA_PLUGIN_ID).model_copy(
        update={"evidence": Evidence(summary=f"The server reports Windows 10.0.{build}.")}
    )


def run(check: str, status: Any = "ran", port: int | None = None) -> CheckRun:
    port = port or (445 if check == SMBV1_CHECK else 3389)
    return CheckRun(host=ADDRESS, port=port, plugin_id=check, status=status)


ALL_WEAK = settings(**WEAK_SMB1, **WEAK_NLA, lsa_protection=0)


def test_every_weak_setting_is_a_finding() -> None:
    settled = settings_findings([windows(ALL_WEAK)], [], [], NOW)
    found = {f.plugin_id: f for f in settled.changed}
    assert tuple(found) == SETTINGS_PLUGIN_IDS == tuple(CHECKS) and settled.dropped == []
    assert {k: f.severity.value for k, f in found.items()} == {
        SMB1_PLUGIN_ID: "medium", NLA_PLUGIN_ID: "medium", LSA_PLUGIN_ID: "low",
    }  # fmt: skip
    for f in found.values():
        assert (f.port, f.via, f.confidence.value) == (None, "ssh:settings", "probable")
        assert f.cve == () and f.severity_source.startswith("sussus policy: ")
        assert f.references and f.remediation
        assert set(TRANSLATIONS[f.plugin_id]) == {"nb"}
    assert found[SMB1_PLUGIN_ID].evidence.summary == (
        "The host's registry has the driver of the SMBv1 server (Services\\srv, Start is 2),"
        " LanmanServer\\Parameters says that SMB1 is not set, which means on, and the"
        " file-sharing service is not disabled (LanmanServer, Start is 2)."
    )
    assert found[NLA_PLUGIN_ID].evidence.summary == (
        "The host's registry says that Remote Desktop is on (fDenyTSConnections is 0;"
        " TermService, Start is 3) and does not ask for the login first"
        " (UserAuthentication is 0)."
    )
    assert found[LSA_PLUGIN_ID].evidence.summary == (
        "The host's registry has LSA protection switched off: under Control\\Lsa RunAsPPL is 0,"
        " and in the policy RunAsPPL is not set."
    )
    by_policy = windows(settings(rdp=0, nla=1, nla_policy=0))
    (nla,) = settings_findings([by_policy], [], [], NOW).changed
    assert "(UserAuthentication is 0, set by policy)" in nla.evidence.summary


@pytest.mark.parametrize(
    ("plugin_id", "check"), [(SMB1_PLUGIN_ID, SMBV1_CHECK), (NLA_PLUGIN_ID, RDP_CHECK)]
)
def test_the_network_check_of_the_same_weakness(plugin_id: str, check: str) -> None:
    record = windows(ALL_WEAK)

    def made(findings: list[Finding], runs: list[CheckRun]) -> dict[str, Finding]:
        return {f.plugin_id: f for f in settings_findings([record], findings, runs, NOW).changed}

    # It saw the weakness: one finding, with the setting as evidence.
    seen = network(check)
    first = made([seen], [run(check)])
    assert plugin_id not in first and first[check].id == seen.id
    noted = first[check].evidence.summary
    assert noted.startswith("The server took it. ") and "The host's registry" in noted
    assert check not in made([first[check]], [run(check)])  # a resumed scan adds it once
    # The server refused: the setting is a line in the host's row.
    assert plugin_id not in made([], [run(check)])
    # It gave no answer, on one port of two, or did not run.
    for runs in ([], [run(check, "no_result")], [run(check, "error")], [run(check, "not_run")],
                 [run(check), run(check, "no_result", 8443)]):  # fmt: skip
        assert plugin_id in made([], runs)
    # The answers of another host are no answers here.
    assert plugin_id in made([network(check, "192.0.2.11")], [])


def test_one_host_s_answers_are_not_another_s() -> None:
    other = "192.0.2.11"
    first, second = windows(ALL_WEAK), windows(ALL_WEAK | settings(**WEAK_SMB1), address=other)
    seen = [network(SMBV1_CHECK)]
    changed = settings_findings([first, second], seen, [run(SMBV1_CHECK), run(RDP_CHECK)], NOW)
    found = {(f.host, f.plugin_id): f.evidence.summary for f in changed.changed}
    assert set(found) == {
        (ADDRESS, SMBV1_CHECK), (ADDRESS, LSA_PLUGIN_ID), (other, SMB1_PLUGIN_ID),
    }  # fmt: skip
    # Seen at both: each network finding gets the setting of its own host.
    second = windows(settings(smb1_driver=3), address=other)
    seen = [network(SMBV1_CHECK), network(SMBV1_CHECK, other)]
    changed = settings_findings([first, second], seen, [run(SMBV1_CHECK)], NOW)
    noted = {f.host: f.evidence.summary for f in changed.changed if f.plugin_id == SMBV1_CHECK}
    for address, start in ((ADDRESS, 2), (other, 3)):
        assert noted[address].count("The host's registry") == 1
        assert f"Services\\srv, Start is {start})" in noted[address]


@pytest.mark.parametrize(
    ("login", "build", "one_machine"),
    [
        (20348, 20348, True),
        (20348, 26100, False),
        # The network can show another number for the same Windows (an enablement package).
        (19045, 19041, True),
        (22631, 22621, True),
    ],
)
def test_what_must_be_another_machine_is_not_combined(
    login: int, build: int, one_machine: bool
) -> None:
    record = windows(settings(**WEAK_SMB1), build=login)
    seen = [network(SMBV1_CHECK), version(build)]
    changed = settings_findings([record], seen, [run(SMBV1_CHECK)], NOW)
    assert [f.plugin_id for f in changed.changed] == [
        SMBV1_CHECK if one_machine else SMB1_PLUGIN_ID
    ]
    # Its refusal does not speak for the host that was logged in to either.
    refused = [version(build)]
    found = settings_findings([record], refused, [run(SMBV1_CHECK)], NOW)
    assert bool(found.changed) is not one_machine


def test_only_a_login_that_read_settings_makes_findings() -> None:
    linux = windows(ALL_WEAK) | {"platform": "posix", "config": {"sshd": {"checked": True}}}
    failed = windows(ALL_WEAK) | {"status": "auth_failed"}
    for record in (windows(None), linux, failed):
        assert settings_findings([record], [], [], NOW).changed == []


# -- in the last step of a scan -----------------------------------------------------------


@pytest.mark.parametrize("with_database", [True, False])
def test_the_last_step_of_a_scan(tmp_path: Path, with_database: bool) -> None:
    path, db_path = tmp_path / "e.sqlite", tmp_path / "v.sqlite"
    if with_database:
        with VulnDb(db_path) as db:
            fill(db)
    store = EngagementStore(path)
    scan = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    target = Host(address=ADDRESS, services=(Service(port=445, name="microsoft-ds"),))
    store.save_host(scan, target)
    store.save_ssh_host(scan, ADDRESS, windows(ALL_WEAK))
    summary = ScanSummary(scan, status="completed", hosts=[target], engine="x")

    def last_step() -> set[str]:
        result = finalize_findings(summary, scan, path, db_path)
        assert result.error is None and result.vulndb_missing is not with_database
        return {f.plugin_id for f in result.findings if f.plugin_id != "windows-update-missing"}

    assert last_step() >= set(SETTINGS_PLUGIN_IDS)
    first = {f.id for f in store.findings(scan)}
    # A resumed scan: the network check has answered now, and somebody protected LSA.
    store.save_findings(scan, [network(SMBV1_CHECK)])
    store.save_check_runs(scan, [run(SMBV1_CHECK), run(RDP_CHECK)])
    store.save_ssh_host(scan, ADDRESS, windows(ALL_WEAK | settings(**WEAK_SMB1, **WEAK_NLA)))
    assert last_step() & {*SETTINGS_PLUGIN_IDS, SMBV1_CHECK} == {SMBV1_CHECK}
    (seen,) = [f for f in store.findings(scan) if f.plugin_id == SMBV1_CHECK]
    before = seen.evidence.summary
    assert before.count("The host's registry has the driver") == 1 and seen.id not in first
    last_step()  # once more: nothing is said twice
    assert before in [f.evidence.summary for f in store.findings(scan)]


def test_an_unreadable_database_does_not_cost_the_settings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, db_path = tmp_path / "e.sqlite", tmp_path / "v.sqlite"
    db_path.write_bytes(b"not a database at all, but long enough to be read as one" * 20)
    store = EngagementStore(path)
    scan = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    target = Host(address=ADDRESS, services=())
    store.save_host(scan, target)
    store.save_ssh_host(scan, ADDRESS, windows(ALL_WEAK))
    summary = ScanSummary(scan, status="completed", hosts=[target], engine="x")
    result = finalize_findings(summary, scan, path, db_path)
    assert result.error is not None
    assert {f.plugin_id for f in result.findings} == set(SETTINGS_PLUGIN_IDS)
    assert {f.plugin_id for f in store.findings(scan)} == set(SETTINGS_PLUGIN_IDS)
    # The terminal lists them, and says what is not among them.
    _report_findings(summary, scan, path, db_path)
    printed = capsys.readouterr().out
    assert f"{NOT_COMPARED}: {result.error}" in printed
    assert "Findings   : 3 (2 medium, 1 low)" in printed
    assert "SMBv1 turned on" in printed and "could not be computed" not in printed


# -- coverage, the assessment and the report ----------------------------------------------


def test_what_could_not_be_told_is_a_gap() -> None:
    target = Host(address=ADDRESS, services=())
    judged = {"matching": {"updates": {"checked": True}, "dotnet": {"checked": True}}}

    def gaps(record: dict[str, Any] | None) -> tuple[str, ...]:
        return windows_gaps(target, windows(record) | judged, [])

    assert gaps(settings()) == () and gaps(ALL_WEAK) == ()
    assert gaps(None) == ()  # level inventory, and scans from before the settings were read
    old = {"checked": False, "reason": "a Windows host: the config checks are for Linux"}
    kept = windows(None) | judged | {"config": {"sshd": old, "world_writable": old}}
    assert windows_gaps(target, kept, []) == ()
    assert gaps(settings(smb1_driver=UNREAD)) == (SMB1_PLUGIN_ID,)
    assert gaps(settings(lsa_protection=1, lsa_policy=0)) == (LSA_PLUGIN_ID,)
    assert gaps(settings(rdp=0, nla=None)) == ()  # nobody has set it: not a gap


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_the_report_shows_every_setting(tmp_path: Path, lang: Lang) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    dotnet = {"checked": True, "version": "4.8", "revision": 9}
    matched = {
        "matching": {"updates": {"checked": True, "data_month": "2026-12"}, "dotnet": dotnet}
    }
    rows = {
        "192.0.2.10": ALL_WEAK,
        "192.0.2.11": settings(rdp=0, nla=None, lsa_protection=1, lsa_policy=0),
        "192.0.2.12": settings(smb1_driver=UNREAD, rdp=0, lsa_protection=2),
    }
    for address, record in rows.items():
        store.save_host(scan, Host(address=address, services=()))
        store.save_ssh_host(scan, address, windows(record, address=address) | matched)
    # The server of the first host refuses SMBv1, so the setting is no finding of its own.
    store.save_check_runs(scan, [run(SMBV1_CHECK)])
    found = settings_findings(store.ssh_hosts(scan), [], store.check_runs(scan), NOW).changed
    assert {f.plugin_id for f in found} == {NLA_PLUGIN_ID, LSA_PLUGIN_ID}
    store.save_findings(scan, found)
    store.set_scan_status(scan, "completed")

    report = build_report(store, scan, lang=lang, plugins={}, now=NOW)
    page = render_html(report)
    row = {a: page.split(f'<td class="mono">{a}</td>')[-1].split("</tr>")[0] for a in rows}

    def shown(address: str, key: str, flag: bool, **values: str) -> bool:
        text = escape(t(lang, key, **values))
        return f'<span class="{"flag" if flag else "muted"}">{text}' in row[address]

    first, second, third = rows
    assert shown(first, "wset_smb1_weak", True) and shown(first, "wset_nla_weak", True)
    assert str(escape(t(lang, "wset_smb1_refused"))) in row[first]
    assert str(escape(t(lang, "wset_nla_refused"))) not in row[first]
    assert shown(first, "wset_lsa_weak", True)
    assert shown(second, "wset_smb1_not_installed", False)
    assert shown(second, "wset_nla_not_set", False)
    assert shown(second, "wset_lsa_contradictory", True)
    unread = rf"srv\Start ({t(lang, 'wset_reason_refused')})"
    assert shown(third, "wset_not_read", True, what=t(lang, "wset_smb1"), values=unread)
    assert shown(third, "wset_nla_nla_on", False) and shown(third, "wset_lsa_lsa_set", False)
    assert str(escape(t(lang, "ssh_windows_settings_text"))) in page
    assert str(escape(t(lang, "ssh_config_text"))) not in page  # what is done on Linux hosts
    # The finding is told in the report's language, and the gaps name the open hosts.
    names = {item.finding.plugin_id: item for item in report.findings}
    if lang == "nb":
        text = TRANSLATIONS[NLA_PLUGIN_ID]["nb"]
        assert (names[NLA_PLUGIN_ID].name, names[NLA_PLUGIN_ID].remediation) == (
            text.name,
            text.remediation,
        )
    assert all(item.translated for item in names.values())
    gap = str(escape(t(lang, "gaps_windows_settings")))
    assert page.count(gap) == 2
    assert str(escape(t(lang, "gaps_windows"))) not in page  # their updates were judged
    assert str(escape(t(lang, "label_windows_settings"))) in page
    levels = {v.host.address: v.level for v in host_verdicts(store, scan, date(2026, 12, 29))}
    assert set(levels.values()) == {"somewhat_vulnerable"}


def stored(tmp_path: Path, *records: dict[str, Any]) -> tuple[EngagementStore, str]:
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    for record in records:
        store.save_host(scan, Host(address=record["host"], services=()))
        store.save_ssh_host(scan, record["host"], record)
    store.set_scan_status(scan, "completed")
    return store, scan


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_a_login_that_broke_off_among_the_settings(tmp_path: Path, lang: Lang) -> None:
    open_ = {"matching": {"updates": {"checked": False, "reason": "no_data"}}}
    broken = settings(smb1_driver=2) | {
        "win-smb1": {"state": "not_read", "reason": "timeout"},
        **{c: {"state": "not_read", "reason": "not_run"} for c in list(SETTINGS)[2:]},
    }
    ran = [CommandRun(c, 0, 10).record() for c in (*INVENTORY, "win-smb1-driver")]
    record = windows(broken) | open_
    record["commands"] = [*ran, {"id": "win-smb1", "exit_status": None, "error": "timeout"}]
    # The inventory was not whole either: a settings command says nothing of that.
    refused = windows(settings(smb1_driver=UNREAD), address="192.0.2.11") | open_
    refused["inventory_complete"] = False
    # Both in one login: the gap names the settings command, so the updates need their own line.
    both = record | {"host": "192.0.2.12", "inventory_complete": False}
    store, scan = stored(tmp_path, record, refused, both)
    report = build_report(store, scan, lang=lang, plugins={}, now=NOW)
    # The gap names the command that broke off; that the updates are open is a gap of its own.
    assert {g.host: g.reason for g in report.ssh_gaps}[ADDRESS] == "win-smb1: timeout"
    assert open_windows_hosts(report) == [ADDRESS, "192.0.2.12"]
    assert unread_settings_hosts(report) == ["192.0.2.11"]
    page = render_html(report)
    row = page.split(f'<td class="mono">{ADDRESS}</td>')[-1].split("</tr>")[0]
    late = t(lang, "wset_reason_not_run")
    timeout = t(lang, "ssh_status_timeout")
    values = rf"LanmanServer\Parameters\SMB1 ({timeout}); LanmanServer\Start ({late})"
    for text in (
        t(lang, "wset_not_read", what=t(lang, "wset_smb1"), values=values),
        t(lang, "wset_not_run", what=t(lang, "wset_nla")),
    ):
        assert str(escape(text)) in row
    # Two of ten were read here: the text says what Sussus asks for, not that it read them.
    assert str(escape(t(lang, "ssh_windows_settings_text"))) in page
    assert not {"read", "leste"} & set(t(lang, "ssh_windows_settings_text").split())


async def test_the_report_does_not_say_that_it_read_what_it_did_not(tmp_path: Path) -> None:
    # Git Bash as the SSH server's shell: the login ends at the first command.
    stage, conn = windows_stage(recorded("server2025") | {"win-build": (127, b"")}, level="config")
    record = (await stage.run(host())).record()
    assert conn.ran == ["win-build"]
    store, scan = stored(tmp_path, record)
    report = build_report(store, scan, lang="en", plugins={}, now=NOW)
    page = render_html(report)
    assert "Remote Desktop: not known, the login ended before it was read" in page
    assert str(escape(t("en", "ssh_windows_settings_text"))) not in page
    # One cause, one line under Coverage gaps: the login's own.
    assert len(report.ssh_gaps) == 1
    assert unread_settings_hosts(report) == open_windows_hosts(report) == []


# -- the diff -----------------------------------------------------------------------------


def scan(
    name: str,
    record: dict[str, Any] | None,
    findings: list[Finding] | None = None,
    runs: list[CheckRun] | None = None,
) -> ScanSnapshot:
    """A finished scan of the host, with the findings its login made beside ``findings``."""
    seen, answered = findings or [], runs or []
    records = {} if record is None else {ADDRESS: record}
    settled = settings_findings(records.values(), seen, answered, NOW)
    kept = {f.id: f for f in (*seen, *settled.changed)}
    return ScanSnapshot(
        scan=ScanRecord(name, "E", "a" * 64, "o", "x", "completed", NOW.isoformat(), None),
        info={"checks_enabled": True, "ports": "top-1000"},
        hosts=[Host(address=ADDRESS, services=tuple(
            Service(port=p, name=n) for p, n in ((445, "microsoft-ds"), (3389, "ms-wbt-server"))
        ))],
        findings=list(kept.values()),
        check_runs=answered,
        ssh_hosts=records,
    )  # fmt: skip


def only(old: ScanSnapshot, new: ScanSnapshot, plugin_id: str) -> DiffEntry:
    (entry,) = [e for e in diff_scans(old, new).entries if e.finding.plugin_id == plugin_id]
    return entry


@pytest.mark.parametrize(
    ("newer", "change", "reason", "detail"),
    [
        (windows(settings(rdp=0)), "closed", "check_ran", ""),
        (windows(settings(rdp=0, nla=None)), "closed", "setting_not_set", ""),
        (windows(settings(rdp=0, nla=UNREAD, nla_policy=UNREAD)), "not_retested",
         "setting_not_read", r"Windows NT\Terminal Services\UserAuthentication,"
         r" Terminal Server\WinStations\RDP-Tcp\UserAuthentication"),
        # The policy decides when there is one: the local value was not needed.
        (windows(settings(rdp=0, nla=UNREAD, nla_policy=1)), "closed", "check_ran", ""),
        (windows(settings(rdp=0, nla=1, nla_policy=UNREAD)), "not_retested",
         "setting_not_read", r"Windows NT\Terminal Services\UserAuthentication"),
        (windows(settings(rdp=0, nla=UNREAD)), "not_retested", "setting_not_read",
         r"Terminal Server\WinStations\RDP-Tcp\UserAuthentication"),
        (windows(None), "not_retested", "config_not_checked", "level config not run"),
        # A Linux host has the address now, and level config read it.
        (windows(None) | {"platform": "posix", "kernel": "6.1.0-28-amd64",
         "config": {"sshd": {"checked": True}}}, "not_retested", "setting_other_machine", ""),
        # The same host with Cygwin's SSH server, for all that the login knows.
        (windows(None) | {"platform": "posix", "config": {"sshd": {"checked": False,
         "reason": "a Windows host (uname: CYGWIN_NT-10.0-20348)"}}}, "not_retested",
         "config_not_checked", "a Windows host (uname: CYGWIN_NT-10.0-20348)"),
        (windows(not_run()) | {"status": "auth_failed"}, "not_retested", "login_failed",
         "auth_failed"),
        (None, "not_retested", "ssh_not_run", ""),
    ],
)  # fmt: skip
def test_when_a_setting_closes(
    newer: dict[str, Any] | None, change: str, reason: str, detail: str
) -> None:
    old = scan("old", windows(settings(**WEAK_NLA)))
    entry = only(old, scan("new", newer), NLA_PLUGIN_ID)
    assert (entry.change.value, entry.reason, entry.detail) == (change, reason, detail)


def test_a_weak_setting_that_the_server_makes_up_for() -> None:
    record = windows(settings(**WEAK_SMB1))
    old, new = scan("old", record), scan("new", record, runs=[run(SMBV1_CHECK)])
    entry = only(old, new, SMB1_PLUGIN_ID)
    assert (entry.change, entry.reason) == (Change.CLOSED, "server_refuses")
    # Asked backwards by a scheduled scan: such a night does not say that the setting was
    # repaired, so an older one has to tell whether it was told.
    (finding,) = [f for f in old.findings if f.plugin_id == SMB1_PLUGIN_ID]
    assert not shown_gone(finding, old, new)
    assert shown_gone(finding, old, scan("safe", windows(settings())))
    assert not shown_gone(finding, old, scan("none", None))
    contradictory = windows(settings(lsa_protection=1, lsa_policy=0))
    lsa = scan("old", windows(settings(lsa_protection=0)))
    entry = only(lsa, scan("new", contradictory), LSA_PLUGIN_ID)
    assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "setting_unclear")
    (finding,) = lsa.findings
    earlier = {
        "not_set": (settings(), True),
        "set": (settings(lsa_protection=1), True),
        "unread": (settings(lsa_protection=UNREAD), False),
        "unclear": (settings(lsa_protection=1, lsa_policy=0), False),
    }
    for name, (values, gone) in earlier.items():
        assert shown_gone(finding, lsa, scan(name, windows(values))) is gone, name


def test_a_scan_that_ended_before_its_findings_closes_no_setting() -> None:
    """The last step makes them. A scan that died before it has the login's record only."""
    old = scan("old", windows(ALL_WEAK))
    died = replace(scan("died", windows(ALL_WEAK)), findings=[])
    for plugin_id in SETTINGS_PLUGIN_IDS:
        entry = only(old, died, plugin_id)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "setting_not_judged")


def test_the_newer_login_reached_another_machine() -> None:
    old = scan("old", windows(ALL_WEAK), [version(20348)])
    # The network still shows the machine of the older login: nobody read its settings.
    moved = scan("new", windows(settings(), build=26100), [version(20348)])
    for plugin_id in SETTINGS_PLUGIN_IDS:
        entry = only(old, moved, plugin_id)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "setting_other_machine")
    # Both show another build: the host was upgraded, or replaced.
    upgraded = scan("new", windows(settings(), build=26100), [version(26100)])
    assert only(old, upgraded, LSA_PLUGIN_ID).change is Change.CLOSED
    # Two machines in the older scan alone. The newer login reached the other one.
    two = scan("old", windows(ALL_WEAK), [version(26100)])
    for network_version in ([version(26100)], []):
        other = scan("new", windows(settings(), build=26100), network_version)
        for plugin_id in SETTINGS_PLUGIN_IDS:
            entry = only(two, other, plugin_id)
            assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "setting_other_machine")
    # It reached the first one again: weak still, and what the network says may be the other's.
    for seen, runs in (([], [run(RDP_CHECK)]), ([network(RDP_CHECK)], [run(RDP_CHECK)])):
        entry = only(two, scan("new", windows(ALL_WEAK), seen, runs), NLA_PLUGIN_ID)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "setting_two_machines")
    entry = only(two, scan("new", windows(settings())), NLA_PLUGIN_ID)
    assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")
    # The older login was at another machine than the network finding of today.
    old = scan("old", windows(settings(**WEAK_SMB1), build=26100))
    seen = [network(SMBV1_CHECK), version(20348)]
    new = scan("new", windows(settings(**WEAK_SMB1)), seen, [run(SMBV1_CHECK)])
    entry = only(old, new, SMB1_PLUGIN_ID)
    assert (entry.change, entry.reason) == (Change.CLOSED, "replaced")


def test_the_norwegian_table_of_changes_names_a_closed_setting_in_norwegian(
    tmp_path: Path,
) -> None:
    store, first = stored(tmp_path, windows(ALL_WEAK))
    store.save_findings(first, settings_findings([windows(ALL_WEAK)], [], [], NOW).changed)
    second = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    store.save_host(second, Host(address=ADDRESS, services=()))
    store.save_ssh_host(second, ADDRESS, windows(settings()))
    store.set_scan_status(second, "completed")
    diff = diff_scans(*(ScanSnapshot.from_store(store, i) for i in (first, second)))
    page = render_html(build_report(store, second, lang="nb", plugins={}, now=NOW, diff=diff))
    for texts in TRANSLATIONS.values():
        assert str(escape(texts["nb"].name)) in page
    assert "Windows file sharing has SMBv1 turned on" not in page


@pytest.mark.parametrize(
    ("plugin_id", "check"), [(SMB1_PLUGIN_ID, SMBV1_CHECK), (NLA_PLUGIN_ID, RDP_CHECK)]
)
def test_the_login_and_the_network_tell_of_one_weakness(plugin_id: str, check: str) -> None:
    values: dict[str, Any] = WEAK_SMB1 if plugin_id == SMB1_PLUGIN_ID else WEAK_NLA
    by_login = scan("login", windows(settings(**values)))
    seen = scan("network", None, [network(check)], [run(check)])
    for old, new, shown in ((by_login, seen, check), (seen, by_login, plugin_id)):
        (entry,) = diff_scans(old, new).entries
        assert (entry.change, entry.finding.plugin_id) == (Change.UNCHANGED, shown)
        assert entry.previous is not None and entry.previous.plugin_id != shown
    # The network finding follows its own rules when the newer scan has neither.
    fixed = scan("fixed", windows(settings()), runs=[run(check, "no_result")])
    assert only(seen, fixed, check).change is Change.NOT_RETESTED
    # A build that cannot be the login's: two machines, so two findings.
    other = scan("other", None, [network(check), version(26100)], [run(check)])
    assert only(by_login, other, check).change is Change.NEW
    # One of the scans can know alone that there are two: here the older, whose server refused.
    two = scan("two", windows(settings(**values)), [version(26100)], [run(check)])
    assert plugin_id in {f.plugin_id for f in two.findings}
    assert only(two, seen, check).change is Change.NEW
    assert only(seen, two, plugin_id).change is Change.NEW
    # A build seen at another address says nothing here.
    elsewhere = version(26100).model_copy(update={"id": "x", "host": "192.0.2.99"})
    assert only(
        replace(by_login, findings=[*by_login.findings, elsewhere]), seen, check
    ).change is (Change.UNCHANGED)


@pytest.mark.parametrize(
    ("ports", "same"), [((3389, 3390), 3389), ((3390, 3389), 3389), ((3391, 3390), 3390)]
)
def test_a_setting_is_one_of_the_servers_findings(ports: tuple[int, ...], same: int) -> None:
    """Two port forwards to Remote Desktop: the login's finding is the one of its usual port,
    and the other server is new."""
    by_login = scan("login", windows(settings(**WEAK_NLA)))
    servers = [network(RDP_CHECK, port=port) for port in ports]
    seen = scan("network", None, servers, [run(RDP_CHECK, port=port) for port in ports])
    changes = {e.finding.port: e.change for e in diff_scans(by_login, seen).entries}
    assert changes == {port: Change.UNCHANGED if port == same else Change.NEW for port in ports}
    back = {e.finding.port: e.change for e in diff_scans(seen, by_login).entries}
    assert back[None] is Change.UNCHANGED and same not in back


# -- schedules ----------------------------------------------------------------------------


# The settings, or the login's whole record; the network's findings; its check runs.
type Night = tuple[dict[str, Any], list[Finding], list[CheckRun]]


def nights(tmp_path: Path, *said: Night) -> list[Any]:
    """The plugin ids and ports that each night's notice told, after the first."""
    store, told, before = EngagementStore(tmp_path / "e.sqlite"), [], None
    for values, seen, runs in said:
        now = store.create_scan(
            engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
        )
        store.update_scan_info(now, schedule="n", vulndb=[], checks_enabled=True)
        services = tuple(Service(port=p, name="x") for p in {r.port or 0 for r in runs})
        store.save_host(now, Host(address=ADDRESS, services=services))
        record = values if "host" in values else windows(settings(**values))
        made = settings_findings([record], seen, runs, NOW).changed
        store.save_findings(now, [*seen, *made])
        store.save_check_runs(now, runs)
        store.save_ssh_host(now, ADDRESS, record)
        held: list[str] = []
        if before is not None:
            old, new = (ScanSnapshot.from_store(store, i) for i in (before, now))
            news, held = _news(store, "E", "n", diff_scans(old, new), new)
            told.append([(f.plugin_id, f.port) for f in news])
        store.update_scan_info(now, **{HELD_BACK: held})
        before = now
    return told


REFUSED: tuple[list[Finding], list[CheckRun]] = ([], [run(SMBV1_CHECK)])
SILENT: tuple[list[Finding], list[CheckRun]] = ([], [run(SMBV1_CHECK, "no_result")])
FOUND = ([network(SMBV1_CHECK)], [run(SMBV1_CHECK)])


def test_a_scheduled_scan_tells_a_weak_setting_once(tmp_path: Path) -> None:
    weak: dict[str, Any] = WEAK_SMB1
    by_login, by_network = [(SMB1_PLUGIN_ID, None)], [(SMBV1_CHECK, 445)]
    for number, (said, expected) in enumerate(
        [
            # What was told is not told again after a night when the server refused, nor when
            # the network check sees it.
            ([({}, *SILENT), (weak, *SILENT), (weak, *REFUSED), (weak, *SILENT), (weak, *FOUND)],
             [by_login, [], [], []]),
            # What only the server's refusal kept out is told on the first night without it.
            ([(weak, *REFUSED), (weak, *REFUSED), (weak, *SILENT), (weak, *SILENT)],
             [[], by_login, []]),
            ([({}, *REFUSED), (weak, *REFUSED), (weak, *FOUND), (weak, *SILENT)],
             [[], by_network, []]),
            # Repaired, and weak again.
            ([(weak, *SILENT), ({}, *SILENT), (weak, *SILENT)], [[], by_login]),
        ]
    ):  # fmt: skip
        folder = tmp_path / str(number)
        folder.mkdir()
        assert nights(folder, *said) == expected, number


def test_a_second_server_without_nla_is_told_after_the_login_s_finding(tmp_path: Path) -> None:
    ports = (3389, 3390)
    silent = [run(RDP_CHECK, "no_result", port) for port in ports]
    seen = [network(RDP_CHECK, port=port) for port in ports]
    told = nights(
        tmp_path,
        (WEAK_NLA, [], silent),
        (WEAK_NLA, seen, [run(RDP_CHECK, port=port) for port in ports]),
        (WEAK_NLA, seen, [run(RDP_CHECK, port=port) for port in ports]),
    )
    assert told == [[(RDP_CHECK, 3390)], []]


def rdp(**ports: str) -> tuple[list[Finding], list[CheckRun]]:
    """What the check for NLA said on each port: found, refused or silent."""
    said = {int(name.removeprefix("p")): answer for name, answer in ports.items()}
    seen = [network(RDP_CHECK, port=port) for port, a in said.items() if a == "found"]
    return seen, [run(RDP_CHECK, "no_result" if a == "silent" else "ran", p) for p, a in
                  said.items()]  # fmt: skip


def test_a_server_that_answered_is_not_the_one_the_login_tells_of(tmp_path: Path) -> None:
    """Two port forwards to Remote Desktop. A login's finding beside a port that asked for the
    login first can only be about the other one."""
    weak = windows(settings(**WEAK_NLA))
    both, repaired = rdp(p3389="found", p3390="found"), rdp(p3389="refused", p3390="silent")
    changes = {
        (e.finding.plugin_id, e.finding.port): (e.change.value, e.reason)
        for e in diff_scans(scan("1", weak, *both), scan("2", weak, *repaired)).entries
    }
    assert changes == {
        (RDP_CHECK, 3389): ("closed", "check_ran"),
        (NLA_PLUGIN_ID, None): ("unchanged", ""),
    }
    back = {(e.finding.plugin_id, e.finding.port): e.change for e in
            diff_scans(scan("2", weak, *repaired), scan("3", weak, *both)).entries}  # fmt: skip
    assert back == {(RDP_CHECK, 3389): Change.NEW, (RDP_CHECK, 3390): Change.UNCHANGED}
    # The repaired one is told when it is weak again; the other never changed.
    assert nights(tmp_path, (weak, *both), (weak, *repaired), (weak, *both)) == [
        [],
        [(RDP_CHECK, 3389)],
    ]


def test_a_night_at_another_machine_repairs_nothing(tmp_path: Path) -> None:
    weak, other = windows(ALL_WEAK), windows(settings(), build=26100)
    seen = [version(20348)]  # the network shows the first machine every night
    assert nights(tmp_path, (weak, seen, []), (other, seen, []), (weak, seen, [])) == [[], []]
    # The network showed the other one too: the address had another machine that night.
    folder = tmp_path / "moved"
    folder.mkdir()
    moved = [version(26100)]
    told = nights(folder, (weak, seen, []), (other, moved, []), (weak, seen, []))
    assert {plugin_id for plugin_id, _ in told[1]} >= set(SETTINGS_PLUGIN_IDS)


def test_what_the_network_saw_repaired_is_told_when_a_login_reads_it_again(tmp_path: Path) -> None:
    weak = windows(settings(**WEAK_NLA))
    failed = windows(None) | {"status": "auth_failed", "windows": None}
    unread = windows(settings(rdp=0, nla=UNREAD))
    found, refused, silent = (rdp(p3389=a) for a in ("found", "refused", "silent"))
    for number, night in enumerate((failed, unread)):
        folder = tmp_path / str(number)
        folder.mkdir()
        told = nights(folder, (weak, *found), (night, *refused), (weak, *silent))
        assert told == [[], [(NLA_PLUGIN_ID, None)]], number
    # Nobody answered that night: nothing says that it was repaired.
    folder = tmp_path / "silent"
    folder.mkdir()
    assert nights(folder, (weak, *found), (failed, *silent), (weak, *silent)) == [[], []]


_LIST = "the list of installed programs"
_BUILDS = "the versions of SQL Server and Office"


@pytest.mark.parametrize(
    ("shown", "level", "reads"),
    [
        (0, "config", f"settings, {_LIST} and {_BUILDS}"),
        (1, "config", f"{_LIST} and {_BUILDS}"),
        (0, "inventory", f"{_LIST} and {_BUILDS}"),
        (1, "inventory", f"{_LIST} and {_BUILDS}"),
        (2, "config", _BUILDS),
        (2, "inventory", _BUILDS),
        (3, "config", None),
        (3, "inventory", None),
        (0, None, None),  # it never logs in
    ],
)
def test_a_schedule_is_confirmed_again_when_its_login_reads_more(
    shown: int, level: str | None, reads: str | None
) -> None:
    confirmed: dict[str, Any] = {"os_user": "u", "operator": "o", "at": NOW}
    if shown:
        confirmed["login_list"] = shown  # a file written before has no such line
    schedule = model.Schedule(
        name="n", engagement_id="E", engagement_file="/e", engagement_sha256="a" * 64,
        profile="full", profile_sha256="b" * 64, data_dir="/d", audit_dir="/a", db="/v",
        profiles_dir="/p", every="daily 12:00", hours="00:00-23:59",
        expires=datetime(2027, 1, 10, tzinfo=UTC), confirmed=model.Confirmation(**confirmed),
    )  # fmt: skip
    reason = model.refusal(
        schedule, now=NOW, engagement_sha256="a" * 64, profile_hash="b" * 64,
        window_state="open", previous_run=None, login_level=level,
    )  # fmt: skip
    assert (reason is None) is (reads is None)
    if reason is not None and reads is not None:
        assert f"its SSH login reads more on Windows hosts: {reads} (docs/ssh-windows-" in reason
        assert ("ssh-windows-config.md" in reason) is reads.startswith("settings")
        assert "does not say which hosts are Windows" in reason
        assert reason.endswith("sussus schedule remove, then sussus schedule add")
