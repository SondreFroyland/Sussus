"""lab/realworld: the weekly check on GitHub's Windows machines, without Windows.

The update agent's titles are what Microsoft's agent said on 2026-12-26, the host is the
recorded Server 2022, and the database holds the slices of tests/fixtures/vulndb/msrc."""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

from sussus.matching.program_findings import ProgramsData, program_match
from sussus.matching.windows_programs import PROGRAMS
from sussus.matching.windows_settings import settings_findings
from sussus.net.ssh import COMMANDS
from sussus.ssh.inventory import SshHostResult
from sussus.ssh.windows import INVENTORY
from sussus.ssh.windows_programs import PROGRAM_COMMANDS
from sussus.ssh.windows_settings import settings_record
from sussus.vulndb.db import VulnDb
from sussus.vulndb.sources.msrc import parse_document
from tests.installed import program_answers, program_list, programs_db
from tests.unit.test_ssh_windows import recorded_settings
from tests.unit.test_windows_settings import answers as settings_answers

ROOT = Path(__file__).parents[2]
FIXTURES = ROOT / "tests" / "fixtures"
RECORDED = json.loads((FIXTURES / "ssh" / "windows" / "server2022.json").read_text("utf-8"))
WINDOWS_KB = (
    "2026-12 Cumulative Update for Microsoft server operating system version 21H2 for"
    " x64-based Systems (KB5143584)"
)
DOTNET_KB = (
    "2026-12 Cumulative Update for .NET Framework 3.5, 4.8 and 4.8.1 for Microsoft server"
    " operating system version 21H2 for x64 (KB5139776)"
)


def _module(name: str) -> ModuleType:
    path = ROOT / "lab" / "realworld" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"realworld_{name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


check = _module("windows_compare")
account = _module("windows_account")
programs = _module("windows_programs")


@pytest.fixture(scope="module")
def db(tmp_path_factory: pytest.TempPathFactory) -> Iterator[VulnDb]:
    with VulnDb(tmp_path_factory.mktemp("db") / "v.sqlite") as database:
        with database.transaction():
            for path in sorted((FIXTURES / "vulndb" / "msrc").glob("20*.json")):
                database.replace_windows_fixes(
                    path.stem, parse_document(path.stem, path.read_bytes()).fixes
                )
            database.set_sync_state("msrc", cursor={}, records=1)
        yield database


def image(folder: Path, **changes: tuple[str, str]) -> Path:
    """An image's folder: the recorded host, with text replaced per command, and a list of
    programs with nothing in it."""
    empty = {
        name: {"stdout": answer.text, "exit": answer.exit_status}
        for name, answer in program_answers(()).items()
    }
    for name, answer in {**RECORDED["commands"], **empty}.items():
        text = answer["stdout"]
        if (change := changes.get(name.replace("-", "_"))) is not None:
            assert change[0] in text
            text = text.replace(*change)
        (folder / f"{name}.txt").write_bytes(text.encode("utf-8"))
        (folder / f"{name}.exit").write_bytes(f"{answer['exit']}\r\n".encode("ascii"))
    return folder


def agent(build: str, *titles: str, **extra: Any) -> dict[str, Any]:
    updates = [
        {"title": t, "kbs": [t.rsplit("(KB", 1)[1].split(")")[0]], "optional": False}
        for t in titles
    ]
    return {
        "build": build, "source": "online", "result": 2, "seconds": 8, "error": "",
        "updates": updates, **extra,
    }  # fmt: skip


OLD_BUILD = {
    "win_ubr": ("0x1783", "0x16ee"),
    "win_packages": ("~~20348.6019.1.", "~~20348.5870.1."),
}
OLD_DOTNET = {"win_packages": ("~~10.0.9366.", "~~10.0.9363.")}


def test_a_current_machine_with_nothing_offered_passes(tmp_path: Path, db: VulnDb) -> None:
    side = check.from_registry(image(tmp_path), db)
    passed, text = check.compare(agent("20348.6019"), side, db, "windows-2022")
    assert passed, text
    assert "Windows: `neither`" in text and ".NET Framework: `neither`" in text
    assert "### windows-2022: Windows Server 2022 Datacenter" in text


def test_a_machine_behind_that_both_see_passes(tmp_path: Path, db: VulnDb) -> None:
    side = check.from_registry(image(tmp_path, **OLD_BUILD), db)
    passed, text = check.compare(agent("20348.5870", WINDOWS_KB), side, db, "x")
    assert passed, text
    assert "Windows: `both`" in text and "KB5143584" in text


@pytest.mark.parametrize(
    ("changes", "build", "title", "which"),
    [
        (OLD_BUILD, "20348.5870", WINDOWS_KB, "windows"),
        (OLD_DOTNET, "20348.6019", DOTNET_KB, "dotnet"),
    ],
)
def test_a_missed_update_fails(
    tmp_path: Path, db: VulnDb, changes: dict[str, tuple[str, str]], build: str, title: str,
    which: str,
) -> None:  # fmt: skip
    side = check.from_registry(image(tmp_path, **changes), db)
    assert check.FINDINGS[which] in side.findings
    blind = check.Side(side.record, {})  # what a broken rule would have said
    passed, text = check.compare(agent(build, title), blind, db, "x")
    assert not passed and f"{check.NAMES[which]}: **fail**, `matcher`" in text
    # The other way: Sussus reports what the agent does not offer.
    passed, text = check.compare(agent(build), side, db, "x")
    assert not passed and f"{check.NAMES[which]}: **fail**, `only-sussus`" in text


def test_a_missed_dotnet_update_fails_when_the_installed_one_is_not_in_the_data(
    tmp_path: Path, db: VulnDb
) -> None:
    """A monthly update without a security fix, between October's 9363 and December's 9366."""
    changes = {"win_packages": ("~~10.0.9366.", "~~10.0.9364.")}
    side = check.from_registry(image(tmp_path, **changes), db)
    assert not [r for r in db.windows_fixes("server-2022", "") if r.revision == 9364]
    blind = check.Side(side.record, {})
    passed, text = check.compare(agent("20348.6019", DOTNET_KB), blind, db, "x")
    assert not passed and ".NET Framework: **fail**, `matcher`" in text


def test_a_report_is_read_as_an_image_is(tmp_path: Path, db: VulnDb) -> None:
    side = check.from_registry(image(tmp_path, **OLD_BUILD), db)
    findings = [f | {"host": side.record["host"]} for f in side.findings.values()]
    other = {"host": "192.0.2.9", "plugin_id": "ssh-weak-kex"}
    report = {"ssh_hosts": [dict(side.record)], "findings": [*findings, other]}
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    read = check.from_report(path)
    assert set(read.findings) == set(side.findings) and read.record["host"] == check.ADDRESS
    assert check.compare(agent("20348.5870", WINDOWS_KB), read, db, "x")[0]


def test_an_update_the_data_does_not_know_is_shown_and_passes(tmp_path: Path, db: VulnDb) -> None:
    side = check.from_registry(image(tmp_path), db)
    unknown = [WINDOWS_KB.replace("5143584", "5999999"), DOTNET_KB.replace("5139776", "5999998")]
    passed, text = check.compare(agent("20348.6019", *unknown), side, db, "x")
    assert passed and text.count("`data`") == 2


def test_an_update_that_waits_for_a_restart_is_not_a_false_alarm(
    tmp_path: Path, db: VulnDb
) -> None:
    folder = image(tmp_path, win_ubr=OLD_BUILD["win_ubr"])
    (folder / "win-restart.exit").write_bytes(b"0\r\n")
    side = check.from_registry(folder, db)
    assert side.record["matching"]["updates"]["waiting"] == 6019
    passed, text = check.compare(agent("20348.5870"), side, db, "x")
    assert passed, text
    assert "Windows: `restart`" in text


@pytest.mark.parametrize(
    ("answer", "says"),
    [
        (agent("20348.6019", result=4), "gave no answer"),
        (agent("20348.6019", result=0, error="0x8024402C"), "0x8024402C"),
        (agent("20348.6020"), "Sussus read build 20348.6019, the machine says 20348.6020"),
    ],
)
def test_no_comparison_is_a_failure(
    tmp_path: Path, db: VulnDb, answer: dict[str, Any], says: str
) -> None:
    side = check.from_registry(image(tmp_path), db)
    passed, text = check.compare(answer, side, db, "x")
    assert not passed and says in text


def test_a_failed_login_and_an_unjudged_part_are_failures(tmp_path: Path, db: VulnDb) -> None:
    refused = check.Side({"status": "auth_failed", "notes": ["no"], "matching": None}, {})
    passed, text = check.compare(agent("20348.6019"), refused, db, "x")
    assert not passed and "login status auth_failed" in text
    folder = image(tmp_path, win_packages=("DotNetRollup", "Other"))
    side = check.from_registry(folder, db)
    passed, text = check.compare(agent("20348.6019"), side, db, "x")
    assert not passed and ".NET Framework was not judged: no_package" in text


@pytest.mark.parametrize(
    ("title", "optional", "which"),
    [
        (WINDOWS_KB, False, "windows"),
        (DOTNET_KB, False, "dotnet"),
        # The agent's wording on Server 2025, 2026-12-26.
        ("2026-12 Security Update (KB5143580) (26100.34034)", False, "windows"),
        ("2026-12 .NET Framework Security Update (KB5137282)", False, "dotnet"),
        ("2026-11 Cumulative Update Preview for Windows 11 (KB5140000)", False, ""),
        (WINDOWS_KB, True, ""),
        ("Windows Malicious Software Removal Tool x64 - v5.148 (KB890830)", False, ""),
        (
            "Update for Microsoft Defender Antivirus antimalware platform - KB4052623"
            " (Version 4.18.26110.10) - Current Channel (Broad)",
            False,
            "",
        ),
        ("PowerShell LTS v7.6.11 (x64)", False, ""),
        ("2026-12 .NET 8.0.31 Security Update for x64 Server (KB5140001)", False, ""),
    ],
)
def test_which_product_an_offered_update_belongs_to(title: str, optional: bool, which: str) -> None:
    assert check.product({"title": title, "optional": optional}) == which


def test_main_and_expect_missing(
    tmp_path: Path, db: VulnDb, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = image(tmp_path)
    path = tmp_path / "agent.json"
    path.write_text(json.dumps(agent("20348.6019")), encoding="utf-8")
    argv = ["x", str(path), str(db.path), "--registry", str(folder), "--summary",
            str(tmp_path / "summary.md")]  # fmt: skip
    monkeypatch.setattr(sys, "argv", argv)
    assert check.main() == 0
    monkeypatch.setattr(sys, "argv", [*argv, "--expect-missing"])
    assert check.main() == 1
    assert "proves nothing" in capsys.readouterr().out
    assert (tmp_path / "summary.md").read_text("utf-8").count("### ") == 2


PLAIN = {
    "smb1_feature": "Disabled", "smb1_driver": "", "smb1_on": True, "file_sharing": "Automatic",
    "remote_desktop": 1, "remote_service": "Manual", "login_first": 1,
    "lsa_protection": None, "lsa_policy": None,
}  # fmt: skip


def logged_in(state: str, **changes: dict[str, Any]) -> Any:
    """What a scan of the recorded Server 2022 reported, with settings replaced."""
    settings = settings_record(settings_answers(recorded_settings("server2022", state)))
    settings |= {k.replace("_", "-"): v for k, v in changes.items()}
    record = {"host": check.ADDRESS, "status": "ok", "platform": "windows",
              "config": {"settings": settings}}  # fmt: skip
    found = settings_findings([record], [], [], datetime.now(UTC)).changed
    return check.Side(record, {f.plugin_id: f.model_dump(mode="json") for f in found})


def test_the_settings_as_an_administrator_sees_them() -> None:
    passed, text = check.compare_settings(PLAIN, logged_in("default"), "x")
    assert passed, text
    assert text.count("`: not weak") == 3
    assert not check.compare_settings(PLAIN, logged_in("default"), "x", expect_weak=True)[0]
    # Made weak, first as Server 2022 with its SMBv1 server added.
    on = {"state": "set", "value": 2}
    off = {"state": "set", "value": 0}
    weak = PLAIN | {"smb1_driver": "Auto", "login_first": 0, "lsa_protection": 0}
    side = logged_in("weak", win_smb1_driver=on, win_lsa_protection=off)
    passed, text = check.compare_settings(weak, side, "x", expect_weak=True)
    assert passed, text
    assert text.count("`: weak") == 3 and "UserAuthentication is 0" in text
    assert "not controlled" not in text
    # Without it: the same value of SMB1 says nothing, and the summary says so.
    side = logged_in("weak", win_lsa_protection=off)
    passed, text = check.compare_settings(weak | {"smb1_driver": ""}, side, "x", expect_weak=True)
    assert passed and "SMBv1 was not controlled" in text
    # Sussus and the script both read LSA from the registry: that one alone controls little.
    side = logged_in("default", win_lsa_protection=off)
    admin = PLAIN | {"lsa_protection": 0}
    assert check.compare_settings(admin, side, "x")[0]
    passed, text = check.compare_settings(admin, side, "x", expect_weak=True)
    assert not passed and "windows-nla-off was not made weak" in text


@pytest.mark.parametrize(
    ("change", "gone"),
    [
        ({}, ""),
        ({"smb1_driver": ""}, "windows-smb1-on"),
        ({"smb1_driver": "Disabled"}, "windows-smb1-on"),
        ({"smb1_on": False}, "windows-smb1-on"),
        ({"file_sharing": "Disabled"}, "windows-smb1-on"),
        ({"remote_desktop": 0}, "windows-nla-off"),
        ({"remote_service": "Disabled"}, "windows-nla-off"),
        ({"login_first": 1}, "windows-nla-off"),
        ({"lsa_protection": None}, "windows-lsa-protection-off"),
        ({"lsa_protection": 1}, "windows-lsa-protection-off"),
        ({"lsa_policy": 1}, "windows-lsa-protection-off"),
    ],
)
def test_the_check_s_own_rule_for_a_weak_setting(change: dict[str, Any], gone: str) -> None:
    weak = PLAIN | {"smb1_driver": "Auto", "login_first": 0, "lsa_protection": 0}
    said = check.weak_settings(weak | change)
    assert {plugin for plugin, one in said.items() if not one} == ({gone} if gone else set())


@pytest.mark.parametrize(
    ("admin", "side", "says"),
    [
        (PLAIN | {"login_first": 0}, logged_in("default"),
         "windows-nla-off: Windows says weak, Sussus does not report it"),
        (PLAIN, logged_in("weak"), "windows-nla-off: Windows says not weak, Sussus reports it"),
        (PLAIN, logged_in("default", win_rdp={"state": "not_read", "reason": "refused"}),
         "win-rdp was not read"),
        (PLAIN, check.Side({"status": "ok", "config": None}, {}), "Sussus read no settings"),
        (PLAIN, check.Side({"status": "auth_failed"}, {}), "login status auth_failed"),
    ],
)  # fmt: skip
def test_settings_that_do_not_agree_fail(admin: dict[str, Any], side: Any, says: str) -> None:
    passed, text = check.compare_settings(admin, side, "x")
    assert not passed and f"**fail**: {says}" in text


def test_main_compares_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    side = logged_in("default")
    report, admin = tmp_path / "report.json", tmp_path / "settings.json"
    report.write_text(json.dumps({"ssh_hosts": [side.record], "findings": []}), encoding="utf-8")
    admin.write_text(json.dumps(PLAIN), encoding="utf-8")
    argv = ["x", "--settings", str(admin), "--report", str(report)]
    monkeypatch.setattr(sys, "argv", argv)
    assert check.main() == 0
    monkeypatch.setattr(sys, "argv", [*argv, "--expect-weak"])
    assert check.main() == 1


# From the recordings of GitHub's Windows Server 2022 on 2026-12-29 (docs/data-sources.md,
# "Names and versions seen in the list"): the programs that are compared, and some others.
WIDE = [
    ("7-Zip 26.06 (x64)", "26.06"), ("Git", "2.56.1.2"), ("Google Chrome", "159.0.8154.59"),
    ("Microsoft Visual C++ 2022 X64 Minimum Runtime - 14.44.35211", "14.44.35211"),
    ("MongoDB 7.0.50 2008R2Plus SSL (64 bit)", "7.0.50"), ("MongoDB Shell", "2.14.4"),
    ("Mozilla Firefox (x64 en-US)", "162.0"), ("MySQL Server 8.4", "8.4.13"),
    ("Node.js", "22.24.0"), ("PostgreSQL 14 ", "14.25-2"),
    ("Python 3.11.9 Core Interpreter (64-bit)", "3.11.9150.0"),
    ("Python 3.13.17 Core Interpreter (64-bit)", "3.13.17150.0"),
    ("PowerShell 7-x64", "7.6.11.0"),
    ("Microsoft .NET Runtime - 8.0.34 (x64)", "64.136.63239"),
    ("Microsoft .NET Runtime - 10.0.16 (x64)", "80.64.63230"),
    ("Microsoft ASP.NET Core 10.0.16 - Shared Framework (x64)", "10.0.16.26552"),
]  # fmt: skip
NARROW = [
    ("Python 3.11.9 Core Interpreter (32-bit)", "3.11.9150.0"),
    ("", "1.3.327.25"),  # Microsoft Edge Update: a version and no name
    ("Microsoft Edge", "159.0.4402.55"),
    ("Microsoft Edge WebView2 Runtime", "131.0.2903.86"),
    ("Visual Studio Enterprise 2022", "17.14.46"),
    ("Microsoft .NET Runtime - 8.0.34 (x86)", "64.136.63239"),
]
# What windows_programs.ps1 would say of that machine. The script has not run there yet: what
# each program prints is written here by hand.
MYSQL = r"C:\Program Files\MySQL\MySQL Server 8.4\bin\mysqld.exe"
SAID = [
    ("7-zip", "26.06"), ("chrome", "159.0.8154.59"), ("firefox", "162.0"),
    ("git", "git version 2.56.1.windows.2"), ("mongodb", "db version v7.0.50"),
    ("mysql", f"{MYSQL}  Ver 8.4.13 for Win64 on x86_64 (MySQL Community Server - GPL)"),
    ("nodejs", "v22.24.0"), ("postgresql", "postgres (PostgreSQL) 14.25"),
    ("python", "Python 3.11.9"), ("python", "Python 3.11.9"), ("python", "Python 3.13.17"),
    ("edge", "159.0.4402.55"), ("webview2", "131.0.2903.86"), ("dotnet", "8.0.34"),
    ("dotnet", "10.0.16"), ("dotnet", "8.0.34"), ("powershell", "PowerShell 7.6.11"),
    ("visual-studio-2022", "17.14.46"),
]  # fmt: skip


def machine(said: list[tuple[str, str]] = SAID, wide: int = 16, narrow: int = 5) -> dict[str, Any]:
    files = [{"program": key, "file": f"{key}.exe", "said": text} for key, text in said]
    return {"names": {"64": wide, "32": narrow}, "programs": files}


@pytest.fixture(scope="module")
def programs_read(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """The report of a scan of that machine. The check syncs NVD and not the CVE List."""
    result = SshHostResult(check.ADDRESS, "ok", platform="windows")
    result.programs = program_list(WIDE, NARROW)
    now = datetime(2026, 12, 29, tzinfo=UTC)
    path = tmp_path_factory.mktemp("programs") / "v.sqlite"
    with programs_db(path, without=("cvelist",)) as db:
        match = program_match(ProgramsData(db, now.date().isoformat()), result, now)
    assert match is not None
    return {
        "ssh_hosts": [{**result.record(), "matching": {"programs": match.record}}],
        "findings": [f.model_dump(mode="json") for f in match.findings],
    }


def changed(report: dict[str, Any], view: str, **values: Any) -> dict[str, Any]:
    """The report with other values in one of the two lists."""
    (host,) = report["ssh_hosts"]
    lists = {**host["programs"], view: {**host["programs"][view], **values}}
    return {**report, "ssh_hosts": [{**host, "programs": lists}]}


def test_the_programs_as_the_machine_has_them(programs_read: dict[str, Any]) -> None:
    passed, text = programs.compare(machine(), programs_read, "windows-2022")
    assert passed, text
    assert "- 64-bit list: 16 names, 14 compared" in text
    assert "- 32-bit list: 5 names, 5 compared" in text
    for line in (
        "`git`: 2.56.1.2", "`mysql`: 8.4.13", "`python`: 3.11.9, 3.13.17", "`edge`: 159.0.4402.55",
        "`dotnet`: 10.0.16, 8.0.34", "`powershell`: 7.6.11", "`visual-studio-2022`: 17.14.46",
    ):  # fmt: skip
        assert f"- {line}\n" in text
    assert "- Sussus: PostgreSQL 14.25 is out of support" in text
    # A Python in the tool cache that no installer listed is shown, and is no fault.
    passed, text = programs.compare(
        machine([*SAID, ("python", "Python 3.10.11")]), programs_read, "x"
    )
    assert passed and "  - not in the list: 3.10.11" in text


@pytest.mark.parametrize(
    ("said", "version"),
    [(text, version) for (_, text), version in zip(SAID, [
        "26.06", "159.0.8154.59", "162.0", "2.56.1.windows.2", "7.0.50", "8.4.13", "22.24.0",
        "14.25", "3.11.9", "3.11.9", "3.13.17", "159.0.4402.55", "131.0.2903.86", "8.0.34",
        "10.0.16", "8.0.34", "7.6.11", "17.14.46"], strict=True)],
)  # fmt: skip
def test_the_version_in_what_a_program_says(said: str, version: str) -> None:
    assert programs.own_versions(machine([("x", said)])) == ({"x": [version]}, [])


def test_the_check_s_own_way_to_compare_two_versions() -> None:
    same = programs.numbers
    assert same("22.01") == same("22.1.0.0") and same("2.56.1.windows.2") == same("2.56.1.2")
    assert same("3.12.10") != same("3.12.1") and same("3.12") != same("3.12.10")


@pytest.mark.parametrize(
    ("there", "says"),
    [
        (machine(wide=17), "64-bit list: Sussus counts 16 names, Windows 17"),
        (machine(narrow=0), "32-bit list: Sussus counts 5 names, Windows 0"),
        (machine([(k, t.replace("8.4.13", "8.4.14")) for k, t in SAID]),
         "mysql: Sussus reads 8.4.13, its own files say 8.4.14"),
        (machine([*SAID, ("git", "error: Access is denied")]),
         "git.exe gave no version: 'error: Access is denied'"),
        (machine([*SAID, ("vlc", "3.0.18")]),
         "vlc 3.0.18 is on the machine, and Sussus has no version of it"),
        (machine([(k, t.replace("10.0.16", "10.0.15")) for k, t in SAID]),
         "dotnet: Sussus reads 10.0.16, its own files say 8.0.34, 10.0.15"),
        (machine(SAID[4:-2]), "only 8 programs could be compared, 11 are needed"),
    ],
)  # fmt: skip
def test_programs_that_do_not_agree_fail(
    programs_read: dict[str, Any], there: dict[str, Any], says: str
) -> None:
    passed, text = programs.compare(there, programs_read, "x")
    assert not passed and f"**fail**: {says}" in text


def test_a_list_that_was_not_read_or_judged_fails(programs_read: dict[str, Any]) -> None:
    cut = changed(programs_read, "32", reason="cut")
    passed, text = programs.compare(machine(), cut, "x")
    assert not passed and "**fail**: the 32-bit list was not read: cut" in text
    (host,) = programs_read["ssh_hosts"]
    for matching, reason in (
        ({"programs": {"checked": False, "reason": "no_data"}}, "no_data"),
        ({}, "no record"),
    ):
        report = {**programs_read, "ssh_hosts": [{**host, "matching": matching}]}
        passed, text = programs.compare(machine(), report, "x")
        assert not passed and f"**fail**: the programs were not judged: {reason}" in text
    refused = {"ssh_hosts": [{"host": check.ADDRESS, "status": "auth_failed"}], "findings": []}
    passed, text = programs.compare(machine(), refused, "x")
    assert not passed and "login status auth_failed" in text
    assert "the 64-bit list was not read: no record" in text


def test_an_old_program_must_be_called_outdated(programs_read: dict[str, Any]) -> None:
    found = {(f["plugin_id"], f["component"]) for f in programs_read["findings"]}
    assert ("windows-program-outdated", "installed:python/3.11") in found
    assert ("windows-program-eol", "installed:postgresql/14") in found
    assert programs.compare(machine(), programs_read, "x", ["python"])[0]
    for program in ("nodejs", "postgresql", "pyth"):
        passed, text = programs.compare(machine(), programs_read, "x", [program])
        assert not passed and f"{program} is there in an old version" in text


def test_main_compares_programs(
    tmp_path: Path, programs_read: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    said, report = tmp_path / "programs.json", tmp_path / "report.json"
    said.write_text(json.dumps(machine()), encoding="utf-8")
    report.write_text(json.dumps(programs_read), encoding="utf-8")
    argv = ["x", str(said), str(report), "--summary", str(tmp_path / "summary.md")]
    monkeypatch.setattr(sys, "argv", argv)
    assert programs.main() == 0
    monkeypatch.setattr(sys, "argv", [*argv, "--expect-outdated", "nodejs"])
    assert programs.main() == 1
    assert (tmp_path / "summary.md").read_text("utf-8").count("### ") == 2


def test_the_machine_is_asked_for_programs_that_sussus_knows() -> None:
    script = (ROOT / "lab/realworld/windows_programs.ps1").read_text("utf-8")
    asked = re.findall(r"^    @\('([^']+)', ", script, re.MULTILINE)
    # .NET's two folders, and Visual Studio's two years, of which a machine has one.
    assert set(asked) == {key for key, _ in SAID} | {"visual-studio-2026"}
    assert len(asked) == len(set(asked)) + 1 == 16
    assert set(asked) <= {program.key for program in PROGRAMS}
    assert len(set(asked)) - 1 > programs.MIN_COMPARED


def test_the_images_get_the_command_table(tmp_path: Path) -> None:
    check.write_registry_commands(tmp_path / "registry.cmd")
    lines = (tmp_path / "registry.cmd").read_bytes().decode("ascii").split("\r\n")
    asked = [x.split(" > ")[0] for x in lines if x.startswith("C:\\Windows\\System32\\reg.exe")]
    assert asked == [COMMANDS[i].text for i in (*INVENTORY, *PROGRAM_COMMANDS)]
    assert len(asked) == 14
    assert not any("%" in x for x in asked)  # nothing for cmd to expand


def test_the_account_script_is_the_guide_with_three_values() -> None:
    guide = account.GUIDE.read_text(encoding="utf-8")
    script = account.guide_script(guide, "ssh-ed25519 AAAAkey sussus-scan", "Public")
    # Apart from the values, every line of the blocks, with a check after each program.
    blocks = guide.split("\n## 10. ")[0].split("```powershell\n")[1:]
    lines = [line for b in blocks for line in b.split("```")[0].splitlines()]
    added = (account.WARNINGS, account.EXIT_STATUS)
    kept = [x for x in script.splitlines() if x.strip() not in added and "'## step" not in x]
    assert len(kept) == len(lines)
    assert [a for a, b in zip(lines, kept, strict=True) if a != b] == [
        x for x in lines if any(value in x for value in account.VALUES)
    ]
    programs = [x for x in lines if ".exe " in x and "-Program" not in x and "(Get-" not in x]
    assert script.count(account.EXIT_STATUS) == len(programs) == 11
    steps = [int(x.split()[-1].strip("'")) for x in script.splitlines() if "'## step" in x]
    assert steps == sorted(steps) and set(steps) == set(range(10))
    for wanted in ("'127.0.0.1'", "'Public'", "'ssh-ed25519 AAAAkey sussus-scan'"):
        assert wanted in script
    for example in ("192.0.2.50", "ssh-ed25519 AAAA...", "Remove-LocalUser"):
        assert example not in script
    with pytest.raises(SystemExit, match="step 0"):
        account.guide_script(guide.replace("'192.0.2.50'", "'x'"), "k", "Public")


@pytest.mark.parametrize(
    ("status", "output", "passes"),
    [
        (0, "Status : Running\n", True),
        (1, "", False),
        (0, "    + FullyQualifiedErrorId : NoServiceFoundForGivenName\n", False),
        (0, "processed\n## failed: exit status 5\n", False),
        (0, "WARNING: Waiting for service 'sshd' to stop...\n", True),
    ],
)
def test_a_guide_step_that_fails_fails_the_check(
    monkeypatch: pytest.MonkeyPatch, status: int, output: str, passes: bool
) -> None:
    done = subprocess.CompletedProcess([], status, stdout=output, stderr="")
    monkeypatch.setattr(account.subprocess, "run", lambda *_, **__: done)
    if passes:
        assert account.powershell("-Command", "x") == output
    else:
        with pytest.raises(SystemExit, match="the guide's steps failed"):
            account.powershell("-Command", "x")


def test_the_agent_is_asked_before_the_openssh_server_is_added() -> None:
    """Afterwards Windows Update offers the month's update again, for the server alone."""
    jobs = yaml.safe_load((ROOT / ".github/workflows/realworld.yml").read_text("utf-8"))["jobs"]
    runs = [str(step.get("run", "")) for step in jobs["windows"]["steps"]]
    (agent_step,) = [i for i, run in enumerate(runs) if "windows_agent.ps1" in run]
    (account_step,) = [i for i, run in enumerate(runs) if "windows_account.py" in run]
    assert agent_step < account_step
