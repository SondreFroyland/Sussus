"""The report's "Authenticated scan (SSH)" section and the JSON ``ssh_hosts``."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import asyncssh
import pytest
from markupsafe import escape

from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun, Finding
from sussus.matching.distro import HostMatch
from sussus.matching.program_findings import (
    EOL_PLUGIN_ID,
    MAX_WORST,
    NO_UPDATE_PLUGIN_ID,
    OUTDATED_PLUGIN_ID,
    ProgramsData,
    on_ports,
    program_match,
)
from sussus.matching.windows_host import host_name
from sussus.net.ssh import REASONS
from sussus.report.exports import report_to_dict, to_csv
from sussus.report.html import render_html
from sussus.report.i18n import CATALOGUES, label, t, why_unread
from sussus.report.model import Lang, SshNotRun, build_report
from sussus.report.windows import update_lines
from sussus.scan.profiles import BUILTIN_PROFILES
from sussus.service.scan import ssh_plan
from sussus.ssh.inventory import LOGGED_IN, NOT_LOGGED_IN, CommandRun, SshHostResult
from sussus.ssh.parse import Kernel, OsRelease, Package
from sussus.ssh.windows import WindowsInfo
from sussus.ssh.windows_programs import ListAnswer, ProgramList, ProgramView, not_run, read_lists
from sussus.store.db import EngagementStore, TriageRecord, VerdictRecord
from sussus.watch.text import fix_text
from tests.helpers import MATCHED, load, match_packages
from tests.installed import program_answers, program_list, programs_db

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def _store(tmp_path: Path) -> tuple[EngagementStore, str]:
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    ok = SshHostResult(
        "10.20.0.5",
        "ok",
        user="sussus-scan",
        credential="ops-key",
        identity="ssh-ed25519 SHA256:abc",
        host_key="SHA256:host",
        os=OsRelease("debian", "12", "bookworm", (), "Debian GNU/Linux 12 (bookworm)"),
        kernel=Kernel("Linux", "6.1.0-18-amd64", "x86_64"),
        package_format="dpkg",
        packages=[Package("openssl", "3.0.11-1~deb12u2", "amd64", "openssl", "3.0.11-1~deb12u2")],
        commands=[CommandRun("os-release", 0, 200), CommandRun("uname", 0, 30),
                  CommandRun("dpkg", 0, 9000)],
    )  # fmt: skip
    failed = SshHostResult("10.20.0.6", "auth_failed", user="sussus-scan", credential="ops-key")
    store.save_ssh_host(scan, ok.host, ok.record())
    store.save_ssh_host(scan, failed.host, failed.record())
    return store, scan


@pytest.mark.parametrize(
    ("lang", "heading", "failed"),
    [("en", "Authenticated scan (SSH)", "authentication failed"),
     ("nb", "Autentisert skann (SSH)", "autentisering feilet")],
)  # fmt: skip
def test_html_section(tmp_path: Path, lang: Lang, heading: str, failed: str) -> None:
    store, scan = _store(tmp_path)
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    assert heading in page and failed in page
    assert "Debian GNU/Linux 12 (bookworm)" in page and "6.1.0-18-amd64" in page
    assert "os-release, uname, dpkg" in page
    assert 'href="#ssh"' in page


def test_no_section_without_ssh(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    page = render_html(build_report(store, scan, lang="en", plugins={}, now=NOW))
    assert "Authenticated scan (SSH)" not in page


def test_json_carries_the_inventory(tmp_path: Path) -> None:
    store, scan = _store(tmp_path)
    data = report_to_dict(build_report(store, scan, lang="en", plugins={}, now=NOW))
    hosts = {h["host"]: h for h in data["ssh_hosts"]}
    assert hosts["10.20.0.5"]["packages"] == [
        ["openssl", "3.0.11-1~deb12u2", "amd64", "openssl", "3.0.11-1~deb12u2"]
    ]
    assert hosts["10.20.0.5"]["inventory_complete"] is True
    assert hosts["10.20.0.6"]["status"] == "auth_failed"


@pytest.mark.parametrize(
    ("lang", "missing", "kind", "no_data"),
    [
        ("en", "1 packages missing updates", "Missing security update (authenticated)",
         "no advisory data for this release"),
        ("nb", "1 pakker mangler oppdateringer", "Manglende sikkerhetsoppdatering (autentisert)",
         "ingen advisory-data for denne versjonen"),
    ],
)  # fmt: skip
def test_matching_results_and_findings(
    tmp_path: Path, lang: Lang, missing: str, kind: str, no_data: str
) -> None:
    from sussus.findings.models import Confidence, Evidence, Finding, Severity

    store, scan = _store(tmp_path)
    (ok,) = [r for r in store.ssh_hosts(scan) if r["status"] == "ok"]
    matching = {
        "release": "debian:12",
        "data": True,
        "packages_matched": 1,
        "packages_missing_updates": 1,
        "no_fix_cves": 7,
        "kernel": "",
        "notes": ["kernel not matched: no installed package for the running kernel"],
    }
    store.save_ssh_host(scan, ok["host"], ok | {"matching": matching})
    finding = Finding(
        id=Finding.new_id("10.20.0.5", "tcp", None, "ssh-package-update", "pkg:openssl"),
        host="10.20.0.5",
        port=None,
        plugin_id="ssh-package-update",
        via="ssh:dpkg",
        title="Security updates missing: openssl (installed 3.0.11-1~deb12u2, fixed in 3.0.15-1)",
        severity=Severity.HIGH,
        severity_source="cna:openssl CVSS 3.1 (CVE-2026-1)",
        cve=("CVE-2026-1",),
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary="Installed openssl 3.0.11-1~deb12u2 (debian:12); DSA-1-1."),
        first_seen=NOW,
        last_seen=NOW,
    )
    store.save_findings(scan, [finding])
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    assert missing in page and "7 " in page and "(debian:12)" in page
    assert kind in page
    assert "kernel not matched" in page
    assert "Security updates missing: openssl" in page

    # A release without data is flagged instead of showing zero.
    store.save_ssh_host(scan, ok["host"], ok | {"matching": matching | {"data": False}})
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    assert no_data in page
    data = report_to_dict(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    (host,) = [h for h in data["ssh_hosts"] if h["status"] == "ok"]
    assert host["matching"]["no_fix_cves"] == 7


@pytest.mark.parametrize(
    ("lang", "column", "read", "not_checked", "kind"),
    [("en", "Configuration", "sshd_config read", "not checked",
      "SSH server configuration (authenticated)"),
     ("nb", "Konfigurasjon", "sshd_config lest", "ikke kontrollert",
      "SSH-serverens konfigurasjon (autentisert)")],
)  # fmt: skip
def test_config_column_and_findings(
    tmp_path: Path, lang: Lang, column: str, read: str, not_checked: str, kind: str
) -> None:
    from sussus.ssh.checks import config_findings
    from tests.unit.test_ssh_config_checks import recorded

    store, scan = _store(tmp_path)
    (ok,) = [r for r in store.ssh_hosts(scan) if r["status"] == "ok"]
    weak = recorded("lab180")
    store.save_ssh_host(scan, ok["host"], ok | {"config": weak.config})
    weak.host = ok["host"]
    store.save_findings(scan, config_findings(weak, NOW))
    rocky = recorded("lab183")
    store.save_ssh_host(scan, "10.20.0.7", ok | {"host": "10.20.0.7", "config": rocky.config})
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    assert column in page and read in page and kind in page
    assert "2 " in page and "SSH server permits root login (PermitRootLogin yes)" in page
    assert f"sshd_config: {not_checked}" in page and "find is not installed" in page
    data = report_to_dict(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    hosts = {h["host"]: h for h in data["ssh_hosts"]}
    assert hosts["10.20.0.7"]["config"]["sshd"]["checked"] is False


def test_no_config_column_at_level_inventory(tmp_path: Path) -> None:
    store, scan = _store(tmp_path)
    page = render_html(build_report(store, scan, lang="en", plugins={}, now=NOW))
    assert "Configuration</th>" not in page


@pytest.mark.parametrize(
    ("lang", "used", "kind", "text"),
    [
        ("en", "sudo: sshd -T and sudoers read", "sudo rules (authenticated)",
         "Sussus never sends a sudo password"),
        ("nb", "sudo: sshd -T og sudoers lest", "sudo-regler (autentisert)",
         "Sussus sender aldri et sudo-passord"),
    ],
)  # fmt: skip
def test_sudo_state_and_finding(
    tmp_path: Path, lang: Lang, used: str, kind: str, text: str
) -> None:
    from sussus.ssh.checks import config_findings
    from tests.unit.test_ssh_sudo import with_sudo

    store, scan = _store(tmp_path)
    (ok,) = [r for r in store.ssh_hosts(scan) if r["status"] == "ok"]
    weak = with_sudo("lab180")
    store.save_ssh_host(scan, ok["host"], ok | {"config": weak.config})
    weak.host = ok["host"]
    store.save_findings(scan, config_findings(weak, NOW))
    refused = with_sudo("lab182")
    store.save_ssh_host(scan, "10.20.0.7", ok | {"host": "10.20.0.7", "config": refused.config})
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    assert used in page and kind in page and text in page
    assert "sudo gives root without a password (1)" in page
    assert "sudo refused the command (no sudoers rule for it)" in page


def test_no_sudo_text_without_the_switch(tmp_path: Path) -> None:
    from tests.unit.test_ssh_config_checks import recorded

    store, scan = _store(tmp_path)
    (ok,) = [r for r in store.ssh_hosts(scan) if r["status"] == "ok"]
    store.save_ssh_host(scan, ok["host"], ok | {"config": recorded("lab180").config})
    page = render_html(build_report(store, scan, lang="en", plugins={}, now=NOW))
    assert "Configuration</th>" in page
    assert "Sussus never sends a sudo password" not in page and "sudo: " not in page


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_every_login_result_has_a_text(lang: Lang) -> None:
    for status in NOT_LOGGED_IN | REASONS | {LOGGED_IN}:
        assert label(lang, "ssh_status", status) not in ("", status), status


@pytest.mark.parametrize(
    ("lang", "updates", "refused"),
    [
        ("en", "not checked: Microsoft&#39;s data (msrc) has not", "Windows dropped the login"),
        ("nb", "ikke kontrollert: Microsofts data (msrc) er ikke", "Windows brøt innloggingen"),
    ],
)
def test_a_windows_host_in_the_report(
    tmp_path: Path, lang: Lang, updates: str, refused: str
) -> None:
    store, scan = _store(tmp_path)
    linux = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    assert updates not in linux
    info = WindowsInfo(20348, 6019, "Server", "ServerStandard", ("Package_for_RollupFix~~1",))
    windows = SshHostResult(
        "10.20.0.7",
        "ok",
        os=OsRelease("windows", "20348.6019", "", (), host_name(info), "Windows"),
        platform="windows",
        windows=info,
        commands=[CommandRun(c, 0) for c in ("win-build", "win-ubr")],
    )
    not_judged = {"checked": False, "reason": "no_data"}
    matching = HostMatch(
        "windows:server-2022", False, eol_checked=True, updates=not_judged, dotnet=not_judged
    ).record()
    store.save_ssh_host(scan, windows.host, windows.record() | {"matching": matching})
    dropped = SshHostResult("10.20.0.8", "account_refused")
    store.save_ssh_host(scan, dropped.host, dropped.record())
    report = build_report(store, scan, lang=lang, plugins={}, now=NOW)
    page = render_html(report)
    assert "Windows Server 2022 Standard, build 20348.6019" in page
    assert page.count(f'<span class="flag">{updates}') == 1 and refused in page
    # No count of packages (Sussus read names, not an inventory) and no claim about data.
    row = page[page.index("10.20.0.7</", page.index('id="ssh"')) :].split("</tr>")[0]
    assert '<td class="num"></td>' in row and t(lang, "ssh_gap_no_advisory_data") not in row
    hosts = {h["host"]: h for h in report_to_dict(report)["ssh_hosts"]}
    assert hosts["10.20.0.7"]["windows"]["build"] == 20348
    assert hosts["10.20.0.7"]["matching"]["eol_checked"] is True


UP_TO_DATE = {
    "checked": True,
    "reason": "",
    "data_month": "2026-12",
    "data_ends": False,
    "kind": "ordinary",
    "baseline": None,
    "month": "2026-12",
    "missing": 0,
    "exploited": 0,
    "undecided": [],
    "undecided_exploited": 0,
    "waiting": None,
    "older_not_counted": False,
}
DOTNET = {"checked": True, "reason": "", "version": "4.8", "revision": 4813, "missing": 0,
          "exploited": 0, "undecided": []}  # fmt: skip


def _open(why: str, kb: str = "5143580") -> dict[str, Any]:
    return {"undecided": [{"cve": "CVE-2026-105519", "why": why, "kbs": [kb]}]}


@pytest.mark.parametrize(
    ("updates", "dotnet", "packages", "said", "not_said"),
    [
        ({}, {}, (), ["win_none_missing"], ["win_none_shown"]),
        ({"missing": 691, "exploited": 2}, {}, (), ["win_missing"], ["win_none_missing"]),
        (_open("elsewhere"), {}, (), ["win_none_missing", "win_undecided"], ["win_none_shown"]),
        (_open("kind_unknown") | {"kind": "unknown", "undecided_exploited": 1}, {}, None,
         ["win_none_shown", "win_undecided_exploited", "win_packages_not_read",
          "win_undecided_kind"],
         ["win_none_missing", "win_kind_unknown"]),
        ({"kind": "unknown"}, {}, (), ["win_kind_unknown"], ["win_packages_not_read"]),
        (_open("not_in_hotpatch") | {"kind": "hotpatch", "baseline": 33650}, {}, (),
         ["win_hotpatch", "win_next_baseline"], ["win_undecided", "win_hotpatch_only"]),
        # A host that takes ordinary updates, and a CVE with a hotpatch's row only.
        (_open("hotpatch_only"), {}, (), ["win_hotpatch_only"],
         ["win_next_baseline", "win_undecided"]),
        ({"data_ends": True, "data_month": "2024-06"}, {}, (), ["win_data_ends"], []),
        ({"waiting": 6019}, {}, (), ["win_waiting"], []),
        ({}, {"missing": 29, "exploited": 1}, (), ["win_dotnet_missing"], ["win_dotnet_none"]),
        ({}, _open("restart"), (), ["win_dotnet_restart"], ["win_dotnet_none"]),
        ({}, _open("restart") | {"undecided_exploited": 1}, (), ["win_dotnet_restart"], []),
        ({}, {"checked": False, "reason": "in_windows"}, (), ["win_dotnet_in_windows"],
         ["win_dotnet_not_checked"]),
        ({}, {"checked": False, "reason": "version_unknown"}, (), ["win_dotnet_not_checked"], []),
    ],
)  # fmt: skip
@pytest.mark.parametrize("lang", ["en", "nb"])
def test_what_the_report_says_of_a_windows_hosts_updates(
    tmp_path: Path,
    lang: Lang,
    updates: dict[str, Any],
    dotnet: dict[str, Any],
    packages: tuple[str, ...] | None,
    said: list[str],
    not_said: list[str],
) -> None:
    store, scan = _store(tmp_path)
    windows = SshHostResult("10.20.0.7", "ok", platform="windows",
                            windows=WindowsInfo(26100, 33922, packages=packages))  # fmt: skip
    matching = HostMatch(updates=UP_TO_DATE | updates, dotnet=DOTNET | dotnet).record()
    record = windows.record() | {"matching": matching}
    store.save_ssh_host(scan, windows.host, record)
    report = build_report(store, scan, lang=lang, plugins={}, now=NOW)

    def shown(key: str) -> bool:
        """Whether a line is that text, whatever its values are."""
        parts = re.split(r"\{[a-z]+\}", CATALOGUES[lang][key])
        pattern = ".*".join(re.escape(p) for p in parts)
        return any(re.fullmatch(pattern, x["text"]) for x in update_lines(lang, record, report))

    assert [k for k in said if not shown(k)] == [] and [k for k in not_said if shown(k)] == []
    texts = [x["text"] for x in update_lines(lang, record, report)]
    assert not any("{" in text or "None" in text for text in texts)
    assert all(str(escape(text)) in render_html(report) for text in texts)
    if updates.get("baseline"):
        assert any("26100.33650" in text for text in texts)


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_a_windows_host_that_was_not_compared(tmp_path: Path, lang: Lang) -> None:
    store, scan = _store(tmp_path)
    record = SshHostResult("10.20.0.7", "ok", platform="windows").record()

    def first(record: dict[str, Any]) -> str:
        report = build_report(store, scan, lang=lang, plugins={}, now=NOW)
        return str(update_lines(lang, record, report)[0]["text"])

    # Matching never ran; there was no database; the login did not even give the build.
    assert first(record) == t(lang, "win_not_matched")
    store.update_scan_info(scan, vulndb=None)
    assert first(record) == t(lang, "win_no_database")
    unknown = {"checked": False, "reason": "release_unknown"}
    matched = record | {"matching": HostMatch(updates=unknown, dotnet=unknown).record()}
    assert label(lang, "win_reason", "release_unknown") in first(matched)
    store.save_ssh_host(scan, "10.20.0.7", matched)
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    assert str(escape(label(lang, "win_reason", "release_unknown"))) in page


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_openssh_servers_that_nothing_judged_are_a_gap(tmp_path: Path, lang: Lang) -> None:
    store = EngagementStore(tmp_path / "w.sqlite")
    scan = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    server = Service(port=22, name="ssh", product="OpenSSH", version="for_Windows_9.8")
    for address in ("10.20.0.7", "10.20.0.8"):
        store.save_host(scan, Host(address=address, services=(server,)))
    old = Service(port=22, name="ssh", product="OpenSSH", version="for_Windows_8.1")
    store.save_host(scan, Host(address="10.20.0.9", services=(old,)))
    store.save_check_runs(scan, [CheckRun(host="10.20.0.7", port=22, plugin_id="x", status="ran")])
    windows = SshHostResult(
        "10.20.0.8", "ok", platform="windows",
        windows=WindowsInfo(20348, 6019, openssh_packages=("OpenSSH-Server",)),
    )  # fmt: skip
    matching = HostMatch(updates=UP_TO_DATE, dotnet=DOTNET).record()
    store.save_ssh_host(scan, windows.host, windows.record() | {"matching": matching})
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    for why, address in (
        ("no_login", "10.20.0.7:22"),
        ("not_windows_own", "10.20.0.8:22"),
        ("not_matched", "10.20.0.9:22"),
    ):
        text = str(escape(t(lang, f"gaps_openssh_{why}")))
        assert text in page and address in page.split(text)[1][:200]
    # Not together with a gap.
    assert str(escape(t(lang, "gaps_none"))) not in page
    assert page.count(str(escape(t(lang, "level_somewhat_vulnerable")))) >= 3


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_a_report_on_windows_only_does_not_tell_of_linux_commands(
    tmp_path: Path, lang: Lang
) -> None:
    """What was read on Linux hosts, and as root, is told only when there was one."""
    linux = ("ssh_matching", "ssh_config_text", "ssh_sudo_text")
    store = EngagementStore(tmp_path / "w.sqlite")
    scan = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    # A record from before Sussus read settings on Windows.
    part = {"checked": False, "reason": "a Windows host: the config checks are for Linux"}
    refused = SshHostResult("10.20.0.7", "account_refused", platform="windows")
    config = {"sshd": part, "world_writable": part, "sudo": {"sshd": part, "sudoers": part}}
    windows = SshHostResult(
        "10.20.0.7", "ok", platform="windows", windows=WindowsInfo(20348), config=config
    )
    store.save_ssh_host(scan, windows.host, windows.record())

    def shown() -> list[str]:
        page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
        keys = (*linux, "ssh_windows_text", "ssh_windows_compared", "ssh_windows_not_compared",
                "ssh_windows_eol")  # fmt: skip
        return [key for key in keys if str(escape(t(lang, key))) in page]

    assert shown() == ["ssh_windows_text", "ssh_windows_not_compared"]
    matched = windows.record() | {"matching": HostMatch(eol_checked=True).record()}
    store.save_ssh_host(scan, windows.host, matched)
    assert shown() == ["ssh_windows_text", "ssh_windows_not_compared", "ssh_windows_eol"]
    judged = HostMatch(eol_checked=True, updates={"checked": True, "missing": 0})
    store.save_ssh_host(scan, windows.host, windows.record() | {"matching": judged.record()})
    assert shown() == ["ssh_windows_text", "ssh_windows_compared", "ssh_windows_eol"]
    store.save_ssh_host(scan, refused.host, refused.record())
    assert shown() == []  # it said it is Windows, and nothing was read there
    other = SshHostResult("10.20.0.5", "ok", platform="posix", config=config)
    store.save_ssh_host(scan, other.host, other.record())
    assert shown() == ["ssh_config_text", "ssh_sudo_text"]  # nothing compared its packages
    store.save_ssh_host(scan, other.host, other.record() | {"matching": MATCHED})
    assert shown() == list(linux)


# -- a missing or unfinished login is a coverage gap ------------------------------------

DONE, FAILED, STOPPED, UNRECORDED = "10.20.0.5", "10.20.0.6", "10.20.0.7", "10.20.0.8"


def _coverage_store(tmp_path: Path, *hosts: str) -> tuple[EngagementStore, str]:
    """A scan without findings whose network checks all answered; ``hosts`` are listed for SSH."""
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    commands = {
        DONE: [CommandRun("os-release", 0, 200), CommandRun("uname", 0, 30),
               CommandRun("dpkg", 0, 9000)],
        STOPPED: [CommandRun("os-release", 0, 200), CommandRun("uname", 0, 30),
                  CommandRun("dpkg", error="timeout")],
    }  # fmt: skip
    for host in hosts:
        store.save_host(scan, Host(address=host, services=(Service(port=22, name="ssh"),)))
        store.save_check_runs(
            scan, [CheckRun(host=host, port=22, plugin_id="ssh-weak-mac", status="ran")]
        )
        if host != UNRECORDED:
            result = SshHostResult(
                host,
                "auth_failed" if host == FAILED else "ok",
                package_format=None if host == FAILED else "dpkg",
                commands=commands.get(host, []),
            )
            store.save_ssh_host(scan, host, result.record())
    match_packages(store, scan)
    store.add_tasks(scan, [(host, "ssh", "") for host in hosts])
    store.set_scan_status(scan, "completed")
    return store, scan


def _part(page: str, start: str, end: str) -> str:
    begin = page.index(start)
    return page[begin : page.index(end, begin)]


@pytest.mark.parametrize(
    ("lang", "failed", "stopped", "unrecorded"),
    [
        (
            "en",
            "Listed for SSH login, but Sussus did not log in: authentication failed",
            "The authenticated SSH scan of the host did not finish: dpkg: timed out",
            "The authenticated SSH scan of the host did not finish: no result recorded",
        ),
        (
            "nb",
            "Oppført for SSH-innlogging, men Sussus logget ikke inn: autentisering feilet",
            "Den autentiserte SSH-skanningen av verten ble ikke fullført: dpkg: tidsavbrudd",
            "Den autentiserte SSH-skanningen av verten ble ikke fullført: "
            "ikke noe resultat registrert",
        ),
    ],
)
def test_html_shows_missing_and_unfinished_logins_as_gaps(
    tmp_path: Path, lang: Lang, failed: str, stopped: str, unrecorded: str
) -> None:
    store, scan = _coverage_store(tmp_path, DONE, FAILED, STOPPED, UNRECORDED)
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    gaps = _part(page, 'id="coverage-gaps"', t(lang, "vulndb_heading"))
    assert t(lang, "gaps_none") not in gaps and t(lang, "gaps_ssh") in gaps
    verdicts = _part(page, 'id="verdicts"', 'id="scope"')
    for host, reason in ((FAILED, failed), (STOPPED, stopped), (UNRECORDED, unrecorded)):
        assert f'<td class="mono">{host}</td><td>{reason}</td>' in gaps
        row = _part(verdicts, host, "</tr>")
        assert reason in row and t(lang, "level_somewhat_vulnerable") in row
    # The host that was read to the end is no gap and keeps its level.
    assert DONE not in gaps
    row = _part(verdicts, DONE, "</tr>")
    assert t(lang, "level_likely_not_vulnerable") in row
    assert t(lang, "verdict_reason_none") in row


@pytest.mark.parametrize("lang", ["en", "nb"])
@pytest.mark.parametrize("state", ["judged", "not_judged", "not_read"])
def test_a_windows_login_that_left_the_updates_open_is_a_gap(
    tmp_path: Path, lang: Lang, state: str
) -> None:
    store, scan = _coverage_store(tmp_path, DONE)
    info = WindowsInfo(20348, 6019, "Server", "ServerStandard", ("Package_for_RollupFix~~1",))
    if state == "not_read":
        info.packages = None
    record = SshHostResult(DONE, "ok", platform="windows", windows=info).record()
    checked = {"checked": state == "judged", "undecided": []}
    record["matching"] = {"updates": checked, "dotnet": checked}
    store.save_ssh_host(scan, DONE, record)
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    gaps = _part(page, 'id="coverage-gaps"', t(lang, "vulndb_heading"))
    row = _part(_part(page, 'id="verdicts"', 'id="scope"'), DONE, "</tr>")
    open_updates, unread = t(lang, "gaps_windows"), label(lang, "ssh_gap", "windows_inventory")
    if state == "judged":
        assert t(lang, "gaps_none") in gaps and t(lang, "level_likely_not_vulnerable") in row
        return
    assert t(lang, "level_somewhat_vulnerable") in row and "windows-update-missing" in row
    # Once per host, with the reason that says the most.
    shown = open_updates if state == "not_judged" else unread
    assert gaps.count(f">{DONE}</td>") == 1 and str(escape(shown)) in gaps
    assert (unread in row) == (state == "not_read")


@pytest.mark.parametrize("network", ["no_result", "none"])
def test_html_shows_ssh_gaps_beside_other_gaps(tmp_path: Path, network: str) -> None:
    store, scan = _coverage_store(tmp_path, FAILED)
    if network == "none":  # a scan without network checks: no check runs at all
        store._db.execute("DELETE FROM check_runs")
    else:
        store.save_check_runs(
            scan, [CheckRun(host=FAILED, port=445, plugin_id="smb-ms17-010", status="no_result")]
        )
    page = render_html(build_report(store, scan, lang="en", plugins={}, now=NOW))
    gaps = _part(page, 'id="coverage-gaps"', t("en", "vulndb_heading"))
    assert ("smb-ms17-010" in gaps) is (network == "no_result")
    assert "did not log in: authentication failed" in gaps


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_html_after_a_complete_login_has_no_gap(tmp_path: Path, lang: Lang) -> None:
    store, scan = _coverage_store(tmp_path, DONE)
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    assert t(lang, "gaps_none") in page and t(lang, "gaps_ssh") not in page
    assert t(lang, "level_likely_not_vulnerable") in page


@pytest.mark.parametrize(
    ("lang", "reason"),
    [
        ("en", "did not log in: no host with this address or name among the scanned hosts"),
        ("nb", "logget ikke inn: ingen av de skannede vertene har denne adressen eller dette"),
    ],
)
def test_html_names_a_listed_host_the_scan_never_reached(
    tmp_path: Path, lang: Lang, reason: str
) -> None:
    store, scan = _coverage_store(tmp_path, DONE)
    hosts = [DONE, "10.20.0.9", "db.lab.test", "10.20.0.128/25"]
    # The name did not resolve: no address is stored for it.
    store.update_scan_info(scan, ssh={"plan": {"targets": [{"hosts": hosts}]}}, resolved_names={})
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    gaps = _part(page, 'id="coverage-gaps"', t(lang, "vulndb_heading"))
    assert t(lang, "gaps_none") not in gaps
    for host in ("10.20.0.9", "db.lab.test"):
        assert reason in _part(gaps, f'<td class="mono">{host}</td>', "</tr>")
    # The host that was read, and a network with no live host in it, are no gaps.
    assert DONE not in gaps and "10.20.0.128" not in gaps


def test_json_verdict_carries_the_ssh_reasons(tmp_path: Path) -> None:
    store, scan = _coverage_store(tmp_path, DONE, FAILED, STOPPED, UNRECORDED)
    store.set_verdict(
        VerdictRecord(scan, FAILED, "likely_not_vulnerable", "checked by hand", "kari", "t")
    )
    data = report_to_dict(build_report(store, scan, lang="en", plugins={}, now=NOW))
    verdicts = {h["address"]: h["verdict"] for h in data["hosts"]}
    assert verdicts[DONE]["suggested"] == {"level": "likely_not_vulnerable", "reasons": []}
    for host, key, example in (
        (FAILED, "ssh_no_login", "auth_failed"),
        (STOPPED, "ssh_incomplete", "dpkg: timeout"),
        (UNRECORDED, "ssh_incomplete", "no_result"),
    ):
        assert verdicts[host]["suggested"] == {
            "level": "somewhat_vulnerable",
            "reasons": [{"key": key, "count": 1, "examples": [example]}],
        }
    # The operator's level still holds over the new suggestion.
    assert verdicts[FAILED]["level"] == "likely_not_vulnerable"
    assert verdicts[FAILED]["override"]["operator"] == "kari"
    assert verdicts[STOPPED]["level"] == "somewhat_vulnerable"


# -- SSH login turned off by the scan profile ---------------------------------------------

LISTED, NAMED, UNLISTED = "10.20.0.5", "10.20.0.6", "10.20.0.7"
HOSTS = {LISTED: (), NAMED: ("db1.lab.test",), UNLISTED: ("other.lab.test",)}
HOST_KEY = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
PROFILES = {p.id: p for p in BUILTIN_PROFILES}


def _ssh_section(*hosts: str) -> dict[str, Any]:
    entry = {"user": "sussus-scan", "credential": "ops-key", "host_keys": [HOST_KEY]}
    return {"level": "config", "targets": [entry | {"hosts": list(hosts)}]}


def _profile_store(
    tmp_path: Path, profile: str, ssh: dict[str, Any] | None
) -> tuple[EngagementStore, str]:
    """A finished scan of ``HOSTS`` with ``profile``, stored as ``service.scan`` stores it:
    every check answered, and every login the plan allows was read to the end."""
    loaded = load(["10.20.0.0/24", "db1.lab.test"], ssh=ssh)
    plan = ssh_plan(loaded, PROFILES[profile])
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(
        engagement_id="E", engagement_sha256=loaded.sha256, operator="o", engine="x"
    )
    store.update_scan_info(
        scan,
        engagement_yaml=loaded.raw.decode("utf-8"),
        engagement_sha256=loaded.sha256,
        profile=PROFILES[profile].record(),
        ssh={"plan": plan.record()} if plan.enabled else None,
    )
    for address, names in HOSTS.items():
        service = Service(port=22, name="ssh")
        store.save_host(scan, Host(address=address, hostnames=names, services=(service,)))
        run = CheckRun(host=address, port=22, plugin_id="ssh-weak-mac", status="ran")
        store.save_check_runs(scan, [run])
        if plan.enabled and address != UNLISTED:
            commands = [CommandRun("os-release", 0, 200), CommandRun("dpkg", 0, 9000)]
            result = SshHostResult(address, "ok", package_format="dpkg", commands=commands)
            store.save_ssh_host(scan, address, result.record() | {"matching": MATCHED})
            store.add_tasks(scan, [(address, "ssh", "")])
    store.set_scan_status(scan, "completed")
    return store, scan


def _coverage(store: EngagementStore, scan: str, lang: Lang) -> str:
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    # Whatever the coverage section says, the level is decided without it: the operator
    # chose the profile, which is not a login that failed (owner's decision, 2026-12-26).
    verdicts = _part(page, 'id="verdicts"', 'id="scope"')
    for address in HOSTS:
        row = _part(verdicts, address, "</tr>")
        assert t(lang, "level_likely_not_vulnerable") in row
        assert t(lang, "verdict_reason_none") in row
    return _part(page, 'id="coverage-gaps"', t(lang, "vulndb_heading"))


SSH_OFF = {
    "en": "The engagement asks for authenticated SSH scanning (level config), but the scan "
    "profile Quick scan (quick) turns SSH login off, so Sussus did not log in to any host.",
    "nb": "Oppdraget ber om autentisert SSH-skanning (nivå config), men skannmalen Rask skann "
    "(quick) slår av SSH-innlogging, så Sussus logget ikke inn på noen vert.",
}
SSH_OFF_HOSTS = {
    "en": "Hosts in this scan that are listed for SSH login: ",
    "nb": "Verter i denne skanningen som er oppført for SSH-innlogging: ",
}


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_html_says_that_the_profile_turned_ssh_off(tmp_path: Path, lang: Lang) -> None:
    # One host listed by address, one by the name it was resolved from.
    store, scan = _profile_store(tmp_path, "quick", _ssh_section(LISTED, "db1.lab.test"))
    gaps = _coverage(store, scan, lang)
    assert SSH_OFF[lang] in gaps
    assert f"<p>{SSH_OFF_HOSTS[lang]}{LISTED}, {NAMED}.</p>" in gaps
    assert t(lang, "gaps_none") not in gaps and t(lang, "gaps_ssh") not in gaps


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_html_says_so_also_when_no_listed_host_was_up(tmp_path: Path, lang: Lang) -> None:
    store, scan = _profile_store(tmp_path, "quick", _ssh_section("10.20.0.99"))
    gaps = _coverage(store, scan, lang)
    assert SSH_OFF[lang] in gaps and SSH_OFF_HOSTS[lang] not in gaps
    # A listed address missing from the scan is a gap of its own only when SSH ran.
    assert t(lang, "gaps_ssh") not in gaps


@pytest.mark.parametrize("lang", ["en", "nb"])
@pytest.mark.parametrize(
    ("profile", "listed"),
    [("basic", (LISTED, "db1.lab.test")), ("quick", None)],
    ids=["ssh on", "no ssh section"],
)
def test_html_is_silent_when_ssh_ran_or_was_not_asked_for(
    tmp_path: Path, lang: Lang, profile: str, listed: tuple[str, ...] | None
) -> None:
    section = None if listed is None else _ssh_section(*listed)
    store, scan = _profile_store(tmp_path, profile, section)
    assert len(store.ssh_hosts(scan)) == (0 if listed is None else 2)
    gaps = _coverage(store, scan, lang)
    assert t(lang, "gaps_none") in gaps
    assert SSH_OFF[lang][:40] not in gaps and SSH_OFF_HOSTS[lang] not in gaps


@pytest.mark.parametrize("profile", sorted(PROFILES))
def test_json_carries_the_reason_for_each_profile(tmp_path: Path, profile: str) -> None:
    store, scan = _profile_store(tmp_path, profile, _ssh_section(LISTED, "db1.lab.test"))
    data = report_to_dict(build_report(store, scan, lang="en", plugins={}, now=NOW))
    off = {"reason": "level_off_in_profile", "level": "config", "hosts": [LISTED, NAMED]}
    expected = off if profile in {"quick", "discovery", "tls", "web"} else None
    assert data["scan"]["ssh_not_run"] == expected


def test_a_host_listed_under_another_name_of_its_address_is_named(tmp_path: Path) -> None:
    store, scan = _profile_store(tmp_path, "quick", _ssh_section("db1.lab.test"))
    # The runner keeps one name per address and stores the rest beside the hosts.
    store.update_scan_info(scan, resolved_names={"db1.lab.test": [LISTED, NAMED]})
    report = build_report(store, scan, lang="en", plugins={}, now=NOW)
    assert report.ssh_not_run == SshNotRun("config", (LISTED, NAMED))
    assert report.ssh_gaps == []


@pytest.mark.parametrize("missing", ["profile", "engagement_yaml"])
def test_nothing_is_claimed_when_the_scan_did_not_store_it(tmp_path: Path, missing: str) -> None:
    store, scan = _profile_store(tmp_path, "quick", _ssh_section(LISTED))
    store.update_scan_info(scan, **{missing: None})
    data = report_to_dict(build_report(store, scan, lang="en", plugins={}, now=NOW))
    assert data["scan"]["ssh_not_run"] is None


# -- the installed programs of a Windows host ---------------------------------------------

INSTALLED = [
    ("WinRAR 7.12 (64-bit)", "7.12.0"),
    ("WinRAR 7.10 (64-bit)", "7.10.0"),
    ("7-Zip 26.06 (x64)", "26.06"),
    ("PostgreSQL 13 ", "13.4-1"),
    ("PuTTY release 0.78 (64-bit)", "0.78.0.0"),
    ("Wireshark 4.7.0rc1 x64", "4.7.0rc1"),
    ("PaperCut NG", "22.0"),
    ("Union Member Register", "3.1"),
]


def _programs_store(
    tmp_path: Path,
    programs: ProgramList | None,
    *,
    matching: dict[str, Any] | None = None,
    without: tuple[str, ...] | None = (),
    port: str = "",
) -> tuple[EngagementStore, str]:
    """A scan of one Windows host with everything else in order. ``without``: the sources that
    were never synced; None: nothing was compared. ``matching``: what the comparison wrote, in
    place of comparing. ``port``: the version of PostgreSQL on port 5432."""
    store, scan = _coverage_store(tmp_path, DONE)
    cpe = f"cpe:2.3:a:postgresql:postgresql:{port}:*:*:*:*:*:*:*"
    database = Service(port=5432, name="postgresql", version=port, cpe23=(cpe,))
    host = Host(address=DONE, services=(database,) if port else ())
    store.save_host(scan, host)
    info = WindowsInfo(20348, 6019, "Server", "ServerStandard", ("Package_for_RollupFix~~1",))
    result = SshHostResult(DONE, "ok", platform="windows", windows=info, programs=programs)
    others = HostMatch("windows:server-2022", True, eol_checked=True, updates=UP_TO_DATE,
                       dotnet=DOTNET).record()  # fmt: skip
    if matching is None and without is not None:
        with programs_db(tmp_path / "v.sqlite", without=without) as db:
            match = program_match(ProgramsData(db, "2026-12-29"), result, NOW, NOW,
                                  on_ports(host, ()))  # fmt: skip
        assert match is not None
        matching = match.record
        store.save_findings(scan, match.findings)
    if matching is not None:
        others["programs"] = matching
    if without is None:
        store.update_scan_info(scan, vulndb=None)
    store.save_ssh_host(scan, DONE, result.record() | {"matching": others})
    return store, scan


def _item(**more: Any) -> dict[str, Any]:
    """What the comparison writes of a program that is in order."""
    return {
        "program": "postgresql", "line": "14", "name": "PostgreSQL", "versions": ["14.25"],
        "shown": ["14.25"], "views": ["64"], "newest": True, "support": "supported",
        "affected": 0, "possible": 0, "exploited": 0, "not_settled": 0,
        "not_settled_exploited": [], "outdated": False, "ports": {}, "advice": None,
    } | more  # fmt: skip


def _compared(*items: dict[str, Any], **more: Any) -> dict[str, Any]:
    return {
        "checked": True, "reason": "", "unread": {}, "cvelist": True, "eol": True,
        "exploited": 0, "judged": list(items), "not_compared": {}, "resembling": [],
    } | more  # fmt: skip


def _page(store: EngagementStore, scan: str, lang: Lang) -> str:
    return render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))


def _programs(page: str) -> str:
    """What stands under the host about its programs."""
    return _part(page, f'<div class="host" id="installed-{DONE}">', "</section>")


def _coverage_gaps(page: str, lang: Lang) -> str:
    return _part(page, 'id="coverage-gaps"', t(lang, "vulndb_heading"))


def _said(lang: Lang, key: str, **values: object) -> str:
    return str(escape(t(lang, key, **values)))


@pytest.mark.parametrize(
    ("lang", "both"), [("en", "WinRAR 7.10 and 7.12"), ("nb", "WinRAR 7.10 og 7.12")]
)
def test_what_the_report_says_of_the_installed_programs(
    tmp_path: Path, lang: Lang, both: str
) -> None:
    store, scan = _programs_store(tmp_path, program_list(INSTALLED), port="13.2")
    page = _page(store, scan, lang)
    under, findings = _programs(page), store.findings(scan)
    by_program = {f.component.split("/")[0]: f for f in findings if f.plugin_id != EOL_PLUGIN_ID}

    winrar = _part(under, both, "</tr>")
    used = t(lang, "win_exploited", n=1)
    link = f'<a class="" href="#f-{by_program["installed:winrar"].id}">'
    assert link + _said(lang, "wprog_flaws", n=2, kev=used) in winrar
    # As the list of what to do says it, in the same words.
    newer = fix_text(lang, ("at_least", "7.23"))
    assert f"{newer[0].upper()}{newer[1:]}." in winrar
    postgres = _part(under, "PostgreSQL 13.4", "</tr>")
    assert _said(lang, "wprog_ended") in postgres
    assert _said(lang, "wprog_port", port=5432, version="13.2") in postgres

    # Nothing to say of it: counted, and the count never stands alone.
    assert "7-Zip 26.06" not in under
    assert _said(lang, "wprog_fine", n=1) in under
    # Not compared, by the table's names and with the reason.
    names = f"Wireshark ({t(lang, 'wprog_why_test_version')})"
    assert _said(lang, "wprog_not_compared", names=names) in under
    assert _said(lang, "wprog_resembling", names="PaperCut") in under
    assert _said(lang, "wprog_entries", n=8) in under and _said(lang, "wprog_unseen") in under
    assert _said(lang, "wprog_known_some", n=5, compared=4) in under
    # Text from the host never reaches the report, in any form.
    report = build_report(store, scan, lang=lang, plugins={}, now=NOW)
    for text in (page, json.dumps(report_to_dict(report)), to_csv(report)):
        assert "Union Member" not in text and "PaperCut NG" not in text

    # The cell in the table of hosts, and no gap: everything was read.
    cell = _said(lang, "wprog_cell", n=4, outdated=3, ended=1)
    assert f'href="#installed-{DONE}">{cell}</a>' in page
    assert t(lang, "gaps_none") in _coverage_gaps(page, lang)
    assert _said(lang, "ssh_windows_other_programs") not in page


@pytest.mark.parametrize("lang", ["en", "nb"])
@pytest.mark.parametrize(
    ("item", "said", "not_said"),
    [
        ({"affected": 6}, [("wprog_newest_line", {}), ("wprog_no_fix", {"n": 6, "kev": ""})],
         ["wprog_newest_known", "wprog_newest"]),
        ({"affected": 6, "line": ""}, [("wprog_newest", {})], ["wprog_newest_line"]),
        ({"affected": 3, "later": {"version": "18.7", "without": 2}},
         [("wprog_newest_line", {}), ("wprog_no_fix_line", {"n": 3, "kev": ""}),
          ("wprog_later", {"version": "18.7", "n": 2})], ["wprog_newest"]),
        ({"possible": 2, "newest": False},
         [("wprog_newest_known_line", {}), ("wprog_no_fix_maybe", {"n": 2, "kev": ""})],
         ["wprog_newest_line"]),
        # A later release is known: this one is never called the newest.
        ({"possible": 2, "newest": False,
          "advice": {"version": "14.30", "later_than": False, "left": 0, "exploited": 0}},
         [("wprog_later_same_maybe", {"version": "14.30"})],
         ["wprog_newest_known_line", "wprog_newest_line"]),
        ({"affected": 1, "possible": 1, "possible_exploited": ["CVE-2026-1"],
          "later": {"version": "18.7", "without": 1, "exploited": 1}},
         [("wprog_maybe_exploited", {"names": "CVE-2026-1"}),
          ("wprog_move_line", {"version": "18.7"})], ["wprog_ask_vendor"]),
        ({"affected": 5, "possible": 1, "outdated": True,
          "advice": {"version": "14.30", "later_than": False, "left": 3}},
         [("wprog_flaws", {"n": 5, "kev": ""}), ("wprog_also_maybe", {"n": 1}),
          ("wprog_update", {"version": "14.30"}), ("wprog_left", {"n": 3})],
         ["wprog_newest"]),
        ({"possible": 4, "outdated": True,
          "advice": {"version": "14.26", "later_than": True, "left": 0}},
         [("wprog_flaws_maybe", {"n": 4, "kev": ""}), ("wprog_later_than", {"version": "14.26"})],
         []),
        ({"support": "ended"}, [("wprog_ended", {}), ("wprog_move_on", {})], ["wprog_paid"]),
        ({"support": "paid"}, [("wprog_paid", {}), ("wprog_move_on", {})], []),
        # Visual Studio: Microsoft does not say how many, and there are two channels.
        ({"affected": 2, "at_least": True, "outdated": True,
          "advice": {"version": "18.11.6", "otherwise": "18.13.2", "later_than": False,
                     "left": 0}},
         [("wprog_either", {"version": "18.11.6", "otherwise": "18.13.2"})],
         ["wprog_newest"]),
        ({"affected": 4, "outdated": True,
          "advice": {"version": "14.30", "service_pack": 3, "later_than": False, "left": 0}},
         [("wprog_service_pack", {"n": 3, "version": "14.30"})], []),
        # Nobody compared the flaws, and nobody says that it was.
        ({"support": "ended", "only_support": True},
         [("wprog_ended", {}), ("wprog_only_support", {}),
          ("wprog_known_some", {"n": 1, "compared": 0})], []),
        # Possible flaws are exploited, and no sure one is: the count of the sure ones is alone.
        ({"affected": 4, "exploited": 2, "only_possible": True, "outdated": True,
          "possible": 9, "possible_exploited": ["CVE-2026-1", "CVE-2026-2"],
          "advice": {"version": "14.30", "later_than": False, "left": 0}},
         [("wprog_flaws", {"n": 4, "kev": ""}),
          ("wprog_maybe_exploited", {"names": "CVE-2026-1, CVE-2026-2"})], []),
        ({"not_settled": 13}, [("wprog_not_settled", {"n": 13})], ["wprog_ask_if"]),
        ({"not_settled": 2, "not_settled_exploited": ["CVE-2026-1"]},
         [("wprog_not_settled", {"n": 2}), ("wprog_ask_if", {}),
          ("wprog_not_settled_exploited", {"names": "CVE-2026-1"})], []),
        ({"ports": {"5432": {"version": "14.1", "listed": False}}},
         [("wprog_port", {"port": 5432, "version": "14.1"})], []),
        ({"not_settled": 1, "ports": {"5432": {"version": "14.25", "listed": True}}},
         [("wprog_port_same", {"port": 5432, "version": "14.25"})], []),
        ({"support": "unknown"}, [("wprog_only_fine", {"n": 1}),
                                  ("wprog_support_unknown", {"names": "PostgreSQL"})], []),
        ({"ports": {"5432": {"version": "14.25", "listed": True}}},
         [("wprog_only_fine", {"n": 1})], []),
    ],
)  # fmt: skip
def test_what_is_said_of_one_program(
    tmp_path: Path, lang: Lang, item: dict[str, Any], said: list[Any], not_said: list[str]
) -> None:
    programs = program_list([("PostgreSQL 14 ", "14.25-1")])
    store, scan = _programs_store(tmp_path, programs, matching=_compared(_item(**item)))
    under = _programs(_page(store, scan, lang))
    for key, values in said:
        assert _said(lang, key, **values) in under, key
    for key in not_said:
        # The one can be the beginning of the other.
        assert f">{_said(lang, key)}<" not in under, key
    fine = any(key == "wprog_only_fine" for key, _ in said)
    assert ("PostgreSQL 14.25" in under) is not fine


@pytest.mark.parametrize(("lang", "count"), [("en", "at least 2"), ("nb", "minst 2")])
def test_what_the_report_says_of_microsofts_programs(
    tmp_path: Path, lang: Lang, count: str
) -> None:
    entries = [
        ("SQL Server 2022 Database Engine Services", "16.0.1000.6"),
        ("Visual Studio Enterprise 2026", "18.11.4"),
        ("Microsoft 365 Apps for enterprise - en-us", "16.0.19725.20126"),
    ]
    sql = {r"MSSQL16.PAYROLL\Setup": "16.0.4250.1"}
    store, scan = _programs_store(tmp_path, program_list(entries, sql=sql))
    page = _page(store, scan, lang)
    under = _programs(page)
    server = _part(under, "SQL Server 2022 (16.0.4250.1)", "</tr>")
    newer = fix_text(lang, ("at_least", "16.0.4335.5 (KB5133578)"))
    assert f"{newer[0].upper()}{newer[1:]}." in server
    studio = _part(under, "Visual Studio 2026 18.11.4", "</tr>")
    assert _said(lang, "wprog_either", version="18.11.6", otherwise="18.13.2") in studio
    assert _said(lang, "wprog_flaws", n=count, kev=t(lang, "win_exploited", n=1)) in studio
    assert "PAYROLL" not in page and t(lang, "gaps_none") in _coverage_gaps(page, lang)


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_a_program_whose_flaws_are_not_compared_was_still_found(tmp_path: Path, lang: Lang) -> None:
    """SQL Server 2014 is judged by its support only, and it is the only one that is known."""
    old = program_list([], sql={r"MSSQL12.PAYROLL\Setup": "12.3.6024.0"})
    store, scan = _programs_store(tmp_path, old)
    page = _page(store, scan, lang)
    assert _said(lang, "wprog_cell_none") not in page
    assert f'href="#installed-{DONE}">{_said(lang, "wprog_cell", n=0, outdated=0, ended=1)}' in page


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_the_cell_counts_a_program_that_could_not_be_compared(tmp_path: Path, lang: Lang) -> None:
    """Sussus knows .NET, and says below that this one is a test version."""
    test_version = ("Microsoft .NET Runtime - 11.0.0 RC 2 (x64)", "88.0.1")
    store, scan = _programs_store(tmp_path, program_list([test_version]))
    page = _page(store, scan, lang)
    assert _said(lang, "wprog_cell_none") not in page
    assert _said(lang, "wprog_cell", n=0, outdated=0, ended=0) in page


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_a_server_that_only_its_own_command_found_was_compared_with_nothing(
    tmp_path: Path, lang: Lang
) -> None:
    programs = program_list([], sql={r"MSSQL16.PAYROLL\Setup": "16.0.4250.1"})
    for view in programs.views:
        programs.views[view] = ProgramView("cut")
    store, scan = _programs_store(tmp_path, programs, without=None)
    page = _page(store, scan, lang)
    text = _said(lang, "wprog_not_matched", reason=t(lang, "wprog_reason_no_database"))
    said = text[1:]  # it can begin a sentence
    assert said in _programs(page) and said in _coverage_gaps(page, lang)


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_support_that_was_found_out_later_is_no_longer_open(tmp_path: Path, lang: Lang) -> None:
    """The scan had no end-of-life data, and ``sussus watch`` had it afterwards."""
    old = program_list([], sql={r"MSSQL12.PAYROLL\Setup": "12.3.6024.0"})
    store, scan = _programs_store(tmp_path, old, without=("eol",))
    said = _said(lang, "wprog_nothing_judged", names="SQL Server 2014 (12.0.6024.0)")[1:]
    page = _page(store, scan, lang)
    assert said in _programs(page) and said in _coverage_gaps(page, lang)
    later = _program_finding(EOL_PLUGIN_ID, "14", 0)
    later = later.model_copy(update={"component": "installed:sql-server/2014 SP3"})
    store.save_findings(scan, [later])
    page = _page(store, scan, lang)
    assert said not in _programs(page) and said not in _coverage_gaps(page, lang)


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_no_host_reads_as_free_of_vulnerable_programs(tmp_path: Path, lang: Lang) -> None:
    store, scan = _programs_store(tmp_path, program_list([("Union Member Register", "3.1")]))
    page = _page(store, scan, lang)
    assert _said(lang, "wprog_known_none") in _programs(page)
    assert _said(lang, "wprog_unseen") in _programs(page)
    assert _said(lang, "wprog_cell_none") in page and "Union Member" not in page


def _cut(command: str) -> ProgramList:
    answers = program_answers([("7-Zip 26.06 (x64)", "26.06")], [("PuTTY release 0.84", "0.84")])
    answers[command] = ListAnswer(answers[command].text, 0, True)
    return read_lists(answers)


OPEN = _item(not_settled=1, not_settled_exploited=["CVE-2026-9"])
ONE = program_list([("PostgreSQL 14 ", "14.25-1")])


@pytest.mark.parametrize("lang", ["en", "nb"])
@pytest.mark.parametrize(
    ("programs", "more", "said"),
    [
        (_cut("win-versions-32"), {}, [("wprog_unread", {"bits": "32", "reason": "cut"})]),
        (ONE, {"without": None}, [("wprog_not_matched", {"reason": "no_database"})]),
        (ONE, {"without": None, "info": {"vulndb": []}},
         [("wprog_not_matched", {"reason": "matching_not_run"})]),
        (ONE, {"without": ("nvd",)}, [("wprog_not_matched", {"reason": "no_data"})]),
        (ONE, {"matching": {"checked": False, "reason": "old_data"}},
         [("wprog_not_matched", {"reason": "old_data"})]),
        (_cut("win-sql-builds"), {}, [("wprog_unread_sql", {"reason": "cut"})]),
        (_cut("win-office-build"), {}, [("wprog_unread_office", {"reason": "cut"})]),
        (ONE, {"matching": _compared(_item(), not_compared={"SQL Server 2022": "elsewhere",
                                                            "PuTTY": "not_read"})},
         [("wprog_left_out", {"names": "SQL Server 2022"})]),
        (ONE, {"matching": _compared(_item(only_support=True, support="unknown"))},
         [("wprog_nothing_judged", {"names": "PostgreSQL 14.25"})]),
        (ONE, {"matching": _compared(OPEN)},
         [("wprog_open", {"name": "PostgreSQL 14.25", "names": "CVE-2026-9"})]),
    ],
)  # fmt: skip
def test_programs_that_were_not_judged_are_a_gap(
    tmp_path: Path, lang: Lang, programs: ProgramList, more: dict[str, Any], said: list[Any]
) -> None:
    more = dict(more)
    info = more.pop("info", {})
    store, scan = _programs_store(tmp_path, programs, **more)
    store.update_scan_info(scan, **info)
    page = _page(store, scan, lang)
    texts = []
    for key, values in said:
        if key.startswith("wprog_unread"):
            values = values | {"reason": why_unread(lang, values["reason"])}
        elif key == "wprog_not_matched":
            values = {"reason": t(lang, f"wprog_reason_{values['reason']}")}
        elif key == "wprog_left_out":
            values = {"names": f"{values['names']} ({t(lang, 'wprog_why_elsewhere')})"}
        texts.append(t(lang, key, **values))
    gap = str(escape(t(lang, "gaps_windows_programs", what="; ".join(texts))))
    assert f'<td class="mono">{DONE}</td><td>{gap}</td>' in _coverage_gaps(page, lang)
    # In the assessment too: in words, because the check's id reads as if one had been found.
    row = _part(_part(page, 'id="verdicts"', 'id="scope"'), DONE, "</tr>")
    assert t(lang, "level_somewhat_vulnerable") in row
    assert t(lang, "untold_windows-program-outdated") in row and OUTDATED_PLUGIN_ID not in row
    if said[0][0] != "wprog_open":  # there the program's own row says it
        assert str(escape(texts[0][1:])) in _programs(page)
        assert _said(lang, "wprog_cell_open") in page
    if said[0][0] == "wprog_left_out":  # the other one is no gap
        names = f"PuTTY ({t(lang, 'wprog_why_not_read')})"
        assert _said(lang, "wprog_not_compared", names=names) in _programs(page)


SQL_ENTRY = ("SQL Server 2022 Database Engine Services", "16.0.1000.6")
OFFICE_ENTRY = ("Microsoft Office LTSC Professional Plus 2024 - en-us", "16.0.17932.20910")


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_a_version_whose_command_was_cut_is_one_gap_and_not_two(tmp_path: Path, lang: Lang) -> None:
    programs = program_list([SQL_ENTRY, OFFICE_ENTRY])
    programs.builds["sql"] = ProgramView("cut")
    store, scan = _programs_store(tmp_path, programs)
    gaps = _coverage_gaps(_page(store, scan, lang), lang)
    assert t(lang, "wprog_unread_sql", reason=why_unread(lang, "cut")) in gaps
    assert "Microsoft Office LTSC 2024" in gaps and "SQL Server 2022" not in gaps


@pytest.mark.parametrize("matched", [False, True])
def test_a_program_without_its_version_stays_a_gap_after_a_later_match(
    tmp_path: Path, matched: bool
) -> None:
    """The scan had no vulnerability database, and ``sussus watch`` compared the others later."""
    programs = program_list([SQL_ENTRY, ("PostgreSQL 14 ", "14.25-1")])
    store, scan = _programs_store(tmp_path, programs, without=None)
    if matched:
        store.save_findings(scan, [_program_finding(EOL_PLUGIN_ID, "14", 0)])
    gaps = _coverage_gaps(_page(store, scan, "en"), "en")
    left_out = f"SQL Server 2022 ({t('en', 'wprog_why_elsewhere')})"
    assert t("en", "wprog_left_out", names=left_out)[1:] in gaps


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_sql_server_is_told_of_when_neither_list_was_read(tmp_path: Path, lang: Lang) -> None:
    programs = program_list([], sql={r"MSSQL16.PAYROLL\Setup": "16.0.4250.1"})
    for view in programs.views:
        programs.views[view] = ProgramView("cut")
    store, scan = _programs_store(tmp_path, programs)
    under = _programs(_page(store, scan, lang))
    assert "SQL Server 2022 (16.0.4250.1)" in under
    assert _said(lang, "wprog_known_all", n=1) in under
    # Nothing is said of the entries of a list that nobody read.
    assert _said(lang, "wprog_entries_part", n=0) not in under


def test_programs_compared_after_the_scan_are_no_longer_compared_with_nothing(
    tmp_path: Path,
) -> None:
    """A scan without a vulnerability database, whose hosts were compared later."""
    key = "wprog_not_matched"
    text = _said("en", key, reason=t("en", "wprog_reason_no_database"))
    for name, programs in (("whole", ONE), ("part", _cut("win-versions-32"))):
        (tmp_path / name).mkdir()
        store, scan = _programs_store(tmp_path / name, programs, without=None)
        assert text in _coverage_gaps(_page(store, scan, "en"), "en")
        store.save_findings(scan, [_program_finding(EOL_PLUGIN_ID, "14", 0)])
        gaps = _coverage_gaps(_page(store, scan, "en"), "en")
        assert text not in gaps and (t("en", "gaps_none") in gaps) == (name == "whole")


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_a_login_that_ended_before_the_list_has_one_gap(tmp_path: Path, lang: Lang) -> None:
    store, scan = _programs_store(tmp_path, not_run(), without=())
    record = store.ssh_hosts(scan)[0]
    record["commands"] = [CommandRun("win-programs-64", error="timeout").record()]
    store.save_ssh_host(scan, DONE, record)
    page = _page(store, scan, lang)
    gaps = _coverage_gaps(page, lang)
    assert gaps.count(f">{DONE}</td>") == 1 and "win-programs-64" in gaps
    assert t(lang, "wprog_not_run")[1:] in _programs(page)
    assert _said(lang, "wprog_unseen") not in _programs(page)  # there is no list to tell of


def test_a_list_that_broke_off_hides_no_other_gap(tmp_path: Path) -> None:
    store, scan = _programs_store(tmp_path, not_run(), without=())
    record = store.ssh_hosts(scan)[0]
    record["commands"] = [CommandRun("win-programs-64", error="timeout").record()]
    record["matching"]["updates"] = {"checked": False, "reason": "no_msrc", "undecided": []}
    store.save_ssh_host(scan, DONE, record)
    gaps = _coverage_gaps(_page(store, scan, "en"), "en")
    assert "win-programs-64" in gaps and _said("en", "gaps_windows") in gaps
    # A command before it that broke off says that too.
    record["commands"] = [CommandRun("win-packages", error="timeout").record()]
    store.save_ssh_host(scan, DONE, record)
    gaps = _coverage_gaps(_page(store, scan, "en"), "en")
    assert "win-packages" in gaps and _said("en", "gaps_windows") not in gaps


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_a_host_that_an_older_sussus_logged_in_to_is_named(tmp_path: Path, lang: Lang) -> None:
    store, scan = _programs_store(tmp_path, program_list(INSTALLED))
    older = store.ssh_hosts(scan)[0] | {"host": FAILED}
    del older["programs"]
    store.save_host(scan, Host(address=FAILED))
    store.save_ssh_host(scan, FAILED, older)
    assert _said(lang, "wprog_older_login", hosts=FAILED) in _page(store, scan, lang)
    # A Linux host has no such list.
    del older["windows"]
    store.save_ssh_host(scan, FAILED, older)
    assert _said(lang, "wprog_older_login", hosts=FAILED) not in _page(store, scan, lang)


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_a_scan_from_before_the_list_was_read_is_no_gap(tmp_path: Path, lang: Lang) -> None:
    store, scan = _programs_store(tmp_path, None, without=None)
    assert "programs" not in store.ssh_hosts(scan)[0]
    page = _page(store, scan, lang)
    assert 'id="installed' not in page and t(lang, "gaps_none") in _coverage_gaps(page, lang)
    assert _said(lang, "ssh_windows_other_programs") in page
    assert t(lang, "level_likely_not_vulnerable") in page


@pytest.mark.parametrize("lang", ["en", "nb"])
@pytest.mark.parametrize(
    ("source", "note"),
    [("cvelist", "wprog_no_cvelist"), ("kev", "wprog_no_kev"), ("eol", "wprog_no_eol")],
)
def test_what_the_database_lacked_is_said_once(
    tmp_path: Path, lang: Lang, source: str, note: str
) -> None:
    store, scan = _programs_store(tmp_path, program_list(INSTALLED), without=(source,))
    page = _page(store, scan, lang)
    notes = ("wprog_no_cvelist", "wprog_no_kev", "wprog_no_eol")
    assert [key for key in notes if _said(lang, key) in page] == [note]
    assert page.count(_said(lang, note)) == 1
    # The findings stand: nothing of the host was left unread.
    assert store.findings(scan) and t(lang, "gaps_none") in _coverage_gaps(page, lang)
    if source == "eol":  # not a list of programs that nobody has data on
        names = _said(lang, "wprog_support_unknown", names="").split(":")[0]
        assert names not in page
    if source == "kev":  # not known is not "none"
        assert t(lang, "win_exploited", n=0) not in _programs(page)


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_every_reason_for_an_unread_list_has_a_text(lang: Lang) -> None:
    for why in ("not_run", "cut", "no_answer", "count", *REASONS):
        assert why_unread(lang, why) != why, why
    for why in ("no_database", "matching_not_run", "no_data", "old_data"):
        assert f"wprog_reason_{why}" in CATALOGUES[lang]
    for why in ("test_version", "not_read", "other_generation", "too_many", "too_high"):
        assert f"wprog_why_{why}" in CATALOGUES[lang]


def _program_finding(plugin_id: str, line: str, cves: int = 1, **more: Any) -> Finding:
    component = f"installed:postgresql/{line}"
    return Finding(
        id=Finding.new_id(DONE, "tcp", None, plugin_id, component),
        host=DONE, port=None, plugin_id=plugin_id, via="ssh:win-programs", component=component,
        title=f"PostgreSQL {line}: {plugin_id}", severity="medium", severity_source="nvd",
        cve=tuple(f"CVE-2026-{line}{n:03d}" for n in range(cves)), confidence="probable",
        evidence={"summary": "x"}, first_seen=NOW, last_seen=NOW, **more,
    )  # fmt: skip


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_a_long_cve_list_is_cut_in_html_only(tmp_path: Path, lang: Lang) -> None:
    """The exploited ones first, then the worst ten, then a count."""
    matching = _compared(_item(line="14", affected=300, exploited=3, outdated=True), exploited=3)
    store, scan = _programs_store(tmp_path, ONE, matching=matching)
    finding = _program_finding(OUTDATED_PLUGIN_ID, "14", 300, kev=True, epss=0.4)
    store.save_findings(scan, [finding])
    report = build_report(store, scan, lang=lang, plugins={}, now=NOW)
    article = _part(render_html(report), f'id="f-{finding.id}"', "</article>")
    shown = 3 + MAX_WORST
    more = t(lang, "and_more", n=300 - shown)
    assert f"{', '.join(finding.cve[:shown])} {more}" in article
    assert finding.cve[shown] not in article
    assert report_to_dict(report)["findings"][0]["cve"] == list(finding.cve)
    assert finding.cve[-1] in to_csv(report)


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_outdated_programs_that_can_wait_are_folded(tmp_path: Path, lang: Lang) -> None:
    lines = [str(n) for n in range(20, 30)]
    plain = [_program_finding(OUTDATED_PLUGIN_ID, line, epss=0.01) for line in lines]
    exploited = _program_finding(OUTDATED_PLUGIN_ID, "30", epss=0.01, kev=True)
    no_fix = _program_finding(NO_UPDATE_PLUGIN_ID, "31", epss=0.01, kev=True)
    ended = _program_finding(EOL_PLUGIN_ID, "32", 0)
    store, scan = _programs_store(tmp_path, ONE, matching=_compared())
    store.save_findings(scan, [*plain, exploited, no_fix, ended])
    page = _page(store, scan, lang)
    top = {f.finding.id for f in
           build_report(store, scan, lang=lang, plugins={}, now=NOW).findings[:5]}  # fmt: skip
    start = page.index('<details class="folded">')
    inside = page[start : page.index("</details>", start)]
    folded = [f for f in plain if f.id not in top]
    assert t(lang, "wprog_folded", host=DONE, n=len(folded)) in inside
    assert all((f'id="f-{f.id}"' in inside) == (f in folded) for f in plain)
    for f in (exploited, no_fix, ended):
        assert page.index(f'id="f-{f.id}"') < start
    # Each kind says what it is in the report's own language.
    for f, kind in ((exploited, ""), (no_fix, "_no_update"), (ended, "_eol")):
        article = page[page.index(f'id="f-{f.id}"') :]
        assert t(lang, f"label_windows_program{kind}") in _part(article, "id=", "</article>")


def test_an_accepted_program_keeps_its_place_and_says_so(tmp_path: Path) -> None:
    store, scan = _programs_store(tmp_path, program_list(INSTALLED))
    accepted = next(f for f in store.findings(scan) if f.component.startswith("installed:putty"))
    store.set_triage(TriageRecord(accepted.id, "accepted_risk", "r", None, "o", NOW.isoformat()))
    row = _part(_programs(_page(store, scan, "en")), "PuTTY 0.78", "</tr>")
    assert f"#f-{accepted.id}" in row and t("en", "triage_suppressed_badge") in row


def test_the_port_links_to_what_the_network_scan_found_there(tmp_path: Path) -> None:
    store, scan = _programs_store(tmp_path, program_list(INSTALLED), port="13.4")
    there = Finding(
        id="a" * 20, host=DONE, port=5432, plugin_id="cve-version-match", title="CVE-2021-23214",
        severity="high", severity_source="nvd", confidence="possible", evidence={"summary": "x"},
        first_seen=NOW, last_seen=NOW,
    )  # fmt: skip
    store.save_findings(scan, [there])
    row = _part(_programs(_page(store, scan, "en")), "PostgreSQL 13.4", "</tr>")
    text = t("en", "wprog_port_same", port=5432, version="13.4")
    assert f'<a class="" href="#f-{there.id}">{text}</a>' in row


def test_json_carries_the_programs(tmp_path: Path) -> None:
    store, scan = _programs_store(tmp_path, program_list(INSTALLED))
    data = report_to_dict(build_report(store, scan, lang="nb", plugins={}, now=NOW))
    host = data["ssh_hosts"][0]
    assert host["programs"]["64"]["entries"] == 8 and host["programs"]["64"]["unknown"] >= 1
    judged = {(o["program"], o["line"]) for o in host["matching"]["programs"]["judged"]}
    found = {f["component"] for f in data["findings"]}
    assert found and found <= {f"installed:{program}/{line}" for program, line in judged}
    # The texts exist in English only, as for the Windows updates, and the report says so.
    assert not any(f["report_text"]["translated"] for f in data["findings"])
