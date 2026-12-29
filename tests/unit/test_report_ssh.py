"""The report's "Authenticated scan (SSH)" section and the JSON ``ssh_hosts``."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import asyncssh
import pytest
from markupsafe import escape

from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun
from sussus.matching.distro import HostMatch
from sussus.matching.windows_host import host_name
from sussus.net.ssh import REASONS
from sussus.report.exports import report_to_dict
from sussus.report.html import render_html
from sussus.report.i18n import CATALOGUES, label, t
from sussus.report.model import Lang, SshNotRun, build_report
from sussus.report.windows import update_lines
from sussus.scan.profiles import BUILTIN_PROFILES
from sussus.service.scan import ssh_plan
from sussus.ssh.inventory import LOGGED_IN, NOT_LOGGED_IN, CommandRun, SshHostResult
from sussus.ssh.parse import Kernel, OsRelease, Package
from sussus.ssh.windows import WindowsInfo
from sussus.store.db import EngagementStore, VerdictRecord
from tests.helpers import MATCHED, load, match_packages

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
    gaps = _part(page, f"<h3>{t(lang, 'gaps_heading')}</h3>", t(lang, "vulndb_heading"))
    assert t(lang, "gaps_none") not in gaps and t(lang, "gaps_ssh") in gaps
    verdicts = _part(page, 'id="verdicts"', t(lang, "top_heading"))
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
    gaps = _part(page, f"<h3>{t(lang, 'gaps_heading')}</h3>", t(lang, "vulndb_heading"))
    row = _part(_part(page, 'id="verdicts"', t(lang, "top_heading")), DONE, "</tr>")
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
    gaps = _part(page, "<h3>Coverage gaps</h3>", t("en", "vulndb_heading"))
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
    gaps = _part(page, f"<h3>{t(lang, 'gaps_heading')}</h3>", t(lang, "vulndb_heading"))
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
    verdicts = _part(page, 'id="verdicts"', t(lang, "top_heading"))
    for address in HOSTS:
        row = _part(verdicts, address, "</tr>")
        assert t(lang, "level_likely_not_vulnerable") in row
        assert t(lang, "verdict_reason_none") in row
    return _part(page, f"<h3>{t(lang, 'gaps_heading')}</h3>", t(lang, "vulndb_heading"))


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
