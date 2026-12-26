"""The report's "Authenticated scan (SSH)" section and the JSON ``ssh_hosts``."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from markupsafe import escape

from sussus.matching.distro import HostMatch
from sussus.matching.windows_host import host_name
from sussus.net.ssh import REASONS
from sussus.report.exports import report_to_dict
from sussus.report.html import render_html
from sussus.report.i18n import label, t
from sussus.report.model import Lang, build_report
from sussus.ssh.inventory import LOGGED_IN, NOT_LOGGED_IN, CommandRun, SshHostResult
from sussus.ssh.parse import Kernel, OsRelease, Package
from sussus.ssh.stage import CONFIG_IS_FOR_LINUX
from sussus.ssh.windows import WindowsInfo
from sussus.store.db import EngagementStore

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
    row = page[page.index("10.20.0.7</") :].split("</tr>")[0]
    assert '<td class="num"></td>' in row and label(lang, "ssh_no", "data") not in row
    hosts = {h["host"]: h for h in report_to_dict(report)["ssh_hosts"]}
    assert hosts["10.20.0.7"]["windows"]["build"] == 20348
    assert hosts["10.20.0.7"]["matching"]["eol_checked"] is True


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
    part = {"checked": False, "reason": CONFIG_IS_FOR_LINUX}
    refused = SshHostResult("10.20.0.7", "account_refused", platform="windows")
    config = {"sshd": part, "world_writable": part, "sudo": {"sshd": part, "sudoers": part}}
    windows = SshHostResult(
        "10.20.0.7", "ok", platform="windows", windows=WindowsInfo(20348), config=config
    )
    store.save_ssh_host(scan, windows.host, windows.record())

    def shown() -> list[str]:
        page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
        keys = (*linux, "ssh_windows_text", "ssh_windows_eol")
        return [key for key in keys if str(escape(t(lang, key))) in page]

    assert shown() == ["ssh_windows_text"]
    matched = windows.record() | {"matching": HostMatch(eol_checked=True).record()}
    store.save_ssh_host(scan, windows.host, matched)
    assert shown() == ["ssh_windows_text", "ssh_windows_eol"]
    store.save_ssh_host(scan, refused.host, refused.record())
    assert shown() == []  # it said it is Windows, and nothing was read there
    other = SshHostResult("10.20.0.5", "ok", platform="posix", config=config)
    store.save_ssh_host(scan, other.host, other.record())
    assert shown() == list(linux)
