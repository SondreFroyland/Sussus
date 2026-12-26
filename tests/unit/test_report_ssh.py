"""The report's "Authenticated scan (SSH)" section and the JSON ``ssh_hosts``."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun
from sussus.net.ssh import REASONS
from sussus.report.exports import report_to_dict
from sussus.report.html import render_html
from sussus.report.i18n import label, t
from sussus.report.model import Lang, build_report
from sussus.ssh.inventory import LOGGED_IN, NOT_LOGGED_IN, CommandRun, SshHostResult
from sussus.ssh.parse import Kernel, OsRelease, Package
from sussus.store.db import EngagementStore, VerdictRecord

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
