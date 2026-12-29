"""One summary per host of its missing package updates (docs/report-package-summary.md)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.findings.models import Confidence, Evidence, Finding, Severity
from sussus.report.exports import report_to_dict, to_csv
from sussus.report.html import render_html
from sussus.report.model import Lang, build_report
from sussus.report.packages import upgrade_command
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.ssh.parse import Kernel, OsRelease
from sussus.store.db import EngagementStore

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
HOST = "10.20.0.7"


def package(name: str, *, kev: bool = False, epss: float = 0.01, plugin: str = "") -> Finding:
    plugin_id = plugin or "ssh-package-update"
    title = (
        f"Fixed by Red Hat, not in Rocky Linux's advisories: {name} (installed 1, Red Hat fixed"
        " in 2)"
        if plugin_id == "ssh-package-upstream-fix"
        else f"Security updates missing: {name} (installed 1, fixed in 2)"
    )
    return Finding(
        id=Finding.new_id(HOST, "tcp", None, plugin_id, f"pkg:{name}"),
        host=HOST,
        port=None,
        plugin_id=plugin_id,
        via="ssh:rpm",
        title=title,
        severity=Severity.MEDIUM,
        severity_source="nvd",
        cve=(f"CVE-2026-{10000 + sum(map(ord, name))}",),
        kev=kev,
        epss=epss,
        confidence=Confidence.POSSIBLE
        if plugin_id == "ssh-package-upstream-fix"
        else Confidence.CONFIRMED,
        evidence=Evidence(summary=f"Installed {name} 1."),
        first_seen=NOW,
        last_seen=NOW,
    )


def reboot() -> Finding:
    return Finding(
        id=Finding.new_id(HOST, "tcp", None, "kernel-reboot-pending", "kernel"),
        host=HOST,
        port=None,
        plugin_id="kernel-reboot-pending",
        via="ssh:rpm",
        title="Reboot pending: a newer kernel is installed",
        severity=Severity.LOW,
        severity_source="kernel",
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary="kernel"),
        first_seen=NOW,
        last_seen=NOW,
    )


PLAIN = [f"pkg{n:02d}" for n in range(8)]


def _store(tmp_path: Path, *findings: Finding, os_id: str = "rocky") -> tuple[EngagementStore, str]:
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    fmt, release, pretty = (
        ("rpm", "rocky:8", "Rocky Linux 8.9 (Green Obsidian)")
        if os_id == "rocky"
        else ("dpkg", "debian:12", "Debian GNU/Linux 12 (bookworm)")
    )
    result = SshHostResult(
        HOST,
        "ok",
        os=OsRelease(os_id, "8.9", "", (), pretty),
        kernel=Kernel("Linux", "4.18.0-513.5.1.el8_9.x86_64", "x86_64"),
        package_format=fmt,  # type: ignore[arg-type]
        commands=[CommandRun("os-release", 0, 200), CommandRun(fmt, 0, 9000)],
    )
    matching = {"release": release, "data": True, "kernel_source": "kernel"}
    store.save_ssh_host(scan, HOST, result.record() | {"matching": matching})
    store.save_findings(scan, list(findings))
    return store, scan


def _all(tmp_path: Path) -> tuple[EngagementStore, str]:
    return _store(
        tmp_path,
        package("freetype", kev=True, epss=0.28),
        package("gnutls", epss=0.3),
        *[package(n) for n in PLAIN],
        package("gmp", plugin="ssh-package-upstream-fix"),
        reboot(),
    )


@pytest.mark.parametrize(
    ("lang", "sentence", "kev", "folded"),
    [("en", "10 packages lack security updates", "1 of them have a CVE in CISA",
      "more package updates on 10.20.0.7"),
     ("nb", "10 pakker mangler sikkerhetsoppdateringer", "1 av dem har en CVE i CISAs KEV-katalog",
      "flere pakkeoppdateringer på 10.20.0.7")],
)  # fmt: skip
def test_summary_and_folded_findings(
    tmp_path: Path, lang: Lang, sentence: str, kev: str, folded: str
) -> None:
    store, scan = _all(tmp_path)
    report = build_report(store, scan, lang=lang, plugins={}, now=NOW)
    page = render_html(report)
    assert sentence in page and kev in page and "freetype" in page
    assert "<code>dnf upgrade --security</code>" in page
    assert 'id="packages"' in page and 'href="#packages"' in page
    # Every finding keeps its article and anchor; the plain ones are folded.
    for item in report.findings:
        assert page.count(f'id="f-{item.finding.id}"') == 1
    details = page.index('<details class="folded">')
    assert folded in page[details:]
    by_name = {f.finding.title.split(": ")[1].split(" ")[0]: f for f in report.findings}
    for name in ("freetype", "gnutls", "gmp"):  # KEV, EPSS >= 0.1, not a package update
        assert page.index(f'id="f-{by_name[name].finding.id}"') < details
    top_ids = {f.finding.id for f in report.findings[:5]}
    inside = [n for n in PLAIN if page.index(f'id="f-{by_name[n].finding.id}"') > details]
    assert inside and all(by_name[n].finding.id not in top_ids for n in inside)


def test_summary_facts(tmp_path: Path) -> None:
    store, scan = _all(tmp_path)
    page = render_html(build_report(store, scan, lang="en", plugins={}, now=NOW))
    assert "2 have an EPSS of at least 0.1" in page
    assert "The highest rating among them: Medium" in page
    assert "1 more are fixed by Red Hat" in page
    assert "Then reboot" in page
    assert "Of these findings, 10 are missing package updates on 1 host(s)." in page
    assert "not only the security updates" not in page  # dnf's switch is security-only


def test_json_and_csv_keep_every_finding(tmp_path: Path) -> None:
    store, scan = _all(tmp_path)
    report = build_report(store, scan, lang="en", plugins={}, now=NOW)
    data = report_to_dict(report)
    assert len(data["findings"]) == 12
    (host,) = data["ssh_hosts"]
    summary = host["package_summary"]
    assert summary["packages"] == 10
    assert summary["kev_packages"] == ["freetype"]
    assert summary["epss_at_least_0_1"] == 2
    assert summary["highest_severity"] == "medium"
    assert summary["upstream_fixes"] == 1
    assert (summary["command"], summary["security_only"], summary["reboot"]) == (
        "dnf upgrade --security",
        True,
        True,
    )
    assert len(summary["top_finding_ids"]) == 5
    assert len(to_csv(report).strip().splitlines()) == 1 + 12


def test_apt_host_says_the_command_installs_everything(tmp_path: Path) -> None:
    store, scan = _store(tmp_path, package("openssl"), os_id="debian")
    page = render_html(build_report(store, scan, lang="en", plugins={}, now=NOW))
    assert "<code>apt-get update &amp;&amp; apt-get upgrade --with-new-pkgs</code>" in page
    assert "not only the security updates" in page
    assert "Then reboot" not in page
    assert "<details" not in page  # one finding, in the top list


@pytest.mark.parametrize(("installed", "only"), [("4.18.0-600", True), ("4.18.0-1", False)])
def test_a_host_that_only_needs_a_restart_is_told_that(
    tmp_path: Path, installed: str, only: bool
) -> None:
    """The kernel that runs is judged, so its finding stays until the restart."""
    kernel = package("kernel")
    title = kernel.title.replace("fixed in 2", "fixed in 4.18.0-553")
    pending = f"Reboot pending: kernel 0:{installed} installed, 4.18.0-513 running"
    store, scan = _store(
        tmp_path,
        kernel.model_copy(update={"title": title}),
        reboot().model_copy(update={"title": pending}),
    )
    report = build_report(store, scan, lang="en", plugins={}, now=NOW)
    (record,) = report_to_dict(report)["ssh_hosts"]
    assert record["package_summary"]["restart_only"] is only
    page = render_html(report)
    assert ("dnf upgrade --security" in page) is not only
    assert ("Restart the host. The update is installed" in page) is only


def test_nothing_without_package_findings(tmp_path: Path) -> None:
    store, scan = _store(tmp_path, reboot())
    report = build_report(store, scan, lang="en", plugins={}, now=NOW)
    page = render_html(report)
    assert 'id="packages"' not in page and "<details" not in page
    assert "package_summary" not in report_to_dict(report)["ssh_hosts"][0]


@pytest.mark.parametrize(
    ("fmt", "release", "command", "security_only"),
    [("rpm", "rocky:9", "dnf upgrade --security", True),
     ("rpm", "sles:15.6", "zypper patch --category security", True),
     ("rpm", "opensuse-tumbleweed:rolling", "zypper dup", False),
     ("apk", "alpine:3.20", "apk upgrade", False),
     ("dpkg", "ubuntu:24.04", "apt-get update && apt-get upgrade --with-new-pkgs", False)],
)  # fmt: skip
def test_upgrade_command(fmt: str, release: str, command: str, security_only: bool) -> None:
    assert upgrade_command(fmt, release) == (command, security_only)
