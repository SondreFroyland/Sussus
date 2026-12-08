"""SUSE and openSUSE matching (docs/ssh-suse.md): binaries at their own versions, grouped
by source RPM; LTSS rows only with an LTSS product; SUSE's kernel flavours; recorded
hosts against zypper's own answer (tests/fixtures/ssh/README.md)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.findings.models import Finding
from sussus.matching.distro import (
    PACKAGE_PLUGIN_ID,
    REBOOT_PLUGIN_ID,
    finding_package,
    host_findings,
    release_key,
)
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.ssh.parse import Kernel, OsRelease, Package, parse_os_release, parse_rpm
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import DistroFix
from sussus.vulndb.sources.distro import OSV_BASE, SuseSource
from tests.helpers import FakeSyncClient

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
FIXTURES = Path(__file__).parents[1] / "fixtures"
LEAP160 = OsRelease("opensuse-leap", "16.0", "", ("suse", "opensuse"), "openSUSE Leap 16.0")


def recorded(name: str, *extra: Package) -> SshHostResult:
    folder = FIXTURES / "ssh" / name
    os = parse_os_release((folder / "os-release").read_text("utf-8"))
    assert os is not None
    return SshHostResult(
        host="10.0.0.8",
        status="ok",
        os=os,
        kernel=Kernel("Linux", "6.8.0-1015-azure", "x86_64"),  # a container
        package_format="rpm",
        packages=[*parse_rpm((folder / "packages").read_text("utf-8")), *extra],
        commands=[CommandRun("rpm", exit_status=0)],
    )


def zypper_cves(name: str) -> set[str]:
    """``zypper --xmlout list-patches --category security`` in the same container: the
    CVE ids of the needed patches."""
    text = (FIXTURES / "ssh" / name / "zypper-security-cves").read_text("utf-8")
    return set(text.split())


@pytest.fixture(scope="module")
def suse_db(tmp_path_factory: pytest.TempPathFactory) -> VulnDb:
    path = tmp_path_factory.mktemp("suse")
    distro = FIXTURES / "vulndb" / "distro"
    index = b"2026-12-08T00:00:00Z,X-1\n"
    client = FakeSyncClient(
        {
            OSV_BASE + "SUSE/modified_id.csv": index,
            OSV_BASE + "SUSE/all.zip": (distro / "suse-slice.zip").read_bytes(),
            OSV_BASE + "openSUSE/modified_id.csv": index,
            OSV_BASE + "openSUSE/all.zip": (distro / "opensuse-slice.zip").read_bytes(),
        }
    )
    db = VulnDb(path / "v.sqlite")
    SuseSource().sync(client, db, path / "c", lambda line: None)
    return db


def found_cves(findings: list[Finding]) -> set[str]:
    return {c for f in findings for c in f.cve}


def sources_of(findings: list[Finding]) -> set[str]:
    return {finding_package(f.title) or "" for f in findings}


@pytest.mark.parametrize(
    ("os_id", "version", "key"),
    [
        ("sles", "15.7", "sles:15.7"),
        ("sles", "12.5", "sles:12.5"),
        ("sles", "16.0", "sles:16.0"),
        ("opensuse-leap", "15.6", "opensuse-leap:15.6"),
        ("opensuse-tumbleweed", "20261206", "opensuse-tumbleweed:rolling"),
        ("sles", "15", None),
        ("opensuse-leap", "15.6.1", None),
    ],
)
def test_release_keys(os_id: str, version: str, key: str | None) -> None:
    assert release_key(OsRelease(os_id, version, "", (), "")) == key


def test_leap_15_6_equals_zypper(suse_db: VulnDb) -> None:
    # libopenssl3, libxml2-2, libcurl4 and libsqlite3-0 at older update builds.
    match = host_findings(suse_db, recorded("leap156-old"), NOW)
    assert match.release == "opensuse-leap:15.6" and match.data
    assert all(f.plugin_id == PACKAGE_PLUGIN_ID for f in match.findings)
    assert sources_of(match.findings) == {"curl", "libxml2", "openssl-3", "sqlite3"}
    assert found_cves(match.findings) == zypper_cves("leap156-old")
    (curl,) = [f for f in match.findings if finding_package(f.title) == "curl"]
    assert "zypper patch --category security" in curl.remediation
    assert any(r.url.startswith("https://www.suse.com/support/update/") for r in curl.references)


def test_leap_16_0_equals_zypper_but_for_three_cves_osv_lacks(suse_db: VulnDb) -> None:
    # glibc was downgraded beside newer glibc subpackages: judged at the oldest.
    match = host_findings(suse_db, recorded("leap160-old"), NOW)
    assert sources_of(match.findings) == {"glibc", "libxml2", "openssl-3", "sqlite3"}
    missing_in_osv = {"CVE-2026-4046", "CVE-2026-5450", "CVE-2026-5928"}
    assert found_cves(match.findings) == zypper_cves("leap160-old") - missing_in_osv


def test_current_tumbleweed_is_clean_and_bash_is_judged_by_its_own_version(
    suse_db: VulnDb,
) -> None:
    # A range's ``fixed`` of 7.0-92.1 (libreadline's version) would flag bash 5.3.
    result = recorded("tumbleweed")
    assert result.os is not None and result.os.version_id == "20261206"
    match = host_findings(suse_db, result, NOW)
    assert match.release == "opensuse-tumbleweed:rolling" and match.data
    assert match.findings == []
    assert suse_db.distro_fixes("opensuse-tumbleweed:rolling", "bash")


def test_sles_without_ltss_is_matched_against_its_modules_only(suse_db: VulnDb) -> None:
    match = host_findings(suse_db, recorded("sle156"), NOW)
    assert match.release == "sles:15.6" and match.data
    assert zypper_cves("sle156") == set()
    assert [f for f in match.findings if f.plugin_id == PACKAGE_PLUGIN_ID] == []
    assert any("no LTSS product installed" in note for note in match.notes)


def test_sles_with_ltss_is_matched_against_ltss_too(suse_db: VulnDb) -> None:
    ltss = Package("sles-ltss-release", "15.6-0", "x86_64", "sles-ltss-release", "15.6-0")
    match = host_findings(suse_db, recorded("sle156", ltss), NOW)
    packages = [f for f in match.findings if f.plugin_id == PACKAGE_PLUGIN_ID]
    # 27 source packages had LTSS fixes the image lacked (docs/ssh-suse.md section 2);
    # the slice holds the records for the recorded binaries.
    assert len(packages) == 27, sorted(sources_of(packages))
    assert {"openssl-3", "glibc", "curl"} <= sources_of(packages)
    assert any("an LTSS product is installed" in note for note in match.notes)


# -- kernels --------------------------------------------------------------------------


def kpkg(name: str, version: str, source: str) -> Package:
    return Package(name, version, "x86_64", source, version)


def kernel_db(tmp_path: Path) -> VulnDb:
    db = VulnDb(tmp_path / "v.sqlite")
    rel = "opensuse-leap:16.0"
    fixes = [
        DistroFix(rel, name, "CVE-2026-1", "openSUSE-SU-2026:1-1", "advisory", version)
        for name, version in (
            ("kernel-default", "6.12.0-160000.50.1"),
            ("kernel-default-base", "6.12.0-160000.50.1.160000.2.40"),
            ("kernel-devel", "6.12.0-160000.50.1"),
            ("kernel-firmware-intel", "20260101-1.1"),
        )
    ]
    with db.transaction():
        db.replace_distro("opensuse-leap:", fixes, {})
    return db


def kernel_host(uname: str, *packages: Package) -> SshHostResult:
    return SshHostResult(
        host="10.0.0.9",
        status="ok",
        os=LEAP160,
        kernel=Kernel("Linux", uname, "x86_64"),
        package_format="rpm",
        packages=list(packages),
        commands=[CommandRun("rpm", exit_status=0)],
    )


def test_suse_kernel_is_judged_at_the_running_flavour(tmp_path: Path) -> None:
    db = kernel_db(tmp_path)
    running = kpkg("kernel-default-base", "0:6.12.0-160000.42.1.160000.2.36", "kernel-default-base")
    newer = kpkg("kernel-default-base", "0:6.12.0-160000.50.1.160000.2.40", "kernel-default-base")
    devel = kpkg("kernel-devel", "0:6.12.0-160000.42.1", "kernel-source")
    firmware = kpkg("kernel-firmware-intel", "0:20260101-1.1", "kernel-firmware")
    host = kernel_host("6.12.0-160000.42-default", running, newer, devel, firmware)
    match = host_findings(db, host, NOW)
    assert match.kernel == "kernel-default-base 0:6.12.0-160000.42.1.160000.2.36"
    packages = {
        finding_package(f.title): f for f in match.findings if f.plugin_id == PACKAGE_PLUGIN_ID
    }
    # The running base package and kernel-devel at the running version miss the fix;
    # the newer kernel kept beside it is not a finding of its own; firmware is current.
    assert set(packages) == {"kernel-default-base", "kernel-source"}
    assert "the running kernel" in packages["kernel-default-base"].description
    (reboot,) = [f for f in match.findings if f.plugin_id == REBOOT_PLUGIN_ID]
    assert "6.12.0-160000.50.1.160000.2.40" in reboot.title


def test_suse_kernel_in_a_container_is_judged_at_its_newest(tmp_path: Path) -> None:
    db = kernel_db(tmp_path)
    old = kpkg("kernel-default", "0:6.12.0-160000.42.1", "kernel-default")
    new = kpkg("kernel-default", "0:6.12.0-160000.50.1", "kernel-default")
    match = host_findings(db, kernel_host("6.8.0-1015-azure", old, new), NOW)
    assert [f for f in match.findings if f.plugin_id == PACKAGE_PLUGIN_ID] == []
    assert any("has no installed package" in note for note in match.notes)


def test_live_patches_are_named_in_the_kernel_finding(tmp_path: Path) -> None:
    db = kernel_db(tmp_path)
    running = kpkg("kernel-default", "0:6.12.0-160000.42.1", "kernel-default")
    patch = kpkg(
        "kernel-livepatch-6_12_0-160000_42-default", "0:3-1.1", "kernel-livepatch-SLE16_Update_3"
    )
    match = host_findings(db, kernel_host("6.12.0-160000.42-default", running, patch), NOW)
    (kernel,) = [f for f in match.findings if f.plugin_id == PACKAGE_PLUGIN_ID]
    assert "Live patches are installed (kernel-livepatch-6_12_0-160000_42-default)" in (
        kernel.description
    )


def test_tumbleweed_remediation_is_a_distribution_upgrade(suse_db: VulnDb) -> None:
    fixes = suse_db.distro_fixes("opensuse-tumbleweed:rolling", "bash")
    oldest = min(fixes, key=lambda f: f.fixed)
    bash = kpkg("bash", "0:4.4-1.1", "bash")
    result = recorded("tumbleweed")
    result.packages = [bash]
    match = host_findings(suse_db, result, NOW)
    (finding,) = match.findings
    assert oldest.fixed in finding.title or "fixed in" in finding.title
    assert finding.remediation.endswith("zypper dup")


def test_sles_modules_come_from_the_release_packages(suse_db: VulnDb) -> None:
    match = host_findings(suse_db, recorded("sle156"), NOW)
    assert "matched against the modules installed: basesystem, python3, server-applications" in (
        match.notes
    )
    # Without the release packages every module counts, and rpm-ndb's newer build in
    # the Public Cloud module (which this host does not have) shows up: why the
    # modules are read from the host.
    result = recorded("sle156")
    result.packages = [p for p in result.packages if not p.name.startswith("sle-module-")]
    every = host_findings(suse_db, result, NOW)
    assert sources_of(every.findings) == {"rpm-ndb"}
    assert any("matched against every module" in note for note in every.notes)
