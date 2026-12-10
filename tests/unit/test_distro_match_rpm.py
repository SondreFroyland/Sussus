"""RHEL-family matching (docs/ssh-rpm.md): binaries by name, grouped by source RPM,
module streams, kernel packages; recorded hosts against dnf's own answer."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.matching.distro import (
    PACKAGE_PLUGIN_ID,
    REBOOT_PLUGIN_ID,
    UPSTREAM_PLUGIN_ID,
    finding_package,
    host_findings,
)
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.ssh.parse import (
    Kernel,
    OsRelease,
    Package,
    parse_os_release,
    parse_rpm,
    parse_rpm_modules,
)
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import DistroFix
from sussus.vulndb.sources.distro import OSV_BASE, AlmaSource, RockySource
from tests.helpers import FakeSyncClient

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
FIXTURES = Path(__file__).parents[1] / "fixtures"
ROCKY9 = OsRelease("rocky", "9.9", "", ("rhel", "centos", "fedora"), "Rocky Linux 9.9")


def pkg(name: str, version: str, source: str, arch: str = "x86_64") -> Package:
    return Package(name, version, arch, source, version)


def host(
    *packages: Package,
    kernel: str = "5.14.0-741.29.1.el9_9.x86_64",
    modules: dict[str, str] | None = None,
    modules_ran: bool = True,
    os: OsRelease = ROCKY9,
) -> SshHostResult:
    commands = [CommandRun("rpm", exit_status=0)]
    if modules_ran and modules is not None:
        commands.append(CommandRun("rpm-modules", exit_status=0))
    return SshHostResult(
        host="10.0.0.7",
        status="ok",
        os=os,
        kernel=Kernel("Linux", kernel, "x86_64"),
        package_format="rpm",
        packages=list(packages),
        commands=commands,
        modules=dict(modules or {}),
    )


def db_with(tmp_path: Path, *fixes: DistroFix) -> VulnDb:
    db = VulnDb(tmp_path / "v.sqlite")
    with db.transaction():
        db.replace_distro("rocky:", fixes, {})
    return db


def fix(
    package: str, fixed: str, cve: str = "CVE-2026-1", advisory: str = "RLSA-2026:1", **kw: str
) -> DistroFix:
    return DistroFix(
        "rocky:9", package, cve, advisory, kw.get("kind", "advisory"), fixed, kw.get("streams", "")
    )


def packages_found(match: object) -> dict[str, str]:
    return {
        finding_package(f.title) or "": f.title
        for f in match.findings  # type: ignore[attr-defined]
        if f.plugin_id == PACKAGE_PLUGIN_ID
    }


class TestBinaries:
    def test_binaries_judged_by_name_grouped_by_source_rpm(self, tmp_path: Path) -> None:
        db = db_with(
            tmp_path,
            fix("openssl-libs", "1:3.5.9-2.el9_9", "CVE-2026-1"),
            fix("openssl", "1:3.5.9-2.el9_9", "CVE-2026-1"),
            fix("openssl-libs", "1:3.5.9-3.el9_9", "CVE-2026-2", "RLSA-2026:2"),
        )
        result = host(
            pkg("openssl-libs", "1:3.5.9-1.el9_9", "openssl"),
            pkg("openssl", "1:3.5.9-2.el9_9", "openssl"),  # already has CVE-2026-1's fix
            pkg("bash", "0:5.1.8-9.el9", "bash"),
        )
        match = host_findings(db, result, NOW)
        (finding,) = [f for f in match.findings if f.plugin_id == PACKAGE_PLUGIN_ID]
        assert finding.title == (
            "Security updates missing: openssl"
            " (installed 1:3.5.9-1.el9_9, fixed in 1:3.5.9-3.el9_9)"
        )
        assert finding.cve == ("CVE-2026-1", "CVE-2026-2")
        assert finding.via == "ssh:rpm"
        assert "dnf upgrade openssl openssl-libs" in finding.remediation
        assert "https://errata.rockylinux.org/RLSA-2026:2" in [r.url for r in finding.references]
        assert match.packages_matched == 2 and match.packages_missing_updates == 1
        assert match.no_fix_cves == 0
        assert any("lists fixes only" in n for n in match.notes)

    def test_a_row_naming_the_source_rpm_holds_for_its_binaries(self, tmp_path: Path) -> None:
        # Rocky's RLSA-2025:0925 names only "bzip2"; the host has only bzip2-libs
        # (a booted Rocky 9.4 cloud image, 2026-12-09: dnf listed it, Sussus did not).
        db = db_with(tmp_path, fix("bzip2", "0:1.0.8-10.el9_5", "CVE-2019-12900", "RLSA-2025:0925"))
        result = host(pkg("bzip2-libs", "0:1.0.8-8.el9", "bzip2"))
        match = host_findings(db, result, NOW)
        assert packages_found(match) == {
            "bzip2": "Security updates missing: bzip2"
            " (installed 0:1.0.8-8.el9, fixed in 0:1.0.8-10.el9_5)"
        }
        fixed = host(pkg("bzip2-libs", "0:1.0.8-10.el9_5", "bzip2"))
        assert packages_found(host_findings(db, fixed, NOW)) == {}

    def test_rockys_one_digit_epoch_is_read_as_the_installed_epoch(self, tmp_path: Path) -> None:
        # Rocky's export gives dhcp's epoch 12 as 2 (RLSA-2026:97486, 2026-12-09).
        db = db_with(
            tmp_path,
            fix("dhcp-client", "2:4.4.2-22.b1.el9.rocky.0.1", "CVE-2026-18103", "RLSA-2026:97486"),
        )
        old = host(pkg("dhcp-client", "12:4.4.2-19.b1.el9", "dhcp"))
        assert packages_found(host_findings(db, old, NOW)) == {
            "dhcp": "Security updates missing: dhcp"
            " (installed 12:4.4.2-19.b1.el9, fixed in 12:4.4.2-22.b1.el9.rocky.0.1)"
        }
        new = host(pkg("dhcp-client", "12:4.4.2-22.b1.el9.rocky.0.1", "dhcp"))
        assert packages_found(host_findings(db, new, NOW)) == {}
        # Only a longer installed epoch ending in that digit: 3 against 2 stays 2.
        other = host(pkg("dhcp-client", "3:4.4.2-19.b1.el9", "dhcp"))
        assert packages_found(host_findings(db, other, NOW)) == {}

    def test_a_source_row_and_a_binary_row_of_one_advisory_count_once(self, tmp_path: Path) -> None:
        db = db_with(
            tmp_path,
            fix("openssl", "1:3.5.9-2.el9_9", "CVE-2026-1"),
            fix("openssl-libs", "1:3.5.9-2.el9_9", "CVE-2026-1"),
        )
        match = host_findings(db, host(pkg("openssl-libs", "1:3.5.9-1.el9_9", "openssl")), NOW)
        (finding,) = [f for f in match.findings if f.plugin_id == PACKAGE_PLUGIN_ID]
        assert finding.cve == ("CVE-2026-1",)

    def test_multilib_copies_are_judged_at_the_oldest(self, tmp_path: Path) -> None:
        db = db_with(tmp_path, fix("glibc", "0:2.34-200.el9"))
        result = host(
            pkg("glibc", "0:2.34-200.el9", "glibc"),
            pkg("glibc", "0:2.34-100.el9", "glibc", arch="i686"),
        )
        assert "glibc" in packages_found(host_findings(db, result, NOW))

    def test_an_rhel_host_is_told_about_extended_streams(self, tmp_path: Path) -> None:
        db = VulnDb(tmp_path / "v.sqlite")
        with db.transaction():
            db.replace_distro(
                "rhel:",
                [
                    DistroFix(
                        "rhel:9", "bash", "CVE-2026-1", "RHSA-2026:1", "advisory", "0:5.1.8-10.el9"
                    )
                ],
                {},
            )
        rhel = OsRelease("rhel", "9.4", "", ("fedora",), "RHEL 9.4")
        match = host_findings(db, host(pkg("bash", "0:5.1.8-9.el9", "bash"), os=rhel), NOW)
        assert match.release == "rhel:9" and match.data
        assert any("EUS" in n for n in match.notes)
        (finding,) = match.findings
        assert "https://access.redhat.com/errata/RHSA-2026:1" in [r.url for r in finding.references]


NODE20 = pkg("nodejs", "1:20.20.2-1.module_el8.10.0+4165+3f200bda", "nodejs")


class TestModules:
    rows = (
        fix(
            "nodejs",
            "1:22.23.5-1.module_el8.10.0+5+a",
            "CVE-2026-22",
            "RLSA-2026:22",
            kind="module",
            streams="nodejs:22",
        ),
        fix(
            "nodejs",
            "1:20.20.3-1.module_el8.10.0+6+b",
            "CVE-2026-20",
            "RLSA-2026:20",
            kind="module",
            streams="nodejs:20",
        ),
        fix("nodejs", "1:16.20.2-8.el9_4", "CVE-2026-16", "RLSA-2026:16"),  # the non-module build
    )

    def test_a_module_package_is_judged_in_its_own_stream_only(self, tmp_path: Path) -> None:
        match = host_findings(
            db_with(tmp_path, *self.rows), host(NODE20, modules={"nodejs": "nodejs:20"}), NOW
        )
        (finding,) = match.findings
        assert finding.cve == ("CVE-2026-20",) and "fixed in 1:20.20.3" in finding.title
        assert match.module_packages == 1 and match.modules_not_checked == 0

    def test_another_stream_or_the_plain_build_never_matches(self, tmp_path: Path) -> None:
        rows = [r for r in self.rows if r.cve_id != "CVE-2026-20"]
        match = host_findings(
            db_with(tmp_path, *rows), host(NODE20, modules={"nodejs": "nodejs:20"}), NOW
        )
        assert match.findings == [] and match.modules_not_checked == 1  # rows, none of its stream
        assert match.unchecked_sources == ["nodejs"]

    def test_an_unknown_stream_is_not_guessed(self, tmp_path: Path) -> None:
        db = db_with(tmp_path, *self.rows)
        for result in (
            host(NODE20, modules=None),
            host(NODE20, modules={"nodejs": "nodejs:20"}, modules_ran=False),
        ):
            match = host_findings(db, result, NOW)
            assert match.findings == [] and match.modules_not_checked == 1
            assert any("module package" in n for n in match.notes)

    def test_a_plain_package_ignores_module_rows(self, tmp_path: Path) -> None:
        plain = pkg("nodejs", "1:16.20.2-7.el9_4", "nodejs")
        match = host_findings(db_with(tmp_path, *self.rows), host(plain, modules={}), NOW)
        (finding,) = match.findings
        assert finding.cve == ("CVE-2026-16",)


CORE_OLD = pkg("kernel-core", "0:5.14.0-700.1.1.el9_9", "kernel")
CORE_RUN = pkg("kernel-core", "0:5.14.0-741.29.1.el9_9", "kernel")
CORE_NEW = pkg("kernel-core", "0:5.14.0-750.1.1.el9_9", "kernel")
TOOLS = pkg("kernel-tools", "0:5.14.0-700.1.1.el9_9", "kernel")


class TestKernel:
    rows = (
        fix("kernel-core", "0:5.14.0-745.1.1.el9_9", "CVE-2026-7"),
        fix("kernel-tools", "0:5.14.0-745.1.1.el9_9", "CVE-2026-7"),
    )

    def test_running_kernel_and_kernel_tools_are_matched_older_kernels_are_not(
        self, tmp_path: Path
    ) -> None:
        db = db_with(tmp_path, *self.rows)
        match = host_findings(db, host(CORE_OLD, CORE_RUN, CORE_NEW, TOOLS), NOW)
        by_plugin = {f.plugin_id: f for f in match.findings}
        kernel = by_plugin[PACKAGE_PLUGIN_ID]
        assert finding_package(kernel.title) == "kernel"
        assert "kernel-core 0:5.14.0-741.29.1.el9_9" in kernel.evidence.excerpt
        assert "kernel-tools 0:5.14.0-700.1.1.el9_9" in kernel.evidence.excerpt
        assert "700.1.1.el9_9" not in kernel.evidence.excerpt.replace(
            "kernel-tools 0:5.14.0-700.1.1.el9_9", ""
        )
        assert "the running kernel" in kernel.description
        assert (
            match.kernel == "kernel-core 0:5.14.0-741.29.1.el9_9"
            and match.kernel_source == "kernel"
        )
        reboot = by_plugin[REBOOT_PLUGIN_ID]
        assert reboot.via == "ssh:rpm" and "kernel 0:5.14.0-750.1.1.el9_9 installed" in reboot.title
        assert reboot.severity == kernel.severity or reboot.severity.value == "low"

    def test_running_the_newest_kernel(self, tmp_path: Path) -> None:
        db = db_with(tmp_path, *self.rows)
        match = host_findings(
            db, host(CORE_OLD, CORE_NEW, kernel="5.14.0-750.1.1.el9_9.x86_64"), NOW
        )
        assert match.findings == []

    def test_in_a_container_kernel_packages_are_judged_at_their_newest(
        self, tmp_path: Path
    ) -> None:
        db = db_with(tmp_path, *self.rows)
        match = host_findings(db, host(CORE_OLD, TOOLS, kernel="6.8.0-1015-azure"), NOW)
        (finding,) = match.findings
        assert "the running kernel" not in finding.description
        assert match.kernel == "" and any("no installed package" in n for n in match.notes)


# -- recorded hosts against dnf --------------------------------------------------------


def recorded(name: str) -> SshHostResult:
    folder = FIXTURES / "ssh" / name
    os = parse_os_release((folder / "os-release").read_text("utf-8"))
    assert os is not None
    modules = folder / "rpm-modules"
    result = host(*parse_rpm((folder / "packages").read_text("utf-8")), os=os)
    if modules.exists():
        result.commands.append(CommandRun("rpm-modules", exit_status=0))
        result.modules = parse_rpm_modules(modules.read_text("utf-8"))
    result.kernel = Kernel("Linux", "6.8.0-1015-azure", "x86_64")  # a container
    return result


def dnf_view(name: str) -> dict[str, set[str]]:
    """Binary -> advisory ids: ``dnf updateinfo list --security`` in the same container."""
    view: dict[str, set[str]] = {}
    for line in (FIXTURES / "ssh" / name / "dnf-security").read_text("utf-8").splitlines():
        advisory, _, nevra = line.split()
        binary = re.sub(r"-(?:[0-9]+:)?[^-]+-[^-]+\.[a-z0-9_]+$", "", nevra)
        view.setdefault(binary, set()).add(advisory)
    return view


@pytest.fixture(scope="module")
def rpm_db(tmp_path_factory: pytest.TempPathFactory) -> VulnDb:
    path = tmp_path_factory.mktemp("rpm")
    distro = FIXTURES / "vulndb" / "distro"
    index = b"2026-12-07T00:00:00Z,X-1\n"
    client = FakeSyncClient(
        {
            OSV_BASE + "Rocky Linux/modified_id.csv": index,
            OSV_BASE + "Rocky Linux/all.zip": (distro / "rocky9-slice.zip").read_bytes(),
            OSV_BASE + "AlmaLinux/modified_id.csv": index,
            OSV_BASE + "AlmaLinux/all.zip": (distro / "alma8-slice.zip").read_bytes(),
        }
    )
    db = VulnDb(path / "v.sqlite")
    for source in (RockySource(), AlmaSource()):
        source.sync(client, db, path / source.name, lambda line: None)
    return db


@pytest.mark.parametrize("name", ["rocky99", "alma8-nodejs20"])
def test_recorded_hosts_agree_with_dnf(rpm_db: VulnDb, name: str) -> None:
    result = recorded(name)
    match = host_findings(rpm_db, result, NOW)
    assert match.data
    expected = dnf_view(name)
    sources = {p.name: p.source for p in result.packages}
    found: dict[str, set[str]] = {}
    for finding in match.findings:
        assert finding.plugin_id == PACKAGE_PLUGIN_ID, finding.title
        source = finding_package(finding.title) or ""
        found[source] = set(re.findall(r"[A-Z]{4}-[0-9]{4}:[0-9]+", finding.evidence.summary))
    want: dict[str, set[str]] = {}
    for binary, advisories in expected.items():
        want.setdefault(sources[binary], set()).update(advisories)
    assert sorted(found) == sorted(want)
    for source, advisories in want.items():
        assert advisories <= found[source], source  # dnf's newest advisory is among ours


def test_alma_nodejs_20_is_judged_in_its_stream(rpm_db: VulnDb) -> None:
    match = host_findings(rpm_db, recorded("alma8-nodejs20"), NOW)
    assert match.module_packages == 4 and match.modules_not_checked == 0
    assert "nodejs" not in packages_found(match)  # nodejs:22/24 advisories do not apply


ROCKY8 = OsRelease("rocky", "8.9", "", ("rhel", "centos", "fedora"), "Rocky Linux 8.9")


def rh(
    package: str, fixed: str, advisory: str = "RHSA-2024:3214", cve: str = "CVE-2024-9"
) -> DistroFix:
    return DistroFix("rhel:8", package, cve, advisory, "advisory", fixed, "")


def rk8(
    package: str, fixed: str, advisory: str = "RLSA-2024:1", cve: str = "CVE-2024-1"
) -> DistroFix:
    return DistroFix("rocky:8", package, cve, advisory, "advisory", fixed, "")


def db_rh(tmp_path: Path, rocky: list[DistroFix], rhel: list[DistroFix]) -> VulnDb:
    db = VulnDb(tmp_path / "v.sqlite")
    with db.transaction():
        db.replace_distro("rocky:", rocky, {})
        if rhel:
            db.replace_distro("rhel:", rhel, {})
    return db


def upstream(match: object) -> dict[str, object]:
    return {
        finding_package(f.title) or "": f
        for f in match.findings  # type: ignore[attr-defined]
        if f.plugin_id == UPSTREAM_PLUGIN_ID
    }


GMP = pkg("gmp", "1:6.1.2-10.el8", "gmp")
ROCKY8_HOST = {"kernel": "4.18.0-513.5.1.el8_9.x86_64", "os": ROCKY8}


class TestRedHatFallback:
    """docs/ssh-rhel-fallback.md: Red Hat's RHSA rows where Rocky's own data is silent."""

    def test_an_rhsa_the_rebuild_lacks_is_a_possible_finding(self, tmp_path: Path) -> None:
        db = db_rh(tmp_path, [rk8("bash", "0:4.4-1.el8")], [rh("gmp", "1:6.1.2-11.el8")])
        match = host_findings(db, host(GMP, **ROCKY8_HOST), NOW)  # type: ignore[arg-type]
        found = upstream(match)
        assert list(found) == ["gmp"]
        f = found["gmp"]
        assert f.confidence.value == "possible"  # type: ignore[attr-defined]
        assert f.title == (  # type: ignore[attr-defined]
            "Fixed by Red Hat, not in Rocky Linux's advisories: gmp"
            " (installed 1:6.1.2-10.el8, Red Hat fixed in 1:6.1.2-11.el8)"
        )
        assert f.cve == ("CVE-2024-9",)  # type: ignore[attr-defined]
        assert f.references[0].url == "https://access.redhat.com/errata/RHSA-2024:3214"  # type: ignore[attr-defined]
        assert match.upstream_fixes == 1
        assert match.record()["upstream_fixes"] == 1
        assert not packages_found(match)

    def test_a_twin_advisory_in_the_rebuild_data_wins(self, tmp_path: Path) -> None:
        # Rocky's RLSA-2024:3214 exists, for another package: its own data has spoken.
        db = db_rh(
            tmp_path,
            [rk8("bash", "0:4.4-1.el8", advisory="RLSA-2024:3214")],
            [rh("gmp", "1:6.1.2-11.el8")],
        )
        assert not upstream(host_findings(db, host(GMP, **ROCKY8_HOST), NOW))  # type: ignore[arg-type]

    def test_a_rebuild_build_at_the_fix_wins_even_with_a_one_digit_epoch(
        self, tmp_path: Path
    ) -> None:
        dhcp = pkg("dhcp-client", "12:4.3.6-49.el8", "dhcp")
        db = db_rh(
            tmp_path,
            [rk8("dhcp", "2:4.3.6-50.el8_10.rocky.0.1", advisory="RLSA-2025:7")],
            [rh("dhcp-client", "12:4.3.6-50.el8_10", advisory="RHSA-2025:99")],
        )
        match = host_findings(db, host(dhcp, **ROCKY8_HOST), NOW)  # type: ignore[arg-type]
        assert not upstream(match)
        assert "dhcp" in packages_found(match)

    def test_only_security_advisories_count(self, tmp_path: Path) -> None:
        db = db_rh(
            tmp_path,
            [rk8("bash", "0:4.4-1.el8")],
            [
                rh("libproxy", "0:0.4.15-5.5.el8_10", advisory="RHEA-2024:8852"),
                rh("nss", "0:3.90.0-9.el8_9", advisory="RHBA-2024:6679"),
                rh("pixman", "0:0.38.4-3.el8_9", advisory="RHSA-2024:0131"),
            ],
        )
        packages = [
            pkg("libproxy", "0:0.4.15-5.2.el8", "libproxy"),
            pkg("nss", "0:3.90.0-3.el8", "nss"),
            pkg("pixman", "0:0.38.4-2.el8", "pixman"),
        ]
        match = host_findings(db, host(*packages, **ROCKY8_HOST), NOW)  # type: ignore[arg-type]
        assert list(upstream(match)) == ["pixman"]

    def test_a_build_named_for_an_earlier_minor_release_counts(self, tmp_path: Path) -> None:
        # RHEL 9's main stream ships shim 15.8-4.el9_3 to 9.4 hosts too (RHSA-2024:1903).
        rocky94 = OsRelease("rocky", "9.4", "", ("rhel",), "Rocky Linux 9.4")
        shim = DistroFix(
            "rhel:9",
            "shim-x64",
            "CVE-2023-40547",
            "RHSA-2024:1903",
            "advisory",
            "0:15.8-4.el9_3",
            "",
        )
        db = VulnDb(tmp_path / "v.sqlite")
        with db.transaction():
            db.replace_distro("rocky:", [fix("bash", "0:5.1-1.el9")], {})
            db.replace_distro("rhel:", [shim], {})
        installed = pkg("shim-x64", "0:15.6-1.el9.rocky.0.2", "shim")
        match = host_findings(
            db, host(installed, kernel="5.14.0-427.13.1.el9_4.x86_64", os=rocky94), NOW
        )
        assert list(upstream(match)) == ["shim"]

    def test_a_package_with_its_own_finding_or_the_kernel_is_left_alone(
        self, tmp_path: Path
    ) -> None:
        kernel = pkg("kernel-core", "4.18.0-513.5.1.el8_9", "kernel")
        db = db_rh(
            tmp_path,
            [rk8("gmp", "1:6.1.2-12.el8", advisory="RLSA-2024:5")],
            [
                rh("gmp", "1:6.1.2-11.el8"),
                rh("kernel-core", "0:4.18.0-553.el8_10", advisory="RHSA-2024:77"),
            ],
        )
        match = host_findings(db, host(GMP, kernel, **ROCKY8_HOST), NOW)  # type: ignore[arg-type]
        assert not upstream(match)
        assert "gmp" in packages_found(match)

    def test_without_red_hat_data_a_note_and_no_count(self, tmp_path: Path) -> None:
        db = db_rh(tmp_path, [rk8("bash", "0:4.4-1.el8")], [])
        match = host_findings(db, host(GMP, **ROCKY8_HOST), NOW)  # type: ignore[arg-type]
        assert match.upstream_fixes is None
        assert any("Red Hat fallback not used" in n for n in match.notes)

    def test_rhel_itself_reads_only_its_own_data(self, tmp_path: Path) -> None:
        rhel8 = OsRelease("rhel", "8.9", "", ("fedora",), "RHEL 8.9")
        db = db_rh(tmp_path, [], [rh("gmp", "1:6.1.2-11.el8")])
        match = host_findings(db, host(GMP, kernel="4.18.0-513.5.1.el8_9.x86_64", os=rhel8), NOW)
        assert match.upstream_fixes is None
        assert not upstream(match)
        assert "gmp" in packages_found(match)
