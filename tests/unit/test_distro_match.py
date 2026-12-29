"""Matching an SSH inventory against distribution advisories (matching/distro.py)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.findings.models import Confidence, Severity
from sussus.matching.distro import (
    OS_EOL_PLUGIN_ID,
    PACKAGE_PLUGIN_ID,
    REBOOT_PLUGIN_ID,
    advisory_package,
    eol_product_name,
    host_findings,
    judge,
    release_key,
)
from sussus.ssh.inventory import CommandRun, SshHostResult, package_format
from sussus.ssh.parse import PARSERS, Kernel, OsRelease, Package, parse_os_release
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import CveRecord, DistroFix, KevEntry, Metric
from sussus.vulndb.sources.distro import (
    OSV_BASE,
    UBUNTU_URL,
    AlpineSource,
    DebianSource,
    UbuntuSource,
)
from sussus.vulndb.sources.eol import parse_dump
from tests.helpers import FakeSyncClient

NOW = datetime(2026, 12, 6, tzinfo=UTC)
FIXTURES = Path(__file__).parents[1] / "fixtures"
DISTRO = FIXTURES / "vulndb" / "distro"
BOOKWORM = OsRelease("debian", "12", "bookworm", (), "Debian GNU/Linux 12 (bookworm)")
NOBLE = OsRelease("ubuntu", "24.04", "noble", ("debian",), "Ubuntu 24.04.3 LTS")


def fix(
    cve: str, advisory: str, fixed: str, kind: str = "advisory", urgency: str = ""
) -> DistroFix:
    return DistroFix("debian:12", "openssl", cve, advisory, kind, fixed, urgency)


class TestJudge:
    def test_an_advisory_wins_over_the_tracker(self) -> None:
        rows = [
            fix("CVE-2026-1", "DSA-1-1", "3.0.15-1~deb12u1"),
            fix("CVE-2026-1", "DEBIAN-CVE-2026-1", "3.0.16-1", "tracker"),
        ]
        (missing,) = judge("dpkg", "3.0.11-1~deb12u2", rows, []).missing
        assert (missing.fixed, missing.advisories) == ("3.0.15-1~deb12u1", ("DSA-1-1",))
        assert missing.urls == ("https://security-tracker.debian.org/tracker/DSA-1-1",)
        # Installed the DSA's version: fixed, whatever the tracker says.
        assert judge("dpkg", "3.0.15-1~deb12u1", rows, []).missing == []

    def test_the_lowest_advisory_fix_counts(self) -> None:
        rows = [fix("CVE-2026-1", "DSA-1-1", "1.0-2"), fix("CVE-2026-1", "DSA-1-2", "1.0-3")]
        assert judge("dpkg", "1.0-2", rows, []).missing == []
        (missing,) = judge("dpkg", "1.0-1", rows, []).missing
        assert missing.advisories == ("DSA-1-1", "DSA-1-2")

    def test_tracker_fix_used_without_an_advisory_unless_unimportant(self) -> None:
        tracker = [fix("CVE-2026-2", "DEBIAN-CVE-2026-2", "1.0-2", "tracker", "low")]
        assert [m.cve_id for m in judge("dpkg", "1.0-1", tracker, []).missing] == ["CVE-2026-2"]
        unimportant = [fix("CVE-2026-2", "DEBIAN-CVE-2026-2", "1.0-2", "tracker", "unimportant")]
        verdict = judge("dpkg", "1.0-1", unimportant, [])
        assert (verdict.missing, verdict.no_fix) == ([], {"CVE-2026-2"})
        assert judge("dpkg", "1.0-2", unimportant, []).no_fix == set()

    def test_open_cves_count_unless_a_row_decides_them(self) -> None:
        rows = [fix("CVE-2026-3", "DSA-3-1", "1.0-2")]
        verdict = judge("dpkg", "1.0-2", rows, ["CVE-2026-3", "CVE-2026-4"])
        assert (verdict.missing, verdict.no_fix) == ([], {"CVE-2026-4"})

    def test_an_advisory_without_a_cve_is_still_a_missing_update(self) -> None:
        (missing,) = judge("dpkg", "1.0-1", [fix("", "DLA-9-1", "1.0-1+deb12u1")], []).missing
        assert (missing.cve_id, missing.advisories) == ("", ("DLA-9-1",))

    def test_an_unparsable_version_is_not_guessed(self) -> None:
        verdict = judge("dpkg", "not a version", [fix("CVE-2026-1", "DSA-1-1", "1.0-2")], [])
        assert verdict.missing == [] and "not a valid dpkg version" in verdict.unparsed

    def test_an_unparsable_fixed_version_is_skipped(self) -> None:
        rows = [fix("CVE-2026-1", "DSA-1-1", "bogus fixed")]
        assert judge("dpkg", "1.0-1", rows, []).missing == []


@pytest.mark.parametrize(
    ("os_id", "version", "key"),
    [
        ("debian", "12", "debian:12"),
        ("debian", "", None),  # testing and unstable have no VERSION_ID
        ("ubuntu", "24.04", "ubuntu:24.04"),
        ("alpine", "3.20.10", "alpine:3.20"),
        ("alpine", "3.17", "alpine:3.17"),
        ("rocky", "9.6", "rocky:9"),
        ("almalinux", "8.10", "almalinux:8"),
        ("rhel", "10.3", "rhel:10"),
        ("rhel", "9", "rhel:9"),
        ("ol", "9.4", None),  # Oracle Linux: no advisory data
        ("centos", "9", None),
        ("raspbian", "12", None),
    ],
)
def test_release_key(os_id: str, version: str, key: str | None) -> None:
    assert release_key(OsRelease(os_id, version, "", (), "")) == key


@pytest.mark.parametrize(
    ("release", "source", "mapped"),
    [
        ("debian:12", "linux-signed-amd64", "linux"),
        ("debian:12", "linux", "linux"),
        ("ubuntu:24.04", "linux-signed", "linux"),
        ("ubuntu:24.04", "linux-signed-hwe-6.11", "linux-hwe-6.11"),
        ("ubuntu:24.04", "openssl", "openssl"),
        ("alpine:3.20", "linux-signed-x", "linux-signed-x"),
    ],
)
def test_signed_kernel_sources_are_mapped(release: str, source: str, mapped: str) -> None:
    assert advisory_package(release, source) == mapped


def inventory(
    packages: list[Package], os: OsRelease = BOOKWORM, kernel: str = "6.1.0-28-amd64"
) -> SshHostResult:
    return SshHostResult(
        host="10.0.0.5",
        status="ok",
        os=os,
        kernel=Kernel("Linux", kernel, "x86_64"),
        package_format="dpkg",
        packages=packages,
        commands=[CommandRun("dpkg", exit_status=0)],
    )


def store(
    db: VulnDb, *fixes: DistroFix, open_cves: dict[tuple[str, str], list[str]] | None = None
) -> None:
    with db.transaction():
        db.replace_distro("debian:", fixes, open_cves or {})
        db.replace_distro("ubuntu:", fixes, {})


KERNEL_DSA = DistroFix("debian:12", "linux", "CVE-2026-9", "DSA-9-1", "advisory", "6.1.123-1")
IMAGE = Package(
    "linux-image-6.1.0-28-amd64", "6.1.119-1", "amd64", "linux-signed-amd64", "6.1.119+1"
)
NEWER_IMAGE = Package(
    "linux-image-6.1.0-31-amd64", "6.1.128-1", "amd64", "linux-signed-amd64", "6.1.128+1"
)
LIBC_DEV = Package("linux-libc-dev", "6.1.119-1", "amd64", "linux", "6.1.119-1")


class TestHost:
    def test_package_finding(self, tmp_path: Path) -> None:
        db = VulnDb(tmp_path / "v.sqlite")
        store(
            db,
            fix("CVE-2026-1", "DSA-1-1", "3.0.15-1~deb12u1"),
            fix("CVE-2026-5", "DSA-5-1", "3.0.17-1~deb12u1"),
            open_cves={("debian:12", "openssl"): ["CVE-2026-7"]},
        )
        with db.transaction():
            db.upsert_cves(
                "cvelist",
                [CveRecord("CVE-2026-5", metrics=(Metric("cna:x", "3.1", "CVSS:3.1/AV:N", 9.8),))],
            )
            db.replace_kev([KevEntry("CVE-2026-1", "2026-11-01")])
        result = inventory(
            [
                Package("openssl", "3.0.11-1~deb12u2", "amd64", "openssl", "3.0.11-1~deb12u2"),
                Package("libssl3", "3.0.11-1~deb12u2+b1", "amd64", "openssl", "3.0.11-1~deb12u2"),
            ]
        )
        match = host_findings(db, result, NOW)
        (finding,) = match.findings
        assert finding.plugin_id == PACKAGE_PLUGIN_ID
        assert finding.port is None and finding.via == "ssh:dpkg"
        assert finding.title == (
            "Security updates missing: openssl (installed 3.0.11-1~deb12u2,"
            " fixed in 3.0.17-1~deb12u1)"
        )
        assert finding.cve == ("CVE-2026-1", "CVE-2026-5")
        assert (finding.severity, finding.kev, finding.confidence) == (
            Severity.CRITICAL,
            True,
            Confidence.CONFIRMED,
        )
        assert "DSA-1-1, DSA-5-1" in finding.evidence.summary
        assert "libssl3 3.0.11-1~deb12u2+b1" in finding.evidence.excerpt
        assert "apt-get install --only-upgrade libssl3 openssl" in finding.remediation
        assert match.record() | {"notes": []} == {
            "release": "debian:12",
            "data": True,
            "packages_matched": 1,
            "packages_missing_updates": 1,
            "no_fix_cves": 1,
            "kernel": "",
            "kernel_source": "",
            "kernel_sources": [],
            "module_packages": 0,
            "modules_not_checked": 0,
            "unchecked_sources": [],
            "upstream_fixes": None,
            "eol_checked": False,  # no endoflife.date data here
            "named_sources": ["openssl"],
            "notes": [],
        }
        # The id is stable per host and source package.
        again = host_findings(db, result, NOW).findings[0]
        assert again.id == finding.id

    def test_running_kernel_is_matched_and_a_reboot_is_pending(self, tmp_path: Path) -> None:
        db = VulnDb(tmp_path / "v.sqlite")
        store(db, KERNEL_DSA)
        match = host_findings(db, inventory([IMAGE, NEWER_IMAGE, LIBC_DEV]), NOW)
        kernel, reboot = match.findings
        assert kernel.plugin_id == PACKAGE_PLUGIN_ID and "linux" in kernel.title
        assert "6.1.119-1" in kernel.title  # the binary version, not linux-signed's
        assert "reboot" in kernel.remediation
        assert reboot.plugin_id == REBOOT_PLUGIN_ID
        assert reboot.title == "Reboot pending: kernel 6.1.128-1 installed, 6.1.119-1 running"
        assert reboot.cve == ("CVE-2026-9",)
        assert match.kernel == "linux-image-6.1.0-28-amd64 6.1.119-1"
        assert match.packages_matched == 1  # linux-libc-dev was not matched on its own

    def test_running_the_newest_kernel(self, tmp_path: Path) -> None:
        db = VulnDb(tmp_path / "v.sqlite")
        store(db, KERNEL_DSA)
        running = inventory([IMAGE, NEWER_IMAGE], kernel="6.1.0-31-amd64")
        assert host_findings(db, running, NOW).findings == []

    def test_reboot_without_kernel_advisories_is_low(self, tmp_path: Path) -> None:
        db = VulnDb(tmp_path / "v.sqlite")
        store(db, fix("CVE-2026-1", "DSA-1-1", "1.0-2"))
        (reboot,) = host_findings(db, inventory([IMAGE, NEWER_IMAGE]), NOW).findings
        assert (reboot.plugin_id, reboot.severity) == (REBOOT_PLUGIN_ID, Severity.LOW)

    def test_in_a_container_kernel_sources_are_not_matched(self, tmp_path: Path) -> None:
        db = VulnDb(tmp_path / "v.sqlite")
        store(db, KERNEL_DSA)
        match = host_findings(
            db, inventory([LIBC_DEV], kernel="6.6.87.2-microsoft-standard-WSL2"), NOW
        )
        assert match.findings == []
        assert match.notes == [
            "kernel not matched: no installed package for the running kernel"
            " 6.6.87.2-microsoft-standard-WSL2"
        ]

    def test_ubuntu_signed_kernel(self, tmp_path: Path) -> None:
        db = VulnDb(tmp_path / "v.sqlite")
        row = DistroFix(
            "ubuntu:24.04", "linux", "CVE-2026-8", "USN-8-1", "advisory", "6.8.0-160.160"
        )
        with db.transaction():
            db.replace_distro("ubuntu:", [row], {})
        image = Package(
            "linux-image-6.8.0-155-generic",
            "6.8.0-155.155",
            "amd64",
            "linux-signed",
            "6.8.0-155.155",
        )
        result = inventory([image], os=NOBLE, kernel="6.8.0-155-generic")
        (finding,) = host_findings(db, result, NOW).findings
        assert finding.cve == ("CVE-2026-8",)

    @pytest.mark.parametrize(
        ("change", "note"),
        [
            ({"os": OsRelease("ol", "9.4", "", ("fedora",), "")}, "no distribution advisories"),
            ({"commands": [CommandRun("dpkg", exit_status=0, truncated=True)]}, "incomplete"),
            ({"os": OsRelease("debian", "11", "", (), "")}, "no advisory data for debian:11"),
        ],
    )
    def test_no_matching_and_why(
        self, tmp_path: Path, change: dict[str, object], note: str
    ) -> None:
        db = VulnDb(tmp_path / "v.sqlite")
        store(db, fix("CVE-2026-1", "DSA-1-1", "9.0-1"))
        result = inventory([Package("openssl", "1.0-1", "amd64", "openssl", "1.0-1")])
        for key, value in change.items():
            setattr(result, key, value)
        match = host_findings(db, result, NOW)
        assert [f for f in match.findings if f.plugin_id == PACKAGE_PLUGIN_ID] == []
        assert note in match.notes[0]

    def test_not_logged_in_gives_nothing(self, tmp_path: Path) -> None:
        db = VulnDb(tmp_path / "v.sqlite")
        result = inventory([])
        result.status = "auth_failed"
        assert host_findings(db, result, NOW).findings == []

    def test_unparsable_installed_version_is_a_possible_finding(self, tmp_path: Path) -> None:
        db = VulnDb(tmp_path / "v.sqlite")
        store(db, fix("CVE-2026-1", "DSA-1-1", "9.0-1"))
        result = inventory([Package("openssl", "x:1", "amd64", "openssl", "x:1")])
        (finding,) = host_findings(db, result, NOW).findings
        assert (finding.confidence, finding.severity) == (Confidence.POSSIBLE, Severity.UNRATED)


def eol(db: VulnDb, *names: str) -> None:
    products = []
    for name in names:
        doc = json.loads((FIXTURES / "vulndb" / "eol" / f"product_{name}.json").read_text("utf-8"))
        dump = {"schema_version": "1.2.1", "total": 1, "result": [doc["result"]]}
        products += parse_dump(json.dumps(dump).encode())[0]
    with db.transaction():
        db.replace_eol(products)


@pytest.mark.parametrize(
    ("os", "title"),
    [
        (
            OsRelease("debian", "10", "buster", (), "Debian GNU/Linux 10"),
            "Debian 10 is end-of-life",
        ),
        (
            OsRelease("alpine", "3.17.0", "", (), "Alpine Linux v3.17"),
            "Alpine Linux 3.17 is end-of-life",
        ),
        (
            OsRelease("ubuntu", "20.04", "focal", (), "Ubuntu 20.04.6 LTS"),
            "Ubuntu 20.04 is end-of-life",
        ),
    ],
)
def test_os_eol(tmp_path: Path, os: OsRelease, title: str) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    eol(db, "debian", "ubuntu", "alpine-linux")
    (finding,) = host_findings(db, inventory([], os=os), NOW).findings
    assert finding.plugin_id == OS_EOL_PLUGIN_ID and finding.title.startswith(title.split(" is")[0])
    assert finding.title == title
    assert (finding.severity, finding.confidence, finding.via) == (
        Severity.HIGH,
        Confidence.CONFIRMED,
        "ssh:os-release",
    )


def test_supported_releases_are_not_eol(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    eol(db, "debian", "ubuntu", "alpine-linux")
    for os in (BOOKWORM, NOBLE, OsRelease("alpine", "3.22.1", "", (), "")):
        assert host_findings(db, inventory([], os=os), NOW).findings == []


RPM_EOL = ("rhel", "rocky-linux", "almalinux", "centos", "centos-stream")
# os-release fields as the stock images give them (2026-12-08): CentOS Stream and
# CentOS Linux share ID=centos and VERSION_ID; only NAME differs.
STREAM_8 = OsRelease("centos", "8", "", ("rhel", "fedora"), "CentOS Stream 8", "CentOS Stream")
STREAM_9 = OsRelease("centos", "9", "", ("rhel", "fedora"), "CentOS Stream 9", "CentOS Stream")
CENTOS_7 = OsRelease("centos", "7", "", ("rhel", "fedora"), "CentOS Linux 7 (Core)", "CentOS Linux")


@pytest.mark.parametrize(
    ("os", "title", "since"),
    [
        (
            OsRelease("rhel", "7.9", "", ("fedora",), "Red Hat Enterprise Linux Server 7.9"),
            "Red Hat Enterprise Linux 7 is end-of-life",
            "2024-06-30",
        ),
        (CENTOS_7, "CentOS 7 is end-of-life", "2024-06-30"),
        # Stream 8 ended on its own date, not CentOS Linux 8's (2021-12-31).
        (STREAM_8, "CentOS Stream 8 is end-of-life", "2024-05-31"),
        # A record from before NAME was kept: PRETTY_NAME decides.
        (
            OsRelease("centos", "8", "", ("rhel", "fedora"), "CentOS Stream 8"),
            "CentOS Stream 8 is end-of-life",
            "2024-05-31",
        ),
    ],
)
def test_os_eol_rhel_family(tmp_path: Path, os: OsRelease, title: str, since: str) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    eol(db, *RPM_EOL)
    (finding,) = host_findings(db, inventory([], os=os), NOW).findings
    assert (finding.plugin_id, finding.title) == (OS_EOL_PLUGIN_ID, title)
    assert f"since {since}" in finding.description


def test_supported_rhel_family_releases_are_not_eol(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    eol(db, *RPM_EOL)
    for os in (
        OsRelease("rhel", "9.9", "", ("fedora",), "", "Red Hat Enterprise Linux"),
        OsRelease("rocky", "9.0", "", ("rhel", "centos", "fedora"), "", "Rocky Linux"),
        OsRelease("almalinux", "8.10", "", ("rhel", "centos", "fedora"), "", "AlmaLinux"),
        STREAM_9,  # until 2027-05-31; as CentOS Linux it would have had no cycle at all
    ):
        assert host_findings(db, inventory([], os=os), NOW).findings == [], os


def test_centos_stream_is_its_own_product() -> None:
    assert eol_product_name(STREAM_9) == "centos-stream"
    assert eol_product_name(CENTOS_7) == "centos"
    assert eol_product_name(OsRelease("rocky", "9.9", "", (), "")) == "rocky-linux"


# -- recorded data: a slice of each export for the S1 inventory fixtures ------------


@pytest.fixture(scope="module")
def sliced(tmp_path_factory: pytest.TempPathFactory) -> VulnDb:
    path = tmp_path_factory.mktemp("slice")
    index = b"2026-12-06T17:00:00Z,X-1\n"
    client = FakeSyncClient(
        {
            OSV_BASE + "Debian/modified_id.csv": index,
            OSV_BASE + "Debian/all.zip": (DISTRO / "debian12-slice.zip").read_bytes(),
            OSV_BASE + "Alpine/modified_id.csv": index,
            OSV_BASE + "Alpine/all.zip": (DISTRO / "alpine-slice.zip").read_bytes(),
            UBUNTU_URL: (DISTRO / "ubuntu2404-slice.tar.xz").read_bytes(),
        }
    )
    db = VulnDb(path / "v.sqlite")
    for source in (DebianSource(), AlpineSource(), UbuntuSource()):
        source.sync(client, db, path / source.name, lambda line: None)
    return db


def recorded(name: str) -> SshHostResult:
    folder = FIXTURES / "ssh" / name
    os = parse_os_release((folder / "os-release").read_text("utf-8"))
    assert os is not None
    fmt = package_format(os)
    assert fmt is not None
    return SshHostResult(
        host="10.0.0.9",
        status="ok",
        os=os,
        package_format=fmt,
        packages=PARSERS[fmt]((folder / "packages").read_text("utf-8")),
        commands=[CommandRun(fmt, exit_status=0)],
    )


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        (
            "debian12",
            {
                "libzstd": ("1.5.4+dfsg2-5", "1.5.4+dfsg2-5+deb12u1", "DLA-4946-1"),
                "pam": ("1.5.2-6+deb12u2", "1.5.2-6+deb12u3", "DLA-4941-1"),
                "zlib": ("1:1.2.13.dfsg-1", "1:1.2.13.dfsg-1+deb12u1", "DLA-4951-1"),
            },
        ),
        ("alpine320", {"musl": ("1.2.5-r3", "1.2.5-r4", "ALPINE-CVE-2026-107891")}),
        (
            "ubuntu2404",
            {
                "openssl": ("3.0.13-0ubuntu3.16", "3.0.13-0ubuntu3.18", "USN-9466-1"),
                "util-linux": ("2.39.3-9ubuntu6.6", "2.39.3-9ubuntu6.7", "USN-9444-1"),
            },
        ),
    ],
)
def test_recorded_inventories(
    sliced: VulnDb, name: str, expected: dict[str, tuple[str, str, str]]
) -> None:
    match = host_findings(sliced, recorded(name), NOW)
    found = {}
    for finding in match.findings:
        source = finding.title.split(": ", 1)[1].split(" (", 1)[0]
        found[source] = finding
    assert sorted(found) == sorted(expected)
    for source, (installed, fixed, advisory) in expected.items():
        assert f"(installed {installed}, fixed in {fixed})" in found[source].title
        assert advisory in found[source].evidence.summary
    assert match.data and match.packages_matched > 5


def test_os_release_keeps_name() -> None:
    text = 'NAME="CentOS Stream"\nID="centos"\nVERSION_ID="9"\nPRETTY_NAME="CentOS Stream 9"\n'
    os = parse_os_release(text)
    assert os is not None and os.name == "CentOS Stream"
    assert os.record()["name"] == "CentOS Stream"
