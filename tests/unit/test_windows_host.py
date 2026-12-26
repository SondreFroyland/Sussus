"""The end of support of a Windows host that Sussus logged in to (matching/windows_host.py),
judged on endoflife.date's real records (tests/fixtures/vulndb/windows, fetched 2026-12-07)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import Confidence, Finding, Severity
from sussus.matching.distro import HostMatch
from sussus.matching.windows import RELEASES, windows_findings
from sussus.matching.windows_host import (
    CHANNEL_RELEASES,
    EDITIONS,
    host_findings,
    host_name,
    host_release,
    same_windows,
    support_cycles,
)
from sussus.plugins.api import Component
from sussus.scan.runner import ScanSummary
from sussus.service.scan import finalize_findings
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.ssh.windows import WindowsInfo
from sussus.store.db import EngagementStore
from sussus.vulndb.db import VulnDb
from sussus.vulndb.sources.eol import parse_dump

FIXTURES = Path(__file__).parents[1] / "fixtures" / "vulndb" / "windows"
NOW = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
ADDRESS = "192.0.2.10"


@pytest.fixture(scope="module")
def db(tmp_path_factory: pytest.TempPathFactory) -> Iterator[VulnDb]:
    products = [
        json.loads((FIXTURES / name).read_text("utf-8"))["result"]
        for name in ("eol-windows-server.json", "eol-windows.json")
    ]
    parsed, _, _, _ = parse_dump(
        json.dumps({"schema_version": "1.2.0", "total": 2, "result": products}).encode()
    )
    with VulnDb(tmp_path_factory.mktemp("vulndb") / "v.sqlite") as database:
        with database.transaction():
            database.replace_eol(parsed)
        yield database


def logged_in(build: int, kind: str | None, edition: str | None) -> SshHostResult:
    info = WindowsInfo(build, 1000, kind, edition, ())
    commands = [CommandRun(f"win-{c}", 0) for c in ("build", "ubr", "type", "edition")]
    return SshHostResult(ADDRESS, "ok", platform="windows", windows=info, commands=commands)


def judge(db: VulnDb, build: int, kind: str | None, edition: str | None) -> HostMatch:
    return host_findings(db, logged_in(build, kind, edition), NOW)


@pytest.mark.parametrize(
    ("build", "kind", "edition", "title", "since"),
    [
        # Windows 11 24H2 ended for Home and Pro, not for Enterprise or LTSC.
        (26100, "Client", "Professional", "Windows 11 version 24H2 Pro", "2026-10-13"),
        (26100, "Client", "Core", "Windows 11 version 24H2 Home", "2026-10-13"),
        (26100, "Client", "Enterprise", "", ""),
        (26100, "Client", "EnterpriseS", "", ""),
        (26100, "Client", "IoTEnterpriseS", "", ""),
        (26100, "Server", "ServerDatacenter", "", ""),
        # The same build: Windows 10 21H2 has ended, its LTSC and Windows Server 2019 have not.
        (19044, "Client", "Enterprise", "Windows 10 version 21H2 Enterprise", "2024-06-11"),
        (19044, "Client", "EnterpriseS", "", ""),
        (17763, "Client", "EnterpriseS", "", ""),
        (17763, "Server Core", "ServerStandard", "", ""),
        # One date for every edition.
        (19045, "Client", "Professional", "Windows 10 version 22H2 Pro", "2025-10-14"),
        # No LTS cycle of its own for IoT: the date of Enterprise LTSC, passed in October.
        (14393, "Client", "IoTEnterpriseS", "Windows 10 version 1607 IoT Enterprise LTSC",
         "2026-10-13"),
        (9600, "Server", "ServerStandard", "Windows Server 2012 R2 Standard", "2023-10-10"),
        # A client for many users, whose EditionID begins with "Server".
        (26100, "Server", "ServerRdsh", "", ""),
        (22621, "Server", "ServerRdsh",
         "Windows 11 version 22H2 Enterprise multi-session", "2025-10-14"),
        # Channel releases of Windows Server, and Server 2019 on the same build as one.
        (17763, "Server Core", "ServerDatacenterACor",
         "Windows Server version 1809 Datacenter (Server Core)", "2020-11-10"),
        (17763, "Server Core", "ServerDatacenter", "", ""),
        (17763, "Server Core", "ServerHyper", "", ""),
        (19042, "Server Core", "ServerStandardACor",
         "Windows Server version 20H2 Standard (Server Core)", "2022-08-09"),
        (25398, "Server Core", "ServerDatacenter",
         "Windows Server version 23H2 Datacenter (Server Core)", "2026-05-12"),
        # An edition Sussus does not know: claimed only when every edition has ended.
        (22621, "Client", "NewEdition", "Windows 11 version 22H2 edition NewEdition",
         "2025-10-14"),
        (22621, "Client", None, "Windows 11 version 22H2", "2025-10-14"),
    ],
)  # fmt: skip
def test_the_edition_decides_the_end_date(
    db: VulnDb, build: int, kind: str, edition: str | None, title: str, since: str
) -> None:
    match = judge(db, build, kind, edition)
    assert match.eol_checked is True and match.notes == []
    if not title:
        assert match.findings == []
        return
    (found,) = match.findings
    assert found.title == f"{title} is end-of-life"
    assert found.confidence is Confidence.CONFIRMED and found.severity is Severity.HIGH
    assert (found.port, found.via, found.plugin_id) == (None, "ssh:win-build", "windows-eol")
    assert f"end-of-life since {since}" in found.evidence.summary
    network = found.model_copy(update={"via": "windows-version"})
    assert same_windows(network, found) and not same_windows(found, found)


def test_extended_updates_are_named(db: VulnDb) -> None:
    (found,) = judge(db, 19045, "Client", "Professional").findings
    assert found.description.endswith(
        "Microsoft publishes security updates for it only to customers who pay for Extended "
        "Security Updates, until 2028-10-10. Sussus did not check whether this host has them."
    )
    (found,) = judge(db, 9600, "Server", "ServerStandard").findings
    assert "Microsoft no longer publishes security updates for it. Extended Security" in (
        found.description
    )


@pytest.mark.parametrize("edition", ["NewEdition", "EnterpriseSEval", None])
@pytest.mark.parametrize(
    ("build", "name"), [(26100, "11 version 24H2"), (19044, "10 version 21H2")]
)
def test_support_that_differs_between_editions_is_not_judged_without_one(
    db: VulnDb, build: int, name: str, edition: str | None
) -> None:
    match = judge(db, build, "Client", edition)
    assert match.eol_checked is False and match.findings == []
    (note,) = match.notes
    assert note.startswith(f"Windows {name}") and "for some editions of this release" in note


@pytest.mark.parametrize(
    ("build", "version"), [(22621, "22H2"), (22631, "23H2"), (26200, "25H2"), (26300, "26H2")]
)
def test_an_edition_without_a_date_for_the_release_gets_none(
    db: VulnDb, build: int, version: str
) -> None:
    # Microsoft has no LTSC of these versions. Every edition of 22H2 and 23H2 has ended, which
    # says nothing of a host that calls itself one.
    match = judge(db, build, "Client", "EnterpriseS")
    assert match.eol_checked is False and match.findings == []
    assert match.notes == [
        f"no end-of-life data for Windows 11 version {version} Enterprise LTSC in the local"
        " database"
    ]


def test_every_client_release_has_a_date_for_home_pro_and_enterprise(db: VulnDb) -> None:
    product = db.eol_product("windows")
    assert product is not None
    for release in RELEASES:
        if release.eol_product == "windows":
            for edition in ("Core", "Professional", "Enterprise", "Education"):
                (cycle,) = support_cycles(product, release, edition)
                assert cycle.name in release.eol_cycles


def test_without_the_installation_type(db: VulnDb) -> None:
    # A build is not a release: 9600 is Windows 8.1 or Server 2012 R2, and Azure Local has
    # Windows Server's builds.
    for build in (9600, 20348):
        match = judge(db, build, None, "ServerStandard")
        assert match.eol_checked is False and match.release is None and match.findings == []
        assert match.notes == [
            f"Windows Standard, build {build}.1000: the installation type was not read, so"
            " Sussus cannot tell which release it is"
        ]
    # 17763 on a server: the edition tells Server 2019 (until 2029) from version 1809 (2020).
    match = judge(db, 17763, "Server Core", None)
    assert match.eol_checked is False and match.release is None
    assert match.notes == [
        "Windows (Server Core), build 17763.1000: the edition was not read, so Sussus cannot"
        " tell which release it is"
    ]
    # 25398: version 23H2, whose support ended, or Azure Local with other dates.
    match = judge(db, 25398, "Server Core", None)
    assert match.eol_checked is False and match.release is None and match.findings == []
    assert "the edition was not read" in match.notes[0]
    # No other product has the older channel releases' builds.
    (found,) = judge(db, 17134, "Server Core", None).findings
    assert found.title == "Windows Server version 1803 (Server Core) is end-of-life"


@pytest.mark.parametrize(
    ("build", "kind", "note"),
    [
        (25399, "Server Core", "Windows edition X (Server Core), build 25399.1000"),
        (20348, "Nano Server", "Windows edition X (Nano Server), build 20348.1000"),
        (25399, None, "Windows edition X, build 25399.1000"),
        (26100, "Appliance", "Windows edition X (Appliance), build 26100.1000"),
    ],
)
def test_an_unknown_release_is_not_judged(
    db: VulnDb, build: int, kind: str | None, note: str
) -> None:
    match = judge(db, build, kind, "X")
    assert match.eol_checked is False and match.findings == [] and match.release is None
    assert match.notes == [f"{note}: not a Windows release Sussus knows"]


def test_azure_local_is_not_judged_as_windows_server(db: VulnDb) -> None:
    match = judge(db, 25398, "Server Core", "ServerAzureStackHCICor")
    assert match.eol_checked is False and match.findings == []


def test_every_channel_release_has_a_cycle(db: VulnDb) -> None:
    product = db.eol_product("windows-server")
    assert product is not None
    known = {c.name for c in product.releases}
    assert {c for r in CHANNEL_RELEASES for c in r.eol_cycles} <= known


def test_without_end_of_life_data_nothing_is_judged(tmp_path: Path) -> None:
    with VulnDb(tmp_path / "empty.sqlite") as empty:
        match = judge(empty, 9600, "Server", "ServerStandard")
    assert match.eol_checked is False and match.findings == []
    assert match.notes == [
        "no end-of-life data for Windows Server 2012 R2 Standard in the local database"
    ]


def test_every_build_names_one_release_per_installation_type() -> None:
    for release in (*RELEASES, *CHANNEL_RELEASES):
        kind = "Client" if release.family == "client" else "Server"
        edition = "ServerDatacenterACor" if release in CHANNEL_RELEASES else "X"
        for build in release.builds:
            info = WindowsInfo(int(build.rsplit(".", 1)[-1]), 1, kind, edition)
            assert host_release(info) is release, release.key


def test_names() -> None:
    assert host_name(WindowsInfo(20348, 6019, "Server Core", "ServerStandard")) == (
        "Windows Server 2022 Standard (Server Core), build 20348.6019"
    )
    assert all(e.name and e.name.isprintable() for e in EDITIONS.values())


# -- the login and the network ----------------------------------------------------------


def network_eol(db: VulnDb, version: str) -> Finding:
    """The network's finding, as the check engine stores it."""
    target = Host(address=ADDRESS, services=(Service(port=445, name="microsoft-ds"),))
    part = Component("windows", "windows", version, "the NTLM challenge")
    (found,) = [
        f
        for f in windows_findings(db, target, target.services[0], part, NOW)
        if f.plugin_id == "windows-eol"
    ]
    return found.model_copy(update={"via": "windows-version"})


def finalized(
    db: VulnDb, tmp_path: Path, stored: list[Finding], result: SshHostResult
) -> tuple[list[Finding], dict[str, Any]]:
    path = tmp_path / "e.sqlite"
    store = EngagementStore(path)
    scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    store.save_findings(scan, stored)
    store.save_ssh_host(scan, result.host, result.record())
    summary = ScanSummary(scan_id=scan, status="completed", engine="c", hosts=[])
    outcome = finalize_findings(summary, scan, path, db.path)
    assert outcome.error is None
    # Finalizing again (a resumed scan) changes nothing.
    assert {f.id for f in finalize_findings(summary, scan, path, db.path).findings} == {
        f.id for f in outcome.findings
    }
    (record,) = store.ssh_hosts(scan)
    store.close()
    return outcome.findings, record


def test_the_login_replaces_the_networks_finding(db: VulnDb, tmp_path: Path) -> None:
    network = network_eol(db, "6.3.9600")
    assert network.port == 445
    findings, record = finalized(
        db, tmp_path, [network], logged_in(9600, "Server", "ServerStandard")
    )
    (found,) = findings
    assert (found.port, found.via) == (None, "ssh:win-build")
    assert record["matching"]["eol_checked"] is True
    assert record["matching"]["release"] == "windows:server-2012-r2"


@pytest.mark.parametrize(
    ("edition", "build", "left"),
    [("Professional", 19045, ["Windows 10 version 22H2 Pro is end-of-life"]),
     ("EnterpriseS", 19044, [])],
)  # fmt: skip
def test_versions_that_share_files_are_one_machine(
    db: VulnDb, tmp_path: Path, edition: str, build: int, left: list[str]
) -> None:
    """Windows 10 22H2 and 21H2 LTSC can show build 19041 over the network, which reads as
    version 2004, ended in 2021. LTSC 2021 is supported: the network's finding is wrong."""
    network = network_eol(db, "10.0.19041")
    findings, record = finalized(db, tmp_path, [network], logged_in(build, "Client", edition))
    assert [f.title for f in findings] == left
    assert record["matching"]["notes"] == [] and record["matching"]["eol_checked"] is True


def test_the_id_does_not_depend_on_the_edition(db: VulnDb) -> None:
    """Every edition of 22621 has ended: a scan that could not read the edition, and an
    accepted risk, still meet the same finding."""
    ids = {
        judge(db, 22621, "Client", edition).findings[0].id
        for edition in ("Professional", "Enterprise", "NewEdition", None)
    }
    assert len(ids) == 1
    assert judge(db, 19045, "Client", "Professional").findings[0].id not in ids


def test_an_unknown_edition_still_says_which_version_it_is(db: VulnDb, tmp_path: Path) -> None:
    result = logged_in(19044, "Client", "NewEdition")
    findings, record = finalized(db, tmp_path, [network_eol(db, "10.0.19041")], result)
    assert findings == [] and record["matching"]["eol_checked"] is False
    (note,) = record["matching"]["notes"]
    assert "for some editions of this release" in note


def test_another_machine_behind_the_ssh_port_keeps_both(db: VulnDb, tmp_path: Path) -> None:
    findings, record = finalized(
        db,
        tmp_path,
        [network_eol(db, "6.3.9600")],
        logged_in(26100, "Client", "Professional"),
    )
    assert {(f.port, f.title.split(" is ")[0]) for f in findings} == {
        (445, "Windows Server 2012 R2 (LTSC)"),
        (None, "Windows 11 version 24H2 Pro"),
    }
    assert record["matching"]["notes"] == [
        "port 445 shows Windows build 9600, the login build 26100: the SSH port may lead to"
        " another machine"
    ]


def test_a_login_that_could_not_judge_leaves_the_networks_finding(
    db: VulnDb, tmp_path: Path
) -> None:
    network = network_eol(db, "6.3.9600")
    result = logged_in(9600, None, None)
    findings, record = finalized(db, tmp_path, [network], result)
    assert [f.id for f in findings] == [network.id]
    assert record["matching"]["eol_checked"] is False
