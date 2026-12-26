"""What a logged-in Windows host lacks (matching/windows_missing.py, windows_openssh.py), on
cut copies of Microsoft's own rows (tests/fixtures/vulndb/msrc) and real KEV, CVE and
endoflife.date records (tests/fixtures/vulndb/windows). EPSS scores and the KEV entries of
December 2026 are constructed."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import Confidence, Evidence, Finding, Severity
from sussus.matching.distro import HostMatch
from sussus.matching.windows import (
    KEV_OTHER_PLUGIN_ID,
    KEV_PLUGIN_ID,
    other_parts,
    windows_findings,
    without_answered,
)
from sussus.matching.windows_missing import (
    DOTNET_PLUGIN_ID,
    UPDATE_PLUGIN_ID,
    HostUpdates,
    MsrcData,
    answer_guesses,
    windows_match,
)
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.matching.windows_openssh import openssh_findings, openssh_runs
from sussus.plugins.api import Component
from sussus.scan.runner import ScanSummary
from sussus.service.scan import finalize_findings
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.ssh.windows import WindowsInfo
from sussus.store.db import EngagementStore
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import KevEntry
from sussus.vulndb.sources.cvelist import parse_record
from sussus.vulndb.sources.eol import parse_dump
from sussus.vulndb.sources.kev import parse_catalog
from sussus.vulndb.sources.msrc import parse_document
from sussus.vulndb.sources.nvd import parse_cve

FIXTURES = Path(__file__).parents[1] / "fixtures" / "vulndb"
WINDOWS = FIXTURES / "windows"
NOW = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
ADDRESS = "192.0.2.10"
SMB = Service(port=445, name="microsoft-ds")
# Exploited, and fixed in December 2026: two in Windows, one in .NET Framework.
EXPLOITED = ("CVE-2026-105519", "CVE-2026-145705")
EXPLOITED_DOTNET = "CVE-2026-142748"
HIGH_EPSS = "CVE-2026-125570"  # OpenSSH for Windows

ROLLUP = "Package_for_RollupFix~31bf3856ad364e35~amd64~~{}.1.1"
HOTPATCH = "Package_for_HotpatchFix_{1}~31bf3856ad364e35~amd64~~{0}.{1}.1.16"
DOTNET = "Package_for_DotNetRollup~31bf3856ad364e35~amd64~~10.0.{}.1"
DOTNET_481 = "Package_for_DotNetRollup_481~31bf3856ad364e35~amd64~~10.0.{}.1"


def _load(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((WINDOWS / name).read_text("utf-8"))
    return data


def fill(database: VulnDb, *, msrc: bool = True) -> None:
    with database.transaction():
        records = [parse_record(_load(p.name)) for p in sorted(WINDOWS.glob("cvelist-*.json"))]
        database.upsert_cves("cvelist", [r for r in records if r])
        nvd = [parse_cve(_load(p.name)["vulnerabilities"][0]) for p in WINDOWS.glob("nvd-*")]
        database.upsert_cves("nvd", [r for r in nvd if r])
        kev, _, _ = parse_catalog((WINDOWS / "kev.trimmed.json").read_bytes())
        december = [
            KevEntry(c, "2026-12-09", vendor_project="Microsoft")
            for c in (*EXPLOITED, EXPLOITED_DOTNET)
        ]
        database.replace_kev([*kev, *december])
        database.set_sync_state("kev", cursor={}, records=1)
        database.replace_epss([(HIGH_EPSS, 0.6, 0.98), (EXPLOITED[1], 0.2, 0.9)])
        products = [_load(f"eol-{n}.json")["result"] for n in ("windows-server", "windows")]
        dump = {"schema_version": "1.2.0", "total": 2, "result": products}
        parsed, _, _, _ = parse_dump(json.dumps(dump).encode())
        database.replace_eol(parsed)
        if msrc:
            for path in sorted((FIXTURES / "msrc").glob("*-*.json")):
                fixes = parse_document(path.stem, path.read_bytes()).fixes
                database.replace_windows_fixes(path.stem, fixes)
            database.set_sync_state("msrc", cursor={}, records=1)


@pytest.fixture(scope="module")
def db(tmp_path_factory: pytest.TempPathFactory) -> Iterator[VulnDb]:
    with VulnDb(tmp_path_factory.mktemp("vulndb") / "v.sqlite") as database:
        fill(database)
        yield database


def login(
    build: int = 20348,
    revision: int | None = 6019,
    packages: tuple[str, ...] | None = None,
    *,
    kind: str = "Server",
    edition: str = "ServerDatacenter",
    **changes: Any,
) -> SshHostResult:
    if packages is None:
        packages = (ROLLUP.format(f"{build}.{revision}"),)
    info = WindowsInfo(build, revision, kind, edition, packages, openssh_packages=("OpenSSH",))
    for key, value in changes.items():
        setattr(info, key, value)
    ids = ("build", "ubr", "type", "edition", "packages", "dotnet", "openssh", "restart")
    commands = [CommandRun(f"win-{c}", 0) for c in ids]
    return SshHostResult(ADDRESS, "ok", platform="windows", windows=info, commands=commands)


def match(db: VulnDb, result: SshHostResult) -> tuple[HostMatch, HostUpdates | None]:
    return windows_match(MsrcData(db), result, NOW)


def found(matched: HostMatch, plugin: str = UPDATE_PLUGIN_ID) -> Finding | None:
    return next((f for f in matched.findings if f.plugin_id == plugin), None)


# -- Windows' own updates --------------------------------------------------------------


def test_a_server_one_month_behind(db: VulnDb) -> None:
    matched, _ = match(db, login(revision=5870))
    finding = found(matched)
    assert finding is not None and matched.updates is not None
    assert finding.title == (
        "Windows security updates after November 2026 are missing (build 20348.5870)"
    )
    # Exploited ones first (by EPSS), then the rest by EPSS: a report shows the first.
    assert finding.cve[:3] == (EXPLOITED[1], EXPLOITED[0], HIGH_EPSS)
    assert (finding.kev, finding.epss) == (True, 0.6)
    assert (finding.confidence, finding.port) == (Confidence.CONFIRMED, None)
    assert finding.via == "ssh:win-build"
    assert finding.description.startswith(
        "Windows Server 2022 Datacenter has the updates up to November 2026. "
        f"{len(finding.cve)} CVEs are fixed in later updates, 2 of them exploited in the wild"
        f" (CISA KEV): {EXPLOITED[1]}, {EXPLOITED[0]}."
    )
    assert finding.remediation == (
        "Run Windows Update until it offers nothing more, and restart. At least KB5143584 (build"
        " 20348.6019) is needed."
    )
    assert [r.url for r in finding.references] == ["https://support.microsoft.com/help/5143584"]
    assert ".NET" not in finding.title and EXPLOITED_DOTNET not in finding.cve
    assert matched.updates | {"undecided": []} == {
        "checked": True,
        "reason": "",
        "data_month": "2026-12",
        "kind": "ordinary",
        "baseline": None,
        "month": "2026-11",
        "missing": len(finding.cve),
        "exploited": 2,
        "undecided": [],
        "waiting": None,
        "older_not_counted": False,
    }
    assert matched.data is True


def test_the_finding_is_another_one_when_more_of_it_is_exploited(db: VulnDb) -> None:
    first, _ = match(db, login(revision=5870))
    with db.transaction():
        old = db.kev(EXPLOITED[0])
        assert old is not None
        db.replace_kev([KevEntry(EXPLOITED[0], "2026-12-09", vendor_project="Microsoft")])
    try:
        fewer, _ = match(db, login(revision=5870))
    finally:
        with db.transaction():
            fill_kev(db)
    a, b = found(first), found(fewer)
    assert a is not None and b is not None
    assert a.id != b.id and len(a.cve) == len(b.cve)
    later, _ = match(db, login(revision=5761))
    c = found(later)
    assert c is not None and c.id != a.id


def fill_kev(db: VulnDb) -> None:
    kev, _, _ = parse_catalog((WINDOWS / "kev.trimmed.json").read_bytes())
    december = (*EXPLOITED, EXPLOITED_DOTNET)
    db.replace_kev(
        [*kev, *(KevEntry(c, "2026-12-09", vendor_project="Microsoft") for c in december)]
    )


def test_an_updated_server_has_no_finding_and_says_how_new_the_data_is(db: VulnDb) -> None:
    matched, _ = match(db, login())
    assert matched.findings == [] and matched.updates is not None
    assert (matched.updates["missing"], matched.updates["data_month"]) == (0, "2026-12")
    assert matched.updates["month"] == "2026-12"


def test_a_host_older_than_the_data(db: VulnDb) -> None:
    matched, _ = match(db, login(revision=2))
    finding = found(matched)
    assert finding is not None and matched.updates is not None
    assert finding.title == "Windows security updates are missing (build 20348.2)"
    assert matched.updates["older_not_counted"] is True
    assert "fixes from before that are not counted" in finding.description


def test_hotpatched_hosts(db: VulnDb) -> None:
    def server(revision: int, baseline: int, *more: str) -> tuple[Finding | None, HostMatch]:
        packages = (HOTPATCH.format(26100, revision), ROLLUP.format(f"26100.{baseline}"), *more)
        matched, _ = match(db, login(26100, revision, packages))
        return found(matched), matched

    finding, matched = server(33922, 33650)
    assert finding is None and matched.updates is not None
    assert (matched.updates["kind"], matched.updates["baseline"]) == ("hotpatch", 33650)
    # PowerShell's separate updates: never called installed, never counted as missing.
    kbs = {kb for u in matched.updates["undecided"] if u["why"] == "separate" for kb in u["kbs"]}
    assert kbs == {"5135386", "5141821"}

    # One hotpatch behind, on the newest baseline: a hotpatch is enough.
    behind = next(
        m.revision for m in _line(db).hotpatches if m.revision > 33650 and m.month == "2026-11"
    )
    finding, _ = server(behind, 33650)
    assert finding is not None and finding.confidence is Confidence.PROBABLE
    assert "At least the hotpatch KB" in finding.remediation
    assert "restart" not in finding.remediation
    # On an older baseline, the newest one comes first and needs a restart.
    finding, _ = server(33222, 33158)
    assert finding is not None
    assert finding.remediation.startswith(
        "The host takes hotpatches on top of build 26100.33158. Install the newest baseline, KB"
    )
    assert "(build 26100.33650), and restart; then the hotpatches" in finding.remediation


def _line(db: VulnDb) -> Any:
    data = MsrcData(db).release("server-2025", "")
    assert data is not None
    return data.line


def test_an_update_that_waits_for_a_restart(db: VulnDb) -> None:
    packages = (ROLLUP.format("20348.5870"), ROLLUP.format("20348.6019"))
    matched, _ = match(db, login(revision=5870, packages=packages, restart_pending=True))
    finding = found(matched)
    assert finding is not None and matched.updates is not None
    assert matched.updates["waiting"] == 6019
    assert finding.remediation == (
        "An update (build 20348.6019) is installed and waits for a restart: restart the host."
    )
    # Without the sign of a restart the package may only have been downloaded.
    matched, _ = match(db, login(revision=5870, packages=packages))
    assert matched.updates is not None and matched.updates["waiting"] is None


def test_windows_10_with_and_without_extended_updates(db: VulnDb) -> None:
    def client(revision: int) -> HostMatch:
        host = login(19045, revision, kind="Client", edition="Professional")
        return match(db, host)[0]

    # October 2025, the last month of support: end of life, and updates only with ESU.
    matched = client(6456)
    finding = found(matched)
    ended = found(matched, "windows-eol")
    assert ended is not None and finding is not None
    assert "This host has no monthly update from after that date" in ended.description
    assert "Extended Security Updates (ESU). Enrol the host" in finding.remediation
    # The first update after it comes only with ESU.
    matched = client(6575)
    assert found(matched, "windows-eol") is None and matched.eol_checked is True
    assert matched.notes == [
        "Windows 10 version 22H2 Pro: support ended 2025-10-14. The host has a later monthly"
        " update, so it gets Extended Security Updates, which end 2028-10-10"
    ]
    finding = found(matched)
    assert finding is not None and "ESU" not in finding.remediation


@pytest.mark.parametrize(
    ("result", "reason"),
    [
        (login(revision=None, packages=()), "not_read"),
        (login(19045, 6575, (), kind="Client", edition="Professional"), "not_read"),
        (login(25399, 1), "release_unknown"),
        (login(17763, 9000), "release_not_covered"),  # not in the test's cut copy
    ],
)
def test_what_could_not_be_judged_has_a_reason(
    db: VulnDb, result: SshHostResult, reason: str
) -> None:
    matched, updates = match(db, result)
    assert updates is None and matched.data is False
    assert matched.updates == matched.dotnet == {"checked": False, "reason": reason}
    assert found(matched) is None


def test_without_microsofts_data(tmp_path: Path) -> None:
    with VulnDb(tmp_path / "v.sqlite") as database:
        fill(database, msrc=False)
        matched, _ = match(database, login(revision=5870))
        assert matched.updates == {"checked": False, "reason": "no_data"}


# -- .NET Framework ----------------------------------------------------------------------


def test_dotnet_is_judged_from_the_one_package_that_counts(db: VulnDb) -> None:
    rollup = ROLLUP.format("20348.6019")

    def host(*names: str, release: int | None = 533325, **more: Any) -> HostMatch:
        return match(db, login(packages=(rollup, *names), dotnet_release=release, **more))[0]

    # GitHub's Server 2022: 4.8.1 up to date, and a leftover for 4.8 that reads as exploited.
    matched = host(DOTNET.format(4762), DOTNET_481.format(9366))
    assert found(matched, DOTNET_PLUGIN_ID) is None and matched.dotnet is not None
    assert matched.dotnet["checked"] and matched.dotnet["version"] == "4.8.1"

    matched = host(DOTNET.format(4762), release=528449)
    finding = found(matched, DOTNET_PLUGIN_ID)
    assert finding is not None and matched.dotnet is not None
    assert finding.title == ".NET Framework security updates are missing (4.8, update 4762)"
    assert EXPLOITED_DOTNET in finding.cve and finding.kev
    assert finding.confidence is Confidence.CONFIRMED and finding.via == "ssh:win-packages"
    assert finding.remediation.endswith("At least KB5137287 (.NET Framework 4.8, update 4813) is"
                                        " needed.")  # fmt: skip
    assert matched.dotnet["exploited"] == 1
    # The registry names another version than the package: not judged.
    for release in (533325, 461814, 1):
        matched = host(DOTNET.format(4762), release=release)
        assert matched.dotnet is not None and matched.dotnet["reason"] == "version_unknown"
        assert found(matched, DOTNET_PLUGIN_ID) is None
    # The registry did not say: the package alone.
    finding = found(host(DOTNET.format(4762), release=None), DOTNET_PLUGIN_ID)
    assert finding is not None and finding.confidence is Confidence.PROBABLE
    # Two versions of one package: the newest, unless a restart is pending.
    both = (DOTNET_481.format(9310), DOTNET_481.format(9366))
    assert found(host(*both), DOTNET_PLUGIN_ID) is None
    finding = found(host(*both, restart_pending=True), DOTNET_PLUGIN_ID)
    assert finding is not None and "update 9310" in finding.title
    matched = host()
    assert matched.dotnet is not None and matched.dotnet["reason"] == "no_package"


def test_dotnet_on_server_2016_is_not_checked(db: VulnDb) -> None:
    matched, _ = match(db, login(14393, 9784, dotnet_release=528049))
    assert matched.dotnet is not None
    assert (matched.dotnet["checked"], matched.dotnet["reason"]) == (False, "not_on_this_release")


# -- the network's guesses ---------------------------------------------------------------


def guesses(db: VulnDb, build: str, *services: Service) -> list[Finding]:
    target = Host(address=ADDRESS, services=(SMB, *services))
    part = Component("windows", "microsoft:windows", build, "the SMB2 NTLM challenge")
    return [
        f.model_copy(update={"via": "windows-version"})
        for f in windows_findings(db, target, SMB, part, NOW)
        if f.plugin_id in (KEV_PLUGIN_ID, KEV_OTHER_PLUGIN_ID)
    ]


SERVER = Service(port=3389, name="ms-wbt-server", product="Windows Server")
IIS = Service(port=8530, name="http", product="Microsoft IIS httpd")


def answered(db: VulnDb, result: SshHostResult, seen: list[Finding]) -> tuple[set[str], Any]:
    _, updates = match(db, result)
    assert updates is not None
    said = answer_guesses(db, {ADDRESS: updates}, seen)
    by_id = {f.id: f for f in seen}
    return {c for i in said.dropped for c in by_id[i].cve}, said


def test_a_login_answers_the_guesses(db: VulnDb) -> None:
    seen = guesses(db, "10.0.14393", SERVER, IIS)
    named = {f.cve[0] for f in seen if f.cve}
    assert {"CVE-2020-1472", "CVE-2025-59287", "CVE-2025-33073"} <= named
    dropped, said = answered(db, login(14393, 9784), seen)
    # Zerologon is from before Microsoft's rows named builds; WSUS has a row; the cut copy
    # has no row for CVE-2025-33073, so the login says nothing of it.
    assert {"CVE-2020-1472", "CVE-2025-59287"} <= dropped
    assert said.answered[ADDRESS]["CVE-2020-1472"] == "fixed"
    assert "CVE-2025-33073" not in dropped
    (kept,) = [f for f in said.changed if f.cve == ("CVE-2025-33073",)]
    assert "Microsoft's data has no fix for it on this release" in kept.evidence.summary

    # A host without that update has it in its own finding instead.
    matched, updates = match(db, login(14393, 8422))
    assert updates is not None and updates.verdicts["CVE-2025-59287"].answer == "missing"
    dropped, said = answered(db, login(14393, 8422), seen)
    assert said.answered[ADDRESS]["CVE-2025-59287"] == "missing"
    finding = found(matched)
    assert finding is not None and "CVE-2025-59287" in finding.cve
    # Older than Microsoft's first build here: the login cannot say of the older flaws.
    assert "CVE-2020-1472" not in dropped


def test_guesses_stay_when_the_login_is_another_machine(db: VulnDb) -> None:
    seen = guesses(db, "10.0.14393", SERVER)
    dropped, said = answered(db, login(), seen)
    assert not dropped and not said.changed and said.answered == {}


def test_a_guess_that_names_another_release_goes(db: VulnDb) -> None:
    # 26100 is Server 2025 and Windows 11 24H2 to the network; WSUS is only on servers.
    seen = guesses(db, "10.0.26100", IIS)
    assert "CVE-2025-59287" in {f.cve[0] for f in seen if f.cve}
    packages = (ROLLUP.format("26200.10253"),)
    host = login(26200, 10253, packages, kind="Client", edition="Enterprise")
    dropped, said = answered(db, host, seen)
    assert "CVE-2025-59287" in dropped
    assert said.answered[ADDRESS]["CVE-2025-59287"] == "other_release"


def test_the_summary_of_other_exploited_flaws() -> None:
    description = (
        "CISA lists these vulnerabilities as exploited in the wild, and Microsoft or NVD list"
        " Windows as affected. These cannot be attacked from the network alone by their CVSS"
        " vectors or description: they matter once an attacker has an account on the host."
        " CVE-2018-8120, CVE-2015-2360. These need a service this host did not show:"
        " CVE-2025-59287 (needs the WSUS server role: its ports (80, 443) were scanned and none is"
        " open, nor is any IIS service). A setting of this host blocks the published exploit of"
        " these: CVE-2025-33073 (the exploit relays (smb-signing-not-required ran))."
    )
    parts = other_parts(description)
    assert parts.local == ("CVE-2018-8120", "CVE-2015-2360")
    assert [c for c, _ in parts.absent] == ["CVE-2025-59287"]
    assert parts.absent[0][1].endswith("nor is any IIS service")
    assert parts.blocked == (
        ("CVE-2025-33073", "the exploit relays (smb-signing-not-required ran)"),
    )


def test_the_summary_loses_what_the_login_answered(db: VulnDb) -> None:
    (summary,) = [f for f in guesses(db, "6.3.9600") if f.plugin_id == KEV_OTHER_PLUGIN_ID]
    cves = other_parts(summary.description).cves
    assert len(cves) > 0
    assert without_answered(summary, frozenset({"CVE-1999-0001"})) is summary
    assert without_answered(summary, frozenset(cves)) is None
    # Rebuilt from its parts, the text is what it was.
    from sussus.matching.windows import _other_finding

    parts = other_parts(summary.description)
    place = (summary.host, summary.hostname, summary.proto, summary.port)
    prefix = summary.evidence.summary.split("; ", 1)[0]
    labels = prefix[prefix.index("(") + 1 : -1]
    again = _other_finding(
        place, list(parts.local), list(parts.absent), list(parts.blocked), prefix, labels, NOW
    )
    assert (again.description, again.title) == (summary.description, summary.title)


def test_a_direct_test_stands_against_the_login(db: VulnDb) -> None:
    _, updates = match(db, login(14393, 9784))
    assert updates is not None
    eternalblue = Finding(
        id="x",
        host=ADDRESS,
        port=445,
        plugin_id="smb-ms17-010",
        title="EternalBlue",
        severity=Severity.CRITICAL,
        severity_source="plugin",
        cve=("CVE-2017-0143", "CVE-2017-0144"),
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary="seen."),
        first_seen=NOW,
        last_seen=NOW,
    )
    said = answer_guesses(db, {ADDRESS: updates}, [eternalblue])
    assert said.dropped == [] and said.answered == {}
    (noted,) = said.changed
    assert "the finding stands" in noted.evidence.summary


# -- the OpenSSH server ------------------------------------------------------------------


def ssh_host(version: str = "for_Windows_8.1", product: str = "OpenSSH") -> Host:
    return Host(address=ADDRESS, services=(Service(port=22, name="ssh", product=product,
                                                   version=version), SMB))  # fmt: skip


def seen_version(build: str) -> list[Finding]:
    return [
        Finding(
            id="v",
            host=ADDRESS,
            port=445,
            plugin_id="windows-version",
            title="Windows version",
            severity=Severity.INFO,
            severity_source="plugin",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(summary=f"The NTLM challenge reports Windows version {build}; x."),
            first_seen=NOW,
            last_seen=NOW,
        )
    ]


def test_openssh_without_its_updates(db: VulnDb) -> None:
    data = MsrcData(db)
    network = seen_version("10.0.20348")

    # From the network alone: possible, and both ways out.
    (finding,) = openssh_findings(data, ssh_host(), None, network, NOW)
    assert (finding.port, finding.confidence) == (22, Confidence.POSSIBLE)
    assert finding.title == "OpenSSH server for Windows without updates (version 8.1)"
    assert HIGH_EPSS in finding.cve and finding.epss == 0.6
    assert "github.com" in finding.remediation and "Windows updates" in finding.remediation

    # The login shows Windows' own server.
    own = login(openssh_packages=("OpenSSH-Server-Package~31bf3856ad364e35~amd64~~10.0.1.1",))
    (finding,) = openssh_findings(data, ssh_host(), own, network, NOW)
    assert finding.confidence is Confidence.PROBABLE and "github.com" not in finding.remediation
    # No package: GitHub's build, for which Microsoft lists nothing.
    github = login(openssh_packages=())
    (finding,) = openssh_findings(data, ssh_host(), github, network, NOW)
    assert (finding.confidence, finding.cve) == (Confidence.PROBABLE, ())
    assert finding.severity is Severity.HIGH and "github.com" in finding.remediation
    # Neither command answered, or Server 2025, where the package is always there.
    for unsure in (
        login(openssh_packages=None),
        login(26100, 34034, openssh_packages=("OpenSSH-Server-Package~x",)),
    ):
        (finding,) = openssh_findings(data, ssh_host(), unsure, network, NOW)
        assert finding.confidence is Confidence.POSSIBLE

    # No Windows version known: no CVEs, still a finding.
    (finding,) = openssh_findings(data, ssh_host(), None, [], NOW)
    assert finding.cve == () and finding.severity is Severity.HIGH


@pytest.mark.parametrize(
    ("product", "version"),
    [
        ("OpenSSH", "for_Windows_9.5"),
        ("OpenSSH for Windows", "9.5"),
        ("OpenSSH", "8.1p1"),
        ("", ""),
        ("Bitvise WinSSHD", "8.49"),
    ],
)
def test_other_ssh_servers(db: VulnDb, product: str, version: str) -> None:
    host = ssh_host(version, product)
    assert openssh_findings(MsrcData(db), host, None, [], NOW) == []
    (run,) = openssh_runs(host)
    assert run.status == ("ran" if product else "no_result") and run.port == 22


# -- through the stage after a scan ------------------------------------------------------


def test_a_scan_ends_with_the_login_and_the_network_agreeing(db: VulnDb, tmp_path: Path) -> None:
    path = tmp_path / "e.sqlite"
    store = EngagementStore(path)
    scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    host = ssh_host()
    store.save_host(scan, host)
    store.save_findings(
        scan, [*guesses(db, "10.0.14393", SERVER, IIS), *seen_version("10.0.14393")]
    )
    result = login(14393, 8519)  # the first build in the cut copy; the WSUS fix is 8524
    store.save_ssh_host(scan, ADDRESS, result.record())
    summary = ScanSummary(scan_id=scan, status="completed", engine="c", hosts=[host])
    outcome = finalize_findings(summary, scan, path, db.path)
    assert outcome.error is None
    by_plugin = {f.plugin_id: f for f in outcome.findings}
    assert {UPDATE_PLUGIN_ID, OPENSSH_PLUGIN_ID, "windows-version"} <= set(by_plugin)
    left = {c for f in outcome.findings if f.plugin_id == KEV_PLUGIN_ID for c in f.cve}
    assert "CVE-2020-1472" not in left and "CVE-2025-59287" not in left
    (record,) = store.ssh_hosts(scan)
    said = record["matching"]["answered"]
    assert (said["CVE-2020-1472"], said["CVE-2025-59287"]) == ("fixed", "missing")
    runs = {(r.plugin_id, r.port): r.status for r in store.check_runs(scan)}
    assert runs[(OPENSSH_PLUGIN_ID, 22)] == "ran"
    # Again, as after a resumed scan: the same findings and the same record.
    again = finalize_findings(summary, scan, path, db.path)
    assert {f.id for f in again.findings} == {f.id for f in outcome.findings}
    assert store.ssh_hosts(scan)[0]["matching"] == record["matching"]
    store.close()
