"""What a logged-in Windows host lacks (matching/windows_missing.py, windows_openssh.py), on
cut copies of Microsoft's own rows (tests/fixtures/vulndb/msrc) and real KEV, CVE and
endoflife.date records (tests/fixtures/vulndb/windows). EPSS scores and the KEV entries of
December 2026 are constructed."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun, Confidence, Evidence, Finding, Severity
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
    answer,
    answer_guesses,
    windows_match,
)
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.matching.windows_openssh import exploited_in, openssh_findings, openssh_runs
from sussus.matching.windows_update import Installed, Verdict, judge_all
from sussus.plugins.api import Component
from sussus.scan.runner import ScanSummary
from sussus.service.scan import finalize_findings
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.ssh.windows import WindowsInfo
from sussus.store.db import EngagementStore
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import Affected, CveRecord, KevEntry, WindowsFix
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


def fill(database: VulnDb, *, msrc: bool = True, kev: bool = True) -> None:
    with database.transaction():
        records = [parse_record(_load(p.name)) for p in sorted(WINDOWS.glob("cvelist-*.json"))]
        database.upsert_cves("cvelist", [r for r in records if r])
        nvd = [parse_cve(_load(p.name)["vulnerabilities"][0]) for p in WINDOWS.glob("nvd-*")]
        database.upsert_cves("nvd", [r for r in nvd if r])
        catalogue, _, _ = parse_catalog((WINDOWS / "kev.trimmed.json").read_bytes())
        december = [
            KevEntry(c, "2026-12-09", vendor_project="Microsoft")
            for c in (*EXPLOITED, EXPLOITED_DOTNET)
        ]
        if kev:
            database.replace_kev([*catalogue, *december])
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
        "Windows security updates are missing (build 20348.5870, monthly update of November 2026)"
    )
    # Exploited ones first (by EPSS), then the rest by EPSS: a report shows the first.
    assert finding.cve[:3] == (EXPLOITED[1], EXPLOITED[0], HIGH_EPSS)
    assert (finding.kev, finding.epss) == (True, 0.6)
    assert (finding.confidence, finding.port) == (Confidence.CONFIRMED, None)
    assert finding.via == "ssh:win-build"
    assert finding.description.startswith(
        "Windows Server 2022 Datacenter has the monthly update of November 2026. "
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
        "source_month": "2026-12",
        "data_ends": False,
        "kind": "ordinary",
        "baseline": None,
        "month": "2026-11",
        "missing": len(finding.cve),
        "exploited": 2,
        "undecided": [],
        "undecided_exploited": 0,
        "waiting": None,
        "older_not_counted": False,
    }
    assert matched.data is True


def test_a_server_without_the_second_update_of_the_month(db: VulnDb) -> None:
    """December 2026 had an update on the 8th and another on the 10th."""
    matched, _ = match(db, login(revision=6016))
    finding = found(matched)
    assert finding is not None and finding.cve == (EXPLOITED[0],)
    assert "has the monthly update of December 2026. 1 CVE is fixed in later updates" in (
        finding.description
    )
    assert "updates up to December" not in finding.description + finding.title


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

    # Server 2022's hotpatches have ended: the ordinary update is what is left, and it is
    # newer than the last baseline of a month.
    packages = (HOTPATCH.format(20348, 5440), ROLLUP.format("20348.5386"))
    finding = found(match(db, login(revision=5440, packages=packages))[0])
    assert finding is not None and EXPLOITED[0] in finding.cve
    assert finding.remediation == (
        "Run Windows Update until it offers nothing more, and restart. At least KB5143584 (build"
        " 20348.6019) is needed."
    )


def test_the_month_a_host_is_said_to_have(db: VulnDb) -> None:
    def said(revision: int, *packages: str) -> tuple[str, str, Finding]:
        matched, _ = match(db, login(26100, revision, packages))
        finding = found(matched)
        assert finding is not None and matched.updates is not None
        return matched.updates["kind"], matched.updates["month"], finding

    def rollup(revision: int) -> str:
        return ROLLUP.format(f"26100.{revision}")

    kind, month, finding = said(33222, HOTPATCH.format(26100, 33222), rollup(33158))
    assert (kind, month) == ("hotpatch", "2026-08")
    assert finding.title.endswith("(build 26100.33222, hotpatch of August 2026)")
    # On a new baseline before its first hotpatch: the baseline is the month's update.
    kind, month, finding = said(33439, HOTPATCH.format(26100, 33439), rollup(33438))
    assert (kind, month) == ("hotpatch", "2026-09")
    assert finding.title.endswith("(build 26100.33439, monthly update of September 2026)")
    # A hotpatch without its baseline in the list.
    kind, month, finding = said(33222, HOTPATCH.format(26100, 33222))
    assert (kind, month) == ("unknown", "2026-08")
    assert finding.title.endswith("(build 26100.33222, hotpatch of August 2026)")
    assert (
        "its package list holds the hotpatch with that number, but no baseline for it that"
        " Microsoft's data knows" in finding.evidence.summary
    )
    # Not known which updates the host takes: no month is claimed.
    kind, month, finding = said(33222, rollup(33158))
    assert (kind, month) == ("unknown", "")
    assert finding.title.endswith("(build 26100.33222)") and "has the" not in finding.description
    assert "does not hold an update with that number" in finding.evidence.summary


def test_a_hotpatch_without_every_fix_says_so(db: VulnDb) -> None:
    packages = (HOTPATCH.format(26100, 33890), ROLLUP.format("26100.33650"))
    matched, updates = match(db, login(26100, 33890, packages))
    finding = found(matched)
    assert finding is not None and updates is not None
    newest = judge_all(updates.data.line, 33922, Installed("hotpatch", 33650))
    left = [c for c in finding.cve if newest[c].answer != "fixed"]
    assert ("may only come with the next baseline" in finding.remediation) == bool(left)
    assert left


def test_a_package_list_that_was_not_read(db: VulnDb) -> None:
    host = login(26100, 33922)
    assert host.windows is not None
    host.windows.packages = None
    matched, _ = match(db, host)
    assert found(matched) is None and matched.updates is not None
    undecided = matched.updates["undecided"]
    assert {u["why"] for u in undecided} >= {"kind_unknown"}
    # The exploited ones first, and counted.
    assert matched.updates["undecided_exploited"] == 2
    assert {u["cve"] for u in undecided[:2]} == set(EXPLOITED)
    host = login(revision=5870)
    assert host.windows is not None
    host.windows.packages = None
    finding = found(match(db, host)[0])
    assert finding is not None and "its package list could not be read" in finding.evidence.summary


def test_a_row_without_its_build_is_never_called_installed(db: VulnDb, tmp_path: Path) -> None:
    """Microsoft's rows have named the build since May 2021: one that does not says nothing."""
    data = json.loads((FIXTURES / "msrc" / "2026-Dec.json").read_bytes())
    for vulnerability in data["Vulnerability"]:
        for row in vulnerability["Remediations"]:
            if vulnerability["CVE"] in EXPLOITED:
                row.pop("FixedBuild", None)
    body = json.dumps(data).encode()
    with VulnDb(tmp_path / "v.sqlite") as database:
        fill(database)
        with database.transaction():
            database.replace_windows_fixes("2026-Dec", parse_document("2026-Dec", body).fixes)
        # Other rows name the build of the same update.
        finding = found(match(database, login(revision=5870))[0])
        assert finding is not None and EXPLOITED[1] in finding.cve
        # No row names the build of this one: open, whatever the host has.
        _, updates = match(database, login())
        assert updates is not None
        assert updates.verdicts[EXPLOITED[0]].why == "no_build"
        assert updates.verdicts[EXPLOITED[0]].kbs == ("5143584",)


def test_data_that_ends_before_the_support_does(db: VulnDb, tmp_path: Path) -> None:
    with VulnDb(tmp_path / "v.sqlite") as database:
        fill(database)
        with database.transaction():
            for document in ("2026-Nov", "2026-Dec"):
                fixes = parse_document(
                    document, (FIXTURES / "msrc" / f"{document}.json").read_bytes()
                ).fixes
                left = {f for f in fixes if f.release != "server-2022"}
                database.replace_windows_fixes(document, left)
        matched, _ = match(database, login())
        assert matched.findings == [] and matched.updates is not None
        assert matched.updates["data_month"] == "2026-10" and matched.updates["data_ends"]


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
    assert matched.record()["esu"] is False
    finding = found(matched)
    ended = found(matched, "windows-eol")
    assert ended is not None and finding is not None
    assert "This host has no monthly update from after 2025-10-14" in ended.description
    assert "Extended Security Updates (ESU). Enrol the host" in finding.remediation
    # The first update after it comes only with ESU.
    matched = client(6575)
    assert found(matched, "windows-eol") is None and matched.eol_checked is True
    assert matched.record()["esu"] is True
    assert matched.notes == [
        "Windows 10 version 22H2 Pro: support ended 2025-10-14. The host has a later monthly"
        " update, so it gets Extended Security Updates, which end 2028-10-10"
    ]
    finding = found(matched)
    assert finding is not None and "ESU" not in finding.remediation
    # A login that did not read the revision cannot tell; after the last day nobody has them.
    unread = login(19045, None, (), kind="Client", edition="Professional")
    matched, _ = match(db, unread)
    assert found(matched, "windows-eol") is not None and matched.esu is None
    late = login(19045, 6575, kind="Client", edition="Professional")
    matched, _ = windows_match(MsrcData(db), late, datetime(2028, 10, 11, tzinfo=UTC))
    assert found(matched, "windows-eol") is not None and matched.esu is False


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
    # Two versions of one package: the newest.
    both = (DOTNET_481.format(9310), DOTNET_481.format(9366))
    assert found(host(*both), DOTNET_PLUGIN_ID) is None
    matched = host()
    assert matched.dotnet is not None and matched.dotnet["reason"] == "no_package"


def test_dotnet_with_a_restart_pending(db: VulnDb) -> None:
    """Either of the two updates in the list may be the one that runs."""

    def host(*numbers: int) -> tuple[HostMatch, HostUpdates]:
        packages = (ROLLUP.format("20348.6019"), *(DOTNET_481.format(n) for n in numbers))
        result = login(packages=packages, dotnet_release=533325, restart_pending=True)
        matched, updates = match(db, result)
        assert updates is not None and matched.dotnet is not None
        return matched, updates

    matched, updates = host(9310, 9366)
    assert found(matched, DOTNET_PLUGIN_ID) is None and matched.dotnet is not None
    assert (matched.dotnet["revision"], matched.dotnet["older_revision"]) == (9366, 9310)
    assert {"cve": EXPLOITED_DOTNET, "why": "restart", "kbs": ["5137284"]} in (
        matched.dotnet["undecided"]
    )
    assert updates.dotnet[EXPLOITED_DOTNET] == "undecided"
    # What even the newest one lacks is missing.
    matched, _ = host(9310, 9347)
    finding = found(matched, DOTNET_PLUGIN_ID)
    assert finding is not None and EXPLOITED_DOTNET in finding.cve
    assert "The list also holds update 9310, and a restart is pending" in finding.evidence.summary


@pytest.mark.parametrize("run", [None, CommandRun("win-restart", None, error="timeout")])
def test_dotnet_when_nothing_answered_about_a_restart(db: VulnDb, run: CommandRun | None) -> None:
    def host(run: CommandRun | None, *numbers: int) -> HostMatch:
        packages = (ROLLUP.format("20348.6019"), *(DOTNET_481.format(n) for n in numbers))
        result = login(packages=packages, dotnet_release=533325)
        result.commands = [c for c in result.commands if c.id != "win-restart"]
        result.commands += [run] if run else []
        return match(db, result)[0]

    matched = host(run, 9310, 9366)
    assert matched.dotnet is not None and matched.dotnet["older_revision"] == 9310
    assert EXPLOITED_DOTNET in {u["cve"] for u in matched.dotnet["undecided"]}
    finding = found(host(run, 9310, 9347), DOTNET_PLUGIN_ID)
    assert finding is not None and "and a restart may be pending" in finding.evidence.summary
    # One update in the list, or an answer that no restart is pending: nothing is open.
    for matched in (host(run, 9366), host(CommandRun("win-restart", 1), 9310, 9366)):
        assert matched.dotnet is not None and matched.dotnet["older_revision"] is None
        assert matched.dotnet["undecided"] == []


@pytest.mark.parametrize(
    ("release", "reason"),
    [(528049, "not_on_this_release"), (None, "not_read"), (461814, "in_windows")],
)
def test_dotnet_on_server_2016(db: VulnDb, release: int | None, reason: str) -> None:
    matched, _ = match(db, login(14393, 9784, dotnet_release=release))
    assert matched.dotnet is not None
    assert (matched.dotnet["checked"], matched.dotnet["reason"]) == (False, reason)


def test_dotnet_that_is_updated_with_windows(db: VulnDb) -> None:
    """Server 2016 with .NET Framework 4.7.2: Windows' own update has its fixes."""
    _, updates = match(db, login(14393, 9784, dotnet_release=461814))
    assert updates is not None and updates.verdicts[EXPLOITED_DOTNET].answer == "fixed"
    revision = max(r for r, _ in updates.data.line.fixes[EXPLOITED_DOTNET].ordinary)
    matched, updates = match(db, login(14393, revision - 1, dotnet_release=461814))
    finding = found(matched)
    assert finding is not None and EXPLOITED_DOTNET in finding.cve
    assert matched.updates is not None and matched.updates["exploited"] == 2
    assert matched.dotnet is not None
    assert matched.dotnet["missing_in_windows"] == [EXPLOITED_DOTNET]
    record = db.cve(EXPLOITED_DOTNET) or CveRecord(EXPLOITED_DOTNET, "2026-12-09T00:00:00Z", "", "")
    assert updates is not None and answer(updates, record) == "missing"
    # .NET Framework 4.8 is updated apart: not judged, and not in this finding.
    matched, updates = match(db, login(14393, revision - 1, dotnet_release=528049))
    finding = found(matched)
    assert finding is not None and EXPLOITED_DOTNET not in finding.cve
    assert updates is not None and answer(updates, record) == ""


def test_an_old_dotnet_fix_without_a_build(tmp_path: Path) -> None:
    """Rows from before May 2021 name no build, those of Windows' own updates neither."""

    def row(cve: str, kind: str, month: str, revision: int, kb: str) -> WindowsFix:
        return WindowsFix(month, month, "server-2016", "", cve, kind, revision, kb, "")

    old, new, apart = "CVE-2020-0646", "CVE-2026-0002", "CVE-2020-0605"
    with VulnDb(tmp_path / "v.sqlite") as database:
        with database.transaction():
            database.replace_windows_fixes(
                "2020-Jan",
                [
                    row("CVE-2020-0601", "ordinary", "2020-01", 0, "4534271"),
                    row(old, "dotnet", "2020-01", 0, "4534271"),
                    row(apart, "dotnet-4.8", "2020-01", 0, "4532933"),
                ],
            )
            database.replace_windows_fixes(
                "2026-Dec",
                [
                    row("CVE-2026-0001", "ordinary", "2026-12", 9782, "5134786"),
                    row(new, "dotnet-4.7.2", "2026-12", 4152, "5134786"),
                ],
            )
            database.set_sync_state("msrc", cursor={}, records=1)
        for revision, missing in ((9784, []), (9688, [new])):
            matched, updates = match(database, login(14393, revision, dotnet_release=461814))
            assert matched.dotnet is not None and updates is not None
            assert matched.dotnet["missing_in_windows"] == missing
            assert old in updates.data.line.older and apart in updates.data.dotnet_cves


@pytest.mark.parametrize(
    ("build", "revision", "advice"),
    [
        (19045, 6456, "offers it these updates only with Extended Security Updates (ESU)."),
        (26200, 10253, "Run Windows Update until it offers nothing more, and restart."),
    ],
)
def test_dotnet_advice_follows_the_support(
    db: VulnDb, build: int, revision: int, advice: str
) -> None:
    packages = (ROLLUP.format(f"{build}.{revision}"), DOTNET_481.format(9310))
    host = login(build, revision, packages, kind="Client", edition="Professional")
    matched, _ = match(db, host)
    finding = found(matched, DOTNET_PLUGIN_ID)
    assert finding is not None and advice in finding.remediation
    assert "(.NET Framework 4.8.1, update 9366) is needed." in finding.remediation


def test_dotnet_products_without_a_processor(db: VulnDb) -> None:
    """How Microsoft has named the client's products since August 2026."""

    def client(build: int, revision: int, number: int, package: str) -> HostMatch:
        packages = (ROLLUP.format(f"{build}.{revision}"), package.format(number))
        release = 533325 if package == DOTNET_481 else 528449
        result = login(build, revision, packages, kind="Client", edition="Enterprise",
                       dotnet_release=release)  # fmt: skip
        return match(db, result)[0]

    for matched in (client(26200, 10253, 9347, DOTNET_481), client(19045, 7940, 4806, DOTNET)):
        finding = found(matched, DOTNET_PLUGIN_ID)
        assert finding is not None and EXPLOITED_DOTNET in finding.cve
    matched = client(26200, 10253, 9366, DOTNET_481)
    assert found(matched, DOTNET_PLUGIN_ID) is None
    assert matched.dotnet is not None and matched.dotnet["checked"]


def test_dotnet_without_rows_for_the_version_is_not_judged(db: VulnDb, tmp_path: Path) -> None:
    with VulnDb(tmp_path / "v.sqlite") as database:
        fill(database)
        with database.transaction():
            for path in sorted((FIXTURES / "msrc").glob("*-*.json")):
                fixes = parse_document(path.stem, path.read_bytes()).fixes
                left = {f for f in fixes if f.kind != "dotnet-4.8.1"}
                database.replace_windows_fixes(path.stem, left)
        packages = (ROLLUP.format("20348.6019"), DOTNET_481.format(9310))
        matched, _ = match(database, login(packages=packages, dotnet_release=533325))
        assert matched.dotnet is not None
        assert (matched.dotnet["checked"], matched.dotnet["reason"]) == (
            False,
            "release_not_covered",
        )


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


def windows_10_ltsc() -> SshHostResult:
    return login(19044, 7940, kind="Client", edition="EnterpriseS")


def kev_guess(cve: str, build: str = "10.0.20348") -> Finding:
    said = f"The SMB2 NTLM challenge on port 445 reports Windows {build} (Windows x);"
    return Finding(
        id=cve,
        host=ADDRESS,
        port=445,
        plugin_id=KEV_PLUGIN_ID,
        via="windows-version",
        title=cve,
        severity=Severity.HIGH,
        severity_source="x",
        cve=(cve,),
        confidence=Confidence.POSSIBLE,
        evidence=Evidence(summary=f"{said} the record lists it."),
        remediation="Install the update.",
        first_seen=NOW,
        last_seen=NOW,
    )


def test_what_the_login_says_is_said_once(db: VulnDb, tmp_path: Path) -> None:
    """A scan that is matched again, against newer data, replaces what it wrote."""
    guess = kev_guess("CVE-2021-34527")
    _, updates = match(db, login())
    assert updates is not None
    updates.verdicts["CVE-2021-34527"] = Verdict("missing")
    (before,) = answer_guesses(db, {ADDRESS: updates}, [guess]).changed
    assert "From the login: the host lacks the update." in before.evidence.summary
    assert before.remediation == guess.remediation
    del updates.verdicts["CVE-2021-34527"]  # the cut copy has no row for it
    said = answer_guesses(db, {ADDRESS: updates}, [before])
    (first,) = said.changed
    assert first.evidence.summary.count("From the login:") == 1
    assert "From the login: the host has the update. Microsoft asks for more" in (
        first.evidence.summary
    )
    # The host has the update: what is left to do is told instead.
    assert "NoWarningNoElevationOnInstall" in first.remediation
    assert answer_guesses(db, {ADDRESS: updates}, [first]).changed == []

    host = login(26100, 33922)
    assert host.windows is not None
    host.windows.packages = None
    _, said = answered(db, host, [kev_guess(EXPLOITED[0], "10.0.26100")])
    (kept,) = said.changed
    assert "look for KB5143580 or KB5143588 on the host" in kept.evidence.summary


def test_the_summary_says_what_is_left_to_do(db: VulnDb) -> None:
    text = "They matter once an attacker has an account on the host. CVE-2021-36934, CVE-2018-8120."
    changes = {"plugin_id": KEV_OTHER_PLUGIN_ID, "cve": (), "description": text}
    summary = kev_guess("CVE-2021-36934", "10.0.17763").model_copy(update=changes)
    _, updates = match(db, login(14393, 9784))
    assert updates is not None
    updates.info.build = 17763
    updates.verdicts |= {"CVE-2021-36934": Verdict("fixed"), "CVE-2018-8120": Verdict("fixed")}
    said = answer_guesses(db, {ADDRESS: updates}, [summary])
    (left,) = said.changed
    assert other_parts(left.description).cves == ("CVE-2021-36934",)
    assert "From the login: CVE-2021-36934: the host has the update." in left.evidence.summary
    assert left.remediation.startswith("Delete the shadow copies made before the update")


def test_the_settings_of_a_flaw_count_on_every_release_with_the_same_files(db: VulnDb) -> None:
    """The network calls Windows 11 23H2 22621, which is 22H2, and the record names that."""
    _, updates = match(db, login(26200, 10253, kind="Client", edition="Enterprise"))
    assert updates is not None
    affected = tuple(
        Affected("cvelist", "a", "microsoft", "windows", raw_product=f"Windows {name}")
        for name in ("11 Version 24H2",)
    )
    record = CveRecord(cve_id="CVE-2021-34527", published="2021-07-02", affected=affected)
    assert answer(updates, record) == ""
    # Any other flaw of 24H2 is not one of 25H2, for which Microsoft would have a row.
    other = CveRecord(cve_id="CVE-2021-0001", published="2021-07-02", affected=affected)
    assert answer(updates, other) == "other_release"


def test_an_earlier_round_is_answered_again(db: VulnDb) -> None:
    _, updates = match(db, login(revision=5870))
    assert updates is not None
    earlier = {EXPLOITED[0]: "fixed", "CVE-2021-34527": "fixed", "CVE-1999-0001": "other_release"}
    said = answer_guesses(db, {ADDRESS: updates}, [], {ADDRESS: earlier, "192.0.2.11": earlier})
    # The database has no record of the first one: without it nothing can be said again.
    assert said.answered == {
        ADDRESS: {
            EXPLOITED[0]: "missing" if db.cve(EXPLOITED[0]) else "fixed",
            "CVE-2021-34527": "undecided" if db.cve("CVE-2021-34527") else "fixed",
            "CVE-1999-0001": "other_release",
        }
    }


def test_the_login_also_answers_what_a_direct_test_had_settled(db: VulnDb) -> None:
    """The guess is gone by then; the answer counts on a night when that test cannot tell."""
    _, updates = match(db, login(14393, 9784))
    assert updates is not None
    guess = (ADDRESS, 14393, "CVE-2020-1472")
    hosts = {ADDRESS: updates}
    # The login leaves the second one open, so it has no answer.
    said = answer_guesses(db, hosts, [], tested=[guess, (ADDRESS, 14393, "CVE-2021-34527")])
    assert (said.answered, said.changed, said.dropped) == (
        {ADDRESS: {"CVE-2020-1472": "fixed"}},
        [],
        [],
    )
    # Not when the login may be another machine, or the test found the flaw.
    for elsewhere in ((ADDRESS, 20348, "CVE-2020-1472"), ("10.20.0.99", *guess[1:])):
        assert answer_guesses(db, hosts, [], tested=[elsewhere]).answered == {}
    shown = kev_guess("CVE-2020-1472").model_copy(update={"plugin_id": "smb-ms17-010"})
    assert answer_guesses(db, hosts, [shown], tested=[guess]).answered == {ADDRESS: {}}
    earlier = {ADDRESS: {"CVE-2020-1472": "fixed"}}
    assert answer_guesses(db, hosts, [shown], earlier).answered == {ADDRESS: {}}


def test_a_flaw_of_the_openssh_server_is_not_answered_by_the_build(db: VulnDb) -> None:
    """Windows adds the server at an older version than its own build."""
    _, updates = match(db, login())
    assert updates is not None and updates.verdicts[HIGH_EPSS].answer == "fixed"
    record = CveRecord(cve_id=HIGH_EPSS, published="2026-12-08")
    assert answer(updates, record) == ""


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


def test_openssh_where_windows_has_no_server_of_its_own(db: VulnDb) -> None:
    old = login(14393, 9784, openssh_packages=())
    for signed_in, network in ((None, "10.0.14393"), (None, "6.3.9600"), (old, "10.0.14393")):
        (finding,) = openssh_findings(
            MsrcData(db), ssh_host(), signed_in, seen_version(network), NOW
        )
        assert finding.cve == () and "github.com" in finding.remediation
        assert "comes with Windows" not in finding.remediation
        assert "Windows updates" not in finding.remediation
        assert "October 2024" not in finding.description


def test_openssh_on_releases_that_share_their_files(db: VulnDb) -> None:
    """Windows 10 22H2 shows build 19041 over the network, and rows stop with the support."""
    data = MsrcData(db)
    (network,) = openssh_findings(data, ssh_host(), None, seen_version("10.0.19041"), NOW)
    (signed_in,) = openssh_findings(data, ssh_host(), windows_10_ltsc(), [], NOW)
    assert HIGH_EPSS in network.cve and set(network.cve) == set(signed_in.cve)
    assert f"Microsoft lists {len(network.cve)} flaws fixed in its own server" in (
        network.description
    )
    # The id is the same with and without a login.
    assert network.id == signed_in.id and exploited_in(network) == set()


def test_the_openssh_findings_id_names_its_own_exploited_flaws(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    fill(db)
    (before,) = openssh_findings(MsrcData(db), ssh_host(), windows_10_ltsc(), [], NOW)
    db.replace_kev([KevEntry(HIGH_EPSS, "2026-12-26", vendor_project="Microsoft")])
    data = MsrcData(db)
    (signed_in,) = openssh_findings(data, ssh_host(), windows_10_ltsc(), [], NOW)
    assert signed_in.id != before.id and exploited_in(signed_in) == {HIGH_EPSS}
    # Nothing is known of the Windows: neither its flaws nor which are exploited.
    (unknown,) = openssh_findings(data, ssh_host(), None, [], NOW)
    assert unknown.id == before.id and exploited_in(unknown) == set()
    db.close()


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
    assert finding.remediation.startswith("Install the current Windows updates, and restart the")
    # GitHub's Server 2022 machine, 2026-12-27: the update cannot replace a running server.
    # Not where the server is from GitHub, or may be (Server 2025 has the package always).
    package = own.windows.openssh_packages if own.windows else None
    for host, pending, waits in (
        (login(openssh_packages=package, restart_pending=True), True, True),
        (own, None, False),
        (login(openssh_packages=(), restart_pending=True), True, False),
        (login(26100, 34034, openssh_packages=package, restart_pending=True), True, False),
    ):
        assert host.windows is not None and host.windows.restart_pending is pending
        (finding,) = openssh_findings(data, ssh_host(), host, network, NOW)
        assert ("A restart is pending now" in finding.remediation) is waits
        assert finding.remediation.startswith("Install the current") or not waits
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
    # Many network devices have an SSH server that Nmap has no name for.
    assert run.status == ("ran" if product else "not_run") and run.port == 22


def test_a_server_without_a_product_whose_banner_was_read() -> None:
    server = Service(port=22, name="ssh", banner="SSH-2.0-ROSSSH")
    (run,) = openssh_runs(Host(address=ADDRESS, services=(server,)))
    assert (run.status, run.detail) == ("ran", "")


# -- through the stage after a scan ------------------------------------------------------


def test_the_findings_and_the_host_s_record_are_stored_together(
    db: VulnDb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A record that says "judged" without its finding would make the report call the host fine."""
    path = tmp_path / "e.sqlite"
    store = EngagementStore(path)
    scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    store.save_host(scan, ssh_host())
    store.save_ssh_host(scan, ADDRESS, login(revision=5870).record())
    before = store.ssh_hosts(scan)
    summary = ScanSummary(scan_id=scan, status="completed", engine="c", hosts=[ssh_host()])
    for write in ("save_ssh_host", "delete_findings", "save_findings", "save_check_runs"):
        with monkeypatch.context() as patched:

            def full(*_: object) -> None:
                raise sqlite3.OperationalError("database or disk is full")

            patched.setattr(EngagementStore, write, full)
            assert finalize_findings(summary, scan, path, db.path).error
        assert store.ssh_hosts(scan) == before and store.findings(scan) == []
        assert "matching" not in store.scan_info(scan)
    outcome = finalize_findings(summary, scan, path, db.path)
    assert outcome.error is None and UPDATE_PLUGIN_ID in {f.plugin_id for f in outcome.findings}
    store.close()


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

    # With a database that has lost Microsoft's data, the earlier round stands: its guesses
    # are gone, and nothing else would name the flaws.
    with VulnDb(tmp_path / "less.sqlite") as less:
        fill(less, msrc=False)
    poorer = finalize_findings(summary, scan, path, tmp_path / "less.sqlite")
    assert poorer.error is None
    assert UPDATE_PLUGIN_ID in {f.plugin_id for f in poorer.findings}
    assert store.ssh_hosts(scan)[0]["matching"] == record["matching"]
    store.close()


@pytest.mark.parametrize("stopped", [False, True])
@pytest.mark.parametrize("shown", [False, True])
def test_a_scan_keeps_the_login_s_answer_beside_a_direct_test(
    db: VulnDb, tmp_path: Path, shown: bool, stopped: bool
) -> None:
    """``stopped``: after the checks, and the login came when the scan was resumed."""
    path = tmp_path / "e.sqlite"
    store = EngagementStore(path)
    scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    host = Host(address=ADDRESS, services=(Service(port=445, name="microsoft-ds"),))
    store.save_host(scan, host)
    guess = kev_guess("CVE-2017-0144", "10.0.14393")
    test = guess.model_copy(update={"id": "shown", "plugin_id": "smb-ms17-010", "via": ""})
    seen = seen_version("10.0.14393")
    store.save_findings(scan, [guess, *seen, *([test] if shown else [])])
    ran = CheckRun(host=ADDRESS, port=445, plugin_id="smb-ms17-010", status="ran")
    store.save_check_runs(scan, [ran])
    summary = ScanSummary(scan_id=scan, status="completed", engine="c", hosts=[host])
    if stopped:
        for _ in range(2):
            assert finalize_findings(summary, scan, path, db.path).error is None
    store.save_ssh_host(scan, ADDRESS, login(14393, 9784).record())
    outcome = finalize_findings(summary, scan, path, db.path)
    assert outcome.error is None and guess.id not in {f.id for f in outcome.findings}
    (record,) = store.ssh_hosts(scan)
    said = record["matching"]["answered"].get("CVE-2017-0144")
    assert said == (None if shown else "fixed")
    store.close()


def test_an_older_database_takes_nothing_back(db: VulnDb, tmp_path: Path) -> None:
    """A resumed scan is matched again, here against a restored database: one without
    December's document, one without Microsoft's data, one without CISA's catalogue."""
    path = tmp_path / "e.sqlite"
    store = EngagementStore(path)
    scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    host = ssh_host("for_Windows_8.1")
    other = host.model_copy(update={"address": "10.20.0.6"})  # no login
    store.save_host(scan, host)
    store.save_host(scan, other)
    network = [
        f.model_copy(update={"host": other.address, "id": f"other-{f.id}"})
        for f in seen_version("10.0.20348")
    ]
    store.save_findings(scan, network)
    store.save_ssh_host(scan, ADDRESS, login(revision=5870).record())
    summary = ScanSummary(scan_id=scan, status="completed", engine="c", hosts=[host, other])

    def round_with(database: Path) -> dict[tuple[str, str], tuple[str, ...]]:
        outcome = finalize_findings(summary, scan, path, database)
        assert outcome.error is None
        return {(f.host, f.plugin_id): f.cve for f in outcome.findings}

    first = round_with(db.path)
    assert set(EXPLOITED) <= set(first[ADDRESS, UPDATE_PLUGIN_ID])
    for address in (ADDRESS, other.address):
        assert HIGH_EPSS in first[address, OPENSSH_PLUGIN_ID]  # of December
    for name in ("older", "no-msrc", "no-kev"):
        with VulnDb(tmp_path / f"{name}.sqlite") as database:
            fill(database, msrc=name != "no-msrc", kev=name != "no-kev")
            if name == "older":
                with database.transaction():
                    database.replace_windows_fixes("2026-Dec", ())
        assert round_with(tmp_path / f"{name}.sqlite") == first
        (record,) = store.ssh_hosts(scan)
        assert record["matching"]["updates"]["data_month"] == "2026-12"
    assert round_with(db.path) == first
    store.close()


def test_a_login_on_another_machine_is_said_so(db: VulnDb, tmp_path: Path) -> None:
    path = tmp_path / "e.sqlite"
    store = EngagementStore(path)
    scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    host = ssh_host("for_Windows_9.5")
    store.save_host(scan, host)
    seen = [*guesses(db, "10.0.14393", SERVER), *seen_version("10.0.14393")]
    store.save_findings(scan, seen)
    store.save_ssh_host(scan, ADDRESS, login().record())
    summary = ScanSummary(scan_id=scan, status="completed", engine="c", hosts=[host])
    outcome = finalize_findings(summary, scan, path, db.path)
    assert {f.id for f in seen} <= {f.id for f in outcome.findings}
    (record,) = store.ssh_hosts(scan)
    assert record["matching"]["other_build"] == 14393
    (note,) = [n for n in record["matching"]["notes"] if "another machine" in n]
    assert "14393" in note
    store.close()
