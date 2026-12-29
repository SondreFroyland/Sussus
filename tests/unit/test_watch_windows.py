"""``sussus watch`` on a Windows host that was logged in to (docs/new-cves.md section 4,
docs/ssh-windows.md): the updates that come after the login, ids that change with the data, and
the network's guesses that a login has answered. The data is that of test_windows_missing.py."""

from __future__ import annotations

import shutil
from collections.abc import Iterable, Iterator
from dataclasses import replace
from datetime import UTC, date, datetime
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import ComponentSeen, Confidence, Finding, Severity
from sussus.matching.program_findings import program_of
from sussus.matching.windows import KEV_PLUGIN_ID
from sussus.matching.windows_host import has_esu
from sussus.matching.windows_missing import (
    DOTNET_PLUGIN_ID,
    OPENSSH_COMPONENT,
    UPDATE_PLUGIN_ID,
    MsrcData,
)
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.matching.windows_update import update_line
from sussus.report.diff import Change, ScanSnapshot, diff_scans
from sussus.report.exports import report_to_dict
from sussus.report.model import build_report
from sussus.report.since import SinceScan, counted, since_scan
from sussus.report.verdict import host_verdicts
from sussus.scan.runner import ScanSummary
from sussus.schedule import notice
from sussus.service import scan as scan_service
from sussus.service import schedule as schedule_service
from sussus.service.scan import finalize_findings
from sussus.service.schedule import HELD_BACK, _History, _login_problems
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.ssh.windows_programs import ProgramList, ProgramView, not_run
from sussus.store.db import EngagementStore
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import (
    Affected,
    CveRecord,
    EolProduct,
    EolRelease,
    KevEntry,
    ProgramCve,
    ProgramFix,
    WindowsFix,
)
from sussus.vulndb.sources.kev import parse_catalog
from sussus.vulndb.sources.msrc import parse_document
from sussus.watch.compare import Comparison
from sussus.watch.steps import Doubt, Judge, Step, thing
from sussus.watch.text import Lang, headline, lines, render, table, tally
from tests.installed import program_list
from tests.unit.test_matcher import cna, nvd
from tests.unit.test_watch import World, computed, day, notice_of, noticed
from tests.unit.test_windows_missing import (
    ADDRESS,
    DOTNET,
    EXPLOITED,
    FIXTURES,
    HIGH_EPSS,
    ROLLUP,
    SMB,
    WINDOWS,
    fill,
    login,
    seen_version,
    ssh_host,
)

DECEMBER = "2026-Dec"
OPENSSH_FLAW = "CVE-2026-97816"
LANGUAGES: tuple[Lang, ...] = ("nb", "en")
FAILED = SshHostResult(ADDRESS, "auth_failed")
MISMATCH = SshHostResult(ADDRESS, "host_key_mismatch")
HOST = Host(address=ADDRESS, services=(Service(port=22, name="ssh"), SMB))
SEEN = ComponentSeen(
    host=ADDRESS,
    port=445,
    product="windows:microsoft:windows",
    version="10.0.20348",
    plugin_id="windows-version",
)


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    """On 1 December, before that month's updates came."""
    made = World(tmp_path, monkeypatch)
    fill(made.db)
    with made.db.transaction():
        made.db.replace_windows_fixes(DECEMBER, ())
    exploited(made)
    yield made
    made.db.close()


def exploited(world: World, *cves: str) -> None:
    """CISA's catalogue of the fixtures, and these today."""
    catalogue, _, _ = parse_catalog((WINDOWS / "kev.trimmed.json").read_bytes())
    entries = {entry.cve_id: entry for entry in catalogue}
    today = world.now.date().isoformat()
    for cve in cves:
        entries[cve] = replace(entries.get(cve, KevEntry(cve, today)), date_added=today)
    with world.db.transaction():
        world.db.replace_kev(entries.values())
    world.synced("kev")


def not_exploited(world: World, cve: str) -> None:
    catalogue, _, _ = parse_catalog((WINDOWS / "kev.trimmed.json").read_bytes())
    with world.db.transaction():
        world.db.replace_kev([entry for entry in catalogue if entry.cve_id != cve])


def december(world: World) -> None:
    """The month's updates, two of them against exploited flaws."""
    path = FIXTURES / "msrc" / f"{DECEMBER}.json"
    with world.db.transaction():
        world.db.replace_windows_fixes(DECEMBER, parse_document(DECEMBER, path.read_bytes()).fixes)
    world.synced("msrc")
    exploited(world, *EXPLOITED)


def newest(rows: Iterable[WindowsFix]) -> WindowsFix:
    """One of the rows of the newest ordinary update for Server 2022."""
    mine = [r for r in rows if r.release == "server-2022" and r.kind == "ordinary"]
    return max(mine, key=lambda r: (r.revision, r.cve_id))


def finding_of(world: World, scan: str, plugin: str = UPDATE_PLUGIN_ID) -> Finding | None:
    store = world.store()
    try:
        return next((f for f in store.findings(scan) if f.plugin_id == plugin), None)
    finally:
        store.close()


def told(
    result: Comparison, plugin: str = UPDATE_PLUGIN_ID
) -> dict[str, tuple[Step, Doubt | None]]:
    return {
        one.item.cve: (one.item.step, one.item.doubt)
        for found in result.news
        if found.finding.plugin_id == plugin
        for one in found.new
    }


def since(world: World, scan: str) -> SinceScan:
    store = world.store()
    try:
        found = since_scan(store, scan, store.active_triage(world.now.date()))
    finally:
        store.close()
    assert found is not None
    return found


# -- updates that came after the login ----------------------------------------------------


def test_an_update_from_after_the_login_is_listed_and_told_once(world: World) -> None:
    scan = world.scan(1, HOST, ssh=(login(revision=5870),))
    assert finding_of(world, scan) is None
    assert world.look(2).found == []
    world.now = world.now.replace(day=9)
    december(world)
    result = world.look(9)
    news = told(result)
    # Windows may have installed it by itself since, and nothing here can tell.
    assert set(EXPLOITED) <= set(news)
    assert set(news.values()) == {(Step.LISTED, Doubt.LATER_UPDATE)}
    assert headline([result]) == ""
    (line,) = [one for one in lines(result.found) if one.name == "Windows updates"]
    assert line.fix == ("windows_update", "KB5143584")
    text = render(result, everything=True)
    assert "newer than the login: Windows may have installed the update since" in text
    assert "install the current Windows updates, at least KB5143584" in text
    # It stays in the output, and is no news again.
    again = world.look(10)
    assert told(again) == {} and [f.finding.plugin_id for f in again.found] == [UPDATE_PLUGIN_ID]
    # The report counts it as possible: "most likely not vulnerable" would not be known.
    ((later,), store) = since(world, scan).later(), world.store()
    assert (later.plugin_id, later.confidence) == (UPDATE_PLUGIN_ID, Confidence.POSSIBLE)
    (verdict,) = host_verdicts(store, scan, world.now.date())
    store.close()
    assert verdict.suggested is not None
    # (The fixtures have no score for December's flaws.)
    assert {"notable", "since_scan"} <= {r.key for r in verdict.suggested.reasons}
    assert verdict.suggested.level != "likely_vulnerable"
    # When the updates are there at the next login, it is gone.
    world.scan(11, HOST, ssh=(login(),))
    assert world.look(12).found == []


def test_a_flaw_that_the_scan_named_is_told_when_it_is_exploited(world: World) -> None:
    """The finding gets another id then, and the rest of its flaws are no news."""
    old = world.scan(1, HOST, ssh=(login(revision=5761),))
    before = finding_of(world, old)
    assert before is not None and len(before.cve) > 10
    cve = next(c for c in before.cve if world.db.kev(c) is None)
    exploited(world, cve)
    result = world.look(3)
    assert told(result) == {cve: (Step.EXPLOITED, None)}
    (found,) = result.found
    assert found.finding.id != before.id
    assert "1 exploited" in headline([result])
    # Both ids are one finding in the assessment, and the later one stands.
    later = since(world, old).later()
    assert [f.id for f in counted([before], later)] == [found.finding.id]
    assert told(world.look(4)) == {}
    # The next scheduled scan has the new id, and knows that it was told.
    assert noticed(world, old, world.scan(5, HOST, ssh=(login(revision=5761),))) == ([], [])


def test_updates_that_were_out_before_the_login_are_no_later_ones(world: World) -> None:
    """Microsoft's data was fetched after the scan: the host lacked them all the same."""
    fresh = VulnDb(world.path.parent / "fresh.sqlite")
    fill(fresh, msrc=False)
    world.db.close()
    world.db = fresh
    world.synced()
    exploited(world)
    world.scan(1, HOST, ssh=(login(revision=5761),))
    for path in sorted((FIXTURES / "msrc").glob("*-*.json")):
        with fresh.transaction():
            fresh.replace_windows_fixes(
                path.stem, parse_document(path.stem, path.read_bytes()).fixes
            )
    december(world)
    news = told(world.look(9))
    doubts = {cve: doubt for cve, (_, doubt) in news.items()}
    assert {doubts[cve] for cve in EXPLOITED} == {Doubt.LATER_UPDATE}
    assert None in doubts.values()  # November's


@pytest.mark.parametrize(
    ("read", "month", "had", "after"),
    [
        (date(2026, 12, 20), "2026-11", "2026-10", False),
        (date(2026, 12, 20), "2027-01", "2026-12", True),
        (date(2026, 12, 20), "2026-12", "2026-11", False),  # out on the 8th, and not installed
        (date(2026, 12, 8), "2026-12", "2026-11", True),
        (date(2026, 12, 9), "2026-12", "2026-12", True),  # the second one of the month
        (date(2026, 12, 20), "", "2026-12", True),  # neither a month nor a record
    ],
)
def test_when_an_update_came(world: World, read: date, month: str, had: str, after: bool) -> None:
    assert Judge(world.db).came_after("CVE-2026-1", read, month, had) is after


def test_the_day_of_a_monthly_update_is_known(world: World) -> None:
    """Whenever the flaw became known: Microsoft can name it weeks after its fix."""
    with world.db.transaction():
        world.db.upsert_cves("cvelist", [CveRecord("CVE-2026-1", "2026-12-08T17:00:00Z", "", "")])
    judge = Judge(world.db)
    for of_month, after in ((10, True), (11, False), (20, False)):  # it came on the 10th
        read = date(2026, 11, of_month)
        assert judge.came_after("CVE-2026-1", read, "2026-11", "2026-10", monthly=True) is after


def test_the_month_of_an_update_is_not_that_of_the_document(world: World) -> None:
    """Microsoft's own rows: October's document names a flaw that only November's update
    fixes, and December's names two that November's update had fixed already."""
    december(world)
    data = MsrcData(world.db).release("server-2022", "")
    assert data is not None
    late, early = "CVE-2026-111497", "CVE-2026-122184"
    assert [data.first_month[c] for c in (late, early)] == ["2026-10", "2026-12"]
    assert [data.came_in(c, 5761, "ordinary") for c in (late, early)] == [("2026-11", True)] * 2
    # One beside the monthly one has no day that Microsoft's data tells.
    assert data.came_in("CVE-2025-59287", 4294, "ordinary") == ("2025-10", False)
    # .NET Framework: August's document names October's update for one of its flaws.
    dotnet = {fix.kb: cve for cve, fix in data.dotnet["4.8.1"].items()}
    assert data.kb_month["5127693"] == "2026-10"
    assert data.dotnet_came_in(dotnet["5127693"]) == "2026-10"


def test_the_month_of_an_update_that_two_documents_name(world: World) -> None:
    """Rows as Microsoft has them (2026-12-29), shortened: August's document got September's
    update for .NET Framework, an extra update for September's own, and May's document names a
    hotpatch from March beside the update for ordinary hosts."""

    def row(month: str, cve: str, revision: int, kb: str, kind: str = "ordinary") -> WindowsFix:
        return WindowsFix(month, month, "a-release", "", cve, kind, revision, kb, "Windows")

    rows = [
        row("2026-03", "CVE-2026-1", 4893, "KB3"),
        row("2026-03", "CVE-2026-2", 4830, "KB3H", "hotpatch"),
        row("2026-03", "CVE-2026-3", 4830, "KB3H", "hotpatch"),
        *(row("2026-05", f"CVE-2026-{n}", 5139, "KB5") for n in (4, 5, 6)),
        row("2026-05", "CVE-2026-4", 4830, "KB3H", "hotpatch"),
        *(row("2026-08", f"CVE-2026-{n}", 5400, "KB8") for n in (7, 8, 9)),
        row("2026-08", "CVE-2026-10", 5510, "KB9X"),
        *(row("2026-09", f"CVE-2026-{n}", 5500, "KB9") for n in (11, 12, 13)),
        row("2026-08", "CVE-2026-14", 9345, "KB9N", "dotnet-4.8.1"),
        row("2026-09", "CVE-2026-15", 9345, "KB9N", "dotnet-4.8.1"),
    ]
    with world.db.transaction():
        for month in {r.month for r in rows}:
            world.db.replace_windows_fixes(month, [r for r in rows if r.month == month])
    data = MsrcData(world.db).release("a-release", "")
    assert data is not None
    assert data.dotnet_came_in("CVE-2026-14") == "2026-09"
    assert data.came_in("CVE-2026-10", 5500, "ordinary") == ("2026-09", False)
    # The host is said to lack May's update, and cannot install the hotpatch.
    assert data.came_in("CVE-2026-4", 4800, "ordinary") == ("2026-05", True)
    assert data.came_in("CVE-2026-4", 4800, "hotpatch")[0] == "2026-03"


def test_an_older_update_is_sure_whatever_document_names_the_flaw(world: World) -> None:
    """November's was out three weeks before the login, and December's document names the flaw."""
    flaw = "CVE-2026-122184"
    world.scan(1, HOST, ssh=(login(revision=5761),))
    world.now = world.now.replace(day=9)
    december(world)
    exploited(world, *EXPLOITED, flaw)
    result = world.look(9)
    said = told(result)
    assert said[flaw] == (Step.EXPLOITED, None)
    assert {said[one] for one in EXPLOITED} == {(Step.LISTED, Doubt.LATER_UPDATE)}
    assert headline([result]) == "1 program(s) with new vulnerabilities: 1 exploited"


def test_a_flaw_without_a_month_goes_by_its_own_date(world: World) -> None:
    world.cve("CVE-2026-1", published="2026-12-05T00:00:00Z")
    judge = Judge(world.db)
    assert judge.came_after("CVE-2026-1", date(2026, 12, 5), "", "") is True
    assert judge.came_after("CVE-2026-1", date(2026, 12, 6), "", "") is False


def test_a_login_from_before_the_extended_updates_does_not_lack_them() -> None:
    rows = [
        WindowsFix(month, month, "10-22h2", "x64", f"CVE-2027-{n}", "ordinary", n, str(n), "")
        for month, n in (("2026-12", 100), ("2027-01", 110), ("2027-02", 120))
    ]
    line, cycle = update_line(rows), EolRelease("10-22h2", eol_from="2027-01-12")

    def said(revision: int, read: datetime | None) -> bool | None:
        return has_esu(line, cycle, revision, read)

    assert said(110, datetime(2027, 1, 20, tzinfo=UTC)) is None  # the first came in February
    assert said(110, datetime(2027, 2, 20, tzinfo=UTC)) is None  # perhaps not offered yet
    assert said(110, datetime(2027, 3, 5, tzinfo=UTC)) is False
    assert said(110, None) is False
    assert said(120, datetime(2027, 2, 20, tzinfo=UTC)) is True


def test_updates_told_under_another_id_are_no_news(world: World) -> None:
    """Every new exploited flaw gives the finding another id, here three times."""
    world.scan(1, HOST, ssh=(login(revision=5870),))
    world.now = world.now.replace(day=9)
    december(world)
    (first,) = world.look(9).found
    assert len(first.told) > 3
    ids, more = {first.finding.id}, [cve for cve in first.finding.cve if cve not in EXPLOITED]
    for number in (1, 2):
        exploited(world, *EXPLOITED, *more[:number])
        for hours in (0, 0.5):
            result = world.look(9 + number + hours)
            assert told(result) == {}
        ids.add(result.found[0].finding.id)
    assert len(ids) == 3


def test_support_that_ends_after_the_login_is_told_once(world: World) -> None:
    """Windows Server 2016, on 12 January 2027."""
    world.scan(19, HOST, ssh=(login(14393, 9784),))
    assert world.look(20).found == []
    result = world.look(50)
    (line,) = [one for one in lines(result.found) if one.without_cve == "end_of_life"]
    assert "Windows Server 2016" in line.name and line.new
    (found,) = [f for f in result.found if f.finding.plugin_id == "windows-eol"]
    unknown = "Sussus did not check whether this host has them"
    assert unknown in found.finding.description
    # The first Extended Security Update comes in February. The login could not show it.
    month = "2027-02"
    fix = WindowsFix(month, month, "server-2016", "", "CVE-2027-1", "ordinary", 9999, "1", "")
    with world.db.transaction():
        world.db.replace_windows_fixes(month, [fix])
    world.synced("msrc")
    after = {f.finding.plugin_id: f for f in world.look(75).found}
    assert unknown in after["windows-eol"].finding.description
    assert not any(one.new for one in after["windows-eol"].told)


def test_the_scan_s_word_stands_without_microsofts_data(world: World) -> None:
    """It named a flaw, and that one is exploited now: which build fixes it is not asked."""
    old = world.scan(1, HOST, ssh=(login(revision=5761),))
    before = finding_of(world, old)
    assert before is not None
    cve = next(c for c in before.cve if world.db.kev(c) is None)
    fresh = VulnDb(world.path.parent / "fresh.sqlite")
    fill(fresh, msrc=False)
    world.db.close()
    world.db = fresh
    world.synced()
    exploited(world, cve)
    assert told(world.look(2)) == {cve: (Step.EXPLOITED, None)}


def test_nothing_is_gone_when_microsofts_data_is(world: World) -> None:
    scan = world.scan(1, HOST, ssh=(login(revision=5870),))
    world.now = world.now.replace(day=9)
    december(world)
    world.look(9)
    fresh = VulnDb(world.path.parent / "fresh.sqlite")
    fill(fresh, msrc=False)
    world.db.close()
    world.db = fresh
    world.synced()
    result = world.look(10)
    assert result.gone == [] and result.news == [] and "msrc" in result.missing
    assert [f.plugin_id for f in since(world, scan).later()] == [UPDATE_PLUGIN_ID]


def test_what_microsofts_data_never_said_ends_without_it(world: World) -> None:
    """A program's vulnerability that NVD withdrew, while only the Windows rows are missing."""
    grafana = Service(port=3000, name="http")
    web = Host(address="10.0.0.5", services=(grafana,))
    seen = ComponentSeen(
        host=web.address,
        port=3000,
        product="grafana:grafana",
        version="9.5.2",
        plugin_id="web-product",
        label="Grafana",
    )
    scan = world.scan(1, HOST, web, components=(seen,), ssh=(login(revision=5870),))
    world.now = world.now.replace(day=9)
    december(world)
    world.cve("CVE-2026-1001", nvd("grafana", "grafana", end_excl="9.5.4"), score=9.8)
    world.look(9)
    named = {f.plugin_id: f.id for f in since(world, scan).later()}
    assert set(named) == {UPDATE_PLUGIN_ID, "cve-version-match"}
    fresh = VulnDb(world.path.parent / "fresh.sqlite")
    fill(fresh, msrc=False)
    world.db.close()
    world.db = fresh
    world.synced()
    result = world.look(10)
    assert result.missing == ["msrc"]
    assert result.gone == [(scan, named["cve-version-match"])]
    assert [f.plugin_id for f in since(world, scan).later()] == [UPDATE_PLUGIN_ID]


def test_dotnet_is_told_apart(world: World) -> None:
    packages = (ROLLUP.format("20348.5870"), DOTNET.format("4800"))
    world.scan(1, HOST, ssh=(login(revision=5870, packages=packages, dotnet_release=528449),))
    world.now = world.now.replace(day=9)
    december(world)
    result = world.look(9)
    names = {line.name for line in lines(result.found)}
    assert names == {"Windows updates", ".NET Framework updates"}
    assert {step for step, _ in told(result, DOTNET_PLUGIN_ID).values()} == {Step.LISTED}


# -- the network's guesses --------------------------------------------------------------


def guessed(world: World, scan: str) -> set[str]:
    store = world.store()
    try:
        return {c for f in store.findings(scan) if f.plugin_id == KEV_PLUGIN_ID for c in f.cve}
    finally:
        store.close()


def guesses(result: Comparison) -> set[str]:
    found = [*result.found, *(one for some in result.first.values() for one in some)]
    return {c for one in found if one.finding.plugin_id == KEV_PLUGIN_ID for c in one.finding.cve}


@pytest.mark.parametrize("second", ["", "failed", "none"])
def test_a_guess_that_the_login_answered_is_not_brought_back(world: World, second: str) -> None:
    """Not in the scan with the login, and not by a later one without."""
    server = SEEN.model_copy(update={"version": "10.0.14393"})
    network = world.scan(0, HOST, components=(server,))
    assert "CVE-2020-1472" in guessed(world, network)
    scan = world.scan(1, HOST, components=(server,), ssh=(login(14393, 9784),))
    assert "CVE-2020-1472" not in guessed(world, scan)
    if second:
        failed = (FAILED,) if second == "failed" else ()
        later = world.scan(2, HOST, components=(server,), ssh=failed)
        assert "CVE-2020-1472" in guessed(world, later)
    result = world.look(3)
    assert "CVE-2020-1472" not in guesses(result)
    assert told(result, KEV_PLUGIN_ID) == {}


def test_an_answered_guess_stays_answered_without_microsofts_data(world: World) -> None:
    server = SEEN.model_copy(update={"version": "10.0.14393"})
    scan = world.scan(1, HOST, components=(server,), ssh=(login(14393, 9784),))
    fresh = VulnDb(world.path.parent / "fresh.sqlite")
    fill(fresh, msrc=False)
    world.db.close()
    world.db = fresh
    world.synced()
    result = world.look(2)
    assert not guesses(result) - guessed(world, scan) and told(result, KEV_PLUGIN_ID) == {}


def test_a_new_guess_is_told_only_where_no_login_answers_it(world: World) -> None:
    """Zerologon enters CISA's catalogue after both scans, and one host was logged in to."""
    cve = "CVE-2020-1472"
    not_exploited(world, cve)
    server = SEEN.model_copy(update={"version": "10.0.14393"})
    other = HOST.model_copy(update={"address": "192.0.2.11"})
    without = server.model_copy(update={"host": other.address})
    world.scan(1, HOST, other, components=(server, without), ssh=(login(14393, 9784),))
    exploited(world)
    news = [
        (one.finding.host, new.item.step)
        for one in world.look(2).news
        if one.finding.cve == (cve,)
        for new in one.new
    ]
    assert news == [(other.address, Step.LISTED)]


@pytest.mark.parametrize("version_read", [True, False])
def test_a_later_scan_without_a_login_makes_no_new_guess(world: World, version_read: bool) -> None:
    """Zerologon enters CISA's catalogue after both scans. The login of the first one answers
    it, also when only the second one read a version from the network to guess by."""
    cve = "CVE-2020-1472"
    not_exploited(world, cve)
    server = SEEN.model_copy(update={"version": "10.0.14393"})
    network = (server,) if version_read else ()
    world.scan(1, HOST, components=network, ssh=(login(14393, 9784),))
    world.scan(2, HOST, components=(server,), ssh=(FAILED,))
    exploited(world)
    assert cve not in guesses(world.look(3))


def test_support_goes_by_the_last_login(world: World) -> None:
    """The host gets Extended Security Updates, which only a login can see. A flaw that the
    login says nothing of is then no more certain than on any other Windows."""
    cve, month = "CVE-2025-33073", "2027-02"
    not_exploited(world, cve)
    fix = WindowsFix(month, month, "server-2016", "", "CVE-2027-1", "ordinary", 9999, "1", "")
    with world.db.transaction():
        world.db.replace_windows_fixes(month, [fix])
    server = SEEN.model_copy(update={"version": "10.0.14393"})
    first = world.scan(80, HOST, components=(server,), ssh=(login(14393, 9999),))
    second = world.scan(81, HOST, components=(server,), ssh=(FAILED,))
    ends = [finding_of(world, scan, "windows-eol") for scan in (first, second)]
    assert ends[0] is None and ends[1] is not None
    exploited(world, cve)
    result = world.look(82)
    assert told(result, "windows-eol") == {}
    assert told(result, KEV_PLUGIN_ID)[cve][0] is Step.LISTED


# -- the OpenSSH server ------------------------------------------------------------------


def test_the_openssh_server_is_one_thing_whatever_its_id(world: World) -> None:
    host = ssh_host("for_Windows_8.1")
    old = world.scan(1, host, ssh=(login(revision=5870),))
    before = finding_of(world, old, OPENSSH_PLUGIN_ID)
    assert before is not None and HIGH_EPSS not in before.cve
    world.now = world.now.replace(day=9)
    december(world)
    result = world.look(9)
    # A server without an update in two years: not one that Windows keeps up to date.
    assert told(result, OPENSSH_PLUGIN_ID) == {HIGH_EPSS: (Step.SERIOUS, None)}
    (line,) = [one for one in lines(result.found) if one.name.startswith("OpenSSH")]
    assert line.name == "OpenSSH for Windows 8.1" and line.fix[0] == "openssh_windows"
    exploited(world, *EXPLOITED, HIGH_EPSS)
    again = world.look(10)
    assert told(again, OPENSSH_PLUGIN_ID) == {HIGH_EPSS: (Step.EXPLOITED, None)}
    assert told(world.look(11), OPENSSH_PLUGIN_ID) == {}
    # A newer scan sees that it was updated.
    world.scan(12, ssh_host("for_Windows_9.5"), ssh=(login(),))
    assert OPENSSH_PLUGIN_ID not in {f.finding.plugin_id for f in world.look(13).found}


def test_older_data_takes_no_flaw_from_the_openssh_server(world: World) -> None:
    december(world)
    seen = tuple(seen_version("10.0.20348"))
    old = world.scan(9, ssh_host("for_Windows_8.1"), findings=seen)
    before = finding_of(world, old, OPENSSH_PLUGIN_ID)
    assert before is not None and HIGH_EPSS in before.cve
    with world.db.transaction():
        world.db.replace_windows_fixes(DECEMBER, ())
    exploited(world, *EXPLOITED, HIGH_EPSS)
    assert told(world.look(10), OPENSSH_PLUGIN_ID) == {HIGH_EPSS: (Step.EXPLOITED, None)}


def test_a_database_without_cisas_catalogue_changes_no_finding(world: World) -> None:
    """A resumed scan is matched again. The finding's id names the exploited flaw."""
    december(world)
    exploited(world, *EXPLOITED, HIGH_EPSS)
    host = ssh_host("for_Windows_8.1")
    scan = world.scan(9, host, findings=tuple(seen_version("10.0.20348")))
    before = finding_of(world, scan, OPENSSH_PLUGIN_ID)
    assert before is not None and before.kev
    with VulnDb(world.path.parent / "fresh.sqlite") as fresh:
        fill(fresh, kev=False)
    summary = ScanSummary(scan_id=scan, status="completed", engine="nmap", hosts=[host])
    assert finalize_findings(summary, scan, world.path, fresh.path).error is None
    assert finding_of(world, scan, OPENSSH_PLUGIN_ID) == before


READS = ("get_scan", "hosts", "findings", "ssh_hosts", "scan_info", "tasks", "first_seen")


@pytest.mark.parametrize("read", READS)
def test_a_report_and_a_diff_tell_of_one_state(
    world: World, monkeypatch: pytest.MonkeyPatch, read: str
) -> None:
    """The scan's matching is stored by another process while they read the store."""
    old = world.scan(0, HOST, ssh=(login(revision=5761),))
    scan = world.scan(1, HOST, ssh=(login(revision=5761),), with_data=False)
    summary = ScanSummary(scan_id=scan, status="completed", engine="nmap", hosts=[HOST])
    real = getattr(EngagementStore, read)
    waiting: list[str] = []

    def stored_meanwhile(self: EngagementStore, *args: Any, **named: Any) -> Any:
        if waiting:
            waiting.clear()
            assert finalize_findings(summary, scan, world.path, world.db.path).error is None
        return real(self, *args, **named)

    monkeypatch.setattr(EngagementStore, read, stored_meanwhile)

    def report(store: EngagementStore) -> Any:
        return report_to_dict(build_report(store, scan, lang="en", plugins={}, now=world.now))

    def changes(store: EngagementStore) -> Any:
        diff = diff_scans(ScanSnapshot.from_store(store, old), ScanSnapshot.from_store(store, scan))
        return [(e.change, e.reason, e.finding.id) for e in diff.entries]

    path = world.path
    for name, tell in (("report", report), ("diff", changes)):
        world.path = path.with_name(f"{name}.sqlite")
        shutil.copy(path, world.path)
        store = world.store()
        before = tell(store)
        waiting.append(read)
        meanwhile = tell(store)
        assert not waiting or (name == "diff" and read in ("first_seen", "tasks"))
        waiting.clear()
        finalize_findings(summary, scan, world.path, world.db.path)
        after = tell(store)
        store.close()
        assert before != after and meanwhile in (before, after)


def test_a_scan_without_a_database_leaves_no_gap_that_was_filled_later(world: World) -> None:
    scan = world.scan(1, ssh_host("for_Windows_8.1"), with_data=False)

    def gaps() -> list[str]:
        store = world.store()
        (verdict,) = host_verdicts(store, scan, world.now.date())
        store.close()
        assert verdict.suggested is not None
        reasons = [r for r in verdict.suggested.reasons if r.key == "check_gaps"]
        return [example for reason in reasons for example in reason.examples]

    assert gaps() == [f"{OPENSSH_PLUGIN_ID} (22)"]
    world.look(2)
    assert gaps() == []
    # Whatever the operator decides about it: the check has answered.
    (found,) = since(world, scan).later()
    for state in ("false_positive", "accepted_risk"):
        world.triage(found.id, state)
        assert gaps() == []
    # Decided before the comparison too: nothing is shown, and the check has answered.
    world.triage(found.id, "false_positive")
    scan = world.scan(3, ssh_host("for_Windows_8.1"), with_data=False)
    world.look(4)
    assert gaps() == []
    assert since(world, scan).later() == []


def test_updates_that_were_found_later_are_no_gap(world: World) -> None:
    scan = world.scan(1, HOST, ssh=(login(revision=5761),), with_data=False)

    def gaps() -> tuple[str, ...]:
        store = world.store()
        (verdict,) = host_verdicts(store, scan, world.now.date())
        store.close()
        assert verdict.suggested is not None
        return next(r.examples for r in verdict.suggested.reasons if r.key == "check_gaps")

    assert gaps() == (UPDATE_PLUGIN_ID, DOTNET_PLUGIN_ID)
    world.look(2)
    assert gaps() == (DOTNET_PLUGIN_ID,)  # its files say nothing of what is missing
    # A false positive does not say what else could not be told of the updates.
    (found,) = since(world, scan).later()
    world.triage(found.id, "false_positive")
    assert gaps() == (UPDATE_PLUGIN_ID, DOTNET_PLUGIN_ID)


@pytest.mark.parametrize(
    ("named", "level"),
    [
        ("epss", "somewhat_vulnerable"),  # told as serious, but it is not rated
        ("high", "likely_vulnerable"),
        ("in KEV at the scan", "likely_vulnerable"),
    ],
)
def test_a_flaw_beside_a_later_update_counts_as_what_it_is(
    world: World, named: str, level: str
) -> None:
    """All the updates a host lacks are one finding. December's flaws, exploited and High, may
    have been fixed since. One that the scan named is sure."""
    before = finding_of(world, world.scan(0, HOST, ssh=(login(revision=5761),)))
    assert before is not None
    cve = next(c for c in before.cve if world.db.kev(c) is None)
    kev = (cve,) if named == "in KEV at the scan" else ()
    exploited(world, *kev)
    scan = world.scan(1, HOST, ssh=(login(revision=5761),))
    world.now = world.now.replace(day=9)
    with world.db.transaction():
        world.db.replace_epss([(cve, 0.12, 0.95)])
    world.synced("epss")
    december(world)
    exploited(world, *EXPLOITED, *kev)
    for one in (EXPLOITED[0], *((cve,) if named == "high" else ())):
        world.cve(one, score=8.8)
    said = told(world.look(9))
    if not kev:
        assert said[cve] == (Step.SERIOUS, None)
    assert {said[one] for one in EXPLOITED} == {(Step.LISTED, Doubt.LATER_UPDATE)}
    store = world.store()
    (verdict,) = host_verdicts(store, scan, world.now.date())
    store.close()
    assert verdict.suggested is not None
    assert verdict.suggested.level == level


@pytest.mark.parametrize(("again", "unread"), [(False, False), (True, False), (False, True)])
def test_diff_says_when_watch_told_of_updates_whose_id_has_changed(
    world: World, again: bool, unread: bool
) -> None:
    """The title has no month when the login did not read which updates the host gets."""
    old = world.scan(1, HOST, ssh=(login(26100, 33822),))
    world.now = world.now.replace(day=9)
    december(world)
    (found,) = world.look(9).news
    day = world.now
    cve = next(c for c in found.finding.cve if world.db.kev(c) is None)
    exploited(world, *EXPLOITED, cve)
    if again:
        world.look(12)
    result = packages_unread(26100, 33822) if unread else login(26100, 33822)
    new = world.scan(13, HOST, ssh=(result,))
    store = world.store()
    diff = diff_scans(ScanSnapshot.from_store(store, old), ScanSnapshot.from_store(store, new))
    store.close()
    (entry,) = [e for e in diff.entries if e.finding.plugin_id == UPDATE_PLUGIN_ID]
    assert entry.change is Change.NEW and entry.finding.id != found.finding.id
    assert (entry.finding.title == found.finding.title) is not unread
    assert entry.told == day


def test_missing_updates_stand_once_when_their_id_changes_and_a_source_is_missing(
    world: World,
) -> None:
    scan = world.scan(1, HOST, ssh=(login(revision=5870),))
    world.now = world.now.replace(day=9)
    december(world)
    world.synced("epss")
    (first,) = world.look(9).news
    cve = next(c for c in first.finding.cve if world.db.kev(c) is None)
    fresh_database(world)
    exploited(world, *EXPLOITED, cve)
    assert world.look(10).missing == ["epss"]
    (left,) = since(world, scan).found
    assert left.finding.id != first.finding.id and left.finding.kev


def test_a_serious_flaw_stays_sure_when_a_source_is_missing(world: World) -> None:
    """Rated after the scan. Then the database is made again without NVD, with newer updates."""
    scan = world.scan(1, HOST, ssh=(login(revision=5761),))
    before = finding_of(world, scan)
    assert before is not None
    cve = next(c for c in before.cve if world.db.kev(c) is None)
    world.cve(cve, score=8.8)
    assert told(world.look(3))[cve] == (Step.SERIOUS, None)

    def level() -> str:
        store = world.store()
        (verdict,) = host_verdicts(store, scan, world.now.date())
        store.close()
        assert verdict.suggested is not None
        return verdict.suggested.level

    assert level() == "likely_vulnerable"
    world.now = world.now.replace(day=9)
    fresh_database(world, nvd=False)
    for when in (10, 11):
        assert "nvd" in str(world.look(when).missing)
        assert level() == "likely_vulnerable"


def fresh_database(world: World, nvd: bool = True, **without: bool) -> None:
    """The database is made again, with December's updates."""
    world.db.close()
    world.db = VulnDb(world.path.parent / "fresh.sqlite")
    fill(world.db, **without)
    path = FIXTURES / "msrc" / f"{DECEMBER}.json"
    with world.db.transaction():
        world.db.replace_windows_fixes(DECEMBER, parse_document(DECEMBER, path.read_bytes()).fixes)
    if nvd:
        world.synced()


def test_without_cisas_catalogue_an_exploited_flaw_stays_one(world: World) -> None:
    scan = world.scan(1, HOST, ssh=(login(revision=5761),))
    before = finding_of(world, scan)
    assert before is not None
    cve = next(c for c in before.cve if world.db.kev(c) is None)
    exploited(world, cve)
    assert told(world.look(3)) == {cve: (Step.EXPLOITED, None)}
    fresh_database(world, kev=False)
    # December's updates make a finding again, under the id without an exploited flaw.
    assert world.look(10).missing == ["kev"]
    (left,) = since(world, scan).found
    assert left.finding.kev and left.step is Step.EXPLOITED
    store = world.store()
    (verdict,) = host_verdicts(store, scan, world.now.date())
    store.close()
    assert verdict.suggested is not None and verdict.suggested.level == "likely_vulnerable"


def test_without_epss_a_serious_flaw_stays_one_under_a_new_id(world: World) -> None:
    scan = world.scan(1, HOST, ssh=(login(revision=5761),))
    before = finding_of(world, scan)
    assert before is not None
    serious, worse = [c for c in before.cve if world.db.kev(c) is None][:2]
    with world.db.transaction():
        world.db.replace_epss([(serious, 0.12, 0.95)])
    world.synced("epss")
    assert told(world.look(3)) == {serious: (Step.SERIOUS, None)}
    fresh_database(world)
    with world.db.transaction():
        world.db.replace_epss([])
    exploited(world, *EXPLOITED, worse)
    assert world.look(10).missing == ["epss"]
    (left,) = since(world, scan).found
    steps = {one.item.cve: one.item.step for one in left.told}
    assert (steps[serious], steps[worse]) == (Step.SERIOUS, Step.EXPLOITED)


def test_diff_gives_no_date_to_updates_that_watch_did_not_tell_of(world: World) -> None:
    """It told of November's. The host has got those, and lacks December's now."""
    path = FIXTURES / "msrc" / "2026-Nov.json"
    with world.db.transaction():
        world.db.replace_windows_fixes("2026-Nov", ())
    old = world.scan(1, HOST, ssh=(login(revision=5761),))
    with world.db.transaction():
        fixes = parse_document("2026-Nov", path.read_bytes()).fixes
        world.db.replace_windows_fixes("2026-Nov", fixes)
    world.synced("msrc")
    assert told(world.look(3))
    world.now = world.now.replace(day=9)
    december(world)
    new = world.scan(13, HOST, ssh=(login(revision=5870),))
    store = world.store()
    diff = diff_scans(ScanSnapshot.from_store(store, old), ScanSnapshot.from_store(store, new))
    store.close()
    updates = [e for e in diff.entries if e.finding.plugin_id == UPDATE_PLUGIN_ID]
    assert [(e.change, e.told) for e in updates if e.change is Change.NEW] == [(Change.NEW, None)]


def test_the_names_of_updates_are_translated(world: World) -> None:
    world.scan(1, HOST, ssh=(login(revision=5761),), with_data=False)
    world.look(2)
    found = [one for some in world.look(3).first.values() for one in some]
    named = {lang: [row["name"] for row in table(found, lang)] for lang in LANGUAGES}
    assert named == {"nb": ["Windows-oppdateringer"], "en": ["Windows updates"]}


# -- the notice of a scheduled scan --------------------------------------------------------


def night(
    world: World,
    when: float,
    result: SshHostResult,
    version: str = "10.0.20348",
    with_data: bool = True,
) -> str:
    """A run of the schedule, on a host that says its version to the network too."""
    seen, info = SEEN.model_copy(update={"version": version}), {"schedule": "nightly"}
    return world.scan(when, HOST, components=(seen,), ssh=(result,), with_data=with_data, info=info)


def packages_unread(build: int, revision: int) -> SshHostResult:
    """A login that did not learn whether the host gets hotpatches."""
    result = login(build, revision, packages=())
    assert result.windows is not None
    result.windows.packages = None
    result.commands[4] = CommandRun("win-packages", 1)
    return result


def held(world: World, scan: str) -> set[str]:
    store = world.store()
    try:
        by_id = {f.id: f for f in store.findings(scan)}
        return {c for i in store.scan_info(scan)[HELD_BACK] for c in by_id[i].cve}
    finally:
        store.close()


# Only SSH answers: without a login, nothing tells which Windows it is.
SSH_ONLY = Host(address=ADDRESS, services=ssh_host("for_Windows_8.1").services[:1])
GITHUB = login(openssh_packages=())  # the server is a build from GitHub: no flaw is listed


def openssh_night(world: World, when: float, result: SshHostResult) -> str:
    return world.scan(when, SSH_ONLY, ssh=(result,), info={"schedule": "nightly"})


def test_an_openssh_server_is_told_once_whether_the_login_works_or_not(world: World) -> None:
    results = (login(), FAILED, login(), FAILED, FAILED, login(), GITHUB, FAILED, login())
    last, named = "", []
    for when, result in enumerate(results):
        scan = openssh_night(world, when, result)
        now = finding_of(world, scan, OPENSSH_PLUGIN_ID)
        assert now is not None
        named.append(bool(now.cve))
        if last:
            assert noticed(world, last, scan, Severity.LOW) == ([], [])
        last = scan
    assert named == [result.logged_in and result is not GITHUB for result in results]
    # One of its flaws is exploited on a night without a login: told by the next one.
    cve = next(c for c in finding_of(world, last, OPENSSH_PLUGIN_ID).cve)  # type: ignore[union-attr]
    exploited(world, cve)
    failed = openssh_night(world, 9, FAILED)
    assert noticed(world, last, failed) == ([], [])
    new = openssh_night(world, 10, login())
    now = finding_of(world, new, OPENSSH_PLUGIN_ID)
    assert now is not None and noticed(world, failed, new, Severity.CRITICAL) == ([now.id], [])


def test_a_new_flaw_of_an_openssh_server_waits_for_a_login(world: World) -> None:
    """The data gets it on a night without a login, which names none of the server's flaws."""
    first = openssh_night(world, 0, login())
    december(world)
    flaw = "CVE-2026-125570"
    with world.db.transaction():
        path = FIXTURES / "msrc" / f"{DECEMBER}.json"
        rows = parse_document(DECEMBER, path.read_bytes()).fixes
        like = newest(rows)
        row = replace(like, cve_id=flaw, component=OPENSSH_COMPONENT)
        world.db.replace_windows_fixes(DECEMBER, [*rows, row])
    world.cve(flaw, score=8.1)
    failed = openssh_night(world, 9, FAILED)
    assert noticed(world, first, failed, Severity.HIGH) == ([], [])
    after = openssh_night(world, 10, login())
    now = finding_of(world, after, OPENSSH_PLUGIN_ID)
    assert now is not None and set(now.cve) == {OPENSSH_FLAW, flaw}
    assert noticed(world, failed, after, Severity.HIGH) == ([], [([flaw], False)])
    assert noticed(world, after, openssh_night(world, 11, login()), Severity.HIGH) == ([], [])


@pytest.mark.parametrize("own", [True, False])
def test_an_exploited_flaw_of_a_server_that_a_login_showed(world: World, own: bool) -> None:
    """The network shows the release, and so which flaws Windows' own server has. A login had
    shown that this one is a build from GitHub."""
    host = SSH_ONLY.model_copy(update={"services": (*SSH_ONLY.services, *HOST.services)})
    shows = tuple(seen_version("10.0.20348"))

    def run(when: float, result: SshHostResult) -> str:
        info = {"schedule": "nightly"}
        return world.scan(when, host, findings=shows, ssh=(result,), info=info)

    first = run(0, login() if own else GITHUB)
    exploited(world, OPENSSH_FLAW)
    failed = run(1, FAILED)
    now = finding_of(world, failed, OPENSSH_PLUGIN_ID)
    assert now is not None and now.cve == (OPENSSH_FLAW,)
    assert noticed(world, first, failed, Severity.HIGH) == ([now.id] if own else [], [])
    after = run(2, login() if own else GITHUB)
    assert noticed(world, failed, after, Severity.HIGH) == ([], [])


@pytest.mark.parametrize(
    ("nights", "tells"),
    [
        ((login(),), True),
        ((login(), FAILED), True),
        ((login(), FAILED, FAILED), True),
        ((FAILED,), False),  # nothing says which release it is
        ((login(), GITHUB), False),
        ((login(), GITHUB, FAILED), False),
        ((login(), MISMATCH), False),  # another machine?
        ((login(), MISMATCH, FAILED), False),
    ],
)
def test_watch_knows_the_flaws_of_an_openssh_server_from_the_last_login(
    world: World, nights: tuple[SshHostResult, ...], tells: bool
) -> None:
    for when, login_result in enumerate(nights):
        openssh_night(world, when, login_result)
    assert world.look(4).news == []
    exploited(world, OPENSSH_FLAW)
    result = world.look(5)
    expected = {OPENSSH_FLAW: (Step.EXPLOITED, None)} if tells else {}
    assert told(result, OPENSSH_PLUGIN_ID) == expected
    assert world.look(6).news == []


def test_an_exploited_flaw_is_not_told_again_after_another_machine_answered(world: World) -> None:
    exploited(world, OPENSSH_FLAW)
    for when, result in enumerate((login(), MISMATCH, FAILED, MISMATCH, FAILED)):
        openssh_night(world, when, result)
        assert told(world.look(when + 0.5), OPENSSH_PLUGIN_ID) == {}


TWO_SERVERS = Host(
    address=ADDRESS,
    services=(
        ssh_host("for_Windows_9.5").services[0],
        ssh_host("for_Windows_8.1").services[0].model_copy(update={"port": 2222}),
        SMB,
    ),
)


@pytest.mark.parametrize("why", ["another port", "release unread"])
@pytest.mark.parametrize("login_last", [True, False])
def test_a_login_that_could_not_name_a_servers_flaws_does_not_deny_them(
    world: World, why: str, login_last: bool
) -> None:
    """A login on port 22 says nothing of the server on 2222, and one that did not read whether
    this is a server or a client does not know which flaws it has. The network showed the
    version of Windows on the other night, and so the flaw."""
    host = TWO_SERVERS if why == "another port" else ssh_host("for_Windows_8.1")
    mine = login() if why == "another port" else login(kind="", edition="")
    shows = tuple(seen_version("10.0.20348"))
    nights = [(mine, ()), (FAILED, shows)]
    for when, (result, seen) in enumerate(nights[::-1] if login_last else nights):
        world.scan(when, host, findings=seen, ssh=(result,), info={"schedule": "nightly"})
        world.look(when + 0.1)
    exploited(world, OPENSSH_FLAW)
    # When the login came last, that is the newest answer: the flaws are not known then.
    expected = {} if login_last else {OPENSSH_FLAW: (Step.EXPLOITED, None)}
    assert told(world.look(5), OPENSSH_PLUGIN_ID) == expected


def test_a_login_of_a_resumed_scan_names_the_flaws_of_a_newer_scans_server(world: World) -> None:
    older = world.scan(1, SSH_ONLY)
    stages(world, older, 1, "ports", "checks")
    newer = world.scan(3, SSH_ONLY, ssh=(FAILED,))
    stages(world, newer, 3, "ports", "checks", "ssh")
    store = world.store()
    store.save_ssh_host(older, ADDRESS, login().record())
    store.close()
    stages(world, older, 5, "ssh")
    summary = ScanSummary(scan_id=older, status="completed", engine="nmap", hosts=[SSH_ONLY])
    assert finalize_findings(summary, older, world.path, world.db.path).error is None
    assert told(world.look(6), OPENSSH_PLUGIN_ID) == {}
    exploited(world, OPENSSH_FLAW)
    assert told(world.look(7), OPENSSH_PLUGIN_ID) == {OPENSSH_FLAW: (Step.EXPLOITED, None)}


@pytest.mark.parametrize("less", ["older data", ".NET unread", "packages unread"])
def test_flaws_that_one_night_did_not_name_are_not_told_again(world: World, less: str) -> None:
    december(world)
    # Server 2016's .NET Framework is updated with Windows, when it is read which one it has.
    whole = login(14393, 8519, dotnet_release=461814)
    unread = login(14393, 8519, dotnet_release=None)
    if less == "older data":
        whole = unread = login(revision=5761)
    elif less == "packages unread":  # can be a hotpatched host: some flaws stay undecided
        whole, unread = login(26100, 33822), packages_unread(26100, 33822)
    counts, last = [], ""
    # Also with a login that failed in between.
    for when, result in enumerate((whole, unread, whole, unread, FAILED, whole)):
        old = result is not FAILED and when in (1, 3) and less == "older data"
        with world.db.transaction():
            path = FIXTURES / "msrc" / f"{DECEMBER}.json"
            rows = () if old else parse_document(DECEMBER, path.read_bytes()).fixes
            world.db.replace_windows_fixes(DECEMBER, rows)
        assert whole.windows is not None
        scan = night(world, 9 + when, result, f"10.0.{whole.windows.build}")
        now = finding_of(world, scan)
        counts.append(0 if now is None else len(now.cve))
        if last:
            assert noticed(world, last, scan, Severity.LOW) == ([], [])
        last = scan
    assert counts[0] == counts[2] == counts[5] > counts[1] == counts[3] > counts[4] == 0


@pytest.mark.parametrize("had_it", [True, False])
def test_a_serious_flaw_that_the_host_lacks_again_is_news(world: World, had_it: bool) -> None:
    """November's update fixed it, and then Microsoft names a later update for it."""
    december(world)
    path = FIXTURES / "msrc" / "2026-Nov.json"
    rows = parse_document("2026-Nov", path.read_bytes()).fixes
    of_november = [r for r in rows if r.release == "server-2022" and r.kind == "ordinary"]
    flaw = min(r.cve_id for r in of_november if r.revision == 5870 and not world.db.kev(r.cve_id))
    world.cve(flaw, score=8.8)
    first = night(world, 9, login(revision=5761 if had_it else 5870))
    second = night(world, 10, login(revision=5870))
    before = finding_of(world, second)
    assert before is not None and flaw not in before.cve
    # What it still lacks was told the night before; its id is another one, and it is not rated.
    assert noticed(world, first, second) == ([], [])
    assert noticed(world, second, third := night(world, 11, login(revision=5870))) == ([], [])
    december_rows = parse_document(
        DECEMBER, (FIXTURES / "msrc" / f"{DECEMBER}.json").read_bytes()
    ).fixes
    later = newest(december_rows)
    revised = {
        replace(r, revision=later.revision, kb=later.kb)
        if (r.cve_id, r.release, r.kind) == (flaw, "server-2022", "ordinary")
        else r
        for r in rows
    }
    with world.db.transaction():
        world.db.replace_windows_fixes("2026-Nov", revised)
    fourth = night(world, 12, login(revision=5870))
    now = finding_of(world, fourth)
    assert now is not None and now.id == before.id and flaw in now.cve
    assert noticed(world, third, fourth) == ([], [([flaw], False)])
    assert noticed(world, fourth, night(world, 13, login(revision=5870))) == ([], [])


@pytest.mark.parametrize("own", [True, False])
def test_a_new_flaw_of_a_server_from_the_network(world: World, own: bool) -> None:
    """Named from the network on a night without a login. A build from GitHub does not have
    it, and that a login read which server it is counts until another one does."""
    host = SSH_ONLY.model_copy(update={"services": (*SSH_ONLY.services, *HOST.services)})
    shows = tuple(seen_version("10.0.20348"))

    good, flaw = login() if own else GITHUB, "CVE-2026-90001"
    said, last = [], ""
    for when, result in enumerate((good, FAILED, FAILED, good, login(), FAILED)):
        if when == 2:
            path = FIXTURES / "msrc" / "2026-Nov.json"
            rows = parse_document("2026-Nov", path.read_bytes()).fixes
            row = replace(newest(rows), cve_id=flaw, component=OPENSSH_COMPONENT)
            with world.db.transaction():
                world.db.replace_windows_fixes("2026-Nov", [*rows, row])
            world.cve(flaw, score=8.1)
        scan = world.scan(when, host, findings=shows, ssh=(result,), info={"schedule": "nightly"})
        if last:
            said.append(noticed(world, last, scan))
        last = scan
    # Night 4 finds Windows' own server where GitHub's was, which was told as High already.
    assert [fresh for fresh, _ in said] == [[]] * 5
    assert [worse for _, worse in said] == [[], [([flaw], False)] if own else [], [], [], []]


def test_guesses_stay_answered_after_a_night_without_a_database(world: World) -> None:
    """That night logged in, and the next one could not."""
    seen, last = SEEN.model_copy(update={"version": "10.0.14393"}), ""
    good, info = login(14393, 9784), {"schedule": "nightly"}
    for when, (result, with_data) in enumerate(((good, True), (good, False), (FAILED, True))):
        scan = world.scan(
            when, HOST, components=(seen,), ssh=(result,), with_data=with_data, info=info
        )
        if last:
            assert noticed(world, last, scan) == ([], [])
        last = scan
    assert finding_of(world, last, KEV_PLUGIN_ID) is not None


def test_a_server_without_named_flaws_costs_no_walk_through_every_scan(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It is so every night, and there can be hundreds of scans."""
    scans = [openssh_night(world, when, GITHUB) for when in range(4)]
    monkeypatch.setattr(_History, "same_since", lambda *_: pytest.fail("read every scan"))
    for one in pairwise(scans):
        assert noticed(world, *one) == ([], [])


def test_a_login_of_a_resumed_scan_answers_the_guesses_of_a_newer_one(world: World) -> None:
    """The newer scan read the ports and the version in between."""
    seen, flaw = SEEN.model_copy(update={"version": "10.0.14393"}), "CVE-2020-1472"
    not_exploited(world, flaw)
    older = world.scan(1, HOST, components=(seen,))
    stages(world, older, 1, "ports", "checks")
    newer = world.scan(3, HOST, components=(seen,))
    stages(world, newer, 3, "ports", "checks")
    store = world.store()
    store.save_ssh_host(older, ADDRESS, login(14393, 9784).record())
    store.close()
    stages(world, older, 5, "ssh")
    summary = ScanSummary(scan_id=older, status="completed", engine="nmap", hosts=[HOST])
    assert finalize_findings(summary, older, world.path, world.db.path).error is None
    exploited(world)
    assert flaw not in guesses(world.look(7))


def stages(world: World, scan: str, when: float, *names: str) -> None:
    store = world.store()
    world.now = day(when)
    store.add_tasks(scan, [(ADDRESS, name, "") for name in names])
    for name in names:
        store.mark_task(scan, ADDRESS, name, "", "done")
    store.close()
    computed(world, scan, when)


def test_what_a_run_holds_back_is_told_in_no_form(world: World) -> None:
    """The guesses that a login had answered are all exploited: that is above any limit."""
    old = night(world, 0, login(14393, 9784), "10.0.14393")
    new = night(world, 1, FAILED, "10.0.14393")
    fresh, worse = noticed(world, old, new, Severity.LOW)
    assert "CVE-2020-1472" in held(world, new)
    store = world.store()
    named = {c for f in store.findings(new) if f.id in fresh for c in f.cve}
    store.close()
    assert worse == [] and not named & held(world, new)
    # ``watch`` says nothing of them either, on the data of that night.
    assert not guesses(world.look(2)) & held(world, new)
    # The login works again: they are answered, and nothing is left to tell.
    assert noticed(world, new, night(world, 3, login(14393, 9784), "10.0.14393")) == ([], [])


@pytest.mark.parametrize("watched", [True, False])
def test_a_flaw_that_was_told_on_a_night_without_a_login(world: World, watched: bool) -> None:
    """The comparison tells that it is exploited now. The next run that can log in would tell
    the same, though the run before it had nothing to say of the host's updates."""
    old = night(world, 0, login(revision=5761))
    before = finding_of(world, old)
    assert before is not None
    cve = next(c for c in before.cve if world.db.kev(c) is None)
    failed = night(world, 1, FAILED)
    noticed(world, old, failed)
    exploited(world, cve)
    if watched:
        assert told(world.look(2)) == {cve: (Step.EXPLOITED, None)}
    new = night(world, 3, login(revision=5761))
    now = finding_of(world, new)
    assert now is not None and now.id != before.id
    assert noticed(world, failed, new, Severity.CRITICAL) == ([] if watched else [now.id], [])
    # Known from then on, with or without a decision.
    assert noticed(world, new, night(world, 4, login(revision=5761)), Severity.LOW) == ([], [])


def test_the_end_of_support_is_told_once_by_the_network_and_a_login(world: World) -> None:
    """They are two findings, and one end of support: Windows Server 2016, 12 January 2027."""
    first = night(world, 49, FAILED, "10.0.14393")
    second = night(world, 50, login(14393, 9784), "10.0.14393")
    ends = [finding_of(world, scan, "windows-eol") for scan in (first, second)]
    assert ends[0] is not None and ends[1] is not None and ends[0].id != ends[1].id
    assert noticed(world, first, second) == ([], [])


def test_an_update_that_was_only_listed_is_told_when_a_login_still_lacks_it(world: World) -> None:
    old = night(world, 1, login(revision=5870))
    world.now = world.now.replace(day=9)
    december(world)
    assert set(told(world.look(9)).values()) == {(Step.LISTED, Doubt.LATER_UPDATE)}
    new = night(world, 10, login(revision=5870))
    now = finding_of(world, new)
    assert now is not None and now.id in noticed(world, old, new, Severity.CRITICAL)[0]
    assert noticed(world, new, night(world, 11, login(revision=5870))) == ([], [])


@pytest.mark.parametrize("state", ["accepted_risk", "false_positive"])
def test_a_decision_holds_for_the_flaws_it_was_made_about(world: World, state: str) -> None:
    old = night(world, 0, login(revision=5761))
    before = finding_of(world, old)
    assert before is not None
    world.triage(before.id, state)
    assert noticed(world, old, night(world, 1, login(revision=5761)), Severity.LOW) == ([], [])
    cve = next(c for c in before.cve if world.db.kev(c) is None)
    exploited(world, cve)
    new = night(world, 2, login(revision=5761))
    now = finding_of(world, new)
    assert now is not None and noticed(world, old, new) == ([now.id], [])


# -- installed programs (docs/ssh-windows-programs.md section 7) ---------------------------

PUTTY = ("PuTTY release 0.78 (64-bit)", "0.78.0.0")
PUTTY_LATER = ("PuTTY release 0.79 (64-bit)", "0.79.0.0")
PUTTY_UNKNOWN = ("PuTTY development snapshot 2026-12-01", "2026.12")
PUTTY_FIXED = ("PuTTY release 0.80 (64-bit)", "0.80.0.0")
CHROME = ("Google Chrome", "143.0.7499.40")
TOMCAT = ("Apache Tomcat 9.0 Tomcat9 (remove only)", "9.0.113")
VLC = ("VLC media player", "3.0.20")
IN_PUTTY = nvd("putty", "putty", end_excl="0.80")
FIXED_AT_ONCE = nvd("putty", "putty", end_excl="0.79")
VENDOR_ROW = cna("putty", "putty", "putty", start_incl="0", end_excl="0.80")
VENDOR_FIXED_IT = cna("putty", "putty", "putty", start_incl="0", end_excl="0.78")
CHROMES_OWN_ROW = cna("chrome", "google", "chrome", start_incl="0", end_excl="143.0.7499.110")
MAYBE_IN_PUTTY = replace(IN_PUTTY, conditional=True, platforms="apple:macos")
IN_CHROME = nvd("google", "chrome", end_excl="143.0.7499.110")
ONE, TWO, THREE = "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"


def with_programs(*entries: tuple[str, str]) -> SshHostResult:
    """A host with every update of Windows, and these programs in the 64-bit list."""
    return replace(login(), programs=program_list(entries))


def flaws(result: Comparison) -> list[tuple[str, Step, str, Doubt | None]]:
    """What is news of the installed programs."""
    return sorted(
        (one.item.cve, one.item.step, one.why, one.item.doubt)
        for found in result.news
        if program_of(found.finding) is not None
        for one in found.new
    )


def program_finding(world: World, scan: str) -> Finding:
    store = world.store()
    try:
        (found,) = [f for f in store.findings(scan) if program_of(f) is not None]
    finally:
        store.close()
    return found


def lines_of(world: World, name: str, *releases: EolRelease) -> None:
    with world.db.transaction():
        world.db.replace_eol([EolProduct(name, releases=releases)])
    world.synced("eol")


def test_a_flaw_of_an_installed_program_is_told_once_whatever_the_id(world: World) -> None:
    world.cve(ONE, IN_PUTTY, score=5.0)
    scan = world.scan(1, HOST, ssh=(with_programs(PUTTY),))
    first = program_finding(world, scan)
    assert flaws(world.look(2)) == []  # the scan told of it
    world.cve(TWO, IN_PUTTY, score=9.8)
    assert flaws(world.look(3)) == [(TWO, Step.SERIOUS, "new", None)]
    assert flaws(world.look(4)) == []
    # The id names the exploited flaws: a new one repeats nothing.
    exploited(world, ONE)
    result = world.look(5)
    assert flaws(result) == [(ONE, Step.EXPLOITED, "exploited", None)]
    (found,) = result.found
    assert found.finding.id != first.id
    assert [one.finding.id for one in since(world, scan).found] == [found.finding.id]
    assert flaws(world.look(6)) == []
    assert len(counted([first], since(world, scan).later())) == 1


def test_a_program_that_updates_itself_is_only_listed_until_it_is_exploited(world: World) -> None:
    scan = world.scan(1, HOST, ssh=(with_programs(CHROME),))
    world.cve(ONE, IN_CHROME, score=9.8)
    result = world.look(2)
    assert flaws(result) == [(ONE, Step.LISTED, "new", Doubt.SELF_UPDATING)]
    assert headline([result]) == ""
    assert since(world, scan).later() == []  # probably gone by now: it does not count
    exploited(world, ONE)
    result = world.look(3)
    assert flaws(result) == [(ONE, Step.EXPLOITED, "exploited", Doubt.SELF_UPDATING)]
    assert "1 exploited" in headline([result])
    assert [f.confidence for f in since(world, scan).later()] == [Confidence.POSSIBLE]
    assert flaws(world.look(4)) == []


SEVEN_ZIP = ("7-Zip 25.00 (x64)", "25.00")
IN_SEVEN_ZIP = nvd("7-zip", "7-zip", end_incl="25.00")
FIXED_BY_THE_VENDOR = cna("7-zip", "7-zip", "7-zip", start_incl="0", end_excl="25.00")
JENKINS = ("Jenkins 2.580", "2.580")
IN_JENKINS = nvd("jenkins", "jenkins", end_excl="2.588")
POSTGRESQL = ("PostgreSQL 16 ", "16.2-1")
IN_POSTGRESQL = nvd("postgresql", "postgresql", start_incl="16.0", end_excl="16.4")
SHOWS_16_1 = Service(
    port=5432, name="postgresql", cpe23=("cpe:2.3:a:postgresql:postgresql:16.1:*:*:*:*:*:*:*",)
)
UP_TO_IT = nvd("putty", "putty", end_incl="0.78")
NOT_SURE = (Step.LISTED, Doubt.NOT_SURE)


@pytest.mark.parametrize(
    ("entry", "row", "vendor", "port", "expected"),
    [
        pytest.param(SEVEN_ZIP, IN_SEVEN_ZIP, FIXED_BY_THE_VENDOR, None, NOT_SURE, id="possible"),
        pytest.param(JENKINS, IN_JENKINS, None, None, NOT_SURE, id="the entry can be an old one"),
        pytest.param(
            POSTGRESQL, IN_POSTGRESQL, None, SHOWS_16_1, NOT_SURE, id="a port shows another"
        ),
        # The flaw is sure. Only whether there is a release without it is not.
        pytest.param(PUTTY, UP_TO_IT, None, None, (Step.SERIOUS, None), id="no fix is named"),
    ],
)
def test_a_flaw_that_may_not_be_there_is_only_listed_until_it_is_exploited(
    world: World,
    entry: tuple[str, str],
    row: Affected,
    vendor: Affected | None,
    port: Service | None,
    expected: tuple[Step, Doubt | None],
) -> None:
    host = HOST if port is None else HOST.model_copy(update={"services": (*HOST.services, port)})
    world.synced("cvelist")
    world.scan(1, host, ssh=(with_programs(entry),))
    world.now = day(2)
    if vendor is not None:
        with world.db.transaction():
            world.db.upsert_cves("cvelist", [CveRecord(ONE, affected=(vendor,))])
        world.synced("cvelist")
    world.cve(ONE, row, score=9.8)
    result = world.look(2)
    assert flaws(result) == [(ONE, expected[0], "new", expected[1])]
    assert (Doubt.NOT_SURE in {d for one in lines(result.found) for d in one.doubts}) == (
        "not certain that the installed version has it" in render(result, everything=True)
    )
    exploited(world, ONE)
    assert flaws(world.look(3)) == [(ONE, Step.EXPLOITED, "exploited", expected[1])]


def test_the_newest_release_is_told_of_only_when_a_flaw_is_exploited(world: World) -> None:
    lines_of(world, "tomcat", EolRelease("9.0", latest="9.0.113"))
    scan = world.scan(1, HOST, ssh=(with_programs(TOMCAT),))
    world.cve(ONE, nvd("apache", "tomcat", start_incl="9.0.0", end_incl="9.0.113"), score=9.8)
    assert flaws(world.look(2)) == []  # no finding until there is something to do
    exploited(world, ONE)
    result = world.look(3)
    assert flaws(result) == [(ONE, Step.EXPLOITED, "new", None)]
    (line,) = lines(result.found)
    assert (line.name, line.fix) == ("Apache Tomcat 9.0.113", ("not_released", ""))
    assert flaws(world.look(4)) == []
    # Told of this program and line: the release that fixes it changes the advice, silently.
    world.cve(ONE, nvd("apache", "tomcat", start_incl="9.0.0", end_excl="9.0.114"), score=9.8)
    lines_of(world, "tomcat", EolRelease("9.0", latest="9.0.114"))
    result = world.look(5)
    assert flaws(result) == []
    (line,) = lines(result.found)
    assert line.fix == ("at_least", "9.0.114")
    assert len(since(world, scan).found) == 1


def test_a_version_line_is_news_the_day_its_support_ends(world: World) -> None:
    lines_of(world, "tomcat", EolRelease("9.0", latest="9.0.113", eol_from="2026-12-10"))
    scan = world.scan(1, HOST, ssh=(with_programs(TOMCAT),))
    assert flaws(world.look(8)) == []
    result = world.look(9)
    assert flaws(result) == [("", Step.SERIOUS, "end_of_life", None)]
    (line,) = lines(result.found)
    assert (line.name, line.fix) == ("Apache Tomcat 9.0.113", ("supported", ""))
    assert "no longer gets security updates" in render(result)
    assert flaws(world.look(10)) == []
    # A program counts once for its end of life and its flaws.
    world.cve(ONE, nvd("apache", "tomcat", start_incl="9.0.0", end_incl="9.0.113"), score=9.8)
    result = world.look(11)
    assert [one[0] for one in flaws(result)] == [ONE]
    assert len(since(world, scan).found) == 2
    assert tally(result.found) == (1, 0)


def test_a_login_from_before_the_list_was_read_says_nothing_of_programs(world: World) -> None:
    world.cve(ONE, IN_PUTTY, score=9.8)
    scan = world.scan(1, HOST, ssh=(login(),))
    store = world.store()
    (record,) = store.ssh_hosts(scan)
    store.close()
    assert "programs" not in record and "programs" not in record["matching"]
    assert world.look(2).found == []


@pytest.mark.parametrize("missing", ["kev", "nvd", "cvelist"])
def test_a_source_that_is_gone_makes_no_news_of_a_program(world: World, missing: str) -> None:
    """The night it is gone, and the night after."""
    world.synced("cvelist")
    world.cve(ONE, IN_PUTTY, score=9.8)
    exploited(world, ONE)
    scan = world.scan(1, HOST, ssh=(with_programs(PUTTY),))
    world.now = day(2)
    with world.db.transaction():
        world.db.upsert_cves("cvelist", [CveRecord(TWO, affected=(VENDOR_ROW,))])
    world.synced("cvelist")
    assert [one[0] for one in flaws(world.look(2))] == [TWO]
    whole = world.db
    world.db = VulnDb(world.path.parent / "poor.sqlite")
    if missing != "nvd":
        world.cve(ONE, IN_PUTTY, score=9.8)
    if missing != "cvelist":
        with world.db.transaction():
            world.db.upsert_cves("cvelist", [CveRecord(TWO, affected=(VENDOR_ROW,))])
        world.synced("cvelist")
    if missing != "kev":
        with world.db.transaction():
            world.db.replace_kev(world.kev or [KevEntry(ONE, "2026-12-01")])
        world.synced("kev")
    result = world.look(3)
    assert missing in result.missing and flaws(result) == []
    assert [one.item.cve for found in since(world, scan).found for one in found.told] == [TWO]
    world.db.close()
    world.db = whole
    assert flaws(world.look(4)) == []


@pytest.mark.parametrize("language", LANGUAGES)
def test_a_program_in_words(world: World, language: Lang) -> None:
    lines_of(world, "tomcat", EolRelease("9.0", latest="9.0.113"))
    world.scan(1, HOST, ssh=(with_programs(PUTTY, CHROME, TOMCAT, VLC),))
    up_to_it = nvd("videolan", "vlc_media_player", end_incl="3.0.20")
    world.cve(ONE, IN_PUTTY, IN_CHROME, up_to_it, score=9.8)
    world.cve(TWO, nvd("apache", "tomcat", start_incl="9.0.0", end_incl="9.0.113"), score=9.8)
    exploited(world, TWO)
    said = {row["name"]: (row["fix"], row["notes"]) for row in table(world.look(2).found, language)}
    english = language == "en"
    assert said == {
        "PuTTY 0.78": (
            "update to 0.80 or later" if english else "oppdater til 0.80 eller nyere",
            [],
        ),
        "VLC media player 3.0.20": (
            "update to a release later than 3.0.20"
            if english
            else "oppdater til en utgave nyere enn 3.0.20",
            [],
        ),
        "Google Chrome 143.0.7499.40": (
            "update to 143.0.7499.110 or later"
            if english
            else "oppdater til 143.0.7499.110 eller nyere",
            [
                "it installs updates by itself: probably done by now"
                if english
                else "oppdateringer installeres automatisk: trolig gjort nå"
            ],
        ),
        "Apache Tomcat 9.0.113": (
            "no release fixes it yet: limit who and what can reach the program, or remove it"
            if english
            else "ingen utgave retter det ennå: begrens hvem og hva som når programmet,"
            " eller fjern det",
            [],
        ),
    }


OLD_FLAW = "2020-05-01"  # last changed long before the first scan


def test_what_only_a_newer_sussus_reads_of_a_program_stays_apart(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first flaw may be on macOS only, as the older Sussus read it. The second it did not
    read at all, and a source has changed the third since."""
    monkeypatch.setattr(scan_service, "fingerprint", lambda: "older")
    world.cve(ONE, MAYBE_IN_PUTTY, score=9.8, changed=OLD_FLAW)
    first = world.scan(1, HOST, ssh=(with_programs(PUTTY),))
    assert program_finding(world, first).confidence is Confidence.POSSIBLE
    world.now = day(3)
    world.cve(ONE, IN_PUTTY, score=9.8, changed=OLD_FLAW)
    world.cve(TWO, IN_PUTTY, score=9.8, changed=OLD_FLAW)
    world.cve(THREE, IN_PUTTY, score=9.8, changed=day(2).isoformat())
    result = world.look(3)
    assert {cve: why for cve, _, why, _ in flaws(result)} == {
        ONE: "reads_more",
        TWO: "reads_more",
        THREE: "new",
    }
    assert flaws(world.look(4)) == []


# -- installed programs in the notice of a scheduled scan ---------------------------------


def program_night(world: World, when: float, *entries: tuple[str, str]) -> str:
    return night(world, when, with_programs(*entries))


def noted(world: World, old: str, new: str, *, floor: Severity = Severity.HIGH) -> list[str]:
    """What the notice says of programs: the new findings, and the flaws of the known ones that
    are more urgent."""
    item, store = notice_of(world, old, new, floor), world.store()
    mine = {f.id for f in store.findings(new) if program_of(f) is not None}
    store.close()
    return [f["title"] for f in item.new_findings if f["id"] in mine] + [
        ", ".join(f["cves"]) for f in item.worse_findings if f["id"] in mine
    ]


def test_a_program_finding_under_another_id_is_told_once(world: World) -> None:
    world.cve(ONE, IN_PUTTY, score=9.8)
    world.cve(TWO, FIXED_AT_ONCE, score=9.8)
    nights = [program_night(world, 0), program_night(world, 1, PUTTY)]
    assert noted(world, *nights) == ["PuTTY 0.78: 2 known flaws (update to 0.80)"]
    nights.append(program_night(world, 2, PUTTY))
    assert noted(world, *nights[-2:]) == []
    exploited(world, TWO)
    nights.append(program_night(world, 3, PUTTY))
    told_now = "PuTTY 0.78: 2 known flaws, 1 of them exploited (update to 0.80)"
    assert noted(world, *nights[-2:], floor=Severity.CRITICAL) == [told_now]
    nights.append(program_night(world, 4, PUTTY))
    assert noted(world, *nights[-2:], floor=Severity.LOW) == []
    # An update that takes the exploited flaw away leaves one that was told.
    nights.append(program_night(world, 5, PUTTY_LATER))
    ids = {program_finding(world, one).id for one in nights[1:]}
    assert len(ids) == 2 and program_finding(world, nights[-1]).cve == (ONE,)
    assert noted(world, *nights[-2:], floor=Severity.LOW) == []


def test_one_more_flaw_in_a_known_program_is_told(world: World) -> None:
    world.cve(ONE, IN_PUTTY, score=9.8)
    first = program_night(world, 0, PUTTY)
    world.cve(TWO, IN_PUTTY, score=7.5)
    second = program_night(world, 1, PUTTY)
    item = notice_of(world, first, second)
    (row,) = item.worse_findings
    assert (row["cves"], row["exploited"], row["where"]) == ([TWO], False, ADDRESS)
    assert noted(world, second, program_night(world, 2, PUTTY)) == []


def test_the_notice_is_silent_about_a_program_that_updates_itself(world: World) -> None:
    """Until a flaw is exploited, whatever ``--min-severity`` says."""
    first = program_night(world, 0, CHROME)
    world.cve(ONE, IN_CHROME, score=9.8)
    second = program_night(world, 1, CHROME)
    assert noted(world, first, second, floor=Severity.LOW) == []
    world.cve(TWO, IN_CHROME, score=9.8)
    third = program_night(world, 2, CHROME)
    assert noted(world, second, third, floor=Severity.LOW) == []
    exploited(world, TWO)
    fourth = program_night(world, 3, CHROME)
    assert len(noted(world, third, fourth, floor=Severity.CRITICAL)) == 1
    assert noted(world, fourth, program_night(world, 4, CHROME), floor=Severity.LOW) == []


@pytest.mark.parametrize("watched", [True, False])
def test_what_watch_told_of_a_program_is_not_in_the_notice(world: World, watched: bool) -> None:
    world.cve(ONE, IN_PUTTY, score=9.8)
    first = program_night(world, 0, PUTTY)
    exploited(world, ONE)
    if watched:
        assert flaws(world.look(0.5)) == [(ONE, Step.EXPLOITED, "exploited", None)]
    second = program_night(world, 1, PUTTY)
    assert len(noted(world, first, second)) == (0 if watched else 1)


def test_the_notice_tells_the_day_a_version_line_ends(world: World) -> None:
    lines_of(world, "tomcat", EolRelease("9.0", latest="9.0.113", eol_from="2026-12-10"))
    nights = [program_night(world, when, TOMCAT) for when in (8, 9, 10)]
    assert noted(world, *nights[:2]) == ["Apache Tomcat 9.0.113 is out of support"]
    assert noted(world, *nights[1:]) == []


def list_cut(*entries: tuple[str, str]) -> SshHostResult:
    """The 32-bit list was not read."""
    result = with_programs(*entries)
    assert result.programs is not None
    result.programs.views["32"] = ProgramView("timeout")
    return result


@pytest.mark.parametrize("entry", [PUTTY, CHROME])
@pytest.mark.parametrize(
    "poor",
    ["no list", "half a list", "no login", "no database", "no kev", "no cvelist", "no nvd"],
)
def test_the_night_after_a_poor_one_brings_no_false_news(
    world: World, poor: str, entry: tuple[str, str]
) -> None:
    """One flaw is exploited, and one only the CVE List knows. When a third is exploited later,
    that is told."""
    row, vendor = (IN_PUTTY, VENDOR_ROW) if entry is PUTTY else (IN_CHROME, CHROMES_OWN_ROW)

    def data(*without: str) -> None:
        if "nvd" not in without:
            for cve in (ONE, THREE):
                world.cve(cve, row, score=9.8)
        if "cvelist" not in without:
            with world.db.transaction():
                world.db.upsert_cves("cvelist", [CveRecord(TWO, affected=(vendor,))])
            world.synced("cvelist")

    data()
    exploited(world, ONE)
    first = program_night(world, 0, entry)
    whole = world.db
    if poor in ("no kev", "no cvelist", "no nvd"):
        world.db = VulnDb(world.path.parent / "poor.sqlite")
        data(poor.removeprefix("no "))
        if poor != "no kev":
            exploited(world, ONE)
    read = {
        "no list": replace(login(), programs=not_run()),
        "half a list": list_cut(),
        "no login": FAILED,
    }
    result = read.get(poor, with_programs(entry))
    second = night(world, 1, result, with_data=poor != "no database")
    assert noted(world, first, second, floor=Severity.LOW) == []
    if world.db is not whole:
        world.db.close()
        world.db = whole
    third = program_night(world, 2, entry)
    assert noted(world, second, third, floor=Severity.LOW) == []
    exploited(world, ONE, THREE)
    assert len(noted(world, third, program_night(world, 3, entry), floor=Severity.CRITICAL)) == 1


@pytest.mark.parametrize("poor", ["no list", "no login"])
def test_a_flaw_that_is_exploited_on_a_poor_night_is_told_by_the_next(
    world: World, poor: str
) -> None:
    world.cve(ONE, IN_CHROME, score=9.8)
    first = program_night(world, 0, CHROME)
    exploited(world, ONE)
    result = FAILED if poor == "no login" else replace(login(), programs=not_run())
    second = night(world, 1, result)
    assert noted(world, first, second, floor=Severity.LOW) == []
    third = program_night(world, 2, CHROME)
    assert len(noted(world, second, third)) == 1
    assert noted(world, third, program_night(world, 3, CHROME)) == []


@pytest.mark.parametrize(
    ("between", "news"),
    [
        ("gone", True),
        ("repaired", True),
        ("another name", False),  # it can be the program
        ("half a list", False),
        ("no login", False),
        ("no kev", False),  # the finding had another id
        ("no flaw", False),  # NVD took it back for a day: the version was the same
    ],
)
def test_a_program_that_comes_back_with_its_flaw_is_news(
    world: World, between: str, news: bool
) -> None:
    world.cve(ONE, IN_PUTTY, score=9.8)
    exploited(world, ONE)
    first = program_night(world, 0, PUTTY)
    whole = world.db
    if between in ("no kev", "no flaw"):
        world.db = VulnDb(world.path.parent / "poor.sqlite")
        world.cve(ONE, *([IN_PUTTY] if between == "no kev" else []), score=9.8)
    results = {
        "gone": with_programs(),
        "repaired": with_programs(PUTTY_FIXED),
        "another name": with_programs(PUTTY_UNKNOWN),
        "half a list": list_cut(),
        "no login": FAILED,
    }
    second = night(world, 1, results.get(between, with_programs(PUTTY)))
    assert noted(world, first, second, floor=Severity.LOW) == []
    if world.db is not whole:
        world.db.close()
        world.db = whole
    third = program_night(world, 2, PUTTY)
    assert len(noted(world, second, third)) == (1 if news else 0)
    assert noted(world, third, program_night(world, 3, PUTTY)) == []


def test_flaws_that_only_a_new_comparison_finds_in_a_program_are_a_number(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rules themselves are ``diff``'s: that the older scan could tell, and rule V. Here
    they hold for every finding."""
    asked = []

    def by_the_new_way(finding: Finding, *_: ScanSnapshot) -> bool:
        asked.append(finding.title)
        return True

    monkeypatch.setattr(schedule_service, "compared_anew", by_the_new_way)
    monkeypatch.setattr(schedule_service, "shown_gone", lambda *_: True)
    first = program_night(world, 0, PUTTY, VLC)
    world.cve(ONE, IN_PUTTY, score=9.8)
    second = program_night(world, 1, PUTTY, VLC)
    item = notice_of(world, first, second)
    assert (item.new_findings, item.worse_findings, item.compared_anew) == ([], [], 1)
    # One more in a finding that is known, and one in another program that is exploited.
    world.cve(TWO, IN_PUTTY, score=9.8)
    world.cve(THREE, nvd("videolan", "vlc_media_player", end_excl="3.0.21"), score=9.8)
    exploited(world, THREE)
    third = program_night(world, 2, PUTTY, VLC)
    item = notice_of(world, second, third)
    assert [f["title"] for f in item.new_findings] == [
        "VLC media player 3.0.20: 1 known flaw, which is exploited (update to 3.0.21)"
    ]
    assert (item.worse_findings, item.compared_anew) == ([], 1)
    asked.clear()
    assert not notice_of(world, third, program_night(world, 3, PUTTY, VLC)).worth_telling
    assert asked == []  # that comparison reads a whole scan


def test_the_same_with_the_rules_of_the_diff(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan_service, "fingerprint", lambda: "one")
    before, told = program_night(world, 1, PUTTY, VLC), []
    for when, (way, cve, changed) in enumerate(
        [("two", ONE, OLD_FLAW), ("three", TWO, OLD_FLAW), ("three", THREE, day(4).isoformat())], 2
    ):
        monkeypatch.setattr(scan_service, "fingerprint", lambda way=way: way)
        world.cve(cve, IN_PUTTY, score=9.8, changed=changed)
        after = program_night(world, when, PUTTY, VLC)
        item = notice_of(world, before, after)
        told.append((len(item.new_findings), len(item.worse_findings), item.compared_anew))
        before = after
    assert told == [(0, 0, 1), (0, 0, 1), (0, 1, 0)]


def test_the_first_night_that_reads_the_list_tells_what_it_finds(world: World) -> None:
    world.cve(ONE, IN_PUTTY, score=9.8)
    world.cve(TWO, IN_CHROME, score=9.8)  # Chrome updates itself: told only when exploited
    before = night(world, 1, login())
    first = program_night(world, 2, PUTTY, CHROME)
    assert noted(world, before, first) == ["PuTTY 0.78: 1 known flaw (update to 0.80)"]
    assert noted(world, first, program_night(world, 3, PUTTY, CHROME)) == []


def test_an_exploited_flaw_has_its_name_also_when_only_sussus_compares_anew(world: World) -> None:
    world.cve(ONE, IN_PUTTY, score=9.8)
    finding = program_finding(world, program_night(world, 0, PUTTY))
    what = thing(finding)
    counts = []
    for step in (Step.SERIOUS, Step.EXPLOITED):
        urgency = notice.Urgency(
            before={what: {ONE: Step.SERIOUS}},
            now={what: {ONE: Step.SERIOUS, TWO: step}},
            kept={what},
            compared_anew={finding.id},
        )
        item = notice.Notice(world.now, "E", "nightly")
        notice.changes(item, [], [], [], {}, Severity.HIGH, urgency, [finding])
        counts.append((item.compared_anew, [row["cves"] for row in item.worse_findings]))
    assert counts == [(1, []), (0, [[TWO]])]


@pytest.mark.parametrize("state", ["accepted_risk", "false_positive"])
def test_a_decision_on_a_program_holds_until_another_flaw_is_exploited(
    world: World, state: str
) -> None:
    world.cve(ONE, IN_PUTTY, score=9.8)
    first = program_night(world, 0, PUTTY)
    world.triage(program_finding(world, first).id, state)
    world.cve(TWO, IN_PUTTY, score=9.8)
    second = program_night(world, 1, PUTTY)
    assert noted(world, first, second, floor=Severity.LOW) == [] and flaws(world.look(1.5)) == []
    exploited(world, TWO)
    assert len(noted(world, second, program_night(world, 2, PUTTY))) == 1


def test_the_notice_says_that_the_list_was_not_read(world: World) -> None:
    said = []
    for when, result in enumerate((login(), with_programs(PUTTY), list_cut(PUTTY))):
        scan = night(world, when, result)
        store = world.store()
        said.append(_login_problems(store, ScanSnapshot.from_store(store, scan)))
        store.close()
    # A scan that was not to read the list has no problem with it.
    assert said == [{}, {}, {ADDRESS: "the list of installed programs was not read to its end"}]


def test_a_program_that_was_updated_or_removed_is_no_longer_watched(world: World) -> None:
    world.cve(ONE, IN_PUTTY, score=9.8)
    world.scan(1, HOST, ssh=(with_programs(PUTTY),))
    world.cve(TWO, IN_PUTTY, score=9.8)
    assert [found[0] for found in flaws(world.look(2))] == [TWO]
    world.scan(3, HOST, ssh=(replace(login(), programs=not_run()),))
    assert len(world.look(4).found) == 1  # that scan did not read the list
    world.scan(5, HOST, ssh=(with_programs(PUTTY_FIXED),))
    assert world.look(6).found == []


@pytest.mark.parametrize("watched", [True, False])
def test_an_exploited_flaw_that_is_only_possible_is_told_beside_a_sure_one(
    world: World, watched: bool
) -> None:
    # None of its sure flaws is exploited, so this one leads the finding, which gets a new id.
    world.cve(ONE, IN_PUTTY, score=5.0)
    world.cve(TWO, UP_TO_IT, score=9.8)  # the vendor says that 0.78 has the fix
    with world.db.transaction():
        world.db.upsert_cves("cvelist", [CveRecord(TWO, affected=(VENDOR_FIXED_IT,))])
    world.synced("cvelist")
    first = program_night(world, 0, PUTTY)
    assert program_finding(world, first).cve == (ONE,)
    exploited(world, TWO)
    if watched:
        assert flaws(world.look(0.5)) == [(TWO, Step.EXPLOITED, "new", Doubt.NOT_SURE)]
        assert flaws(world.look(0.6)) == []
    second = program_night(world, 1, PUTTY)
    told = noted(world, first, second, floor=Severity.CRITICAL)
    title = (
        "PuTTY 0.78: 1 known flaw, and 1 possible one that is exploited (update to 0.80)"
        f"; possible, and used in attacks: {TWO}"
    )
    assert told == ([] if watched else [title])
    third = program_night(world, 2, PUTTY)
    assert noted(world, second, third, floor=Severity.LOW) == []


@pytest.mark.parametrize("info", [{}, {"schedule": "weekly"}])
def test_what_another_scan_saw_in_between_was_not_told(world: World, info: dict[str, Any]) -> None:
    # One by hand has no notice, and that of another schedule can have a higher limit.
    world.cve(ONE, IN_PUTTY, score=9.8)
    nights = [program_night(world, 0)]
    world.scan(0.5, HOST, components=(SEEN,), ssh=(with_programs(PUTTY),), info=info)
    nights.append(program_night(world, 1, PUTTY))
    assert len(noted(world, *nights)) == 1
    nights.append(program_night(world, 2, PUTTY))
    assert noted(world, *nights[-2:]) == []


def test_a_program_that_comes_back_on_a_night_with_half_a_list(world: World) -> None:
    world.cve(ONE, IN_PUTTY, score=9.8)
    nights = [program_night(world, 0, PUTTY), program_night(world, 1)]
    nights.append(night(world, 2, list_cut(PUTTY)))
    assert len(noted(world, *nights[-2:])) == 1
    nights.append(program_night(world, 3, PUTTY))
    assert noted(world, *nights[-2:]) == []


@pytest.mark.parametrize("result", [with_programs(PUTTY_LATER), list_cut(PUTTY)])
def test_what_watch_told_holds_for_a_later_version_and_half_a_list(
    world: World, result: SshHostResult
) -> None:
    world.cve("CVE-2020-0001", nvd("putty", "putty", end_excl="0.70"), score=5.0)
    first = program_night(world, 0, PUTTY)
    world.cve(ONE, IN_PUTTY, score=9.8)
    assert flaws(world.look(0.5)) == [(ONE, Step.SERIOUS, "new", None)]
    assert noted(world, first, night(world, 1, result)) == []


def test_a_flaw_that_comes_back_with_the_old_version_is_news(world: World) -> None:
    # What ``watch`` told of the version in between was another flaw.
    world.cve(ONE, FIXED_AT_ONCE, score=9.8)
    program_night(world, 0)
    program_night(world, 1, PUTTY)
    between = program_night(world, 2, PUTTY_LATER)
    world.cve(TWO, IN_PUTTY, score=9.8)
    assert flaws(world.look(2.5)) == [(TWO, Step.SERIOUS, "new", None)]
    assert len(noted(world, between, program_night(world, 3, PUTTY))) == 1


def test_an_exploited_flaw_that_only_a_new_comparison_calls_possible_has_its_name(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(scan_service, "fingerprint", lambda: "one")
    exploited(world, TWO)
    world.synced("cvelist")
    before = program_night(world, 1, PUTTY, VLC)
    monkeypatch.setattr(scan_service, "fingerprint", lambda: "two")
    world.cve(ONE, IN_PUTTY, score=9.8, changed=OLD_FLAW)
    world.cve(TWO, UP_TO_IT, score=9.8, changed=OLD_FLAW)
    fixed = CveRecord(TWO, affected=(VENDOR_FIXED_IT,), modified=OLD_FLAW)
    with world.db.transaction():
        world.db.upsert_cves("cvelist", [fixed])
    world.synced("cvelist")
    told = notice_of(world, before, program_night(world, 2, PUTTY, VLC))
    (row,) = told.new_findings
    assert TWO in row["title"] and told.compared_anew == 0


# -- Microsoft's own programs --------------------------------------------------------------

SQL_KEY = r"MSSQL16.SQLEXPRESS\Setup"
SQL_2016 = r"MSSQL13.SQLEXPRESS\Setup"
EDGE = ("Microsoft Edge", "159.0.4402.55")


def with_sql_server(
    build: str = "16.0.4325.4", *entries: tuple[str, str], key: str = SQL_KEY
) -> SshHostResult:
    return replace(login(), programs=program_list(entries, sql={key: build}))


def microsoft_says(
    world: World,
    cve: str,
    program: str,
    line: str,
    build: str,
    *more: tuple[str, str],
    score: float = 8.8,
    kb: str = "",
) -> None:
    """A flaw in one of its monthly documents about its own programs, one for each flaw.
    ``more``: other lines, with their builds."""
    document, at = f"doc-{cve}", world.now.date().isoformat()
    fixes = [
        ProgramFix(document, at[:7], program, each, cve, "fixed", number, kb)
        for each, number in ((line, build), *more)
    ]
    with world.db.transaction():
        world.db.replace_program_fixes(document, fixes, [ProgramCve(cve, at, at, "A flaw")])
    world.synced("msrc")
    world.cve(cve, score=score)


def test_a_new_flaw_in_sql_server_is_told_from_the_last_login(world: World) -> None:
    microsoft_says(world, ONE, "sql-server-2022", "CU28", "16.0.4320.1")
    scan = world.scan(1, HOST, ssh=(with_sql_server(),))
    assert flaws(world.look(2)) == []
    world.now = day(3)
    microsoft_says(world, TWO, "sql-server-2022", "CU28", "16.0.4335.5")
    result = world.look(3)
    assert flaws(result) == [(TWO, Step.SERIOUS, "new", None)]
    (line,) = lines(result.found)
    assert (line.name, line.fix) == ("SQL Server 2022 (16.0.4325.4)", ("at_least", "16.0.4335.5"))
    assert [f.cve for f in since(world, scan).later()] == [(TWO,)]
    assert flaws(world.look(4)) == []
    exploited(world, TWO)
    assert flaws(world.look(5)) == [(TWO, Step.EXPLOITED, "exploited", None)]
    # Updated since.
    world.scan(6, HOST, ssh=(with_sql_server("16.0.4335.5"),))
    assert world.look(7).found == []


def test_what_to_update_to_is_read_from_the_finding(world: World) -> None:
    """The number of a SQL Server update stands behind the build, and Visual Studio 2026 can
    follow two channels."""
    microsoft_says(world, ONE, "sql-server-2022", "CU28", "16.0.4335.5", kb="5133578")
    microsoft_says(world, TWO, "visual-studio-2026", "18.11", "18.11.6", ("18.13", "18.13.2"))
    monthly = EolRelease("18.13", release_date="2026-06-09", latest="18.13.2")
    long_term = EolRelease("18.11", eol_from="2028-11-14", latest="18.11.6", lts=True)
    lines_of(world, "visual-studio", monthly, long_term)
    entry = ("Visual Studio Enterprise 2026", "18.11.4")
    world.scan(1, HOST, ssh=(with_sql_server("16.0.4325.4", entry),))
    world.look(2)
    exploited(world, ONE, TWO)
    found = lines(world.look(3).found)
    said = {line.name: (line.fix_text("en"), line.fix_text("nb")) for line in found}
    assert said == {
        "SQL Server 2022 (16.0.4325.4)": (
            "update to 16.0.4335.5 (KB5133578) or later",
            "oppdater til 16.0.4335.5 (KB5133578) eller nyere",
        ),
        "Visual Studio 2026 18.11.4": (
            "update to 18.11.6 if it follows the long-term channel (LTSC), and otherwise to"
            " 18.13.2",
            "oppdater til 18.11.6 hvis programmet følger langtidskanalen (LTSC), ellers til"
            " 18.13.2",
        ),
    }


def test_a_service_pack_that_comes_first_is_told(world: World) -> None:
    ended = EolRelease("13.0-sp2", release_date="2018-04-24", eol_from="2022-09-20")
    current = EolRelease("13.0-sp3", release_date="2021-09-15", eol_from="2027-07-14")
    lines_of(world, "mssqlserver", ended, current)
    old = ("SP2 GDR", "13.0.5108.50")
    microsoft_says(world, ONE, "sql-server-2016", *old, ("SP3 GDR", "13.0.6485.1"))
    without = night(world, 0, login())
    found = night(world, 1, with_sql_server("13.2.5026.0", key=SQL_2016))
    pack = "update to Service Pack 3, and then to 13.0.6485.1"  # the notice has the title only
    title = f"SQL Server 2016 (13.0.5026.0): 1 known flaw ({pack})"
    assert title in noted(world, without, found, floor=Severity.LOW)
    world.look(2)
    exploited(world, ONE)
    (line,) = lines(world.look(3).found)
    assert (line.fix_text("en"), line.fix_text("nb")) == (
        "install Service Pack 3 first, and then 13.0.6485.1 or later",
        "installer Service Pack 3 først, og så 13.0.6485.1 eller nyere",
    )


def test_edge_updates_itself(world: World) -> None:
    microsoft_says(world, ONE, "edge", "", "159.0.4402.40")
    world.scan(1, HOST, ssh=(with_programs(EDGE),))
    world.now = day(2)
    microsoft_says(world, TWO, "edge", "", "159.0.4402.70")
    assert flaws(world.look(2)) == [(TWO, Step.LISTED, "new", Doubt.SELF_UPDATING)]


def test_a_night_without_microsofts_data_makes_no_news(world: World) -> None:
    microsoft_says(world, ONE, "sql-server-2022", "CU28", "16.0.4335.5")
    exploited(world, ONE)
    first = night(world, 1, with_sql_server())
    whole, world.db = world.db, VulnDb(world.path.parent / "poor.sqlite")
    world.cve(ONE, score=8.8)
    exploited(world, ONE)
    result = world.look(2)
    assert "msrc" in result.missing and flaws(result) == []
    poor = night(world, 3, with_sql_server())
    assert noted(world, first, poor, floor=Severity.LOW) == []
    world.db.close()
    world.db = whole
    assert flaws(world.look(4)) == []
    after = night(world, 5, with_sql_server())
    assert noted(world, poor, after, floor=Severity.LOW) == []


def test_the_first_night_that_knows_microsofts_programs_tells_what_it_finds(world: World) -> None:
    """The older Sussus read the list, and counted SQL Server among the unknown ones."""
    microsoft_says(world, ONE, "sql-server-2022", "CU28", "16.0.4335.5")
    then = with_programs(PUTTY)
    assert then.programs is not None
    then.programs.builds.clear()
    nights = [night(world, 1, then), night(world, 2, with_sql_server("16.0.4325.4", PUTTY))]
    assert noted(world, *nights) == [
        "SQL Server 2022 (16.0.4325.4): 1 known flaw (update to 16.0.4335.5)"
    ]
    nights.append(night(world, 3, with_sql_server("16.0.4325.4", PUTTY)))
    assert noted(world, *nights[1:]) == []


def test_a_night_without_an_answer_on_sql_server_is_not_a_night_without_it(world: World) -> None:
    """Only the server's own command shows it: that nothing came can be a failure."""
    microsoft_says(world, ONE, "sql-server-2022", "CU28", "16.0.4335.5")
    nights = [night(world, 1, with_programs()), night(world, 2, with_sql_server())]
    assert noted(world, *nights[-2:]) == [
        "SQL Server 2022 (16.0.4325.4): 1 known flaw (update to 16.0.4335.5)"
    ]
    nights.append(night(world, 3, with_programs()))
    assert closed_or_new(world, *nights[-2:]) == [
        ("not_retested", "programs_not_judged", "not_read")
    ]
    world.now = day(3)
    microsoft_says(world, TWO, "sql-server-2022", "CU28", "16.0.4335.5", score=5.0)
    nights.append(night(world, 4, with_sql_server()))
    assert ONE not in "".join(noted(world, *nights[-2:], floor=Severity.LOW))


def test_another_branch_of_sql_server_is_no_news_of_its_support(world: World) -> None:
    microsoft_says(world, ONE, "sql-server-2016", "SP3", "13.0.6300.2")
    ended = EolRelease("13.0-sp3", release_date="2021-09-15", eol_from="2026-07-14")
    lines_of(world, "mssqlserver", ended, replace(ended, name="13.0-sp3-acp"))
    nights = [night(world, 1, with_sql_server("13.0.6404.1", key=SQL_2016))]
    nights.append(night(world, 2, with_sql_server("13.0.7016.1", key=SQL_2016)))
    assert closed_or_new(world, *nights) == [("unchanged", "", "")]
    assert noted(world, *nights) == []
    assert lines(world.look(3).found) == []


def closed_or_new(world: World, old: str, new: str) -> list[tuple[str, str, str]]:
    """What a diff says of the installed programs."""
    store = world.store()
    scans = [ScanSnapshot.from_store(store, scan) for scan in (old, new)]
    store.close()
    entries = [e for e in diff_scans(*scans).entries if program_of(e.finding) is not None]
    return [(e.change.value, e.reason, e.detail) for e in entries]


def dotnet(runtime: str = "", web: str = "", *more: str) -> SshHostResult:
    names = [f".NET Runtime - {runtime}"] * bool(runtime) + [
        f"ASP.NET Core Runtime - {web}"
    ] * bool(web)
    names += [f".NET Runtime - {version}" for version in more]
    return with_programs(*((f"Microsoft {name} (x64)", "1") for name in names))


def two_dotnets(narrow: str, wide: list[str], *unread: str) -> SshHostResult:
    """A .NET for x86 in the 32-bit list, and those for x64 in the other one."""
    name = "Microsoft .NET Runtime - {} ({})"
    lists = program_list(
        [(name.format(version, "x64"), "64.1.1") for version in wide],
        [(name.format(narrow, "x86"), "64.1.1")],
    )
    for view in unread:
        lists.views[view] = ProgramView(reason="truncated")
    return replace(login(), programs=lists)


def test_an_unread_list_can_hold_an_old_dotnet_for_another_processor(world: World) -> None:
    """The finding is about both, and the night after only the 64-bit list is not read: the
    old one for x64 can stand there, so nothing says that all is updated."""
    microsoft_says(world, ONE, "dotnet-runtime", "8.0", "8.0.34")
    open_still = [("not_retested", "programs_not_judged", "not_read")]
    first = night(world, 1, two_dotnets("8.0.20", ["8.0.24"]))
    unread = night(world, 2, two_dotnets("8.0.34", ["8.0.24"], "64"))
    assert closed_or_new(world, first, unread) == open_still
    updated = night(world, 3, two_dotnets("8.0.34", ["8.0.34"]))
    assert closed_or_new(world, first, updated) == [("closed", "program_updated", "8.0.34")]


@pytest.mark.parametrize("program", ["dotnet", "putty"])
def test_an_old_version_in_a_list_that_fails_from_then_on_is_not_forgotten(
    world: World, program: str
) -> None:
    """Both lists have an old one. The 64-bit list is read on the first night and the last, and
    the other one is updated on the third."""

    def host(updated: bool, *unread: str, wide: bool = True) -> SshHostResult:
        if program == "dotnet":
            return two_dotnets("8.0.34" if updated else "8.0.20", ["8.0.24"] * wide, *unread)
        lists = program_list([PUTTY] * wide, [PUTTY_FIXED if updated else PUTTY])
        for view in unread:
            lists.views[view] = ProgramView(reason="truncated")
        return replace(login(), programs=lists)

    microsoft_says(world, ONE, "dotnet-runtime", "8.0", "8.0.30")
    world.cve(TWO, IN_PUTTY, score=7.8)
    night(world, 1, host(False))
    nights = [night(world, 2, host(False, "64")), night(world, 3, host(True, "64"))]
    # These two scans know of no other version, and their reports name the unread list.
    assert [change for change, *_ in closed_or_new(world, *nights)] == ["closed"]
    world.look(3.5)
    cve = ONE if program == "dotnet" else TWO
    exploited(world, cve)
    assert [(one, step) for one, step, *_ in flaws(world.look(4))] == [(cve, Step.EXPLOITED)]
    night(world, 5, host(True, wide=False))
    world.now = day(6)
    microsoft_says(world, THREE, "dotnet-runtime", "8.0", "8.0.30", score=9.8)
    world.cve("CVE-2026-1004", IN_PUTTY, score=9.8)
    assert flaws(world.look(6)) == []


def test_a_list_that_can_never_be_read_keeps_no_old_dotnet_alive(world: World) -> None:
    """Nobody has seen anything old in it. The versions of the other list go one by one."""
    for cve, build in ((ONE, "8.0.22"), (TWO, "8.0.30")):
        microsoft_says(world, cve, "dotnet-runtime", "8.0", build)
    exploited(world, ONE)
    nights = [
        night(world, n, two_dotnets(version, [], "64"))
        for n, version in enumerate(("8.0.20", "8.0.24", "8.0.31"), 1)
    ]
    assert ("closed", "replaced", "") in closed_or_new(world, *nights[:2])
    assert closed_or_new(world, *nights[1:]) == [("closed", "program_updated", "8.0.31")]
    world.look(3.5)
    world.now = day(4)
    exploited(world, TWO)
    assert flaws(world.look(4)) == []


def test_a_record_without_the_lists_that_are_behind_still_closes(world: World) -> None:
    """The Sussus before Microsoft's programs wrote only which lists show the program."""
    world.cve(ONE, IN_PUTTY, score=9.8)
    first = night(world, 1, with_programs(PUTTY))
    store = world.store()
    (record,) = store.ssh_hosts(first)
    for one in record["matching"]["programs"]["judged"]:
        del one["behind"]
    store.save_ssh_host(first, record["host"], record)
    store.close()
    lists = program_list([("PuTTY release 0.84 (64-bit)", "0.84.0.0")])
    lists.views["32"] = ProgramView(reason="truncated")
    second = night(world, 2, replace(login(), programs=lists))
    assert closed_or_new(world, first, second) == [("closed", "program_updated", "0.84")]


def test_an_unread_list_can_hold_an_old_part_of_dotnet(world: World) -> None:
    """The Desktop Runtime was updated to the release that ASP.NET Core is still at, which has
    a flaw of its own there. No older release than that is seen anywhere."""
    microsoft_says(world, ONE, "dotnet-runtime", "8.0", "8.0.25")
    microsoft_says(world, TWO, "aspnetcore", "8.0", "8.0.30")
    web = [("Microsoft ASP.NET Core Runtime - 8.0.26 (x64)", "8.0.26.1")]

    def host(desktop: str, *unread: str) -> SshHostResult:
        name = f"Microsoft Windows Desktop Runtime - {desktop} (x86)"
        lists = program_list(web, [(name, "64.1.1")])
        for view in unread:
            lists.views[view] = ProgramView(reason="truncated")
        return replace(login(), programs=lists)

    nights = [night(world, 1, host("8.0.24")), night(world, 2, host("8.0.26", "64"))]
    assert closed_or_new(world, *nights) == [("not_retested", "programs_not_judged", "not_read")]


@pytest.mark.parametrize("wide", [["8.0.34"], ["8.0.20", "8.0.34"], []])
def test_an_unread_list_without_an_old_dotnet_holds_no_repair_back(
    world: World, wide: list[str]
) -> None:
    """The one for x64 was current already. An older patch beside it is used by nothing."""
    microsoft_says(world, ONE, "dotnet-runtime", "8.0", "8.0.34")
    first = night(world, 1, two_dotnets("8.0.20", wide))
    unread = night(world, 2, two_dotnets("8.0.34", wide, "64"))
    assert closed_or_new(world, first, unread) == [("closed", "program_updated", "8.0.34")]
    assert flaws(world.look(3)) == []


def test_a_night_without_the_list_of_the_runtime_has_no_news_of_its_flaws(world: World) -> None:
    """The part that is left is older than the runtime was. That says nothing of the runtime."""
    microsoft_says(world, ONE, "dotnet-runtime", "8.0", "8.0.30", score=9.8)
    microsoft_says(world, TWO, "aspnetcore", "8.0", "8.0.34")
    runtime = ("Microsoft .NET Runtime - 8.0.34 (x64)", "64.1.1")
    web = ("Microsoft ASP.NET Core Runtime - 8.0.20 (x86)", "8.0.20.1")
    whole = replace(login(), programs=program_list([runtime], [web]))
    cut = program_list([], [web])
    cut.views["64"] = ProgramView(reason="truncated")
    nights = [night(world, 1, whole), night(world, 2, replace(login(), programs=cut))]
    nights.append(night(world, 3, whole))
    assert noted(world, *nights[:2]) == noted(world, *nights[1:]) == []
    assert flaws(world.look(4)) == []


def test_a_month_s_own_visual_studio_that_ends_is_no_alarm(world: World) -> None:
    """It ends when the next month's comes, every month, on every host that has it."""
    began = "2026-05-12"
    lines_of(world, "visual-studio", EolRelease("18.12", release_date=began, latest="18.12.3"))
    microsoft_says(world, ONE, "visual-studio-2026", "18.12", "18.12.1")
    world.scan(1, HOST, ssh=(with_programs(("Visual Studio Enterprise 2026", "18.12.3")),))
    assert world.look(2).news == []
    world.now = day(3)
    ended = EolRelease("18.12", release_date=began, latest="18.12.3", eol_from=str(day(2).date()))
    newer = EolRelease("18.13", release_date=str(day(2).date()), latest="18.13.0")
    lines_of(world, "visual-studio", ended, newer)
    result = world.look(3)
    assert [f.finding.severity for f in result.news] == [Severity.LOW]
    assert [line.step for line in lines(result.found)] == [Step.LISTED]
    assert headline([result]) == ""


@pytest.mark.parametrize("preview", [(), ("11.0.0 Preview 5",)])
def test_a_test_version_of_another_dotnet_hides_no_repair(
    world: World, preview: tuple[str, ...]
) -> None:
    microsoft_says(world, ONE, "dotnet", "8.0", "8.0.34")
    old = night(world, 1, dotnet("8.0.20", "", "10.0.16", *preview))
    updated = night(world, 2, dotnet("8.0.34", "", "10.0.16", *preview))
    assert closed_or_new(world, old, updated) == [("closed", "program_updated", "8.0.34")]
    gone = night(world, 3, dotnet("10.0.16", "", *preview))
    assert closed_or_new(world, old, gone) == [("closed", "line_not_listed", ".NET 10.0.16")]
    world.look(4)
    exploited(world, ONE)
    result = world.look(5)
    assert flaws(result) == [] and headline([result]) == ""


def test_each_part_of_dotnet_counts_when_two_logins_are_compared(world: World) -> None:
    """ASP.NET Core has the flaw, and the runtime beside it has the same number."""
    microsoft_says(world, ONE, "aspnetcore", "8.0", "8.0.34")
    without, both = dotnet("8.0.33"), dotnet("8.0.33", "8.0.33")
    nights, told = [night(world, 1, without)], ".NET 8.0.33: 1 known flaw (update to 8.0.34)"
    for when, (one, said) in enumerate(((both, [told]), (without, []), (both, [told])), 2):
        nights.append(night(world, when, one))
        assert noted(world, *nights[-2:]) == said
    gone = ("closed", "part_not_listed", ".NET 8.0.33")
    assert closed_or_new(world, *nights[1:3]) == [gone]
    nights.append(night(world, 5, dotnet("8.0.33", "8.0.34")))
    (closed,) = closed_or_new(world, *nights[-2:])
    assert closed == (
        "closed",
        "program_updated",
        "8.0.33 (.NET Runtime) and 8.0.34 (ASP.NET Core)",
    )


def test_a_part_that_came_the_night_after_an_update_of_sussus_is_news(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    microsoft_says(world, ONE, "aspnetcore", "8.0", "8.0.34")
    with monkeypatch.context() as patch:
        patch.setattr(scan_service, "fingerprint", lambda: "an older Sussus")
        first = night(world, 20, dotnet("8.0.33"))
        same = night(world, 21, dotnet("8.0.33", "8.0.33"))
    after = night(world, 22, dotnet("8.0.33", "8.0.33"))
    assert closed_or_new(world, first, after) == [("new", "", "")]
    assert closed_or_new(world, same, after) == [("unchanged", "", "")]


@pytest.mark.parametrize("updated", [False, True])
def test_a_fix_that_microsoft_names_today_is_news_whatever_sussus_reads_more(
    world: World, monkeypatch: pytest.MonkeyPatch, updated: bool
) -> None:
    """NVD had the flaw for weeks, and Microsoft's documents had nothing on SQL Server."""
    world.cve(ONE, score=8.8, changed=OLD_FLAW)
    microsoft_says(world, TWO, "sql-server-2022", "CU28", "16.0.4300.1")
    with monkeypatch.context() as patch:
        if updated:
            patch.setattr("sussus.watch.compare.fingerprint", lambda: "an older Sussus")
        world.scan(1, HOST, ssh=(with_sql_server(),))
        world.look(2)
    world.now = day(3)
    today = world.now.date().isoformat()
    fix = ProgramFix("new", today[:7], "sql-server-2022", "CU28", ONE, "fixed", "16.0.4335.5", "")
    with world.db.transaction():
        world.db.replace_program_fixes("new", [fix], [ProgramCve(ONE, today, today, "A flaw")])
    world.synced("msrc")
    result = world.look(3)
    assert flaws(result) == [(ONE, Step.SERIOUS, "new", None)]
    assert headline([result]) == "1 program(s) with new vulnerabilities: 1 serious"


SQL_ENTRY = ("SQL Server 2022 Database Engine Services", "16.0.1000.6")
OFFICE_ENTRY = ("Microsoft Office LTSC Professional Plus 2024 - en-us", "16.0.17932.20910")


def cut_off() -> ProgramList:
    programs = program_list([], sql={SQL_KEY: "16.0.4325.4"})
    programs.builds["sql"] = ProgramView(reason="truncated")
    return programs


@pytest.mark.parametrize(
    ("programs", "said"),
    [
        (cut_off(), "the versions of SQL Server or Office were not read"),
        # The list names it, and its own command had no answer.
        (program_list([SQL_ENTRY]), "the version of SQL Server 2022 not found"),
        (
            program_list([SQL_ENTRY], sql={SQL_KEY: "16.0"}),
            "the version of SQL Server 2022 not found",
        ),
        (
            program_list([SQL_ENTRY, OFFICE_ENTRY]),
            "the versions of Microsoft Office LTSC 2024, SQL Server 2022 not found",
        ),
        (program_list([SQL_ENTRY], sql={SQL_KEY: "16.0.4325.4"}), ""),
    ],
)
def test_the_notice_says_whose_version_was_not_read(
    world: World, programs: ProgramList, said: str
) -> None:
    microsoft_says(world, ONE, "sql-server-2022", "CU28", "16.0.4335.5")
    scan = night(world, 1, replace(login(), programs=programs))
    store = world.store()
    problems = _login_problems(store, ScanSnapshot.from_store(store, scan))
    store.close()
    assert problems == ({ADDRESS: said} if said else {})
