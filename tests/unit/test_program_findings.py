"""The findings on installed Windows programs (docs/ssh-windows-programs.md, sections 2 and 6)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import ComponentSeen, Confidence, Finding, Severity
from sussus.matching.distro import HostMatch
from sussus.matching.program_findings import (
    EOL_PLUGIN_ID,
    MAX_WORST,
    NO_UPDATE_PLUGIN_ID,
    OUTDATED_PLUGIN_ID,
    OnPort,
    ProgramMatch,
    ProgramsData,
    on_ports,
    program_match,
    program_of,
)
from sussus.matching.stored import derive
from sussus.matching.windows_gaps import judged_more, program_gaps
from sussus.report.i18n import t
from sussus.report.installed import _to_do
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.ssh.windows import WindowsInfo
from sussus.ssh.windows_programs import ListAnswer, ProgramList, read_lists
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import KevEntry
from tests.installed import (
    Entries,
    program_answers,
    program_lines,
    program_list,
    programs_db,
)
from tests.unit.test_program_verdict import nvd

NOW = datetime(2026, 12, 29, 12, tzinfo=UTC)
ADDRESS = "10.20.0.5"
SEVEN = ("7-Zip 24.08 (x64)", "24.08")
# The newest release of the line, by the data of the cases.
NEWEST = next(one.latest for one in program_lines("postgresql").releases if one.name == "17")
TOMCAT = "Apache Tomcat {0} Tomcat (remove only)"


@pytest.fixture(scope="module")
def db(tmp_path_factory: pytest.TempPathFactory) -> Iterator[VulnDb]:
    with programs_db(tmp_path_factory.mktemp("programs") / "v.sqlite") as made:
        yield made


def data(db: VulnDb) -> ProgramsData:
    return ProgramsData(db, "2026-12-29")


def login(programs: ProgramList | None) -> SshHostResult:
    return SshHostResult(
        ADDRESS,
        "ok",
        platform="windows",
        windows=WindowsInfo(20348, 6019, "Server", "ServerDatacenter", ()),
        commands=[CommandRun("win-build", 0)],
        programs=programs,
    )


def match(db: VulnDb, wide: Entries, narrow: Entries = (), **more: Any) -> ProgramMatch:
    found = program_match(data(db), login(program_list(wide, narrow)), NOW, **more)
    assert found is not None
    return found


def only(matched: ProgramMatch, plugin_id: str = OUTDATED_PLUGIN_ID) -> Finding:
    (finding,) = [f for f in matched.findings if f.plugin_id == plugin_id]
    return finding


def flaw(name: str, **bounds: Any) -> dict[str, Any]:
    return {"rows": [nvd(name, **bounds)]}


def made(path: Path, *flaws: dict[str, Any], kev: tuple[int, ...] = (), eol: str = "") -> VulnDb:
    """A synced database with these flaws alone: CVE-2026-1000 and on, those in ``kev`` by
    their place exploited."""
    db = programs_db(path, {f"CVE-2026-{1000 + n}": one for n, one in enumerate(flaws)})
    with db.transaction():
        db.replace_kev([KevEntry(f"CVE-2026-{1000 + n}", "2026-12-01") for n in kev])
        db.replace_eol([program_lines(eol)] if eol else [])
    return db


# -- outdated -----------------------------------------------------------------------------


def test_an_old_program_is_one_finding_with_its_exploited_flaws_first(db: VulnDb) -> None:
    matched = match(db, [("WinRAR 7.12 (64-bit)", "7.12.0")])
    finding = only(matched)
    assert finding.title == "WinRAR 7.12: 2 known flaws, 1 of them exploited (update to 7.23)"
    assert finding.cve == ("CVE-2025-8088", "CVE-2026-14191") and finding.kev
    assert finding.confidence == Confidence.PROBABLE and finding.port is None
    assert finding.via == "ssh:win-programs" and program_of(finding) == ("winrar", "")
    assert "says WinRAR 7.12 (64-bit list)" in finding.evidence.summary
    assert "Used in attacks (CISA KEV): CVE-2025-8088." in finding.description
    assert "was not tested" in finding.description
    (judged,) = matched.record["judged"]
    assert (judged["affected"], judged["exploited"], judged["outdated"]) == (2, 1, True)
    assert matched.record["exploited"] == 1
    assert json.loads(json.dumps(matched.record)) == matched.record


def test_two_versions_in_one_line_are_one_finding_judged_by_the_lowest(db: VulnDb) -> None:
    matched = match(db, [("WinRAR 7.23 (64-bit)", "7.23.0")], [("WinRAR 7.12 (32-bit)", "7.12.0")])
    finding = only(matched)
    assert finding.title.startswith("WinRAR 7.12 and 7.23: 2 known flaws")
    assert "(64-bit and 32-bit lists). 7.12 is what was compared." in finding.evidence.summary


def test_lines_side_by_side_are_judged_one_by_one(db: VulnDb) -> None:
    matched = match(db, [(TOMCAT.format("9.0"), "9.0.81"), (TOMCAT.format("10.1"), "10.1.60")])
    lines = {program_of(f) for f in matched.findings if f.plugin_id == OUTDATED_PLUGIN_ID}
    assert ("tomcat", "9.0") in lines
    assert [one["line"] for one in matched.record["judged"]] == ["10.1", "9.0"]


def test_the_id_holds_the_exploited_flaws_and_not_the_version(tmp_path: Path) -> None:
    flaws = [flaw("7-zip:7-zip", end_excl=end) for end in ("26.00", "26.01")]
    ids = {}
    for name, version, kev in (
        ("older", "24.08", (0,)),
        ("newer", "25.00", (0,)),
        ("one more exploited", "24.08", (0, 1)),
        ("none exploited", "24.08", ()),
    ):
        with made(tmp_path / f"{name}.sqlite", *flaws, kev=kev) as db:
            ids[name] = only(match(db, [(f"7-Zip {version} (x64)", version)])).id
    assert ids["older"] == ids["newer"] and len(set(ids.values())) == 3


def test_a_long_list_of_flaws_is_named_by_the_worst_ten_and_a_number(tmp_path: Path) -> None:
    flaws = [flaw("7-zip:7-zip", end_excl="26.00") for _ in range(MAX_WORST + 5)]
    with made(tmp_path / "v.sqlite", *flaws, kev=(3,)) as db:
        with db.transaction():
            db.replace_epss([("CVE-2026-1009", 0.9, 0.99), ("CVE-2026-1002", 0.5, 0.9)])
        finding = only(match(db, [SEVEN]))
    assert len(finding.cve) == MAX_WORST + 5
    assert finding.cve[:4] == ("CVE-2026-1003", "CVE-2026-1009", "CVE-2026-1002", "CVE-2026-1000")
    assert "CVE-2026-1009, CVE-2026-1002, CVE-2026-1000" in finding.description
    assert "and 4 more." in finding.description and "CVE-2026-1014" not in finding.description


def test_only_possible_flaws_make_a_possible_finding(tmp_path: Path) -> None:
    fix = "143.0.7499.110"
    windows = {"platforms": "microsoft:windows", "conditional": True}
    on_mac = flaw("google:chrome", end_excl=fix, **windows) | {
        "text": f"Use after free in Google Chrome on Mac prior to {fix} allowed a remote attacker"
    }
    names_the_release = flaw("google:chrome", start_incl="143.0.7499.100", end_excl=fix)
    with made(tmp_path / "v.sqlite", on_mac, names_the_release, kev=(0,)) as db:
        finding = only(match(db, [("Google Chrome", "143.0.7499.40")]))
    assert finding.confidence == Confidence.POSSIBLE and finding.kev
    assert "possible flaw" in finding.title and "Not sure, because" in finding.description


def test_a_sure_flaw_decides_and_the_possible_ones_are_counted(tmp_path: Path) -> None:
    sure = flaw("7-zip:7-zip", end_excl="26.00")
    linux = flaw("7-zip:7-zip", end_excl="26.00", platforms="linux:linux_kernel", conditional=True)
    with made(tmp_path / "v.sqlite", sure, linux, kev=(1,)) as db:
        matched = match(db, [SEVEN])
    (judged,) = matched.record["judged"]
    finding = only(matched)
    assert (judged["affected"], judged["possible"], judged["exploited"]) == (1, 1, 0)
    assert finding.cve == ("CVE-2026-1000",) and not finding.kev
    assert finding.confidence == Confidence.PROBABLE
    assert "1 more flaw is possible and not sure: one of the sources ties" in finding.description


def test_without_a_fixed_version_the_finding_says_look_for_a_newer_one(tmp_path: Path) -> None:
    last = flaw("keepass:keepass", end_incl="2.60")
    with made(tmp_path / "v.sqlite", last) as db:
        finding = only(match(db, [("KeePass Password Safe 2.53", "2.53")]))
    assert finding.confidence == Confidence.POSSIBLE
    assert "(look for a version later than 2.60)" in finding.title
    assert "Look at the vendor for a version of KeePass later than 2.60" in finding.remediation


def test_an_entry_that_can_stay_behind_is_only_possible(db: VulnDb) -> None:
    finding = only(match(db, [("Jenkins 2.580", "2.580")]))
    assert finding.confidence == Confidence.POSSIBLE
    assert "can be updated without a change in the list" in finding.description


# -- the newest release ---------------------------------------------------------------------


def test_the_newest_release_is_not_outdated_whatever_is_known_of_it(tmp_path: Path) -> None:
    unfixed = flaw("postgresql:postgresql", start_incl="17.0", end_incl="19.99")
    with made(tmp_path / "v.sqlite", unfixed, eol="postgresql") as db:
        matched = match(db, [("PostgreSQL 17", f"{NEWEST}-1")])
        assert matched.findings == []
        (judged,) = matched.record["judged"]
        assert judged["newest"] and judged["affected"] == 1 and not judged["outdated"]
        assert judged["later"] is None
    with made(tmp_path / "k.sqlite", unfixed, kev=(0,), eol="postgresql") as db:
        finding = only(match(db, [("PostgreSQL 17", f"{NEWEST}-1")]), NO_UPDATE_PLUGIN_ID)
    assert finding.title == f"PostgreSQL {NEWEST}: 1 exploited flaw without a released fix"
    assert finding.cve == ("CVE-2026-1000",) and finding.kev
    assert finding.remediation.startswith("Look for the vendor's advice")


def test_a_fix_in_a_later_line_only_is_said(tmp_path: Path) -> None:
    """OpenVPN 2.6.24 has two flaws that are fixed in 2.7."""
    lines = {one.name: one.latest for one in program_lines("openvpn").releases}
    ends = [{"end_excl": lines["2.7"]}, {"end_incl": "2.99"}]
    flaws = [flaw("openvpn:openvpn", start_incl="2.6.0", **end) for end in ends]
    entry = (f"OpenVPN {lines['2.6']}-I001 amd64", f"{lines['2.6']}01")
    with made(tmp_path / "one.sqlite", flaws[0], kev=(0,), eol="openvpn") as db:
        one = only(match(db, [entry]), NO_UPDATE_PLUGIN_ID)
    with made(tmp_path / "two.sqlite", *flaws, kev=(0, 1), eol="openvpn") as db:
        matched = match(db, [entry])
        two = only(matched, NO_UPDATE_PLUGIN_ID)
    assert matched.record["judged"][0]["later"] == {
        "version": lines["2.7"],
        "without": 1,
        "exploited": 1,
    }
    assert one.title.endswith("1 exploited flaw without a fix in its version line")
    assert "is the newest release of OpenVPN 2.6, and" in one.description
    move = f"OpenVPN {lines['2.7']} does not have CVE-2026-1000: move to that line."
    assert one.remediation == f"{move} Until then, limit who and what can reach the program."
    assert two.remediation.startswith(f"{move} Look for the vendor's advice")
    flaws.append(flaw("openvpn:openvpn", end_excl=lines["2.6"]))
    with made(tmp_path / "old.sqlite", *flaws, eol="openvpn") as db:
        old = only(match(db, [("OpenVPN 2.6.8-I001 amd64", "2.6.801")]))
    assert old.remediation.startswith(
        f"Update OpenVPN to {lines['2.6']}. It is the newest release of OpenVPN 2.6, and 2 known"
        f" flaws are left in it. OpenVPN {lines['2.7']} does not have 1 of them."
    )


def test_a_python_line_without_installers_is_said(tmp_path: Path) -> None:
    python = [flaw("python:python", end_excl="3.13.9")]
    with made(tmp_path / "v.sqlite", *python, eol="python") as db:
        finding = only(match(db, [("Python 3.12.3 Core Interpreter (64-bit)", "3.12.3150.0")]))
        assert "Python 3.12 still gets fixes, but no more installers" in finding.remediation
        finding = only(match(db, [("Python 3.10.1 Core Interpreter (64-bit)", "3.10.1150.0")]))
        assert "installers" not in finding.remediation


def test_an_exploited_flaw_that_is_only_possible_is_told_of_the_newest_release(
    tmp_path: Path,
) -> None:
    name, bounds = "postgresql:postgresql", {"start_incl": "17.0", "end_incl": NEWEST}
    sure = flaw(name, **bounds)
    mac = flaw(name, **bounds, platforms="apple:macos", conditional=True)
    with made(tmp_path / "v.sqlite", sure, mac, kev=(1,), eol="postgresql") as db:
        matched = match(db, [("PostgreSQL 17", f"{NEWEST}-1")])
    (judged,) = matched.record["judged"]
    assert judged["possible_exploited"] == ["CVE-2026-1001"] and not judged["outdated"]
    finding = only(matched, NO_UPDATE_PLUGIN_ID)
    assert finding.cve == ("CVE-2026-1001",) and finding.confidence == Confidence.POSSIBLE
    assert "Not sure, because one of the sources ties" in finding.description


# -- the end of support ---------------------------------------------------------------------


def test_a_line_out_of_support_is_a_finding_of_its_own(db: VulnDb) -> None:
    finding = only(match(db, [("PostgreSQL 14", "14.25-2")]), EOL_PLUGIN_ID)
    assert finding.title == "PostgreSQL 14.25 is out of support"
    assert finding.severity == Severity.HIGH and finding.confidence == Confidence.PROBABLE
    assert "since 2026-11-12" in finding.description
    assert finding.remediation.startswith("Upgrade to PostgreSQL 15 or later")
    assert finding.cve == () and finding.changed == ""


def test_where_the_vendor_sells_longer_support_the_end_is_only_possible(db: VulnDb) -> None:
    finding = only(match(db, [("MariaDB 10.6 (x64)", "10.6.28.0")]), EOL_PLUGIN_ID)
    assert finding.confidence == Confidence.POSSIBLE
    assert "sells longer support until" in finding.description


def test_a_program_whose_versions_end_with_the_next_one_never_gets_it(db: VulnDb) -> None:
    old = [("Google Chrome", "143.0.7499.40"), ("Mozilla Firefox (x64 en-US)", "139.0")]
    matched = match(db, [*old, ("Jenkins 2.580", "2.580")])
    assert EOL_PLUGIN_ID not in {f.plugin_id for f in matched.findings}
    assert {one["support"] for one in matched.record["judged"]} == {"unknown"}


# -- the same program on a port -------------------------------------------------------------


def on_port(version: str, port: int = 5432) -> Host:
    cpe = f"cpe:2.3:a:postgresql:postgresql:{version}:*:*:*:*:*:*:*"
    service = Service(port=port, name="postgresql", product="PostgreSQL DB", cpe23=(cpe,))
    return Host(address=ADDRESS, services=(service,))


@pytest.mark.parametrize(
    ("entries", "shown", "confidence"),
    [
        (["14.25-2"], "14.25", Confidence.PROBABLE),
        (["14.25-2"], "14.10", Confidence.POSSIBLE),
        (["14.25-2"], "15.3", Confidence.POSSIBLE),
        # Another line that the list has too: it says nothing of this one.
        (["14.25-2", "15.18-1"], "15.3", Confidence.PROBABLE),
        # Only the line, or a range (Nmap): nothing against the list.
        (["14.25-2"], "14", Confidence.PROBABLE),
        (["14.25-2"], "*", Confidence.PROBABLE),
    ],
)
def test_a_port_that_shows_another_version_makes_the_finding_possible(
    db: VulnDb, entries: list[str], shown: str, confidence: Confidence
) -> None:
    wide = [(f"PostgreSQL {version.split('.')[0]}", version) for version in entries]
    ports = on_ports(on_port(shown), [])
    finding = next(
        f for f in match(db, wide, ports=ports).findings if program_of(f) == ("postgresql", "14")
    )
    assert finding.confidence == confidence
    contradicted = f"But port 5432 shows PostgreSQL {shown}" in finding.evidence.summary
    assert contradicted == (confidence == Confidence.POSSIBLE)


def test_what_a_check_read_counts_as_the_port_s_version() -> None:
    seen = ComponentSeen(
        host=ADDRESS, port=8080, product="apache:tomcat", version="9.0.80", plugin_id="x"
    )
    other = seen.model_copy(update={"product": "openssl:openssl", "version": "1.1.1w"})
    assert on_ports(Host(address=ADDRESS), [seen, other]) == [OnPort("tomcat", 8080, "9.0.80")]
    assert on_ports(Host(address="10.20.0.6"), [seen]) == []


# -- what could not be compared -------------------------------------------------------------


def test_a_database_without_the_sources_compares_nothing(tmp_path: Path) -> None:
    with programs_db(tmp_path / "v.sqlite", without=["nvd"]) as db:
        assert match(db, [SEVEN]).record == {"checked": False, "reason": "no_data", "unread": {}}
    with programs_db(tmp_path / "o.sqlite") as db:
        with db.transaction():
            db.set_sync_state("cvelist", cursor={}, records=1)  # by an older Sussus
        assert match(db, [SEVEN]).record["reason"] == "old_data"
    with programs_db(tmp_path / "c.sqlite", without=["cvelist", "kev"]) as db:
        record = match(db, [SEVEN]).record
        assert record["checked"] and not record["cvelist"] and record["exploited"] is None


def test_the_list_that_was_read_is_judged_and_the_other_one_is_named(db: VulnDb) -> None:
    answers = program_answers([SEVEN]) | {"win-versions-32": ListAnswer(error="timeout")}
    matched = program_match(data(db), login(read_lists(answers)), NOW)
    assert matched is not None and only(matched).title.startswith("7-Zip 24.08")
    assert matched.record["checked"] and matched.record["unread"] == {"32": "timeout"}
    nothing = program_match(data(db), login(read_lists({})), NOW)
    assert nothing is not None and nothing.record["reason"] == "not_read"
    assert program_match(data(db), login(None), NOW) is None


def test_what_was_not_compared_is_named_with_the_reason(db: VulnDb) -> None:
    entries = [
        ("PaperCut NG", "22.0.4"),
        ("Python 3.11.9 (64-bit)", ""),
        ("7-Zip 99.01 (x64)", "99.01"),
        ("Something", "1.0"),
    ]
    record = match(db, entries).record
    assert record["resembling"] == ["PaperCut"]
    assert record["not_compared"].get("7-Zip") == "too_high"
    assert "Something" not in json.dumps(record)


# -- the host's record and the gaps ---------------------------------------------------------


def host_record(db: VulnDb, programs: ProgramList | None) -> tuple[dict[str, Any], list[Finding]]:
    record = login(programs).record()
    derived = derive(
        db, NOW, hosts=[Host(address=ADDRESS)], findings=[], components=[], runs=[],
        ssh_records=[record],
    )  # fmt: skip
    return {**record, "matching": derived.ssh[ADDRESS].record()}, derived.findings


def test_the_findings_come_with_the_rest_of_the_host_s(db: VulnDb) -> None:
    record, findings = host_record(db, program_list([SEVEN]))
    assert [f.plugin_id for f in findings] == [OUTDATED_PLUGIN_ID]
    assert record["matching"]["programs"]["judged"][0]["program"] == "7-zip"
    assert program_gaps(record) == ()


def test_a_scan_from_before_has_neither_findings_nor_a_gap(db: VulnDb) -> None:
    record, findings = host_record(db, None)
    assert findings == [] and "programs" not in record["matching"]
    assert program_gaps(record) == ()


def test_the_gaps_of_the_programs(db: VulnDb, tmp_path: Path) -> None:
    unread = read_lists(program_answers([SEVEN]) | {"win-programs-32": ListAnswer("", 127)})
    assert program_gaps(host_record(db, unread)[0]) == (OUTDATED_PLUGIN_ID,)
    with programs_db(tmp_path / "v.sqlite", without=["nvd"]) as empty:
        record, _ = host_record(empty, program_list([SEVEN]))
        assert program_gaps(record) == (OUTDATED_PLUGIN_ID,)
        # Matched later against a whole database: the record is the scan's.
        assert program_gaps(record, [OUTDATED_PLUGIN_ID]) == ()
    record, _ = host_record(db, program_list([SEVEN]))
    (judged,) = record["matching"]["programs"]["judged"]
    judged["not_settled_exploited"] = ["CVE-2026-1"]
    assert program_gaps(record) == (OUTDATED_PLUGIN_ID,)


def test_a_round_that_cannot_judge_the_programs_does_not_replace_one_that_did(
    db: VulnDb, tmp_path: Path
) -> None:
    earlier = host_record(db, program_list([SEVEN]))[0]["matching"]
    assert not judged_more(earlier, HostMatch(programs=earlier["programs"]))
    for source in ("nvd", "kev"):
        with programs_db(tmp_path / f"{source}.sqlite", without=[source]) as poorer:
            later = HostMatch(programs=match(poorer, [SEVEN]).record)
        assert judged_more(earlier, later), source


def test_firefox_esr_has_support_dates_of_its_own(tmp_path: Path) -> None:
    with made(tmp_path / "v.sqlite", eol="firefox") as db:
        old = match(db, [("Mozilla Firefox ESR (x64 en-US)", "60.9.0")])
        new = match(db, [("Mozilla Firefox ESR (x64 en-US)", "153.9.0")])
        plain = match(db, [("Mozilla Firefox (x64 en-US)", "139.0")])
    assert only(old, EOL_PLUGIN_ID).title == "Mozilla Firefox ESR 60.9.0 is out of support"
    assert new.findings == [] and new.record["judged"][0]["support"] == "supported"
    assert plain.findings == [] and plain.record["judged"][0]["support"] == "unknown"


def test_an_older_release_is_not_called_the_newest(tmp_path: Path) -> None:
    before = f"17.{int(NEWEST.split('.')[1]) - 1}"
    unfixed = flaw("postgresql:postgresql", start_incl="17.0", end_incl="19.99")
    with made(tmp_path / "v.sqlite", unfixed, kev=(0,), eol="postgresql") as db:
        finding = only(match(db, [("PostgreSQL 17", f"{before}-1")]), NO_UPDATE_PLUGIN_ID)
    assert "newest release" not in finding.description
    assert f"The later release PostgreSQL {NEWEST} has it too." in finding.description


def test_a_later_line_that_may_have_the_flaw_is_no_way_out(tmp_path: Path) -> None:
    name = "postgresql:postgresql"
    one = flaw(name, start_incl="17.0", end_incl="17.99")
    mac = {"platforms": "apple:macos", "conditional": True}
    maybe = flaw(name, start_incl="17.0", end_incl="17.99", **mac)
    entry = [("PostgreSQL 17", f"{NEWEST}-1")]
    with made(tmp_path / "gone.sqlite", maybe, kev=(0,), eol="postgresql") as db:
        assert "PostgreSQL 18" in only(match(db, entry), NO_UPDATE_PLUGIN_ID).remediation
    one["rows"] += [nvd(name, start_incl="18.0", end_incl="19.99", **mac)]
    with made(tmp_path / "there.sqlite", one, kev=(0,), eol="postgresql") as db:
        matched = match(db, entry)
    assert matched.record["judged"][0]["later"] is None
    assert "PostgreSQL 18" not in only(matched, NO_UPDATE_PLUGIN_ID).remediation


def test_the_later_line_is_the_one_without_the_exploited_flaw(tmp_path: Path) -> None:
    name = "postgresql:postgresql"
    other, used = (
        flaw(name, start_incl="17.0", end_incl="17.99"),
        flaw(name, start_incl="17.0", end_incl="18.99"),
    )
    other["rows"] += [nvd(name, start_incl="19.0", end_incl="19.99")]
    with made(tmp_path / "v.sqlite", other, used, kev=(1,), eol="postgresql") as db:
        matched = match(db, [("PostgreSQL 17", f"{NEWEST}-1")])
        ended = match(db, [("PostgreSQL 14", "14.25-1")])
    finding, (one,) = only(matched, NO_UPDATE_PLUGIN_ID), matched.record["judged"]
    assert "PostgreSQL 19" in finding.remediation and "in its version line" in finding.title
    assert one["later"]["version"].startswith("19.") and one["later"]["exploited"] == 1
    assert "19." in _to_do("en", one)
    assert _to_do("en", ended.record["judged"][0]) == t("en", "wprog_move_on")
