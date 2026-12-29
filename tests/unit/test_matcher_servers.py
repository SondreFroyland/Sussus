"""Eight server programs against the real records of 152 CVEs, whose answers were worked out apart
from Sussus (tests/fixtures/vulndb/servers/README.md), and the rules of rows.py one by one."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from sussus.discovery.cpe import parse_cpe23, service_cpes
from sussus.discovery.models import Host, Service
from sussus.findings.models import Finding
from sussus.matching import matcher, rows
from sussus.matching.matcher import findings_for_host, match_service
from sussus.matching.rows import (
    has_fix,
    means_a_line,
    meant,
    of_edition,
    own_edition,
    standing,
    states_both_ends,
)
from sussus.vulndb.db import READERS, VulnDb
from sussus.vulndb.models import Affected, CveRecord

from .test_matcher import NOW, add, cna, nvd, widget

SERVERS = Path(__file__).parents[1] / "fixtures" / "vulndb" / "servers"
RECORDS = json.loads((SERVERS / "records.json").read_text(encoding="utf-8"))
CASES = json.loads((SERVERS / "cases.json").read_text(encoding="utf-8"))
# As Nmap names them; Grafana as ``web-product`` does.
NMAP = {
    "nginx": ("cpe:/a:igor_sysoev:nginx:{}", "nginx"),
    "mysql": ("cpe:/a:mysql:mysql:{}", "MySQL"),
    "postgresql": ("cpe:/a:postgresql:postgresql:{}", "PostgreSQL DB"),
    "jenkins": ("cpe:/a:jenkins:jenkins:{}", "Jenkins"),
    "grafana": ("cpe:/a:grafana:grafana:{}", "Grafana"),
    "jira": ("cpe:/a:atlassian:jira_server:{}", "Jira"),
    "confluence": ("cpe:/a:atlassian:confluence_server:{}", "Confluence"),
    "traefik": ("cpe:/a:traefik:traefik:{}", "Traefik"),
}
POSTGRESQL = "f86ef6dc-4d3a-42ad-8f28-e6d5547a5007"


def server(program: str, version: str) -> Service:
    cpe, name = NMAP[program]
    cpes = service_cpes([cpe.format(version)], name, version)
    return Service(port=80, product=name, version=version, cpe23=cpes)


@pytest.fixture(scope="module")
def servers(tmp_path_factory: pytest.TempPathFactory) -> Iterator[VulnDb]:
    with VulnDb(tmp_path_factory.mktemp("servers") / "v.sqlite") as db:
        with db.transaction():
            for family in ("cvelist", "nvd"):
                records = []
                for cve, record in RECORDS.items():
                    kept = [
                        r for r in record["rows"] if (r["source"] == "nvd") == (family == "nvd")
                    ]
                    affected = tuple(Affected(**{"vendor": "", **row}) for row in kept)
                    records.append(
                        CveRecord(
                            cve,
                            published=record["published"],
                            modified="2026-06-17T04:08:53.933Z" if family == "nvd" else "",
                            affected=affected,
                        )
                    )
                db.upsert_cves(family, records)
        yield db


@pytest.mark.parametrize(
    ("program", "version"), [(program, version) for program in CASES for version in CASES[program]]
)
def test_the_flaws_of_a_version_are_those_the_cves_name(
    servers: VulnDb, program: str, version: str
) -> None:
    case = CASES[program][version]
    found = {match.cve_id for match in match_service(servers, server(program, version))}
    assert set(case["affected"]) - found == set(), "missed"
    assert set(case["not"]) & found == set(), "false"


def test_a_database_read_by_an_older_sussus_is_compared_as_before(servers: VulnDb) -> None:
    """It cannot tell a range from 0 from one without a start, so NVD must not decide there. Nor
    are the vendors' own spellings read then: NVD has corrected some of their ranges since."""
    counts = {}
    for program, version in (
        ("nginx", "1.30.9"),
        ("mysql", "8.0.46"),
        ("postgresql", "16.3"),
        ("jenkins", "2.580.3"),
        ("grafana", "11.6.1"),
    ):
        service = server(program, version)
        now, before = (match_service(servers, service, None, way) for way in (True, False))
        counts[program] = (len(now), len(before))
    assert counts == {
        "nginx": (0, 10),
        "mysql": (0, 22),
        "postgresql": (25, 11),
        "jenkins": (0, 13),
        "grafana": (20, 7),
    }


def test_the_database_itself_tells_who_read_it(db: VulnDb) -> None:
    add(
        db,
        "CVE-2026-6467",
        cna(POSTGRESQL, "", "postgresql", start_incl="16", end_excl="16.16", version_type="rpm"),
    )
    service = server("postgresql", "16.3")
    assert [m.cve_id for m in match_service(db, service)] == ["CVE-2026-6467"]
    with db.transaction():
        db.set_sync_state("cvelist", cursor={"date": "2026-12-01"}, records=1)
    assert match_service(db, service) == []
    with db.transaction():
        db.set_sync_state("cvelist", cursor={"reader": READERS["cvelist"]}, records=1)
    assert len(match_service(db, service)) == 1


@pytest.fixture
def db(tmp_path: Path) -> Iterator[VulnDb]:
    with VulnDb(tmp_path / "v.sqlite") as database:
        yield database


def ids(db: VulnDb, service: Service) -> list[str]:
    return [m.cve_id for m in match_service(db, service)]


def row(**fields: str) -> Affected:
    return cna("x", "acme", "widget", **fields)


class TestMeant:
    def test_postgresql_marks_ordinary_versions_as_rpm(self) -> None:
        own = cna(POSTGRESQL, "", "postgresql", end_excl="16.16", version_type="rpm")
        assert meant(own).version_type == "custom"

    @pytest.mark.parametrize(
        "other",
        [
            cna("redhat", "red_hat", "postgresql", end_excl="0:16.4-1.el9", version_type="rpm"),
            cna("redhat", "", "openssl", end_excl="3.2.2", version_type="rpm"),
            cna(
                "x",
                "",
                "postgresql",
                end_excl="16",
                version_type="rpm",
                cpe="cpe:2.3:o:a:b:*:*:*:*:*:*:*:*",
            ),
            Affected("nvd", "postgresql", "postgresql", end_excl="16.16", version_type="rpm"),
        ],
    )
    def test_a_packages_version_stays_one(self, other: Affected) -> None:
        assert meant(other) == other

    def test_oracle_writes_a_range_as_one_text(self) -> None:
        read = meant(cna("oracle", "oracle_corporation", "mysql_server", version="8.4.0-8.4.13"))
        assert (read.version, read.start_incl, read.end_incl) == ("", "8.4.0", "8.4.13")

    @pytest.mark.parametrize("text", ["8.0.35 and prior", "8.4.0-8.4.13-beta", "19c-21c", "26.10"])
    def test_other_texts_of_oracle_are_not_ranges(self, text: str) -> None:
        said = cna("oracle", "oracle", "mysql_server", version=text)
        assert meant(said) == said

    def test_a_bare_dash_is_a_range_with_few(self) -> None:
        assert meant(row(version="1.2.0-1.2.5")).version == "1.2.0-1.2.5"
        joomla = cna("joomla", "joomla_project", "joomla_cms", version="2.5.0-3.9.22")
        assert (meant(joomla).start_incl, meant(joomla).end_incl) == ("2.5.0", "3.9.22")

    @pytest.mark.parametrize("word", [" to ", " through ", " - "])
    def test_a_word_between_two_versions_is_a_range_with_all(self, word: str) -> None:
        """Atlassian writes "12.1.0 to 12.1.12" and lists 12.1.13 as the one with the fix."""
        read = meant(row(version=f"12.1.0{word}12.1.12"))
        assert (read.version, read.start_incl, read.end_incl) == ("", "12.1.0", "12.1.12")
        assert states_both_ends(read)

    def test_an_unaffected_line_ends_where_the_next_one_starts(self) -> None:
        read = meant(row(start_incl="2.580.2", end_incl="2.580.*", status="unaffected"))
        assert (read.start_incl, read.end_incl, read.end_excl) == ("2.580.2", "", "2.581")

    def test_an_affected_line_is_not_read_so(self) -> None:
        assert meant(row(start_incl="10.6.0", end_incl="10.6.*")).end_incl == "10.6.*"


class TestStanding:
    def test_the_fix_in_the_own_line_counts_most(self) -> None:
        rows_ = [row(end_incl="8.0.35"), row(end_incl="8.2.0")]
        assert standing(rows_, "8.0.35") == rows_
        assert standing(rows_, "8.0.36") == [rows_[0]]
        assert standing(rows_, "8.1.0") == rows_  # no fix named in 8.1

    def test_the_last_fix_of_the_own_line_counts(self) -> None:
        rows_ = [
            row(end_excl="2.4.10"),
            row(start_incl="2.4.12", end_excl="2.4.15"),
            row(end_excl="2.6"),
        ]
        assert row(end_excl="2.6") in standing(rows_, "2.4.13")
        assert row(end_excl="2.6") not in standing(rows_, "2.4.15")

    def test_a_range_that_starts_after_the_fix_still_counts(self) -> None:
        again = row(start_incl="1.2.8", end_excl="1.4.0")
        assert again in standing([row(end_excl="1.2.5"), again], "1.2.9")

    def test_one_version_named_still_counts(self) -> None:
        named = row(version="1.2.9")
        assert named in standing([row(end_excl="1.2.5"), named], "1.2.9")

    def test_an_open_range_ends_at_the_first_line_with_a_fix(self) -> None:
        rows_ = [
            row(start_incl="1.31.0", end_excl="1.31.11"),
            row(start_incl="1.30.0", end_excl="1.30.9"),
            row(start_incl="1.13.0"),
        ]
        assert standing(rows_, "1.32.0")[2].end_excl == "1.30.0"

    def test_an_open_range_after_the_fixed_lines_stays_open(self) -> None:
        rows_ = [row(start_incl="5.0", end_excl="5.0.9"), row(start_incl="6.0")]
        assert standing(rows_, "6.3") == rows_

    def test_before_the_first_of_a_major_version_is_no_fix_in_it(self) -> None:
        """SABnzbd's CVE-2021-29488: "< 3.0.0" beside "< 3.2.1", and 3.0.2 has the flaw."""
        rows_ = [row(end_excl="3.0.0"), row(end_excl="3.2.1")]
        assert standing(rows_, "3.0.2") == rows_
        rows_ = [row(end_incl="3.0.0"), row(end_excl="3.2.1")]  # that one is a release of it
        assert standing(rows_, "3.0.2") == rows_[:1]
        # Jira's CVE-2020-14172: 8.5 got its fix with 8.5.0, and 8.6 one later.
        rows_ = [row(end_excl="8.5.0"), row(end_excl="8.8.1")]
        assert standing(rows_, "8.5.3") == rows_[:1]

    def test_a_version_that_cannot_be_read_changes_nothing(self) -> None:
        rows_ = [row(end_excl="1.2.5"), row(end_excl="1.4")]
        assert standing(rows_, "1.2.9-custom") == rows_


class TestMetabase:
    """One release is 0.56.3 in the free edition and 1.56.3 in the paid one."""

    ROWS = (  # CVE-2026-22805
        cna("github", "metabase", "metabase", version=">= 0.57.0-beta, < 57.1"),
        cna("github", "metabase", "metabase", version=">= 0.56.0-beta, < 56.3"),
        cna("github", "metabase", "metabase", version="< 55.13"),
    )

    @pytest.fixture
    def metabase(self, db: VulnDb) -> Callable[[str], list[Finding]]:
        add(db, "CVE-2026-22805", *self.ROWS)

        def found(version: str) -> list[Finding]:
            cpe = f"cpe:2.3:a:metabase:metabase:{version}:*:*:*:*:*:*:*"
            service = Service(port=3000, product="Metabase", version=version, cpe23=(cpe,))
            return findings_for_host(db, Host(address="10.0.0.5", services=(service,)), NOW)

        return found

    @pytest.mark.parametrize("edition", ["0", "1"])
    def test_its_short_versions_are_those_of_both(self, metabase: Any, edition: str) -> None:
        for version, clean in (("54.9", "55.13"), ("56.2", "56.3"), ("57.0", "57.1")):
            (finding,) = metabase(f"{edition}.{version}")
            assert finding.matched.clean_version == f"{edition}.{clean}"
        for version in ("55.13", "56.3", "57.1", "58.2"):
            assert metabase(f"{edition}.{version}") == []

    @pytest.mark.parametrize(
        ("said", "free", "paid"),
        [
            ([("x.63.0", "x.63.5")], [("0.63.0", "0.63.5")], [("1.63.0", "1.63.5")]),
            # The paid edition holds the free one (CVE-2026-92813). Not the other way round:
            # CVE-2026-33725 is in the paid one only.
            ([("0", "0.63.18")], [("0", "0.63.18")], [("0", "1.63.18")]),
            ([("1.55.0", "1.55.22")], [], [("1.55.0", "1.55.22")]),
            # CVE-2025-30371, and CVE-2026-103928, which got its fix in two different releases.
            ([("", "0.53.8"), ("", "1.53.8")], [("", "0.53.8")], [("", "1.53.8")]),
            (
                [("0.61.0", "0.61.3.4"), ("1.61.0", "1.61.4")],
                [("0.61.0", "0.61.3.4")],
                [("1.61.0", "1.61.4")],
            ),
        ],
    )
    def test_a_record_names_one_edition_or_both(self, said: Any, free: Any, paid: Any) -> None:
        rows_ = [
            ("CVE-1", cna("m", "metabase", "metabase", start_incl=start, end_excl=end))
            for start, end in said
        ]
        for version, expected in (("0.56.2", free), ("1.56.2", paid)):
            read = [(r.start_incl, r.end_excl) for _, r in of_edition(rows_, version)]
            assert read == expected

    def test_what_nvd_says_and_an_unknown_edition_stay(self) -> None:
        of_nvd = ("CVE-1", nvd("metabase", "metabase", end_excl="1.63.5"))
        assert of_edition([of_nvd], "0.56.2") == [of_nvd]
        short = ("CVE-1", cna("m", "metabase", "metabase", end_excl="57.1"))
        assert of_edition([short], "55.1") == [short]

    def test_the_advice_is_a_release_of_the_own_edition(self, db: VulnDb) -> None:
        """1.52.16.4 is a higher number than 0.55.13, and an older release."""
        name = "cpe:2.3:a:metabase:metabase:{}:*:*:*:{}:*:*:*"

        def of(edition: str, **fields: Any) -> Affected:
            return Affected("nvd", "metabase", "metabase", cpe=name.format("*", edition), **fields)

        free, paid = of("-", end_incl="0.63.18"), of("enterprise", end_excl="1.52.16.4")
        add(db, "CVE-2026-1001", free, paid)
        cpes = (name.format("0.55.13", "community"),)
        service = Service(port=3000, product="Metabase", version="0.55.13", cpe23=cpes)
        (found,) = findings_for_host(db, Host(address="10.0.0.5", services=(service,)), NOW)
        assert found.matched is not None and found.matched.clean_version == "> 0.63.18"


class TestARangeInTwoRows:
    """As the records from before 2022 were converted (CVE-2022-34170, CVE-2022-26134)."""

    def test_no_version_before_the_first_start_is_meant(self) -> None:
        rows_ = [
            row(start_incl="2.320", end_excl="unspecified"),
            row(end_incl="2.355"),
            row(start_incl="LTS 2.303.1", end_excl="unspecified"),
            row(end_incl="LTS 2.332.3"),
        ]
        assert standing(rows_, "1.0")[1::2] == [
            row(start_incl="2.303.1", end_incl="2.355"),
            row(start_incl="2.303.1", end_incl="LTS 2.332.3"),
        ]
        rows_[2] = row(start_incl="next of 1.3.0", end_excl="unspecified")
        assert standing(rows_, "1.0")[1] == row(start_excl="1.3.0", end_incl="2.355")

    @pytest.mark.parametrize(
        "second",
        [
            row(start_incl="2.340", end_excl="2.355"),
            row(version="2.355"),
            row(end_excl="2.355", status="unaffected"),
        ],
    )
    def test_two_that_do_not_belong_together_are_left(self, second: Affected) -> None:
        rows_ = [row(start_incl="2.320", end_excl="unspecified"), second]
        assert standing(rows_, "9.9.9") == rows_

    def test_nor_is_a_start_guessed_when_one_range_has_none(self) -> None:
        rows_ = [
            row(end_excl="7.13"),
            row(start_incl="8.0", end_excl="unspecified"),
            row(end_excl="8.5"),
        ]
        assert standing(rows_, "1.0") == rows_
        unread = [row(start_incl="beta", end_excl="unspecified"), row(end_excl="8.5")]
        assert standing(unread, "1.0") == unread

    def test_a_version_between_two_ranges_is_not_taken_out(self, db: VulnDb) -> None:
        """Confluence 7.7 came out before the fix in 7.4.17 did, and never got one."""
        parts = [
            row(start_incl="next of 1.3.0", end_excl="unspecified"),
            row(end_excl="7.4.17"),
            row(start_incl="7.13.0", end_excl="unspecified"),
            row(end_excl="7.13.7"),
        ]
        looked_at = [
            nvd("acme", "widget", start_incl="1.3.0", end_excl="7.4.17"),
            nvd("acme", "widget", start_incl="7.13.0", end_excl="7.13.7"),
        ]
        add(db, "CVE-2022-26134", *looked_at, *parts)
        # In the order of the record: the pairs depend on it.
        stored = [r for _, r in db.affected_for("acme", "widget") if r.source != "nvd"]
        assert stored == [r for r in db.affected_for_cve("CVE-2022-26134") if r.source != "nvd"]
        assert stored == parts
        asked = ("1.0", "6.13.2", "7.4.17", "7.7.4", "7.13.2", "7.13.7", "7.20.0")
        assert {v for v in asked if ids(db, widget(v))} == {"6.13.2", "7.7.4", "7.13.2"}


@pytest.mark.parametrize(
    ("version", "fixed"),
    [
        ("7.2.14", True),  # past the end of its own line
        ("7.2.11", True),
        ("7.2.10", False),
        ("7.1.4", False),  # between two lines, and no fix named for this one
        ("6.0.5", False),  # older than all that is named
        ("8.0.4", True),  # past every end
        ("9.1", True),
    ],
)
def test_a_fix_that_the_version_has(version: str, fixed: bool) -> None:
    named = [
        row(start_incl="7.0", end_excl="7.0.9"),
        row(start_incl="7.2", end_excl="7.2.11"),
        row(start_incl="8.0", end_excl="8.0.4"),
        row(start_incl="1.0", end_incl="1.5"),
    ]
    assert has_fix(named, version) is fixed


def test_the_last_version_known_to_be_affected_is_no_fix() -> None:
    assert not has_fix([row(end_incl="2.33.0"), row(version="2.33.1")], "2.33.8")
    assert not has_fix([], "1.0")


@pytest.mark.parametrize(
    ("said", "both"),
    [
        (row(version="1.2"), True),
        (row(version=">= 1.0, < 1.2"), True),
        (row(version="= 1.2"), True),
        (row(version="< 1.2"), False),
        (row(start_incl="0", end_excl="1.2"), True),
        (row(end_excl="1.2"), False),
        (row(start_incl="1.0"), False),
        (row(), False),
    ],
)
def test_a_row_says_from_where_to_where(said: Affected, both: bool) -> None:
    assert states_both_ends(said) is both


class TestNvdDecides:
    def test_a_row_without_a_start_gives_way(self, db: VulnDb) -> None:
        add(
            db,
            "CVE-2026-1001",
            nvd("acme", "widget", start_incl="8.0", end_excl="8.0.9"),
            row(end_excl="9"),
        )
        assert ids(db, widget("8.0.5")) == ["CVE-2026-1001"]
        assert ids(db, widget("8.5")) == []
        # Older than what NVD looked at: it does not say that this one is free of it.
        assert ids(db, widget("7.2")) == ["CVE-2026-1001"]

    def test_nor_in_the_line_that_got_its_own_fix(self, db: VulnDb) -> None:
        """Redis, CVE-2025-46817: the vendor writes only the end of the newest line."""
        add(
            db,
            "CVE-2025-46817",
            nvd("acme", "widget", end_excl="6.2.20"),
            nvd("acme", "widget", start_incl="7.2.0", end_excl="7.2.11"),
            nvd("acme", "widget", start_incl="8.2.0", end_excl="8.2.2"),
            row(version="< 8.2.2"),
        )
        found = {v: bool(ids(db, widget(v))) for v in ("6.2.22", "7.1.4", "7.2.14", "8.2.2")}
        assert found == {"6.2.22": False, "7.1.4": True, "7.2.14": False, "8.2.2": False}

    def test_one_version_that_nvd_looked_at_is_no_range(self, db: VulnDb) -> None:
        """Cacti, CVE-2023-39360: NVD names 1.2.24 alone, the vendor all before 1.2.25."""
        add(db, "CVE-2023-39360", nvd("acme", "widget", version="1.2.24"), row(version="< 1.2.25"))
        assert ids(db, widget("1.2.19")) == ids(db, widget("1.2.24")) == ["CVE-2023-39360"]
        assert ids(db, widget("1.2.25")) == []

    def test_nor_is_the_last_version_known_then_a_fix(self, db: VulnDb) -> None:
        """File Browser, CVE-2025-52901: NVD ends at 2.33.0, the fix came in 2.33.9."""
        add(db, "CVE-2025-52901", nvd("acme", "widget", end_incl="2.33.0"), row(end_excl="2.33.9"))
        assert ids(db, widget("2.33.8")) == ["CVE-2025-52901"]
        assert ids(db, widget("2.33.9")) == []

    def test_a_vendor_that_names_every_line_means_no_other(self, db: VulnDb) -> None:
        """Oracle's "8.0.35 and prior" says nothing of 5.7, and NVD starts at 8.0.0."""
        said = cna("oracle", "oracle_corporation", "mysql_server", end_incl="8.0.35")
        assert means_a_line(said) and not means_a_line(row(end_incl="8.0.35"))
        known = nvd("oracle", "mysql_server", start_incl="8.0.0", end_incl="8.0.35")
        add(db, "CVE-2024-20960", known, said)
        assert ids(db, server("mysql", "8.0.35")) == ["CVE-2024-20960"]
        assert ids(db, server("mysql", "5.7.30")) == []

    def test_nvd_decides_under_all_its_names_together(self, db: VulnDb) -> None:
        """Atlassian: "jira" has the oldest line in NVD, "jira_server" the others."""
        add(
            db,
            "CVE-2020-14167",
            nvd("atlassian", "jira", end_excl="7.13.14"),
            nvd("atlassian", "jira_server", start_incl="8.5.0", end_excl="8.5.5"),
            cna("security@atlassian.com", "atlassian", "jira_server", end_excl="8.5.5"),
        )
        versions = ("7.13.2", "7.13.17", "8.2.3", "8.5.12")
        found = {v: bool(ids(db, server("jira", v))) for v in versions}
        assert found == {"7.13.2": True, "7.13.17": False, "8.2.3": True, "8.5.12": False}

    def test_a_row_that_states_both_ends_stands(self, db: VulnDb) -> None:
        add(
            db,
            "CVE-2026-1001",
            nvd("acme", "widget", end_excl="8"),
            row(start_incl="0", end_excl="9"),
        )
        assert ids(db, widget("8.5")) == ["CVE-2026-1001"]

    def test_the_edition_that_nvd_names_is_the_one_meant(self, db: VulnDb) -> None:
        """Metabase, CVE-2026-33725: the vendor's text says that it is the paid edition."""
        paid = Affected(
            "nvd",
            "metabase",
            "metabase",
            cpe="cpe:2.3:a:metabase:metabase:*:*:*:*:enterprise:*:*:*",
            end_excl="1.54.22",
        )
        said = cna("github", "metabase", "metabase", version="< 1.54.22")
        add(db, "CVE-2026-33725", paid, said)
        found = {}
        for version, edition in (("0.66.3", "-"), ("1.50.1", "enterprise"), ("1.50.2", "*")):
            cpe = f"cpe:2.3:a:metabase:metabase:{version}:*:*:*:{edition}:*:*:*"
            found[version] = ids(db, Service(port=3000, cpe23=(cpe,)))
        assert found == {"0.66.3": [], "1.50.1": ["CVE-2026-33725"], "1.50.2": ["CVE-2026-33725"]}

    def test_nvd_without_versions_decides_nothing(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("acme", "widget"), row(end_excl="9"))
        assert ids(db, widget("8.5")) == ["CVE-2026-1001"]

    def test_nor_does_nvd_when_it_cannot_be_compared(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("acme", "widget", end_excl="8.0.9-h1"), row(end_excl="9"))
        assert ids(db, widget("8.5")) == ["CVE-2026-1001"]


class TestJenkins:
    @pytest.mark.parametrize(
        ("version", "edition"),
        [("2.580.3", "lts"), ("2.588", "-"), ("2.580.1-rc1", "lts"), ("2", "*")],
    )
    def test_the_form_of_the_version_tells_the_edition(self, version: str, edition: str) -> None:
        cpe = parse_cpe23(server("jenkins", version).cpe23[0])
        assert own_edition(cpe).sw_edition == edition

    def test_what_the_server_said_itself_stands(self) -> None:
        cpe = parse_cpe23("cpe:2.3:a:jenkins:jenkins:2.580.3:*:*:*:-:*:*:*")
        assert own_edition(cpe) == cpe

    def test_the_advice_stays_in_the_edition(self, servers: VulnDb) -> None:
        # 2.164.3 is older than the vendor's row "from 2.242 to unspecified", which compares
        # with no later version.
        for version, clean in (("2.426.3", "2.580.2"), ("2.452", "2.588"), ("2.164.3", "2.580.2")):
            host = Host(address="10.0.0.5", services=(server("jenkins", version),))
            found = findings_for_host(servers, host, NOW)
            assert {f.matched and f.matched.clean_version for f in found} == {clean}


class TestGrafana:
    ROW = cna(
        "security@grafana.com",
        "grafana",
        "grafana",
        start_incl="11.6.0",
        end_excl="11.6.1+security-01",
    )

    def test_the_security_build_has_the_fix(self, db: VulnDb) -> None:
        add(db, "CVE-2025-3260", self.ROW)
        assert ids(db, server("grafana", "11.6.1")) == ["CVE-2025-3260"]
        assert ids(db, server("grafana", "11.6.1+security-01")) == []
        assert ids(db, server("grafana", "11.6.2")) == []

    def test_the_free_edition_does_not_get_the_flaws_of_the_other(self, db: VulnDb) -> None:
        paid = cna("security@grafana.com", "grafana", "grafana_enterprise", end_excl="12")
        add(db, "CVE-2026-1001", paid)
        add(
            db,
            "CVE-2026-1002",
            cna("security@grafana.com", "grafana", "grafana_oss", end_excl="12"),
        )
        assert ids(db, server("grafana", "11.0")) == ["CVE-2026-1002"]

    def test_the_paid_edition_holds_the_free_one(self, db: VulnDb) -> None:
        """Grafana names the edition it means. What it says of the paid one is then what counts."""

        def said(product: str, end: str) -> Affected:
            return cna("security@grafana.com", "grafana", product, end_excl=end)

        add(db, "CVE-2026-1001", said("grafana_enterprise", "12"))
        add(db, "CVE-2026-1002", said("grafana_oss", "12"))
        add(db, "CVE-2026-1003", said("grafana_oss", "12"), said("grafana_enterprise", "10"))
        cpe = "cpe:2.3:a:grafana:grafana:11.0:*:*:*:enterprise:*:*:*"
        paid = Service(port=3000, cpe23=(cpe,))
        assert ids(db, paid) == ["CVE-2026-1001", "CVE-2026-1002"]

    def test_the_advice_can_be_a_security_build(self, db: VulnDb) -> None:
        add(db, "CVE-2025-3260", self.ROW)
        host = Host(address="10.0.0.5", services=(server("grafana", "11.6.1"),))
        (found,) = findings_for_host(db, host, NOW)
        assert found.matched is not None and found.matched.clean_version == "11.6.1+security-01"

    def test_two_ranges_that_meet(self, db: VulnDb) -> None:
        """CVE-2026-21723: the second range starts where the first one stops."""
        first = cna("g", "grafana", "grafana_oss", start_incl="8.0.0", end_incl="11.0.0")
        add(
            db,
            "CVE-2026-21723",
            first,
            cna("g", "grafana", "grafana_oss", start_incl="11.0.0", end_incl="11.6.10"),
        )
        found = {v: len(ids(db, server("grafana", v))) for v in ("11.0.0", "11.0.6", "11.6.11")}
        assert found == {"11.0.0": 1, "11.0.6": 1, "11.6.11": 0}


def test_the_end_of_an_unaffected_range_is_no_fix(db: VulnDb) -> None:
    """Keycloak, CVE-2024-10973: every version but those of three lines."""

    def but(start: str, end: str) -> Affected:
        return cna("r", "", "keycloak", start_incl=start, end_excl=end, status="unaffected")

    every = cna("r", "", "keycloak")
    add(db, "CVE-2024-10973", but("22.0", "23.0"), but("24.0", "25.0"), but("26.0.6", "*"), every)
    found = {}
    for version in ("22.0", "23.0", "23.0.4", "24.0", "25.0", "26.0.6"):
        cpe = f"cpe:2.3:a:redhat:keycloak:{version}:*:*:*:*:*:*:*"
        found[version] = len(ids(db, Service(port=8080, cpe23=(cpe,))))
    assert found == {"22.0": 0, "23.0": 1, "23.0.4": 1, "24.0": 0, "25.0": 1, "26.0.6": 0}


class TestAdvice:
    @pytest.mark.parametrize(
        ("program", "version", "clean"),
        [
            ("nginx", "1.28.3", "1.30.7"),
            ("postgresql", "14.10", "14.25"),
            ("mysql", "8.4.5", "> 26.10"),
        ],
    )
    def test_the_advice_goes_by_the_same_rules_as_the_matches(
        self, servers: VulnDb, program: str, version: str, clean: str
    ) -> None:
        host = Host(address="10.0.0.5", services=(server(program, version),))
        found = findings_for_host(servers, host, NOW)
        assert {f.matched and f.matched.clean_version for f in found} == {clean}

    def clean(self, db: VulnDb) -> dict[str, str]:
        host = Host(address="10.0.0.5", services=(widget("2.0"),))
        found = findings_for_host(db, host, NOW)
        return {f.cve[0]: f.matched.clean_version for f in found if f.matched}

    def test_a_flaw_without_versions_does_not_hide_the_advice(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("acme", "widget"))
        assert self.clean(db) == {"CVE-2026-1001": ""}
        add(db, "CVE-2026-1002", nvd("acme", "widget", end_excl="2.4"))
        # The first one is listed for 2.4 as well.
        assert self.clean(db) == {"CVE-2026-1001": "", "CVE-2026-1002": "2.4"}

    def test_one_source_that_names_a_version_is_enough(self, db: VulnDb) -> None:
        """NVD lists every version, the vendor those before 9: no word of "names no version"."""
        add(db, "CVE-2026-1001", nvd("acme", "widget"), row(end_excl="9"))
        host = Host(address="10.0.0.5", services=(widget("9.5"),))
        (found,) = findings_for_host(db, host, NOW)
        assert "name no version" not in found.evidence.summary

    def test_and_the_finding_says_that_it_is_a_guess(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("acme", "widget"))
        add(db, "CVE-2026-1002", nvd("acme", "widget", end_excl="2.4"))
        host = Host(address="10.0.0.5", services=(widget("2.0"),))
        said = {
            f.cve[0]: "name no version" in f.evidence.summary
            for f in findings_for_host(db, host, NOW)
        }
        assert said == {"CVE-2026-1001": True, "CVE-2026-1002": False}


def test_the_day_a_source_last_changed_a_flaw_is_kept(servers: VulnDb) -> None:
    host = Host(address="10.0.0.5", services=(server("mysql", "8.4.13"),))
    found = findings_for_host(servers, host, NOW)
    assert found and {finding.changed for finding in found} == {"2026-06-17"}


def test_the_rules_leave_other_vendors_alone() -> None:
    assert matcher.CNA_SPELLINGS.keys().isdisjoint(matcher.CNA_SPELLINGS_AFTER_NVD)
    assert rows.meant(row(end_excl="2")) == row(end_excl="2")
