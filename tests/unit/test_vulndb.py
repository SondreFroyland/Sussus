"""Vulnerability database: provenance per source, replace semantics, lookups."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest

from sussus.vulndb.db import READERS, VulnDb
from sussus.vulndb.models import (
    Affected,
    CveRecord,
    EolProduct,
    EolRelease,
    KevEntry,
    Metric,
    normalize_name,
)

CVE = "CVE-2021-41773"


def cvelist_record(score: float = 7.5) -> CveRecord:
    return CveRecord(
        CVE,
        published="2021-10-05T08:40:12Z",
        title="Path traversal in Apache HTTP Server 2.4.49",
        description="A flaw was found in a change made to path normalization.",
        assigner="apache",
        metrics=(
            Metric("adp:CISA-ADP", "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", score),
        ),
        cwes=(("cna:apache", "CWE-22"),),
        references=(("cna:apache", "https://httpd.apache.org/security/vulnerabilities_24.html"),),
        affected=(
            Affected(
                "cna:apache", "", "apache_http_server", version="2.4.49", raw_product="Apache"
            ),
        ),
    )


def nvd_record() -> CveRecord:
    return CveRecord(
        CVE,
        nvd_status="Analyzed",
        description="NVD text must not replace the CVE List text.",
        metrics=(
            Metric("nvd", "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
        ),
        affected=(
            Affected(
                "nvd",
                "apache",
                "http_server",
                cpe="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
                version="2.4.49",
            ),
        ),
    )


@pytest.fixture
def db(tmp_path: Path) -> VulnDb:
    return VulnDb(tmp_path / "vulndb.sqlite")


@pytest.mark.parametrize("order", [("cvelist", "osv", "nvd"), ("nvd", "osv", "cvelist")])
def test_a_cve_was_changed_when_the_last_of_its_sources_was(
    db: VulnDb, order: tuple[str, ...]
) -> None:
    days = {"cvelist": "2026-12-01", "osv": "2026-12-03", "nvd": "2026-12-02"}

    def changed() -> str:
        record = db.cve(CVE)
        assert record is not None
        return record.modified

    affected = (Affected("osv:GHSA-1", "acme", "widget"),)
    for family in order:
        with db.transaction():
            db.upsert_cves(family, [CveRecord(CVE, modified=days[family], affected=affected)])
    assert changed() == "2026-12-03"
    with db.transaction():
        db.upsert_cves("nvd", [CveRecord(CVE, modified="2026-12-09")])
    assert changed() == "2026-12-09"


def test_both_sources_coexist_and_keep_their_names(db: VulnDb) -> None:
    with db.transaction():
        db.upsert_cves("cvelist", [cvelist_record()])
        db.upsert_cves("nvd", [nvd_record()])
    record = db.cve(CVE)
    assert record is not None
    assert {(m.source, m.base_score) for m in record.metrics} == {
        ("adp:CISA-ADP", 7.5),
        ("nvd", 9.8),
    }
    assert record.title.startswith("Path traversal")
    assert record.description.startswith("A flaw")  # the CVE List owns the text
    assert record.nvd_status == "Analyzed"
    assert [a.source for _, a in db.affected_for("apache", "http_server")] == ["nvd"]
    # Free-text CNA product names have no vendor and match any vendor.
    assert [a.source for _, a in db.affected_for("whoever", "apache_http_server")] == ["cna:apache"]


def test_update_replaces_only_the_rows_of_that_source(db: VulnDb) -> None:
    with db.transaction():
        db.upsert_cves("cvelist", [cvelist_record()])
        db.upsert_cves("nvd", [nvd_record()])
        db.upsert_cves("cvelist", [cvelist_record(score=8.0)])
    record = db.cve(CVE)
    assert record is not None
    assert {(m.source, m.base_score) for m in record.metrics} == {
        ("adp:CISA-ADP", 8.0),
        ("nvd", 9.8),
    }
    assert record.nvd_status == "Analyzed"
    assert len(db.affected_for("apache", "http_server")) == 1


def test_nvd_first_then_cve_list_fills_in_the_text(db: VulnDb) -> None:
    with db.transaction():
        db.upsert_cves("nvd", [nvd_record()])
    first = db.cve(CVE)
    assert first is not None and first.description.startswith("NVD text")
    with db.transaction():
        db.upsert_cves("cvelist", [cvelist_record()])
    second = db.cve(CVE)
    assert second is not None
    assert second.description.startswith("A flaw")
    assert second.nvd_status == "Analyzed"


def test_platforms_are_kept_and_read_back(db: VulnDb) -> None:
    row = Affected("nvd", "google", "chrome", end_excl="59", conditional=True)
    rows = (replace(row, platforms="google:android"), replace(row, platforms="*"), row)
    with db.transaction():
        db.upsert_cves("nvd", [CveRecord("CVE-2017-5072", affected=rows)])
    assert tuple(found for _, found in db.affected_for("google", "chrome")) == rows
    assert tuple(db.affected_for_cve("CVE-2017-5072")) == rows


# The table as schema 4 made it (Sussus up to 2026-12-29).
AFFECTED_4 = """
DROP TABLE affected;
CREATE TABLE affected (
    cve_id TEXT NOT NULL,
    source TEXT NOT NULL,
    vendor TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL,
    cpe TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    start_incl TEXT NOT NULL DEFAULT '',
    start_excl TEXT NOT NULL DEFAULT '',
    end_incl TEXT NOT NULL DEFAULT '',
    end_excl TEXT NOT NULL DEFAULT '',
    version_type TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'affected',
    conditional INTEGER NOT NULL DEFAULT 0,
    raw_product TEXT NOT NULL DEFAULT ''
);
CREATE INDEX affected_by_product ON affected (product, vendor);
CREATE INDEX affected_by_cve ON affected (cve_id, source);
INSERT INTO affected VALUES
    ('CVE-2017-5072', 'nvd', 'google', 'chrome', 'cpe',
     '', '', '', '', '59', '', 'affected', 1, 'x');
UPDATE meta SET value = '4' WHERE key = 'schema_version';
"""
STORED_BY_4 = Affected(
    "nvd", "google", "chrome", "cpe", end_excl="59", conditional=True, raw_product="x"
)


@pytest.fixture
def schema_4(tmp_path: Path) -> Path:
    path = tmp_path / "old.sqlite"
    with VulnDb(path) as db, db.transaction():
        for source in ("nvd", "cvelist", "kev"):
            db.set_sync_state(source, cursor={"covered_until": "2026-12-28"}, records=1)
    with closing(sqlite3.connect(path)) as raw:
        raw.executescript(AFFECTED_4)
    return path


def columns(path: Path) -> list[str]:
    with closing(sqlite3.connect(path)) as raw:
        return [row[1] for row in raw.execute("PRAGMA table_info(affected)")]


def test_a_schema_4_file_reads_without_platforms_and_is_left_alone(schema_4: Path) -> None:
    before = schema_4.read_bytes()
    with VulnDb(schema_4, read_only=True) as db:
        assert db.affected_for("google", "chrome") == [("CVE-2017-5072", STORED_BY_4)]
        assert db.affected_for_cve("CVE-2017-5072") == [STORED_BY_4]
        assert db.outdated_sources() == ("nvd", "cvelist")
    assert schema_4.read_bytes() == before


def test_a_schema_4_file_gets_the_column_once_and_keeps_its_rows(schema_4: Path) -> None:
    new = CveRecord("CVE-2025-1", affected=(replace(STORED_BY_4, platforms="apple:macos"),))
    with VulnDb(schema_4) as db, db.transaction():
        db.upsert_cves("nvd", [new])
    with VulnDb(schema_4) as db:  # the second time there is nothing left to add
        assert db.affected_for("google", "chrome") == [
            ("CVE-2017-5072", STORED_BY_4),
            ("CVE-2025-1", new.affected[0]),
        ]
        # A newer file is not newer data: only a sync of the two sources reads them again.
        assert db.outdated_sources() == ("nvd", "cvelist")
    assert columns(schema_4).count("platforms") == 1


def test_an_upgrade_that_fails_leaves_a_schema_4_file(schema_4: Path) -> None:
    with closing(sqlite3.connect(schema_4)) as raw:
        raw.execute(
            "CREATE TRIGGER stop BEFORE UPDATE ON meta BEGIN SELECT RAISE(ABORT, 'stopped'); END"
        )
    with pytest.raises(sqlite3.IntegrityError, match="stopped"):
        VulnDb(schema_4)
    assert "platforms" not in columns(schema_4)
    with VulnDb(schema_4, read_only=True) as db:
        assert db.affected_for_cve("CVE-2017-5072") == [STORED_BY_4]


def test_sources_read_by_another_reader_are_named(db: VulnDb) -> None:
    assert db.outdated_sources() == ()  # never synced: no rows to read again
    with db.transaction():
        db._db.execute("INSERT INTO source_sync (source) VALUES ('nvd')")  # and never finished
    assert db.outdated_sources() == ()
    with db.transaction():
        for source in ("cvelist", "nvd", "kev"):  # kev has no reader number
            db.set_sync_state(source, cursor={}, records=1)
    assert db.outdated_sources() == ("nvd", "cvelist") == tuple(READERS)
    with db.transaction():
        db.set_sync_state("nvd", cursor={"reader": READERS["nvd"]}, records=1)
        db.set_sync_state("cvelist", cursor={"reader": "0"}, records=1)
    assert db.outdated_sources() == ("cvelist",)


def test_failed_transaction_leaves_previous_data(db: VulnDb) -> None:
    with db.transaction():
        db.replace_kev([KevEntry(CVE, "2021-11-03")])
        db.set_sync_state("kev", cursor={"last_modified": "a"}, records=1)
    with pytest.raises(RuntimeError), db.transaction():
        db.replace_kev([])
        db.set_sync_state("kev", cursor={"last_modified": "b"}, records=0)
        raise RuntimeError("download turned out to be corrupt")
    assert db.kev(CVE) is not None
    assert db.sync_state("kev").cursor == {"last_modified": "a"}
    assert db.sync_state("never-synced").last_success == ""


def test_kev_epss_and_eol_lookups(db: VulnDb, tmp_path: Path) -> None:
    release = EolRelease("2.4", eol_from="", is_eol=False, latest="2.4.66")
    old = EolRelease("2.2", eol_from="2017-07-11", is_eol=True, latest="2.2.34")
    with db.transaction():
        db.replace_kev([KevEntry(CVE, "2021-11-03", ransomware="Known")])
        assert db.replace_epss([(CVE, 0.94, 0.999), ("CVE-1999-0001", 0.01, 0.2)]) == 2
        db.replace_eol(
            [
                EolProduct(
                    "apache-http-server",
                    identifiers=(("apache", "http_server"),),
                    releases=(release, old),
                )
            ]
        )
    kev = db.kev(CVE)
    assert kev is not None and kev.ransomware == "Known"
    assert db.epss(CVE) == (0.94, 0.999)
    assert db.epss("CVE-2000-0001") is None
    (product,) = db.eol_products_for("apache", "http_server")
    assert {r.name: r.is_eol for r in product.releases} == {"2.4": False, "2.2": True}
    assert db.eol_products_for("apache", "tomcat") == []
    assert db.counts()["epss"] == 2

    db.close()
    with VulnDb(tmp_path / "vulndb.sqlite", read_only=True) as reader:
        assert reader.kev(CVE) is not None


def test_the_rows_and_texts_of_many_names_at_once(db: VulnDb) -> None:
    def record(cve: str, *rows: tuple[str, str]) -> CveRecord:
        affected = tuple(
            Affected("cna:x", vendor, product, version="1") for vendor, product in rows
        )
        return CveRecord(cve, description=f"About {cve}.", tags=("disputed",), affected=affected)

    many = [record(f"CVE-2026-{n}", ("acme", "tool")) for n in range(1000, 1700)]
    with db.transaction():
        db.upsert_cves("cvelist", many)
        db.upsert_cves(
            "cvelist",
            [
                record("CVE-2026-2000", ("acme", "tool"), ("acme", "tool_for_windows")),
                record("CVE-2026-2001", ("", "tool")),
                record("CVE-2026-2002", ("other", "tool")),
            ],
        )
    found = db.affected_by_name(("acme:tool", "acme:tool_for_windows"))
    assert len(found) == 701  # neither another vendor's, nor one whose vendor is not named
    assert [row.product for row in found["CVE-2026-2000"]] == ["tool", "tool_for_windows"]
    assert list(db.affected_by_name((":tool",))) == ["CVE-2026-2001"]
    assert db.affected_by_name(()) == {}
    texts = db.cve_texts([*found, "CVE-1999-1"])
    assert len(texts) == 701  # more than fit in one question to SQLite, and one that is unknown
    assert texts["CVE-2026-1699"].description == "About CVE-2026-1699."
    assert texts["CVE-2026-1699"].tags == ("disputed",)


def test_normalize_name() -> None:
    assert normalize_name("Apache HTTP Server") == "apache_http_server"
    assert normalize_name("  OpenSSH (portable) ") == "openssh_portable"
    assert normalize_name("nginx") == "nginx"
    assert normalize_name("Bücher & Co") == "b_cher_co"
