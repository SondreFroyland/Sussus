"""Vulnerability database: provenance per source, replace semantics, lookups."""

from __future__ import annotations

from pathlib import Path

import pytest

from sussus.vulndb.db import VulnDb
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


def test_normalize_name() -> None:
    assert normalize_name("Apache HTTP Server") == "apache_http_server"
    assert normalize_name("  OpenSSH (portable) ") == "openssh_portable"
    assert normalize_name("nginx") == "nginx"
    assert normalize_name("Bücher & Co") == "b_cher_co"
