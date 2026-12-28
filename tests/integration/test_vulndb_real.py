"""Checks that need a really synced vulnerability database (about 1.5 GB).

Skipped unless the database exists:  sussus db sync --db lab/work/vulndb/vulndb.sqlite
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.discovery.cpe import NMAP_CPE_ALIASES, PRODUCT_CPES, WEB_PRODUCT_NAMES
from sussus.discovery.models import Host, Service
from sussus.matching.matcher import findings_for_host
from sussus.vulndb.db import VulnDb

DB_PATH = Path(__file__).parents[2] / "lab" / "work" / "vulndb" / "vulndb.sqlite"

pytestmark = pytest.mark.skipif(
    not DB_PATH.is_file(), reason="needs a synced vulnerability database"
)


@pytest.fixture(scope="module")
def db() -> Iterator[VulnDb]:
    with VulnDb(DB_PATH, read_only=True) as opened:
        yield opened


def known_products() -> set[tuple[str, str]]:
    """Every (vendor, product) NVD has matched a CVE to."""
    with sqlite3.connect(DB_PATH) as raw:
        rows = raw.execute("SELECT DISTINCT vendor, product FROM affected WHERE source = 'nvd'")
        return {(vendor, product) for vendor, product in rows}


def test_curated_cpe_names_exist_in_nvd() -> None:
    """The product table in discovery/cpe.py was written from memory; this checks it."""
    known = known_products()
    table = {pair for pairs in PRODUCT_CPES.values() for pair in pairs}
    aliases = {pair for pairs in NMAP_CPE_ALIASES.values() for pair in pairs}
    table |= {pair for pairs in WEB_PRODUCT_NAMES for pair in pairs}
    # Keys of NMAP_CPE_ALIASES are Nmap's own spellings; NVD need not know them.
    nmap_spellings = set(NMAP_CPE_ALIASES) | {("igor_sysoev", "nginx")}
    missing = sorted((table | aliases) - known - nmap_spellings)
    assert missing == [], f"CPE names with no CVE in NVD (wrong name, or no CVEs yet): {missing}"


def host_with(product: str, version: str, cpe: str, port: int = 80) -> Host:
    service = Service(port=port, name="x", product=product, version=version, cpe23=(cpe,))
    return Host(address="172.28.0.10", services=(service,))


def test_planted_apache_cve_is_found_with_kev_and_epss(db: VulnDb) -> None:
    host = host_with("Apache httpd", "2.4.49", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
    found = {f.cve[0]: f for f in findings_for_host(db, host, datetime.now(UTC)) if f.cve}
    planted = found["CVE-2021-41773"]
    assert planted.kev
    assert planted.epss is not None and planted.epss > 0.9
    assert planted.severity.value in ("high", "critical")
    assert planted.confidence.value == "possible"
    assert planted.severity_source  # the source of the score is always named
    assert "CVE-2021-42013" in found


def test_fixed_release_is_not_reported(db: VulnDb) -> None:
    host = host_with("Apache httpd", "2.4.51", "cpe:2.3:a:apache:http_server:2.4.51:*:*:*:*:*:*:*")
    found = {f.cve[0] for f in findings_for_host(db, host, datetime.now(UTC)) if f.cve}
    assert "CVE-2021-41773" not in found
    assert "CVE-2021-42013" not in found


def test_end_of_life_nginx(db: VulnDb) -> None:
    host = host_with("nginx", "1.18.0", "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*")
    titles = [f.title for f in findings_for_host(db, host, datetime.now(UTC))]
    assert any("end-of-life" in title for title in titles)
