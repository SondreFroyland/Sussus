"""End-of-life findings from the local endoflife.date copy (no network)."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import Confidence, Finding, Severity
from sussus.matching.eol import eol_finding
from sussus.matching.matcher import findings_for_host
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import EolProduct, EolRelease

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
HOST = Host(address="10.0.0.5")

# Values from tests/fixtures/vulndb/eol/ (fetched 2026-12-02).
PRODUCTS = (
    EolProduct(
        "apache-http-server",
        label="Apache HTTP Server",
        link="https://endoflife.date/apache-http-server",
        eol_label="Security Support",
        identifiers=(("apache", "http_server"),),
        releases=(
            EolRelease("2.4", is_eol=False, is_maintained=True, latest="2.4.71"),
            EolRelease("2.2", eol_from="2017-07-11", is_eol=True, latest="2.2.34"),
        ),
    ),
    EolProduct(
        "nginx",
        label="nginx",
        link="https://endoflife.date/nginx",
        eol_label="Security Support",
        identifiers=(("f5", "nginx"),),
        releases=(
            EolRelease("1.30", is_eol=False, latest="1.30.8"),
            EolRelease("1.29", eol_from="2026-05-13", is_eol=True, latest="1.29.8"),
            EolRelease("1.18", eol_from="2021-04-20", is_eol=True, latest="1.18.0"),
            EolRelease("1.1", eol_from="2012-04-12", is_eol=True, latest="1.1.19"),
        ),
    ),
    EolProduct(
        "redis",
        label="Redis",
        identifiers=(("redis", "redis"),),
        releases=(
            EolRelease("8.2", eol_from="2030-09-01", is_eol=False, latest="8.2.11"),
            EolRelease("8.0", eol_from="2026-12-01", is_eol=True, latest="8.0.6"),
            EolRelease("8", eol_from="2040-01-01", is_eol=False),  # shorter prefix, must lose
            EolRelease("6.2", eol_from="2027-04-01", is_eol=False, latest="6.2.24"),
        ),
    ),
    # Synthetic: cycles without a date, where only the source's flag is known.
    EolProduct(
        "widget",
        identifiers=(("acme", "widget"),),
        releases=(
            EolRelease("3", is_eol=True),
            EolRelease("3.4", eol_from="2020-01-01", is_eol=True),
            EolRelease("4", is_eol=None),
            EolRelease("5", eol_from="not a date", is_eol=False),
        ),
    ),
)


@pytest.fixture
def db(tmp_path: Path) -> Iterator[VulnDb]:
    with VulnDb(tmp_path / "v.sqlite") as database:
        with database.transaction():
            database.replace_eol(PRODUCTS)
        yield database


def service(vendor: str, product: str, version: str, /, **fields: str) -> Service:
    cpe = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    return Service.model_validate({"port": 80, "cpe23": (cpe,), **fields})


def test_past_end_of_life_is_reported(db: VulnDb) -> None:
    httpd = service("apache", "http_server", "2.2.34", product="Apache httpd", detection="banner")
    finding = eol_finding(db, HOST, httpd, NOW)
    assert finding is not None
    assert finding.plugin_id == "software-eol"
    assert finding.id == Finding.new_id(
        "10.0.0.5", "tcp", 80, "software-eol", "apache-http-server/2.2"
    )
    assert finding.title == "Apache HTTP Server 2.2 is end-of-life"
    assert finding.severity is Severity.HIGH
    assert finding.severity_source == (
        "sussus policy: unsupported software receives no security fixes"
    )
    assert finding.confidence is Confidence.PROBABLE
    assert finding.evidence.summary == (
        "Banner reports Apache httpd 2.2.34; endoflife.date lists Apache HTTP Server"
        " release cycle 2.2 as end-of-life since 2017-07-11."
    )
    for expected in (
        "release cycle 2.2",
        "since 2017-07-11",
        '"Security Support"',
        "latest release of that cycle is 2.2.34",
        "A newer supported cycle exists: 2.4.",
    ):
        assert expected in finding.description
    assert "for example 2.4" in finding.remediation
    assert [ref.url for ref in finding.references] == ["https://endoflife.date/apache-http-server"]


def test_supported_cycle_is_not_reported(db: VulnDb) -> None:
    assert eol_finding(db, HOST, service("apache", "http_server", "2.4.49"), NOW) is None
    assert eol_finding(db, HOST, service("redis", "redis", "6.2.24"), NOW) is None


def test_cycle_is_matched_by_whole_components_not_by_text(db: VulnDb) -> None:
    # "1.1" is a string prefix of "1.18.0" and of "1.19.2", but not their cycle.
    finding = eol_finding(db, HOST, service("f5", "nginx", "1.18.0"), NOW)
    assert finding is not None
    assert "release cycle 1.18 " in finding.description
    assert eol_finding(db, HOST, service("f5", "nginx", "1.19.2"), NOW) is None
    # The classic trap: 2.20 must not fall into the end-of-life "2.2" cycle,
    assert eol_finding(db, HOST, service("apache", "http_server", "2.20.1"), NOW) is None
    # and 3.40 belongs to cycle "3", not to "3.4" (told apart by the date).
    inside = eol_finding(db, HOST, service("acme", "widget", "3.4.1"), NOW)
    outside = eol_finding(db, HOST, service("acme", "widget", "3.40.1"), NOW)
    assert inside is not None
    assert inside.title == "widget 3.4 is end-of-life"
    assert outside is not None
    assert outside.title == "widget 3 is end-of-life"


def test_longest_matching_cycle_wins(db: VulnDb) -> None:
    finding = eol_finding(db, HOST, service("redis", "redis", "8.0.6"), NOW)
    assert finding is not None
    assert finding.title == "Redis 8.0 is end-of-life"
    assert "A newer supported cycle exists: 8.2." in finding.description


def test_the_day_of_end_of_life_is_still_supported(db: VulnDb) -> None:
    redis = service("redis", "redis", "8.0.6")
    assert eol_finding(db, HOST, redis, datetime(2026, 12, 1, 23, 59, tzinfo=UTC)) is None
    assert eol_finding(db, HOST, redis, datetime(2026, 12, 2, 0, 0, tzinfo=UTC)) is not None


def test_unknown_date_relies_on_the_source_flag(db: VulnDb) -> None:
    finding = eol_finding(db, HOST, service("acme", "widget", "3.1"), NOW)
    assert finding is not None
    assert "(no date given)" in finding.description
    assert finding.title == "widget 3 is end-of-life"
    assert finding.references == ()
    assert eol_finding(db, HOST, service("acme", "widget", "4.0"), NOW) is None
    assert eol_finding(db, HOST, service("acme", "widget", "5.0"), NOW) is None


def test_each_product_of_a_service_is_judged_on_its_own(db: VulnDb) -> None:
    # A supported server must not hide an unsupported module on the same port.
    both = Service(
        port=80,
        cpe23=(
            "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
            "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*",
        ),
    )
    finding = eol_finding(db, HOST, both, NOW)
    assert finding is not None
    assert finding.title == "nginx 1.18 is end-of-life"


def test_os_family_alone_is_not_a_packaging_hint(db: VulnDb) -> None:
    nginx = service("f5", "nginx", "1.18.0", os_hint="Unix")
    finding = eol_finding(db, HOST, nginx, NOW)
    assert finding is not None
    assert finding.confidence is Confidence.PROBABLE
    assert "distribution-packaged" not in finding.evidence.summary


def test_distro_packaged_service_is_only_possible(db: VulnDb) -> None:
    nginx = service("f5", "nginx", "1.18.0", product="nginx", os_hint="Debian")
    finding = eol_finding(db, HOST, nginx, NOW)
    assert finding is not None
    assert finding.confidence is Confidence.POSSIBLE
    assert "(Debian): the distribution may still maintain" in finding.evidence.summary


@pytest.mark.parametrize(
    "candidate",
    [
        Service(port=80, product="nginx"),  # no CPE at all
        service("f5", "nginx", "*"),  # no version
        service("f5", "nginx", "-"),
        service("f5", "nginx", "mainline"),  # not a version
        service("f5", "nginx", "0.8.55"),  # no such cycle
        service("acme", "gadget", "1.0"),  # unknown product
    ],
)
def test_nothing_to_compare_gives_none(db: VulnDb, candidate: Service) -> None:
    assert eol_finding(db, HOST, candidate, NOW) is None


def test_host_findings_include_end_of_life(db: VulnDb) -> None:
    host = Host(address="10.0.0.5", services=(service("f5", "nginx", "1.18.0"),))
    assert [f.plugin_id for f in findings_for_host(db, host, NOW)] == ["software-eol"]
