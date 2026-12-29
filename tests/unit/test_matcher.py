"""Version-based CVE matching against a small local database (no network)."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import ComponentSeen, Confidence, Evidence, Finding, Severity
from sussus.matching.matcher import (
    APACHE_CNA_VENDOR,
    PLUGIN_ID,
    CveMatch,
    component_findings,
    findings_for_host,
    match_service,
    unknown_versions,
)
from sussus.plugins.api import Component
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import Affected, CveRecord, KevEntry, Metric

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"

HTTPD_CPE = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
# What discovery produces for the lab services (sussus.discovery.cpe.service_cpes).
NGINX_CPES = (
    "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*",
    "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*",
    "cpe:2.3:a:igor_sysoev:nginx:1.18.0:*:*:*:*:*:*:*",
)
OPENSSH_CPE = "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*"
NVD_FIXTURES = Path(__file__).parents[1] / "fixtures" / "vulndb" / "nvd"


@pytest.fixture
def db(tmp_path: Path) -> Iterator[VulnDb]:
    with VulnDb(tmp_path / "v.sqlite") as database:
        yield database


def add(
    db: VulnDb,
    cve_id: str,
    *affected: Affected,
    metrics: tuple[Metric, ...] = (),
    state: str = "PUBLISHED",
    title: str = "",
    description: str = "Something is wrong. More text.",
    tags: tuple[str, ...] = (),
    references: tuple[tuple[str, str], ...] = (),
) -> None:
    """Store one CVE, splitting the rows between the two source families like a real sync."""
    with db.transaction():
        for family in ("cvelist", "nvd"):

            def mine(source: str, family: str = family) -> bool:
                return (source == "nvd") == (family == "nvd")

            db.upsert_cves(
                family,
                [
                    CveRecord(
                        cve_id,
                        state=state,
                        title=title,
                        description=description,
                        tags=tags,
                        metrics=tuple(m for m in metrics if mine(m.source)),
                        references=tuple(r for r in references if mine(r[0])),
                        affected=tuple(a for a in affected if mine(a.source)),
                    )
                ],
            )


def nvd(vendor: str, product: str, **fields: str | bool) -> Affected:
    cpe = f"cpe:2.3:a:{vendor}:{product}:{fields.get('version', '*')}:*:*:*:*:*:*:*"
    return Affected("nvd", vendor, product, cpe=cpe, **fields)  # type: ignore[arg-type]


def cna(name: str, vendor: str, product: str, **fields: str | bool) -> Affected:
    return Affected(f"cna:{name}", vendor, product, raw_product=product, **fields)  # type: ignore[arg-type]


def httpd(version: str = "2.4.49", **fields: str) -> Service:
    cpe = f"cpe:2.3:a:apache:http_server:{version}:*:*:*:*:*:*:*"
    base = {"product": "Apache httpd", "version": version, "detection": "banner"}
    return Service.model_validate({"port": 80, "name": "http", "cpe23": (cpe,), **base, **fields})


def widget(version: str) -> Service:
    return Service(port=9000, cpe23=(f"cpe:2.3:a:acme:widget:{version}:*:*:*:*:*:*:*",))


HOST = Host(address="10.0.0.5")


def findings(db: VulnDb, *services: Service) -> list[Finding]:
    return findings_for_host(db, Host(address="10.0.0.5", services=services), NOW)


def ids(db: VulnDb, service: Service) -> list[str]:
    return [m.cve_id for m in match_service(db, service)]


class TestMatchService:
    def test_exact_match_and_two_sources_agreeing(self, db: VulnDb) -> None:
        add(
            db,
            "CVE-2021-41773",
            cna("apache", "apache", "http_server", version="2.4.49"),
            nvd("apache", "http_server", version="2.4.49"),
        )
        (match,) = match_service(db, httpd())
        assert match.cve_id == "CVE-2021-41773"
        assert match.version == "2.4.49"
        assert match.cpe == HTTPD_CPE
        assert match.sources == ("nvd", "cna:apache")  # order of trust
        assert match.criteria[0] == "cpe:2.3:a:apache:http_server:2.4.49"
        assert match.conditional is False
        assert match.notes == ()
        assert ids(db, httpd("2.4.50")) == []

    @pytest.mark.parametrize(
        ("version", "expected"),
        [
            ("1.9", []),
            ("2.0", ["CVE-2026-0001"]),  # start including / start excluding
            ("2.5", ["CVE-2026-0001", "CVE-2026-0002"]),
            ("3.0", ["CVE-2026-0002"]),  # end excluding / end including
            ("3.0.1", []),
        ],
    )
    def test_range_bounds(self, db: VulnDb, version: str, expected: list[str]) -> None:
        add(db, "CVE-2026-0001", nvd("acme", "widget", start_incl="2.0", end_excl="3.0"))
        add(db, "CVE-2026-0002", nvd("acme", "widget", start_excl="2.0", end_incl="3.0"))
        assert ids(db, widget(version)) == expected

    def test_lab_versions_at_a_fix_boundary(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0003", nvd("redis", "redis", start_incl="6.2.0", end_excl="6.2.24"))
        add(db, "CVE-2026-0004", nvd("mongodb", "mongodb", end_incl="4.4.30"))
        redis = Service(port=6379, cpe23=("cpe:2.3:a:redis:redis:6.2.24:*:*:*:*:*:*:*",))
        mongo = Service(port=27017, cpe23=("cpe:2.3:a:mongodb:mongodb:4.4.30:*:*:*:*:*:*:*",))
        assert ids(db, redis) == []  # fixed in exactly this version
        assert ids(db, mongo) == ["CVE-2026-0004"]

    def test_version_and_update_are_joined_for_cna_ranges(self, db: VulnDb) -> None:
        # CNA ranges are written like banners (CVE-2024-6387: 8.5p1 to 9.7p1).
        ssh = ("openbsd", "openbsd", "openssh")
        add(db, "CVE-2026-0005", cna(*ssh, start_incl="8.5p1", end_excl="9.2p1"))
        add(db, "CVE-2026-0006", cna(*ssh, start_incl="8.5p1", end_incl="9.2p1"))
        service = Service(port=22, cpe23=(OPENSSH_CPE,))
        (match,) = match_service(db, service)
        assert (match.cve_id, match.version) == ("CVE-2026-0006", "9.2p1")
        assert "versions >= 8.5p1, <= 9.2p1" in match.criteria[0]

    def test_nvd_range_agrees_with_nvds_own_expansion(self, db: VulnDb) -> None:
        # Real match string of CVE-2024-6387 with the CPE names NVD lists under it.
        name = "cpematch_matchCriteriaId_F45F69D6_openssh_range.json"
        doc = json.loads((NVD_FIXTURES / name).read_text(encoding="utf-8"))
        criterion = doc["matchStrings"][0]["matchString"]
        row = Affected(
            "nvd",
            "openbsd",
            "openssh",
            cpe=criterion["criteria"],
            start_incl=criterion["versionStartIncluding"],
            end_incl=criterion["versionEndIncluding"],
        )
        add(db, "CVE-2024-6387", row)
        names = [m["cpeName"] for m in criterion["matches"]]
        assert len(names) == 27
        missed = [n for n in names if not ids(db, Service(port=22, cpe23=(n,)))]
        assert missed == []
        for outside in ("8.5:p1", "9.9:-", "9.9:p1"):
            cpe = f"cpe:2.3:a:openbsd:openssh:{outside}:*:*:*:*:*:*"
            assert ids(db, Service(port=22, cpe23=(cpe,))) == []

    def test_nvd_bounds_apply_to_the_version_attribute_only(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0022", nvd("openbsd", "openssh", start_excl="9.2"))
        add(db, "CVE-2026-0023", nvd("openbsd", "openssh", end_incl="9.2"))
        assert ids(db, Service(port=22, cpe23=(OPENSSH_CPE,))) == ["CVE-2026-0023"]

    def test_unparseable_criterion_cpe_is_not_all_versions(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0024", Affected("nvd", "acme", "widget", cpe="garbage"))
        add(db, "CVE-2026-0025", Affected("cna:acme", "acme", "widget", cpe="garbage"))
        assert ids(db, widget("1.0")) == []

    def test_cna_row_versions_win_over_its_cpe_version(self, db: VulnDb) -> None:
        # The CPE of a CNA row may name a platform release; the row's own
        # (here: package) version is what counts, and it is not comparable.
        cpe = "cpe:2.3:a:acme:widget:9:*:*:*:*:*:*:*"
        row = Affected("cna:acme", "acme", "widget", cpe=cpe, end_excl="0:8.7", version_type="rpm")
        add(db, "CVE-2026-0026", row)
        assert ids(db, widget("9")) == []

    def test_glued_pre_release_is_not_guessed(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0027", nvd("acme", "widget", end_excl="2.0.0"))
        assert ids(db, widget("2.0.0pre1")) == []  # undecidable, so nothing
        assert ids(db, widget("2.0.0-rc1")) == ["CVE-2026-0027"]
        assert ids(db, widget("1.9.9")) == ["CVE-2026-0027"]

    def test_unaffected_row_overrides_within_its_own_source(self, db: VulnDb) -> None:
        rows = (
            cna("acme", "acme", "widget", end_excl="3.0"),
            cna("acme", "acme", "widget", version="2.5", status="unaffected"),
        )
        add(db, "CVE-2026-0007", *rows)
        assert ids(db, widget("2.5")) == []
        assert ids(db, widget("2.4")) == ["CVE-2026-0007"]
        # Another source that still lists 2.5 is reported, and only that source.
        add(db, "CVE-2026-0007", *rows, nvd("acme", "widget", end_excl="3.0"))
        (match,) = match_service(db, widget("2.5"))
        assert match.sources == ("nvd",)

    def test_conditional_row(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0008", nvd("acme", "widget", end_excl="3.0", conditional=True))
        (match,) = match_service(db, widget("2.5"))
        assert match.conditional is True
        assert "only in combination with another component" in match.notes[0]

    def test_no_detected_version_matches_nothing(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0009", nvd("acme", "widget"))  # all versions
        assert ids(db, widget("2.5")) == ["CVE-2026-0009"]
        assert ids(db, widget("*")) == []
        assert ids(db, widget("-")) == []
        assert ids(db, Service(port=9000, product="Acme Widget")) == []
        assert ids(db, Service(port=9000, cpe23=("not a cpe",))) == []

    def test_uncomparable_versions_are_never_guessed(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0010", nvd("acme", "widget", end_excl="3.0"))
        add(db, "CVE-2026-0011", cna("acme", "acme", "widget", end_excl="3.x"))
        add(db, "CVE-2026-0012", cna("acme", "acme", "widget", end_excl="3.0", version_type="rpm"))
        assert ids(db, widget("2.5-1ubuntu4")) == []
        assert ids(db, widget("2.5")) == ["CVE-2026-0010"]

    def test_alias_cpes_give_one_match_per_cve(self, db: VulnDb) -> None:
        bounds = {"start_incl": "0.6.18", "end_excl": "1.20.1"}
        add(
            db,
            "CVE-2021-23017",
            nvd("f5", "nginx", **bounds),
            nvd("nginx", "nginx", **bounds),
            cna("f5", "", "nginx", **bounds),  # free-text name: joins any vendor
        )
        service = Service(port=80, product="nginx", version="1.18.0", cpe23=NGINX_CPES)
        (match,) = match_service(db, service)
        assert match.sources == ("nvd", "cna:f5")
        assert match.cpe == NGINX_CPES[0]
        assert len(findings(db, service)) == 1

    def test_distro_packaged_service_gets_a_backport_note(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0006", nvd("openbsd", "openssh", start_incl="8.5p1", end_incl="9.2p1"))
        for hints in (
            {"os_hint": "Debian"},
            {"version": "9.2p1 Debian 2+deb12u3"},
            {"extra_info": "8.0p1-19.el8_8"},
        ):
            service = Service(port=22, product="OpenSSH", cpe23=(OPENSSH_CPE,), **hints)
            (match,) = match_service(db, service)
            assert "back-ported" in match.notes[-1], hints
        (plain,) = match_service(db, Service(port=22, cpe23=(OPENSSH_CPE,)))
        assert plain.notes == ()


class TestFindings:
    def test_finding_fields(self, db: VulnDb) -> None:
        add(
            db,
            "CVE-2021-41773",
            nvd("apache", "http_server", version="2.4.49"),
            metrics=(Metric("nvd", "3.1", V31, 9.8, "critical"),),
            title="Path traversal in Apache HTTP Server 2.4.49",
            references=(
                *(("cna:apache", f"https://example.org/{n}") for n in range(7)),
                ("cna:apache", "javascript:alert(1)"),
            ),
        )
        with db.transaction():
            db.replace_kev([KevEntry("CVE-2021-41773", "2021-11-03")])
            db.replace_epss([("CVE-2021-41773", 0.94, 0.999)])
        (finding,) = findings(db, httpd(banner="Server: Apache/2.4.49 (Unix)"))
        assert finding.id == Finding.new_id("10.0.0.5", "tcp", 80, PLUGIN_ID, "CVE-2021-41773")
        assert finding.plugin_id == "cve-version-match"
        assert (finding.host, finding.port, finding.proto) == ("10.0.0.5", 80, "tcp")
        assert finding.title == "CVE-2021-41773: Path traversal in Apache HTTP Server 2.4.49"
        assert finding.severity is Severity.CRITICAL
        assert finding.severity_source == "nvd CVSS 3.1"
        assert finding.cve == ("CVE-2021-41773",)
        assert finding.kev is True
        assert finding.epss == 0.94
        assert finding.confidence is Confidence.POSSIBLE
        assert finding.evidence.summary.startswith(
            "Banner reports Apache httpd 2.4.49;"
            " NVD lists cpe:2.3:a:apache:http_server:2.4.49 as affected."
        )
        assert "version comparison only" in finding.evidence.summary
        assert "looks distribution-packaged" not in finding.evidence.summary
        assert finding.evidence.excerpt == "Server: Apache/2.4.49 (Unix)"
        assert "Apache httpd" in finding.remediation
        urls = [ref.url for ref in finding.references]
        assert urls[:2] == [
            "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
            "https://www.cve.org/CVERecord?id=CVE-2021-41773",
        ]
        assert urls[2:] == [f"https://example.org/{n}" for n in range(5)]
        assert (finding.first_seen, finding.last_seen) == (NOW, NOW)

    def test_notes_reach_the_evidence(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0008", nvd("apache", "http_server", end_excl="3.0", conditional=True))
        (finding,) = findings(db, httpd(os_hint="Debian"))
        assert "only in combination with another component" in finding.evidence.summary
        assert "(Debian): the fix may have been back-ported" in finding.evidence.summary

    def test_no_kev_and_no_epss(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0013", nvd("apache", "http_server", version="2.4.49"))
        (finding,) = findings(db, httpd())
        assert finding.kev is False
        assert finding.epss is None

    def test_rejected_is_skipped_and_disputed_is_mentioned(self, db: VulnDb) -> None:
        row = cna("apache", "apache", "http_server", version="2.4.49")
        add(db, "CVE-2026-0014", row, state="REJECTED")
        add(db, "CVE-2026-0015", row, tags=("disputed",))
        (finding,) = findings(db, httpd())
        assert finding.cve == ("CVE-2026-0015",)
        assert "disputed" in finding.description

    def test_no_metric_is_unrated_never_low(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0016", nvd("apache", "http_server", version="2.4.49"))
        (finding,) = findings(db, httpd())
        assert finding.severity is Severity.UNRATED
        assert finding.severity_source == "none"
        assert finding.cvss == ()

    def test_severity_prefers_source_trust_then_cvss_version(self, db: VulnDb) -> None:
        row = nvd("apache", "http_server", version="2.4.49")
        everything = (
            Metric("adp:CISA-ADP", "4.0", V40, 9.5),
            Metric("cna:apache", "4.0", V40, 2.0),
            Metric("cna:apache", "3.1", V31, 5.0),
            Metric("nvd", "3.0", "CVSS:3.0/AV:N", 7.5),
            Metric("nvd", "2.0", "AV:N/AC:L/Au:N/C:C/I:C/A:C", 10.0),
        )
        add(db, "CVE-2026-0017", row, metrics=everything)
        (finding,) = findings(db, httpd())
        assert (finding.severity, finding.severity_source) == (Severity.HIGH, "nvd CVSS 3.0")
        # Only 3.1 and 4.0 vectors fit the finding model; each keeps its source.
        assert [(m.source, m.version, m.base_score) for m in finding.cvss] == [
            ("cna:apache", "4.0", 2.0),
            ("cna:apache", "3.1", 5.0),
            ("adp:CISA-ADP", "4.0", 9.5),
        ]

        add(db, "CVE-2026-0017", row, metrics=everything[:3])
        (finding,) = findings(db, httpd())
        assert (finding.severity, finding.severity_source) == (Severity.LOW, "cna:apache CVSS 4.0")

        add(db, "CVE-2026-0017", row, metrics=everything[:1])
        (finding,) = findings(db, httpd())
        assert finding.severity_source == "adp:CISA-ADP CVSS 4.0"
        assert finding.severity is Severity.CRITICAL

    @pytest.mark.parametrize(
        ("score", "severity"),
        [
            (10.0, Severity.CRITICAL),
            (9.0, Severity.CRITICAL),
            (8.9, Severity.HIGH),
            (7.0, Severity.HIGH),
            (6.9, Severity.MEDIUM),
            (4.0, Severity.MEDIUM),
            (3.9, Severity.LOW),
            (0.1, Severity.LOW),
            (0.0, Severity.INFO),
        ],
    )
    def test_cvss_qualitative_scale(self, db: VulnDb, score: float, severity: Severity) -> None:
        add(
            db,
            "CVE-2026-0018",
            nvd("apache", "http_server", version="2.4.49"),
            metrics=(Metric("nvd", "3.1", V31, score),),
        )
        (finding,) = findings(db, httpd())
        assert finding.severity is severity

    def test_title_falls_back_to_first_sentence_and_is_capped(self, db: VulnDb) -> None:
        row = nvd("apache", "http_server", version="2.4.49")
        add(db, "CVE-2026-0019", row, description="A flaw in path handling. It is bad.")
        add(db, "CVE-2026-0020", row, description="word " * 60)
        short, long = findings(db, httpd())
        assert short.title == "CVE-2026-0019: A flaw in path handling."
        text = long.title.removeprefix("CVE-2026-0020: ")
        assert len(text) == 120
        assert text.endswith("...")

    def test_one_finding_per_cve_per_service(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0021", nvd("apache", "http_server", version="2.4.49"))
        first = httpd()
        second = first.model_copy(update={"port": 8080})
        found = findings(db, first, second, Service(port=22, name="ssh"))
        assert [(f.port, f.cve) for f in found] == [
            (80, ("CVE-2026-0021",)),
            (8080, ("CVE-2026-0021",)),
        ]
        assert found[0].id != found[1].id


def consul(edition: str, **fields: str) -> Affected:
    """An NVD row for Consul with a software edition, as NVD writes them."""
    cpe = f"cpe:2.3:a:hashicorp:consul:*:*:*:*:{edition}:*:*:*"
    return Affected("nvd", "hashicorp", "consul", cpe=cpe, **fields)  # type: ignore[arg-type]


def consul_service(version: str, edition: str = "*") -> Service:
    cpe = f"cpe:2.3:a:hashicorp:consul:{version}:*:*:*:{edition}:*:*:*"
    return Service(port=8500, cpe23=(cpe,))


class TestEditions:
    """NVD's sw_edition: CVE-2020-25201 lists only consul:*:*:*:*:enterprise 1.7.0-1.8.4,
    CVE-2024-10005 lists community 1.4.1-<1.20.1 and enterprise 1.9.0-<1.15.15."""

    @pytest.fixture(autouse=True)
    def _rows(self, db: VulnDb) -> None:
        add(db, "CVE-2020-25201", consul("enterprise", start_incl="1.7.0", end_incl="1.8.4"))
        add(
            db,
            "CVE-2024-10005",
            consul("community", start_incl="1.4.1", end_excl="1.20.1"),
            consul("enterprise", start_incl="1.9.0", end_excl="1.15.15"),
        )
        # NVD pairs every "-" row with an enterprise row here (first range of each).
        add(
            db,
            "CVE-2022-29153",
            consul("-", end_excl="1.9.17"),
            consul("enterprise", end_excl="1.9.17"),
        )
        # A "-" row on its own: "Consul and Consul Enterprise".
        add(db, "CVE-2023-0845", consul("-", end_excl="1.14.5"))
        add(db, "CVE-2026-0030", consul("*", end_excl="1.9.0"))

    @pytest.mark.parametrize(
        ("edition", "expected"),
        [
            ("community", ["CVE-2022-29153", "CVE-2023-0845", "CVE-2024-10005", "CVE-2026-0030"]),
            ("-", ["CVE-2022-29153", "CVE-2023-0845", "CVE-2024-10005", "CVE-2026-0030"]),
            # A lone "-" row (CVE-2023-0845) covers Enterprise too.
            (
                "enterprise",
                ["CVE-2020-25201", "CVE-2022-29153", "CVE-2023-0845", "CVE-2026-0030"],
            ),
        ],
    )
    def test_known_edition_skips_rows_of_the_other_edition(
        self, db: VulnDb, edition: str, expected: list[str]
    ) -> None:
        matches = match_service(db, consul_service("1.8.4", edition))
        assert [m.cve_id for m in matches] == expected
        assert not any(m.conditional for m in matches)

    def test_unknown_edition_is_conditional_and_names_the_edition(self, db: VulnDb) -> None:
        by_id = {m.cve_id: m for m in match_service(db, consul_service("1.8.4"))}
        assert sorted(by_id) == [
            "CVE-2020-25201",
            "CVE-2022-29153",
            "CVE-2023-0845",
            "CVE-2024-10005",
            "CVE-2026-0030",
        ]
        assert by_id["CVE-2020-25201"].conditional is True
        assert by_id["CVE-2020-25201"].notes == (
            "NVD lists the affected versions for the enterprise edition only, and the detected"
            " edition is unknown.",
        )
        assert by_id["CVE-2024-10005"].conditional is True
        assert "community edition only" in by_id["CVE-2024-10005"].notes[0]
        # A "-" row is the ordinary release and covers an unknown edition.
        assert by_id["CVE-2022-29153"].conditional is False
        assert by_id["CVE-2022-29153"].notes == ()
        assert by_id["CVE-2022-29153"].criteria == (
            "cpe:2.3:a:hashicorp:consul:*:*:*:*:- versions < 1.9.17",
        )
        assert by_id["CVE-2023-0845"].conditional is False
        assert by_id["CVE-2026-0030"].conditional is False
        (finding,) = [
            f for f in findings(db, consul_service("1.8.4")) if f.cve == ("CVE-2020-25201",)
        ]
        assert "for the enterprise edition only" in finding.evidence.summary

    def test_dash_next_to_enterprise_rows_means_community(self, db: VulnDb) -> None:
        # CVE-2025-11374: fixed in Community 1.22.0 and Enterprise 1.21.6, 1.20.8, 1.18.12.
        add(
            db,
            "CVE-2025-11374",
            consul("enterprise", end_excl="1.18.12"),
            consul("-", end_excl="1.22.0"),
            consul("enterprise", start_incl="1.19.0", end_excl="1.20.8"),
            consul("enterprise", start_incl="1.21.0", end_excl="1.21.6"),
        )

        def matches(version: str, edition: str) -> dict[str, CveMatch]:
            found = match_service(db, consul_service(version, edition))
            return {m.cve_id: m for m in found if m.cve_id == "CVE-2025-11374"}

        assert matches("1.21.6", "enterprise") == {}
        assert matches("1.18.12", "enterprise") == {}
        assert "CVE-2025-11374" in matches("1.21.5", "enterprise")
        assert "CVE-2025-11374" in matches("1.21.6", "community")
        # An unknown edition gets the "-" row as the ordinary release: no edition note.
        (unknown,) = matches("1.21.6", "*").values()
        assert unknown.conditional is False
        assert unknown.notes == ()
        (both,) = matches("1.21.5", "*").values()
        assert both.conditional is False

    @pytest.mark.parametrize(
        ("vendor", "product", "other", "version", "rows"),
        [
            # BIND CVE-2023-4408: "-" 9.18.0-9.18.21 plus single supported_preview (-S1) versions.
            (
                "isc",
                "bind",
                "supported_preview",
                "9.18.20",
                (
                    ("-", {"start_incl": "9.18.0", "end_incl": "9.18.21"}),
                    ("supported_preview", {"version": "9.18.11"}),
                ),
            ),
            # Jenkins CVE-2024-23897: "-" (weekly) < 2.442 and "lts" < 2.426.3.
            (
                "jenkins",
                "jenkins",
                "lts",
                "2.300",
                (
                    ("-", {"end_excl": "2.442"}),
                    ("lts", {"end_excl": "2.426.3"}),
                ),
            ),
        ],
    )
    def test_dash_beside_another_edition_is_the_plain_release_for_nmap(
        self,
        db: VulnDb,
        vendor: str,
        product: str,
        other: str,
        version: str,
        rows: tuple[tuple[str, dict[str, str]], ...],
    ) -> None:
        # Nmap's CPE has no edition ("*"): the "-" row matches it with no edition note.
        add(
            db,
            "CVE-2026-0031",
            *(
                Affected(
                    "nvd",
                    vendor,
                    product,
                    cpe=f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:{edition}:*:*:*",
                    **bounds,  # type: ignore[arg-type]
                )
                for edition, bounds in rows
            ),
        )
        cpe = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
        (match,) = match_service(db, Service(port=53, cpe23=(cpe,)))
        assert match.cve_id == "CVE-2026-0031"
        assert match.conditional is False
        assert match.notes == ()
        assert other not in match.criteria[0]

    def test_versions_listed_for_every_edition_are_unconditional(self, db: VulnDb) -> None:
        # CVE-2024-10086: enterprise 1.4.1-<1.15.15, community 1.4.1-<1.20.0.
        add(
            db,
            "CVE-2024-10086",
            consul("enterprise", start_incl="1.4.1", end_excl="1.15.15"),
            consul("community", start_incl="1.4.1", end_excl="1.20.0"),
        )
        by_id = {m.cve_id: m for m in match_service(db, consul_service("1.8.4"))}
        assert by_id["CVE-2024-10086"].conditional is False
        assert by_id["CVE-2024-10086"].notes == ()
        by_id = {m.cve_id: m for m in match_service(db, consul_service("1.16.0"))}
        assert "community edition only" in by_id["CVE-2024-10086"].notes[0]

    def test_an_edition_row_with_a_platform_does_not_complete_the_set(self, db: VulnDb) -> None:
        # Enterprise only together with another component (NVD AND configuration):
        # the two editions do not both cover the version unconditionally.
        enterprise = consul("enterprise", start_incl="1.4.1", end_excl="1.15.15")
        enterprise = dataclasses.replace(enterprise, conditional=True)
        add(
            db,
            "CVE-2026-0061",
            enterprise,
            consul("community", start_incl="1.4.1", end_excl="1.20.0"),
        )
        by_id = {m.cve_id: m for m in match_service(db, consul_service("1.8.4"))}
        assert by_id["CVE-2026-0061"].conditional is True

    def test_several_editions_short_of_all_are_named(self, db: VulnDb) -> None:
        # f5:nginx CVE-2022-41741 lists open_source, open_source_subscription and plus.
        nginx = Service(port=80, cpe23=("cpe:2.3:a:f5:nginx:1.22.0:*:*:*:*:*:*:*",))
        add(
            db,
            "CVE-2022-41741",
            *(
                Affected(
                    "nvd",
                    "f5",
                    "nginx",
                    cpe=f"cpe:2.3:a:f5:nginx:*:*:*:*:{e}:*:*:*",
                    end_excl="1.23.2",
                )
                for e in ("plus", "open_source")
            ),
        )
        (match,) = match_service(db, nginx)
        assert match.conditional is True
        assert match.notes == (
            "NVD lists the affected versions for the open_source and plus editions only, and"
            " the detected edition is unknown.",
        )

    def test_one_unconditional_row_makes_the_match_unconditional(self, db: VulnDb) -> None:
        add(
            db,
            "CVE-2024-10005",
            consul("community", start_incl="1.4.1", end_excl="1.20.1"),
            consul("*", start_incl="1.4.1", end_excl="1.20.1"),
        )
        (match,) = [
            m for m in match_service(db, consul_service("1.19.0")) if m.cve_id.endswith("05")
        ]
        assert match.conditional is False
        assert match.notes == ()
        assert match.criteria == ("cpe:2.3:a:hashicorp:consul versions >= 1.4.1, < 1.20.1",)

    def test_unaffected_row_of_another_edition_excludes_nothing(self, db: VulnDb) -> None:
        add(
            db,
            "CVE-2026-0031",
            consul("*", end_excl="2.0"),
            consul("enterprise", version="1.8.4", status="unaffected"),
        )
        assert "CVE-2026-0031" in ids(db, consul_service("1.8.4", "community"))
        assert "CVE-2026-0031" not in ids(db, consul_service("1.8.4", "enterprise"))
        # Edition unknown: the exclusion may or may not apply.
        (match,) = [m for m in match_service(db, consul_service("1.8.4")) if m.cve_id[-2:] == "31"]
        assert "unaffected versions that could not be compared" in match.notes[-1]


class TestApacheCnaSpelling:
    """The Apache CNA's free text ("Apache Software Foundation" / "Apache CouchDB") is
    stored as apache_software_foundation:apache_couchdb (CVE-2026-107755, 0 to < 3.5.3)."""

    def couchdb(self, version: str) -> Service:
        return Service(port=5984, cpe23=(f"cpe:2.3:a:apache:couchdb:{version}:*:*:*:*:*:*:*",))

    def test_cna_rows_under_the_foundation_spelling_match_apache_cpes(self, db: VulnDb) -> None:
        add(
            db,
            "CVE-2026-107755",
            cna("apache", APACHE_CNA_VENDOR, "apache_couchdb", end_excl="3.5.3"),
        )
        add(db, "CVE-2020-1955", cna("apache", "", "apache_couchdb", version="3.0.0"))
        add(db, "CVE-2026-0040", cna("apache", APACHE_CNA_VENDOR, "couchdb", end_excl="9"))
        add(db, "CVE-2026-0041", cna("apache", "apache", "apache_couchdb", end_excl="9"))
        assert ids(db, self.couchdb("3.5.1")) == [
            "CVE-2026-0040",
            "CVE-2026-0041",
            "CVE-2026-107755",
        ]
        assert ids(db, self.couchdb("3.0.0")) == [
            "CVE-2020-1955",
            "CVE-2026-0040",
            "CVE-2026-0041",
            "CVE-2026-107755",
        ]
        assert ids(db, self.couchdb("3.5.3")) == ["CVE-2026-0040", "CVE-2026-0041"]

    def test_only_cna_and_adp_rows_are_aliased(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0042", nvd(APACHE_CNA_VENDOR, "apache_couchdb", end_excl="9"))
        add(db, "CVE-2026-0043", nvd("apache", "apache_couchdb", end_excl="9"))
        assert ids(db, self.couchdb("3.5.1")) == []
        row = Affected(
            "adp:CISA-ADP",
            APACHE_CNA_VENDOR,
            "apache_solr",
            cpe="cpe:2.3:a:apache_software_foundation:apache_solr:*:*:*:*:*:*:*:*",
            end_excl="8.11.4",
        )
        add(db, "CVE-2024-45217", row)
        solr = Service(port=8983, cpe23=("cpe:2.3:a:apache:solr:8.5.2:*:*:*:*:*:*:*",))
        assert ids(db, solr) == ["CVE-2024-45217"]

    def test_aliased_adp_rows_only_where_nvd_and_the_cna_say_nothing(self, db: VulnDb) -> None:
        # CVE-2024-38472: CISA-ADP "< 2.4.60", NVD and the CNA 2.4.0 to < 2.4.60.
        adp = Affected(
            "adp:CISA-ADP",
            APACHE_CNA_VENDOR,
            "apache_http_server",
            cpe="cpe:2.3:a:apache_software_foundation:apache_http_server:*:*:*:*:*:*:*:*",
            end_excl="2.4.60",
        )
        add(
            db,
            "CVE-2024-38472",
            nvd("apache", "http_server", start_incl="2.4.0", end_excl="2.4.60"),
            cna(
                "apache",
                APACHE_CNA_VENDOR,
                "apache_http_server",
                start_incl="2.4.0",
                end_excl="2.4.60",
            ),
            adp,
        )
        assert ids(db, httpd("2.2.15")) == []
        (match,) = match_service(db, httpd("2.4.49"))
        assert match.sources == ("nvd", "cna:apache")
        add(db, "CVE-2026-0046", adp)
        assert ids(db, httpd("2.2.15")) == ["CVE-2026-0046"]

    def test_no_alias_for_other_vendors(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0044", cna("x", "acme_software_foundation", "acme_widget", end_excl="9"))
        add(db, "CVE-2026-0045", cna("x", APACHE_CNA_VENDOR, "apache_widget", end_excl="9"))
        assert ids(db, widget("2.5")) == []

    def test_one_match_per_cve_with_both_spellings(self, db: VulnDb) -> None:
        add(
            db,
            "CVE-2022-24706",
            nvd("apache", "couchdb", end_excl="3.2.2"),
            cna("apache", APACHE_CNA_VENDOR, "apache_couchdb", end_excl="3.2.2"),
        )
        (match,) = match_service(db, self.couchdb("2.3.1"))
        assert match.sources == ("nvd", "cna:apache")


class TestGitHubCnaRanges:
    """The GitHub CNA names etcd by its organisation and writes ranges as text
    (CVE-2026-73499: etcd-io/etcd ">= 3.6.0, < 3.6.14"; no NVD analysis yet)."""

    def etcd(self, version: str) -> Service:
        return Service(port=2379, cpe23=(f"cpe:2.3:a:etcd:etcd:{version}:*:*:*:*:*:*:*",))

    def test_etcd_io_rows_match_etcd_cpes(self, db: VulnDb) -> None:
        add(
            db,
            "CVE-2026-73499",
            cna("GitHub_M", "etcd-io", "etcd", version="< 3.5.33"),
            cna("GitHub_M", "etcd-io", "etcd", version=">= 3.6.0, < 3.6.14"),
        )
        assert ids(db, self.etcd("3.6.12")) == ["CVE-2026-73499"]
        assert ids(db, self.etcd("3.5.0")) == ["CVE-2026-73499"]
        assert ids(db, self.etcd("3.6.17")) == []

    def test_nvd_rows_under_the_organisation_name_are_not_aliased(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0050", nvd("etcd-io", "etcd", end_excl="9"))
        assert ids(db, self.etcd("3.6.12")) == []


class TestEveryVersionRows:
    def test_cna_all_versions_is_undecidable_against_another_sources_versions(
        self, db: VulnDb
    ) -> None:
        # CVE-2018-17188: the CNA lists version "All" (stored with no version), NVD < 2.3.0.
        add(
            db,
            "CVE-2018-17188",
            nvd("apache", "couchdb", end_excl="2.3.0"),
            cna("apache", APACHE_CNA_VENDOR, "apache_couchdb"),
        )
        couchdb = TestApacheCnaSpelling().couchdb
        assert ids(db, couchdb("3.5.1")) == []
        (match,) = match_service(db, couchdb("2.1.0"))
        assert match.sources == ("nvd",)

    def test_all_versions_alone_still_matches(self, db: VulnDb) -> None:
        add(db, "CVE-2026-0050", cna("acme", "acme", "widget"))
        assert ids(db, widget("2.5")) == ["CVE-2026-0050"]
        # NVD's own "all versions" is its analysis, never made undecidable.
        add(db, "CVE-2026-0051", nvd("acme", "widget"), cna("acme", "acme", "widget", end_excl="2"))
        by_id = {m.cve_id: m.sources for m in match_service(db, widget("2.5"))}
        assert by_id == {"CVE-2026-0050": ("cna:acme",), "CVE-2026-0051": ("nvd",)}

    def test_a_version_in_the_cpe_alone_is_a_stated_version(self, db: VulnDb) -> None:
        # An NVD row for one exact release carries the version only in its CPE: NVD
        # states versions, so the CNA's "All" is undecidable against it.
        exact = Affected("nvd", "acme", "widget", cpe="cpe:2.3:a:acme:widget:2.0:*:*:*:*:*:*:*")
        add(db, "CVE-2026-0053", exact, cna("acme", "acme", "widget"))
        assert ids(db, widget("2.5")) == []
        (match,) = match_service(db, widget("2.0"))
        assert match.sources == ("nvd",)
        # A CNA row whose CPE names the product with any version still states none.
        product = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"
        add(
            db,
            "CVE-2026-0054",
            nvd("acme", "widget", end_excl="2.0"),
            cna("acme", "acme", "widget", cpe=product),
        )
        assert ids(db, widget("2.5")) == []

    def test_listed_unaffected_versions_keep_the_default_row(self, db: VulnDb) -> None:
        # defaultStatus "affected" with the fixed releases listed (the Linux kernel shape).
        add(
            db,
            "CVE-2026-0052",
            cna("acme", "acme", "widget"),
            cna("acme", "acme", "widget", version="2.6", status="unaffected"),
            nvd("acme", "widget", end_excl="2.6"),
        )
        (match,) = match_service(db, widget("2.5"))
        assert match.sources == ("nvd", "cna:acme")
        assert ids(db, widget("2.6")) == []


class TestComponents:
    def test_evidence_names_where_the_check_read_the_version(self, db: VulnDb) -> None:
        add(db, "CVE-2026-42151", nvd("prometheus", "prometheus", end_excl="3.11.3"))
        part = Component(
            "cpe",
            "prometheus:prometheus",
            "3.8.1",
            "/api/v1/status/buildinfo",
            display_name="Prometheus",
        )
        (finding,) = component_findings(db, HOST, Service(port=9090, name="http"), part, NOW)
        assert finding.evidence.summary.startswith(
            "GET /api/v1/status/buildinfo reports Prometheus 3.8.1; NVD lists"
        )
        assert finding.evidence.excerpt == "GET /api/v1/status/buildinfo reports Prometheus 3.8.1"
        assert "Upgrade Prometheus to a release" in finding.remediation
        header = Component("cpe", "prometheus:prometheus", "3.8.1", "the x-powered-by header")
        (finding,) = component_findings(db, HOST, Service(port=9090), header, NOW)
        assert finding.evidence.summary.startswith("The x-powered-by header reports prometheus")

    def test_component_edition_reaches_the_matcher(self, db: VulnDb) -> None:
        add(db, "CVE-2020-25201", consul("enterprise", start_incl="1.7.0", end_incl="1.8.4"))
        service = Service(port=8500)

        def found(edition: str) -> list[Finding]:
            part = Component("cpe", "hashicorp:consul", "1.8.4", "/v1/agent/self", edition=edition)
            return component_findings(db, HOST, service, part, NOW)

        assert found("community") == []
        assert len(found("enterprise")) == 1
        (unknown,) = found("")
        assert "for the enterprise edition only" in unknown.evidence.summary
        assert "GET /v1/agent/self reports consul 1.8.4" in unknown.evidence.summary

    def test_every_match_names_its_product(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("grafana", "grafana", end_excl="9.5.3"))
        part = Component("cpe", "grafana:grafana", "9.5.2", "/api/health")
        (match,) = component_findings(db, HOST, Service(port=3000), part, NOW)
        assert match.component == "grafana:grafana"
        add(db, "CVE-2026-1002", nvd("apache", "http_server", version="2.4.49"))
        assert [f.component for f in findings(db, httpd())] == ["apache:http_server"]

    def test_a_product_is_looked_up_under_all_its_names(self, db: VulnDb) -> None:
        """RabbitMQ is vmware:rabbitmq in 6 CVEs and broadcom:rabbitmq_server in 80."""
        add(db, "CVE-2023-46118", nvd("vmware", "rabbitmq", end_excl="4.5.0"))
        add(db, "CVE-2026-67421", nvd("broadcom", "rabbitmq_server", end_excl="4.4.3"))
        add(db, "CVE-2019-3800", nvd("anynines", "rabbitmq", end_excl="9"))  # another product
        part = Component("cpe", "vmware:rabbitmq", "4.4.2", "/api/version", display_name="RabbitMQ")
        found = component_findings(db, HOST, Service(port=15672), part, NOW)
        assert [f.cve[0] for f in found] == ["CVE-2023-46118", "CVE-2026-67421"]
        assert {f.component for f in found} == {"vmware:rabbitmq"}
        assert {f.matched.clean_version for f in found if f.matched} == {"4.5.0"}
        assert all("reports RabbitMQ 4.4.2" in f.evidence.summary for f in found)


class TestCleanVersion:
    """The lowest version that none of a program's matches is listed for."""

    def _clean(self, db: VulnDb, version: str = "2.0") -> set[str]:
        found = findings(db, widget(version))
        assert all(f.matched and f.matched.version == version for f in found)
        assert {f.component for f in found} <= {"acme:widget"}
        return {f.matched.clean_version for f in found if f.matched}

    def test_the_lowest_fix_that_no_other_branch_undoes(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("acme", "widget", end_excl="2.4"))
        assert self._clean(db) == {"2.4"}
        add(db, "CVE-2026-1002", nvd("acme", "widget", end_excl="3.1"))
        assert self._clean(db) == {"3.1"}
        # Fixed in 2.6 and 3.3: so 3.1 is still affected by it.
        rows = (
            nvd("acme", "widget", end_excl="2.6"),
            nvd("acme", "widget", start_incl="3.0", end_excl="3.3"),
        )
        add(db, "CVE-2026-1003", *rows)
        assert self._clean(db) == {"3.3"}
        # A CVE that does not match the version found has no say.
        add(db, "CVE-2026-1004", nvd("acme", "widget", start_incl="3.0", end_excl="9.0"))
        assert self._clean(db) == {"3.3"}

    def test_only_the_last_affected_version_is_named(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("acme", "widget", end_incl="2.63.1"))
        assert self._clean(db) == {"> 2.63.1"}
        add(db, "CVE-2026-1002", nvd("acme", "widget", end_excl="2.63.1"))
        assert self._clean(db) == {"> 2.63.1"}
        add(db, "CVE-2026-1003", nvd("acme", "widget", end_excl="2.64"))
        assert self._clean(db) == {"2.64"}

    def test_the_version_found_is_the_last_affected_one(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("acme", "widget", version="2.0"))
        assert self._clean(db) == {"> 2.0"}

    def test_every_version_is_affected(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("acme", "widget", start_incl="1.0"))
        add(db, "CVE-2026-1002", nvd("acme", "widget", end_excl="2.4"))
        assert self._clean(db) == {""}

    def test_versions_a_cna_writes_as_comparators_or_as_unaffected(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", cna("a", "acme", "widget", version=">= 1.0, < 2.5"))
        assert self._clean(db) == {"2.5"}
        rows = (
            cna("a", "acme", "widget", end_excl="*"),
            cna("a", "acme", "widget", version="2.7", status="unaffected"),
        )
        add(db, "CVE-2026-1002", *rows)
        assert self._clean(db) == {"2.7"}

    def test_a_version_that_cannot_be_compared_is_not_clean(self, db: VulnDb) -> None:
        # 10.0.5 may be before "10.0.12-h1" or not: that suffix has no known order.
        rows = (
            nvd("acme", "widget", end_excl="9.5.7"),
            nvd("acme", "widget", start_incl="10.0.0", end_excl="10.0.12-h1"),
        )
        add(db, "CVE-2026-1001", *rows)
        add(db, "CVE-2026-1002", nvd("acme", "widget", end_excl="10.0.5"))
        assert self._clean(db) == {""}
        add(db, "CVE-2026-1002", nvd("acme", "widget", end_excl="9.6"))
        assert self._clean(db) == {"9.6"}

    def test_a_row_that_never_could_be_compared_has_no_say(self, db: VulnDb) -> None:
        rows = (nvd("acme", "widget", end_excl="2.4"), cna("a", "acme", "widget", version="< x y"))
        add(db, "CVE-2026-1001", *rows)
        assert self._clean(db) == {"2.4"}

    def test_a_later_branch_can_be_affected_again(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("acme", "widget", end_incl="3.0"))
        assert self._clean(db) == {"> 3.0"}
        rows = (
            nvd("acme", "widget", start_incl="1.0", end_incl="2.9"),
            nvd("acme", "widget", start_incl="5.0"),
        )
        add(db, "CVE-2026-1002", *rows)
        assert self._clean(db) == {""}

    def test_a_pre_release_is_no_answer_for_a_release(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("acme", "widget", end_excl="4.0.0-beta.2"))
        assert self._clean(db) == {""}
        assert self._clean(db, "4.0.0-beta.1") == {"4.0.0-beta.2"}
        add(db, "CVE-2026-1002", nvd("acme", "widget", end_excl="4.3.1"))
        assert self._clean(db) == {"4.3.1"}

    def test_only_a_pre_release_is_named_as_the_last_affected(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("acme", "widget", end_incl="3.0.0-rc1"))
        assert self._clean(db) == {"> 3.0.0-rc1"}
        add(db, "CVE-2026-1002", nvd("acme", "widget", start_incl="2.0"))
        assert self._clean(db) == {""}

    def test_the_last_affected_version_keeps_its_patch_level(self, db: VulnDb) -> None:
        cpe = "cpe:2.3:a:openbsd:openssh:{}:{}:*:*:*:*:*:*"
        rows = [
            Affected("nvd", "openbsd", "openssh", cpe=cpe.format(v, u), version=v)
            for v, u in (("8.0", "p1"), ("9.2", "p1"))
        ]
        add(db, "CVE-2026-1001", *rows)
        (found,) = findings(db, Service(port=22, cpe23=(cpe.format("8.0", "p1"),)))
        assert found.matched is not None and found.matched.clean_version == "> 9.2p1"

    def test_a_name_that_did_not_match_now_can_match_later(self, db: VulnDb) -> None:
        rows = (
            nvd("f5", "nginx", end_excl="1.20.1"),
            nvd("nginx", "nginx", start_incl="1.19", end_excl="1.25.3"),
        )
        add(db, "CVE-2026-1001", *rows)
        found = findings(db, Service(port=80, product="nginx", cpe23=NGINX_CPES))
        assert [f.matched and f.matched.clean_version for f in found] == ["1.25.3"]

    def test_a_service_with_two_products_names_each_by_its_own(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("f5", "nginx", end_excl="1.20.1"))
        add(db, "CVE-2026-1002", nvd("phusion", "passenger", end_excl="5.3.2"))
        passenger = "cpe:2.3:a:phusion:passenger:5.0.30:*:*:*:*:*:*:*"
        service = Service(port=80, product="nginx", cpe23=(*NGINX_CPES, passenger))
        found = {f.component: f for f in findings(db, service)}
        named = {
            k: f.matched and (f.matched.name, f.matched.clean_version) for k, f in found.items()
        }
        assert named == {
            "f5:nginx": ("nginx", "1.20.1"),
            "phusion:passenger": ("passenger", "5.3.2"),
        }
        assert "Upgrade passenger" in found["phusion:passenger"].remediation

    def test_the_same_product_under_two_vendors_is_one(self, db: VulnDb) -> None:
        add(db, "CVE-2026-1001", nvd("f5", "nginx", end_excl="1.20.1"))
        add(db, "CVE-2026-1002", nvd("nginx", "nginx", end_excl="1.22.0"))
        found = findings(db, Service(port=80, product="nginx", cpe23=NGINX_CPES))
        assert {(f.component, f.matched and f.matched.clean_version) for f in found} == {
            ("f5:nginx", "1.22.0")
        }


def recognised(summary: str = "The web service is Grafana.", **changes: object) -> Finding:
    found = Finding(
        id="f1",
        host="10.0.0.5",
        port=3000,
        plugin_id="web-product",
        title="Grafana recognised",
        severity=Severity.INFO,
        severity_source="plugin web-product",
        confidence=Confidence.PROBABLE,
        evidence=Evidence(summary=summary),
        component="grafana:grafana",
        first_seen=NOW,
        last_seen=NOW,
    )
    return found.model_copy(update=changes)


class TestUnknownVersions:
    def _kev(self, db: VulnDb, *cves: str) -> None:
        with db.transaction():
            db.replace_kev([KevEntry(cve, "2026-01-01", "2026-02-01") for cve in cves])

    def test_exploited_vulnerabilities_are_counted_once(self, db: VulnDb) -> None:
        for number in ("CVE-2021-43798", "CVE-2021-39226", "CVE-2026-10000", "CVE-2020-1001"):
            add(db, number, nvd("grafana", "grafana", end_excl="8.3.1"), nvd("grafana", "grafana"))
        add(db, "CVE-2019-1001", nvd("other", "grafana"))
        add(db, "CVE-2019-1002", nvd("grafana", "grafana", conditional=True))
        add(db, "CVE-2019-1003", nvd("grafana", "grafana", end_excl="1.0"))  # not in KEV
        self._kev(
            db,
            *("CVE-2021-43798", "CVE-2021-39226", "CVE-2026-10000", "CVE-2020-1001"),
            *("CVE-2019-1001", "CVE-2019-1002"),
        )
        (changed,) = unknown_versions(db, [recognised()], [])
        assert changed.evidence.summary == (
            "The web service is Grafana. Which version runs here is not known, and 4 of the"
            " program's known vulnerabilities are in CISA's list of exploited ones (KEV):"
            " CVE-2026-10000, CVE-2021-43798, CVE-2021-39226 and others. Check the version by hand."
        )
        assert (changed.id, changed.severity) == ("f1", Severity.INFO)
        # A resumed scan runs this again.
        assert unknown_versions(db, [changed], []) == [changed]

    def test_a_product_with_two_names_is_counted_under_both(self, db: VulnDb) -> None:
        add(db, "CVE-2026-21589", nvd("atlassian", "jira_data_center", end_excl="10.3.12"))
        self._kev(db, "CVE-2026-21589")
        jira = recognised().model_copy(update={"component": "atlassian:jira_server"})
        (changed,) = unknown_versions(db, [jira], [])
        assert "CVE-2026-21589" in changed.evidence.summary
        # Nmap names it atlassian:jira, and read the version.
        cpe = "cpe:2.3:a:atlassian:jira:9.0:*:*:*:*:*:*:*"
        host = HOST.model_copy(update={"services": (Service(port=3000, cpe23=(cpe,)),)})
        jira = jira.model_copy(update={"host": host.address, "port": 3000})
        assert unknown_versions(db, [jira], [], [host]) == []

    def test_nothing_is_added_where_the_version_is_known(self, db: VulnDb) -> None:
        add(db, "CVE-2021-43798", nvd("grafana", "grafana", end_excl="8.3.1"))
        self._kev(db, "CVE-2021-43798")
        seen = ComponentSeen(
            host="10.0.0.5",
            port=3000,
            product="grafana:grafana",
            version="9.5.2",
            plugin_id="web-product",
        )
        assert unknown_versions(db, [recognised()], [seen]) == []
        for other in ({"port": 80}, {"version": ""}, {"product": "gitea:gitea"}):
            assert unknown_versions(db, [recognised()], [seen.model_copy(update=other)])
        # Service detection read it, though no check did.
        cpe = "cpe:2.3:a:grafana:grafana:{}:*:*:*:*:*:*:*"
        for version, said in (("9.5.2", 0), ("*", 1)):
            service = Service(port=3000, cpe23=(cpe.format(version),))
            host = Host(address="10.0.0.5", services=(service,))
            assert len(unknown_versions(db, [recognised()], [], [host])) == said
        for finding in (recognised(component=""), recognised(plugin_id="redis-no-auth")):
            assert unknown_versions(db, [finding], []) == []

    def test_a_product_without_exploited_vulnerabilities_says_nothing(self, db: VulnDb) -> None:
        add(db, "CVE-2021-43798", nvd("grafana", "grafana", end_excl="8.3.1"))
        assert unknown_versions(db, [recognised()], []) == []
