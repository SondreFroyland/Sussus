"""Version-based CVE matching against a small local database (no network)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import Confidence, Finding, Severity
from sussus.matching.matcher import PLUGIN_ID, findings_for_host, match_service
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
