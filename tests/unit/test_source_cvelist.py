"""CVE List V5 adapter: record parsing against real samples, sync against built zips."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import tracemalloc
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sussus.matching.versions import in_range
from sussus.vulndb.db import READERS, VulnDb
from sussus.vulndb.models import Affected, CveRecord, Metric
from sussus.vulndb.source import SourceError, SyncResult
from sussus.vulndb.sources import cvelist
from sussus.vulndb.sources.cvelist import DOWNLOAD_URL, RELEASES_URL, CveListSource, parse_record
from tests.helpers import FakeSyncClient

FIXTURES = Path(__file__).parent.parent / "fixtures" / "vulndb" / "cvelist"
APACHE, NGINX, PANOS = "CVE-2021-41773", "CVE-2021-23017", "CVE-2024-3400"
OPENSSH, EXPAT, REJECTED = "CVE-2024-6387", "CVE-2026-141596", "CVE-2026-141992"
ERLANG, MOVABLE_TYPE = "CVE-2026-116225", "CVE-2026-125615"


def sample(cve_id: str, **cna: object) -> dict[str, Any]:
    """A recorded record; ``cna`` overrides keys of its CNA container."""
    doc: dict[str, Any] = json.loads((FIXTURES / f"{cve_id}.json").read_bytes())
    doc["containers"]["cna"].update(cna)
    return doc


def make(*, adp: list[Any] | None = None, **cna: object) -> dict[str, Any]:
    """A hand-made published record with only what the schema requires, plus ``cna``."""
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.2",
        "cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED", "assignerOrgId": "x"},
        "containers": {
            "cna": {"providerMetadata": {"orgId": "x", "shortName": "example"}, **cna},
            "adp": adp or [],
        },
    }


def parsed(doc: dict[str, Any]) -> CveRecord:
    record = parse_record(doc)
    assert record is not None
    return record


# -- parse_record: recorded samples ---------------------------------------------


def test_apache_score_comes_from_the_cisa_container() -> None:
    record = parsed(sample(APACHE))
    assert record.cve_id == APACHE
    assert record.state == "PUBLISHED"
    assert record.published == "2021-10-05T08:40:12.000Z"
    assert record.modified == "2025-10-21T23:25:30.864Z"
    assert record.title == (
        "Path traversal and file disclosure vulnerability in Apache HTTP Server 2.4.49"
    )
    assert record.description.startswith("A flaw was found in a change made to path normalization")
    assert record.assigner == "apache"
    assert record.tags == ()
    # The CNA's only metric is "other"; SSVC and the KEV marker are "other" too.
    assert record.metrics == (
        Metric("adp:CISA-ADP", "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "high"),
    )
    assert record.cwes == (("cna:apache", "CWE-22"),)
    assert record.affected == (
        Affected(
            source="cna:apache",
            vendor="apache_software_foundation",
            product="apache_http_server",
            version="Apache HTTP Server 2.4 2.4.49",  # free text, kept verbatim
            raw_product="Apache Software Foundation Apache HTTP Server",
        ),
    )
    # 29 CNA references, repeated by the CVE Program Container, plus one from CISA.
    assert len(record.references) == 30
    assert record.references[0] == (
        "cna:apache",
        "https://httpd.apache.org/security/vulnerabilities_24.html",
    )
    assert record.references[-1] == (
        "adp:CISA-ADP",
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2021-41773",
    )
    assert {source for source, _ in record.references} == {"cna:apache", "adp:CISA-ADP"}


def test_nginx_has_no_metrics_and_a_placeholder_vendor() -> None:
    record = parsed(sample(NGINX))
    assert record.metrics == ()
    assert record.title == ""
    assert record.cwes == (("cna:f5", "CWE-193"),)
    assert len(record.references) == 14
    assert record.affected == (
        Affected(
            source="cna:f5",
            vendor="",
            product="nginx_web_server_nginx_plus",
            version=(
                "Nginx Web Server versions 0.6.18 thru 1.20.0 before 1.20.1, Nginx plus versions "
                "R13 thru R23 before R23 P1. Nginx plus version R24 before R24 P1"
            ),
            raw_product="n/a Nginx Web Server, Nginx Plus",
        ),
    )


def test_panos_ranges_and_the_cisa_cpe_rows() -> None:
    record = parsed(sample(PANOS))
    # baseScore is the JSON integer 10.
    assert record.metrics == (
        Metric(
            "cna:palo_alto", "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"
        ),
    )
    assert isinstance(record.metrics[0].base_score, float)
    assert record.cwes == (("cna:palo_alto", "CWE-77"), ("cna:palo_alto", "CWE-20"))
    assert len(record.affected) == 12
    raw = "Palo Alto Networks PAN-OS"
    assert record.affected[0] == Affected(
        "cna:palo_alto",
        "palo_alto_networks",
        "pan-os",
        version="9.0.0",
        status="unaffected",
        raw_product=raw,
    )
    # The range has an upper bound of its own, so its changes[] is not consulted.
    assert record.affected[4] == Affected(
        "cna:palo_alto",
        "palo_alto_networks",
        "pan-os",
        start_incl="10.2.0",
        end_excl="10.2.9-h1",
        version_type="custom",
        raw_product=raw,
    )
    assert record.affected[7].product == "cloud_ngfw"
    assert (record.affected[7].version, record.affected[7].status) == ("All", "unaffected")
    assert record.affected[9:] == (
        Affected(
            "adp:CISA-ADP",
            "paloaltonetworks",
            "pan-os",
            cpe="cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:*:*:*:*:*:*:*",
            start_incl="10.2.0",
            end_excl="10.2.9-h1",
            version_type="custom",
            raw_product="paloaltonetworks pan-os",
        ),
        Affected(
            "adp:CISA-ADP",
            "paloaltonetworks",
            "pan-os",
            cpe="cpe:2.3:o:paloaltonetworks:pan-os:11.0.0:*:*:*:*:*:*:*",
            start_incl="11.0.0",
            end_excl="11.0.4-h1",
            version_type="custom",
            raw_product="paloaltonetworks pan-os",
        ),
        Affected(
            "adp:CISA-ADP",
            "paloaltonetworks",
            "pan-os",
            cpe="cpe:2.3:o:paloaltonetworks:pan-os:11.1.0:-:*:*:*:*:*:*",
            start_incl="11.1.0",
            end_excl="11.1.2-h3",
            version_type="custom",
            raw_product="paloaltonetworks pan-os",
        ),
    )


def test_openssh_structured_ranges_and_the_supplier_container() -> None:
    record = parsed(sample(OPENSSH))
    assert record.metrics == (
        Metric("cna:redhat", "3.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1, "high"),
    )
    assert record.cwes == (("cna:redhat", "CWE-364"),)
    # 12 CNA references and 79 in the CVE Program Container: capped.
    assert len(record.references) == 40
    assert {source for source, _ in record.references} == {"cna:redhat", "adp:CVE"}
    assert len(record.affected) == 16
    assert {row.source for row in record.affected} == {"cna:redhat", "adp:siemens-SADP"}
    # The upstream entry has neither vendor nor product, only packageName.
    assert record.affected[0] == Affected(
        "cna:redhat",
        "",
        "openssh",
        start_incl="8.5p1",
        end_incl="9.7p1",
        version_type="custom",
        raw_product="OpenSSH",
    )
    # CPE 2.2 names; the two CPEs of the entry (appstream, baseos) are one product,
    # the entry occurs twice in the record, and "lessThan: *" is no upper bound.
    assert record.affected[1] == Affected(
        "cna:redhat",
        "redhat",
        "enterprise_linux",
        cpe="cpe:2.3:a:redhat:enterprise_linux:9:*:appstream:*:*:*:*:*",
        start_incl="0:8.7p1-38.el9_4.1",
        version_type="rpm",
        status="unaffected",
        raw_product="Red Hat Red Hat Enterprise Linux 9",
    )
    # No versions[] and defaultStatus "affected": every version. Entries with
    # defaultStatus "unaffected" and no versions[] (Ceph Storage) give no row.
    assert record.affected[8] == Affected(
        "cna:redhat",
        "redhat",
        "openshift",
        cpe="cpe:2.3:a:redhat:openshift:4:*:*:*:*:*:*:*",
        raw_product="Red Hat Red Hat OpenShift Container Platform 4",
    )
    assert not [row for row in record.affected if row.product == "ceph_storage"]
    # Supplier ADP: "0 to *" names no version, "0 to V1.0 HF1" starts at the beginning.
    assert record.affected[9] == Affected(
        "adp:siemens-SADP",
        "siemens",
        "industrial_edge_management_os_iem-os",
        version_type="custom",
        raw_product="Siemens Industrial Edge Management OS (IEM-OS)",
    )
    assert record.affected[10] == Affected(
        "adp:siemens-SADP",
        "siemens",
        "simatic_s7-1500_cpu_1518-4_pn_dp_mfp",
        start_incl="V3.1.5",
        version_type="custom",
        raw_product="Siemens SIMATIC S7-1500 CPU 1518-4 PN/DP MFP",
    )
    assert record.affected[12] == Affected(
        "adp:siemens-SADP",
        "siemens",
        "sinamics_iiot_module",
        start_incl="0",
        end_excl="V1.0 HF1",
        version_type="custom",
        raw_product="Siemens SINAMICS IIoT module",
    )


def test_cvss_4_record_keeps_both_versions() -> None:
    record = parsed(sample(EXPAT))
    assert record.metrics == (
        Metric(
            "cna:VulnCheck",
            "4.0",
            "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
            8.2,
            "high",
        ),
        Metric(
            "cna:VulnCheck", "3.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", 5.9, "medium"
        ),
    )
    assert record.cwes == (("cna:VulnCheck", "CWE-476"),)
    assert record.affected == (
        Affected(
            "cna:VulnCheck",
            "libexpat",
            "libexpat",
            start_incl="0",
            end_incl="2.11.0",
            version_type="semver",
            raw_product="libexpat libexpat",
        ),
    )
    assert len(record.references) == 4


def test_erlang_open_ended_ranges_end_at_the_first_fix() -> None:
    record = parsed(sample(ERLANG))
    cpe = "cpe:2.3:a:erlang:erlang\\/otp:*:*:*:*:*:*:*:*"

    def row(start: str, end_excl: str, version_type: str, status: str) -> Affected:
        return Affected(
            "cna:EEF",
            "erlang",
            "erlang\\/otp",
            cpe=cpe,
            start_incl=start,
            end_excl=end_excl,
            version_type=version_type,
            status=status,
            raw_product="Erlang OTP",
        )

    # Every affected range is "lessThan: *" and is closed only by changes[]:
    # three "unaffected" points each, one per release branch. The lowest is
    # the bound; commit ids cannot be ordered, so that range is not "affected".
    assert record.affected == (
        row("4.25.1", "5.18.2.3", "otp", "affected"),  # the snmp application's own versions
        row("17.0", "27.3.4.20", "otp", "affected"),
        row("84adefa331c4159d432d22840663c38f155cd4c1", "", "git", "unknown"),
        row("6f8c1044d17bfaa9112bf3cd471cec0d61e146ca", "", "git", "unaffected"),
        row("8c5cd9bc6b7a9c8fdea060b0cf19a4e4a069350f", "", "git", "unaffected"),
        row("a1bfce6a034b5cbb17f85b3eea2f601c7a691805", "", "git", "unaffected"),
    )
    otp = record.affected[1]
    assert in_range("26.0", otp) is True
    assert [in_range(fixed, otp) for fixed in ("27.3.4.20", "28.5.0.9", "29.1.3", "99.0")] == [
        False,
        False,
        False,
        False,
    ]


def test_movable_type_default_status_covers_the_versions_not_listed() -> None:
    record = parsed(sample(MOVABLE_TYPE))
    assert len(record.affected) == 16  # four products, three versions and the default each
    raw = "Six Apart Ltd. Movable Type"
    assert record.affected[:4] == (
        Affected(
            "cna:jpcert",
            "six_apart_ltd.",
            "movable_type",
            version="9.3.2",
            status="unaffected",
            raw_product=raw,
        ),
        Affected(
            "cna:jpcert",
            "six_apart_ltd.",
            "movable_type",
            version="9.0.12",
            status="unaffected",
            raw_product=raw,
        ),
        Affected(
            "cna:jpcert",
            "six_apart_ltd.",
            "movable_type",
            version="8.8.8",
            status="unaffected",
            raw_product=raw,
        ),
        # defaultStatus "affected": every version that is not listed above.
        Affected("cna:jpcert", "six_apart_ltd.", "movable_type", raw_product=raw),
    )
    every_version = [row for row in record.affected if not row.version]
    assert [row.product for row in every_version] == [
        "movable_type",
        "movable_type_advanced",
        "movable_type_premium",
        "movable_type_premium_advanced_edition",
    ]
    assert {row.status for row in every_version} == {"affected"}


def test_rejected_record() -> None:
    assert parse_record(sample(REJECTED)) == CveRecord(
        cve_id=REJECTED,
        state="REJECTED",
        published="",  # this one has no datePublished
        modified="2026-12-02T09:26:08.089Z",
        description="none",  # its rejectedReasons text
        assigner="synology",
    )


def test_rejected_record_never_carries_metrics_or_products() -> None:
    doc = sample(APACHE)
    doc["cveMetadata"]["state"] = "REJECTED"
    record = parsed(doc)
    assert (record.state, record.metrics, record.affected, record.references) == (
        "REJECTED",
        (),
        (),
        (),
    )


# -- parse_record: cases the samples do not cover -------------------------------


def test_cvss_2_has_no_severity_and_one_item_may_hold_two_scores() -> None:
    v2 = {"version": "2.0", "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P", "baseScore": 7.5}
    v31 = {
        "version": "3.1",
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "baseScore": 9.8,
        "baseSeverity": "CRITICAL",
    }
    v40 = {"version": "4.0", "vectorString": "CVSS:4.0/AV:N", "baseScore": 9, "baseSeverity": "X"}
    record = parsed(make(metrics=[{"cvssV2_0": v2}, {"cvssV3_1": v31, "cvssV4_0": v40}]))
    assert record.metrics == (
        Metric("cna:example", "2.0", "AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5, ""),
        Metric("cna:example", "4.0", "CVSS:4.0/AV:N", 9.0, ""),  # unknown label: not copied
        Metric(
            "cna:example", "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"
        ),
    )


@pytest.mark.parametrize(
    "cvss",
    [
        {"version": "3.1", "vectorString": "CVSS:3.1/AV:N", "baseScore": "9.8"},
        {"version": "3.1", "vectorString": "CVSS:3.1/AV:N", "baseScore": True},
        {"version": "3.1", "vectorString": "CVSS:3.1/AV:N", "baseScore": 11},
        {"version": "3.1", "vectorString": "CVSS:3.1/AV:N", "baseScore": float("nan")},
        {"version": "3.1", "vectorString": "CVSS:3.1/AV:N"},
        {"version": "3.1", "vectorString": "", "baseScore": 5},
        {"version": "5.0", "vectorString": "CVSS:5.0/AV:N", "baseScore": 5},
        {"version": ["3.1"], "vectorString": "CVSS:3.1/AV:N", "baseScore": 5},
        "CVSS:3.1/AV:N",
    ],
)
def test_unusable_metric_is_dropped(cvss: object) -> None:
    assert (
        parsed(make(metrics=[{"cvssV3_1": cvss}, "x", {"other": {"type": "ssvc"}}])).metrics == ()
    )


def test_tags_dates_and_source_names() -> None:
    doc = make(
        tags=["disputed", "unsupported-when-assigned", "disputed", "two words", 7],
        adp=[
            {"providerMetadata": {"orgId": "a"}, "title": "Some ADP", "references": []},
            {"providerMetadata": "x", "metrics": [{"cvssV3_0": {"version": "3.0"}}]},
            "not a container",
        ],
        problemTypes=[
            {"descriptions": [{"lang": "en", "description": "Overflow (CWE-120) in the parser"}]},
            {"descriptions": [{"lang": "en", "description": "prose only"}, {"cweId": "CWE-0"}]},
            {"descriptions": [{"cweId": "CWE-79", "description": "CWE-79 XSS"}]},
        ],
        references=[{"url": "https://example.test/a"}],
    )
    doc["containers"]["adp"][0]["references"] = [
        {"url": "https://example.test/a"},  # repeated: the first source keeps it
        {"url": "https://example.test/b"},
    ]
    doc["containers"]["adp"][1]["references"] = [{"url": "https://example.test/c"}]
    doc["cveMetadata"]["datePublished"] = "2026-12-01T10:00:00"  # the schema allows no zone
    doc["cveMetadata"]["dateUpdated"] = "yesterday"
    record = parsed(doc)
    assert record.tags == ("disputed", "unsupported-when-assigned")
    assert (record.published, record.modified) == ("2026-12-01T10:00:00", "")
    assert record.cwes == (("cna:example", "CWE-120"), ("cna:example", "CWE-79"))
    assert record.references == (
        ("cna:example", "https://example.test/a"),
        ("adp:Some ADP", "https://example.test/b"),  # no shortName: the title
        ("adp:unknown", "https://example.test/c"),  # neither
    )
    # Without a shortName in the container the CNA is named by the assigner.
    doc["containers"]["cna"]["providerMetadata"] = {"orgId": "x"}
    doc["cveMetadata"]["assignerShortName"] = "acme"
    assert parsed(doc).references[0][0] == "cna:acme"


def test_the_day_of_the_newest_container_is_that_of_the_record() -> None:
    """CISA's scores come later than the vendor's record, on a day of their own."""
    doc = make(adp=[{"providerMetadata": {"dateUpdated": "2026-12-20T00:00:00Z"}}])
    doc["cveMetadata"]["dateUpdated"] = "2026-12-01T00:00:00Z"
    assert parsed(doc).modified == "2026-12-20T00:00:00Z"
    doc["containers"]["cna"]["providerMetadata"]["dateUpdated"] = "2026-12-24T00:00:00Z"
    assert parsed(doc).modified == "2026-12-24T00:00:00Z"
    doc["cveMetadata"]["dateUpdated"] = "2026-12-28T00:00:00Z"
    assert parsed(doc).modified == "2026-12-28T00:00:00Z"


def test_references_are_http_only_and_capped() -> None:
    urls = [
        "ftp://example.test/x",
        "javascript:alert(1)",
        "https://example.test/a b",
        "https://example.test/" + "a" * 2100,
        7,
        *[f"https://example.test/{n}" for n in range(60)],
    ]
    record = parsed(make(references=[{"url": url} for url in urls] + ["x", {"name": "no url"}]))
    assert [url for _, url in record.references] == [f"https://example.test/{n}" for n in range(40)]


@pytest.mark.parametrize("lower", ["*", "unspecified", "n/a", "", "N/A"])
def test_placeholder_lower_bound_is_no_bound(lower: str) -> None:
    versions = [
        {"version": lower, "lessThan": "2.0", "status": "affected", "versionType": "semver"}
    ]
    record = parsed(make(affected=[{"vendor": "Acme", "product": "Widget", "versions": versions}]))
    assert record.affected == (
        Affected(
            "cna:example",
            "acme",
            "widget",
            end_excl="2.0",
            version_type="semver",
            raw_product="Acme Widget",
        ),
    )


@pytest.mark.parametrize(
    ("item", "expected"),
    [
        ({"lessThan": "2.0"}, ("", "0", "2.0", "affected")),
        # Closed by its changes: a range from 0 as well.
        (
            {"lessThan": "*", "changes": [{"at": "2.0", "status": "unaffected"}]},
            ("", "0", "2.0", "affected"),
        ),
        # Without an end it names no version, whatever its status.
        ({"lessThan": "*"}, ("", "", "", "affected")),
        ({"lessThan": "*", "status": "unaffected"}, ("", "", "", "unaffected")),
        ({"lessThan": "*", "changes": [{"status": "unaffected"}]}, ("", "", "", "unknown")),
        # Alone it is one version, as before.
        ({}, ("0", "", "", "affected")),
    ],
)
def test_a_range_from_0_states_its_start(
    item: dict[str, Any], expected: tuple[str, str, str, str]
) -> None:
    versions = [{"version": "0", "status": "affected", "versionType": "custom", **item}]
    assert widget_rows({"versions": versions}) == [expected]


def platforms_of(platforms: object) -> str:
    """What is stored for one entry with this ``platforms``."""
    # The entry of CVE-2025-8088, which names Windows.
    entry = {
        "vendor": "win.rar GmbH",
        "product": "WinRAR",
        "platforms": platforms,
        "versions": [{"version": "0", "lessThanOrEqual": "7.12", "status": "affected"}],
    }
    [row] = parsed(make(affected=[entry])).affected
    assert (row.vendor, row.product, row.end_incl) == ("win.rar_gmbh", "winrar", "7.12")
    return row.platforms


@pytest.mark.parametrize(
    ("platforms", "stored"),
    [
        (["Windows"], "windows"),
        (["Windows", "Linux", "MacOS", "ARM"], "windows|linux|macos|arm"),  # CVE-2026-125690
        (["macOS", "MacOS", "x64-based Systems"], "macos|x64-based_systems"),
        (["Linux|Windows"], "linux_windows"),  # the separator is never inside a name
        # Nothing named, or a placeholder.
        ([], ""),
        (["Unknown"], ""),
        ([" n/a ", "", "-", "unspecified"], ""),
        (None, ""),
        ("Windows", ""),
        ([None, 7, ["Windows"], {"a": 1}, "!"], ""),
        # Every system, as three spellings of it stand in the records.
        (["all"], "*"),
        (["Any", "Windows"], "*"),
        (["All platforms"], "*"),
        ([f"System {n}" for n in range(24)], "|".join(f"system_{n}" for n in range(24))),
        ([f"System {n}" for n in range(25)], "*"),
    ],
)
def test_platforms_of_an_entry(platforms: object, stored: str) -> None:
    assert platforms_of(platforms) == stored


def test_platforms_stand_on_every_row_of_their_own_entry_only() -> None:
    versions = [{"version": "1.0", "status": "affected"}, {"version": "2.0", "status": "affected"}]
    cpes = ["cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", "cpe:2.3:a:acme:gadget:*:*:*:*:*:*:*:*"]
    entries = [
        {
            "vendor": "Acme",
            "product": "W",
            "cpes": cpes,
            "versions": versions,
            "platforms": ["iOS"],
        },
        {"vendor": "Acme", "product": "Widget", "versions": versions},
    ]
    rows = parsed(make(affected=entries)).affected
    assert [(row.product, row.version, row.platforms) for row in rows] == [
        ("widget", "1.0", "ios"),
        ("widget", "2.0", "ios"),
        ("gadget", "1.0", "ios"),
        ("gadget", "2.0", "ios"),
        ("widget", "1.0", ""),
        ("widget", "2.0", ""),
    ]


def test_affected_edge_cases() -> None:
    entries: list[Any] = [
        # One row per CPE product; a CPE that does not parse is ignored.
        {
            "vendor": "Acme",
            "product": "Suite",
            "cpes": ["cpe:/a:acme:widget:1.0", "cpe:2.3:a:Acme:Gadget:*:*:*:*:*:*:*:*", "cpe:x", 5],
            "versions": [{"version": "1.0", "status": "affected"}],
        },
        # Only unusable CPEs: the free-text names are used instead.
        {
            "vendor": "unknown",
            "product": "Thing",
            "cpes": ["nonsense"],
            "defaultStatus": "affected",
        },
        # Status outside the enum becomes "unknown"; an item without a version is dropped.
        {
            "product": "Other",
            "versions": [{"version": "3", "status": "maybe"}, {"status": "affected"}],
        },
        # Nothing that names a product, a placeholder product, and no statement at all.
        {"vendor": "Acme", "defaultStatus": "affected"},
        {"vendor": "Acme", "product": "n/a", "defaultStatus": "affected"},
        {"vendor": "Acme", "product": "Silent"},
        {"vendor": "Acme", "product": "Fine", "defaultStatus": "unaffected"},
        "not an entry",
    ]
    record = parsed(make(affected=entries))
    assert record.affected == (
        Affected(
            "cna:example",
            "acme",
            "widget",
            cpe="cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*",
            version="1.0",
            raw_product="Acme Suite",
        ),
        Affected(
            "cna:example",
            "acme",
            "gadget",
            cpe="cpe:2.3:a:Acme:Gadget:*:*:*:*:*:*:*:*",
            version="1.0",
            raw_product="Acme Suite",
        ),
        Affected("cna:example", "", "thing", raw_product="unknown Thing"),
        Affected("cna:example", "", "other", version="3", status="unknown", raw_product="Other"),
    )


def widget_rows(entry: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    """(version, start_incl, end_excl, status) of the rows for one Acme Widget entry."""
    record = parsed(make(affected=[{"vendor": "Acme", "product": "Widget", **entry}]))
    return [(row.version, row.start_incl, row.end_excl, row.status) for row in record.affected]


@pytest.mark.parametrize(
    ("status", "changes", "expected"),
    [
        # No changes[]: open-ended as written.
        ("affected", None, ("", "1.0", "", "affected")),
        ("affected", [{"at": "2.0", "status": "unaffected"}], ("", "1.0", "2.0", "affected")),
        # One change point needs no ordering, whatever it looks like.
        ("affected", [{"at": "abc123", "status": "unaffected"}], ("", "1.0", "abc123", "affected")),
        # Several: the lowest, in whatever order they are listed.
        (
            "affected",
            [{"at": "3.1.4", "status": "unaffected"}, {"at": "2.5.9", "status": "unaffected"}],
            ("", "1.0", "2.5.9", "affected"),
        ),
        # A change to the same status changes nothing.
        (
            "affected",
            [{"at": "1.5", "status": "affected"}, {"at": "2.0", "status": "unaffected"}],
            ("", "1.0", "2.0", "affected"),
        ),
        # Change points that cannot be ordered or read: no bound, so not "affected".
        (
            "affected",
            [{"at": "abc123", "status": "unaffected"}, {"at": "def456", "status": "unaffected"}],
            ("", "1.0", "", "unknown"),
        ),
        ("affected", [{"status": "unaffected"}], ("", "1.0", "", "unknown")),
        ("affected", [{"at": ["2.0"], "status": "unaffected"}], ("", "1.0", "", "unknown")),
        # The other way round: "unaffected" must not hide the versions after the change.
        ("unaffected", [{"at": "2.0", "status": "affected"}], ("", "1.0", "2.0", "unaffected")),
        ("affected", "junk", ("", "1.0", "", "affected")),
    ],
)
def test_open_ended_range_is_closed_by_its_changes(
    status: str, changes: object, expected: tuple[str, str, str, str]
) -> None:
    item: dict[str, Any] = {"version": "1.0", "lessThan": "*", "status": status}
    if changes is not None:
        item["changes"] = changes
    assert widget_rows({"versions": [item]}) == [expected]


def test_default_status_affected_next_to_versions() -> None:
    fixed = {"version": "2.0.0", "lessThan": "*", "status": "unaffected", "versionType": "semver"}
    every_version = ("", "", "", "affected")
    # versions[] lists what is fixed: the default is the only "affected" statement.
    assert widget_rows({"defaultStatus": "affected", "versions": [fixed]}) == [
        ("", "2.0.0", "", "unaffected"),
        every_version,
    ]
    # versions[] lists only affected versions: the default adds nothing to them.
    before = {"version": "0", "lessThan": "4.6.3", "status": "affected"}
    assert widget_rows({"defaultStatus": "affected", "versions": [before]}) == [
        ("", "0", "4.6.3", "affected")
    ]
    assert widget_rows({"defaultStatus": "unaffected", "versions": [fixed]}) == [
        ("", "2.0.0", "", "unaffected")
    ]
    # Under a platform CPE versions[] are package versions: no row for the whole platform.
    platform = {"cpes": ["cpe:/o:redhat:enterprise_linux:9"], "defaultStatus": "affected"}
    assert widget_rows({**platform, "versions": [fixed]}) == [("", "2.0.0", "", "unaffected")]
    assert widget_rows(platform) == [every_version]


@pytest.mark.parametrize("text", ["all versions", "All", "*"])
def test_a_version_that_says_all_is_every_version(text: str) -> None:
    assert widget_rows({"versions": [{"version": text, "status": "affected"}]}) == [
        ("", "", "", "affected")
    ]
    # Only for "affected": an unaffected "All" stays an exact text that excludes nothing.
    assert widget_rows({"versions": [{"version": text, "status": "unaffected"}]}) == [
        (text, "", "", "unaffected")
    ]


def test_a_placeholder_version_is_not_every_version() -> None:
    assert widget_rows({"versions": [{"version": "n/a", "status": "affected"}]}) == [
        ("n/a", "", "", "affected")
    ]


def test_version_specific_cpes_keep_their_rows_when_nothing_else_states_versions() -> None:
    cpes = [
        "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*",
        "cpe:2.3:a:acme:widget:1.1:*:*:*:*:*:*:*",
        "cpe:2.3:a:acme:widget:1.1:sp1:*:*:*:*:*:*",
        "cpe:2.3:a:acme:widget:1.1:*:*:*:*:linux:*:*",  # same version and update: no new row
    ]
    entry: dict[str, Any] = {"product": "Widget", "cpes": cpes, "defaultStatus": "affected"}
    record = parsed(make(affected=[entry]))
    assert [(row.cpe, row.version, row.status) for row in record.affected] == [
        (cpe, "", "affected") for cpe in cpes[:3]
    ]
    # With versions[] the CPE only names the product: one row per version item.
    entry["versions"] = [{"version": "1.1", "status": "affected"}]
    record = parsed(make(affected=[entry]))
    assert [(row.cpe, row.version) for row in record.affected] == [(cpes[0], "1.1")]


@pytest.mark.parametrize(
    "doc",
    [
        [],
        "CVE-2026-0001",
        {},
        {"cveMetadata": [], "containers": {}},
        {"cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED"}, "containers": []},
        {"cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED"}, "containers": {}},
        {"cveMetadata": {"cveId": "CVE-2026-1", "state": "PUBLISHED"}, "containers": {"cna": {}}},
        {
            "cveMetadata": {"cveId": "CVE-2026-0001\n", "state": "PUBLISHED"},
            "containers": {"cna": {}},
        },
        {
            "cveMetadata": {"cveId": ["CVE-2026-0001"], "state": "PUBLISHED"},
            "containers": {"cna": {}},
        },
        {"cveMetadata": {"cveId": "CVE-2026-0001", "state": "RESERVED"}, "containers": {"cna": {}}},
        {
            "cveMetadata": {"cveId": "CVE-2026-0001", "state": ["PUBLISHED"]},
            "containers": {"cna": {}},
        },
    ],
)
def test_not_a_record(doc: Any) -> None:
    assert parse_record(doc) is None


def test_hostile_values_do_not_raise_and_can_be_stored(tmp_path: Path) -> None:
    surrogate = json.loads('"lone \\ud800 surrogate"')
    junk: list[Any] = [None, 7, "text", [[]], {"a": {"b": []}}, surrogate]
    for value in junk:
        doc = make(
            title=value,
            descriptions=value,
            metrics=value,
            affected=value,
            problemTypes=value,
            references=value,
            tags=value,
            providerMetadata=value,
        )
        doc["containers"]["adp"] = value
        doc["cveMetadata"].update(assignerShortName=value, datePublished=value, dateUpdated=value)
        assert parsed(doc).metrics == ()
    doc = make(
        title=surrogate,
        descriptions=[{"lang": "en", "value": surrogate}],
        providerMetadata={"shortName": surrogate},
        affected=[
            {
                "vendor": surrogate,
                "product": surrogate,
                "versions": [
                    {"version": surrogate, "status": surrogate, "versionType": surrogate},
                    {"version": {"a": 1}, "lessThan": ["x"], "status": "affected"},
                    {"version": "1" * 5000, "status": "affected"},
                ],
            }
        ],
    )
    record = parsed(doc)
    assert record.title == "lone ? surrogate"
    assert len(record.affected[-1].version) == 256
    with VulnDb(tmp_path / "vulndb.sqlite") as db, db.transaction():
        assert db.upsert_cves("cvelist", [record]) == 1


def test_rows_per_record_are_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cvelist, "MAX_AFFECTED", 7)
    versions = [{"version": str(n), "status": "affected"} for n in range(50)]
    cpes = [f"cpe:2.3:a:acme:product{n}:*:*:*:*:*:*:*:*" for n in range(5)]
    record = parsed(
        make(affected=[{"vendor": "a", "product": "b", "cpes": cpes, "versions": versions}])
    )
    assert len(record.affected) == 7


# -- sync -----------------------------------------------------------------------


def zipped(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def member_name(doc: dict[str, Any]) -> str:
    cve_id: str = doc["cveMetadata"]["cveId"]
    _, year, number = cve_id.split("-")
    return f"cves/{year}/{number[:-3]}xxx/{cve_id}.json"


def baseline_zip(docs: list[dict[str, Any]], extra: dict[str, bytes] | None = None) -> bytes:
    """The documented layout: a zip whose single member ``cves.zip`` holds the records."""
    members: dict[str, bytes] = {"cves/": b"", "cves/2021/": b"", "cves/2021/41xxx/": b""}
    members.update({member_name(doc): json.dumps(doc, indent=4).encode() for doc in docs})
    return zipped({"cves.zip": zipped({**members, **(extra or {})})})


def delta_zip(docs: list[dict[str, Any]]) -> bytes:
    return zipped(
        {f"deltaCves/{doc['cveMetadata']['cveId']}.json": json.dumps(doc).encode() for doc in docs}
    )


def baseline_name(day: str) -> str:
    return f"{day}_all_CVEs_at_midnight.zip.zip"


def hourly_name(day: str, hour: str) -> str:
    return f"{day}_delta_CVEs_at_{hour}Z.zip"


def hourly_tag(day: str, hour: str) -> str:
    return f"cve_{day}_{hour}Z"


def end_of_day_url(day: str) -> str:
    return f"{DOWNLOAD_URL}/cve_{day}_at_end_of_day/{day}_delta_CVEs_at_end_of_day.zip"


class Site:
    """The release list and the assets behind it, as FakeSyncClient routes."""

    def __init__(self) -> None:
        self.releases: list[dict[str, Any]] = []
        self.client = FakeSyncClient()

    def release(self, tag: str, assets: dict[str, bytes | None]) -> None:
        """Add a release at the top of the list. A None body is listed but answers 404."""
        listed = []
        for name, body in assets.items():
            content = body if body is not None else b"never fetched"
            digest = "sha256:" + hashlib.sha256(content).hexdigest()
            listed.append({"name": name, "size": len(content), "digest": digest})
            if body is not None:
                self.client.routes[f"{DOWNLOAD_URL}/{tag}/{name}"] = body
        self.releases.insert(0, {"tag_name": tag, "assets": listed})
        self.client.routes[RELEASES_URL] = json.dumps(self.releases).encode()

    def hourly(
        self, day: str, hour: str, delta: bytes | None, baseline: bytes | None = None
    ) -> None:
        self.release(
            hourly_tag(day, hour), {baseline_name(day): baseline, hourly_name(day, hour): delta}
        )

    def end_of_day(self, day: str, delta: bytes) -> None:
        self.client.routes[end_of_day_url(day)] = delta

    @property
    def urls(self) -> list[str]:
        return [url for url, _ in self.client.requests]


@pytest.fixture
def db(tmp_path: Path) -> Any:
    with VulnDb(tmp_path / "vulndb.sqlite") as database:
        yield database


@pytest.fixture
def cache(tmp_path: Path) -> Path:
    path = tmp_path / "cache" / "cvelist"
    path.mkdir(parents=True)
    return path


def run(
    site: Site, db: VulnDb, cache: Path, now: str, lines: list[str] | None = None
) -> SyncResult:
    source = CveListSource(now=lambda: datetime.fromisoformat(now).replace(tzinfo=UTC))
    return source.sync(site.client, db, cache, (lines if lines is not None else []).append)


def seed(db: VulnDb, day: str, tag: str, **reader: str) -> None:
    """A database that was synced up to ``tag`` and holds the Apache record."""
    cursor = {"date": day, "tag": tag, **(reader or {"reader": READERS["cvelist"]})}
    with db.transaction():
        db.upsert_cves("cvelist", [parsed(sample(APACHE))])
        db.set_sync_state("cvelist", cursor=cursor, records=1)


def position(db: VulnDb) -> dict[str, str]:
    """The cursor without the number of its reader, which must be today's."""
    cursor = dict(db.sync_state("cvelist").cursor)
    assert cursor.pop("reader") == READERS["cvelist"]
    return cursor


def title(db: VulnDb, cve_id: str = APACHE) -> str:
    record = db.cve(cve_id)
    assert record is not None
    return record.title


def test_listing_fields_match_the_recorded_api_response() -> None:
    client = FakeSyncClient({RELEASES_URL: (FIXTURES / "releases.sample.json").read_bytes()})
    baselines, hourly = cvelist._listing(client)
    digest = "5f6f2e7303f6a9d51fd10e7d6aec535b29a0cc4e2113e4d3dc823f62ed6afcda"
    assert baselines == {
        "2026-12-02": cvelist._Asset(
            "cve_2026-12-02_1600Z", "2026-12-02_all_CVEs_at_midnight.zip.zip", 680914918, digest
        )
    }
    assert list(hourly) == ["2026-12-02"]
    newest = hourly["2026-12-02"]
    assert (newest.tag, newest.size) == ("cve_2026-12-02_1600Z", 1127510)
    # The URL we build is the one the API gives.
    recorded = json.loads((FIXTURES / "releases.sample.json").read_bytes())
    assert newest.url == recorded[0]["assets"][1]["browser_download_url"]


def test_first_sync_loads_baseline_and_same_date_delta(db: VulnDb, cache: Path) -> None:
    site = Site()
    site.hourly("2026-12-02", "1100", None, None)
    baseline = baseline_zip([sample(APACHE), sample(NGINX)])
    delta = delta_zip([sample(EXPAT), sample(REJECTED), sample(APACHE, title="updated")])
    site.hourly("2026-12-02", "1200", delta, baseline)
    lines: list[str] = []

    result = run(site, db, cache, "2026-12-02T12:50", lines)

    tag = hourly_tag("2026-12-02", "1200")
    assert (result.source, result.changed, result.records) == ("cvelist", True, 5)
    assert result.detail == f"CVE List as of {tag}; 5 written, 0 skipped"
    state = db.sync_state("cvelist")
    assert position(db) == {"date": "2026-12-02", "tag": tag}
    assert (state.records, state.detail) == (4, result.detail)
    assert site.urls == [
        RELEASES_URL,
        f"{DOWNLOAD_URL}/{tag}/{baseline_name('2026-12-02')}",
        f"{DOWNLOAD_URL}/{tag}/{hourly_name('2026-12-02', '1200')}",
    ]
    assert title(db) == "updated"
    stored = db.cve(APACHE)
    assert stored is not None
    assert stored.metrics == parsed(sample(APACHE)).metrics
    rejected = db.cve(REJECTED)
    assert rejected is not None
    assert rejected.state == "REJECTED"
    assert [cve_id for cve_id, _ in db.affected_for("libexpat", "libexpat")] == [EXPAT]
    assert list(cache.iterdir()) == []  # nothing but the cursor is kept
    assert any("baseline" in line for line in lines)


def test_progress_is_reported_while_loading(
    db: VulnDb, cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cvelist, "BATCH", 1)
    monkeypatch.setattr(cvelist, "PROGRESS_EVERY", 2)
    site = Site()
    site.hourly("2026-12-02", "1200", zipped({}), baseline_zip([sample(APACHE), sample(NGINX)]))
    lines: list[str] = []
    assert run(site, db, cache, "2026-12-02T12:50", lines).records == 2
    assert "baseline: 2 records" in lines


def test_incremental_sync_over_two_days(db: VulnDb, cache: Path) -> None:
    seed(db, "2026-11-30", hourly_tag("2026-11-30", "1200"))
    site = Site()
    site.end_of_day("2026-11-30", delta_zip([sample(APACHE, title="v1")]))
    site.end_of_day("2026-12-01", delta_zip([sample(APACHE, title="v2"), sample(NGINX)]))
    site.hourly("2026-12-02", "1200", delta_zip([sample(APACHE, title="v3"), sample(EXPAT)]))

    result = run(site, db, cache, "2026-12-02T12:50")

    tag = hourly_tag("2026-12-02", "1200")
    assert (result.changed, result.records) == (True, 5)
    assert site.urls == [
        RELEASES_URL,
        end_of_day_url("2026-11-30"),
        end_of_day_url("2026-12-01"),
        f"{DOWNLOAD_URL}/{tag}/{hourly_name('2026-12-02', '1200')}",
    ]
    assert title(db) == "v3"  # applied in date order
    state = db.sync_state("cvelist")
    assert (position(db), state.records) == ({"date": "2026-12-02", "tag": tag}, 3)

    # Nothing newer: only the release list is fetched and nothing is written.
    site.client.requests.clear()
    again = run(site, db, cache, "2026-12-02T12:59")
    assert (again.changed, again.records, site.urls) == (False, 0, [RELEASES_URL])
    assert db.sync_state("cvelist").cursor == state.cursor


def test_shortly_after_midnight_a_missing_end_of_day_delta_is_normal(
    db: VulnDb, cache: Path
) -> None:
    seed(db, "2026-12-01", hourly_tag("2026-12-01", "1200"))
    site = Site()
    site.hourly("2026-12-01", "2300", delta_zip([sample(APACHE, title="at 23")]))

    result = run(site, db, cache, "2026-12-02T00:20")

    # Yesterday's end-of-day delta answers 404: its newest hourly delta is
    # applied instead, no baseline is fetched, and the cursor stays on yesterday.
    tag = hourly_tag("2026-12-01", "2300")
    assert (result.changed, result.records) == (True, 1)
    assert site.urls == [
        RELEASES_URL,
        end_of_day_url("2026-12-01"),
        f"{DOWNLOAD_URL}/{tag}/{hourly_name('2026-12-01', '2300')}",
    ]
    assert title(db) == "at 23"
    assert position(db) == {"date": "2026-12-01", "tag": tag}

    # Later that night both exist; yesterday is completed before today is applied.
    site.end_of_day("2026-12-01", delta_zip([sample(APACHE, title="end of day")]))
    site.hourly("2026-12-02", "0100", delta_zip([sample(NGINX)]))
    result = run(site, db, cache, "2026-12-02T01:50")
    assert (result.changed, result.records) == (True, 2)
    assert title(db) == "end of day"
    assert position(db) == {
        "date": "2026-12-02",
        "tag": hourly_tag("2026-12-02", "0100"),
    }


def test_first_sync_after_midnight_pairs_assets_by_the_date_in_the_name(
    db: VulnDb, cache: Path
) -> None:
    site = Site()
    baseline = baseline_zip([sample(APACHE)])
    site.hourly("2026-12-01", "2300", delta_zip([sample(NGINX)]), baseline)
    # The 0000Z release still carries yesterday's baseline, next to a delta named for today.
    site.release(
        hourly_tag("2026-12-02", "0000"),
        {baseline_name("2026-12-01"): baseline, hourly_name("2026-12-02", "0000"): zipped({})},
    )

    result = run(site, db, cache, "2026-12-02T00:40")

    assert (result.changed, result.records) == (True, 2)
    assert position(db) == {
        "date": "2026-12-01",
        "tag": hourly_tag("2026-12-01", "2300"),
    }
    assert db.cve(NGINX) is not None


@pytest.mark.parametrize("cursor_day", ["2026-10-20", "2026-11-29", "not a date"])
def test_old_cursor_or_missing_day_loads_a_new_baseline(
    db: VulnDb, cache: Path, cursor_day: str
) -> None:
    # 2026-10-20 is more than 30 days back; for 2026-11-29 the end-of-day delta is gone.
    seed(db, cursor_day, "")
    site = Site()
    site.hourly("2026-12-02", "1200", delta_zip([sample(EXPAT)]), baseline_zip([sample(NGINX)]))

    result = run(site, db, cache, "2026-12-02T12:50")

    assert (result.changed, result.records) == (True, 2)
    assert db.sync_state("cvelist").cursor["date"] == "2026-12-02"
    assert f"{DOWNLOAD_URL}/cve_2026-12-02_1200Z/{baseline_name('2026-12-02')}" in site.urls
    assert (end_of_day_url("2026-11-29") in site.urls) == (cursor_day == "2026-11-29")


@pytest.mark.parametrize("reader", ["", "0"])
def test_records_of_another_reader_are_read_again_from_a_new_baseline(
    db: VulnDb, cache: Path, reader: str
) -> None:
    # Synced an hour ago, but by a Sussus that read the records differently: a delta would
    # leave every record that did not change as that one stored it.
    tag = hourly_tag("2026-12-02", "1200")
    seed(db, "2026-12-02", tag, reader=reader)
    assert db.outdated_sources() == ("cvelist",)
    site = Site()
    # A damaged baseline first: the old records and the old reader stay.
    site.hourly("2026-12-02", "1200", delta_zip([sample(NGINX)]), b"not a zip")
    before = db.sync_state("cvelist")
    with pytest.raises(SourceError, match="zip inside a zip"):
        run(site, db, cache, "2026-12-02T12:50")
    assert db.sync_state("cvelist") == before and db.outdated_sources() == ("cvelist",)
    assert title(db) == sample(APACHE)["containers"]["cna"]["title"]

    baseline = baseline_zip([sample(APACHE, title="read again"), sample(EXPAT)])
    site.hourly("2026-12-02", "1200", delta_zip([sample(NGINX)]), baseline)
    lines: list[str] = []
    result = run(site, db, cache, "2026-12-02T12:50", lines)
    assert (result.changed, result.records) == (True, 3)
    assert "read by another version of Sussus" in lines[0] and "new baseline" in lines[0]
    assert title(db) == "read again" and position(db) == {"date": "2026-12-02", "tag": tag}
    assert db.outdated_sources() == ()
    assert run(site, db, cache, "2026-12-02T12:55").changed is False  # once


def test_digest_mismatch_is_refused(db: VulnDb, cache: Path) -> None:
    site = Site()
    site.hourly("2026-12-02", "1200", zipped({}), baseline_zip([sample(APACHE)]))
    site.releases[0]["assets"][0]["digest"] = "sha256:" + "0" * 64
    site.client.routes[RELEASES_URL] = json.dumps(site.releases).encode()

    with pytest.raises(SourceError, match="sha256 does not match"):
        run(site, db, cache, "2026-12-02T12:50")

    assert db.cve(APACHE) is None
    assert db.sync_state("cvelist").cursor == {}
    assert list(cache.iterdir()) == []  # the refused file is not kept


def test_size_mismatch_is_refused(db: VulnDb, cache: Path) -> None:
    site = Site()
    site.hourly("2026-12-02", "1200", zipped({}), baseline_zip([sample(APACHE)]))
    site.releases[0]["assets"][1]["size"] = 5
    site.client.routes[RELEASES_URL] = json.dumps(site.releases).encode()
    with pytest.raises(SourceError, match="the release says 5"):
        run(site, db, cache, "2026-12-02T12:50")
    assert db.cve(APACHE) is None  # the baseline was rolled back with the delta


def test_unusable_members_are_skipped_and_counted(
    db: VulnDb, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good = json.dumps(sample(NGINX)).encode()
    monkeypatch.setattr(cvelist, "MAX_MEMBER_BYTES", len(json.dumps(sample(APACHE), indent=4)))
    extra = {
        "cves/2026/0xxx/CVE-2026-0001.json": b'{"cveMetadata": ',  # truncated JSON
        "cves/2026/0xxx/CVE-2026-0002.json": b"\xff\xfe not text",
        "cves/2026/0xxx/CVE-2026-0003.json": b"[" * 100_000,  # nesting too deep
        "cves/2026/0xxx/CVE-2026-0004.json": b"[1, 2]",
        "cves/2026/0xxx/CVE-2026-0005.json": good,  # another CVE's record under this name
        "cves/2026/0xxx/CVE-2026-0006.json": b" " * 200_000,  # over the member size cap
        # Names that are not record paths are ignored and never become files.
        "../../evil.json": good,
        "cves/2021/23xxx/../../../CVE-2021-23017.json": good,
        "cves/delta.json": b"{}",
    }
    site = Site()
    site.hourly("2026-12-02", "1200", zipped({}), baseline_zip([sample(APACHE)], extra))

    result = run(site, db, cache, "2026-12-02T12:50")

    assert result.records == 1
    assert result.detail.endswith("1 written, 6 skipped")
    assert db.cve(APACHE) is not None
    assert db.cve(NGINX) is None
    # Only the database is left on disk: nothing was extracted, inside or outside the cache.
    files = [path for path in tmp_path.rglob("*") if path.is_file()]
    assert files
    assert all(path.name.startswith("vulndb.sqlite") for path in files)
    assert not list(tmp_path.parent.glob("evil.json"))


def test_member_that_understates_its_size_is_not_inflated_in_full(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cvelist, "MAX_MEMBER_BYTES", 64 * 1024)
    real_size, claimed = 32 * 1024 * 1024, 100
    body = bytearray(zipped({"deltaCves/CVE-2026-0001.json": b" " * real_size}))
    # The uncompressed size is a 4-byte field in the local file header (offset
    # 22) and in the central directory entry (offset 24): both are made to lie.
    for signature, offset in ((b"PK\x03\x04", 22), (b"PK\x01\x02", 24)):
        at = body.index(signature) + offset
        assert struct.unpack_from("<I", body, at) == (real_size,)
        struct.pack_into("<I", body, at, claimed)

    tracemalloc.start()
    try:
        with zipfile.ZipFile(io.BytesIO(bytes(body))) as archive:
            assert archive.infolist()[0].file_size == claimed
            records = list(cvelist._records(archive, cvelist._DELTA_MEMBER))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    assert records == [None]  # skipped and counted: the checksum cannot match
    assert peak < real_size // 8


@pytest.mark.parametrize(
    ("baseline", "message"),
    [
        (b"not a zip at all", "zip inside a zip"),
        (zipped({"cves.zip": b"not a zip"}), "zip inside a zip"),
        (zipped({"cves.zip": zipped({}), "second": b""}), "one member"),
        (baseline_zip([]), "no usable CVE record"),
    ],
)
def test_malformed_baseline_is_refused(
    db: VulnDb, cache: Path, baseline: bytes, message: str
) -> None:
    site = Site()
    site.hourly("2026-12-02", "1200", zipped({}), baseline)
    with pytest.raises(SourceError, match=message):
        run(site, db, cache, "2026-12-02T12:50")
    assert db.sync_state("cvelist").cursor == {}
    assert list(cache.iterdir()) == []


def test_failed_sync_leaves_previous_data_and_cursor(db: VulnDb, cache: Path) -> None:
    site = Site()
    site.hourly("2026-12-01", "1200", zipped({}), baseline_zip([sample(APACHE)]))
    run(site, db, cache, "2026-12-01T12:50")
    before = db.sync_state("cvelist")

    # The end-of-day delta applies cleanly, then today's delta is damaged:
    # the whole run is undone, including what the first delta wrote.
    site.end_of_day("2026-12-01", delta_zip([sample(APACHE, title="changed"), sample(NGINX)]))
    site.hourly("2026-12-02", "1200", b"PK damaged")
    site.releases[0]["assets"][1].update(digest=None)
    site.releases[0]["assets"][1].pop("size")
    site.client.routes[RELEASES_URL] = json.dumps(site.releases).encode()
    with pytest.raises(SourceError, match="is not a zip file"):
        run(site, db, cache, "2026-12-02T12:50")

    assert title(db) == sample(APACHE)["containers"]["cna"]["title"]
    assert db.cve(NGINX) is None
    assert db.sync_state("cvelist") == before


def test_release_list_failures(db: VulnDb, cache: Path) -> None:
    seed(db, "2026-12-01", "")
    site = Site()
    site.client.routes[RELEASES_URL] = (403, {}, b'{"message": "API rate limit exceeded"}')
    with pytest.raises(SourceError, match="HTTP 403 from api"):
        run(site, db, cache, "2026-12-02T12:50")
    assert site.urls == [RELEASES_URL]

    site.client.routes[RELEASES_URL] = b"<html>"
    with pytest.raises(SourceError, match="not valid JSON"):
        run(site, db, cache, "2026-12-02T12:50")

    # A list with nothing usable: an incremental run still succeeds on the fixed URLs.
    site.client.routes[RELEASES_URL] = json.dumps(
        [7, {"tag_name": "v1", "assets": [{"name": baseline_name("2026-12-02")}]}, {"assets": 3}]
    ).encode()
    site.end_of_day("2026-12-01", delta_zip([sample(NGINX)]))
    assert run(site, db, cache, "2026-12-02T12:50").records == 1
    # ... but a first sync has nothing to start from.
    with db.transaction():
        db.set_sync_state("cvelist", cursor={}, records=0)
    with pytest.raises(SourceError, match="try again later"):
        run(site, db, cache, "2026-12-02T12:50")


def test_cursor_in_the_future_is_an_error(db: VulnDb, cache: Path) -> None:
    seed(db, "2026-12-05", "")
    site = Site()
    with pytest.raises(SourceError, match="in the future"):
        run(site, db, cache, "2026-12-02T12:50")
    assert site.urls == []


def test_stale_baseline_files_are_removed(db: VulnDb, cache: Path) -> None:
    stale = cache / (baseline_name("2026-11-20") + ".part")
    stale.write_bytes(b"half of an old baseline")
    site = Site()
    site.hourly("2026-12-02", "1200", zipped({}), baseline_zip([sample(APACHE)]))
    run(site, db, cache, "2026-12-02T12:50")
    assert list(cache.iterdir()) == []
