"""NVD adapter: record normalisation against real samples, and feed sync with fake feeds."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import time
import tracemalloc
from pathlib import Path
from typing import Any

import pytest

from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import Affected, CveRecord, Metric
from sussus.vulndb.source import SourceError
from sussus.vulndb.sources import nvd
from sussus.vulndb.sources.nvd import (
    FEED_BASE,
    NvdSource,
    iter_vulnerabilities,
    parse_cve,
    parse_meta,
)
from tests.helpers import FakeSyncClient

FIXTURES = Path(__file__).parent.parent / "fixtures" / "vulndb" / "nvd"


def sample(name: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = json.loads((FIXTURES / name).read_bytes())["vulnerabilities"]
    return items


def parsed(item: Any) -> CveRecord:
    record = parse_cve(item)
    assert record is not None
    return record


def item(number: int = 1, modified: str = "2026-11-30T10:00:00.000", **fields: Any) -> Any:
    """A hand-made record (not NVD data) with the fields the schema requires."""
    return {
        "cve": {
            "id": f"CVE-2026-{number:04d}",
            "published": "2026-11-01T08:00:00.000",
            "lastModified": modified,
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": f"Synthetic {number}."}],
            "references": [],
            **fields,
        }
    }


def match(product: str, vulnerable: bool = True, **bounds: str) -> dict[str, Any]:
    return {
        "vulnerable": vulnerable,
        "criteria": f"cpe:2.3:a:example:{product}:*:*:*:*:*:*:*:*",
        "matchCriteriaId": "00000000-0000-0000-0000-000000000000",
        **bounds,
    }


def system(name: str, vulnerable: bool = False) -> dict[str, Any]:
    """An operating system (vendor:product) as NVD writes the side a program runs on."""
    return {**match("x", vulnerable), "criteria": f"cpe:2.3:o:{name}:-:*:*:*:*:*:*:*"}


def node(*matches: dict[str, Any], operator: str = "OR", **extra: Any) -> dict[str, Any]:
    return {"operator": operator, "negate": False, "cpeMatch": list(matches), **extra}


def affected_of(*configurations: dict[str, Any]) -> dict[str, bool]:
    """product -> conditional for a hand-made record with these configurations."""
    record = parsed(item(configurations=list(configurations)))
    return {row.product: row.conditional for row in record.affected}


def platforms_of(*configurations: dict[str, Any]) -> dict[str, str]:
    """product -> platforms for a hand-made record with these configurations."""
    record = parsed(item(configurations=list(configurations)))
    return {row.product: row.platforms for row in record.affected}


# -- parse_cve: real samples ---------------------------------------------------


def test_apache_path_traversal_sample() -> None:
    record = parsed(sample("cve_CVE-2021-41773.json")[0])
    assert record.cve_id == "CVE-2021-41773"
    assert record.state == "PUBLISHED"
    assert record.nvd_status == "Analyzed"
    assert record.published == "2021-10-05T09:15:07.593Z"
    assert record.modified == "2026-06-17T04:08:53.933Z"
    assert record.description.startswith("A flaw was found in a change made to path normalization")
    # NVD's two scores; the Secondary 7.5 from the CISA ADP is not NVD's and is left out.
    assert record.metrics == (
        Metric("nvd", "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
        Metric("nvd", "2.0", "AV:N/AC:M/Au:N/C:P/I:N/A:N", 4.3, "medium"),
    )
    assert record.cwes == (("nvd", "CWE-22"),)
    assert len(record.affected) == 7
    assert record.affected[0] == Affected(
        source="nvd",
        vendor="apache",
        product="http_server",
        cpe="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        version="2.4.49",
    )
    assert not any(row.conditional for row in record.affected)
    # "-" is NA: a product without versions, not the exact version "-".
    backup = next(row for row in record.affected if row.product == "cloud_backup")
    assert backup.version == ""
    assert backup.cpe == "cpe:2.3:a:netapp:cloud_backup:-:*:*:*:*:*:*:*"
    # 59 references in the sample, 30 distinct URLs.
    assert len(record.references) == 30
    assert record.references[0] == (
        "nvd",
        "http://packetstormsecurity.com/files/164418/"
        "Apache-HTTP-Server-2.4.49-Path-Traversal-Remote-Code-Execution.html",
    )
    assert record.title == "" and record.assigner == "" and record.tags == ()


def test_openssh_sample_has_version_ranges() -> None:
    record = parsed(sample("cve_CVE-2024-6387_openssh_ranges.json")[0])
    assert record.nvd_status == "Modified"
    # Red Hat's identical Secondary score is not stored as NVD's.
    assert record.metrics == (
        Metric("nvd", "3.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1, "high"),
    )
    assert record.cwes == (("nvd", "CWE-362"),)  # not Red Hat's CWE-364
    assert len(record.references) == 40  # capped; the sample has 81 distinct URLs
    openssh = [row for row in record.affected if row.product == "openssh"]
    wildcard = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
    assert openssh == [
        Affected("nvd", "openbsd", "openssh", cpe=wildcard, end_excl="4.4"),
        Affected("nvd", "openbsd", "openssh", cpe=wildcard, start_incl="8.6", end_incl="9.8"),
        Affected(
            "nvd",
            "openbsd",
            "openssh",
            cpe="cpe:2.3:a:openbsd:openssh:4.4:-:*:*:*:*:*:*",
            version="4.4",
        ),
        Affected(
            "nvd",
            "openbsd",
            "openssh",
            cpe="cpe:2.3:a:openbsd:openssh:8.5:p1:*:*:*:*:*:*",
            version="8.5",
        ),
        Affected(
            "nvd",
            "openbsd",
            "openssh",
            cpe="cpe:2.3:a:openbsd:openssh:8.6:-:*:*:*:*:*:*",
            version="8.6",
        ),
    ]
    # 120 cpeMatch entries: 92 vulnerable, 28 hardware entries with vulnerable false.
    assert len(record.affected) == 92
    assert not any(row.cpe.startswith("cpe:2.3:h:") for row in record.affected)
    # The 28 AND configurations: firmware that is vulnerable only on its hardware.
    conditional = [row for row in record.affected if row.conditional]
    assert len(conditional) == 28
    assert all(
        row.product.endswith("_firmware") or row.product == "bootstrap_os" for row in conditional
    )


def test_deferred_sample_has_only_identity() -> None:
    record = parsed(sample("cve_CVE-2026-140084_deferred.json")[0])
    assert record.cve_id == "CVE-2026-140084"  # six-digit sequence number
    assert record.nvd_status == "Deferred"
    assert record.description.startswith("Incorrect authorization in the resource-creation")
    assert record.metrics == ()  # the only score is the CNA's
    assert record.cwes == ()  # the only weakness is the CNA's
    assert record.affected == ()  # no configurations; the relayed CNA block is not read
    assert record.references == (
        ("nvd", "https://github.com/canonical/lxd/security/advisories/GHSA-5gr7-4h6h-98w4"),
    )


def test_page_sample() -> None:
    records = [parsed(entry) for entry in sample("cves_lastmod_2026-12-01_page3.json")]
    assert [r.cve_id for r in records] == ["CVE-2009-2631", "CVE-2021-21983", "CVE-2023-25914"]
    assert records[0].metrics == (
        Metric("nvd", "2.0", "AV:N/AC:M/Au:N/C:P/I:P/A:P", 6.8, "medium"),
    )
    assert records[1].cwes == ()  # NVD-CWE-noinfo names no weakness
    assert records[2].affected == (
        Affected(
            "nvd",
            "danfoss",
            "ak-sm_800a_firmware",
            cpe="cpe:2.3:o:danfoss:ak-sm_800a_firmware:*:*:*:*:*:*:*:*",
            end_incl="3.3",
            conditional=True,
        ),
    )


def test_the_systems_a_program_must_run_on() -> None:
    management, others, zammad = (
        parsed(entry).affected for entry in sample("feed_running_on_a_system.json")
    )
    # Each configuration is one node "AND [homepage, HP-UX]" with both vulnerable: HP-UX is
    # named beside the homepage, and nothing beside HP-UX.
    assert [(row.product, row.version or row.end_incl, row.platforms) for row in management] == [
        ("system_management_homepage", "3.2.2", "hp:hp-ux"),
        ("hp-ux", "b.11.23", ""),
        ("system_management_homepage", "3.2.7", "hp:hp-ux"),
        ("hp-ux", "b.11.31", ""),
    ]
    # One range on the Mac, another on Linux and Windows, and the older versions on any system.
    ranges = [row for row in others if row.product == "chrome"]
    assert [(row.end_incl or row.end_excl, row.conditional, row.platforms) for row in ranges] == [
        ("143.0.7499.110", True, "apple:macos"),
        ("143.0.7499.109", True, "linux:linux_kernel|microsoft:windows"),
        ("143.0.7499.40", False, ""),
    ]
    # "Docker or Linux" is no statement that the program needs Linux.
    assert [(row.conditional, row.platforms) for row in zammad] == [(True, "")]
    # Firmware "running on" hardware names no system.
    ssh = parsed(sample("cve_CVE-2024-6387_openssh_ranges.json")[0]).affected
    assert any(row.conditional for row in ssh) and not any(row.platforms for row in ssh)


# -- parse_cve: hand-made records ----------------------------------------------


def test_and_between_nodes_is_conditional() -> None:
    config = {"operator": "AND", "nodes": [node(match("app")), node(match("os", False))]}
    assert affected_of(config) == {"app": True}
    # Both sides vulnerable: each is still vulnerable only together with the other.
    config = {"operator": "AND", "nodes": [node(match("app")), node(match("plugin"))]}
    assert affected_of(config) == {"app": True, "plugin": True}


def test_and_inside_a_node_is_conditional() -> None:
    config = {"nodes": [node(match("app"), match("plugin"), operator="AND")]}
    assert affected_of(config) == {"app": True, "plugin": True}


def test_and_with_nothing_to_combine_is_not_conditional() -> None:
    assert affected_of({"operator": "AND", "nodes": [node(match("app"))]}) == {"app": False}
    assert affected_of({"nodes": [node(match("app"), operator="AND")]}) == {"app": False}


def test_or_configuration_is_not_conditional() -> None:
    config = {"operator": "OR", "nodes": [node(match("a")), node(match("b"))]}
    assert affected_of(config) == {"a": False, "b": False}


def test_vulnerable_false_is_not_an_affected_product() -> None:
    assert affected_of({"nodes": [node(match("app"), match("platform", False))]}) == {"app": False}
    # Only the literal true counts.
    assert affected_of({"nodes": [node({**match("app"), "vulnerable": "true"})]}) == {}


def test_negated_nodes_and_configurations_are_skipped() -> None:
    config = {
        "operator": "AND",
        "nodes": [node(match("app")), {**node(match("os")), "negate": True}],
    }
    assert affected_of(config) == {"app": True}  # still depends on the node that was skipped
    assert affected_of({"negate": True, "nodes": [node(match("app"))]}) == {}


def test_only_the_other_side_of_an_and_names_systems() -> None:
    windows, mac, linux = (
        system(name) for name in ("microsoft:windows", "apple:macos", "linux:linux_kernel")
    )
    # Every other side counts, in their order and each name once; a vulnerable system too.
    config = {
        "operator": "AND",
        "nodes": [node(match("app")), node(mac, windows), node(windows, system("a:b", True))],
    }
    assert platforms_of(config) == {
        "app": "apple:macos|microsoft:windows|a:b",
        "b": "apple:macos|microsoft:windows",
    }
    # A system in the program's own OR node is an alternative to it, not a condition.
    own = {"operator": "AND", "nodes": [node(match("app"), linux), node(match("tool", False))]}
    assert platforms_of(own) == {"app": ""}
    # Without an AND nothing is joined.
    either = {"operator": "OR", "nodes": [node(match("app")), node(windows)]}
    assert platforms_of(either, {"nodes": [node(match("lib"), windows)]}) == {"app": "", "lib": ""}
    # "Not on Linux" names no system that the program must run on.
    negated = {**node(linux), "negate": True}
    config = {"operator": "AND", "nodes": [node(match("app")), negated, node(windows)]}
    assert platforms_of(config) == {"app": "microsoft:windows"}


@pytest.mark.parametrize(
    "criteria",
    [
        "cpe:2.3:a:example:tool:-:*:*:*:*:*:*:*",
        "cpe:2.3:h:example:board:-:*:*:*:*:*:*:*",
        "cpe:2.3:o:microsoft:*:-:*:*:*:*:*:*:*",  # every system of a vendor
        "cpe:2.3:o:broken",
        None,
    ],
)
def test_a_side_with_an_alternative_to_the_systems_names_none(criteria: Any) -> None:
    other = {**match("x", False), "criteria": criteria}
    config = {"operator": "AND", "nodes": [node(match("app")), node(system("a:b"), other)]}
    assert platforms_of(config) == {"app": ""}
    # Where the side joins them with AND, the system is asked for all the same.
    both = node(system("a:b"), other, operator="AND")
    assert platforms_of({"operator": "AND", "nodes": [node(match("app")), both]}) == {"app": "a:b"}


def test_more_systems_than_are_kept_are_not_named() -> None:
    def beside(count: int) -> dict[str, str]:
        side = node(*(system(f"vendor:os_{n}") for n in range(count)))
        return platforms_of({"operator": "AND", "nodes": [node(match("app")), side]})

    assert beside(24)["app"].count("|") == 23
    assert beside(25) == {"app": "*"}


@pytest.mark.parametrize("shape", ["one node", "a node each"])
def test_a_record_with_thousands_of_joined_systems_is_read_in_moments(shape: str) -> None:
    """Whoever writes a record decides its size. Comparing each entry with every other one
    took 13 seconds for this one, and the time grew with the square."""
    systems = [system(f"vendor:os_{number}", vulnerable=True) for number in range(6000)]
    configuration: dict[str, Any]
    if shape == "one node":
        configuration = {"nodes": [node(*systems, operator="AND")]}
    else:
        configuration = {"operator": "AND", "nodes": [node(each) for each in systems]}
    before = time.process_time()
    found = platforms_of(configuration)
    assert time.process_time() - before < 5
    assert len(found) == 6000 and set(found.values()) == {"*"}


def test_range_bounds_and_exact_version() -> None:
    # versionStartExcluding is in no recorded sample; these values are those the
    # document reports for CVE-2026-133469.
    ranged = match("server", versionStartExcluding="5.213.0", versionEndExcluding="5.213.1")
    exact = {**match("x"), "criteria": r"cpe:2.3:a:example:Lib\+\+:1.0\+b1:*:*:*:*:*:*:*"}
    both = {**match("y", versionEndIncluding="2.0"), "criteria": "cpe:2.3:a:e:y:1.5:*:*:*:*:*:*:*"}
    record = parsed(item(configurations=[{"nodes": [node(ranged, exact, both, ranged)]}]))
    assert record.affected == (
        Affected(
            "nvd",
            "example",
            "server",
            cpe="cpe:2.3:a:example:server:*:*:*:*:*:*:*:*",
            start_excl="5.213.0",
            end_excl="5.213.1",
        ),
        # Names keep their CPE quoting (the join key); the version is plain text.
        Affected(
            "nvd",
            "example",
            r"lib\+\+",
            cpe=r"cpe:2.3:a:example:Lib\+\+:1.0\+b1:*:*:*:*:*:*:*",
            version="1.0+b1",
        ),
        # A range wins over a version in the criteria. The stored CPE gets a
        # wildcard version, because the matcher reads a version there first.
        Affected("nvd", "e", "y", cpe="cpe:2.3:a:e:y:*:*:*:*:*:*:*:*", end_incl="2.0"),
    )


@pytest.mark.parametrize("bound", [2, None, ["1.0"], "9" * 200, "", "1.0 beta", "1.\ud800"])
def test_unusable_range_bound_skips_the_row(bound: Any) -> None:
    # Dropping the limit would report every version of the product as affected.
    entry = {**match("app"), "versionEndExcluding": bound}
    assert affected_of({"nodes": [node(entry, match("other"))]}) == {"other": False}


def test_vendor_is_lower_cased_and_description_is_english() -> None:
    entry = {**match("x"), "criteria": "cpe:2.3:a:Example:App:1.0:*:*:*:*:*:*:*"}
    descriptions = [{"lang": "es", "value": "Sintetico."}, {"lang": "en", "value": "Synthetic."}]
    record = parsed(item(configurations=[{"nodes": [node(entry)]}], descriptions=descriptions))
    assert [(row.vendor, row.product) for row in record.affected] == [("example", "app")]
    assert record.description == "Synthetic."


def test_unusable_criteria_are_skipped() -> None:
    bad: list[Any] = [
        {**match("a"), "criteria": "cpe:/a:example:old_uri:1.0"},
        {**match("a"), "criteria": 7},
        {**match("a"), "criteria": "cpe:2.3:a:example:*:1.0:*:*:*:*:*:*:*"},
        {**match("a"), "criteria": "cpe:2.3:a:example:" + "x" * 2000 + ":*:*:*:*:*:*:*:*"},
        "not an object",
    ]
    record = parsed(item(configurations=[{"nodes": [node(*bad, match("good"))]}, "junk"]))
    assert [row.product for row in record.affected] == ["good"]


def test_metrics_only_from_nvd_and_primary_preferred() -> None:
    def metric(source: str, kind: str, score: Any, version: str = "3.1") -> dict[str, Any]:
        data = {"version": version, "vectorString": f"V/{kind}", "baseScore": score}
        return {"source": source, "type": kind, "cvssData": {**data, "baseSeverity": "HIGH"}}

    metrics = {
        "cvssMetricV31": [
            metric("cna@example.com", "Primary", 9.9),  # Primary, but not NVD's
            metric("nvd@nist.gov", "Secondary", 7.0),
            metric("nvd@nist.gov", "Primary", 7.5),
        ],
        "cvssMetricV40": [metric("nvd@nist.gov", "Secondary", 8, "4.0")],
        "cvssMetricV30": [
            metric("nvd@nist.gov", "Primary", "9.8", "3.0"),
            metric("nvd@nist.gov", "Primary", True, "3.0"),
            metric("nvd@nist.gov", "Primary", 11.0, "3.0"),
            metric("nvd@nist.gov", "Primary", 5.0, "5.0"),
            {"source": "nvd@nist.gov", "type": "Primary"},
        ],
        "ssvcV203": [{"source": "nvd@nist.gov", "ssvcData": {"version": "2.0.3"}}],
        "somethingNew": "not a list",
    }
    assert parsed(item(metrics=metrics)).metrics == (
        Metric("nvd", "3.1", "V/Primary", 7.5, "high"),
        Metric("nvd", "4.0", "V/Secondary", 8.0, "high"),
    )


def test_references_http_only() -> None:
    references = [
        {"url": "https://example.com/a"},
        {"url": "javascript:alert(1)"},
        {"url": "ftp://example.com/b"},
        {"url": "https://example.com/with space"},
        {"url": "https://example.com/a", "source": "again"},
        {"url": None},
        {"url": "http://example.com/c"},
    ]
    assert parsed(item(references=references)).references == (
        ("nvd", "https://example.com/a"),
        ("nvd", "http://example.com/c"),
    )


def test_rejected_record_is_a_tombstone() -> None:
    # Hand-made after the shape the document describes; no recorded sample exists.
    rejected = item(
        vulnStatus="Rejected",
        descriptions=[{"lang": "en", "value": "Rejected reason: not a vulnerability."}],
        metrics={"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary"}]},
        references=[{"url": "https://example.com/a"}],
        configurations=[{"nodes": [node(match("app"))]}],
    )
    assert parsed(rejected) == CveRecord(
        "CVE-2026-0001",
        state="REJECTED",
        published="2026-11-01T08:00:00.000Z",
        modified="2026-11-30T10:00:00.000Z",
        nvd_status="Rejected",
    )


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        "text",
        {},
        {"cve": []},
        {"cve": {}},
        {"cve": {"id": 5}},
        {"cve": {"id": "CVE-2026-1"}},
        {"cve": {"id": "CVE-2026-0001\n"}},
        {"cve": {"id": "GHSA-5gr7-4h6h-98w4"}},
    ],
)
def test_record_without_a_cve_id_is_refused(bad: Any) -> None:
    assert parse_cve(bad) is None


def test_malformed_fields_are_tolerated() -> None:
    broken = {
        "cve": {
            "id": "CVE-2026-0002",
            "published": "yesterday",
            "lastModified": 5,
            "vulnStatus": ["Analyzed"],
            "descriptions": "none",
            "metrics": [],
            "weaknesses": [{"source": "nvd@nist.gov", "description": [{"value": 1}, "x"]}],
            "configurations": {"nodes": []},
            "references": [1, {"url": 2}],
        }
    }
    assert parsed(broken) == CveRecord("CVE-2026-0002")
    unknown_status = parsed(item(vulnStatus="Something New"))
    assert unknown_status.nvd_status == "Something New"  # stored, not refused


# -- the streaming parser --------------------------------------------------------


def feed_text(items: list[Any]) -> str:
    """A feed laid out as the document describes the real ones: pretty-printed, CRLF,
    " : " separators, and an envelope timestamp in US Eastern time with 7 digits."""
    envelope = {
        "resultsPerPage": len(items),
        "startIndex": 0,
        "totalResults": len(items),
        "format": "NVD_CVE",
        "version": "2.0",
        "timestamp": "2026-12-02T03:00:05.1234567",
        "vulnerabilities": items,
    }
    return json.dumps(envelope, indent=2, separators=(",", " : ")).replace("\n", "\r\n")


@pytest.mark.parametrize("chunk", [1, 7, 64, 1024 * 1024])
def test_stream_parser_in_small_chunks(chunk: int) -> None:
    # "é" and "]" inside strings must not confuse the element boundaries.
    items = [item(n, descriptions=[{"lang": "en", "value": f"é ] }} [ {n}"}]) for n in range(1, 6)]
    assert list(iter_vulnerabilities(io.StringIO(feed_text(items)), chunk)) == items
    assert list(iter_vulnerabilities(io.StringIO(json.dumps({"vulnerabilities": []})), chunk)) == []


def test_stream_parser_keeps_only_one_element_in_the_buffer() -> None:
    padding = [{"lang": "en", "value": "x" * 2000}]
    stream = io.StringIO(feed_text([item(n, descriptions=padding) for n in range(1, 400)]))
    size = len(stream.getvalue())
    assert size > 800_000
    tracemalloc.start()
    try:
        assert sum(1 for _ in iter_vulnerabilities(stream, 256)) == 399
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < size // 10  # a parser that keeps what it has read peaks above ``size``


@pytest.mark.parametrize(
    "text",
    [
        "",
        '{"format" : "NVD_CVE"}',
        " " * 10_000 + '{"vulnerabilities" : []}',  # not at the start of the file
        '{"vulnerabilities" : [ {"cve" : {"id" : "CVE-2026-0001"}}, {"cve" : ',
        '{"vulnerabilities" : [ {"cve" : 1} ',
        '{"vulnerabilities" : [ {"cve" : !!} ]}',
    ],
)
def test_stream_parser_refuses_a_broken_feed(text: str) -> None:
    with pytest.raises(ValueError):
        list(iter_vulnerabilities(io.StringIO(text), 16))


def test_stream_parser_caps_one_element(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nvd, "MAX_ITEM_CHARS", 200)
    text = feed_text([item(1, descriptions=[{"lang": "en", "value": "x" * 5000}])])
    with pytest.raises(ValueError, match="too large"):
        list(iter_vulnerabilities(io.StringIO(text), 64))


# -- .meta ----------------------------------------------------------------------


def test_recorded_meta_file() -> None:
    recorded = (FIXTURES / "feed_nvdcve-2.0-modified.meta").read_bytes()
    for body in (recorded, recorded.replace(b"\n", b"\r\n")):  # the server sends CRLF
        meta = parse_meta(body)
        assert meta.built.isoformat() == "2026-12-02T06:00:06-05:00"  # Eastern, not UTC
        assert meta.size == 57629599
        assert meta.sha256 == "f157afd79c153af3e5bb7b52ca9fbddb27e4471362af925c40a9a754fb1c44b1"


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<html>Sorry, you have been blocked</html>",
        b"lastModifiedDate:2026-12-02T06:00:06-05:00\nsize:10\n",
        b"lastModifiedDate:2026-12-02T06:00:06\nsize:10\nsha256:" + b"A" * 64,  # no offset
        b"lastModifiedDate:2026-12-02T06:00:06-05:00\nsize:-1\nsha256:" + b"A" * 64,
        b"lastModifiedDate:2026-12-02T06:00:06-05:00\nsize:99999999999999\nsha256:" + b"A" * 64,
        b"lastModifiedDate:2026-12-02T06:00:06-05:00\nsize:10\nsha256:" + b"G" * 64,
        b"lastModifiedDate:soon\nsize:10\nsha256:" + b"A" * 64,
    ],
)
def test_bad_meta_is_refused(body: bytes) -> None:
    with pytest.raises((KeyError, ValueError)):
        parse_meta(body)


def test_file_of_another_size_than_the_meta_is_not_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = b"\0" * (3 * 1024 * 1024)
    path = tmp_path / "feed.json.gz"
    path.write_bytes(gzip.compress(raw))
    built = parse_meta(f"lastModifiedDate:{BUILT}\nsize:1\nsha256:{'a' * 64}".encode()).built
    sha256 = hashlib.sha256(raw).hexdigest()
    assert nvd._verified(path, nvd.FeedMeta(built, len(raw), sha256))
    assert not nvd._verified(path, nvd.FeedMeta(built, len(raw) + 1, sha256))

    # A file larger than announced is given up on at once, not inflated to the end.
    hashed: list[int] = []
    real = hashlib.sha256

    class Spy:
        def __init__(self) -> None:
            self._digest = real()

        def update(self, block: bytes) -> None:
            hashed.append(len(block))
            self._digest.update(block)

        def hexdigest(self) -> str:
            return self._digest.hexdigest()

    monkeypatch.setattr(hashlib, "sha256", Spy)
    small = 1024 * 1024 + 5
    assert not nvd._verified(path, nvd.FeedMeta(built, small, sha256))
    assert 0 < sum(hashed) <= small


# -- sync -----------------------------------------------------------------------

BUILT = "2026-12-02T06:00:06-05:00"
YEARS = [str(year) for year in range(2002, 2027)]
Routes = dict[str, bytes | tuple[int, dict[str, str], bytes]]


def serve(routes: Routes, feed: str, items: list[Any], built: str = BUILT) -> None:
    """Add one feed (.meta and .json.gz) to ``routes``."""
    raw = feed_text(items).encode()
    digest = hashlib.sha256(raw).hexdigest().upper()  # upper case, as in the CVE feed metas
    lines = [f"lastModifiedDate:{built}", f"size:{len(raw)}", "zipSize:1", "gzSize:1"]
    meta = "\r\n".join([*lines, f"sha256:{digest}", ""])
    routes[f"{FEED_BASE}{feed}.meta"] = meta.encode()
    routes[f"{FEED_BASE}{feed}.json.gz"] = gzip.compress(raw)


def all_feeds() -> Routes:
    """Every year feed empty except 2026 (two records), and an empty modified feed."""
    routes: Routes = {}
    for year in YEARS:
        serve(routes, year, [item(1), item(2)] if year == "2026" else [])
    serve(routes, "modified", [])
    return routes


def run(db: VulnDb, routes: Routes, tmp_path: Path) -> tuple[Any, FakeSyncClient, list[str]]:
    client = FakeSyncClient(routes)
    lines: list[str] = []
    pauses: list[float] = []
    source = NvdSource(api_key="SECRET-KEY-VALUE", sleep=pauses.append)
    result = source.sync(client, db, tmp_path / "cache", lines.append)
    assert len(pauses) == len(client.requests) - 1  # a pause between requests, never a real sleep
    assert all(headers == {} for _, headers in client.requests)  # the key is never sent
    return result, client, lines


def downloads(client: FakeSyncClient) -> list[str]:
    return [
        url.removeprefix(FEED_BASE).removesuffix(".json.gz")
        for url, _ in client.requests
        if url.endswith(".json.gz")
    ]


@pytest.fixture
def db(tmp_path: Path) -> Any:
    with VulnDb(tmp_path / "vulndb.sqlite") as database:
        yield database


def test_first_sync_loads_every_year_feed(db: VulnDb, tmp_path: Path) -> None:
    result, client, lines = run(db, all_feeds(), tmp_path)
    assert (result.source, result.changed, result.records) == ("nvd", True, 2)
    assert downloads(client) == ["modified", *YEARS]
    assert len(client.requests) == 52  # 26 .meta + 26 files
    assert {url.split("/")[2] for url, _ in client.requests} == {"nvd.nist.gov"}
    record = db.cve("CVE-2026-0001")
    assert record is not None and record.nvd_status == "Analyzed"
    assert record.description == "Synthetic 1."
    state = db.sync_state("nvd")
    assert set(state.cursor) == {"modified", "covered_until", "reader", *YEARS}
    assert db.outdated_sources() == ()
    assert state.cursor["covered_until"] == BUILT  # from the .meta, never from the envelope
    assert all(len(state.cursor[feed]) == 64 for feed in ("modified", *YEARS))
    assert state.records == 2 and state.last_success
    assert "nvdcve-2.0-2026: 2 record(s)" in lines
    assert "SECRET-KEY-VALUE" not in repr(
        (lines, result, state, vars(NvdSource("SECRET-KEY-VALUE")))
    )


def test_unchanged_feeds_are_skipped(db: VulnDb, tmp_path: Path) -> None:
    routes = all_feeds()
    run(db, routes, tmp_path)
    result, client, lines = run(db, routes, tmp_path)
    assert (result.changed, result.records) == (False, 0)
    assert [url for url, _ in client.requests] == [f"{FEED_BASE}modified.meta"]
    assert lines == ["nvdcve-2.0-modified: unchanged"]
    assert db.sync_state("nvd").records == 2  # the count of the last sync that wrote something


def test_modified_feed_update(db: VulnDb, tmp_path: Path) -> None:
    routes = all_feeds()
    run(db, routes, tmp_path)
    configurations = [{"nodes": [node(match("app", versionEndExcluding="2.0"))]}]
    changed = item(
        2, "2026-12-03T09:00:00.000", vulnStatus="Modified", configurations=configurations
    )
    # Six days later: inside the window the modified feed covers.
    serve(routes, "modified", [changed, item(3), "junk"], built="2026-12-08T04:00:00-05:00")
    result, client, _ = run(db, routes, tmp_path)
    assert (result.changed, result.records) == (True, 2)
    assert downloads(client) == ["modified"] and len(client.requests) == 2
    assert "1 malformed record(s) skipped" in result.detail
    record = db.cve("CVE-2026-0002")
    assert record is not None and record.nvd_status == "Modified"
    assert [row.end_excl for _, row in db.affected_for("example", "app")] == ["2.0"]
    assert db.cve("CVE-2026-0003") is not None
    assert db.sync_state("nvd").cursor["covered_until"] == "2026-12-08T04:00:00-05:00"


def test_long_gap_falls_back_to_the_year_feeds(db: VulnDb, tmp_path: Path) -> None:
    routes = all_feeds()
    run(db, routes, tmp_path)
    # Eight days later the modified feed no longer reaches back to the last sync.
    serve(routes, "modified", [item(9)], built="2026-12-10T08:00:00-05:00")
    serve(routes, "2026", [item(1), item(2), item(5)], built="2026-12-10T03:00:00-05:00")
    result, client, lines = run(db, routes, tmp_path)
    assert downloads(client) == ["modified", "2026"]  # the other 24 years: .meta only
    assert len(client.requests) == 28
    assert lines.count("nvdcve-2.0-2003: unchanged") == 1
    assert result.records == 4
    assert db.cve("CVE-2026-0005") is not None and db.cve("CVE-2026-0009") is not None


def test_modified_feed_window_boundary(db: VulnDb, tmp_path: Path) -> None:
    routes = all_feeds()
    run(db, routes, tmp_path)  # covered until 2026-12-02T06:00:06-05:00
    serve(routes, "modified", [item(3)], built="2026-12-09T06:00:06-05:00")  # 7 days exactly
    _, client, _ = run(db, routes, tmp_path)
    assert len(client.requests) == 2
    cursor = {**db.sync_state("nvd").cursor, "covered_until": BUILT}
    db.set_sync_state("nvd", cursor=cursor, records=3)
    serve(routes, "modified", [item(4)], built="2026-12-09T06:00:07-05:00")  # one second more
    _, client, _ = run(db, routes, tmp_path)
    assert len(client.requests) == 27  # the modified feed and the 25 year .meta files


def test_year_feed_that_was_synced_before_must_still_exist(db: VulnDb, tmp_path: Path) -> None:
    routes = all_feeds()
    run(db, routes, tmp_path)
    before = db.sync_state("nvd")
    serve(routes, "modified", [item(9)], built="2026-12-10T08:00:00-05:00")
    del routes[f"{FEED_BASE}2026.meta"]  # "not published yet" cannot be true any more
    with pytest.raises(SourceError, match=r"HTTP 404 for nvdcve-2.0-2026\.meta"):
        run(db, routes, tmp_path)
    assert db.sync_state("nvd") == before and db.cve("CVE-2026-0009") is None


def synced_by_an_older_reader(db: VulnDb) -> None:
    """The stored records and their cursor as a Sussus without readers left them."""
    state = db.sync_state("nvd")
    cursor = {key: value for key, value in state.cursor.items() if key != "reader"}
    with db.transaction():
        db._db.execute("UPDATE affected SET platforms = ''")
        db.set_sync_state("nvd", cursor=cursor, records=state.records)
    assert db.outdated_sources() == ("nvd",)


def test_records_of_another_reader_are_read_again_in_full(db: VulnDb, tmp_path: Path) -> None:
    routes = all_feeds()
    joined = {"operator": "AND", "nodes": [node(match("app")), node(system("a:b"))]}
    serve(routes, "2002", [item(7, configurations=[joined])])
    run(db, routes, tmp_path)
    synced_by_an_older_reader(db)
    assert [row.platforms for _, row in db.affected_for("example", "app")] == [""]

    # Every feed is what it was: only the reader is another.
    result, client, lines = run(db, routes, tmp_path)
    assert (result.changed, result.records) == (True, 3)
    assert downloads(client) == [] and len(client.requests) == 26  # verified copies are used
    assert (
        "read by another version of Sussus" in lines[0] and "every feed is read again" in lines[0]
    )
    assert not [line for line in lines if line.endswith("unchanged")]
    assert [row.platforms for _, row in db.affected_for("example", "app")] == ["a:b"]
    assert db.outdated_sources() == ()
    assert run(db, routes, tmp_path)[0].changed is False  # once


def test_a_failed_new_reading_keeps_the_old_records_and_their_reader(
    db: VulnDb, tmp_path: Path
) -> None:
    routes = all_feeds()
    run(db, routes, tmp_path)
    synced_by_an_older_reader(db)
    before = db.sync_state("nvd")
    # This year's feed was read before: its records would stay as the old reader left them.
    del routes[f"{FEED_BASE}2026.meta"]
    with pytest.raises(SourceError, match=r"HTTP 404 for nvdcve-2.0-2026\.meta"):
        run(db, routes, tmp_path)
    feed_from_text(routes, "2026", feed_text([item(1), item(2)])[:-200])
    with pytest.raises(SourceError, match=r"nvdcve-2.0-2026\.json\.gz"):
        run(db, routes, tmp_path)
    assert db.sync_state("nvd") == before and db.outdated_sources() == ("nvd",)
    assert db.cve("CVE-2026-0001") is not None


def feed_from_text(routes: Routes, feed: str, text: str, built: str = BUILT) -> None:
    """Like ``serve``, for a feed whose text ``json.dumps`` cannot produce."""
    raw = text.encode()
    meta = f"lastModifiedDate:{built}\nsize:{len(raw)}\nsha256:{hashlib.sha256(raw).hexdigest()}\n"
    routes[f"{FEED_BASE}{feed}.meta"] = meta.encode()
    routes[f"{FEED_BASE}{feed}.json.gz"] = gzip.compress(raw)


def test_records_that_cannot_be_stored_as_given_do_not_fail_the_sync(
    db: VulnDb, tmp_path: Path
) -> None:
    # Valid JSON, but a lone surrogate cannot be written to the database.
    data = {"version": "3.1", "vectorString": "CVSS:3.1/\ud800", "baseScore": 5.0}
    bad_metric = {
        "cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": data}]
    }
    bad_bound = [{"nodes": [node(match("app", versionEndExcluding="2.\ud800"), match("lib"))]}]
    items = [
        item(1),
        item(2, descriptions=[{"lang": "en", "value": "bad \ud800 text"}]),
        item(3, metrics=bad_metric),
        item(4, configurations=bad_bound),
        item(5, x="BIG"),
        item(6),
    ]
    routes = all_feeds()
    text = feed_text(items)
    assert text.count("\\ud800") == 3
    # More digits than int() accepts.
    feed_from_text(routes, "modified", text.replace('"BIG"', "9" * 5000))
    run(db, routes, tmp_path)
    records = [db.cve(f"CVE-2026-000{n}") for n in range(1, 7)]
    assert all(record is not None for record in records)
    assert records[1] is not None and records[1].description == "bad ? text"
    assert records[2] is not None and records[2].metrics == ()
    assert [row.product for _, row in db.affected_for("example", "lib")] == ["lib"]
    assert db.affected_for("example", "app") == []


def test_record_nested_too_deep_for_json_aborts_and_rolls_back(db: VulnDb, tmp_path: Path) -> None:
    # The end of such an element cannot be found, so the feed cannot be read past it.
    routes = all_feeds()
    run(db, routes, tmp_path)
    before = db.sync_state("nvd")
    text = feed_text([item(2, vulnStatus="Modified"), item(3, x="DEEP"), item(4)])
    deep = "[" * 100_000 + "]" * 100_000
    feed_from_text(routes, "modified", text.replace('"DEEP"', deep), "2026-12-03T06:00:00-05:00")
    with pytest.raises(SourceError, match="recursion"):
        run(db, routes, tmp_path)
    record = db.cve("CVE-2026-0002")
    assert record is not None and record.nvd_status == "Analyzed"
    assert db.sync_state("nvd") == before


def test_cache_file_is_named_after_the_build(db: VulnDb, tmp_path: Path) -> None:
    # A part left by an interrupted download of an older build must not be
    # continued into the new one: SyncClient.download() would splice the two.
    cache = tmp_path / "cache"
    cache.mkdir()
    stale = [cache / f"nvdcve-2.0-modified-{'0' * 12}.json.gz{end}" for end in ("", ".part")]
    for path in stale:
        path.write_bytes(b"half of an older build")
    other_feed = cache / f"nvdcve-2.0-2025-{'0' * 12}.json.gz.part"
    other_feed.write_bytes(b"")
    run(db, all_feeds(), tmp_path)
    sha256 = db.sync_state("nvd").cursor["modified"]
    assert [p.name for p in cache.glob("nvdcve-2.0-modified-*")] == [
        f"nvdcve-2.0-modified-{sha256[:12]}.json.gz"
    ]
    assert not other_feed.exists()
    assert len(list(cache.iterdir())) == 26  # one file per feed, however often it is rebuilt


def test_year_feed_does_not_replace_a_newer_modified_record(db: VulnDb, tmp_path: Path) -> None:
    routes = all_feeds()
    serve(routes, "2026", [item(1, vulnStatus="Received"), item(2)])
    serve(routes, "modified", [item(1, "2026-12-02T10:00:00.000", vulnStatus="Analyzed")])
    result, _, _ = run(db, routes, tmp_path)
    record = db.cve("CVE-2026-0001")
    assert record is not None and record.nvd_status == "Analyzed"
    assert result.records == 2  # CVE-2026-0001 once, CVE-2026-0002 once


def test_sha256_mismatch_is_refused_and_previous_data_kept(db: VulnDb, tmp_path: Path) -> None:
    routes = all_feeds()
    run(db, routes, tmp_path)
    before = db.sync_state("nvd")
    serve(routes, "modified", [item(2, vulnStatus="Modified")], built="2026-12-03T06:00:00-05:00")
    # The file on the server is not the one the .meta describes.
    routes[f"{FEED_BASE}modified.json.gz"] = gzip.compress(feed_text([item(666)]).encode())
    with pytest.raises(SourceError, match="does not match the sha256"):
        run(db, routes, tmp_path)
    assert db.cve("CVE-2026-0666") is None
    record = db.cve("CVE-2026-0002")
    assert record is not None and record.nvd_status == "Analyzed"
    assert db.sync_state("nvd") == before
    # Not kept as verified (and the file of the first sync was another build).
    assert list((tmp_path / "cache").glob("nvdcve-2.0-modified-*")) == []


def test_truncated_gzip_is_refused(db: VulnDb, tmp_path: Path) -> None:
    routes = all_feeds()
    whole = routes[f"{FEED_BASE}2026.json.gz"]
    assert isinstance(whole, bytes)
    routes[f"{FEED_BASE}2026.json.gz"] = whole[: len(whole) // 2]
    with pytest.raises(SourceError, match=r"nvdcve-2\.0-2026\.json\.gz does not match"):
        run(db, routes, tmp_path)
    # Nothing was written, although the feeds before 2026 were fine.
    assert db.sync_state("nvd").last_success == ""
    assert db.counts()["cve"] == 0


def test_failed_first_sync_reuses_verified_downloads(db: VulnDb, tmp_path: Path) -> None:
    routes = all_feeds()
    good = routes.pop(f"{FEED_BASE}2026.json.gz")
    with pytest.raises(SourceError, match="HTTP 404"):
        run(db, routes, tmp_path)
    routes[f"{FEED_BASE}2026.json.gz"] = good
    result, client, _ = run(db, routes, tmp_path)
    assert downloads(client) == ["2026"]  # the 25 verified files in the cache were used again
    assert result.records == 2


def test_failure_while_writing_leaves_previous_data_intact(
    db: VulnDb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    routes = all_feeds()
    run(db, routes, tmp_path)
    before = db.sync_state("nvd")
    serve(
        routes,
        "modified",
        [item(2, vulnStatus="Modified"), item(3)],
        built="2026-12-03T06:00:00-05:00",
    )
    real = nvd.parse_cve

    def failing(entry: Any) -> CveRecord | None:
        if entry["cve"]["id"] == "CVE-2026-0003":
            raise ValueError("boom")  # after CVE-2026-0002 has been written
        return real(entry)

    monkeypatch.setattr(nvd, "parse_cve", failing)
    with pytest.raises(SourceError, match="boom"):
        run(db, routes, tmp_path)
    record = db.cve("CVE-2026-0002")
    assert record is not None and record.nvd_status == "Analyzed"  # rolled back
    assert db.sync_state("nvd") == before


def test_feed_that_is_not_json_inside_is_refused(db: VulnDb, tmp_path: Path) -> None:
    routes = all_feeds()
    raw = b'{"vulnerabilities" : [ {"cve" : '
    routes[f"{FEED_BASE}2026.json.gz"] = gzip.compress(raw)
    routes[f"{FEED_BASE}2026.meta"] = (
        f"lastModifiedDate:{BUILT}\nsize:{len(raw)}\nsha256:{hashlib.sha256(raw).hexdigest()}\n"
    ).encode()
    with pytest.raises(SourceError, match="ends inside the vulnerabilities array"):
        run(db, routes, tmp_path)
    assert db.counts()["cve"] == 0


def test_meta_errors(db: VulnDb, tmp_path: Path) -> None:
    routes = all_feeds()
    # The block page the document records is 5,658 bytes: larger than a .meta.
    blocked = b"<html>Sorry, you have been blocked" + b" " * 5617 + b"</html>"
    assert len(blocked) == 5658
    routes[f"{FEED_BASE}modified.meta"] = (403, {}, blocked)
    with pytest.raises(SourceError, match=r"HTTP 403 for nvdcve-2.0-modified\.meta"):
        run(db, routes, tmp_path)
    routes[f"{FEED_BASE}modified.meta"] = b"<html>hello</html>"
    with pytest.raises(SourceError, match="not as documented"):
        run(db, routes, tmp_path)
    # The year in the .meta decides how many feeds are requested.
    serve(routes, "modified", [], built="9999-01-01T00:00:00-05:00")
    with pytest.raises(SourceError, match="implausible date"):
        run(db, routes, tmp_path)
    routes = all_feeds()
    del routes[f"{FEED_BASE}2010.meta"]
    with pytest.raises(SourceError, match=r"HTTP 404 for nvdcve-2.0-2010\.meta"):
        run(db, routes, tmp_path)


def test_newest_year_feed_may_not_exist_yet(db: VulnDb, tmp_path: Path) -> None:
    routes = all_feeds()
    del routes[f"{FEED_BASE}2026.meta"]
    result, _, lines = run(db, routes, tmp_path)
    assert "nvdcve-2.0-2026: not published yet" in lines
    assert result.records == 0 and "2026" not in db.sync_state("nvd").cursor


def test_source_contract() -> None:
    source = NvdSource()
    assert source.name == "nvd"
    assert source.attribution == (
        "This product uses the NVD API but is not endorsed or certified by the NVD."
    )
