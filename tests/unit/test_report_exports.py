"""JSON and CSV report writers."""

from __future__ import annotations

import csv
import dataclasses
import hashlib
import io
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    CheckRun,
    Confidence,
    CvssMetric,
    Evidence,
    Finding,
    Severity,
)
from sussus.plugins.api import AppliesTo, LocalizedText, PluginMeta
from sussus.report.exports import CSV_HEADER, guard_cell, report_to_dict, to_csv, to_json
from sussus.report.model import ReportData, build_report
from sussus.store.db import EngagementStore

EXAMPLE = Path(__file__).parents[2] / "examples" / "engagement.example.yaml"
NOW = datetime(2026, 12, 6, 8, 0, tzinfo=UTC)
SEEN = datetime(2026, 12, 5, 19, 0, tzinfo=UTC)
_FORMULA_CHARS = set("=+-@\uff1d\uff0b\uff0d\uff20")

PLUGIN = PluginMeta(
    id="ftp-anonymous",
    name="Anonymous FTP login",
    category="service",
    severity=Severity.INFO,
    description="The FTP server accepts anonymous logins.",
    remediation="Disable anonymous FTP unless it is needed.",
    applies_to=AppliesTo(services=("ftp",)),
    translations={
        "nb": LocalizedText(
            name="Anonym FTP-pålogging på åpen tjeneste",
            description="FTP-tjeneren godtar anonym pålogging, også for æøå.",
            remediation="Slå av anonym FTP hvis den ikke trengs (æøå).",
        )
    },
)


def _finding(
    plugin_id: str,
    severity: Severity,
    *,
    port: int = 80,
    title: str = "A finding",
    hostname: str | None = None,
    evidence: str = "seen",
    cvss: tuple[CvssMetric, ...] = (),
    kev: bool = False,
    epss: float | None = None,
    confidence: Confidence = Confidence.CONFIRMED,
    host: str = "10.20.0.5",
) -> Finding:
    return Finding(
        id=Finding.new_id(host, "tcp", port, plugin_id),
        host=host,
        hostname=hostname,
        port=port,
        plugin_id=plugin_id,
        title=title,
        severity=severity,
        severity_source="plugin",
        cvss=cvss,
        kev=kev,
        epss=epss,
        confidence=confidence,
        evidence=Evidence(summary=evidence),
        first_seen=SEEN,
        last_seen=SEEN,
    )


FINDINGS = [
    _finding("low-thing", Severity.LOW, port=21, title="=cmd|' /C calc'!A0"),
    _finding(
        "kev-thing",
        Severity.CRITICAL,
        port=443,
        title="Known exploited",
        cvss=(
            CvssMetric(version="3.1", vector="CVSS:3.1/AV:N/AC:H", base_score=7.5, source="cna:x"),
            CvssMetric(version="3.1", vector="CVSS:3.1/AV:N/AC:L", base_score=9.8, source="nvd"),
        ),
        kev=True,
        epss=0.97,
        hostname="@evil.example",
    ),
    _finding(
        "high-thing",
        Severity.HIGH,
        port=8080,
        title="+1 plus",
        evidence="-2 minus",
        cvss=(CvssMetric(version="3.1", vector="CVSS:3.1/X", base_score=7.5, source="nvd"),),
    ),
    _finding("unrated-thing", Severity.UNRATED, port=8443, title="\tTabbed", evidence=" =1+1"),
    _finding("medium-thing", Severity.MEDIUM, port=25, title="\uff1dSUM(1)", evidence="\r=x"),
    _finding("ftp-anonymous", Severity.INFO, port=21, title="Anonymous FTP"),
]


@pytest.fixture
def store(tmp_path: Path) -> Iterator[EngagementStore]:
    opened = EngagementStore(tmp_path / "eng.sqlite")
    yield opened
    opened.close()


def _full_report(store: EngagementStore) -> ReportData:
    raw = EXAMPLE.read_bytes()
    scan_id = store.create_scan(
        engagement_id="ACME-2026-014",
        engagement_sha256=hashlib.sha256(raw).hexdigest(),
        operator="ola",
        engine="nmap",
    )
    store.update_scan_info(
        scan_id,
        engagement_yaml=raw.decode("utf-8"),
        engagement_sha256=hashlib.sha256(raw).hexdigest(),
        ports="top-1000",
        sussus_version="0.5.0",
        checks_enabled=True,
        checks=[{"id": "ftp-anonymous", "name": "Anonymous FTP login"}],
        engine="Nmap 7.95",
        notes=["a note"],
        vulndb=[{"source": "kev", "last_success": "2026-12-01T00:00:00+00:00", "records": 3}],
        vulndb_stale=[],
    )
    store.save_host(
        scan_id,
        Host(address="10.20.0.5", hostnames=("web.acme.example",), services=(Service(port=80),)),
    )
    store.save_host(scan_id, Host(address="10.20.0.6"))
    store.save_findings(scan_id, FINDINGS)
    store.save_check_runs(
        scan_id,
        [CheckRun(host="10.20.0.5", port=21, plugin_id="ftp-anonymous", status="ran")],
    )
    store.add_tasks(scan_id, [("10.20.0.5", "discovery", ""), ("10.20.0.6", "discovery", "")])
    store.mark_task(scan_id, "10.20.0.5", "discovery", "", "done")
    store.set_scan_status(scan_id, "completed")
    return build_report(store, scan_id, lang="nb", plugins={PLUGIN.id: PLUGIN}, now=NOW)


def _bare_report(store: EngagementStore) -> ReportData:
    """A scan made before schema 2: no scan info, no engagement copy."""
    scan_id = store.create_scan(
        engagement_id="OLD", engagement_sha256="ab" * 32, operator="kari", engine="connect"
    )
    return build_report(store, scan_id, lang="en", plugins={}, now=NOW)


def _csv_rows(text: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(text, newline="")))


class TestJson:
    def test_round_trip_is_json_native(self, store: EngagementStore) -> None:
        report = _full_report(store)
        assert json.loads(to_json(report)) == report_to_dict(report)

    def test_every_key_present(self, store: EngagementStore) -> None:
        data = report_to_dict(_full_report(store))
        assert list(data) == [
            "format",
            "format_version",
            "generated_at",
            "sussus_version",
            "language",
            "engagement",
            "scan",
            "summary",
            "hosts",
            "action_list",
            "findings",
            "suppressed",
            "programs",
            "since_scan",
            "check_runs",
            "web_targets",
            "incomplete_tasks",
            "ssh_hosts",
        ]
        assert data["format"] == "sussus-report"
        assert data["format_version"] == 1
        assert data["language"] == "nb"
        assert data["generated_at"] == NOW.isoformat()
        assert set(data["engagement"]) == {
            "id",
            "client",
            "agreement_ref",
            "authorized_by",
            "operator_contact",
            "window",
            "scope",
            "sha256",
            "note",
        }
        assert list(data["scan"]) == [
            "id",
            "status",
            "engine",
            "operator",
            "started_at",
            "finished_at",
            "ports",
            "scan_sussus_version",
            "checks_enabled",
            "checks",
            "profile",
            "vulndb",
            "vulndb_stale",
            "vulndb_outdated",
            "notes",
            "scope_changed_on_resume",
            "ssh_not_run",
            "web_reduced",
            "sites_not_asked",
        ]
        assert set(data["summary"]) == {
            "findings",
            "by_severity",
            "kev",
            "hosts_scanned",
            "hosts_with_findings",
            "suppressed",
            "suppressed_by_severity",
        }
        finding = data["findings"][0]
        assert {"priority", "first_seen_any_scan", "report_text", "evidence", "cvss"} <= set(
            finding
        )
        assert set(finding["report_text"]) == {
            "language",
            "name",
            "description",
            "remediation",
            "translated",
        }
        assert set(data["check_runs"][0]) == {
            "host",
            "port",
            "proto",
            "plugin_id",
            "status",
            "detail",
            "site",
            "moved_to",
        }
        assert data["incomplete_tasks"] == [
            {
                "target": "10.20.0.6",
                "stage": "discovery",
                "key": "",
                "status": "pending",
                "detail": "",
            }
        ]

    def test_values(self, store: EngagementStore) -> None:
        report = _full_report(store)
        text = to_json(report)
        data = json.loads(text)
        assert "engagement_yaml" not in text
        eng = data["engagement"]
        assert eng["id"] == "ACME-2026-014"
        assert eng["authorized_by"] == {
            "name": "Kari Nordmann",
            "role": "CISO",
            "contact": "kari.nordmann@acme.example",
        }
        assert eng["window"] == {
            "start": "2026-12-05T18:00:00+01:00",
            "end": "2026-12-06T06:00:00+01:00",
        }
        assert eng["scope"] == {
            "include": [
                "10.20.0.0/24",
                "10.20.1.10-10.20.1.20",
                "fd00:20::10",
                "intranet.acme.example",
            ],
            "exclude": ["10.20.0.1", "10.20.0.200-10.20.0.210"],
            "allow_public": False,
        }
        assert eng["note"] == ""
        scan = data["scan"]
        assert scan["engine"] == "Nmap 7.95"
        assert scan["ports"] == "top-1000"
        assert scan["scan_sussus_version"] == "0.5.0"
        assert scan["checks_enabled"] is True
        assert scan["scope_changed_on_resume"] is None
        assert scan["status"] == "completed"
        summary = data["summary"]
        assert summary["findings"] == 6
        assert summary["by_severity"] == {
            "critical": 1,
            "high": 1,
            "medium": 1,
            "low": 1,
            "info": 1,
            "unrated": 1,
        }
        assert summary["kev"] == 1
        assert summary["hosts_scanned"] == 2
        assert summary["hosts_with_findings"] == 1
        hosts = {h["address"]: h for h in data["hosts"]}
        assert hosts["10.20.0.6"]["finding_ids"] == []
        assert hosts["10.20.0.5"]["finding_ids"] == [f["id"] for f in data["findings"]]
        assert hosts["10.20.0.5"]["hostnames"] == ["web.acme.example"]
        first = data["findings"][0]
        assert first["plugin_id"] == "kev-thing"
        assert first["priority"] == pytest.approx(99.9)  # KEV, confirmed: 95 + 5 * 0.98
        assert first["first_seen_any_scan"] == SEEN.isoformat()
        ftp = next(f for f in data["findings"] if f["plugin_id"] == "ftp-anonymous")
        assert ftp["report_text"]["name"] == "Anonym FTP-pålogging på åpen tjeneste"
        assert ftp["report_text"]["translated"] is True
        assert ftp["report_text"]["language"] == "nb"
        unrated = next(f for f in data["findings"] if f["plugin_id"] == "unrated-thing")
        assert unrated["priority"] is None
        # Unicode is written as is, not as \u escapes.
        assert "æøå" in text

    def test_missing_info_and_no_engagement(self, store: EngagementStore) -> None:
        report = _bare_report(store)
        assert report.engagement is None
        data = json.loads(to_json(report))
        assert data["engagement"] == {
            "sha256": "ab" * 32,
            "note": "no copy of the engagement file is stored with this scan",
        }
        scan = data["scan"]
        assert scan["engine"] == "connect"
        for key in (
            "ports",
            "scan_sussus_version",
            "checks_enabled",
            "checks",
            "vulndb",
            "vulndb_stale",
            "vulndb_outdated",
            "notes",
            "scope_changed_on_resume",
            "ssh_not_run",
            "web_reduced",
        ):
            assert scan[key] is None, key
        assert data["findings"] == []
        assert data["hosts"] == []
        assert data["summary"]["hosts_with_findings"] == 0


class TestCsv:
    def test_header_and_priority_order(self, store: EngagementStore) -> None:
        report = _full_report(store)
        text = to_csv(report)
        assert text.startswith(",".join(CSV_HEADER) + "\r\n")
        rows = _csv_rows(text)
        assert tuple(rows[0]) == CSV_HEADER
        body = [dict(zip(CSV_HEADER, row, strict=True)) for row in rows[1:]]
        assert [r["finding_id"] for r in body] == [rf.finding.id for rf in report.findings]
        assert [r["plugin_id"] for r in body][:3] == ["kev-thing", "high-thing", "unrated-thing"]
        kev = body[0]
        assert kev["priority"] == "99.9"
        assert kev["kev"] == "true"
        assert kev["epss"] == "0.97"
        assert kev["port"] == "443"
        assert kev["cvss_score"] == "9.8"
        assert kev["cvss_vector"] == "CVSS:3.1/AV:N/AC:L"
        unrated = body[2]
        assert unrated["priority"] == ""
        assert unrated["kev"] == "false"
        assert unrated["epss"] == ""
        assert unrated["cvss_score"] == ""
        assert unrated["cvss_vector"] == ""
        assert unrated["hostname"] == ""

    def test_localized_text_and_unicode(self, store: EngagementStore) -> None:
        rows = _csv_rows(to_csv(_full_report(store)))
        ftp = next(dict(zip(CSV_HEADER, r, strict=True)) for r in rows if "ftp-anonymous" in r)
        assert ftp["name"] == "Anonym FTP-pålogging på åpen tjeneste"
        assert ftp["remediation"] == "Slå av anonym FTP hvis den ikke trengs (æøå)."
        assert ftp["title"] == "Anonymous FTP"

    def test_formula_injection_is_neutralised(self, store: EngagementStore) -> None:
        rows = _csv_rows(to_csv(_full_report(store)))
        cells = {
            (r[CSV_HEADER.index("plugin_id")], h): v
            for r in rows[1:]
            for h, v in zip(CSV_HEADER, r, strict=True)
        }
        assert cells["low-thing", "title"] == "'=cmd|' /C calc'!A0"
        assert cells["kev-thing", "hostname"] == "'@evil.example"
        assert cells["high-thing", "title"] == "'+1 plus"
        assert cells["high-thing", "evidence_summary"] == "'-2 minus"
        assert cells["unrated-thing", "title"] == "'\tTabbed"
        assert cells["unrated-thing", "evidence_summary"] == "' =1+1"
        assert cells["medium-thing", "title"] == "'\uff1dSUM(1)"
        # The leading CR is guarded, and so is the "=" after it (a new row in Excel).
        assert cells["medium-thing", "evidence_summary"] == "'\r'=x"
        # Nothing that starts with a formula character is left unguarded, also
        # where Excel starts a cell (after ";" or a line break).
        for value in cells.values():
            for part in re.split(r"[;\r\n]", value):
                assert part.lstrip().lstrip('"').lstrip()[:1] not in _FORMULA_CHARS, value

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("=1", "'=1"),
            ("+1", "'+1"),
            ("-1", "'-1"),
            ("@SUM(A1)", "'@SUM(A1)"),
            ("\tx", "'\tx"),
            ("\rx", "'\rx"),
            ("\nx", "'\nx"),
            ("  =1", "'  =1"),
            ("\u3000=1", "'\u3000=1"),
            ("\uff1d1", "'\uff1d1"),
            ("\uff0b1", "'\uff0b1"),
            ("\uff0d1", "'\uff0d1"),
            ("\uff20x", "'\uff20x"),
            (" \uff1d1", "' \uff1d1"),
            ("", ""),
            ("   ", "   "),
            ("a=b", "a=b"),
            ("æøå", "æøå"),
            # Formula characters that start a cell when Excel splits on ";".
            ("x;=1", "x;'=1"),
            ("x; =1", "x; '=1"),
            ('x;"=1', "x;\"'=1"),
            ("x;\uff1d1", "x;'\uff1d1"),
            ("a;b;+1;-2;@x", "a;b;'+1;'-2;'@x"),
            ("a\n=1", "a\n'=1"),
            ("a\r\n=1", "a\r\n'=1"),
            ("a\r@x", "a\r'@x"),
            ("=1;=2", "'=1;'=2"),
            ("a;b", "a;b"),
            ("a\nb", "a\nb"),
            ("a-b;c+d", "a-b;c+d"),
            (-3.5, -3.5),
            (-1, -1),
            (None, None),
        ],
    )
    def test_guard_cell(self, value: str | float | None, expected: str | float | None) -> None:
        assert guard_cell(value) == expected

    @pytest.mark.parametrize(
        "title",
        [
            "Welcome;=cmd|' /C calc'!A0;x",
            "a\n=1",
            "a\r\n+1",
            "a; \t-1",
            'say "hi";=1',
            "x;\uff20y",
            "x\n\n@y",
        ],
    )
    def test_formula_after_semicolon_or_newline_is_neutralised(
        self, store: EngagementStore, title: str
    ) -> None:
        # Excel in a Norwegian locale splits a double-clicked .csv on ";" and
        # starts a row at every line break, quoted or not. Read the file that
        # way: no resulting cell may start with a formula character.
        report = _full_report(store)
        rf = report.findings[0]
        odd = dataclasses.replace(rf, finding=rf.finding.model_copy(update={"title": title}))
        text = to_csv(dataclasses.replace(report, findings=[odd]))
        title_cell = dict(zip(CSV_HEADER, _csv_rows(text)[1], strict=True))["title"]
        assert title_cell == guard_cell(title) != title
        for line in re.split(r"\r\n|\r|\n", text):
            for cell in line.split(";"):
                start = cell.lstrip().lstrip('"').lstrip()[:1]
                assert not start or start not in _FORMULA_CHARS, (line, cell)

    def test_negative_numbers_stay_numbers(self, store: EngagementStore) -> None:
        # Validation forbids negative values; build them anyway to prove that
        # a number cell is never treated as text.
        report = _full_report(store)
        rf = report.findings[0]
        odd = dataclasses.replace(
            rf, priority=-3.5, finding=rf.finding.model_copy(update={"epss": -0.25})
        )
        report = dataclasses.replace(report, findings=[odd])
        row: dict[str, Any] = dict(zip(CSV_HEADER, _csv_rows(to_csv(report))[1], strict=True))
        assert row["priority"] == "-3.5"
        assert row["epss"] == "-0.25"

    def test_nul_in_target_text_is_written(self, store: EngagementStore) -> None:
        report = _full_report(store)
        rf = report.findings[0]
        evidence = rf.finding.evidence.model_copy(update={"summary": "a\x00b"})
        odd = dataclasses.replace(rf, finding=rf.finding.model_copy(update={"evidence": evidence}))
        report = dataclasses.replace(report, findings=[odd])
        row = dict(zip(CSV_HEADER, _csv_rows(to_csv(report))[1], strict=True))
        assert row["evidence_summary"] == "a\x00b"
        assert json.loads(to_json(report))["findings"][0]["evidence"]["summary"] == "a\x00b"

    def test_no_findings_gives_header_only(self, store: EngagementStore) -> None:
        assert to_csv(_bare_report(store)) == ",".join(CSV_HEADER) + "\r\n"

    def test_utf8_sig_file_round_trip(self, store: EngagementStore, tmp_path: Path) -> None:
        text = to_csv(_full_report(store))
        path = tmp_path / "report.csv"
        path.write_text(text, encoding="utf-8-sig", newline="")
        raw = path.read_bytes()
        assert raw.startswith(b"\xef\xbb\xbf")
        assert b"\r\r\n" not in raw
        assert raw.decode("utf-8-sig") == text
