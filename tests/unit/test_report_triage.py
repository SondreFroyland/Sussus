"""A triage decision moves a finding out of the counts, never out of the report."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun, Confidence, Evidence, Finding, Severity
from sussus.report.exports import CSV_HEADER, report_to_dict, to_csv
from sussus.report.html import render_html
from sussus.report.i18n import t
from sussus.report.model import Lang, ReportData, build_report
from sussus.store.db import EngagementStore, TriageRecord

EXAMPLE = Path(__file__).parents[2] / "examples" / "engagement.example.yaml"
NOW = datetime(2026, 12, 6, 8, 0, tzinfo=UTC)
SEEN = datetime(2026, 12, 5, 19, 0, tzinfo=UTC)
CRITICAL_ID = Finding.new_id("10.20.0.5", "tcp", 6379, "redis-no-auth")
LOW_ID = Finding.new_id("10.20.0.5", "tcp", 80, "http-directory-listing")


def _finding(finding_id: str, plugin_id: str, port: int, severity: Severity) -> Finding:
    return Finding(
        id=finding_id,
        host="10.20.0.5",
        port=port,
        plugin_id=plugin_id,
        title=f"{plugin_id} on {port}",
        severity=severity,
        severity_source="plugin",
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary="seen"),
        first_seen=SEEN,
        last_seen=SEEN,
    )


@pytest.fixture
def store(tmp_path: Path) -> Iterator[EngagementStore]:
    opened = EngagementStore(tmp_path / "eng.sqlite")
    raw = EXAMPLE.read_bytes()
    scan = opened.create_scan(
        engagement_id="ACME-2026-014",
        engagement_sha256=hashlib.sha256(raw).hexdigest(),
        operator="ola",
        engine="nmap",
    )
    opened.update_scan_info(
        scan,
        engagement_yaml=raw.decode("utf-8"),
        ports="top-1000",
        checks_enabled=True,
        checks=[],
        vulndb=None,
    )
    opened.save_host(
        scan, Host(address="10.20.0.5", services=(Service(port=80), Service(port=6379)))
    )
    opened.save_findings(
        scan,
        [
            _finding(CRITICAL_ID, "redis-no-auth", 6379, Severity.CRITICAL),
            _finding(LOW_ID, "http-directory-listing", 80, Severity.LOW),
        ],
    )
    opened.save_check_runs(
        scan,
        [
            CheckRun(host="10.20.0.5", port=6379, plugin_id="redis-no-auth", status="ran"),
            CheckRun(host="10.20.0.5", port=80, plugin_id="http-directory-listing", status="ran"),
        ],
    )
    opened.set_scan_status(scan, "completed")
    opened._scan_id = scan  # type: ignore[attr-defined]
    yield opened
    opened.close()


def _accept(store: EngagementStore, finding_id: str, until: str | None) -> TriageRecord:
    record = TriageRecord(
        finding_id=finding_id,
        state="accepted_risk",
        reason="on an isolated network until the rebuild",
        until=until,
        operator="kari",
        decided_at="2026-12-05T09:00:00+00:00",
    )
    store.set_triage(record)
    return record


def _report(store: EngagementStore, lang: Lang = "nb") -> ReportData:
    scan_id: str = store._scan_id  # type: ignore[attr-defined]
    return build_report(store, scan_id, lang=lang, plugins={}, now=NOW)


class TestModel:
    def test_a_held_decision_moves_the_finding_out_of_the_counts(
        self, store: EngagementStore
    ) -> None:
        _accept(store, CRITICAL_ID, "2027-01-31")
        report = _report(store)
        assert [f.finding.id for f in report.findings] == [LOW_ID]
        assert [f.finding.id for f in report.suppressed] == [CRITICAL_ID]
        assert report.count(Severity.CRITICAL) == 0
        assert list(report.triage) == [CRITICAL_ID]  # what a baseline diff marks
        assert report.count_suppressed(Severity.CRITICAL) == 1
        # Nothing is lost: both are still in the report.
        assert len(report.all_findings()) == 2

    def test_a_decision_holds_for_the_names_it_was_made_for(self, store: EngagementStore) -> None:
        # Two servers of one web program can share a finding: accepting one, which stands open
        # on purpose, must not hide the other when it opens.
        record = _accept(store, CRITICAL_ID, None).replace(sites=("a.test",))
        store.set_triage(record)
        assert store.triage() == {CRITICAL_ID: record}
        scan_id: str = store._scan_id  # type: ignore[attr-defined]
        (found,) = [f for f in store.findings(scan_id) if f.id == CRITICAL_ID]
        for sites, open_again in ((("a.test",), False), (("a.test", "b.test"), True)):
            store.save_findings(scan_id, [found.model_copy(update={"sites": sites})])
            assert store.finding_sites(CRITICAL_ID) == sites
            report = _report(store)
            assert (CRITICAL_ID in [f.finding.id for f in report.findings]) == open_again
            assert report.count(Severity.CRITICAL) == open_again
        assert store.clear_triage(CRITICAL_ID) and store.triage() == {}
        store.set_triage(record.replace(sites=()))  # a new decision: nothing is left of the old
        assert store.triage()[CRITICAL_ID].sites == ()

    def test_an_expired_decision_leaves_the_finding_open(self, store: EngagementStore) -> None:
        _accept(store, CRITICAL_ID, "2026-12-05")  # the day before this report
        report = _report(store)
        assert [f.finding.id for f in report.findings] == [CRITICAL_ID, LOW_ID]
        assert report.suppressed == []
        assert report.count(Severity.CRITICAL) == 1
        assert report.triage == {}  # nor is it marked in a diff

    def test_a_decision_on_its_last_day_still_holds(self, store: EngagementStore) -> None:
        _accept(store, CRITICAL_ID, NOW.date().isoformat())
        assert [f.finding.id for f in _report(store).suppressed] == [CRITICAL_ID]

    def test_no_decisions_changes_nothing(self, store: EngagementStore) -> None:
        report = _report(store)
        assert len(report.findings) == 2 and report.suppressed == []


class TestHtml:
    def test_the_section_carries_the_reason_and_the_cover_says_how_many(
        self, store: EngagementStore
    ) -> None:
        record = _accept(store, CRITICAL_ID, "2027-01-31")
        html = render_html(_report(store))
        assert t("nb", "sec_suppressed") in html
        assert record.reason in html
        assert "kari" in html and "2027-01-31" in html
        # The finding keeps its anchor, so links to it still work.
        assert f'id="f-{CRITICAL_ID}"' in html
        assert t("nb", "suppressed_count") in html

    def test_the_host_still_lists_it_marked(self, store: EngagementStore) -> None:
        _accept(store, CRITICAL_ID, None)
        html = render_html(_report(store))
        hosts = html[html.index('id="hosts"') :]
        assert f'href="#f-{CRITICAL_ID}"' in hosts
        assert f"({t('nb', 'triage_suppressed_badge')})" in hosts

    def test_it_never_says_nothing_serious_was_found(self, store: EngagementStore) -> None:
        _accept(store, CRITICAL_ID, None)
        html = render_html(_report(store))
        assert t("nb", "risk_no_critical_high") not in html
        expected = t("nb", "risk_suppressed", n=1, accepted=1, false_positive=0, serious=1)
        assert expected in html

    def test_a_low_decision_leaves_the_serious_counts_alone(self, store: EngagementStore) -> None:
        _accept(store, LOW_ID, None)  # a Low finding only
        html = render_html(_report(store))
        assert t("nb", "risk_critical_high", critical=1, high=0) in html
        assert t("nb", "risk_suppressed", n=1, accepted=1, false_positive=0, serious=0) in html

    def test_english_has_the_same_text(self, store: EngagementStore) -> None:
        _accept(store, CRITICAL_ID, None)
        html = render_html(_report(store, lang="en"))
        assert t("en", "sec_suppressed") in html and "Accepted risk" in html


class TestExports:
    def test_json_keeps_the_finding_in_its_own_list_with_the_decision(
        self, store: EngagementStore
    ) -> None:
        record = _accept(store, CRITICAL_ID, "2027-01-31")
        data = report_to_dict(_report(store))
        assert [f["id"] for f in data["findings"]] == [LOW_ID]
        (suppressed,) = data["suppressed"]
        assert suppressed["id"] == CRITICAL_ID
        assert suppressed["triage"] == {
            "finding_id": CRITICAL_ID,
            "state": "accepted_risk",
            "reason": record.reason,
            "until": "2027-01-31",
            "operator": "kari",
            "decided_at": record.decided_at,
            "sites": [],
        }
        assert data["findings"][0]["triage"] is None
        assert data["summary"]["suppressed"] == 1
        assert data["summary"]["suppressed_by_severity"]["critical"] == 1
        assert data["summary"]["by_severity"]["critical"] == 0
        # The host still lists both findings: the scan found them.
        (host,) = [h for h in data["hosts"] if h["address"] == "10.20.0.5"]
        assert sorted(host["finding_ids"]) == sorted([CRITICAL_ID, LOW_ID])

    def test_csv_keeps_the_row_and_names_the_decision(self, store: EngagementStore) -> None:
        _accept(store, CRITICAL_ID, "2027-01-31")
        rows = list(csv.reader(io.StringIO(to_csv(_report(store)), newline="")))
        assert rows[0] == list(CSV_HEADER)
        columns = {name: i for i, name in enumerate(CSV_HEADER)}
        by_id = {row[columns["finding_id"]]: row for row in rows[1:]}
        assert by_id[LOW_ID][columns["triage"]] == ""
        suppressed = by_id[CRITICAL_ID]
        assert suppressed[columns["triage"]] == "accepted_risk"
        assert "kari" in suppressed[columns["triage_reason"]]
        assert "2027-01-31" in suppressed[columns["triage_reason"]]
        # Suppressed rows come after the open ones.
        assert rows[-1][columns["finding_id"]] == CRITICAL_ID

    def test_json_round_trips(self, store: EngagementStore) -> None:
        _accept(store, CRITICAL_ID, None)
        assert json.loads(json.dumps(report_to_dict(_report(store)))) == report_to_dict(
            _report(store)
        )
