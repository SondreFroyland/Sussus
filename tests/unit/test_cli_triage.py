"""``sussus triage``: the operator's decision about a finding, stored and audited."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml
from typer.testing import CliRunner

from sussus.audit.log import verify_audit_log
from sussus.cli.main import app
from sussus.findings.models import Confidence, Evidence, Finding, Severity
from sussus.store.db import EngagementStore
from tests.helpers import engagement_dict

runner = CliRunner()
WHEN = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)


def _setup(tmp_path: Path) -> tuple[Path, Path, Path, str]:
    engagement = tmp_path / "engagement.yaml"
    engagement.write_text(yaml.safe_dump(engagement_dict(["10.20.0.0/29"])), encoding="utf-8")
    data, audit = tmp_path / "data", tmp_path / "audit"
    store = EngagementStore(data / "LAB-2026-001" / "engagement.sqlite")
    scan = store.create_scan(
        engagement_id="LAB-2026-001", engagement_sha256="x", operator="o", engine="connect"
    )
    finding_id = Finding.new_id("10.20.0.5", "tcp", 6379, "redis-no-auth")
    store.save_findings(
        scan,
        [
            Finding(
                id=finding_id,
                host="10.20.0.5",
                port=6379,
                plugin_id="redis-no-auth",
                title="Redis without authentication",
                severity=Severity.CRITICAL,
                severity_source="test",
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(summary="PING answered"),
                first_seen=WHEN,
                last_seen=WHEN,
            )
        ],
    )
    store.set_scan_status(scan, "completed")
    store.close()
    return engagement, data, audit, finding_id


def _run(args: list[str]) -> object:
    return runner.invoke(app, args)


def test_accept_list_and_clear_round_trip(tmp_path: Path) -> None:
    engagement, data, audit, finding_id = _setup(tmp_path)
    base = ["triage", str(engagement), "--data-dir", str(data), "--audit-dir", str(audit)]
    until = (datetime.now(UTC) + timedelta(days=30)).date().isoformat()

    accepted = runner.invoke(
        app,
        ["triage", "accept", str(engagement), finding_id, "--reason", "segmented network",
         "--until", until, "--operator", "kari", "--data-dir", str(data),
         "--audit-dir", str(audit)],
    )  # fmt: skip
    assert accepted.exit_code == 0, accepted.output
    assert "accepted_risk" in accepted.output and until in accepted.output
    # The audit head moved, so the operator is told the new one.
    assert "Audit head : 1 record(s)" in accepted.output

    listed = runner.invoke(app, ["triage", "list", str(engagement), "--json",
                                 "--data-dir", str(data)])  # fmt: skip
    assert listed.exit_code == 0, listed.output
    (row,) = json.loads(listed.output)
    assert row == {
        "finding_id": finding_id,
        "state": "accepted_risk",
        "reason": "segmented network",
        "until": until,
        "active": True,
        "operator": "kari",
        "decided_at": row["decided_at"],
        "sites": [],
        "target": "10.20.0.5:6379 redis-no-auth",
    }

    text = runner.invoke(app, ["triage", "list", str(engagement), "--data-dir", str(data)])
    assert "segmented network" in text.output and "kari" in text.output

    cleared = runner.invoke(app, [*base[:1], "clear", str(engagement), finding_id,
                                  "--data-dir", str(data), "--audit-dir", str(audit)])  # fmt: skip
    assert cleared.exit_code == 0, cleared.output
    assert "Audit head : 2 record(s)" in cleared.output
    again = runner.invoke(app, ["triage", "list", str(engagement), "--data-dir", str(data)])
    assert "No decisions recorded." in again.output

    # Both decisions are in the chain, and it still verifies.
    log = audit / "LAB-2026-001.jsonl"
    events = [json.loads(line)["event"] for line in log.read_text(encoding="utf-8").splitlines()]
    assert events == ["triage", "triage_cleared"]
    assert verify_audit_log(log).ok


def test_refusals(tmp_path: Path) -> None:
    engagement, data, audit, finding_id = _setup(tmp_path)
    tail = ["--data-dir", str(data), "--audit-dir", str(audit)]
    yesterday = (datetime.now(UTC) - timedelta(days=1)).date().isoformat()
    why = ["--reason", "good reason"]
    for args, message in (
        (["accept", str(engagement), "deadbeef", "--reason", "typo in the id"], "no finding"),
        (["accept", str(engagement), finding_id, "--reason", "x"], "--reason"),
        (["accept", str(engagement), finding_id, *why, "--until", "soon"], "--until"),
        (["accept", str(engagement), finding_id, *why, "--until", yesterday], "in the past"),
        (["clear", str(engagement), finding_id], "no decision stored"),
    ):
        result = runner.invoke(app, ["triage", *args, *tail])
        assert result.exit_code != 0, args
        assert message in result.output, (args, result.output)
    assert not (audit / "LAB-2026-001.jsonl").exists()  # nothing refused was recorded


def test_false_positive_without_an_end_date(tmp_path: Path) -> None:
    engagement, data, audit, finding_id = _setup(tmp_path)
    result = runner.invoke(
        app,
        ["triage", "false-positive", str(engagement), finding_id, "--reason",
         "the banner is from a patched build", "--data-dir", str(data),
         "--audit-dir", str(audit)],
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    assert "no end date" in result.output
    store = EngagementStore.read_only(data / "LAB-2026-001" / "engagement.sqlite")
    record = store.triage()[finding_id]
    assert (record.state, record.until) == ("false_positive", None)
    assert record.operator  # the account running the command, when --operator is not given


def test_diff_marks_findings_under_a_decision_that_holds(tmp_path: Path) -> None:
    engagement, data, audit, finding_id = _setup(tmp_path)
    store = EngagementStore(data / "LAB-2026-001" / "engagement.sqlite")
    old = store.scans("LAB-2026-001")[0].id
    new = store.create_scan(
        engagement_id="LAB-2026-001", engagement_sha256="x", operator="o", engine="connect"
    )
    store.save_findings(new, store.findings(old))
    store.set_scan_status(new, "completed")
    store.close()
    args = ["diff", str(engagement), old, new, "--data-dir", str(data)]

    def entry() -> dict[str, object]:
        result = runner.invoke(app, [*args, "--json"])
        assert result.exit_code == 0, result.output
        (only,) = json.loads(result.output)["entries"]
        assert only["change"] == "unchanged"  # a decision never changes the classification
        return only  # type: ignore[no-any-return]

    assert entry()["triage"] is None
    accepted = runner.invoke(
        app,
        ["triage", "accept", str(engagement), finding_id, "--reason", "segmented network",
         "--data-dir", str(data), "--audit-dir", str(audit)],
    )  # fmt: skip
    assert accepted.exit_code == 0, accepted.output
    assert entry()["triage"]["state"] == "accepted_risk"  # type: ignore[index]
    text = runner.invoke(app, args).output
    assert "Suppressed:" in text and "suppressed: accepted_risk" in text

    # An expired decision marks nothing: the finding is open again.
    store = EngagementStore(data / "LAB-2026-001" / "engagement.sqlite")
    store.set_triage(store.triage()[finding_id].replace(until="2026-01-01"))
    store.close()
    assert entry()["triage"] is None
    assert "suppressed:" not in runner.invoke(app, args).output
