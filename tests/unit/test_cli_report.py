"""``sussus report`` and ``sussus diff`` end to end on a store with two scans."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from html import escape as html_escape
from pathlib import Path

import yaml
from typer.testing import CliRunner

from sussus.cli.main import app
from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun, Confidence, Evidence, Finding, Severity
from sussus.plugins.loader import load_plugins
from sussus.store.db import EngagementStore
from tests.helpers import engagement_dict

runner = CliRunner()
T1 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
T2 = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)


def _finding(plugin_id: str, port: int, title: str, when: datetime) -> Finding:
    return Finding(
        id=Finding.new_id("10.20.0.5", "tcp", port, plugin_id),
        host="10.20.0.5",
        port=port,
        plugin_id=plugin_id,
        title=title,
        severity=Severity.HIGH,
        severity_source="test",
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary='=HYPERLINK("http://x") <script>alert(1)</script>'),
        first_seen=when,
        last_seen=when,
    )


def _setup(tmp_path: Path) -> tuple[Path, Path, str, str]:
    engagement = tmp_path / "engagement.yaml"
    text = yaml.safe_dump(engagement_dict(["10.20.0.0/29"]))
    engagement.write_text(text, encoding="utf-8")
    data = tmp_path / "data"
    store = EngagementStore(data / "LAB-2026-001" / "engagement.sqlite")
    host = Host(address="10.20.0.5", services=(Service(port=80, name="http"),))
    ids = []
    for when, plugins in (
        (T1, ("redis-no-auth", "http-security-headers")),
        (T2, ("redis-no-auth",)),
    ):
        scan = store.create_scan(
            engagement_id="LAB-2026-001", engagement_sha256="x", operator="o", engine="connect"
        )
        store.update_scan_info(
            scan, engagement_yaml=text, ports="80", checks_enabled=True, checks=[], vulndb=None
        )
        store.save_host(scan, host)
        store.save_findings(scan, [_finding(p, 80, p, when) for p in plugins])
        store.save_check_runs(
            scan,
            [
                CheckRun(host=host.address, port=80, plugin_id=p, status="ran")
                for p in ("redis-no-auth", "http-security-headers")
            ],
        )
        store.set_scan_status(scan, "completed")
        ids.append(scan)
    store.close()
    return engagement, data, ids[0], ids[1]


def test_report_writes_every_format_with_a_baseline(tmp_path: Path) -> None:
    engagement, data, old, new = _setup(tmp_path)
    out = tmp_path / "out"
    result = runner.invoke(
        app,
        ["report", str(engagement), "--data-dir", str(data), "--out", str(out), "--baseline", old],
    )
    assert result.exit_code == 0, result.output
    stem = f"LAB-2026-001-{new}-nb"
    html = (out / f"{stem}.html").read_text(encoding="utf-8")
    assert "<script>alert(1)" not in html
    # The closed finding (not in the newer scan) is shown under its Norwegian check name.
    (headers,) = [p.meta for p in load_plugins([]) if p.meta.id == "http-security-headers"]
    assert html_escape(headers.translations["nb"].name) in html
    document = json.loads((out / f"{stem}.json").read_text(encoding="utf-8"))
    assert document["scan"]["id"] == new
    assert document["diff"]["counts"]["closed"] == 1
    csv_text = (out / f"{stem}.csv").read_bytes().decode("utf-8-sig")
    assert "'=HYPERLINK" in csv_text  # formula neutralised
    actions = (out / f"{stem}-actions.csv").read_bytes().decode("utf-8-sig").splitlines()
    assert actions[0].startswith("engagement,client,scan_id,")
    assert all(line.startswith("LAB-2026-001,") and new in line for line in actions[1:])
    assert len(actions) > 1
    # Every file the command wrote is named to the operator.
    assert {p.name for p in out.iterdir()} == {
        f"{stem}{end}" for end in (".html", ".json", ".csv", "-actions.csv")
    }

    english = runner.invoke(
        app,
        ["report", str(engagement), "--data-dir", str(data), "--out", str(out), "--lang", "en",
         "--format", "json", "--scan", old],
    )  # fmt: skip
    assert english.exit_code == 0, english.output
    assert (out / f"LAB-2026-001-{old}-en.json").is_file()


def test_a_certificate_finding_for_another_name(tmp_path: Path) -> None:
    """The scans asked by different names: the report says which, and does not date the new
    finding from the old name's."""
    engagement, data, old, new = _setup(tmp_path)
    store = EngagementStore(data / "LAB-2026-001" / "engagement.sqlite")
    for scan, when, name in ((old, T1, "a.lab.test"), (new, T2, "b.lab.test")):
        mismatch = _finding("tls-cert-hostname-mismatch", 80, "x", when)
        store.save_findings(scan, [mismatch.model_copy(update={"hostname": name})])
    store.close()
    out = tmp_path / "out"
    base = [str(engagement), "--data-dir", str(data)]
    result = runner.invoke(app, ["report", *base, "--out", str(out), "--baseline", old])
    assert result.exit_code == 0, result.output
    stem = f"LAB-2026-001-{new}-nb"
    section = (out / f"{stem}.html").read_text(encoding="utf-8").split('id="changes"', 1)[1]
    assert '<span class="muted small mono">(b.lab.test)</span>' in section
    document = json.loads((out / f"{stem}.json").read_text(encoding="utf-8"))
    assert document["diff"]["counts"] == {
        "new": 1, "closed": 1, "not_retested": 1, "unchanged": 1,
    }  # fmt: skip
    first = {f["plugin_id"]: f["first_seen_any_scan"] for f in document["findings"]}
    assert first == {
        "redis-no-auth": T1.isoformat(),
        "tls-cert-hostname-mismatch": T2.isoformat(),
    }


def test_report_refuses_bad_options(tmp_path: Path) -> None:
    engagement, data, _, _ = _setup(tmp_path)
    base = ["report", str(engagement), "--data-dir", str(data)]
    for extra, message in (
        (["--format", "pdf"], "--format"),
        (["--lang", "de"], "--lang"),
        (["--scan", "nope"], "no scan 'nope'"),
        (["--baseline", "nope"], "no scan 'nope'"),
    ):
        result = runner.invoke(app, [*base, *extra])
        assert result.exit_code == 2, result.output
        assert message in result.stderr


def test_diff_defaults_to_the_two_latest_scans(tmp_path: Path) -> None:
    engagement, data, old, new = _setup(tmp_path)
    text = runner.invoke(app, ["diff", str(engagement), "--data-dir", str(data)])
    assert text.exit_code == 0, text.output
    assert old in text.output and new in text.output
    as_json = runner.invoke(app, ["diff", str(engagement), "--data-dir", str(data), "--json"])
    counts = json.loads(as_json.stdout)["counts"]
    assert (counts["closed"], counts["unchanged"], counts["new"]) == (1, 1, 0)
    same = runner.invoke(app, ["diff", str(engagement), new, new, "--data-dir", str(data)])
    assert same.exit_code == 2
