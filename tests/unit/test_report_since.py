"""What became known after a scan, in its report, its assessment, ``diff`` and the web UI
(docs/new-cves.md section 6)."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from sussus.discovery.models import Service
from sussus.findings.models import Confidence, Evidence, Finding, Severity
from sussus.plugins.loader import load_plugins
from sussus.report.diff import ScanSnapshot, diff_scans, diff_to_dict, render_diff_text
from sussus.report.exports import report_to_dict
from sussus.report.html import render_html
from sussus.report.model import Lang, ReportData, build_report
from sussus.report.since import SinceScan, counted, since_scan
from sussus.report.verdict import host_verdicts
from sussus.store.db import EngagementStore
from sussus.ui.app import UiApp, UiConfig
from sussus.ui.http import UiRequest
from sussus.ui.security import COOKIE, Gate
from sussus.watch import compare as compare_module
from sussus.watch.compare import Found, Told, as_data, from_data
from sussus.watch.steps import Doubt, Item, Step
from tests.helpers import engagement_dict
from tests.unit.test_watch import BEFORE_954, HOST, World, day, grafana, grafana_scan, ran, web

NOW = datetime(2026, 12, 27, 7, 0, tzinfo=UTC)


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    made = World(tmp_path, monkeypatch)
    yield made
    made.db.close()


def report(world: World, scan: str, lang: Lang = "en") -> ReportData:
    store = world.store()
    try:
        plugins = {p.meta.id: p.meta for p in load_plugins()}
        return build_report(store, scan, lang=lang, plugins=plugins, now=world.now)
    finally:
        store.close()


def since(world: World, scan: str) -> SinceScan | None:
    store = world.store()
    try:
        return since_scan(store, scan, store.active_triage(world.now.date()))
    finally:
        store.close()


def text_of(html: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


def test_the_report_tells_what_came_after_the_scan(world: World) -> None:
    scan = grafana_scan(world)
    before = report(world, scan)
    assert before.since is None and [v.level for v in before.verdicts] == ["likely_not_vulnerable"]
    assert "Found after the scan" not in render_html(before)
    assert report_to_dict(before)["since_scan"] is None

    world.look(1)  # compared, and nothing found: said, without a section
    compared = report(world, scan)
    assert [v.level for v in compared.verdicts] == ["likely_not_vulnerable"]
    html = render_html(compared)
    assert "What became known after the scan counts too (last compared" in html
    assert 'id="since"' not in html

    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.look(2)
    world.exploited("CVE-2026-1001")
    world.look(3)
    after = report(world, scan)
    # The scan's own findings are as they were.
    assert [f.finding for f in after.findings] == [f.finding for f in before.findings]
    assert after.count(Severity.CRITICAL) == 0
    (verdict,) = after.verdicts
    assert verdict.level == "somewhat_vulnerable"
    assert [r.key for r in verdict.suggested.reasons] == ["serious_possible", "since_scan"]
    day = world.now.date()
    assert verdict.suggested.reasons[-1].examples == (day.isoformat(),)

    page = text_of(render_html(after))
    assert "Exploited Grafana 9.5.2 " + f"{HOST}:3000 CVE-2026-1001, known exploited since" in page
    assert "update to 9.5.4 or later" in page
    assert f"Of these, found after the scan: 1 ({day.isoformat()})" in page
    assert "more has become known about 1 program(s), and 1 of them are exploited" in page
    norsk = text_of(render_html(report(world, scan, "nb")))
    assert "Utnyttes Grafana 9.5.2 " in norsk and "oppdater til 9.5.4 eller nyere" in norsk
    assert "Funnet etter skanningen" in norsk and "kjent utnyttet siden" in norsk

    data = json.loads(json.dumps(report_to_dict(after)["since_scan"]))
    assert datetime.fromisoformat(data["compared_at"]) == world.now
    (program,) = data["programs"]
    assert (program["step"], program["places"]) == ("exploited", [f"{HOST}:3000"])
    assert program["fix"] == "update to 9.5.4 or later"
    # Found the day before it was exploited.
    assert datetime.fromisoformat(program["found_at"]) < world.now
    (vulnerability,) = program["vulnerabilities"]
    assert vulnerability["cve"] == "CVE-2026-1001" and "new" not in vulnerability
    assert [f["id"] for f in data["findings"]] == program["finding_ids"]


def test_every_view_gives_the_same_assessment(world: World) -> None:
    scan = grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.look(1)
    store = world.store()
    rows = host_verdicts(store, scan, world.now.date())
    store.close()
    assert [row.record() for row in rows] == [v.record() for v in report(world, scan).verdicts]


def test_what_no_longer_holds_leaves_the_report(world: World) -> None:
    scan = grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.look(1)
    world.cve("CVE-2026-1001", replace(BEFORE_954, end_excl="9.5.1"), score=9.8)
    world.look(2)
    left = since(world, scan)
    assert left is not None and left.found == ()
    assert [v.level for v in report(world, scan).verdicts] == ["likely_not_vulnerable"]


def test_an_older_scan_says_that_a_newer_one_has_read_the_host(world: World) -> None:
    old = grafana_scan(world)
    new = grafana_scan(world, 2)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.look(3)
    assert [v.level for v in report(world, new).verdicts] == ["somewhat_vulnerable"]
    left = since(world, old)
    assert left is not None and left.found == () and left.newer == (HOST,)
    page = text_of(render_html(report(world, old)))
    assert "A newer scan has read 1 of the hosts" in page
    assert "What became known after the scan counts too" not in page
    data = report_to_dict(report(world, old))["since_scan"]
    assert data is not None and data["newer_scan"] == [HOST]


def test_a_quick_scan_points_to_the_older_one_that_has_the_news(world: World) -> None:
    full = grafana_scan(world)
    quick = world.scan(1, web(Service(port=22, name="ssh")), info={"ports": "22"})
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.look(2)
    said = "about 1 more program(s) on these hosts stands with the scan of 1 December 2026."
    assert said in text_of(render_html(report(world, quick)))
    assert "1 program til på disse vertene, står i rapporten til skanningen fra 1. desember" in (
        text_of(render_html(report(world, quick, "nb")))
    )
    data = report_to_dict(report(world, quick))["since_scan"]
    assert data is not None and data["programs"] == []
    assert data["older_scans"] == [{"scan_id": full, "programs": 1}]


def test_a_program_with_old_and_new_flaws_counts_once(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    full = grafana_scan(world)
    world.cve("CVE-2020-1002", BEFORE_954, score=9.8)
    monkeypatch.setattr(compare_module, "fingerprint", lambda: "newer")
    world.look(1)
    quick = world.scan(1, web(Service(port=22, name="ssh")), info={"ports": "22"})
    world.now = day(2)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.look(2)
    known = since(world, quick)
    assert known is not None
    assert {told.why for one in known.older for found in one.found for told in found.told} == {
        "reads_more",
        "new",
    }
    data = report_to_dict(report(world, quick))["since_scan"]
    assert data is not None and data["older_scans"] == [{"scan_id": full, "programs": 1}]
    assert "about 1 more program(s)" in text_of(render_html(report(world, quick)))


def test_a_scan_that_is_too_old_was_compared_all_the_same(world: World) -> None:
    scan = grafana_scan(world)
    world.look(1)
    compared = world.now
    world.look(100)
    left = since(world, scan)
    assert left is not None and left.compared_at == compared


def test_a_decision_holds_after_the_scan_too(world: World) -> None:
    scan = grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    (found,) = world.look(1).news
    for state in ("false_positive", "accepted_risk"):
        world.triage(found.finding.id, state)
        left = since(world, scan)
        assert left is not None and left.found == ()
        accepted = [one.finding.id for one, _ in left.accepted]
        assert accepted == ([found.finding.id] if state == "accepted_risk" else [])
        # An accepted risk is still a weakness, as one of the scan's own is.
        level = "somewhat_vulnerable" if accepted else "likely_not_vulnerable"
        shown = report(world, scan)
        assert [v.level for v in shown.verdicts] == [level]
        assert ("accepted risk: why" in text_of(render_html(shown))) == bool(accepted)
        data = report_to_dict(shown)["since_scan"]
        assert data is not None and data["programs"] == []
        states = [(p["name"], p["triage"]["state"]) for p in data["accepted"]]
        assert states == ([("Grafana 9.5.2", "accepted_risk")] if accepted else [])
    # What was accepted has been exploited since: that is new. A decision made after that
    # knew about it.
    world.exploited("CVE-2026-1001")
    world.look(2)
    left = since(world, scan)
    assert left is not None
    assert [told.item.step for one in left.found for told in one.told] == [Step.EXPLOITED]
    world.now = world.now.replace(year=world.now.year + 1)
    world.triage(found.finding.id, "accepted_risk")
    left = since(world, scan)
    assert left is not None and left.found == ()


def told(step: Step, doubt: Doubt | None = None, why: str = "new", **more: Any) -> Told:
    return Told(Item("CVE-2026-1001", step, doubt), why, NOW, NOW, new=False, **more)


def finding() -> Finding:
    return Finding(
        id="f1",
        plugin_id="ssh-package-update",
        host=HOST,
        port=None,
        title="openssl",
        severity=Severity.HIGH,
        severity_source="nvd",
        evidence=Evidence(summary="libssl3 3.0.13"),
        confidence=Confidence.PROBABLE,
        description="",
        remediation="",
        first_seen=NOW,
        last_seen=NOW,
    )


@pytest.mark.parametrize(
    ("items", "counts"),
    [
        ([told(Step.SERIOUS)], Confidence.PROBABLE),
        ([told(Step.SERIOUS, Doubt.SELF_UPDATING)], None),
        ([told(Step.EXPLOITED, Doubt.SELF_UPDATING)], Confidence.POSSIBLE),
        ([told(Step.LISTED, Doubt.NOT_SEEN)], None),
        ([told(Step.LISTED, Doubt.LATER_UPDATE)], Confidence.POSSIBLE),
        ([told(Step.LISTED, Doubt.LATER_UPDATE), told(Step.EXPLOITED)], Confidence.PROBABLE),
        ([told(Step.LISTED, Doubt.LATER_UPDATE), told(Step.LISTED)], Confidence.POSSIBLE),
        ([told(Step.LISTED, Doubt.LATER_UPDATE), told(Step.LISTED, Doubt.NOT_SEEN)], "possible"),
        ([told(Step.LISTED, Doubt.NOT_SEEN), told(Step.SERIOUS)], Confidence.PROBABLE),
    ],
)
def test_what_has_probably_passed_counts_less(items: list[Told], counts: Confidence | None) -> None:
    one = Found(finding(), "s1", NOW, tuple(items))
    later = SinceScan(NOW, (one,)).later()
    assert [f.confidence for f in later] == ([] if counts is None else [counts])
    # What the scan confirmed stays confirmed, beside a later one that is less sure.
    scanned = finding().model_copy(update={"confidence": Confidence.CONFIRMED})
    assert [f.confidence for f in counted([scanned], later)] == [
        Confidence.CONFIRMED,
        *([] if counts is None else [counts]),
    ]
    unsure = finding().model_copy(update={"confidence": Confidence.POSSIBLE})
    assert [f.confidence for f in counted([unsure], later)] == [counts or Confidence.POSSIBLE]


@pytest.mark.parametrize(
    ("sure", "counts"),
    [
        # The finding is High and in KEV. What it is without the updates after the login:
        (None, (Confidence.POSSIBLE, Severity.HIGH, True)),
        ((Severity.UNRATED, False), (Confidence.POSSIBLE, Severity.HIGH, True)),
        ((Severity.MEDIUM, False), (Confidence.POSSIBLE, Severity.HIGH, True)),
        ((Severity.HIGH, False), (Confidence.PROBABLE, Severity.HIGH, False)),
        ((Severity.MEDIUM, True), (Confidence.PROBABLE, Severity.MEDIUM, True)),
    ],
)
def test_an_update_after_the_login_makes_nothing_else_worse(
    sure: tuple[Severity, bool] | None, counts: tuple[Confidence, Severity, bool]
) -> None:
    exploited = finding().model_copy(update={"kev": True})
    items = (told(Step.LISTED, Doubt.LATER_UPDATE), told(Step.SERIOUS))
    one = Found(exploited, "s1", NOW, items, sure)
    assert from_data("s1", json.loads(json.dumps(as_data(one)))) == one
    (later,) = SinceScan(NOW, (one,)).later()
    assert (later.confidence, later.severity, later.kev) == counts


def test_what_is_stored_can_be_read_back() -> None:
    items = (
        told(Step.EXPLOITED, Doubt.PACKAGED, in_kev_since=date(2026, 12, 17)),
        told(Step.SERIOUS, why="rated"),
        told(Step.LISTED, why="reads_more"),
        Told(Item("", Step.SERIOUS, None), "end_of_life", NOW, NOW, new=False),
    )
    found = Found(finding(), "s1", NOW, items)
    assert from_data("s1", json.loads(json.dumps(as_data(found)))) == found


def test_diff_says_what_watch_had_told(world: World) -> None:
    old = grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    (found,) = world.look(1).news
    world.cve("CVE-2026-1002", BEFORE_954, score=9.8)
    new = grafana_scan(world, 2)
    store = world.store()
    result = diff_scans(ScanSnapshot.from_store(store, old), ScanSnapshot.from_store(store, new))
    by_id = {entry.finding.id: entry.told for entry in result.entries}
    day = by_id.pop(found.finding.id)
    assert day is not None and not any(by_id.values())
    assert render_diff_text(result).count("found by sussus watch on ") == 1
    entries = diff_to_dict(result)["entries"]
    assert [e["told_at"] for e in entries if e["told_at"]] == [day.isoformat()]
    plugins = {p.meta.id: p.meta for p in load_plugins()}
    data = build_report(store, new, lang="en", plugins=plugins, now=world.now, diff=result)
    assert render_html(data).count("found by sussus watch ") == 1

    # Told only afterwards: the new scan had it first.
    world.look(3)
    back = diff_scans(ScanSnapshot.from_store(store, old), ScanSnapshot.from_store(store, new))
    store.close()
    assert sum(entry.told is not None for entry in back.entries) == 1


def test_the_scan_page_shows_it_escaped(world: World, tmp_path: Path) -> None:
    data_dir = tmp_path / "engagements"
    engagement = engagement_dict(["10.0.0.0/24"])
    key = engagement["engagement"]["id"]
    (data_dir / key).mkdir(parents=True)
    (data_dir / key / "engagement.yaml").write_text(yaml.safe_dump(engagement), encoding="utf-8")
    world.path = data_dir / key / "engagement.sqlite"
    component = grafana().model_copy(update={"label": "<b>Grafana"})
    scan = world.scan(0, web(), components=(component,), runs=(ran(),))
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    config = UiConfig(
        data_dir=data_dir,
        audit_dir=tmp_path / "audit",
        profiles_dir=tmp_path / "profiles",
        reports_dir=tmp_path / "reports",
        vulndb_path=tmp_path / "vulndb.sqlite",
        settings_path=tmp_path / "operator.json",
        engine="connect",
        os_user="tester",
    )
    ui = UiApp(config, Gate(port=8765))
    headers = {"host": "127.0.0.1:8765", "cookie": f"{COOKIE}={ui.gate.session}"}

    def page() -> str:
        response = ui.handle(UiRequest("GET", f"/scans/{key}/{scan}", headers))
        assert response.status == 200, text_of(response.body.decode())
        return response.body.decode("utf-8")

    assert "Found after the scan" not in page()
    world.look(1)
    shown = page()
    assert "Found after the scan" in shown and "CVE-2026-1001" in shown
    assert "&lt;b&gt;Grafana 9.5.2" in shown and "<b>Grafana" not in shown


def test_a_store_from_before_the_table_has_nothing(world: World) -> None:
    scan = grafana_scan(world)
    store = EngagementStore(world.path)
    store._db.executescript("DROP TABLE watch_findings; DROP TABLE watch_runs;")
    assert since_scan(store, scan, {}) is None and store.watch_told() == {}
    store.close()
