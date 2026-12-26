"""One summary per program of the known vulnerabilities its version matches."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.findings.models import Confidence, Evidence, Finding, Matched, Severity
from sussus.report.exports import report_to_dict, to_csv
from sussus.report.html import render_html
from sussus.report.model import Lang, build_report
from sussus.store.db import EngagementStore

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
HOST = "10.20.0.7"


def match(number: int, *, host: str = HOST, port: int = 8111, **changes: object) -> Finding:
    cve = f"CVE-2026-{10000 + number}"
    found = Finding(
        id=Finding.new_id(host, "tcp", port, "cve-version-match", cve),
        host=host,
        port=port,
        plugin_id="cve-version-match",
        via="web-product",
        title=f"{cve}: a flaw",
        severity=Severity.MEDIUM,
        severity_source="nvd",
        cve=(cve,),
        epss=0.01,
        confidence=Confidence.POSSIBLE,
        evidence=Evidence(summary="GET / reports TeamCity 2022.10.2"),
        component="jetbrains:teamcity",
        matched=Matched(name="TeamCity", version="2022.10.2", clean_version="2026.2.3"),
        first_seen=NOW,
        last_seen=NOW,
    )
    return found.model_copy(update=changes)


def grafana(number: int, severity: Severity) -> Finding:
    matched = Matched(name="Grafana", version="9.5.2", clean_version="> 13.0.1")
    product = "grafana:grafana"
    return match(number, port=3000, component=product, matched=matched, severity=severity)


# TeamCity: 14 of which one KEV and one likely to be exploited; the top list holds five.
MATCHES = [
    match(0, kev=True, severity=Severity.CRITICAL),
    match(1, epss=0.4),
    *[match(n) for n in range(2, 14)],
    grafana(20, Severity.UNRATED),
]


def _store(tmp_path: Path, *findings: Finding) -> tuple[EngagementStore, str]:
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    store.save_findings(scan, list(findings))
    return store, scan


@pytest.mark.parametrize(
    ("lang", "texts"),
    [
        (
            "en",
            (
                "Known vulnerabilities per program",
                "15 are known vulnerabilities in 2 program(s)",
                "more known vulnerabilities in TeamCity 2022.10.2 on 10.20.0.7:8111/tcp",
                "later than 13.0.1",
            ),
        ),
        (
            "nb",
            (
                "Kjente sårbarheter per program",
                "15 kjente sårbarheter i 2 program(mer)",
                "flere kjente sårbarheter i TeamCity 2022.10.2 på 10.20.0.7:8111/tcp",
                "nyere enn 13.0.1",
            ),
        ),
    ],
)
def test_summary_and_folded_matches(tmp_path: Path, lang: Lang, texts: tuple[str, ...]) -> None:
    store, scan = _store(tmp_path, *MATCHES)
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    for text in (*texts, "2026.2.3"):
        assert text in page
    section = page[page.index('<section id="findings"') : page.index('<section id="hosts"')]
    shown, _, folded = section.partition('<details class="folded">')
    # KEV, EPSS of at least 0.1 and the top list stay open; every finding is there once.
    for finding in MATCHES:
        assert section.count(f'id="f-{finding.id}"') == 1
    for finding in MATCHES[:2]:
        assert f'id="f-{finding.id}"' in shown
    assert shown.count("<article") == 5
    assert shown.count("<article") + folded.count("<article") == len(MATCHES)


def test_json_has_the_programs_and_every_finding(tmp_path: Path) -> None:
    store, scan = _store(tmp_path, *MATCHES)
    report = build_report(store, scan, lang="en", plugins={}, now=NOW)
    data = report_to_dict(report)
    teamcity, other = data["programs"]
    assert teamcity["top_finding_ids"][0] == MATCHES[0].id
    assert len(teamcity.pop("top_finding_ids")) == 5
    assert teamcity == {
        "host": HOST,
        "proto": "tcp",
        "port": 8111,
        "product": "jetbrains:teamcity",
        "name": "TeamCity",
        "version": "2022.10.2",
        "matches": 14,
        "kev": 1,
        "epss_at_least_0_1": 1,
        "highest_severity": "critical",
        "clean_version": "2026.2.3",
    }
    assert (other["name"], other["highest_severity"]) == ("Grafana", None)
    assert other["clean_version"] == "> 13.0.1"
    assert len(data["findings"]) == len(MATCHES) == len(to_csv(report).splitlines()) - 1


def test_the_same_program_on_two_ports_is_two(tmp_path: Path) -> None:
    store, scan = _store(tmp_path, match(1), match(1, port=8112), match(1, host="10.20.0.8"))
    data = report_to_dict(build_report(store, scan, lang="en", plugins={}, now=NOW))
    assert {(p["host"], p["port"], p["matches"]) for p in data["programs"]} == {
        (HOST, 8111, 1),
        (HOST, 8112, 1),
        ("10.20.0.8", 8111, 1),
    }


def test_two_versions_on_one_port_are_two(tmp_path: Path) -> None:
    newer = Matched(name="TeamCity", version="2026.1", clean_version="2026.4")
    store, scan = _store(tmp_path, match(1), match(2, matched=newer), match(3, matched=newer))
    data = report_to_dict(build_report(store, scan, lang="en", plugins={}, now=NOW))
    assert {(p["version"], p["matches"], p["clean_version"]) for p in data["programs"]} == {
        ("2022.10.2", 1, "2026.2.3"),
        ("2026.1", 2, "2026.4"),
    }


def test_matches_of_an_older_scan_keep_their_articles(tmp_path: Path) -> None:
    old = [match(n, matched=None, component="") for n in range(15)]
    store, scan = _store(tmp_path, *old)
    report = build_report(store, scan, lang="en", plugins={}, now=NOW)
    assert report_to_dict(report)["programs"] == []
    page = render_html(report)
    assert 'id="programs"' not in page and '<details class="folded">' not in page


def test_hostile_text_is_escaped(tmp_path: Path) -> None:
    evil = Matched(name="<script>x</script>", version="1", clean_version="> <b>")
    store, scan = _store(tmp_path, *[match(n, matched=evil) for n in range(12)])
    page = render_html(build_report(store, scan, lang="en", plugins={}, now=NOW))
    assert "<script>x" not in page and "<b>" not in page
