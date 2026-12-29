"""One summary per program of the known vulnerabilities its version matches."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sussus.findings.models import (
    CheckRun,
    ComponentSeen,
    Confidence,
    Evidence,
    Finding,
    Matched,
    ProgramSeen,
    Severity,
)
from sussus.plugins.loader import load_plugins
from sussus.recognition.library import DATA_FILE
from sussus.recognition.products import PRODUCTS
from sussus.report.exports import report_to_dict, to_csv
from sussus.report.html import render_html
from sussus.report.model import Lang, build_report
from sussus.report.programs import PORT_CHECKS
from sussus.report.programs import access as access_of
from sussus.store.db import EngagementStore, TriageRecord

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
                "Programs found",
                "15 are known vulnerabilities in 2 program(s)",
                "more known vulnerabilities in TeamCity 2022.10.2 on 10.20.0.7:8111/tcp",
                "later than 13.0.1",
            ),
        ),
        (
            "nb",
            (
                "Programmer som ble funnet",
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


@pytest.mark.parametrize("source", ["kev", "nvd"])
def test_no_kev_match_is_said_only_with_the_catalogue(tmp_path: Path, source: str) -> None:
    store, scan = _store(tmp_path, *(m for m in MATCHES if not m.kev))
    store.update_scan_info(
        scan, vulndb=[{"source": source, "last_success": NOW.isoformat(), "records": 1}]
    )
    report = build_report(store, scan, lang="en", plugins={}, now=NOW)
    teamcity = report_to_dict(report)["programs"][0]
    assert teamcity["kev"] == (0 if source == "kev" else None)
    table = render_html(report).partition('<h3 id="programs">')[2].partition("</table>")[0]
    assert ('<td class="num">–</td>' in table) is (source != "kev")  # noqa: RUF001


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
        "matches_at_least": False,
        "suppressed_matches": 0,
        "kev": 1,
        "epss_at_least_0_1": 1,
        "highest_severity": "critical",
        "clean_version": "2026.2.3",
        "matches_without_version": 0,
        # The scan did not say which web programs it saw.
        "access": None,
        "access_suppressed": False,
        "sites": [],
        "access_sites": [],
        "weakness_finding_ids": [],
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
    # A vulnerability of both is one finding, stored for one of them.
    assert all(p["matches_at_least"] for p in data["programs"])
    assert "at least 2" in render_html(build_report(store, scan, lang="en", plugins={}, now=NOW))


def test_what_an_upgrade_does_not_remove_is_counted(tmp_path: Path) -> None:
    """A flaw whose sources name no version is listed for the version in the table as well."""
    nameless = Matched(name="TeamCity", version="2022.10.2")
    findings = [match(0, matched=nameless, severity=Severity.CRITICAL), match(1), match(2)]
    store, scan = _store(tmp_path, *findings)
    report = build_report(store, scan, lang="en", plugins={}, now=NOW)
    (row,) = report_to_dict(report)["programs"]
    assert (row["matches"], row["clean_version"], row["matches_without_version"]) == (
        3,
        "2026.2.3",
        1,
    )
    assert "2026.2.3, but 1 name no version" in render_html(report)

    (tmp_path / "alone").mkdir()
    store, scan = _store(tmp_path / "alone", findings[0])
    report = build_report(store, scan, lang="en", plugins={}, now=NOW)
    (row,) = report_to_dict(report)["programs"]
    assert (row["clean_version"], row["matches_without_version"]) == (None, 0)
    assert "none is named" in render_html(report)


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


# -- whether the programs stand open ----------------------------------------------------


def seen(site: str = "", port: int = 8111, **changes: object) -> ProgramSeen:
    row = {"host": HOST, "port": port, "site": site, "program": "TeamCity", "status": 200}
    if "program" not in changes:
        row["product"] = "jetbrains:teamcity"
    return ProgramSeen.model_validate(row | changes)


def weakness(site: str) -> Finding:
    found = match(90, plugin_id="teamcity-guest", cve=(), severity=Severity.HIGH, sites=(site,))
    changes = {"component": "", "matched": None, "title": "TeamCity lets guests in"}
    return found.model_copy(
        update=changes | {"id": Finding.new_id(HOST, "tcp", 8111, "teamcity-guest", site)}
    )


@pytest.mark.parametrize(
    ("checks", "access"),
    [
        ({"a": "safe", "b": "open"}, "open"),
        ({"a": "setup", "b": "not_applicable"}, "setup"),
        ({"a": "safe", "b": "cannot_tell"}, "cannot_tell"),
        ({"a": "error"}, "cannot_tell"),
        ({"a": "safe", "b": "not_applicable"}, "closed"),
        ({"a": "safe", "b": "not_asked"}, "cannot_tell"),
        ({"a": "safe", "b": "sign_up", "c": "public"}, "sign_up"),
        ({"a": "safe", "b": "public"}, "public"),
        ({"a": "open", "b": "sign_up"}, "open"),
        # What cannot be told may be worse than a page to sign up on.
        ({"a": "cannot_tell", "b": "sign_up"}, "cannot_tell"),
        ({}, "not_checked"),
    ],
)
def test_the_first_thing_that_matters_is_what_access_says(
    checks: dict[str, str], access: str
) -> None:
    assert access_of(seen(checks=checks)) == access


def test_every_recognised_program_is_in_the_report(tmp_path: Path) -> None:
    store, scan = _store(tmp_path, *MATCHES, weakness("a.test"))
    store.save_programs(
        scan,
        [
            seen(version="2022.10.2", checks={"teamcity-guest": "safe"}),
            seen("a.test", version="2022.10.2", checks={"teamcity-guest": "open"}),
            seen(port=9000, program="Portainer"),
            seen(port=9001, program="", status=401),  # none recognised
        ],
    )
    report = build_report(store, scan, lang="en", plugins={}, now=NOW)
    teamcity, other, portainer = report_to_dict(report)["programs"]
    assert (teamcity["access"], teamcity["sites"]) == ("open", ["", "a.test"])
    assert teamcity["access_sites"] == ["a.test"] and teamcity["matches"] == 14
    assert teamcity["weakness_finding_ids"] == [weakness("a.test").id]
    assert (other["name"], other["access"]) == ("Grafana", None)  # known by a finding only
    assert portainer == {
        "host": HOST,
        "proto": "tcp",
        "port": 9000,
        "product": None,
        "name": "Portainer",
        "version": None,
        "matches": None,  # nothing was looked up
        "matches_at_least": False,
        "suppressed_matches": 0,
        "kev": None,
        "epss_at_least_0_1": None,
        "highest_severity": None,
        "clean_version": None,
        "matches_without_version": 0,
        "top_finding_ids": [],
        "access": "not_checked",
        "access_suppressed": False,
        "sites": [""],
        "access_sites": [""],
        "weakness_finding_ids": [],
    }
    page = render_html(report)
    table = page[page.index('<h3 id="programs">') :]
    table = table[: table.index("</table>")]
    assert "open without a login" in table and "(a.test)" in table
    assert "by address, a.test" in table and "TeamCity lets guests in" in table
    assert "not checked" in table
    # The count is about the version matches alone.
    assert "15 are known vulnerabilities in 2 program(s)" in page


def synced(source: str, when: str | None = "2026-12-26", records: int = 9) -> dict[str, object]:
    return {"source": source, "last_success": when, "records": records}


@pytest.mark.parametrize(
    ("vulndb", "version", "product", "matches"),
    [
        ([synced("nvd")], "2.45.6", "portainer:portainer", 0),
        ([synced("kev"), synced("cvelist")], "2.45.6", "portainer:portainer", 0),
        (None, "2.45.6", "portainer:portainer", None),  # the scan had no database
        ([synced("kev"), synced("epss")], "2.45.6", "portainer:portainer", None),  # no ranges
        ([synced("nvd", None)], "2.45.6", "portainer:portainer", None),  # never fetched
        ([synced("nvd", records=0)], "2.45.6", "portainer:portainer", None),
        ([synced("nvd")], "", "portainer:portainer", None),  # no version read
        ([synced("nvd")], "2.45.6", "", None),  # the program has no name in NVD
    ],
)
def test_no_known_vulnerabilities_is_said_only_when_they_were_looked_up(
    tmp_path: Path,
    vulndb: list[dict[str, object]] | None,
    version: str,
    product: str,
    matches: int | None,
) -> None:
    store, scan = _store(tmp_path)
    store.update_scan_info(scan, vulndb=vulndb)
    program = seen(port=9000, program="Portainer", version=version, product=product)
    store.save_programs(scan, [program])
    if product:
        part = {"host": HOST, "port": 9000, "product": product, "version": version}
        store.save_components(
            scan, [ComponentSeen.model_validate(part | {"plugin_id": "web-product"})]
        )
    report = build_report(store, scan, lang="en", plugins={}, now=NOW)
    (portainer,) = report_to_dict(report)["programs"]
    assert portainer["matches"] == matches
    page = render_html(report)
    row = page[page.index('<h3 id="programs">') :].split("<tr>")[2]
    assert f'<td class="num">{"\u2013" if matches is None else 0}</td>' in row


def _rows(store: EngagementStore, scan: str) -> tuple[list[dict[str, Any]], str]:
    """The programs in the JSON report, and their table in the HTML report."""
    report = build_report(store, scan, lang="en", plugins={}, now=NOW)
    page = render_html(report)
    table = page[page.index('<h3 id="programs">') :]
    return report_to_dict(report)["programs"], table[: table.index("</table>")]


def _component(version: str, plugin_id: str = "web-product", **changes: object) -> ComponentSeen:
    row = {"host": HOST, "port": 8111, "product": "jetbrains:teamcity", "version": version}
    return ComponentSeen.model_validate(row | {"plugin_id": plugin_id} | changes)


def test_a_version_next_to_one_with_matches_is_not_said_to_have_none(tmp_path: Path) -> None:
    """A vulnerability of both versions on one port is one finding, stored for one of them."""
    store, scan = _store(tmp_path, match(1), match(2))
    store.update_scan_info(scan, vulndb=[synced("nvd")])
    versions = {"": "2022.10.2", "b.test": "2022.10.1"}
    store.save_programs(scan, [seen(n, version=v) for n, v in versions.items()])
    store.save_components(scan, [_component(v) for v in versions.values()])
    programs, table = _rows(store, scan)
    assert {(p["version"], p["matches"], p["matches_at_least"]) for p in programs} == {
        ("2022.10.2", 2, False),
        ("2022.10.1", None, False),
    }
    hidden = table[table.index("TeamCity 2022.10.1") :]
    assert '<td class="num">\u2013</td>' in hidden and '<td class="num">0' not in hidden


def test_a_page_to_sign_up_on_comes_first_only_when_it_is_rated(tmp_path: Path) -> None:
    for severity, first in ((Severity.INFO, 9000), (Severity.HIGH, 8111)):
        found = weakness("").model_copy(update={"severity": severity})
        (work := tmp_path / severity.value).mkdir()
        store, scan = _store(work, found, match(1, port=9000))
        store.save_programs(scan, [seen(checks={"teamcity-guest": "sign_up"})])
        programs, table = _rows(store, scan)
        assert (programs[0]["port"], len(programs)) == (first, 2), severity
        assert "anyone can sign up" in table


def test_what_a_decision_holds_on_is_not_a_bare_nothing(tmp_path: Path) -> None:
    store, scan = _store(tmp_path, match(1), match(2), weakness(""))
    store.save_programs(scan, [seen(version="2022.10.2", checks={"teamcity-guest": "open"})])
    for finding in store.findings(scan):
        store.set_triage(
            TriageRecord(finding.id, "accepted_risk", "known", None, "o", NOW.isoformat())
        )
    (program,), table = _rows(store, scan)
    assert (program["matches"], program["suppressed_matches"]) == (0, 2)
    assert (program["access"], program["access_suppressed"]) == ("open", True)
    assert program["weakness_finding_ids"] == [weakness("").id]
    assert "2 suppressed" in table and "[Suppressed]" in table
    assert f'href="#f-{weakness("").id}"' in table


@pytest.mark.parametrize(
    ("status", "found", "access"),
    [
        ("ran", True, "open"),
        ("ran", False, "closed"),
        ("no_result", False, "cannot_tell"),
        ("not_run", False, "not_checked"),
        (None, False, "not_checked"),
    ],
)
def test_a_program_that_an_older_check_tells_of(
    tmp_path: Path, status: str | None, found: bool, access: str
) -> None:
    """The check of the whole port says whether Prometheus is open, and in which version."""
    finding = match(1, port=9090, plugin_id="prometheus-no-auth", cve=(), matched=None)
    store, scan = _store(tmp_path, *[finding] * found)
    store.save_programs(
        scan, [seen(port=9090, program="Prometheus", product="prometheus:prometheus")]
    )
    if status is not None:
        run = {"host": HOST, "port": 9090, "plugin_id": "prometheus-no-auth", "status": status}
        store.save_check_runs(scan, [CheckRun.model_validate(run)])
        changes = {"port": 9090, "product": "prometheus:prometheus"}
        store.save_components(scan, [_component("2.53.0", "prometheus-no-auth", **changes)])
    (program,), _ = _rows(store, scan)
    assert (program["access"], program["access_sites"]) == (access, [""])
    assert program["version"] == (None if status is None else "2.53.0")
    assert program["weakness_finding_ids"] == [finding.id] * found


def test_an_older_check_tells_of_a_program_at_each_name(tmp_path: Path) -> None:
    """Two servers of Jenkins on one port, and a check that asked by address and both names."""
    check = "jenkins-anonymous-read"
    places = {"": "2.440.1", "www.test": "2.440.1", "b.test": "2.500"}

    def told(*sites: str, **runs: str) -> list[tuple[str, str, list[str]]]:
        open_ = match(1, port=80, plugin_id=check, cve=(), matched=None, sites=sites)
        (work := tmp_path / str(len([*tmp_path.iterdir()]))).mkdir()
        store, scan = _store(work, *[open_] * bool(sites))
        store.save_programs(
            scan,
            [
                seen(site, port=80, program="Jenkins", product="jenkins:jenkins", version=version)
                for site, version in places.items()
            ],
        )
        asked = {"": runs["address"], "www.test": runs["www"], "b.test": runs["b"]}
        store.save_check_runs(
            scan,
            [
                CheckRun.model_validate(
                    {"host": HOST, "port": 80, "plugin_id": check, "site": site, "status": status}
                )
                for site, status in asked.items()
            ],
        )
        programs, _ = _rows(store, scan)
        return sorted((p["version"], p["access"], p["access_sites"]) for p in programs)

    ran = {"address": "ran", "www": "ran", "b": "ran"}
    assert told("www.test", **ran) == [
        ("2.440.1", "open", ["www.test"]),
        ("2.500", "closed", ["b.test"]),
    ]
    assert told(**ran | {"www": "no_result"}) == [
        ("2.440.1", "cannot_tell", ["www.test"]),
        ("2.500", "closed", ["b.test"]),
    ]
    # Open where nothing told which program it is: it can be either.
    del places[""]
    assert told("", **ran) == [("2.440.1", "open", []), ("2.500", "open", [])]


def test_the_older_checks_are_there() -> None:
    known = {plugin.meta.id for plugin in load_plugins()}
    lines = DATA_FILE.read_text("utf-8").splitlines()[1:]  # the first is about the file
    named = {json.loads(line)["name"] for line in lines}
    named |= {product.name for product in PRODUCTS}
    assert set(PORT_CHECKS.values()) <= known and set(PORT_CHECKS) <= named


def test_the_checks_of_programs_are_listed_when_the_program_was_found(tmp_path: Path) -> None:
    store, scan = _store(tmp_path)
    store.save_programs(scan, [seen()])
    checks = [
        {"id": "web-product", "name": "Web application recognised"},
        {"id": "teamcity-guest", "name": "TeamCity lets guests in", "program": "TeamCity"},
        {"id": "grafana-open", "name": "Grafana asks for no login", "program": "Grafana"},
    ]
    store.update_scan_info(scan, checks_enabled=True, checks=checks)
    page = render_html(build_report(store, scan, lang="en", plugins={}, now=NOW))
    assert "Checks loaded for this scan: 2." in page and "TeamCity lets guests in" in page
    assert "Another 1 are each about one web program" in page
    assert "Grafana asks for no login" not in page
