"""Matching a stored scan again: the store keeps all that the matching needs."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import ComponentSeen, Finding, Severity
from sussus.matching import stored
from sussus.matching.distro import HostMatch
from sussus.matching.stored import component_of, derive, fingerprint, match_components
from sussus.plugins.api import Component
from sussus.scan.runner import ScanSummary
from sussus.service.scan import finalize_findings
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.store.db import SCHEMA_VERSION, EngagementStore
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import KevEntry, Metric
from tests.unit.test_matcher import NOW, V31, add, httpd, nvd
from tests.unit.test_matcher import db as db  # the fixture

GRAFANA = "cpe:2.3:a:grafana:grafana"


@pytest.fixture
def filled(db: VulnDb) -> Iterator[VulnDb]:
    metric = Metric("nvd", "3.1", V31, 9.8)
    add(db, "CVE-2021-41773", nvd("apache", "http_server", version="2.4.49"), metrics=(metric,))
    add(db, "CVE-2023-3128", nvd("grafana", "grafana", end_excl="9.5.4"))
    yield db


def seen(version: str = "9.5.2", **changes: str) -> ComponentSeen:
    row = {
        **{"host": "10.0.0.5", "port": 3000, "product": "grafana:grafana", "version": version},
        **{"plugin_id": "web-product", "label": "Grafana", "seen_at": "the page's settings"},
    }
    return ComponentSeen.model_validate(row | changes)


HOST = Host(address="10.0.0.5", services=(httpd(), Service(port=3000, name="http")))


def finished(store_path: Path, db: VulnDb) -> str:
    """A scan as the runner leaves it, with the matching at its end."""
    store = EngagementStore(store_path)
    scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    store.save_host(scan, HOST)
    store.save_components(scan, [seen()])
    store.save_findings(scan, match_components(db, NOW, [HOST], [seen()], None))
    store.close()
    summary = ScanSummary(scan_id=scan, status="completed", engine="c", hosts=[HOST])
    assert finalize_findings(summary, scan, store_path, db.path).error is None
    return scan


def again(store: EngagementStore, scan: str, db: VulnDb) -> dict[str, Finding]:
    hosts, components = store.hosts(scan), store.components(scan)
    derived = derive(
        db,
        NOW,
        hosts=hosts,
        findings=match_components(db, NOW, hosts, components, None),
        components=components,
        runs=store.check_runs(scan),
        ssh_records=store.ssh_hosts(scan),
    )
    return {f.id: f for f in derived.findings}


def test_a_stored_scan_gives_its_own_findings_again(tmp_path: Path, filled: VulnDb) -> None:
    scan = finished(tmp_path / "e.sqlite", filled)
    store = EngagementStore(tmp_path / "e.sqlite")
    assert store.scan_info(scan)["matching"] == fingerprint()
    kept = {f.id: f for f in store.findings(scan)}
    assert sorted(c for f in kept.values() for c in f.cve) == ["CVE-2021-41773", "CVE-2023-3128"]
    assert kept.keys() == again(store, scan, filled).keys()
    for key, found in again(store, scan, filled).items():
        times = {"first_seen": kept[key].first_seen, "last_seen": kept[key].last_seen}
        assert found.model_copy(update=times) == kept[key]


def test_only_the_copies_of_one_check_are_one(filled: VulnDb) -> None:
    """``web-product`` lists no names on its findings, and a list would make it a program's
    own weakness in ``sussus diff``."""
    row = {"plugin_id": "web-app-versions"}
    named = [
        seen(version, **row).model_copy(update={"sites": (site,)})
        for site, version in (("a.test", "9.5.1"), ("b.test", "9.5.2"))
    ]
    (found,) = match_components(filled, NOW, [HOST], named, None)
    assert (found.sites, found.hostname) == (("a.test", "b.test"), "b.test")
    assert found.matched is not None and found.matched.version == "9.5.2"
    (found,) = match_components(filled, NOW, [HOST], [*named, seen()], None)
    assert (found.via, found.sites) == ("web-product", ())


def test_new_data_gives_a_new_finding_without_a_scan(tmp_path: Path, filled: VulnDb) -> None:
    scan = finished(tmp_path / "e.sqlite", filled)
    add(filled, "CVE-2026-9001", nvd("grafana", "grafana", end_incl="9.5.2"))
    with filled.transaction():
        filled.replace_kev([KevEntry("CVE-2021-41773", date_added="2026-12-01")])
    store = EngagementStore(tmp_path / "e.sqlite")
    old = {f.cve[0]: f for f in store.findings(scan)}
    new = {f.cve[0]: f for f in again(store, scan, filled).values()}
    assert new.keys() - old.keys() == {"CVE-2026-9001"}
    assert new["CVE-2026-9001"].via == "web-product"
    assert not old["CVE-2021-41773"].kev and new["CVE-2021-41773"].kev
    # The store is as it was: this only reads.
    assert store.findings(scan) == sorted(store.findings(scan), key=lambda f: f.id)
    assert {f.cve[0] for f in store.findings(scan)} == old.keys()


def test_equal_logins_are_matched_once(filled: VulnDb, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ninety nights of a host give the same record but for how long each command took. For a
    Windows host the month of the login counts (Extended Security Updates)."""
    asked: list[str] = []

    def windows(*_: Any) -> tuple[HostMatch, None]:
        asked.append("windows")
        return HostMatch(), None

    def linux(*_: Any) -> HostMatch:
        asked.append("linux")
        return HostMatch()

    monkeypatch.setattr(stored, "windows_match", windows)
    monkeypatch.setattr(stored, "host_findings", linux)
    memo: stored.Memo = {}
    platforms: tuple[Literal["windows", "posix"], ...] = ("windows", "posix")
    for platform in platforms:
        for month, day in ((11, 29), (11, 30), (12, 1)):
            run = CommandRun("uname", 0, seconds=day / 100)
            login = SshHostResult("192.0.2.10", "ok", platform=platform, commands=[run])
            derive(
                filled,
                NOW,
                hosts=[],
                findings=[],
                components=[],
                runs=[],
                ssh_records=[login.record()],
                read=datetime(2026, month, day, tzinfo=UTC),
                memo=memo,
            )
    assert asked == ["windows", "windows", "linux"]


def test_only_the_services_asked_for_are_matched(filled: VulnDb) -> None:
    for services, expected in ((None, 1), ({("10.0.0.5", "tcp", 80)}, 1), (set(), 0)):
        derived = derive(
            filled,
            NOW,
            hosts=[HOST],
            findings=[],
            components=[],
            runs=[],
            ssh_records=[],
            services=services,
        )
        assert len(derived.findings) == expected


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        (
            seen(edition="enterprise"),
            Component(
                "cpe",
                "grafana:grafana",
                "9.5.2",
                "the page's settings",
                "enterprise",
                "Grafana",
            ),
        ),
        (
            seen(product="npm:jquery", label=""),
            Component("npm", "jquery", "9.5.2", "the page's settings"),
        ),
        (
            seen(product="windows:Windows", label=""),
            Component("windows", "Windows", "9.5.2", "the page's settings"),
        ),
        # A scan made before schema 9.
        (
            seen(label="", seen_at=""),
            Component("cpe", "grafana:grafana", "9.5.2", "web-product"),
        ),
    ],
)
def test_the_component_as_the_check_gave_it(row: ComponentSeen, expected: Component) -> None:
    assert component_of(row) == expected


def test_a_store_of_schema_8_gets_the_columns(tmp_path: Path, filled: VulnDb) -> None:
    path = tmp_path / "e.sqlite"
    scan = finished(path, filled)
    raw = sqlite3.connect(path)
    for column in ("label", "edition", "seen_at"):
        raw.execute(f"ALTER TABLE components DROP COLUMN {column}")
    raw.execute("PRAGMA user_version = 8")
    raw.commit()
    raw.close()
    bare = [seen(label="", seen_at="")]
    readonly = EngagementStore.read_only(path)
    assert readonly.components(scan) == bare
    readonly.close()
    store = EngagementStore(path)
    assert store.components(scan) == bare
    store.save_components(scan, [seen("9.5.3")])
    assert seen("9.5.3") in store.components(scan)
    assert SCHEMA_VERSION >= 9


def test_severity_moves_with_the_data(tmp_path: Path, filled: VulnDb) -> None:
    """A vulnerability that was not rated when the host was scanned, and is now."""
    scan = finished(tmp_path / "e.sqlite", filled)
    store = EngagementStore(tmp_path / "e.sqlite")
    assert {f.cve[0]: f.severity for f in store.findings(scan)}["CVE-2023-3128"] is Severity.UNRATED
    metric = Metric("nvd", "3.1", V31, 9.8)
    row = nvd("grafana", "grafana", end_excl="9.5.4")
    add(filled, "CVE-2023-3128", row, metrics=(metric,))
    now = {f.cve[0]: f for f in again(store, scan, filled).values()}["CVE-2023-3128"]
    assert now.severity is Severity.CRITICAL
    assert now.first_seen - NOW < timedelta(days=1)
