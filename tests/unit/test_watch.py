"""``sussus watch``: stored scans compared with later data (docs/new-cves.md)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    CheckRun,
    ComponentSeen,
    Confidence,
    Evidence,
    Finding,
    Severity,
)
from sussus.matching.stored import match_components
from sussus.report.diff import ScanSnapshot, diff_scans
from sussus.scan.runner import ScanSummary
from sussus.schedule import notice
from sussus.service import scan as scan_service
from sussus.ssh.inventory import SshHostResult
from sussus.ssh.parse import Package
from sussus.store import db as store_module
from sussus.store.db import EngagementStore, TriageRecord
from sussus.vulndb import db as vulndb_module
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import (
    Affected,
    CveRecord,
    DistroFix,
    EolProduct,
    EolRelease,
    KevEntry,
    Metric,
)
from sussus.watch import compare as compare_module
from sussus.watch.compare import Comparison, compare, keep, told_before, told_by
from sussus.watch.steps import Doubt, Step
from sussus.watch.text import headline, lines, render, to_dict
from tests.unit.test_distro_match import inventory
from tests.unit.test_distro_match import store as advisories
from tests.unit.test_matcher import V31, httpd, nvd

HOST = "10.0.0.5"
START = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
GRAFANA = Service(port=3000, name="http")


def day(number: float) -> datetime:
    return START + timedelta(days=number)


def grafana(version: str = "9.5.2", host: str = HOST, port: int = 3000) -> ComponentSeen:
    return ComponentSeen(
        host=host,
        port=port,
        product="grafana:grafana",
        version=version,
        plugin_id="web-product",
        label="Grafana",
        seen_at="the start page",
    )


def ran(port: int = 3000, plugin_id: str = "web-product", host: str = HOST) -> CheckRun:
    return CheckRun(host=host, port=port, plugin_id=plugin_id, status="ran")


class World:
    """An engagement's store and a vulnerability database, on a clock."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.path = tmp_path / "engagement.sqlite"
        self.db = VulnDb(tmp_path / "v.sqlite")
        self.now = START
        self.kev: list[KevEntry] = []
        monkeypatch.setattr(scan_service, "utc_now", lambda: self.now)
        for module in (store_module, vulndb_module):
            monkeypatch.setattr(module, "_now", lambda: self.now.isoformat())
        self.synced("nvd")

    def synced(self, source: str = "nvd") -> None:
        """The data of now, as ``sussus db sync`` marks it."""
        with self.db.transaction():
            self.db.set_sync_state(source, cursor={}, records=1)

    def cve(
        self,
        cve: str,
        *affected: Affected,
        score: float | None = None,
        published: str = "",
    ) -> None:
        metrics = () if score is None else (Metric("nvd", "3.1", V31, score),)
        record = CveRecord(
            cve,
            published=published,
            description="Something is wrong.",
            metrics=metrics,
            affected=affected,
        )
        with self.db.transaction():
            self.db.upsert_cves("nvd", [record])
        self.synced()

    def exploited(self, cve: str, since: datetime | None = None) -> None:
        self.kev.append(KevEntry(cve, date_added=(since or self.now).date().isoformat()))
        with self.db.transaction():
            self.db.replace_kev(self.kev)
        self.synced("kev")

    def scan(
        self,
        when: float,
        *hosts: Host,
        components: tuple[ComponentSeen, ...] = (),
        findings: tuple[Finding, ...] = (),
        runs: tuple[CheckRun, ...] = (),
        ssh: tuple[SshHostResult, ...] = (),
        with_data: bool = True,
        finished: bool = True,
        info: dict[str, Any] | None = None,
    ) -> str:
        self.now = day(when)
        store = EngagementStore(self.path)
        scan = store.create_scan(
            engagement_id="E", engagement_sha256="x", operator="o", engine="nmap"
        )
        store.update_scan_info(scan, **{"checks_enabled": True, "ports": "1-65535", **(info or {})})
        for host in hosts:
            store.save_host(scan, host)
        store.save_components(scan, components)
        store.save_check_runs(scan, runs)
        for result in ssh:
            store.save_ssh_host(scan, result.host, result.record())
        store.save_findings(scan, findings)
        if with_data:
            matched = match_components(self.db, self.now, hosts, components, None)
            store.save_findings(scan, matched)
        if finished:
            store.set_scan_status(scan, "completed")
        store.close()
        if finished:
            summary = ScanSummary(scan_id=scan, status="completed", engine="nmap", hosts=[*hosts])
            database = self.db.path if with_data else self.path.parent / "none.sqlite"
            assert scan_service.finalize_findings(summary, scan, self.path, database).error is None
        return scan

    def look(self, when: float, tell: bool = True) -> Comparison:
        self.now = day(when)
        store = EngagementStore(self.path)
        try:
            result = compare(store, self.db, self.now, engagement_id="E")
            if tell:
                keep(store, result)
        finally:
            store.close()
        return result

    def triage(self, finding_id: str, state: str, until: str | None = None) -> None:
        store = EngagementStore(self.path)
        at = self.now.isoformat()
        store.set_triage(TriageRecord(finding_id, state, "why", until, "kari", at))  # type: ignore[arg-type]
        store.close()

    def store(self) -> EngagementStore:
        return EngagementStore(self.path)


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    made = World(tmp_path, monkeypatch)
    yield made
    made.db.close()


type News = list[tuple[str, Step, str, Doubt | None]]


def news(result: Comparison) -> News:
    """Every new vulnerability: its id, step, why, and the doubt about it."""
    return sorted(
        (told.item.cve, told.item.step, told.why, told.item.doubt)
        for one in result.news
        for told in one.new
    )


def web(*services: Service, address: str = HOST) -> Host:
    return Host(address=address, services=services or (GRAFANA,))


def grafana_scan(world: World, when: float = 0, version: str = "9.5.2", **more: Any) -> str:
    return world.scan(when, web(), components=(grafana(version),), runs=(ran(),), **more)


BEFORE_954 = nvd("grafana", "grafana", end_excl="9.5.4")


# -- what is news, and when it is told ------------------------------------------------


def test_a_new_vulnerability_is_told_once(world: World) -> None:
    world.cve("CVE-2023-1001", BEFORE_954, score=9.8)
    scan = grafana_scan(world)
    assert news(world.look(1)) == []  # the scan told about the first
    world.cve("CVE-2026-1002", BEFORE_954, score=9.8)
    world.cve("CVE-2026-1003", BEFORE_954, score=5.0)
    world.cve("CVE-2026-1004", BEFORE_954, score=2.0)  # Low is no news
    world.cve("CVE-2026-1005", nvd("grafana", "grafana", end_excl="9.0"), score=9.8)
    before = world.store().findings(scan)
    result = world.look(2)
    assert news(result) == [
        ("CVE-2026-1002", Step.SERIOUS, "new", None),
        ("CVE-2026-1003", Step.LISTED, "new", None),
    ]
    again = world.look(3)
    assert news(again) == [] and len(again.found) == 2  # still there, already told
    assert world.store().findings(scan) == before  # what the scan saw is not changed


def test_it_is_told_again_when_it_moves_up(world: World) -> None:
    world.cve("CVE-2026-1001", BEFORE_954)  # no score yet
    grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    assert news(world.look(1)) == [("CVE-2026-1001", Step.SERIOUS, "rated", None)]
    assert news(world.look(2)) == []
    world.exploited("CVE-2026-1001")
    assert news(world.look(3)) == [("CVE-2026-1001", Step.EXPLOITED, "exploited", None)]
    assert news(world.look(4)) == []
    # Never on the way down, nor when it comes up again to where it was.
    world.cve("CVE-2026-1001", BEFORE_954, score=5.0)
    assert news(world.look(5)) == []


def test_a_high_chance_of_exploitation_is_serious(world: World) -> None:
    world.cve("CVE-2026-1001", BEFORE_954, score=5.0)
    grafana_scan(world)
    with world.db.transaction():
        world.db.replace_epss([("CVE-2026-1001", 0.1, 0.95)])
    world.now = day(1)
    world.synced("epss")
    assert news(world.look(1)) == [("CVE-2026-1001", Step.SERIOUS, "rated", None)]


def test_a_check_finding_whose_vulnerability_becomes_exploited(world: World) -> None:
    found = Finding(
        id=Finding.new_id(HOST, "tcp", 445, "smb-ms17-010"),
        host=HOST,
        port=445,
        plugin_id="smb-ms17-010",
        title="MS17-010",
        severity=Severity.HIGH,
        severity_source="plugin",
        cve=("CVE-2017-0143", "CVE-2017-0144"),
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary="seen"),
        first_seen=START,
        last_seen=START,
    )
    world.scan(0, web(Service(port=445)), findings=(found,), runs=(ran(445, "smb-ms17-010"),))
    assert news(world.look(1)) == []
    world.exploited("CVE-2017-0144")
    assert news(world.look(2)) == [("CVE-2017-0144", Step.EXPLOITED, "exploited", None)]


def test_an_end_of_life_comes_with_the_date(world: World) -> None:
    release = EolRelease("9.5", eol_from="2026-12-10")
    product = EolProduct(
        "grafana", label="Grafana", identifiers=(("grafana", "grafana"),), releases=(release,)
    )
    with world.db.transaction():
        world.db.replace_eol([product])
    grafana_scan(world)
    assert news(world.look(9)) == []
    result = world.look(10)
    # By the date alone: not "Sussus reads more", although the data is the same.
    assert news(result) == [("", Step.SERIOUS, "end_of_life", None)]
    assert "no longer gets security updates" in render(result)
    assert news(world.look(11)) == []


# -- what may not hold ----------------------------------------------------------------


UBUNTU_APACHE = httpd("2.4.58", os_hint="Ubuntu")


def test_a_distribution_package_is_only_listed_until_it_is_exploited(world: World) -> None:
    world.scan(0, web(UBUNTU_APACHE))
    row = nvd("apache", "http_server", end_excl="2.4.60")
    world.cve("CVE-2026-1001", row, score=9.8, published=day(1).isoformat())
    assert news(world.look(1)) == [("CVE-2026-1001", Step.LISTED, "new", Doubt.PACKAGED)]
    world.exploited("CVE-2026-1001", day(2))
    assert news(world.look(2)) == [("CVE-2026-1001", Step.EXPLOITED, "exploited", Doubt.PACKAGED)]
    # Exploited long after it was published: the distribution has had time to fix it.
    world.cve("CVE-2020-1002", row, score=9.8, published="2020-01-01T00:00:00")
    world.exploited("CVE-2020-1002", day(3))
    result = world.look(3)
    assert news(result) == [("CVE-2020-1002", Step.LISTED, "new", Doubt.PACKAGED)]
    assert headline([result]) == ""


def test_php_behind_a_distribution_web_server_is_packaged_and_grafana_is_not(world: World) -> None:
    def seen(product: str) -> ComponentSeen:
        return grafana(port=80).model_copy(update={"product": product})

    components = (seen("php:php"), seen("grafana:grafana"))
    world.scan(0, web(UBUNTU_APACHE), components=components, runs=(ran(80),))
    world.cve("CVE-2026-1001", nvd("php", "php", end_excl="9.5.4"), score=9.8)
    world.cve("CVE-2026-1002", BEFORE_954, score=9.8)
    assert news(world.look(1)) == [
        ("CVE-2026-1001", Step.LISTED, "new", Doubt.PACKAGED),
        ("CVE-2026-1002", Step.SERIOUS, "new", None),
    ]


@pytest.mark.parametrize(
    ("row", "doubt"),
    [
        (nvd("grafana", "grafana", end_excl="9.5.4", conditional=True), Doubt.OTHER_PART),
        (
            Affected(
                "nvd",
                "grafana",
                "grafana",
                cpe="cpe:2.3:a:grafana:grafana:*:*:*:*:enterprise:*:*:*",
                end_excl="9.5.4",
            ),
            Doubt.EDITION,
        ),
    ],
)
def test_a_match_on_a_condition_is_only_listed(world: World, row: Affected, doubt: Doubt) -> None:
    grafana_scan(world)
    world.cve("CVE-2026-1001", row, score=9.8)
    world.exploited("CVE-2026-1001")
    assert news(world.look(1)) == [("CVE-2026-1001", Step.LISTED, "new", doubt)]
    # Another source lists it without the condition.
    world.cve("CVE-2026-1001", row, BEFORE_954, score=9.8)
    assert [n[:2] for n in news(world.look(2))] == [("CVE-2026-1001", Step.EXPLOITED)]


def test_a_program_without_a_version_is_news_when_it_is_exploited(world: World) -> None:
    named = Finding(
        id=Finding.new_id(HOST, "tcp", 3000, "web-product", "Grafana"),
        host=HOST,
        port=3000,
        plugin_id="web-product",
        title="Grafana runs here",
        severity=Severity.INFO,
        severity_source="plugin web-product",
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary="Recognised."),
        component="grafana:grafana",
        first_seen=START,
        last_seen=START,
    )
    world.cve("CVE-2025-1001", BEFORE_954, score=9.8)
    world.exploited("CVE-2025-1001", day(-20))
    world.scan(0, web(), components=(grafana(""),), findings=(named,), runs=(ran(),))
    result = world.look(1)
    assert news(result) == [] and result.versions_unread == 1
    world.cve("CVE-2026-1002", BEFORE_954, score=9.8)
    assert news(world.look(2)) == []  # the version is not known: only exploitation is told
    world.exploited("CVE-2026-1002", day(3))
    result = world.look(3)
    assert news(result) == [("CVE-2026-1002", Step.LISTED, "new", Doubt.VERSION_UNREAD)]
    (line,) = lines(result.found)
    assert (line.name, line.step) == ("Grafana", Step.LISTED)


# -- package lists from SSH -----------------------------------------------------------

OPENSSL = Package("libssl3", "3.0.15-1", "amd64", "openssl", "3.0.15-1")


def dsa(package: str, cve: str, number: int, fixed: str) -> DistroFix:
    return DistroFix("debian:12", package, cve, f"DSA-{number}-1", "advisory", fixed)


def test_a_second_exploited_vulnerability_in_a_package_is_news(world: World) -> None:
    world.cve("CVE-2026-1001", score=5.0)
    world.cve("CVE-2026-1002", score=5.0)
    fixes = [dsa("openssl", "CVE-2026-1001", 1, "3.0.16-1")]
    advisories(world.db, *fixes)
    world.scan(0, web(), ssh=(inventory([OPENSSL]),))
    assert news(world.look(1)) == []
    advisories(world.db, *fixes, dsa("openssl", "CVE-2026-1002", 2, "3.0.17-1"))
    world.exploited("CVE-2026-1002")
    result = world.look(2)
    assert news(result) == [("CVE-2026-1002", Step.EXPLOITED, "new", None)]
    (line,) = lines(result.found)
    assert line.name == "openssl" and "--only-upgrade libssl3" in line.fix_text()
    assert len(result.found[0].told) == 1  # the first one is not news, and not repeated


def test_an_exploited_vulnerability_without_an_update_is_told_twice(world: World) -> None:
    world.cve("CVE-2026-1001", score=5.0)
    advisories(world.db, open_cves={("debian:12", "openssl"): ["CVE-2026-1001"]})
    scan = world.scan(0, web(), ssh=(inventory([OPENSSL]),))
    assert news(world.look(1)) == []
    world.exploited("CVE-2026-1001")
    result = world.look(2)
    assert news(result) == [("CVE-2026-1001", Step.EXPLOITED, "new", None)]
    assert result.found[0].finding.title.startswith("Exploited, no update yet: openssl")
    assert news(world.look(3)) == []
    advisories(world.db, dsa("openssl", "CVE-2026-1001", 1, "3.0.16-1"))
    world.synced()
    result = world.look(4)
    assert news(result) == [("CVE-2026-1001", Step.EXPLOITED, "new", None)]
    assert result.found[0].finding.title.startswith("Security updates missing: openssl")
    # "No update yet" is not true any more.
    assert [row.finding_id for row in world.store().watch_findings(scan)] == [
        result.found[0].finding.id
    ]


def test_a_machine_that_updates_itself_is_only_listed(world: World) -> None:
    updater = Package("unattended-upgrades", "2.9.1", "all", "unattended-upgrades", "2.9.1")
    world.cve("CVE-2026-1001", score=9.8)
    world.cve("CVE-2026-1002", score=9.8)
    old = dsa("openssl", "CVE-2026-1001", 1, "3.0.16-1")
    advisories(world.db, old)
    world.scan(0, web(), ssh=(inventory([OPENSSL, updater]),))
    # The scan saw it missing, so it was not installed by itself: nothing new to tell.
    assert news(world.look(1)) == []
    advisories(world.db, old, dsa("openssl", "CVE-2026-1002", 2, "3.0.17-1"))
    assert news(world.look(2)) == [("CVE-2026-1002", Step.LISTED, "new", Doubt.SELF_UPDATING)]
    world.exploited("CVE-2026-1002")
    assert news(world.look(3)) == [
        ("CVE-2026-1002", Step.EXPLOITED, "exploited", Doubt.SELF_UPDATING)
    ]


def ssh_server(port: int, version: str, update: str, os_hint: str = "") -> Service:
    cpe = f"cpe:2.3:a:openbsd:openssh:{version}:{update}:*:*:*:*:*:*"
    return Service(
        port=port, name="ssh", product="OpenSSH", version=version, cpe23=(cpe,), os_hint=os_hint
    )


def test_the_package_list_decides_for_its_own_programs_only(world: World) -> None:
    installed = Package(
        "openssh-server", "1:9.2p1-2+deb12u3", "amd64", "openssh", "1:9.2p1-2+deb12u3"
    )
    services = (ssh_server(22, "9.2", "p1"), ssh_server(2222, "8.8", "p1"))
    advisories(world.db, dsa("openssh", "CVE-2026-1009", 9, "1:9.2p1-2+deb12u1"))
    world.scan(0, web(*services), ssh=(inventory([installed]),))
    world.cve("CVE-2026-1001", nvd("openbsd", "openssh", end_excl="9.9"), score=9.8)
    result = world.look(1)
    # Port 2222 is another one, in a container perhaps: Debian says nothing about it.
    assert [(f.finding.port, *news(result)[0][:2]) for f in result.news] == [
        (2222, "CVE-2026-1001", Step.SERIOUS)
    ]


# -- older scans with newer ones -------------------------------------------------------


@pytest.mark.parametrize("ports", ["1-65535", "top-1000"])
def test_a_closed_port_takes_its_news_along(world: World, ports: str) -> None:
    grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    # A quick scan after a full one: Nmap said which ports its top 1000 are.
    info = {"ports": ports, "port_numbers": {"nmap": "22,3000"}}
    world.scan(1, web(Service(port=22)), info=info)
    assert news(world.look(2)) == []


def test_a_scan_that_did_not_ask_keeps_the_older_answer(world: World) -> None:
    first = grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.scan(9, web(Service(port=22)), info={"ports": "22"})
    result = world.look(10)
    assert news(result) == [("CVE-2026-1001", Step.SERIOUS, "new", None)]
    assert (result.found[0].scan_id, result.found[0].read) == (first, day(0))
    assert "10 days ago: may have been updated since" in render(result)


def test_an_update_takes_it_away_and_a_return_is_news(world: World) -> None:
    grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    assert len(news(world.look(1))) == 1
    grafana_scan(world, 2, "9.5.4")
    assert world.look(3).found == []
    grafana_scan(world, 4, "9.5.2")  # rolled back: this scan tells it
    assert world.look(5).found == []


def test_what_was_told_stays_told_after_a_new_scan(world: World) -> None:
    grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    assert len(news(world.look(1))) == 1
    world.exploited("CVE-2026-1001", day(2))
    # The scan of day 2 did not ask port 3000; the news is still the first scan's.
    world.scan(2, web(Service(port=22)), info={"ports": "22"})
    assert [n[2] for n in news(world.look(3))] == ["exploited"]
    grafana_scan(world, 4)
    assert news(world.look(5)) == []


def test_another_program_at_the_port_is_only_listed(world: World) -> None:
    grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    gitea = grafana("1.20.0").model_copy(update={"product": "gitea:gitea"})
    world.scan(1, web(), components=(gitea,), runs=(ran(),))
    assert news(world.look(2)) == [("CVE-2026-1001", Step.LISTED, "new", Doubt.NOT_SEEN)]


def test_another_machine_at_the_address_is_only_listed(world: World) -> None:
    services = (GRAFANA, Service(port=22))
    world.scan(0, web(*services), components=(grafana(),), runs=(ran(),))
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.scan(1, web(Service(port=80)), info={"ports": "22,80"})
    assert news(world.look(2)) == [("CVE-2026-1001", Step.LISTED, "new", Doubt.NOT_SEEN)]


def test_a_scan_that_was_never_finished_is_not_used_but_mentioned(world: World) -> None:
    grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    killed = world.scan(1, web(Service(port=22)), finished=False)
    result = world.look(2)
    assert news(result) == [("CVE-2026-1001", Step.SERIOUS, "new", None)]
    assert f"Not used: scan {killed} of 2 December 2026 was not finished." in render(result)


def test_a_scan_without_a_database_is_told_as_a_number(world: World) -> None:
    world.cve("CVE-2023-1001", BEFORE_954, score=9.8)
    scan = grafana_scan(world, with_data=False)
    result = world.look(1)
    assert result.found == [] and headline([result]) == ""
    assert "made without a database: 1 match(es) now" in render(result)
    # The report of that scan can show them (watch_findings).
    (row,) = world.store().watch_findings(scan)
    assert row.data["items"][0]["cve"] == "CVE-2023-1001"
    assert world.look(2).first == {}  # said once
    world.cve("CVE-2026-1002", BEFORE_954, score=9.8)
    assert news(world.look(3)) == [("CVE-2026-1002", Step.SERIOUS, "new", None)]


def test_a_host_is_left_after_ninety_days_and_named(world: World) -> None:
    grafana_scan(world)
    other = grafana(host="10.0.0.6")
    world.scan(60, web(address="10.0.0.6"), components=(other,), runs=(ran(host="10.0.0.6"),))
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    assert [f.finding.host for f in world.look(90).news] == [HOST, "10.0.0.6"]
    result = world.look(91)
    assert {f.finding.host for f in result.found} == {"10.0.0.6"}
    assert "Not compared: 10.0.0.5 (last scan 91 days ago)." in render(result)


def test_a_resumed_scan_counts_from_when_it_read_the_host(world: World) -> None:
    older = grafana_scan(world, 0, "9.5.2")
    grafana_scan(world, 1, "9.5.4")
    store = world.store()
    store.add_tasks(older, [(HOST, "ports", "")])
    world.now = day(5)  # resumed after the newer scan, and Grafana was rolled back
    store.mark_task(older, HOST, "ports", "", "done")
    store.close()
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    result = world.look(6)
    assert news(result) == [("CVE-2026-1001", Step.SERIOUS, "new", None)]
    assert result.found[0].read == day(5)


# -- the operator's decisions ----------------------------------------------------------


def test_an_accepted_risk_is_told_once_when_it_is_exploited(world: World) -> None:
    world.cve("CVE-2026-1001", BEFORE_954, score=5.0)
    scan = grafana_scan(world)
    world.triage(world.store().findings(scan)[0].id, "accepted_risk")
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    result = world.look(1)
    assert news(result) == [] and result.silenced == 1
    world.exploited("CVE-2026-1001")
    assert news(world.look(2)) == [("CVE-2026-1001", Step.EXPLOITED, "exploited", None)]
    assert news(world.look(3)) == []


def test_a_false_positive_stays_silent(world: World) -> None:
    world.cve("CVE-2026-1001", BEFORE_954, score=5.0)
    scan = grafana_scan(world)
    world.triage(world.store().findings(scan)[0].id, "false_positive", until="2026-12-10")
    world.exploited("CVE-2026-1001")
    assert news(world.look(1)) == []
    # The decision has run out, and it is exploited.
    assert [n[:2] for n in news(world.look(10))] == [("CVE-2026-1001", Step.EXPLOITED)]


@pytest.mark.parametrize("state", ["false_positive", "accepted_risk"])
def test_a_decision_on_a_package_and_a_later_vulnerability_in_it(world: World, state: str) -> None:
    for cve in ("CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"):
        world.cve(cve, score=9.8)
    fixes = [dsa("openssl", "CVE-2026-1001", 1, "3.0.16-1")]
    advisories(world.db, *fixes)
    scan = world.scan(0, web(), ssh=(inventory([OPENSSL]),))
    (found,) = [f for f in world.store().findings(scan) if f.cve]
    world.triage(found.id, state)
    fixes.append(dsa("openssl", "CVE-2026-1002", 2, "3.0.17-1"))
    advisories(world.db, *fixes)
    expected: News = [("CVE-2026-1002", Step.SERIOUS, "new", None)]
    assert news(world.look(1)) == (expected if state == "false_positive" else [])
    fixes.append(dsa("openssl", "CVE-2026-1003", 3, "3.0.18-1"))
    advisories(world.db, *fixes)
    world.exploited("CVE-2026-1001")
    world.exploited("CVE-2026-1003")
    told = news(world.look(2))
    third = ("CVE-2026-1003", Step.EXPLOITED, "new", None)
    first = ("CVE-2026-1001", Step.EXPLOITED, "exploited", None)
    assert told == ([third] if state == "false_positive" else [first, third])


# -- the data and Sussus change --------------------------------------------------------


def test_a_rejected_vulnerability_leaves(world: World) -> None:
    scan = grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    assert len(world.look(1).found) == 1
    assert len(world.store().watch_findings(scan)) == 1
    world.cve("CVE-2026-1001")  # NVD takes the products out of a rejected one
    assert world.look(2).found == []
    assert world.store().watch_findings(scan) == []


def test_a_change_in_sussus_is_told_apart(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    world.exploited("CVE-2020-1002")
    grafana_scan(world)
    # As if the matching of that day had not known the name: the data is as old as the scan.
    world.cve("CVE-2020-1001", BEFORE_954, score=9.8)
    world.cve("CVE-2020-1002", BEFORE_954, score=9.8)
    monkeypatch.setattr(compare_module, "fingerprint", lambda: "newer")
    result = world.look(1)
    assert news(result) == [
        ("CVE-2020-1001", Step.SERIOUS, "reads_more", None),
        ("CVE-2020-1002", Step.EXPLOITED, "reads_more", None),
    ]
    text = render(result)
    assert "Sussus reads more than before" in text
    assert headline([result]) == "1 program(s) with new vulnerabilities: 1 exploited"
    # Next time the data is new, and so is what it says.
    world.now = day(2)
    world.cve("CVE-2026-1003", BEFORE_954, score=9.8)
    assert news(world.look(2)) == [("CVE-2026-1003", Step.SERIOUS, "new", None)]


def before_schema_9(world: World, scan: str) -> None:
    store = world.store()
    store._db.execute("DELETE FROM finding_steps")
    data = store.scan_info(scan)
    del data["matching"]
    store._db.execute("UPDATE scan_info SET data = ?", (json.dumps(data),))
    store._db.commit()
    store.close()


def test_a_scan_from_before_schema_9(world: World) -> None:
    """It kept no steps: what it said is read from its findings and the dates in KEV."""
    for number in (1, 2, 3):
        world.cve(f"CVE-2025-100{number}", BEFORE_954, score=5.0)
    before_schema_9(world, grafana_scan(world))
    world.exploited("CVE-2025-1001", day(-30))  # an exploited one is old news
    world.exploited("CVE-2025-1002", day(3))
    world.cve("CVE-2025-1003", BEFORE_954, score=9.8)
    assert news(world.look(4)) == [
        ("CVE-2025-1002", Step.EXPLOITED, "exploited", None),
        ("CVE-2025-1003", Step.SERIOUS, "rated", None),
    ]


# -- the notice of a scheduled scan (schedule/notice.py) --------------------------------


def noticed(
    world: World, old: str, new: str, floor: Severity = Severity.HIGH
) -> tuple[list[str], list[tuple[list[str], bool]]]:
    """New findings' ids and the known ones that are more urgent, as a schedule tells them."""
    store = world.store()
    diff = diff_scans(ScanSnapshot.from_store(store, old), ScanSnapshot.from_store(store, new))
    told, compared = told_before(store, "E", old, new)
    kept = "matching" in store.scan_info(old)
    item = notice.Notice(world.now, "E", "nightly")
    hosts, decisions = store.hosts(new), store.active_triage(world.now.date())
    urgency = notice.Urgency(told, told_by(store, new), compared, kept)
    notice.changes(item, diff, hosts, hosts, decisions, floor, urgency)
    store.close()
    more = f"{len(item.worse_findings)} known finding(s) more urgent"
    if item.worse_findings:
        assert more in item.headline() and item.worth_telling
    return (
        [found["id"] for found in item.new_findings],
        [(found["cves"], found["exploited"]) for found in item.worse_findings],
    )


def test_a_schedule_does_not_repeat_what_watch_told(world: World) -> None:
    old = grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    (found,) = world.look(1).news
    world.cve("CVE-2026-1002", BEFORE_954, score=9.8)
    new = grafana_scan(world, 2)
    fresh, worse = noticed(world, old, new)
    assert len(fresh) == 1 and found.finding.id not in fresh and worse == []
    third = grafana_scan(world, 3)
    assert noticed(world, new, third) == ([], [])


def test_a_schedule_tells_what_watch_told_when_it_is_worse_now(world: World) -> None:
    old = grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=5.0)
    (found,) = world.look(1).news
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    assert noticed(world, old, grafana_scan(world, 2)) == ([found.finding.id], [])


def test_a_schedule_tells_when_a_known_finding_is_exploited(world: World) -> None:
    world.cve("CVE-2026-1001", BEFORE_954, score=5.0)
    world.cve("CVE-2026-1002", BEFORE_954, score=5.0)
    old = grafana_scan(world)
    world.exploited("CVE-2026-1001")
    world.cve("CVE-2026-1002", BEFORE_954, score=7.5)
    new = grafana_scan(world, 1)
    exploited = (["CVE-2026-1001"], True)
    # An exploited one is told below the schedule's limit too; a new score is not.
    assert noticed(world, old, new, Severity.CRITICAL) == ([], [exploited])
    ids = [f.id for f in world.store().findings(new) if f.cve == ("CVE-2026-1001",)]
    world.triage(ids[0], "accepted_risk")
    assert sorted(noticed(world, old, new)[1]) == [exploited, (["CVE-2026-1002"], False)]
    world.triage(ids[0], "false_positive")
    assert noticed(world, old, new)[1] == [(["CVE-2026-1002"], False)]


def test_a_schedule_tells_when_a_package_gets_another_vulnerability(world: World) -> None:
    for cve in ("CVE-2026-1001", "CVE-2026-1002"):
        world.cve(cve, score=8.0)
    fixes = [dsa("openssl", "CVE-2026-1001", 1, "3.0.16-1")]
    advisories(world.db, *fixes)
    old = world.scan(0, web(), ssh=(inventory([OPENSSL]),))
    advisories(world.db, *fixes, dsa("openssl", "CVE-2026-1002", 2, "3.0.17-1"))
    new = world.scan(1, web(), ssh=(inventory([OPENSSL]),))
    assert noticed(world, old, new) == ([], [(["CVE-2026-1002"], False)])


def test_a_schedule_says_nothing_about_steps_the_old_scan_did_not_keep(world: World) -> None:
    world.cve("CVE-2026-1001", BEFORE_954, score=5.0)
    old = grafana_scan(world)
    before_schema_9(world, old)
    world.exploited("CVE-2026-1001")
    assert noticed(world, old, grafana_scan(world, 1)) == ([], [])


# -- in words --------------------------------------------------------------------------


def test_one_line_per_program(world: World) -> None:
    evil = grafana().model_copy(update={"label": "Gra\x1b[31mfana"})
    world.scan(0, web(), components=(evil,), runs=(ran(),))
    assert "Nothing new since the scans." in render(world.look(0.1))
    for number in range(1, 6):
        world.cve(f"CVE-2026-100{number}", BEFORE_954, score=9.8)
    world.cve("CVE-2026-1006", BEFORE_954, score=5.0)
    world.exploited("CVE-2026-1005", day(1))
    result = world.look(2, tell=False)
    text = render(result)
    (line,) = [row for row in text.splitlines() if row.startswith("EXPLOITED")]
    assert "10.0.0.5:3000" in line and "\x1b" not in text
    assert "CVE-2026-1005, in KEV since 2 December 2026; 5 less urgent (new)" in line
    assert "seen 1 December 2026; update to 9.5.4 or later" in text
    assert headline([result]) == "1 program(s) with new vulnerabilities: 1 exploited"
    assert "Grafana" not in headline([result]) and HOST not in headline([result])
    ids = [f.finding.id for f in result.found]
    assert not any(key in text for key in ids)
    assert all(key in render(result, everything=True) for key in ids)
    (program,) = to_dict(result)["programs"]
    assert json.dumps(program) and len(program["vulnerabilities"]) == 6


def test_old_and_missing_data_is_said_first(world: World) -> None:
    grafana_scan(world)
    result = world.look(8)
    assert "OLD DATA: nvd" in render(result).splitlines()[1]
    assert "Never fetched: kev" in render(result)
