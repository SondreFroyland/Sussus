"""``sussus watch``: stored scans compared with later data (docs/new-cves.md)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    REST,
    CheckRun,
    ComponentSeen,
    Confidence,
    Evidence,
    Finding,
    ProgramSeen,
    Severity,
)
from sussus.matching import stored as stored_module
from sussus.matching.stored import match_components
from sussus.recognition.products import shown_by
from sussus.report.diff import Change, ScanSnapshot, diff_scans
from sussus.report.html import since_elsewhere
from sussus.report.since import SinceScan, since_scan
from sussus.scan.runner import ScanSummary
from sussus.schedule import notice
from sussus.service import scan as scan_service
from sussus.service import watch as watch_service
from sussus.service.schedule import HELD_BACK, Judged, _known, _news, _urgency
from sussus.ssh.inventory import SshHostResult
from sussus.ssh.parse import Package
from sussus.store import db as store_module
from sussus.store.db import EngagementStore, TriageRecord
from sussus.vulndb import db as vulndb_module
from sussus.vulndb.db import READERS, VulnDb
from sussus.vulndb.models import (
    Affected,
    CveRecord,
    DistroFix,
    EolProduct,
    EolRelease,
    KevEntry,
    Metric,
)
from sussus.vulndb.sources.cvelist import parse_record
from sussus.watch import compare as compare_module
from sussus.watch.compare import Comparison, compare, keep
from sussus.watch.steps import Doubt, Step
from sussus.watch.text import headline, lines, render, rows, summary, table, to_dict
from tests.unit.test_distro_match import inventory
from tests.unit.test_distro_match import store as advisories
from tests.unit.test_matcher import V31, httpd, nvd
from tests.unit.test_windows_match import _load as windows_data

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
        cursor = {"reader": READERS[source]} if source in READERS else {}
        with self.db.transaction():
            self.db.set_sync_state(source, cursor=cursor, records=1)

    def read_by_an_older_sussus(self, source: str = "nvd") -> None:
        with self.db.transaction():
            self.db._db.execute("UPDATE source_sync SET cursor = '{}' WHERE source = ?", (source,))

    def cve(
        self,
        cve: str,
        *affected: Affected,
        score: float | None = None,
        published: str = "",
        changed: str = "",
    ) -> None:
        metrics = () if score is None else (Metric("nvd", "3.1", V31, score),)
        record = CveRecord(
            cve,
            published=published,
            modified=changed,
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
            none = self.path.parent / "none.sqlite"  # a test can put a damaged one there
            database = self.db.path if with_data else none
            done = scan_service.finalize_findings(summary, scan, self.path, database)
            assert (done.error is None) is (with_data or not none.exists())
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


def of_check(*cves: str) -> Finding:
    """What a check found itself, without the database."""
    return Finding(
        id=Finding.new_id(HOST, "tcp", 445, "smb-ms17-010"),
        host=HOST,
        port=445,
        plugin_id="smb-ms17-010",
        title="MS17-010",
        severity=Severity.HIGH,
        severity_source="plugin",
        cve=cves,
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary="seen"),
        first_seen=START,
        last_seen=START,
    )


SMB, SMB_CHECK = web(Service(port=445)), (ran(445, "smb-ms17-010"),)


def test_a_check_finding_whose_vulnerability_becomes_exploited(world: World) -> None:
    found = of_check("CVE-2017-0143", "CVE-2017-0144")
    world.scan(0, SMB, findings=(found,), runs=SMB_CHECK)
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


NGINX_FIX = dsa("nginx", "CVE-2026-1000", 1, "1.22.1-9+deb12u2")


def nginx(version: str = "1.22.1") -> Service:
    cpe = f"cpe:2.3:a:f5:nginx:{version}:*:*:*:*:*:*:*"
    return Service(port=80, name="http", product="nginx", version=version, cpe23=(cpe,))


def dpkg(name: str, version: str, source: str = "") -> Package:
    return Package(name, version, "amd64", source or name, version)


@pytest.mark.parametrize(
    ("version", "installed", "decides"),
    [
        ("1.22.1", "1.22.1-9+deb12u3", True),
        ("1.22.1", "1.22.1-9", True),
        ("1.28.0", "1.28.0-1~bookworm", False),  # nginx.org's own
        ("1.22.1", "1.22.1-1~bookworm", False),
        ("1.27.0", "1.22.1-9+deb12u3", False),  # another one, in a container
    ],
)
def test_only_the_distributions_own_package_decides(
    world: World, version: str, installed: str, decides: bool
) -> None:
    advisories(world.db, NGINX_FIX)
    world.scan(0, web(nginx(version)), ssh=(inventory([dpkg("nginx", installed)]),))
    world.cve("CVE-2026-1001", nvd("f5", "nginx", end_excl="1.30.1"), score=9.8)
    world.exploited("CVE-2026-1001")
    serious: News = [("CVE-2026-1001", Step.EXPLOITED, "new", None)]
    assert news(world.look(1)) == ([] if decides else serious)


def test_a_package_that_the_distribution_does_not_know_does_not_decide(world: World) -> None:
    """Grafana from its makers' repository, in the version it shows."""
    advisories(world.db, NGINX_FIX)
    installed = inventory([dpkg("grafana", "9.5.2"), dpkg("nginx", "1.22.1-9+deb12u3")])
    world.scan(0, web(), components=(grafana(),), runs=(ran(),), ssh=(installed,))
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    assert news(world.look(1)) == [("CVE-2026-1001", Step.SERIOUS, "new", None)]


def test_a_helper_package_does_not_decide_for_a_container(world: World) -> None:
    advisories(world.db, dsa("apache2", "CVE-2026-1000", 1, "2.4.62-1~deb12u2"))
    tools = dpkg("apache2-utils", "2.4.62-1~deb12u2", "apache2")
    world.scan(0, web(httpd("2.4.56", os_hint="Debian")), ssh=(inventory([tools]),))
    world.cve("CVE-2026-1001", nvd("apache", "http_server", end_excl="2.4.60"), score=9.8)
    world.exploited("CVE-2026-1001")
    assert news(world.look(1)) == [("CVE-2026-1001", Step.EXPLOITED, "new", Doubt.PACKAGED)]


@pytest.mark.parametrize("login_first", [True, False])
def test_a_scan_without_a_login_has_the_other_ones_package_list(
    world: World, login_first: bool
) -> None:
    advisories(world.db, NGINX_FIX)
    ssh = (inventory([dpkg("nginx", "1.22.1-9+deb12u3")]),)
    with_login = web(nginx()) if login_first else web(Service(port=22))
    ports = {"ports": "80" if login_first else "22"}
    for when, logs_in in enumerate((login_first, not login_first)):
        if logs_in:
            world.scan(when, with_login, ssh=ssh, info=ports)
        else:
            world.scan(when, web(nginx()), info={"ports": "80"})
    world.cve("CVE-2026-1001", nvd("f5", "nginx", end_excl="1.30.1"), score=9.8)
    assert news(world.look(3)) == []


def test_a_distribution_past_its_own_end_does_not_decide(world: World) -> None:
    release = EolRelease("12", eol_from="2026-12-10")
    product = EolProduct("debian", label="Debian", releases=(release,))
    with world.db.transaction():
        world.db.replace_eol([product])
    advisories(world.db, NGINX_FIX)
    world.scan(0, web(nginx()), ssh=(inventory([dpkg("nginx", "1.22.1-9+deb12u3")]),))
    row = nvd("f5", "nginx", end_excl="1.30.1")
    world.cve("CVE-2026-1001", row, score=9.8)
    assert news(world.look(1)) == []
    # A release without fixes says nothing about what is found from now on.
    world.cve("CVE-2026-1002", row, score=9.8)
    assert ("CVE-2026-1002", Step.SERIOUS, "new", None) in news(world.look(11))


@pytest.mark.parametrize(
    ("cpe", "package", "version"),
    [
        ("exim:exim", "exim4", "4.96"),
        ("apache:tomcat", "tomcat10", "10.1.34"),
        ("proftpd:proftpd", "proftpd-dfsg", "1.3.8"),
        ("mariadb:mariadb", "mariadb-10.6", "10.6.22"),
        ("dropbear_ssh_project:dropbear_ssh", "dropbear", "2022.83"),
        ("nodejs:node.js", "nodejs", "18.19.0"),
    ],
)
def test_a_package_with_another_name_than_the_program(
    world: World, cpe: str, package: str, version: str
) -> None:
    vendor, _, product = cpe.partition(":")
    advisories(world.db, dsa(package, "CVE-2026-1000", 1, f"{version}-1+deb12u1"))
    service = Service(port=80, version=version, cpe23=(f"cpe:2.3:a:{cpe}:{version}:*:*:*:*:*:*:*",))
    world.scan(0, web(service), ssh=(inventory([dpkg(package, f"{version}-1+deb12u1")]),))
    world.cve("CVE-2026-1001", nvd(vendor, product, end_excl="99999"), score=9.8)
    assert news(world.look(1)) == []


def test_an_end_of_life_behind_a_packaged_web_server(world: World) -> None:
    products = [
        EolProduct(
            name, label=name, identifiers=((*cpe,),), releases=(EolRelease(cycle, eol_from=ends),)
        )
        for name, cpe, cycle, ends in (
            ("grafana", ("grafana", "grafana"), "9.5", "2026-12-10"),
            ("php", ("php", "php"), "8.2", "2026-12-10"),
        )
    ]
    with world.db.transaction():
        world.db.replace_eol(products)
    apache = httpd("2.4.62", os_hint="Debian")
    advisories(
        world.db,
        dsa("apache2", "CVE-2026-1000", 1, "2.4.62-1~deb12u2"),
        dsa("php8.2", "CVE-2026-1000", 1, "8.2.26-1~deb12u1"),
    )
    installed = [dpkg("apache2", "2.4.62-1~deb12u2"), dpkg("php8.2", "8.2.26-1~deb12u1")]
    php = grafana("8.2.26", port=80).model_copy(update={"product": "php:php", "label": "PHP"})
    components = (grafana(port=80), php)
    more: Any = {"components": components, "runs": (ran(80),)}
    world.scan(0, web(apache), ssh=(inventory(installed),), **more)
    result = world.look(11)
    # Debian keeps its PHP; nobody keeps the Grafana.
    assert news(result) == [("", Step.SERIOUS, "end_of_life", None)]
    assert result.found[0].finding.component == "grafana:grafana"


def at_two_names(check: str, port: int, *read: ComponentSeen | None) -> dict[str, Any]:
    """What ``check`` read by address and at www; None: no answer."""
    asked = ((site, one) for site, one in zip(("", "www.test"), read, strict=True))
    parts, runs = [], []
    for site, one in asked:
        status = "ran" if one is not None else "no_result"
        runs.append(CheckRun(host=HOST, port=port, plugin_id=check, status=status, site=site))
        if one is not None:
            changes = {"plugin_id": check, "port": port, "sites": (site,) if site else ()}
            parts.append(one.model_copy(update=changes))
    return {"components": tuple(parts), "runs": tuple(runs)}


def php(version: str) -> ComponentSeen:
    return grafana(version).model_copy(update={"product": "php:php", "label": "PHP"})


@pytest.mark.parametrize(("by_address", "at_www"), [("8.2.26", "8.1.0"), ("8.2.26", "8.3.0")])
def test_a_package_does_not_decide_for_another_version_at_a_name(
    world: World, by_address: str, at_www: str
) -> None:
    """Debian's PHP answers by address, and a container behind the web server by its name."""
    product = EolProduct(
        "php",
        label="PHP",
        identifiers=(("php", "php"),),
        releases=tuple(
            EolRelease(cycle, eol_from=ends)
            for cycle, ends in (("8.1", "2026-12-10"), ("8.2", "2027-12-10"), ("8.3", "2028-12-10"))
        ),
    )
    with world.db.transaction():
        world.db.replace_eol([product])
    advisories(
        world.db,
        dsa("apache2", "CVE-2026-1000", 1, "2.4.62-1~deb12u2"),
        dsa("php8.2", "CVE-2026-1000", 1, "8.2.26-1~deb12u1"),
    )
    installed = [dpkg("apache2", "2.4.62-1~deb12u2"), dpkg("php8.2", "8.2.26-1~deb12u1")]
    apache = web(httpd("2.4.62", os_hint="Debian"))
    login: Any = {"ssh": (inventory(installed),)}
    both = at_two_names("web-app-versions", 80, php(by_address), php(at_www))
    world.scan(0, apache, **login, **both)
    world.cve("CVE-2026-1001", nvd("php", "php", end_excl="8.4"), score=9.8)
    world.exploited("CVE-2026-1001")
    result = world.look(1)
    assert news(result) == [("CVE-2026-1001", Step.EXPLOITED, "new", Doubt.PACKAGED)]
    (told,) = result.found
    assert told.finding.matched is not None and told.finding.matched.version == at_www
    if at_www == "8.1.0":
        assert "end_of_life" in {why for _, _, why, _ in news(world.look(11))}
    # The same one at both is the package, and Debian's advisories decide.
    same = at_two_names("web-app-versions", 80, php(by_address), php(by_address))
    world.scan(12, apache, **login, **same)
    world.cve("CVE-2026-1002", nvd("php", "php", end_excl="8.4"), score=9.8)
    assert not {cve for cve, *_ in news(world.look(13))} & {"CVE-2026-1002"}


def test_a_packaged_program_past_its_end_is_not_an_update(world: World) -> None:
    product = EolProduct(
        "php",
        label="PHP",
        identifiers=(("php", "php"),),
        releases=(EolRelease("8.2", eol_from="2026-12-10"),),
    )
    with world.db.transaction():
        world.db.replace_eol([product])
    php = grafana("8.2.26", port=80).model_copy(update={"product": "php:php", "label": "PHP"})
    world.scan(0, web(httpd("2.4.62", os_hint="Debian")), components=(php,), runs=(ran(80),))
    result = world.look(11)
    assert news(result) == [("", Step.LISTED, "end_of_life", Doubt.PACKAGED)]
    assert "no longer gets security updates" in render(result, everything=True)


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


@pytest.mark.parametrize("during", [None, {}, {"nvd": START.isoformat()}])
def test_an_update_counts_whatever_data_the_newer_scan_had(world: World, during: Any) -> None:
    """``diff`` does not call a finding closed by a scan whose database lacked its source.
    Here every scan is matched with the data of now."""
    world.now = day(1)
    world.cve("CVE-2025-1000", BEFORE_954, score=9.8)
    first = world.scan(1, web(nginx(), GRAFANA), components=(grafana(),), runs=(ran(),))
    updated = web(nginx("1.29.4"), GRAFANA)
    second = world.scan(2, updated, components=(grafana("9.5.4"),), runs=(ran(),))
    store = world.store()
    for scan, sources in ((first, {"nvd": day(1).isoformat()}), (second, during)):
        states = [{"source": s, "last_success": at} for s, at in (sources or {}).items()]
        extra = {} if sources is None else {"component_sources": sources}
        store.update_scan_info(scan, vulndb=states, **extra)
    old, new = (ScanSnapshot.from_store(store, scan) for scan in (first, second))
    kept = [e.reason for e in diff_scans(old, new).entries if e.change == "not_retested"]
    assert set(kept) == {"no_database"}
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.cve("CVE-2026-1002", nvd("f5", "nginx", end_excl="1.29"), score=9.8)
    assert news(world.look(3)) == []
    assert world.look(4).gone == []


@pytest.mark.parametrize(
    "run",
    [
        ran().model_copy(update={"status": "no_result", "detail": "HTTP 503 to every request"}),
        ran().model_copy(update={"status": "not_run", "detail": "the scan stopped"}),
        ran(),  # it answered, and showed no version
    ],
)
def test_a_program_that_did_not_answer_is_not_gone(world: World, run: CheckRun) -> None:
    first = grafana_scan(world)
    components = (grafana(""),) if run.status == "ran" else ()
    world.scan(1, web(), components=components, runs=(run,))
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    result = world.look(2)
    assert news(result) == [("CVE-2026-1001", Step.SERIOUS, "new", None)]
    assert result.found[0].scan_id == first and world.look(3).gone == []


def scan_of_sites(world: World, when: float, gap: str = "", **versions: str) -> str:
    """Grafana at names of one label, and what ``web-product`` could not tell."""
    (version, *_) = versions.values()
    run = ran().model_copy(update={"status": "no_result", "detail": gap}) if gap else ran()
    made = world.scan(when, web(), components=(grafana(version),), runs=(run,))
    store = world.store()
    store.save_programs(
        made,
        [
            ProgramSeen(
                host=HOST,
                port=3000,
                site=f"{label}.test",
                program="Grafana",
                product="grafana:grafana",
                version=one,
                status=200,
            )
            for label, one in versions.items()
        ],
    )
    store.close()
    return made


def test_a_program_at_a_site_that_a_newer_scan_did_not_ask_is_not_gone(world: World) -> None:
    first = scan_of_sites(world, 0, a="9.5.2", b="9.5.2")
    scan_of_sites(world, 1, a="9.5.4")
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    result = world.look(2)
    assert [f.scan_id for f in result.found] == [first]
    scan_of_sites(world, 3, a="9.5.4", b="9.5.4")
    assert world.look(4).found == []


def test_an_update_ends_the_old_version_also_with_a_gap_elsewhere(world: World) -> None:
    """A proxy that answers 503 by address does so in every scan, and the old version would
    be told as exploited until its scan is ninety days old."""
    gap = "asked by address: the start page answered 503"
    scan_of_sites(world, 0, gap, a="9.5.2")
    scan_of_sites(world, 1, gap, a="11.2.0")
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.exploited("CVE-2026-1001")
    assert world.look(2).found == []


JQUERY = nvd("jquery", "jquery", end_excl="3.5.0")


@pytest.mark.parametrize(("by_address", "at_www"), [("1.12.4", "3.4.1"), ("3.4.1", "1.12.4")])
def test_two_versions_of_two_names_are_one_finding_at_both(
    world: World, by_address: str, at_www: str
) -> None:
    """The newer scan got no answer by address, so the old version there may still run."""

    def jquery(version: str) -> ComponentSeen:
        changes = {"product": "jquery:jquery", "label": "jQuery", "version": version}
        return grafana().model_copy(update=changes)

    check = "web-app-versions"
    world.scan(0, web(), **at_two_names(check, 3000, jquery(by_address), jquery(at_www)))
    world.scan(1, web(), **at_two_names(check, 3000, None, jquery("3.7.1")))
    world.cve("CVE-2026-1001", JQUERY, score=9.8)
    result = world.look(2)
    assert news(result) == [("CVE-2026-1001", Step.SERIOUS, "new", None)]
    (told,) = result.found
    assert set(told.finding.sites) == {"", "www.test"} and told.finding.hostname == "www.test"
    # A decision about it holds for the names it was seen by, as for a finding of a scan.
    with closing(world.store()) as store:
        assert store.finding_sites(told.finding.id) == told.finding.sites
        assert store.finding_sites("unknown") == ()


def test_another_name_of_the_port_is_no_other_program(world: World) -> None:
    """www gave no answer, and the address shows what it always did."""

    def page(product: str, version: str) -> ComponentSeen:
        changes = {"product": product, "label": product, "version": version}
        return grafana().model_copy(update=changes)

    check, wordpress = "web-app-versions", page("wordpress:wordpress", "6.3.1")
    drupal = page("drupal:drupal", "9.1")
    world.scan(0, web(), **at_two_names(check, 3000, wordpress, wordpress))
    world.scan(1, web(), **at_two_names(check, 3000, drupal, None))
    world.cve("CVE-2026-1001", nvd("wordpress", "wordpress", end_excl="6.4"), score=9.8)
    assert news(world.look(2)) == [("CVE-2026-1001", Step.SERIOUS, "new", None)]
    # Another program at both of them.
    world.scan(3, web(), **at_two_names(check, 3000, drupal, drupal))
    world.exploited("CVE-2026-1001")
    ((_, step, _, doubt),) = news(world.look(4)) or [("", Step.LISTED, "", Doubt.NOT_SEEN)]
    assert (step, doubt) == (Step.LISTED, Doubt.NOT_SEEN)


def seen_by_name(
    world: World, when: float, *seen: tuple[str, str, str, str], gap: str = "", kept: bool = True
) -> str:
    """What ``web-product`` stores of (site, program, product, version) on port 3000. Two sites
    with one version have one component. ``kept``: a scan from before schema 8 has no programs."""
    parts = dict.fromkeys(
        grafana(version).model_copy(update={"product": product, "label": program})
        for _, program, product, version in seen
    )
    run = ran().model_copy(update={"status": "no_result", "detail": gap}) if gap else ran()
    made = world.scan(when, web(), components=tuple(parts), runs=(run,))
    with closing(world.store()) as store:
        store.save_programs(
            made,
            [
                ProgramSeen(
                    host=HOST,
                    port=3000,
                    site=site,
                    program=program,
                    product=shown_by(product),
                    version=version if product == shown_by(product) else "5.21",
                    status=200,
                )
                for site, program, product, version in seen
                if kept
            ],
        )
    return made


CORE = ("Pi-hole", "pi-hole:pi-hole")
OTHER_PROGRAM = ("Gitea", "gitea:gitea", "1.24.0")


@pytest.mark.parametrize(
    ("later", "doubt"),
    [
        ([("", *CORE, "5.18.3")], None),  # updated there, and www did not answer
        ([("", *OTHER_PROGRAM)], None),
        ([("", *OTHER_PROGRAM), ("www.test", *OTHER_PROGRAM)], Doubt.NOT_SEEN),
    ],
)
def test_a_part_of_a_program_is_as_gone_as_the_program(
    world: World, later: list[tuple[str, str, str, str]], doubt: Doubt | None
) -> None:
    """Pi-hole's core has no row of its own in the list of programs."""
    seen_by_name(world, 0, ("", *CORE, "5.17.2"), ("www.test", *CORE, "5.17.2"))
    silent = "asked by name: www.test (ConnectionError)"
    seen_by_name(world, 1, *later, gap=silent if len(later) == 1 else "")
    world.cve("CVE-2026-1001", nvd("pi-hole", "pi-hole", end_excl="5.18"), score=9.8)
    ((_, step, _, why),) = news(world.look(2))
    assert (step, why) == (Step.LISTED if doubt else Step.SERIOUS, doubt)


def test_a_program_with_another_product_name_is_the_same_program(world: World) -> None:
    """Jupyter says which of the two it is at ``/api``, and somebody closed that."""
    seen_by_name(world, 0, ("", "Jupyter", "jupyter:notebook", "6.4.0"))
    seen_by_name(world, 1, ("", "Jupyter", "jupyter:jupyter_server", ""))
    world.cve("CVE-2026-1001", nvd("jupyter", "notebook", end_excl="6.4.12"), score=9.8)
    assert news(world.look(2)) == [("CVE-2026-1001", Step.SERIOUS, "new", None)]


@pytest.mark.parametrize("kept", [True, False])
def test_a_program_that_was_replaced_at_its_name_is_not_seen(world: World, kept: bool) -> None:
    grafana_at = ("Grafana", "grafana:grafana", "9.5.2")
    seen_by_name(world, 0, ("www.test", *grafana_at), kept=kept)
    seen_by_name(world, 1, ("www.test", "Gitea", "gitea:gitea", "1.24.0"))
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    assert news(world.look(2)) == [("CVE-2026-1001", Step.LISTED, "new", Doubt.NOT_SEEN)]


@pytest.mark.parametrize("version", ["", "9.5.4"])
def test_a_program_of_an_old_scan_is_looked_for_at_every_name(world: World, version: str) -> None:
    """The scan did not store which name showed it."""
    seen_by_name(world, 0, ("www.test", "Grafana", "grafana:grafana", "9.5.2"), kept=False)
    here = ("www.test", "Grafana", "grafana:grafana", version)
    seen_by_name(world, 1, ("", *OTHER_PROGRAM), here)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    assert [doubt for *_, doubt in news(world.look(2))] == ([] if version else [None])


@pytest.mark.parametrize("check", ["web-app-versions", "web-product"])
@pytest.mark.parametrize("port", [3000, 443])
def test_a_program_whose_address_now_leads_to_another_one_is_not_seen(
    world: World, check: str, port: int
) -> None:
    """It was at the address, which now sends everyone to www, on another port perhaps."""
    here = web(Service(port=443, name="https", tls=True))
    host = here.model_copy(update={"services": (GRAFANA, *here.services)})
    first = grafana().model_copy(update={"plugin_id": check})
    world.scan(0, host, components=(first,), runs=(ran(plugin_id=check),))
    with closing(world.store()) as store:
        (old,) = store.scans()
        store.save_programs(old.id, [at_site("", 3000, "Grafana", "grafana:grafana", "9.5.2")])
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)

    def later(when: float, *seen: ProgramSeen, by_name: str = "ran") -> list[Doubt | None]:
        led = {"*": f"https://www.test:{port}"}
        sent = ran(plugin_id=check).model_copy(update={"moved_to": led})
        named = [
            CheckRun(host=HOST, port=p, plugin_id=check, status=by_name, site="www.test")
            for p in sorted({3000, port})
        ]
        parts = tuple(
            ComponentSeen(
                host=HOST,
                port=p.port,
                product=p.product,
                version=p.version,
                plugin_id=check,
                sites=(p.site,) if check == "web-app-versions" else (),
            )
            for p in seen
        )
        runs = (sent, *named) if check == "web-app-versions" else (sent, ran(443, check))
        made = world.scan(when, host, components=parts, runs=runs)
        with closing(world.store()) as store:
            # The name answers on both ports, with a redirect on this one.
            here = [at_site("", 3000), *([at_site("www.test", 3000)] if port != 3000 else [])]
            store.save_programs(made, [*here, *seen])
        return [doubt for *_, doubt in news(world.look(when + 0.5, tell=False))]

    assert later(1, by_name="no_result") == [None]
    assert later(2, at_site("www.test", port, "Grafana", "grafana:grafana", "")) == [None]
    assert later(3, at_site("www.test", port, "Gitea", "gitea:gitea", "1.24.0")) == [Doubt.NOT_SEEN]
    # Updated: the version was read where the address leads.
    if check == "web-product":
        assert later(4, at_site("www.test", port, "Grafana", "grafana:grafana", "9.5.4")) == []


@pytest.mark.parametrize("sent_on", [False, True])
@pytest.mark.parametrize("still", ["wordpress:wordpress", "drupal:drupal"])
def test_a_hidden_version_is_not_another_program(world: World, sent_on: bool, still: str) -> None:
    """``expose_php=Off``. What the same page or the site behind the redirect also showed
    before has not replaced PHP; another program there has."""
    check, port = "web-app-versions", 443 if sent_on else 3000
    here = web(GRAFANA, Service(port=443, name="https", tls=True))
    site = "www.test" if sent_on else ""
    old, new = (
        grafana("6.5").model_copy(
            update={"plugin_id": check, "product": product, "port": port, "sites": (site,)}
        )
        for product in ("wordpress:wordpress", still)
    )
    hidden = php("8.1.2").model_copy(update={"plugin_id": check})
    led = {"*": f"https://www.test:{port}"} if sent_on else {}
    runs = [ran(plugin_id=check).model_copy(update={"moved_to": led}), ran(443, check)]
    runs += [
        CheckRun(host=HOST, port=p, plugin_id=check, status="ran", site="www.test")
        for p in (3000, 443)
    ]
    world.scan(0, here, components=(hidden, old), runs=tuple(runs))
    world.scan(1, here, components=(new,), runs=tuple(runs))
    world.cve("CVE-2026-1001", nvd("php", "php", end_excl="8.2.20"), score=9.8)
    replaced = still != "wordpress:wordpress"
    assert [doubt for *_, doubt in news(world.look(2))] == [Doubt.NOT_SEEN if replaced else None]


def at_site(
    site: str, port: int, program: str = "", product: str = "", version: str = ""
) -> ProgramSeen:
    return ProgramSeen(
        host=HOST,
        port=port,
        site=site,
        program=program,
        product=product,
        version=version,
        status=200,
    )


ROUNDCUBE = ("Roundcube", "roundcube:webmail")


@pytest.mark.parametrize(
    ("container", "told"), [("1.6.1", True), ("1.6.6", True), ("1.6.9", False), ("1.6.5", False)]
)
def test_a_package_does_not_decide_for_a_container_that_web_product_read(
    world: World, container: str, told: bool
) -> None:
    """Its finding tells one version, and at no name; the package list holds for its own."""
    advisories(
        world.db,
        dsa("apache2", "CVE-2026-1000", 1, "2.4.62-1~deb12u2"),
        dsa("roundcube", "CVE-2026-1000", 1, "1.6.5+dfsg-1+deb12u4"),
    )
    installed = [
        dpkg("apache2", "2.4.62-1~deb12u2"),
        dpkg("roundcube", "1.6.5+dfsg-1+deb12u4"),
    ]
    program, product = ROUNDCUBE
    parts = dict.fromkeys(
        grafana(version).model_copy(update={"product": product, "label": program})
        for version in sorted({"1.6.5", container})
    )
    login: Any = {"ssh": (inventory(installed),)}
    world.scan(0, web(), components=tuple(parts), runs=(ran(),), **login)
    world.cve("CVE-2026-1001", nvd("roundcube", "webmail", end_excl="1.6.8"), score=9.8)
    world.exploited("CVE-2026-1001")
    expected = [("CVE-2026-1001", Step.EXPLOITED, "new", None)] if told else []
    result = world.look(1)
    assert news(result) == expected
    # A scan tells what it found, and files the rest as decided.
    later = world.scan(2, web(), components=tuple(parts), runs=(ran(),), **login)
    with closing(world.store()) as store:
        why = {s.why for s in store.steps(later) if "CVE-2026-1001" in str(s.steps)}
    assert why == {"scan" if told else "decided"}


def test_a_program_of_web_product_is_looked_for_at_its_own_name(world: World) -> None:
    scan_of_sites(world, 0, a="9.5.2")
    gap = "asked by name: a.test (the start page answered 503)"
    other = {"product": "gitea:gitea", "version": "1.22.0"}
    run = ran().model_copy(update={"status": "no_result", "detail": gap})
    parts = (grafana().model_copy(update=other | {"label": "Gitea"}),)
    newer = world.scan(1, web(), components=parts, runs=(run,))
    seen = {"host": HOST, "port": 3000, "site": "b.test", "program": "Gitea", "status": 200}
    with closing(world.store()) as store:
        store.save_programs(newer, [ProgramSeen.model_validate(seen | other)])
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.exploited("CVE-2026-1001")
    assert news(world.look(2)) == [("CVE-2026-1001", Step.EXPLOITED, "new", None)]


def windows_scan(world: World, when: float, port: int, *found: Finding, **runs: str) -> str:
    """A Windows Server 2008 R2 whose version was read on ``port``."""
    seen = grafana("6.1.7601", port=port).model_copy(
        update={"product": "windows:microsoft:windows", "plugin_id": "windows-version"}
    )
    checks = [ran(port, "windows-version")]
    for check, status in runs.items():
        name = check.replace("_", "-")
        checks.append(ran(port, name).model_copy(update={"status": status, "detail": "reset"}))
    host = web(Service(port=port, name="microsoft-ds"))
    return world.scan(when, host, components=(seen,), findings=found, runs=tuple(checks))


def eternal_blue_in_kev(world: World) -> None:
    record = parse_record(windows_data("cvelist-CVE-2017-0143.json"))
    assert record is not None
    entry = KevEntry(
        record.cve_id,
        date_added=world.now.date().isoformat(),
        vendor_project="Microsoft",
        product="Windows",
    )
    with world.db.transaction():
        world.db.upsert_cves("cvelist", [record])
        world.db.replace_kev([entry])
    world.synced("cvelist")
    world.synced("kev")


@pytest.mark.parametrize("confirmed", [True, False])
def test_a_guess_that_a_newer_scan_confirmed_is_told_as_the_finding_only(
    world: World, confirmed: bool
) -> None:
    first = windows_scan(world, 0, 445, smb_ms17_010="no_result")
    if confirmed:
        second = windows_scan(
            world, 1, 445, of_check("CVE-2017-0143", "CVE-2017-0144"), smb_ms17_010="ran"
        )
    else:  # another port only: the guess is all there is
        second = world.scan(1, web(Service(port=80)), info={"ports": "80"})
    world.now = day(2)
    eternal_blue_in_kev(world)
    result = world.look(2)
    expected = (second, "smb-ms17-010") if confirmed else (first, "windows-kev")
    assert [(f.scan_id, f.finding.plugin_id) for f in result.found] == [expected]
    since = [since_scan(world.store(), scan, {}) for scan in (first, second)]
    assert [bool(one and one.found) for one in since] == [not confirmed, confirmed]


def test_a_guess_that_moved_to_another_port_is_told_once(world: World) -> None:
    """The Windows version was read on 139, and on 445 after 139 was closed."""
    windows_scan(world, 0, 139)
    second = windows_scan(world, 1, 445)
    world.now = day(2)
    eternal_blue_in_kev(world)
    result = world.look(2)
    assert [(f.scan_id, f.finding.port) for f in result.found] == [(second, 445)]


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
    line = f"Scan {killed} of 2 December 2026 was not finished: it is not used."
    assert line in render(result)


def test_a_scan_without_a_database_is_told_as_a_number(world: World) -> None:
    world.cve("CVE-2023-1001", BEFORE_954, score=9.8)
    scan = grafana_scan(world, with_data=False)
    result = world.look(1)
    assert result.found == [] and headline([result]) == ""
    assert "made without a database: 1 match(es) now" in render(result)
    # The report of that scan can show them (watch_findings).
    (row,) = world.store().watch_findings(scan)
    assert row.data["items"][0]["cve"] == "CVE-2023-1001"
    # It stays a number, and it stays in the report, whatever comes later.
    world.cve("CVE-2026-1002", BEFORE_954, score=9.8)
    for when in (2, 3):
        result = world.look(when)
        assert "made without a database: 1 match(es) now" in render(result)
        assert {f.finding.cve for f in result.found} == {("CVE-2026-1002",)}
        assert news(result) == ([("CVE-2026-1002", Step.SERIOUS, "new", None)] * (when == 2))
        assert len(world.store().watch_findings(scan)) == 2


def test_the_first_news_after_a_scan_without_a_database_is_news(world: World) -> None:
    grafana_scan(world, with_data=False)
    assert news(world.look(1)) == [] and world.look(1).first == {}
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    result = world.look(2)
    assert news(result) == [("CVE-2026-1001", Step.SERIOUS, "new", None)] and result.first == {}


def test_a_comparison_with_an_empty_database_is_none(world: World) -> None:
    """After a first sync that failed: what the next one brings is not all new."""
    with world.db.transaction():
        world.db._db.execute("UPDATE source_sync SET last_success = ''")
    grafana_scan(world, with_data=False)
    assert news(world.look(1)) == []
    world.cve("CVE-2020-1001", BEFORE_954, score=9.8)
    result = world.look(2)
    assert news(result) == [] and len(result.first) == 1


def test_a_package_of_a_scan_without_a_database_keeps_its_number(world: World) -> None:
    for cve in ("CVE-2025-1001", "CVE-2026-1002"):
        world.cve(cve, score=9.8)
    fixes = [dsa("openssl", "CVE-2025-1001", 1, "3.0.16-1")]
    advisories(world.db, *fixes)
    scan = world.scan(0, web(), ssh=(inventory([OPENSSL]),), with_data=False)
    world.look(1)
    advisories(world.db, *fixes, dsa("openssl", "CVE-2026-1002", 2, "3.0.17-1"))
    assert news(world.look(2)) == [("CVE-2026-1002", Step.SERIOUS, "new", None)]
    (row,) = world.store().watch_findings(scan)
    assert {item["cve"] for item in row.data["items"]} == {"CVE-2025-1001", "CVE-2026-1002"}


def test_a_host_is_left_after_ninety_days_and_named(world: World) -> None:
    grafana_scan(world)
    other = grafana(host="10.0.0.6")
    world.scan(60, web(address="10.0.0.6"), components=(other,), runs=(ran(host="10.0.0.6"),))
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    assert [f.finding.host for f in world.look(90).news] == [HOST, "10.0.0.6"]
    result = world.look(91)
    assert {f.finding.host for f in result.found} == {"10.0.0.6"}
    assert "Not compared: 10.0.0.5 (last seen 91 days ago)." in render(result)


def test_an_address_that_a_newer_scan_found_empty_is_not_missed(world: World) -> None:
    grafana_scan(world)
    other = grafana(host="10.0.0.6")
    newer = world.scan(
        80, web(address="10.0.0.6"), components=(other,), runs=(ran(host="10.0.0.6"),)
    )
    store = world.store()
    for address in (HOST, "10.0.0.6"):
        store.add_tasks(newer, [(address, "discovery", "")])
        store.mark_task(newer, address, "discovery", "", "done")
    store.close()
    assert world.look(95).too_old == {}


def computed(world: World, scan: str, when: float) -> None:
    """The scan's findings were computed (again) then, after what it had read."""
    store = world.store()
    store.update_scan_info(scan, matched_at=day(when).isoformat())
    store.close()


def test_a_resumed_scan_counts_from_when_it_read_the_host(world: World) -> None:
    older = grafana_scan(world, 0, "9.5.2")
    grafana_scan(world, 1, "9.5.4")
    store = world.store()
    store.add_tasks(older, [(HOST, "ports", "")])
    world.now = day(5)  # resumed after the newer scan, and Grafana was rolled back
    store.mark_task(older, HOST, "ports", "", "done")
    store.close()
    computed(world, older, 5)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    result = world.look(6)
    assert news(result) == [("CVE-2026-1001", Step.SERIOUS, "new", None)]
    assert result.found[0].read == day(5)


def resumed(world: World, scan: str, when: float, *stages: str) -> None:
    store = world.store()
    world.now = day(when)
    for stage in stages:
        store.add_tasks(scan, [(HOST, stage, "")])
        store.mark_task(scan, HOST, stage, "", "done")
    store.close()
    computed(world, scan, when)


def test_each_stage_of_a_resumed_scan_has_its_own_time(world: World) -> None:
    """The ports were read on day 0 and the login came on day 5, after another scan."""
    updated = Package("libssl3", "3.0.17-1", "amd64", "openssl", "3.0.17-1")
    world.cve("CVE-2026-1001", score=9.8)
    advisories(world.db, dsa("openssl", "CVE-2026-1000", 1, "3.0.1-1"))
    older = world.scan(0, web(httpd("2.4.49")), ssh=(inventory([updated]),))
    resumed(world, older, 0, "ports")
    newer = world.scan(2, web(httpd("2.4.60")), ssh=(inventory([OPENSSL]),))
    resumed(world, newer, 2, "ports", "ssh")
    resumed(world, older, 5, "ssh")
    advisories(world.db, dsa("openssl", "CVE-2026-1001", 2, "3.0.17-1"))
    world.cve("CVE-2026-1002", nvd("apache", "http_server", end_excl="2.4.55"), score=9.8)
    # Apache was updated before day 2, and openssl before day 5.
    assert news(world.look(6)) == []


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


def test_a_false_positive_stays_silent_when_it_was_low(world: World) -> None:
    world.cve("CVE-2026-1001", BEFORE_954, score=2.0)
    scan = grafana_scan(world)
    world.triage(world.store().findings(scan)[0].id, "false_positive")
    world.exploited("CVE-2026-1001")
    result = world.look(1)
    assert news(result) == [] and result.silenced == 1
    assert "Held back by a decision (sussus triage list): 1 finding(s)." in render(world.look(2))


def test_a_decision_after_it_was_told_as_exploited_holds(world: World) -> None:
    grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=5.0)
    world.look(1)
    world.exploited("CVE-2026-1001")
    (found,) = world.look(2).news
    world.triage(found.finding.id, "accepted_risk")
    result = world.look(3)
    assert result.found == [] and result.silenced == 1
    assert [one.finding.id for one in result.accepted] == [found.finding.id]


def test_a_date_in_kev_from_before_the_decision_is_still_news(world: World) -> None:
    """CISA's date is a day or two older than the sync that brings it."""
    world.cve("CVE-2026-1001", BEFORE_954, score=5.0)
    scan = grafana_scan(world)
    world.now = day(2)
    world.triage(world.store().findings(scan)[0].id, "accepted_risk")
    world.exploited("CVE-2026-1001", day(1))
    assert news(world.look(3)) == [("CVE-2026-1001", Step.EXPLOITED, "exploited", None)]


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
    result = world.look(1)
    assert news(result) == [] and result.silenced == 1
    assert len(result.accepted) == (state == "accepted_risk")
    fixes.append(dsa("openssl", "CVE-2026-1003", 3, "3.0.18-1"))
    advisories(world.db, *fixes)
    world.exploited("CVE-2026-1001")
    world.exploited("CVE-2026-1003")
    exploited: News = [
        ("CVE-2026-1001", Step.EXPLOITED, "exploited", None),
        ("CVE-2026-1003", Step.EXPLOITED, "new", None),
    ]
    assert news(world.look(2)) == (exploited if state == "accepted_risk" else [])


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


def test_what_a_newer_sussus_read_stays_apart(world: World, monkeypatch: Any) -> None:
    grafana_scan(world)
    world.cve("CVE-2020-1001", BEFORE_954, score=9.8)
    monkeypatch.setattr(compare_module, "fingerprint", lambda: "newer")
    world.look(1)
    world.now = day(2)
    world.synced()  # seconds later in the same run, with new data
    result = world.look(2)
    assert news(result) == [] and [t.why for f in result.found for t in f.told] == ["reads_more"]
    assert "Sussus reads more than before" in render(result)


def test_why_it_was_told_stays(world: World) -> None:
    world.cve("CVE-2026-1001", BEFORE_954, score=5.0)
    grafana_scan(world)
    world.exploited("CVE-2026-1001")
    world.look(1)
    world.now = day(2)
    world.synced()
    (found,) = world.look(2).found
    assert [(t.why, t.at, t.new) for t in found.told] == [("exploited", day(1), False)]


def test_a_correction_reaches_the_scans_that_a_newer_one_did_not_repeat(world: World) -> None:
    first = grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.look(1)
    world.scan(2, web(Service(port=22)), info={"ports": "22"})
    third = grafana_scan(world, 3, "9.5.4")
    world.look(4)
    # A newer scan saw the update: what the first scan read is still vulnerable.
    assert len(world.store().watch_findings(first)) == 1
    world.cve("CVE-2026-1001")  # rejected
    world.look(5)
    assert not world.store().watch_findings(first) and not world.store().watch_findings(third)


@pytest.mark.parametrize("missing", ["nvd", "kev"])
def test_a_source_that_is_gone_takes_nothing_with_it(world: World, missing: str) -> None:
    scan = grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.exploited("CVE-2026-1001")
    world.look(1)
    (before,) = world.store().watch_findings(scan)
    with world.db.transaction():  # the database was made again, and this source failed
        world.db._db.execute("DELETE FROM source_sync WHERE source = ?", (missing,))
        world.db._db.execute("DELETE FROM kev" if missing == "kev" else "DELETE FROM affected")
    for when in (2, 3):  # the second time the last comparison lacked it as well
        result = world.look(when)
        assert result.missing == [missing] and missing not in result.never_synced
        assert f"{missing} (missing: it was there before)" in render(result).splitlines()[1]
        (row,) = world.store().watch_findings(scan)
        for data in (row.data, before.data):  # the times of the comparison itself
            data["finding"] |= {"first_seen": "", "last_seen": ""}
        assert row.data == before.data


def test_all_of_a_comparison_is_kept_or_nothing(world: World, monkeypatch: Any) -> None:
    grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    result = world.look(1, tell=False)
    store = world.store()
    monkeypatch.setattr(store, "save_watch_run", lambda at, data: 1 / 0)
    with pytest.raises(ZeroDivisionError), store.whole():
        keep(store, result)
    store.close()
    assert news(world.look(1)) == news(result) != []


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
    for number in range(1, 5):
        world.cve(f"CVE-2025-100{number}", BEFORE_954, score=5.0)
    world.exploited("CVE-2025-1001", day(-30))  # the scan said so
    before_schema_9(world, grafana_scan(world))
    world.now = day(3)
    world.exploited("CVE-2025-1002")
    world.cve("CVE-2025-1003", BEFORE_954, score=9.8)
    world.exploited("CVE-2025-1004", day(-1))  # before the scan, but its data was older
    assert news(world.look(4)) == [
        ("CVE-2025-1002", Step.EXPLOITED, "exploited", None),
        ("CVE-2025-1003", Step.SERIOUS, "rated", None),
        ("CVE-2025-1004", Step.EXPLOITED, "exploited", None),
    ]


def test_an_edition_that_a_scan_before_schema_9_knew(world: World) -> None:
    """It ruled the other edition out, and did not say so."""
    cpe = "cpe:2.3:a:grafana:grafana:*:*:*:*:enterprise:*:*:*"
    row = Affected("nvd", "grafana", "grafana", cpe=cpe, end_excl="9.5.4")
    world.cve("CVE-2025-1001", row, score=9.8, published="2025-05-01T00:00:00")
    before_schema_9(world, grafana_scan(world))
    store = world.store()
    store._db.execute("DELETE FROM findings")
    store._db.commit()
    store.close()
    world.now = day(1)
    world.cve("CVE-2026-1002", row, score=9.8, published=day(1).isoformat())
    assert news(world.look(2)) == [("CVE-2026-1002", Step.LISTED, "new", Doubt.EDITION)]


# -- the notice of a scheduled scan (schedule/notice.py) --------------------------------


def notice_of(world: World, old: str, new: str, floor: Severity = Severity.HIGH) -> notice.Notice:
    """What a schedule tells of scan ``new``."""
    store = world.store()
    now = ScanSnapshot.from_store(store, new)
    diff = diff_scans(ScanSnapshot.from_store(store, old), now)
    judged_by: dict[str, Judged] = {}
    news, held = _news(store, "E", "nightly", diff, now, judged_by)
    known = _known(diff, news, held)
    item = notice.Notice(world.now, "E", "nightly")
    hosts, decisions = store.hosts(new), store.active_triage(world.now.date())
    urgency = _urgency(store, "E", diff, now, news, known, judged_by)
    others = [entry.finding for entry in known]
    names = {e.finding.id: e.detail for e in diff.entries if e.change is Change.NEW}
    notice.changes(item, news, hosts, hosts, decisions, floor, urgency, others, names)
    if any(store.scan_info(scan).get("schedule") for scan in (old, new)):
        store.update_scan_info(new, **{HELD_BACK: held})
    store.close()
    more = f"{len(item.worse_findings)} known finding(s) more urgent"
    if item.worse_findings:
        assert more in item.headline() and item.worth_telling
    return item


def noticed(
    world: World, old: str, new: str, floor: Severity = Severity.HIGH
) -> tuple[list[str], list[tuple[list[str], bool]]]:
    """New findings' ids and the known ones that are more urgent, as a schedule tells them."""
    item = notice_of(world, old, new, floor)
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


@pytest.mark.parametrize("damaged", [False, True])
@pytest.mark.parametrize("kind", ["package", "check", "version"])
def test_a_night_without_a_database_keeps_what_was_told(
    world: World, kind: str, damaged: bool
) -> None:
    """The flaw enters KEV around it: told once by the first run that can know. A check's own
    finding is there on that night too, and the others are not."""
    flaw = "CVE-2026-1001"
    world.cve(flaw, *((BEFORE_954,) if kind == "version" else ()), score=9.8)
    advisories(world.db, dsa("openssl", flaw, 1, "3.0.16-1"))
    if damaged:
        (world.path.parent / "none.sqlite").write_bytes(b"not a database" * 100)

    def run(when: float, with_data: bool = True) -> str:
        return world.scan(
            when,
            SMB,
            findings=(of_check(flaw),) if kind == "check" else (),
            components=(grafana(port=445),) if kind == "version" else (),
            runs=SMB_CHECK,
            ssh=(inventory([OPENSSL]),) if kind == "package" else (),
            with_data=with_data,
            info={"schedule": "nightly"},
        )

    scans = [run(0)]
    said = []
    for when, with_data in enumerate((True, False, False, True, True, False, True), 1):
        if when == 4:
            world.exploited(flaw, day(3.5))
        scans.append(run(when, with_data))
        said.append(noticed(world, scans[-2], scans[-1]))
    assert said == [*[([], [])] * 3, ([], [([flaw], True)]), *[([], [])] * 3]


@pytest.mark.parametrize("before", [True, False])
def test_a_finding_that_was_new_without_a_database(world: World, before: bool) -> None:
    """That run told it and could not know that it is exploited: the next one tells that. When
    no run before kept what it told, nobody knows what was told."""
    flaw = "CVE-2026-1001"
    world.exploited(flaw)
    mine, info = of_check(flaw), {"schedule": "nightly"}
    first = world.scan(0, SMB, runs=SMB_CHECK, with_data=before, info=info)
    second = world.scan(1, SMB, findings=(mine,), runs=SMB_CHECK, with_data=False, info=info)
    assert noticed(world, first, second) == ([mine.id], [])
    third = world.scan(2, SMB, findings=(mine,), runs=SMB_CHECK, info=info)
    assert noticed(world, second, third) == ([], [([flaw], True)] if before else [])
    fourth = world.scan(3, SMB, findings=(mine,), runs=SMB_CHECK, info=info)
    assert noticed(world, third, fourth) == ([], [])


@pytest.mark.parametrize("decided", [False, True])
@pytest.mark.parametrize("kind", ["check", "version"])
def test_what_was_told_as_exploited_is_not_told_again(
    world: World, kind: str, decided: bool
) -> None:
    """After a night without a database, also when the last scan before it was of another host."""
    flaw, info = "CVE-2026-1001", {"schedule": "nightly"}
    world.cve(flaw, *((BEFORE_954,) if kind == "version" else ()), score=9.8)
    world.exploited(flaw)
    mine = {"findings": (of_check(flaw),)} if kind == "check" else {}
    seen = {"components": (grafana(port=445),)} if kind == "version" else {}

    def run(when: float, with_data: bool = True) -> str:
        return world.scan(when, SMB, runs=SMB_CHECK, with_data=with_data, info=info, **mine, **seen)  # type: ignore[arg-type]

    scans = [world.scan(0, SMB, runs=SMB_CHECK, info=info), run(1)]
    (told,), worse = noticed(world, *scans)  # type: ignore[arg-type]
    assert worse == []
    if decided:
        world.triage(told, "accepted_risk")
    world.scan(1.5, web(address="10.0.0.6"))
    for when, with_data in ((2, False), (3, True), (4, False), (5, True)):
        scans.append(run(when, with_data))
        assert noticed(world, scans[-2], scans[-1]) == ([], [])


OLD_FLAW = "2020-05-01T00:00:00"  # last changed long before the first scan
NIGHTLY: Any = {"info": {"schedule": "nightly"}}


@pytest.fixture
def newer_sussus(world: World, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Between two scans: Sussus compares in a new way, and names old flaws it did not."""
    monkeypatch.setattr(scan_service, "fingerprint", lambda: "one")

    def change(*flaws: tuple[str, float]) -> None:
        monkeypatch.setattr(scan_service, "fingerprint", lambda: "two")
        for flaw, score in flaws:
            world.cve(flaw, BEFORE_954, score=score, changed=OLD_FLAW)

    return change


def ids_of(world: World, scan: str) -> dict[str, str]:
    return {f.cve[0]: f.id for f in world.store().findings(scan) if f.cve}


@pytest.mark.parametrize("poor_night", [False, True])
def test_what_only_a_new_comparison_finds_is_told_as_a_number(
    world: World, newer_sussus: Any, poor_night: bool
) -> None:
    """Also after a night without a database, which had no version matches to compare with."""
    scans = [grafana_scan(world, 0, **NIGHTLY)]
    if poor_night:
        scans.append(grafana_scan(world, 1, with_data=False, **NIGHTLY))
    world.now = day(1.5)
    newer_sussus(("CVE-2020-1001", 9.8), ("CVE-2020-1002", 7.5), ("CVE-2020-1003", 5.0))
    newer_sussus(("CVE-2020-1004", 5.0))
    world.exploited("CVE-2020-1004")
    # NVD named the product long after the flaw was published.
    before = {"published": OLD_FLAW, "changed": day(0.5).isoformat()}
    world.cve("CVE-2026-1005", BEFORE_954, score=9.8, **before)
    scans.append(grafana_scan(world, 2, **NIGHTLY))
    ids = ids_of(world, scans[-1])
    item = notice_of(world, scans[-2], scans[-1])
    # Exploited, or changed later: news like any other. Medium is below the floor.
    assert {f["id"] for f in item.new_findings} == {ids["CVE-2020-1004"], ids["CVE-2026-1005"]}
    assert item.compared_anew == item.record()["compared_anew"] == 2
    says = "2 finding(s) from a new way of comparing: the versions are the same as before"
    assert item.headline() == f"2 new finding(s) (1 critical, 1 medium); {says}"
    # Told: neither the next run nor ``sussus watch`` says it again.
    scans.append(grafana_scan(world, 3, **NIGHTLY))
    item = notice_of(world, scans[-2], scans[-1])
    assert not item.worth_telling and item.headline() == "no changes"
    assert news(world.look(3.5)) == []
    # And not lost: the day one of them is exploited it is told by its name.
    world.exploited("CVE-2020-1001")
    scans.append(grafana_scan(world, 4, **NIGHTLY))
    assert noticed(world, scans[-2], scans[-1]) == ([], [(["CVE-2020-1001"], True)])


def test_only_the_number_is_worth_a_notice_too(world: World, newer_sussus: Any) -> None:
    first = grafana_scan(world, **NIGHTLY)
    newer_sussus(("CVE-2020-1001", 9.8), ("CVE-2020-1002", 9.8))
    second = grafana_scan(world, 1, **NIGHTLY)
    world.triage(ids_of(world, second)["CVE-2020-1002"], "accepted_risk")
    item = notice_of(world, first, second)
    assert (item.kind, item.new_findings, item.compared_anew) == ("changes", [], 1)


def test_what_watch_told_is_not_in_the_number(world: World, newer_sussus: Any) -> None:
    first = grafana_scan(world, **NIGHTLY)
    newer_sussus(("CVE-2020-1001", 9.8))
    assert len(world.look(0.5).news) == 1
    newer_sussus(("CVE-2020-1002", 9.8))
    item = notice_of(world, first, grafana_scan(world, 1, **NIGHTLY))
    assert (item.new_findings, item.compared_anew) == ([], 1)


def test_sources_that_were_read_again_are_a_new_way_of_comparing(
    world: World, newer_sussus: Any
) -> None:
    """Sussus was updated before the first of these scans, and ``sussus db sync`` ran after
    it: the code is the same in both."""
    newer_sussus()
    world.read_by_an_older_sussus()
    first = grafana_scan(world, **NIGHTLY)
    assert world.store().scan_info(first)["vulndb_outdated"] == ["nvd"]
    newer_sussus(("CVE-2020-1001", 9.8))
    second = grafana_scan(world, 1, **NIGHTLY)
    assert world.store().scan_info(second)["vulndb_outdated"] == []
    item = notice_of(world, first, second)
    assert (item.new_findings, item.compared_anew) == ([], 1)


# A program at port 80 of the host, by address and by its name.
SITE = "www.test"


def by_name(world: World, when: float, *sites: str, flaw: str = "", **more: Any) -> str:
    """A scan that asked by address and by ``SITE``, and saw the old version (or the check's
    ``flaw``) at ``sites``. The site can be ``silent``, and the address send everyone there."""
    silent = more.pop("silent", False)
    part = grafana(port=80).model_copy(update={"plugin_id": "web-app-versions", "sites": sites})
    asked = "web-app-versions"
    if flaw:
        asked = "http-ms15-034"
        found = of_check(flaw).model_copy(update={"plugin_id": asked, "port": 80, "sites": sites})
        more["findings"] = (found,) if sites else ()
    elif sites:
        more["components"] = (part,)
    away = {REST: f"http://{SITE}:80"} if more.pop("away", False) else {}
    runs = [
        CheckRun(host=HOST, port=80, plugin_id=asked, status="ran", moved_to=away),
        CheckRun(
            host=HOST,
            port=80,
            plugin_id=asked,
            status="no_result" if silent else "ran",
            site=SITE,
        ),
    ]
    info = {"schedule": "nightly", **more.pop("info", {})}
    return world.scan(when, web(Service(port=80, name="http")), runs=(*runs,), info=info, **more)


@pytest.mark.parametrize("poor_night", [False, True])
@pytest.mark.parametrize("told_by_watch", ["", "new", "exploited"])
def test_a_version_at_another_name_is_told_with_the_name(
    world: World, told_by_watch: str, poor_night: bool
) -> None:
    """Also when ``sussus watch`` told of the program at the address, and after a night without
    a database, which has no such finding to compare with."""
    flaw = "CVE-2026-1001"
    if told_by_watch != "new":
        world.cve(flaw, BEFORE_954, score=9.8)
    scans = [by_name(world, 0, "")]
    if told_by_watch:
        world.now = day(0.4)
        world.cve(flaw, BEFORE_954, score=9.8)
        if told_by_watch == "exploited":
            world.exploited(flaw)
        assert len(world.look(0.5).news) == 1
    if poor_night:
        scans.append(by_name(world, 1, "", with_data=False))
        assert noticed(world, *scans) == ([], [])  # type: ignore[arg-type]
    scans.append(by_name(world, 2, "", SITE))
    told = notice_of(world, scans[-2], scans[-1])
    assert [f["where"] for f in told.new_findings] == [f"{HOST}:80 ({SITE})"]
    scans.append(by_name(world, 3, "", SITE))
    assert noticed(world, scans[-2], scans[-1]) == ([], [])


def test_a_name_that_watch_told_is_not_told_by_the_schedule(world: World) -> None:
    flaw = "CVE-2026-1001"
    world.cve(flaw, BEFORE_954, score=9.8)
    old = by_name(world, 0, "")
    by_name(world, 1, "", SITE, info={"schedule": ""})  # by hand
    world.exploited(flaw)
    assert len(world.look(1.5).news) == 1
    assert noticed(world, old, by_name(world, 2, "", SITE)) == ([], [])


@pytest.mark.parametrize(
    ("sites", "away", "gone"),
    [
        ((SITE,), True, False),
        (("",), True, False),  # the address sent everyone to the silent site
        (("",), False, True),  # it answered itself, and did not show it
        (("", SITE), False, False),
    ],
)
def test_a_silent_site_did_not_show_that_the_flaw_was_gone(
    world: World, sites: tuple[str, ...], away: bool, gone: bool
) -> None:
    """That the check "ran" at an address that sends everyone to a site says nothing."""
    flaw = "CVE-2026-1001"
    world.exploited(flaw)
    scans = [by_name(world, 0, flaw=flaw), by_name(world, 1, *sites, flaw=flaw)]
    ((told,), worse) = noticed(world, *scans)  # type: ignore[arg-type]
    assert worse == []
    scans.append(by_name(world, 2, flaw=flaw, silent=True, away=away))
    assert noticed(world, scans[-2], scans[-1]) == ([], [])
    scans.append(by_name(world, 3, *sites, flaw=flaw, with_data=False))
    assert noticed(world, scans[-2], scans[-1]) == ([told], [])  # it is back
    scans.append(by_name(world, 4, *sites, flaw=flaw))
    again = [([flaw], True)] if gone else []
    assert noticed(world, scans[-2], scans[-1]) == ([], again)


def test_an_accepted_risk_that_comes_back_exploited_is_told(world: World) -> None:
    """Also when the run before had no database."""
    flaw = "CVE-2026-1001"
    mine, info = of_check(flaw), {"schedule": "nightly"}
    world.scan(0, SMB, findings=(mine,), runs=SMB_CHECK, info=info)
    world.triage(mine.id, "accepted_risk")
    gone = world.scan(1, SMB, runs=SMB_CHECK, with_data=False, info=info)
    world.exploited(flaw)
    back = world.scan(2, SMB, findings=(mine,), runs=SMB_CHECK, info=info)
    assert noticed(world, gone, back) == ([], [([flaw], True)])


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


def test_a_run_that_died_before_its_notice_told_nobody(world: World) -> None:
    """What such a run stored as told by itself is not told, and what it had found new is."""
    world.cve("CVE-2026-1001", BEFORE_954, score=5.0)
    old = grafana_scan(world)
    world.exploited("CVE-2026-1001")
    died = grafana_scan(world, 1)
    store = world.store()
    store.update_scan_info(died, schedule="nightly", **{HELD_BACK: None})
    store.close()
    new = grafana_scan(world, 2)
    assert noticed(world, old, new) == ([], [(["CVE-2026-1001"], True)])
    # But a comparison that used it did tell.
    world.cve("CVE-2026-1002", BEFORE_954, score=9.8)
    (found,) = world.look(3).news
    fresh, _ = noticed(world, old, grafana_scan(world, 4))
    assert found.finding.id not in fresh


def test_a_schedule_tells_when_a_package_gets_another_vulnerability(world: World) -> None:
    for cve in ("CVE-2026-1001", "CVE-2026-1002"):
        world.cve(cve, score=8.0)
    fixes = [dsa("openssl", "CVE-2026-1001", 1, "3.0.16-1")]
    advisories(world.db, *fixes)
    old = world.scan(0, web(), ssh=(inventory([OPENSSL]),))
    advisories(world.db, *fixes, dsa("openssl", "CVE-2026-1002", 2, "3.0.17-1"))
    new = world.scan(1, web(), ssh=(inventory([OPENSSL]),))
    assert noticed(world, old, new) == ([], [(["CVE-2026-1002"], False)])


@pytest.mark.parametrize("change", ["exploited", "another"])
@pytest.mark.parametrize("nights", [1, 2])
def test_a_schedule_tells_when_a_low_package_is_worse_after_a_failed_login(
    world: World, change: str, nights: int
) -> None:
    """The last run that could log in kept no step for it: a Low one is worth no mention."""
    world.cve("CVE-2026-1001", score=2.0)
    fixes = [dsa("openssl", "CVE-2026-1001", 1, "3.0.16-1")]
    advisories(world.db, *fixes)
    lists, nightly = (inventory([OPENSSL]),), {"schedule": "nightly"}
    old = world.scan(0, web(), ssh=lists, info=nightly)
    store = world.store()
    assert store.findings(old) and not store.steps(old)
    store.close()
    for night in range(1, nights + 1):
        refused = SshHostResult(HOST, "auth_failed")
        failed = world.scan(night, web(), ssh=(refused,), info=nightly)
        assert noticed(world, old, failed) == ([], [])
        old = failed
    if change == "exploited":
        world.exploited("CVE-2026-1001")
    else:
        world.cve("CVE-2026-1002", score=9.8)
        advisories(world.db, *fixes, dsa("openssl", "CVE-2026-1002", 2, "3.0.17-1"))
    new = world.scan(4, web(), ssh=lists, info=nightly)
    cve = "CVE-2026-1001" if change == "exploited" else "CVE-2026-1002"
    assert noticed(world, old, new) == ([], [([cve], change == "exploited")])
    after = world.scan(5, web(), ssh=lists, info=nightly)
    assert noticed(world, new, after) == ([], [])


def test_a_schedule_tells_of_the_certificate_of_another_name(world: World) -> None:
    """Its id does not say which name it is for: the first in scope, which can change."""

    def night(when: float, name: str) -> str:
        expired = Finding(
            id=Finding.new_id(HOST, "tcp", 443, "tls-cert-expired", ""),
            host=HOST,
            hostname=name,
            port=443,
            plugin_id="tls-cert-expired",
            title="The certificate has expired",
            severity=Severity.HIGH,
            severity_source="check",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(summary="It ended.", excerpt=f"CN={name}"),
            first_seen=day(when),
            last_seen=day(when),
        )
        return world.scan(when, web(), findings=(expired,), info={"schedule": "nightly"})

    first, second, third = night(0, "a.test"), night(1, "b.test"), night(2, "b.test")
    (known,) = {f.id for f in world.store().findings(first)}
    assert noticed(world, first, second) == ([known], [])
    assert noticed(world, second, third) == ([], [])


def test_a_schedule_tells_when_a_weakness_opens_at_another_name(world: World) -> None:
    """Two servers of one program can share a finding (``weak_at_new_name`` in the diff)."""

    def night(when: float, *sites: str, first: str = "a.test") -> str:
        weak = Finding(
            id=Finding.new_id(HOST, "tcp", 3000, "syncthing-no-password", first),
            host=HOST,
            port=3000,
            plugin_id="syncthing-no-password",
            via="web-product",
            title="Syncthing without a login",
            severity=Severity.CRITICAL,
            severity_source="check",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(summary="It answers without a login."),
            first_seen=day(when),
            last_seen=day(when),
            sites=sites,
        )
        return world.scan(when, web(), findings=(weak,), info={"schedule": "nightly"})

    first = night(0, "a.test")
    second = night(1, "a.test", "b.test")
    (known,) = {f.id for f in world.store().findings(second)}
    assert noticed(world, first, second) == ([known], [])
    third = night(2, "a.test", "b.test")
    assert noticed(world, second, third) == ([], [])
    # Told under another id, because the first name shows another page now.
    fourth = night(3, "b.test", first="b.test")
    assert noticed(world, third, fourth) == ([], [])
    fifth = night(4, "b.test", "c.test", first="b.test")
    assert len(noticed(world, fourth, fifth)[0]) == 1
    # A decision holds for the names it was made about.
    for sites, told in ((("a.test", "b.test"), []), (("a.test",), [known])):
        at = world.now.isoformat()
        store = world.store()
        store.set_triage(TriageRecord(known, "accepted_risk", "why", None, "kari", at, sites))
        store.close()
        assert noticed(world, first, second) == (told, [])


def test_a_schedule_says_nothing_about_steps_the_old_scan_did_not_keep(world: World) -> None:
    world.cve("CVE-2026-1001", BEFORE_954, score=5.0)
    old = grafana_scan(world)
    before_schema_9(world, old)
    world.exploited("CVE-2026-1001")
    assert noticed(world, old, grafana_scan(world, 1)) == ([], [])


def test_a_schedule_tells_what_watch_only_counted(world: World) -> None:
    world.cve("CVE-2025-1001", BEFORE_954, score=9.8)
    old = grafana_scan(world, with_data=False)
    assert world.look(1).first
    new = grafana_scan(world, 2)
    assert len(noticed(world, old, new)[0]) == 1
    store = world.store()
    snapshots = (ScanSnapshot.from_store(store, scan) for scan in (old, new))
    assert [entry.told for entry in diff_scans(*snapshots).entries] == [None]


def test_a_schedule_is_silent_where_the_package_list_decides(world: World) -> None:
    advisories(world.db, NGINX_FIX)
    ssh = (inventory([dpkg("nginx", "1.22.1-9+deb12u3")]),)
    row = nvd("f5", "nginx", end_excl="1.30.1")
    world.cve("CVE-2026-1001", row, score=5.0)
    old = world.scan(0, web(nginx()), ssh=ssh)
    world.exploited("CVE-2026-1001")
    world.cve("CVE-2026-1002", row, score=5.0)
    world.exploited("CVE-2026-1002")
    assert news(world.look(1)) == []
    assert noticed(world, old, world.scan(2, web(nginx()), ssh=ssh)) == ([], [])


# -- in words --------------------------------------------------------------------------


@pytest.mark.parametrize("nameless", [1, 2])
def test_the_advice_is_that_of_the_flaws_that_have_one(world: World, nameless: int) -> None:
    """The one that is exploited names no version: nobody says which release is without it."""
    grafana_scan(world)
    for number in range(1, 5):
        anything = replace(BEFORE_954, end_excl="")
        row = anything if number <= nameless else BEFORE_954
        world.cve(f"CVE-2026-100{number}", row, score=9.8)
    world.exploited("CVE-2026-1001")
    result = world.look(1)
    advice = f"update to 9.5.4 or later, but {nameless} name no version"
    assert advice in render(result)
    (line,) = to_dict(result)["programs"]
    assert line["fix"] == advice


def test_no_advice_when_no_flaw_of_the_program_names_a_version(world: World) -> None:
    grafana_scan(world)
    world.cve("CVE-2026-1001", replace(BEFORE_954, end_excl=""), score=9.8)
    text = render(world.look(1))
    assert "no fixed release is named" in text and "name no version" not in text


def test_programs_are_counted_and_not_lines(world: World) -> None:
    release = EolRelease("9.5", eol_from="2026-12-02")
    product = EolProduct(
        "grafana", label="Grafana", identifiers=(("grafana", "grafana"),), releases=(release,)
    )
    grafana_scan(world)
    with world.db.transaction():
        world.db.replace_eol([product])
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    result = world.look(5)
    assert len(lines(result.found)) == 2
    assert headline([result]) == "1 program(s) with new vulnerabilities: 1 serious"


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


def test_a_row_in_a_notice_says_what_the_line_says(world: World) -> None:
    for number in range(1, 8):
        address = f"10.0.0.{number}"
        world.scan(0, web(UBUNTU_APACHE, address=address), info={"ports": "80"})
    row = nvd("apache", "http_server", end_excl="2.4.60")
    world.cve("CVE-2020-1001", row, score=9.8, published="2020-01-01T00:00:00")
    world.exploited("CVE-2020-1001", day(1))
    told = rows(world.look(2).news)
    assert len(told) == 7 and told[0]["seen"] == "2026-12-01"
    assert told[0]["what"] == "CVE-2020-1001, in KEV since 2 December 2026"  # though only listed
    assert "its number does not show whether the fix is in" in told[0]["doubts"][0]


def test_an_exploited_package_without_an_update_says_so(world: World) -> None:
    world.cve("CVE-2026-1001", score=5.0)
    advisories(world.db, open_cves={("debian:12", "openssl"): ["CVE-2026-1001"]})
    world.scan(0, web(), ssh=(inventory([OPENSSL]),))
    world.exploited("CVE-2026-1001")
    assert "no update from the distribution yet" in render(world.look(1))


# -- found by the second review (docs/new-cves.md section 13) -----------------------------


def stored(world: World, scan: str) -> list[tuple[str, str, str]]:
    """What stands beside a scan: vulnerability, step and why."""
    rows = world.store().watch_findings(scan)
    return sorted((i["cve"], i["step"], i["why"]) for row in rows for i in row.data["items"])


def behind(world: World, scan: str) -> SinceScan:
    since = since_scan(world.store(), scan, world.store().active_triage(world.now.date()))
    assert since is not None
    return since


def packages(*installed: Package) -> tuple[SshHostResult, ...]:
    return (inventory([*installed]),)


UNFIXED = {("debian:12", "openssl"): ["CVE-2026-1001"]}


def test_an_exploited_package_without_an_update_stays_in_the_report(world: World) -> None:
    world.cve("CVE-2026-1001", score=5.0)
    world.exploited("CVE-2026-1001", day(-40))
    advisories(world.db, open_cves=UNFIXED)
    scan = world.scan(0, web(), ssh=packages(OPENSSL), with_data=False)
    for when in (1, 2, 3):
        result = world.look(when)
        assert news(result) == [] and [len(found) for found in result.first.values()] == [1]
        assert ("1 of them exploited: see its report" in summary(result)) is (when == 1)
        assert stored(world, scan) == [("CVE-2026-1001", "exploited", "first")]
        assert len(behind(world, scan).found) == 1


def test_a_package_is_told_for_what_is_new_in_it(world: World) -> None:
    fixes = []
    for number, score in ((1, 5.0), (2, 8.0), (3, 5.0)):
        world.cve(f"CVE-2026-100{number}", score=score)
    scan = world.scan(0, web(), ssh=packages(OPENSSL))
    said = []
    for number in (1, 2, 3):
        fixes.append(dsa("openssl", f"CVE-2026-100{number}", number, f"3.0.{15 + number}-1"))
        advisories(world.db, *fixes)
        if number == 1:
            world.exploited("CVE-2026-1001", START)
        result = world.look(number)
        ((row, line),) = zip(rows(result.news), render(result).splitlines()[2:3], strict=True)
        said.append((headline([result]).rpartition(": ")[2], row["what"], line.partition("CVE")[2]))
    since = ", in KEV since 1 December 2026"
    assert said == [
        ("1 exploited", f"CVE-2026-1001{since}", f"-2026-1001{since} (new)"),
        (
            "1 serious",
            "CVE-2026-1002",
            f"-2026-1001{since}; 1 less urgent; new: CVE-2026-1002",
        ),
        ("", "CVE-2026-1003", f"-2026-1001{since}; 2 less urgent; new: CVE-2026-1003"),
    ]
    ((row,),) = [table(behind(world, scan).found, "en")]
    assert row["found"] == "2 December 2026"  # of the first; the others say when themselves
    assert row["what"] == [
        "CVE-2026-1001, known exploited since 1 December 2026",
        "CVE-2026-1002 (found 3 December 2026)",
        "CVE-2026-1003 (found 4 December 2026)",
    ]


@pytest.mark.parametrize("new_package", [True, False])
def test_the_comparison_tells_what_a_schedule_does_not(world: World, new_package: bool) -> None:
    """An exploited vulnerability without an update is no finding of a scan."""
    world.cve("CVE-2026-1001", score=5.0)
    advisories(world.db, open_cves=UNFIXED)
    old = world.scan(0, web(), ssh=packages(dpkg("bash", "5.2-1") if new_package else OPENSSL))
    world.look(0.5)
    world.exploited("CVE-2026-1001", day(-5) if new_package else day(1))
    new = world.scan(1, web(), ssh=packages(OPENSSL))
    assert noticed(world, old, new) == ([], [])
    assert news(world.look(1.5)) == [("CVE-2026-1001", Step.EXPLOITED, "new", None)]


FIXED_HERE = "1.22.1-9+deb12u3"
NGINX_ROW = nvd("f5", "nginx", end_excl="1.30.1")


@pytest.mark.parametrize("why", ["end of life", "age", "source"])
def test_what_the_package_list_decided_is_no_news_later(world: World, why: str) -> None:
    release = EolRelease("12", eol_from="2026-12-10")
    if why == "end of life":
        with world.db.transaction():
            world.db.replace_eol([EolProduct("debian", label="Debian", releases=(release,))])
    advisories(world.db, NGINX_FIX)
    world.synced("debian")
    world.scan(0, web(nginx()), ssh=packages(dpkg("nginx", FIXED_HERE)))
    if why == "age":  # the list is ninety days old before the ports are
        world.scan(5, web(nginx()), info={"ports": "80"})
    world.cve("CVE-2026-1001", NGINX_ROW, score=9.8, published=day(6).isoformat())
    world.exploited("CVE-2026-1001", day(6))
    advisories(world.db, NGINX_FIX, dsa("nginx", "CVE-2026-1001", 2, FIXED_HERE))
    assert news(world.look(6)) == []
    if why == "source":
        with world.db.transaction():
            world.db.replace_distro("debian:", [], {})
            world.db._db.execute("DELETE FROM source_sync WHERE source = 'debian'")
    told = [one for when in (12, 89, 91, 92) for one in news(world.look(when))]
    assert [one[2] for one in told] == (["end_of_life"] if why == "end of life" else [])


def test_a_scan_that_is_resumed_waits_until_its_findings_are_there(world: World) -> None:
    world.cve("CVE-2025-1001", BEFORE_954, score=9.8)
    world.exploited("CVE-2025-1001", day(-40))
    other = "10.0.0.4"
    scan = world.scan(
        0, web(address=other), components=(grafana(host=other),), runs=(ran(host=other),)
    )
    store = world.store()
    store.add_tasks(scan, [(other, "ports", "")])
    store.mark_task(scan, other, "ports", "", "done")
    store.close()
    computed(world, scan, 0)
    world.now = day(2)  # resumed: it reads the second host
    store = world.store()
    store.save_host(scan, web())
    store.save_components(scan, [grafana()])
    store.save_check_runs(scan, [ran()])
    store.add_tasks(scan, [(HOST, "ports", "")])
    store.mark_task(scan, HOST, "ports", "", "done")
    store.close()
    world.cve("CVE-2026-1002", BEFORE_954, score=9.8)
    running = world.look(3)
    # The host that was read first is compared all the same.
    assert (news(running), running.hosts) == ([("CVE-2026-1002", Step.SERIOUS, "new", None)], 1)
    assert list(running.unfinished) == [scan]


def test_a_report_points_to_the_older_scan_that_has_the_news(world: World) -> None:
    full = grafana_scan(world)
    quick = world.scan(1, web(Service(port=22, name="ssh")), info={"ports": "22"})
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.look(2)
    (older,) = behind(world, quick).older
    assert (older.scan_id, older.started, len(older.found)) == (full, START, 1)
    assert since_elsewhere(behind(world, quick), "en") == [
        "What became known about 1 more program(s) on these hosts stands with the scan of "
        "1 December 2026."
    ]
    assert behind(world, full).older == () and behind(world, full).newer == (HOST,)
    world.triage(older.found[0].finding.id, "accepted_risk")
    assert behind(world, quick).older == ()
    # A scan that saw it updated has nothing to point to.
    updated = grafana_scan(world, 3, "9.5.4")
    world.look(4)
    assert behind(world, updated).older == ()


def test_a_package_keeps_its_exploited_mark_while_kev_is_missing(world: World) -> None:
    fixes = [dsa("openssl", "CVE-2026-1001", 1, "3.0.16-1")]
    world.cve("CVE-2026-1001", score=8.0)
    world.cve("CVE-2026-1002", score=5.0)
    scan = world.scan(0, web(), ssh=packages(OPENSSL))
    advisories(world.db, *fixes)
    world.exploited("CVE-2026-1001", START)
    world.look(1)
    with world.db.transaction():
        world.db.replace_kev([])
        world.db._db.execute("DELETE FROM source_sync WHERE source = 'kev'")
    fixes.append(dsa("openssl", "CVE-2026-1002", 2, "3.0.17-1"))
    advisories(world.db, *fixes)
    result = world.look(2)
    assert result.missing == ["kev"] and len(news(result)) == 1
    assert stored(world, scan) == [
        ("CVE-2026-1001", "exploited", "new"),
        ("CVE-2026-1002", "listed", "new"),
    ]
    (found,) = behind(world, scan).found
    assert found.finding.kev and set(found.finding.cve) == {"CVE-2026-1001", "CVE-2026-1002"}


def test_a_source_left_out_holds_back_only_its_own_corrections(world: World) -> None:
    world.synced("suse")
    scan = grafana_scan(world)
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    world.look(1)
    with world.db.transaction():
        world.db._db.execute("DELETE FROM source_sync WHERE source = 'suse'")
    world.cve("CVE-2026-1001", nvd("grafana", "grafana", end_excl="9.0"), score=9.8)
    assert world.look(2).missing == ["suse"] and stored(world, scan) == []


def test_a_schedule_is_silent_about_a_critical_that_the_package_list_decides(world: World) -> None:
    advisories(world.db, NGINX_FIX)
    ssh = packages(dpkg("nginx", FIXED_HERE))
    old = world.scan(0, web(nginx()), ssh=ssh)
    world.cve("CVE-2026-1002", NGINX_ROW, score=9.8)
    assert news(world.look(1)) == []
    assert noticed(world, old, world.scan(2, web(nginx()), ssh=ssh)) == ([], [])


def test_a_change_in_the_steps_is_a_change_in_sussus(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("discovery/cpe.py", "watch/steps.py", "watch/text.py"):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text("1")
    monkeypatch.setattr(stored_module.sussus, "__file__", str(tmp_path / "__init__.py"))  # type: ignore[attr-defined]
    marks = [stored_module.fingerprint.__wrapped__()]
    for name in ("watch/text.py", "watch/steps.py"):  # words are no change, the steps are
        (tmp_path / name).write_text("2")
        marks.append(stored_module.fingerprint.__wrapped__())
    assert marks[0] == marks[1] != marks[2]


@pytest.mark.parametrize("first", [1, 6])
def test_what_an_old_scan_was_told_is_not_told_again_without_it(world: World, first: int) -> None:
    """The scan that held the news passes ninety days; the newer one had no database."""
    for number, score in ((1, 9.8), (2, 7.5), (3, 5.0)):
        world.cve(f"CVE-2025-100{number}", BEFORE_954, score=score)
    world.exploited("CVE-2025-1001", day(-30))
    grafana_scan(world)
    world.cve("CVE-2025-1004", BEFORE_954, score=9.8)
    told = news(world.look(first)) if first < 5 else []
    grafana_scan(world, 5, with_data=False)
    told += [one for when in (6, 40, 89, 90.5, 91, 92) for one in news(world.look(when))]
    assert told == [("CVE-2025-1004", Step.SERIOUS, "new", None)]


@pytest.mark.parametrize(
    ("version", "own"),
    [
        ("1.22.1-9ubuntu0.1~esm1", True),
        ("1.22.1-9ubuntu0.1+esm1", True),
        ("1.22.1-9~bpo12+1", True),
        ("1.22.1-9~build0.22.04.1", True),
        ("1.22.1-1~bookworm", False),
        ("1.22.1-1~jammy", False),
    ],
)
def test_whose_package_a_version_is(world: World, version: str, own: bool) -> None:
    advisories(world.db, NGINX_FIX)
    world.scan(0, web(nginx()), ssh=packages(dpkg("nginx", version)))
    world.cve("CVE-2026-1001", NGINX_ROW, score=9.8)
    assert (news(world.look(1)) == []) is own


def test_a_notice_says_what_it_leaves_out(world: World) -> None:
    ports = range(3000, 3060)
    world.scan(
        0,
        web(*(Service(port=port, name="http") for port in ports)),
        components=tuple(grafana(port=port) for port in ports),
        runs=tuple(ran(port) for port in ports),
    )
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8)
    said = watch_service._notice(world.look(1), {}, world.now, "E").record()
    assert len(said["after_scan"]) == notice.MAX_LISTED == 50
    assert said["problems"] == ["10 more line(s) than this list holds: sussus watch"]


# -- found when those corrections were checked --------------------------------------------


def later(world: World, scan: str, stage: str, when: float) -> None:
    """The scan is resumed, and has read this stage of the host. Its findings wait."""
    store = world.store()
    store.add_tasks(scan, [(HOST, stage, "")])
    world.now = day(when)
    store.mark_task(scan, HOST, stage, "", "done")
    store.close()


def read_services(world: World, scan: str, when: float) -> None:
    later(world, scan, "ports", when)
    computed(world, scan, when)


@pytest.mark.parametrize("stage", ["checks", "ssh"])
@pytest.mark.parametrize("older", [True, False])
def test_a_resume_does_not_repeat_or_hold_back_what_was_read_before_it(
    world: World, stage: str, older: bool
) -> None:
    if older:
        world.scan(0, web(nginx()))
    scan = world.scan(1, web(nginx()))
    read_services(world, scan, 1)
    world.cve("CVE-2026-1001", NGINX_ROW, score=9.8)
    world.exploited("CVE-2026-1001", day(1.5))
    assert news(world.look(2)) == [("CVE-2026-1001", Step.EXPLOITED, "new", None)]
    later(world, scan, stage, 3)
    world.cve("CVE-2026-1002", NGINX_ROW, score=9.8)
    result = world.look(3.1)
    assert news(result) == [("CVE-2026-1002", Step.SERIOUS, "new", None)]
    line = "was not finished: what it read after its findings were computed is not used."
    assert list(result.unfinished) == [scan] and line in render(result)
    assert [news(world.look(when)) for when in (3.2, 40)] == [[], []]
    assert len(stored(world, scan)) == 2


def test_what_a_check_read_after_the_findings_waits(world: World) -> None:
    world.cve("CVE-2025-1001", BEFORE_954, score=9.8)
    old = grafana_scan(world)
    scan = world.scan(1, web(), components=(grafana(),), runs=(ran(),))
    read_services(world, scan, 1)
    world.cve("CVE-2026-1002", BEFORE_954, score=9.8)
    assert news(world.look(2)) == [("CVE-2026-1002", Step.SERIOUS, "new", None)]
    later(world, scan, "checks", 3)
    result = world.look(3.1)
    # The older scan has it now, and does not tell it again. What stands is not taken back.
    assert (news(result), result.gone) == ([], [])
    assert [found.scan_id for found in result.found] == [old]
    computed(world, scan, 4)
    assert news(world.look(4.1)) == []


def test_a_host_that_a_resumed_scan_reads_again_was_not_last_seen_long_ago(world: World) -> None:
    world.scan(0, web(nginx()))
    scan = world.scan(85, web(nginx()))
    computed(world, scan, 85)
    later(world, scan, "ports", 91)
    result = world.look(92)
    assert (result.hosts, result.too_old, list(result.unfinished)) == (0, {}, [scan])


@pytest.mark.parametrize(("first", "why"), [(1, "reads_more"), (11, "new")])
def test_a_package_without_an_update_on_a_scan_from_before_schema_9(
    world: World, first: int, why: str
) -> None:
    """It is told once, as after any other scan, and not again when that scan is too old."""
    world.cve("CVE-2026-1001", score=5.0)
    world.exploited("CVE-2026-1001", day(-40))
    advisories(world.db, open_cves=UNFIXED)
    old = world.scan(0, web(), ssh=packages(OPENSSL))
    before_schema_9(world, old)
    told = news(world.look(first)) if first < 10 else []
    world.scan(10, web(), ssh=packages(OPENSSL))
    told += [one for when in (11, 60, 89, 91, 95) for one in news(world.look(when))]
    assert told == [("CVE-2026-1001", Step.EXPLOITED, why, None)]


@pytest.mark.parametrize("login", [True, False])
def test_a_program_that_is_no_package_any_more_is_told_by_the_schedule(
    world: World, login: bool
) -> None:
    world.cve("CVE-2026-1001", NGINX_ROW, score=9.8)
    world.exploited("CVE-2026-1001", day(-1))
    advisories(world.db, NGINX_FIX)
    first = world.scan(0, web(nginx()), ssh=packages(dpkg("nginx", FIXED_HERE)))
    ssh = packages(dpkg("nginx", "1.28.0-1~bookworm")) if login else ()
    second = world.scan(4, web(nginx("1.28.0")), ssh=ssh)
    told = noticed(world, first, second)
    # Without the package list the scan cannot know better than the one that had it.
    assert told == (([], [(["CVE-2026-1001"], True)]) if login else ([], []))


@pytest.mark.parametrize("known", [True, False])
def test_what_the_package_list_decided_goes_on_to_a_scan_without_a_login(
    world: World, known: bool
) -> None:
    advisories(world.db, NGINX_FIX)
    if known:
        world.cve("CVE-2026-1001", NGINX_ROW, score=9.8)
    world.scan(0, web(nginx()), ssh=packages(dpkg("nginx", FIXED_HERE)))
    if not known:
        world.cve("CVE-2026-1001", NGINX_ROW, score=9.8)
        assert news(world.look(5)) == []
    world.scan(10, web(nginx()), info={"ports": "80"}, with_data=False)
    assert [news(world.look(when)) for when in (11, 60, 89, 91, 92)] == [[]] * 5


@pytest.mark.parametrize("again", [True, False])
def test_what_a_scan_told_counts_while_it_reads_the_host_again(world: World, again: bool) -> None:
    world.scan(0, web(nginx()))
    scan = world.scan(1, web(nginx()))
    read_services(world, scan, 1)
    world.cve("CVE-2026-1001", NGINX_ROW, score=9.8)
    assert len(news(world.look(2))) == 1
    later(world, scan, "ports", 3)
    result = world.look(3.1)
    assert (news(result), len(result.found), list(result.unfinished)) == ([], 1, [scan])
    if again:
        computed(world, scan, 4)
    assert [news(world.look(when)) for when in (4.1, 60)] == [[], []]


@pytest.mark.parametrize("stage", ["checks", "ssh"])
def test_only_what_a_resume_reads_waits(world: World, stage: str) -> None:
    """The version that a check read, and the packages, of before the resume are not used:
    they may be half of what the scan finds in the end."""
    world.cve("CVE-2026-1001", score=8.0)
    scan = world.scan(
        1,
        web(nginx(), Service(port=3000, name="http")),
        components=(grafana(),),
        runs=(ran(),),
        ssh=packages(OPENSSL),
    )
    read_services(world, scan, 1)
    later(world, scan, stage, 2)
    world.cve("CVE-2026-1002", BEFORE_954, score=9.8)
    world.cve("CVE-2026-1003", NGINX_ROW, score=9.8)
    advisories(world.db, dsa("openssl", "CVE-2026-1001", 1, "3.0.16-1"))
    waits, other = "CVE-2026-1002", "CVE-2026-1001"
    if stage == "ssh":
        waits, other = other, waits
    assert [one[0] for one in news(world.look(2.1))] == [other, "CVE-2026-1003"]
    computed(world, scan, 3)
    assert [one[0] for one in news(world.look(3.1))] == [waits]


def test_the_line_says_which_of_the_two_is_new(world: World) -> None:
    grafana_scan(world)
    said = []
    for number in (1, 2):
        world.cve(f"CVE-2026-100{number}", BEFORE_954, score=9.8)
        said.append(render(world.look(number)).splitlines()[2].partition(":3000")[2].strip())
    said.append(render(world.look(3)).splitlines()[2].partition(":3000")[2].strip())
    assert said == [
        "CVE-2026-1001 (new)",
        "CVE-2026-1002 (new); CVE-2026-1001",
        "CVE-2026-1001; CVE-2026-1002",
    ]


def of_yesterday(world: World, older: bool, watched: bool, when: float = 0) -> str:
    """A scan and a comparison with sources that an older Sussus had read. ``older``: it made
    them too, and kept nothing of how the sources were read."""
    world.read_by_an_older_sussus()
    scan = grafana_scan(world, when)
    if watched:
        assert news(world.look(when + 0.5)) == []
    if older:
        kept = world.store()
        kept._db.execute("UPDATE scan_info SET data = json_remove(data, '$.vulndb_readers')")
        kept._db.execute("UPDATE watch_runs SET data = json_remove(data, '$.readers')")
        kept._db.commit()
        kept.close()
    return scan


def why(result: Comparison) -> dict[str, str]:
    return {cve: reason for cve, _, reason, _ in news(result)}


@pytest.mark.parametrize("older", [True, False])
@pytest.mark.parametrize("watched", [True, False])
def test_watch_after_the_sources_were_read_again(
    world: World, newer_sussus: Any, watched: bool, older: bool
) -> None:
    """``db sync`` of a newer Sussus: it can only compare in the new way once the sync has read
    every record again, so there need not be a comparison with the old data in between."""
    world.exploited("CVE-2020-1002", since=day(-900))
    of_yesterday(world, older, watched)
    world.now = day(3)
    newer_sussus(("CVE-2020-1001", 9.8), ("CVE-2020-1002", 9.8), ("CVE-2020-1003", 5.0))
    # Changed since, or on a day of which the data of then can lack something.
    for number, at in ((1004, 1), (1005, -1), (1006, -2.6)):
        changed = day(at).isoformat()
        world.cve(f"CVE-2026-{number}", BEFORE_954, score=7.5, published=OLD_FLAW, changed=changed)
    result = world.look(3)
    assert why(result) == {
        "CVE-2020-1001": "reads_more",
        "CVE-2020-1002": "reads_more",
        "CVE-2020-1003": "reads_more",
        "CVE-2026-1004": "new",
        "CVE-2026-1005": "new",
        "CVE-2026-1006": "reads_more",
    }
    # What is new today is not hidden behind the old ones, in words or in numbers.
    ordinary, _, more = render(result).partition("Sussus reads more than before")
    assert "CVE-2026-1004; CVE-2026-1005 (new)" in ordinary and "CVE-2020" not in ordinary
    assert "CVE-2020-1002, in KEV since" in more and "2026-1004" not in more
    # The next comparison has nothing more to say, and what is new then is new.
    world.now = day(4)
    world.cve("CVE-2020-1007", BEFORE_954, score=9.8, changed=OLD_FLAW)
    assert news(world.look(4)) == [("CVE-2020-1007", Step.SERIOUS, "new", None)]


ONLY_ON_WINDOWS = replace(BEFORE_954, conditional=True)


@pytest.mark.parametrize("told_by", ["scan", "watch"])
def test_an_old_flaw_that_lost_its_condition_is_no_news(
    world: World, newer_sussus: Any, told_by: str
) -> None:
    """Tomcat's CVE-2017-12615 held "only on Windows", and does not say so since NVD was read
    again. Nothing happened to it."""
    flaws = ("CVE-2020-1001", "CVE-2020-1002")
    if told_by == "scan":
        for flaw in flaws:
            world.cve(flaw, ONLY_ON_WINDOWS, score=9.8, changed=OLD_FLAW)
    first = of_yesterday(world, older=False, watched=False)
    if told_by == "watch":
        for flaw in flaws:
            world.cve(flaw, ONLY_ON_WINDOWS, score=9.8, changed=OLD_FLAW)
        world.read_by_an_older_sussus()
        assert {step for _, step, _, _ in news(world.look(1))} == {Step.LISTED}
    world.now = day(3)
    newer_sussus((flaws[0], 9.8))
    # NVD itself took it away from this one, yesterday: that is news.
    world.cve(flaws[1], BEFORE_954, score=9.8, changed=day(2).isoformat())
    result = world.look(3)
    assert why(result) == {flaws[0]: "reads_more", flaws[1]: "rated"}
    assert "1 program(s) with new vulnerabilities" in headline([result])
    assert first and news(world.look(4)) == []


@pytest.mark.parametrize("watched", [True, False])
def test_what_was_told_and_is_more_urgent_that_night_is_no_matter_of_reading_more(
    world: World, newer_sussus: Any, watched: bool
) -> None:
    for number in (1, 2):
        world.cve(f"CVE-2020-100{number}", BEFORE_954, score=5.0, changed=OLD_FLAW)
    world.synced("kev")
    of_yesterday(world, older=False, watched=watched)
    world.now = day(3)
    newer_sussus(("CVE-2020-1001", 9.8), ("CVE-2020-1003", 5.0))
    world.exploited("CVE-2020-1002")
    world.exploited("CVE-2020-1003")
    result = world.look(3)
    assert why(result) == {
        "CVE-2020-1001": "rated",
        "CVE-2020-1002": "exploited",
        "CVE-2020-1003": "new",  # the older data had the version, and not that it is exploited
    }
    assert "1 program(s) with new vulnerabilities" in headline([result])


def test_the_sources_that_have_not_moved_do_not_count(world: World, newer_sussus: Any) -> None:
    """The one that was fetched once, long ago, does not make every flaw since then news."""
    world.now = day(-60)
    world.synced("osv")
    world.now = day(0)
    world.synced()
    of_yesterday(world, older=False, watched=False)
    world.now = day(3)
    newer_sussus()
    world.cve("CVE-2026-1001", BEFORE_954, score=9.8, changed=day(-30).isoformat())
    assert why(world.look(3)) == {"CVE-2026-1001": "reads_more"}


def test_a_source_that_was_not_read_again_has_not_said_when(
    world: World, newer_sussus: Any
) -> None:
    """The CVE List was synced by the older Sussus after the scan, and failed the night when
    NVD was read again: the day it changed the record is not known."""
    world.synced("cvelist")
    world.read_by_an_older_sussus("cvelist")
    of_yesterday(world, older=False, watched=False)
    world.now = day(2)
    world.synced("cvelist")
    world.read_by_an_older_sussus("cvelist")
    world.now = day(3)
    newer_sussus(("CVE-2020-1001", 9.8))
    result = world.look(3)
    assert result.outdated == ["cvelist"] and why(result) == {"CVE-2020-1001": "new"}


def test_the_source_that_was_read_longest_ago_says_what_could_be_known(
    world: World, newer_sussus: Any
) -> None:
    """NVD's data was of the day of the scan, the CVE List's a month older. What was changed
    between the two can come from the CVE List."""
    world.now = day(-30)
    world.synced("cvelist")
    of_yesterday(world, older=False, watched=False)
    world.now = day(3)
    newer_sussus(("CVE-2020-1001", 9.8))
    ten_days_ago = day(-10).isoformat()
    world.cve("CVE-2020-1002", BEFORE_954, score=9.8, published=OLD_FLAW, changed=ten_days_ago)
    world.synced("cvelist")
    assert why(world.look(3)) == {"CVE-2020-1001": "reads_more", "CVE-2020-1002": "new"}


def test_an_old_flaw_that_was_exploited_since_the_catalogue_was_read_is_new(
    world: World, newer_sussus: Any
) -> None:
    """The catalogue may have got it later on the day it was last fetched."""
    world.synced("kev")
    of_yesterday(world, older=False, watched=False)
    world.now = day(3)
    newer_sussus(("CVE-2020-1001", 9.8), ("CVE-2020-1002", 9.8))
    world.exploited("CVE-2020-1001", since=day(0))
    world.exploited("CVE-2020-1002", since=day(-1))
    assert why(world.look(3)) == {"CVE-2020-1001": "new", "CVE-2020-1002": "reads_more"}


def test_an_update_of_a_package_is_news_that_night_as_well(world: World, newer_sussus: Any) -> None:
    """Debian's update for an old flaw came after the scan. A new way of comparing versions has
    nothing to do with it."""
    world.cve("CVE-2020-1001", score=9.8, changed=OLD_FLAW)
    other = dsa("other", "CVE-2026-1", 9, "1")
    advisories(world.db, other)
    world.read_by_an_older_sussus()
    world.scan(0, web(), ssh=(inventory([OPENSSL]),))
    world.now = day(3)
    newer_sussus()
    advisories(world.db, other, dsa("openssl", "CVE-2020-1001", 1, "3.0.16-1"))
    world.synced()
    assert why(world.look(3)) == {"CVE-2020-1001": "new"}


def test_a_source_that_the_older_data_lacked_is_no_new_way_of_reading(
    world: World, newer_sussus: Any
) -> None:
    of_yesterday(world, older=False, watched=False)
    world.now = day(3)
    world.synced("cvelist")
    newer_sussus(("CVE-2020-1001", 9.8))
    assert why(world.look(3)) == {"CVE-2020-1001": "new"}


def test_a_night_without_a_database_before_the_sources_were_read_again(
    world: World, newer_sussus: Any
) -> None:
    """The last scan says nothing of the data. What the program was compared with before does."""
    of_yesterday(world, older=False, watched=True)
    grafana_scan(world, 1, with_data=False)
    world.now = day(3)
    newer_sussus(("CVE-2020-1001", 9.8))
    assert why(world.look(3)) == {"CVE-2020-1001": "reads_more"}


def test_only_a_version_match_can_be_told_apart_that_night(world: World, newer_sussus: Any) -> None:
    """A distribution's update for an old flaw comes the same night: that is news."""
    openssl = world.scan(0, web(nginx()), ssh=packages(OPENSSL))
    assert news(world.look(0.5)) == []
    world.read_by_an_older_sussus()
    world.now = day(3)
    newer_sussus(("CVE-2020-1001", 9.8))
    advisories(world.db, dsa("openssl", "CVE-2020-1001", 1, "3.0.16-1"))
    world.synced()
    assert openssl and why(world.look(3)) == {"CVE-2020-1001": "new"}


def test_the_sources_were_read_again_while_the_checks_ran(world: World, newer_sussus: Any) -> None:
    """What the checks read was compared with the data from before: its old flaws are no news."""
    before = {"component_sources": {"nvd": day(-1).isoformat()}, "component_readers": {"nvd": ""}}
    grafana_scan(world, info=before)
    newer_sussus(("CVE-2020-1001", 9.8))
    assert why(world.look(1)) == {"CVE-2020-1001": "reads_more"}


def test_a_sync_that_ended_while_the_checks_ran_read_the_sources_again(
    world: World, newer_sussus: Any
) -> None:
    """What the checks read was compared with the data of an older Sussus, which did not say
    when a flaw was last changed. The end of the scan gives it the day from the new data."""
    first = grafana_scan(world, **NIGHTLY)
    newer_sussus()
    before = {"nvd": day(0.5).isoformat()}
    said = {"component_sources": before, "component_readers": {"nvd": ""}}
    world.cve("CVE-2020-1001", BEFORE_954, score=9.8)  # no day
    world.cve("CVE-2026-1002", BEFORE_954, score=9.8)
    world.now = day(1)
    finalize = scan_service.finalize_findings

    def synced_first(*args: Any) -> Any:
        world.cve("CVE-2020-1001", BEFORE_954, score=9.8, changed=OLD_FLAW)
        world.cve("CVE-2026-1002", BEFORE_954, score=9.8, changed=day(0.4).isoformat())
        return finalize(*args)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(scan_service, "finalize_findings", synced_first)
        second = grafana_scan(world, 1, info=NIGHTLY["info"] | said)
    item = notice_of(world, first, second)
    assert [f["id"] for f in item.new_findings] == [ids_of(world, second)["CVE-2026-1002"]]
    assert item.compared_anew == 1


def test_watch_says_which_sources_are_to_be_read_again(world: World) -> None:
    grafana_scan(world)
    world.read_by_an_older_sussus()
    result = world.look(1)
    text = render(result)
    assert "Nothing new since the scans." in text
    assert "TO BE READ AGAIN: nvd was read by an older version of Sussus." in text
    assert "1 source(s) to be read again: sussus db sync" in summary(result)
    assert to_dict(result)["outdated"] == ["nvd"]
    world.synced()
    result = world.look(2)
    assert "READ AGAIN" not in render(result) and "read again" not in summary(result)


def test_what_watch_told_and_is_worse_now_has_its_name(world: World, newer_sussus: Any) -> None:
    """The scan before does not have it, and the comparison said that Sussus reads more: only
    the notice of this scan can say that it has become critical since."""
    first = grafana_scan(world, **NIGHTLY)
    newer_sussus(("CVE-2020-1001", 5.0))
    assert news(world.look(0.5)) == [("CVE-2020-1001", Step.LISTED, "reads_more", None)]
    newer_sussus(("CVE-2020-1001", 9.8))
    second = grafana_scan(world, 1, **NIGHTLY)
    item = notice_of(world, first, second)
    assert [f["id"] for f in item.new_findings] == [ids_of(world, second)["CVE-2020-1001"]]
    assert item.compared_anew == 0


@pytest.mark.parametrize("known", [True, False])
def test_a_risk_that_was_accepted_after_a_scan_by_hand_is_not_told(
    world: World, known: bool
) -> None:
    # The operator reads there that the flaw is exploited, and accepts it.
    nightly: dict[str, Any] = {"info": {"schedule": "nightly"}}
    if known:
        world.cve("CVE-2026-1001", BEFORE_954, score=8.0)
    first = grafana_scan(world, 0, **nightly)
    if not known:
        world.cve("CVE-2026-1001", BEFORE_954, score=8.0)
    world.exploited("CVE-2026-1001")
    by_hand = grafana_scan(world, 0.5)
    store = world.store()
    (finding,) = (f for f in store.findings(by_hand) if f.cve == ("CVE-2026-1001",))
    store.close()
    world.now = day(0.6)
    world.triage(finding.id, "accepted_risk")
    second = grafana_scan(world, 1, **nightly)
    told = notice_of(world, first, second)
    assert (told.new_findings, told.worse_findings) == ([], [])
