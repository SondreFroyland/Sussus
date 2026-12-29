"""Engagement store: scans and resumable tasks."""

from __future__ import annotations

import os
import sqlite3
import stat
from collections.abc import Iterator
from datetime import UTC, date, datetime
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
    ProgramSeen,
    Severity,
)
from sussus.report.diff import Change, ScanSnapshot, diff_scans
from sussus.store.db import SCHEMA_VERSION, EngagementStore, TriageRecord

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture
def open_umask() -> Iterator[None]:
    """A umask that removes nothing, so the modes seen are the ones we asked for."""
    previous = os.umask(0)
    try:
        yield
    finally:
        os.umask(previous)


class TestStore:
    def test_tasks_survive_reopen_which_is_what_resume_needs(self, tmp_path: Path) -> None:
        path = tmp_path / "eng" / "engagement.sqlite"
        store = EngagementStore(path)
        scan_id = store.create_scan(
            engagement_id="LAB-1", engagement_sha256="ab" * 32, operator="ola", engine="nmap"
        )
        store.add_tasks(scan_id, [("10.0.0.1", "discovery", ""), ("10.0.0.2", "discovery", "")])
        store.mark_task(scan_id, "10.0.0.1", "discovery", "", "done")
        store.set_scan_status(scan_id, "interrupted")
        store.close()

        store = EngagementStore(path)
        scan = store.get_scan(scan_id)
        assert scan is not None
        assert scan.status == "interrupted"
        assert scan.finished_at is None
        assert [t.target for t in store.tasks(scan_id, "pending")] == ["10.0.0.2"]
        # Re-adding the plan must not reset finished work.
        store.add_tasks(scan_id, [("10.0.0.1", "discovery", ""), ("10.0.0.3", "discovery", "")])
        assert [t.target for t in store.tasks(scan_id, "pending")] == ["10.0.0.2", "10.0.0.3"]
        assert [t.target for t in store.tasks(scan_id, "done")] == ["10.0.0.1"]
        store.close()

    def test_unknown_scan(self, tmp_path: Path) -> None:
        store = EngagementStore(tmp_path / "e.sqlite")
        assert store.get_scan("nope") is None
        store.close()

    def test_new_database_in_a_new_directory_is_usable(self, tmp_path: Path) -> None:
        # The file is created by us before SQLite opens it; SQLite must accept
        # the empty file as a new database on every platform.
        path = tmp_path / "a" / "b" / "engagement.sqlite"
        store = EngagementStore(path)
        scan_id = store.create_scan(
            engagement_id="LAB-1", engagement_sha256="ab" * 32, operator="ola", engine="nmap"
        )
        assert store.get_scan(scan_id) is not None
        store.close()
        assert path.is_file()
        assert path.stat().st_size > 0

    def test_database_is_created_owner_only_before_sqlite_opens_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Runs on every platform. Windows ignores the mode, but the calls that
        # carry it must not get lost: SQLite on its own creates the file 0644.
        path = tmp_path / "eng" / "engagement.sqlite"
        file_creations: list[tuple[int, int]] = []
        directory_modes: list[int] = []
        file_existed_at_connect: list[bool] = []
        real_open, real_mkdir, real_connect = os.open, Path.mkdir, sqlite3.connect

        def spy_open(
            target: str | os.PathLike[str],
            flags: int,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> int:
            if Path(target) == path:
                file_creations.append((flags, mode))
            return real_open(target, flags, mode, dir_fd=dir_fd)

        def spy_mkdir(
            self: Path, mode: int = 0o777, parents: bool = False, exist_ok: bool = False
        ) -> None:
            if self == path.parent:
                directory_modes.append(mode)
            real_mkdir(self, mode, parents, exist_ok)

        def spy_connect(database: Any, *args: Any, **kwargs: Any) -> sqlite3.Connection:
            file_existed_at_connect.append(Path(database).is_file())
            connection: sqlite3.Connection = real_connect(database, *args, **kwargs)
            return connection

        monkeypatch.setattr(os, "open", spy_open)
        monkeypatch.setattr(Path, "mkdir", spy_mkdir)
        monkeypatch.setattr(sqlite3, "connect", spy_connect)
        EngagementStore(path).close()
        EngagementStore(path).close()  # reopening goes through the same path

        assert file_existed_at_connect == [True, True]
        assert len(file_creations) == 2
        for flags, mode in file_creations:
            assert mode == 0o600
            # O_EXCL: we never open, truncate or re-mode a database that exists.
            assert flags & os.O_CREAT
            assert flags & os.O_EXCL
            assert not flags & os.O_TRUNC
        assert directory_modes
        assert set(directory_modes) == {0o700}


@posix_only
@pytest.mark.usefixtures("open_umask")
class TestStorePermissions:
    """The engagement database holds customer data: owner-only, like the audit log."""

    def test_database_and_its_side_files_are_owner_only(self, tmp_path: Path) -> None:
        path = tmp_path / "eng" / "engagement.sqlite"
        store = EngagementStore(path)
        store.create_scan(
            engagement_id="LAB-1", engagement_sha256="ab" * 32, operator="ola", engine="nmap"
        )
        try:
            # Checked while the connection is open: that is when -wal/-shm exist.
            modes = {entry.name: _mode(entry) for entry in path.parent.iterdir()}
        finally:
            store.close()
        assert modes["engagement.sqlite"] == 0o600
        assert "engagement.sqlite-wal" in modes
        assert all(mode == 0o600 for mode in modes.values()), modes
        assert _mode(path.parent) == 0o700

    def test_mode_does_not_depend_on_the_umask(self, tmp_path: Path) -> None:
        # The usual umask (022) would leave SQLite's own 0644 readable by everyone.
        os.umask(0o022)  # restored by the ``open_umask`` fixture
        path = tmp_path / "eng" / "engagement.sqlite"
        store = EngagementStore(path)
        store.close()
        assert _mode(path) == 0o600
        assert _mode(path.parent) == 0o700

    def test_existing_database_and_directory_keep_their_mode(self, tmp_path: Path) -> None:
        directory = tmp_path / "shared"
        directory.mkdir(mode=0o750)
        path = directory / "engagement.sqlite"
        EngagementStore(path).close()
        path.chmod(0o640)  # the operator's own choice, e.g. a shared review group

        store = EngagementStore(path)
        store.close()
        assert _mode(path) == 0o640
        assert _mode(directory) == 0o750

    def test_symlink_to_a_file_that_does_not_exist_yet_gets_an_owner_only_target(
        self, tmp_path: Path
    ) -> None:
        # E.g. a link to an encrypted volume, made before the first scan. O_EXCL
        # stops at the link; SQLite followed it and created the target 0644.
        os.umask(0o022)  # restored by the ``open_umask`` fixture
        volume = tmp_path / "volume"
        volume.mkdir(mode=0o700)
        target = volume / "real.sqlite"
        link = tmp_path / "eng" / "engagement.sqlite"
        link.parent.mkdir(mode=0o700)
        link.symlink_to(target)

        store = EngagementStore(link)
        scan_id = store.create_scan(
            engagement_id="LAB-1", engagement_sha256="ab" * 32, operator="ola", engine="nmap"
        )
        try:
            modes = {entry.name: _mode(entry) for entry in volume.iterdir()}
        finally:
            store.close()
        assert link.is_symlink()
        assert modes["real.sqlite"] == 0o600
        assert all(mode == 0o600 for mode in modes.values()), modes
        reopened = EngagementStore(link)
        assert reopened.get_scan(scan_id) is not None
        reopened.close()

    def test_symlink_to_an_existing_database_keeps_the_mode_of_its_target(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "real.sqlite"
        EngagementStore(target).close()
        target.chmod(0o640)
        link = tmp_path / "engagement.sqlite"
        link.symlink_to(target)

        EngagementStore(link).close()
        assert link.is_symlink()
        assert _mode(target) == 0o640

    def test_symlink_into_a_directory_that_does_not_exist_is_refused(self, tmp_path: Path) -> None:
        link = tmp_path / "engagement.sqlite"
        link.symlink_to(tmp_path / "missing" / "real.sqlite")
        with pytest.raises(OSError, match=r"\.sqlite"):
            EngagementStore(link)
        assert not (tmp_path / "missing").exists()


def _finding(finding_id: str, when: datetime) -> Finding:
    return Finding(
        id=finding_id,
        host="10.0.0.1",
        port=80,
        plugin_id="p",
        title="t",
        severity=Severity.LOW,
        severity_source="test",
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary="s"),
        first_seen=when,
        last_seen=when,
    )


class TestSchema2:
    def test_scan_info_check_runs_and_first_seen(self, tmp_path: Path) -> None:
        store = EngagementStore(tmp_path / "e.sqlite")
        old = store.create_scan(engagement_id="E", engagement_sha256="a", operator="o", engine="x")
        new = store.create_scan(engagement_id="E", engagement_sha256="a", operator="o", engine="x")
        assert store.scan_info(old) == {}  # a scan made before schema 2 has none
        store.update_scan_info(old, ports="top-100", vulndb=None)
        store.update_scan_info(old, ports="22,80")  # merged, later value wins
        assert store.scan_info(old) == {"ports": "22,80", "vulndb": None}

        run = CheckRun(host="10.0.0.1", port=80, plugin_id="p", status="no_result")
        store.save_check_runs(old, [run, run.model_copy(update={"port": None, "plugin_id": "q"})])
        store.save_check_runs(old, [run.model_copy(update={"status": "ran"})])  # resumed
        assert [(r.port, r.plugin_id, r.status) for r in store.check_runs(old)] == [
            (None, "q", "no_result"),
            (80, "p", "ran"),
        ]
        assert store.check_runs(new) == []

        early, late = datetime(2026, 12, 1, tzinfo=UTC), datetime(2026, 12, 3, tzinfo=UTC)
        store.save_findings(old, [_finding("f1", early)])
        store.save_findings(new, [_finding("f1", late), _finding("f2", late)])
        assert store.first_seen(["f1", "f2", "f3"]) == {
            "f1": early.isoformat(),
            "f2": late.isoformat(),
        }
        assert [s.id for s in store.scans("E")] == [old, new]
        assert store.scans("other") == []

    def test_a_schema_1_database_is_upgraded_in_place(self, tmp_path: Path) -> None:
        path = tmp_path / "e.sqlite"
        db = sqlite3.connect(path)
        db.executescript(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
            "INSERT INTO meta VALUES ('schema_version', '1');"
        )
        db.close()
        store = EngagementStore(path)
        scan = store.create_scan(engagement_id="E", engagement_sha256="a", operator="o", engine="x")
        store.save_check_runs(scan, [CheckRun(host="h", port=1, plugin_id="p", status="ran")])
        version = store._db.execute("SELECT value FROM meta WHERE key = 'schema_version'")
        assert version.fetchone() == (str(SCHEMA_VERSION),)
        assert store.web_targets(scan) == []


class TestSchema3:
    def _page(self, url: str, status: int = 200) -> dict[str, Any]:
        data = {"title": "t", "forms": []}
        return {
            "url": url,
            "depth": 0,
            "status": status,
            "content_type": "text/html",
            "sha256": "ab",
            "data": data,
        }

    def test_web_target_is_replaced_as_a_whole(self, tmp_path: Path) -> None:
        store = EngagementStore(tmp_path / "e.sqlite")
        scan = store.create_scan(engagement_id="E", engagement_sha256="a", operator="o", engine="x")
        label = "https://app.lab.test/app/"
        pages = [self._page(f"{label}a"), self._page(f"{label}b", 404)]
        store.save_web_target(scan, label, {"label": label, "pages": 2}, pages)
        # A resumed scan redoes the target: the second run replaces the first.
        store.save_web_target(scan, label, {"label": label, "pages": 1}, pages[1:])
        store.save_web_target(scan, "http://10.0.0.1/", {"label": "http://10.0.0.1/"}, [])
        assert [t["label"] for t in store.web_targets(scan)] == ["http://10.0.0.1/", label]
        assert store.web_targets(scan)[1]["pages"] == 1
        (page,) = store.web_pages(scan, label)
        assert page == self._page(f"{label}b", 404)
        assert store.web_pages(scan, "nope") == []

    def test_a_read_only_store_before_schema_3_reads_as_empty(self, tmp_path: Path) -> None:
        path = tmp_path / "e.sqlite"
        db = sqlite3.connect(path)
        db.executescript("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);")
        db.close()
        store = EngagementStore.read_only(path)
        assert store.web_targets("s") == [] and store.web_pages("s", "t") == []


class TestSchema4Triage:
    """Triage decisions live with the engagement, not with one scan: the same
    finding id keeps its decision across rescans."""

    def test_set_read_expiry_and_clear(self, tmp_path: Path) -> None:
        store = EngagementStore(tmp_path / "e.sqlite")
        assert store.triage() == {}
        accepted = TriageRecord(
            finding_id="f1",
            state="accepted_risk",
            reason="compensating control",
            until="2027-01-31",
            operator="ola",
            decided_at="2026-12-04T10:00:00+00:00",
        )
        store.set_triage(accepted)
        store.set_triage(
            TriageRecord(
                finding_id="f2",
                state="false_positive",
                reason="not that product",
                until=None,
                operator="ola",
                decided_at="2026-12-04T10:00:00+00:00",
            )
        )
        stored = store.triage()
        assert stored["f1"] == accepted
        assert stored["f2"].state == "false_positive"

        # An expiry is inclusive: the decision holds through its last day.
        assert stored["f1"].active(date(2027, 1, 31))
        assert not stored["f1"].active(date(2027, 2, 1))
        assert stored["f2"].active(date(2099, 1, 1))  # no expiry

        # A second decision on the same finding replaces the first.
        store.set_triage(accepted.replace(reason="renewed", until=None))
        assert store.triage()["f1"].reason == "renewed"

        assert store.clear_triage("f1") is True
        assert store.clear_triage("f1") is False  # nothing left to clear
        assert set(store.triage()) == {"f2"}

    def test_unparsable_expiry_counts_as_active(self, tmp_path: Path) -> None:
        # The CLI validates the date; a hand-edited database must not crash a
        # report, and "cannot tell" is never silently "no longer suppressed".
        store = EngagementStore(tmp_path / "e.sqlite")
        store.set_triage(
            TriageRecord(
                finding_id="f1",
                state="accepted_risk",
                reason="r",
                until="whenever",
                operator="o",
                decided_at="2026-12-04T10:00:00+00:00",
            )
        )
        assert store.triage()["f1"].active(date(2099, 1, 1))

    def test_a_read_only_store_before_schema_4_reads_as_empty(self, tmp_path: Path) -> None:
        path = tmp_path / "e.sqlite"
        db = sqlite3.connect(path)
        db.executescript("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);")
        db.close()
        assert EngagementStore.read_only(path).triage() == {}


class TestSchema5SshHosts:
    def test_host_record_is_replaced_on_resume(self, tmp_path: Path) -> None:
        store = EngagementStore(tmp_path / "e.sqlite")
        scan = store.create_scan(engagement_id="E", engagement_sha256="a", operator="o", engine="x")
        store.save_ssh_host(scan, "10.0.0.5", {"host": "10.0.0.5", "status": "timeout"})
        store.save_ssh_host(scan, "10.0.0.5", {"host": "10.0.0.5", "status": "ok"})
        store.save_ssh_host(scan, "10.0.0.1", {"host": "10.0.0.1", "status": "auth_failed"})
        assert [(h["host"], h["status"]) for h in store.ssh_hosts(scan)] == [
            ("10.0.0.1", "auth_failed"),
            ("10.0.0.5", "ok"),
        ]
        assert store.ssh_hosts("other") == []

    def test_a_schema_4_store_is_upgraded_and_read_only_reads_as_empty(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "e.sqlite"
        db = sqlite3.connect(path)
        db.executescript("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);")
        db.close()
        assert EngagementStore.read_only(path).ssh_hosts("s") == []
        store = EngagementStore(path)  # opened for writing: the table is added
        scan = store.create_scan(engagement_id="E", engagement_sha256="a", operator="o", engine="x")
        store.save_ssh_host(scan, "10.0.0.5", {"host": "10.0.0.5", "status": "ok"})
        assert len(store.ssh_hosts(scan)) == 1


class TestSchema7Components:
    def test_components_are_kept_per_scan_and_service(self, tmp_path: Path) -> None:
        store = EngagementStore(tmp_path / "e.sqlite")
        scan = store.create_scan(engagement_id="E", engagement_sha256="a", operator="o", engine="x")
        grafana = ComponentSeen(
            host="10.0.0.5",
            port=3000,
            product="grafana:grafana",
            version="9.5.2",
            plugin_id="web-product",
        )
        unknown = grafana.model_copy(update={"port": None, "version": ""})
        store.save_components(scan, [grafana, unknown])
        store.save_components(scan, [grafana])  # a resumed scan
        assert store.components(scan) == [unknown, grafana]
        assert store.components("other") == []

    def test_a_schema_6_store_is_upgraded_and_read_only_reads_as_empty(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "e.sqlite"
        db = sqlite3.connect(path)
        db.executescript("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);")
        db.close()
        assert EngagementStore.read_only(path).components("s") == []
        assert EngagementStore(path).components("s") == []


class TestSnapshot:
    def test_reads_of_one_state(self, tmp_path: Path) -> None:
        store = EngagementStore(tmp_path / "e.sqlite")
        other = EngagementStore(tmp_path / "e.sqlite")
        scan = store.create_scan(engagement_id="E", engagement_sha256="a", operator="o", engine="x")
        with store.snapshot():
            assert "n" not in store.scan_info(scan)
            other.update_scan_info(scan, n=1)
            with store.snapshot():  # nested: the same state, also after it
                assert "n" not in store.scan_info(scan)
            assert "n" not in store.scan_info(scan)
        assert store.scan_info(scan)["n"] == 1
        with pytest.raises(KeyError), store.snapshot():
            raise KeyError("n")
        store.update_scan_info(scan, n=2)
        assert other.scan_info(scan)["n"] == 2

    def test_inside_what_is_kept_whole(self, tmp_path: Path) -> None:
        """What was written before the reads is kept."""
        store = EngagementStore(tmp_path / "e.sqlite")
        scan = store.create_scan(engagement_id="E", engagement_sha256="a", operator="o", engine="x")
        with store.whole():
            store.update_scan_info(scan, n=1)
            with store.snapshot():
                assert store.scan_info(scan)["n"] == 1
        assert EngagementStore.read_only(tmp_path / "e.sqlite").scan_info(scan)["n"] == 1


class TestSchema8Programs:
    def test_programs_are_kept_per_name_and_program(self, tmp_path: Path) -> None:
        store = EngagementStore(tmp_path / "e.sqlite")
        scan = store.create_scan(engagement_id="E", engagement_sha256="a", operator="o", engine="x")
        by_address = ProgramSeen(host="10.0.0.5", port=3000, status=401)
        grafana = by_address.model_copy(
            update={
                "site": "a.test",
                "program": "Grafana",
                "version": "9.5.2",
                "status": 200,
                "checks": {"grafana-open": "open"},
                "login_covers_all": ("grafana-open",),
            }
        )
        store.save_programs(scan, [grafana, by_address])
        safe = grafana.model_copy(update={"checks": {"grafana-open": "safe"}})
        store.save_programs(scan, [safe])  # a resumed scan: the later answer counts
        assert store.programs(scan) == [by_address, safe]
        assert store.programs("other") == []

    def test_an_older_store_is_upgraded_and_read_only_reads_as_empty(self, tmp_path: Path) -> None:
        path = tmp_path / "e.sqlite"
        db = sqlite3.connect(path)
        db.executescript("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);")
        db.close()
        assert EngagementStore.read_only(path).programs("s") == []
        assert EngagementStore(path).programs("s") == []


# What each schema added after 6: the tables, and the columns of the one that grew.
ADDED = {
    7: ("components",),
    8: ("web_programs", "triage_sites"),
    9: ("finding_steps", "watch_findings", "watch_runs"),
}
GREW = ("label", "edition", "seen_at")  # schema 9, in ``components``


@pytest.mark.parametrize("version", [None, 6, 7, 8])
def test_a_store_of_any_schema_keeps_what_a_scan_and_diff_need(
    tmp_path: Path, version: int | None
) -> None:
    """The names a scan's checks had, the data its components were looked up in, and which
    product a finding rests on: in a new store, and in an older one that is opened."""
    path = tmp_path / "e.sqlite"

    def scan(store: EngagementStore) -> str:
        return store.create_scan(
            engagement_id="E", engagement_sha256="a", operator="o", engine="nmap"
        )

    def found(name: str, day: int, component: str = "") -> Finding:
        at = datetime(2026, 12, day, tzinfo=UTC)
        return Finding(
            id="f1", host="10.0.0.5", hostname=name, port=3000, plugin_id="cve-version-match",
            title="CVE-2026-1001 in Grafana", severity=Severity.HIGH, severity_source="nvd",
            confidence=Confidence.POSSIBLE, evidence=Evidence(summary="seen"),
            via="web-product", component=component, first_seen=at, last_seen=at,
        )  # fmt: skip

    host = Host(address="10.0.0.5", services=(Service(port=3000),))
    store = EngagementStore(path)
    first = scan(store)
    store.save_host(first, host)
    store.save_findings(first, [found("a.test", 1)])  # as before: no component
    store.close()
    if version is not None:
        raw = sqlite3.connect(path)
        for number, tables in ADDED.items():
            for table in tables if number > version else ():
                raw.execute(f"DROP TABLE {table}")
        if version in (7, 8):
            for column in GREW:
                raw.execute(f"ALTER TABLE components DROP COLUMN {column}")
        raw.execute("UPDATE meta SET value = ? WHERE key = 'schema_version'", (str(version),))
        raw.commit()
        raw.close()
        assert EngagementStore.read_only(path).components(first) == []

    store = EngagementStore(path)
    [kept] = store._db.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
    assert int(kept) == SCHEMA_VERSION
    second = scan(store)
    store.save_host(second, host)
    names, sources = {"10.0.0.5": "b.test"}, {"nvd": "2026-12-01T00:00:00+00:00"}
    store.update_scan_info(
        second, checks_enabled=True, checked_names=names, component_sources=sources
    )
    grafana = ComponentSeen(
        host="10.0.0.5", port=3000, product="grafana:grafana", version="", plugin_id="web-product"
    )
    seen = [
        ProgramSeen(host="10.0.0.5", port=3000, status=404),
        ProgramSeen(host="10.0.0.5", port=3000, site="b.test", program="Grafana", status=200),
    ]
    store.save_components(second, [grafana])
    store.save_programs(second, seen)
    store.save_check_runs(
        second,
        [
            CheckRun(host="10.0.0.5", port=3000, plugin_id=plugin, status="ran", detail="open")
            for plugin in ("web-product", "cve-version-match")
        ],
    )
    info = store.scan_info(second)
    assert (info["checked_names"], info["component_sources"]) == (names, sources)
    assert store.components(second) == [grafana] and store.programs(second) == seen
    # Not closed: the version was not read, and the older scan did not say which product it was.
    old, new = (ScanSnapshot.from_store(store, one) for one in (first, second))
    [entry] = diff_scans(old, new).entries
    assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "check_not_run")
    # The same id at another name is not the same finding.
    store.save_findings(second, [found("b.test", 2, "grafana:grafana")])
    assert [f.component for f in store.findings(second)] == ["grafana:grafana"]
    assert store.first_seen(["f1"])["f1"].startswith("2026-12-01")
    other = store.first_seen(["f1"], other=lambda f: f.hostname != "b.test")
    assert other["f1"].startswith("2026-12-02")
