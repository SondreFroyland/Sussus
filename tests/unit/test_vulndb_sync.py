"""Sync orchestration: sources are independent, failures keep old data."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sussus.net.sync_client import SyncClient
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import KevEntry
from sussus.vulndb.source import Source, SourceError, SyncResult
from sussus.vulndb.sync import SyncFailure, run_sync, stale_sources
from tests.helpers import FakeSyncClient


class GoodSource:
    name = "kev"
    attribution = "test"

    def sync(
        self, client: SyncClient, db: VulnDb, cache_dir: Path, progress: Callable[[str], None]
    ) -> SyncResult:
        assert cache_dir.is_dir()
        progress("downloading")
        with db.transaction():
            count = db.replace_kev([KevEntry("CVE-2021-41773", "2021-11-03")])
            db.set_sync_state(self.name, cursor={"v": "1"}, records=count)
        return SyncResult(self.name, True, count, "catalog 2026.12.01")


class BrokenSource:
    name = "epss"
    attribution = "test"

    def sync(
        self, client: SyncClient, db: VulnDb, cache_dir: Path, progress: Callable[[str], None]
    ) -> SyncResult:
        with db.transaction():
            db.replace_epss([("CVE-2021-41773", 0.5, 0.5)])
            raise SourceError("file failed validation")


def test_one_failing_source_does_not_stop_the_others(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    with db.transaction():
        db.replace_epss([("CVE-1999-0001", 0.1, 0.1)])
    sources: dict[str, Source] = {"epss": BrokenSource(), "kev": GoodSource()}
    lines: list[str] = []
    outcomes = run_sync(
        db, FakeSyncClient(), tmp_path / "cache", sources, ["epss", "kev"], lines.append
    )

    failure, success = outcomes
    assert isinstance(failure, SyncFailure)
    assert failure.source == "epss"
    assert "file failed validation" in failure.error
    assert isinstance(success, SyncResult) and success.records == 1
    # The failed source's transaction was rolled back.
    assert db.epss("CVE-1999-0001") == (0.1, 0.1)
    assert db.epss("CVE-2021-41773") is None
    assert db.kev("CVE-2021-41773") is not None
    assert any("[epss] FAILED, previous data kept" in line for line in lines)
    assert any("[kev] downloading" in line for line in lines)
    assert any("[kev] updated: 1 record(s). catalog 2026.12.01" in line for line in lines)


def test_stale_sources(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    with db.transaction():
        db.set_sync_state("kev", cursor={}, records=1)
    now = datetime.now(UTC)
    fresh = stale_sources(db, now)
    assert "kev" not in " ".join(fresh)
    assert "nvd (never synced)" in fresh
    later = stale_sources(db, now + timedelta(days=8))
    assert any(entry.startswith("kev (last synced ") for entry in later)
