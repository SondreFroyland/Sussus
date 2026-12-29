"""`sussus db sync` and `sussus db status` through the CLI, with fake sources."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sussus.cli import main
from sussus.net.sync_client import SyncClient
from sussus.vulndb.db import READER_KEY, READERS, VulnDb
from sussus.vulndb.models import KevEntry
from sussus.vulndb.source import Source, SourceError, SyncResult
from sussus.vulndb.sync import SOURCE_ORDER
from tests.helpers import FakeSyncClient

runner = CliRunner()
SECRET = "nvd-key-0123456789abcdef"


class FakeSource:
    attribution = "Fake notice."

    def __init__(self, name: str, *, fail: bool = False) -> None:
        self.name = name
        self.fail = fail

    def sync(
        self, client: SyncClient, db: VulnDb, cache_dir: Path, progress: Callable[[str], None]
    ) -> SyncResult:
        if self.fail:
            raise SourceError("upstream file failed validation")
        with db.transaction():
            db.replace_kev([KevEntry("CVE-2021-41773", "2021-11-03")])
            db.set_sync_state(self.name, cursor={}, records=1, detail="data of 2026-12-02")
        return SyncResult(self.name, True, 1, "data of 2026-12-02")


@pytest.fixture
def fakes(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    seen: dict[str, object] = {}

    def sources(api_key: str | None) -> dict[str, Source]:
        seen["api_key"] = api_key
        return {name: FakeSource(name, fail=(name == "epss")) for name in SOURCE_ORDER}

    monkeypatch.setattr(main, "default_sources", sources)
    monkeypatch.setattr(main, "SyncClient", lambda user_agent: FakeSyncClient())
    return seen


def test_sync_reports_failures_and_keeps_going(
    tmp_path: Path, fakes: dict[str, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SUSSUS_NVD_API_KEY", SECRET)
    db_path = tmp_path / "vulndb" / "vulndb.sqlite"
    result = runner.invoke(main.app, ["db", "sync", "--db", str(db_path)])
    assert result.exit_code == main.EXIT_SYNC
    assert "[kev] updated: 1 record(s). data of 2026-12-02" in result.output
    assert "[epss] FAILED, previous data kept" in result.output
    assert "[nvd] updated" in result.output  # sources after the failure still ran
    assert "sync failed for: epss" in result.output
    assert fakes["api_key"] == SECRET  # handed to the adapter ...
    assert SECRET not in result.output  # ... and never printed

    status = runner.invoke(main.app, ["db", "status", "--db", str(db_path)])
    assert status.exit_code == 0, status.output
    assert "kev" in status.output and "data of 2026-12-02" in status.output
    assert "epss (never synced)" in status.output
    assert "Fake notice." in status.output


def test_sync_one_source(tmp_path: Path, fakes: dict[str, object]) -> None:
    db_path = tmp_path / "v.sqlite"
    result = runner.invoke(main.app, ["db", "sync", "--source", "kev", "--db", str(db_path)])
    assert result.exit_code == 0, result.output
    assert "[epss]" not in result.output
    assert fakes["api_key"] is None


@pytest.mark.parametrize(
    ("old", "says"),
    [
        (["nvd", "cvelist"], "nvd and cvelist were read by an older version of Sussus."),
        (["cvelist"], "cvelist was read by an older version of Sussus."),
        ([], ""),
    ],
)
def test_status_names_the_sources_that_an_older_sussus_read(
    tmp_path: Path, old: list[str], says: str
) -> None:
    path = tmp_path / "v.sqlite"
    with VulnDb(path) as db, db.transaction():
        for source, reader in READERS.items():
            cursor = {"modified": "x"} if source in old else {READER_KEY: reader}
            db.set_sync_state(source, cursor=cursor, records=1)
    status = runner.invoke(main.app, ["db", "status", "--db", str(path)])
    assert status.exit_code == 0, status.output
    assert ("older version of Sussus" in status.output) is bool(old)
    if old:
        assert f"WARNING  : {says} Run: sussus db sync (it reads" in status.output
        assert "PostgreSQL, MySQL and nginx" in status.output


def test_unknown_source_and_missing_database(tmp_path: Path, fakes: dict[str, object]) -> None:
    unknown = runner.invoke(
        main.app, ["db", "sync", "--source", "bogus", "--db", str(tmp_path / "v")]
    )
    assert unknown.exit_code == 2
    assert "unknown source(s): bogus" in unknown.output
    missing = runner.invoke(main.app, ["db", "status", "--db", str(tmp_path / "nope.sqlite")])
    assert missing.exit_code == 2
    assert "sussus db sync" in missing.output
