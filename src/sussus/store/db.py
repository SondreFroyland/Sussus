"""Per-engagement SQLite store.

One file per engagement keeps customer data together: handing it over or
deleting it is a single file operation. A scan is a set of idempotent tasks
with a status, which is what makes interrupted scans resumable.
"""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from sussus.discovery.models import Host

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    engagement_sha256 TEXT NOT NULL,
    operator TEXT NOT NULL,
    engine TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS tasks (
    scan_id TEXT NOT NULL REFERENCES scans(id),
    target TEXT NOT NULL,
    stage TEXT NOT NULL,
    key TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    detail TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (scan_id, target, stage, key)
);

CREATE TABLE IF NOT EXISTS hosts (
    scan_id TEXT NOT NULL REFERENCES scans(id),
    address TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (scan_id, address)
);

CREATE TABLE IF NOT EXISTS findings (
    scan_id TEXT NOT NULL REFERENCES scans(id),
    id TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER,
    plugin_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (scan_id, id)
);
"""

type ScanStatus = Literal["running", "paused", "interrupted", "completed", "failed"]
type TaskStatus = Literal["pending", "done", "skipped", "failed"]


@dataclass(frozen=True, slots=True)
class ScanRecord:
    id: str
    engagement_id: str
    engagement_sha256: str
    operator: str
    engine: str
    status: str
    started_at: str
    finished_at: str | None


@dataclass(frozen=True, slots=True)
class TaskRecord:
    target: str
    stage: str
    key: str
    status: str
    detail: str


def _now() -> str:
    return datetime.now(UTC).isoformat()


class EngagementStore:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(_SCHEMA)
        self._db.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )
        self._db.commit()

    def close(self) -> None:
        self._db.close()

    def create_scan(
        self, *, engagement_id: str, engagement_sha256: str, operator: str, engine: str
    ) -> str:
        scan_id = uuid.uuid4().hex[:12]
        self._db.execute(
            "INSERT INTO scans VALUES (?, ?, ?, ?, ?, 'running', ?, NULL)",
            (scan_id, engagement_id, engagement_sha256, operator, engine, _now()),
        )
        self._db.commit()
        return scan_id

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        row = self._db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return ScanRecord(*row) if row else None

    def set_scan_status(self, scan_id: str, status: ScanStatus) -> None:
        finished = _now() if status in ("completed", "failed") else None
        self._db.execute(
            "UPDATE scans SET status = ?, finished_at = ? WHERE id = ?",
            (status, finished, scan_id),
        )
        self._db.commit()

    def add_tasks(self, scan_id: str, tasks: Iterable[tuple[str, str, str]]) -> None:
        """Register ``(target, stage, key)`` tasks. Existing tasks keep their status."""
        now = _now()
        self._db.executemany(
            "INSERT OR IGNORE INTO tasks(scan_id, target, stage, key, updated_at) "
            "VALUES (?, ?, ?, ?, ?)",
            [(scan_id, target, stage, key, now) for target, stage, key in tasks],
        )
        self._db.commit()

    def mark_task(
        self,
        scan_id: str,
        target: str,
        stage: str,
        key: str,
        status: TaskStatus,
        detail: str = "",
    ) -> None:
        self._db.execute(
            "UPDATE tasks SET status = ?, detail = ?, updated_at = ? "
            "WHERE scan_id = ? AND target = ? AND stage = ? AND key = ?",
            (status, detail, _now(), scan_id, target, stage, key),
        )
        self._db.commit()

    def save_host(self, scan_id: str, host: Host) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO hosts(scan_id, address, data) VALUES (?, ?, ?)",
            (scan_id, host.address, host.model_dump_json()),
        )
        self._db.commit()

    def hosts(self, scan_id: str) -> list[Host]:
        rows = self._db.execute(
            "SELECT data FROM hosts WHERE scan_id = ? ORDER BY address", (scan_id,)
        ).fetchall()
        return [Host.model_validate_json(row[0]) for row in rows]

    def tasks(self, scan_id: str, status: TaskStatus | None = None) -> list[TaskRecord]:
        query = "SELECT target, stage, key, status, detail FROM tasks WHERE scan_id = ?"
        params: tuple[str, ...] = (scan_id,)
        if status is not None:
            query += " AND status = ?"
            params += (status,)
        rows = self._db.execute(query + " ORDER BY target, stage, key", params).fetchall()
        return [TaskRecord(*row) for row in rows]
