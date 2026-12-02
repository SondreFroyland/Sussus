"""Per-engagement SQLite store.

One file per engagement keeps customer data together: handing it over or
deleting it is a single file operation. A scan is a set of idempotent tasks
with a status, which is what makes interrupted scans resumable.

Permissions
    The file holds customer data (hosts, services, findings). On POSIX a new
    database is created with mode 0600 and a directory created for it with mode
    0700 (the umask can only remove bits). SQLite gives its ``-wal`` and ``-shm``
    files the mode of the database file. An existing file or directory keeps its
    mode; if the path is a symlink to a file that does not exist yet, that file
    is created 0600. On Windows the mode is ignored: the file inherits the ACL of its
    directory, so keep the engagement directory where only the operator can read.
"""

from __future__ import annotations

import os
import sqlite3
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from sussus.discovery.models import Host
from sussus.findings.models import Finding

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
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # SQLite would create the file readable by every local user (0644 minus
        # umask). Create it ourselves first; SQLite opens the empty file as a new
        # database. O_EXCL: an existing database is not touched at all.
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            # O_EXCL does not follow a symlink, SQLite does: a link to a file
            # that does not exist yet would end up 0644. Create the target here.
            if path.is_symlink() and not path.exists():
                os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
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

    def save_findings(self, scan_id: str, findings: Iterable[Finding]) -> None:
        self._db.executemany(
            "INSERT OR REPLACE INTO findings(scan_id, id, host, port, plugin_id, severity, data) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (scan_id, f.id, f.host, f.port, f.plugin_id, f.severity.value, f.model_dump_json())
                for f in findings
            ],
        )
        self._db.commit()

    def findings(self, scan_id: str) -> list[Finding]:
        rows = self._db.execute(
            "SELECT data FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)
        ).fetchall()
        return [Finding.model_validate_json(row[0]) for row in rows]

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
