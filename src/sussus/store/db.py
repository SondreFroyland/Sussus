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

import contextlib
import dataclasses
import json
import os
import sqlite3
import uuid
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal

from sussus.discovery.models import Host
from sussus.findings.models import CheckRun, ComponentSeen, Finding, ProgramSeen
from sussus.findings.verdict import LEVELS, Level

# Additive only: a newer version adds tables (``CREATE TABLE IF NOT EXISTS``), so an
# older database opens and is upgraded in place (``_NEW_COLUMNS`` for a table that grew).
# Scans made before an upgrade lack the new data; reports say so instead of guessing.
SCHEMA_VERSION = 10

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

-- Schema 2. What a report needs that the rows above do not hold: the engagement
-- file as scanned, port list, checks loaded, vulnerability data age (JSON object).
CREATE TABLE IF NOT EXISTS scan_info (
    scan_id TEXT PRIMARY KEY REFERENCES scans(id),
    data TEXT NOT NULL
);

-- Schema 2. Which check ran against which service, and whether it answered.
-- ``diff`` calls a finding closed only when its check ran again.
CREATE TABLE IF NOT EXISTS check_runs (
    scan_id TEXT NOT NULL REFERENCES scans(id),
    host TEXT NOT NULL,
    proto TEXT NOT NULL,
    port INTEGER NOT NULL,  -- 0 for a check without a port
    plugin_id TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (scan_id, host, proto, port, plugin_id)
);

-- Schema 10. A check asked by a name of the host (``site``), and where answers sent a check
-- (``moved_to``, path -> site; ``site`` is empty for one asked by address, which is in
-- ``check_runs`` as well).
CREATE TABLE IF NOT EXISTS site_runs (
    scan_id TEXT NOT NULL REFERENCES scans(id),
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    plugin_id TEXT NOT NULL,
    site TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    moved_to TEXT NOT NULL,  -- JSON object
    PRIMARY KEY (scan_id, host, port, plugin_id, site)
);

-- Schema 3. One row per web target of a scan (listed, or a web service found):
-- what was crawled, skipped and not reached (JSON object). Written when the
-- target is finished; a resumed scan redoes an unfinished target as a whole.
CREATE TABLE IF NOT EXISTS web_targets (
    scan_id TEXT NOT NULL REFERENCES scans(id),
    target TEXT NOT NULL,  -- origin and base path, e.g. https://app.example/shop/
    data TEXT NOT NULL,
    PRIMARY KEY (scan_id, target)
);

-- Schema 3. The pages of a web target, in crawl order. Query values are masked
-- (?id=<5>) and bodies are not kept: the SHA-256 shows whether a page changed.
CREATE TABLE IF NOT EXISTS web_pages (
    scan_id TEXT NOT NULL REFERENCES scans(id),
    target TEXT NOT NULL,
    seq INTEGER NOT NULL,
    url TEXT NOT NULL,
    depth INTEGER NOT NULL,
    status INTEGER NOT NULL,
    content_type TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (scan_id, target, seq)
);

-- Schema 4. The operator's decision about a finding: accepted risk or false
-- positive. Keyed by finding id and not by scan, because a finding id is stable
-- across scans of the same service: that is what lets a decision outlive the
-- scan it was made on. A decision is never a deletion; reports list what is
-- suppressed, with its reason.
CREATE TABLE IF NOT EXISTS triage (
    finding_id TEXT PRIMARY KEY,
    state TEXT NOT NULL,  -- accepted_risk | false_positive
    reason TEXT NOT NULL,
    until TEXT,  -- inclusive UTC date (YYYY-MM-DD); NULL: no expiry
    operator TEXT NOT NULL,
    decided_at TEXT NOT NULL
);
-- Schema 8. The names a decision about a weakness of a web program was made for.
CREATE TABLE IF NOT EXISTS triage_sites (
    finding_id TEXT NOT NULL,
    site TEXT NOT NULL,  -- "" is by address
    PRIMARY KEY (finding_id, site)
);

-- Schema 5. Authenticated SSH (docs/ssh-auth-scanning.md 8.1): one row per host
-- the SSH stage handled, logged in or not (status). The data is the parsed
-- inventory (OS, kernel, packages) and each command's exit status; raw command
-- output is never stored. A resumed scan that redoes a host replaces its row.
CREATE TABLE IF NOT EXISTS ssh_hosts (
    scan_id TEXT NOT NULL REFERENCES scans(id),
    host TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (scan_id, host)
);

-- Schema 6. The operator's assessment of a host in one scan, where it differs
-- from the one Sussus suggests (findings/verdict.py). Keyed by scan: a host
-- patched since is a different matter. Reports show both, and who set it.
CREATE TABLE IF NOT EXISTS host_verdicts (
    scan_id TEXT NOT NULL REFERENCES scans(id),
    host TEXT NOT NULL,
    level TEXT NOT NULL,  -- likely_vulnerable | somewhat_vulnerable | likely_not_vulnerable
    reason TEXT NOT NULL,
    operator TEXT NOT NULL,
    decided_at TEXT NOT NULL,
    PRIMARY KEY (scan_id, host)
);

-- Schema 7. The products the checks recognised on a service, in the version they
-- read there ('' when only the product was recognised). ``diff`` closes a version
-- match only when a version of the same product was read again.
CREATE TABLE IF NOT EXISTS components (
    scan_id TEXT NOT NULL REFERENCES scans(id),
    host TEXT NOT NULL,
    proto TEXT NOT NULL,
    port INTEGER NOT NULL,  -- 0 for a check without a port
    product TEXT NOT NULL,  -- CPE vendor:product, or npm:<package>
    version TEXT NOT NULL,
    plugin_id TEXT NOT NULL,
    -- Schema 9, for matching the scan again later.
    label TEXT NOT NULL DEFAULT '',
    edition TEXT NOT NULL DEFAULT '',
    seen_at TEXT NOT NULL DEFAULT '',
    sites TEXT NOT NULL DEFAULT '',  -- schema 10: a JSON list; '' at the address only
    PRIMARY KEY (scan_id, host, proto, port, product, version, plugin_id)
);

-- Schema 9. How urgent each vulnerability of a finding was when it was told, by the scan
-- (why "scan") or by ``sussus watch`` afterwards: {"serious": ["CVE-...", ...], ...}.
CREATE TABLE IF NOT EXISTS finding_steps (
    scan_id TEXT NOT NULL REFERENCES scans(id),
    finding_id TEXT NOT NULL,
    at TEXT NOT NULL,
    why TEXT NOT NULL,
    steps TEXT NOT NULL,
    PRIMARY KEY (scan_id, finding_id, at, why)
);
-- Schema 9. What ``sussus watch`` found on a scan's data after it, as it was the last time
-- it held (JSON); the scan's own findings are never changed.
CREATE TABLE IF NOT EXISTS watch_findings (
    scan_id TEXT NOT NULL REFERENCES scans(id),
    finding_id TEXT NOT NULL,
    found_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    gone_at TEXT,  -- the data no longer says it: rejected, or its versions corrected
    data TEXT NOT NULL,
    PRIMARY KEY (scan_id, finding_id)
);
CREATE TABLE IF NOT EXISTS watch_runs (
    at TEXT PRIMARY KEY,
    data TEXT NOT NULL  -- JSON object
);

-- Schema 8. What a web service showed under each name it was asked by (site; '' by
-- address): the program recognised there ('' for none), the status of its start page and
-- what each check of that program answered. ``diff`` and the report's Access column read it.
CREATE TABLE IF NOT EXISTS web_programs (
    scan_id TEXT NOT NULL REFERENCES scans(id),
    host TEXT NOT NULL,
    proto TEXT NOT NULL,
    port INTEGER NOT NULL,
    site TEXT NOT NULL,
    program TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (scan_id, host, proto, port, site, program)
);
"""

# Columns a table got after its first version; all of them text, empty when unknown.
_NEW_COLUMNS = {"components": ("label", "edition", "seen_at", "sites")}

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
    updated_at: str = ""


type TriageState = Literal["accepted_risk", "false_positive"]


@dataclass(frozen=True, slots=True)
class TriageRecord:
    """A decision to suppress one finding in reports, and why.

    It follows the finding id alone. A host that changes address, or a version
    match whose discriminator changes, is a different finding and needs a new
    decision: the alternative would be guessing that two findings are the same.

    A weakness of a web program lists the names it was seen under (``Finding.sites``).
    Two servers of one program can share such a finding, so a decision holds only while
    every name was there when it was made: accepting one must not hide the other.
    """

    finding_id: str
    state: TriageState
    reason: str
    until: str | None  # inclusive UTC date (YYYY-MM-DD); None: no expiry
    operator: str
    decided_at: str
    sites: tuple[str, ...] = ()  # ``Finding.sites`` when it was made; "" is by address

    def covers(self, sites: Collection[str]) -> bool:
        return not self.sites or set(sites or ("",)) <= set(self.sites)

    def active(self, on: date) -> bool:
        """Whether the decision still holds on ``on`` (the expiry day included)."""
        if self.until is None:
            return True
        try:
            return date.fromisoformat(self.until) >= on
        except ValueError:
            # The CLI validates the date. A damaged value must not quietly
            # un-suppress a finding behind the operator's back, nor crash here.
            return True

    def record(self) -> dict[str, Any]:
        """JSON-native form, for the reports and the diff."""
        return dataclasses.asdict(self) | {"sites": list(self.sites)}

    def replace(self, **changes: object) -> TriageRecord:
        return dataclasses.replace(self, **changes)  # type: ignore[arg-type]


def decision_on(finding: Finding, triage: Mapping[str, TriageRecord]) -> TriageRecord | None:
    """The decision that holds on ``finding`` as it was seen, if any."""
    record = triage.get(finding.id)
    return record if record is not None and record.covers(finding.sites) else None


@dataclass(frozen=True, slots=True)
class StepsRecord:
    finding_id: str
    at: str
    why: str
    steps: dict[str, list[str]]


@dataclass(frozen=True, slots=True)
class WatchFinding:
    finding_id: str
    found_at: str
    updated_at: str
    data: dict[str, Any]


@dataclass(frozen=True, slots=True)
class VerdictRecord:
    """The operator's level for one host of one scan, and why."""

    scan_id: str
    host: str
    level: Level
    reason: str
    operator: str
    decided_at: str


def _now() -> str:
    return datetime.now(UTC).isoformat()


class EngagementStore:
    @classmethod
    def read_only(cls, path: Path) -> EngagementStore:
        """Open an existing store for reading only (e.g. while a scan writes to it).

        Creates nothing and changes nothing; raises ``sqlite3.Error`` when the
        file is missing or not a store.
        """
        store = cls.__new__(cls)
        store._in_whole = False
        if not path.is_file():
            raise sqlite3.OperationalError(f"no engagement store at {path}")
        store._db = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
        return store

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
        self._in_whole = False  # inside ``whole()``
        self._db = sqlite3.connect(path)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(_SCHEMA)
        # Another process can open the same older store at this moment (a daily comparison
        # and the web UI): only one of them may add the columns.
        self._db.execute("BEGIN IMMEDIATE")
        for table, columns in _NEW_COLUMNS.items():
            held = {row[1] for row in self._db.execute(f"PRAGMA table_info({table})")}
            for name in columns:
                if name not in held:
                    self._db.execute(
                        f"ALTER TABLE {table} ADD COLUMN {name} TEXT NOT NULL DEFAULT ''"
                    )
        self._db.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', ?)",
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
        self._commit()

    def delete_findings(self, scan_id: str, finding_ids: Iterable[str]) -> None:
        """Remove findings of one scan that a later step replaced (``windows.correlate``)."""
        self._db.executemany(
            "DELETE FROM findings WHERE scan_id = ? AND id = ?",
            [(scan_id, key) for key in finding_ids],
        )
        self._commit()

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

    def scans(self, engagement_id: str | None = None) -> list[ScanRecord]:
        """All scans, oldest first."""
        query = "SELECT * FROM scans"
        params: tuple[str, ...] = ()
        if engagement_id is not None:
            query, params = query + " WHERE engagement_id = ?", (engagement_id,)
        rows = self._db.execute(query + " ORDER BY started_at, rowid", params).fetchall()
        return [ScanRecord(*row) for row in rows]

    def update_scan_info(self, scan_id: str, **values: object) -> None:
        """Merge JSON-native ``values`` into the scan's info object."""
        info = {**self.scan_info(scan_id), **values}
        self._db.execute(
            "INSERT OR REPLACE INTO scan_info(scan_id, data) VALUES (?, ?)",
            (scan_id, json.dumps(info, sort_keys=True)),
        )
        self._commit()

    def scan_info(self, scan_id: str) -> dict[str, Any]:
        """The scan's info object; empty for a scan made before schema 2."""
        row = self._db.execute("SELECT data FROM scan_info WHERE scan_id = ?", (scan_id,))
        found = row.fetchone()
        data = json.loads(found[0]) if found else {}
        return data if isinstance(data, dict) else {}

    def save_check_runs(self, scan_id: str, runs: Iterable[CheckRun]) -> None:
        """Record check runs. A repeated run (a resumed scan) replaces the earlier one."""
        runs = list(runs)
        self._db.executemany(
            "INSERT OR REPLACE INTO check_runs"
            "(scan_id, host, proto, port, plugin_id, status, detail) VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (scan_id, r.host, r.proto, r.port or 0, r.plugin_id, r.status, r.detail)
                for r in runs
                if not r.site
            ],
        )
        self._db.executemany(
            "DELETE FROM site_runs WHERE scan_id = ? AND host = ? AND port = ? AND plugin_id = ?",
            {(scan_id, r.host, r.port or 0, r.plugin_id) for r in runs if r.proto == "tcp"},
        )
        self._db.executemany(
            "INSERT OR REPLACE INTO site_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    *(scan_id, r.host, r.port or 0, r.plugin_id, r.site, r.status, r.detail),
                    json.dumps(r.moved_to),
                )
                for r in runs
                if r.site or r.moved_to
            ],
        )
        self._commit()

    def asked_sites(self, host: str) -> list[tuple[int, str]]:
        """The (port, name) pairs by which any scan of this store asked ``host``."""
        rows = self._db.execute(
            "SELECT DISTINCT port, site FROM site_runs WHERE host = ? AND site != '' "
            "ORDER BY port, site",
            (host,),
        )
        return [(int(port), str(site)) for port, site in rows]

    def check_runs(self, scan_id: str) -> list[CheckRun]:
        rows = self._db.execute(
            "SELECT host, proto, port, plugin_id, status, detail FROM check_runs "
            "WHERE scan_id = ? ORDER BY host, proto, port, plugin_id",
            (scan_id,),
        ).fetchall()
        named: list[Any] = []
        # A store opened read-only can be from before schema 10.
        if self._db.execute("SELECT 1 FROM sqlite_master WHERE name = 'site_runs'").fetchone():
            named = self._db.execute(
                "SELECT host, port, plugin_id, site, status, detail, moved_to FROM site_runs "
                "WHERE scan_id = ? ORDER BY host, port, site, plugin_id",
                (scan_id,),
            ).fetchall()
        moved = {(h, port, i): json.loads(to) for h, port, i, site, _, _, to in named if not site}
        return [
            CheckRun(
                host=h,
                proto=p,
                port=port or None,
                plugin_id=i,
                status=s,
                detail=d,
                moved_to=moved.get((h, port, i), {}) if p == "tcp" else {},
            )
            for h, p, port, i, s, d in rows
        ] + [
            CheckRun(
                host=h,
                port=port,
                plugin_id=i,
                site=site,
                status=s,
                detail=d,
                moved_to=json.loads(to),
            )
            for h, port, i, site, s, d, to in named
            if site
        ]

    def save_components(self, scan_id: str, seen: Iterable[ComponentSeen]) -> None:
        self._db.executemany(
            "INSERT OR REPLACE INTO components"
            "(scan_id, host, proto, port, product, version, plugin_id, label, edition, seen_at,"
            " sites) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    *(scan_id, c.host, c.proto, c.port or 0, c.product, c.version, c.plugin_id),
                    *(c.label, c.edition, c.seen_at, json.dumps(c.sites) if c.sites else ""),
                )
                for c in seen
            ],
        )
        self._db.commit()

    def components(self, scan_id: str) -> list[ComponentSeen]:
        """The products recognised; none for a scan made before schema 7."""
        columns = ["host", "proto", "port", "product", "version", "plugin_id"]
        # A store opened read-only can be from before schema 7 (no table) or 9 and 10 (fewer
        # columns).
        held = {row[1] for row in self._db.execute("PRAGMA table_info(components)")}
        columns += [name for name in _NEW_COLUMNS["components"] if name in held]
        if not held:
            return []
        rows = self._db.execute(
            f"SELECT {', '.join(columns)} FROM components WHERE scan_id = ? "  # noqa: S608
            "ORDER BY host, proto, port, product, version, plugin_id",
            (scan_id,),
        )
        seen = (dict(zip(columns, row, strict=True)) for row in rows.fetchall())
        return [
            ComponentSeen.model_validate(
                {**s, "port": s["port"] or None, "sites": json.loads(s.get("sites") or "[]")}
            )
            for s in seen
        ]

    def save_programs(self, scan_id: str, seen: Iterable[ProgramSeen]) -> None:
        self._db.executemany(
            "INSERT OR REPLACE INTO web_programs"
            " (scan_id, host, proto, port, site, program, data) VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (scan_id, p.host, p.proto, p.port, p.site, p.program, p.model_dump_json())
                for p in seen
            ],
        )
        self._db.commit()

    def programs(self, scan_id: str) -> list[ProgramSeen]:
        """What each web service showed; nothing for a scan made before schema 8."""
        try:
            rows = self._db.execute(
                "SELECT data FROM web_programs WHERE scan_id = ?"
                " ORDER BY host, proto, port, site, program",
                (scan_id,),
            ).fetchall()
        except sqlite3.OperationalError:
            return []  # opened read-only, before schema 8
        return [ProgramSeen.model_validate_json(row[0]) for row in rows]

    def first_seen(
        self, finding_ids: Iterable[str], *, other: Callable[[Finding], object] | None = None
    ) -> dict[str, str]:
        """Earliest ``first_seen`` of each finding id across every scan in this store, but for
        the stored findings that ``other`` says are something else under the same id."""
        wanted = set(finding_ids)
        seen: dict[str, datetime] = {}
        # ponytail: scans every stored finding; one engagement holds thousands, not millions.
        for key, data in self._db.execute("SELECT id, data FROM findings"):
            if key in wanted:
                stored = Finding.model_validate_json(data)
                if other is not None and other(stored):
                    continue
                if key not in seen or stored.first_seen < seen[key]:
                    seen[key] = stored.first_seen
        return {key: when.isoformat() for key, when in seen.items()}

    def finding_targets(self, finding_ids: Iterable[str]) -> dict[str, tuple[str, int | None, str]]:
        """Host, port and check of each finding id, from the latest scan that saw it.

        Lets ``triage list`` name what a decision is about instead of a bare hash.
        """
        wanted = set(finding_ids)
        if not wanted:
            return {}
        out: dict[str, tuple[str, int | None, str]] = {}
        # Scans are ordered oldest first, so the last row for an id wins.
        for key, host, port, plugin_id in self._db.execute(
            "SELECT f.id, f.host, f.port, f.plugin_id FROM findings f "
            "JOIN scans s ON s.id = f.scan_id ORDER BY s.started_at"
        ):
            if key in wanted:
                out[key] = (host, port, plugin_id)
        # What ``sussus watch`` found after a scan is no finding of a scan.
        for key in wanted - out.keys():
            row = self._db.execute(
                "SELECT data FROM watch_findings WHERE finding_id = ? ORDER BY updated_at DESC",
                (key,),
            ).fetchone()
            if row is not None:
                found = Finding.model_validate(json.loads(row[0])["finding"])
                out[key] = (found.host, found.port, found.plugin_id)
        return out

    def finding_sites(self, finding_id: str) -> tuple[str, ...]:
        """The names a finding was seen under in the latest scan that has it, or by the
        latest ``sussus watch`` when no scan does."""
        row = self._db.execute(
            "SELECT f.data FROM findings f JOIN scans s ON s.id = f.scan_id "
            "WHERE f.id = ? ORDER BY s.started_at DESC LIMIT 1",
            (finding_id,),
        ).fetchone()
        if row is not None:
            return Finding.model_validate_json(row[0]).sites
        row = self._db.execute(  # what ``sussus watch`` found after a scan
            "SELECT data FROM watch_findings WHERE finding_id = ? ORDER BY updated_at DESC LIMIT 1",
            (finding_id,),
        ).fetchone()
        return Finding.model_validate(json.loads(row[0])["finding"]).sites if row else ()

    def set_triage(self, record: TriageRecord) -> None:
        """Store (or replace) the decision about one finding."""
        self._db.execute(
            "INSERT OR REPLACE INTO triage"
            "(finding_id, state, reason, until, operator, decided_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                record.finding_id,
                record.state,
                record.reason,
                record.until,
                record.operator,
                record.decided_at,
            ),
        )
        self._db.execute("DELETE FROM triage_sites WHERE finding_id = ?", (record.finding_id,))
        self._db.executemany(
            "INSERT INTO triage_sites VALUES (?, ?)",
            [(record.finding_id, site) for site in sorted(set(record.sites))],
        )
        self._db.commit()

    def clear_triage(self, finding_id: str) -> bool:
        """Remove the decision about one finding. False: there was none."""
        self._db.execute("DELETE FROM triage_sites WHERE finding_id = ?", (finding_id,))
        cursor = self._db.execute("DELETE FROM triage WHERE finding_id = ?", (finding_id,))
        self._db.commit()
        return cursor.rowcount > 0

    def triage(self) -> dict[str, TriageRecord]:
        """Every decision in this engagement, by finding id; empty before schema 4."""
        try:
            rows = self._db.execute(
                "SELECT finding_id, state, reason, until, operator, decided_at FROM triage"
            ).fetchall()
        except sqlite3.OperationalError:
            return {}  # a store opened read-only that predates schema 4
        sites: dict[str, list[str]] = {}
        with contextlib.suppress(sqlite3.OperationalError):  # read-only, before schema 8
            for finding_id, site in self._db.execute(
                "SELECT finding_id, site FROM triage_sites ORDER BY site"
            ):
                sites.setdefault(finding_id, []).append(site)
        decided = (TriageRecord(*row) for row in rows)
        return {
            one.finding_id: one.replace(sites=tuple(sites.get(one.finding_id, ())))
            for one in decided
        }

    def active_triage(self, on: date) -> dict[str, TriageRecord]:
        """The decisions that still hold on ``on``; an expired one changes nothing."""
        return {key: record for key, record in self.triage().items() if record.active(on)}

    @contextlib.contextmanager
    def whole(self) -> Iterator[None]:
        """What matching or a comparison keeps, all of it or nothing: a host's record says what
        its findings say. No other process writes meanwhile."""
        self._db.execute("BEGIN IMMEDIATE")
        self._in_whole = True
        try:
            yield
        except BaseException:
            self._db.rollback()
            raise
        else:
            self._db.commit()
        finally:
            self._in_whole = False

    @contextlib.contextmanager
    def snapshot(self) -> Iterator[None]:
        """One state for all reads inside, whatever another process stores meanwhile: a host's
        record and its findings are of the same matching. Nothing inside may write."""
        if self._db.in_transaction:  # nested, or inside ``whole()``
            yield
            return
        self._db.execute("BEGIN")
        try:
            yield
        finally:
            self._db.rollback()

    def _commit(self) -> None:
        if not self._in_whole:
            self._db.commit()

    def save_steps(
        self, scan_id: str, why: str, at: str, steps: Mapping[str, Mapping[str, Sequence[str]]]
    ) -> None:
        """What was told about each finding (``watch/steps.py``), by finding id."""
        self._db.executemany(
            "INSERT OR REPLACE INTO finding_steps VALUES (?, ?, ?, ?, ?)",
            [(scan_id, key, at, why, json.dumps(told)) for key, told in steps.items()],
        )
        self._commit()

    def steps(self, scan_id: str) -> list[StepsRecord]:
        """Oldest first; empty before schema 9."""
        try:
            rows = self._db.execute(
                "SELECT finding_id, at, why, steps FROM finding_steps WHERE scan_id = ? "
                "ORDER BY at, finding_id",
                (scan_id,),
            ).fetchall()
        except sqlite3.OperationalError:
            return []
        return [StepsRecord(key, at, why, json.loads(steps)) for key, at, why, steps in rows]

    def save_watch_finding(
        self, scan_id: str, finding_id: str, at: str, data: Mapping[str, Any]
    ) -> None:
        """A finding that the data of ``at`` gives and the scan did not have."""
        self._db.execute(
            "INSERT INTO watch_findings VALUES (?, ?, ?, ?, NULL, ?) "
            "ON CONFLICT (scan_id, finding_id) DO UPDATE SET "
            "found_at = CASE WHEN gone_at IS NULL THEN found_at ELSE excluded.found_at END, "
            "updated_at = excluded.updated_at, gone_at = NULL, data = excluded.data",
            (scan_id, finding_id, at, at, json.dumps(data, ensure_ascii=False)),
        )
        self._commit()

    def end_watch_finding(self, scan_id: str, finding_id: str, at: str) -> None:
        self._db.execute(
            "UPDATE watch_findings SET gone_at = ? WHERE scan_id = ? AND finding_id = ? "
            "AND gone_at IS NULL",
            (at, scan_id, finding_id),
        )
        self._commit()

    def watch_findings(self, scan_id: str, *, ended: bool = False) -> list[WatchFinding]:
        """Those that still hold, and with ``ended`` the others too; empty before schema 9."""
        try:
            rows = self._db.execute(
                "SELECT finding_id, found_at, updated_at, data FROM watch_findings "
                "WHERE scan_id = ? AND (gone_at IS NULL OR ?) ORDER BY finding_id",
                (scan_id, ended),
            ).fetchall()
        except sqlite3.OperationalError:
            return []
        return [WatchFinding(key, found, at, json.loads(data)) for key, found, at, data in rows]

    def watch_told(self) -> dict[str, list[str]]:
        """Every time ``sussus watch`` told about each finding, oldest first. Not what it only
        counted, of a scan without a database (``first``)."""
        told: dict[str, list[str]] = {}
        with contextlib.suppress(sqlite3.OperationalError):  # read-only, before schema 9
            for finding_id, at in self._db.execute(
                "SELECT finding_id, at FROM finding_steps "
                "WHERE why NOT IN ('scan', 'decided', 'first') ORDER BY at"
            ):
                told.setdefault(finding_id, []).append(at)
        return told

    def watch_made(self) -> list[dict[str, Any]]:
        """Every finding that ``sussus watch`` made after a scan, once, as JSON."""
        query = "SELECT data FROM watch_findings GROUP BY finding_id"
        with contextlib.suppress(sqlite3.OperationalError):  # read-only, before schema 9
            return [json.loads(data)["finding"] for (data,) in self._db.execute(query)]
        return []

    def watch_found(self, finding_id: str) -> bool:
        """Whether ``sussus watch`` found this one after a scan."""
        query = "SELECT 1 FROM watch_findings WHERE finding_id = ? LIMIT 1"
        return self._db.execute(query, (finding_id,)).fetchone() is not None

    def save_watch_run(self, at: str, data: Mapping[str, Any]) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO watch_runs VALUES (?, ?)",
            (at, json.dumps(data, ensure_ascii=False)),
        )
        self._commit()

    def last_watch_run(self) -> tuple[str, dict[str, Any]] | None:
        """When this engagement was last compared, and with what; None: never."""
        try:
            row = self._db.execute(
                "SELECT at, data FROM watch_runs ORDER BY at DESC LIMIT 1"
            ).fetchone()
        except sqlite3.OperationalError:
            return None
        return None if row is None else (row[0], json.loads(row[1]))

    def watched_scans(self) -> dict[str, str]:
        """When each scan was last compared, whatever came of it. A comparison with an empty
        database, after a first sync that failed, is none."""
        try:
            return dict(
                self._db.execute(
                    "SELECT scan.key, MAX(run.at) FROM watch_runs AS run, "
                    "json_each(run.data, '$.scans') AS scan WHERE EXISTS (SELECT 1 FROM "
                    "json_each(run.data, '$.sources') AS source WHERE source.value > '') "
                    "GROUP BY scan.key"
                ).fetchall()
            )
        except sqlite3.OperationalError:
            return {}

    def set_verdict(self, record: VerdictRecord) -> None:
        """Store (or replace) the operator's level for one host of one scan."""
        if record.level not in LEVELS:
            raise ValueError(f"unknown level {record.level!r}")
        self._db.execute(
            "INSERT OR REPLACE INTO host_verdicts"
            "(scan_id, host, level, reason, operator, decided_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                record.scan_id,
                record.host,
                record.level,
                record.reason,
                record.operator,
                record.decided_at,
            ),
        )
        self._db.commit()

    def clear_verdict(self, scan_id: str, host: str) -> bool:
        """Remove the operator's level for one host. False: there was none."""
        cursor = self._db.execute(
            "DELETE FROM host_verdicts WHERE scan_id = ? AND host = ?", (scan_id, host)
        )
        self._db.commit()
        return cursor.rowcount > 0

    def verdicts(self, scan_id: str) -> dict[str, VerdictRecord]:
        """The operator's levels in one scan, by host; empty before schema 6.

        A stored level that is not one of ``LEVELS`` (a damaged row) is left
        out, so it can never pass for a decision."""
        try:
            rows = self._db.execute(
                "SELECT scan_id, host, level, reason, operator, decided_at FROM host_verdicts "
                "WHERE scan_id = ?",
                (scan_id,),
            ).fetchall()
        except sqlite3.OperationalError:
            return {}  # a store opened read-only that predates schema 6
        return {row[1]: VerdictRecord(*row) for row in rows if row[2] in LEVELS}

    def save_web_target(
        self,
        scan_id: str,
        target: str,
        summary: dict[str, object],
        pages: Iterable[dict[str, object]],
    ) -> None:
        """Store one finished web target and its pages, replacing an earlier run."""
        with self._db:
            self._db.execute(
                "DELETE FROM web_pages WHERE scan_id = ? AND target = ?", (scan_id, target)
            )
            self._db.execute(
                "INSERT OR REPLACE INTO web_targets(scan_id, target, data) VALUES (?, ?, ?)",
                (scan_id, target, json.dumps(summary, sort_keys=True)),
            )
            self._db.executemany(
                "INSERT INTO web_pages(scan_id, target, seq, url, depth, status, content_type,"
                " sha256, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        scan_id,
                        target,
                        seq,
                        page["url"],
                        page["depth"],
                        page["status"],
                        page["content_type"],
                        page["sha256"],
                        json.dumps(page.get("data", {}), sort_keys=True),
                    )
                    for seq, page in enumerate(pages)
                ],
            )

    def web_targets(self, scan_id: str) -> list[dict[str, Any]]:
        """Summaries of the scan's web targets; empty before schema 3."""
        try:
            rows = self._db.execute(
                "SELECT data FROM web_targets WHERE scan_id = ? ORDER BY target", (scan_id,)
            ).fetchall()
        except sqlite3.OperationalError:
            return []  # a store opened read-only that predates schema 3
        return [json.loads(data) for (data,) in rows]

    def save_ssh_host(self, scan_id: str, host: str, data: dict[str, object]) -> None:
        """Store what the SSH stage learned about one host, replacing an earlier run."""
        self._db.execute(
            "INSERT OR REPLACE INTO ssh_hosts(scan_id, host, data) VALUES (?, ?, ?)",
            (scan_id, host, json.dumps(data, sort_keys=True)),
        )
        self._commit()

    def ssh_hosts(self, scan_id: str) -> list[dict[str, Any]]:
        """The SSH stage's host records; empty for a scan or store before schema 5."""
        try:
            rows = self._db.execute(
                "SELECT data FROM ssh_hosts WHERE scan_id = ? ORDER BY host", (scan_id,)
            ).fetchall()
        except sqlite3.OperationalError:
            return []  # a store opened read-only that predates schema 5
        return [json.loads(data) for (data,) in rows]

    def web_pages(self, scan_id: str, target: str) -> list[dict[str, Any]]:
        try:
            rows = self._db.execute(
                "SELECT url, depth, status, content_type, sha256, data FROM web_pages "
                "WHERE scan_id = ? AND target = ? ORDER BY seq",
                (scan_id, target),
            ).fetchall()
        except sqlite3.OperationalError:
            return []
        return [
            {
                "url": url,
                "depth": depth,
                "status": status,
                "content_type": kind,
                "sha256": sha,
                "data": json.loads(data),
            }
            for url, depth, status, kind, sha, data in rows
        ]

    def tasks(self, scan_id: str, status: TaskStatus | None = None) -> list[TaskRecord]:
        query = "SELECT target, stage, key, status, detail, updated_at FROM tasks WHERE scan_id = ?"
        params: tuple[str, ...] = (scan_id,)
        if status is not None:
            query += " AND status = ?"
            params += (status,)
        rows = self._db.execute(query + " ORDER BY target, stage, key", params).fetchall()
        return [TaskRecord(*row) for row in rows]
