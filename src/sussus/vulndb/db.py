"""The local vulnerability database (SQLite).

Holds only public data and can be rebuilt with ``sussus db sync``. Nothing
about a scanned target is ever written here: customer data lives in the
per-engagement store. Scan-time lookups read this file and nothing else.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from sussus.vulndb.models import (
    Affected,
    CveRecord,
    DistroFix,
    EolProduct,
    EolRelease,
    KevEntry,
    Metric,
    ProgramCve,
    ProgramFix,
    SyncState,
    WindowsFix,
)

SCHEMA_VERSION = 6
# Schema 1 lacks the distro tables, schema 2 the advisory CVE table, schema 3 the
# Windows updates, schema 4 ``affected.platforms``, schema 5 the updates of Microsoft's own
# programs; opening read-write adds them.
_UPGRADABLE = frozenset({1, 2, 3, 4, 5})
# How these sources' records are read. Raise a number when that changes: the source is then
# read again in full at the next sync, also when it has published nothing new. Its cursor
# says which reader its rows come from (READER_KEY). A new schema version does not do this:
# any sync raises that one, also when these sources fail.
READERS: dict[str, str] = {"nvd": "1", "cvelist": "1"}
READER_KEY = "reader"
# ``distro_fix.cve_id`` of a row whose CVE ids are in ``distro_advisory_cve``
# (schema 3; SUSE, docs/ssh-suse.md section 6): one row per binary and advisory
# instead of one per CVE.
ADVISORY_CVES = "*"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS source_sync (
    source TEXT PRIMARY KEY,
    last_success TEXT NOT NULL DEFAULT '',
    cursor TEXT NOT NULL DEFAULT '{}',
    records INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT ''
);

-- Identity and text of a CVE, from the CVE List (authoritative) or NVD.
CREATE TABLE IF NOT EXISTS cve (
    cve_id TEXT PRIMARY KEY,
    state TEXT NOT NULL DEFAULT 'PUBLISHED',
    published TEXT NOT NULL DEFAULT '',
    modified TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    assigner TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT '',
    nvd_status TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS cve_metric (
    cve_id TEXT NOT NULL,
    source TEXT NOT NULL,
    cvss_version TEXT NOT NULL,
    vector TEXT NOT NULL,
    base_score REAL NOT NULL,
    severity TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (cve_id, source, cvss_version)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS cve_cwe (
    cve_id TEXT NOT NULL, source TEXT NOT NULL, cwe TEXT NOT NULL,
    PRIMARY KEY (cve_id, source, cwe)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS cve_reference (
    cve_id TEXT NOT NULL, source TEXT NOT NULL, url TEXT NOT NULL,
    PRIMARY KEY (cve_id, source, url)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS affected (
    cve_id TEXT NOT NULL,
    source TEXT NOT NULL,
    vendor TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL,
    cpe TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    start_incl TEXT NOT NULL DEFAULT '',
    start_excl TEXT NOT NULL DEFAULT '',
    end_incl TEXT NOT NULL DEFAULT '',
    end_excl TEXT NOT NULL DEFAULT '',
    version_type TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'affected',
    conditional INTEGER NOT NULL DEFAULT 0,
    raw_product TEXT NOT NULL DEFAULT '',
    platforms TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS affected_by_product ON affected (product, vendor);
CREATE INDEX IF NOT EXISTS affected_by_cve ON affected (cve_id, source);

CREATE TABLE IF NOT EXISTS kev (
    cve_id TEXT PRIMARY KEY,
    date_added TEXT NOT NULL,
    due_date TEXT NOT NULL DEFAULT '',
    ransomware TEXT NOT NULL DEFAULT '',
    vendor_project TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    required_action TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS epss (
    cve_id TEXT PRIMARY KEY, score REAL NOT NULL, percentile REAL NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS eol_product (
    name TEXT PRIMARY KEY,
    label TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    link TEXT NOT NULL DEFAULT '',
    eol_label TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS eol_identifier (
    vendor TEXT NOT NULL, product TEXT NOT NULL, eol_product TEXT NOT NULL,
    PRIMARY KEY (vendor, product, eol_product)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS eol_release (
    eol_product TEXT NOT NULL,
    name TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    release_date TEXT NOT NULL DEFAULT '',
    eol_from TEXT NOT NULL DEFAULT '',
    eoas_from TEXT NOT NULL DEFAULT '',
    eoes_from TEXT NOT NULL DEFAULT '',
    is_eol INTEGER,
    is_maintained INTEGER,
    latest TEXT NOT NULL DEFAULT '',
    lts INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (eol_product, name)
) WITHOUT ROWID;

-- Distribution advisories (schema 2): fixed versions per release and source
-- package, from the Debian, Ubuntu and Alpine adapters.
CREATE TABLE IF NOT EXISTS distro_fix (
    release TEXT NOT NULL,
    package TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    advisory TEXT NOT NULL,
    kind TEXT NOT NULL,
    fixed TEXT NOT NULL,
    urgency TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (release, package, cve_id, advisory)
) WITHOUT ROWID;

-- CVEs a release's tracker lists as affecting a package with no fix yet, one
-- row per (release, package): Ubuntu alone has about three million of them.
CREATE TABLE IF NOT EXISTS distro_open (
    release TEXT NOT NULL,
    package TEXT NOT NULL,
    cve_ids TEXT NOT NULL,
    PRIMARY KEY (release, package)
) WITHOUT ROWID;

-- The CVE ids of an advisory whose distro_fix rows say cve_id '*' (schema 3).
-- ``source`` is the adapter that wrote them, so it replaces only its own.
CREATE TABLE IF NOT EXISTS distro_advisory_cve (
    advisory TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    source TEXT NOT NULL,
    PRIMARY KEY (advisory, cve_id)
) WITHOUT ROWID;

-- Windows updates (schema 4): Microsoft's rows as stated, for the msrc adapter.
CREATE TABLE IF NOT EXISTS windows_fix (
    release TEXT NOT NULL,
    arch TEXT NOT NULL,
    document TEXT NOT NULL,
    month TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    revision INTEGER NOT NULL,
    kb TEXT NOT NULL,
    component TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (release, arch, document, cve_id, kind, revision, kb)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS windows_fix_by_document ON windows_fix (document);

-- Microsoft's own programs (schema 6): the same documents, for the msrc adapter.
-- ``state`` is 'fixed', 'preview' or 'named' (models.ProgramFix); ``build`` is '' when the
-- row has none that can be read.
CREATE TABLE IF NOT EXISTS program_fix (
    program TEXT NOT NULL,
    line TEXT NOT NULL,
    document TEXT NOT NULL,
    month TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    state TEXT NOT NULL,
    build TEXT NOT NULL,
    kb TEXT NOT NULL,
    PRIMARY KEY (program, line, document, cve_id, state, build, kb)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS program_fix_by_document ON program_fix (document);
CREATE TABLE IF NOT EXISTS program_cve (
    cve_id TEXT NOT NULL,
    document TEXT NOT NULL,
    published TEXT NOT NULL,
    changed TEXT NOT NULL,
    title TEXT NOT NULL,
    PRIMARY KEY (cve_id, document)
) WITHOUT ROWID;
"""

# Which rows of a CVE a source family owns, and therefore replaces on update.
_FAMILY_WHERE = {
    "cvelist": "(source LIKE 'cna:%' OR source LIKE 'adp:%')",
    "nvd": "source = 'nvd'",
    # One OSV advisory owns its own rows: several advisories can name one CVE.
    "osv": "source = ?",
}
_ROW_TABLES = ("cve_metric", "cve_cwe", "cve_reference", "affected")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _bool(value: bool | None) -> int | None:
    return None if value is None else int(value)


class VulnDb:
    def __init__(self, path: Path, *, read_only: bool = False) -> None:
        self.path = path
        if read_only:
            self._db = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(path)
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")  # rebuildable data: speed over fsync
            self._db.executescript(_SCHEMA)
            self._db.execute(
                "INSERT OR IGNORE INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),)
            )
            stored = self._db.execute(
                "SELECT value FROM meta WHERE key='schema_version'"
            ).fetchone()
            if stored is not None and stored[0].isdecimal() and int(stored[0]) in _UPGRADABLE:
                # The script above has just created the new tables, but it leaves a table
                # that exists as it is. The INSERT has begun a transaction and holds the
                # write lock: the column and the version are stored together, and only once.
                columns = {r[1] for r in self._db.execute("PRAGMA table_info(affected)")}
                if "platforms" not in columns:
                    self._db.execute(
                        "ALTER TABLE affected ADD COLUMN platforms TEXT NOT NULL DEFAULT ''"
                    )
                self._db.execute(
                    "UPDATE meta SET value = ? WHERE key='schema_version'", (str(SCHEMA_VERSION),)
                )
            self._db.commit()
        version = self._db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
        if version is None or not version[0].isdecimal():
            raise ValueError(f"{path}: unsupported vulnerability database schema")
        number = int(version[0])
        if number != SCHEMA_VERSION and not (read_only and number in _UPGRADABLE):
            raise ValueError(f"{path}: unsupported vulnerability database schema")
        # A schema-1 file opened read-only has no distribution data yet, a schema-2
        # file no advisory CVE table (and so no '*' rows), a schema-3 file no Windows
        # updates, a schema-4 file no systems beside the affected products, a schema-5
        # file no updates of Microsoft's own programs.
        self.has_distro = number >= 2
        self.has_advisory_cves = number >= 3
        self.has_windows = number >= 4
        self._platforms = "platforms" if number >= 5 else "''"
        self.has_programs = number >= 6

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> VulnDb:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """All writes inside commit together or not at all."""
        try:
            yield
        except BaseException:
            self._db.rollback()
            raise
        self._db.commit()

    # -- sync state ---------------------------------------------------------

    def sync_state(self, source: str) -> SyncState:
        row = self._db.execute(
            "SELECT last_success, cursor, records, detail FROM source_sync WHERE source = ?",
            (source,),
        ).fetchone()
        if row is None:
            return SyncState(source)
        return SyncState(source, row[0], json.loads(row[1]), row[2], row[3])

    def all_sync_states(self) -> list[SyncState]:
        rows = self._db.execute(
            "SELECT source, last_success, cursor, records, detail FROM source_sync ORDER BY source"
        ).fetchall()
        return [SyncState(r[0], r[1], json.loads(r[2]), r[3], r[4]) for r in rows]

    def outdated_sources(self) -> tuple[str, ...]:
        """The sources whose rows were read by another reader than READERS names.

        A source that was never synced has no rows, and is not one of them.
        """
        read = self.readers()
        return tuple(s for s, reader in READERS.items() if read.get(s, reader) != reader)

    def readers(self) -> dict[str, str]:
        """By which reader (READERS) the rows of each source were read; "" by one from before
        there were numbers. Only the sources that were synced once."""
        return {
            state.source: state.cursor.get(READER_KEY, "")
            for state in self.all_sync_states()
            if state.source in READERS and state.last_success
        }

    def set_sync_state(
        self, source: str, *, cursor: dict[str, str], records: int, detail: str = ""
    ) -> None:
        """Record a successful sync. Call inside the same transaction as the data."""
        self._db.execute(
            "INSERT OR REPLACE INTO source_sync VALUES (?, ?, ?, ?, ?)",
            (source, _now(), json.dumps(cursor, sort_keys=True), records, detail),
        )

    # -- writes -------------------------------------------------------------

    def upsert_cves(self, family: str, records: Iterable[CveRecord]) -> int:
        """Insert or replace everything ``family`` ("cvelist", "nvd", "osv") says about each CVE.

        Rows owned by the other family are left alone, so both views coexist.
        The CVE List owns identity and text; NVD only fills them when the CVE
        is not known yet, and always sets ``nvd_status``. ``modified`` is the newest
        that any of them has given.
        """
        owned = _FAMILY_WHERE[family]
        count = 0
        for record in records:
            count += 1
            cve_id = record.cve_id
            # An OSV record carries one source (osv:<advisory id>) on all its rows.
            params = (cve_id, record.affected[0].source) if family == "osv" else (cve_id,)
            for table in _ROW_TABLES:
                self._db.execute(f"DELETE FROM {table} WHERE cve_id = ? AND {owned}", params)  # noqa: S608
            text = (
                record.state,
                record.published,
                record.modified,
                record.title,
                record.description,
                record.assigner,
                " ".join(record.tags),
            )
            if family == "cvelist":
                self._db.execute(
                    "INSERT INTO cve (cve_id, state, published, modified, title, description, "
                    "assigner, tags) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT (cve_id) DO UPDATE SET state=excluded.state, "
                    "published=excluded.published, modified=max(modified, excluded.modified), "
                    "title=excluded.title, description=excluded.description, "
                    "assigner=excluded.assigner, tags=excluded.tags",
                    (cve_id, *text),
                )
            elif family == "osv":
                # Text only when no other source has described the CVE yet.
                self._db.execute(
                    "INSERT INTO cve (cve_id, state, published, modified, title, "
                    "description, assigner, tags) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT (cve_id) DO UPDATE SET modified=max(modified, excluded.modified)",
                    (cve_id, *text),
                )
            else:
                self._db.execute(
                    "INSERT INTO cve (cve_id, state, published, modified, title, description, "
                    "assigner, tags, nvd_status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT (cve_id) DO UPDATE SET nvd_status=excluded.nvd_status, "
                    "modified=max(modified, excluded.modified)",
                    (cve_id, *text, record.nvd_status),
                )
            self._db.executemany(
                "INSERT OR REPLACE INTO cve_metric VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (cve_id, m.source, m.cvss_version, m.vector, m.base_score, m.severity)
                    for m in record.metrics
                ],
            )
            self._db.executemany(
                "INSERT OR IGNORE INTO cve_cwe VALUES (?, ?, ?)",
                [(cve_id, source, cwe) for source, cwe in record.cwes],
            )
            self._db.executemany(
                "INSERT OR IGNORE INTO cve_reference VALUES (?, ?, ?)",
                [(cve_id, source, url) for source, url in record.references],
            )
            self._db.executemany(
                "INSERT INTO affected VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        cve_id,
                        a.source,
                        a.vendor,
                        a.product,
                        a.cpe,
                        a.version,
                        a.start_incl,
                        a.start_excl,
                        a.end_incl,
                        a.end_excl,
                        a.version_type,
                        a.status,
                        int(a.conditional),
                        a.raw_product,
                        a.platforms,
                    )
                    for a in record.affected
                ],
            )
        return count

    def delete_source(self, source: str) -> None:
        """Remove every row one source (e.g. ``osv:GHSA-...``) has written."""
        for table in _ROW_TABLES:
            self._db.execute(f"DELETE FROM {table} WHERE source = ?", (source,))  # noqa: S608

    def delete_source_prefix(self, prefix: str) -> None:
        for table in _ROW_TABLES:
            self._db.execute(f"DELETE FROM {table} WHERE source LIKE ? || '%'", (prefix,))  # noqa: S608

    def last_changed(self, days: Iterable[tuple[str, str]]) -> None:
        """``modified`` of the CVEs that these sources have rows of, from the day on which each
        source changed its record: (day, source). Also of rows that are not read again now."""
        self._db.execute("CREATE TEMP TABLE changed (source TEXT PRIMARY KEY, day TEXT NOT NULL)")
        self._db.executemany(
            "INSERT OR IGNORE INTO changed (day, source) VALUES (?, ?)",  # the newest comes first
            days,
        )
        self._db.execute(
            "UPDATE cve SET modified = max(cve.modified, own.day) FROM ("
            "SELECT cve_id, max(day) AS day FROM affected JOIN changed USING (source) "
            "GROUP BY cve_id) AS own WHERE own.cve_id = cve.cve_id"
        )
        self._db.execute("DROP TABLE changed")

    def count_source_prefix(self, prefix: str) -> int:
        """Distinct sources with rows, e.g. the number of stored OSV advisories."""
        row = self._db.execute(
            "SELECT COUNT(DISTINCT source) FROM affected WHERE source LIKE ? || '%'", (prefix,)
        ).fetchone()
        return int(row[0])

    def replace_kev(self, entries: Iterable[KevEntry]) -> int:
        rows = [
            (
                e.cve_id,
                e.date_added,
                e.due_date,
                e.ransomware,
                e.vendor_project,
                e.product,
                e.name,
                e.required_action,
                e.notes,
            )
            for e in entries
        ]
        self._db.execute("DELETE FROM kev")
        self._db.executemany("INSERT OR REPLACE INTO kev VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        return len(rows)

    def replace_epss(self, rows: Iterable[tuple[str, float, float]]) -> int:
        """Replace all scores. ``rows`` are (cve_id, score, percentile)."""
        self._db.execute("DELETE FROM epss")
        cursor = self._db.executemany("INSERT OR REPLACE INTO epss VALUES (?, ?, ?)", rows)
        return cursor.rowcount

    def replace_eol(self, products: Iterable[EolProduct]) -> int:
        for table in ("eol_product", "eol_identifier", "eol_release"):
            self._db.execute(f"DELETE FROM {table}")  # noqa: S608
        count = 0
        for product in products:
            count += 1
            self._db.execute(
                "INSERT OR REPLACE INTO eol_product VALUES (?, ?, ?, ?, ?)",
                (product.name, product.label, product.category, product.link, product.eol_label),
            )
            self._db.executemany(
                "INSERT OR IGNORE INTO eol_identifier VALUES (?, ?, ?)",
                [(vendor, name, product.name) for vendor, name in product.identifiers],
            )
            self._db.executemany(
                "INSERT OR REPLACE INTO eol_release VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        product.name,
                        r.name,
                        r.label,
                        r.release_date,
                        r.eol_from,
                        r.eoas_from,
                        r.eoes_from,
                        _bool(r.is_eol),
                        _bool(r.is_maintained),
                        r.latest,
                        int(r.lts),
                    )
                    for r in product.releases
                ],
            )
        return count

    def replace_distro(
        self,
        prefix: str | tuple[str, ...],
        fixes: Iterable[DistroFix],
        open_cves: Mapping[tuple[str, str], Iterable[str]],
        advisory_cves: Mapping[str, Iterable[str]] | None = None,
        source: str = "",
    ) -> int:
        """Replace every distro row whose release starts with ``prefix`` (``debian:``,
        or several: ``("sles:", "opensuse-leap:")``).

        ``open_cves`` maps (release, package) to CVE ids without a fix.
        ``advisory_cves`` maps an advisory to its CVE ids for rows whose
        ``cve_id`` is :data:`ADVISORY_CVES`; they replace ``source``'s earlier
        ones. Call inside a transaction together with the sync state.
        """
        prefixes = (prefix,) if isinstance(prefix, str) else prefix
        for table in ("distro_fix", "distro_open"):
            for one in prefixes:
                self._db.execute(f"DELETE FROM {table} WHERE release LIKE ? || '%'", (one,))  # noqa: S608
        cursor = self._db.executemany(
            "INSERT OR REPLACE INTO distro_fix VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                (f.release, f.package, f.cve_id, f.advisory, f.kind, f.fixed, f.urgency)
                for f in fixes
                if f.release.startswith(prefixes)
            ),
        )
        count = cursor.rowcount
        self._db.executemany(
            "INSERT OR REPLACE INTO distro_open VALUES (?, ?, ?)",
            (
                (release, package, " ".join(sorted(set(cves))))
                for (release, package), cves in open_cves.items()
                if release.startswith(prefixes)
            ),
        )
        if advisory_cves is not None:
            if not source:
                raise ValueError("advisory CVE ids need the source that owns them")
            self._db.execute("DELETE FROM distro_advisory_cve WHERE source = ?", (source,))
            self._db.executemany(
                "INSERT OR REPLACE INTO distro_advisory_cve VALUES (?, ?, ?)",
                (
                    (advisory, cve, source)
                    for advisory, cves in advisory_cves.items()
                    for cve in sorted(set(cves))
                ),
            )
        return count

    def replace_windows_fixes(self, document: str, fixes: Iterable[WindowsFix]) -> None:
        """Replace the Windows rows of one of Microsoft's monthly documents."""
        self._db.execute("DELETE FROM windows_fix WHERE document = ?", (document,))
        self._db.executemany(
            "INSERT OR REPLACE INTO windows_fix VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (
                    f.release,
                    f.arch,
                    document,
                    f.month,
                    f.cve_id,
                    f.kind,
                    f.revision,
                    f.kb,
                    f.component,
                )
                for f in fixes
            ),
        )

    def count_windows_fixes(self, document: str = "") -> int:
        """The Windows rows of one of Microsoft's documents, or of them all."""
        where, values = ("WHERE document = ?", (document,)) if document else ("", ())
        query = f"SELECT COUNT(*) FROM windows_fix {where}"  # noqa: S608
        return int(self._db.execute(query, values).fetchone()[0])

    def replace_program_fixes(
        self, document: str, fixes: Iterable[ProgramFix], cves: Iterable[ProgramCve] = ()
    ) -> None:
        """Replace the rows of one of Microsoft's monthly documents about its own programs."""
        self._db.execute("DELETE FROM program_cve WHERE document = ?", (document,))
        self._db.executemany(
            "INSERT OR REPLACE INTO program_cve VALUES (?, ?, ?, ?, ?)",
            ((c.cve_id, document, c.published, c.changed, c.title) for c in cves),
        )
        self._db.execute("DELETE FROM program_fix WHERE document = ?", (document,))
        self._db.executemany(
            "INSERT OR REPLACE INTO program_fix VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (f.program, f.line, document, f.month, f.cve_id, f.state, f.build, f.kb)
                for f in fixes
            ),
        )

    def count_program_fixes(self, document: str = "") -> int:
        """The rows about Microsoft's own programs, of one document or of them all."""
        where, values = ("WHERE document = ?", (document,)) if document else ("", ())
        query = f"SELECT COUNT(*) FROM program_fix {where}"  # noqa: S608
        return int(self._db.execute(query, values).fetchone()[0])

    def program_fixes_in(self, document: str) -> tuple[list[ProgramFix], list[ProgramCve]]:
        """What one of Microsoft's documents says of its own programs."""
        fixes = self._db.execute(
            "SELECT document, month, program, line, cve_id, state, build, kb FROM program_fix "
            "WHERE document = ?",
            (document,),
        )
        cves = self._db.execute(
            "SELECT cve_id, published, changed, title FROM program_cve WHERE document = ?",
            (document,),
        )
        return [ProgramFix(*r) for r in fixes], [ProgramCve(*r) for r in cves]

    # -- reads (used by the matcher) ----------------------------------------

    def windows_fixes(self, release: str, arch: str) -> list[WindowsFix]:
        """Every row of one Windows release and processor ("" for a server)."""
        if not self.has_windows:
            return []
        rows = self._db.execute(
            "SELECT document, month, release, arch, cve_id, kind, revision, kb, component "
            "FROM windows_fix WHERE release = ? AND arch = ? ORDER BY document, cve_id, revision",
            (release, arch),
        )
        return [WindowsFix(*r) for r in rows]

    def framework_flaws(self) -> frozenset[str]:
        """The CVEs that Microsoft also gives .NET Framework updates for."""
        if not self.has_windows:
            return frozenset()
        rows = self._db.execute("SELECT DISTINCT cve_id FROM windows_fix WHERE kind LIKE 'dotnet%'")
        return frozenset(row[0] for row in rows)

    def newest_windows_month(self) -> str:
        """The newest month with a Windows row ("2026-12"), "" without any."""
        if not self.has_windows:
            return ""
        row = self._db.execute("SELECT MAX(month) FROM windows_fix").fetchone()
        return str(row[0] or "")

    def program_fixes(self, *programs: str) -> list[ProgramFix]:
        """Every row about these programs of Microsoft's ("edge", "sql-server-2022"; with "%"
        for the rest of a name, as in "dotnet-package:%").

        Without a row, ask ``newest_program_month`` first: a database that was not synced
        since these rows exist has none either.
        """
        if not self.has_programs:
            return []
        rows = self._db.execute(
            "SELECT document, month, program, line, cve_id, state, build, kb FROM program_fix "  # noqa: S608
            f"WHERE {' OR '.join(['program LIKE ?'] * len(programs)) or 'FALSE'} "
            "ORDER BY program, line, month, document, cve_id, state, build, kb",
            programs,
        )
        return [ProgramFix(*r) for r in rows]

    def program_cves(self) -> dict[str, ProgramCve]:
        """What Microsoft says of each flaw in its own programs: the title, and the first day.
        A few stand in two documents."""
        if not self.has_programs:
            return {}
        rows = self._db.execute(
            "SELECT cve_id, MIN(published), MAX(changed), MAX(title) FROM program_cve "
            "GROUP BY cve_id"
        )
        return {row[0]: ProgramCve(*row) for row in rows}

    def newest_program_month(self, program: str = "") -> str:
        """The newest month with a row about one of Microsoft's programs, or about any
        ("2026-12"); "" without any: then nothing is known, not "no known flaw"."""
        if not self.has_programs:
            return ""
        row = self._db.execute(
            "SELECT MAX(month) FROM program_fix WHERE program = ? OR ? = ''", (program, program)
        ).fetchone()
        return str(row[0] or "")

    def distro_releases(self, prefix: str = "") -> set[str]:
        """Releases with distribution data (``debian:12``, ...), optionally by prefix."""
        if not self.has_distro:
            return set()
        rows = self._db.execute(
            "SELECT DISTINCT release FROM distro_fix WHERE release LIKE ? || '%' "
            "UNION SELECT DISTINCT release FROM distro_open WHERE release LIKE ? || '%'",
            (prefix, prefix),
        )
        return {r[0] for r in rows}

    def distro_fixes(self, release: str, package: str) -> list[DistroFix]:
        if not self.has_distro:
            return []
        if not self.has_advisory_cves:
            rows = self._db.execute(
                "SELECT release, package, cve_id, advisory, kind, fixed, urgency FROM distro_fix "
                "WHERE release = ? AND package = ? ORDER BY cve_id, advisory",
                (release, package),
            )
            return [DistroFix(*r) for r in rows]
        # A '*' row stands for one row per CVE of its advisory (none left: "").
        rows = self._db.execute(
            "SELECT f.release, f.package, "
            "CASE WHEN f.cve_id = ? THEN COALESCE(c.cve_id, '') ELSE f.cve_id END AS cve, "
            "f.advisory, f.kind, f.fixed, f.urgency FROM distro_fix f "
            "LEFT JOIN distro_advisory_cve c ON f.cve_id = ? AND c.advisory = f.advisory "
            "WHERE f.release = ? AND f.package = ? ORDER BY cve, f.advisory",
            (ADVISORY_CVES, ADVISORY_CVES, release, package),
        )
        return [DistroFix(*r) for r in rows]

    def distro_advisories(self, release: str) -> set[str]:
        """Every advisory id with a row in ``release`` (``RLSA-2024:3214``, ...)."""
        if not self.has_distro:
            return set()
        rows = self._db.execute(
            "SELECT DISTINCT advisory FROM distro_fix WHERE release = ?", (release,)
        )
        return {r[0] for r in rows}

    def distro_open(self, release: str, package: str) -> list[str]:
        """CVE ids the release's tracker lists for the package with no fix."""
        if not self.has_distro:
            return []
        row = self._db.execute(
            "SELECT cve_ids FROM distro_open WHERE release = ? AND package = ?", (release, package)
        ).fetchone()
        return row[0].split() if row else []

    def affected_for(self, vendor: str, product: str) -> list[tuple[str, Affected]]:
        """Every applicability statement for a product, as (cve_id, Affected).

        Rows with an empty vendor (free-text CNA names) match any vendor. They come in the
        order of the record: some vendors write one range as two rows after each other.
        """
        return self._affected("product = ? AND (vendor = ? OR vendor = '')", product, vendor)

    def affected_for_cve(self, cve_id: str) -> list[Affected]:
        """Every applicability statement of one CVE, from every source."""
        return [row for _, row in self._affected("cve_id = ?", cve_id)]

    def affected_by_name(self, names: Iterable[str]) -> dict[str, list[Affected]]:
        """The statements about any of these "vendor:product" names, by CVE. A row without a
        vendor is only found by a name without one (":postgresql")."""
        found: dict[str, list[Affected]] = {}
        for name in names:
            vendor, _, product = name.partition(":")
            for cve_id, row in self._affected("product = ? AND vendor = ?", product, vendor):
                found.setdefault(cve_id, []).append(row)
        return found

    def _affected(self, where: str, *values: str) -> list[tuple[str, Affected]]:
        rows = self._db.execute(
            "SELECT cve_id, source, vendor, product, cpe, version, start_incl, start_excl, "  # noqa: S608
            "end_incl, end_excl, version_type, status, conditional, raw_product, "
            f"{self._platforms} FROM affected WHERE {where} ORDER BY rowid",
            values,
        )
        return [
            (
                r[0],
                Affected(
                    source=r[1],
                    vendor=r[2],
                    product=r[3],
                    cpe=r[4],
                    version=r[5],
                    start_incl=r[6],
                    start_excl=r[7],
                    end_incl=r[8],
                    end_excl=r[9],
                    version_type=r[10],
                    status=r[11],
                    conditional=bool(r[12]),
                    raw_product=r[13],
                    platforms=r[14],
                ),
            )
            for r in rows
        ]

    def kev_ids(self, vendor_project: str) -> list[str]:
        """CVE ids in the KEV catalogue for one vendor (as KEV spells it, case ignored)."""
        rows = self._db.execute(
            "SELECT cve_id FROM kev WHERE lower(vendor_project) = lower(?) ORDER BY cve_id",
            (vendor_project,),
        ).fetchall()
        return [str(r[0]) for r in rows]

    def cve_texts(self, cve_ids: Iterable[str]) -> dict[str, CveRecord]:
        """The CVEs' own rows, without scores, weaknesses and references: for many at once."""
        ids = list(cve_ids)
        found: dict[str, CveRecord] = {}
        for first in range(0, len(ids), 500):
            some = ids[first : first + 500]
            for row in self._db.execute(
                "SELECT cve_id, state, published, modified, title, description, assigner, tags, "  # noqa: S608
                f"nvd_status FROM cve WHERE cve_id IN ({', '.join('?' * len(some))})",
                some,
            ):
                found[row[0]] = CveRecord(
                    cve_id=row[0],
                    state=row[1],
                    published=row[2],
                    modified=row[3],
                    title=row[4],
                    description=row[5],
                    assigner=row[6],
                    tags=tuple(row[7].split()),
                    nvd_status=row[8],
                )
        return found

    def cve(self, cve_id: str) -> CveRecord | None:
        row = self._db.execute(
            "SELECT state, published, modified, title, description, assigner, tags, nvd_status "
            "FROM cve WHERE cve_id = ?",
            (cve_id,),
        ).fetchone()
        if row is None:
            return None
        metrics = tuple(
            Metric(*m)
            for m in self._db.execute(
                "SELECT source, cvss_version, vector, base_score, severity FROM cve_metric "
                "WHERE cve_id = ? ORDER BY source, cvss_version",
                (cve_id,),
            )
        )
        cwes = tuple(
            self._db.execute(
                "SELECT source, cwe FROM cve_cwe WHERE cve_id = ? ORDER BY source, cwe", (cve_id,)
            ).fetchall()
        )
        references = tuple(
            self._db.execute(
                "SELECT source, url FROM cve_reference WHERE cve_id = ? ORDER BY source, url",
                (cve_id,),
            ).fetchall()
        )
        return CveRecord(
            cve_id,
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            row[5],
            tuple(row[6].split()),
            row[7],
            metrics,
            cwes,
            references,
        )

    def kev(self, cve_id: str) -> KevEntry | None:
        row = self._db.execute("SELECT * FROM kev WHERE cve_id = ?", (cve_id,)).fetchone()
        return KevEntry(*row) if row else None

    def epss(self, cve_id: str) -> tuple[float, float] | None:
        """(score, percentile), or None when EPSS has no row for the CVE."""
        row = self._db.execute(
            "SELECT score, percentile FROM epss WHERE cve_id = ?", (cve_id,)
        ).fetchone()
        return (row[0], row[1]) if row else None

    def eol_products_for(self, vendor: str, product: str) -> list[EolProduct]:
        names = [
            r[0]
            for r in self._db.execute(
                "SELECT eol_product FROM eol_identifier WHERE vendor = ? AND product = ? "
                "ORDER BY eol_product",
                (vendor, product),
            )
        ]
        found = []
        for name in names:
            known = self.eol_product(name, identifiers=((vendor, product),))
            if known is not None:
                found.append(known)
        return found

    def eol_product(
        self, name: str, *, identifiers: tuple[tuple[str, str], ...] = ()
    ) -> EolProduct | None:
        """One endoflife.date product by its name (``debian``, ``alpine-linux``)."""
        head = self._db.execute(
            "SELECT label, category, link, eol_label FROM eol_product WHERE name = ?", (name,)
        ).fetchone()
        if head is None:
            return None
        releases = tuple(
            EolRelease(
                r[0],
                r[1],
                r[2],
                r[3],
                r[4],
                r[5],
                None if r[6] is None else bool(r[6]),
                None if r[7] is None else bool(r[7]),
                r[8],
                bool(r[9]),
            )
            for r in self._db.execute(
                "SELECT name, label, release_date, eol_from, eoas_from, eoes_from, is_eol, "
                "is_maintained, latest, lts FROM eol_release WHERE eol_product = ?",
                (name,),
            )
        )
        return EolProduct(
            name=name,
            label=head[0],
            category=head[1],
            link=head[2],
            eol_label=head[3],
            identifiers=identifiers,
            releases=releases,
        )

    def counts(self) -> dict[str, int]:
        tables: tuple[str, ...] = (
            "cve",
            "cve_metric",
            "affected",
            "kev",
            "epss",
            "eol_product",
            "eol_release",
        )
        if self.has_distro:
            tables += ("distro_fix", "distro_open")
        if self.has_advisory_cves:
            tables += ("distro_advisory_cve",)
        if self.has_windows:
            tables += ("windows_fix",)
        if self.has_programs:
            tables += ("program_fix", "program_cve")
        return {
            table: self._db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # noqa: S608
            for table in tables
        }
