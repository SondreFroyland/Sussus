"""OSV.dev npm advisories (GitHub Advisory Database), for JavaScript libraries.

URLs, layout and the incremental index are from docs/data-sources.md ("OSV",
checked 2026-12-02), not from memory. Only GHSA-* records are read: they are
GitHub Advisory Database data under CC BY 4.0. The MAL-* malware records that
make up most of the export are skipped (another licence, and not about
versions of a library a web page loads).

Rows are stored under the CVE ids the advisory names, with the source
``osv:<GHSA id>``, so findings join KEV and EPSS on the CVE and the report can
link the advisory (required attribution). Limits, recorded in the decision
log: an advisory without a CVE alias is not stored; CVSS 4.0 vectors are not
scored here (no calculator yet); GitHub's last_known_affected_version_range
is ignored, as GitHub asks.
"""

from __future__ import annotations

import json
import re
import zipfile
from collections.abc import Callable, Iterable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from sussus.discovery.cpe import quote_value
from sussus.net.sync_client import SyncClient
from sussus.plugins.cvss import base_score
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import Affected, CveRecord, Metric
from sussus.vulndb.source import SourceError, SyncResult

BASE = "https://storage.googleapis.com/osv-vulnerabilities/npm/"
ZIP_URL = BASE + "all.zip"
INDEX_URL = BASE + "modified_id.csv"
MAX_ZIP = 1024 * 1024 * 1024
MAX_INDEX = 64 * 1024 * 1024
MAX_RECORD = 1024 * 1024
# More changed advisories than this since the last sync: reload the whole export.
MAX_INCREMENTAL = 2000
VENDOR = "npm"  # the vendor attribute of every OSV row and of detected libraries

_GHSA = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_INDEX_LINE = re.compile(r"([0-9T:.\-]{19,40}Z),(GHSA-[a-z0-9-]{14})")


def package_product(name: str) -> str:
    """The CPE product spelling of an npm package name, as stored and as looked up."""
    return quote_value(name.lower())


def _ranges(affected: dict[str, Any], source: str, name: str) -> Iterator[Affected]:
    product = package_product(name)

    def row(
        *, version: str = "", start_incl: str = "", end_incl: str = "", end_excl: str = ""
    ) -> Affected:
        return Affected(
            source,
            VENDOR,
            product,
            version=version,
            start_incl=start_incl,
            end_incl=end_incl,
            end_excl=end_excl,
            version_type="semver",
            raw_product=f"npm {name}",
        )

    for version in affected.get("versions") or ():
        if isinstance(version, str) and version:
            yield row(version=version)
    for rng in affected.get("ranges") or ():
        if not isinstance(rng, dict) or rng.get("type") != "SEMVER":
            continue  # ECOSYSTEM/GIT ranges are not SemVer: not comparable with a banner
        start: str | None = None
        for event in rng.get("events") or ():
            if not isinstance(event, dict) or len(event) != 1:
                continue
            ((kind, value),) = event.items()
            if not isinstance(value, str):
                continue
            if kind == "introduced":
                start = "" if value == "0" else value
            elif start is not None and kind in ("fixed", "limit", "last_affected"):
                if kind == "last_affected":
                    yield row(start_incl=start, end_incl=value)
                else:
                    yield row(start_incl=start, end_excl=value)
                start = None
        if start is not None:  # only "introduced": every later version is affected
            yield row(start_incl=start)


def _text(doc: dict[str, Any], key: str) -> str:
    value = doc.get(key)
    return value if isinstance(value, str) else ""


def parse_advisory(doc: Any) -> list[CveRecord]:
    """One OSV record to one CveRecord per CVE alias; [] when it is not usable."""
    if not isinstance(doc, dict) or doc.get("withdrawn"):
        return []
    ghsa, schema = doc.get("id"), str(doc.get("schema_version") or "1.0.0")
    if not isinstance(ghsa, str) or not _GHSA.fullmatch(ghsa) or not schema.startswith("1."):
        return []
    aliases = doc.get("aliases") or ()
    cves = sorted({a for a in aliases if isinstance(a, str) and _CVE.fullmatch(a)})
    source = f"osv:{ghsa}"
    affected = [
        row
        for entry in doc.get("affected") or ()
        if isinstance(entry, dict)
        and isinstance(entry.get("package"), dict)
        and entry["package"].get("ecosystem") == "npm"
        and isinstance(entry["package"].get("name"), str)
        for row in _safe_ranges(entry, source)
    ]
    if not cves or not affected:
        return []
    metrics = []
    for item in doc.get("severity") or ():
        vector = item.get("score") if isinstance(item, dict) else None
        if item.get("type") != "CVSS_V3" or not isinstance(vector, str):
            continue
        version = vector[5:8]
        try:  # 3.0 and 3.1 base scores use the same formula
            score = base_score("CVSS:3.1" + vector[8:]) if version in ("3.0", "3.1") else None
        except ValueError:
            score = None
        if score is not None:
            metrics.append(Metric(source, version, vector, score))
    summary, details = _text(doc, "summary"), _text(doc, "details")
    cwes = (doc.get("database_specific") or {}).get("cwe_ids") or ()
    references = [(source, f"https://github.com/advisories/{ghsa}")]
    references += [
        (source, ref["url"])
        for ref in list(doc.get("references") or ())[:20]
        if isinstance(ref, dict) and str(ref.get("url", "")).startswith(("https://", "http://"))
    ]
    return [
        CveRecord(
            cve_id,
            published=str(doc.get("published") or ""),
            modified=str(doc.get("modified") or ""),
            title=summary[:300],
            description=(details or summary)[:4000],
            metrics=tuple(metrics),
            cwes=tuple((source, c) for c in cwes if isinstance(c, str) and c.startswith("CWE-")),
            references=tuple(references),
            affected=tuple(affected),
        )
        for cve_id in cves
    ]


def _safe_ranges(entry: dict[str, Any], source: str) -> list[Affected]:
    try:
        return list(_ranges(entry, source, entry["package"]["name"]))
    except ValueError:  # a package name no CPE value can hold
        return []


def _newest(index: bytes) -> tuple[str, list[tuple[str, str]]]:
    """(newest timestamp, [(timestamp, GHSA id)]) from the newest-first index."""
    lines = [m.groups() for m in _INDEX_LINE.finditer(index.decode("ascii", "replace"))]
    newest = index.split(b",", 1)[0].decode("ascii", "replace").strip()
    return newest, [(ts, ghsa) for ts, ghsa in lines]


def _ts(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


class OsvSource:
    name = "osv"
    attribution = (
        "JavaScript library advisories: GitHub Advisory Database via OSV.dev "
        "(https://github.com/advisories, https://osv.dev), licensed CC BY 4.0 "
        "(https://creativecommons.org/licenses/by/4.0/)."
    )

    def sync(
        self, client: SyncClient, db: VulnDb, cache_dir: Path, progress: Callable[[str], None]
    ) -> SyncResult:
        # The index first: anything changed while the zip downloads is caught next time.
        index = client.get(INDEX_URL, max_bytes=MAX_INDEX)
        if index.status != 200:
            raise SourceError(f"index: HTTP {index.status}")
        newest, changes = _newest(index.body)
        if not changes:
            raise SourceError("the change index lists no GHSA advisories")
        with db.transaction():
            # Of what is stored already: an older Sussus did not keep the day of a change, and
            # only what is newer than the cursor is fetched again.
            db.last_changed((ts, f"osv:{ghsa}") for ts, ghsa in changes)
        cursor = db.sync_state(self.name).cursor.get("modified", "")
        if cursor:
            since = _ts(cursor)
            changed = [ghsa for ts, ghsa in changes if _ts(ts) > since]
            if len(changed) <= MAX_INCREMENTAL:
                return self._incremental(client, db, changed, newest, progress)
        return self._full(client, db, cache_dir, newest, progress)

    def _store(
        self, db: VulnDb, docs: Iterable[Any], newest: str, deleted: Iterable[str], *, wipe: bool
    ) -> int:
        records = [record for doc in docs for record in parse_advisory(doc)]
        with db.transaction():  # all or nothing: a failed sync keeps the previous data
            if wipe:
                db.delete_source_prefix("osv:")
            for ghsa in deleted:
                db.delete_source(f"osv:{ghsa}")
            count = db.upsert_cves("osv", records)
            total = db.count_source_prefix("osv:")
            db.set_sync_state(self.name, cursor={"modified": newest}, records=total)
        return count

    def _incremental(
        self,
        client: SyncClient,
        db: VulnDb,
        changed: list[str],
        newest: str,
        progress: Callable[[str], None],
    ) -> SyncResult:
        progress(f"{len(changed)} advisories changed since the last sync")
        docs = []
        for ghsa in changed:
            response = client.get(f"{BASE}{ghsa}.json", max_bytes=MAX_RECORD)
            if response.status == 404:
                continue  # removed from the export; its rows are deleted below
            if response.status != 200:
                raise SourceError(f"{ghsa}: HTTP {response.status}")
            try:
                docs.append(json.loads(response.body))
            except (ValueError, RecursionError):
                continue
        written = self._store(db, docs, newest, changed, wipe=False)
        return SyncResult(self.name, bool(changed), written, f"index as of {newest}")

    def _full(
        self,
        client: SyncClient,
        db: VulnDb,
        cache_dir: Path,
        newest: str,
        progress: Callable[[str], None],
    ) -> SyncResult:
        progress("downloading the npm export (about 220 MB; only GHSA advisories are kept)")
        download = client.download(ZIP_URL, cache_dir / "npm-all.zip", max_bytes=MAX_ZIP)
        try:
            docs = list(_zip_docs(download.path))
        except zipfile.BadZipFile as exc:
            raise SourceError(f"the npm export is not a valid zip: {exc}") from None
        finally:
            download.path.unlink(missing_ok=True)
        written = self._store(db, docs, newest, (), wipe=True)
        return SyncResult(self.name, True, written, f"{len(docs)} advisories, index as of {newest}")


def _zip_docs(path: Path) -> Iterator[Any]:
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            name = info.filename
            if not (name.startswith("GHSA-") and name.endswith(".json")) or "/" in name:
                continue
            if info.file_size > MAX_RECORD:
                continue
            with archive.open(info) as member:
                data = member.read(MAX_RECORD + 1)
            try:
                yield json.loads(data)
            except (ValueError, RecursionError):
                continue
