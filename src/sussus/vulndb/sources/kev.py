"""CISA Known Exploited Vulnerabilities catalog: one file, replaced as a whole.

URL, field names and the conditional-request behaviour are taken from
docs/data-sources.md ("CISA Known Exploited Vulnerabilities", checked
2026-12-02), not from memory. The catalog has no version or CPE data; it joins
the rest of the database on the CVE id only.
"""

from __future__ import annotations

import datetime
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sussus.net.sync_client import SyncClient, SyncHttpError
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import KevEntry
from sussus.vulndb.source import SourceError, SyncResult

FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_BYTES = 20 * 1024 * 1024  # the feed is 1.9 MB and grows by a few hundred entries a year
# The catalog has only been seen to grow. A file that would drop more than
# this share of the stored entries is taken to be truncated and must not wipe them.
MAX_SHRINK = 0.05

_REQUIRED_KEYS = ("catalogVersion", "dateReleased", "count", "vulnerabilities")
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")  # the pattern in CISA's schema
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_PRINTABLE = re.compile(r"[\x20-\x7e]{1,128}")


def _printable(value: object) -> str:
    """``value`` if it is short printable ASCII, else "".

    For the few downloaded values that reach the operator's terminal or are
    sent back in a request header: no control characters, bounded length.
    """
    return value if isinstance(value, str) and _PRINTABLE.fullmatch(value) else ""


def _text(entry: dict[str, Any], key: str) -> str:
    value = entry.get(key)
    return value if isinstance(value, str) else ""


def _date(entry: dict[str, Any], key: str) -> str:
    value = _text(entry, key)
    if not _DATE.fullmatch(value):
        return ""
    try:  # the shape alone admits "9999-99-99"; stored dates must be real ones
        datetime.date.fromisoformat(value)
    except ValueError:
        return ""
    return value


def parse_catalog(body: bytes) -> tuple[list[KevEntry], str, str]:
    """Validate the whole feed; return (entries, catalogVersion, dateReleased).

    Raises SourceError when the file must be refused. An entry without a
    usable CVE id refuses the whole file instead of being skipped: silently
    losing a known-exploited CVE is worse than keeping yesterday's catalog.
    """
    try:
        data = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise SourceError("the feed is not valid JSON") from exc
    if not isinstance(data, dict) or any(key not in data for key in _REQUIRED_KEYS):
        raise SourceError("the feed lacks a required top-level key")
    items, count = data["vulnerabilities"], data["count"]
    if not isinstance(items, list) or type(count) is not int or count != len(items):
        raise SourceError("count does not equal the number of entries (truncated file?)")
    entries: list[KevEntry] = []
    for item in items:
        cve_id = item.get("cveID") if isinstance(item, dict) else None
        if not isinstance(cve_id, str) or not _CVE_ID.fullmatch(cve_id):
            raise SourceError("an entry has no well-formed cveID")
        ransomware = _text(item, "knownRansomwareCampaignUse")
        # The schema does not require knownRansomwareCampaignUse or notes, and
        # allows fields we do not know: those are ignored.
        entries.append(
            KevEntry(
                cve_id=cve_id,
                date_added=_date(item, "dateAdded"),
                due_date=_date(item, "dueDate"),
                ransomware=ransomware if ransomware in ("Known", "Unknown") else "",
                vendor_project=_text(item, "vendorProject"),
                product=_text(item, "product"),
                name=_text(item, "vulnerabilityName"),
                required_action=_text(item, "requiredAction"),
                # Separators in notes are irregular; kept verbatim, never split here.
                notes=_text(item, "notes"),
            )
        )
    if len({entry.cve_id for entry in entries}) != len(entries):
        raise SourceError("the same cveID occurs more than once")
    return entries, _printable(data["catalogVersion"]), _printable(data["dateReleased"])


class KevSource:
    name = "kev"
    # CC0 1.0: no notice is required. The source is named for provenance, and
    # the licence text forbids implying endorsement.
    attribution = (
        "Known exploitation: CISA Known Exploited Vulnerabilities Catalog "
        "(https://www.cisa.gov/known-exploited-vulnerabilities-catalog), CC0 1.0. "
        "Not endorsed by CISA or DHS; due dates and required actions are those set "
        "for US federal agencies."
    )

    def sync(
        self,
        client: SyncClient,
        db: VulnDb,
        cache_dir: Path,
        progress: Callable[[str], None],
    ) -> SyncResult:
        state = db.sync_state(self.name)
        # cisa.gov ignores If-None-Match and HEAD gives no usable size; only
        # If-Modified-Since with the stored Last-Modified string yields a 304.
        since = state.cursor.get("last_modified", "")
        progress("fetching the catalog from www.cisa.gov")
        try:
            response = client.get(
                FEED_URL,
                headers={"If-Modified-Since": since} if since else None,
                max_bytes=MAX_BYTES,
            )
            if response.status == 200:  # raw copy first, so a refused file can be inspected
                (cache_dir / "known_exploited_vulnerabilities.json").write_bytes(response.body)
        except (SyncHttpError, OSError) as exc:
            raise SourceError(str(exc)) from exc
        if response.status == 304 and since:
            with db.transaction():  # only last_success moves
                db.set_sync_state(
                    self.name, cursor=state.cursor, records=state.records, detail=state.detail
                )
            return SyncResult(self.name, False, 0, state.detail)
        if response.status != 200:
            raise SourceError(f"HTTP {response.status} from www.cisa.gov")

        entries, version, released = parse_catalog(response.body)
        if not entries or len(entries) < state.records * (1 - MAX_SHRINK):
            raise SourceError(
                f"the catalog shrank from {state.records} to {len(entries)} entries; "
                "refusing to replace the stored data"
            )
        incomplete = sum(
            1
            for e in entries
            if not all((e.date_added, e.due_date, e.vendor_project, e.product, e.name))
        )
        detail = f"catalog {version or '?'}, released {released or '?'}, {len(entries)} entries"
        if incomplete:
            detail += f", {incomplete} with a missing or malformed required field"
        cursor = {
            "last_modified": _printable(response.headers.get("last-modified")),
            "catalog_version": version,
            "date_released": released,
        }
        with db.transaction():
            db.replace_kev(entries)
            db.set_sync_state(self.name, cursor=cursor, records=len(entries), detail=detail)
        return SyncResult(self.name, True, len(entries), detail)
