"""Compare what is stored with the vulnerability data of now (docs/new-cves.md).

Nothing is sent to any target: this reads two local databases, so there is no confirmation,
no scope check and no audit record, as for ``sussus report``. What is new goes to the
engagement's list of notices, and stays on this machine.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from sussus.engagement.models import EngagementError, LoadedEngagement, parse_engagement
from sussus.matching.stored import fingerprint
from sussus.schedule import notice as notices
from sussus.store.db import EngagementStore
from sussus.vulndb.db import VulnDb
from sussus.watch import text
from sussus.watch.compare import Comparison, compare, keep

NOTICE_NAME = "watch"  # in the list of notices, where a scheduled scan has its schedule's name


class WatchError(Exception):
    """Why an engagement was not compared, for the operator."""


@dataclass(frozen=True, slots=True)
class Watched:
    engagement_id: str
    comparison: Comparison | None = None
    skipped: str = ""


def _refuse_closed(loaded: LoadedEngagement, now: datetime) -> None:
    """A client's data is not used after the assignment (docs/new-cves.md section 8). Your
    own systems' window says when they may be contacted, and nothing is contacted here."""
    info = loaded.engagement.info
    if info.basis == "agreement" and info.window.state(now) == "ended":
        raise WatchError(
            f"the window of {info.id} closed on {info.window.end.date().isoformat()}: a client's"
            " data is not compared after that"
        )


def watch(
    loaded: LoadedEngagement, store_path: Path, vulndb_path: Path, now: datetime
) -> Comparison:
    """Compare one engagement, and remember what was told."""
    info = loaded.engagement.info
    _refuse_closed(loaded, now)
    if not store_path.is_file():
        raise WatchError(f"no scans for engagement {info.id} in {store_path}")
    if not vulndb_path.is_file():
        raise WatchError(f"no vulnerability database at {vulndb_path}; run: sussus db sync")
    try:
        store = EngagementStore(store_path)
        try:
            return _compare(store, info.id, store_path, vulndb_path, now)
        finally:
            store.close()
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise WatchError(f"cannot compare {info.id}: {exc}") from exc


def watch_folder(
    data_dir: Path, vulndb_path: Path, now: datetime, *, code_changed_only: bool = False
) -> Iterator[Watched]:
    """Compare every engagement in the data folder, one after another.

    ``code_changed_only``: only where Sussus itself has changed since the last comparison.
    Done before new data is fetched, it keeps what a newer Sussus reads out of the old data
    apart from what is new in the data.
    """
    for store_path in sorted(data_dir.glob("*/engagement.sqlite")):
        name = store_path.parent.name
        try:
            store = EngagementStore(store_path)
            try:
                scans = store.scans()
                if not scans or (code_changed_only and not _code_changed(store)):
                    continue
                name = scans[-1].engagement_id
                _refuse_closed(_as_scanned(store, scans[-1].id), now)
                yield Watched(name, _compare(store, name, store_path, vulndb_path, now))
            finally:
                store.close()
        except (sqlite3.Error, OSError, ValueError, EngagementError, WatchError) as exc:
            yield Watched(name, skipped=str(exc).splitlines()[0])


def last_compared(store_path: Path) -> datetime | None:
    """When an engagement's scans were last compared with the vulnerability data."""
    if not store_path.is_file():
        return None
    try:
        store = EngagementStore(store_path)
        try:
            last = store.last_watch_run()
        finally:
            store.close()
    except (sqlite3.Error, OSError, ValueError):
        return None
    return None if last is None else datetime.fromisoformat(last[0])


def _as_scanned(store: EngagementStore, scan_id: str) -> LoadedEngagement:
    """The engagement as its last scan ran under it: the file itself can be anywhere."""
    raw = store.scan_info(scan_id).get("engagement_yaml")
    if not isinstance(raw, str):
        raise WatchError(
            "its last scan kept no copy of the engagement file, so whether it is a client's is"
            " not known; use: sussus watch <engagement.yaml>"
        )
    return parse_engagement(raw.encode("utf-8"), Path(f"engagement of scan {scan_id}"))


def _code_changed(store: EngagementStore) -> bool:
    last = store.last_watch_run()
    if last is not None:
        return last[1].get("matching") != fingerprint()
    kept = [store.scan_info(scan.id).get("matching") for scan in store.scans()]
    return any(one is not None and one != fingerprint() for one in kept)


def _compare(
    store: EngagementStore, engagement_id: str, store_path: Path, vulndb_path: Path, now: datetime
) -> Comparison:
    last = store.last_watch_run()
    before = {} if last is None else last[1]
    with VulnDb(vulndb_path, read_only=True) as db:
        result = compare(store, db, now, engagement_id=engagement_id)
    keep(store, result)
    item = notices.Notice(now, engagement_id, NOTICE_NAME)
    item.after_scan = text.rows(result.news)
    item.after_scan_counts = text.counted(text.lines(result.news))
    # Said once, not every day.
    item.problems += [
        f"{host} was last scanned {(now - at).days} days ago and is not compared any more"
        for host, at in result.too_old.items()
        if host not in (before.get("too_old") or {})
    ]
    item.problems += [
        f"old data from {source}: nothing new is then not known"
        for source in result.stale
        if source not in (before.get("stale") or [])
    ]
    if item.worth_telling:
        item.kind = "changes" if item.after_scan else "problem"
        notices.append(notices.notices_path(store_path.parent.parent, engagement_id), item)
    return result
