"""Compare what is stored with the vulnerability data of now (docs/new-cves.md).

Nothing is sent to any target: this reads two local databases, so there is no confirmation,
no scope check and no audit record, as for ``sussus report``. What is new goes to the
engagement's list of notices, and stays on this machine.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import closing
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from sussus.engagement.models import LoadedEngagement, parse_engagement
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
    skipped: str = ""  # why it was not compared
    failed: bool = False  # and it should have been: a closed window is no failure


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
    try:
        if not _has_store(store_path):
            raise WatchError(f"no scans for engagement {info.id} in {store_path}")
        if not vulndb_path.is_file():
            raise WatchError(f"no vulnerability database at {vulndb_path}; run: sussus db sync")
        with closing(EngagementStore(store_path)) as store:
            return _compare(store, info.id, store_path, vulndb_path, now)
    except WatchError:
        raise
    except Exception as exc:
        raise WatchError(f"cannot compare {info.id}: {_in_a_line(exc)}") from exc


def _in_a_line(exc: Exception) -> str:
    """A store that a newer Sussus wrote can fail in any way, so the kind is named too."""
    text = " ".join(line.strip() for line in str(exc).splitlines()[:3])
    return f"{type(exc).__name__}: {text[:300]}"


def _has_store(path: Path) -> bool:
    """``OSError``: it cannot be told, because the folder is another user's."""
    try:
        path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return False
    return True


def watch_folder(
    data_dir: Path, vulndb_path: Path, now: datetime, *, code_changed_only: bool = False
) -> Iterator[Watched]:
    """Compare every engagement in the data folder, one after another.

    ``code_changed_only``: only where Sussus itself has changed since the last comparison.
    Done before new data is fetched, it keeps what a newer Sussus reads out of the old data
    apart from what is new in the data. What could not be compared is then left to the
    comparison after it."""
    try:
        folders = sorted(data_dir.iterdir())
    except OSError as exc:
        if not code_changed_only:
            yield Watched(str(data_dir), skipped=f"cannot read the folder: {exc}", failed=True)
        return
    any_store = False
    for folder in folders:
        name, skipped, failed = folder.name, "", True
        try:
            if not _has_store(folder / "engagement.sqlite"):
                continue
            any_store = True
            with closing(EngagementStore(folder / "engagement.sqlite")) as store:
                scans = store.scans()
                if not scans or (code_changed_only and not _code_changed(store)):
                    continue
                name = scans[-1].engagement_id
                failed = False
                if name != folder.name:
                    # Its news would be told twice, and in the original's list.
                    raise WatchError(
                        f"the folder {folder.name} is not named after it: a copy, or renamed"
                    )
                _refuse_closed(_as_scanned(store, scans[-1].id), now)
                failed = True
                result = _compare(
                    store,
                    name,
                    folder / "engagement.sqlite",
                    vulndb_path,
                    now,
                    old_data=code_changed_only,
                )
            yield Watched(name, result)
            continue
        except WatchError as exc:
            skipped = str(exc)
        except Exception as exc:  # another engagement's news must not be lost with this one
            any_store, skipped, failed = True, _in_a_line(exc), True
        if not code_changed_only:
            yield Watched(name, skipped=skipped, failed=failed)
    if not any_store and not code_changed_only:
        yield Watched(str(data_dir), skipped="there are no scans in this folder", failed=True)


def last_compared(store_path: Path) -> datetime | None:
    """When an engagement's scans were last compared with the vulnerability data."""
    try:
        if not _has_store(store_path):
            return None
        with closing(EngagementStore.read_only(store_path)) as store:
            last = store.last_watch_run()
        return None if last is None else datetime.fromisoformat(last[0])
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise WatchError(f"cannot read {store_path}: {exc}") from exc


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
    # A scan from before schema 9 does not say what matched it: older code did.
    infos = (store.scan_info(scan.id) for scan in store.scans())
    return any(info.get("vulndb") and info.get("matching") != fingerprint() for info in infos)


def _compare(
    store: EngagementStore,
    engagement_id: str,
    store_path: Path,
    vulndb_path: Path,
    now: datetime,
    *,
    old_data: bool = False,
) -> Comparison:
    """``old_data``: new data is about to be fetched, so nothing is said about its age, nor
    that a source must be read again."""
    path = notices.notices_path(store_path.parent.parent, engagement_id)
    with VulnDb(vulndb_path, read_only=True) as db:
        while True:
            last = store.last_watch_run()
            result = compare(store, db, now, engagement_id=engagement_id)
            with store.whole():
                if store.last_watch_run() != last:
                    continue  # another process has told some of it meanwhile
                before = {} if last is None else last[1]
                told_stale = before.get("stale") or []
                if old_data:
                    result.stale, result.outdated = [], []
                item = _notice(result, before, now, engagement_id)
                try:
                    # Before the comparison is marked as told: if the run is killed between
                    # the two it is told twice, never not at all.
                    if item.worth_telling:
                        notices.append(path, item)
                except OSError as exc:
                    result.unwritten = f"{path}: {exc.strerror or exc}"
                    return result
                keep(store, replace(result, stale=told_stale) if old_data else result)
                return result


def _notice(
    result: Comparison, before: Mapping[str, Any], now: datetime, engagement_id: str
) -> notices.Notice:
    item = notices.Notice(now, engagement_id, NOTICE_NAME)
    item.after_scan = text.rows(result.news)
    item.after_scan_counts = text.counted(text.lines(result.news))
    if (more := len(item.after_scan) - notices.MAX_LISTED) > 0:
        item.problems.append(f"{more} more line(s) than this list holds: sussus watch")
    # Said once, not every day.
    item.problems += [
        f"{host} was last seen {(now - at).days} days ago and is not compared any more"
        for host, at in result.too_old.items()
        if host not in (before.get("too_old") or {})
    ]
    item.problems += [
        f"old data from {source}: nothing new is then not known"
        for source in result.stale
        if source not in (before.get("stale") or [])
    ]
    if told := text.counted_first(result):
        item.problems.append(told)
    item.kind = "changes" if item.after_scan else "problem"
    return item
