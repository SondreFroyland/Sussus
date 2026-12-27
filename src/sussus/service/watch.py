"""Compare what is stored with the vulnerability data of now (docs/new-cves.md).

Nothing is sent to any target: this reads two local databases, so there is no confirmation,
no scope check and no audit record, as for ``sussus report``.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path

from sussus.engagement.models import LoadedEngagement
from sussus.store.db import EngagementStore
from sussus.vulndb.db import VulnDb
from sussus.watch.compare import Comparison, compare, keep


class WatchError(Exception):
    """Why an engagement was not compared, for the operator."""


def window_closed(loaded: LoadedEngagement, now: datetime) -> bool:
    """A client's data is not used after the assignment (docs/new-cves.md section 8). Your
    own systems' window says when they may be contacted, and nothing is contacted here."""
    info = loaded.engagement.info
    return info.basis == "agreement" and info.window.state(now) == "ended"


def watch(
    loaded: LoadedEngagement, store_path: Path, vulndb_path: Path, now: datetime
) -> Comparison:
    """Compare one engagement, and remember what was told."""
    info = loaded.engagement.info
    if window_closed(loaded, now):
        raise WatchError(
            f"the window of {info.id} closed on {info.window.end.date().isoformat()}: a client's"
            " data is not compared after that"
        )
    if not store_path.is_file():
        raise WatchError(f"no scans for engagement {info.id} in {store_path}")
    if not vulndb_path.is_file():
        raise WatchError(f"no vulnerability database at {vulndb_path}; run: sussus db sync")
    try:
        store = EngagementStore(store_path)
        try:
            with VulnDb(vulndb_path, read_only=True) as db:
                result = compare(store, db, now, engagement_id=info.id)
            keep(store, result)
        finally:
            store.close()
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise WatchError(f"cannot compare {info.id}: {exc}") from exc
    return result
