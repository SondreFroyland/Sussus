"""``sussus db sync``: run the source adapters one after another.

Sources are independent: one that fails keeps its previous data and does not
stop the others. Small sources run first, so a first sync has exploitation
data (KEV, EPSS) long before the two large downloads finish.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sussus.net.sync_client import SyncClient, SyncHttpError
from sussus.vulndb.db import VulnDb
from sussus.vulndb.source import Source, SourceError, SyncResult

SOURCE_ORDER = (
    "kev",
    "epss",
    "eol",
    "osv",
    "alpine",
    "debian",
    "ubuntu",
    "redhat",
    "rocky",
    "almalinux",
    "suse",
    "msrc",
    "cvelist",
    "nvd",
)
# Whose records are about packages, and nothing else.
DISTRIBUTIONS = frozenset({"alpine", "debian", "ubuntu", "redhat", "rocky", "almalinux", "suse"})
# Older than this and a scan warns that the vulnerability data is stale.
STALE_AFTER = timedelta(days=7)


@dataclass(frozen=True, slots=True)
class SyncFailure:
    source: str
    error: str


def default_sources(nvd_api_key: str | None) -> dict[str, Source]:
    # Imported here so that `sussus scan` never loads the adapters.
    from sussus.vulndb.sources.cvelist import CveListSource
    from sussus.vulndb.sources.distro import (
        AlmaSource,
        AlpineSource,
        DebianSource,
        RedHatSource,
        RockySource,
        SuseSource,
        UbuntuSource,
    )
    from sussus.vulndb.sources.eol import EolSource
    from sussus.vulndb.sources.epss import EpssSource
    from sussus.vulndb.sources.kev import KevSource
    from sussus.vulndb.sources.msrc import MsrcSource
    from sussus.vulndb.sources.nvd import NvdSource
    from sussus.vulndb.sources.osv import OsvSource

    sources: list[Source] = [
        KevSource(),
        EpssSource(),
        EolSource(),
        OsvSource(),
        AlpineSource(),
        DebianSource(),
        UbuntuSource(),
        RedHatSource(),
        RockySource(),
        AlmaSource(),
        SuseSource(),
        MsrcSource(),
        CveListSource(),
        NvdSource(api_key=nvd_api_key),
    ]
    return {source.name: source for source in sources}


def _prefixed(progress: Callable[[str], None], name: str) -> Callable[[str], None]:
    def report(line: str) -> None:
        progress(f"[{name}] {line}")

    return report


def run_sync(
    db: VulnDb,
    client: SyncClient,
    cache_dir: Path,
    sources: Mapping[str, Source],
    names: Sequence[str],
    progress: Callable[[str], None],
) -> list[SyncResult | SyncFailure]:
    outcomes: list[SyncResult | SyncFailure] = []
    for name in names:
        source = sources[name]
        source_cache = cache_dir / name
        source_cache.mkdir(parents=True, exist_ok=True)
        progress(f"[{name}] syncing")
        try:
            result = source.sync(client, db, source_cache, _prefixed(progress, name))
        except (SourceError, SyncHttpError, OSError, sqlite3.Error, ValueError) as exc:
            # The adapter's transaction was rolled back: the old data is intact.
            outcomes.append(SyncFailure(name, f"{type(exc).__name__}: {exc}"[:500]))
            progress(f"[{name}] FAILED, previous data kept: {exc}"[:500])
            continue
        outcomes.append(result)
        progress(
            f"[{name}] {'updated' if result.changed else 'no change'}: "
            f"{result.records} record(s). {result.detail}".rstrip()
        )
    return outcomes


def outdated_text(sources: Collection[str]) -> str:
    """What it means that ``sources`` were read by an older version of Sussus."""
    was, them = ("was", "it") if len(sources) == 1 else ("were", "them")
    return (
        f"{' and '.join(sources)} {was} read by an older version of Sussus. Run: sussus db sync "
        f"(it reads {them} again in full, once). Until then servers such as PostgreSQL, MySQL and "
        "nginx are compared as before, with known flaws missing and some false ones"
    )


def stale_sources(db: VulnDb, now: datetime | None = None) -> list[str]:
    """Sources never synced, or last synced more than ``STALE_AFTER`` ago."""
    moment = now or datetime.now(UTC)
    states = {state.source: state for state in db.all_sync_states()}
    stale = []
    for name in SOURCE_ORDER:
        state = states.get(name)
        if state is None or not state.last_success:
            stale.append(f"{name} (never synced)")
        elif moment - datetime.fromisoformat(state.last_success) > STALE_AFTER:
            stale.append(f"{name} (last synced {state.last_success[:10]})")
    return stale
