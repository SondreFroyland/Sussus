"""What a data-source adapter looks like to ``sussus db sync``.

An adapter downloads a whole public dataset (never anything derived from a
scan), normalises it and writes it in one transaction together with its sync
state, so a failed sync leaves the previous data intact.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from sussus.net.sync_client import SyncClient
from sussus.vulndb.db import VulnDb


class SourceError(Exception):
    """A source could not be synced. The previous data stays in place."""


@dataclass(frozen=True, slots=True)
class SyncResult:
    source: str
    changed: bool  # False when the source had nothing new
    records: int  # rows written in this run
    detail: str = ""  # one line for the operator, e.g. the data date


class Source(Protocol):
    name: str  # key in ``source_sync`` and on the command line
    attribution: str  # the notice the source's terms ask for, shown in reports

    def sync(
        self,
        client: SyncClient,
        db: VulnDb,
        cache_dir: Path,
        progress: Callable[[str], None],
    ) -> SyncResult:
        """Bring ``db`` up to date for this source.

        ``cache_dir`` is this source's own directory for downloaded files
        (resumable downloads, raw copies). ``progress`` takes short status
        lines. Raise :class:`SourceError` for anything the operator must see.
        """
        ...
