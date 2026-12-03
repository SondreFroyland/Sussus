"""Compare two scans of one engagement: new, closed, unchanged and not re-tested findings.

A finding missing from the newer scan is only *closed* when the newer scan
looked again and saw nothing. Everything else is *not re-tested*: a host that
was down, timed out or was not in the scan, a port outside the newer port list,
a check that did not run (needs Nmap under the connect engine, no answer,
plugin error, ``--no-checks``), or version matching without a vulnerability
database. Calling those "closed" would tell a customer a weakness is fixed
when nobody checked.

Coverage rules for a finding ``f`` of the older scan that the newer scan lacks,
applied in this order (the first that applies decides; reason codes in
brackets):

1. The newer scan has no check-run data (made before schema 2)
   -> not re-tested [``no_check_data``].
2. ``f.host`` is not among the newer scan's hosts -> not re-tested
   [``host_not_scanned``]. A host that went down is indistinguishable from a
   host that was not reached.
3. The host's scan was incomplete (``Host.complete`` is False)
   -> not re-tested [``host_incomplete``].
4. ``f.port`` is set and no longer among the host's services:
   - the newer scan certainly probed that port -> closed [``port_closed``].
     It did when its port list is explicit and contains the port, or when both
     scans used the same port list *and* the same engine (the older scan found
     the port, so it was on that list);
   - otherwise -> not re-tested [``port_not_in_scan``].
5. A check run for ``(f.host, f.proto, f.port, f.plugin_id)`` with status
   ``ran`` exists in the newer scan, and, when ``f.via`` is set, also one for
   ``f.via`` on the same service -> closed [``check_ran``].
6. Otherwise -> not re-tested [``check_not_run``]; ``detail`` carries the
   newer check run's status and detail when there is one (for example
   ``not_run: needs Nmap``).

Findings present in both scans are unchanged (``previous`` holds the older
copy so that a changed severity or evidence can be shown). Findings only in
the newer scan are new.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from sussus.discovery.models import Host
from sussus.findings.models import CheckRun, Finding
from sussus.store.db import EngagementStore, ScanRecord


class Change(StrEnum):
    NEW = "new"
    CLOSED = "closed"
    UNCHANGED = "unchanged"
    NOT_RETESTED = "not_retested"


@dataclass(frozen=True, slots=True)
class DiffEntry:
    change: Change
    # The newer scan's copy for new/unchanged, the older scan's for closed/not re-tested.
    finding: Finding
    reason: str = ""  # reason code for closed / not re-tested (see the module docstring)
    detail: str = ""
    previous: Finding | None = None  # unchanged: the older scan's copy


@dataclass(frozen=True, slots=True)
class ScanSnapshot:
    """Everything ``diff_scans`` needs about one scan, read from the store."""

    scan: ScanRecord
    info: dict[str, Any]
    hosts: list[Host]
    findings: list[Finding]
    check_runs: list[CheckRun]

    @classmethod
    def from_store(cls, store: EngagementStore, scan_id: str) -> ScanSnapshot:
        scan = store.get_scan(scan_id)
        if scan is None:
            raise KeyError(scan_id)
        return cls(
            scan=scan,
            info=store.scan_info(scan_id),
            hosts=store.hosts(scan_id),
            findings=store.findings(scan_id),
            check_runs=store.check_runs(scan_id),
        )


@dataclass(frozen=True, slots=True)
class DiffResult:
    old: ScanRecord
    new: ScanRecord
    entries: list[DiffEntry] = field(default_factory=list)

    def of(self, change: Change) -> list[DiffEntry]:
        return [entry for entry in self.entries if entry.change is change]


def diff_scans(old: ScanSnapshot, new: ScanSnapshot) -> DiffResult:
    """Compare ``old`` with ``new`` by stable finding id. Entries are sorted by
    change (new, closed, not re-tested, unchanged), then by priority."""
    raise NotImplementedError
