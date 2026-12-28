"""What became known about a scan's hosts after the scan (docs/new-cves.md section 6).

``sussus watch`` compares a stored scan with newer vulnerability data and stores what it
finds beside the scan. The scan's own findings are never changed: a report still says what
the scan saw, and this apart from it, with the date.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime

from sussus.findings.models import Confidence, Finding
from sussus.store.db import EngagementStore, TriageRecord, decision_on
from sussus.watch.compare import Found, from_data, when
from sussus.watch.steps import Doubt, Step, thing

# The host is probably not what the scan saw any more.
_PASSED = frozenset({Doubt.SELF_UPDATING, Doubt.NOT_SEEN})
_FIRMNESS = {Confidence.POSSIBLE: 0, Confidence.PROBABLE: 1, Confidence.CONFIRMED: 2}


@dataclass(frozen=True, slots=True)
class OlderScan:
    scan_id: str
    started: datetime
    found: tuple[Found, ...]


@dataclass(frozen=True, slots=True)
class SinceScan:
    """One scan, as the newest comparison left it."""

    compared_at: datetime
    found: tuple[Found, ...] = ()
    # Those the operator has accepted since: still weaknesses, as in the scan's findings.
    accepted: tuple[tuple[Found, TriageRecord], ...] = ()
    # Hosts that a newer scan has read: what became known after that stands with that scan.
    newer: tuple[str, ...] = ()
    # What stands with an older scan, because this one did not ask there.
    older: tuple[OlderScan, ...] = ()
    # Those the operator has called false positives: not weaknesses, but the checks they come
    # from did answer (``matching/windows_gaps.py``).
    dismissed: tuple[Finding, ...] = ()

    def later(self) -> list[Finding]:
        """What was found after the scan, as it counts in a host's assessment."""
        every = (*self.found, *(one for one, _ in self.accepted))
        return [f for one in every if (f := as_counted(one)) is not None]


def counted(scanned: Iterable[Finding], later: Iterable[Finding]) -> list[Finding]:
    """The scan's findings with what is known now. A package has one finding, which can be a
    confirmed one of the scan and a possible one afterwards: then both count. The updates a
    Windows host lacks are one finding too, which can have got another id since."""
    now = {thing(f): f for f in later}
    kept = [
        f
        for f in scanned
        if (newer := now.get(thing(f))) is None
        or _FIRMNESS[newer.confidence] < _FIRMNESS[f.confidence]
        or (f.kev and not newer.kev)
    ]
    return [*kept, *now.values()]


def as_counted(one: Found) -> Finding | None:
    """How a finding made after the scan counts; None: it does not.

    A machine that installs its updates itself has probably done so by now: its finding
    counts only when it is exploited, and then as possible. A Windows host says nothing of
    that, so an update that came out after the login always counts as possible, and makes no
    sure finding beside it an exploited one: all the updates a host lacks are one finding.
    What a newer scan did not see is never more than listed, and does not count."""
    doubts = {told.item.doubt for told in one.told}
    sure = [told.item for told in one.told if told.item.doubt not in {*_PASSED, Doubt.LATER_UPDATE}]
    if Doubt.LATER_UPDATE in doubts:
        step = max((item.step for item in sure), default=Step.NONE)
        if step is Step.SERIOUS:
            return one.finding.model_copy(update={"kev": False})
        if step is not Step.EXPLOITED:
            return one.finding.model_copy(update={"confidence": Confidence.POSSIBLE})
    if sure:
        return one.finding
    if one.step is not Step.EXPLOITED:
        return None
    return one.finding.model_copy(update={"confidence": Confidence.POSSIBLE})


def since_scan(
    store: EngagementStore, scan_id: str, decisions: dict[str, TriageRecord]
) -> SinceScan | None:
    """None: the scan's data has not been compared after the scan."""
    rows = store.watch_findings(scan_id)
    texts = [store.watched_scans().get(scan_id), *(row.updated_at for row in rows)]
    dates = [moment for text in texts if (moment := when(text)) is not None]
    if not dates:
        return None
    found, accepted, dismissed = [], [], []
    for row in rows:
        one = from_data(scan_id, row.data)
        decision = decision_on(one.finding, decisions)
        if (still := one if decision is None else _undecided(one, decision)) is not None:
            found.append(still)
        elif decision is not None and decision.state == "accepted_risk":
            accepted.append((one, decision))
        else:
            dismissed.append(one.finding)
    return SinceScan(
        max(dates),
        tuple(found),
        tuple(accepted),
        _read_again(store, scan_id),
        _with_older(store, scan_id, decisions),
        tuple(dismissed),
    )


def _undecided(one: Found, decision: TriageRecord) -> Found | None:
    """What a decision does not hold back, by the comparison's own rule (``_still_told`` in
    watch/compare.py): an accepted risk that was exploited after the decision."""
    decided = when(decision.decided_at)
    if decision.state != "accepted_risk" or decided is None:
        return None
    exploited = (told for told in one.told if told.item.step is Step.EXPLOITED)
    told = tuple(one for one in exploited if one.at > decided)
    return replace(one, told=told) if told else None


def _with_older(
    store: EngagementStore, scan_id: str, decisions: dict[str, TriageRecord]
) -> tuple[OlderScan, ...]:
    scan, last = store.get_scan(scan_id), store.last_watch_run()
    if scan is None or last is None:
        return ()
    hosts = {host.address for host in store.hosts(scan_id)}
    out = []
    for older in store.scans(scan.engagement_id):
        if older.id == scan_id:
            break
        # Not those that a newer scan closed: the last comparison did not renew them.
        rows = (row for row in store.watch_findings(older.id) if row.updated_at == last[0])
        some = [
            one
            for one in (from_data(older.id, row.data) for row in rows)
            if one.finding.host in hosts and decision_on(one.finding, decisions) is None
        ]
        started = when(older.started_at)
        if some and started is not None:
            out.append(OlderScan(older.id, started, tuple(some)))
    return tuple(out)


def _read_again(store: EngagementStore, scan_id: str) -> tuple[str, ...]:
    scan = store.get_scan(scan_id)
    if scan is None:
        return ()
    hosts = {host.address for host in store.hosts(scan_id)}
    ids = [one.id for one in store.scans(scan.engagement_id)]
    again: set[str] = set()
    for newer in reversed(ids[ids.index(scan_id) + 1 :]):
        if again == hosts:
            break
        if "vulndb" in store.scan_info(newer):  # it was finished
            again |= hosts & {host.address for host in store.hosts(newer)}
    return tuple(sorted(again))
