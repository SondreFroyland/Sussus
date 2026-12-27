"""What became known about a scan's hosts after the scan (docs/new-cves.md section 6).

``sussus watch`` compares a stored scan with newer vulnerability data and stores what it
finds beside the scan. The scan's own findings are never changed: a report still says what
the scan saw, and this apart from it, with the date.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from sussus.findings.models import Confidence, Finding, Severity
from sussus.store.db import EngagementStore, TriageRecord, decision_on
from sussus.watch.compare import Found, from_data, when
from sussus.watch.steps import Doubt, Step

# The host is probably not what the scan saw any more.
_PASSED = frozenset({Doubt.SELF_UPDATING, Doubt.NOT_SEEN})


@dataclass(frozen=True, slots=True)
class SinceScan:
    """One scan, as the newest comparison left it."""

    compared_at: datetime
    found: tuple[Found, ...] = ()
    days: dict[str, datetime] = field(default_factory=dict)  # finding -> when it was found

    def on(self, host: str) -> list[Found]:
        return [one for one in self.found if one.finding.host == host]

    def counted(self, scanned: list[Finding]) -> list[Finding]:
        """The scan's findings with what is known now, for the host's assessment."""
        findings = {f.id: f for f in scanned}
        for one in self.found:
            if (later := self.as_counted(one)) is not None:
                findings[later.id] = later
        return list(findings.values())

    @staticmethod
    def as_counted(one: Found) -> Finding | None:
        """How a finding made after the scan counts; None: it does not.

        A machine that installs its updates itself has probably done so by now, and what a
        newer scan did not see is probably gone. Such a finding counts only when it is
        exploited, and then as possible."""
        if not all(told.item.doubt in _PASSED for told in one.told):
            return one.finding
        if one.step is not Step.EXPLOITED:
            return None
        return one.finding.model_copy(update={"confidence": Confidence.POSSIBLE})

    def notable(self, host: str) -> int:
        """How many of them weigh in the host's assessment."""
        counted = [f for one in self.on(host) if (f := self.as_counted(one)) is not None]
        low = (Severity.LOW, Severity.INFO)
        return sum(f.kev or f.severity not in low for f in counted)


def since_scan(
    store: EngagementStore, scan_id: str, decisions: dict[str, TriageRecord]
) -> SinceScan | None:
    """None: the scan's data has not been compared after the scan."""
    rows = store.watch_findings(scan_id)
    dates = [moment for row in rows if (moment := when(row.updated_at)) is not None]
    last = store.last_watch_run()
    if last is not None and scan_id in _scans(last[1]) and (at := when(last[0])) is not None:
        dates.append(at)
    if not dates:
        return None
    found = []
    days = {}
    for row in rows:
        one = _undecided(from_data(scan_id, row.data), decisions)
        if one is not None:
            found.append(one)
            days[one.finding.id] = when(row.found_at) or max(dates)
    return SinceScan(max(dates), tuple(found), days)


def _scans(run: dict[str, Any]) -> dict[str, Any]:
    scans = run.get("scans")
    return scans if isinstance(scans, dict) else {}


def _undecided(one: Found, decisions: dict[str, TriageRecord]) -> Found | None:
    """A false positive is left out. Of an accepted risk only what has been exploited since
    it was accepted is new."""
    decision = decision_on(one.finding, decisions)
    if decision is None:
        return one
    accepted = when(decision.decided_at)
    if decision.state != "accepted_risk" or accepted is None:
        return None
    told = tuple(
        told
        for told in one.told
        if told.in_kev_since is not None and told.in_kev_since >= accepted.date()
    )
    return replace(one, told=told) if told else None
