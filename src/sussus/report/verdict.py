"""The per-host assessment of one scan: Sussus's suggestion and the operator's level.

Shared by ``sussus verdict``, the web UI and the report, so that all three
show the same thing.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date
from typing import Any

from sussus.discovery.models import Host
from sussus.findings.models import CheckRun, Finding
from sussus.findings.verdict import Assessment, Level, assess
from sussus.matching.windows_gaps import windows_gaps
from sussus.store.db import EngagementStore, TriageRecord, VerdictRecord


@dataclass(frozen=True, slots=True)
class HostVerdict:
    host: Host
    suggested: Assessment
    override: VerdictRecord | None

    @property
    def level(self) -> Level:
        """The level that holds: the operator's when set, else the suggestion."""
        return self.override.level if self.override is not None else self.suggested.level

    def record(self) -> dict[str, object]:
        """JSON-native form, for the JSON report and the UI."""
        override = self.override
        return {
            "level": self.level,
            "suggested": self.suggested.record(),
            "override": None
            if override is None
            else {
                "level": override.level,
                "reason": override.reason,
                "operator": override.operator,
                "decided_at": override.decided_at,
            },
        }


def open_findings(findings: list[Finding], triage: dict[str, TriageRecord]) -> list[Finding]:
    """Findings that count: everything but those marked a false positive.

    An accepted risk is a real weakness the owner lives with, so it counts."""
    return [
        f
        for f in findings
        if (record := triage.get(f.id)) is None or record.state != "false_positive"
    ]


def assess_hosts(
    hosts: list[Host],
    findings: list[Finding],
    runs: list[CheckRun],
    triage: dict[str, TriageRecord],
    overrides: dict[str, VerdictRecord],
    ssh_hosts: Iterable[dict[str, Any]] = (),
) -> list[HostVerdict]:
    counted = open_findings(findings, triage)
    logins = {str(record.get("host")): record for record in ssh_hosts}
    verdicts = []
    for host in hosts:
        untold = windows_gaps(host, logins.get(host.address))
        suggested = assess(host, counted, runs, untold)
        verdicts.append(HostVerdict(host, suggested, overrides.get(host.address)))
    return verdicts


def host_verdicts(store: EngagementStore, scan_id: str, today: date) -> list[HostVerdict]:
    """Every host of the scan, in address order, with its suggestion and override."""
    return assess_hosts(
        store.hosts(scan_id),
        store.findings(scan_id),
        store.check_runs(scan_id),
        store.active_triage(today),
        store.verdicts(scan_id),
        store.ssh_hosts(scan_id),
    )
