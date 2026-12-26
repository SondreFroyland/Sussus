"""The per-host assessment of one scan: Sussus's suggestion and the operator's level.

Shared by ``sussus verdict``, the web UI and the report, so that all three
show the same thing.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Any

from sussus.discovery.models import Host
from sussus.findings.models import CheckRun, Finding
from sussus.findings.verdict import Assessment, Level, assess
from sussus.ssh.inventory import SshGap, ssh_gaps
from sussus.store.db import EngagementStore, TaskRecord, TriageRecord, VerdictRecord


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


def scan_ssh_gaps(records: list[dict[str, Any]], tasks: list[TaskRecord]) -> list[SshGap]:
    """The scan's SSH gaps, from its host records and the hosts queued for the SSH stage
    (tasks of ``scan.runner.STAGE_SSH``)."""
    return ssh_gaps(records, [task.target for task in tasks if task.stage == "ssh"])


def assess_hosts(
    hosts: list[Host],
    findings: list[Finding],
    runs: list[CheckRun],
    ssh: list[SshGap],
    triage: dict[str, TriageRecord],
    overrides: dict[str, VerdictRecord],
) -> list[HostVerdict]:
    counted = open_findings(findings, triage)
    return [
        HostVerdict(host, assess(host, counted, runs, ssh), overrides.get(host.address))
        for host in hosts
    ]


def host_verdicts(store: EngagementStore, scan_id: str, today: date) -> list[HostVerdict]:
    """Every host of the scan, in address order, with its suggestion and override."""
    return assess_hosts(
        store.hosts(scan_id),
        store.findings(scan_id),
        store.check_runs(scan_id),
        scan_ssh_gaps(store.ssh_hosts(scan_id), store.tasks(scan_id)),
        store.active_triage(today),
        store.verdicts(scan_id),
    )
