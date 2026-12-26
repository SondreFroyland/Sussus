"""The per-host assessment of one scan: Sussus's suggestion and the operator's level.

Shared by ``sussus verdict``, the web UI and the report, so that all three
show the same thing.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Any

from sussus.discovery.models import Host
from sussus.engagement.ssh import single_address
from sussus.findings.models import CheckRun, Finding
from sussus.findings.verdict import Assessment, Level, assess
from sussus.scope.addresses import normalize_ip
from sussus.scope.targets import HostnameTarget, parse_target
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


def scan_ssh_gaps(
    records: list[dict[str, Any]],
    tasks: list[TaskRecord],
    hosts: list[Host],
    info: dict[str, Any],
) -> list[SshGap]:
    """The scan's SSH gaps. The hosts it was to log in to are those queued for the SSH
    stage (tasks of ``scan.runner.STAGE_SSH``) and those the SSH plan names.

    The plan (``info``, the store's ``scan_info``) is stored when the scan starts, the
    queue only after the checks: a scan that died before that has no queue. A listed
    name or single address that none of the hosts has is a gap of its own; a network
    or range is not, since most of its addresses are normally unused.

    A host carries one of the names that resolved to it; ``resolved_names`` in ``info``
    has them all. In a scan from before it was stored (2026-12-26), a listed name that
    left no trace may be another name of a scanned host, so nothing is said about it."""
    listed = {task.target for task in tasks if task.stage == "ssh"}
    unmatched: list[str] = []
    plan = (info.get("ssh") or {}).get("plan") or {}
    resolved = info.get("resolved_names")
    addresses = [(host.address, normalize_ip(host.address)) for host in hosts]
    for raw in (raw for entry in plan.get("targets") or [] for raw in entry["hosts"]):
        target = parse_target(raw)
        if isinstance(target, HostnameTarget):
            name = target.name
            at = {task.target for task in tasks if task.stage == "discovery" and task.key == name}
            at.update((resolved or {}).get(name, ()))
            found = [h.address for h in hosts if h.address in at or name in h.hostnames]
            single = resolved is not None or bool(at)
        else:
            found = [address for address, ip in addresses if target.contains(ip)]
            single = single_address(target) is not None
        listed.update(found)
        if single and not found:
            unmatched.append(raw)
    return ssh_gaps(records, listed, unmatched)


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
    hosts = store.hosts(scan_id)
    return assess_hosts(
        hosts,
        store.findings(scan_id),
        store.check_runs(scan_id),
        scan_ssh_gaps(
            store.ssh_hosts(scan_id), store.tasks(scan_id), hosts, store.scan_info(scan_id)
        ),
        store.active_triage(today),
        store.verdicts(scan_id),
    )
