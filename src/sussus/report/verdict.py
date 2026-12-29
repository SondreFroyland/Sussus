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
from sussus.engagement.ssh import single_address
from sussus.engagement.web import WebLimits, WebPlan
from sussus.findings.models import CheckRun, Finding
from sussus.findings.verdict import Assessment, Level, Reason, StageGap, assess, weighed
from sussus.matching.windows_gaps import windows_gaps
from sussus.report.diff import gaps_of
from sussus.report.since import SinceScan, counted, since_scan
from sussus.scope.addresses import normalize_ip
from sussus.scope.targets import HostnameTarget, parse_target
from sussus.ssh.inventory import LOGGED_IN, SshGap, ssh_gaps
from sussus.store.db import EngagementStore, TaskRecord, TriageRecord, VerdictRecord, decision_on
from sussus.web.stage import crawl_targets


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
        if (record := decision_on(f, triage)) is None or record.state != "false_positive"
    ]


def scan_stage_gaps(
    tasks: list[TaskRecord],
    hosts: list[Host],
    info: dict[str, Any],
    ssh_records: list[dict[str, Any]],
    *,
    completed: bool,
) -> list[StageGap]:
    """Checks and web applications the scan did not finish, by host.

    The queue (``tasks`` of ``scan.runner.STAGE_CHECKS`` and ``STAGE_WEB``) says how each
    ended. The runner fills it stage by stage, after the port scan, so a scan that never
    completed may have died before that: what it was to do then comes from ``info`` (the
    store's ``scan_info``, written when the scan starts) and the hosts found. A
    ``completed`` scan has queued everything.

    With the checks turned off, a host with open services is a gap unless an SSH login
    looked at it from the inside: otherwise nothing tested it, and "most likely not
    vulnerable" would rest on version numbers alone. A login whose packages were then
    compared with nothing is a gap of its own (``ssh_gaps``). A scan made before
    ``scan_info`` does not say whether it had checks, so only its queue counts."""
    checks = {task.target: task for task in tasks if task.stage == "checks"}
    enabled = info.get("checks_enabled")
    logged_in = {r.get("host") for r in ssh_records if r.get("status") == LOGGED_IN}
    gaps: list[StageGap] = []
    for host in hosts:
        if not host.services:
            continue  # nothing for a check to test
        task = checks.get(host.address)
        if task is not None:
            if task.status != "done":
                gaps.append(StageGap((host.address,), "checks_incomplete", _task_reason(task)))
        elif enabled is False:
            if host.address not in logged_in:
                gaps.append(StageGap((host.address,), "checks_off"))
        elif enabled and not completed:
            gaps.append(StageGap((host.address,), "checks_incomplete", "pending"))

    resolved = info.get("resolved_names") or {}  # an older scan's host has one name

    def web_gap(name: str, reason: str, label: str) -> StageGap:
        at = {name, *resolved.get(name, ())}
        found = tuple(h.address for h in hosts if h.address in at or name in h.hostnames)
        return StageGap(found, "web_incomplete", reason, label)

    web = {
        task.key: web_gap(task.target, _task_reason(task), task.key)
        for task in tasks
        if task.stage == "web" and task.status != "done"
    }
    if not completed and info.get("web"):
        queued = {task.key for task in tasks if task.stage == "web"}
        for target in crawl_targets(WebPlan.load(info["web"]), WebLimits(), hosts):
            if target.label not in queued:
                web[target.label] = web_gap(target.origin.host, "pending", target.label)
    return gaps + [web[label] for label in sorted(web)]


def _task_reason(task: TaskRecord) -> str:
    # Of a failure only the error's type: its message can quote what a target sent.
    # The report's list of unfinished tasks has all of it.
    detail = task.detail.partition(":")[0] if task.status == "failed" else task.detail
    return f"{task.status}: {detail}" if detail else task.status


def had_no_database(info: dict[str, Any]) -> bool:
    """The scan had no vulnerability database. ``info`` (the store's ``scan_info``) says
    so with ``vulndb: null``; without the key the matching never ran, or did not finish."""
    return "vulndb" in info and info["vulndb"] is None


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
    host the scan has no result for is a gap of its own. Of a network or range only
    the addresses that discovery found up count, since most are normally unused.

    ``resolved_names`` in ``info`` has every name's addresses. A scan from before it was
    stored (2026-12-26) kept one name per host: a listed name that left no trace there may
    be another name of a scanned host, so nothing is said about it."""
    listed = {task.target for task in tasks if task.stage == "ssh"}
    missing: list[str] = []
    plan = (info.get("ssh") or {}).get("plan") or {}
    resolved = info.get("resolved_names")
    scanned = {host.address for host in hosts}
    # Only a host that is up gets a port scan; without discovery that says nothing.
    up = {task.target for task in tasks if task.stage == "ports"}
    known = {a: normalize_ip(a) for a in (scanned if info.get("skip_discovery") else scanned | up)}
    for raw in (raw for entry in plan.get("targets") or [] for raw in entry["hosts"]):
        target = parse_target(raw)
        if isinstance(target, HostnameTarget):
            name = target.name
            at = {task.target for task in tasks if task.stage == "discovery" and task.key == name}
            at.update((resolved or {}).get(name, ()))
            found = {h.address for h in hosts if h.address in at or name in h.hostnames}
            listed |= found
            if found:
                # Each address may be a machine of its own. One of the other IP version is
                # normally a machine already found, on a network the scan cannot reach.
                versions = {known[a].version for a in found}
                rest = [a for a in at - found if a in up or normalize_ip(a).version in versions]
                missing += [f"{raw} ({a})" for a in rest]
            elif at or resolved is not None or not hosts:
                missing.append(raw)
            continue
        found = {address for address, ip in known.items() if target.contains(ip)}
        listed |= found & scanned
        if single_address(target) is None:
            missing += found - scanned
        elif not found & scanned:
            missing.append(raw)
    return ssh_gaps(records, listed, missing, no_database=had_no_database(info))


def counted_runs(runs: list[CheckRun], info: dict[str, Any]) -> list[CheckRun]:
    """The check runs that say how well a host was looked at: not those of checks whose
    finding is a note and never decides the level. The report lists their gaps as well."""
    notes = {check["id"] for check in info.get("checks") or () if check.get("note_only")}
    return [run for run in runs if run.plugin_id not in notes]


def _by_host[T: (Finding, CheckRun)](items: Iterable[T]) -> dict[str, list[T]]:
    found: dict[str, list[T]] = {}
    for item in items:
        found.setdefault(item.host, []).append(item)
    return found


def assess_hosts(
    hosts: list[Host],
    findings: list[Finding],
    runs: list[CheckRun],
    stages: list[StageGap],
    ssh: list[SshGap],
    triage: dict[str, TriageRecord],
    overrides: dict[str, VerdictRecord],
    ssh_hosts: Iterable[dict[str, Any]] = (),
    since: SinceScan | None = None,
) -> list[HostVerdict]:
    """``ssh_hosts``: the scan's records of its logins, for what one of Windows left open.
    ``since``: what became known after the scan. It counts, and its number and date stand
    beside the other reasons (docs/new-cves.md section 6)."""
    later = [] if since is None else since.later()
    everything = _by_host([*findings, *later])
    now = _by_host(counted(open_findings(findings, triage), later))
    gaps = _by_host(gaps_of(runs))
    logins = {str(record.get("host")): record for record in ssh_hosts}
    rows = []
    for host in hosts:
        # Of all findings, also those set aside: a decision answers what a check could not.
        dismissed = () if since is None else since.dismissed
        address = host.address
        found = now.get(address, [])
        untold = windows_gaps(host, logins.get(address), everything.get(address, []), dismissed)
        assessment = assess(host, found, gaps.get(address, []), stages, ssh, untold)
        after = sum(any(f is one for one in later) for f in weighed(host, found))
        if since is not None and after:
            day = since.compared_at.date().isoformat()
            reason = Reason("since_scan", after, (day,))
            assessment = Assessment(assessment.level, (*assessment.reasons, reason))
        rows.append(HostVerdict(host, assessment, overrides.get(host.address)))
    return rows


def host_verdicts(store: EngagementStore, scan_id: str, today: date) -> list[HostVerdict]:
    """Every host of the scan, in address order, with its suggestion and override."""
    scan = store.get_scan(scan_id)
    hosts, tasks = store.hosts(scan_id), store.tasks(scan_id)
    info, ssh_hosts = store.scan_info(scan_id), store.ssh_hosts(scan_id)
    completed = scan is not None and scan.status == "completed"
    decisions = store.active_triage(today)
    return assess_hosts(
        hosts,
        store.findings(scan_id),
        counted_runs(store.check_runs(scan_id), info),
        scan_stage_gaps(tasks, hosts, info, ssh_hosts, completed=completed),
        scan_ssh_gaps(ssh_hosts, tasks, hosts, info),
        decisions,
        store.verdicts(scan_id),
        ssh_hosts,
        since_scan(store, scan_id, decisions),
    )
