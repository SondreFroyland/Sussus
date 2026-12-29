"""What a scheduled run tells the operator, and where (docs/scheduled-scans.md section 5).

Notices stay on this machine (ARCHITECTURE rule 6): a line in
``<data dir>/<engagement>/notices.jsonl`` (0600), shown by ``sussus notices``, and a
desktop notification that names counts only. Nothing is sent anywhere else.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Mapping, Set
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sussus.discovery.models import Host
from sussus.findings.models import Finding, Severity
from sussus.matching.program_findings import exploited_ones_are_possible
from sussus.schedule.model import WARN_BEFORE_EXPIRY
from sussus.store.db import TriageRecord, decision_on
from sussus.watch.steps import PROGRAM_FLAWS, Step, thing, told_step, updates_itself

_RANK = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
    Severity.UNRATED: 0,
}
MAX_LISTED = 50


@dataclass(frozen=True, slots=True)
class Urgency:
    """The steps (``watch/steps.py``) that were told before a scan, and by it. Findings are
    named by their ``thing``."""

    before: Mapping[str, Mapping[str, Step]] = field(default_factory=dict)
    now: Mapping[str, Mapping[str, Step]] = field(default_factory=dict)
    compared: Set[str] = frozenset()  # findings that ``sussus watch`` told about
    decided: Set[str] = frozenset()  # findings that the host's package list decides
    kept: Set[str] = frozenset()  # findings of which it is known what was told
    # By finding id: the host's names where a finding is new that was told at others.
    new_at: Mapping[str, str] = field(default_factory=dict)
    # Finding ids: new, or more urgent, only because Sussus itself compares in a new way.
    compared_anew: Set[str] = frozenset()

    def worse(self, what: str) -> dict[str, Step]:
        """The vulnerabilities that nobody told about, or only at a lower step."""
        told = self.before.get(what, {})
        return {
            cve: step
            for cve, step in self.now.get(what, {}).items()
            if step > told_step(what, told, cve)
        }


def at_least(severity: Severity, floor: Severity) -> bool:
    """Unrated findings count as Medium: a version that could not be compared is
    worth a look."""
    rank = _RANK[severity] if severity != Severity.UNRATED else _RANK[Severity.MEDIUM]
    return rank >= _RANK[floor]


@dataclass(slots=True)
class Notice:
    """One run's notice. ``kind``: ``changes``, ``problem`` (failed, refused,
    incomplete or soon expiring) or ``quiet`` (nothing to say: not written)."""

    at: datetime
    engagement_id: str
    schedule: str
    kind: str = "quiet"
    scan_id: str | None = None
    previous_scan: str | None = None
    previous_at: str | None = None  # when that run started
    status: str = ""
    new_findings: list[dict[str, Any]] = field(default_factory=list)
    # New ones that are there because Sussus itself compares in a new way: a number, because
    # nothing on the hosts has changed. The report lists them. Those that are exploited are
    # among ``new_findings``.
    compared_anew: int = 0
    # Known findings that are more urgent than they were: a vulnerability that is exploited
    # now, or a package that got another one (docs/new-cves.md section 5).
    worse_findings: list[dict[str, Any]] = field(default_factory=list)
    # What became known after the scans: one row per program (``watch/text.py``).
    after_scan: list[dict[str, Any]] = field(default_factory=list)
    after_scan_counts: str = ""
    new_services: list[str] = field(default_factory=list)
    new_hosts: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    report: str | None = None
    audit_head: tuple[int, str] | None = None

    @property
    def worth_telling(self) -> bool:
        return bool(
            self.new_findings
            or self.compared_anew
            or self.worse_findings
            or self.after_scan
            or self.new_services
            or self.new_hosts
            or self.problems
        )

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for finding in self.new_findings:
            out[finding["severity"]] = out.get(finding["severity"], 0) + 1
        return out

    def headline(self) -> str:
        """Counts only, no host, title or CVE: what a desktop notification shows."""
        parts = []
        if self.new_findings:
            counts = self.counts()
            by = ", ".join(f"{counts[s.value]} {s.value}" for s in Severity if counts.get(s.value))
            parts.append(f"{len(self.new_findings)} new finding(s) ({by})")
        if self.compared_anew:
            parts.append(
                f"{self.compared_anew} finding(s) from a new way of comparing: the versions are "
                "the same as before"
            )
        if self.worse_findings:
            parts.append(f"{len(self.worse_findings)} known finding(s) more urgent")
        if self.after_scan:
            parts.append(self.after_scan_counts)
        if self.new_hosts:
            parts.append(f"{len(self.new_hosts)} new host(s)")
        if self.new_services:
            parts.append(f"{len(self.new_services)} new open port(s)")
        if self.problems:
            parts.append(f"{len(self.problems)} problem(s)")
        return "; ".join(parts) or "no changes"

    def record(self) -> dict[str, Any]:
        return {
            "at": self.at.isoformat(timespec="seconds"),
            "engagement_id": self.engagement_id,
            "schedule": self.schedule,
            "kind": self.kind,
            "scan_id": self.scan_id,
            "previous_scan": self.previous_scan,
            "previous_at": self.previous_at,
            "status": self.status,
            "headline": self.headline(),
            "new_findings": self.new_findings[:MAX_LISTED],
            "compared_anew": self.compared_anew,
            "worse_findings": self.worse_findings[:MAX_LISTED],
            "after_scan": self.after_scan[:MAX_LISTED],
            "new_hosts": self.new_hosts[:MAX_LISTED],
            "new_services": self.new_services[:MAX_LISTED],
            "problems": self.problems,
            "report": self.report,
            "audit_head": None if self.audit_head is None else list(self.audit_head),
        }


def changes(
    notice: Notice,
    news: Iterable[Finding],
    old_hosts: Iterable[Host],
    new_hosts: Iterable[Host],
    triage: Mapping[str, TriageRecord],
    floor: Severity,
    urgency: Urgency | None = None,
    known: Iterable[Finding] = (),
    names: Mapping[str, str] | None = None,
) -> None:
    """Fill the notice with what is new since the previous run of the same schedule. (The
    first run of a schedule has none: nothing is "new" yet.) ``known``: the scan's other
    findings, which are told only when one is more urgent than it was. What a run holds back
    is in neither. ``names``: the host's name that a finding is new at, by finding id."""
    urgency, names = urgency or Urgency(), names or {}
    for finding, new in [*((f, True) for f in news), *((f, False) for f in known)]:
        what = thing(finding)
        if what in urgency.decided:
            continue
        worse = urgency.worse(what)
        decision = decision_on(finding, triage)
        if decision is not None:
            # As ``sussus watch`` does (docs/new-cves.md section 3): only what was accepted
            # and is exploited now.
            worse = {c: s for c, s in worse.items() if s is Step.EXPLOITED}
            if decision.state != "accepted_risk" or not worse:
                continue
        place = finding.host if finding.port is None else f"{finding.host}:{finding.port}"
        where = finding.location or f"{place}{finding.only_at}"
        name = urgency.new_at.get(finding.id) or names.get(finding.id)
        row = {
            "id": finding.id,
            "severity": finding.severity.value,
            "title": finding.title,
            "where": f"{where} ({name})" if name and not where.endswith(f"({name})") else where,
        }
        exploited = [cve for cve, step in worse.items() if step is Step.EXPLOITED]
        # A program's finding can have flaws that are sure beside these.
        unsure = exploited_ones_are_possible(finding)
        maybe = [cve for cve in exploited if unsure or cve not in finding.cve]
        if maybe and finding.plugin_id in PROGRAM_FLAWS:
            row["title"] += f"; possible, and used in attacks: {', '.join(maybe)}"
        urgent = bool(exploited) or (
            at_least(finding.severity, floor) and not updates_itself(finding)
        )
        if new and decision is None:
            # The id of a program finding names its exploited flaws: an update that removes one
            # of them makes a new finding of flaws that were told.
            again = finding.plugin_id in PROGRAM_FLAWS and bool(urgency.before.get(what))
            told = not worse and (what in urgency.compared or again)
            if urgent and not told:
                # One that was told since and is more urgent now has its name: here is the
                # only place that says so.
                anew = finding.id in urgency.compared_anew and what not in urgency.compared
                if anew and not (finding.kev or exploited):
                    notice.compared_anew += 1
                else:
                    notice.new_findings.append(row)
        elif worse and what in urgency.kept and urgent:
            if finding.id in urgency.compared_anew and not exploited:
                notice.compared_anew += 1
                continue
            cves = exploited or [cve for cve in worse if cve]
            notice.worse_findings.append(row | {"exploited": bool(exploited), "cves": cves})
    before = {h.address: {(s.proto, s.port) for s in h.services} for h in old_hosts}
    for host in new_hosts:
        if host.address not in before:
            if host.services:
                notice.new_hosts.append(host.address)
            continue
        for service in host.services:
            if (service.proto, service.port) not in before[host.address]:
                notice.new_services.append(f"{host.address} {service.port}/{service.proto}")
    if notice.worth_telling:
        notice.kind = "changes"


def housekeeping(
    notice: Notice,
    *,
    now: datetime,
    expires: datetime,
    stale: list[str],
    incomplete: list[str],
    status: str,
    no_login: Mapping[str, str] | None = None,
    unfinished: int = 0,
) -> None:
    """Problems worth a notice even when nothing changed. ``incomplete``: hosts whose port
    scan, checks or web application tests did not finish. ``no_login``: hosts the scan was to
    log in to and did not read to the end, with the reason.
    ``unfinished``: runs since the previous one that ended before their notice."""
    if unfinished:
        problem = f"{unfinished} earlier run(s) did not finish"
        if notice.previous_scan is None:
            problem += ": no run to compare with, so nothing is told as new. Read the report"
        notice.problems.append(problem)
    if status and status != "completed":
        notice.problems.append(f"the scan ended as '{status}'")
    if incomplete:
        notice.problems.append(
            f"{len(incomplete)} host(s) not scanned to the end: " + ", ".join(incomplete[:10])
        )
    if no_login:
        hosts = [f"{host} ({why.replace('_', ' ')})" for host, why in sorted(no_login.items())]
        more = len(hosts) - 10
        notice.problems.append(
            f"no complete SSH login on {len(hosts)} host(s): "
            + ", ".join(hosts[:10])
            + (f" and {more} more" if more > 0 else "")
        )
    if expires - now <= WARN_BEFORE_EXPIRY:
        days = max(0, (expires - now) // timedelta(days=1))
        notice.problems.append(
            f"the schedule expires in {days} day(s) ({expires.date().isoformat()}): confirm it "
            "again with sussus schedule add"
        )
    if stale:
        notice.problems.append(
            "the vulnerability database is older than a week or incomplete: run sussus db sync"
        )
    if notice.problems and notice.kind == "quiet":
        notice.kind = "problem"


def notices_path(data_dir: Path, engagement_id: str) -> Path:
    return data_dir / engagement_id / "notices.jsonl"


def append(path: Path, notice: Notice) -> None:
    """Append one line (0600; the file holds target data)."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    line = json.dumps(notice.record(), ensure_ascii=False).encode("utf-8", "replace") + b"\n"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "ab+") as out:
        if out.seek(0, os.SEEK_END):
            out.seek(-1, os.SEEK_END)
            if out.read(1) != b"\n":  # a full disk or a power cut left a line without its end
                line = b"\n" + line
        out.write(line)


def read(path: Path) -> list[dict[str, Any]]:
    """Every notice, oldest first; unreadable lines are skipped. ``OSError``: there are
    notices, and they cannot be read."""
    out: list[dict[str, Any]] = []
    try:
        text = path.read_bytes().decode("utf-8", "replace")
    except FileNotFoundError:
        return out
    for line in text.split("\n"):
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            out.append(item)
    return out
