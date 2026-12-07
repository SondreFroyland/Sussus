"""A scan started from the web UI, running in a background thread.

One scan runs at a time: the engagement's rate limits are per scan, so two
scans side by side would double the load on a target. Progress is read from
the engagement store (a separate read-only connection), so the page shows
the same state a resume would see.
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import structlog

from sussus.discovery.models import Host
from sussus.findings.models import Severity
from sussus.service.scan import (
    FindingsResult,
    ScanAborted,
    ScanRefused,
    ScanSession,
    finalize_findings,
)
from sussus.store.db import EngagementStore
from sussus.ui.i18n import t

log = structlog.get_logger(__name__)

STAGES = ("discovery", "ports", "checks")


@dataclass(slots=True)
class ScanJob:
    session: ScanSession
    engagement_id: str
    started: datetime = field(default_factory=lambda: datetime.now(UTC))
    # starting, running, stopping, then the scan's own status, or failed
    state: str = "starting"
    error: str | None = None
    notes: list[str] = field(default_factory=list)
    hosts_seen: int = 0
    # Per host address: (ports checked, ports to check) of its port scan, as
    # the scanner reports them. Memory only: a reopened page after a restart
    # counts hosts again.
    ports: dict[str, tuple[int, int]] = field(default_factory=dict)
    findings: FindingsResult | None = None
    audit_head: tuple[int, str] | None = None
    _thread: threading.Thread | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def scan_id(self) -> str:
        return self.session.scan_id

    @property
    def alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self, on_done: Callable[[ScanJob], None] | None = None) -> None:
        def run() -> None:
            self._run()
            if on_done is not None:
                on_done(self)

        self._thread = threading.Thread(target=run, name=f"scan-{self.scan_id}", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        with self._lock:
            if self.state in ("starting", "running"):
                self.state = "stopping"
        self.session.request_stop()

    def join(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)

    def _host(self, host: Host) -> None:
        with self._lock:
            self.hosts_seen += 1

    def _ports(self, address: str, done: int, total: int) -> None:
        with self._lock:
            self.ports[address] = (done, total)

    def _run(self) -> None:
        with self._lock:
            if self.state == "starting":
                self.state = "running"
        request = self.session.request
        try:
            outcome = self.session.run(on_host=self._host, on_ports=self._ports)
        except ScanAborted:
            self._finish("interrupted", None)
            return
        except ScanRefused as exc:
            self._finish("failed", exc.message)
            return
        except Exception as exc:
            log.exception("ui_scan_failed", scan_id=self.scan_id)
            self._finish("failed", f"{type(exc).__name__}: {exc}")
            return
        summary = outcome.summary
        findings = finalize_findings(summary, self.scan_id, request.store_path, request.vulndb_path)
        with self._lock:
            self.notes = list(summary.notes)
            self.findings = findings
            self.audit_head = outcome.audit_head
        self._finish(summary.status, findings.error)

    def _finish(self, state: str, error: str | None) -> None:
        with self._lock:
            self.state = state
            self.error = error


def progress(store_path_: Any, scan_id: str, job: ScanJob | None) -> dict[str, Any]:
    """What the scan page shows: stored state plus, while it runs, the job's."""
    data: dict[str, Any] = {
        "scan_id": scan_id,
        "status": None,
        "running": False,
        "stages": {s: {"done": 0, "total": 0} for s in STAGES},
        "stage": None,
        "hosts": [],
        "findings": {s.value: 0 for s in Severity},
        "findings_total": 0,
        "notes": [],
        "error": None,
        "audit_head": None,
    }
    port_tasks: list[tuple[str, bool]] = []  # (host address, finished)
    try:
        store = EngagementStore.read_only(store_path_)
    except sqlite3.Error:
        store = None
    if store is not None:
        try:
            record = store.get_scan(scan_id)
            if record is not None:
                data["status"] = record.status
                data["started_at"] = record.started_at
                data["finished_at"] = record.finished_at
                data["operator"] = record.operator
            for task in store.tasks(scan_id):
                if task.stage == "ports":
                    port_tasks.append((task.target, task.status != "pending"))
                stage = data["stages"].get(task.stage)
                if stage is None:
                    continue
                stage["total"] += 1
                if task.status != "pending":
                    stage["done"] += 1
            for host in store.hosts(scan_id):
                data["hosts"].append(
                    {
                        "address": host.address,
                        "hostnames": list(host.hostnames),
                        "services": [
                            {
                                "port": s.port,
                                "proto": s.proto,
                                "name": s.name or "",
                                "product": " ".join(p for p in (s.product, s.version) if p),
                            }
                            for s in host.services
                        ],
                        "note": host.note or "",
                        "complete": host.complete,
                    }
                )
            findings = store.findings(scan_id)
            for finding in findings:
                data["findings"][finding.severity.value] += 1
            data["findings_total"] = len(findings)
            info = store.scan_info(scan_id)
            data["notes"] = list(info.get("notes") or [])
        except sqlite3.Error as exc:
            data["error"] = f"cannot read scan data: {exc}"
        finally:
            store.close()
    pending = [s for s in STAGES if data["stages"][s]["done"] < data["stages"][s]["total"]]
    data["stage"] = pending[0] if pending else None
    counted: dict[str, tuple[int, int]] = {}
    if job is not None and job.scan_id == scan_id:
        with job._lock:
            data["running"] = job.alive
            data["job_state"] = job.state
            if job.error:
                data["error"] = job.error
            if job.notes:
                data["notes"] = job.notes
            if job.audit_head is not None:
                data["audit_head"] = list(job.audit_head)
            counted = dict(job.ports)
        if counted:
            data["stages"]["ports"] = _port_stage(data["stages"]["ports"], port_tasks, counted)
    # A host whose port scan did not finish reads like a host with nothing
    # open: say so where the notes are, not only in the report.
    incomplete = [
        t("incomplete_host_note", address=host["address"], note=host["note"] or "no reason given")
        for host in data["hosts"]
        if not host["complete"]
    ]
    data["notes"] = incomplete + list(data["notes"])
    return data


def _port_stage(
    hosts: dict[str, Any], tasks: list[tuple[str, bool]], counted: dict[str, tuple[int, int]]
) -> dict[str, Any]:
    """The port stage in ports rather than hosts: what the scanner reported for
    the hosts it has started, and the same port count for the others."""
    usual = max(total for _, total in counted.values())
    done = total = 0
    for address, finished in tasks:
        seen = counted.get(address)
        host_total = seen[1] if seen is not None else usual
        total += host_total
        if seen is not None:
            # A host stopped early (timeout, back-off) keeps the count it reached.
            done += seen[0]
        elif finished:
            done += host_total
    return {
        "done": done,
        "total": total,
        "unit": "ports",
        "hosts_done": hosts["done"],
        "hosts_total": hosts["total"],
    }
