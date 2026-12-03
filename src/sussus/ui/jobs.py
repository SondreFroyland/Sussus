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

    def _run(self) -> None:
        with self._lock:
            if self.state == "starting":
                self.state = "running"
        request = self.session.request
        try:
            outcome = self.session.run(on_host=self._host)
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
    return data
