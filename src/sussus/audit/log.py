"""Append-only, hash-chained audit log (JSON Lines).

Each record stores the SHA-256 of the previous line. Editing, removing or
reordering a record breaks the chain, which ``verify_audit_log`` detects.
The file is opened with ``O_APPEND`` so the process itself can only add to it.
This is tamper-*evident*, not tamper-proof: someone with write access can
still truncate the tail, so ship the log off the scan host after the job.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _digest(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


def _utc_now() -> datetime:
    return datetime.now(UTC)


class AuditLog:
    def __init__(self, path: Path, *, clock: Callable[[], datetime] = _utc_now) -> None:
        self._path = path
        self._clock = clock
        self._seq = 0
        self._prev = GENESIS
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            result = verify_audit_log(path)
            if not result.ok:
                raise AuditError(f"refusing to append to a damaged audit log: {result.message}")
            self._seq = result.records
            self._prev = result.last_hash
        self._fd: int | None = os.open(
            path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600
        )

    @property
    def path(self) -> Path:
        return self._path

    def write(
        self, event: str, data: Mapping[str, Any] | None = None, *, durable: bool = False
    ) -> None:
        """Append one record. ``durable`` forces an fsync (used for lifecycle events)."""
        if self._fd is None:
            raise AuditError("audit log is closed")
        self._seq += 1
        record = {
            "seq": self._seq,
            "ts": self._clock().isoformat(),
            "event": event,
            "data": dict(data or {}),
            "prev": self._prev,
        }
        line = json.dumps(
            record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
        ).encode("utf-8")
        os.write(self._fd, line + b"\n")
        if durable:
            os.fsync(self._fd)
        self._prev = _digest(line)

    def close(self) -> None:
        if self._fd is not None:
            os.fsync(self._fd)
            os.close(self._fd)
            self._fd = None

    def __enter__(self) -> AuditLog:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class AuditError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class AuditVerification:
    ok: bool
    records: int
    last_hash: str
    message: str


def verify_audit_log(path: Path) -> AuditVerification:
    prev = GENESIS
    count = 0
    with path.open("rb") as handle:
        for number, raw in enumerate(handle, start=1):
            line = raw.rstrip(b"\n")
            try:
                record = json.loads(line)
            except ValueError:
                return AuditVerification(False, count, prev, f"line {number}: not valid JSON")
            if not isinstance(record, dict) or record.get("prev") != prev:
                return AuditVerification(
                    False, count, prev, f"line {number}: hash chain broken (record altered/removed)"
                )
            if record.get("seq") != number:
                return AuditVerification(False, count, prev, f"line {number}: sequence gap")
            prev = _digest(line)
            count += 1
    return AuditVerification(True, count, prev, f"{count} records, chain intact")
