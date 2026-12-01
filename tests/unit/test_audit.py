"""Audit log: hash chain, reopen, tamper detection."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sussus.audit.log import AuditError, AuditLog, verify_audit_log


class TestAuditLog:
    def test_chain_is_valid_and_continues_after_reopen(self, tmp_path: Path) -> None:
        path = tmp_path / "audit" / "a.jsonl"
        with AuditLog(path) as log:
            log.write("scan_start", {"operator": "ola"}, durable=True)
            log.write("scope_decision", {"ip": "10.0.0.1", "allowed": True})
        with AuditLog(path) as log:
            log.write("scan_stop")
        result = verify_audit_log(path)
        assert result.ok
        assert result.records == 3
        records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        assert [r["seq"] for r in records] == [1, 2, 3]
        assert records[0]["data"] == {"operator": "ola"}

    def test_edit_is_detected(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        with AuditLog(path) as log:
            for index in range(4):
                log.write("event", {"n": index})
        lines = path.read_text(encoding="utf-8").splitlines()
        lines[1] = lines[1].replace('"n":1', '"n":9')
        path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        result = verify_audit_log(path)
        assert not result.ok
        assert "line 3" in result.message  # the record after the edited one no longer links

    def test_removed_record_is_detected(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        with AuditLog(path) as log:
            for index in range(4):
                log.write("event", {"n": index})
        lines = path.read_text(encoding="utf-8").splitlines()
        del lines[1]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        assert not verify_audit_log(path).ok

    def test_refuses_to_append_to_damaged_log(self, tmp_path: Path) -> None:
        path = tmp_path / "a.jsonl"
        path.write_text("not json\n", encoding="utf-8")
        with pytest.raises(AuditError):
            AuditLog(path)

    def test_write_after_close(self, tmp_path: Path) -> None:
        log = AuditLog(tmp_path / "a.jsonl")
        log.close()
        with pytest.raises(AuditError):
            log.write("late")
