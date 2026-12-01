"""Engagement store: scans and resumable tasks."""

from __future__ import annotations

from pathlib import Path

from sussus.store.db import EngagementStore


class TestStore:
    def test_tasks_survive_reopen_which_is_what_resume_needs(self, tmp_path: Path) -> None:
        path = tmp_path / "eng" / "engagement.sqlite"
        store = EngagementStore(path)
        scan_id = store.create_scan(
            engagement_id="LAB-1", engagement_sha256="ab" * 32, operator="ola", engine="nmap"
        )
        store.add_tasks(scan_id, [("10.0.0.1", "discovery", ""), ("10.0.0.2", "discovery", "")])
        store.mark_task(scan_id, "10.0.0.1", "discovery", "", "done")
        store.set_scan_status(scan_id, "interrupted")
        store.close()

        store = EngagementStore(path)
        scan = store.get_scan(scan_id)
        assert scan is not None
        assert scan.status == "interrupted"
        assert scan.finished_at is None
        assert [t.target for t in store.tasks(scan_id, "pending")] == ["10.0.0.2"]
        # Re-adding the plan must not reset finished work.
        store.add_tasks(scan_id, [("10.0.0.1", "discovery", ""), ("10.0.0.3", "discovery", "")])
        assert [t.target for t in store.tasks(scan_id, "pending")] == ["10.0.0.2", "10.0.0.3"]
        assert [t.target for t in store.tasks(scan_id, "done")] == ["10.0.0.1"]
        store.close()

    def test_unknown_scan(self, tmp_path: Path) -> None:
        store = EngagementStore(tmp_path / "e.sqlite")
        assert store.get_scan("nope") is None
        store.close()
