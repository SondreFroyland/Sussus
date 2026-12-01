"""--dry-run shows the plan and provably sends nothing."""

from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path
from typing import Any, NoReturn

import pytest
import yaml
from typer.testing import CliRunner

from sussus.audit.log import verify_audit_log
from sussus.cli.main import app
from sussus.scan.plan import PlanError, build_plan, parse_ports
from tests.helpers import engagement_dict, make_guard

runner = CliRunner()


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Make every way of reaching the network fail loudly and record the attempt."""
    attempts: list[str] = []

    def explode(name: str) -> Any:
        def _raise(*args: object, **kwargs: object) -> NoReturn:
            attempts.append(name)
            raise AssertionError(f"network access attempted via {name}")

        return _raise

    monkeypatch.setattr(socket.socket, "connect", explode("socket.connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", explode("socket.connect_ex"))
    monkeypatch.setattr(socket.socket, "sendto", explode("socket.sendto"))
    monkeypatch.setattr(socket, "getaddrinfo", explode("getaddrinfo"))
    monkeypatch.setattr(socket, "gethostbyname", explode("gethostbyname"))
    monkeypatch.setattr(socket, "create_connection", explode("create_connection"))
    monkeypatch.setattr(asyncio, "open_connection", explode("asyncio.open_connection"))
    monkeypatch.setattr(
        asyncio, "create_subprocess_exec", explode("asyncio.create_subprocess_exec")
    )
    return attempts


def write_engagement(tmp_path: Path, **kwargs: Any) -> Path:
    path = tmp_path / "engagement.yaml"
    include = kwargs.pop("include", ["10.20.0.0/29", "www.lab.test"])
    exclude = kwargs.pop("exclude", ["10.20.0.1"])
    path.write_text(yaml.safe_dump(engagement_dict(include, exclude, **kwargs)), encoding="utf-8")
    return path


class TestPlan:
    def plan(self, include: list[str], exclude: list[str] | None = None) -> Any:
        guard = make_guard(include, exclude or [])
        return build_plan(guard, "0" * 64, parse_ports("top-1000"), now_state="open")

    def test_expands_every_address_of_a_cidr(self) -> None:
        plan = self.plan(["10.20.0.0/29"], ["10.20.0.1"])
        assert [t.address for t in plan.targets] == [f"10.20.0.{n}" for n in (0, 2, 3, 4, 5, 6, 7)]
        assert [(s.address, s.reason) for s in plan.skipped] == [
            ("10.20.0.1", "denied: listed in scope.exclude")
        ]

    def test_overlapping_entries_are_deduplicated(self) -> None:
        plan = self.plan(["10.20.0.0/30", "10.20.0.1-10.20.0.2", "10.20.0.2"])
        assert [t.address for t in plan.targets] == [f"10.20.0.{n}" for n in range(4)]

    def test_range_entry_keeps_every_address(self) -> None:
        # Regression: ranges are summarised into CIDR blocks internally, and
        # the first/last address of each block must not be dropped.
        plan = self.plan(["10.20.1.10-10.20.1.20"])
        assert [t.address for t in plan.targets] == [f"10.20.1.{n}" for n in range(10, 21)]

    def test_hostnames_are_not_resolved(self) -> None:
        plan = self.plan(["www.lab.test", "10.20.0.5"])
        assert [t.address for t in plan.targets] == ["10.20.0.5"]
        assert plan.deferred[0].entry == "www.lab.test"

    def test_huge_ipv6_range_is_scope_only(self) -> None:
        plan = self.plan(["fd00:20::/64", "fd00:20::10"])
        assert [t.address for t in plan.targets] == ["fd00:20::10"]
        assert "too large to enumerate" in plan.deferred[0].note

    def test_small_ipv6_range_is_enumerated(self) -> None:
        plan = self.plan(["fd00:20::10/126"])
        assert len(plan.targets) == 4

    def test_too_many_ipv4_addresses(self) -> None:
        with pytest.raises(PlanError, match="more than"):
            self.plan(["10.0.0.0/8"])

    def test_plan_ignores_window_but_says_so(self) -> None:
        guard = make_guard(["10.20.0.5"])
        plan = build_plan(guard, "0" * 64, parse_ports("22,80"), now_state="ended")
        assert len(plan.targets) == 1
        assert plan.window_state == "ended"

    @pytest.mark.parametrize("raw", ["top-0", "0", "70000", "80-22", "abc", "22,,80", "top-99999"])
    def test_invalid_ports(self, raw: str) -> None:
        with pytest.raises(PlanError):
            parse_ports(raw)

    def test_port_list(self) -> None:
        assert parse_ports("443, 22,8000-8002,22").ports == (22, 443, 8000, 8001, 8002)


class TestCli:
    def test_dry_run_sends_nothing_and_lists_targets(
        self, tmp_path: Path, no_network: list[str]
    ) -> None:
        engagement = write_engagement(tmp_path)
        audit_dir = tmp_path / "audit"
        result = runner.invoke(
            app, ["scan", str(engagement), "--dry-run", "--audit-dir", str(audit_dir), "--json"]
        )
        assert result.exit_code == 0, result.output
        assert no_network == []
        plan = json.loads(result.stdout)
        assert [t["address"] for t in plan["targets"]] == [
            f"10.20.0.{n}" for n in (0, 2, 3, 4, 5, 6, 7)
        ]
        assert [s["address"] for s in plan["skipped"]] == ["10.20.0.1"]
        assert plan["deferred"][0]["entry"] == "www.lab.test"

        log = audit_dir / "LAB-2026-001.jsonl"
        assert verify_audit_log(log).ok
        record = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
        assert record["event"] == "dry_run"
        assert record["data"]["engagement_sha256"] == plan["engagement_sha256"]
        assert record["data"]["targets"] == [t["address"] for t in plan["targets"]]

    def test_dry_run_human_output(self, tmp_path: Path, no_network: list[str]) -> None:
        engagement = write_engagement(tmp_path)
        result = runner.invoke(
            app, ["scan", str(engagement), "--dry-run", "--audit-dir", str(tmp_path / "a")]
        )
        assert result.exit_code == 0, result.output
        assert "DRY RUN" in result.output
        assert "10.20.0.2" in result.output
        assert "denied: listed in scope.exclude" in result.output
        assert no_network == []

    def test_scan_refuses_without_engagement_file(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["scan", str(tmp_path / "missing.yaml"), "--dry-run"])
        assert result.exit_code == 2
        assert "cannot read engagement file" in result.output
        assert runner.invoke(app, ["scan"]).exit_code == 2

    def test_scan_refuses_invalid_engagement_file(self, tmp_path: Path) -> None:
        engagement = write_engagement(tmp_path, include=["8.8.8.0/24"])
        result = runner.invoke(app, ["scan", str(engagement), "--dry-run"])
        assert result.exit_code == 2
        assert "allow_public" in result.output

    def test_live_scan_is_not_available_in_phase_1(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["scan", str(write_engagement(tmp_path))])
        assert result.exit_code == 3

    def test_scope_validate(self, tmp_path: Path, no_network: list[str]) -> None:
        result = runner.invoke(app, ["scope", "validate", str(write_engagement(tmp_path))])
        assert result.exit_code == 0, result.output
        assert "OK: engagement file is valid." in result.output
        assert "private, 8 address(es)" in result.output
        assert no_network == []

    def test_scope_validate_warns_about_public(self, tmp_path: Path) -> None:
        engagement = write_engagement(tmp_path, include=["203.0.113.10"], allow_public=True)
        result = runner.invoke(app, ["scope", "validate", str(engagement)])
        assert result.exit_code == 0
        assert "PUBLIC" in result.output

    def test_audit_verify(self, tmp_path: Path) -> None:
        engagement = write_engagement(tmp_path)
        audit_dir = tmp_path / "audit"
        runner.invoke(app, ["scan", str(engagement), "--dry-run", "--audit-dir", str(audit_dir)])
        log = audit_dir / "LAB-2026-001.jsonl"
        assert runner.invoke(app, ["audit", "verify", str(log)]).exit_code == 0
        log.write_text(log.read_text(encoding="utf-8").replace("dry_run", "nothing"), "utf-8")
        log.write_text(log.read_text(encoding="utf-8") + '{"seq":2}\n', encoding="utf-8")
        assert runner.invoke(app, ["audit", "verify", str(log)]).exit_code == 2

    @pytest.mark.parametrize("command", [["db", "sync"], ["plugins", "list"], ["report"], ["diff"]])
    def test_later_phase_commands_say_so(self, command: list[str]) -> None:
        result = runner.invoke(app, command)
        assert result.exit_code == 3
        assert "not implemented yet" in result.output
