"""Audit log, rate limiter, logging redaction, store and finding ids."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.audit.log import AuditError, AuditLog, verify_audit_log
from sussus.findings.models import Confidence, Evidence, Finding, Severity, finding_id
from sussus.logging import REDACTED, collect_secrets, redact
from sussus.ratelimit.limiter import HostDegradedError, RateLimiter, TokenBucket
from sussus.store.db import EngagementStore


class FakeTime:
    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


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


class TestRateLimiter:
    async def test_token_bucket_spaces_requests(self) -> None:
        fake = FakeTime()
        bucket = TokenBucket(rate=2, burst=1, clock=fake.clock, sleep=fake.sleep)
        for _ in range(5):
            await bucket.acquire()
        # First token is free, the other four wait 0.5 s each at 2 req/s.
        assert fake.now == pytest.approx(2.0)

    async def test_burst_then_steady_rate(self) -> None:
        fake = FakeTime()
        bucket = TokenBucket(rate=10, clock=fake.clock, sleep=fake.sleep)
        for _ in range(10):
            await bucket.acquire()
        assert fake.now == 0
        await bucket.acquire()
        assert fake.now == pytest.approx(0.1)

    async def test_per_host_rate_is_independent_of_other_hosts(self) -> None:
        fake = FakeTime()
        limiter = RateLimiter(
            global_rps=1000,
            per_host_rps=1,
            per_host_concurrency=1,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        async with limiter.slot("10.0.0.1"):
            pass
        async with limiter.slot("10.0.0.2"):
            pass
        assert fake.now == 0
        async with limiter.slot("10.0.0.1"):
            pass
        assert fake.now == pytest.approx(1.0)

    async def test_global_rate_applies_across_hosts(self) -> None:
        fake = FakeTime()
        limiter = RateLimiter(
            global_rps=1,
            per_host_rps=100,
            per_host_concurrency=1,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        for host in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
            async with limiter.slot(host):
                pass
        assert fake.now == pytest.approx(2.0)

    async def test_backoff_grows_then_host_is_given_up(self) -> None:
        fake = FakeTime()
        limiter = RateLimiter(
            global_rps=1000,
            per_host_rps=1000,
            per_host_concurrency=1,
            failure_threshold=2,
            backoff_base_s=2,
            max_trips=2,
            clock=fake.clock,
            sleep=fake.sleep,
        )
        host = "10.0.0.1"

        async def fail_twice() -> None:
            for _ in range(2):
                async with limiter.slot(host):
                    limiter.record_failure(host)

        await fail_twice()  # trip 1 -> 2 s backoff
        async with limiter.slot(host):
            pass
        assert 2.0 in fake.slept
        limiter.record_failure(host)
        limiter.record_failure(host)  # trip 2 -> 4 s backoff
        async with limiter.slot(host):
            pass
        assert 4.0 in fake.slept
        limiter.record_failure(host)
        limiter.record_failure(host)  # trip 3 > max_trips -> degraded
        assert limiter.is_degraded(host)
        with pytest.raises(HostDegradedError):
            async with limiter.slot(host):
                pass
        assert not limiter.is_degraded("10.0.0.2")

    async def test_success_resets_failure_count(self) -> None:
        limiter = RateLimiter(
            global_rps=1000, per_host_rps=1000, per_host_concurrency=1, failure_threshold=2
        )
        limiter.record_failure("h")
        limiter.record_success("h")
        limiter.record_failure("h")
        async with limiter.slot("h"):
            pass  # would sleep 2 s for real if the breaker had tripped


class TestRedaction:
    def test_collects_only_sussus_credentials(self) -> None:
        env = {
            "SUSSUS_NVD_API_KEY": "abcdef-123456",
            "SUSSUS_LANG": "nb-NO-long-value",
            "OTHER_TOKEN": "zzzzzzzzzz",
            "SUSSUS_TOKEN": "x",
        }
        assert collect_secrets(env) == frozenset({"abcdef-123456"})

    def test_values_and_secret_named_fields_are_scrubbed(self) -> None:
        secrets = frozenset({"abcdef-123456"})
        event = {
            "event": "GET https://api.test/?apiKey=abcdef-123456",
            "headers": {"apiKey": "abcdef-123456", "Accept": "*/*"},
            "password": "hunter2",
            "nested": [{"note": "key is abcdef-123456"}],
            "count": 3,
        }
        cleaned = redact(event, secrets)
        assert "abcdef-123456" not in json.dumps(cleaned)
        assert "hunter2" not in json.dumps(cleaned)
        assert cleaned["headers"]["apiKey"] == REDACTED
        assert cleaned["headers"]["Accept"] == "*/*"
        assert cleaned["count"] == 3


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


class TestFindings:
    def test_id_is_stable_and_discriminating(self) -> None:
        base = finding_id("10.0.0.1", "tcp", 443, "tls-legacy-protocol", "TLSv1.0")
        assert base == finding_id("10.0.0.1", "tcp", 443, "tls-legacy-protocol", "TLSv1.0")
        assert len(base) == 20
        others = {
            finding_id("10.0.0.2", "tcp", 443, "tls-legacy-protocol", "TLSv1.0"),
            finding_id("10.0.0.1", "udp", 443, "tls-legacy-protocol", "TLSv1.0"),
            finding_id("10.0.0.1", "tcp", 8443, "tls-legacy-protocol", "TLSv1.0"),
            finding_id("10.0.0.1", "tcp", 443, "tls-weak-cipher", "TLSv1.0"),
            finding_id("10.0.0.1", "tcp", 443, "tls-legacy-protocol", "TLSv1.1"),
            finding_id("10.0.0.1", "tcp", None, "tls-legacy-protocol", "TLSv1.0"),
        }
        assert base not in others
        assert len(others) == 6

    def test_field_boundaries_do_not_collide(self) -> None:
        assert finding_id("10.0.0.1", "tcp", 1, "a", "bc") != finding_id(
            "10.0.0.1", "tcp", 1, "ab", "c"
        )

    def test_model(self) -> None:
        now = datetime(2026, 12, 5, 20, 0, tzinfo=UTC)
        finding = Finding(
            id=Finding.new_id("10.0.0.1", "tcp", 6379, "redis-no-auth"),
            host="10.0.0.1",
            port=6379,
            plugin_id="redis-no-auth",
            title="Redis without authentication",
            severity=Severity.UNRATED,
            severity_source="plugin",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(summary="INFO answered without AUTH", excerpt="redis_version:7.0.1"),
            first_seen=now,
            last_seen=now,
        )
        later = datetime(2026, 12, 6, 1, 0, tzinfo=UTC)
        again = finding.seen_again(later)
        assert again.first_seen == now
        assert again.last_seen == later
        assert again.id == finding.id
