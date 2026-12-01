"""Finding model and stable ids."""

from __future__ import annotations

from datetime import UTC, datetime

from sussus.findings.models import Confidence, Evidence, Finding, Severity, finding_id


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
