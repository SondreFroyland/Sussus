"""Finding model, stable ids and priority."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from sussus.findings.models import (
    Confidence,
    CvssMetric,
    Evidence,
    Finding,
    Severity,
    finding_id,
)
from sussus.findings.priority import priority, sort_key


class TestFindings:
    @pytest.mark.parametrize("blank", ["", "  ", "\n"])
    def test_every_finding_has_evidence_and_a_source(self, blank: str) -> None:
        now = datetime(2026, 12, 5, 20, 0, tzinfo=UTC)
        fields = {
            "id": "x",
            "host": "10.0.0.1",
            "plugin_id": "p",
            "title": "t",
            "severity": Severity.LOW,
            "severity_source": "plugin",
            "confidence": Confidence.CONFIRMED,
            "evidence": {"summary": "seen"},
            "first_seen": now,
            "last_seen": now,
        }
        Finding.model_validate(fields)
        with pytest.raises(ValidationError, match="summary"):
            Finding.model_validate({**fields, "evidence": {"summary": blank}})
        with pytest.raises(ValidationError, match="severity_source"):
            Finding.model_validate({**fields, "severity_source": blank})
        with pytest.raises(ValidationError, match="confidence"):
            Finding.model_validate({k: v for k, v in fields.items() if k != "confidence"})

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


def _scored(
    name: str,
    severity: Severity,
    score: float | None = None,
    *,
    kev: bool = False,
    epss: float | None = None,
    confidence: Confidence = Confidence.CONFIRMED,
) -> Finding:
    now = datetime(2026, 12, 5, 20, 0, tzinfo=UTC)
    cvss: tuple[CvssMetric, ...] = ()
    if score is not None:
        cvss = (CvssMetric(version="3.1", vector="CVSS:3.1/x", base_score=score, source="t"),)
    return Finding(
        id=name,
        host="10.0.0.1",
        plugin_id=name,
        title=name,
        severity=severity,
        severity_source="test",
        cvss=cvss,
        kev=kev,
        epss=epss,
        confidence=confidence,
        evidence=Evidence(summary=name),
        first_seen=now,
        last_seen=now,
    )


class TestPriority:
    def test_formula(self) -> None:
        # Configuration finding: E = C, so 90 * C.
        assert priority(_scored("redis", Severity.CRITICAL, 9.8)) == 88.2
        # CVE: half EPSS, half CVSS.
        assert priority(_scored("cve", Severity.CRITICAL, 9.8, epss=0.005)) == 44.3
        # KEV, confirmed by a check: 95 + 5 * C, whatever the EPSS.
        assert priority(_scored("kev", Severity.HIGH, 7.5, kev=True, epss=0.0)) == 98.8
        # KEV, a version match: 90 + 5 * C.
        guess = _scored("guess", Severity.HIGH, 7.5, kev=True, confidence=Confidence.POSSIBLE)
        assert priority(guess) == 93.8
        probable = guess.model_copy(update={"confidence": Confidence.PROBABLE})
        assert priority(probable) == 93.8
        # No CVSS: the midpoint of the severity band.
        assert priority(_scored("eol", Severity.HIGH)) == 72.0
        assert priority(_scored("default-page", Severity.INFO)) == 0.0
        assert priority(_scored("new-cve", Severity.UNRATED, kev=True)) is None

    def test_unrated_sorts_after_a_high_without_epss(self) -> None:
        high = _scored("high", Severity.HIGH, 7.0)
        unrated = _scored("unrated", Severity.UNRATED)
        below = _scored("below", Severity.CRITICAL, 9.8, epss=0.3)
        low = _scored("low", Severity.LOW, 3.1)
        ordered = sorted([low, below, unrated, high], key=sort_key)
        assert [f.id for f in ordered] == ["high", "unrated", "below", "low"]

    def test_unrated_kev_outranks_every_non_kev(self) -> None:
        # A KEV entry nobody has scored yet must not drop below the KEV-first rule.
        docker = _scored("docker-api", Severity.CRITICAL, 10.0)
        unrated_kev = _scored("unrated-kev", Severity.UNRATED, kev=True)
        kev_high = _scored("kev-high", Severity.HIGH, 7.0, kev=True)
        ordered = sorted([docker, unrated_kev, kev_high], key=sort_key)
        assert [f.id for f in ordered] == ["kev-high", "unrated-kev", "docker-api"]

    def test_a_confirmed_kev_finding_outranks_every_kev_guess(self) -> None:
        # A Windows host's version guesses score 9.8 and 10; the check that saw
        # EternalBlue must still come first, and the unrated guess after it.
        eternalblue = _scored("smb-ms17-010", Severity.MEDIUM, 4.0, kev=True)
        zerologon = _scored("guess", Severity.CRITICAL, 10.0, kev=True, epss=0.99,
                            confidence=Confidence.POSSIBLE)  # fmt: skip
        unrated = _scored("unrated", Severity.UNRATED, kev=True, confidence=Confidence.POSSIBLE)
        docker = _scored("docker-api", Severity.CRITICAL, 10.0)
        ordered = sorted([docker, unrated, zerologon, eternalblue], key=sort_key)
        assert [f.id for f in ordered] == ["smb-ms17-010", "guess", "unrated", "docker-api"]
        # At the boundary (95) the confirmed one wins the tie.
        floor = _scored("floor", Severity.INFO, 0.0, kev=True)
        assert priority(floor) == priority(zerologon) == 95.0
        assert sorted([zerologon, floor], key=sort_key)[0] is floor

    def test_confidence_only_breaks_ties(self) -> None:
        possible_kev = _scored("a", Severity.HIGH, 7.5, kev=True, confidence=Confidence.POSSIBLE)
        confirmed = _scored("b", Severity.CRITICAL, 10.0)
        tie = _scored("c", Severity.CRITICAL, 10.0, confidence=Confidence.PROBABLE)
        ordered = sorted([tie, confirmed, possible_kev], key=sort_key)
        assert [f.id for f in ordered] == ["a", "b", "c"]
