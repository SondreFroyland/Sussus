"""Priority: which finding to look at first.

Exploitation evidence leads, then likelihood, then impact:

* ``C`` = CVSS base score / 10. A finding without a CVSS score (a configuration
  finding) uses the midpoint of its severity band.
* ``E`` = EPSS probability, or ``C`` when the finding has no EPSS value, so a
  configuration finding is not penalised for not being a CVE.
* In CISA KEV: ``90 + 10 * C``. Otherwise: ``90 * (0.5 * E + 0.5 * C)``.

A KEV finding therefore always outranks a non-KEV one. Unrated findings have no
score: they sort just below a High with no EPSS (inside the KEV range when they
are in KEV) and never below Low. See docs/priority.md.
Confidence is shown next to the score and only breaks ties, because a
"possible" match on an actively exploited CVE still deserves the first look.
"""

from __future__ import annotations

from sussus.findings.models import Confidence, Finding, Severity

_BAND_MIDPOINT = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 8.0,
    Severity.MEDIUM: 5.5,
    Severity.LOW: 2.0,
    Severity.INFO: 0.0,
}
# Where unrated findings sort: just below the lowest possible High (CVSS 7.0, no EPSS).
# An unrated KEV finding does the same inside the KEV range, so it still outranks
# every non-KEV finding (at most 90).
_UNRATED_POSITION = 90 * 0.7 - 0.001
_UNRATED_KEV_POSITION = 90 + 10 * 0.7 - 0.001
_CONFIDENCE_ORDER = {Confidence.CONFIRMED: 0, Confidence.PROBABLE: 1, Confidence.POSSIBLE: 2}


def priority(finding: Finding) -> float | None:
    """0 to 100, or None for an unrated finding."""
    if finding.severity is Severity.UNRATED:
        return None
    scores = [metric.base_score for metric in finding.cvss]
    impact = (max(scores) if scores else _BAND_MIDPOINT[finding.severity]) / 10
    if finding.kev:
        return round(90 + 10 * impact, 1)
    likelihood = finding.epss if finding.epss is not None else impact
    return round(90 * (0.5 * likelihood + 0.5 * impact), 1)


def sort_key(finding: Finding) -> tuple[float, int, str]:
    score = priority(finding)
    if score is not None:
        position = score
    else:
        position = _UNRATED_KEV_POSITION if finding.kev else _UNRATED_POSITION
    return (-position, _CONFIDENCE_ORDER[finding.confidence], finding.id)
