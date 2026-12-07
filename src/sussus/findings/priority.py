"""Priority: which finding to look at first.

Exploitation evidence leads, then likelihood, then impact:

* ``C`` = CVSS base score / 10. A finding without a CVSS score (a configuration
  finding) uses the midpoint of its severity band.
* ``E`` = EPSS probability, or ``C`` when the finding has no EPSS value, so a
  configuration finding is not penalised for not being a CVE.
* In CISA KEV and confirmed (a check saw the flaw): ``95 + 5 * C``. In KEV
  otherwise (a version match, a guess at the patch level): ``90 + 5 * C``.
  Not in KEV: ``90 * (0.5 * E + 0.5 * C)``.

A KEV finding therefore always outranks a non-KEV one, and a confirmed KEV
finding every KEV guess (a host with an old Windows build has a dozen of
those, many scored 9.8 or 10). Unrated findings have no score: they sort just
below a High with no EPSS (inside their KEV band when they are in KEV) and
never below Low. See docs/priority.md.
Outside KEV, confidence is shown next to the score and only breaks ties,
because a "possible" match on an actively exploited CVE still deserves an early
look.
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
# An unrated KEV finding does the same inside its KEV band, so it still outranks
# every non-KEV finding (at most 90).
_UNRATED_POSITION = 90 * 0.7 - 0.001
_KEV_BASE = {True: 95.0, False: 90.0}  # confirmed or not
_CONFIDENCE_ORDER = {Confidence.CONFIRMED: 0, Confidence.PROBABLE: 1, Confidence.POSSIBLE: 2}


def _kev_base(finding: Finding) -> float:
    return _KEV_BASE[finding.confidence is Confidence.CONFIRMED]


def priority(finding: Finding) -> float | None:
    """0 to 100, or None for an unrated finding."""
    if finding.severity is Severity.UNRATED:
        return None
    scores = [metric.base_score for metric in finding.cvss]
    impact = (max(scores) if scores else _BAND_MIDPOINT[finding.severity]) / 10
    if finding.kev:
        return round(_kev_base(finding) + 5 * impact, 1)
    likelihood = finding.epss if finding.epss is not None else impact
    return round(90 * (0.5 * likelihood + 0.5 * impact), 1)


def sort_key(finding: Finding) -> tuple[float, int, str]:
    score = priority(finding)
    if score is not None:
        position = score
    elif finding.kev:
        position = _kev_base(finding) + 5 * 0.7 - 0.001
    else:
        position = _UNRATED_POSITION
    return (-position, _CONFIDENCE_ORDER[finding.confidence], finding.id)
