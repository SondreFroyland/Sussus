"""CVSS 3.1 base score from a vector string (FIRST CVSS v3.1 specification, section 7).

Plugins state a vector, never a hand-typed score: the score is computed here,
so the two cannot disagree.
"""

from __future__ import annotations

import math
import re

_VECTOR = re.compile(
    r"CVSS:3\.1/AV:([NALP])/AC:([LH])/PR:([NLH])/UI:([NR])/S:([UC])/C:([HLN])/I:([HLN])/A:([HLN])"
)
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(value: float) -> float:
    # Specification Appendix A: avoids floating-point artefacts such as 4.000001 -> 4.1.
    scaled = round(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000
    return (math.floor(scaled / 10_000) + 1) / 10.0


def base_score(vector: str) -> float:
    """Base score of a full CVSS 3.1 base vector. Raises ValueError on anything else."""
    match = _VECTOR.fullmatch(vector)
    if match is None:
        raise ValueError(f"not a CVSS 3.1 base vector: {vector!r}")
    av, ac, pr, ui, scope, c, i, a = match.groups()
    changed = scope == "C"
    iss = 1 - (1 - _CIA[c]) * (1 - _CIA[i]) * (1 - _CIA[a])
    impact = (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15) if changed else 6.42 * iss
    privileges = (_PR_CHANGED if changed else _PR_UNCHANGED)[pr]
    exploitability = 8.22 * _AV[av] * _AC[ac] * privileges * _UI[ui]
    if impact <= 0:
        return 0.0
    if changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))
