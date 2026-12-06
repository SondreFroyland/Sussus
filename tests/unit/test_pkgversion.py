"""Package version order against the tools' own answers.

The pairs in ``tests/fixtures/pkgversion/`` are fixed versions from the Debian,
Ubuntu and Alpine OSV exports (pairs within one package, random cross pairs and
edge cases) plus hand-picked rpm versions. Each pair's order was taken from the
real tool, named in the file's first line: ``dpkg --compare-versions``,
``rpm.vercmp`` and ``apk version -t``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sussus.matching.pkgversion import BadVersion, compare

FIXTURES = Path(__file__).parent.parent / "fixtures" / "pkgversion"


def _pairs(kind: str) -> list[tuple[str, str, str]]:
    rows = []
    for line in (FIXTURES / f"{kind}.txt").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            a, b, order = line.split()
            rows.append((a, b, order))
    return rows


@pytest.mark.parametrize("kind", ["dpkg", "rpm", "apk"])
def test_order_matches_the_tool(kind: str) -> None:
    rows = _pairs(kind)
    assert len(rows) > 1000
    wrong = []
    for a, b, order in rows:
        try:
            got = str(compare(kind, a, b))  # type: ignore[arg-type]
        except BadVersion:
            got = "E"
        if got != order:
            wrong.append((a, b, order, got))
    assert wrong == []


@pytest.mark.parametrize(
    ("kind", "a", "b", "order"),
    [
        ("dpkg", "1.0~rc1-1", "1.0-1", -1),
        ("dpkg", "1:1.0", "2.0", 1),
        ("dpkg", "2.36-9+deb12u4", "2.36-9+deb12u10", -1),
        ("rpm", "0:1.0-1.el9", "1.0-1.el9", 0),
        ("rpm", "1:1.0-1", "2.0-1", 1),
        ("rpm", "5.14.0-427.2.1.el9_4", "5.14.0-427.13.1.el9_4", -1),
        ("rpm", "1.0", "1.0-1", -1),
        ("apk", "1.2.3_rc1-r0", "1.2.3-r0", -1),
        ("apk", "1.2.3_p1-r0", "1.2.3-r0", 1),
        ("apk", "9.1_p1-r2", "9.1_p1-r10", -1),
    ],
)
def test_known_orders(kind: str, a: str, b: str, order: int) -> None:
    assert compare(kind, a, b) == order  # type: ignore[arg-type]
    assert compare(kind, b, a) == -order  # type: ignore[arg-type]


# Rejected by the tool itself: dpkg errors, apk version -c lists it as invalid.
TOOL_REJECTS = [("dpkg", "2.0.37-"), ("dpkg", "x:1.0"), ("apk", "1.0_foo")]
# Stricter than the tool on purpose (dpkg only warns, rpm and apk accept): no
# package manager installs these, so a record or an inventory line carrying one
# is reported as unmatched rather than ordered by a guess.
STRICTER = [
    ("dpkg", "a1.0"),
    ("dpkg", "1.0-r_1"),
    ("rpm", "1.0-1-2"),
    ("rpm", ""),
    ("apk", "v1.0"),
    ("apk", ""),
]


@pytest.mark.parametrize(("kind", "version"), TOOL_REJECTS + STRICTER)
def test_bad_versions_raise(kind: str, version: str) -> None:
    with pytest.raises(BadVersion):
        compare(kind, version, "1.0")  # type: ignore[arg-type]
