"""Package version order for dpkg, rpm and apk (docs/ssh-auth-scanning.md 7.2).

Each comparator follows its tool's specification, not the tolerant upstream
comparator in ``matching.versions``: a distribution's fixed version means
"this package version or later", and only the tool's own order says what
"later" is. ``tests/unit/test_pkgversion.py`` holds pairs whose order was
taken from ``dpkg --compare-versions``, rpm's ``rpm.vercmp`` and
``apk version -t`` (docs/data-sources.md, "OSV (distribution advisories)").

A version that does not follow its format raises :class:`BadVersion`; the
caller reports the package as unmatched instead of guessing.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Literal

type PackageFormat = Literal["dpkg", "rpm", "apk"]


class BadVersion(ValueError):
    """A version string that its package format does not allow."""


def _sign(value: int) -> int:
    return (value > 0) - (value < 0)


# -- dpkg (Debian Policy 5.6.12) ---------------------------------------------------

_DPKG_EPOCH = re.compile(r"[0-9]+")
_DPKG_UPSTREAM = re.compile(r"[0-9][A-Za-z0-9.+~:-]*")
_DPKG_REVISION = re.compile(r"[A-Za-z0-9.+~]+")


def _dpkg_split(version: str) -> tuple[int, str, str]:
    text = version.strip()
    epoch = 0
    if ":" in text:
        head, text = text.split(":", 1)
        if not _DPKG_EPOCH.fullmatch(head):
            raise BadVersion(f"dpkg epoch is not a number: {version!r}")
        epoch = int(head)
    upstream, revision = text, ""
    if "-" in text:
        upstream, revision = text.rsplit("-", 1)
        if not _DPKG_REVISION.fullmatch(revision):
            raise BadVersion(f"bad dpkg revision: {version!r}")
    if not _DPKG_UPSTREAM.fullmatch(upstream) or ":" in upstream:
        raise BadVersion(f"bad dpkg upstream version: {version!r}")
    return epoch, upstream, revision


def _dpkg_order(char: str) -> int:
    if char == "~":
        return -1
    if char.isdigit():
        return 0
    if char.isalpha():
        return ord(char)
    return ord(char) + 256


def _dpkg_part(a: str, b: str) -> int:
    """dpkg's verrevcmp: non-digit runs by the order above, digit runs as numbers."""
    i = j = 0
    while i < len(a) or j < len(b):
        diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _dpkg_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return _sign(ac - bc)
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not diff:
                diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if diff:
            return _sign(diff)
    return 0


def compare_dpkg(a: str, b: str) -> int:
    ea, ua, ra = _dpkg_split(a)
    eb, ub, rb = _dpkg_split(b)
    if ea != eb:
        return _sign(ea - eb)
    return _dpkg_part(ua, ub) or _dpkg_part(ra, rb)


# -- rpm (rpmvercmp, rpm-version(7)) -----------------------------------------------

_RPM_EVR = re.compile(r"(?:([0-9]+):)?([^:-]+)(?:-([^:-]+))?")
_RPM_SEGMENT = re.compile(r"[0-9]+|[A-Za-z]+")
_RPM_DIGITS = re.compile(r"[0-9]*")
_RPM_LETTERS = re.compile(r"[A-Za-z]*")


def _rpm_part(a: str, b: str) -> int:
    """rpmvercmp for one of version or release."""
    if a == b:
        return 0
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not a[i].isalnum() and a[i] not in "~^":
            i += 1
        while j < len(b) and not b[j].isalnum() and b[j] not in "~^":
            j += 1
        a_end, b_end = i >= len(a), j >= len(b)
        if (not a_end and a[i] == "~") or (not b_end and b[j] == "~"):
            if a_end or a[i] != "~":
                return 1
            if b_end or b[j] != "~":
                return -1
            i += 1
            j += 1
            continue
        if (not a_end and a[i] == "^") or (not b_end and b[j] == "^"):
            if a_end:
                return -1
            if b_end:
                return 1
            if a[i] != "^":
                return 1
            if b[j] != "^":
                return -1
            i += 1
            j += 1
            continue
        if a_end or b_end:
            break
        numeric = a[i].isdigit()
        sa = _RPM_SEGMENT.match(a, i)
        assert sa is not None
        seg_a = sa.group()
        sb = (_RPM_DIGITS if numeric else _RPM_LETTERS).match(b, j)
        assert sb is not None
        seg_b = sb.group()
        if not seg_b:
            return 1 if numeric else -1
        i, j = sa.end(), sb.end()
        if numeric:
            seg_a, seg_b = seg_a.lstrip("0"), seg_b.lstrip("0")
            if len(seg_a) != len(seg_b):
                return _sign(len(seg_a) - len(seg_b))
        if seg_a != seg_b:
            return 1 if seg_a > seg_b else -1
    a_end, b_end = i >= len(a), j >= len(b)
    if a_end and b_end:
        return 0
    return -1 if a_end else 1


def _rpm_split(version: str) -> tuple[int, str, str]:
    match = _RPM_EVR.fullmatch(version.strip())
    if match is None:
        raise BadVersion(f"bad rpm version: {version!r}")
    epoch, ver, release = match.groups()
    return int(epoch or 0), ver, release or ""


def compare_rpm(a: str, b: str) -> int:
    """``[epoch:]version[-release]`` in ``rpm.vercmp``'s order: a missing epoch
    is 0 and a missing release is the empty string, so it sorts before any
    release (``1.0 < 1.0-1``)."""
    ea, va, ra = _rpm_split(a)
    eb, vb, rb = _rpm_split(b)
    if ea != eb:
        return _sign(ea - eb)
    result = _rpm_part(va, vb)
    return result or _rpm_part(ra, rb)


# -- apk (apk-tools version.c, apk-package(5)) -------------------------------------

_INVALID, _DIGIT_OR_ZERO, _DIGIT, _LETTER, _SUFFIX, _SUFFIX_NO, _REVISION_NO, _END = range(-1, 7)
_PRE_SUFFIXES = ("alpha", "beta", "pre", "rc")
_POST_SUFFIXES = ("cvs", "svn", "git", "hg", "p")


class _ApkTokens:
    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.type = _DIGIT

    def _next_type(self) -> None:
        text, pos, current = self.text, self.pos, self.type
        if pos >= len(text):
            new = _END
        elif current in (_DIGIT, _DIGIT_OR_ZERO) and text[pos].islower():
            new = _LETTER
        elif current == _LETTER and text[pos].isdigit():
            new = _DIGIT
        elif current == _SUFFIX and text[pos].isdigit():
            new = _SUFFIX_NO
        else:
            char = text[pos]
            new = _INVALID
            if char == ".":
                new = _DIGIT_OR_ZERO
            elif char == "_":
                new = _SUFFIX
            elif char == "-" and pos + 1 < len(text) and text[pos + 1] == "r":
                new = _REVISION_NO
                pos += 1
            pos += 1
        if new < current and not (
            (new == _DIGIT_OR_ZERO and current == _DIGIT)
            or (new == _SUFFIX and current == _SUFFIX_NO)
            or (new == _DIGIT and current == _LETTER)
        ):
            new = _INVALID
        self.pos, self.type = pos, new

    def peek(self) -> int:
        probe = _ApkTokens(self.text)
        probe.pos, probe.type = self.pos, self.type
        return probe.take()

    def take(self) -> int:
        text, i = self.text, self.pos
        if i >= len(text):
            self.type = _END
            return 0
        value = 0
        next_type = _INVALID
        kind = self.type
        if kind == _DIGIT_OR_ZERO and text[i] == "0":
            start = i
            while i < len(text) and text[i] == "0":
                i += 1
            next_type = _DIGIT
            value = -(i - start)
        elif kind in (_DIGIT_OR_ZERO, _DIGIT, _SUFFIX_NO, _REVISION_NO):
            while i < len(text) and text[i].isdigit():
                value = value * 10 + int(text[i])
                i += 1
        elif kind == _LETTER:
            value = ord(text[i])
            i += 1
        elif kind == _SUFFIX:
            rest = text[i:]
            for number, suffix in enumerate(_PRE_SUFFIXES):
                if rest.startswith(suffix):
                    value, next_type, i = number - len(_PRE_SUFFIXES), _SUFFIX_NO, i + len(suffix)
                    break
            else:
                for number, suffix in enumerate(_POST_SUFFIXES):
                    if rest.startswith(suffix):
                        value, next_type, i = number, _SUFFIX_NO, i + len(suffix)
                        break
                else:
                    self.type = _INVALID
                    return -1
        else:
            self.type = _INVALID
            return -1
        self.pos = i
        if i >= len(text):
            self.type = _END
        elif next_type != _INVALID:
            self.type = next_type
        else:
            self._next_type()
        return value


def _apk_valid(version: str) -> bool:
    tokens = _ApkTokens(version)
    while tokens.type not in (_END, _INVALID):
        tokens.take()
    return tokens.type == _END and bool(version) and version[0].isdigit()


def compare_apk(a: str, b: str) -> int:
    for version in (a, b):
        if not _apk_valid(version):
            raise BadVersion(f"bad apk version: {version!r}")
    ta, tb = _ApkTokens(a), _ApkTokens(b)
    av = bv = 0
    while ta.type == tb.type and ta.type not in (_END, _INVALID) and av == bv:
        av = ta.take()
        bv = tb.take()
    if av != bv:
        return _sign(av - bv)
    if ta.type == tb.type:
        return 0
    # Equal so far: the longer version is greater, unless what follows is a
    # pre-release suffix (alpha, beta, pre, rc).
    if ta.type == _SUFFIX and ta.peek() < 0:
        return -1
    if tb.type == _SUFFIX and tb.peek() < 0:
        return 1
    if ta.type > tb.type:
        return -1
    if tb.type > ta.type:
        return 1
    return 0


COMPARATORS: dict[str, Callable[[str, str], int]] = {
    "dpkg": compare_dpkg,
    "rpm": compare_rpm,
    "apk": compare_apk,
}


def compare(kind: PackageFormat, a: str, b: str) -> int:
    """-1, 0 or 1 as ``a`` sorts before, with or after ``b`` in ``kind``'s order."""
    return COMPARATORS[kind](a, b)
