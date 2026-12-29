"""Tolerant comparison of upstream version strings, and version-range evaluation.

Neither NVD nor the CVE record format defines how version strings are ordered
(docs/data-sources.md, "Still open for the implementer"), so the rules below
are ours. A string that does not fit them is not compared at all: every
function returns None for "cannot tell" and the caller reports nothing rather
than a guess.

Ordering rules
- A version is dot-separated components, optionally followed by a pre-release
  tag. A leading "v" is ignored; letters are compared case-insensitively.
- A component is a number, optionally followed by a letter suffix and a
  second number: "49", "2p1", "2k". Numbers compare numerically
  (1.10 > 1.9, 2026.04 = 2026.4), then the suffix alphabetically with "no
  suffix" first (1.0.2 < 1.0.2k < 1.0.2l), then the second number
  (9.2 < 9.2p1 < 9.2p2 < 9.3). Missing components count as zero (2.4 = 2.4.0).
  Only known patch-level suffixes may carry a number (p, pl, sp, u), and a
  bare suffix is at most two letters (1.0.2k, 1.0.2zh, 4.32.1f).
- alpha < beta < rc < the release itself: "3.0.0-beta2", "3.0.0beta2" and
  "3.0.0.beta2" are the same version and sort before "3.0.0". "10.1.0-M1" and
  "3.0.0.M1" are milestones, between beta and rc: Tomcat's CVE records start their
  ranges there. Every number of that form in the CVE data (2026-12-27) is one. One or
  two digits only: "11.0-M030" is a maintenance release of Windchill.
- "11.6.1+security-01" is Grafana's fixed build of 11.6.1: after 11.6.1 and before
  11.6.2. NVD writes it "11.6.1" with the update "security01". In the CVE data
  (2026-12-29) nobody else writes a version with that word and a number.
- Not compared: anything else after a hyphen ("2.4.52-1ubuntu4" is a package
  revision, "1.1.0-pre1" has no agreed position), any other glued word or
  letter-plus-number ("2.0.0pre1", "2.0.0dev", "5.0.0m1"; "1.0b2" is a beta
  for some projects and a patch level for others), epochs, wildcards, text
  with spaces.
"""

from __future__ import annotations

import re
from functools import lru_cache

from sussus.vulndb.models import Affected

# Longer than any real version; bounds the work done on hostile input.
MAX_VERSION_CHARS = 128

# Three adjacent classes that cannot overlap: matching is linear.
_COMPONENT = re.compile(r"([0-9]+)([a-z]*)([0-9]*)")
_PRE = re.compile(r"(alpha|beta|rc)[.-]?([0-9]*)|(m)([0-9]|[1-9][0-9])")
_PRE_RANK = {"alpha": 0, "beta": 1, "rc": 3}
_MILESTONE = 2
_RELEASE = (4, 0)  # sorts after every pre-release of the same version
_SECURITY_BUILD = 5
_SECURITY = re.compile(r"(?:\\?\+|-)?security-?([0-9]{1,3})$")
# Suffixes that are known to mean "after the release" when a number follows.
_PATCH_LEVEL = frozenset({"p", "pl", "sp", "u"})

# versionType values whose numbers are not upstream release numbers. A
# distribution package version (fix back-ported, epoch, release tag) or a
# commit id must never be compared with a banner version.
_NOT_UPSTREAM = frozenset({"rpm", "deb", "dpkg", "apk", "git", "original_commit_for_fix"})

# Signs that a service was installed from a distribution package.
_DISTRO = re.compile(
    r"debian|ubuntu|raspbian|red ?hat|rhel|centos|rocky ?linux|almalinux|oracle ?linux"
    r"|fedora|suse|alpine|amzn"
    r"|deb[0-9]+u[0-9]+|(?<![a-z0-9])(?:el|fc)[0-9]+",
    re.IGNORECASE,
)

_Component = tuple[int, str, int]
_Key = tuple[tuple[_Component, ...], tuple[int, int]]


@lru_cache(maxsize=65536)
def _key(version: str) -> _Key | None:
    # isascii first: lower() folds a few non-ASCII letters (Kelvin sign) to ASCII.
    if len(version) > MAX_VERSION_CHARS or not version.isascii():
        return None
    text = version.strip().lower()
    if text[:1] == "v" and text[1:2].isdigit():
        text = text[1:]
    build = _SECURITY.search(text)
    if build is not None:
        text = text[: build.start()]
    head, hyphen, tail = text.partition("-")
    parts = head.split(".")
    pre = _RELEASE if build is None else (_SECURITY_BUILD, int(build.group(1)))
    if hyphen or (len(parts) > 1 and _PRE.fullmatch(parts[-1])):
        tag = _PRE.fullmatch(tail if hyphen else parts.pop())
        if tag is None or build is not None:
            return None
        name, number, milestone, count = tag.groups()
        pre = (_MILESTONE, int(count)) if milestone else (_PRE_RANK[name], int(number or 0))
    components: list[_Component] = []
    for index, part in enumerate(parts):
        match = _COMPONENT.fullmatch(part)
        if match is None:
            return None
        number, letters, second = int(match.group(1)), match.group(2), int(match.group(3) or 0)
        if letters in _PRE_RANK:  # "3.0.0beta2": a tag glued to the last component
            if pre != _RELEASE or index != len(parts) - 1:
                return None
            pre, letters, second = (_PRE_RANK[letters], second), "", 0
        elif len(letters) > 2 or (match.group(3) and letters not in _PATCH_LEVEL):
            return None  # "pre1", "dev", "m1", "b2": before or after the release? unknown
        components.append((number, letters, second))
    return tuple(components), pre


def compare(a: str, b: str) -> int | None:
    """-1, 0 or 1 as ``a`` is older than, equal to or newer than ``b``; None if unknown."""
    key_a, key_b = _key(a), _key(b)
    if key_a is None or key_b is None:
        return None
    width = max(len(key_a[0]), len(key_b[0]))
    zero: _Component = (0, "", 0)
    left = (key_a[0] + (zero,) * (width - len(key_a[0])), key_a[1])
    right = (key_b[0] + (zero,) * (width - len(key_b[0])), key_b[1])
    return (left > right) - (left < right)


def is_prerelease(version: str) -> bool:
    """Whether it is an alpha, beta, milestone or release candidate, as far as can be told."""
    key = _key(version)
    return key is not None and key[1] < _RELEASE


def release_numbers(version: str) -> tuple[int, ...] | None:
    """The leading number of each component ("1.1.1w" -> (1, 1, 1)); None if unparseable."""
    key = _key(version)
    return None if key is None else tuple(component[0] for component in key[0])


# Comparator text that CNAs write into a CVE record's "version" field instead of
# lessThan: GitHub's advisory ranges (">= 3.6.0, < 3.6.14", "< 3.5.33", "= 2.0.2",
# about 34,000 rows in the CVE List of 2026-12-04), GitLab's (">=15.0, <15.9.6")
# and others'. Only this strict shape is read: one to four comparators, separated
# by a comma or spaces, each an operator and a version without spaces. Anything
# else ("< commit 2c26939", "=> 2.3.21", "< 7.10 to 7.11") stays an exact version,
# which compares with nothing.
_COMPARATOR = re.compile(rf"(<=|>=|<|>|=)[ ]*([^\s,<>=]{{1,{MAX_VERSION_CHARS}}})")
_SEPARATOR = re.compile(r"[ ]*,[ ]*|[ ]+")
_MAX_COMPARATORS = 4


def comparators(text: str) -> tuple[tuple[str, str], ...] | None:
    """The (operator, version) pairs of a comparator text; None if it is not one."""
    text = text.strip()
    if not text or text[0] not in "<>=" or len(text) > 4 * MAX_VERSION_CHARS:
        return None
    pairs: list[tuple[str, str]] = []
    position = 0
    while position < len(text) and len(pairs) < _MAX_COMPARATORS:
        if pairs:
            gap = _SEPARATOR.match(text, position)
            if gap is None or gap.end() == position:
                return None
            position = gap.end()
        found = _COMPARATOR.match(text, position)
        if found is None:
            return None
        pairs.append((found.group(1), found.group(2)))
        position = found.end()
    return tuple(pairs) if position == len(text) else None


def _satisfies(version: str, pairs: tuple[tuple[str, str], ...]) -> bool | None:
    undecided = False
    for operator, bound in pairs:
        order = compare(version, bound)
        if order is None:
            undecided = True  # another comparator may still exclude the version
            continue
        holds = {
            "<": order < 0,
            "<=": order <= 0,
            ">": order > 0,
            ">=": order >= 0,
            "=": order == 0,
        }[operator]
        if not holds:
            return False
    return None if undecided else True


def in_range(version: str, affected: Affected) -> bool | None:
    """Whether ``version`` is covered by one applicability row; None when undecidable.

    A row without a version and without bounds means "all versions". A version
    field holding comparator text (see :func:`comparators`) is read as the
    range it states. An affected row needs an upper bound or "=" for that: a
    lower bound alone (">= 8.0.0") would report every later release, fixed or
    not; as an unaffected row it is read ("fixed from 8.5.4 on").
    """
    if affected.version_type.strip().lower() in _NOT_UPSTREAM:
        return None
    pairs = comparators(affected.version) if affected.version else None
    if pairs is not None:
        bounded = any(operator in ("<", "<=", "=") for operator, _ in pairs)
        if not bounded and affected.status != "unaffected":
            return None
        return _satisfies(version, pairs)
    if affected.version:
        if version.strip().lower() == affected.version.strip().lower():
            return True  # identical text needs no ordering
        order = compare(version, affected.version)
        return None if order is None else order == 0
    undecided = False
    for bound, inclusive, lower in (
        (affected.start_incl, True, True),
        (affected.start_excl, False, True),
        (affected.end_incl, True, False),
        (affected.end_excl, False, False),
    ):
        # The CVE record format writes "no upper limit" as lessThan "*".
        if not bound or bound == "*":
            continue
        order = compare(version, bound)
        if order is None:
            undecided = True  # another bound may still exclude the version
        elif (order < 0 if lower else order > 0) or (order == 0 and not inclusive):
            return False
    return None if undecided else True


def distro_hint(os_hint: str, *texts: str) -> str:
    """What suggests a distribution package ("Debian", "deb12u3", "el8"); "" if nothing.

    Distributions back-port fixes without changing the upstream version, so a
    version-only match on such a service is weaker. An OS family alone
    ("Linux", "Unix", as nmap reports it) says nothing about packaging.
    """
    for text in (os_hint, *texts):
        found = _DISTRO.search(text)
        if found is not None:
            return found.group(0)
    return ""
