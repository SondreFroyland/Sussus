"""What the vendors' own rows mean, and which of them count for one version.

NVD writes ranges in one way. In the CVE List every vendor has its own, and some of them
read wrongly when they are taken at their word. These rules are for the rows of the CVE List
(CNA and ADP) only. They were tried on eleven server programs in 176 versions, against the
text of each CVE (docs/ssh-windows-programs.md, section 5.1; what must not be done is in
tests/cases/windows_programs/README.md).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import replace

from sussus.discovery.cpe import ANY, NA, Cpe
from sussus.matching.eol import plain
from sussus.matching.versions import comparators, compare, release_numbers
from sussus.vulndb.models import Affected

# PostgreSQL marks its own records "rpm" and writes ordinary versions in them ("16.16"). The
# version of a package ("0:16.4-1.el9") still compares with nothing.
_POSTGRESQL = ("postgresql", frozenset({"", "postgresql"}))
# A range as one text, both ends included: "12.1.0 to 12.1.12" (Atlassian). Without the word it
# can be a version and its build; Oracle ("8.4.0-8.4.13", since 2026) and Joomla mean a range.
_ORACLE = ("oracle_corporation", "oracle")
_DASH_IS_TO = (*_ORACLE, "joomla_project")
_FROM_TO = re.compile(
    r"([0-9]{1,6}(?:\.[0-9]{1,6}){1,3})(-| - | to | through )([0-9]{1,6}(?:\.[0-9]{1,6}){1,3})"
)
_WILDCARD = re.compile(r"([0-9]{1,6}(?:\.[0-9]{1,6}){0,3})\.\*")


def meant(row: Affected) -> Affected:
    """The row as its vendor means it."""
    if row.source == "nvd":
        return row
    product, vendors = _POSTGRESQL
    if row.version_type.strip().lower() == "rpm" and row.product == product:
        if row.vendor in vendors and not row.cpe.startswith("cpe:2.3:o:"):
            return replace(row, version_type="custom")
    elif both := _FROM_TO.fullmatch(row.version):
        if both[2] != "-" or row.vendor in _DASH_IS_TO:
            return replace(row, version="", start_incl=both[1], end_incl=both[3])
    elif row.status == "affected" and (bounds := _bounds(row.version)) is not None:
        return replace(
            row,
            version="",
            start_incl=bounds.get("start_incl", ""),
            start_excl=bounds.get("start_excl", ""),
            end_incl=bounds.get("end_incl", ""),
            end_excl=bounds.get("end_excl", ""),
        )
    elif row.status == "unaffected" and (row.end_incl or row.end_excl):
        # Jenkins: unaffected from 2.580.2 to 2.580.*, the end of that line. In an affected
        # row the same text is a guess of the vendor's, and gave false matches (MariaDB).
        line = _WILDCARD.fullmatch(row.end_incl or row.end_excl)
        if line is not None:
            numbers = [int(number) for number in line[1].split(".")]
            after = ".".join(map(str, (*numbers[:-1], numbers[-1] + 1)))
            return replace(row, end_incl="", end_excl=after)
    return row


_EITHER = re.compile(r"v?(?:x\.|(?=[2-9][0-9]\.))")
_FREE, _PAID = "0", "1"


def of_edition(rows: Iterable[tuple[str, Affected]], version: str) -> list[tuple[str, Affected]]:
    """The rows on Metabase, by CVE, that are about the edition of ``version``, with its
    numbers. A release is 0.56.3 in the free edition and 1.56.3 in the paid one, and "x.56.3" or
    "56.3" in a record is both. What only names 1.x is about the paid one (CVE-2026-33725). That
    holds the free one too: 0.63.18 stands for 1.63.18, unless the record names both.

    Compared as numbers "< 1.53.8" is every 0.x, and "< 55.13" every release (CVE-2025-30371,
    CVE-2026-22805)."""
    rows = [(cve, row if row.source == "nvd" else meant(row)) for cve, row in rows]
    edition = version.partition(".")[0]
    if edition not in (_FREE, _PAID):
        return rows
    paid = {(cve, row.source) for cve, row in rows if _edition(row) == _PAID}

    def own(bound: str) -> str:
        if either := _EITHER.match(bound):
            return f"{edition}.{bound[either.end() :]}"
        return edition + bound[1:] if bound.startswith(f"{_FREE}.") else bound

    return [
        (cve, row)
        if row.source == "nvd"
        else (
            cve,
            replace(
                row,
                version=own(row.version),
                start_incl=own(row.start_incl),
                start_excl=own(row.start_excl),
                end_incl=own(row.end_incl),
                end_excl=own(row.end_excl),
            ),
        )
        for cve, row in rows
        if row.source == "nvd"
        or _edition(row) in ("", edition)
        or (edition == _PAID and (cve, row.source) not in paid)
    ]


def _edition(row: Affected) -> str:
    """Which edition's numbers a row on Metabase has; "" for neither or both."""
    bound = row.version or row.end_excl or row.end_incl or row.start_incl or row.start_excl
    first, dot, _ = bound.removeprefix("v").partition(".")
    return first if dot and first in (_FREE, _PAID) else ""


_FIELDS = {">": "start_excl", ">=": "start_incl", "<": "end_excl", "<=": "end_incl"}


def _bounds(text: str) -> dict[str, str] | None:
    """The bounds in a text such as GitHub's "<= 2.11.27, < 2.11.28", by field. None for any
    other text, and for one without an end: that would be every later version."""
    pairs = comparators(text) or ()
    bounds = {_FIELDS[sign]: bound for sign, bound in pairs if sign in _FIELDS}
    ends = "end_excl" in bounds or "end_incl" in bounds
    return bounds if ends and len(bounds) == len(pairs) else None


def _from_the_first(rows: Sequence[Affected]) -> list[Affected]:
    """The rows of a record whose ranges are split over two rows each: "from 2.320 to
    unspecified", then "to 2.355" (converted from before the CVE format of 2022).

    Read apart, the second one says that every version before 2.320 has the flaw too. No
    version before the first start does. One between two ranges is left as it was, because the
    vendor names the lines that got a fix: Confluence 7.7 has CVE-2022-26134, which lists
    "from 1.3.0 before 7.4.17" and "from 7.13.0 before 7.13.7".
    """
    starts = [
        row.start_incl
        for number, row in enumerate(rows[:-1], 1)
        if row.status == "affected" and row.end_excl == "unspecified" and _only_ends(rows[number])
    ]
    if not starts or len(starts) != sum(map(_only_ends, rows)):
        return list(rows)
    first = ""
    for start in starts:
        number = start.removeprefix("next of ").removeprefix("LTS ")  # Atlassian, Jenkins
        if release_numbers(number) is None:
            return list(rows)
        if not first or compare(number, first.removeprefix("next of ")) == -1:
            first = start.removeprefix("LTS ")
    own = Affected("", "", "", start_incl=first)
    if first.startswith("next of "):
        own = Affected("", "", "", start_excl=first.removeprefix("next of "))
    return [
        replace(row, start_incl=own.start_incl, start_excl=own.start_excl)
        if _only_ends(row)
        else row
        for row in rows
    ]


def _only_ends(row: Affected) -> bool:
    starts = row.version or row.start_incl or row.start_excl
    return row.status == "affected" and not starts and bool(row.end_incl or row.end_excl)


def _end(row: Affected) -> tuple[str, bool]:
    """The version at which an affected row stops, and whether that one is still affected."""
    if row.end_excl:
        return row.end_excl, False
    return row.end_incl or row.version, True


def _line(version: str) -> tuple[int, ...]:
    """The version line a release belongs to: 8.0.46 is one of 8.0, 16.16 one of 16."""
    numbers = release_numbers(version) or ()
    return numbers[:-1] if len(numbers) > 1 else numbers


def _is_open(row: Affected) -> bool:
    bounds = row.version or row.end_incl or row.end_excl
    return row.status == "affected" and not bounds and bool(row.start_incl or row.start_excl)


def _closed(row: Affected, siblings: Sequence[Affected]) -> Affected:
    """An open range ends where the first line that got a fix starts: nginx lists "1.13.0 and
    later" beside "1.30.0 to 1.30.9" and "1.31.0 to 1.31.11", and 1.32.0 has the fix."""
    starts = [
        other.start_incl or other.start_excl or "0"
        for other in siblings
        if other.status == "affected" and (other.end_incl or other.end_excl)
    ]
    first = ""
    for start in starts:
        if not first or compare(start, first) == -1:
            first = start
    if first and compare(row.start_incl or row.start_excl, first) == -1:
        return replace(row, end_excl=first)
    return row


def _ends_in(
    rows: Sequence[Affected], line: tuple[int, ...], length: int
) -> list[tuple[str, bool]]:
    """Where the affected rows stop that end in this line, written with as many numbers.

    "Before 3.0.0" is where the older versions stop, and no fix in the 3.0 line: SABnzbd 3.0.2
    has CVE-2021-29488, which lists "< 3.0.0" beside "< 3.2.1". "Before 8.5.0" can be one: Jira
    8.5 got it from the start (CVE-2020-14172)."""
    return [
        _end(row)
        for row in rows
        if row.status == "affected"
        and (numbers := release_numbers(_end(row)[0])) is not None
        and len(numbers) == length
        and _line(_end(row)[0]) == line
        and (not row.end_excl or length < 3 or any(numbers[1:]))
    ]


def _past(version: str, end: tuple[str, bool]) -> bool:
    order = compare(version, end[0])
    return order == 1 or (order == 0 and not end[1])


def standing(rows: Sequence[Affected], version: str) -> list[Affected]:
    """The rows of one source for one CVE that count for ``version``.

    A fix in the version's own line counts more than a row that ends in another line. MySQL
    lists "up to 8.0.35" beside "up to 8.2.0": 8.0.46 has the fix, and is not one of the
    versions before 8.2.0 that are meant. A row that starts after that fix still counts.
    """
    rows = _from_the_first([meant(row) for row in rows])
    rows = [_closed(row, rows) if _is_open(row) else row for row in rows]
    line, length = _line(version), len(release_numbers(version) or ())
    ends = _ends_in(rows, line, length)
    if not length or not ends or not all(_past(version, end) for end in ends):
        return rows
    last = ends[0][0]
    for end, _ in ends[1:]:
        if compare(end, last) == 1:
            last = end

    def of_another_line(row: Affected) -> bool:
        if row.status != "affected" or row.version:
            return False
        start = row.start_incl or row.start_excl
        if start and compare(start, last) != -1:
            return False
        end = _end(row)[0]
        return not end or (release_numbers(end) is not None and _line(end) != line)

    return [row for row in rows if not of_another_line(row)]


def ends_in_line(row: Affected, version: str) -> bool:
    """Whether the row ends in the version's own line. Then it is about this version, and says
    more than a fix that NVD names: Jira 8.13.14 has CVE-2021-43941, fixed in 8.13.15 by the
    text and the vendor's row, and in 8.13.5 by NVD. Two numbers are too few to tell a line
    from the whole program: every weekly Jenkins is a 2.x."""
    length = len(release_numbers(version) or ())
    return length > 2 and bool(_ends_in([row], _line(version), length))


def has_fix(rows: Sequence[Affected], version: str) -> bool:
    """Whether NVD's rows name a fix that ``version`` has: the one in its own line, or all.

    NVD is often silent about old versions: it names the ones it looked at, or the lines that
    are still maintained. Nor is "up to and including 2.33.0" a fix: that is what was known then.
    """
    rows = [row for row in rows if row.end_excl]
    ends = [_end(row) for row in rows]
    own = _ends_in(rows, _line(version), len(release_numbers(version) or ()))
    return any(found and all(_past(version, end) for end in found) for found in (ends, own))


def means_a_line(row: Affected) -> bool:
    """Whether the vendor names every line that is affected. Oracle's "8.0.35 and prior" is
    about 8.0 only, and Jenkins' "2.314 and earlier" is not about the long-term releases."""
    return row.vendor in (*_ORACLE, "jenkins_project")


def states_both_ends(row: Affected) -> bool:
    """Whether the row says from where to where, or names one version."""
    if row.version:
        operators = {operator for operator, _ in comparators(row.version) or (("=", ""),)}
        return "=" in operators or bool(operators & {">", ">="} and operators & {"<", "<="})
    return bool(row.start_incl or row.start_excl) and bool(row.end_incl or row.end_excl)


def own_edition(cpe: Cpe) -> Cpe:
    """Jenkins with the edition that the form of its version tells, when nothing else did: a
    weekly release has two numbers, a long-term one three. NVD lists them as "-" and "lts"."""
    if (cpe.vendor, cpe.product, cpe.sw_edition) != ("jenkins", "jenkins", ANY):
        return cpe
    numbers = release_numbers(plain(cpe.version))
    edition = {2: NA, 3: "lts"}.get(len(numbers or ()))
    return replace(cpe, sw_edition=edition) if edition else cpe
