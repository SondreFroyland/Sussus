"""The programs a scan found: whether they stand open (docs/web-weaknesses.md, section 7),
and one summary each of the known vulnerabilities their version matches
(docs/web-products.md, section 5).

An old TeamCity gives 273 ``cve-version-match`` findings, all with the same answer:
upgrade. The summary states it once, with the lowest version that none of them is
listed for, and the HTML report folds the ones that need no attention of their own
(``keeps_article``). As for packages (``packages.py``), findings, counts, JSON and
CSV rows and the diff are unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final, Literal

from sussus.findings.models import Finding, ProgramSeen, Severity
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.plugins.programs import Outcome
from sussus.report.model import ReportData, ReportFinding
from sussus.report.packages import EPSS_OPEN, LISTED, RATED

# Host, proto, port (0: none), product and version: two sites on one port can show the
# same program in two versions.
type Place = tuple[str, str, int, str, str]


@dataclass(frozen=True, slots=True)
class ProgramSummary:
    host: str
    proto: str
    port: int | None
    product: str  # as in ``Finding.component``
    name: str
    version: str
    matches: int
    kev: int
    epss_high: int  # those with an EPSS of at least EPSS_OPEN
    highest: Severity | None  # None when none is rated
    clean_version: str  # "": the data names no version that is free of them all
    top: tuple[ReportFinding, ...]  # the LISTED highest-ranked matches

    def record(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "proto": self.proto,
            "port": self.port,
            "product": self.product,
            "name": self.name,
            "version": self.version,
            "matches": self.matches,
            "kev": self.kev,
            "epss_at_least_0_1": self.epss_high,
            "highest_severity": self.highest.value if self.highest else None,
            "clean_version": self.clean_version or None,
            "top_finding_ids": [item.finding.id for item in self.top],
        }


def place(finding: Finding) -> Place | None:
    """The program a version match belongs to; None for any other finding, and for a
    match stored before the scan kept what it had compared."""
    if finding.plugin_id != MATCH_PLUGIN_ID or finding.matched is None:
        return None
    port, version = finding.port or 0, finding.matched.version
    return finding.host, finding.proto, port, finding.component, version


def program_summaries(report: ReportData) -> list[ProgramSummary]:
    """One summary per program with open matches, the highest-ranked one first."""
    groups: dict[Place, list[ReportFinding]] = {}
    for item in report.findings:  # open findings, highest priority first
        where = place(item.finding)
        if where is not None:
            groups.setdefault(where, []).append(item)
    summaries = []
    for items in groups.values():
        first = items[0].finding
        assert first.matched is not None
        ratings = {i.finding.severity for i in items}
        summaries.append(
            ProgramSummary(
                host=first.host,
                proto=first.proto,
                port=first.port,
                product=first.component,
                name=first.matched.name,
                version=first.matched.version,
                matches=len(items),
                kev=sum(1 for i in items if i.finding.kev),
                epss_high=sum(1 for i in items if (i.finding.epss or 0) >= EPSS_OPEN),
                highest=next((s for s in RATED if s in ratings), None),
                clean_version=first.matched.clean_version,
                top=tuple(items[:LISTED]),
            )
        )
    return summaries


type Access = Literal["open", "setup", "cannot_tell", "closed", "not_checked"]
# The first one that holds for any of its checks, at any of its names, is shown.
_ACCESS: Final[tuple[tuple[Access, frozenset[str]], ...]] = (
    ("open", frozenset({Outcome.OPEN})),
    ("setup", frozenset({Outcome.SETUP})),
    ("cannot_tell", frozenset({Outcome.UNCLEAR, Outcome.ERROR})),
    ("closed", frozenset({Outcome.SAFE})),
)


def access(seen: ProgramSeen) -> Access:
    """What the checks say of the program at one name. "closed" is that they found nothing
    open, not that it has a login."""
    said = set(seen.checks.values())
    return next((word for word, outcomes in _ACCESS if said & outcomes), "not_checked")


@dataclass(frozen=True, slots=True)
class ProgramRow:
    """One program, in one version, on one service."""

    host: str
    proto: str
    port: int | None
    name: str
    version: str  # "": not read
    summary: ProgramSummary | None  # None: no known vulnerabilities match it
    access: Access | None = None  # None: not known (no check named it, or an older scan)
    # Its version was looked up in the scan's vulnerability database. If not, no known
    # vulnerability in ``summary`` says nothing.
    compared: bool = True
    # Where it was seen, and where ``access`` holds: names, "" by address.
    sites: tuple[str, ...] = ()
    access_sites: tuple[str, ...] = ()
    weak: tuple[ReportFinding, ...] = ()  # the findings that say so

    def record(self) -> dict[str, Any]:
        summary = self.summary or ProgramSummary(
            self.host, self.proto, self.port, "", self.name, self.version, 0, 0, 0, None, "", ()
        )
        return summary.record() | {
            "product": summary.product or None,
            "matches": summary.matches if self.compared else None,
            "kev": summary.kev if self.compared else None,
            "epss_at_least_0_1": summary.epss_high if self.compared else None,
            "version": self.version or None,
            "access": self.access,
            "sites": list(self.sites),
            "access_sites": list(self.access_sites),
            "weakness_finding_ids": [item.finding.id for item in self.weak],
        }


def program_rows(report: ReportData) -> list[ProgramRow]:
    """Every program that was recognised or whose version matched: the open ones first, then
    those with known vulnerabilities, the highest-ranked first."""
    matched = {(s.host, s.proto, s.port, s.name, s.version): s for s in program_summaries(report)}
    seen: dict[tuple[str, str, int | None, str, str], list[ProgramSeen]] = {}
    for one in report.programs:
        here = (one.host, one.proto, one.port, one.program, one.version)
        seen.setdefault(here, []).append(one)
    # A scan without a database, a version that was not read, or a program without a name in
    # NVD: nothing was looked up.
    looked_up = {
        (c.host, c.proto, c.port, c.version)
        for c in report.components
        if c.version and report.info.get("vulndb")
    }
    rows = []
    for key in dict.fromkeys([*matched, *seen]):
        places = seen.get(key, [])
        order: tuple[Access, ...] = (*(word for word, _ in _ACCESS), "not_checked")
        words = [access(place) for place in places]
        shown = min(words, key=order.index) if words else None
        weak = [
            item
            for item in report.findings
            for place in places
            if (item.finding.host, item.finding.proto, item.finding.port) == key[:3]
            and item.finding.site == place.site
            and item.finding.plugin_id in place.checks
        ]
        rows.append(
            ProgramRow(
                *key,
                summary=matched.get(key),
                access=shown,
                compared=key in matched or (*key[:3], key[4]) in looked_up,
                sites=tuple(place.site for place in places),
                access_sites=tuple(
                    p.site for p, word in zip(places, words, strict=True) if word == shown
                ),
                weak=tuple(weak),
            )
        )
    return sorted(rows, key=lambda r: (r.access not in ("open", "setup"), r.summary is None))
