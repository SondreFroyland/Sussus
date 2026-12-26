"""One summary per program of the known vulnerabilities its version matches
(docs/web-products.md, section 5).

An old TeamCity gives 273 ``cve-version-match`` findings, all with the same answer:
upgrade. The summary states it once, with the lowest version that none of them is
listed for, and the HTML report folds the ones that need no attention of their own
(``keeps_article``). As for packages (``packages.py``), findings, counts, JSON and
CSV rows and the diff are unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sussus.findings.models import Finding, Severity
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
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
