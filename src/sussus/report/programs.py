"""The programs a scan found: whether they stand open (docs/web-weaknesses.md, section 7),
and one summary each of the known vulnerabilities their version matches
(docs/web-products.md, section 5).

An old TeamCity gives 273 ``cve-version-match`` findings, all with the same answer:
upgrade. The summary states it once, with the lowest version that none of them is
listed for (but for those whose sources name no version: they stay), and the HTML
report folds the ones that need no attention of their own (``keeps_article``). As for
packages (``packages.py``), findings, counts, JSON and CSV rows and the diff are unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final, Literal

from sussus.findings.models import CheckRun, Finding, ProgramSeen, Severity
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.plugins.programs import PRODUCT_CHECK, Outcome
from sussus.report.model import ReportData, ReportFinding, kev_known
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
    kev: int | None  # None: not known, CISA's catalogue was not in the database
    epss_high: int  # those with an EPSS of at least EPSS_OPEN
    highest: Severity | None  # None when none is rated
    clean_version: str  # "": the data names no version that is free of them all
    top: tuple[ReportFinding, ...]  # the LISTED highest-ranked matches
    # Those whose sources name no version: listed for every release, ``clean_version`` too.
    no_version: int = 0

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
            "matches_without_version": self.no_version,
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
    summaries, known = [], kev_known(report)
    for items in groups.values():
        first = items[0].finding
        assert first.matched is not None
        clean = [i.finding.matched.clean_version for i in items if i.finding.matched is not None]
        named = next(filter(None, clean), "")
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
                kev=sum(1 for i in items if i.finding.kev) or (0 if known else None),
                epss_high=sum(1 for i in items if (i.finding.epss or 0) >= EPSS_OPEN),
                highest=next((s for s in RATED if s in ratings), None),
                clean_version=named,
                no_version=clean.count("") if named else 0,
                top=tuple(items[:LISTED]),
            )
        )
    return summaries


type Access = Literal["open", "setup", "cannot_tell", "sign_up", "public", "closed", "not_checked"]
# The first one that holds for any of its checks, at any of its names, is shown. What cannot
# be told may be worse than a sign-up page, whose finding is named beside it anyway.
_ACCESS: Final[tuple[tuple[Access, frozenset[str]], ...]] = (
    ("open", frozenset({Outcome.OPEN})),
    ("setup", frozenset({Outcome.SETUP})),
    ("cannot_tell", frozenset({Outcome.UNCLEAR, Outcome.NOT_ASKED, Outcome.ERROR})),
    ("sign_up", frozenset({Outcome.SIGN_UP})),
    ("public", frozenset({Outcome.PUBLIC})),
    ("closed", frozenset({Outcome.SAFE})),
)
_ORDER: Final[tuple[Access, ...]] = (*(word for word, _ in _ACCESS), "not_checked")
# Programs that a check of the engine's own tells of, older than those in plugins/programs.py.
PORT_CHECKS: Final = {
    "Apache CouchDB": "couchdb-no-auth",
    "Apache Solr": "solr-no-auth",
    "CouchDB": "couchdb-no-auth",
    "HashiCorp Consul Web UI": "consul-anonymous-access",
    "Jenkins": "jenkins-anonymous-read",
    "Prometheus": "prometheus-no-auth",
}
# The sources that say which versions of a product a vulnerability is in.
_RANGES: Final = ("cvelist", "nvd")


def access(seen: ProgramSeen) -> Access:
    """What the checks say of the program at one name. "closed" is that they found nothing
    open, not that it has a login."""
    said = set(seen.checks.values())
    return next((word for word, outcomes in _ACCESS if said & outcomes), "not_checked")


def _port_access(run: CheckRun | None, found: bool) -> Access:
    if found:
        return "open"
    if run is None or run.status == "not_run":
        return "not_checked"
    return "closed" if run.status == "ran" else "cannot_tell"


def _says_of(
    f: Finding, places: list[ProgramSeen], port_check: str | None, named: set[str]
) -> bool:
    """Whether ``f`` says who gets into the program seen at ``places``. One of the older
    checks at a name (or the address) where nothing named a program counts for each program
    of the port."""
    if port_check is not None and f.plugin_id == port_check:
        at = set(f.sites or ("",))
        return not at.isdisjoint(p.site for p in places) or at.isdisjoint(named)
    return any(p.site in f.sites and f.plugin_id in p.checks for p in places)


@dataclass(frozen=True, slots=True)
class ProgramRow:
    """One program, in one version, on one service."""

    host: str
    proto: str
    port: int | None
    product: str  # "": it has no CPE name
    name: str
    version: str  # "": not read
    summary: ProgramSummary | None  # None: no open known vulnerabilities match it
    access: Access | None = None  # None: not known (no check named it, or an older scan)
    # Its version was looked up in the scan's vulnerability database. If not, no known
    # vulnerability in ``summary`` says nothing.
    compared: bool = True
    # Another version of it on the port has known vulnerabilities, which can be this one's too.
    at_least: bool = False
    suppressed: int = 0  # known vulnerabilities that a triage decision holds on
    # Where it was seen, and where ``access`` holds: names, "" by address.
    sites: tuple[str, ...] = ()
    access_sites: tuple[str, ...] = ()
    weak: tuple[ReportFinding, ...] = ()  # the findings that say so, suppressed ones too

    @property
    def accepted(self) -> bool:
        """A triage decision holds on every finding that says it is open."""
        return bool(self.weak) and all(item.triage is not None for item in self.weak)

    def record(self) -> dict[str, Any]:
        summary = self.summary or ProgramSummary(
            *(self.host, self.proto, self.port, self.product, self.name, self.version),
            *(0, 0, 0, None, "", ()),
        )
        return summary.record() | {
            "product": self.product or None,
            "name": self.name,
            "matches": summary.matches if self.compared else None,
            "kev": summary.kev if self.compared else None,
            "epss_at_least_0_1": summary.epss_high if self.compared else None,
            "matches_at_least": self.at_least and self.compared,
            "suppressed_matches": self.suppressed,
            "version": self.version or None,
            "access": self.access,
            "access_suppressed": self.accepted,
            "sites": list(self.sites),
            "access_sites": list(self.access_sites),
            "weakness_finding_ids": [item.finding.id for item in self.weak],
        }


# Host, proto, port, product (its name when it has no CPE name) and version.
type _Key = tuple[str, str, int | None, str, str]


def _version(one: ProgramSeen, report: ReportData) -> str:
    """The version of the program at one name. Where ``web-product`` read none on the port,
    the one that another check read there."""
    if one.version or not one.product:
        return one.version
    here = [
        c
        for c in report.components
        if (c.host, c.proto, c.port, c.product) == (one.host, one.proto, one.port, one.product)
    ]
    read = {c.version for c in here if c.version}
    by_us = any(c.version for c in here if c.plugin_id == PRODUCT_CHECK)
    return read.pop() if len(read) == 1 and not by_us else ""


def program_rows(report: ReportData) -> list[ProgramRow]:
    """Every program that was recognised or whose version matched: the open ones first, then
    those with known vulnerabilities, the highest-ranked first."""

    def stands_open(row: ProgramRow) -> bool:
        """It can be used as it stands, or a finding about who gets in is more than a note."""
        rated = any(item.finding.severity is not Severity.INFO for item in row.weak)
        return (row.access in ("open", "setup") or rated) and not row.accepted

    matched: dict[_Key, ProgramSummary] = {
        (s.host, s.proto, s.port, s.product or s.name, s.version): s
        for s in program_summaries(report)
    }
    key: _Key
    names = {key: s.name for key, s in matched.items()}
    suppressed: dict[_Key, int] = {}
    for item in report.suppressed:
        f = item.finding
        if place(f) is not None and f.matched is not None:
            key = (f.host, f.proto, f.port, f.component or f.matched.name, f.matched.version)
            suppressed[key] = suppressed.get(key, 0) + 1
            names.setdefault(key, f.matched.name)
    seen: dict[_Key, list[ProgramSeen]] = {}
    for one in report.programs:
        if one.program:
            version = _version(one, report)
            key = (one.host, one.proto, one.port, one.product or one.program, version)
            seen.setdefault(key, []).append(one)
    # A scan without the data, a version that was not read, or a program without a name in
    # NVD: nothing was looked up.
    data = report.info.get("vulndb") or []
    ranges = any(s["source"] in _RANGES and s["last_success"] and s["records"] for s in data)
    looked_up = {
        (c.host, c.proto, c.port, c.product, c.version)
        for c in report.components
        if c.version and ranges
    }
    runs: dict[tuple[str, str, int | None, str, str], CheckRun] = {
        (r.host, r.proto, r.port, r.plugin_id, r.site): r for r in report.check_runs
    }
    named: dict[tuple[str, str, int | None], set[str]] = {}  # where some program was named
    for one in report.programs:
        if one.program:
            named.setdefault((one.host, one.proto, one.port), set()).add(one.site)
    versions: dict[tuple[str, str, int | None, str], set[str]] = {}  # with matches, by program
    for key in (*matched, *suppressed):
        versions.setdefault(key[:4], set()).add(key[4])
    rows = []
    for key in dict.fromkeys([*matched, *suppressed, *seen]):
        places = seen.get(key, [])
        name = places[0].program if places else names[key]
        port_check = PORT_CHECKS.get(name) if places else None
        weak = [
            item
            for item in report.found_on(key[0])
            if (item.finding.proto, item.finding.port) == key[1:3]
            and _says_of(item.finding, places, port_check, named.get(key[:3], set()))
        ]
        if port_check is not None:
            open_at = {site for item in weak for site in item.finding.sites or ("",)}
            words = [
                _port_access(runs.get((*key[:3], port_check, p.site)), p.site in open_at)
                for p in places
            ]
        else:
            words = [access(p) for p in places]
        shown = min(words, key=_ORDER.index) if words else None
        if port_check is not None and weak:
            shown = "open"
        access_sites = tuple(p.site for p, word in zip(places, words, strict=True) if word == shown)
        # A vulnerability of two versions on one port is one finding, counted for one of them.
        shared = bool(versions.get(key[:4], set()) - {key[4]})
        rows.append(
            ProgramRow(
                *key[:3],
                product=places[0].product if places else key[3] if ":" in key[3] else "",
                name=name,
                version=key[4],
                summary=matched.get(key),
                access=shown,
                compared=key in matched or key in suppressed or (key in looked_up and not shared),
                at_least=shared,
                suppressed=suppressed.get(key, 0),
                sites=tuple(one.site for one in places),
                access_sites=access_sites,
                weak=tuple(weak),
            )
        )
    return sorted(rows, key=lambda r: (not stands_open(r), r.summary is None))
