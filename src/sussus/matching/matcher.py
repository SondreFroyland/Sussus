"""Version-based CVE candidates for detected services, from the local database only.

A match here means "the reported version is inside a range some source lists
as affected". It is never proof: distributions back-port fixes without
changing the version number, so every finding is ``possible`` and says so.
Nothing is sent anywhere; the only input besides the scan result is VulnDb.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from functools import cmp_to_key
from typing import NamedTuple

from sussus.discovery.cpe import (
    ANY,
    NA,
    Cpe,
    apply_update_split,
    parse_cpe23,
    quote_value,
    same_product,
    with_siblings,
)
from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    ComponentSeen,
    Condition,
    Confidence,
    CvssMetric,
    Evidence,
    Finding,
    Matched,
    Reference,
    Severity,
)
from sussus.matching.eol import (
    eol_finding,
    observed,
    own_name,
    packaged_by,
    plain,
    product_key,
    versioned_cpes,
)
from sussus.matching.rows import (
    ends_in_line,
    has_fix,
    means_a_line,
    meant,
    of_edition,
    own_edition,
    standing,
    states_both_ends,
)
from sussus.matching.versions import comparators, compare, in_range, is_prerelease
from sussus.plugins.api import Component
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import Affected, CveRecord, Metric
from sussus.vulndb.sources.osv import VENDOR as OSV_VENDOR
from sussus.vulndb.sources.osv import package_product

PLUGIN_ID = "cve-version-match"
PRODUCT_PLUGIN_ID = "web-product"  # names a product; its version may be unknown
MAX_STORED_REFERENCES = 5

_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_CVSS_ORDER = ("4.0", "3.1", "3.0", "2.0")
_TRAILING_ANY = re.compile(r"(?::\*)+$")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s")
_VERSION_ONLY = (
    "This is a version comparison only: distributions back-port security fixes without"
    " changing the version number, so the service may already be patched."
)


@dataclass(frozen=True, slots=True)
class CveMatch:
    cve_id: str
    version: str  # the detected version that was compared
    cpe: str  # the service CPE it came from
    sources: tuple[str, ...]  # most trusted first: nvd, cna:*, adp:*
    criteria: tuple[str, ...]  # what each source lists, same order as ``sources``
    conditional: bool  # some source lists the product only together with another component
    notes: tuple[str, ...]
    condition: Condition = ""  # as in ``Finding.condition``
    nameless: bool = False  # no source names a version: every release is listed


def _trust(source: str) -> tuple[int, str]:
    """Sort key: NVD's analysis first, then the CNA, then ADP containers."""
    for rank, prefix in enumerate(("nvd", "cna:", "adp:")):
        if source.startswith(prefix):
            return rank, source
    return 3, source


def _label(source: str) -> str:
    kind, _, name = source.partition(":")
    return f"{kind.upper()} {name}".strip()


def _joined(version: str, update: str) -> str:
    """Version plus update as banners write it: "9.2" + "p1" = "9.2p1"."""
    if update in (ANY, NA):
        return plain(version)
    # Gluing "3" to "1.2" would read as 1.23; the hyphen form is not comparable.
    separator = "" if update[:1].isalpha() else "-"
    return plain(version) + separator + plain(update)


def _contains(row: Affected, cpe: Cpe) -> bool | None:
    """Whether the row covers the detected CPE's version; None when undecidable."""
    full = _joined(cpe.version, cpe.update)
    is_nvd = row.source == "nvd"
    try:
        criterion = parse_cpe23(row.cpe) if row.cpe else None
    except ValueError:
        return None  # the version may have been inside the CPE: not "all versions"
    has_own = bool(row.version or row.start_incl or row.start_excl or row.end_incl or row.end_excl)
    # A CNA row states its versions itself; its CPE only names the product or platform.
    if criterion is None or criterion.version == ANY or (has_own and not is_nvd):
        # NVD applies range bounds to the CPE version attribute alone: its own
        # expansion of "8.6 <= v <= 9.8" lists both 9.8 and 9.8:p1. CNA ranges
        # are written like banners ("8.5p1" to "9.7p1").
        return in_range(plain(cpe.version) if is_nvd else full, row)
    if criterion.version == NA:
        return None  # the criterion names a product without versions
    # An exact criterion is read from the CPE itself, so the update attribute
    # keeps its CPE meaning: "*" is any update (9.2 covers 9.2p1), "-" is none.
    orders = {compare(full, _joined(criterion.version, criterion.update))}
    if criterion.update == ANY:
        orders.add(compare(plain(cpe.version), plain(criterion.version)))
    return True if 0 in orders else None if None in orders else False


def _edition(row: Affected, cpe: Cpe, paired: bool) -> bool | None:
    """Whether the row's software edition covers the detected one; None when unknown.

    NVD lists some versions for one edition only (Consul: "enterprise" or
    "community"). A row for "*" covers every edition, and so does a row for
    "-" (no edition) on its own (CVE-2023-0845: "Consul and Consul
    Enterprise"). A "-" row is the ordinary release, so it also covers a
    detected "*" (Nmap, or a check that cannot tell): Jenkins lists "-"
    (weekly) beside "lts", BIND "-" beside "supported_preview", and none of
    them has a "community" edition. Only a detected concrete edition is
    excluded by a "-" row the same source pairs with other editions
    (``paired``): CVE-2025-11374 lists consul "-" < 1.22.0 beside enterprise
    < 1.21.6, fixed in Enterprise 1.21.6, so Enterprise 1.21.6 is not
    affected. A concrete edition covers the same detected edition, "-" and
    "community" counting as the same. Against a detected "*", a row for a
    concrete edition is a conditional match.
    """
    wanted = _row_edition(row)
    if wanted == ANY or (wanted == NA and (not paired or cpe.sw_edition == ANY)):
        return True
    if cpe.sw_edition == ANY:
        return None
    return _same_edition(cpe.sw_edition) == _same_edition(wanted)


def _row_edition(row: Affected) -> str:
    try:
        return parse_cpe23(row.cpe).sw_edition if row.cpe else ANY
    except ValueError:
        return ANY  # _contains already calls this row undecidable


def _same_edition(value: str) -> str:
    return "community" if value == NA else plain(value).lower()


# The editions of the products whose rows name one (Consul): a version that
# every one of them lists as affected is affected whatever the edition.
_EVERY_EDITION = frozenset({"community", "enterprise"})


def _editions_text(editions: tuple[str, ...]) -> str:
    if len(editions) == 1:
        return f"the {editions[0]} edition"
    return f"the {', '.join(editions[:-1])} and {editions[-1]} editions"


def _every_version(row: Affected) -> bool:
    """A row that names no version at all, such as a CNA's "All" or an empty versions list."""
    if row.version or row.start_incl or row.start_excl or row.end_incl or row.end_excl:
        return False
    try:
        return not row.cpe or parse_cpe23(row.cpe).version == ANY
    except ValueError:
        return False


# CVE List records name the product in free text, and the Apache CNA writes vendor
# "Apache Software Foundation" (sometimes "Apache" or "n/a") and product "Apache
# CouchDB", stored as apache_software_foundation:apache_couchdb, where NVD says
# apache:couchdb (seen for CouchDB, Solr, Camel, OFBiz, DolphinScheduler in the
# CVE List of 2026-12-04, e.g. CVE-2022-24706, CVE-2024-45216). A lookup of
# apache:<product> also reads the CVE List and ADP rows under those spellings.
APACHE_CNA_VENDOR = "apache_software_foundation"


# Other CNA spellings of one CPE product, read from the CVE List: the GitHub CNA
# names a product by its GitHub organisation (etcd-io/etcd in CVE-2026-73499).
CNA_SPELLINGS: dict[tuple[str, str], tuple[tuple[str, str], ...]] = {
    ("etcd", "etcd"): (("etcd-io", "etcd"),),
}
# These only where NVD decides (``match_service``): the rows under them also hold ranges
# that NVD has corrected since. Without that, MySQL's gave 386 wrong matches and 9 right ones.
CNA_SPELLINGS_AFTER_NVD: dict[tuple[str, str], tuple[tuple[str, str], ...]] = {
    ("grafana", "grafana"): (
        ("grafana", "grafana_oss"),
        ("grafana", "grafana_grafana"),
        ("grafana_labs", "grafana_oss_and_enterprise"),
    ),
    ("jenkins", "jenkins"): (("jenkins_project", "jenkins"),),
    ("oracle", "mysql_server"): (("oracle_corporation", "mysql_server"),),
}
GRAFANA_ENTERPRISE = (
    ("grafana", "grafana_enterprise"),
    ("grafana", "grafana_grafana-enterprise"),
    ("grafana_labs", "grafana_oss_and_enterprise"),
)


def _spellings(cpe: Cpe, nvd_decides: bool) -> tuple[tuple[str, str], ...]:
    """Other (vendor, product) spellings whose CNA and ADP rows mean the same product."""
    vendor, product = name = cpe.vendor.lower(), cpe.product.lower()
    if name in CNA_SPELLINGS:
        return CNA_SPELLINGS[name]
    if nvd_decides and name in CNA_SPELLINGS_AFTER_NVD:
        return CNA_SPELLINGS_AFTER_NVD[name]
    if vendor != "apache" or product.startswith("apache_"):
        return ()
    named = f"apache_{product}"
    return ((APACHE_CNA_VENDOR, product), (APACHE_CNA_VENDOR, named), (vendor, named))


def _is_enterprise(cpe: Cpe) -> bool:
    return _same_edition(cpe.sw_edition) == "enterprise"


def _rows(db: VulnDb, cpe: Cpe, nvd_decides: bool) -> list[tuple[str, Affected]]:
    """Every row about the CPE's product: its own spelling, then CNA/ADP aliases.

    ADP rows read through an alias count only for a CVE that neither NVD nor a
    CNA lists for the product: CISA-ADP writes generic "< fix" ranges
    (CVE-2024-38472: httpd "< 2.4.60", where NVD and the CNA start at 2.4.0).
    """
    vendor, product = cpe.vendor.lower(), cpe.product.lower()
    rows = db.affected_for(vendor, product)
    aliased: list[tuple[str, Affected]] = []
    others = _spellings(cpe, nvd_decides)
    if others is CNA_SPELLINGS_AFTER_NVD["grafana", "grafana"] and _is_enterprise(cpe):
        for alias in GRAFANA_ENTERPRISE:
            aliased += [(cve, row) for cve, row in db.affected_for(*alias) if row.source != "nvd"]
    # It holds the open source too: a record about that alone is about both.
    of_its_own = {cve for cve, _ in aliased}
    for alias in others:
        aliased += [
            (cve, row)
            for cve, row in db.affected_for(*alias)
            if row.source != "nvd" and cve not in of_its_own
        ]
    stated = {cve for cve, row in rows + aliased if not row.source.startswith("adp:")}
    rows += [
        (cve, row) for cve, row in aliased if not row.source.startswith("adp:") or cve not in stated
    ]
    if nvd_decides and product == "metabase":
        rows = of_edition(rows, plain(cpe.version))
    return list(dict.fromkeys(rows))


class _Listed(NamedTuple):
    """What one source lists for a CVE that covers the detected version."""

    criterion: str
    platform: bool  # only together with another component (NVD AND configuration)
    editions: tuple[str, ...]  # only for these editions, and the detected one is unknown

    @property
    def conditional(self) -> bool:
        return self.platform or bool(self.editions)


def _criterion_text(row: Affected) -> str:
    name = _TRAILING_ANY.sub("", row.cpe) or row.raw_product or f"{row.vendor}:{row.product}"
    bounds = [
        f"{sign} {bound}"
        for sign, bound in (
            (">=", row.start_incl),
            (">", row.start_excl),
            ("<=", row.end_incl),
            ("<", row.end_excl),
        )
        if bound and bound != "*"
    ]
    if bounds:
        return f"{name} versions {', '.join(bounds)}"
    if row.cpe:
        return name
    return f"{name} {row.version}" if row.version else f"{name} (all versions)"


def match_service(
    db: VulnDb,
    service: Service,
    rows: Mapping[str, list[tuple[str, Affected]]] | None = None,
    nvd_decides: bool | None = None,
) -> list[CveMatch]:
    """CVEs whose listed versions include the service's detected version.

    A service without a detected version gets nothing: listing every CVE of a
    product would bury the report in guesses. ``rows`` (by product, see
    ``_clean_version``) and ``nvd_decides`` replace the lookups in ``db``.

    NVD decides where it says that the version has the fix, or that another edition is meant:
    a row of the CVE List counts then only if it says both from where and to where ("< 8.6.3"
    is what a vendor writes who fixed five lines), or ends in the version's own line. A
    database that an older Sussus filled cannot tell a range from 0 from one without a start,
    so it is compared as before: without that, and without ``rows.py``.
    """
    found: dict[str, dict[str, _Listed]] = {}
    origin: dict[str, Cpe] = {}
    unclear: dict[str, set[str]] = {}
    named: set[str] = set()  # CVEs of which some source names a version
    left_out: dict[str, bool] = {}  # by CVE: NVD states versions, and none of its rows has this
    of_nvd: dict[str, list[Affected]] = {}  # by CVE: its rows about this edition, under any name
    # (CVE, source) with a row that states both ends, or ends in the version's own line
    firm: set[tuple[str, str]] = set()
    lines: set[tuple[str, str]] = set()  # (CVE, source) whose vendor means one line only
    if nvd_decides is None:
        nvd_decides = not db.outdated_sources()
    for cpe in versioned_cpes(service):
        if nvd_decides:
            cpe = own_edition(cpe)
        groups: dict[tuple[str, str], list[Affected]] = {}
        known = _rows(db, cpe, nvd_decides) if rows is None else rows[f"{cpe.vendor}:{cpe.product}"]
        for cve_id, row in known:
            groups.setdefault((cve_id, row.source), []).append(row)
        full = _joined(cpe.version, cpe.update)
        if nvd_decides:
            for key, group in groups.items():
                if key[1].startswith(("cna:", "adp:")):
                    groups[key] = standing(group, full)
        # Sources that state versions for a CVE. Against them, a CNA or ADP that
        # names no version at all ("All", CVE-2018-17188 on CouchDB, which NVD
        # bounds at < 2.3.0) is undecidable, not "every version".
        versioned: dict[str, set[str]] = {}
        for (cve_id, source), group in groups.items():
            if not all(_every_version(r) for r in group):
                versioned.setdefault(cve_id, set()).add(source)
        named |= versioned.keys()
        for (cve_id, source), group in groups.items():
            stated = versioned.get(cve_id, set())
            if source != "nvd" and stated and source not in stated:
                continue
            paired = any(_row_edition(r) not in (ANY, NA) for r in group)
            if source == "nvd" and source in stated:
                own = [r for r in group if _edition(r, cpe, paired) is not False]
                of_nvd.setdefault(cve_id, []).extend(own)
                outside = all(_contains(r, cpe) is False for r in own)
                left_out[cve_id] = left_out.get(cve_id, True) and outside
            hits = [
                (r, edition)
                for r in group
                if r.status == "affected"
                and (edition := _edition(r, cpe, paired)) is not False
                and _contains(r, cpe)
            ]
            if not hits or _CVE_ID.fullmatch(cve_id) is None:
                continue
            exclusions = []
            for r in group:
                if r.status == "unaffected" and (edition := _edition(r, cpe, paired)) is not False:
                    excluded = _contains(r, cpe)
                    exclusions.append(None if excluded and edition is None else excluded)
            if True in exclusions:
                continue
            if None in exclusions:
                unclear.setdefault(cve_id, set()).add(source)
            # Conditional only if the source has no unconditional statement that matches.
            listed = [
                _Listed(
                    _criterion_text(r),
                    r.conditional,
                    () if edition else (_same_edition(_row_edition(r)),),
                )
                for r, edition in hits
            ]
            best = next((item for item in listed if not item.conditional), None)
            # Rows for every edition that all cover the version: the edition does not matter.
            by_edition: dict[str, _Listed] = {}
            for item in listed:
                if item.editions and not item.platform:
                    by_edition.setdefault(item.editions[0], item)
            if best is None and by_edition.keys() >= _EVERY_EDITION:
                criteria = " and ".join(by_edition[e].criterion for e in sorted(by_edition))
                best = _Listed(criteria, False, ())
            if best is None:
                best = _Listed(
                    listed[0].criterion,
                    any(item.platform for item in listed),
                    tuple(sorted({e for item in listed for e in item.editions})),
                )
            found.setdefault(cve_id, {}).setdefault(source, best)
            origin.setdefault(cve_id, cpe)
            if any(states_both_ends(r) or ends_in_line(r, full) for r, _ in hits):
                firm.add((cve_id, source))
            if any(means_a_line(r) for r, _ in hits):
                lines.add((cve_id, source))

    if nvd_decides:
        for cve_id in [cve_id for cve_id, out in left_out.items() if out and cve_id in found]:
            # Or NVD names other editions only: Metabase's flaws "prior to 1.54.22" are those
            # of the paid edition, and the free one is at 0.66.
            cpe, own = origin[cve_id], of_nvd[cve_id]
            fixed = not own or has_fix(own, _joined(cpe.version, cpe.update))
            for source in [s for s in found[cve_id] if s.startswith(("cna:", "adp:"))]:
                key = (cve_id, source)
                if key not in firm and (fixed or key in lines):
                    del found[cve_id][source]
            if not found[cve_id]:
                del found[cve_id]

    hint = packaged_by(service)
    matches = []
    for cve_id in sorted(found):
        by_source = found[cve_id]
        sources = tuple(sorted(by_source, key=_trust))
        notes = []
        for s in sources:
            if by_source[s].platform:
                notes.append(
                    f"{_label(s)} lists the product as vulnerable only in combination with"
                    " another component (platform or configuration)."
                )
            if by_source[s].editions:
                notes.append(
                    f"{_label(s)} lists the affected versions for"
                    f" {_editions_text(by_source[s].editions)} only, and the detected edition"
                    " is unknown."
                )
        notes += [
            f"{_label(s)} also lists unaffected versions that could not be compared with"
            " the detected version."
            for s in sorted(unclear.get(cve_id, ()), key=_trust)
            if s in by_source
        ]
        if cve_id not in named:
            notes.append(
                "The sources name no version, so every release is listed: it may have been"
                " fixed long ago."
            )
        if hint:
            notes.append(
                f"The service looks distribution-packaged ({hint}): the fix may have been"
                " back-ported. Check the distribution's security tracker."
            )
        cpe = origin[cve_id]
        matches.append(
            CveMatch(
                cve_id=cve_id,
                version=_joined(cpe.version, cpe.update),
                cpe=cpe.format(),
                sources=sources,
                criteria=tuple(by_source[s].criterion for s in sources),
                conditional=any(by_source[s].conditional for s in sources),
                condition=_condition([by_source[s] for s in sources]),
                nameless=cve_id not in named,
                notes=tuple(notes),
            )
        )
    return matches


def _condition(listings: list[_Listed]) -> Condition:
    """Empty as soon as one source lists the version without a condition."""
    if any(not one.conditional for one in listings):
        return ""
    return "platform" if any(one.platform for one in listings) else "edition"


def _usable(metrics: tuple[Metric, ...]) -> list[Metric]:
    """Metrics with a known CVSS version and a score in range, best choice first."""
    good = [m for m in metrics if m.cvss_version in _CVSS_ORDER and 0 <= m.base_score <= 10]
    return sorted(good, key=lambda m: (_trust(m.source), _CVSS_ORDER.index(m.cvss_version)))


def _band(score: float) -> Severity:
    """The CVSS qualitative severity rating scale (v3.x and v4.0 specifications)."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW if score > 0 else Severity.INFO


def _title(record: CveRecord) -> str:
    text = " ".join((record.title or _SENTENCE_END.split(record.description, 1)[0]).split())
    if len(text) > 120:
        text = text[:117] + "..."
    return f"{record.cve_id}: {text or 'no description in the local database'}"


def _references(record: CveRecord) -> tuple[Reference, ...]:
    refs = [
        Reference(url=f"https://nvd.nist.gov/vuln/detail/{record.cve_id}", title="NVD"),
        Reference(url=f"https://www.cve.org/CVERecord?id={record.cve_id}", title="CVE.org"),
    ]
    stored = sorted(record.references, key=lambda ref: (_trust(ref[0]), ref[1]))
    # Stored URLs are untrusted text: only plain web links, each once.
    urls = dict.fromkeys(
        url for _, url in stored if url.startswith(("https://", "http://")) and len(url) <= 2048
    )
    refs += [Reference(url=url) for url in list(urls)[:MAX_STORED_REFERENCES]]
    return tuple(refs)


def _cve_finding(
    db: VulnDb,
    host: Host,
    service: Service,
    match: CveMatch,
    now: datetime,
    product: str,
    matched: Matched,
    seen: str = "",
) -> Finding | None:
    """The finding of one match, or None for a rejected CVE. ``product`` and
    ``matched`` are those of all the matches it belongs to."""
    record = db.cve(match.cve_id) or CveRecord(match.cve_id)
    if record.state == "REJECTED":
        return None
    metrics = _usable(record.metrics)
    severity, severity_source = Severity.UNRATED, "none"  # not assessed is not "low"
    if metrics:
        best = metrics[0]
        severity = _band(best.base_score)
        severity_source = f"{best.source} CVSS {best.cvss_version}"
    cvss = tuple(
        CvssMetric(
            version="4.0" if m.cvss_version == "4.0" else "3.1",
            vector=m.vector,
            base_score=m.base_score,
            source=m.source,
        )
        for m in metrics
        if m.cvss_version in ("4.0", "3.1")
    )
    epss = db.epss(match.cve_id)
    cpe = parse_cpe23(match.cpe)
    listed = "; ".join(
        f"{_label(source)} lists {criterion} as affected"
        for source, criterion in zip(match.sources, match.criteria, strict=True)
    )
    seen = seen or observed(service, cpe, match.version)
    summary = " ".join((f"{seen}; {listed}.", _VERSION_ONLY, *match.notes))
    description = record.description
    if "disputed" in record.tags:
        description = f"{description} This CVE is tagged as disputed.".strip()
    return Finding(
        id=Finding.new_id(host.address, service.proto, service.port, PLUGIN_ID, match.cve_id),
        host=host.address,
        hostname=host.hostnames[0] if host.hostnames else None,
        port=service.port,
        proto=service.proto,
        plugin_id=PLUGIN_ID,
        title=_title(record),
        severity=severity,
        severity_source=severity_source,
        cvss=cvss,
        cve=(match.cve_id,),
        cwe=tuple(dict.fromkeys(cwe for _, cwe in record.cwes)),
        kev=db.kev(match.cve_id) is not None,
        epss=epss[0] if epss is not None and 0 <= epss[0] <= 1 else None,
        changed=record.modified[:10],
        confidence=Confidence.POSSIBLE,
        evidence=Evidence(summary=summary, excerpt=service.banner),
        component=product,
        matched=matched,
        condition=match.condition,
        description=description,
        remediation=(
            f"Upgrade {matched.name} to a release in which {match.cve_id} is fixed, or install the"
            " vendor's or distribution's security update, and confirm the fix on the host."
        ),
        references=_references(record),
        first_seen=now,
        last_seen=now,
    )


def _fixed(row: Affected) -> Iterator[str]:
    """The versions a row names as the first one it does not cover."""
    if row.status == "unaffected":
        yield from (row.version, row.start_incl)
    yield row.end_excl
    yield from (bound for sign, bound in comparators(row.version) or () if sign == "<")


def _last_affected(row: Affected) -> Iterator[str]:
    """The versions a row names as the last one it covers."""
    if row.status == "affected":
        pairs = comparators(row.version)
        yield row.end_incl
        yield from (bound for sign, bound in pairs or (("<=", _exact(row)),) if sign == "<=")


def _exact(row: Affected) -> str:
    """The one version an exact row names, patch level included ("9.2p1")."""
    try:
        cpe = parse_cpe23(row.cpe) if row.source == "nvd" and row.version else None
    except ValueError:
        cpe = None
    if cpe is None or cpe.version in (ANY, NA):
        return row.version
    return _joined(cpe.version, cpe.update)


def _starts(row: Affected) -> Iterator[str]:
    """The versions from which a row covers what follows."""
    if row.status == "affected":
        yield from (row.start_incl, row.start_excl)
        yield from (bound for sign, bound in comparators(row.version) or () if sign[0] == ">")


def _ascending(a: str, b: str) -> int:
    return compare(a, b) or 0


def _clean_version(db: VulnDb, service: Service, matches: list[CveMatch]) -> str:
    """The lowest version above the detected one that none of ``matches`` (all of one
    product) is listed for; "> 2.63.1" when the sources only name the last affected
    version, and "" when they name neither.

    Only versions the sources name are tried, each against every one of the CVEs: a
    later branch can still be affected by a CVE that is fixed in this one. A version that
    a row cannot be compared with, though the detected one could, is not clean; nor is a
    pre-release an answer for someone who runs a release. A CVE whose sources name no version
    at all is passed over: every release is listed for it, and there would be no answer.
    """
    detected = matches[0].version
    own = parse_cpe23(matches[0].cpe)
    # Every name of the product: a row under one that did not match now can match later. The
    # edition stays: someone who runs a weekly Jenkins is not told of a long-term one.
    here = {"version": own.version, "update": own.update, "sw_edition": own.sw_edition}
    names = list(
        {
            (cpe.vendor, cpe.product): replace(cpe, **here)
            for cpe in map(parse_cpe23, (*(match.cpe for match in matches), *service.cpe23))
            if same_product(own, cpe)
        }.values()
    )
    # Per CVE, per product name: the rows to try a version against.
    listed: dict[str, dict[str, list[tuple[str, Affected]]]] = {
        match.cve_id: {f"{cpe.vendor}:{cpe.product}": [] for cpe in names} for match in matches
    }
    nvd_decides = not db.outdated_sources()
    for cpe in names:
        for cve, row in _rows(db, cpe, nvd_decides):
            if cve in listed:
                row = meant(row) if nvd_decides else row
                listed[cve][f"{cpe.vendor}:{cpe.product}"].append((cve, row))
    if nvd_decides:
        for cve, by_name in list(listed.items()):
            if all(_every_version(row) for rows in by_name.values() for _, row in rows):
                del listed[cve]
    blocking = list(listed)
    compared = [
        (number, row)
        for number, cpe in enumerate(names)
        for rows in listed.values()
        for _, row in rows[f"{cpe.vendor}:{cpe.product}"]
        # One half of a range that Jenkins and Atlassian split says nothing of its end.
        if row.status == "affected" and row.end_excl != "unspecified"
        if _contains(row, cpe) is not None
    ]

    def is_clean(version: str) -> bool:
        cpes = [
            apply_update_split(replace(cpe, version=quote_value(version), update=ANY))
            for cpe in names
        ]
        tried = service.model_copy(update={"cpe23": tuple(cpe.format() for cpe in cpes)})
        for cve in blocking:
            if match_service(db, tried, listed[cve], nvd_decides):
                # Most likely in the way of the next version too: tried first there.
                blocking.remove(cve)
                blocking.insert(0, cve)
                return False
        return all(_contains(row, cpes[number]) is not None for number, row in compared)

    def named(bounds: Callable[[Affected], Iterator[str]], least: int) -> list[str]:
        found = {
            bound.strip().removeprefix("v")
            for by_name in listed.values()
            for rows in by_name.values()
            for _, row in rows
            for bound in bounds(row)
        }
        later = []
        for version in found:
            if own.product == "metabase" and version[:2] != detected[:2]:
                continue  # the other edition's number for a release: 1.52.16 is before 0.55.13
            order = compare(version, detected) if version else None
            if order is not None and order >= least:
                later.append(version)
        return sorted(later, key=cmp_to_key(_ascending))

    fixed = named(_fixed, 1)
    for version in fixed:
        if (not is_prerelease(version) or is_prerelease(detected)) and is_clean(version):
            return version
    # Or later than the last affected one, when nothing at all is named after that.
    last = next(reversed(named(_last_affected, 0)), "")
    named_later = (*fixed[-1:], *named(_starts, 1)[-1:])
    if not last or any(_ascending(version, last) > 0 for version in named_later):
        return ""
    after = last.partition("-")[0] if is_prerelease(last) else last + ".1"
    return f"> {last}" if is_clean(after) else ""


def _match_findings(
    db: VulnDb,
    host: Host,
    service: Service,
    now: datetime,
    seen: str = "",
) -> list[Finding]:
    """The findings of a service's version matches, product by product."""
    products: dict[str, list[CveMatch]] = {}
    names = [parse_cpe23(cpe) for cpe in service.cpe23]
    for match in match_service(db, service):
        cpe = parse_cpe23(match.cpe)
        products.setdefault(product_key(own_name(service, cpe)), []).append(match)
    findings = []
    for product, matches in products.items():
        cpe = parse_cpe23(matches[0].cpe)
        # The service's own name is that of its first product (nginx, then Passenger).
        named = service.product if same_product(names[0], cpe) else ""
        clean = _clean_version(db, service, matches)
        matched = Matched(
            name=named or plain(cpe.product), version=matches[0].version, clean_version=clean
        )
        for match in matches:
            # Every release is listed for this one, the clean version too.
            own = matched.model_copy(update={"clean_version": ""}) if match.nameless else matched
            finding = _cve_finding(db, host, service, match, now, product, own, seen)
            if finding is not None:
                findings.append(finding)
    return findings


def findings_for_host(db: VulnDb, host: Host, now: datetime) -> list[Finding]:
    """Version-match and end-of-life findings for every service of one host."""
    findings: list[Finding] = []
    for service in host.services:
        findings += _match_findings(db, host, service, now)
        eol = eol_finding(db, host, service, now)
        if eol is not None:
            findings.append(eol)
    return findings


def component_findings(
    db: VulnDb, host: Host, service: Service, component: Component, now: datetime
) -> list[Finding]:
    """CVE findings for a component a check found on ``service`` (e.g. a JavaScript library).

    The component is matched like a service whose product is the package: by
    the rows OSV stored under vendor "npm", and by free-text CNA rows with the
    same product name. A "cpe" component is matched by its CPE name, with its
    edition when the check knows it, and the evidence says where the check
    read the version ("GET /api/v1/status/buildinfo reports Prometheus 3.16.0").
    """
    seen = ""
    try:
        if component.ecosystem == "npm":
            vendor, product = OSV_VENDOR, package_product(component.name)
            label = f"{component.name} (JavaScript library)"
            banner = f"{component.name} {component.version} loaded from {component.seen_at}"
        else:
            vendor, _, product = component.name.partition(":")
            label = component.display_name or product.replace("\\", "")
            where = component.seen_at
            where = f"GET {where}" if where.startswith("/") else where[:1].upper() + where[1:]
            seen = banner = f"{where} reports {label} {component.version}"
        edition = quote_value(component.edition) if component.edition else ANY
        cpe = Cpe(
            part="a",
            vendor=vendor,
            product=product,
            version=quote_value(component.version),
            sw_edition=edition,
        )
    except ValueError:
        return []
    library = Service(
        port=service.port,
        proto=service.proto,
        name=service.name,
        product=label,
        version=component.version,
        banner=banner[:500],
        cpe23=tuple(name.format() for name in with_siblings(cpe)),
        detection="banner",
    )
    findings = _match_findings(db, host, library, now, seen[:500])
    eol = eol_finding(db, host, library, now, seen=seen[:500])
    if eol is not None:
        findings.append(eol)
    return [f.model_copy(update={"component": component.key}) for f in findings]


# Starts the sentence below, so that a resumed scan replaces it.
_EXPLOITED = " Which version runs here is not known, and "


def unknown_versions(
    db: VulnDb, findings: list[Finding], seen: list[ComponentSeen], hosts: Sequence[Host] = ()
) -> list[Finding]:
    """The findings that name a product without its version, with how many of the
    product's known vulnerabilities are exploited (CISA KEV): the reason to look by hand.

    Not where another check or service detection read the version: then the matches say
    it better. Returns only the findings that change.
    """
    known = {(c.host, c.proto, c.port, c.product) for c in seen if c.version}
    known |= {
        (host.address, service.proto, service.port, product_key(name))
        for host in hosts
        for service in host.services
        for cpe in versioned_cpes(service)
        for name in with_siblings(cpe)
    }
    changed = []
    for finding in findings:
        place = (finding.host, finding.proto, finding.port, finding.component)
        if finding.plugin_id != PRODUCT_PLUGIN_ID or not finding.component or place in known:
            continue
        vendor, _, product = finding.component.partition(":")
        cves = {
            cve
            for name in with_siblings(Cpe(part="a", vendor=vendor, product=product))
            for cve, row in db.affected_for(name.vendor, name.product)
            if row.status == "affected" and row.vendor == name.vendor and not row.conditional
        }
        exploited = sorted(
            (cve for cve in cves if _CVE_ID.fullmatch(cve) and db.kev(cve) is not None),
            key=lambda cve: [int(part) for part in cve.split("-")[1:]],
            reverse=True,
        )
        if not exploited:
            continue
        names = ", ".join(exploited[:3]) + (" and others" if len(exploited) > 3 else "")
        are = "is" if len(exploited) == 1 else "are"
        summary = (
            finding.evidence.summary.partition(_EXPLOITED)[0]
            + f"{_EXPLOITED}{len(exploited)} of the program's known vulnerabilities {are} in"
            f" CISA's list of exploited ones (KEV): {names}. Check the version by hand."
        )
        evidence = finding.evidence.model_copy(update={"summary": summary[:1000]})
        unread = {"evidence": evidence, "exploited_versions": tuple(exploited)}
        changed.append(finding.model_copy(update=unread))
    return changed


def exploit_data(db: VulnDb, findings: list[Finding]) -> list[Finding]:
    """Findings that name CVEs, with CISA KEV and EPSS from the local database. A match on
    what a check read also gets the day its CVE was last changed: the check compared it while
    the scan ran, and a sync can have ended since that read the sources anew.

    A check that tests a flaw directly (``smb-ms17-010``) names its CVEs but
    cannot know whether they are exploited in the wild; without this its
    confirmed finding ranks below every version guess on a KEV CVE. A finding
    is in KEV when any of its CVEs is; its EPSS is the highest of theirs.
    Returns only the findings that change; values already set are kept.
    """
    changed: list[Finding] = []
    for finding in findings:
        if not finding.cve:
            continue
        kev = finding.kev or any(db.kev(cve) is not None for cve in finding.cve)
        scores = [
            row[0] for row in (db.epss(cve) for cve in finding.cve) if row and 0 <= row[0] <= 1
        ]
        epss = finding.epss
        if scores and (epss is None or max(scores) > epss):
            epss = max(scores)
        day = finding.changed
        if finding.plugin_id == PLUGIN_ID and (record := db.cve(finding.cve[0])):
            day = record.modified[:10]
        if (kev, epss, day) != (finding.kev, finding.epss, finding.changed):
            update = {"kev": kev, "epss": epss, "changed": day}
            changed.append(finding.model_copy(update=update))
    return changed
