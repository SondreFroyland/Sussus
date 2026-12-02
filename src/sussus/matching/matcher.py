"""Version-based CVE candidates for detected services, from the local database only.

A match here means "the reported version is inside a range some source lists
as affected". It is never proof: distributions back-port fixes without
changing the version number, so every finding is ``possible`` and says so.
Nothing is sent anywhere; the only input besides the scan result is VulnDb.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from sussus.discovery.cpe import ANY, NA, Cpe, parse_cpe23, quote_value
from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    Confidence,
    CvssMetric,
    Evidence,
    Finding,
    Reference,
    Severity,
)
from sussus.matching.eol import eol_finding, observed, packaged_by, plain, versioned_cpes
from sussus.matching.versions import compare, in_range
from sussus.plugins.api import Component
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import Affected, CveRecord, Metric
from sussus.vulndb.sources.osv import VENDOR as OSV_VENDOR
from sussus.vulndb.sources.osv import package_product

PLUGIN_ID = "cve-version-match"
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


def match_service(db: VulnDb, service: Service) -> list[CveMatch]:
    """CVEs whose listed versions include the service's detected version.

    A service without a detected version gets nothing: listing every CVE of a
    product would bury the report in guesses.
    """
    # cve id -> source -> (criterion text, conditional)
    found: dict[str, dict[str, tuple[str, bool]]] = {}
    origin: dict[str, Cpe] = {}
    unclear: dict[str, set[str]] = {}
    for cpe in versioned_cpes(service):
        groups: dict[tuple[str, str], list[Affected]] = {}
        for cve_id, row in db.affected_for(cpe.vendor.lower(), cpe.product.lower()):
            groups.setdefault((cve_id, row.source), []).append(row)
        for (cve_id, source), rows in groups.items():
            hits = [r for r in rows if r.status == "affected" and _contains(r, cpe)]
            if not hits or _CVE_ID.fullmatch(cve_id) is None:
                continue
            exclusions = [_contains(r, cpe) for r in rows if r.status == "unaffected"]
            if True in exclusions:
                continue
            if None in exclusions:
                unclear.setdefault(cve_id, set()).add(source)
            # Conditional only if the source has no unconditional statement that matches.
            conditional = all(r.conditional for r in hits)
            found.setdefault(cve_id, {}).setdefault(source, (_criterion_text(hits[0]), conditional))
            origin.setdefault(cve_id, cpe)

    hint = packaged_by(service)
    matches = []
    for cve_id in sorted(found):
        by_source = found[cve_id]
        sources = tuple(sorted(by_source, key=_trust))
        notes = [
            f"{_label(s)} lists the product as vulnerable only in combination with another"
            " component (platform or configuration)."
            for s in sources
            if by_source[s][1]
        ]
        notes += [
            f"{_label(s)} also lists unaffected versions that could not be compared with"
            " the detected version."
            for s in sorted(unclear.get(cve_id, ()), key=_trust)
            if s in by_source
        ]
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
                criteria=tuple(by_source[s][0] for s in sources),
                conditional=any(by_source[s][1] for s in sources),
                notes=tuple(notes),
            )
        )
    return matches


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
    db: VulnDb, host: Host, service: Service, match: CveMatch, now: datetime
) -> Finding | None:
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
    seen = observed(service, cpe, match.version)
    summary = " ".join((f"{seen}; {listed}.", _VERSION_ONLY, *match.notes))
    product = service.product or plain(cpe.product)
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
        confidence=Confidence.POSSIBLE,
        evidence=Evidence(summary=summary, excerpt=service.banner),
        description=description,
        remediation=(
            f"Upgrade {product} to a release in which {match.cve_id} is fixed, or install the"
            " vendor's or distribution's security update, and confirm the fix on the host."
        ),
        references=_references(record),
        first_seen=now,
        last_seen=now,
    )


def findings_for_host(db: VulnDb, host: Host, now: datetime) -> list[Finding]:
    """Version-match and end-of-life findings for every service of one host."""
    findings: list[Finding] = []
    for service in host.services:
        for match in match_service(db, service):
            finding = _cve_finding(db, host, service, match, now)
            if finding is not None:
                findings.append(finding)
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
    same product name.
    """
    try:
        if component.ecosystem == "npm":
            vendor, product = OSV_VENDOR, package_product(component.name)
            label = f"{component.name} (JavaScript library)"
        else:
            vendor, _, product = component.name.partition(":")
            label = product.replace("\\", "")
        cpe = Cpe(part="a", vendor=vendor, product=product, version=quote_value(component.version))
    except ValueError:
        return []
    library = Service(
        port=service.port,
        proto=service.proto,
        name=service.name,
        product=label,
        version=component.version,
        banner=f"{component.name} {component.version} loaded from {component.seen_at}"[:500],
        cpe23=(cpe.format(),),
        detection="banner",
    )
    findings = []
    for match in match_service(db, library):
        finding = _cve_finding(db, host, library, match, now)
        if finding is not None:
            findings.append(finding)
    eol = eol_finding(db, host, library, now)
    return findings if eol is None else [*findings, eol]
