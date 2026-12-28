"""End-of-life check: is the detected release cycle past its end of life?

Uses only the local copy of endoflife.date. The verdict is recomputed from the
end-of-life date at scan time, because the source's own ``isEol`` flag is as
old as the last sync (docs/data-sources.md, "endoflife.date").
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, date, datetime

from sussus.discovery.cpe import ANY, NA, Cpe, parse_cpe23, same_product
from sussus.discovery.models import Host, Service
from sussus.findings.models import Confidence, Evidence, Finding, Reference, Severity
from sussus.matching.versions import distro_hint, release_numbers
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import EolProduct, EolRelease

PLUGIN_ID = "software-eol"
SEVERITY_SOURCE = "sussus policy: unsupported software receives no security fixes"


def plain(value: str) -> str:
    """A CPE attribute value without the formatted-string quoting."""
    return value.replace("\\", "")


def product_key(cpe: Cpe) -> str:
    """``Finding.component`` for a product seen as a CPE: "php:php", as in ``Component.key``."""
    return f"{cpe.vendor}:{cpe.product}"


def own_name(service: Service, cpe: Cpe) -> Cpe:
    """The first name the service itself has for the product of ``cpe``: one product can match
    under several vendors' names, and its findings have one ``component``."""
    return next((name for name in versioned_cpes(service) if same_product(name, cpe)), cpe)


def versioned_cpes(service: Service) -> Iterator[Cpe]:
    """The service's CPEs that carry a version. Without one nothing is matched."""
    for text in service.cpe23:
        try:
            cpe = parse_cpe23(text)
        except ValueError:
            continue
        if cpe.version not in (ANY, NA):
            yield cpe


def observed(service: Service, cpe: Cpe, version: str) -> str:
    """What was seen on the target, e.g. "Banner reports Apache httpd 2.4.49"."""
    how = "Banner reports" if service.detection == "banner" else "Version detection reports"
    return f"{how} {service.product or plain(cpe.product)} {version}"


def packaged_by(service: Service) -> str:
    return distro_hint(service.os_hint, service.version, service.extra_info)


def _numbers(cycle: str) -> tuple[int, ...] | None:
    """A cycle name made of numbers only ("2.4", "13"); "11-24h2-iot-lts" is None."""
    parts = cycle.split(".")
    if not all(part.isascii() and part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts)


def _cycle(product: EolProduct, version: tuple[int, ...]) -> EolRelease | None:
    """The cycle whose name is the longest whole-component prefix of the version.

    Components are compared as numbers, never as text: "2.4" is not a prefix
    of 2.40.1, and "1.3" is not the cycle of 1.31.2.
    """
    best: EolRelease | None = None
    best_len = 0
    for release in product.releases:
        name = _numbers(release.name)
        if name is not None and len(name) > best_len and version[: len(name)] == name:
            best, best_len = release, len(name)
    return best


def _date(text: str) -> date | None:
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def _is_eol(release: EolRelease, today: date) -> bool:
    """The source's own rule: end of life starts the day AFTER ``eolFrom``."""
    eol_from = _date(release.eol_from)
    if eol_from is not None:
        return eol_from < today
    return release.is_eol is True  # no date: the source's statement is all there is


def _newest_supported(product: EolProduct, cycle: EolRelease, today: date) -> EolRelease | None:
    current = _numbers(cycle.name) or ()
    newer = [
        (name, release)
        for release in product.releases
        if (name := _numbers(release.name)) is not None
        and name > current
        and not _is_eol(release, today)
    ]
    return max(newer, key=lambda item: item[0])[1] if newer else None


def eol_finding(
    db: VulnDb, host: Host, service: Service, now: datetime, *, seen: str = ""
) -> Finding | None:
    """A finding when the detected release cycle no longer gets security fixes, else None.

    ``seen`` replaces the "Banner reports ..." wording, for a version a check read.
    """
    today = now.astimezone(UTC).date()
    for cpe in versioned_cpes(service):
        version = plain(cpe.version)
        numbers = release_numbers(version)
        if numbers is None:
            continue
        products = db.eol_products_for(cpe.vendor.lower(), cpe.product.lower())
        hits = [(p, c) for p in products if (c := _cycle(p, numbers)) is not None]
        # One CPE can name two endoflife.date products (ansible / ansible-core).
        # Unless every candidate of this CPE is past its end of life, nothing
        # is claimed for it; another CPE of the service (a module) may still be.
        if hits and all(_is_eol(c, today) for _, c in hits):
            product, cycle = hits[0]
            return _finding(host, service, cpe, version, product, cycle, today, now, seen)
    return None


def _finding(
    host: Host,
    service: Service,
    cpe: Cpe,
    version: str,
    product: EolProduct,
    cycle: EolRelease,
    today: date,
    now: datetime,
    seen: str = "",
) -> Finding:

    label = product.label or product.name
    what = f"{label} release cycle {cycle.name}"
    since = f"since {cycle.eol_from}" if _date(cycle.eol_from) else "(no date given)"
    description = f"{what} is end-of-life {since} according to endoflife.date"
    if product.eol_label:
        description += f', which calls this phase "{product.eol_label}"'
    description += "."
    if cycle.latest:
        description += f" The latest release of that cycle is {cycle.latest}."
    extended = _date(cycle.eoes_from)
    if extended is not None and extended >= today:
        description += f" Paid extended support is listed until {cycle.eoes_from}."
    newer = _newest_supported(product, cycle, today)
    remediation = f"Upgrade {label} to a supported release cycle"
    if newer is not None:
        description += f" A newer supported cycle exists: {newer.name}."
        remediation += f", for example {newer.name}"
    description += " Vulnerabilities found after the end of life are not fixed in this cycle."

    summary = (
        f"{seen or observed(service, cpe, version)}; endoflife.date lists {what} as"
        f" end-of-life {since}."
    )
    hint = packaged_by(service)
    if hint:
        summary += (
            f" The service looks distribution-packaged ({hint}): the distribution may"
            " still maintain this version with its own security updates."
        )
    link = product.link if product.link.startswith("https://") else ""
    return Finding(
        id=Finding.new_id(
            host.address, service.proto, service.port, PLUGIN_ID, f"{product.name}/{cycle.name}"
        ),
        host=host.address,
        hostname=host.hostnames[0] if host.hostnames else None,
        port=service.port,
        proto=service.proto,
        plugin_id=PLUGIN_ID,
        title=f"{label} {cycle.name} is end-of-life",
        severity=Severity.HIGH,
        severity_source=SEVERITY_SOURCE,
        confidence=Confidence.POSSIBLE if hint else Confidence.PROBABLE,
        evidence=Evidence(summary=summary, excerpt=service.banner),
        component=product_key(own_name(service, cpe)),
        description=description,
        remediation=remediation + ".",
        references=(Reference(url=link, title=f"endoflife.date: {label}"),) if link else (),
        first_seen=now,
        last_seen=now,
    )
