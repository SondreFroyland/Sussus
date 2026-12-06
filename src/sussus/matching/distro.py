"""Findings from an SSH inventory and the distribution advisories (ssh-auth-scanning.md 6.1-7.3).

Only the local database is read. Installed packages are never matched against
upstream (CPE) ranges: the distribution's own advisories for the host's exact
release decide, compared with the package format's own version order
(``matching.pkgversion``).

Which fixed version counts, per (source package, CVE), in this order:

1. a published advisory (DSA, DLA, DTSA, USN; every Alpine record): the
   lowest fixed version among them;
2. else a tracker record (``DEBIAN-CVE-*``, ``UBUNTU-CVE-*``), unless Debian
   rates it ``unimportant`` (its fixed version may never have reached the
   release: docs/data-sources.md, "Watch");
3. else the CVE has no fix to install: counted, not a finding.

Kernel: only the running kernel's package is matched (the image package of
``uname -r``, Debian and Ubuntu), under the source the advisories use
(``linux-signed-*`` mapped). Other packages built from a kernel source
(headers, ``linux-libc-dev``, kernels installed but not running) are not
matched on their own: in a container they would report the host's kernel
CVEs against a header package.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sussus.findings.models import (
    Confidence,
    CvssMetric,
    Evidence,
    Finding,
    Reference,
    Severity,
)
from sussus.matching.eol import SEVERITY_SOURCE as EOL_SEVERITY_SOURCE
from sussus.matching.eol import _cycle, _date, _is_eol, _newest_supported
from sussus.matching.matcher import _band, _usable
from sussus.matching.pkgversion import BadVersion, PackageFormat, compare
from sussus.matching.versions import release_numbers
from sussus.ssh.inventory import SshHostResult
from sussus.ssh.parse import OsRelease, Package
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import DistroFix

PACKAGE_PLUGIN_ID = "ssh-package-update"
OS_EOL_PLUGIN_ID = "os-eol"
REBOOT_PLUGIN_ID = "kernel-reboot-pending"
PLUGIN_IDS = (PACKAGE_PLUGIN_ID, OS_EOL_PLUGIN_ID, REBOOT_PLUGIN_ID)
_PACKAGE_TITLE = re.compile(r"Security update(?:s missing| status unknown): (\S+) \(")


def finding_package(title: str) -> str | None:
    """The source package a ``ssh-package-update`` finding is about, from its title."""
    match = _PACKAGE_TITLE.match(title)
    return match[1] if match else None


# os-release ID -> the source adapter that holds its advisories.
ADVISORY_SOURCES = {"debian": "debian", "ubuntu": "ubuntu", "alpine": "alpine"}
# os-release ID -> endoflife.date product (docs/ssh-auth-scanning.md 6.2).
EOL_PRODUCTS = {
    "debian": "debian",
    "ubuntu": "ubuntu",
    "alpine": "alpine-linux",
    "rhel": "rhel",
    "rocky": "rocky-linux",
    "almalinux": "almalinux",
    "centos": "centos",
    "fedora": "fedora",
    "amzn": "amazon-linux",
    "sles": "sles",
    "opensuse-leap": "opensuse",
    "ol": "oracle-linux",
}
MAX_LISTED = 20  # advisories and binaries named in a finding's evidence

_KERNEL_BINARY = re.compile(r"linux-(?:image|headers|modules)-.+|linux-libc-dev")
_KERNEL_IMAGE_VERSIONED = re.compile(r"linux-image-(?:unsigned-)?[0-9].*")


def release_key(os: OsRelease | None) -> str | None:
    """``debian:12``, ``ubuntu:24.04``, ``alpine:3.17``; None for anything else."""
    if os is None:
        return None
    version = os.version_id
    if os.id == "debian" and re.fullmatch(r"[0-9]{1,2}", version):
        return f"debian:{version}"
    if os.id == "ubuntu" and re.fullmatch(r"[0-9]{2}\.[0-9]{2}", version):
        return f"ubuntu:{version}"
    if os.id == "alpine" and (m := re.fullmatch(r"([0-9]{1,2}\.[0-9]{1,3})(?:\.[0-9]+)?", version)):
        return f"alpine:{m[1]}"
    return None


def advisory_source(release: str) -> str:
    """The name of the adapter that syncs ``release`` (``debian:12`` -> ``debian``)."""
    return release.split(":", 1)[0]


def advisory_package(release: str, source: str) -> str:
    """The source name the advisories use: signed kernel sources are mapped
    (docs/data-sources.md, "Kernel source names")."""
    if release.startswith("ubuntu:"):
        if source == "linux-signed":
            return "linux"
        if source.startswith("linux-signed-"):
            return "linux-" + source.removeprefix("linux-signed-")
    if release.startswith("debian:") and source.startswith("linux-signed-"):
        return "linux"
    return source


@dataclass(slots=True)
class SourceGroup:
    """Installed binary packages built from one (mapped) source package."""

    name: str
    version: str  # the version compared with the advisories
    binaries: list[Package] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class Missing:
    """One fix the installed version lacks: a CVE (or an advisory without one)."""

    cve_id: str  # "" for an advisory that names no CVE
    fixed: str
    advisories: tuple[str, ...]
    urls: tuple[str, ...]


@dataclass(slots=True)
class PackageVerdict:
    missing: list[Missing] = field(default_factory=list)
    no_fix: set[str] = field(default_factory=set)
    unparsed: str = ""  # why the installed version could not be compared


@dataclass(slots=True)
class HostMatch:
    """What matching did for one host, for the report and the diff."""

    release: str | None = None
    data: bool = False  # the release has advisory data in the local database
    packages_matched: int = 0
    packages_missing_updates: int = 0
    no_fix_cves: int = 0
    kernel: str = ""  # the running kernel's package and version, "" when not found
    # Kernel sources set aside (not matched on their own), and the one matched
    # for the running kernel: the diff needs both (report/diff.py, rule S4).
    kernel_sources: list[str] = field(default_factory=list)
    kernel_source: str = ""
    notes: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def record(self) -> dict[str, object]:
        return {
            "release": self.release,
            "data": self.data,
            "packages_matched": self.packages_matched,
            "packages_missing_updates": self.packages_missing_updates,
            "no_fix_cves": self.no_fix_cves,
            "kernel": self.kernel,
            "kernel_sources": list(self.kernel_sources),
            "kernel_source": self.kernel_source,
            "notes": list(self.notes),
        }


def judge(
    fmt: PackageFormat, installed: str, fixes: Iterable[DistroFix], open_cves: Iterable[str]
) -> PackageVerdict:
    """The fixes ``installed`` lacks, by the rule in the module docstring."""
    verdict = PackageVerdict()
    by_cve: dict[str, list[DistroFix]] = {}
    for fix in fixes:
        by_cve.setdefault(fix.cve_id or f"advisory:{fix.advisory}", []).append(fix)
    try:
        compare(fmt, installed, installed)
    except BadVersion:
        verdict.unparsed = f"the installed version {installed!r} is not a valid {fmt} version"
        return verdict
    with_rows = set()
    for key, rows in by_cve.items():
        cve = "" if key.startswith("advisory:") else key
        with_rows.add(cve)
        chosen = [r for r in rows if r.kind == "advisory"]
        if not chosen:
            chosen = [r for r in rows if r.urgency != "unimportant"]
        if not chosen:
            if cve and _older(fmt, installed, [r.fixed for r in rows]):
                verdict.no_fix.add(cve)
            continue
        lowest = _lowest(fmt, [r.fixed for r in chosen])
        if lowest is None or compare(fmt, installed, lowest) >= 0:
            continue
        needed = [r for r in chosen if _sorts(fmt, installed, r.fixed) < 0]
        verdict.missing.append(
            Missing(
                cve_id=cve,
                fixed=lowest,
                advisories=tuple(sorted({r.advisory for r in needed})),
                urls=tuple(sorted({r.url for r in needed if r.url})),
            )
        )
    verdict.no_fix |= {c for c in open_cves if c not in with_rows}
    return verdict


def _sorts(fmt: PackageFormat, a: str, b: str) -> int:
    try:
        return compare(fmt, a, b)
    except BadVersion:
        return 0


def _lowest(fmt: PackageFormat, versions: list[str]) -> str | None:
    """The lowest version that parses; None when none does."""
    best: str | None = None
    for version in versions:
        try:
            if compare(fmt, version, best if best is not None else version) < 0 or best is None:
                best = version
        except BadVersion:
            continue
    return best


def _older(fmt: PackageFormat, installed: str, versions: list[str]) -> bool:
    lowest = _lowest(fmt, versions)
    return lowest is not None and compare(fmt, installed, lowest) < 0


def _source_groups(result: SshHostResult, release: str) -> tuple[dict[str, SourceGroup], set[str]]:
    """Installed packages by mapped source, and the kernel sources set aside."""
    groups: dict[str, SourceGroup] = {}
    kernel_sources: set[str] = set()
    for package in result.packages:
        name = advisory_package(release, package.source)
        if _KERNEL_BINARY.fullmatch(package.name) and result.package_format == "dpkg":
            kernel_sources.add(name)
        signed = name != package.source
        version = package.version if signed else package.source_version
        group = groups.get(name)
        if group is None:
            groups[name] = SourceGroup(name, version, [package])
        else:
            group.binaries.append(package)
            if _sorts(result.package_format or "dpkg", version, group.version) < 0:
                group.version = version  # the oldest installed build is the one at risk
    return groups, kernel_sources


def _running_kernel(result: SshHostResult, release: str) -> SourceGroup | None:
    """The package of the running kernel (Debian and Ubuntu), by ``uname -r``."""
    if result.kernel is None or result.package_format != "dpkg":
        return None
    names = {
        f"linux-image-{result.kernel.release}",
        f"linux-image-unsigned-{result.kernel.release}",
    }
    for package in result.packages:
        if package.name in names:
            source = advisory_package(release, package.source)
            signed = source != package.source
            return SourceGroup(
                source, package.version if signed else package.source_version, [package]
            )
    return None


# -- findings ----------------------------------------------------------------------


@dataclass(slots=True)
class _Rating:
    severity: Severity = Severity.UNRATED
    source: str = "none"
    cvss: tuple[CvssMetric, ...] = ()
    kev: bool = False
    epss: float | None = None


_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def _rate(db: VulnDb, cves: Iterable[str]) -> _Rating:
    """The worst CVE's rating, KEV if any CVE is listed, the highest EPSS."""
    rating = _Rating()
    best_rank = len(_ORDER)
    for cve in cves:
        record = db.cve(cve)
        if record is not None and record.state != "REJECTED":
            metrics = _usable(record.metrics)
            if metrics:
                band = _band(metrics[0].base_score)
                rank = _ORDER.index(band) if band in _ORDER else len(_ORDER)
                if rank < best_rank:
                    best_rank = rank
                    rating.severity = band
                    rating.source = f"{metrics[0].source} CVSS {metrics[0].cvss_version} ({cve})"
                    rating.cvss = tuple(
                        CvssMetric(
                            version="4.0" if m.cvss_version == "4.0" else "3.1",
                            vector=m.vector,
                            base_score=m.base_score,
                            source=m.source,
                        )
                        for m in metrics
                        if m.cvss_version in ("4.0", "3.1")
                    )
        if db.kev(cve) is not None:
            rating.kev = True
        epss = db.epss(cve)
        if epss is not None and 0 <= epss[0] <= 1:
            rating.epss = max(rating.epss or 0.0, epss[0])
    return rating


def _listed(items: list[str]) -> str:
    shown = ", ".join(items[:MAX_LISTED])
    return shown + (f" and {len(items) - MAX_LISTED} more" if len(items) > MAX_LISTED else "")


def _upgrade_hint(fmt: PackageFormat, binaries: list[str]) -> str:
    names = " ".join(binaries[:MAX_LISTED])
    if fmt == "apk":
        return f"apk upgrade {names}"
    return f"apt-get update && apt-get install --only-upgrade {names}"


def _package_finding(
    db: VulnDb,
    result: SshHostResult,
    release: str,
    group: SourceGroup,
    verdict: PackageVerdict,
    now: datetime,
    *,
    kernel: bool = False,
) -> Finding:
    fmt = result.package_format or "dpkg"
    binaries = sorted({p.name for p in group.binaries})
    installed_text = _listed([f"{p.name} {p.version}" for p in group.binaries])
    host = result.host
    finding_id = Finding.new_id(host, "tcp", None, PACKAGE_PLUGIN_ID, f"pkg:{group.name}")
    common = {
        "id": finding_id,
        "host": host,
        "port": None,
        "plugin_id": PACKAGE_PLUGIN_ID,
        "via": f"ssh:{fmt}",
        "first_seen": now,
        "last_seen": now,
    }
    what = "the running kernel" if kernel else group.name
    if verdict.unparsed:
        return Finding(
            **common,
            title=f"Security update status unknown: {group.name} (version not comparable)",
            severity=Severity.UNRATED,
            severity_source="none",
            confidence=Confidence.POSSIBLE,
            evidence=Evidence(
                summary=f"{verdict.unparsed}; {release} has advisories for {group.name}.",
                excerpt=installed_text,
            ),
            description=(
                f"The advisories for {release} list fixes for {group.name}, but the installed"
                " version could not be compared, so Sussus does not say whether they are installed."
            ),
            remediation=f"Check {group.name} on the host against the distribution's advisories.",
        )
    missing = sorted(verdict.missing, key=lambda m: (m.cve_id == "", m.cve_id, m.advisories))
    cves = [m.cve_id for m in missing if m.cve_id]
    newest = _newest(fmt, [m.fixed for m in missing])
    advisories = sorted({a for m in missing for a in m.advisories})
    rating = _rate(db, cves)
    urls = list(dict.fromkeys(u for m in missing for u in m.urls))
    name_them = "advisory names" if len(advisories) == 1 else "advisories name"
    summary = (
        f"Installed {group.name} {group.version} ({release}); {len(advisories)} {name_them}"
        f" a newer fixed version: {_listed(advisories)}. Fixed in {newest}."
    )
    if cves:
        summary += f" CVEs: {_listed(cves)}."
    description = (
        f"The distribution's security advisories for {release} state that {what}"
        f" ({group.name} {group.version}) is affected and that version {newest} or later fixes"
        f" it ({len(cves)} CVE{'s' if len(cves) != 1 else ''}). Whether the vulnerable code is"
        " used on this host is not known."
    )
    if kernel:
        remediation = (
            f"Install the distribution's kernel update ({group.name} {newest} or later) and"
            " reboot into it."
        )
    else:
        remediation = (
            f"Install the distribution's security update for {group.name} ({newest} or later),"
            f" for example: {_upgrade_hint(fmt, binaries)}"
        )
    return Finding(
        **common,
        title=(
            f"Security updates missing: {group.name} (installed {group.version}, fixed in {newest})"
        ),
        severity=rating.severity,
        severity_source=rating.source,
        cvss=rating.cvss,
        cve=tuple(cves),
        kev=rating.kev,
        epss=rating.epss,
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary=summary[:4000], excerpt=installed_text[:2000]),
        description=description,
        remediation=remediation,
        references=tuple(Reference(url=u, title=_advisory_title(u)) for u in urls[:MAX_LISTED]),
    )


def _advisory_title(url: str) -> str:
    return url.rstrip("/").rsplit("/", 1)[-1]


def _newest(fmt: PackageFormat, versions: list[str]) -> str:
    best = versions[0]
    for version in versions[1:]:
        if _sorts(fmt, version, best) > 0:
            best = version
    return best


def _os_eol_finding(db: VulnDb, result: SshHostResult, now: datetime) -> Finding | None:
    os = result.os
    if os is None:
        return None
    name = EOL_PRODUCTS.get(os.id)
    numbers = release_numbers(os.version_id) if os.version_id else None
    if name is None or numbers is None:
        return None
    product = db.eol_product(name)
    if product is None:
        return None
    today = now.astimezone(UTC).date()
    cycle = _cycle(product, numbers)
    if cycle is None or not _is_eol(cycle, today):
        return None
    label = product.label or product.name
    since = f"since {cycle.eol_from}" if _date(cycle.eol_from) else "(no date given)"
    description = f"{label} {cycle.name} is end-of-life {since} according to endoflife.date"
    if product.eol_label:
        description += f', which calls this phase "{product.eol_label}"'
    description += "."
    extended = _date(cycle.eoes_from)
    if extended is not None and extended >= today:
        description += f" Paid extended support is listed until {cycle.eoes_from}."
    newer = _newest_supported(product, cycle, today)
    remediation = f"Upgrade the operating system to a supported {label} release"
    if newer is not None:
        remediation += f", for example {newer.name}"
    description += " The distribution no longer publishes security updates for this release."
    link = product.link if product.link.startswith("https://") else ""
    return Finding(
        id=Finding.new_id(
            result.host, "tcp", None, OS_EOL_PLUGIN_ID, f"{product.name}/{cycle.name}"
        ),
        host=result.host,
        port=None,
        plugin_id=OS_EOL_PLUGIN_ID,
        via="ssh:os-release",
        title=f"{label} {cycle.name} is end-of-life",
        severity=Severity.HIGH,
        severity_source=EOL_SEVERITY_SOURCE,
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(
            summary=(
                f"/etc/os-release on the host reads {os.pretty_name or os.id} (VERSION_ID"
                f" {os.version_id}); endoflife.date lists {label} {cycle.name} as end-of-life"
                f" {since}."
            )
        ),
        description=description,
        remediation=remediation + ".",
        references=(Reference(url=link, title=f"endoflife.date: {label}"),) if link else (),
        first_seen=now,
        last_seen=now,
    )


def _reboot_finding(
    result: SshHostResult, running: SourceGroup, kernel_finding: Finding | None, now: datetime
) -> Finding | None:
    image = running.binaries[0]
    newer = [
        p
        for p in result.packages
        if _KERNEL_IMAGE_VERSIONED.fullmatch(p.name)
        and p.name != image.name
        and _sorts("dpkg", p.version, image.version) > 0
    ]
    if not newer:
        return None
    newest = newer[0]
    for package in newer[1:]:
        if _sorts("dpkg", package.version, newest.version) > 0:
            newest = package
    severity = kernel_finding.severity if kernel_finding is not None else Severity.LOW
    if severity in (Severity.UNRATED, Severity.INFO):
        severity = Severity.LOW
    source = (
        f"the running kernel's missing updates ({kernel_finding.severity_source})"
        if kernel_finding is not None and kernel_finding.severity == severity
        else "sussus policy: a kernel fix on disk is not active until the host reboots"
    )
    return Finding(
        id=Finding.new_id(result.host, "tcp", None, REBOOT_PLUGIN_ID, "kernel"),
        host=result.host,
        port=None,
        plugin_id=REBOOT_PLUGIN_ID,
        via="ssh:dpkg",
        title=f"Reboot pending: kernel {newest.version} installed, {image.version} running",
        severity=severity,
        severity_source=source,
        cve=kernel_finding.cve if kernel_finding is not None else (),
        kev=kernel_finding.kev if kernel_finding is not None else False,
        epss=kernel_finding.epss if kernel_finding is not None else None,
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(
            summary=(
                f"uname -r reports {result.kernel.release if result.kernel else '?'}"
                f" ({image.name} {image.version}); installed but not running:"
                f" {_listed([f'{p.name} {p.version}' for p in newer])}."
            )
        ),
        description=(
            "A newer kernel package is installed than the kernel the host runs. Its fixes are"
            " on disk but not active until the host boots into it."
        ),
        remediation="Reboot the host into the newest installed kernel.",
        first_seen=now,
        last_seen=now,
    )


def host_findings(db: VulnDb, result: SshHostResult, now: datetime) -> HostMatch:
    """Package, kernel and end-of-life findings for one logged-in host."""
    match = HostMatch()
    if not result.logged_in:
        return match
    eol = _os_eol_finding(db, result, now)
    if eol is not None:
        match.findings.append(eol)
    release = release_key(result.os)
    match.release = release
    if release is None:
        match.notes.append(
            "no distribution advisories for this operating system"
            + (f" ({result.os.id} {result.os.version_id})" if result.os else "")
        )
        return match
    if not result.inventory_complete:
        match.notes.append("the package list is incomplete: packages were not matched")
        return match
    if release not in db.distro_releases(advisory_source(release) + ":"):
        match.notes.append(f"no advisory data for {release} in the local database")
        return match
    match.data = True
    fmt = result.package_format or "dpkg"
    groups, kernel_sources = _source_groups(result, release)
    match.kernel_sources = sorted(kernel_sources)
    for name, group in sorted(groups.items()):
        if name in kernel_sources:
            continue
        fixes = db.distro_fixes(release, name)
        verdict = judge(fmt, group.version, fixes, db.distro_open(release, name))
        match.packages_matched += 1
        match.no_fix_cves += len(verdict.no_fix)
        if verdict.missing or (verdict.unparsed and fixes):
            match.packages_missing_updates += 1
            match.findings.append(_package_finding(db, result, release, group, verdict, now))
    running = _running_kernel(result, release)
    if running is None:
        if fmt == "dpkg":
            match.notes.append(
                "kernel not matched: no installed package for the running kernel"
                + (f" {result.kernel.release}" if result.kernel else "")
            )
        return match
    match.kernel = f"{running.binaries[0].name} {running.version}"
    match.kernel_source = running.name
    verdict = judge(
        fmt,
        running.version,
        db.distro_fixes(release, running.name),
        db.distro_open(release, running.name),
    )
    match.packages_matched += 1
    match.no_fix_cves += len(verdict.no_fix)
    kernel_finding = None
    if verdict.missing:
        match.packages_missing_updates += 1
        kernel_finding = _package_finding(db, result, release, running, verdict, now, kernel=True)
        match.findings.append(kernel_finding)
    reboot = _reboot_finding(result, running, kernel_finding, now)
    if reboot is not None:
        match.findings.append(reboot)
    return match
