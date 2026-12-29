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

RHEL family (Red Hat, Rocky Linux, AlmaLinux; docs/ssh-rpm.md): the advisories
name binary RPMs, so each installed binary is judged against its own rows and
the findings are grouped by source RPM. A module build is judged only against
module rows of its own stream (``rpm-modules``); every package built from
``kernel`` is matched, the installonly kernel packages at the running kernel's
version (else, as in a container, at their newest installed version).

SUSE and openSUSE (docs/ssh-suse.md): as the RHEL family, with each binary
judged against its own version in ``ecosystem_specific.binaries``. A SLES 15
host is matched against the modules it has (``sle-module-<module>-release``
packages; every module when it shows none), and, with the ``sles-ltss-release``
package (it installs ``/etc/products.d/SLES-LTSS.prod``), against its service
pack's LTSS stream too.
Each kernel flavour is its own source (``kernel-default``); its multiversion
packages are judged at the running kernel (``uname -r`` is
``<version>-<release without its last part>-<flavour>``).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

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
from sussus.ssh.parse import OsRelease, Package, is_module_build
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import DistroFix, EolProduct, EolRelease

PACKAGE_PLUGIN_ID = "ssh-package-update"
OS_EOL_PLUGIN_ID = "os-eol"
REBOOT_PLUGIN_ID = "kernel-reboot-pending"
UPSTREAM_PLUGIN_ID = "ssh-package-upstream-fix"
PLUGIN_IDS = (PACKAGE_PLUGIN_ID, OS_EOL_PLUGIN_ID, REBOOT_PLUGIN_ID, UPSTREAM_PLUGIN_ID)
# Never a finding of a scan, only of ``sussus watch`` (docs/new-cves.md section 3).
NO_UPDATE_PLUGIN_ID = "ssh-package-no-update"
_PACKAGE_TITLE = re.compile(
    r"(?:Security update(?:s missing| status unknown)|Exploited, no update yet"
    r"|Fixed by Red Hat, not in .+?'s advisories)"
    r": (\S+) \("
)
# Rebuilds that may read Red Hat's advisories where their own say nothing
# (docs/ssh-rhel-fallback.md): os-release ID -> (advisory prefix, name).
REBUILDS = {"rocky": ("RLSA", "Rocky Linux"), "almalinux": ("ALSA", "AlmaLinux")}


def finding_package(title: str) -> str | None:
    """The source package a ``ssh-package-update`` or ``ssh-package-upstream-fix``
    finding is about, from its title."""
    match = _PACKAGE_TITLE.match(title)
    return match[1] if match else None


# os-release ID -> the source adapter that holds its advisories.
ADVISORY_SOURCES = {
    "debian": "debian",
    "ubuntu": "ubuntu",
    "alpine": "alpine",
    "rhel": "redhat",
    "rocky": "rocky",
    "almalinux": "almalinux",
    "sles": "suse",
    "opensuse-leap": "suse",
    "opensuse-tumbleweed": "suse",
}
# The SUSE adapter's release keys (vulndb/sources/distro.py, ``suse_release``).
SUSE_RELEASES = ("sles:", "opensuse-leap:", "opensuse-tumbleweed:")
TUMBLEWEED_RELEASE = "opensuse-tumbleweed:rolling"
LTSS_STREAM = "ltss"  # sles:15.6/ltss
_SLE_MODULE_RELEASE = re.compile(r"sle-module-([a-z0-9-]+)-release")
LTSS_PACKAGE = "sles-ltss-release"  # SUSE's OBS, sles-ltss-release.spec (checked 2026-12-08)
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


def eol_product_name(os: OsRelease) -> str | None:
    """The endoflife.date product for an os-release. CentOS Stream says ID=centos like
    CentOS Linux, with the same major VERSION_ID, but has its own product and dates;
    only NAME (or PRETTY_NAME, in records without NAME) tells them apart."""
    if os.id == "centos" and (os.name or os.pretty_name).startswith("CentOS Stream"):
        return "centos-stream"
    return EOL_PRODUCTS.get(os.id)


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
    if os.id in ("rhel", "rocky", "almalinux") and (
        m := re.fullmatch(r"([0-9]{1,2})(?:\.[0-9]{1,3})?", version)
    ):
        return f"{os.id}:{m[1]}"
    # SLES 12 SP5 says 12.5, 15 SP7 15.7, 16.0 16.0 (stock images, 2026-12-08).
    if os.id in ("sles", "opensuse-leap") and re.fullmatch(r"[0-9]{2}\.[0-9]{1,2}", version):
        return f"{os.id}:{version}"
    if os.id == "opensuse-tumbleweed":  # VERSION_ID is the snapshot date
        return TUMBLEWEED_RELEASE
    return None


def advisory_source(release: str) -> str:
    """The release key's distribution (``debian:12`` -> ``debian``, ``rhel:9`` ->
    ``rhel``): the prefix the adapter stores its rows under."""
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
    # RPM module packages (docs/ssh-rpm.md section 3): judged in their stream, or
    # not checked; the sources with an unchecked one, for the diff.
    module_packages: int = 0
    modules_not_checked: int = 0
    unchecked_sources: list[str] = field(default_factory=list)
    # Rocky and AlmaLinux: sources Red Hat has fixed and the rebuild's own
    # advisories do not name (docs/ssh-rhel-fallback.md); None when not looked at.
    upstream_fixes: int | None = None
    # Source packages that the advisory data says anything about. What it does not name can
    # be from another repository (EPEL, nginx.org): then its silence says nothing.
    covered: set[str] = field(default_factory=set)
    # Whether the end of support was judged: on Windows for the host's edition
    # (matching/windows_host.py). None in a Linux record from before 2026-12-26.
    eol_checked: bool | None = None
    # Windows (matching/windows_missing.py), None on other systems: what was judged of
    # Windows' own updates and of .NET Framework, or why it was not; and the CVEs of the
    # network's guesses that the login answered ("fixed", "missing", "other_release"; in a
    # scan that was matched twice also "undecided").
    updates: dict[str, Any] | None = None
    dotnet: dict[str, Any] | None = None
    answered: dict[str, str] | None = None
    # Windows: the build that the network showed, when it cannot be the login's machine.
    other_build: int | None = None
    # Windows past its end of support: whether the host gets Extended Security Updates. None
    # when nothing read shows it.
    esu: bool | None = None
    # Windows: what was judged of the installed programs (matching/program_findings.py). None
    # when the scan was not to read the list.
    programs: dict[str, Any] | None = None
    # Not stored: support has ended, and the way on is "esu" or "upgrade".
    support_ended: str = ""
    notes: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    # Per package: vulnerabilities in KEV for which the distribution has no update.
    no_update: list[Finding] = field(default_factory=list)

    def record(self) -> dict[str, object]:
        windows = {
            "updates": self.updates,
            "dotnet": self.dotnet,
            "answered": self.answered,
            "other_build": self.other_build,
            "esu": self.esu,
            "programs": self.programs,
        }
        return {
            "release": self.release,
            "data": self.data,
            "packages_matched": self.packages_matched,
            "packages_missing_updates": self.packages_missing_updates,
            "no_fix_cves": self.no_fix_cves,
            "kernel": self.kernel,
            "kernel_sources": list(self.kernel_sources),
            "kernel_source": self.kernel_source,
            "module_packages": self.module_packages,
            "modules_not_checked": self.modules_not_checked,
            "unchecked_sources": list(self.unchecked_sources),
            "upstream_fixes": self.upstream_fixes,
            "eol_checked": self.eol_checked,
            "named_sources": sorted(self.covered),
            "notes": list(self.notes),
            **{key: value for key, value in windows.items() if value is not None},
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


# -- RHEL family (rpm) ------------------------------------------------------------

# dnf's installonly kernel packages: several versions installed side by side.
_RPM_INSTALLONLY = re.compile(
    r"kernel(?:-rt|-64k|-debug|-rt-debug|-64k-debug)?"
    r"(?:-core|-modules|-modules-core|-modules-extra|-modules-internal|-devel"
    r"|-devel-matched|-uki-virt)?"
)
_RPM_KERNEL_SOURCES = frozenset({"kernel", "kernel-rt"})
_RPM_KERNEL_IMAGES = ("kernel-core", "kernel-rt-core", "kernel")  # EL8+ first, then EL7


def _rpm_vra(package: Package) -> str:
    """``0:5.14.0-741.29.1.el9_9`` on x86_64 -> ``5.14.0-741.29.1.el9_9.x86_64``."""
    return f"{package.version.partition(':')[2] or package.version}.{package.arch}"


def _runs(package: Package, uname: str) -> bool:
    vra = _rpm_vra(package)
    return uname == vra or uname.startswith(vra + "+")  # "+rt" style suffixes: not verified


# SUSE: each kernel flavour is its own source (kernel-default, kernel-64kb, ...);
# kernel-devel, kernel-macros and kernel-source come from kernel-source. Their
# multiversion packages (zypp.conf ``multiversion = provides:multiversion(kernel)``).
_SUSE_INSTALLONLY = re.compile(
    r"kernel-(?:devel|macros|source|syms)|kernel-[a-z0-9]+(?:-base|-extra|-optional|-devel)?"
)
_SUSE_UNAME = re.compile(r"(.+)-([a-z0-9]+)")  # 6.12.0-160000.42-default


def _suse_kernel_source(source: str) -> bool:
    return source.startswith("kernel-") and not source.startswith(
        ("kernel-firmware", "kernel-livepatch")
    )


def _suse_runs(package: Package, uname: str) -> bool:
    """``kernel-default-base 6.12.0-160000.42.1.160000.2.36`` runs as
    ``6.12.0-160000.42-default`` (Leap 16.0, checked 2026-12-08)."""
    match = _SUSE_UNAME.fullmatch(uname)
    if match is None:
        return False
    base, flavour = match[1], match[2]
    vr = package.version.partition(":")[2] or package.version
    if not (vr == base or vr.startswith(base + ".")):
        return False
    if package.source == "kernel-source":
        return True  # kernel-devel and friends carry no flavour
    return package.name == f"kernel-{flavour}" or package.name.startswith(f"kernel-{flavour}-")


@dataclass(frozen=True, slots=True)
class _KernelRules:
    """How one rpm family names and installs its kernels."""

    suse: bool

    def installonly(self, package: Package) -> bool:
        if self.suse:
            return _suse_kernel_source(package.source) and bool(
                _SUSE_INSTALLONLY.fullmatch(package.name)
            )
        return package.source in _RPM_KERNEL_SOURCES and bool(
            _RPM_INSTALLONLY.fullmatch(package.name)
        )

    def runs(self, package: Package, uname: str) -> bool:
        return _suse_runs(package, uname) if self.suse else _runs(package, uname)

    def images(self, uname: str) -> tuple[str, ...]:
        if not self.suse:
            return _RPM_KERNEL_IMAGES
        match = _SUSE_UNAME.fullmatch(uname)
        return (f"kernel-{match[2]}", f"kernel-{match[2]}-base") if match else ()

    def kernel_group(self, source: str, image: Package | None) -> bool:
        """Whether the findings of source RPM ``source`` are about the running kernel."""
        if self.suse:
            return image is not None and source == image.source
        return source in _RPM_KERNEL_SOURCES

    def has_kernel(self, result: SshHostResult) -> bool:
        if self.suse:
            return any(self.installonly(p) for p in result.packages)
        return any(p.source in _RPM_KERNEL_SOURCES for p in result.packages)


_RHEL_KERNEL = _KernelRules(suse=False)
_SUSE_KERNEL = _KernelRules(suse=True)


def _kernel_rules(release: str) -> _KernelRules:
    return _SUSE_KERNEL if release.startswith(SUSE_RELEASES) else _RHEL_KERNEL


def _rpm_kernel_package(
    result: SshHostResult, rules: _KernelRules = _RHEL_KERNEL
) -> Package | None:
    """The installed kernel image package that ``uname -r`` names."""
    if result.kernel is None:
        return None
    for name in rules.images(result.kernel.release):
        for package in result.packages:
            if package.name == name and rules.runs(package, result.kernel.release):
                return package
    return None


@dataclass(slots=True)
class _RpmGroup:
    """The binaries of one source RPM, each at the version that is judged."""

    name: str
    judged: list[Package] = field(default_factory=list)


def _rpm_groups(
    result: SshHostResult, rules: _KernelRules = _RHEL_KERNEL
) -> tuple[dict[str, _RpmGroup], bool]:
    """Binaries by source RPM, and whether the running kernel was found.

    A binary installed more than once (multilib, installonly kernels) is
    judged once: an installonly kernel package at the running kernel's version,
    or at its newest when none runs; any other at its oldest.
    """
    uname = result.kernel.release if result.kernel else ""
    running = _rpm_kernel_package(result, rules) is not None
    by_name: dict[str, list[Package]] = {}
    for package in result.packages:
        by_name.setdefault(package.name, []).append(package)
    groups: dict[str, _RpmGroup] = {}
    for _name, copies in sorted(by_name.items()):
        chosen = copies[0]
        if rules.installonly(copies[0]):
            live = [p for p in copies if rules.runs(p, uname)] if running else []
            if live:
                chosen = live[0]
            elif running:
                continue  # an older or newer kernel kept beside the running one
            else:
                for package in copies[1:]:
                    if _sorts("rpm", package.version, chosen.version) > 0:
                        chosen = package
        else:
            for package in copies[1:]:
                if _sorts("rpm", package.version, chosen.version) < 0:
                    chosen = package
        groups.setdefault(chosen.source, _RpmGroup(chosen.source)).judged.append(chosen)
    return groups, running


def _rpm_fixes(db: VulnDb, release: str, package: Package) -> list[DistroFix]:
    """The rows naming ``package`` itself or the source RPM it was built from.

    Red Hat's and AlmaLinux's records name binary RPMs (``bzip2-libs``); most of
    Rocky's name only the source RPM (``bzip2``). A binary shares its source's
    epoch, version and release, so a source row's fixed version holds for it.
    """
    fixes = db.distro_fixes(release, package.name)
    if package.source and package.source != package.name:
        seen = set(fixes)
        fixes += [f for f in db.distro_fixes(release, package.source) if f not in seen]
    if release.startswith("rocky:"):
        fixes = [_rocky_epoch(f, package.version) for f in fixes]
    return fixes


_EPOCH = re.compile(r"([0-9]+):(.*)")


def _rocky_epoch(fix: DistroFix, installed: str) -> DistroFix:
    """Undo Rocky's one-digit epochs: its OSV export gives ``bind`` 2, not 32.

    Rocky's export keeps only the last digit of an epoch (2026-12-09: ``bind``
    2 for 32, ``dhcp`` 2 for 12, ``qemu-kvm`` 7 for 17; AlmaLinux and Red Hat
    give 32, 12, 17), so every fix of such a package looked older than the
    installed build. An epoch never goes down, so a one-digit fixed epoch that
    is the last digit of a longer installed epoch is read as that epoch.
    """
    have, want = _EPOCH.fullmatch(installed), _EPOCH.fullmatch(fix.fixed)
    if have is None or want is None or len(want[1]) != 1 or int(have[1]) < 10:
        return fix
    epoch = str(int(have[1]))
    return replace(fix, fixed=f"{epoch}:{want[2]}") if epoch[-1] == want[1] else fix


def _rpm_rows(
    result: SshHostResult, package: Package, fixes: list[DistroFix]
) -> list[DistroFix] | None:
    """The rows that apply to ``package``; None when it cannot be judged.

    A module build is judged only against module rows of its own stream: None
    when its stream is unknown, or when the binary has module rows but none of
    that stream (a stream the summaries spell otherwise). Any other package is
    judged against the rows that are not module builds.
    """
    if not is_module_build(package.version):
        return [f for f in fixes if f.kind != "module"]
    stream = result.modules.get(package.name) if result.modules_known else None
    if stream is None:
        return None
    module_rows = [f for f in fixes if f.kind == "module"]
    own = [f for f in module_rows if stream in f.streams]
    if module_rows and not own:
        return None
    return own


def _merge(verdicts: list[PackageVerdict]) -> PackageVerdict:
    """One verdict for a source RPM from its binaries' verdicts."""
    merged = PackageVerdict()
    by_cve: dict[str, Missing] = {}
    for verdict in verdicts:
        if verdict.unparsed and not merged.unparsed:
            merged.unparsed = verdict.unparsed
        merged.no_fix |= verdict.no_fix
        for item in verdict.missing:
            key = item.cve_id or "advisory:" + ",".join(item.advisories)
            old = by_cve.get(key)
            if old is None:
                by_cve[key] = item
                continue
            by_cve[key] = Missing(
                cve_id=item.cve_id,
                fixed=item.fixed if _sorts("rpm", item.fixed, old.fixed) > 0 else old.fixed,
                advisories=tuple(sorted(set(old.advisories) | set(item.advisories))),
                urls=tuple(sorted(set(old.urls) | set(item.urls))),
            )
    merged.missing = list(by_cve.values())
    return merged


def _rpm_host(
    db: VulnDb, result: SshHostResult, release: str, match: HostMatch, now: datetime
) -> None:
    """Package, kernel and reboot findings for an rpm host (docs/ssh-rpm.md,
    docs/ssh-suse.md)."""
    match.notes.append("the advisory data lists fixes only: CVEs without a fix are not counted")
    if release.startswith("rhel:"):
        match.notes.append(
            "matched against RHEL's main stream: an EUS, AUS or other extended-support host"
            " may be shown fixes from a newer minor release"
        )
    rules = _kernel_rules(release)
    streams = _suse_streams(db, result, release, match) if release.startswith("sles:") else []
    streams = [release, *streams]
    livepatch = sorted(p.name for p in result.packages if p.name.startswith("kernel-livepatch-"))
    groups, _ = _rpm_groups(result, rules)
    kernel_image = _rpm_kernel_package(result, rules)
    unchecked: set[str] = set()
    reported: set[str] = set()
    kernel_finding = None
    for name, group in sorted(groups.items()):
        verdicts = []
        has_rows = False
        for package in group.judged:
            fixes = [f for stream in streams for f in _rpm_fixes(db, stream, package)]
            module = is_module_build(package.version)
            match.module_packages += module
            rows = _rpm_rows(result, package, fixes)
            if rows is None:
                match.modules_not_checked += 1
                unchecked.add(name)
                continue
            has_rows = has_rows or bool(rows)
            if fixes:
                match.covered.add(name)
            verdicts.append(judge("rpm", package.version, rows, ()))
        match.packages_matched += 1
        verdict = _merge(verdicts)
        if not (verdict.missing or (verdict.unparsed and has_rows)):
            continue
        match.packages_missing_updates += 1
        reported.add(name)
        oldest = _oldest(group)
        is_kernel = rules.kernel_group(name, kernel_image) and kernel_image is not None
        source = SourceGroup(name, oldest, list(group.judged))
        finding = _package_finding(db, result, release, source, verdict, now, kernel=is_kernel)
        if is_kernel and livepatch:
            finding = finding.model_copy(
                update={
                    "description": finding.description
                    + f" Live patches are installed ({_listed(livepatch)}): they may carry some"
                    " of these fixes, which the package versions do not show."
                }
            )
        if rules.kernel_group(name, kernel_image):
            kernel_finding = finding if kernel_finding is None else kernel_finding
        match.findings.append(finding)
    match.unchecked_sources = sorted(unchecked)
    if release.split(":", 1)[0] in REBUILDS:
        _upstream(db, result, release, groups, reported, rules, kernel_image, match, now)
    if match.modules_not_checked:
        match.notes.append(
            f"{match.modules_not_checked} module package(s) not checked: their stream is not"
            " known, or the advisories name it otherwise"
        )
    if kernel_image is not None:
        match.kernel = f"{kernel_image.name} {kernel_image.version}"
        match.kernel_source = kernel_image.source
        reboot = _rpm_reboot_finding(result, kernel_image, kernel_finding, now)
        if reboot is not None:
            match.findings.append(reboot)
    elif rules.has_kernel(result):
        match.notes.append(
            "the running kernel"
            + (f" {result.kernel.release}" if result.kernel else "")
            + " has no installed package (a container?): kernel packages were judged at their"
            " newest installed version"
        )


def _oldest(group: _RpmGroup) -> str:
    oldest = group.judged[0].version
    for package in group.judged[1:]:
        if _sorts("rpm", package.version, oldest) < 0:
            oldest = package.version
    return oldest


_REBUILD_SUFFIX = re.compile(r"\.(?:rocky|alma)(?:\.[0-9][0-9.]*)?$")


def _bare(version: str) -> str:
    """A version without its epoch and a rebuild's own suffix (``.rocky.0.1``,
    ``.alma.1``), to compare a rebuild's build with Red Hat's: Rocky's epochs may
    be cut to one digit (``_rocky_epoch``)."""
    epoch = _EPOCH.fullmatch(version)
    return _REBUILD_SUFFIX.sub("", epoch[2] if epoch else version)


def _upstream(
    db: VulnDb,
    result: SshHostResult,
    release: str,
    groups: dict[str, _RpmGroup],
    reported: set[str],
    rules: _KernelRules,
    kernel_image: Package | None,
    match: HostMatch,
    now: datetime,
) -> None:
    """Red Hat's security advisories for what a rebuild's own do not cover
    (docs/ssh-rhel-fallback.md section 2): RHSA rows only, without a twin
    advisory in the rebuild's data, and only where the rebuild names no build
    at or above Red Hat's fix. The ``redhat`` rows are RHEL's main stream only
    (EUS and other minor-release ecosystems are not stored), so a fixed version
    ending ``el9_3`` is the build a 9.4 host gets too (``shim``)."""
    distro, major = release.split(":", 1)
    prefix, name_of = REBUILDS[distro]
    rhel = f"rhel:{major}"
    if rhel not in db.distro_releases("rhel:"):
        match.notes.append(
            f"Red Hat fallback not used: no advisory data for {rhel} in the local database"
            " (sync the redhat source)"
        )
        return
    twins = {a.split("-", 1)[1] for a in db.distro_advisories(release) if a.startswith(prefix)}
    match.upstream_fixes = 0
    for name, group in sorted(groups.items()):
        if name in reported or rules.kernel_group(name, kernel_image):
            continue
        verdicts = []
        for package in group.judged:
            rows = _rpm_rows(result, package, _rpm_fixes(db, rhel, package))
            if not rows:
                continue
            builds = [_bare(f.fixed) for f in _rpm_fixes(db, release, package)]
            rows = [
                f
                for f in rows
                if f.advisory.startswith("RHSA-")
                and f.advisory.split("-", 1)[1] not in twins
                and not any(_sorts("rpm", b, _bare(f.fixed)) >= 0 for b in builds)
            ]
            if rows:
                verdicts.append(judge("rpm", package.version, rows, ()))
        verdict = _merge(verdicts)
        if not verdict.missing:
            continue
        match.upstream_fixes += 1
        source = SourceGroup(name, _oldest(group), list(group.judged))
        match.findings.append(_upstream_finding(db, result, major, name_of, source, verdict, now))


def _suse_streams(db: VulnDb, result: SshHostResult, release: str, match: HostMatch) -> list[str]:
    """The SLES streams besides ``release`` itself: the host's modules and LTSS."""
    names = {p.name for p in result.packages}
    known = set(db.distro_releases(release + "/"))
    modules = sorted(m[1] for n in names if (m := _SLE_MODULE_RELEASE.fullmatch(n)))
    streams = [f"{release}/{m}" for m in modules]
    general = sorted(k for k in known if k != f"{release}/{LTSS_STREAM}")
    if general and not modules:
        streams = general
        match.notes.append(
            "no sle-module-*-release package: matched against every module of the service pack"
        )
    elif modules:
        match.notes.append("matched against the modules installed: " + ", ".join(modules))
    if LTSS_PACKAGE in names:
        streams.append(f"{release}/{LTSS_STREAM}")
        match.notes.append(
            f"an LTSS product is installed ({LTSS_PACKAGE}): matched against the"
            " service pack's LTSS updates too"
        )
    else:
        match.notes.append(
            "no LTSS product installed: matched against general-support updates only (after"
            " the service pack's end, fixes appear only for LTSS subscribers)"
        )
    return streams


def _rpm_reboot_finding(
    result: SshHostResult, image: Package, kernel_finding: Finding | None, now: datetime
) -> Finding | None:
    newer = [
        p
        for p in result.packages
        if p.name == image.name and _sorts("rpm", p.version, image.version) > 0
    ]
    return _reboot(result, image, newer, kernel_finding, now, "rpm")


# -- findings ----------------------------------------------------------------------


@dataclass(slots=True)
class Rating:
    severity: Severity = Severity.UNRATED
    source: str = "none"
    cvss: tuple[CvssMetric, ...] = ()
    kev: bool = False
    epss: float | None = None


_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def rate(db: VulnDb, cves: Iterable[str]) -> Rating:
    """The worst CVE's rating, KEV if any CVE is listed, the highest EPSS."""
    rating = Rating()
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


def _upgrade_hint(fmt: PackageFormat, binaries: list[str], release: str = "") -> str:
    names = " ".join(binaries[:MAX_LISTED])
    if fmt == "apk":
        return f"apk upgrade {names}"
    if release == TUMBLEWEED_RELEASE:
        return "zypper dup"  # a rolling release is updated as a whole
    if release.startswith(SUSE_RELEASES):
        return "zypper patch --category security"
    if fmt == "rpm":
        return f"dnf upgrade {names}"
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
    rating = rate(db, cves)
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
            f" for example: {_upgrade_hint(fmt, binaries, release)}"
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


def _count_open(
    db: VulnDb,
    result: SshHostResult,
    release: str,
    group: SourceGroup,
    verdict: PackageVerdict,
    match: HostMatch,
    now: datetime,
) -> None:
    match.no_fix_cves += len(verdict.no_fix)
    exploited = sorted(cve for cve in verdict.no_fix if db.kev(cve) is not None)
    if not exploited:
        return
    rating = rate(db, exploited)
    installed = _listed([f"{p.name} {p.version}" for p in group.binaries])
    match.no_update.append(
        Finding(
            id=Finding.new_id(
                result.host, "tcp", None, NO_UPDATE_PLUGIN_ID, f"no-update:{group.name}"
            ),
            host=result.host,
            port=None,
            plugin_id=NO_UPDATE_PLUGIN_ID,
            via=f"ssh:{result.package_format or 'dpkg'}",
            title=f"Exploited, no update yet: {group.name} (installed {group.version})",
            severity=rating.severity,
            severity_source=rating.source,
            cvss=rating.cvss,
            cve=tuple(exploited),
            kev=True,
            epss=rating.epss,
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                summary=(
                    f"Installed {group.name} {group.version} ({release}); the distribution lists"
                    f" {_listed(exploited)} as open for it, without a fixed version, and CISA"
                    " lists them as exploited in the wild (KEV)."
                )[:4000],
                excerpt=installed[:2000],
            ),
            description=(
                f"{release} has no update for these vulnerabilities in {group.name} yet. Whether"
                " the vulnerable code is used on this host is not known."
            ),
            remediation=(
                f"Read the distribution's security tracker about {exploited[0]}: it often says"
                " whether a default installation is affected, and what helps until an update is"
                " out."
            ),
            first_seen=now,
            last_seen=now,
        )
    )


def _upstream_finding(
    db: VulnDb,
    result: SshHostResult,
    major: str,
    distro: str,
    group: SourceGroup,
    verdict: PackageVerdict,
    now: datetime,
) -> Finding:
    binaries = sorted({p.name for p in group.binaries})
    installed_text = _listed([f"{p.name} {p.version}" for p in group.binaries])
    missing = sorted(verdict.missing, key=lambda m: (m.cve_id == "", m.cve_id, m.advisories))
    cves = [m.cve_id for m in missing if m.cve_id]
    newest = _newest("rpm", [m.fixed for m in missing])
    advisories = sorted({a for m in missing for a in m.advisories})
    rating = rate(db, cves)
    urls = list(dict.fromkeys(u for m in missing for u in m.urls))
    summary = (
        f"Installed {group.name} {group.version} ({distro} {major}); Red Hat's"
        f" {'advisory' if len(advisories) == 1 else 'advisories'} {_listed(advisories)} for"
        f" RHEL {major} name a newer fixed version, {newest};"
        f" {distro}'s advisories in the local database name no such fix."
    )
    if cves:
        summary += f" CVEs: {_listed(cves)}."
    return Finding(
        id=Finding.new_id(result.host, "tcp", None, UPSTREAM_PLUGIN_ID, f"upstream:{group.name}"),
        host=result.host,
        port=None,
        plugin_id=UPSTREAM_PLUGIN_ID,
        via="ssh:rpm",
        first_seen=now,
        last_seen=now,
        title=(
            f"Fixed by Red Hat, not in {distro}'s advisories: {group.name}"
            f" (installed {group.version}, Red Hat fixed in {newest})"
        ),
        severity=rating.severity,
        severity_source=rating.source,
        cvss=rating.cvss,
        cve=tuple(cves),
        kev=rating.kev,
        epss=rating.epss,
        confidence=Confidence.POSSIBLE,
        evidence=Evidence(summary=summary[:4000], excerpt=installed_text[:2000]),
        description=(
            f"Red Hat's security advisories for RHEL {major} state that {group.name}"
            f" ({group.version} here) is affected and that {newest} or later fixes it"
            f" ({len(cves)} CVE{'s' if len(cves) != 1 else ''}). {distro} rebuilds RHEL, but"
            f" its own advisories name no fix for this yet. Whether {distro} has released the"
            " update is not known (the version compared is Red Hat's), nor whether the"
            " vulnerable code is used on this host."
        ),
        remediation=(
            f"Check whether {distro} has released the update (on the host: dnf updateinfo"
            f" info {advisories[0]}, or {distro}'s errata site). If it has, install it, for"
            f" example: {_upgrade_hint('rpm', binaries)}. If not, the risk stays until it does."
        ),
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


def _eol_cycle(db: VulnDb, os: OsRelease | None) -> tuple[EolProduct, EolRelease] | None:
    """The host's release in endoflife.date's data."""
    name = None if os is None else eol_product_name(os)
    numbers = release_numbers(os.version_id) if os is not None and os.version_id else None
    product = None if name is None or numbers is None else db.eol_product(name)
    if product is None or numbers is None:
        return None
    cycle = _cycle(product, numbers)
    return None if cycle is None else (product, cycle)


def _os_eol_finding(
    result: SshHostResult, product: EolProduct, cycle: EolRelease, now: datetime
) -> Finding | None:
    os = result.os
    today = now.astimezone(UTC).date()
    if os is None or not _is_eol(cycle, today):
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
    return _reboot(result, image, newer, kernel_finding, now, "dpkg")


def _reboot(
    result: SshHostResult,
    image: Package,
    newer: list[Package],
    kernel_finding: Finding | None,
    now: datetime,
    fmt: PackageFormat,
) -> Finding | None:
    if not newer:
        return None
    newest = newer[0]
    for package in newer[1:]:
        if _sorts(fmt, package.version, newest.version) > 0:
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
        via=f"ssh:{fmt}",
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
    support = _eol_cycle(db, result.os)
    match.eol_checked = support is not None
    if support is not None and (eol := _os_eol_finding(result, *support, now)) is not None:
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
    known = db.distro_releases(advisory_source(release) + ":")
    if release not in known and not any(k.startswith(release + "/") for k in known):
        match.notes.append(f"no advisory data for {release} in the local database")
        return match
    match.data = True
    fmt = result.package_format or "dpkg"
    if fmt == "rpm":
        _rpm_host(db, result, release, match, now)
        return match
    groups, kernel_sources = _source_groups(result, release)
    match.kernel_sources = sorted(kernel_sources)
    for name, group in sorted(groups.items()):
        if name in kernel_sources:
            continue
        fixes, unfixed = db.distro_fixes(release, name), db.distro_open(release, name)
        if fixes or unfixed:
            match.covered.add(name)
        verdict = judge(fmt, group.version, fixes, unfixed)
        match.packages_matched += 1
        _count_open(db, result, release, group, verdict, match, now)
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
    _count_open(db, result, release, running, verdict, match, now)
    kernel_finding = None
    if verdict.missing:
        match.packages_missing_updates += 1
        kernel_finding = _package_finding(db, result, release, running, verdict, now, kernel=True)
        match.findings.append(kernel_finding)
    reboot = _reboot_finding(result, running, kernel_finding, now)
    if reboot is not None:
        match.findings.append(reboot)
    return match
