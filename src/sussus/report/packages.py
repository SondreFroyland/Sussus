"""One summary per host of its missing package updates (docs/report-package-summary.md).

An authenticated scan of an old host gives one ``ssh-package-update`` finding per
source package: 84 to 91 on the real-world check's cloud images. The summary
states the one action that fixes them all, and the HTML report folds the
package findings that need no attention of their own (``keeps_article``).
Findings, counts, JSON and CSV rows and the diff are unchanged.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from sussus.findings.models import Finding, Severity
from sussus.matching.distro import (
    PACKAGE_PLUGIN_ID,
    REBOOT_PLUGIN_ID,
    SUSE_RELEASES,
    TUMBLEWEED_RELEASE,
    UPSTREAM_PLUGIN_ID,
    finding_package,
)
from sussus.matching.pkgversion import BadVersion, PackageFormat, compare
from sussus.matching.program_findings import OUTDATED_PLUGIN_ID
from sussus.report.model import ReportData, ReportFinding

EPSS_OPEN = 0.1  # a package finding with at least this EPSS keeps its article open
LISTED = 5  # package findings named in a host's summary
RATED = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)

# Titles of matching/distro.py.
_FIXED_IN = re.compile(r"\(installed \S+, fixed in (\S+)\)")
_KERNEL_INSTALLED = re.compile(r"^Reboot pending: kernel (\S+) installed, ")
_UNKNOWN = "Security update status unknown: "
# Alpine's kernels: the source packages of its index for 3.22 (linux-virt is built from
# linux-lts). Sussus does not see which of them runs.
_APK_KERNELS = frozenset({"linux-lts", "linux-edge", "linux-rpi", "linux-openpax"})


@dataclass(frozen=True, slots=True)
class PackageSummary:
    host: str
    os: str
    release: str
    packages: int  # source packages with an ssh-package-update finding
    kev: tuple[str, ...]  # those of them with a CVE in CISA's KEV catalog
    epss_high: int  # those with an EPSS of at least EPSS_OPEN
    highest: Severity | None  # the highest rating among them; None when none is rated
    upstream: int  # Red Hat fallback findings (docs/ssh-rhel-fallback.md), not counted above
    command: str  # one command that installs the updates
    security_only: bool  # the command installs security updates only
    reboot: bool  # the running kernel needs an update or a reboot
    restart_only: bool  # the updates are installed: only the restart is left
    top: tuple[ReportFinding, ...]  # the LISTED highest-ranked package findings

    def record(self) -> dict[str, Any]:
        return {
            "packages": self.packages,
            "kev_packages": list(self.kev),
            "epss_at_least_0_1": self.epss_high,
            "highest_severity": self.highest.value if self.highest else None,
            "upstream_fixes": self.upstream,
            "command": self.command,
            "security_only": self.security_only,
            "reboot": self.reboot,
            "restart_only": self.restart_only,
            "top_finding_ids": [item.finding.id for item in self.top],
        }


def upgrade_command(package_format: str, release: str) -> tuple[str, bool]:
    """The one command for a host's updates, and whether it is security-only."""
    if release == TUMBLEWEED_RELEASE:
        return "zypper dup", False  # a rolling release is updated as a whole
    if release.startswith(SUSE_RELEASES):
        return "zypper patch --category security", True
    if package_format == "rpm":
        return "dnf upgrade --security", True
    if package_format == "apk":
        return "apk upgrade", False
    # apt has no security-only switch without unattended-upgrades. Without --with-new-pkgs it
    # installs no package that is not there already, and a new kernel is one (apt-get(8)).
    return "apt-get update && apt-get upgrade --with-new-pkgs", False


def only_the_kernel(packages: Iterable[str], reboot: str, kernel: str, fmt: object) -> bool:
    """Whether the restart is all that is left: every package finding is about the kernel that
    runs, and fixed in the one that is installed. Sussus judges the kernel that runs, so its
    finding stays until the restart. ``packages`` and ``reboot`` are the findings' titles."""
    installed = _KERNEL_INSTALLED.match(reboot)
    known: PackageFormat
    match fmt:
        case "dpkg" | "rpm" | "apk":
            known = fmt
        case _:
            return not any(packages)
    for title in packages:
        fixed = _FIXED_IN.search(title)
        if installed is None or fixed is None or not kernel or finding_package(title) != kernel:
            return False
        try:
            if compare(known, fixed[1], installed[1]) > 0:
                return False
        except BadVersion:
            return False
    return True


def is_kernel(title: str, kernel: str, fmt: object) -> bool:
    """Whether a package finding is about a kernel, which runs only after a restart.
    ``kernel``: the source package of the one that runs, from the login's record."""
    name = finding_package(title)
    return name in _APK_KERNELS if fmt == "apk" else bool(kernel) and name == kernel


def unknown_status(f: Finding) -> bool:
    """Whether Sussus could not compare the installed version with the advisories."""
    return f.plugin_id == PACKAGE_PLUGIN_ID and f.title.startswith(_UNKNOWN)


def package_summaries(report: ReportData) -> list[PackageSummary]:
    """One summary per SSH host with open package findings, in host order."""
    by_host: dict[str, list[ReportFinding]] = {}
    for item in report.findings:  # open findings, highest priority first
        if item.finding.plugin_id in (PACKAGE_PLUGIN_ID, UPSTREAM_PLUGIN_ID, REBOOT_PLUGIN_ID):
            by_host.setdefault(item.finding.host, []).append(item)
    summaries = []
    for record in report.ssh_hosts:
        host = str(record.get("host") or "")
        items = by_host.get(host, [])
        packages = [
            i
            for i in items
            if i.finding.plugin_id == PACKAGE_PLUGIN_ID and not unknown_status(i.finding)
        ]
        if not packages:
            continue
        matching = record.get("matching") if isinstance(record.get("matching"), dict) else {}
        assert isinstance(matching, dict)
        os = record.get("os") if isinstance(record.get("os"), dict) else {}
        assert isinstance(os, dict)
        release = str(matching.get("release") or "")
        command, security_only = upgrade_command(str(record.get("package_format") or ""), release)
        kernel_source = str(matching.get("kernel_source") or "")
        ratings = {i.finding.severity for i in packages}
        reboot = [i.finding.title for i in items if i.finding.plugin_id == REBOOT_PLUGIN_ID]
        titles = [i.finding.title for i in packages]
        summaries.append(
            PackageSummary(
                host=host,
                os=str(os.get("pretty_name") or os.get("id") or ""),
                release=release,
                packages=len(packages),
                kev=tuple(
                    sorted(
                        finding_package(i.finding.title) or "" for i in packages if i.finding.kev
                    )
                ),
                epss_high=sum(1 for i in packages if (i.finding.epss or 0) >= EPSS_OPEN),
                highest=next((s for s in RATED if s in ratings), None),
                upstream=sum(1 for i in items if i.finding.plugin_id == UPSTREAM_PLUGIN_ID),
                command=command,
                security_only=security_only,
                reboot=bool(reboot)
                or any(is_kernel(t, kernel_source, record.get("package_format")) for t in titles),
                restart_only=bool(reboot)
                and only_the_kernel(titles, reboot[0], kernel_source, record.get("package_format")),
                top=tuple(packages[:LISTED]),
            )
        )
    return summaries


def keeps_article(item: ReportFinding, top_ids: set[str]) -> bool:
    """Whether a finding keeps its open article in the HTML findings section:
    everything but a missing package update, an outdated program on a Windows host or a version
    match that is not in KEV, has an EPSS below EPSS_OPEN and is not in the report's top
    list."""
    f = item.finding
    if f.plugin_id not in (PACKAGE_PLUGIN_ID, OUTDATED_PLUGIN_ID) and f.matched is None:
        return True
    if unknown_status(f):
        return True
    return f.kev or (f.epss or 0) >= EPSS_OPEN or f.id in top_ids
