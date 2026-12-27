"""``windows-openssh-outdated``: an OpenSSH server on Windows without its updates.

Windows adds a feature at its original version, and only the next update brings it up to
date: on a fully updated Windows Server 2022, adding the OpenSSH server gave version 8.1
(measured 2026-12-26, ``docs/ssh-windows.md`` 6.3). Two of the flaws fixed since then let
anyone who reaches the port run code before a login.

The sign is a version below 9.5 in the server's own name, so no login is needed. It has
two possible causes: Windows' own server without an update since October 2024, or a build
from the OpenSSH project's Windows port on GitHub, which Windows updates never reach. A
login tells them apart, except on Windows Server 2025. "9.5" does not mean up to date:
every version since October 2024 says it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import datetime

from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    CheckRun,
    Confidence,
    Evidence,
    Finding,
    Reference,
    Severity,
)
from sussus.matching.distro import _rate
from sussus.matching.windows import VIA_PLUGIN_ID, Release, releases_for
from sussus.matching.windows_host import host_release
from sussus.matching.windows_missing import (
    MsrcData,
    _exploited,
    _ranked,
    build_number,
    siblings,
)
from sussus.matching.windows_update import processor
from sussus.ssh.inventory import SshHostResult
from sussus.ssh.windows import WindowsInfo

PLUGIN_ID = "windows-openssh-outdated"
SEVERITY_SOURCE = "outdated software (the server's version)"
FIRST_UPDATED = (9, 5)  # what every server updated since October 2024 says

# "OpenSSH for_Windows_8.1" (Nmap) and "OpenSSH for Windows 8.1" (discovery/banners.py).
_VERSION = re.compile(r"\bfor[_ ]Windows[_ ]([0-9]{1,3})\.([0-9]{1,3})", re.IGNORECASE)
# The evidence of ``windows-version`` (plugins_builtin/windows_version.py).
_NTLM_BUILD = re.compile(r"\bWindows version ([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{3,5})\b")
_EXPLOITED = re.compile(r", ([0-9]+) of them exploited in the wild ")  # as _exploited() says
# The last number of a package name: 1 for the server as Windows adds it.
_REVISION = re.compile(r"~[0-9.]+\.([0-9]{1,6})$")
_GITHUB = "the OpenSSH project's Windows port (github.com/PowerShell/Win32-OpenSSH)"


def exploited_in(finding: Finding) -> frozenset[str]:
    """The exploited flaws that a finding of this module names: the first of its CVEs."""
    found = _EXPLOITED.search(finding.description)
    return frozenset(finding.cve[: int(found[1])] if found else ())


def server_version(service: Service) -> tuple[int, int] | None:
    found = _VERSION.search(f"{service.product} {service.version}")
    return (int(found[1]), int(found[2])) if found else None


def openssh_runs(host: Host) -> list[CheckRun]:
    """One record per SSH server, so that a diff knows whether its name was read."""
    return [
        CheckRun(
            host=host.address,
            port=s.port,
            proto=s.proto,
            plugin_id=PLUGIN_ID,
            status="ran" if s.product or "SSH-" in s.banner else "not_run",
            detail="" if s.product or "SSH-" in s.banner else "the server's name was not read",
        )
        for s in host.services
        if s.proto == "tcp" and s.state == "open" and s.name == "ssh"
    ]


def openssh_findings(
    data: MsrcData,
    host: Host,
    login: SshHostResult | None,
    findings: Iterable[Finding],
    now: datetime,
) -> list[Finding]:
    """``login``: the host's SSH record when Sussus logged in to it. ``findings``: the
    checks' findings, for the Windows version the network showed."""
    found = []
    for service in host.services:
        version = server_version(service) if service.proto == "tcp" else None
        if version is None or version >= FIRST_UPDATED or service.state != "open":
            continue
        logged_in = (
            login if login is not None and login.logged_in and login.port == service.port else None
        )
        found.append(_finding(data, host, service, version, logged_in, findings, now))
    return found


def _seen_release(host: Host, findings: Iterable[Finding]) -> list[Release]:
    """The releases the network check's version can be (matching/windows.py)."""
    for f in findings:
        if f.host != host.address or f.plugin_id != VIA_PLUGIN_ID:
            continue
        if build := _NTLM_BUILD.search(f.evidence.summary):
            return releases_for(build[1], host)
    return []


def _listed(data: MsrcData, releases: list[Release], arch: str) -> tuple[str, ...]:
    """The flaws Microsoft names for its server on every release the host can be. Releases
    that share their files have the same server: the rows of each are only as long as its
    support, and the network shows the lowest build of them."""
    each = []
    for release in releases:
        cves: frozenset[str] = frozenset()
        for sibling in siblings(release):
            rows = data.release(sibling.key, arch if sibling.family == "client" else "")
            cves |= frozenset(rows.openssh if rows is not None else ())
        each.append(cves)
    return tuple(sorted(frozenset.intersection(*each))) if each else ()


def _newer_package(info: WindowsInfo) -> bool:
    """Whether the package list holds the server at a later version than Windows adds it at
    (revision 1)."""
    revisions = (_REVISION.search(name) for name in info.openssh_packages or ())
    return any(int(found[1]) > 1 for found in revisions if found)


def _finding(
    data: MsrcData,
    host: Host,
    service: Service,
    version: tuple[int, int],
    login: SshHostResult | None,
    findings: Iterable[Finding],
    now: datetime,
) -> Finding:
    info = None if login is None else login.windows
    release = None if info is None else host_release(info)
    releases = [release] if release is not None else _seen_release(host, findings)
    if info is not None and release is None:
        releases = []
    arch = "x64" if info is None else processor(info.packages or ()) or "x64"
    github = info is not None and info.openssh_packages == () and info.packages is not None
    windows_own = bool(info and info.openssh_packages) and not (
        release is not None and release.key == "server-2025"
    )
    cves = [] if github else _ranked(data.db, _listed(data, releases, arch))
    exploited = [c for c in cves if data.db.kev(c) is not None]
    shown = f"{version[0]}.{version[1]}"
    rating = _rate(data.db, cves)
    unrated = not cves or rating.severity is Severity.UNRATED
    # Windows cannot replace the file while the service runs (docs/data-sources.md, "Windows over
    # SSH"): the update then waits for a restart of the host, and one of the service is not enough.
    waits = info is not None and info.restart_pending and _newer_package(info)
    update = (
        "A newer OpenSSH package is installed on the host, and a restart is pending: restart the"
        " host. "
        if waits
        else "Install the current Windows updates, and restart the host. "
    ) + (
        "The version of C:\\Windows\\System32\\OpenSSH\\sshd.exe must then begin with 9.5 or"
        " higher."
    )
    # Windows Server 2016 has no OpenSSH server of its own (docs/data-sources.md).
    none_in_windows = bool(releases) and all(build_number(r) <= 14393 for r in releases)
    replace = (
        f"A server from {_GITHUB} is not updated by Windows Update: install its newest release"
        + ("." if none_in_windows else ", or remove it and use the server that comes with Windows.")
    )
    cause = {
        (
            True,
            False,
        ): (
            "The host's package list has no OpenSSH server, so this one is most likely from"
            f" {_GITHUB}."
        ),
        (False, True): "The host's package list holds Windows' own OpenSSH server.",
    }.get(
        (github, windows_own),
        f"This release of Windows has no OpenSSH server of its own, so this one is from {_GITHUB}."
        if none_in_windows
        else "It is either Windows' own server, which has then had no update since October 2024, or"
        f" an old release of {_GITHUB}.",
    )
    flaws = (
        f" For this Windows, Microsoft lists {len(cves)} flaws fixed in its own server since then"
        f"{_exploited(data, exploited)}."
        if cves
        else ""
    )
    return Finding(
        id=Finding.new_id(
            host.address,
            service.proto,
            service.port,
            PLUGIN_ID,
            f"{shown}/{','.join(sorted(exploited))}",
        ),
        host=host.address,
        hostname=host.hostnames[0] if host.hostnames else None,
        port=service.port,
        proto=service.proto,
        plugin_id=PLUGIN_ID,
        title=f"OpenSSH server for Windows without updates (version {shown})",
        severity=Severity.HIGH if unrated else rating.severity,
        severity_source=SEVERITY_SOURCE if unrated else rating.source,
        cvss=() if unrated else rating.cvss,
        cve=tuple(cves),
        kev=rating.kev,
        epss=rating.epss,
        confidence=Confidence.PROBABLE if github or windows_own else Confidence.POSSIBLE,
        evidence=Evidence(
            summary=(
                f"The SSH server on port {service.port} calls itself OpenSSH for Windows {shown};"
                " Windows' own server has said 9.5 since the updates of October 2024."
            ),
            excerpt="\n".join(info.openssh_packages or ()) if info is not None else "",
        ),
        description=(
            cause
            if none_in_windows
            else "Windows adds the OpenSSH server at its original version, and only a later Windows"
            f" update brings it up to date. {cause}{flaws}"
        ),
        remediation=replace
        if github or none_in_windows
        else update
        if windows_own
        else f"{update} {replace}",
        references=(
            Reference(
                url="https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-overview",
                title="OpenSSH for Windows overview",
            ),
        ),
        first_seen=now,
        last_seen=now,
    )
