"""A Windows host that Sussus logged in to: its exact release, and the end of its support.

The registry (``ssh/windows.py``) names the build, the installation type and the
edition, which the network does not show. So one release is known, not two that
share a build (Windows Server 2025 and Windows 11 version 24H2 are both 26100),
and the end of support is that of the edition: Windows 11 version 24H2 ended on
2026-10-13 for Home and Pro and runs to 2027-10-12 for Enterprise. Design:
``docs/ssh-windows.md`` 6.4.

Missing updates are not judged yet (phase W2 of the note).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from sussus.findings.models import Confidence, Evidence, Finding, Severity
from sussus.matching.distro import HostMatch
from sussus.matching.eol import _is_eol
from sussus.matching.windows import (
    EOL_PLUGIN_ID,
    EOL_SEVERITY_SOURCE,
    RELEASES,
    VIA_PLUGIN_ID,
    Release,
    _eol_cycles,
    eol_text,
)
from sussus.ssh.inventory import SshHostResult
from sussus.ssh.windows import WindowsInfo
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import EolProduct, EolRelease

LOGIN_VIA = "ssh:win-build"

type Support = Literal["pro", "enterprise", "ltsc", "iot-ltsc", ""]


@dataclass(frozen=True, slots=True)
class Edition:
    name: str
    support: Support = ""  # which of a client release's end dates applies; servers have one


# TODO(research)
EDITIONS: dict[str, Edition] = {
    "Core": Edition("Home", "pro"),
    "Professional": Edition("Pro", "pro"),
    "Enterprise": Edition("Enterprise", "enterprise"),
    "EnterpriseS": Edition("Enterprise LTSC", "ltsc"),
    "IoTEnterpriseS": Edition("IoT Enterprise LTSC", "iot-ltsc"),
    "ServerStandard": Edition("Standard"),
    "ServerDatacenter": Edition("Datacenter"),
}
# endoflife.date's cycle of a client release for one kind of support, best first
# ("11-24h2" + "-w"); "" is a release with one date for every edition ("10-22h2").
_CYCLES: dict[Support, tuple[str, ...]] = {
    "pro": ("-w", ""),
    "enterprise": ("-e", ""),
    "ltsc": ("-e-lts",),
    "iot-ltsc": ("-iot-lts", "-e-lts"),
}


def host_release(info: WindowsInfo) -> Release | None:
    """The release of a host that told its build and installation type, or None."""
    family = {"Client": "client", "Server": "server", "Server Core": "server"}.get(
        info.installation_type or ""
    )
    found = [
        r
        for r in RELEASES
        if r.family == family and str(info.build) in {b.rsplit(".", 1)[-1] for b in r.builds}
    ]
    return found[0] if len(found) == 1 else None


def edition_name(info: WindowsInfo) -> str:
    """ "Windows Server 2022 Datacenter (Server Core)"; what the registry said when the
    release or the edition is one Sussus does not know."""
    release = host_release(info)
    known = EDITIONS.get(info.edition or "")
    parts = [release.label if release else "Windows"]
    if known is not None:
        parts.append(known.name)
    elif info.edition:
        parts.append(f"edition {info.edition}")
    if info.installation_type and (release is None or info.installation_type == "Server Core"):
        parts.append(f"({info.installation_type})")
    return " ".join(parts)


def host_name(info: WindowsInfo) -> str:
    return f"{edition_name(info)}, build {info.version}"


def support_cycles(product: EolProduct, release: Release, edition: str) -> list[EolRelease]:
    """The cycles whose end date can be the host's: one, or every edition's when the
    edition is not one Sussus knows for the release."""
    cycles = _eol_cycles(product, release)
    known = EDITIONS.get(edition)
    for suffix in _CYCLES.get(known.support if known else "", ()):
        exact = [c for c in cycles if c.name == f"{release.eol_cycles[0]}{suffix}"]
        if exact:
            return exact
    return cycles


def host_findings(db: VulnDb, result: SshHostResult, now: datetime) -> HostMatch:
    """End of support for one logged-in Windows host."""
    match = HostMatch(eol_checked=False)
    info = result.windows
    if info is None:
        return match  # the record's notes say why
    release = host_release(info)
    if release is None:
        match.notes.append(f"{host_name(info)}: not a Windows release Sussus knows")
        return match
    match.release = f"windows:{release.key}"
    product = db.eol_product(release.eol_product)
    cycles = [] if product is None else support_cycles(product, release, info.edition or "")
    if product is None or not cycles:
        match.notes.append(f"no end-of-life data for {release.label} in the local database")
        return match
    match.eol_checked = True
    today = now.astimezone(UTC).date()
    if not all(_is_eol(c, today) for c in cycles):
        return match
    cycle = max(cycles, key=lambda c: c.eol_from)
    name = edition_name(info)
    text = eol_text(product, cycle, name, today)
    match.findings.append(
        Finding(
            id=Finding.new_id(
                result.host, "tcp", None, EOL_PLUGIN_ID, f"{product.name}/{cycle.name}"
            ),
            host=result.host,
            port=None,
            plugin_id=EOL_PLUGIN_ID,
            via=LOGIN_VIA,
            title=f"{name} is end-of-life",
            severity=Severity.HIGH,
            severity_source=EOL_SEVERITY_SOURCE,
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                summary=(
                    f"The host's registry says build {info.version}, installation type"
                    f" {info.installation_type}, edition {info.edition or 'unknown'}: {name}."
                    f" endoflife.date lists it as end-of-life {text.since}."
                )
            ),
            description=text.description,
            remediation=text.remediation,
            references=text.references,
            first_seen=now,
            last_seen=now,
        )
    )
    return match


_FINDING_BUILD = re.compile(
    r" reports Windows [0-9]+\.[0-9]+\.([0-9]+) \(|^The host's registry says build ([0-9]+)"
)


def finding_build(f: Finding) -> str:
    """The Windows build an end-of-life finding was made from ("20348"), "" when it does
    not say: from the evidence the network check or the login wrote."""
    found = _FINDING_BUILD.search(f.evidence.summary)
    return (found[1] or found[2]) if found else ""


def replaced_by_login(
    network: Iterable[Finding], result: SshHostResult, match: HostMatch
) -> list[str]:
    """The ids of the host's end-of-life findings from the network that the login
    answers. They stay when the two show different builds: the SSH port then leads to
    another machine, and ``match`` gets a note."""
    if not match.eol_checked or result.windows is None:
        return []
    dropped = []
    for f in network:
        if (f.host, f.plugin_id, f.via) != (result.host, EOL_PLUGIN_ID, VIA_PLUGIN_ID):
            continue
        seen = finding_build(f)
        if seen and seen != str(result.windows.build):
            match.notes.append(
                f"port {f.port} shows Windows build {seen}, the login build"
                f" {result.windows.build}: the SSH port may lead to another machine"
            )
            continue
        dropped.append(f.id)
    return dropped
