"""A Windows host that Sussus logged in to: its exact release, and the end of its support.

The registry (``ssh/windows.py``) names the build, the installation type and the
edition, which the network does not show. So one release is known, not two that
share a build (Windows Server 2025 and Windows 11 version 24H2 are both 26100),
and the end of support is that of the edition: Windows 11 version 24H2 ended on
2026-10-13 for Home and Pro and runs to 2027-10-12 for Enterprise. Design:
``docs/ssh-windows.md`` 6.4. Missing updates are ``matching/windows_missing.py``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from sussus.findings.models import Confidence, Evidence, Finding, Severity
from sussus.matching.distro import HostMatch
from sussus.matching.eol import _date, _is_eol
from sussus.matching.windows import (
    EOL_PLUGIN_ID,
    EOL_SEVERITY_SOURCE,
    KEV_OTHER_PLUGIN_ID,
    KEV_PLUGIN_ID,
    RELEASES,
    VIA_PLUGIN_ID,
    Release,
    _eol_cycles,
    eol_text,
    same_files,
)
from sussus.matching.windows_update import UpdateLine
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


# EditionID as the registry gives it -> the edition's name and its support
# (docs/data-sources.md, "Windows editions and channel releases"). An edition whose
# end date Microsoft does not state, such as an evaluation, has no support here; it
# and an edition that is missing are judged as if every edition were possible.
EDITIONS: dict[str, Edition] = {
    "Core": Edition("Home", "pro"),
    "CoreN": Edition("Home N", "pro"),
    "CoreSingleLanguage": Edition("Home Single Language", "pro"),
    "CoreCountrySpecific": Edition("Home China", "pro"),
    "Professional": Edition("Pro", "pro"),
    "ProfessionalN": Edition("Pro N", "pro"),
    "ProfessionalEducation": Edition("Pro Education", "pro"),
    "ProfessionalEducationN": Edition("Pro Education N", "pro"),
    "ProfessionalWorkstation": Edition("Pro for Workstations", "pro"),
    "ProfessionalWorkstationN": Edition("Pro for Workstations N", "pro"),
    "ProfessionalSingleLanguage": Edition("Pro Single Language", "pro"),
    "ProfessionalCountrySpecific": Edition("Pro China", "pro"),
    "CloudEdition": Edition("SE", "pro"),
    "CloudEditionN": Edition("SE N", "pro"),
    "Enterprise": Edition("Enterprise", "enterprise"),
    "EnterpriseN": Edition("Enterprise N", "enterprise"),
    "Education": Edition("Education", "enterprise"),
    "EducationN": Edition("Education N", "enterprise"),
    "IoTEnterprise": Edition("IoT Enterprise", "enterprise"),
    "ServerRdsh": Edition("Enterprise multi-session", "enterprise"),  # a client
    "EnterpriseS": Edition("Enterprise LTSC", "ltsc"),
    "EnterpriseSN": Edition("Enterprise N LTSC", "ltsc"),
    "IoTEnterpriseS": Edition("IoT Enterprise LTSC", "iot-ltsc"),
    "EnterpriseEval": Edition("Enterprise Evaluation"),
    "EnterpriseSEval": Edition("Enterprise LTSC Evaluation"),
    "ServerStandard": Edition("Standard"),
    "ServerDatacenter": Edition("Datacenter"),
    "ServerStandardACor": Edition("Standard"),
    "ServerDatacenterACor": Edition("Datacenter"),
    "ServerTurbine": Edition("Datacenter: Azure Edition"),
    "ServerTurbineCor": Edition("Datacenter: Azure Edition"),
    "ServerSolution": Edition("Essentials"),
    "ServerHyper": Edition("Hyper-V Server"),
    "ServerHyperCore": Edition("Hyper-V Server"),
    "ServerStandardEval": Edition("Standard Evaluation"),
    "ServerDatacenterEval": Edition("Datacenter Evaluation"),
}
# endoflife.date's cycle of a client release for one kind of support, best first
# ("11-24h2" + "-w"); "" is a release with one date for every edition ("10-22h2").
_CYCLES: dict[Support, tuple[str, ...]] = {
    "pro": ("-w", ""),
    "enterprise": ("-e", ""),
    "ltsc": ("-e-lts",),
    "iot-ltsc": ("-iot-lts", "-e-lts"),
}


def _channel(version: str, build: int, cycle: str) -> Release:
    return Release(
        key=f"server-{version.lower()}",
        label=f"Windows Server version {version}",
        family="server",
        builds=(f"10.0.{build}",),
        eol_product="windows-server",
        eol_cycles=(cycle,),
        cpes=(),
        names=(),
    )


# Windows Server's short-lived channel releases. From the network their builds are
# those of a Windows 10 version, or of Server 2019, so only a login knows them.
CHANNEL_RELEASES: tuple[Release, ...] = (
    _channel("1709", 16299, "1709-sac"),
    _channel("1803", 17134, "1803-sac"),
    _channel("1809", 17763, "1809-sac"),
    _channel("1903", 18362, "1903-sac"),
    _channel("1909", 18363, "1909-sac"),
    _channel("2004", 19041, "2004-sac"),
    _channel("20H2", 19042, "20h2-sac"),
    _channel("23H2", 25398, "23h2-ac"),
)
# Azure Local (once Azure Stack HCI) has Windows Server's builds and its own end dates.
_AZURE_LOCAL = "ServerAzureStackHCI"


def host_release(info: WindowsInfo) -> Release | None:
    """The release of a host that told its build and installation type, or None."""
    edition = info.edition or ""
    if edition.startswith(_AZURE_LOCAL) or (info.build == 25398 and not edition):
        return None  # 25398 without an edition: version 23H2, which has ended, or Azure Local
    family = {"Client": "client", "Server": "server", "Server Core": "server"}.get(
        info.installation_type or ""
    )
    if edition == "ServerRdsh":
        family = "client"  # Windows 10/11 for many users, whatever the type says
    found = [r for r in _releases_of(info.build) if r.family == family]
    if len(found) == 2 and edition:  # 17763: Server 2019, or the channel release 1809
        channel = edition.endswith("ACor")
        found = [r for r in found if (r in CHANNEL_RELEASES) is channel]
    return found[0] if len(found) == 1 else None


def _releases_of(build: int) -> list[Release]:
    return [
        r
        for r in (*RELEASES, *CHANNEL_RELEASES)
        if str(build) in {b.rsplit(".", 1)[-1] for b in r.builds}
    ]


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
    """The cycles whose end date can be the host's: one, or every edition's when Sussus
    does not know the edition's support. None when the edition has no date for this
    release: there is no LTSC of Windows 11 version 23H2, so nothing is said of one."""
    cycles = _eol_cycles(product, release)
    known = EDITIONS.get(edition)
    if release.family != "client" or known is None or not known.support:
        return cycles
    for suffix in _CYCLES[known.support]:
        exact = [c for c in cycles if c.name == f"{release.eol_cycles[0]}{suffix}"]
        if exact:
            return exact
    return []


def has_esu(
    line: UpdateLine, cycle: EolRelease, revision: int, read: datetime | None = None
) -> bool | None:
    """Whether a host has a monthly update from after the end of support: only Extended
    Security Updates bring one. None when the data has no such update, or none from before
    the month the host was ``read`` in: it could not have one then."""
    ended = cycle.eol_from[:7]
    last = max((m.revision for m in line.ordinary if m.month <= ended), default=0)
    later = [m for m in line.ordinary if m.month > ended and m.revision > last]
    if later and revision >= min(m.revision for m in later):
        return True
    if read is not None:
        month = f"{read.astimezone(UTC):%Y-%m}"
        later = [m for m in later if m.month < month]
    return False if later else None


def host_findings(
    db: VulnDb,
    result: SshHostResult,
    now: datetime,
    line: UpdateLine | None = None,
    read: datetime | None = None,
) -> HostMatch:
    """End of support for one logged-in Windows host. ``line``: Microsoft's updates of the
    release, when the database has them, which show whether the host has ESU. ``read``: when
    the host was logged in to, for a scan that is matched long afterwards."""
    match = HostMatch(eol_checked=False)
    info = result.windows
    if info is None:
        return match  # the record's notes say why
    release = host_release(info)
    if release is None:
        unread = "installation type" if info.installation_type is None else "edition"
        match.notes.append(
            f"{host_name(info)}: the {unread} was not read, so Sussus cannot tell which release"
            " it is"
            if None in (info.installation_type, info.edition) and _releases_of(info.build)
            else f"{host_name(info)}: not a Windows release Sussus knows"
        )
        return match
    match.release = f"windows:{release.key}"
    product = db.eol_product(release.eol_product)
    cycles = [] if product is None else support_cycles(product, release, info.edition or "")
    if product is None or not cycles:
        match.notes.append(f"no end-of-life data for {edition_name(info)} in the local database")
        return match
    today = now.astimezone(UTC).date()
    ended = [_is_eol(c, today) for c in cycles]
    if any(ended) and not all(ended):
        match.notes.append(
            f"{host_name(info)}: support has ended for some editions of this release and not for"
            " others, and Sussus does not know which applies here"
        )
        return match
    match.eol_checked = True
    if not any(ended):
        return match
    cycle = max(cycles, key=lambda c: c.eol_from)
    name = edition_name(info)
    extended = _date(cycle.eoes_from)
    sold = extended is not None and extended >= today
    esu = has_esu(line, cycle, info.revision, read) if sold and line and info.revision else None
    match.esu = esu if sold else False
    if esu:
        match.notes.append(
            f"{name}: support ended {cycle.eol_from}. The host has a later monthly update, so it"
            f" gets Extended Security Updates, which end {cycle.eoes_from}"
        )
        return match
    match.support_ended = "esu" if sold else "upgrade"
    text = eol_text(product, cycle, name, today, no_esu_seen=esu is False)
    match.findings.append(
        Finding(
            # The release, not the edition's cycle: a scan that could not read the edition
            # makes the same finding.
            id=Finding.new_id(
                result.host, "tcp", None, EOL_PLUGIN_ID, f"{product.name}/{release.key}"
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
                    f" {info.installation_type or 'unknown'}, edition {info.edition or 'unknown'}:"
                    f" {name}."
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


# The findings about the Windows that the network showed.
_NAMES_A_BUILD = frozenset({VIA_PLUGIN_ID, EOL_PLUGIN_ID, KEV_PLUGIN_ID, KEV_OTHER_PLUGIN_ID})
_FINDING_BUILD = re.compile(
    r" reports Windows (?:version )?[0-9]+\.[0-9]+\.([0-9]+)\b"
    r"|^The host's registry says build ([0-9]+)"
)


def finding_build(f: Finding) -> int | None:
    """The Windows build a finding was made from (20348), None when it does not say: from
    the evidence the network check or the login wrote."""
    found = _FINDING_BUILD.search(f.evidence.summary)
    return int(found[1] or found[2]) if found else None


def same_windows(f: Finding, other: Finding) -> bool:
    """Whether two end-of-life findings of one address, one from the network and one from
    a login, can be about the same Windows."""
    build, other_build = finding_build(f), finding_build(other)
    if f.via == other.via or build is None or other_build is None:
        return False
    return same_files(build, other_build)


def can_be_build(f: Finding, build: int | None) -> bool:
    """Whether an end-of-life finding can be about a machine whose registry says ``build``."""
    seen = finding_build(f)
    return seen is not None and build is not None and same_files(seen, build)


def another_machine(network: Iterable[Finding], record: Mapping[str, Any]) -> bool:
    """Whether the network shows a Windows build at the address that cannot be the one the
    login read: the SSH port leads to another machine. ``record``: the host's SSH record,
    ``network``: the findings on its address."""
    windows = record.get("windows")
    build = windows.get("build") if isinstance(windows, dict) else None
    seen = (
        finding_build(f)
        for f in network
        if f.plugin_id in _NAMES_A_BUILD and not f.via.startswith("ssh:")
    )
    return isinstance(build, int) and any(s is not None and not same_files(s, build) for s in seen)


def replaced_by_login(
    network: Iterable[Finding], result: SshHostResult, match: HostMatch
) -> list[str]:
    """The ids of the host's end-of-life findings from the network that the login
    answers. They stay when the two show builds that cannot be one machine: the SSH
    port then leads to another one, and ``match`` gets the build and a note."""
    if result.windows is None:
        return []
    dropped = []
    for f in network:
        if f.host != result.host or f.plugin_id not in _NAMES_A_BUILD or f.via.startswith("ssh:"):
            continue
        seen = finding_build(f)
        if seen is not None and not same_files(seen, result.windows.build):
            if match.other_build is None:
                match.other_build = seen
                match.notes.append(
                    f"port {f.port} shows Windows build {seen}, the login build"
                    f" {result.windows.build}: the SSH port may lead to another machine"
                )
            continue
        if f.plugin_id != EOL_PLUGIN_ID or not match.release:
            continue
        # The login knows which release it is. When it could not judge that release's
        # support, it still answers a finding about another one.
        if match.eol_checked or seen not in (None, result.windows.build):
            dropped.append(f.id)
    return dropped
