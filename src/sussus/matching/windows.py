"""Windows releases from a version the network shows, and what the local data says of them.

A check (``windows-version``) reads "major.minor.build" from the NTLM
challenge. That names a release, or two: 6.1.7601 is Windows 7 SP1 and
Windows Server 2008 R2 SP1, which share one code base. The host's other
services decide between server and client where they can ("Windows Server" in
a banner, Active Directory LDAP or Kerberos: a domain controller); otherwise
both are kept and the findings say so.

The build revision (the patch level) is not on the wire, so every
vulnerability here is "possible". Two kinds of finding:

* **end of life** (``windows-eol``, High): endoflife.date's ``windows-server`` and
  ``windows`` cycles of the candidate releases, by name (10.0.17763 is both
  Server 2019 and the long-retired 1809 SAC). Claimed only when every
  candidate cycle, every edition included, is past its end.
* **known exploited vulnerabilities** (``windows-kev``, one finding per CVE):
  every CVE in CISA's KEV catalogue under vendor Microsoft whose stored
  applicability statements (CVE List, Microsoft as CNA; NVD) name the release.
  Microsoft's records come in three shapes, all seen in the data
  (2026-12-07): CPEs (``windows_server_2008_R2``; NVD writes
  ``windows_server_2008`` with version ``r2``), product names with build
  ranges ("Windows Server 2008 R2 Service Pack 1", 6.1.7601.0 to
  6.1.7601.27277) and, in older records, free text ("Windows Server 2008 SP2
  and R2 SP1; Windows 7 SP1; ... Windows Server 2012 Gold and R2", product
  "Windows SMB"). A statement counts when its CPE product (and version) or its
  text names the release, it says "affected", and any build it states is the
  release's build. Only CVEs that can be attacked over the network without a
  user's action (``remote``: a CVSS vector with AV:N and UI:N, and a
  description that does not say "allows local users") get a finding of their
  own; the others are one Info finding (``windows-kev-other``) listing them.
  So are those that need a server role the host does not show
  (``PREREQUISITES``: WSUS) and, after the checks, the SMB reflection flaw on a
  host that requires SMB signing (``correlate``). Measured against the full
  catalogue (2026-12-04, 392 Microsoft CVEs, CVE List records only, before
  these rules): Server 2008 R2 is named by 127, of which 17 are remote;
  Server 2022 by 107 and 8.

The release table below was built from endoflife.date (cycles, builds), NVD's
CPE dictionary (product names, checked 2026-12-07) and the CNA records of
CVE-2017-0144, CVE-2019-0708, CVE-2020-1472 and CVE-2024-38063.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Literal

from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    CheckRun,
    Confidence,
    CvssMetric,
    Evidence,
    Finding,
    Reference,
    Severity,
)
from sussus.matching.eol import _date, _is_eol, _newest_supported
from sussus.matching.matcher import _band, _references, _title, _usable
from sussus.plugins.api import Component
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import Affected, CveRecord, EolProduct, EolRelease, Metric

KEV_PLUGIN_ID = "windows-kev"
KEV_OTHER_PLUGIN_ID = "windows-kev-other"
EOL_PLUGIN_ID = "windows-eol"
VIA_PLUGIN_ID = "windows-version"  # the check that reads the version (plugins_builtin)
KEV_VENDOR = "Microsoft"
OTHER_SUMMARY = (
    "{count} CVEs in CISA's KEV catalogue name it but need local access, an adjacent network, "
    "a user's action (CVSS) or a service this host did not show, or a setting of the host "
    "blocks the published exploit."
)
NOT_SHOWN = "These need a service this host did not show:"
BLOCKED = "A setting of this host blocks the published exploit of these:"
EOL_SEVERITY_SOURCE = "end of life (endoflife.date)"


@dataclass(frozen=True, slots=True)
class Release:
    key: str
    label: str
    family: str  # "server" or "client"
    builds: tuple[str, ...]  # "major.minor.build" values that are this release
    eol_product: str  # endoflife.date product
    eol_cycles: tuple[str, ...]  # its cycle names that can be this release (editions)
    cpes: tuple[tuple[str, str | None], ...]  # (CPE product, version or None for any)
    names: tuple[str, ...]  # regular expressions over lower-cased product text


def _editions(cycle: str) -> tuple[str, ...]:
    """endoflife.date's cycles of one Windows 10/11 version: plain, (E), (W), LTS, IoT."""
    return tuple(f"{cycle}{suffix}" for suffix in ("", "-e", "-w", "-e-lts", "-iot-lts", "-iot"))


# Builds from endoflife.date (``latest`` of each cycle). 6002 and 6003 are both
# Server 2008 SP2 (6003 after the 2019 servicing change).
def _server(
    key: str,
    label: str,
    builds: tuple[str, ...],
    cycle: str,
    cpes: tuple[tuple[str, str | None], ...],
    *names: str,
) -> Release:
    return Release(key, label, "server", builds, "windows-server", (cycle,), cpes, names)


def _client(
    key: str, label: str, build: str, cycles: tuple[str, ...], cpe: str, *names: str
) -> Release:
    return Release(key, label, "client", (build,), "windows", cycles, ((cpe, None),), names)


RELEASES: tuple[Release, ...] = (
    _server("server-2003", "Windows Server 2003", ("5.2.3790",), "2003-sp2",
            (("windows_server_2003", None),), r"windows server 2003"),
    _server("server-2008", "Windows Server 2008 SP2", ("6.0.6002", "6.0.6003"), "2008-sp2",
            (("windows_server_2008", "-"), ("windows_server_2008", "sp2")),
            r"windows server 2008(?! r2)"),
    _server("server-2008-r2", "Windows Server 2008 R2 SP1", ("6.1.7601",), "2008-r2-sp1",
            (("windows_server_2008", "r2"), ("windows_server_2008_r2", None)),
            r"windows server 2008 r2", r"windows server 2008 (?:sp2|service pack 2) and r2"),
    _server("server-2012", "Windows Server 2012", ("6.2.9200",), "2012",
            (("windows_server_2012", "-"),), r"windows server 2012(?! r2)"),
    _server("server-2012-r2", "Windows Server 2012 R2", ("6.3.9600",), "2012-r2",
            (("windows_server_2012", "r2"), ("windows_server_2012_r2", None)),
            r"windows server 2012 r2", r"windows server 2012 gold and r2"),
    _server("server-2016", "Windows Server 2016", ("10.0.14393",), "2016",
            (("windows_server_2016", None),), r"windows server 2016"),
    _server("server-2019", "Windows Server 2019", ("10.0.17763",), "2019",
            (("windows_server_2019", None),), r"windows server 2019"),
    _server("server-2022", "Windows Server 2022", ("10.0.20348",), "2022",
            (("windows_server_2022", None),), r"windows server 2022(?!,? 23h2)"),
    _server("server-2025", "Windows Server 2025", ("10.0.26100",), "2025",
            (("windows_server_2025", None),), r"windows server 2025"),
    _client("xp", "Windows XP", "5.1.2600", ("5-sp3",), "windows_xp", r"windows xp"),
    _client("vista", "Windows Vista SP2", "6.0.6002", ("6-sp2",), "windows_vista",
            r"windows vista"),
    _client("7", "Windows 7 SP1", "6.1.7601", ("7-sp1",), "windows_7", r"windows 7\b"),
    _client("8", "Windows 8", "6.2.9200", ("8",), "windows_8", r"windows 8\b(?!\.)"),
    _client("8.1", "Windows 8.1", "6.3.9600", ("8.1",), "windows_8.1", r"windows 8\.1\b"),
    *(
        _client(f"10-{v}", f"Windows 10 version {v.upper()}", f"10.0.{b}", _editions(f"10-{v}"),
                f"windows_10_{v}", rf"windows 10 version {v}\b")
        for v, b in (("1507", 10240), ("1511", 10586), ("1607", 14393), ("1703", 15063),
                     ("1709", 16299), ("1803", 17134), ("1809", 17763), ("1903", 18362),
                     ("1909", 18363), ("2004", 19041), ("20h2", 19042), ("21h1", 19043),
                     ("21h2", 19044), ("22h2", 19045))
    ),
    *(
        _client(f"11-{v}", f"Windows 11 version {v.upper()}", f"10.0.{b}", _editions(f"11-{v}"),
                f"windows_11_{v}", rf"windows 11 version {v}\b")
        for v, b in (("21h2", 22000), ("22h2", 22621), ("23h2", 22631), ("24h2", 26100),
                     ("25h2", 26200), ("26h2", 26300), ("26h1", 28000))
    ),
)  # fmt: skip

_SERVER_HINT = re.compile(r"windows server|active directory", re.IGNORECASE)
_CLIENT_HINT = re.compile(r"windows (?:xp|vista|7|8|8\.1|10|11)\b", re.IGNORECASE)
_REMOTE = re.compile(r"(?:^|/)AV:N(?:/|$)")
_NO_UI = re.compile(r"(?:^|/)UI:N(?:/|$)")
_BUILD = re.compile(r"^([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,5})(?:\.[0-9]{1,6})?$")


# Windows versions Microsoft makes by switching on parts of the same system files. The
# registry has each version's own build; over the network a host can show the first
# one's (docs/data-sources.md, "Windows editions and channel releases").
_SHARED_FILES: tuple[frozenset[int], ...] = (
    frozenset({18362, 18363}),
    frozenset({19041, 19042, 19043, 19044, 19045}),
    frozenset({22621, 22631}),
    frozenset({26100, 26200, 26300}),
)


def same_files(build: int, other: int) -> bool:
    """Whether two builds can be one host, seen over the network and in its registry."""
    return build == other or any({build, other} <= group for group in _SHARED_FILES)


def build_of(version: str) -> str | None:
    """ "major.minor.build" of a version string ("6.1.7601.27277" -> "6.1.7601"), or None."""
    match = _BUILD.match(version.strip())
    return ".".join(match.groups()) if match else None


def family_hints(host: Host) -> set[str]:
    """ "server" and/or "client", from what the host's other services said about it."""
    hints: set[str] = set()
    for service in host.services:
        text = " ".join((service.product, service.extra_info, service.os_hint, service.banner))
        if _SERVER_HINT.search(text) or service.name == "kerberos-sec":
            hints.add("server")
        if _CLIENT_HINT.search(text):
            hints.add("client")
    return hints


def releases_for(build: str, host: Host) -> list[Release]:
    """The releases a build can be, narrowed by the host's other services when they agree."""
    found = [r for r in RELEASES if build in r.builds]
    hints = family_hints(host)
    if len(hints) == 1:
        narrowed = [r for r in found if r.family in hints]
        found = narrowed or found
    return found


def _row_text(row: Affected) -> str:
    return " ".join((row.raw_product, row.version)).lower()


def _row_build_ok(row: Affected, release: Release) -> bool:
    """False when the row states a build of another release ("6.0.6003.0" for 2008 R2).

    A bound whose build is 0 ("6.1.0", "10.0.0": Microsoft's "every build of
    this major version") and text bounds ("publication") say nothing here.
    """
    for value in (row.version, row.start_incl, row.start_excl, row.end_incl, row.end_excl):
        build = build_of(value)
        if build is not None and not build.endswith(".0") and build not in release.builds:
            return False
    return True


def names_release(row: Affected, release: Release) -> bool:
    """Whether one applicability statement says ``release`` is affected."""
    if row.status != "affected":
        return False
    product = row.product.lower()
    for cpe_product, cpe_version in release.cpes:
        if product != cpe_product:
            continue
        if cpe_version is None:
            return _row_build_ok(row, release)
        version = (row.version or _cpe_version(row.cpe)).lower()
        if version == cpe_version or (cpe_version == "-" and version in ("", "*", "-")):
            return _row_build_ok(row, release)
    text = _row_text(row)
    if "windows" not in text:
        return False
    return any(re.search(p, text) for p in release.names) and _row_build_ok(row, release)


def _cpe_version(cpe: str) -> str:
    parts = cpe.split(":")
    return parts[5] if len(parts) > 5 else ""


def windows_findings(
    db: VulnDb,
    host: Host,
    service: Service,
    component: Component,
    now: datetime,
    scanned: frozenset[int] | None = None,
) -> list[Finding]:
    """End of life and KEV findings for the Windows version a check read on ``service``.

    ``scanned``: the TCP ports the scan's port list named (None for a top-N list,
    whose members this module cannot know). A CVE that needs a server role is set
    aside only when every port of that role was scanned and none is open."""
    build = build_of(component.version)
    if build is None:
        return []
    releases = releases_for(build, host)
    if not releases:
        return []
    seen = f"{component.seen_at[:1].upper()}{component.seen_at[1:]} reports Windows {build}"
    labels = " or ".join(r.label for r in releases)
    findings: list[Finding] = []
    eol = _eol_finding(db, host, service, releases, build, seen, labels, now)
    if eol is not None:
        findings.append(eol)
    other: list[str] = []
    absent: list[tuple[str, str]] = []  # (CVE, the service it needs that the host lacks)
    for cve_id in db.kev_ids(KEV_VENDOR):
        named = [
            (row.source, r)
            for row in db.affected_for_cve(cve_id)
            for r in releases
            if names_release(row, r)
        ]
        if not named:
            continue
        record = db.cve(cve_id)
        if record is None or record.state == "REJECTED":
            continue
        if not remote(record.metrics) or local_only(record):
            other.append(cve_id)
            continue
        missing = missing_service(record, host, scanned)
        if missing is not None and missing[0]:
            absent.append((cve_id, missing[1]))
            continue
        note = "" if missing is None else missing[1]
        findings.append(_kev_finding(db, host, service, record, named, seen, labels, now, note))
    if other or absent:
        hostname = host.hostnames[0] if host.hostnames else None
        place = (host.address, hostname, service.proto, service.port)
        prefix = f"{seen} ({labels})"
        findings.append(_other_finding(place, other, absent, [], prefix, labels, now))
    return findings


def remote(metrics: tuple[Metric, ...]) -> bool:
    """Whether a CVE can be attacked over the network without a user's action.

    True when any stored CVSS 3.x or 4.0 vector says AV:N and UI:N (sources
    disagree: Microsoft scores Zerologon AV:L, NVD AV:N), or when there is only
    a CVSS 2.0 vector with AV:N (2.0 has no user-interaction metric), or no
    vector at all: what cannot be told apart is shown, not hidden."""
    usable = _usable(metrics)
    modern = [m for m in usable if m.cvss_version != "2.0"]
    if modern:
        return any(_REMOTE.search(m.vector) and _NO_UI.search(m.vector) for m in modern)
    if usable:
        return any(_REMOTE.search(m.vector) for m in usable)
    return True


def _kev_finding(
    db: VulnDb,
    host: Host,
    service: Service,
    record: CveRecord,
    named: list[tuple[str, Release]],
    seen: str,
    labels: str,
    now: datetime,
    note: str = "",
) -> Finding:
    cve_id = record.cve_id
    metrics = _usable(record.metrics)
    severity, severity_source = Severity.UNRATED, "none"
    if metrics:
        severity = _band(metrics[0].base_score)
        severity_source = f"{metrics[0].source} CVSS {metrics[0].cvss_version}"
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
    epss = db.epss(cve_id)
    sources = sorted({source for source, _ in named})
    which = sorted({r.label for _, r in named})
    summary = (
        f"{seen} ({labels}); {', '.join(sources)} list {' and '.join(which)} as affected, and "
        f"CISA lists {cve_id} as exploited in the wild. The patch level (build revision) is "
        "not visible from the network: the host is affected unless the update that fixes it "
        f"is installed.{f' {note}' if note else ''}"
    )
    return Finding(
        id=Finding.new_id(host.address, service.proto, service.port, KEV_PLUGIN_ID, cve_id),
        host=host.address,
        hostname=host.hostnames[0] if host.hostnames else None,
        port=service.port,
        proto=service.proto,
        plugin_id=KEV_PLUGIN_ID,
        title=_title(record),
        severity=severity,
        severity_source=severity_source,
        cvss=cvss,
        cve=(cve_id,),
        cwe=tuple(dict.fromkeys(cwe for _, cwe in record.cwes)),
        kev=True,
        epss=epss[0] if epss is not None and 0 <= epss[0] <= 1 else None,
        confidence=Confidence.POSSIBLE,
        evidence=Evidence(summary=summary[:1000]),
        description=record.description,
        remediation=(
            f"Install Microsoft's security update for {cve_id} (any later cumulative update "
            f"includes it) and confirm it on the host; if {labels} no longer receives "
            "updates, upgrade or isolate the host."
        ),
        references=_references(record),
        first_seen=now,
        last_seen=now,
    )


_LOCAL_USERS = re.compile(r"\ballows? local users\b", re.IGNORECASE)


def local_only(record: CveRecord) -> bool:
    """Whether the CVE's own description says only local users can exploit it.

    CISA's ADP scores some old Win32k flaws AV:N (CVE-2015-2360: AV:N/PR:L in
    CISA's vector, AV:L in NVD's CVSS 2.0 one, "allows local users to gain
    privileges" in the description); ``remote`` takes any AV:N, so the
    description decides here."""
    return bool(_LOCAL_USERS.search(record.description))


@dataclass(frozen=True, slots=True)
class Prerequisite:
    """A server role a CVE needs: the TCP ports it listens on by default, and the
    server software it runs in (Nmap's product text), for a role moved to other ports."""

    pattern: re.Pattern[str]  # over the CVE's title and description
    ports: frozenset[int]
    product: re.Pattern[str]
    role: str


# WSUS (Microsoft Learn, read 2026-12-07): 8530 (HTTP) and 8531 (HTTPS) by default
# since Server 2012; WSUS 3.0 SP2 and "use the existing IIS Default Web site" use 80
# and 443; the ports can be changed, but WSUS always runs in IIS.
PREREQUISITES: tuple[Prerequisite, ...] = (
    Prerequisite(
        re.compile(r"\bwindows server update services?\b|\bWSUS\b", re.IGNORECASE),
        frozenset({80, 443, 8530, 8531}),
        re.compile(r"\bIIS\b"),
        "the WSUS server role",
    ),
)


def missing_service(
    record: CveRecord, host: Host, scanned: frozenset[int] | None
) -> tuple[bool, str] | None:
    """For a CVE that needs a server role the host shows no sign of: ``(True, reason)``
    when every port of the role was scanned (set it aside), ``(False, note)`` when some
    were not (keep the guess, say so). None when the role may be there."""
    text = f"{record.title} {record.description}"
    services = [s for s in host.services if s.proto == "tcp" and s.state == "open"]
    for need in PREREQUISITES:
        if not need.pattern.search(text):
            continue
        if any(s.port in need.ports or need.product.search(s.product) for s in services):
            continue
        ports = ", ".join(str(p) for p in sorted(need.ports))
        unscanned = sorted(need.ports - scanned) if scanned is not None else sorted(need.ports)
        if scanned is None or unscanned or not host.complete:
            which = ", ".join(str(p) for p in unscanned) if scanned is not None else ports
            return False, (
                f"It needs {need.role}, which this scan cannot rule out: no IIS service was "
                f"seen, but not every port it uses ({which}) was in the scan's port list "
                "(a top-N list counts as not naming them)."
                if host.complete
                else f"It needs {need.role}; the host's scan did not finish."
            )
        return (
            True,
            f"needs {need.role}: its ports ({ports}) were scanned and none is open, nor is any "
            "IIS service",
        )
    return None


def _cve_count(text: str) -> int:
    return len(set(re.findall(r"CVE-[0-9]{4}-[0-9]{4,}", text)))


def _other_title(count: int) -> str:
    return f"{count} more exploited vulnerabilities list this Windows release"


def _absent_text(absent: list[tuple[str, str]]) -> str:
    return "; ".join(f"{cve} ({why})" for cve, why in absent)


type _Place = tuple[str, str | None, Literal["tcp", "udp", "icmp"], int | None]


def _other_finding(
    place: _Place,
    cve_ids: list[str],
    absent: list[tuple[str, str]],
    blocked: list[tuple[str, str]],
    prefix: str,
    labels: str,
    now: datetime,
    via: str = "",
) -> Finding:
    """One Info finding for the KEV CVEs of the release that need more than the network,
    or a service the host does not show, or whose exploit a setting of the host blocks.

    The description is the finding's only list of these CVEs: it is never cut."""
    count = len(cve_ids) + len(absent) + len(blocked)
    description = (
        f"CISA lists these vulnerabilities as exploited in the wild, and Microsoft or NVD list "
        f"{labels} as affected."
    )
    if cve_ids:
        description += (
            " These cannot be attacked from the network alone by their CVSS vectors or "
            "description: they matter once an attacker has an account on the host, shares its "
            f"network segment, or gets a user to open something. {', '.join(cve_ids)}."
        )
    if absent:
        description += f" {NOT_SHOWN} {_absent_text(absent)}."
    if blocked:
        description += f" {BLOCKED} {_absent_text(blocked)}."
    address, hostname, proto, port = place
    return Finding(
        id=Finding.new_id(address, proto, port, KEV_OTHER_PLUGIN_ID),
        host=address,
        hostname=hostname,
        port=port,
        proto=proto,
        plugin_id=KEV_OTHER_PLUGIN_ID,
        title=_other_title(count),
        severity=Severity.INFO,
        severity_source="plugin",
        confidence=Confidence.POSSIBLE,
        evidence=Evidence(summary=f"{prefix}; {OTHER_SUMMARY.format(count=count)}"[:1000]),
        description=description,
        via=via,
        remediation=(
            "Install Microsoft's current cumulative update; if the release no longer receives "
            "updates, upgrade it."
        ),
        first_seen=now,
        last_seen=now,
    )


@dataclass(frozen=True, slots=True)
class OtherParts:
    """The CVEs of a ``windows-kev-other`` description, as ``_other_finding`` wrote it."""

    local: tuple[str, ...]  # not from the network alone
    absent: tuple[tuple[str, str], ...]  # (CVE, the service it needs)
    blocked: tuple[tuple[str, str], ...]  # (CVE, the setting that blocks it)

    @property
    def cves(self) -> tuple[str, ...]:
        return (*self.local, *(c for c, _ in self.absent), *(c for c, _ in self.blocked))


_WITH_REASON = re.compile(r"(CVE-[0-9]{4}-[0-9]{4,}) \((.*?)\)(?=; CVE-|\.$|\. |$)")


def other_parts(description: str) -> OtherParts:
    rest, _, blocked = description.partition(f" {BLOCKED} ")
    rest, _, absent = rest.partition(f" {NOT_SHOWN} ")
    return OtherParts(
        tuple(re.findall(r"CVE-[0-9]{4}-[0-9]{4,}", rest)),
        tuple(_WITH_REASON.findall(absent)),
        tuple(_WITH_REASON.findall(blocked)),
    )


def without_answered(summary: Finding, answered: frozenset[str]) -> Finding | None:
    """A ``windows-kev-other`` finding without the CVEs a login answered: the same object
    when it has none of them, None when none are left."""
    parts = other_parts(summary.description)
    if not answered.intersection(parts.cves):
        return summary
    local = [c for c in parts.local if c not in answered]
    absent = [x for x in parts.absent if x[0] not in answered]
    blocked = [x for x in parts.blocked if x[0] not in answered]
    if not (local or absent or blocked):
        return None
    prefix = summary.evidence.summary.split("; ", 1)[0]
    found = re.search(r"\(([^()]+)\)$", prefix)
    labels = found[1] if found else "this Windows release"
    place = (summary.host, summary.hostname, summary.proto, summary.port)
    left = _other_finding(
        place, local, absent, blocked, prefix, labels, summary.last_seen, via=summary.via
    )
    return left.model_copy(update={"first_seen": summary.first_seen})


def _eol_cycles(product: EolProduct, release: Release) -> list[EolRelease]:
    """The cycles of ``product`` that can be ``release`` (one per edition)."""
    return [c for c in product.releases if c.name in release.eol_cycles]


@dataclass(frozen=True, slots=True)
class EolText:
    since: str
    description: str
    remediation: str
    references: tuple[Reference, ...]


def eol_text(
    product: EolProduct, cycle: EolRelease, name: str, today: date, *, no_esu_seen: bool = False
) -> EolText:
    """What an end-of-life finding says of ``name``, whose support is that of ``cycle``.
    ``no_esu_seen``: a login looked for signs of Extended Security Updates."""
    since = f"since {cycle.eol_from}" if _date(cycle.eol_from) else "(no date given)"
    description = f"{name} is end-of-life {since} according to endoflife.date: "
    extended = _date(cycle.eoes_from)
    if extended is not None and extended >= today:
        description += (
            "Microsoft publishes security updates for it only to customers who pay for Extended "
            f"Security Updates, until {cycle.eoes_from}. "
        )
        description += (
            f"This host has no monthly update from after {cycle.eol_from}: no sign that it has"
            " them."
            if no_esu_seen
            else "Sussus did not check whether this host has them."
        )
    else:
        description += "Microsoft no longer publishes security updates for it."
        if extended is not None:
            description += f" Extended Security Updates ended {cycle.eoes_from} as well."
    newer = _newest_supported(product, cycle, today)
    remediation = "Upgrade to a supported Windows release"
    if newer is not None:
        remediation += f", for example {newer.label or newer.name}"
    link = product.link if product.link.startswith("https://") else ""
    return EolText(
        since,
        description,
        remediation + ".",
        (Reference(url=link, title=f"endoflife.date: {product.label}"),) if link else (),
    )


def _eol_finding(
    db: VulnDb,
    host: Host,
    service: Service,
    releases: list[Release],
    build: str,
    seen: str,
    labels: str,
    now: datetime,
) -> Finding | None:
    """One finding when every candidate release is past its end of life."""
    today = now.astimezone(UTC).date()
    hits: list[tuple[EolProduct, EolRelease]] = []
    for release in releases:
        product = db.eol_product(release.eol_product)
        cycles = [] if product is None else _eol_cycles(product, release)
        if product is None or not cycles:
            return None  # a candidate without data: nothing is claimed
        hits += [(product, cycle) for cycle in cycles]
    if not hits or not all(_is_eol(cycle, today) for _, cycle in hits):
        return None
    product, cycle = hits[0]
    label = cycle.label or f"{product.label} {cycle.name}"
    text = eol_text(product, cycle, labels, today)
    return Finding(
        # On the port the version was read from, like the KEV findings, so that
        # ``diff`` can tell whether the newer scan read it again.
        id=Finding.new_id(
            host.address, service.proto, service.port, EOL_PLUGIN_ID, f"{product.name}/{cycle.name}"
        ),
        host=host.address,
        hostname=host.hostnames[0] if host.hostnames else None,
        port=service.port,
        proto=service.proto,
        plugin_id=EOL_PLUGIN_ID,
        title=f"{label} is end-of-life",
        severity=Severity.HIGH,
        severity_source=EOL_SEVERITY_SOURCE,
        confidence=Confidence.CONFIRMED if len(releases) == 1 else Confidence.PROBABLE,
        evidence=Evidence(
            summary=f"{seen} ({labels}); endoflife.date lists it as end-of-life {text.since}."
        ),
        description=text.description,
        remediation=text.remediation,
        references=text.references,
        first_seen=now,
        last_seen=now,
    )


# -- after the checks: what the direct tests say -------------------------------------
#
# A KEV finding from the version is a guess at the patch level. Where a check
# tested the same flaw directly, its answer replaces the guess: the check's own
# finding stands when it found the flaw, and the guess is dropped either way.
# A direct test that could not tell (``no_result``), failed (``error``) or did not
# run (``not_run``) leaves the guess, with the reason. BlueKeep (CVE-2019-0708) is
# reachable before login only when RDP does not require NLA, which ``rdp-no-nla``
# tells; the check runs per port, so one port it could not read leaves the host's
# answer unknown. The Print Spooler flaws need the spooler running, which
# ``print-spooler-running`` tells (from the endpoint mapper); that check's own
# finding is High on a domain controller, where Microsoft wants the spooler off
# (Defender for Identity: any domain user can make it authenticate to a host of
# their choice).

DIRECT_TESTS: dict[str, frozenset[str]] = {
    "smb-ms17-010": frozenset(f"CVE-2017-{n:04d}" for n in range(143, 149)),
    "http-ms15-034": frozenset({"CVE-2015-1635"}),
}
# The detail of a clean ``http-ms15-034`` run against another web server than HTTP.sys
# (plugins_builtin/http_ms15_034.py): no answer to the guess.
OTHER_SERVER = "not HTTP.sys: another web server answered"
UNNAMED_SERVER = "the web server does not say what it is (no Server header)"
# The detail of a clean ``smb-ms17-010`` run that ended at the negotiation
# (plugins_builtin/smb_ms17_010.py): no answer to the guess when SMBV1_CHECK found SMBv1.
NO_SMBV1 = "no SMBv1 server answered"
SMBV1_CHECK = "smbv1-enabled"
# How the engine marks the ports a per-host check did not need: what it was told is in the
# run on the port named there.
_ELSEWHERE = "answered for the host on port "
BLUEKEEP = "CVE-2019-0708"
# CVEs whose published exploit relays the host's own authentication back to it over
# SMB, which a host that requires SMB signing refuses (2026-12-07: Synacktiv, "NTLM
# reflection is dead, long live NTLM reflection": "enforcing SMB signing prevents the
# exploitation of this vulnerability, even without applying the patch"; RedTeam
# Pentesting rt-sa-2025-002: affects hosts "that do not require SMB signing of
# incoming connections", domain controllers excluded by default). It needs a domain
# account and coercion, no user's action.
SIGNING_BLOCKS = frozenset({"CVE-2025-33073"})
SIGNING_CHECK = "smb-signing-not-required"
SIGNING_REQUIRED = (
    "the published exploit relays the host's own login back to it over SMB, and the host "
    f"requires SMB signing ({SIGNING_CHECK} ran and found it required)"
)
RDP_CHECK = "rdp-no-nla"
RDP_PORT = 3389
RDP_SERVICE = "ms-wbt-server"
SPOOLER_CHECK = "print-spooler-running"
DC_RATING = "High on a domain controller"  # in severity_source; the diff explains it
_SPOOLER = re.compile(r"print spooler", re.IGNORECASE)
# Nmap's service names (nmap-services) and the connect engine's (discovery/ports.py).
_KERBEROS = ({88}, {"kerberos-sec"})
_LDAP = ({389, 636, 3268, 3269}, {"ldap", "ldapssl", "ldaps", "globalcatLDAP", "globalcatLDAPssl"})


@dataclass(frozen=True, slots=True)
class Correlated:
    changed: list[Finding]  # to save in place of the stored ones (same id)
    dropped: list[str]  # ids of version guesses a direct test answered


def with_note(f: Finding, note: str, **changes: object) -> Finding | None:
    """``f`` with ``note`` added to its evidence once; None when nothing changes."""
    summary = f.evidence.summary
    if note in summary and all(getattr(f, k) == v for k, v in changes.items()):
        return None
    if note not in summary:
        summary = f"{summary} {note}"[:2000]
    evidence = f.evidence.model_copy(update={"summary": summary})
    return f.model_copy(update={"evidence": evidence, **changes})


def correlate(findings: list[Finding], runs: list[CheckRun], hosts: list[Host]) -> Correlated:
    """Apply the direct tests of a scan to its ``windows-kev`` findings, and rate the
    spooler finding of a domain controller."""
    by_host_check: dict[tuple[str, str], list[CheckRun]] = {}
    for run in runs:
        by_host_check.setdefault((run.host, run.plugin_id), []).append(run)
    found = {(f.host, f.plugin_id): f for f in findings}
    services = {h.address: h.services for h in hosts}
    changed: list[Finding] = []
    dropped: list[str] = []
    summaries: dict[str, Finding] = {}  # host -> its windows-kev-other, as changed here
    for f in findings:
        if f.plugin_id != KEV_PLUGIN_ID or not f.cve:
            continue
        cve = f.cve[0]
        updated: Finding | None = None
        if cve in SIGNING_BLOCKS:
            signing = _signing(f.host, found, by_host_check)
            if signing is True:
                summary = summaries.get(f.host) or found.get((f.host, KEV_OTHER_PLUGIN_ID))
                summaries[f.host] = _set_aside(summary, f, SIGNING_REQUIRED)
                dropped.append(f.id)
                continue
            updated = with_note(
                f,
                f"The host does not require SMB signing ({SIGNING_CHECK}), which the published "
                "exploit needs: a domain account and coercion are enough, no user's action."
                if signing is False
                else f"Whether the host requires SMB signing, which blocks the published "
                f"exploit, is unknown ({SIGNING_CHECK} did not run cleanly).",
            )
        for check, cves in DIRECT_TESTS.items():
            if cve not in cves:
                continue
            host_runs = [
                r
                for r in by_host_check.get((f.host, check), [])
                if not r.detail.startswith(_ELSEWHERE)
            ]
            has_smbv1 = (f.host, SMBV1_CHECK) in found
            unasked = {OTHER_SERVER, UNNAMED_SERVER} | ({NO_SMBV1} if has_smbv1 else set())
            if any(r.status == "ran" and r.detail not in unasked for r in host_runs):
                dropped.append(f.id)
                break
            if has_smbv1 and any(r.detail == NO_SMBV1 for r in host_runs):
                updated = with_note(
                    f,
                    f"The direct test {check} got no SMBv1 answer, but {SMBV1_CHECK} found SMBv1.",
                )
            gap = _gap(host_runs)
            if gap is not None:
                updated = with_note(f, f"The direct test {check} {gap}.")
        if f.id in dropped:
            continue
        if cve == BLUEKEEP:
            updated = _bluekeep(f, found.get((f.host, RDP_CHECK)), by_host_check, services)
        elif _SPOOLER.search(f.title):
            updated = _spooler(f, found.get((f.host, SPOOLER_CHECK)), by_host_check)
        if updated is not None:
            changed.append(updated)
    changed += summaries.values()
    for f in findings:
        if f.plugin_id == SPOOLER_CHECK and domain_controller(services.get(f.host, ())):
            raised = with_note(
                f,
                "The host offers Kerberos and LDAP, so it looks like a domain controller: "
                "Microsoft wants the spooler disabled there, because a domain user can make "
                "the domain controller's account authenticate to a host of their choice.",
                severity=Severity.HIGH,
                severity_source=f"plugin {SPOOLER_CHECK}; {DC_RATING}",
                # The check's CVSS (5.4) rates the printer bug on any host; kept, it would
                # rank this High finding as a Medium one (priority reads the score).
                cvss=(),
            )
            if raised is not None:
                changed.append(raised)
    return Correlated(changed, dropped)


_GAP_WORDS = {"no_result": "could not tell", "error": "failed", "not_run": "did not run"}


def _gap(runs: list[CheckRun]) -> str | None:
    """Why a check that did not run cleanly on the host gave no answer, or None.

    ``no_result`` first: a port that answered says more than one that failed."""
    for status in ("no_result", "error", "not_run"):
        run = next((r for r in runs if r.status == status), None)
        if run is not None:
            return f"{_GAP_WORDS[status]}: {run.detail or 'no detail'}"
    return None


def _signing(
    host: str, found: dict[tuple[str, str], Finding], runs: dict[tuple[str, str], list[CheckRun]]
) -> bool | None:
    """True when the host requires SMB signing, False when not, None when unknown."""
    if (host, SIGNING_CHECK) in found:
        return False
    if any(r.status == "ran" for r in runs.get((host, SIGNING_CHECK), [])):
        return True
    return None


def _set_aside(summary: Finding | None, guess: Finding, why: str) -> Finding:
    """The host's ``windows-kev-other`` finding with ``guess``'s CVE in it (made from the
    guess when the host has none yet)."""
    cve = guess.cve[0]
    prefix = guess.evidence.summary.split("; ", 1)[0]
    if summary is None:
        found = re.search(r"\(([^()]+)\)$", prefix)
        labels = found.group(1) if found else "this Windows release"
        place = (guess.host, guess.hostname, guess.proto, guess.port)
        return _other_finding(
            place, [], [], [(cve, why)], prefix, labels, guess.last_seen, via=guess.via
        )
    description = summary.description
    if cve in description:
        return summary
    # Only this function writes the BLOCKED section, always last: extend it in place.
    if BLOCKED in description:
        description = f"{description.rstrip('.')}; {cve} ({why})."
    else:
        description = f"{description} {BLOCKED} {cve} ({why})."
    count = _cve_count(description)
    head = summary.evidence.summary.split("; ", 1)[0]
    evidence = summary.evidence.model_copy(
        update={"summary": f"{head}; {OTHER_SUMMARY.format(count=count)}"[:1000]}
    )
    return summary.model_copy(
        update={"title": _other_title(count), "description": description, "evidence": evidence}
    )


def domain_controller(services: tuple[Service, ...]) -> bool:
    """Kerberos and LDAP both open: what a domain controller offers."""

    def has(kind: tuple[set[int], set[str]]) -> bool:
        ports, names = kind
        return any(s.port in ports or s.name in names for s in services if s.proto == "tcp")

    return has(_KERBEROS) and has(_LDAP)


def _spooler(
    f: Finding, running: Finding | None, runs: dict[tuple[str, str], list[CheckRun]]
) -> Finding | None:
    if running is not None:
        return with_note(
            f,
            f"The Print Spooler is running: the RPC endpoint mapper lists it "
            f"({SPOOLER_CHECK}, port {running.port}).",
        )
    host_runs = runs.get((f.host, SPOOLER_CHECK), [])
    if any(r.status == "ran" for r in host_runs):
        return with_note(
            f,
            f"The RPC endpoint mapper does not list the Print Spooler ({SPOOLER_CHECK}): "
            "the service looks stopped, and the flaw needs it running.",
        )
    gap = _gap(host_runs)
    if gap is not None:
        return with_note(f, f"Whether the Print Spooler runs is unknown ({SPOOLER_CHECK} {gap}).")
    return None


def _bluekeep(
    f: Finding,
    no_nla: Finding | None,
    runs: dict[tuple[str, str], list[CheckRun]],
    services: dict[str, tuple[Service, ...]],
) -> Finding | None:
    if no_nla is not None:
        return with_note(
            f,
            f"RDP on port {no_nla.port} accepts connections without NLA ({RDP_CHECK}), so the "
            "flaw is reachable before any login.",
            confidence=Confidence.PROBABLE,
        )
    host_runs = runs.get((f.host, RDP_CHECK), [])
    # Before "ran": the guess is about the host, so NLA on one port says nothing of
    # another port whose answer the check could not read.
    gap = _gap(host_runs)
    if gap is not None:
        return with_note(f, f"Whether RDP requires NLA is unknown ({RDP_CHECK} {gap}).")
    if any(r.status == "ran" for r in host_runs):
        return with_note(
            f,
            f"RDP requires NLA ({RDP_CHECK} ran and found it enforced): an attacker needs "
            "valid credentials before reaching the flaw.",
        )
    rdp = [s for s in services.get(f.host, ()) if s.port == RDP_PORT or s.name == RDP_SERVICE]
    if not rdp:
        return with_note(f, "No RDP port was open in this scan.")
    return None
