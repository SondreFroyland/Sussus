"""The findings that follow from what a scan stored and the local database, and nothing else.

A scan ends with this (``service.scan.finalize_findings``), and ``sussus watch`` does it
again later with newer data (docs/new-cves.md): the programs, versions and package lists
are in the store, so nothing is sent to a target. Nothing is written here either.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

import sussus
from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun, ComponentSeen, Finding
from sussus.matching.distro import (
    OS_EOL_PLUGIN_ID,
    PACKAGE_PLUGIN_ID,
    REBOOT_PLUGIN_ID,
    UPSTREAM_PLUGIN_ID,
    HostMatch,
    host_findings,
)
from sussus.matching.eol import PLUGIN_ID as EOL_PLUGIN_ID
from sussus.matching.matcher import (
    PLUGIN_ID,
    PRODUCT_PLUGIN_ID,
    component_findings,
    exploit_data,
    findings_for_host,
    unknown_versions,
)
from sussus.matching.program_findings import PLUGIN_IDS as PROGRAM_PLUGIN_IDS
from sussus.matching.program_findings import ProgramsData, on_ports, program_match
from sussus.matching.windows import EOL_PLUGIN_ID as WINDOWS_EOL_PLUGIN_ID
from sussus.matching.windows import (
    KEV_OTHER_PLUGIN_ID,
    KEV_PLUGIN_ID,
    correlate,
    other_parts,
    windows_findings,
    without_answered,
)
from sussus.matching.windows_gaps import judged_more
from sussus.matching.windows_host import can_be_build, finding_build, replaced_by_login
from sussus.matching.windows_missing import (
    DOTNET_PLUGIN_ID,
    UPDATE_PLUGIN_ID,
    HostUpdates,
    MsrcData,
    answer_guesses,
    windows_match,
)
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.matching.windows_openssh import openssh_findings
from sussus.plugins.api import Component
from sussus.ssh.inventory import SshHostResult
from sussus.vulndb.db import VulnDb

# The findings that come from the database. Every other finding is something a check saw.
MATCHED_PLUGIN_IDS = frozenset(
    {
        PLUGIN_ID,
        EOL_PLUGIN_ID,
        PACKAGE_PLUGIN_ID,
        UPSTREAM_PLUGIN_ID,
        REBOOT_PLUGIN_ID,
        OS_EOL_PLUGIN_ID,
        KEV_PLUGIN_ID,
        KEV_OTHER_PLUGIN_ID,
        WINDOWS_EOL_PLUGIN_ID,
        UPDATE_PLUGIN_ID,
        DOTNET_PLUGIN_ID,
        OPENSSH_PLUGIN_ID,
        *PROGRAM_PLUGIN_IDS,
    }
)
# What a login to Windows says has this in its ``via``.
WINDOWS_LOGIN = "ssh:win-"

type ServiceKey = tuple[str, str, int]  # host, proto, port
# What was matched before with the same database at the same time: ninety daily scans of a
# host show the same service ninety times.
type Memo = dict[object, Any]
# A guess about a host that a direct test has removed: the host, the build it was made from
# and the CVE.
type TestedGuess = tuple[str, int, str]


@dataclass(slots=True)
class Derived:
    """Every finding of the scan as the database now has it."""

    findings: list[Finding] = field(default_factory=list)
    # Guesses that a direct test or a login answered.
    dropped: list[str] = field(default_factory=list)
    ssh: dict[str, HostMatch] = field(default_factory=dict)  # by host, those logged in to
    # The same hosts, and those where the word of an earlier round stands (``judged_more``):
    # their records stay as they are.
    logins: dict[str, SshHostResult] = field(default_factory=dict)
    # Windows hosts whose login told of the updates, and what it told.
    updates: dict[str, HostUpdates] = field(default_factory=dict)
    # Also those of earlier rounds: a login that comes later answers them too.
    tested: list[TestedGuess] = field(default_factory=list)
    windows_month: str = ""  # the newest month in Microsoft's data, now or in an earlier round
    # Not findings of a scan: exploited vulnerabilities that no update fixes yet.
    no_update: list[Finding] = field(default_factory=list)


def component_of(seen: ComponentSeen) -> Component:
    """The component a check handed over, from what the store kept of it. A scan made before
    schema 9 kept neither its edition nor where the version stood."""
    ecosystem, _, name = seen.product.partition(":")
    where = seen.seen_at or seen.plugin_id
    if ecosystem == "npm":
        return Component("npm", name, seen.version, where)
    if ecosystem == "windows":
        return Component("windows", name, seen.version, where)
    return Component("cpe", seen.product, seen.version, where, seen.edition, seen.label)


def derive(
    db: VulnDb,
    now: datetime,
    *,
    hosts: Sequence[Host],
    findings: Iterable[Finding],
    components: list[ComponentSeen],
    runs: list[CheckRun],
    ssh_records: Iterable[dict[str, Any]],
    services: Collection[ServiceKey] | None = None,
    tested: Iterable[Sequence[Any]] = (),
    windows_month: str = "",
    read: datetime | None = None,
    memo: Memo | None = None,
) -> Derived:
    """Match the services, the package lists and the checks' own CVEs.

    ``findings`` are those to start from; a new one with the same id replaces it.
    ``services`` limits which services are matched (None: all of them). ``tested`` and
    ``windows_month`` are what the scan has stored of an earlier round, and ``read`` is when
    the hosts were logged in to, for a scan that is matched long afterwards."""
    result = Derived()
    current = {f.id: f for f in findings}
    dropped: list[str] = []

    def put(changed: Iterable[Finding]) -> None:
        current.update({f.id: f for f in changed})

    def drop(gone: Iterable[str]) -> None:
        dropped.extend(key for key in list(gone) if current.pop(key, None) is not None)

    memo = {} if memo is None else memo
    for host in hosts:
        for service in host.services:
            if services is None or (host.address, service.proto, service.port) in services:
                key = ("service", host.address, host.hostnames, service)
                if key not in memo:
                    alone = host.model_copy(update={"services": (service,)})
                    memo[key] = findings_for_host(db, alone, now)
                put(memo[key])
    # Authenticated hosts: packages, kernel and OS end of life (docs/ssh-auth-scanning.md
    # 6.1, 6.2), and the updates of Windows (docs/ssh-windows.md section 6).
    if "microsoft" not in memo:
        memo["microsoft"] = MsrcData(db)
    microsoft: MsrcData = memo["microsoft"]
    today = now.astimezone(UTC).date().isoformat()
    if ("programs", today) not in memo:
        memo["programs", today] = ProgramsData(db, today)
    earlier: dict[str, Mapping[str, str]] = {}  # the guesses that an earlier round answered
    stands: set[str] = set()
    for record in ssh_records:
        login = SshHostResult.load(record)
        if not login.logged_in:
            continue  # nothing to match: the record's status says why
        result.logins[login.host] = login
        # Without how long each command took: that differs every night.
        commands = [{**c, "seconds": 0} for c in record.get("commands") or ()]
        whole = {**record, "matching": None, "commands": commands}
        # The month decides whether the host gets Extended Security Updates (``has_esu``).
        month = "" if read is None else f"{read.astimezone(UTC):%Y-%m}"
        month = month if login.platform == "windows" else ""
        same = ("login", json.dumps(whole, sort_keys=True, default=str), month)
        if login.platform == "windows":
            if same not in memo:
                memo[same] = windows_match(microsoft, login, now, read)
            found, updates = memo[same]
            match = replace(found, notes=list(found.notes), findings=list(found.findings))
            ports = [
                one
                for host in hosts
                if host.address == login.host
                for one in on_ports(host, components)
            ]
            programs = program_match(memo["programs", today], login, now, read, ports)
            if programs is not None:
                match.programs = programs.record
                match.findings += programs.findings
            before = record.get("matching") or {}
            if judged_more(before, match):
                # Newer data has lost a source, or is older: what was said with more stands.
                stands.add(login.host)
                gone, left = answered_guesses(current.values(), login, before)
                drop(gone)
                put(left)
                continue
            # The guesses it answered are gone, and ``answer_guesses`` reads them here.
            earlier[login.host] = match.answered = before.get("answered") or {}
            if updates is not None:
                result.updates[login.host] = updates
            drop(f.id for f in _of(current, login.host) if f.via.startswith(WINDOWS_LOGIN))
            drop(replaced_by_login(current.values(), login, match))
        else:
            if same not in memo:
                memo[same] = host_findings(db, login, now)
            match = replace(memo[same], notes=list(memo[same].notes))
        result.ssh[login.host] = match
        result.no_update += match.no_update
        put(match.findings)
    # OpenSSH servers for Windows, with or without a login. Without the data, or with older
    # data, what an earlier round said of the servers' flaws would be gone too.
    result.windows_month = max(microsoft.month, windows_month)
    kept = {
        (f.host, f.proto, f.port or 0)
        for f in current.values()
        if f.plugin_id == OPENSSH_PLUGIN_ID
        if f.host in stands
        or (f.cve and (not microsoft.synced or microsoft.month < windows_month))
        or (f.kev and not microsoft.kev_known)
        or (services is not None and (f.host, f.proto, f.port or 0) not in services)
    }
    drop(
        f.id
        for f in list(current.values())
        if f.plugin_id == OPENSSH_PLUGIN_ID and (f.host, f.proto, f.port or 0) not in kept
    )
    for host in hosts:
        seen = list(current.values())
        for f in openssh_findings(microsoft, host, result.logins.get(host.address), seen, now):
            place = (f.host, f.proto, f.port or 0)
            if place not in kept and (services is None or place in services):
                put([f])
    # The checks' own CVE findings (smb-ms17-010): KEV and EPSS, so that a confirmed flaw
    # ranks with the exploited ones (findings/priority.py).
    put(exploit_data(db, list(current.values())))
    put(unknown_versions(db, list(current.values()), components, hosts))
    # Direct tests replace version guesses about the same Windows flaw.
    before_tests = sorted(current.values(), key=lambda f: f.id)
    correlated = correlate(before_tests, runs, list(hosts))
    drop(correlated.dropped)
    put(correlated.changed)
    result.tested = tested_guesses(before_tests, correlated.dropped, tested)
    # A login that shows the updates settles the rest of the guesses about the host.
    if result.updates:
        now_there = sorted(current.values(), key=lambda f: f.id)
        guesses = answer_guesses(db, result.updates, now_there, earlier, result.tested)
        drop(guesses.dropped)
        put(guesses.changed)
        for address in result.updates:
            result.ssh[address].answered = guesses.answered.get(address, {})
    result.findings = sorted(current.values(), key=lambda f: f.id)
    result.dropped = [key for key in dict.fromkeys(dropped) if key not in current]
    return result


def _of(current: Mapping[str, Finding], address: str) -> list[Finding]:
    return [f for f in current.values() if f.host == address]


def tested_guesses(
    findings: Iterable[Finding], dropped: Collection[str], before: Iterable[Sequence[Any]] = ()
) -> list[TestedGuess]:
    """The guesses among the ``dropped`` ones that the direct tests removed, with those of an
    earlier round. The scan keeps them: one that was stopped before its logins asks these when
    it is resumed."""
    tested = {(str(host), int(build), str(cve)) for host, build, cve in before}
    for f in findings:
        build = finding_build(f) if f.id in dropped and f.plugin_id == KEV_PLUGIN_ID else None
        if build is not None:
            tested |= {(f.host, build, cve) for cve in f.cve}
    return sorted(tested)


def answered_guesses(
    findings: Iterable[Finding], login: SshHostResult, matching: Mapping[str, Any]
) -> tuple[list[str], list[Finding]]:
    """The network's findings that a Windows login has answered, by the record of its
    matching: the ids of those to drop, and what is left of a summary."""
    mine = [f for f in findings if f.host == login.host]
    judged = HostMatch(release=matching.get("release"), eol_checked=matching.get("eol_checked"))
    dropped, left = replaced_by_login(mine, login, judged), []
    answers = matching.get("answered") or {}
    told = frozenset(cve for cve, said in answers.items() if said != "undecided")
    build = None if login.windows is None else login.windows.build
    for f in mine:
        if f.plugin_id not in (KEV_PLUGIN_ID, KEV_OTHER_PLUGIN_ID) or not can_be_build(f, build):
            continue
        if f.plugin_id == KEV_PLUGIN_ID:
            if f.cve and told.issuperset(f.cve):
                dropped.append(f.id)
        elif told.intersection(other_parts(f.description).cves):
            if (rest := without_answered(f, told)) is None:
                dropped.append(f.id)
            else:
                left.append(rest)
    return dropped, left


def match_components(
    db: VulnDb,
    now: datetime,
    hosts: Sequence[Host],
    components: Iterable[ComponentSeen],
    scanned: frozenset[int] | None,
    memo: Memo | None = None,
) -> list[Finding]:
    """What the scan matched while it ran: the versions its checks read. ``scanned`` as in
    ``windows_findings``."""
    places: dict[tuple[str, str, int], tuple[Host, Service]] = {
        (h.address, s.proto, s.port): (h, s) for h in hosts for s in h.services
    }
    out: dict[str, Finding] = {}
    memo = {} if memo is None else memo
    for seen in components:
        place = places.get((seen.host, seen.proto, seen.port or 0))
        if place is None or not seen.version:
            continue
        host, service = place
        part = component_of(seen)
        windows = part.ecosystem == "windows"
        around = (host.services, scanned) if windows else ()
        key = ("component", host.address, host.hostnames, service, part, around)
        if key not in memo:
            if windows:
                memo[key] = windows_findings(db, host, service, part, now, scanned)
            else:
                memo[key] = component_findings(db, host, service, part, now)
        of_it: dict[str, Any] = {"via": seen.plugin_id, "component": part.key, "sites": seen.sites}
        if name := next((one for one in reversed(seen.sites) if one), ""):
            of_it["hostname"] = name
        for found in (f.model_copy(update=of_it) for f in memo[key]):
            before = out.get(found.id)
            if before is not None and before.via == found.via and before.sites != found.sites:
                # Two versions, at two names, with one vulnerability: one finding, and the
                # copy that the scan keeps (``CheckEngine``).
                sites = dict.fromkeys((*(before.sites or ("",)), *(found.sites or ("",))))
                kept = found if any(found.sites) else before
                found = kept.model_copy(update={"sites": tuple(sites)})
            out[found.id] = found
    return list(out.values())


def listed_versions(
    db: VulnDb,
    now: datetime,
    host: Host,
    components: Iterable[ComponentSeen],
    memo: Memo | None = None,
) -> dict[str, set[str]]:
    """The versions that a finding holds for, by its id, where ``web-product`` read more than
    one of a program on a port: two names, two servers. The finding tells of one of them, and
    not by which name."""
    read: dict[tuple[str, int | None, str], dict[str, ComponentSeen]] = {}
    for seen in components:
        if seen.host == host.address and seen.plugin_id == PRODUCT_PLUGIN_ID and seen.version:
            read.setdefault((seen.proto, seen.port, seen.product), {})[seen.version] = seen
    out: dict[str, set[str]] = {}
    for versions in read.values():
        if len(versions) > 1:
            for version, seen in versions.items():
                for found in match_components(db, now, [host], [seen], None, memo):
                    out.setdefault(found.id, set()).add(version)
    return out


@cache
def fingerprint() -> str:
    """Of the code that turns a stored scan and a database into findings. Two comparisons
    with different ones can differ although no vulnerability is new."""
    root = Path(sussus.__file__).parent
    digest = hashlib.sha256()
    files = {root / "discovery" / "cpe.py", root / "watch" / "steps.py"}
    files.update(root.glob("vulndb/**/*.py"), root.glob("matching/**/*.py"))
    for path in sorted(files):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0" + path.read_bytes())
    return digest.hexdigest()
