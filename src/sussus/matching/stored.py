"""The findings that follow from what a scan stored and the local database, and nothing else.

A scan ends with this (``service.scan.finalize_findings``), and ``sussus watch`` does it
again later with newer data (docs/new-cves.md): the programs, versions and package lists
are in the store, so nothing is sent to a target. Nothing is written here either.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from functools import cache
from pathlib import Path
from typing import Any

import sussus
from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun, ComponentSeen, Finding
from sussus.matching import windows_host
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
from sussus.matching.windows import EOL_PLUGIN_ID as WINDOWS_EOL_PLUGIN_ID
from sussus.matching.windows import (
    KEV_OTHER_PLUGIN_ID,
    KEV_PLUGIN_ID,
    correlate,
    windows_findings,
)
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
    }
)

type ServiceKey = tuple[str, str, int]  # host, proto, port
# What was matched before with the same database at the same time: ninety daily scans of a
# host show the same service ninety times.
type Memo = dict[object, Any]


@dataclass(slots=True)
class Derived:
    """Every finding of the scan as the database now has it."""

    findings: list[Finding] = field(default_factory=list)
    # Guesses that a direct test or a login answered.
    dropped: list[str] = field(default_factory=list)
    ssh: dict[str, HostMatch] = field(default_factory=dict)  # by host, those logged in to
    logins: dict[str, SshHostResult] = field(default_factory=dict)  # the same hosts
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
    memo: Memo | None = None,
) -> Derived:
    """Match the services, the package lists and the checks' own CVEs.

    ``findings`` are those to start from; a new one with the same id replaces it.
    ``services`` limits which services are matched (None: all of them)."""
    result = Derived()
    current = {f.id: f for f in findings}

    def put(changed: Iterable[Finding]) -> None:
        current.update({f.id: f for f in changed})

    memo = {} if memo is None else memo
    for host in hosts:
        for service in host.services:
            if services is None or (host.address, service.proto, service.port) in services:
                key = ("service", host.address, host.hostnames, service)
                if key not in memo:
                    alone = host.model_copy(update={"services": (service,)})
                    memo[key] = findings_for_host(db, alone, now)
                put(memo[key])
    # Authenticated hosts: packages, kernel and OS end of life
    # (docs/ssh-auth-scanning.md 6.1, 6.2; docs/ssh-windows.md 6.4).
    for record in ssh_records:
        login = SshHostResult.load(record)
        if not login.logged_in:
            continue  # nothing to match: the record's status says why
        same = ("login", json.dumps({**record, "matching": None}, sort_keys=True, default=str))
        windows = login.platform == "windows"
        if same not in memo:
            memo[same] = (windows_host.host_findings if windows else host_findings)(db, login, now)
        match = replace(memo[same], notes=list(memo[same].notes))
        if windows:
            result.dropped += windows_host.replaced_by_login(current.values(), login, match)
        result.ssh[login.host], result.logins[login.host] = match, login
        result.no_update += match.no_update
        put(match.findings)
    for answered in result.dropped:
        current.pop(answered, None)
    # The checks' own CVE findings (smb-ms17-010): KEV and EPSS, so that a confirmed flaw
    # ranks with the exploited ones (findings/priority.py).
    put(exploit_data(db, list(current.values())))
    put(unknown_versions(db, list(current.values()), components, hosts))
    # Direct tests replace version guesses about the same Windows flaw.
    correlated = correlate(sorted(current.values(), key=lambda f: f.id), runs, list(hosts))
    result.dropped += [key for key in correlated.dropped if current.pop(key, None) is not None]
    put(correlated.changed)
    result.findings = sorted(current.values(), key=lambda f: f.id)
    return result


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
    files.update(root.glob("vulndb/**/*.py"), root.glob("matching/*.py"))
    for path in sorted(files):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0" + path.read_bytes())
    return digest.hexdigest()
