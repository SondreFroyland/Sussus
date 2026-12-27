"""How urgent a vulnerability of a finding is, and why it may not hold (docs/new-cves.md 3, 4).

A step is kept per finding and vulnerability, not per finding: one package has one finding,
and a second, exploited vulnerability in it is news although the finding is an old one.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, timedelta
from enum import IntEnum, StrEnum

from sussus.discovery.models import Host, Service
from sussus.findings.models import Finding, Severity
from sussus.matching.distro import (
    NO_UPDATE_PLUGIN_ID,
    OS_EOL_PLUGIN_ID,
    PACKAGE_PLUGIN_ID,
    REBOOT_PLUGIN_ID,
    UPSTREAM_PLUGIN_ID,
    HostMatch,
    finding_package,
    rate,
)
from sussus.matching.eol import PLUGIN_ID as EOL_PLUGIN_ID
from sussus.matching.eol import packaged_by, versioned_cpes
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.matching.stored import Derived
from sussus.matching.windows import EOL_PLUGIN_ID as WINDOWS_EOL_PLUGIN_ID
from sussus.matching.windows import KEV_OTHER_PLUGIN_ID
from sussus.matching.windows import KEV_PLUGIN_ID as WINDOWS_KEV_PLUGIN_ID
from sussus.ssh.inventory import SshHostResult
from sussus.vulndb.db import VulnDb


class Step(IntEnum):
    NONE = 0
    LISTED = 1
    SERIOUS = 2
    EXPLOITED = 3


class Doubt(StrEnum):
    """Why it may not hold. Most of them also limit the step (``Judge._limited``)."""

    OTHER_PART = "other_part"  # listed only together with another component
    EDITION = "edition"  # listed for another edition only
    PACKAGED = "packaged"  # a distribution's package: the version number does not show the fix
    PATCH_LEVEL = "patch_level"  # a Windows version says nothing about its updates
    VERSION_UNREAD = "version_unread"
    REBUILD = "rebuild"  # Red Hat has the fix, the host's own distribution names none
    SELF_UPDATING = "self_updating"
    NOT_SEEN = "not_seen"  # a newer scan saw something else at the address


SERIOUS_EPSS = 0.1
# A CVE that entered KEV this long after it was published: a distribution had time to fix it.
LONG_FIXED = timedelta(days=90)
END_OF_LIFE = frozenset({EOL_PLUGIN_ID, OS_EOL_PLUGIN_ID, WINDOWS_EOL_PLUGIN_ID})
FROM_PACKAGES = frozenset({PACKAGE_PLUGIN_ID, UPSTREAM_PLUGIN_ID, NO_UPDATE_PLUGIN_ID})
_NOT_NEWS = frozenset({KEV_OTHER_PLUGIN_ID, REBOOT_PLUGIN_ID})
_BY_SEVERITY = {
    Severity.CRITICAL: Step.SERIOUS,
    Severity.HIGH: Step.SERIOUS,
    Severity.MEDIUM: Step.LISTED,
    Severity.UNRATED: Step.LISTED,  # not assessed is not "low"
    Severity.LOW: Step.NONE,
    Severity.INFO: Step.NONE,
}
# Packages that install security updates by themselves.
_UPDATERS = frozenset({"unattended-upgrades", "dnf-automatic", "yum-cron"})
# A program's CPE name -> the source or binary package it comes in, where the two differ.
_PACKAGE_NAMES = {
    "apache:http_server": ("apache2", "httpd"),
    "isc:bind": ("bind9", "bind"),
    "mysql:mysql": ("mysql", "mysql-8.0", "mysql-8.4"),
    "oracle:mysql": ("mysql", "mysql-8.0", "mysql-8.4"),
    "postgresql:postgresql": ("postgresql", *(f"postgresql-{n}" for n in range(9, 25))),
    "samba:samba": ("samba",),
}
_NUMBERS = re.compile(r"(?:[0-9]+:)?([0-9]+(?:\.[0-9]+)*)")


@dataclass(frozen=True, slots=True)
class Item:
    """One vulnerability of one finding, as the data has it now."""

    cve: str  # "": an end of life, or an update that names no CVE
    step: Step
    doubt: Doubt | None = None


@dataclass(slots=True)
class HostFacts:
    """What a scan saw of one host that decides how sure a match on it is."""

    services: dict[tuple[str, int | None], Service] = field(default_factory=dict)
    login: SshHostResult | None = None
    match: HostMatch | None = None
    windows_ended: bool = False

    @classmethod
    def of(cls, host: Host, derived: Derived) -> HostFacts:
        return cls(
            services={(s.proto, s.port): s for s in host.services},
            login=derived.logins.get(host.address),
            match=derived.ssh.get(host.address),
            windows_ended=any(
                f.host == host.address and f.plugin_id == WINDOWS_EOL_PLUGIN_ID
                for f in derived.findings
            ),
        )

    def packaged(self, finding: Finding) -> bool:
        """Whether the program came from a distribution, which fixes without a new number."""
        service = self.services.get((finding.proto, finding.port))
        if service is None or not packaged_by(service):
            return False
        # A check's own program behind the web server is packaged by somebody else; PHP is not.
        return not finding.via or finding.component == "php:php"

    def decided_by_packages(self, finding: Finding) -> bool:
        """Whether the host's package list has the program: then the distribution's advisories
        say more than the number that the service shows. Another program of the same kind, in
        a container for example, has another version and is compared as usual."""
        if finding.plugin_id not in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID) or self.login is None:
            return False
        if self.match is None or not self.match.data or not self.login.inventory_complete:
            return False
        service = self.services.get((finding.proto, finding.port))
        program, shown = finding.component, finding.matched.version if finding.matched else ""
        if finding.matched is None and service is not None:  # an end of life
            cpe = next(versioned_cpes(service), None)
            program, shown = f"{cpe.vendor}:{cpe.product}" if cpe else "", service.version
        product = program.partition(":")[2]
        names = {*_PACKAGE_NAMES.get(program, ()), product, product.replace("_", "-")}
        for package in self.login.packages:
            if names.isdisjoint({package.name, package.source}) and not (
                product == "php" and re.fullmatch(r"php[0-9.]+", package.source or package.name)
            ):
                continue
            if self.packaged(finding) or _numbers(package.version) == _numbers(shown):
                return True
        return False

    def updates_itself(self, finding: Finding) -> bool:
        """Whether a missing update is probably installed by now. Not the kernel's: that takes
        a restart too."""
        if self.login is None or finding.plugin_id != PACKAGE_PLUGIN_ID:
            return False
        kernels = {self.match.kernel_source} if self.match is not None else set()
        return finding_package(finding.title) not in kernels and not _UPDATERS.isdisjoint(
            p.name for p in self.login.packages
        )


def _numbers(version: str) -> str:
    found = _NUMBERS.match(version)
    return found[1] if found else version


def _day(text: str) -> date | None:
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


class Judge:
    """Rates findings with one database, and remembers each CVE."""

    def __init__(self, db: VulnDb) -> None:
        self._db = db
        self._rated: dict[str, Step] = {}
        self._added: dict[str, date | None] = {}

    def in_kev_since(self, cve: str) -> date | None:
        if cve not in self._added:
            entry = self._db.kev(cve)
            # An entry with an unreadable date is still an entry: it was always there.
            self._added[cve] = None if entry is None else _day(entry.date_added) or date.min
        return self._added[cve]

    def rated(self, cve: str) -> Step:
        """By its score and its EPSS, whether it is exploited or not."""
        if cve not in self._rated:
            rating = rate(self._db, [cve])
            self._rated[cve] = _step(rating.severity, rating.epss)
        return self._rated[cve]

    def items(self, finding: Finding, facts: HostFacts) -> list[Item]:
        """The finding's vulnerabilities that are worth telling about, once each."""
        if finding.plugin_id in _NOT_NEWS:
            return []
        if finding.exploited_versions:
            return [
                Item(cve, Step.LISTED, Doubt.VERSION_UNREAD) for cve in finding.exploited_versions
            ]
        if finding.plugin_id in END_OF_LIFE:
            packaged = finding.plugin_id == EOL_PLUGIN_ID and facts.packaged(finding)
            return [Item("", Step.LISTED, Doubt.PACKAGED) if packaged else Item("", Step.SERIOUS)]
        if not finding.cve:
            step = _BY_SEVERITY[finding.severity]
            return [Item("", step)] if step and finding.plugin_id in FROM_PACKAGES else []
        found = []
        for cve in dict.fromkeys(finding.cve):
            if self.in_kev_since(cve) is not None:
                step = Step.EXPLOITED
            elif len(finding.cve) == 1:
                step = _step(finding.severity, finding.epss)
            else:
                step = self.rated(cve)
            item = self._limited(finding, cve, step, facts)
            if item.step:
                found.append(item)
        return found

    def _limited(self, finding: Finding, cve: str, step: Step, facts: HostFacts) -> Item:
        doubt, limit = None, Step.EXPLOITED
        if finding.plugin_id == MATCH_PLUGIN_ID:
            if finding.condition:
                doubt = Doubt.EDITION if finding.condition == "edition" else Doubt.OTHER_PART
                limit = Step.LISTED
            elif facts.packaged(finding):
                doubt = Doubt.PACKAGED
                if step is not Step.EXPLOITED or self._long_fixed(cve):
                    limit = Step.LISTED
        elif finding.plugin_id == WINDOWS_KEV_PLUGIN_ID:
            doubt = Doubt.PATCH_LEVEL
            limit = Step.EXPLOITED if facts.windows_ended else Step.LISTED
        elif finding.plugin_id == UPSTREAM_PLUGIN_ID:
            doubt = Doubt.REBUILD
            limit = step if step is Step.EXPLOITED else Step.LISTED
        return Item(cve, min(step, limit), doubt)

    def _long_fixed(self, cve: str) -> bool:
        record, added = self._db.cve(cve), self.in_kev_since(cve)
        published = _day(record.published) if record is not None else None
        return published is not None and added is not None and added - published > LONG_FIXED

    def known_then(self, stored: Finding | None, now: Finding, day: date) -> dict[str, Step]:
        """What a scan of ``day`` said, for one made before the steps were kept (schema 9):
        ``stored`` is the finding as the scan left it."""
        known: dict[str, Step] = {}
        for cve in stored.cve if stored is not None else ():
            added = self.in_kev_since(cve)
            if added is not None and added <= day:
                known[cve] = Step.EXPLOITED
            elif stored is not None and len(stored.cve) == 1:
                known[cve] = _step(stored.severity, stored.epss)
            else:
                known[cve] = self.rated(cve)
        if stored is not None and not stored.cve:
            known[""] = Step.EXPLOITED
        # Not findings of a scan, but its report said the first and counted the second.
        unsaid = now.cve if now.plugin_id == NO_UPDATE_PLUGIN_ID else now.exploited_versions
        for cve in unsaid:
            added = self.in_kev_since(cve)
            if added is not None and added <= day:
                known[cve] = Step.EXPLOITED
        return known


def _step(severity: Severity, epss: float | None) -> Step:
    likely = epss is not None and epss >= SERIOUS_EPSS
    return Step.SERIOUS if likely else _BY_SEVERITY[severity]


type Steps = dict[str, list[str]]  # "serious" -> its CVEs; the form the store keeps


def as_steps(items: Iterable[Item]) -> Steps:
    out: Steps = {}
    for item in items:
        out.setdefault(item.step.name.lower(), []).append(item.cve)
    return out


def from_steps(steps: Mapping[str, Iterable[str]]) -> dict[str, Step]:
    return {cve: Step[name.upper()] for name, cves in steps.items() for cve in cves}


def steps_of(db: VulnDb, hosts: Iterable[Host], derived: Derived) -> dict[str, Steps]:
    """What a scan told, by finding id: what is not news later."""
    judge = Judge(db)
    facts = {host.address: HostFacts.of(host, derived) for host in hosts}
    out = {}
    for finding in (*derived.findings, *derived.no_update):
        items = judge.items(finding, facts.get(finding.host) or HostFacts())
        if items:
            out[finding.id] = as_steps(items)
    return out
