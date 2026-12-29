"""How urgent a vulnerability of a finding is, and why it may not hold (docs/new-cves.md 3, 4).

A step is kept per finding and vulnerability, not per finding: one package has one finding,
and a second, exploited vulnerability in it is news although the finding is an old one.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from enum import IntEnum, StrEnum
from typing import Any

from sussus.discovery.models import Host, Service
from sussus.findings.models import ComponentSeen, Confidence, Finding, Severity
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
from sussus.matching.program_findings import EOL_PLUGIN_ID as PROGRAM_EOL_PLUGIN_ID
from sussus.matching.program_findings import NO_UPDATE_PLUGIN_ID as PROGRAM_NO_UPDATE_PLUGIN_ID
from sussus.matching.program_findings import OUTDATED_PLUGIN_ID, program_of, support_of
from sussus.matching.stored import Derived, listed_versions
from sussus.matching.windows import EOL_PLUGIN_ID as WINDOWS_EOL_PLUGIN_ID
from sussus.matching.windows import KEV_OTHER_PLUGIN_ID
from sussus.matching.windows import KEV_PLUGIN_ID as WINDOWS_KEV_PLUGIN_ID
from sussus.matching.windows_missing import DOTNET_PLUGIN_ID, UPDATE_PLUGIN_ID
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.matching.windows_programs import PROGRAMS
from sussus.ssh.inventory import SshHostResult
from sussus.ssh.parse import Package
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
    LATER_UPDATE = "later_update"  # Windows may have installed it by itself since the login
    # The sources do not settle whether the installed version has it, or the program may have
    # another version than the list says.
    NOT_SURE = "not_sure"
    NOT_SEEN = "not_seen"  # a newer scan saw something else at the address


SERIOUS_EPSS = 0.1
# A CVE that entered KEV this long after it was published: a distribution had time to fix it.
LONG_FIXED = timedelta(days=90)
END_OF_LIFE = frozenset(
    {EOL_PLUGIN_ID, OS_EOL_PLUGIN_ID, WINDOWS_EOL_PLUGIN_ID, PROGRAM_EOL_PLUGIN_ID}
)
FROM_PACKAGES = frozenset({PACKAGE_PLUGIN_ID, UPSTREAM_PLUGIN_ID, NO_UPDATE_PLUGIN_ID})
# What Windows Update installs, on a host that was logged in to.
WINDOWS_UPDATES = frozenset({UPDATE_PLUGIN_ID, DOTNET_PLUGIN_ID})
# The flaws of a program in Windows' list of installed programs: one of the two at a time.
PROGRAM_FLAWS = frozenset({OUTDATED_PLUGIN_ID, PROGRAM_NO_UPDATE_PLUGIN_ID})
# Findings that can be there without a CVE: then the finding itself is what is told.
_WITHOUT_CVE = FROM_PACKAGES | {OPENSSH_PLUGIN_ID}
# Their ids name the build or the version, and the exploited flaws: one more of those makes
# another finding of the same thing.
_RENAMED = WINDOWS_UPDATES | {OPENSSH_PLUGIN_ID}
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
# A program's CPE name -> the package it comes in without its number (``_stem``), where the
# two differ. Compared with the source packages of Debian, Ubuntu, Alpine and AlmaLinux on
# 2026-12-28 for every program Sussus can name on a web page, and the common other services.
_PACKAGE_NAMES = {
    "apache:http_server": ("apache", "httpd"),
    "cyrusimap:cyrus_imap": ("cyrus-imapd",),
    "docker:docker": ("docker.io", "moby-engine"),
    "dropbear_ssh_project:dropbear_ssh": ("dropbear",),
    "icinga:icinga_web_2": ("icingaweb",),
    "nodejs:node.js": ("nodejs",),
    "roundcube:webmail": ("roundcube", "roundcubemail"),
    "sabnzbd:sabnzbd": ("sabnzbdplus",),
    "tt-rss:tiny_tiny_rss": ("tt-rss",),
}
# "exim4", "tomcat10", "mariadb-10.6", "php8.2", "proftpd-dfsg", "redis-server".
_STEM = re.compile(r"(?:-(?:dfsg|server|daemon))?(?:-?[0-9][0-9.]*)?$")
_NUMBERS = re.compile(r"(?:[0-9]+:)?([0-9]+(?:\.[0-9]+)*)")
# The release of a package that the distribution built itself, by package format, and what
# others put there: nginx.org ("1.26.1-1~bookworm", "1.26.1-1.el9.ngx"), Docker, PGDG,
# MariaDB, Sury and Remi. Grafana's and Jenkins' packages have no release of any kind.
_OWN_RELEASE = {
    "dpkg": re.compile(r"-[^-]+$"),
    "rpm": re.compile(r"\.(?:el|fc|module)|-(?:lp|bp)?1[0-9]{5}\."),
    "apk": re.compile(r"-r[0-9]+$"),
}
_FOREIGN_RELEASE = re.compile(
    r"~(?!deb[0-9]+u|bpo|exp|esm[0-9]|build[0-9]|ubuntu[0-9])[a-z]{3,}[^-]*$|pgdg|\+0~[0-9]{8}"
    r"|\.(?:ngx|remi|ius|elrepo)\b",
    re.IGNORECASE,
)
_ENDED = re.compile(r"\bend-of-life since ([0-9]{4}-[0-9]{2}-[0-9]{2})\b")


def thing(finding: Finding) -> str:
    """What a finding is about, as what was told is remembered: its id, and for those whose
    ids change with the data the place and the check. Otherwise the day one of the updates a
    Windows host lacks starts to be exploited, all of them would be news. For an installed
    program it is the program and its version line, whether a release fixes the flaws or not:
    an update can leave one that no release fixes."""
    if finding.plugin_id in PROGRAM_FLAWS and (program := program_of(finding)) is not None:
        return "/".join((finding.host, "program", *program))
    if (support := support_of(finding)) is not None and support != program_of(finding):
        return "/".join((finding.host, "support", *support))
    if finding.plugin_id not in _RENAMED:
        return finding.id
    return f"{finding.host}/{finding.proto}/{finding.port}/{finding.plugin_id}"


def updates_itself(finding: Finding) -> bool:
    """Whether the finding is about the flaws of an installed program that updates itself, as
    browsers do within days. Until one is exploited, its flaws are no news."""
    program = program_of(finding) if finding.plugin_id in PROGRAM_FLAWS else None
    return program is not None and any(p.updates_itself for p in PROGRAMS if p.key == program[0])


def is_openssh_server(what: str) -> bool:
    """Whether the thing is an OpenSSH server for Windows without its updates. Only a login
    tells which flaws it has: without one the finding names none, and is of the same thing."""
    return what.endswith(f"/{OPENSSH_PLUGIN_ID}")


def told_step(what: str, told: Mapping[str, Step], cve: str) -> Step:
    """The step at which a vulnerability of a ``thing`` was told. An OpenSSH server for Windows
    can have been told as a whole (""): naming its flaws for the first time is no news at the same
    step, and the finding without them is none after they were named."""
    if is_openssh_server(what):
        if not cve:
            return Step.EXPLOITED if told else Step.NONE
        if told.keys() == {""}:
            return told[""]
    return told.get(cve, Step.NONE)


@dataclass(frozen=True, slots=True)
class Stored:
    """What is needed of a scan's own finding."""

    cve: tuple[str, ...]
    kev: bool
    severity: Severity
    epss: float | None


@dataclass(frozen=True, slots=True)
class Item:
    """One vulnerability of one finding, as the data has it now."""

    cve: str  # "": an end of life, or an update that names no CVE
    step: Step
    doubt: Doubt | None = None


def versions_read(
    host: str, components: Iterable[ComponentSeen]
) -> dict[tuple[str, int | None, str, str], set[str]]:
    """The versions that the checks read on a host, by place, program and name ("" by
    address)."""
    versions: dict[tuple[str, int | None, str, str], set[str]] = {}
    for c in components:
        if c.host == host and c.version:
            for site in c.sites or ("",):
                versions.setdefault((c.proto, c.port, c.product, site), set()).add(c.version)
    return versions


@dataclass(slots=True)
class HostFacts:
    """What a scan saw of one host that decides how sure a match on it is."""

    services: dict[tuple[str, int | None], Service] = field(default_factory=dict)
    login: SshHostResult | None = None
    match: HostMatch | None = None
    os_ended: bool = False  # its distribution no longer publishes fixes
    windows_ended: date | None = None  # the day its Windows got its last ordinary updates
    # ``versions_read``.
    versions: dict[tuple[str, int | None, str, str], set[str]] = field(default_factory=dict)
    # ``listed_versions``, by finding id.
    listed: Mapping[str, set[str]] = field(default_factory=dict)
    # ``_named``: a host has thousands of packages, and can have hundreds of matches.
    stems: dict[str, list[Package]] | None = field(default=None, repr=False)

    @classmethod
    def of(
        cls,
        host: Host,
        derived: Derived,
        components: Iterable[ComponentSeen] = (),
        listed: Mapping[str, set[str]] | None = None,
    ) -> HostFacts:
        ended = [
            _day(found[1])
            for f in derived.findings
            if f.host == host.address and f.plugin_id == WINDOWS_EOL_PLUGIN_ID
            if (found := _ENDED.search(f.description))
        ]
        return cls(
            services={(s.proto, s.port): s for s in host.services},
            login=derived.logins.get(host.address),
            match=derived.ssh.get(host.address),
            os_ended=any(
                f.host == host.address and f.plugin_id == OS_EOL_PLUGIN_ID for f in derived.findings
            ),
            windows_ended=max((one for one in ended if one is not None), default=None),
            versions=versions_read(host.address, components),
            listed=listed or {},
        )

    @property
    def package_list(self) -> bool:
        """Whether the host's packages were read to the end and compared with its
        distribution's advisories."""
        return (
            self.login is not None
            and self.login.inventory_complete
            and self.match is not None
            and self.match.data
        )

    def read_packages_from(self, other: HostFacts) -> None:
        """Another scan's login, for a scan without one."""
        self.login, self.match, self.os_ended = other.login, other.match, other.os_ended
        self.stems = None

    def _named(self, names: Iterable[str]) -> Iterator[Package]:
        """The host's packages with one of these names, versions in the name aside."""
        if self.stems is None:
            self.stems = {}
            for package in self.login.packages if self.login is not None else ():
                for stem in {_stem(package.name), _stem(package.source)}:
                    self.stems.setdefault(stem, []).append(package)
        for name in names:
            yield from self.stems.get(name, ())

    def packaged(self, finding: Finding) -> bool:
        """Whether the program came from a distribution, which fixes without a new number."""
        service = self.services.get((finding.proto, finding.port))
        if service is None or not packaged_by(service):
            return False
        # A check's own program behind the web server is packaged by somebody else; PHP is not.
        return not finding.via or finding.component == "php:php"

    def decided_by_packages(self, finding: Finding) -> bool:
        """Whether the program is one of the distribution's packages on this host: then its
        advisories say more than the number that the service shows.

        A package from another repository (nginx.org, Grafana's) is none, and is compared as
        on any other host: the distribution's data says nothing about it. Nor is a program
        with another version than the package, in a container for example, at any of the
        names that show the finding. Past the end of
        life of the distribution itself, its silence says nothing either."""
        if finding.plugin_id not in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID):
            return False
        if self.os_ended or not self.package_list:
            return False
        assert self.login is not None and self.match is not None  # package_list
        program, shown = self._program(finding)
        if not program or not shown:
            return False
        product = program.partition(":")[2]
        names = {*_PACKAGE_NAMES.get(program, ()), product, product.replace("_", "-")}
        own = _OWN_RELEASE.get(self.login.package_format or "")
        ours = {
            _numbers(package.version)
            for package in self._named(names)
            if not self.match.covered.isdisjoint({package.name, package.source})
            and own is not None
            and own.search(package.version) is not None
            and _FOREIGN_RELEASE.search(package.version) is None
        }
        return {_numbers(version) for version in shown} <= ours

    def _program(self, finding: Finding) -> tuple[str, set[str]]:
        """The program a finding is about (its CPE's vendor and product) and its version, one
        at each name that shows it."""
        if finding.id in self.listed:
            return finding.component, self.listed[finding.id]
        if finding.matched is not None and not finding.sites:
            return finding.component, {finding.matched.version}
        if finding.via:  # what a check read, behind the web server perhaps
            place = (finding.proto, finding.port, finding.component)
            return finding.component, {
                version
                for site in finding.sites or ("",)
                for version in self.versions.get((*place, site), ())
            }
        service = self.services.get((finding.proto, finding.port))
        cpe = None if service is None else next(versioned_cpes(service), None)
        if service is None or cpe is None:
            return "", set()
        return f"{cpe.vendor}:{cpe.product}", {service.version} - {""}

    def updates_itself(self, finding: Finding) -> bool:
        """Whether a missing update is probably installed by now. Not the kernel's: that takes
        a restart too."""
        if self.login is None or finding.plugin_id != PACKAGE_PLUGIN_ID:
            return False
        kernels = {self.match.kernel_source} if self.match is not None else set()
        return finding_package(finding.title) not in kernels and not _UPDATERS.isdisjoint(
            p.name for p in self.login.packages
        )

    def surely_has(self, finding: Finding) -> bool:
        """Whether an installed program has the flaws that a finding names, by its entry in the
        list. A finding names flaws that are only possible when none is sure, and a program can
        have another version than its entry says. It is also only possible when no source names
        a fix: the flaws are sure all the same."""
        if finding.confidence is not Confidence.POSSIBLE:
            return True
        if not (one := self.judged(finding)):
            return False
        stays = any(p.entry_can_stay for p in PROGRAMS if p.key == one["program"])
        same = all(port["listed"] for port in one["ports"].values())
        return bool(one["affected"]) and same and not stays

    def judged(self, finding: Finding) -> dict[str, Any]:
        """What the host's record says of the installed program whose flaws a finding names."""
        about = program_of(finding) if finding.plugin_id in PROGRAM_FLAWS else None
        every = (self.match.programs or {}).get("judged") if self.match is not None else None
        mine = (one for one in every or () if (one["program"], one["line"]) == about)
        return next(mine, {})


def _stem(package: str) -> str:
    return _STEM.sub("", package)


def _numbers(version: str) -> str:
    found = _NUMBERS.match(version)
    return found[1] if found else version


def _day(text: str) -> date | None:
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def _patch_day(day: date) -> date:
    """The second Tuesday of a month, when Microsoft's updates come."""
    first = day.replace(day=1)
    return first + timedelta(days=(1 - first.weekday()) % 7 + 7)


class Judge:
    """Rates findings with one database, and remembers each CVE."""

    def __init__(self, db: VulnDb) -> None:
        self._db = db
        self._rated: dict[str, Step] = {}
        self._microsoft: dict[str, str] | None = None  # CVE -> the day Microsoft changed it
        self._added: dict[str, date | None] = {}

    def in_kev_since(self, cve: str) -> date | None:
        if cve not in self._added:
            entry = self._db.kev(cve)
            # An entry with an unreadable date is still an entry: it was always there.
            self._added[cve] = None if entry is None else _day(entry.date_added) or date.min
        return self._added[cve]

    def published(self, cve: str) -> date | None:
        record = self._db.cve(cve)
        return _day(record.published) if record is not None else None

    def changed(self, cve: str, by_microsoft: bool = False) -> str:
        """The day a source last changed what it says of the CVE, "" when none says.
        ``by_microsoft``: also what Microsoft says of it in its own programs."""
        record = self._db.cve(cve)
        day = record.modified[:10] if record is not None else ""
        if not by_microsoft:
            return day
        if self._microsoft is None:
            self._microsoft = {c.cve_id: c.changed for c in self._db.program_cves().values()}
        return max(day, self._microsoft.get(cve, ""))

    def came_after(self, cve: str, read: date, month: str, had: str, monthly: bool = False) -> bool:
        """Whether Microsoft's update against a flaw came out on the day a Windows host was
        read, or later. ``month``: the one that update belongs to. ``had``: the month of the
        update the host had. ``monthly``: it is the month's own update, whose day is known."""
        if month and month != f"{read:%Y-%m}":
            return month > f"{read:%Y-%m}"
        if monthly:
            return read <= _patch_day(read)
        # In the month itself: before the day the updates come, or one beside them that a
        # host with the month's own update lacked. No document tells the day of that one.
        if month and (month == had or read <= _patch_day(read)):
            return True
        published = self.published(cve)
        return published >= read if published is not None else not month

    def rating(self, cves: Iterable[str]) -> tuple[Severity, bool]:
        """Of several together: the severity, and whether any of them is in KEV."""
        rating = rate(self._db, cves)
        return rating.severity, rating.kev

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
            if finding.plugin_id == EOL_PLUGIN_ID and facts.packaged(finding):
                return [Item("", Step.LISTED, Doubt.PACKAGED)]
            # Low: a month's own version of Visual Studio, which ends when the next one comes.
            monthly = finding.severity is Severity.LOW
            return [Item("", Step.LISTED if monthly else Step.SERIOUS)]
        if not finding.cve:
            step = _BY_SEVERITY[finding.severity]
            return [Item("", step)] if step and finding.plugin_id in _WITHOUT_CVE else []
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
        # Beside an exploited sure flaw a program's finding only counts the possible ones.
        doubt = Doubt.SELF_UPDATING if updates_itself(finding) else Doubt.NOT_SURE
        found += [
            Item(cve, Step.EXPLOITED, doubt)
            for cve in facts.judged(finding).get("possible_exploited") or ()
            if cve not in finding.cve
        ]
        return found

    def _limited(self, finding: Finding, cve: str, step: Step, facts: HostFacts) -> Item:
        doubt, limit = None, Step.EXPLOITED
        only_possible = facts.judged(finding).get("possible_exploited") or ()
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
            added, ended = self.in_kev_since(cve), facts.windows_ended
            # Its updates can have fixed what was exploited while there were any.
            unfixed = added is not None and ended is not None and added > ended
            limit = Step.EXPLOITED if unfixed else Step.LISTED
        elif finding.plugin_id == UPSTREAM_PLUGIN_ID:
            doubt = Doubt.REBUILD
            limit = step if step is Step.EXPLOITED else Step.LISTED
        elif finding.plugin_id in PROGRAM_FLAWS:
            if updates_itself(finding):
                doubt = Doubt.SELF_UPDATING
            elif not facts.surely_has(finding) or cve in only_possible:
                doubt = Doubt.NOT_SURE
            if doubt is not None and step is not Step.EXPLOITED:
                limit = Step.LISTED
        return Item(cve, min(step, limit), doubt)

    def _long_fixed(self, cve: str) -> bool:
        record, added = self._db.cve(cve), self.in_kev_since(cve)
        published = _day(record.published) if record is not None else None
        return published is not None and added is not None and added - published > LONG_FIXED

    def known_then(
        self, stored: Stored | None, now: Finding, day: date, kev_day: date
    ) -> dict[str, Step]:
        """What a scan of ``day`` said, for one made before the steps were kept (schema 9):
        ``stored`` is the finding as the scan left it, ``kev_day`` how new its copy of KEV
        was."""

        def in_kev_then(cve: str) -> bool:
            added = self.in_kev_since(cve)
            return added is not None and added <= kev_day

        known: dict[str, Step] = {}
        for cve in stored.cve if stored is not None else ():
            if stored is not None and stored.kev and in_kev_then(cve):
                known[cve] = Step.EXPLOITED
            elif stored is not None and len(stored.cve) == 1:
                known[cve] = _step(stored.severity, stored.epss)
            else:
                known[cve] = self.rated(cve)
        if stored is not None and not stored.cve:
            known[""] = Step.EXPLOITED
        # Its report counted these. A package without an update is told once, as after any
        # other scan: see ``steps_of``.
        known |= {cve: Step.EXPLOITED for cve in now.exploited_versions if in_kev_then(cve)}
        if stored is None and now.condition == "edition":
            # The scan knew the program's edition and ruled these out, but did not keep it.
            for cve in now.cve:
                record = self._db.cve(cve)
                published = _day(record.published) if record is not None else None
                if published is not None and published <= day:
                    known[cve] = Step.LISTED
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


def steps_of(
    db: VulnDb,
    now: datetime,
    hosts: Iterable[Host],
    derived: Derived,
    components: Iterable[ComponentSeen],
) -> tuple[dict[str, Steps], dict[str, Steps]]:
    """What a scan told, by finding id: what is not news later. The second are those that the
    host's package list decides, which are no news now either."""
    judge = Judge(db)
    components = list(components)
    facts = {
        host.address: HostFacts.of(
            host, derived, components, listed_versions(db, now, host, components)
        )
        for host in hosts
    }
    told: dict[str, Steps] = {}
    decided: dict[str, Steps] = {}
    # Not ``no_update``: a scan only counts those, so nobody has been told about them.
    for finding in derived.findings:
        seen = facts.get(finding.host) or HostFacts()
        if items := judge.items(finding, seen):
            group = decided if seen.decided_by_packages(finding) else told
            group[finding.id] = as_steps(items)
    return told, decided
