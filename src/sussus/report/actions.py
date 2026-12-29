"""What to do with a scan's findings: one list of actions (docs/report-action-list.md).

The report has one article per finding. Who gets it asks what to do, on which machines, and
what comes first. Seven hundred missing package updates on eight hosts are one action.

``build_actions`` puts every open finding in exactly one place: in one group of one action, among
the questions ("is this meant?"), or among those that only say what was seen. A group is the
hosts that are told the same and have the same mark, so that a row never calls five hosts urgent
when two of them are.

Everything comes from ``ReportData``: nothing is read from the store, from the vulnerability
database or from a host. An action's ``key`` stays the same from scan to scan.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import date
from ipaddress import ip_address
from typing import Any, Final, Literal

from sussus.discovery.cpe import product_family
from sussus.discovery.models import Host
from sussus.findings.models import ComponentSeen, Confidence, Finding, Severity
from sussus.findings.priority import sort_key
from sussus.matching.distro import (
    NO_UPDATE_PLUGIN_ID,
    OS_EOL_PLUGIN_ID,
    PACKAGE_PLUGIN_ID,
    REBOOT_PLUGIN_ID,
    UPSTREAM_PLUGIN_ID,
    HostMatch,
    finding_package,
)
from sussus.matching.eol import PLUGIN_ID as EOL_PLUGIN_ID
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.matching.pkgversion import BadVersion, PackageFormat
from sussus.matching.pkgversion import compare as compare_packages
from sussus.matching.program_findings import EOL_PLUGIN_ID as PROGRAM_EOL_PLUGIN_ID
from sussus.matching.program_findings import NO_UPDATE_PLUGIN_ID as PROGRAM_NO_UPDATE_PLUGIN_ID
from sussus.matching.program_findings import program_of
from sussus.matching.versions import compare
from sussus.matching.windows import EOL_PLUGIN_ID as WINDOWS_EOL_PLUGIN_ID
from sussus.matching.windows import KEV_OTHER_PLUGIN_ID, KEV_PLUGIN_ID
from sussus.matching.windows import VIA_PLUGIN_ID as WINDOWS_VERSION_PLUGIN_ID
from sussus.matching.windows_missing import DOTNET_PLUGIN_ID, UPDATE_PLUGIN_ID
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.matching.windows_programs import PROGRAMS, Program
from sussus.matching.windows_settings import subject as setting_of
from sussus.report.diff import Change, DiffEntry
from sussus.report.i18n import t
from sussus.report.model import PRODUCT_PLUGIN_ID, ReportData, ReportFinding
from sussus.report.packages import upgrade_command
from sussus.ssh.checks import CONFIG_PLUGIN_IDS as LOGIN_CHECKS
from sussus.ssh.inventory import LOGGED_IN, SshHostResult
from sussus.ssh.windows_settings import SETTINGS_PLUGIN_IDS
from sussus.watch.compare import Found
from sussus.watch.steps import Doubt, HostFacts, Step, versions_read
from sussus.watch.text import fix_of, fix_text

type Kind = Literal["update", "move", "follow", "find"]
type State = Literal["", "new", "first_scan", "first_login"]
type Mark = tuple[Severity, bool, bool]  # exploited, and "check first"
type Subject = str  # an action's key, or ``program:<key>`` of a program that updates itself

PACKAGES = "packages"
PACKAGES_OPEN = "packages-open"
WINDOWS_UPDATES = "windows-updates"
OPERATING_SYSTEM = "os"
SSH_ALGORITHMS = "ssh-algorithms"
SELF_UPDATING = "self-updating"
PROGRAM = "program:"
CHECK = "check:"
OPENSSH_WINDOWS = f"{PROGRAM}openssh-windows"
# Not actions.
SEEN = "seen"
QUESTION = "question"

# What is done to the whole host, whatever port showed it.
_WHOLE_HOST = frozenset({PACKAGES, PACKAGES_OPEN, WINDOWS_UPDATES, OPERATING_SYSTEM, SELF_UPDATING})
_FIXED_NAMES = {
    PACKAGES: "act_packages",
    PACKAGES_OPEN: "act_packages_open",
    WINDOWS_UPDATES: "act_windows_updates",
    OPERATING_SYSTEM: "act_os",
    SSH_ALGORITHMS: "act_ssh_algorithms",
    SELF_UPDATING: "act_self_updating",
}
_SUBJECTS = {
    PACKAGE_PLUGIN_ID: PACKAGES,
    REBOOT_PLUGIN_ID: PACKAGES,
    NO_UPDATE_PLUGIN_ID: PACKAGES_OPEN,
    UPSTREAM_PLUGIN_ID: PACKAGES_OPEN,
    OS_EOL_PLUGIN_ID: OPERATING_SYSTEM,
    WINDOWS_EOL_PLUGIN_ID: OPERATING_SYSTEM,
    **dict.fromkeys(
        (
            UPDATE_PLUGIN_ID,
            DOTNET_PLUGIN_ID,
            KEV_PLUGIN_ID,
            KEV_OTHER_PLUGIN_ID,
            "smb-ms17-010",
            "http-ms15-034",
        ),
        WINDOWS_UPDATES,
    ),
}
# The checks of the SSH server's algorithms, and what each is about.
SSH_CHECKS: Final = {
    "ssh-protocol-v1": "act_ssh_v1",
    "ssh-weak-cipher": "act_ssh_cipher",
    "ssh-weak-kex": "act_ssh_kex",
    "ssh-weak-mac": "act_ssh_mac",
}
# They say what was seen, and ask for nothing. ``web-product`` too, unless the program has
# exploited flaws and nobody could read its version.
ONLY_SEEN: Final = frozenset(
    {WINDOWS_VERSION_PLUGIN_ID, "web-app-versions", "web-js-libraries", PRODUCT_PLUGIN_ID}
)
# An Info finding of a check of one web program asks whether it is meant. Not this one: the
# set-up was never finished.
_NO_QUESTION = frozenset({"portainer-setup-locked"})

# Whose support of these Windows versions ended with version 109, and those versions' builds:
# 7 and Server 2008 R2, Server 2012, 8.1 and Server 2012 R2.
_ENDED_WITH_109 = frozenset({"edge", "webview2", "chrome"})
_OLD_WINDOWS = frozenset({7601, 9200, 9600})

_BY_KEY: Final[Mapping[str, Program]] = {p.key: p for p in PROGRAMS}
_RATED = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.UNRATED,  # is not "low" (docs/priority.md)
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)
_NAMED = 3  # packages beside a host

# Titles and advice of matching/distro.py, eol.py and program_findings.py.
_FIXED_IN = re.compile(r"\(installed \S+, fixed in (\S+)\)")
_KERNEL_INSTALLED = re.compile(r"^Reboot pending: kernel (\S+) installed, ")
_CYCLE = re.compile(r"^(.+) (\S+) is end-of-life$")
_EXAMPLE = re.compile(r", for example (.+)\.$")
_WAY_ON = re.compile(r"^Upgrade to (.+) or later, or remove the program\.")
_NUMBERS = re.compile(r"[0-9]+(?:\.[0-9]+)*")
_DIGITS = re.compile(r"([0-9]+)")


def _table_names() -> dict[str, str]:
    """A product's name (``product_family``) -> its key in the table of installed programs.
    Not a name that two of them share: a port that says "Java" does not tell which line."""
    keys: dict[str, set[str]] = {}
    for program in PROGRAMS:
        for name in program.names:
            keys.setdefault(product_family(name), set()).add(program.key)
    return {name: min(some) for name, some in keys.items() if len(some) == 1}


_BY_PRODUCT: Final[Mapping[str, str]] = _table_names()


# -- what the list says ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Place:
    """One place on a host: the host itself, a port or a web application."""

    label: str
    port: int | None
    proto: str  # "" for the host itself, and for a web application
    web_target: str
    finding_ids: tuple[str, ...]  # the scan's own, most urgent first
    # Those that ``sussus watch`` made after the scan, and the day of the newest.
    later_ids: tuple[str, ...] = ()
    found: date | None = None


@dataclass(frozen=True, slots=True)
class HostRow:
    host: str
    hostname: str
    about: str  # its release, its packages or its programs, where the action does not say it
    state: State
    places: tuple[Place, ...]  # most urgent first

    @property
    def finding_ids(self) -> tuple[str, ...]:
        """The scan's own findings that the action takes care of here."""
        return tuple(i for place in self.places for i in place.finding_ids)

    @property
    def found(self) -> date | None:
        """The day the newest of the findings made after the scan was found."""
        return max((p.found for p in self.places if p.found is not None), default=None)


@dataclass(frozen=True, slots=True)
class Group:
    """The hosts that are told the same and have the same mark."""

    kind: Kind  # "move": the project that comes after the fix
    advice: str
    command: str  # to run on the host, "" when there is none
    notes: tuple[str, ...]
    severity: Severity
    exploited: bool
    check_first: bool  # nothing in it is more than possible
    hosts: tuple[HostRow, ...]

    @property
    def text(self) -> str:
        """The advice in one piece, for a file."""
        return " ".join([self.advice, *([self.command] if self.command else []), *self.notes])


@dataclass(frozen=True, slots=True)
class Action:
    key: str  # the same from scan to scan
    name: str
    groups: tuple[Group, ...]

    @property
    def hosts(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(row.host for group in self.groups for row in group.hosts))


@dataclass(frozen=True, slots=True)
class Question:
    """A choice that can be right: "Anyone can make an account in Gitea"."""

    plugin_id: str
    name: str
    places: tuple[Place, ...]


@dataclass(frozen=True, slots=True)
class Done:
    """What the earlier scan asked for and this one does not, because it was put right."""

    key: str
    name: str
    hosts: tuple[str, ...]
    of: int  # how many hosts had it


@dataclass(frozen=True, slots=True)
class ActionList:
    actions: tuple[Action, ...]
    questions: tuple[Question, ...]
    seen: tuple[ReportFinding, ...]  # the open findings that ask for nothing
    done: tuple[Done, ...]
    # Findings made after the scan: how many are in the list, and how many are only told of
    # in the section about them.
    later: int = 0
    later_only: int = 0

    @property
    def covered(self) -> int:
        """How many of the scan's open findings an action takes care of."""
        return sum(len(r.finding_ids) for a in self.actions for g in a.groups for r in g.hosts)


# -- which action a finding belongs to --------------------------------------------------------


def _record_facts(
    host: Host, record: Mapping[str, Any] | None, components: Iterable[ComponentSeen]
) -> HostFacts:
    """What ``sussus watch`` knows of a host, from a scan's own record of it. The record does
    not say which packages the distribution's advisories name: those that matching set
    aside are left out, and that a package is the distribution's own shows in its release."""
    facts = HostFacts(
        services={(s.proto, s.port): s for s in host.services},
        versions=versions_read(host.address, components),
    )
    if record is None or record.get("status") != LOGGED_IN:
        return facts
    login = SshHostResult.load(dict(record))
    matching = _dict(record.get("matching"))
    unchecked = {str(name) for name in matching.get("unchecked_sources") or []}
    names = {name for p in login.packages for name in (p.name, p.source)}
    facts.login = login
    facts.match = HostMatch(data=matching.get("data") is True, covered=names - unchecked)
    return facts


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


class _Side:
    """One scan, as far as it decides which action a finding belongs to."""

    def __init__(
        self,
        hosts: Iterable[Host],
        records: Iterable[dict[str, Any]],
        components: Sequence[ComponentSeen],
        findings: Iterable[Finding],
        program_checks: frozenset[str],
    ) -> None:
        self.hosts = {host.address: host for host in hosts}
        self.records = {str(record.get("host")): record for record in records}
        self.linux_ended: set[str] = set()
        self.windows_ended: set[str] = set()
        for f in findings:
            if f.plugin_id == OS_EOL_PLUGIN_ID:
                self.linux_ended.add(f.host)
            elif f.plugin_id == WINDOWS_EOL_PLUGIN_ID:
                self.windows_ended.add(f.host)
        self._components = components
        self._program_checks = program_checks
        self._facts: dict[str, HostFacts] = {}

    def logged_in(self, host: str) -> bool:
        return self.records.get(host, {}).get("status") == LOGGED_IN

    def facts(self, host: str) -> HostFacts | None:
        if host not in self.hosts:
            return None
        if host not in self._facts:
            self._facts[host] = _record_facts(
                self.hosts[host], self.records.get(host), self._components
            )
        return self._facts[host]

    def subject(self, f: Finding) -> Subject:
        plugin_id = f.plugin_id
        if plugin_id in _SUBJECTS:
            return _SUBJECTS[plugin_id]
        if plugin_id == OPENSSH_PLUGIN_ID:
            # Windows' own server is updated with Windows.
            return WINDOWS_UPDATES if self._windows_own(f) else OPENSSH_WINDOWS
        if plugin_id in SSH_CHECKS:
            return SSH_ALGORITHMS
        if plugin_id in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID):
            return self._by_packages(f) or _program_key(f)
        if program_of(f) is not None or (plugin_id == PRODUCT_PLUGIN_ID and f.exploited_versions):
            return _program_key(f)
        if plugin_id in ONLY_SEEN:
            return SEEN
        if f.severity is Severity.INFO and plugin_id in self._program_checks - _NO_QUESTION:
            return QUESTION
        return CHECK + setting_of(plugin_id)

    def _windows_own(self, f: Finding) -> bool:
        """What a login showed (matching/windows_openssh.py): then the advice is Windows' alone."""
        return "github.com" not in f.remediation

    def _by_packages(self, f: Finding) -> Subject:
        """Where a match on the version of a distribution's package belongs, "" for any other:
        the distribution fixes without a new number, so "update to the newest" is wrong."""
        facts = self.facts(f.host)
        if facts is None:
            return ""
        if facts.decided_by_packages(f):
            # The package is in the state its distribution keeps it in: when one is missing,
            # that is a finding of its own. After the end of support nobody keeps it.
            return OPERATING_SYSTEM if f.host in self.linux_ended else SEEN
        if facts.packaged(f) and not facts.package_list:
            return PACKAGES
        return ""  # with a login: in a container, or from another repository


def _program_key(f: Finding) -> Subject:
    """The program: by its key in the table of installed programs when that has the name, else
    by the product, else by the place. A scan from before 2026-12-27 names no product."""
    if (about := program_of(f)) is not None:
        return PROGRAM + about[0]
    if not f.component:
        return f"{PROGRAM}{_place_label(f)}"
    family = product_family(f.component)
    return PROGRAM + _BY_PRODUCT.get(family, family)


# -- one host's part of an action -------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Item:
    """One finding, as it counts in the list."""

    finding: Finding
    name: str
    remediation: str
    found: date | None = None  # it was made after the scan

    @property
    def counted(self) -> Finding:
        """A program whose version nobody read, with exploited flaws, has the place and the
        mark of an unrated finding in KEV that is only possible."""
        f = self.finding
        if f.plugin_id != PRODUCT_PLUGIN_ID or not f.exploited_versions:
            return f
        unread = {"severity": Severity.UNRATED, "kev": True, "confidence": Confidence.POSSIBLE}
        return f.model_copy(update=unread)

    @property
    def rank(self) -> tuple[float, int]:
        """The place in the report's own order, without the id that settles ties there."""
        return sort_key(self.counted)[:2]


@dataclass(frozen=True, slots=True)
class _Part:
    """What one host is told: one group's advice, and the findings behind it."""

    key: str
    host: str
    kind: Kind
    advice: str
    items: tuple[_Item, ...]
    command: str = ""
    notes: tuple[str, ...] = ()
    about: tuple[str, ...] = ()

    @property
    def mark(self) -> Mark:
        found = [item.counted for item in self.items]
        return (
            min((f.severity for f in found), key=_RATED.index),
            any(f.kev for f in found),
            all(f.confidence is Confidence.POSSIBLE for f in found),
        )

    @property
    def rank(self) -> tuple[float, int]:
        return min(item.rank for item in self.items)


def _sentence(text: str) -> str:
    text = text[:1].upper() + text[1:]
    return text if text.endswith((".", ":")) else text + "."


def _place_label(f: Finding) -> str:
    if f.web_target:
        return f.web_target
    if f.port is None:
        return f.host
    host = f"[{f.host}]" if ":" in f.host else f.host
    return f"{host}:{f.port}" + ("" if f.proto == "tcp" else f"/{f.proto}")


class _Builder:
    def __init__(self, report: ReportData) -> None:
        self.report, self.lang = report, report.lang
        every = [item.finding for item in report.all_findings()]
        self.side = _Side(
            report.hosts, report.ssh_hosts, report.components, every, report.program_checks
        )
        self.later = 0
        self.later_only = 0

    def t(self, key: str, **values: object) -> str:
        return t(self.lang, key, **values)

    # What goes in.

    def items(self) -> list[_Item]:
        scanned = [_Item(i.finding, i.name, i.remediation) for i in self.report.findings]
        since = self.report.since
        for one in since.found if since is not None else ():
            finding = _after_the_scan(one)
            if finding is None or self.side.subject(finding) in (SEEN, QUESTION):
                self.later_only += 1
                continue
            self.later += 1
            day = max(told.found for told in one.told).date()
            scanned.append(_Item(finding, finding.title, finding.remediation, day))
        return scanned

    def parts(self, by_subject: Mapping[Subject, Mapping[str, list[_Item]]]) -> list[_Part]:
        one_host: dict[Subject, Callable[[str, list[_Item]], list[_Part]]] = {
            PACKAGES: self._packages,
            PACKAGES_OPEN: self._packages_open,
            WINDOWS_UPDATES: self._windows,
            OPERATING_SYSTEM: self._operating_system,
            SSH_ALGORITHMS: self._ssh,
        }
        parts: list[_Part] = []
        for subject, hosts in by_subject.items():
            used = any(i.counted.kev for items in hosts.values() for i in items)
            for host, items in hosts.items():
                if subject in one_host:
                    parts += one_host[subject](host, items)
                elif subject.startswith(PROGRAM):
                    parts += self._program(subject, host, items, used)
                else:
                    parts += self._check(subject, host, items)
        return parts

    # Packages of a Linux distribution.

    def _packages(self, host: str, items: list[_Item]) -> list[_Part]:
        record = self.side.records.get(host, {})
        matching = _dict(record.get("matching"))
        packages = [i for i in items if i.finding.plugin_id == PACKAGE_PLUGIN_ID]
        reboot = [i for i in items if i.finding.plugin_id == REBOOT_PLUGIN_ID]
        if not packages and not reboot:
            text = self.t("act_check_distribution")
            return [_Part(PACKAGES, host, "update", text, tuple(items))]
        kernel, fmt = str(matching.get("kernel_source") or ""), record.get("package_format")
        if reboot and _only_the_kernel(packages, reboot[0].finding, kernel, fmt):
            ordered = (*reboot, *(i for i in items if i not in reboot))  # it links to the restart
            return [_Part(PACKAGES, host, "update", self.t("act_restart"), ordered)]
        command, _ = upgrade_command(str(fmt or ""), str(matching.get("release") or ""))
        restart = reboot or any(kernel and _package(i) == kernel for i in packages)
        notes = []
        if command.startswith("apt-get"):
            notes.append(self.t("act_kept_back"))
        if host in self.side.linux_ended:
            notes.append(self.t("act_linux_ended"))
        text = self.t("act_run_restart" if restart else "act_run")
        return [_Part(PACKAGES, host, "update", text, tuple(items), command, tuple(notes))]

    def _packages_open(self, host: str, items: list[_Item]) -> list[_Part]:
        parts = []
        for plugin_id, text in (
            (NO_UPDATE_PLUGIN_ID, _sentence(self.t("fix_none_yet"))),
            (UPSTREAM_PLUGIN_ID, self.t("act_upstream")),
        ):
            if mine := tuple(i for i in items if i.finding.plugin_id == plugin_id):
                names = tuple(dict.fromkeys(filter(None, map(_package, mine))))
                about = names[:_NAMED]
                if more := len(names) - _NAMED:
                    about = (*about, self.t("since_more", n=more)) if more > 0 else about
                parts.append(_Part(PACKAGES_OPEN, host, "follow", text, mine, about=about))
        return parts

    # Windows.

    def _windows(self, host: str, items: list[_Item]) -> list[_Part]:
        return [_Part(WINDOWS_UPDATES, host, "update", self._windows_text(host, items), (*items,))]

    def _windows_text(self, host: str, items: list[_Item]) -> str:
        if host in self.side.windows_ended:
            return self.t("act_windows_ended")
        # What the login read goes before what became known later: "at least" holds for both.
        own = [i for i in items if i.finding.plugin_id in (UPDATE_PLUGIN_ID, DOTNET_PLUGIN_ID)]
        read = [i for i in own if i.found is None] or own
        fixes = [fix_of(i.finding) for i in read]
        if fixes and all(key == "windows_restart" for key, _ in fixes) and len(own) == len(items):
            return self.t("act_windows_restart")
        if names := [value for key, value in fixes if key == "windows_update"]:
            both = f" {self.t('and')} ".join(dict.fromkeys(names))
            return self.t("act_windows_kb", updates=both)
        if any(i.counted.confidence is not Confidence.POSSIBLE for i in items):
            return self.t("act_windows")
        matching = _dict(self.side.records.get(host, {}).get("matching"))
        judged = _dict(matching.get("updates")).get("checked")
        return self.t("act_windows_more" if judged else "act_windows_check")

    def _operating_system(self, host: str, items: list[_Item]) -> list[_Part]:
        titles = (i.finding.title for i in items if i.finding.plugin_id != MATCH_PLUGIN_ID)
        ended = [title.removesuffix(" is end-of-life") for title in titles]
        text = self.t("act_os_advice")
        return [_Part(OPERATING_SYSTEM, host, "move", text, (*items,), about=tuple(ended[:1]))]

    def _ssh(self, host: str, items: list[_Item]) -> list[_Part]:
        by_port: dict[int | None, list[_Item]] = {}
        for item in items:
            by_port.setdefault(item.finding.port, []).append(item)
        parts = []
        for some in by_port.values():
            found = {i.finding.plugin_id for i in some}
            about = [self.t(key) for plugin_id, key in SSH_CHECKS.items() if plugin_id in found]
            text = self.t("act_ssh_advice", what=self._and(about))
            parts.append(_Part(SSH_ALGORITHMS, host, "update", text, (*some,)))
        return parts

    def _and(self, names: Sequence[str]) -> str:
        first = ", ".join(names[:-1])
        return f"{first} {self.t('and')} {names[-1]}" if first else names[-1]

    # The finding's own advice.

    def _check(self, key: str, host: str, items: list[_Item]) -> list[_Part]:
        by_advice: dict[str, list[_Item]] = {}
        # A setting that the network showed and a login read: the login's advice names it.
        read = next((i for i in items if i.finding.plugin_id in SETTINGS_PLUGIN_IDS), None)
        for item in items:
            plugin_id = item.finding.plugin_id
            own = plugin_id in LOGIN_CHECKS  # they have a text of their own, in both languages
            text = self.t(f"act_do_{plugin_id}") if own else (read or item).remediation
            by_advice.setdefault(text or self.t("act_own"), []).append(item)
        return [_Part(key, host, "update", text, (*some,)) for text, some in by_advice.items()]

    # Programs.

    def _program(self, key: Subject, host: str, items: list[_Item], used: bool) -> list[_Part]:
        """``used``: one of its flaws is exploited on some host."""
        listed: dict[str, list[_Item]] = {}  # by version line in Windows' list of programs
        ports: dict[tuple[str, int | None, str], list[_Item]] = {}
        judged = self._judged(host, key.removeprefix(PROGRAM))
        for item in items:
            if (about := program_of(item.finding)) is not None:
                listed.setdefault(about[1], []).append(item)
        for item in items:
            f = item.finding
            if program_of(f) is not None:
                continue
            # A port that shows the version in the list only adds a place: the list's advice
            # follows the version line, and the port's names the lowest version without flaws.
            same = (
                line
                for line, one in judged.items()
                if _dict(_dict(one.get("ports")).get(str(f.port))).get("listed")
            )
            if (line := next(same, None)) in listed and line is not None:
                listed[line].append(item)
            else:
                shown = f.matched.version if f.matched is not None else ""
                ports.setdefault((f.proto, f.port, shown), []).append(item)
        parts: list[_Part] = []
        for line, some in listed.items():
            mine = self._in_the_list(key, host, some, judged.get(line, {}), used)
            # Two SQL Servers on one host: which one is told what.
            named = len(listed) > 1 and bool(line)
            parts += [replace(p, about=(line,)) if named and not p.about else p for p in mine]
        # An end of life on a port says no version: it belongs with what the port shows.
        for place, some in _with_versions(ports).items():
            parts += self._on_a_port(key, host, some, place)
        return parts

    def _judged(self, host: str, key: str) -> dict[str, dict[str, Any]]:
        """What the login's record says of a program, by version line."""
        matching = _dict(self.side.records.get(host, {}).get("matching"))
        ones = map(_dict, _dict(matching.get("programs")).get("judged") or [])
        return {str(one.get("line")): one for one in ones if one.get("program") == key}

    def _in_the_list(
        self, key: Subject, host: str, items: list[_Item], one: dict[str, Any], used: bool
    ) -> list[_Part]:
        program = _BY_KEY.get(key.removeprefix(PROGRAM))
        ended = [i for i in items if i.finding.plugin_id in (PROGRAM_EOL_PLUGIN_ID, EOL_PLUGIN_ID)]
        none = [i for i in items if i.finding.plugin_id == PROGRAM_NO_UPDATE_PLUGIN_ID]
        seen_on_port = [i for i in items if program_of(i.finding) is None and i not in ended]
        fixes = [i for i in items if i not in ended and i not in none and i not in seen_on_port]
        if fixes:
            fixes += seen_on_port
        elif none:
            none += seen_on_port
        else:
            ended += seen_on_port
        if program is not None and program.key in _ENDED_WITH_109 and self._old_windows(host):
            text = self.t("act_last_for_windows")
            return [_Part(key, host, "move", text, (*items,))]
        fix, text = self._fix([i for i in fixes if program_of(i.finding) is not None])
        if program is not None and program.updates_itself and not used and not ended:
            name = f"{program.name} {fix[1]}" if fix and fix[0] == "at_least" else program.name
            return [
                _Part(SELF_UPDATING, host, "update", self.t("act_self"), (*items,), about=(name,))
            ]
        parts = []
        if none:
            parts.append(_Part(key, host, "follow", self._no_update(one), (*none,)))
        way_on = next((w for i in ended if (w := _way_on(i.finding))), "")
        parts += self._fix_and_move(key, host, fixes, ended, fix, text, way_on)
        return parts

    def _fix(self, items: Iterable[_Item]) -> tuple[tuple[str, str] | None, str]:
        """The fix that takes care of the most, and what to say."""
        named = [fix_of(i.finding) for i in items]
        fix = _highest(one for one in named if one[0] not in ("not_named", "own"))
        if fix is None:
            own = any(one[0] == "own" for one in named)  # a scan that kept no version
            return None, self.t("act_own") if own else _sentence(self.t("fix_not_named"))
        text = _sentence(fix_text(self.lang, fix))
        if any(one[0] == "not_named" for one in named):
            text += f" {self.t('act_some_unnamed')}"
        return fix, text

    def _fix_and_move(
        self,
        key: Subject,
        host: str,
        fixes: list[_Item],
        ended: list[_Item],
        fix: tuple[str, str] | None,
        text: str,
        way_on: str,
    ) -> list[_Part]:
        """This week's fix and then the project. One of them when the fix is on a line that
        still gets updates, or when no release of the ended line fixes the flaws."""
        if not ended:
            return [_Part(key, host, "update", text, (*fixes,))] if fixes else []
        move = self._move_on(way_on)
        if not fixes:
            return [_Part(key, host, "move", move, (*ended,))]
        if fix is None or fix[0] == "later_than":
            return [_Part(key, host, "move", move, (*fixes, *ended))]
        if way_on and _reaches(fix[1], way_on):
            return [_Part(key, host, "update", text, (*fixes, *ended))]
        return [
            _Part(key, host, "update", text, (*fixes,)),
            _Part(key, host, "move", move, (*ended,)),
        ]

    def _move_on(self, way_on: str) -> str:
        return (
            self.t("act_move_on", version=way_on) if way_on else _sentence(self.t("fix_supported"))
        )

    def _no_update(self, one: dict[str, Any]) -> str:
        """No release fixes every exploited flaw, but one may fix those that are."""
        used = int(one.get("exploited") or 0) or len(one.get("possible_exploited") or [])
        for there, key in (("advice", "wprog_update"), ("later", "wprog_move_line")):
            release = _dict(one.get(there))
            if used and release.get("exploited") == used:
                return self.t(key, version=release.get("version"))
        return _sentence(self.t("fix_not_released"))

    def _old_windows(self, host: str) -> bool:
        windows = _dict(self.side.records.get(host, {}).get("windows"))
        return windows.get("build") in _OLD_WINDOWS

    def _on_a_port(
        self, key: Subject, host: str, items: list[_Item], place: tuple[str, int | None, str]
    ) -> list[_Part]:
        by = {
            plugin_id: [i for i in items if i.finding.plugin_id == plugin_id]
            for plugin_id in (PRODUCT_PLUGIN_ID, OPENSSH_PLUGIN_ID, EOL_PLUGIN_ID)
        }
        fixes = [i for i in items if i.finding.plugin_id not in by]
        ended, parts = by[EOL_PLUGIN_ID], []
        if unread := by[PRODUCT_PLUGIN_ID]:
            parts.append(_Part(key, host, "find", self.t("act_find_version"), (*unread,)))
        for item in by[OPENSSH_PLUGIN_ID]:
            github = item.finding.remediation.startswith("A server from")
            text = self.t("act_openssh_github") if github else self.t("fix_openssh_windows")
            parts.append(_Part(key, host, "update", _sentence(text), (item,)))
        fix, text = self._fix(fixes)
        example = next((m[1] for i in ended if (m := _EXAMPLE.search(i.finding.remediation))), "")
        cycle = next((m[2] for i in ended if (m := _CYCLE.match(i.finding.title))), "")
        if fix is not None and cycle and fix[0] == "at_least" and _leaves(fix[1], cycle):
            # Which lines still get updates is not known here: only one of them, by name.
            told = self.t("act_line", version=fix[1])
            told += f" {self.t('act_example', line=example)}" if example else ""
            return [*parts, _Part(key, host, "update", told, (*fixes, *ended))]
        moved = self._fix_and_move(key, host, fixes, ended, fix, text, "")
        if example and ended:
            also = f" {self.t('act_example', line=example)}"
            moved = [replace(p, advice=p.advice + also) if p.kind == "move" else p for p in moved]
        return [*parts, *moved]


def _with_versions(
    ports: dict[tuple[str, int | None, str], list[_Item]],
) -> dict[tuple[str, int | None, str], list[_Item]]:
    """What names no version stands with the first version that the same port shows."""
    out = {place: list(items) for place, items in ports.items()}
    for (proto, port, version), items in ports.items():
        if version:
            continue
        shown = next((p for p in ports if p[:2] == (proto, port) and p[2]), None)
        if shown is not None:
            out[shown] += items
            del out[proto, port, version]
    return out


def _package(item: _Item) -> str:
    title = item.finding.title
    if (name := finding_package(title)) is not None:
        return name
    # "Exploited, no update yet: linux (installed 6.1.94-1)"
    return title.partition(": ")[2].partition(" (")[0]


def _only_the_kernel(packages: list[_Item], reboot: Finding, kernel: str, fmt: object) -> bool:
    """Whether the restart is all that is left: every other package finding is about the kernel
    that runs, and fixed in the one that is installed. Sussus judges the kernel that runs, so
    its finding stays until the restart."""
    installed = _KERNEL_INSTALLED.match(reboot.title)
    if installed is None or fmt not in ("dpkg", "rpm", "apk"):
        return not packages
    known: PackageFormat = fmt
    for item in packages:
        fixed = _FIXED_IN.search(item.finding.title)
        if fixed is None or not kernel or _package(item) != kernel:
            return False
        try:
            if compare_packages(known, fixed[1], installed[1]) > 0:
                return False
        except BadVersion:
            return False
    return True


def _way_on(f: Finding) -> str:
    """ "21": the version line that an end-of-life finding of matching/program_findings.py
    names, without the program's name."""
    found = _WAY_ON.match(f.remediation)
    if found is None:
        return ""
    about = program_of(f)
    program = _BY_KEY.get(about[0]) if about is not None else None
    words = found[1]
    return words.removeprefix(f"{program.name} ") if program is not None else words


def _first_version(value: str) -> str:
    """ "16.0.4335.5" of "16.0.4335.5 (KB5133578)", "17.14.8" of "17.14.8 or 17.12.20"."""
    return value.partition(" ")[0]


def _reaches(fix: str, line: str) -> bool:
    """Whether a release is on a version line, or on a later one."""
    number = _NUMBERS.search(line)
    return number is not None and compare(_first_version(fix), number[0]) in (0, 1)


def _leaves(version: str, cycle: str) -> bool:
    """Whether a release is on a later line than the one that ended. A cycle with a name
    ("lts") does not tell."""
    old, new = cycle.split("."), version.split(".")
    if not all(part.isdecimal() for part in old) or new[: len(old)] == old:
        return False
    return compare(version, cycle) == 1


def _highest(fixes: Iterable[tuple[str, str]]) -> tuple[str, str] | None:
    """The fix that asks for most. "Later than 2.4" asks for more than "at least 2.4"."""
    best: tuple[str, str] | None = None
    for fix in fixes:
        if best is None:
            best = fix
            continue
        order = compare(_first_version(fix[1]), _first_version(best[1]))
        if order == 1 or (order == 0 and fix[0] == "later_than"):
            best = fix
    return best


def _after_the_scan(one: Found) -> Finding | None:
    """What ``sussus watch`` found, as it counts in the list; None: it is only told of.

    Left out: updates that came out after the login, what has probably updated itself, and what
    a newer scan did not see any more. The day after Patch Tuesday the list would say "update
    everything". An exploited flaw in what updates itself is worth a look, though. The flaws
    that count decide the mark."""
    passed = {Doubt.LATER_UPDATE, Doubt.SELF_UPDATING, Doubt.NOT_SEEN}
    doubts = {told.item.doubt for told in one.told}
    if any(told.item.doubt not in passed for told in one.told):
        if Doubt.LATER_UPDATE not in doubts:
            return one.finding
        severity, kev = one.sure or (Severity.UNRATED, False)
        return one.finding.model_copy(update={"severity": severity, "kev": kev})
    exploited = any(
        told.item.doubt is Doubt.SELF_UPDATING and told.item.step is Step.EXPLOITED
        for told in one.told
    )
    if not exploited:
        return None
    return one.finding.model_copy(update={"confidence": Confidence.POSSIBLE})


# -- from parts to rows ---------------------------------------------------------------------


def _merged(parts: Iterable[_Part]) -> list[_Part]:
    """One part for all that a host is told in the same words: two web applications, or the
    browsers that update themselves. Its mark is then that of all of them."""
    out: dict[tuple[object, ...], _Part] = {}
    for part in parts:
        same = (part.key, part.host, part.kind, part.advice, part.command, part.notes)
        kept = out.get(same)
        if kept is None:
            out[same] = part
        else:
            items = sorted((*kept.items, *part.items), key=lambda i: i.rank)
            about = tuple(sorted({*kept.about, *part.about}, key=_by_number))
            out[same] = replace(kept, items=tuple(items), about=about)
    return list(out.values())


def _by_number(text: str) -> tuple[tuple[int, str], ...]:
    """ "3.9" before "3.11", "Google Chrome" before "Mozilla Firefox"."""
    return tuple(
        (int(part), "") if part.isdecimal() else (-1, part) for part in _DIGITS.split(text)
    )


def _by_address(part: _Part) -> tuple[int, int, str]:
    try:
        address = ip_address(part.host)
    except ValueError:
        return 0, 0, part.host
    return address.version, int(address), ""


def _places(part: _Part) -> tuple[Place, ...]:
    """Each place once, with its most urgent finding: the first of its own. What a login
    read, and what is done to the whole host, has the host as its place."""
    by_place: dict[tuple[str, int | None, str], list[_Item]] = {}
    for item in part.items:
        f = item.finding
        where = ("", None, f.web_target) if f.web_target else (f.proto, f.port, "")
        if part.key in _WHOLE_HOST or f.via.startswith("ssh:"):
            where = ("", None, "")
        by_place.setdefault(where, []).append(item)
    alone, places = len(by_place) == 1, []
    for (proto, port, web_target), some in by_place.items():
        f = some[0].finding
        named = {i.finding.only_at for i in some}
        label = part.host
        if not alone and proto + web_target:
            label = _place_label(f) + (named.pop() if len(named) == 1 else "")
        later = [i for i in some if i.found is not None]
        places.append(
            Place(
                label=label,
                port=port,
                proto=proto,
                web_target=web_target,
                finding_ids=tuple(i.finding.id for i in some if i.found is None),
                later_ids=tuple(i.finding.id for i in later),
                found=max((i.found for i in later if i.found is not None), default=None),
            )
        )
    return tuple(places)


type _GroupKey = tuple[Kind, Mark, str, str, tuple[str, ...]]


def _rank(parts: Iterable[_Part]) -> tuple[tuple[float, int], int]:
    """First by the most urgent finding, then by the number of hosts."""
    some = list(parts)
    return min(p.rank for p in some), -len({p.host for p in some})


def build_actions(report: ReportData) -> ActionList:
    builder = _Builder(report)
    by_subject: dict[Subject, dict[str, list[_Item]]] = {}
    seen, asked = [], []
    where = {item.finding.id: item for item in report.findings}
    for item in builder.items():
        subject = builder.side.subject(item.finding)
        if subject == SEEN:
            seen.append(where[item.finding.id])
        elif subject == QUESTION:
            asked.append(item)
        else:
            by_subject.setdefault(subject, {}).setdefault(item.finding.host, []).append(item)
    for hosts in by_subject.values():
        for items in hosts.values():
            items.sort(key=lambda i: i.rank)  # what was found after the scan is among them
    earlier = _Earlier(report, builder)
    rows: dict[str, dict[_GroupKey, list[_Part]]] = {}
    for part in _merged(builder.parts(by_subject)):
        group = (part.kind, part.mark, part.advice, part.command, part.notes)
        rows.setdefault(part.key, {}).setdefault(group, []).append(part)

    def place(row: tuple[str, dict[_GroupKey, list[_Part]]]) -> tuple[object, ...]:
        # Those that update themselves come last: else Chrome is near the top every month.
        key, groups = row
        return key == SELF_UPDATING, _rank(p for some in groups.values() for p in some), key

    actions = []
    for key, by_group in sorted(rows.items(), key=place):
        # A host's fix stands before its project.
        ordered = sorted(by_group.items(), key=lambda g: (g[0][0] == "move", _rank(g[1])))
        items = [i for _, parts in ordered for p in parts for i in p.items]
        name = _name(builder, key, items, {kind for (kind, *_), _ in ordered})
        groups = []
        for (kind, (severity, exploited, check_first), advice, command, notes), parts in ordered:
            told = [_host_row(earlier, builder.side, p) for p in sorted(parts, key=_by_address)]
            mark = (severity, exploited, check_first)
            groups.append(Group(kind, advice, command, notes, *mark, tuple(told)))
        actions.append(Action(key, name, tuple(groups)))
    return ActionList(
        tuple(actions),
        _questions(asked),
        tuple(seen),
        earlier.done(),
        builder.later,
        builder.later_only,
    )


def _host_row(earlier: _Earlier, side: _Side, part: _Part) -> HostRow:
    host = side.hosts.get(part.host)
    names = [name for i in part.items if (name := i.finding.hostname)]
    return HostRow(
        host=part.host,
        hostname=names[0] if names else next(iter(host.hostnames if host else ()), ""),
        about=", ".join(part.about),
        state=earlier.state(part),
        places=_places(part),
    )


def _questions(items: list[_Item]) -> tuple[Question, ...]:
    by_name: dict[tuple[str, str], list[Finding]] = {}
    for item in items:
        by_name.setdefault((item.finding.plugin_id, item.name), []).append(item.finding)
    return tuple(
        Question(
            plugin_id,
            name,
            tuple(
                Place(_place_label(f) + f.only_at, f.port, f.proto, f.web_target, (f.id,))
                for f in findings
            ),
        )
        for (plugin_id, name), findings in by_name.items()
    )


def _name(builder: _Builder, key: Subject, items: Sequence[_Item], kinds: Iterable[Kind]) -> str:
    if key in _FIXED_NAMES:
        return builder.t(_FIXED_NAMES[key])
    if key.startswith(CHECK):
        plugin_id = key.removeprefix(CHECK)
        if plugin_id in LOGIN_CHECKS:
            return builder.t(f"act_name_{plugin_id}")
        # Two checks of one weakness share a row, which has the name of the one in its key.
        own = next((i.name for i in items if i.finding.plugin_id == plugin_id), items[0].name)
        return builder.report.check_names.get(plugin_id, own)
    some = set(kinds)
    how = next((kind for kind in ("update", "find", "move") if kind in some), "follow")
    return builder.t(f"act_{how}", name=_program_name(builder, key, items))


def _program_name(builder: _Builder, key: Subject, items: Sequence[_Item]) -> str:
    if key == OPENSSH_WINDOWS:
        return "OpenSSH for Windows"
    if (program := _BY_KEY.get(key.removeprefix(PROGRAM))) is not None:
        return program.name
    findings = [i.finding for i in items]
    if named := next((f.matched.name for f in findings if f.matched is not None), ""):
        return named
    if ended := next((m for f in findings if (m := _CYCLE.match(f.title))), None):
        return ended[1]
    if any(f.component for f in findings):
        title = findings[0].title  # "Grafana recognised"
        return title.partition(" recognised")[0]
    return builder.t("act_service", where=_place_label(findings[0]))


# -- compared with an earlier scan ------------------------------------------------------------

# Why ``diff`` closed a finding: those that mean that it was put right.
FIXED: Final = frozenset(
    {
        "check_ran",
        "port_closed",
        "login_required",
        "login_showed_fix",
        "program_updated",
        "updated_out_of_support",
        "program_not_listed",
        "part_not_listed",
        "line_not_listed",
        "setting_not_set",
    }
)


class _Earlier:
    """What the earlier scan asked for, when the report compares with one: by subject and host."""

    def __init__(self, report: ReportData, builder: _Builder) -> None:
        self._builder = builder
        self._side: _Side | None = None
        self._asked: dict[Subject, dict[str, list[DiffEntry]]] = {}
        diff, baseline = report.diff, report.baseline
        if diff is None or baseline is None:
            return
        entries = [(e.previous or e.finding, e) for e in diff.entries if e.change is not Change.NEW]
        entries += [(e.previous, e) for e in diff.of(Change.NEW) if e.previous is not None]
        self._side = _Side(
            baseline.hosts,
            baseline.ssh_hosts,
            baseline.components,
            [f for f, _ in entries],
            report.program_checks,
        )
        for f, entry in entries:
            if (subject := self._side.subject(f)) not in (SEEN, QUESTION):
                self._asked.setdefault(subject, {}).setdefault(f.host, []).append(entry)

    def state(self, part: _Part) -> State:
        """Whether the action is new on a host: the earlier scan looked at it, and had nothing
        for this action there."""
        if self._side is None:
            return ""
        if part.host not in self._side.hosts:
            return "first_scan"
        now = {self._builder.side.subject(i.finding) for i in part.items}
        if any(part.host in self._asked.get(subject, {}) for subject in now):
            return ""
        by_login = all(i.finding.via.startswith("ssh:") for i in part.items)
        if by_login and not self._side.logged_in(part.host):
            return "first_login"
        return "new"

    def done(self) -> tuple[Done, ...]:
        """The hosts where nothing is left of an action, and ``diff`` says that it was put
        right. A host that was down, or that the data now says something else of, is not one."""
        side, still = self._builder.side, set()
        for item in self._builder.report.all_findings():  # a decision does not put it right
            still.add((side.subject(item.finding), item.finding.host))
        out = []
        for subject, hosts in self._asked.items():
            put_right = tuple(
                host
                for host, entries in hosts.items()
                if (subject, host) not in still
                and all(e.change is Change.CLOSED for e in entries)
                and any(e.reason in FIXED for e in entries)
            )
            if put_right:
                items = [
                    _Item(e.finding, self._title(e.finding), "")
                    for host in put_right
                    for e in hosts[host]
                ]
                name = _name(self._builder, subject, items, ("update",))
                out.append(Done(subject, name, put_right, len(hosts)))
        return tuple(sorted(out, key=lambda d: (d.key.startswith(CHECK), -len(d.hosts), d.name)))

    def _title(self, f: Finding) -> str:
        return self._builder.report.check_names.get(f.plugin_id, f.title)


# -- for the files -----------------------------------------------------------------------------


def finding_ids(action: Action) -> tuple[str, ...]:
    """The scan's own findings that the action takes care of."""
    return tuple(i for group in action.groups for row in group.hosts for i in row.finding_ids)


def actions_record(actions: ActionList) -> dict[str, Any]:
    """JSON-native form."""
    return {
        "actions": [
            {
                "key": action.key,
                "name": action.name,
                "groups": [
                    {
                        "kind": group.kind,
                        "advice": group.advice,
                        "command": group.command or None,
                        "notes": list(group.notes),
                        "severity": group.severity.value,
                        "exploited": group.exploited,
                        "check_first": group.check_first,
                        "hosts": [_host_record(row) for row in group.hosts],
                    }
                    for group in action.groups
                ],
            }
            for action in actions.actions
        ],
        "questions": [
            {
                "plugin_id": q.plugin_id,
                "name": q.name,
                "places": [_place_record(p) for p in q.places],
            }
            for q in actions.questions
        ],
        "only_seen_finding_ids": [item.finding.id for item in actions.seen],
        "done": [
            {"key": d.key, "name": d.name, "hosts": list(d.hosts), "of_hosts": d.of}
            for d in actions.done
        ],
        "found_after_scan": {"in_actions": actions.later, "only_listed": actions.later_only},
    }


def _host_record(row: HostRow) -> dict[str, Any]:
    return {
        "host": row.host,
        "hostname": row.hostname or None,
        "about": row.about or None,
        "state": row.state or None,
        "places": [_place_record(place) for place in row.places],
    }


def _place_record(place: Place) -> dict[str, Any]:
    return {
        "label": place.label,
        "port": place.port,
        "proto": place.proto or None,
        "web_target": place.web_target or None,
        "finding_ids": list(place.finding_ids),
        "later_finding_ids": list(place.later_ids),
        "found_after_scan": place.found.isoformat() if place.found is not None else None,
    }
