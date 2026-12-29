"""What the installed programs of a logged-in Windows host lack (docs/ssh-windows-programs.md,
sections 2 and 6).

* ``windows-program-outdated``: a later release fixes known flaws of the installed one. One
  finding per program and version line, not one per flaw: an old Chrome has thousands.
* ``windows-program-no-update``: an exploited flaw of the newest release of the line. No
  release fixes it, or only one of a later line.
* ``windows-program-eol``: the version line is out of support.

A program that is the newest release of a supported line is never "outdated". What the data
does not settle is counted and is no finding.

What was judged is written down in the host's record, ``matching.programs``, for the report,
the diff and the notices, which do not read the database:

* ``checked``: whether the programs were compared at all, and ``reason`` when not: ``not_read``
  (neither list was read whole), ``no_data`` (no NVD data) or ``old_data`` (read by an older
  Sussus);
* ``unread``: the lists that were not read whole, with the reason ("64" and "32");
* ``cvelist``, ``eol``: whether the database had that source;
* ``exploited``: how many of the findings' flaws are exploited, None without CISA's catalogue;
* ``judged``: one item per program and version line (``_Installation.record``);
* ``not_compared``: programs by name, with ``test_version``, ``not_read``, ``other_generation``,
  ``too_many`` (more versions than Sussus compares) or ``too_high`` (far above all that the data
  knows);
* ``resembling``: programs whose name an entry resembles, in a form that Sussus does not know.

How many entries each list had, and how many of them are unknown, stands in the login's own
part, ``programs`` (``ssh/windows_programs.py``).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sussus.discovery.models import Host
from sussus.findings.models import (
    ComponentSeen,
    Confidence,
    Evidence,
    Finding,
    Reference,
    Severity,
)
from sussus.matching.distro import Rating, rate
from sussus.matching.eol import plain, product_key, versioned_cpes
from sussus.matching.program_advice import Advice, Advisor
from sussus.matching.program_flaws import ProgramData, in_order, load
from sussus.matching.program_verdict import Judged, Why, judge_all
from sussus.matching.versions import compare, release_numbers
from sussus.matching.windows import EOL_SEVERITY_SOURCE
from sussus.matching.windows_programs import PROGRAMS, Installed, Program, at, numbers
from sussus.ssh.inventory import SshHostResult
from sussus.vulndb.db import VulnDb

OUTDATED_PLUGIN_ID = "windows-program-outdated"
NO_UPDATE_PLUGIN_ID = "windows-program-no-update"
EOL_PLUGIN_ID = "windows-program-eol"
PLUGIN_IDS = (OUTDATED_PLUGIN_ID, NO_UPDATE_PLUGIN_ID, EOL_PLUGIN_ID)
PROGRAMS_VIA = "ssh:win-programs"
SOURCES = ("nvd", "cvelist")
# Programs that answer on a port under their own name and version. OpenSSL and Python do so as
# a part of another program, which says nothing of the entry in the list.
SERVERS = frozenset({"jenkins", "mariadb", "mongodb", "mysql", "plex", "postgresql", "tomcat"})
MAX_WORST = 10  # flaws named beside the exploited ones; JSON has them all
_COMPONENT = "installed:"

# Why a flaw is only possible, as the finding says it.
_POSSIBLE = {
    Why.ANOTHER_SYSTEM: "one of the sources ties the flaw to another system than Windows",
    Why.DISAGREE: "NVD and the vendor disagree about this version",
    Why.OTHER_LINES: "the vendor names other version lines and not this one",
    Why.ANOTHER_LINE: "the range ends in another version line and has no start",
    Why.NO_FIX_NAMED: "only a whole version line is named",
    Why.ONLY_THE_TEXT: "only the text of the record covers this version",
    Why.ONLY_ESR: "the fix is named for the ESR lines only",
    Why.NEEDS_MORE: "the flaw needs something that the list does not show",
    Why.DISPUTED: "the flaw is disputed",
    Why.PROCESSOR: "the flaw concerns another kind of processor or build",
    Why.ONE_BUILD: "one build is named, and the list does not show the build",
    Why.ABSENT_PART: "the flaw is in a part that the Windows installer leaves out",
}


def component(installed: Installed) -> str:
    """``Finding.component``: the program and its version line."""
    return f"{_COMPONENT}{installed.program.key}/{installed.line}"


def program_of(finding: Finding) -> tuple[str, str] | None:
    """The program's key and the version line that a finding of this module is about."""
    if finding.plugin_id not in PLUGIN_IDS or not finding.component.startswith(_COMPONENT):
        return None
    key, _, line = finding.component.removeprefix(_COMPONENT).partition("/")
    return key, line


@dataclass(frozen=True, slots=True)
class Judgement:
    """What the data says of one release: the CVEs, exploited ones first, then by EPSS."""

    affected: tuple[str, ...]
    possible: tuple[str, ...]
    not_settled: tuple[str, ...]
    why: Mapping[str, Why]  # of the possible ones
    exploited: frozenset[str]  # of all three
    newest: bool  # the newest release of a supported line
    advice: Advice | None
    # The newest release of a later line, and which of the flaws it does not have, for a
    # release that is not outdated.
    later: tuple[str, frozenset[str]] | None
    changed: str  # the day a source last changed one of the affected or possible ones

    @property
    def sure(self) -> bool:
        return bool(self.affected)

    @property
    def counted(self) -> tuple[str, ...]:
        """The flaws a finding is about: the sure ones, or without any the possible ones."""
        return self.affected or self.possible

    @property
    def in_use(self) -> tuple[str, ...]:
        """Those of them that are used in attacks."""
        return tuple(cve for cve in self.counted if cve in self.exploited)

    @property
    def unfixed(self) -> tuple[str, ...]:
        """The same, and without any the exploited ones that are only possible."""
        return self.in_use or tuple(cve for cve in self.possible if cve in self.exploited)


@dataclass(slots=True)
class ProgramsData:
    """The local copy of what is known of the table's programs, each program read once. Keep
    it for all hosts of a scan."""

    db: VulnDb
    today: str  # the day support is judged by, as an ISO date
    _advisors: dict[str, Advisor] = field(default_factory=dict)
    _judged: dict[tuple[Installed, str], Judgement | None] = field(default_factory=dict)
    _ratings: dict[tuple[str, ...], Rating] = field(default_factory=dict)

    @property
    def missing(self) -> str:
        """Why the programs cannot be compared with this database, "" when they can."""
        if not self.db.sync_state("nvd").last_success:
            return "no_data"
        return "old_data" if set(SOURCES) & set(self.db.outdated_sources()) else ""

    def has(self, source: str) -> bool:
        return bool(self.db.sync_state(source).last_success)

    def advisor(self, program: Program) -> Advisor:
        found = self._advisors.get(program.key)
        if found is None:
            data = load(self.db, program)
            found = self._advisors[program.key] = Advisor(data, self.today)
        return found

    def rating(self, cves: tuple[str, ...]) -> Rating:
        if cves not in self._ratings:
            self._ratings[cves] = rate(self.db, cves)
        return self._ratings[cves]

    def judge(self, installed: Installed, read: str) -> Judgement | None:
        """None: the version is far above all that the data knows. ``read``: the day the list
        was read, by which Chrome's slower channel is told."""
        key = (installed, read if installed.program.key == "chrome" else "")
        if key not in self._judged:
            self._judged[key] = self._judge(installed, read)
        return self._judged[key]

    def _judge(self, installed: Installed, read: str) -> Judgement | None:
        advisor = self.advisor(installed.program)
        found = judge_all(advisor.data, installed, read)
        if not isinstance(found, Judged):
            return None
        newest = advisor.is_newest(installed)
        some = [*found.affected, *found.possible]
        every = [flaw.cve_id for flaw, _ in (*some, *found.not_settled)]
        exploited = frozenset(cve for cve in every if self.db.kev(cve) is not None)
        used = exploited.intersection(flaw.cve_id for flaw, _ in found.affected)
        used = used or exploited.intersection(flaw.cve_id for flaw, _ in found.possible)
        return Judgement(
            affected=self._ranked(flaw.cve_id for flaw, _ in found.affected),
            possible=self._ranked(flaw.cve_id for flaw, _ in found.possible),
            not_settled=self._ranked(flaw.cve_id for flaw, _ in found.not_settled),
            why={flaw.cve_id: v.why for flaw, v in found.possible if v.why is not None},
            exploited=exploited,
            newest=newest,
            advice=advisor.advise(installed) if some else None,
            later=advisor.fixed_later(installed, used) if some else None,
            changed=max((flaw.record.modified[:10] for flaw, _ in some), default=""),
        )

    def _ranked(self, cves: Iterable[str]) -> tuple[str, ...]:
        def rank(cve: str) -> tuple[bool, float, str]:
            epss = self.db.epss(cve)
            return self.db.kev(cve) is None, -(epss[0] if epss is not None else 0.0), cve

        return tuple(sorted(cves, key=rank))


@dataclass(slots=True)
class ProgramMatch:
    """What was said of one host's programs."""

    record: dict[str, Any]
    findings: list[Finding] = field(default_factory=list)


def program_match(
    data: ProgramsData,
    result: SshHostResult,
    now: datetime,
    read: datetime | None = None,
    ports: Iterable[OnPort] = (),
) -> ProgramMatch | None:
    """The findings on a host's installed programs, and what its record keeps. None: the scan
    was not to read the list. ``read``: when the host was logged in to, for a scan that is
    matched long afterwards. ``ports``: what the network saw (:func:`on_ports`)."""
    programs = result.programs
    if programs is None:
        return None
    unread = {name: view.reason for name, view in programs.views.items() if view.reason}
    reason = "not_read" if len(unread) == len(programs.views) else data.missing
    record: dict[str, Any] = {"checked": not reason, "reason": reason, "unread": unread}
    match = ProgramMatch(record)
    if reason:
        return match
    known = programs.whole()
    record |= {
        "cvelist": data.has("cvelist"),
        "eol": data.has("eol"),
        "judged": [],
        "not_compared": dict(known.not_compared),
        "resembling": list(known.resembling),
    }
    day = (read or now).astimezone(UTC).date().isoformat()
    ports = list(ports)
    groups = _groups(known.installed)
    exploited = 0
    for group in groups:
        judgement = data.judge(group[0], day)
        if judgement is None:
            record["not_compared"][group[0].name] = "too_high"
            continue
        seen = _seen_on_ports(group, groups, ports)
        one = _Installation(data, result, group, _views(result, group), judgement, seen, now)
        record["judged"].append(one.record())
        match.findings += one.findings()
        exploited += len(judgement.in_use if one.outdated else judgement.unfixed)
    # As in the records of the updates: None when CISA's catalogue was not there.
    record["exploited"] = exploited if data.has("kev") else None
    return match


@dataclass(frozen=True, slots=True)
class OnPort:
    """A program of the table as the network saw it, with an exact version."""

    program: str  # its key
    port: int
    version: str  # as versions.compare reads it


def on_ports(host: Host, components: Iterable[ComponentSeen]) -> list[OnPort]:
    """The servers of the table that a host's ports name with an exact version. Nmap often
    gives a range, or only the version line: that says nothing against the list."""
    seen = [
        (product_key(cpe).lower(), service.port, plain(cpe.version))
        for service in host.services
        if service.proto == "tcp"
        for cpe in versioned_cpes(service)
    ] + [
        (c.product.lower(), c.port, c.version)
        for c in components
        if c.host == host.address and c.port is not None
    ]
    found = [
        OnPort(program.key, port, number)
        for name, port, version in seen
        for program in PROGRAMS
        if program.key in SERVERS and name in program.names
        if release_numbers(number := program.number(version)) is not None
    ]
    return list(dict.fromkeys(found))


def _seen_on_ports(
    group: Sequence[Installed], groups: Iterable[Sequence[Installed]], ports: Iterable[OnPort]
) -> dict[int, tuple[str, bool]]:
    """The ports that show the group's program: the version there, and whether an entry of the
    list has it. A version of another line in the list says nothing of this one."""
    program, line = group[0].program, group[0].line
    entries = [one for other in groups if other[0].program == program for one in other]
    seen: dict[int, tuple[str, bool]] = {}
    for one in ports:
        if one.program != program.key or len(numbers(one.version)) < len(numbers(group[0].version)):
            continue
        its_line = at(program, one.version).line
        if its_line != line and its_line in {entry.line for entry in entries}:
            continue
        same = any(compare(entry.version, one.version) == 0 for entry in entries)
        seen[one.port] = (one.version, same)
    return seen


def _groups(installed: Iterable[Installed]) -> list[list[Installed]]:
    """The versions of each program and line, the lowest first: that one is judged."""
    groups: dict[tuple[str, str], list[Installed]] = {}
    for one in installed:
        groups.setdefault((one.program.key, one.line), []).append(one)
    ordered = []
    for _, group in sorted(groups.items()):
        order = in_order(one.version for one in group)
        ordered.append(sorted(group, key=lambda one: order.index(one.version)))
    return ordered


def _views(result: SshHostResult, group: Sequence[Installed]) -> list[str]:
    assert result.programs is not None
    return [
        name
        for name, view in result.programs.views.items()
        if any(one in view.known.installed for one in group)
    ]


def _count(n: int, what: str) -> str:
    return f"{n:,} {what}{'' if n == 1 else 's'}"


def _and(items: Sequence[str]) -> str:
    return " and ".join([", ".join(items[:-1]), items[-1]] if len(items) > 1 else items)


@dataclass(slots=True)
class _Installation:
    """One program and version line on one host."""

    data: ProgramsData
    result: SshHostResult
    group: list[Installed]
    views: list[str]  # which of the lists have it
    judged: Judgement
    ports: Mapping[int, tuple[str, bool]]  # the version there, and whether the list has it
    now: datetime

    @property
    def lowest(self) -> Installed:
        return self.group[0]

    @property
    def program(self) -> Program:
        return self.lowest.program

    @property
    def known(self) -> ProgramData:
        return self.data.advisor(self.program).data

    @property
    def shown(self) -> str:
        """ "Python 3.14.1 and 3.14.3"."""
        return f"{self.lowest.name} {_and(list(dict.fromkeys(i.shown for i in self.group)))}"

    # What the record keeps.

    def record(self) -> dict[str, Any]:
        j, advice = self.judged, self.judged.advice
        later = None if self.outdated else j.later
        return {
            "program": self.program.key,
            "name": self.lowest.name,
            "line": self.lowest.line,
            "versions": [i.version for i in self.group],
            "shown": list(dict.fromkeys(i.shown for i in self.group)),
            "views": self.views,
            "newest": j.newest,
            "support": self.support,
            "affected": len(j.affected),
            "possible": len(j.possible),
            "exploited": len(j.in_use),
            "possible_exploited": [cve for cve in j.possible if cve in j.exploited],
            "not_settled": len(j.not_settled),
            "not_settled_exploited": [cve for cve in j.not_settled if cve in j.exploited],
            "outdated": self.outdated,
            "ports": {
                str(port): {"version": self.program.show(version), "listed": same}
                for port, (version, same) in self.ports.items()
            },
            "advice": None
            if advice is None
            else {
                "version": self.program.show(advice.version),
                "later_than": advice.later_than,
                "left": len(advice.left),
                "exploited": len(self._gone_in(advice)),
            },
            "later": None
            if later is None
            else {
                "version": self.program.show(later[0]),
                "without": len(later[1].intersection(j.counted)),
                "exploited": len(later[1].intersection(j.unfixed)),
            },
        }

    @property
    def support(self) -> str:
        """ "ended", "paid" (ended, and the vendor sells longer support), "supported" or
        "unknown"."""
        # The ESR lines of Firefox have dates of their own beside the ordinary versions.
        no_dates = self.program.ends_with_next and not self.lowest.esr
        line = None if no_dates else self.known.line(self.lowest.line)
        if line is None:
            return "unknown"
        if line.over(self.data.today):
            return "ended"
        return "paid" if line.ended(self.data.today) else "supported"

    @property
    def _sources_only(self) -> bool:
        line = self.known.line(self.lowest.line) if self.program.sources_only_at_the_end else None
        return line is not None and line.sources_only(self.data.today)

    def _gone_in(self, advice: Advice) -> frozenset[str]:
        """The exploited flaws of the finding that the advised release is not known to have."""
        if advice.later_than:
            return frozenset()
        return frozenset(self.judged.unfixed) - advice.left - advice.maybe

    # The findings.

    def findings(self) -> list[Finding]:
        found = [self._outdated()] if self.outdated else []
        if not self.outdated and self.judged.unfixed:
            found.append(self._no_update())
        if self.support in ("ended", "paid"):
            found.append(self._end_of_life())
        return found

    @property
    def fixed(self) -> frozenset[str]:
        """The sure flaws that the advised release does not have."""
        advice = self.judged.advice
        return frozenset() if advice is None else frozenset(self.judged.affected) - advice.left

    @property
    def outdated(self) -> bool:
        """Whether a later release helps, or may: when the data names no fixed one, there can
        be one at the vendor."""
        j, advice = self.judged, self.judged.advice
        if advice is None or j.newest or not j.counted:
            return False
        if advice.later_than or self.fixed:
            return True
        return not j.sure and bool(frozenset(j.possible) - advice.left - advice.maybe)

    @property
    def confidence(self) -> Confidence:
        return self._sure_of_entry() if self.judged.sure else Confidence.POSSIBLE

    def _finding(
        self,
        plugin_id: str,
        discriminator: str,
        *,
        title: str,
        confidence: Confidence,
        description: str,
        remediation: str,
        cves: tuple[str, ...] = (),
        severity: Severity | None = None,
        severity_source: str = "",
        references: tuple[Reference, ...] = (),
    ) -> Finding:
        rating = self.data.rating(cves) if cves else Rating()
        return Finding(
            id=Finding.new_id(
                self.result.host,
                "tcp",
                None,
                plugin_id,
                f"{component(self.lowest)}/{discriminator}",
            ),
            host=self.result.host,
            port=None,
            plugin_id=plugin_id,
            via=PROGRAMS_VIA,
            component=component(self.lowest),
            title=title,
            severity=severity or rating.severity,
            severity_source=severity_source or rating.source,
            cvss=rating.cvss,
            cve=cves,
            kev=rating.kev,
            epss=rating.epss,
            confidence=confidence,
            changed=self.judged.changed if cves else "",
            evidence=Evidence(summary=self._evidence()),
            description=description,
            remediation=remediation,
            references=references,
            first_seen=self.now,
            last_seen=self.now,
        )

    def _evidence(self) -> str:
        lists = " and ".join(f"{view}-bit" for view in self.views)
        plural = "s" if len(self.views) > 1 else ""
        text = f"Windows' list of installed programs says {self.shown} ({lists} list{plural})."
        if len(self.group) > 1:
            text += f" {self.lowest.shown} is what was compared."
        for port, (version, same) in sorted(self.ports.items()):
            text += (
                f" Port {port} shows version {self.program.show(version)} too."
                if same
                else f" But port {port} shows {self.lowest.name} {self.program.show(version)},"
                " which is not in the list."
            )
        return text + " Sussus read only the list: it did not open the program."

    def _outdated(self) -> Finding:
        advice = self.judged.advice
        assert advice is not None
        to = self.program.show(advice.version)
        way = f"look for a version later than {to}" if advice.later_than else f"update to {to}"
        # Without a fix that is named, nothing shows that there is a release with it.
        confidence = self.confidence if self.fixed else Confidence.POSSIBLE
        return self._finding(
            OUTDATED_PLUGIN_ID,
            ",".join(sorted(self.judged.in_use)),
            title=f"{self.shown}: {self._flaws()} ({way})",
            confidence=confidence,
            description=f"{self._named()} {self._reservations()}",
            remediation=self._update(advice, to),
            cves=self.judged.counted,
        )

    def _no_update(self) -> Finding:
        some, advice, name = self.judged.unfixed, self.judged.advice, self.lowest.name
        sure = set(self.judged.affected).issuperset(some)
        used = f"{_and(some[:MAX_WORST])} {'is' if len(some) == 1 else 'are'} used in attacks"
        kind = "newest release" if self.judged.newest else "newest release that Sussus knows"
        of = f" of {name} {self.lowest.line}" if self.lowest.line else ""
        about = f"{name} {self.lowest.shown} is the {kind}{of}, and {used} (CISA KEV)."
        to, fixed = self.judged.later or ("", frozenset())
        way = "move to that line"
        if advice is not None:  # a later release, without a fix for the sure flaws
            has = "has" if sure else "may have"
            later = f"{name} {self.program.show(advice.version)}"
            about = f"{used} (CISA KEV)."
            if gone := self._gone_in(advice):
                to, fixed, way = advice.version, gone, "update to it"
            else:
                about += (
                    f" The later release {later} {has} {'it' if len(some) == 1 else 'them'} too."
                )
        fixed_there = [cve for cve in some if cve in fixed]
        without, moving = "without a released fix", ""
        if fixed_there:  # the data can mean that the later line never had it
            without = "without a fix in its version line"
            if way == "update to it":
                without = f"(update to {self.program.show(to)})"
            to = f"{name} {self.program.show(to)}"
            moving = f"{to} does not have {_and(fixed_there[:MAX_WORST])}: {way}. "
        return self._finding(
            NO_UPDATE_PLUGIN_ID,
            ",".join(sorted(some)),
            title=f"{self.shown}: {_count(len(some), 'exploited flaw')} {without}",
            confidence=self.confidence if sure else Confidence.POSSIBLE,
            description=(
                f"{about}"
                f"{'' if sure else f' Not sure, because {self._whys(some)}.'}"
                f" {self._reservations()}"
            ),
            remediation=(
                f"{moving}Until then, limit who and what can reach the program."
                if len(fixed_there) == len(some)
                else f"{moving}Look for the vendor's advice on the flaw. Until there is a fix,"
                " limit who and what can reach the program, or remove it."
            ),
            cves=some,
        )

    def _end_of_life(self) -> Finding:
        line = self.known.line(self.lowest.line)
        assert line is not None
        release, paid = line.release, self.support == "paid"
        what = f"{self.lowest.name} {release.name}"
        description = (
            f"endoflife.date lists {what} as out of support since {release.eol_from}. Flaws that"
            " are found after that are not fixed in it, and the vendor may not say whether it has"
            " them."
        )
        if paid:
            description += (
                f" The vendor sells longer support until {release.eoes_from}. Sussus cannot see"
                " whether this host has it."
            )
        way_on = self.data.advisor(self.program).way_on(self.lowest)
        return self._finding(
            EOL_PLUGIN_ID,
            "",
            title=f"{self.shown} is out of support",
            confidence=Confidence.POSSIBLE if paid else self._sure_of_entry(),
            description=description,
            remediation=(
                f"Upgrade to {self.lowest.name} {way_on} or later, or remove the program."
                if way_on
                else "Upgrade to a version that is supported, or remove the program."
            ),
            severity=Severity.HIGH,
            severity_source=EOL_SEVERITY_SOURCE,
            references=self._references(),
        )

    def _sure_of_entry(self) -> Confidence:
        """The network may show another version than the list does."""
        contradicted = any(not same for _, same in self.ports.values())
        stale = self.program.entry_can_stay or contradicted
        return Confidence.POSSIBLE if stale else Confidence.PROBABLE

    def _references(self) -> tuple[Reference, ...]:
        product = self.data.db.eol_product(self.program.eol)
        if product is None or not product.link.startswith("https://"):
            return ()
        return (Reference(url=product.link, title=f"endoflife.date: {product.label}"),)

    # The texts.

    def _flaws(self) -> str:
        """ "7 known flaws, 3 of them exploited"."""
        j = self.judged
        kind = "known flaw" if j.sure else "possible flaw"
        exploited = f", {len(j.in_use)} of them exploited" if j.in_use else ""
        if len(j.in_use) == len(j.counted):
            exploited = ", which is exploited" if len(j.in_use) == 1 else ", all exploited"
        return _count(len(j.counted), kind) + exploited

    def _named(self) -> str:
        """The exploited ones, then the worst of the rest, then how many there are more."""
        j = self.judged
        rest = [cve for cve in j.counted if cve not in j.exploited]
        head = (
            f"{self.lowest.name} {self.lowest.shown} has {self._flaws()}"
            if j.sure
            else f"{self.lowest.name} {self.lowest.shown} may have {_count(len(j.counted), 'flaw')}"
        )
        if j.in_use:
            text = f"{head}. Used in attacks (CISA KEV): {', '.join(j.in_use)}."
            if rest:
                text += f" {self._worst(rest, ' of the others') or 'The others: '}"
        else:
            text = f"{head}. {worst}" if (worst := self._worst(rest)) else f"{head}: "
        if rest:
            text += f"{', '.join(rest[:MAX_WORST])}"
            text += f" and {more:,} more." if (more := len(rest) - MAX_WORST) > 0 else "."
        if not self.data.has("kev"):
            text += " CISA's catalogue of exploited flaws was not in the database."
        if not j.sure:
            text += f" Not sure, because {self._whys()}."
        elif j.possible:
            text += (
                f" {_count(len(j.possible), 'more flaw')}"
                f" {'is' if len(j.possible) == 1 else 'are'} possible and not sure: {self._whys()}."
                f"{self._attacked(j.possible)}"
            )
        if j.not_settled:
            text += (
                f" For {_count(len(j.not_settled), 'more flaw')} the data does not say whether"
                f" {self.lowest.shown} has {'it' if len(j.not_settled) == 1 else 'them'}."
                f"{self._attacked(j.not_settled)}"
            )
        return text

    def _worst(self, cves: Sequence[str], of: str = "") -> str:
        few = len(cves) <= MAX_WORST
        return "" if few else f"The worst{of}, by the chance that they will be used: "

    def _attacked(self, cves: Iterable[str]) -> str:
        some = [cve for cve in cves if cve in self.judged.exploited]
        return f" Used in attacks: {', '.join(some)}." if some else ""

    def _whys(self, cves: Iterable[str] = ()) -> str:
        """The reasons for the possible ones, the most common first."""
        some = cves or self.judged.possible
        why = [self.judged.why[cve] for cve in some if cve in self.judged.why]
        most = sorted(dict.fromkeys(why), key=lambda one: (-why.count(one), one))
        return "; ".join(
            f"{_POSSIBLE[one]}" + (f" ({why.count(one)})" if len(most) > 1 else "") for one in most
        )

    def _reservations(self) -> str:
        text = "Whether a flaw can be used on this host was not tested."
        if self.program.entry_can_stay:
            return text + (
                f" {self.program.name} can be updated without a change in the list, so this may be"
                " an old number. Check the version in the program itself."
            )
        return text + (
            " An entry can stay behind after a program was removed or updated some other way."
            " Check the version in the program itself."
        )

    def _update(self, advice: Advice, to: str) -> str:
        name = self.lowest.name
        left = _count(len(advice.left), "known flaw")
        if advice.later_than:
            text = f"Look at the vendor for a version of {name} later than {to}. The data names"
            text += f" no fixed version for {left if self.fixed else 'the flaws'}."
        else:
            text = f"Update {name} to {to}."
        if advice.left and not advice.later_than:
            release = at(self.program, advice.version)
            of = f" of {name} {release.line}" if self.known.line(release.line) else ""
            text += (
                f" It is the newest release{of or ' that Sussus knows'}, and {left}"
                f" {'is' if len(advice.left) == 1 else 'are'} left in it."
            )
            later = self.data.advisor(self.program).fixed_later(release)
            if later and (gone := later[1] & advice.left):
                some = "them" if gone == advice.left else f"{len(gone)} of them"
                text += f" {name} {self.program.show(later[0])} does not have {some}."
        if self.support != "ended" and self._sources_only and not advice.later_than:
            text += (
                f" {name} {self.lowest.line} still gets fixes, but no more installers for Windows."
            )
        if self.program.updates_itself:
            text += " The program can update itself: find out why it has not."
        return text + " If the program is gone, remove the entry from the list."
