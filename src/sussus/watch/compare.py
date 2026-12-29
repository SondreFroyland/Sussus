"""What is new for the hosts of an engagement since it was scanned (docs/new-cves.md).

``compare`` reads the store and the local vulnerability database, and writes nothing;
``keep`` writes what was told, so that it is not told again.

Per host, every finished scan of the last ``MAX_AGE`` is matched again with the data of
now, oldest first. What an older scan has and the next one lacks is judged by the rules of
``diff`` (``report/diff.py``): closed is dropped, "not re-tested" is kept with its date,
unless the newer scan tells it in another finding. A vulnerability is news when no scan and
no earlier comparison told about it, or told about it at a lower step (``steps.py``).
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence, Set
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun, Confidence, Finding, Severity
from sussus.matching.distro import OS_EOL_PLUGIN_ID, REBOOT_PLUGIN_ID
from sussus.matching.eol import PLUGIN_ID as EOL_PLUGIN_ID
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.matching.matcher import PRODUCT_PLUGIN_ID
from sussus.matching.program_findings import PLUGIN_IDS as PROGRAM_PLUGIN_IDS
from sussus.matching.program_findings import sources_of
from sussus.matching.stored import (
    MATCHED_PLUGIN_IDS,
    WINDOWS_LOGIN,
    Memo,
    derive,
    fingerprint,
    listed_versions,
    match_components,
)
from sussus.matching.windows import EOL_PLUGIN_ID as WINDOWS_EOL_PLUGIN_ID
from sussus.matching.windows import KEV_OTHER_PLUGIN_ID
from sussus.matching.windows import KEV_PLUGIN_ID as WINDOWS_KEV_PLUGIN_ID
from sussus.matching.windows_gaps import not_read_since, whole_login, with_lists
from sussus.matching.windows_host import finding_build
from sussus.matching.windows_missing import (
    DOTNET_PLUGIN_ID,
    HostUpdates,
    answer_guesses,
)
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.matching.windows_openssh import openssh_runs
from sussus.recognition.products import shown_by
from sussus.report.diff import (
    CVE_SOURCES,
    HOST_KEY_RESULTS,
    Change,
    DiffEntry,
    ScanSnapshot,
    answered_at,
    certainly_probed,
    diff_scans,
    held_back,
    port_it_moved_to,
    unchanged_since,
)
from sussus.scan.plan import PlanError, parse_ports
from sussus.store.db import EngagementStore, StepsRecord, TriageRecord, decision_on
from sussus.vulndb.db import VulnDb
from sussus.vulndb.sync import DISTRIBUTIONS, stale_sources
from sussus.watch.steps import (
    END_OF_LIFE,
    FROM_PACKAGES,
    PROGRAM_FLAWS,
    WINDOWS_UPDATES,
    Doubt,
    HostFacts,
    Item,
    Judge,
    Step,
    Stored,
    as_steps,
    from_steps,
    is_openssh_server,
    thing,
)

MAX_AGE = timedelta(days=90)
_BY_LOGIN = FROM_PACKAGES | {OS_EOL_PLUGIN_ID, REBOOT_PLUGIN_ID}
# The installed programs too: some of them are Microsoft's own.
_FROM_MICROSOFT = (
    WINDOWS_UPDATES | {OPENSSH_PLUGIN_ID, WINDOWS_EOL_PLUGIN_ID} | frozenset(PROGRAM_PLUGIN_IDS)
)
type _Stage = Literal["services", "checks", "login"]
_STAGES: tuple[_Stage, ...] = ("services", "checks", "login")
# Why something is told (``finding_steps.why``). The first two are a scan's own rows.
SCAN = "scan"
DECIDED = "decided"  # as the scan saw it, but the host's package list says more
FIRST = "first"  # the scan was made without a database: nothing to compare with
READS_MORE = "reads_more"  # not new to the data of last time: Sussus itself reads more
END = "end_of_life"
UPDATE = "update"  # one that names no CVE
NEW, EXPLOITED, RATED = "new", "exploited", "rated"  # the last two: at a lower step before


@dataclass(frozen=True, slots=True)
class Told:
    """One vulnerability of a finding that was not known when the host was scanned."""

    item: Item
    why: str
    at: datetime  # when it was first told at this step ...
    found: datetime  # ... and at all, after the scan
    new: bool  # not told by an earlier comparison
    in_kev_since: date | None = None

    @property
    def reads_more(self) -> bool:
        return self.why == READS_MORE

    @property
    def urgent(self) -> bool:
        """Worth a desktop notice."""
        step = self.item.step
        return self.new and (
            step is Step.EXPLOITED or (step is Step.SERIOUS and not self.reads_more)
        )


@dataclass(frozen=True, slots=True)
class Found:
    """A finding with vulnerabilities that came after the scan, worst first."""

    finding: Finding
    scan_id: str
    read: datetime  # when the scan read the host
    told: tuple[Told, ...]
    # For a finding with updates that came after the login (``Doubt.LATER_UPDATE``): the
    # severity without those, and whether anything else in it is in KEV.
    sure: tuple[Severity, bool] | None = None

    @property
    def new(self) -> tuple[Told, ...]:
        return tuple(one for one in self.told if one.new)

    @property
    def step(self) -> Step:
        return max(one.item.step for one in self.told)


@dataclass(slots=True)
class Comparison:
    engagement_id: str
    at: datetime
    sources: dict[str, str]  # source -> its last sync
    outdated: list[str] = field(default_factory=list)  # sources an older Sussus read
    readers: dict[str, str] = field(default_factory=dict)  # and by which reader each was read
    found: list[Found] = field(default_factory=list)
    # What scans made without a database had already: told as a number, by scan.
    first: dict[str, list[Found]] = field(default_factory=dict)
    accepted: list[Found] = field(default_factory=list)  # held back: a report shows them
    # False positives: not shown, but their checks have answered (``report/since.py``).
    dismissed: list[Found] = field(default_factory=list)
    scans: dict[str, tuple[datetime, int]] = field(default_factory=dict)  # used: start, hosts
    unfinished: dict[str, datetime] = field(default_factory=dict)  # newer than those used
    too_old: dict[str, datetime] = field(default_factory=dict)  # host -> last seen
    silenced: int = 0  # findings that a triage decision holds back
    versions_unread: int = 0
    unrecognised: int = 0
    stale: list[str] = field(default_factory=list)  # sources that were fetched once, and are old
    never_synced: list[str] = field(default_factory=list)
    # Sources the database had before and has not now: what they said is not gone.
    missing: list[str] = field(default_factory=list)
    had: list[str] = field(default_factory=list)  # every source it ever had
    gone: list[tuple[str, str]] = field(default_factory=list)  # (scan, finding)
    hosts: int = 0
    # What the host's package list decides, by scan and finding: no news, later either.
    decided: dict[tuple[str, str], list[Item]] = field(default_factory=dict)
    # What was told about the data of older scans, which are left out one day: by the scan
    # that has the finding now, why and when; then finding -> step -> CVEs.
    carried: dict[tuple[str, str, str], dict[str, dict[str, set[str]]]] = field(
        default_factory=dict
    )
    unwritten: str = ""  # why the notice could not be written: told again next time

    @property
    def news(self) -> list[Found]:
        return [replace(one, told=one.new) for one in self.found if one.new]


@dataclass(frozen=True, slots=True)
class Read:
    """When a scan read a host. A resumed scan can end after a newer one: each kind of finding
    has the time of the stage it comes from."""

    services: datetime
    checks: datetime
    login: datetime

    def by(self, stage: _Stage) -> datetime:
        return {"services": self.services, "checks": self.checks, "login": self.login}[stage]

    @property
    def last(self) -> datetime:
        return max(self.services, self.checks, self.login)


def _stage(plugin_id: str, via: str) -> _Stage:
    """The stage that read what a finding is made of."""
    if plugin_id in _BY_LOGIN or via.startswith(WINDOWS_LOGIN):
        return "login"
    return "checks" if via or plugin_id not in MATCHED_PLUGIN_IDS else "services"


def _stage_of(finding: Finding) -> _Stage:
    return _stage(finding.plugin_id, finding.via)


@dataclass(slots=True)
class _View:
    """One host as one scan saw it, matched with the data of now."""

    snapshot: ScanSnapshot
    read: Read
    facts: HostFacts
    waits: Set[_Stage]  # read after the scan's findings were computed: left out of it
    info: Mapping[str, Any]  # the scan's own; ``snapshot`` has it without its database
    updates: HostUpdates | None = None  # what a login to Windows told of its updates


@dataclass(slots=True)
class _Held:
    finding: Finding
    view: _View
    # Every scan that saw it since it was last closed, and what it was there (``thing``).
    seen_in: tuple[tuple[str, str], ...]
    not_seen: bool = False  # a newer scan saw something else at the place
    # Windows' lists of programs that showed the version to an earlier login, and that none has
    # read since. A diff of the two newest scans cannot know of them.
    owed: tuple[str, ...] = ()


@dataclass(slots=True)
class _Known:
    """What a scan told, and what was told about its data afterwards, by ``thing``."""

    day: datetime
    kev_day: datetime  # how new the scan's copy of KEV was
    kept: bool  # the scan kept its steps (schema 9)
    matched: bool  # it had a database itself ...
    with_data: bool  # ... or its data was compared before now
    stored: dict[str, Stored]  # as the scan left them
    conditional: set[str] = field(default_factory=set)  # what only held on a condition
    rows: dict[str, list[StepsRecord]] = field(default_factory=dict)
    # With what it was last compared, services and (True) what the checks read. None: nothing.
    compared: dict[bool, _Before | None] = field(default_factory=dict)

    def has(self, what: str) -> bool:
        return what in self.stored or what in self.rows

    def told(self, what: str, cve: str) -> Step:
        steps = (from_steps(row.steps).get(cve, Step.NONE) for row in self.rows.get(what, ()))
        return max(steps, default=Step.NONE)


@dataclass(slots=True)
class _Heard:
    """What was told about one vulnerability of a finding until now."""

    scan: Step = Step.NONE  # by a scan
    since: Step = Step.NONE  # by a comparison, with its reason and time:
    why: str = ""
    at: datetime | None = None
    found: datetime | None = None
    reported: bool = False  # it stood in a scan's report, a Low one too
    exploited: datetime | None = None  # when it was first told as exploited

    def by_scan(self, step: Step, at: datetime) -> None:
        self.scan, self.reported = max(step, self.scan), True
        self._when(step, at)

    def by_watch(self, step: Step, at: datetime, why: str) -> None:
        self.found = min(at, self.found or at)
        if step > self.since:
            self.since, self.why, self.at = step, why, at
        self._when(step, at)

    def beside(self, history: Mapping[str, _Heard], cve: str) -> _Heard:
        """With what was told of the finding as a whole (``steps.told_step``)."""
        named = [one for other, one in history.items() if other]
        if cve:
            return self if named else history.get("", self)
        said = replace(self)
        for one in named:  # without its flaws it is no news once any of them was told
            said.scan = max(said.scan, _most(one.scan))
            if _most(one.since) > said.since:
                said.since, said.why, said.at = _most(one.since), one.why, one.at
        return said

    def _when(self, step: Step, at: datetime) -> None:
        if step is Step.EXPLOITED:
            self.exploited = min(at, self.exploited or at)


def _most(step: Step) -> Step:
    return Step.EXPLOITED if step else Step.NONE


def when(text: str | None) -> datetime | None:
    try:
        moment = datetime.fromisoformat(text or "")
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def compare(
    store: EngagementStore,
    db: VulnDb,
    now: datetime,
    *,
    engagement_id: str,
    triage: Mapping[str, TriageRecord] | None = None,
) -> Comparison:
    old = {text.partition(" ")[0]: text for text in stale_sources(db, now)}
    sources = {s.source: s.last_success for s in db.all_sync_states()}
    out = Comparison(
        engagement_id=engagement_id,
        at=now,
        sources=sources,
        outdated=list(db.outdated_sources()),
        readers=db.readers(),
        stale=[text for name, text in old.items() if sources.get(name)],
        never_synced=[name for name in old if not sources.get(name)],
    )
    decisions = store.active_triage(now.date()) if triage is None else triage
    judge = Judge(db)
    memo: Memo = {}
    last = store.last_watch_run()
    had = {name for name, at in _sources(last).items() if at}
    had |= set(last[1].get("had") or ()) if last is not None else set()
    watched = store.watched_scans()
    known: dict[str, _Known] = {}
    silent: dict[str, datetime] = {}  # addresses a scan asked and got no answer from
    views: dict[str, list[_View]] = {}
    newest: dict[str, datetime] = {}
    waiting: dict[tuple[str, _Stage], list[str]] = {}  # address and stage -> scans
    for scan in store.scans(engagement_id):
        info = store.scan_info(scan.id)
        started = when(scan.started_at) or now
        if "vulndb" not in info:  # its findings were never finished
            out.unfinished[scan.id] = started
            continue
        out.unfinished.clear()
        read = _read_at(store, scan.id, when(scan.finished_at) or started)
        silent |= {
            task.target: started
            for task in store.tasks(scan.id, "done")
            if task.stage == "discovery" and task.target not in read
        }
        # A resumed scan reads on: what it read after its findings were computed waits for the
        # next time they are. What it had read of the same host before is compared.
        late = _late(read, when(info.get("matched_at")))
        for address, stages in late.items():
            out.unfinished[scan.id] = started
            for stage in stages:
                waiting.setdefault((address, stage), []).append(scan.id)
        read = {a: one for a, one in read.items() if "services" not in late.get(a, ())}
        for address, one in read.items():
            newest[address] = max(one.services, newest.get(address, one.services))
        if not late and all(one.services < now - MAX_AGE for one in read.values()):
            continue
        snapshot = ScanSnapshot.from_store(store, scan.id)
        known[scan.id] = _known(store, snapshot, started, scan.id in watched)
        for by_check in (False, True):
            known[scan.id].compared[by_check] = _compared(scan.id, info, last, by_check)
        had |= {name for name, at in _scan_sources(info).items() if at}
        for host in snapshot.hosts:
            if host.address in read and read[host.address].services >= now - MAX_AGE:
                waits = late.get(host.address, frozenset[_Stage]())
                view = _view(db, now, snapshot, host, read[host.address], memo, waits)
                views.setdefault(host.address, []).append(view)
                start, count = out.scans.get(scan.id, (started, 0))
                out.scans[scan.id] = (start, count + 1)
    out.hosts = len(views)
    out.too_old = {
        address: moment
        for address, moment in newest.items()
        if address not in views and silent.get(address, moment) <= moment
        if (address, "services") not in waiting
    }
    out.missing = [name for name in out.never_synced if name in had]
    out.never_synced = [name for name in out.never_synced if name not in had]
    out.stale += [f"{name} (missing: it was there before)" for name in out.missing]
    out.had = sorted(had | {name for name, at in sources.items() if at})
    for address in sorted(views):
        ordered = sorted(views[address], key=lambda view: view.read.services)
        _coverage(out, ordered[-1])
        _share_package_list(ordered)
        _ask_earlier_login(db, ordered)
        held = _fold_by_stage(ordered)
        for it in held.values():  # what those scans told counts all the same
            key, scans = thing(it.finding), waiting.get((address, _stage_of(it.finding)), ())
            told = ((scan_id, key) for scan_id in scans if known[scan_id].has(key))
            it.seen_in = tuple(dict.fromkeys((*it.seen_in, *told)))
        after = {
            one.finding.id for one in held.values() if _tell(out, one, judge, known, decisions)
        }
        _gone(out, store, ordered, held, after)
    out.found.sort(key=_worst_first)
    return out


def _sources(last: tuple[str, dict[str, Any]] | None) -> dict[str, Any]:
    """The sources a comparison had, with their last sync."""
    sources = None if last is None else last[1].get("sources")
    return sources if isinstance(sources, dict) else {}


def _scan_sources(info: Mapping[str, Any]) -> dict[str, Any]:
    states = info.get("vulndb")
    rows = [s for s in states if isinstance(s, dict)] if isinstance(states, list) else []
    return {str(s.get("source")): s.get("last_success") for s in rows}


def _share_package_list(views: list[_View]) -> None:
    """A scan that did not log in has the list of the last one before it that did, else of
    the first one after it. The list decides only about a program in the version it has
    itself (``HostFacts.decided_by_packages``)."""
    ordered = sorted(views, key=lambda view: view.read.login)
    for some in (ordered, ordered[::-1]):
        last: HostFacts | None = None
        for view in some:
            if view.facts.package_list:
                last = view.facts
            elif last is not None:
                view.facts.read_packages_from(last)


def _ask_earlier_login(db: VulnDb, views: Iterable[_View]) -> None:
    """A scan that did not log in to a Windows host, or read less there, makes the guesses from
    the network again. Those that the last login before it had answered are not brought back:
    by the rule for a scheduled scan (``report.diff.held_back``). It also knows less of the
    OpenSSH server, whose flaws go by the release: there the login's finding stands."""
    ordered = sorted(views, key=lambda view: view.read.login)
    guessed = [
        (f.host, build, cve)
        for view in ordered
        for f in view.snapshot.findings
        if f.plugin_id == WINDOWS_KEV_PLUGIN_ID and (build := finding_build(f)) is not None
        for cve in f.cve
    ]
    last: _View | None = None
    servers: dict[tuple[int | None, str], Finding] = {}  # as the last login that could tell
    for number, view in enumerate(ordered):
        known = dict(servers)
        view.snapshot = seen = _with_known_servers(view.snapshot, servers)
        for older in ordered[:number] if servers != known else ():
            if older.read.services > view.read.services:  # this is the login of a resumed scan
                older.snapshot = _with_known_servers(older.snapshot, dict(servers))
        address = seen.hosts[0].address
        if last is not None:
            again = {
                f.id
                for f in seen.findings
                if not f.via.startswith(WINDOWS_LOGIN)
                and f.plugin_id != OPENSSH_PLUGIN_ID  # by ``servers``
                and held_back(f, last.snapshot, seen)
            }
            if any(f.id in again and f.plugin_id in END_OF_LIFE for f in seen.findings):
                view.facts.windows_ended = last.facts.windows_ended
            view.snapshot = replace(seen, findings=[f for f in seen.findings if f.id not in again])
        record = seen.ssh_hosts.get(address) or {}
        if record.get("platform") != "windows" or not record.get("matching"):
            continue
        if view.updates is not None:  # it answers also what only another scan guessed
            told = answer_guesses(db, {address: view.updates}, (), {}, guessed).answered
            answered = told.get(address, {}) | (record["matching"].get("answered") or {})
            record = record | {"matching": record["matching"] | {"answered": answered}}
            view.snapshot = replace(view.snapshot, ssh_hosts={address: record})
        if last is None or whole_login(record):
            last = view
    if last is None:
        return
    for view in ordered[: ordered.index(last)]:
        # The login of a scan that was resumed can come after the checks of a newer one.
        if view.read.checks > last.read.checks:
            guesses = (WINDOWS_KEV_PLUGIN_ID, KEV_OTHER_PLUGIN_ID)
            left = [
                f
                for f in view.snapshot.findings
                if f.plugin_id not in guesses or not held_back(f, last.snapshot, view.snapshot)
            ]
            view.snapshot = replace(view.snapshot, findings=left)


def _with_known_servers(
    seen: ScanSnapshot, servers: dict[tuple[int | None, str], Finding]
) -> ScanSnapshot:
    """``servers``: what the last login that could tell said of each outdated OpenSSH server
    for Windows, by port and title, which has the version. Also that it has no flaws, when the
    login to it showed a build from GitHub. Of a server on another port it says no such thing,
    and nothing when it could not read which Windows this is."""
    record = seen.ssh_hosts.get(seen.hosts[0].address) or {}
    windows = record.get("windows") or {}
    told = {(f.port, f.title): f for f in seen.findings if f.plugin_id == OPENSSH_PLUGIN_ID}
    if record.get("status") in HOST_KEY_RESULTS:  # another machine may have the address
        servers.clear()
        return seen
    if windows.get("build") is not None and windows.get("openssh_packages") is not None:
        for at in servers.keys() - told.keys():
            del servers[at]
        github = not windows["openssh_packages"] and windows.get("packages") is not None
        for (port, title), f in told.items():
            if f.cve or (github and port == record.get("port")):
                servers[port, title] = f
    stands = {told[at].id: one for at, one in servers.items() if at in told}
    if not stands:
        return seen
    return replace(seen, findings=[stands.get(f.id, f) for f in seen.findings])


def _read_at(store: EngagementStore, scan_id: str, fallback: datetime) -> dict[str, Read]:
    """When each host was read."""
    done: dict[tuple[str, str], datetime] = {}
    for task in store.tasks(scan_id, "done"):
        if (moment := when(task.updated_at)) is not None:
            done[task.stage, task.target] = moment
    read = {}
    for host in store.hosts(scan_id):
        services = done.get(("ports", host.address), fallback)
        read[host.address] = Read(
            services,
            checks=done.get(("checks", host.address), services),
            login=done.get(("ssh", host.address), services),
        )
    return read


def _late(read: Mapping[str, Read], done: datetime | None) -> dict[str, frozenset[_Stage]]:
    """The stages of each host that were read after ``done``. The later ones go with the
    port scan: a target is redone as a whole."""
    late: dict[str, frozenset[_Stage]] = {}
    for address, one in read.items():
        stages = frozenset(s for s in _STAGES if done is not None and one.by(s) > done)
        if stages:
            late[address] = frozenset(_STAGES) if "services" in stages else stages
    return late


def _known(
    store: EngagementStore, snapshot: ScanSnapshot, started: datetime, watched: bool
) -> _Known:
    day = when(snapshot.scan.finished_at) or started
    kev = when(_scan_sources(snapshot.info).get("kev"))
    known = _Known(
        day=day,
        kev_day=min(day, kev or day),
        kept="matching" in snapshot.info,
        matched=bool(snapshot.info.get("vulndb")),
        with_data=watched or bool(snapshot.info.get("vulndb")),
        # Four fields of each: a store can hold ninety scans.
        stored={thing(f): Stored(f.cve, f.kev, f.severity, f.epss) for f in snapshot.findings},
    )
    every = _seen(store, snapshot.scan.id, snapshot.findings).values()
    known.conditional = {thing(f) for f in every if _may_not_hold(f)}
    things = _things(every)
    for row in store.steps(snapshot.scan.id):
        known.rows.setdefault(things.get(row.finding_id, row.finding_id), []).append(row)
    return known


def _may_not_hold(finding: Finding) -> bool:
    """Whether the data itself leaves the vulnerability open: it holds on a condition, or may be
    in the installed version of a program."""
    possible = finding.plugin_id in PROGRAM_FLAWS and finding.confidence is Confidence.POSSIBLE
    return bool(finding.condition) or possible


def _seen(store: EngagementStore, scan_id: str, findings: Iterable[Finding]) -> dict[str, Finding]:
    """The findings of a scan and of its comparisons, by id."""
    later = (row.data["finding"] for row in store.watch_findings(scan_id, ended=True))
    return {f.id: f for f in (*(Finding.model_validate(one) for one in later), *findings)}


def _things(every: Iterable[Finding]) -> dict[str, str]:
    """``thing`` by finding id, for the findings of a scan and of its comparisons (``_seen``)
    whose id can change with the data."""
    return {f.id: what for f in every if (what := thing(f)) != f.id}


def _view(
    db: VulnDb,
    now: datetime,
    whole: ScanSnapshot,
    host: Host,
    read: Read,
    memo: Memo,
    waits: Set[_Stage] = frozenset(),
) -> _View:
    address = host.address
    checked = "checks" not in waits
    components = [c for c in whole.components if checked and c.host == address]
    runs = [r for r in whole.check_runs if checked and r.host == address]
    record = whole.ssh_hosts.get(address) if "login" not in waits else None
    seen = [
        f
        for f in whole.findings
        if checked and f.host == address and not f.web_target
        if f.plugin_id not in MATCHED_PLUGIN_IDS
    ]
    # What the scan said of Windows, for data that has less now: then its word stands.
    seen += [
        f
        for f in whole.findings
        if f.host == address
        if f.plugin_id == OPENSSH_PLUGIN_ID
        or (record is not None and f.via.startswith(WINDOWS_LOGIN))
    ]
    derived = derive(
        db,
        now,
        hosts=[host],
        findings=[*seen, *match_components(db, now, [host], components, _ports(whole), memo)],
        components=components,
        runs=runs,
        ssh_records=[] if record is None else [record],
        windows_month=str(whole.info.get("windows_month") or ""),
        read=read.login,
        memo=memo,
    )
    if record is not None and address in derived.ssh:
        record = record | {"matching": derived.ssh[address].record()}
    # Every service was matched just now, whether the scan had a database or not.
    matched = [
        CheckRun(host=address, port=s.port, proto=s.proto, plugin_id=plugin_id, status="ran")
        for s in host.services
        for plugin_id in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID)
    ] + openssh_runs(host)
    # ``diff`` keeps a finding whose source the newer scan's database lacked. Here both scans
    # were matched with the same data.
    of_the_scan = {"vulndb", "component_sources"}
    snapshot = ScanSnapshot(
        scan=whole.scan,
        info={key: value for key, value in whole.info.items() if key not in of_the_scan},
        hosts=[host],
        findings=[*derived.findings, *derived.no_update],
        check_runs=[*(r for r in runs if r.plugin_id not in MATCHED_PLUGIN_IDS), *matched],
        ssh_hosts={} if record is None else {address: record},
        components=components,
        programs=[p for p in whole.programs if checked and p.host == address],
    )
    read = Read(
        read.services,
        checks=read.checks if checked else read.services,
        login=read.login if "login" not in waits else read.services,
    )
    facts = HostFacts.of(
        host, derived, components, listed_versions(db, now, host, components, memo)
    )
    return _View(snapshot, read, facts, waits, whole.info, derived.updates.get(address))


def _ports(snapshot: ScanSnapshot) -> frozenset[int] | None:
    """The port list as ``ScanSession`` hands it to the Windows rules."""
    try:
        spec = parse_ports(str(snapshot.info.get("ports")))
    except PlanError:
        return None
    return frozenset(spec.ports) if spec.top is None else None


def _fold_by_stage(views: list[_View]) -> dict[str, _Held]:
    """What still holds. The scans are taken in the order they read what a finding is made
    of, which can differ between the stages when one of them was resumed."""
    held: dict[str, _Held] = {}
    folded: dict[tuple[int, ...], dict[str, _Held]] = {}
    for stage in _STAGES:
        times = [view.read.by(stage) for view in views]
        order = [views[i] for i in sorted(range(len(views)), key=times.__getitem__)]
        key = tuple(id(view) for view in order)
        if key not in folded:
            folded[key] = _fold(order)
        held |= {i: one for i, one in folded[key].items() if _stage_of(one.finding) == stage}
    return held


def _fold(views: Iterable[_View]) -> dict[str, _Held]:
    held: dict[str, _Held] = {}
    for view in views:
        now = view.snapshot
        seen_before: dict[str, tuple[tuple[str, str], ...]] = {}
        owed: dict[str, tuple[str, ...]] = {}
        left: dict[str, _Held] = {}
        origins: dict[int, list[_Held]] = {}
        for one in held.values():
            origins.setdefault(id(one.view), []).append(one)
        for group in origins.values():
            old = _as_held(group)
            for entry in diff_scans(old, now).entries:
                if entry.change is Change.NOT_RETESTED:
                    if _taken_over(entry, now):
                        continue
                    one = held[entry.finding.id]
                    one.not_seen |= _something_else(one, view)
                    left[entry.finding.id] = one
                elif entry.previous is not None:  # unchanged, perhaps under another id
                    seen = held[entry.previous.id].seen_in
                    seen_before[entry.finding.id] = seen_before.get(entry.finding.id, ()) + seen
                    owed[entry.finding.id] = owed.get(entry.finding.id, ()) + not_read_since(
                        entry.previous,
                        old.ssh_hosts.get(entry.previous.host) or {},
                        now.ssh_hosts.get(entry.finding.host) or {},
                    )
        held = left
        for finding in now.findings:
            seen = (*seen_before.get(finding.id, ()), (now.scan.id, thing(finding)))
            lists = tuple(dict.fromkeys(owed.get(finding.id, ())))
            held[finding.id] = _Held(finding, view, tuple(dict.fromkeys(seen)), owed=lists)
    return held


def _as_held(group: Sequence[_Held]) -> ScanSnapshot:
    """The scan that these findings are from, with those of them that still hold."""
    snapshot = group[0].view.snapshot
    hosts = dict(snapshot.ssh_hosts)
    for one in group:
        if one.owed:
            host = one.finding.host
            hosts[host] = dict(with_lists(hosts[host], one.finding, one.owed))
    return replace(snapshot, findings=[one.finding for one in group], ssh_hosts=hosts)


def _taken_over(entry: DiffEntry, newer: ScanSnapshot) -> bool:
    """Whether the newer scan tells it in another finding: the test that confirmed a guess, or
    the same one on another port of the host."""
    moved = port_it_moved_to(entry.finding, newer) is not None
    return moved or entry.reason == "found_directly"


type _Shown = dict[tuple[int | None, str], set[str]]


def _shown(f: Finding, scan: ScanSnapshot) -> _Shown:
    """The programs that the check behind ``f`` saw at each port and name of the host."""
    out: _Shown = {}
    if f.via == PRODUCT_PLUGIN_ID and scan.programs:  # it asks by every name in one run
        for p in scan.programs:
            if p.proto == f.proto and p.program:
                out.setdefault((p.port, p.site), set()).update((p.program, p.product))
    else:
        for c in scan.components:
            if (c.proto, c.plugin_id) == (f.proto, f.via):
                for site in c.sites or ("",):
                    out.setdefault((c.port, site), set()).add(shown_by(c.product))
    return out


def _another_program(f: Finding, old: ScanSnapshot, new: ScanSnapshot) -> bool:
    """Whether each name that showed the program of ``f`` (its address counts as one) showed
    another one to the newer scan. A name that gave no answer did not, and neither did one
    that shows only what was there before too: a WordPress whose PHP is hidden now."""
    before, after = _shown(f, old), _shown(f, new)
    ours = {shown_by(f.component)}  # Pi-hole's core is in no row of its own
    at = set(f.sites) or {""}
    if f.via == PRODUCT_PLUGIN_ID and new.programs:
        was = [
            p
            for p in old.programs
            if (p.proto, p.port) == (f.proto, f.port) and p.product and p.product in ours
        ]
        # By its name as well: what Jupyter answers decides which of its products it is.
        ours |= {p.program for p in was}
        at = {p.site for p in was}
        if not at:  # from before the store kept them: at any name of the port
            shown = {one for (port, _), seen in after.items() if port == f.port for one in seen}
            return bool(shown) and ours.isdisjoint(shown)
    earlier, later = answered_at(f, at, old), answered_at(f, at, new)
    for site in at:
        had = {one for place in earlier[site] for one in before.get(place, ())}
        shown = {one for place in later[site] for one in after.get(place, ())}
        if not shown - had or not ours.isdisjoint(shown):
            return False
    return True


def _something_else(held: _Held, newer: _View) -> bool:
    """Whether a newer scan, which did not close the finding, saw another program at the port
    or another machine at the address."""
    f, old, new = held.finding, held.view.snapshot, newer.snapshot
    if f.port is None:
        return False
    (before,), (after,) = old.hosts, new.hosts
    was: dict[tuple[str, int], Service] = {(s.proto, s.port): s for s in before.services}
    now: dict[tuple[str, int], Service] = {(s.proto, s.port): s for s in after.services}
    if (f.proto, f.port) in now:
        if f.via:
            return _another_program(f, old, new)
        first, second = was.get((f.proto, f.port)), now[f.proto, f.port]
        return first is not None and "" != second.product != first.product != ""
    asked = any(
        certainly_probed(f.model_copy(update={"proto": p, "port": n}), old, new, after)
        for p, n in was
    )
    return bool(now) and asked and was.keys().isdisjoint(now)


@dataclass(frozen=True, slots=True)
class _Before:
    """What a host was last compared with."""

    sources: Mapping[str, Any] = field(default_factory=dict)
    code: object = None
    # Empty in a run or a scan from before they were kept: no source had a number then.
    readers: Mapping[str, str] = field(default_factory=dict)

    def had(self, out: Comparison, finding: Finding, item: Item, judge: Judge) -> bool:
        """Whether the data of then had this already: what is new comes from Sussus itself,
        which compares in a new way or reads more of a record.

        When the data is newer too, only a comparison of versions can be told apart, one that
        nobody has told, or that was told with a condition which is gone: no source has changed
        what it says of the CVE since. Otherwise a host with an old server would get years of
        vulnerabilities as today's news.
        """
        if self.sources == out.sources:
            return self.code != fingerprint()
        of_program = finding.plugin_id in PROGRAM_FLAWS
        sources = frozenset(sources_of(finding)) if of_program else CVE_SOURCES
        was = {s for s in sources if self.sources.get(s)}
        now = {s for s in sources if out.sources.get(s)}
        moved = {s for s in now if self.sources.get(s) != out.sources[s]}
        by_version = of_program or finding.plugin_id == MATCH_PLUGIN_ID
        if not by_version or not now <= was or not self._other_way(out):
            return False
        if not moved.isdisjoint(out.outdated):
            return False  # one that has not said yet when it changed the record
        if item.step is Step.EXPLOITED:
            since, kev = judge.in_kev_since(item.cve), when(self.sources.get("kev"))
            if since is None or kev is None or since >= kev.date():
                return False
        changed = judge.changed(item.cve, by_microsoft="msrc" in sources)
        return unchanged_since(changed, [self.sources[s] for s in moved])

    def _other_way(self, out: Comparison) -> bool:
        read = {s: self.readers.get(s, "") for s in out.readers if self.sources.get(s)}
        return self.code != fingerprint() or any(out.readers[s] != r for s, r in read.items())


def _compared(
    scan_id: str,
    info: Mapping[str, Any],
    last: tuple[str, dict[str, Any]] | None,
    by_check: bool,
) -> _Before | None:
    if last is not None and scan_id in (last[1].get("scans") or {}):
        run = last[1]
        return _Before(_sources(last), run.get("matching"), run.get("readers") or {})
    if not info.get("vulndb"):
        return None
    if by_check and info.get("component_sources"):
        code = info.get("component_matching", info.get("matching"))
        return _Before(info["component_sources"], code, info.get("component_readers") or {})
    return _Before(_scan_sources(info), info.get("matching"), info.get("vulndb_readers") or {})


def _before(held: _Held, known: Mapping[str, _Known]) -> _Before:
    """That of the scan that has the finding, or of the last one before it when that scan was
    made without a database."""
    scans = [held.view.snapshot.scan.id, *(scan for scan, _ in reversed(held.seen_in))]
    by_check = bool(held.finding.via) and not held.finding.via.startswith("ssh:")
    return next((b for s in scans if (b := known[s].compared[by_check]) is not None), _Before())


def _heard(held: _Held, judge: Judge, known: Mapping[str, _Known]) -> dict[str, _Heard]:
    """What was told about each vulnerability of a finding, by scans and by comparisons."""
    out: dict[str, _Heard] = {}
    for scan_id, what in held.seen_in:
        one = known[scan_id]
        stored = one.stored.get(what)
        for cve in stored.cve if stored is not None else ():
            out.setdefault(cve, _Heard()).by_scan(Step.NONE, one.day)
        if not one.kept and one.matched:
            then = judge.known_then(stored, held.finding, one.day.date(), one.kev_day.date())
            for cve, step in then.items():
                out.setdefault(cve, _Heard()).by_scan(step, one.day)
        for row in one.rows.get(what, ()):
            at = when(row.at) or one.day
            for cve, step in from_steps(row.steps).items():
                heard = out.setdefault(cve, _Heard())
                if row.why in (SCAN, DECIDED):
                    heard.by_scan(step, at)
                else:
                    heard.by_watch(step, at, row.why)
    return out


def _tell(
    out: Comparison,
    held: _Held,
    judge: Judge,
    known: Mapping[str, _Known],
    decisions: Mapping[str, TriageRecord],
) -> bool:
    """Put what came after the scan in ``out``. True when there is any, told or not."""
    finding, view = held.finding, held.view
    what = thing(finding)
    items = judge.items(finding, view.facts)
    if not items:
        return False
    history, before = _heard(held, judge, known), _before(held, known)
    scanned = known[view.snapshot.scan.id]
    if view.facts.decided_by_packages(finding):
        # Kept with this scan, also when an older one has it: that is left out one day.
        fresh = [i for i in items if i.step > scanned.told(what, i.cve)]
        if fresh:
            out.decided[view.snapshot.scan.id, finding.id] = fresh
        return False
    decision = decision_on(finding, decisions)
    updating = view.facts.updates_itself(finding)
    told: list[Told] = []
    held_back: list[Told] = []
    any_after = False
    later_updates = set()
    # It was told as one that holds on a condition ("only on Windows"), and the data does not
    # say so any more. That can be news, or a source that was read again.
    lifted = not _may_not_hold(finding) and any(
        name in known[scan].conditional for scan, name in held.seen_in
    )
    for item in items:
        heard = history.get(item.cve) or _Heard()
        if is_openssh_server(what):
            heard = heard.beside(history, item.cve)
        if held.not_seen:
            item = replace(item, step=min(item.step, Step.LISTED), doubt=Doubt.NOT_SEEN)
        elif updating and not heard.reported:
            step = item.step if item.step is Step.EXPLOITED else Step.LISTED
            item = replace(item, step=step, doubt=Doubt.SELF_UPDATING)
        elif not heard.reported and _update_came_after(judge, finding, item.cve, view):
            item = replace(item, step=min(item.step, Step.LISTED), doubt=Doubt.LATER_UPDATE)
            later_updates.add(item.cve)
        by_a_scan = item.step <= heard.scan
        if by_a_scan and scanned.matched:
            continue
        any_after = True
        own = scanned.told(what, item.cve)
        if by_a_scan:
            # An older scan told it. This one, made without a database, has it as a number.
            new, why = item.step > own, FIRST
        elif new := item.step > heard.since:
            unheard = not heard.reported and heard.since is Step.NONE
            # Unless a scan with a database saw the program, and could not know this yet.
            number = unheard and not any(known[one].with_data for one, _ in held.seen_in)
            same_data = before.sources == out.sources
            had = (unheard or same_data or lifted) and before.had(out, finding, item, judge)
            why = FIRST if number else _why(finding, item, heard, had)
        else:
            why = heard.why
            if own < item.step:
                _carry(out, held, known)
        at = out.at if new or heard.at is None else heard.at
        since = judge.in_kev_since(item.cve) if item.cve else None
        still = decision is None or _still_told(decision, item, heard)
        (told if still else held_back).append(Told(item, why, at, heard.found or at, new, since))
    told.sort(key=lambda one: (not one.new, -one.item.step, one.item.cve))
    scan_id, read = view.snapshot.scan.id, view.read.by(_stage_of(finding))
    sure = None
    if later_updates:
        sure = judge.rating(cve for cve in finding.cve if cve not in later_updates)
    out.silenced += bool(held_back)
    if held_back and decision is not None:
        accepted = decision.state == "accepted_risk"
        some = out.accepted if accepted else out.dismissed
        some.append(Found(finding, scan_id, read, tuple(held_back), sure))
    # What a scan without a database had from the start is a number, also later.
    if later := tuple(one for one in told if one.why != FIRST):
        out.found.append(Found(finding, scan_id, read, later, sure))
    if first := tuple(one for one in told if one.why == FIRST):
        out.first.setdefault(scan_id, []).append(Found(finding, scan_id, read, first, sure))
    return any_after


def _update_came_after(judge: Judge, finding: Finding, cve: str, view: _View) -> bool:
    """Whether the update that a Windows host lacks came out after the login: the host may
    have installed it by itself since, and nothing the login read tells whether it does."""
    if finding.plugin_id not in WINDOWS_UPDATES or view.updates is None:
        return False
    read, data = view.read.login.date(), view.updates.data
    if finding.plugin_id == DOTNET_PLUGIN_ID:  # its updates come apart
        return judge.came_after(cve, read, data.dotnet_came_in(cve), "")
    login = view.snapshot.ssh_hosts.get(finding.host) or {}
    updates = (login.get("matching") or {}).get("updates") or {}
    revision, kind = view.updates.info.revision or 0, updates.get("kind") or ""
    month, monthly = data.came_in(cve, revision, kind)
    return judge.came_after(cve, read, month, updates.get("month") or "", monthly)


def _carry(out: Comparison, held: _Held, known: Mapping[str, _Known]) -> None:
    """Let the scan that has the finding now keep what was told about the data of older ones:
    they are not read any more after 90 days, and it must not be told again then."""
    scan_id = held.view.snapshot.scan.id
    for older, what in held.seen_in:
        for row in known[older].rows.get(what, ()):
            if older != scan_id and row.why not in (SCAN, DECIDED):
                kept = out.carried.setdefault((scan_id, row.why, row.at), {})
                steps = kept.setdefault(held.finding.id, {})
                for step, cves in row.steps.items():
                    steps.setdefault(step, set()).update(cves)


def _why(finding: Finding, item: Item, heard: _Heard, had: bool) -> str:
    if finding.plugin_id in END_OF_LIFE:  # by the date alone, not by data or code
        return END
    if had:
        return READS_MORE
    if item.cve == "":
        return UPDATE
    if not heard.reported and heard.since is Step.NONE:
        return NEW
    return EXPLOITED if item.step is Step.EXPLOITED else RATED


def _still_told(decision: TriageRecord, item: Item, heard: _Heard) -> bool:
    """What a decision does not hold back: an accepted risk that is exploited now. That is
    not what was accepted. Not when the decision was made after it was told, which is the
    operator's answer to it. A false positive never comes back (under the same id: the three
    findings on what a Windows host lacks get another when one more flaw is exploited)."""
    if decision.state != "accepted_risk" or item.step is not Step.EXPLOITED:
        return False
    decided = when(decision.decided_at)
    return heard.exploited is None or (decided is not None and heard.exploited > decided)


def _gone(
    out: Comparison,
    store: EngagementStore,
    views: list[_View],
    held: Mapping[str, _Held],
    after: set[str],
) -> None:
    """What earlier comparisons found on a host, and the data no longer says. A finding that
    a newer scan has closed stays with the older scan as long as the data says it."""
    missing = set(out.missing)
    for view in views:
        scan_id, host = view.snapshot.scan.id, view.snapshot.hosts[0].address
        there = {f.id for f in view.snapshot.findings}
        there -= {key for key, one in held.items() if one.view is view and key not in after}
        for row in store.watch_findings(scan_id):
            said = row.data.get("finding", {})
            if said.get("host") != host or row.finding_id in there:
                continue
            if _stage(said.get("plugin_id", ""), said.get("via", "")) in view.waits:
                continue
            plugin_id = said.get("plugin_id")
            may_say = missing - DISTRIBUTIONS - {"msrc"}
            if plugin_id in _BY_LOGIN:
                may_say = missing & (DISTRIBUTIONS | {"kev", "eol", "nvd", "cvelist"})
            elif plugin_id in _FROM_MICROSOFT:
                may_say |= missing & {"msrc"}
            if not may_say:  # nothing that is missing now could have said it
                out.gone.append((scan_id, row.finding_id))


def _coverage(out: Comparison, view: _View) -> None:
    """What the newest scan of a host could not name: nothing is said about it here."""
    out.versions_unread += sum(
        f.plugin_id == PRODUCT_PLUGIN_ID
        and bool(f.component)
        and not any(
            c.version
            for c in view.snapshot.components
            if (c.proto, c.port, c.product) == (f.proto, f.port, f.component)
        )
        for f in view.snapshot.findings
    )
    out.unrecognised += sum(not p.program for p in view.snapshot.programs)


def _worst_first(found: Found) -> tuple[object, ...]:
    f = found.finding
    return (-found.step, f.host, f.port or 0, f.id)


def told_before(
    store: EngagementStore,
    engagement_id: str,
    old: str,
    new: ScanSnapshot,
    untold: Mapping[str, Collection[str] | None] | None = None,
) -> tuple[dict[str, dict[str, Step]], dict[str, set[str]]]:
    """What was told about each finding from scan ``old`` until scan ``new``, by scans and by
    comparisons, and the findings that a comparison told about, with the names of the host it
    told them at ("": the address): by ``thing``.

    What a host's package list decided was told to nobody. It counts as told only while the
    new scan has no list to go by: with one it knows better, and the program may come from
    somewhere else now. ``untold``: findings of a scan that its notice did not name, by scan;
    None: the scan never had its notice."""
    known: dict[str, dict[str, Step]] = {}
    compared: dict[str, set[str]] = {}
    ended = {f.host for f in new.findings if f.plugin_id == OS_EOL_PLUGIN_ID}
    listed = {host for host, one in new.ssh_hosts.items() if _package_list(one)} - ended
    decides = {f.id for f in new.findings if f.host in listed}
    scans = [scan.id for scan in store.scans(engagement_id)]
    for scan_id in scans[scans.index(old) :]:
        if scan_id != new.scan.id:
            seen = _seen(store, scan_id, store.findings(scan_id))
            silent = (untold or {}).get(scan_id, ())
            for row in store.steps(scan_id):
                if row.why == FIRST:  # nobody told the operator more than a number
                    continue
                if row.why == DECIDED and row.finding_id in decides:
                    continue
                finding = seen.get(row.finding_id)
                what = row.finding_id if finding is None else thing(finding)
                if row.why not in (SCAN, DECIDED):
                    sites = finding.sites if finding is not None else ()
                    compared.setdefault(what, set()).update(sites or ("",))
                elif silent is None or row.finding_id in silent:
                    continue
                steps = known.setdefault(what, {})
                for cve, step in from_steps(row.steps).items():
                    steps[cve] = max(step, steps.get(cve, Step.NONE))
    return known, compared


def _package_list(login: Mapping[str, Any]) -> bool:
    """``HostFacts.package_list`` of a stored login."""
    matching = login.get("matching")
    data = isinstance(matching, dict) and matching.get("data")
    return bool(data and login.get("inventory_complete"))


def told_by(store: EngagementStore, scan_id: str) -> dict[str, dict[str, Step]]:
    """What a scan itself told, by ``thing``. Not what the host's package list decides."""
    things = _things(_seen(store, scan_id, store.findings(scan_id)).values())
    return {
        things.get(row.finding_id, row.finding_id): from_steps(row.steps)
        for row in store.steps(scan_id)
        if row.why == SCAN
    }


def decided_by(store: EngagementStore, scan_id: str) -> set[str]:
    """The findings of a scan that the host's package list decides."""
    return {row.finding_id for row in store.steps(scan_id) if row.why == DECIDED}


def keep(store: EngagementStore, comparison: Comparison) -> None:
    """Remember what was told, and what the report of each scan can say about later data.

    The store must be in one piece when it fails: call it inside ``store.whole()``."""
    at = comparison.at.isoformat()
    whole: dict[tuple[str, str], Found] = {}
    steps: dict[tuple[str, str], dict[str, dict[str, list[str]]]] = {}
    told_now = [*comparison.found, *(f for some in comparison.first.values() for f in some)]
    for found in (*told_now, *comparison.accepted, *comparison.dismissed):
        key = (found.scan_id, found.finding.id)
        before = whole.get(key)
        whole[key] = found if before is None else replace(found, told=before.told + found.told)
    for found in told_now:
        for why in dict.fromkeys(one.why for one in found.new):
            rows = steps.setdefault((found.scan_id, why), {})
            rows[found.finding.id] = as_steps(one.item for one in found.new if one.why == why)
    for (scan_id, finding_id), found in whole.items():
        other_ids: list[str] = []
        if comparison.missing:  # what it said with more data stands
            found, other_ids = _with_stored(store, found)
        store.save_watch_finding(scan_id, finding_id, at, as_data(found))
        for other in other_ids:
            store.end_watch_finding(scan_id, other, at)
    for (scan_id, finding_id), items in comparison.decided.items():
        steps.setdefault((scan_id, DECIDED), {})[finding_id] = as_steps(items)
    for (scan_id, why), told in steps.items():
        store.save_steps(scan_id, why, at, told)
    for (scan_id, why, then), carried in comparison.carried.items():
        for row in store.steps(scan_id):  # its own of that moment, which are not to be lost
            if (row.why, row.at) == (why, then) and row.finding_id in carried:
                for step, cves in row.steps.items():
                    carried[row.finding_id].setdefault(step, set()).update(cves)
        rows = {key: {s: sorted(c) for s, c in told.items()} for key, told in carried.items()}
        store.save_steps(scan_id, why, then, rows)
    for scan_id, finding_id in comparison.gone:
        store.end_watch_finding(scan_id, finding_id, at)
    store.save_watch_run(
        at,
        {
            "sources": comparison.sources,
            "readers": comparison.readers,
            "had": comparison.had,
            "matching": fingerprint(),
            "scans": {key: start.isoformat() for key, (start, _) in comparison.scans.items()},
            "hosts": comparison.hosts,
            "new": len(comparison.news),
            "stale": comparison.stale,
            "too_old": {a: moment.isoformat() for a, moment in comparison.too_old.items()},
        },
    )


def _with_stored(store: EngagementStore, found: Found) -> tuple[Found, list[str]]:
    """With what was stored about it, where that says more, and the other ids that was
    stored under (``thing``)."""
    other_ids, what = [], thing(found.finding)
    for row in store.watch_findings(found.scan_id):
        if row.finding_id != found.finding.id:
            if row.data["finding"]["plugin_id"] != found.finding.plugin_id:
                continue
            if thing(Finding.model_validate(row.data["finding"])) != what:
                continue
            other_ids.append(row.finding_id)
        found = _both(from_data(found.scan_id, row.data), found)
    return found, other_ids


def _both(before: Found, found: Found) -> Found:
    now_said = found.finding
    more = {
        "kev": now_said.kev or before.finding.kev,
        "cve": tuple(dict.fromkeys((*now_said.cve, *before.finding.cve))),
    }
    told = {one.item.cve: one for one in found.told}
    for one in before.told:
        now = told.get(one.item.cve)
        if now is None or now.item.step < one.item.step:
            told[one.item.cve] = one
    ordered = sorted(told.values(), key=lambda one: (-one.item.step, one.item.cve))
    sure = None
    if found.sure is not None or before.sure is not None:
        # Where no update came after the login, all of the finding was sure.
        parts = [
            one.sure or (one.finding.severity, one.finding.kev)
            for one in (found, before)
            if one.sure or all(t.item.doubt is not Doubt.LATER_UPDATE for t in one.told)
        ]
        worst = min((severity for severity, _ in parts), key=list(Severity).index)
        sure = (worst, any(kev for _, kev in parts))
    finding = now_said.model_copy(update=more)
    return replace(found, finding=finding, told=tuple(ordered), sure=sure)


def as_data(found: Found) -> dict[str, Any]:
    """JSON-native, for the store and the report."""
    return {
        "finding": found.finding.model_dump(mode="json"),
        "read": found.read.isoformat(),
        "sure": None if found.sure is None else [found.sure[0].value, found.sure[1]],
        "items": [
            {
                "cve": one.item.cve,
                "step": one.item.step.name.lower(),
                "doubt": None if one.item.doubt is None else one.item.doubt.value,
                "kev_since": one.in_kev_since.isoformat() if one.in_kev_since else None,
                "why": one.why,
                "at": one.at.isoformat(),
                "found": one.found.isoformat(),
            }
            for one in found.told
        ],
    }


def from_data(scan_id: str, data: Mapping[str, Any]) -> Found:
    """:func:`as_data` read back."""

    def moment(text: str) -> datetime:
        read = when(text)
        assert read is not None  # as_data writes it
        return read

    told = tuple(
        Told(
            item=Item(
                row["cve"],
                Step[row["step"].upper()],
                None if row["doubt"] is None else Doubt(row["doubt"]),
            ),
            why=row["why"],
            at=moment(row["at"]),
            found=moment(row["found"]),
            new=False,
            in_kev_since=None if row["kev_since"] is None else date.fromisoformat(row["kev_since"]),
        )
        for row in data["items"]
    )
    sure = None if (one := data.get("sure")) is None else (Severity(one[0]), bool(one[1]))
    finding = Finding.model_validate(data["finding"])
    return Found(finding, scan_id, moment(data["read"]), told, sure)
