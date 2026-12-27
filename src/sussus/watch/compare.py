"""What is new for the hosts of an engagement since it was scanned (docs/new-cves.md).

``compare`` reads the store and the local vulnerability database, and writes nothing;
``keep`` writes what was told, so that it is not told again.

Per host, every finished scan of the last ``MAX_AGE`` is matched again with the data of
now, oldest first. What an older scan has and the next one lacks is judged by the rules of
``diff`` (``report/diff.py``): closed is dropped, "not re-tested" is kept with its date. A
vulnerability is news when no scan and no earlier comparison told about it, or told about it
at a lower step (``steps.py``).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun, Finding
from sussus.matching.eol import PLUGIN_ID as EOL_PLUGIN_ID
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.matching.matcher import PRODUCT_PLUGIN_ID
from sussus.matching.stored import (
    MATCHED_PLUGIN_IDS,
    Memo,
    derive,
    fingerprint,
    match_components,
)
from sussus.report.diff import Change, ScanSnapshot, certainly_probed, diff_scans
from sussus.scan.plan import PlanError, parse_ports
from sussus.store.db import EngagementStore, TriageRecord, decision_on
from sussus.vulndb.db import VulnDb
from sussus.vulndb.sync import stale_sources
from sussus.watch.steps import (
    END_OF_LIFE,
    Doubt,
    HostFacts,
    Item,
    Judge,
    Step,
    as_steps,
    from_steps,
)

MAX_AGE = timedelta(days=90)
# Why something is told (``finding_steps.why``); "scan" is a scan's own row.
SCAN = "scan"
FIRST = "first"  # the scan was made without a database: nothing to compare with


@dataclass(frozen=True, slots=True)
class Told:
    """One vulnerability of a finding that was not known when the host was scanned."""

    item: Item
    before: Step  # NONE: not known at all
    new: bool  # not told by an earlier comparison
    # The data is the same as last time: Sussus itself reads more than it did.
    reads_more: bool = False
    in_kev_since: date | None = None

    @property
    def why(self) -> str:
        if self.reads_more:
            return "reads_more"
        if self.item.cve == "":
            return "update" if self.item.step is Step.LISTED else "end_of_life"
        if self.before is Step.NONE:
            return "new"
        return "exploited" if self.item.step is Step.EXPLOITED else "rated"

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
    found: list[Found] = field(default_factory=list)
    # Matches of scans that were made without a database: told as a number, by scan.
    first: dict[str, list[Found]] = field(default_factory=dict)
    scans: dict[str, tuple[datetime, int]] = field(default_factory=dict)  # used: start, hosts
    unfinished: dict[str, datetime] = field(default_factory=dict)  # newer than those used
    too_old: dict[str, datetime] = field(default_factory=dict)  # host -> last read
    silenced: int = 0  # findings with news that a triage decision holds back
    versions_unread: int = 0
    unrecognised: int = 0
    stale: list[str] = field(default_factory=list)  # sources that were fetched once, and are old
    never_synced: list[str] = field(default_factory=list)
    gone: list[tuple[str, str]] = field(default_factory=list)  # (scan, finding)
    hosts: int = 0

    @property
    def news(self) -> list[Found]:
        return [one for one in self.found if one.new]


@dataclass(slots=True)
class _View:
    """One host as one scan saw it, matched with the data of now."""

    snapshot: ScanSnapshot
    read: datetime
    facts: HostFacts


@dataclass(slots=True)
class _Held:
    finding: Finding
    view: _View
    # Every scan that saw it since it was last closed, and the ids it had there.
    seen_in: tuple[tuple[str, str], ...]
    not_seen: bool = False  # a newer scan saw something else at the place


@dataclass(slots=True)
class _Known:
    """What a scan told, and what was told about its data afterwards."""

    day: datetime
    kept: bool  # the scan kept its steps (schema 9)
    with_data: bool
    stored: dict[str, Finding]  # as the scan left them
    scan: dict[str, dict[str, Step]] = field(default_factory=dict)
    since: dict[str, dict[str, Step]] = field(default_factory=dict)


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
        stale=[text for name, text in old.items() if sources.get(name)],
        never_synced=[name for name in old if not sources.get(name)],
    )
    decisions = store.active_triage(now.date()) if triage is None else triage
    judge = Judge(db)
    memo: Memo = {}
    known: dict[str, _Known] = {}
    views: dict[str, list[_View]] = {}
    newest: dict[str, datetime] = {}
    for scan in store.scans(engagement_id):
        info = store.scan_info(scan.id)
        started = when(scan.started_at) or now
        if "vulndb" not in info:  # its findings were never finished
            out.unfinished[scan.id] = started
            continue
        out.unfinished.clear()
        read = _read_at(store, scan.id, when(scan.finished_at) or started)
        for address, moment in read.items():
            newest[address] = max(moment, newest.get(address, moment))
        if not read or max(read.values()) < now - MAX_AGE:
            continue
        snapshot = ScanSnapshot.from_store(store, scan.id)
        known[scan.id] = _known(store, snapshot, started)
        for host in snapshot.hosts:
            if (moment := read.get(host.address, started)) >= now - MAX_AGE:
                view = _view(db, now, snapshot, host, moment, memo)
                views.setdefault(host.address, []).append(view)
                start, count = out.scans.get(scan.id, (started, 0))
                out.scans[scan.id] = (start, count + 1)
    out.hosts = len(views)
    out.too_old = {a: moment for a, moment in newest.items() if a not in views}
    last = store.last_watch_run()
    for address in sorted(views):
        ordered = sorted(views[address], key=lambda view: view.read)
        _coverage(out, ordered[-1])
        held = _fold(ordered)
        after = {
            one.finding.id
            for one in held.values()
            if _tell(out, one, judge, known, decisions, _same_data(out, one, last))
        }
        _gone(out, store, ordered[-1], after)
    out.found.sort(key=_worst_first)
    return out


def _read_at(store: EngagementStore, scan_id: str, fallback: datetime) -> dict[str, datetime]:
    """When each host was last read: a resumed scan can end after a newer one."""
    read: dict[str, datetime] = {h.address: fallback for h in store.hosts(scan_id)}
    done: dict[str, datetime] = {}
    for task in store.tasks(scan_id, "done"):
        moment = when(task.updated_at)
        if task.target in read and moment is not None:
            done[task.target] = max(moment, done.get(task.target, moment))
    return read | done


def _known(store: EngagementStore, snapshot: ScanSnapshot, started: datetime) -> _Known:
    known = _Known(
        day=when(snapshot.scan.finished_at) or started,
        kept="matching" in snapshot.info,
        with_data=bool(snapshot.info.get("vulndb")),
        stored={f.id: f for f in snapshot.findings},
    )
    for row in store.steps(snapshot.scan.id):
        # The matches of a scan without a database are its own, only later.
        told = known.scan if row.why in (SCAN, FIRST) else known.since
        steps = told.setdefault(row.finding_id, {})
        for cve, step in from_steps(row.steps).items():
            steps[cve] = max(step, steps.get(cve, Step.NONE))
        known.with_data |= row.why == FIRST
    return known


def _view(
    db: VulnDb, now: datetime, whole: ScanSnapshot, host: Host, read: datetime, memo: Memo
) -> _View:
    address = host.address
    components = [c for c in whole.components if c.host == address]
    runs = [r for r in whole.check_runs if r.host == address]
    record = whole.ssh_hosts.get(address)
    seen = [
        f
        for f in whole.findings
        if f.host == address and not f.web_target and f.plugin_id not in MATCHED_PLUGIN_IDS
    ]
    derived = derive(
        db,
        now,
        hosts=[host],
        findings=[*seen, *match_components(db, now, [host], components, _ports(whole), memo)],
        components=components,
        runs=runs,
        ssh_records=[] if record is None else [record],
        memo=memo,
    )
    if record is not None and address in derived.ssh:
        record = record | {"matching": derived.ssh[address].record()}
    # Every service was matched just now, whether the scan had a database or not.
    matched = [
        CheckRun(host=address, port=s.port, proto=s.proto, plugin_id=plugin_id, status="ran")
        for s in host.services
        for plugin_id in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID)
    ]
    snapshot = ScanSnapshot(
        scan=whole.scan,
        info=whole.info,
        hosts=[host],
        findings=[*derived.findings, *derived.no_update],
        check_runs=[*(r for r in runs if r.plugin_id not in MATCHED_PLUGIN_IDS), *matched],
        ssh_hosts={} if record is None else {address: record},
        components=components,
        programs=[p for p in whole.programs if p.host == address],
    )
    return _View(snapshot, read, HostFacts.of(host, derived))


def _ports(snapshot: ScanSnapshot) -> frozenset[int] | None:
    """The port list as ``ScanSession`` hands it to the Windows rules."""
    try:
        spec = parse_ports(str(snapshot.info.get("ports")))
    except PlanError:
        return None
    return frozenset(spec.ports) if spec.top is None else None


def _fold(views: Iterable[_View]) -> dict[str, _Held]:
    held: dict[str, _Held] = {}
    for view in views:
        now = view.snapshot
        seen_before: dict[str, tuple[tuple[str, str], ...]] = {}
        left: dict[str, _Held] = {}
        origins: dict[int, list[_Held]] = {}
        for one in held.values():
            origins.setdefault(id(one.view), []).append(one)
        for group in origins.values():
            old = replace(group[0].view.snapshot, findings=[one.finding for one in group])
            for entry in diff_scans(old, now).entries:
                if entry.change is Change.NOT_RETESTED:
                    one = held[entry.finding.id]
                    one.not_seen |= _something_else(one, view)
                    left[entry.finding.id] = one
                elif entry.previous is not None:  # unchanged, perhaps under another id
                    seen = held[entry.previous.id].seen_in
                    seen_before[entry.finding.id] = seen_before.get(entry.finding.id, ()) + seen
        held = left
        for finding in now.findings:
            seen = (*seen_before.get(finding.id, ()), (now.scan.id, finding.id))
            held[finding.id] = _Held(finding, view, tuple(dict.fromkeys(seen)))
    return held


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
            there = {
                c.product
                for c in new.components
                if (c.proto, c.port, c.plugin_id) == (f.proto, f.port, f.via)
            }
            return bool(there) and f.component not in there
        first, second = was.get((f.proto, f.port)), now[f.proto, f.port]
        return first is not None and "" != second.product != first.product != ""
    asked = any(
        certainly_probed(f.model_copy(update={"proto": p, "port": n}), old, new, after)
        for p, n in was
    )
    return bool(now) and asked and was.keys().isdisjoint(now)


def _same_data(out: Comparison, held: _Held, last: tuple[str, dict[str, Any]] | None) -> bool:
    """Whether the data is what it was when this host was last compared: then what is new
    comes from a change in Sussus."""
    scan = held.view.snapshot
    if last is not None and scan.scan.id in (last[1].get("scans") or {}):
        then, code = last[1].get("sources"), last[1].get("matching")
    else:
        states = scan.info.get("vulndb")
        rows = [s for s in states if isinstance(s, dict)] if isinstance(states, list) else []
        then = {str(s.get("source")): s.get("last_success") for s in rows}
        code = scan.info.get("matching")
    return then == out.sources and code != fingerprint()


def _tell(
    out: Comparison,
    held: _Held,
    judge: Judge,
    known: Mapping[str, _Known],
    decisions: Mapping[str, TriageRecord],
    same_data: bool,
) -> bool:
    """Put what came after the scan in ``out``. True when there is any, told or not."""
    finding, view = held.finding, held.view
    if view.facts.decided_by_packages(finding):
        return False
    items = judge.items(finding, view.facts)
    if not items:
        return False
    before: dict[str, Step] = {}  # by the scans
    since: dict[str, Step] = {}  # by comparisons
    for scan_id, finding_id in held.seen_in:
        one = known[scan_id]
        told = [one.scan.get(finding_id, {})]
        if not one.kept and one.with_data:
            stored = one.stored.get(finding_id)
            told.append(judge.known_then(stored, finding, one.day.date()))
        for steps in told:
            before |= {c: max(s, before.get(c, Step.NONE)) for c, s in steps.items()}
        for cve, step in one.since.get(finding_id, {}).items():
            since[cve] = max(step, since.get(cve, Step.NONE))
    decision = decision_on(finding, decisions)
    updating = view.facts.updates_itself(finding)
    told_now, held_back, any_after = [], False, False
    for item in items:
        then = before.get(item.cve, Step.NONE)
        last = max(then, since.get(item.cve, Step.NONE))
        if held.not_seen:
            item = replace(item, step=min(item.step, Step.LISTED), doubt=Doubt.NOT_SEEN)
        elif updating and then is Step.NONE:
            step = item.step if item.step is Step.EXPLOITED else Step.LISTED
            item = replace(item, step=step, doubt=Doubt.SELF_UPDATING)
        if item.step <= then:
            continue
        any_after = True
        new = item.step > last
        if decision is not None and not _still_told(decision, item, last):
            held_back |= new
            continue
        ended = finding.plugin_id in END_OF_LIFE  # by the date alone, not by data or code
        told_now.append(
            Told(
                item,
                before=last if new else then,
                new=new,
                reads_more=new and same_data and not ended,
                in_kev_since=judge.in_kev_since(item.cve) if item.cve else None,
            )
        )
    out.silenced += held_back
    if not told_now:
        return any_after
    told_now.sort(key=lambda one: (not one.new, -one.item.step, one.item.cve))
    found = Found(finding, view.snapshot.scan.id, view.read, tuple(told_now))
    if known[found.scan_id].with_data:
        out.found.append(found)
    else:
        out.first.setdefault(found.scan_id, []).append(found)
    return True


def _still_told(decision: TriageRecord, item: Item, last: Step) -> bool:
    if decision.state == "accepted_risk":
        # What was accepted has changed: it is exploited now. Told once.
        return item.step is Step.EXPLOITED
    # A false positive holds for the vulnerabilities that were known when it was marked.
    return last is Step.NONE and item.cve != ""


def _gone(out: Comparison, store: EngagementStore, newest: _View, after: set[str]) -> None:
    """What an earlier comparison found on the newest scan of a host, and the data no longer
    says. An older scan's are left: a newer scan has taken over."""
    scan_id = newest.snapshot.scan.id
    host = newest.snapshot.hosts[0].address
    for row in store.watch_findings(scan_id):
        if row.data.get("finding", {}).get("host") == host and row.finding_id not in after:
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
    store: EngagementStore, engagement_id: str, old: str, new: str
) -> tuple[dict[str, dict[str, Step]], set[str]]:
    """What was told about each finding from scan ``old`` until scan ``new``, by scans and by
    comparisons, and the findings that a comparison told about."""
    known: dict[str, dict[str, Step]] = {}
    compared = set()
    scans = [scan.id for scan in store.scans(engagement_id)]
    for scan_id in scans[scans.index(old) :]:
        if scan_id != new:
            for row in store.steps(scan_id):
                if row.why != SCAN:
                    compared.add(row.finding_id)
                steps = known.setdefault(row.finding_id, {})
                for cve, step in from_steps(row.steps).items():
                    steps[cve] = max(step, steps.get(cve, Step.NONE))
    return known, compared


def told_by(store: EngagementStore, scan_id: str) -> dict[str, dict[str, Step]]:
    """What a scan itself told, by finding."""
    return {
        row.finding_id: from_steps(row.steps) for row in store.steps(scan_id) if row.why == SCAN
    }


def keep(store: EngagementStore, comparison: Comparison) -> None:
    """Remember what was told, and what the report of each scan can say about later data."""
    at = comparison.at.isoformat()
    for first, group in ((False, comparison.found), (True, _flat(comparison.first))):
        told: dict[tuple[str, str], dict[str, dict[str, list[str]]]] = {}
        for found in group:
            for why in dict.fromkeys(one.why for one in found.new):
                items = [one.item for one in found.new if one.why == why]
                rows = told.setdefault((found.scan_id, FIRST if first else why), {})
                rows[found.finding.id] = as_steps(items)
            store.save_watch_finding(found.scan_id, found.finding.id, at, as_data(found))
        for (scan_id, why), steps in told.items():
            store.save_steps(scan_id, why, at, steps)
    for scan_id, finding_id in comparison.gone:
        store.end_watch_finding(scan_id, finding_id, at)
    store.save_watch_run(
        at,
        {
            "sources": comparison.sources,
            "matching": fingerprint(),
            "scans": {key: start.isoformat() for key, (start, _) in comparison.scans.items()},
            "hosts": comparison.hosts,
            "new": len(comparison.news),
            "stale": comparison.stale,
            "too_old": {a: moment.isoformat() for a, moment in comparison.too_old.items()},
        },
    )


def _flat(groups: Mapping[str, list[Found]]) -> list[Found]:
    return [one for group in groups.values() for one in group]


def as_data(found: Found) -> dict[str, Any]:
    """JSON-native, for the store and the report."""
    return {
        "finding": found.finding.model_dump(mode="json"),
        "read": found.read.isoformat(),
        "items": [
            {
                "cve": one.item.cve,
                "step": one.item.step.name.lower(),
                "doubt": None if one.item.doubt is None else one.item.doubt.value,
                "kev_since": one.in_kev_since.isoformat() if one.in_kev_since else None,
                "why": one.why,
            }
            for one in found.told
        ],
    }


def from_data(scan_id: str, data: Mapping[str, Any]) -> Found:
    """:func:`as_data` read back. What was known before is not stored, only that something
    was: the steps say "listed" there."""
    told = []
    for row in data["items"]:
        why = row["why"]
        since = row["kev_since"]
        told.append(
            Told(
                item=Item(
                    row["cve"],
                    Step[row["step"].upper()],
                    None if row["doubt"] is None else Doubt(row["doubt"]),
                ),
                before=Step.LISTED if why in ("exploited", "rated") else Step.NONE,
                new=False,
                reads_more=why == "reads_more",
                in_kev_since=None if since is None else date.fromisoformat(since),
            )
        )
    read = when(data["read"])
    assert read is not None  # as_data writes it
    return Found(Finding.model_validate(data["finding"]), scan_id, read, tuple(told))
