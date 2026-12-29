"""Add, remove and run schedules (docs/scheduled-scans.md).

``add_schedule`` is the one human act: the operator types the engagement id and then
``schedule``. ``run_schedule`` is what the operating system's scheduler starts: it
checks that nothing changed since, runs the scan through ``service.scan`` exactly as
``sussus scan`` would (scope guard, window, audit log), diffs it against the previous
run of the same schedule, writes the report and decides whether to leave a notice.
A run never asks anything: every secret it needs is in a file the operator chose.
"""

from __future__ import annotations

import dataclasses
import threading
from collections.abc import Callable, Mapping, Set
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NamedTuple

from sussus.audit.log import AuditError, AuditLog
from sussus.engagement.models import EngagementError, LoadedEngagement, load_engagement
from sussus.findings.models import REST, Finding, Severity
from sussus.matching.program_findings import program_of
from sussus.matching.stored import MATCHED_PLUGIN_IDS
from sussus.matching.windows_gaps import program_now, read_another, without_build
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.matching.windows_programs import PROGRAMS, is_about
from sussus.plugins.programs import PRODUCT_CHECK
from sussus.report.diff import (
    Change,
    DiffEntry,
    DiffResult,
    ScanSnapshot,
    compared_anew,
    diff_scans,
    held_back,
    new_names,
    same_weakness,
    says_again,
    shown_gone,
    site_names,
)
from sussus.report.verdict import scan_ssh_gaps, scan_stage_gaps
from sussus.scan.profiles import ProfileError, ScanProfile, get_profile, load_profiles
from sussus.schedule import model, notice
from sussus.schedule.model import Schedule, ScheduleError
from sussus.scope.targets import normalize_hostname
from sussus.service.report import ReportError, write_reports
from sussus.service.scan import (
    NOT_COMPARED,
    ScanAborted,
    ScanRefused,
    ScanRequest,
    audit_path_for,
    checks_for,
    confirm,
    finalize_findings,
    open_scan,
    plan_scan,
    ssh_confirmation_lines,
    ssh_credential_names,
    ssh_plan,
    store_path_for,
    web_plan,
)
from sussus.ssh.credentials import CredentialsFileError, load_credentials, read_credentials_file
from sussus.ssh.inventory import LOGGED_IN, SshGap
from sussus.ssh.windows import NEEDED
from sussus.ssh.windows_programs import PROGRAM_COMMANDS, list_of
from sussus.store.db import EngagementStore, decision_on
from sussus.vulndb.db import VulnDb
from sussus.vulndb.sync import outdated_text, stale_sources
from sussus.watch.compare import decided_by, told_before, told_by
from sussus.watch.steps import PROGRAM_FLAWS, Step, thing

Prompt = Callable[[str], str]
# Sends the counts-only headline to the desktop; True when it was shown. Given by the
# composition root (sussus.net.notify), so this module starts no process itself.
Notifier = Callable[[str, str], bool]
SECOND_WORD = "schedule"


def _now() -> datetime:
    return datetime.now(UTC)


# -- what a schedule may hold --------------------------------------------------------


def check_schedulable(
    loaded: LoadedEngagement, profile: ScanProfile, ssh_credentials: Path | None
) -> None:
    """Refuse what an unattended run cannot do (docs/scheduled-scans.md section 3)."""
    info = loaded.engagement.info
    if info.basis == "agreement" and not info.recurring:
        raise ScheduleError(
            "engagement.recurring is not true: a schedule of a client engagement needs a "
            "written agreement that allows repeated scans, stated as 'recurring: true'"
        )
    web = web_plan(loaded, profile)
    if web.production_targets:
        raise ScheduleError(
            "a production web target would get form submission or intrusive probes, which "
            "need a person's yes on every run (--confirm-production): not schedulable"
        )
    if web.enabled and any(t.session == "cookie" for t in web.targets):
        raise ScheduleError(
            "a web target has 'session: cookie': a session cookie expires, so it is not schedulable"
        )
    ssh = ssh_plan(loaded, profile)
    if ssh.enabled and ssh_credentials is None:
        raise ScheduleError(
            f"the engagement's ssh section (level {ssh.level}) needs --ssh-credentials"
        )
    if ssh_credentials is not None and not ssh.enabled:
        raise ScheduleError("--ssh-credentials was given, but this scan logs in nowhere")
    if ssh_credentials is not None:
        names = ssh_credential_names(loaded, profile)
        try:
            entries = read_credentials_file(ssh_credentials, names)
            other = sorted(e.name for e in entries if e.kind != "key_file")
            if other:
                raise ScheduleError(
                    f"credential {', '.join(other)}: a schedule takes key files without a "
                    "passphrase only (no agent, password or prompt)"
                )
            load_credentials(ssh_credentials, names, None)
        except CredentialsFileError as exc:
            raise ScheduleError(f"--ssh-credentials: {exc}") from None


# -- add / remove --------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ScheduleSetup:
    engagement_file: Path
    profile_id: str
    profiles_dir: Path
    ports: str | None
    engine: str
    ssh_credentials: Path | None
    data_dir: Path
    audit_dir: Path
    db: Path
    every: str
    hours: str
    expires: datetime | None
    min_severity: Severity
    toast: bool


def _profile(profiles_dir: Path, profile_id: str) -> ScanProfile:
    try:
        return get_profile(load_profiles(profiles_dir), profile_id)
    except ProfileError as exc:
        raise ScheduleError(str(exc)) from None


def _audit(audit_dir: Path, engagement_id: str, event: str, data: dict[str, Any]) -> None:
    with AuditLog(audit_path_for(audit_dir, engagement_id)) as audit:
        audit.write(event, data, durable=True)


def confirmation_question(
    loaded: LoadedEngagement, setup: ScheduleSetup, profile: ScanProfile
) -> str:
    logins = "".join(f"{line}\n" for line in ssh_confirmation_lines(ssh_plan(loaded, profile)))
    info = loaded.engagement.info
    who = (
        "your own systems or lab"
        if info.basis == "own_system"
        else f"{info.client}, authorised by {info.authorized_by.name} ({info.agreement_ref})"
    )
    return (
        f"Engagement {info.id}: {who}.\n"
        f"Sussus will scan it unattended, {setup.every}, within {setup.hours} local time, "
        "until the schedule expires.\n"
        f"{logins}"
        "Type the engagement id to confirm the authorisation covers repeated scans: "
    )


def add_schedule(
    setup: ScheduleSetup,
    name: str,
    *,
    identity: dict[str, str],
    prompt: Prompt,
    now: datetime | None = None,
) -> tuple[Path, Schedule]:
    """Check, ask twice, write the schedule file and audit it. Sends nothing."""
    moment = now or _now()
    loaded = load_engagement(setup.engagement_file)
    eng = loaded.engagement
    profile = _profile(setup.profiles_dir, setup.profile_id)
    every, hours = model.Every.parse(setup.every), model.Hours.parse(setup.hours)
    if not hours.covers(every):
        raise ScheduleError(f"--every {every} starts outside --hours {hours}")
    check_schedulable(loaded, profile, setup.ssh_credentials)
    try:
        plugins = checks_for(profile)
        planned = plan_scan(loaded, setup.ports or profile.ports, checks=plugins, profile=profile)
    except ScanRefused as exc:
        raise ScheduleError(exc.message) from None
    if planned.plan.window_state == "ended":
        raise ScheduleError("the engagement's time window has ended")
    expires = model.expiry(moment, eng.info.window.end, setup.expires)
    if expires <= moment:
        raise ScheduleError("the schedule would expire before its first run")
    path = model.schedule_path(setup.data_dir, eng.info.id, name)
    if path.exists():
        raise ScheduleError(f"schedule {name!r} exists: remove it first")
    if prompt(confirmation_question(loaded, setup, profile)).strip() != eng.info.id:
        raise ScheduleError("engagement id did not match; nothing was written")
    if prompt(f"Type '{SECOND_WORD}' to allow unattended runs: ").strip() != SECOND_WORD:
        raise ScheduleError(f"'{SECOND_WORD}' was not typed; nothing was written")
    schedule = Schedule(
        name=name,
        engagement_id=eng.info.id,
        engagement_file=str(loaded.path.resolve()),
        engagement_sha256=loaded.sha256,
        profile=profile.id,
        profile_sha256=model.profile_sha256(profile.record()),
        ports=setup.ports,
        engine=setup.engine,
        ssh_credentials=None
        if setup.ssh_credentials is None
        else str(setup.ssh_credentials.resolve()),
        data_dir=str(setup.data_dir.resolve()),
        audit_dir=str(setup.audit_dir.resolve()),
        db=str(setup.db.resolve()),
        profiles_dir=str(setup.profiles_dir.resolve()),
        every=str(every),
        hours=str(hours),
        expires=expires,
        notify=model.Notify(min_severity=setup.min_severity, toast=setup.toast),
        confirmed=model.Confirmation(
            os_user=identity["os_user"],
            operator=identity["operator"],
            at=moment,
            login_list=model.LOGIN_LIST,
        ),
    )
    _audit(setup.audit_dir, eng.info.id, "schedule_confirmed", schedule.record())
    model.save(path, schedule)
    return path, schedule


def remove_schedule(path: Path, identity: dict[str, str]) -> Schedule:
    schedule = model.load(path)
    _audit(
        Path(schedule.audit_dir),
        schedule.engagement_id,
        "schedule_removed",
        {"schedule": schedule.name, **identity},
    )
    path.unlink()
    model.state_path(path).unlink(missing_ok=True)
    return schedule


# -- run -----------------------------------------------------------------------------


@dataclass(slots=True)
class RunResult:
    notice: notice.Notice
    refused: str | None = None
    shown: bool | None = None  # the desktop notification; None: none was to be shown
    written: bool = False  # the notice was written to notices.jsonl
    lines: list[str] = field(default_factory=list)
    held_back: list[str] | None = None  # None: the run did not get as far as its notice


def _refuse(schedule: Schedule, result: RunResult, reason: str, identity: dict[str, str]) -> None:
    result.refused = reason
    result.notice.kind = "problem"
    result.notice.status = "refused"
    result.notice.problems.append(f"run refused: {reason}")
    try:
        _audit(
            Path(schedule.audit_dir),
            schedule.engagement_id,
            "schedule_refused",
            {"schedule": schedule.name, "reason": reason, **identity},
        )
    except (AuditError, OSError) as exc:
        result.notice.problems.append(f"the refusal could not be audited: {exc}")


def _previous_scan(
    store: EngagementStore, engagement_id: str, name: str, current: str
) -> str | None:
    return next(iter(_earlier_runs(store, engagement_id, name, current)), None)


# How a notice words the reasons of ``SshGap`` that are no login result.
_GAP_REASONS = {
    "not_in_scan": "not among the scanned hosts",
    "no_result": "no result",
    "package_list": "package list not read to its end",
    "module_streams": "module streams not read",
}


def _no_list_to_read(gap: SshGap, scan: ScanSnapshot) -> bool:
    """The host answered, and Sussus knows no package database for its system."""
    record = scan.ssh_hosts.get(gap.host) or {}
    return (
        gap.reason == "package_list"
        and record.get("package_format") is None
        and bool(record.get("os") or record.get("kernel"))
    )


def _login_problems(store: EngagementStore, scan: ScanSnapshot) -> dict[str, str]:
    """Hosts the scan was to log in to and did not read to the end, with the reason: those the
    report names under Coverage gaps, and on Windows also what gave no answer. Not a host that
    was read, and whose packages no source of advisories covers, or whose system has no package
    database that Sussus knows: that is the same every night."""
    records = list(scan.ssh_hosts.values())
    gaps = scan_ssh_gaps(records, store.tasks(scan.scan.id), scan.hosts, scan.info)
    problems = {
        gap.host: _GAP_REASONS.get(gap.reason, gap.reason)
        for gap in gaps
        if gap.key != "ssh_not_matched" and not _no_list_to_read(gap, scan)
    }
    for host, record in scan.ssh_hosts.items():
        if record.get("status") != LOGGED_IN or record.get("platform") != "windows":
            continue
        failed = [c.get("id") for c in record.get("commands") or [] if c.get("error")]
        if not {*failed} <= {*PROGRAM_COMMANDS}:
            continue  # the gap names the command
        info = record.get("windows") or {}
        unread = [command for command, name in NEEDED.items() if info.get(name) is None]
        dotnet = (record.get("matching") or {}).get("dotnet") or {}
        if not unread and dotnet.get("reason") == "not_read":
            unread = ["win-dotnet"]
        if unread:
            problems[host] = f"no answer from {', '.join(unread)}"
        elif (programs := list_of(record)) is not None and not programs.read:
            problems.setdefault(host, "the list of installed programs was not read to its end")
        elif programs is not None and programs.unread:
            problems.setdefault(host, "the versions of SQL Server or Office were not read")
        elif programs is not None:
            # Not one that the database had nothing about: the sources that lack are told.
            left = without_build(record, programs).items()
            if named := sorted(name for name, why in left if why != "no_msrc"):
                what = "version" if len(named) == 1 else "versions"
                problems.setdefault(host, f"the {what} of {', '.join(named)} not found")
    return problems


def _not_to_the_end(store: EngagementStore, scan: ScanSnapshot) -> list[str]:
    """Hosts whose port scan, checks or web application tests did not finish, as the report
    names them under Coverage gaps. A web application no host was found for is named itself."""
    names = [h.address for h in scan.hosts if not h.complete]
    records = list(scan.ssh_hosts.values())
    completed = scan.scan.status == "completed"
    tasks = store.tasks(scan.scan.id)
    for gap in scan_stage_gaps(tasks, scan.hosts, scan.info, records, completed=completed):
        if gap.key != "checks_off":  # the operator's choice, and the same every night
            names += gap.hosts or (gap.web_target,)
    return list(dict.fromkeys(names))


# In a run's scan_info: the ids of the findings its notice left open; None until it was made.
HELD_BACK = "held_back"


def _earlier_runs(store: EngagementStore, engagement_id: str, name: str, current: str) -> list[str]:
    """The schedule's runs before ``current`` whose notice was made, the newest first. One that
    died before that told nobody what it found. (Runs from before this was recorded count.)"""
    scans = [s.id for s in store.scans(engagement_id)]
    if current in scans:
        scans = scans[: scans.index(current)]
    infos = [(scan_id, store.scan_info(scan_id)) for scan_id in reversed(scans)]
    return [
        scan_id
        for scan_id, info in infos
        if info.get("schedule") == name and info.get(HELD_BACK, []) is not None
    ]


def _unfinished(
    store: EngagementStore, engagement_id: str, name: str, previous: str | None, current: str
) -> int:
    """How many of the schedule's runs since ``previous``, the last one whose notice was made,
    ended before theirs."""
    scans = [s.id for s in store.scans(engagement_id)]
    start = 0 if previous is None else scans.index(previous) + 1
    between = scans[start : scans.index(current)]
    return sum(store.scan_info(scan_id).get("schedule") == name for scan_id in between)


class Judged(NamedTuple):
    """What the earlier run that could tell of a finding said."""

    run: str
    had_it: bool
    new_at: tuple[str, ...]  # the names where it looked, and did not have it
    # It had the same version, and the finding is there because Sussus compares in a new way.
    compared_anew: bool = False


def _news(
    store: EngagementStore,
    engagement_id: str,
    name: str,
    diff: DiffResult,
    new: ScanSnapshot,
    judged_by: dict[str, Judged] | None = None,
) -> tuple[list[Finding], list[str]]:
    """The findings to tell, and the ids of those held back: a login that read less than an
    earlier one makes findings appear that may not be news. They are asked about again in the
    next run, against the last run that did not hold them back, so that a poor night delays
    news and does not lose it. ``judged_by`` gets what the run that had the answer said, by
    finding id."""
    again = set(store.scan_info(diff.old.id).get(HELD_BACK) or ())
    asked = [
        e.finding
        for e in diff.entries
        if e.change is Change.NEW
        or (e.change is Change.UNCHANGED and e.previous is not None and e.previous.id in again)
    ]
    standing: dict[str, str] = {}
    due = _logins_due(store, new)
    # One earlier run in memory at a time: there can be hundreds.
    for scan_id in _earlier_runs(store, engagement_id, name, new.scan.id):
        left = [f for f in asked if f.id not in standing]
        if not left:
            break
        run = ScanSnapshot.from_store(store, scan_id)
        held = set(run.info.get(HELD_BACK) or ())
        on_host: dict[str, list[Finding]] = {f.host: [] for f in left}
        for g in run.findings:
            if g.host in on_host:
                on_host[g.host].append(g)
        views = {host: dataclasses.replace(run, findings=found) for host, found in on_host.items()}
        for f in left:
            view = views[f.host]
            if answer := _standing(f, new, view, held, due):
                standing[f.id] = answer
                if judged_by is not None:
                    same = _same(f, new, view)
                    new_at = tuple(new_names(f, same, view, new))
                    anew = not same and compared_anew(f, view, new)
                    judged_by[f.id] = Judged(scan_id, bool(same), new_at, anew)
    told = [f for f in asked if standing.get(f.id, "news") == "news"]
    other = {f.id for f in told}
    servers = [f for f in new.findings if f.plugin_id == OPENSSH_PLUGIN_ID and f.host in due]
    for f in servers:
        if f.cve and f.id not in other and _answered_by_login(store, engagement_id, name, new, f):
            standing[f.id] = "held"
    return told, [f.id for f in new.findings if standing.get(f.id) == "held"]


def _answered_by_login(
    store: EngagementStore, engagement_id: str, name: str, new: ScanSnapshot, f: Finding
) -> bool:
    """Whether the last login that read the host's OpenSSH packages answered what this scan
    says of the server from the network: it is a build from GitHub."""
    for scan_id in _earlier_runs(store, engagement_id, name, new.scan.id):
        windows = _login_of(store, scan_id, f.host).get("windows") or {}
        if windows.get("openssh_packages") is not None:
            return held_back(f, ScanSnapshot.from_store(store, scan_id), new)
    return False


def _known(diff: DiffResult, news: list[Finding], held: list[str]) -> list[DiffEntry]:
    """The new scan's findings that are no news, and not held back either."""
    other = {f.id for f in news} | set(held)
    return [
        entry
        for entry in diff.entries
        if entry.change in (Change.NEW, Change.UNCHANGED) and entry.finding.id not in other
    ]


def _urgency(
    store: EngagementStore,
    engagement_id: str,
    diff: DiffResult,
    new: ScanSnapshot,
    news: list[Finding],
    known: list[DiffEntry],
    judged_by: Mapping[str, Judged],
) -> notice.Urgency:
    """What was told of the new scan's findings until now (docs/new-cves.md section 5)."""
    history = _History(store, engagement_id, new)
    first, last = history.scans[0], diff.old.id
    now = told_by(store, new.scan.id)
    steps, by_watch = history.told_since(last)
    before, compared, kept = dict(steps), set(by_watch), {thing(f) for f in news}
    new_at: dict[str, str] = {}
    anew = {finding_id for finding_id, judged in judged_by.items() if judged.compared_anew}

    def count_from(run: str, what: str, *names: str) -> dict[str, Step]:
        """What was told of ``what`` since ``run``, also under other ``names``."""
        steps, by_watch = history.told_since(run)
        if what in by_watch:
            compared.add(what)
        told: dict[str, Step] = {}
        for name in (*names, what):
            told |= steps.get(name, {})
        return told

    for finding in news:
        what = thing(finding)
        judged = judged_by.get(finding.id, Judged(first, False, ()))
        if finding.plugin_id in PROGRAM_FLAWS:
            # Its id says nothing of what was told: an update or a poor night changes it.
            before[what] = count_from(history.same_since(finding), what)
        elif judged.run != last:
            before[what] = count_from(judged.run, what)
        # What was told of it at one name says nothing about another.
        told_at = history.told_since(judged.run)[1].get(what, set())
        if (judged.had_it or told_at) and (added := set(judged.new_at) - told_at):
            compared.discard(what)
            new_at[finding.id] = site_names(added)
    for entry in known:
        finding, previous, what = entry.finding, entry.previous, thing(entry.finding)
        names = () if previous is None else (thing(previous),)  # it may have got another id
        # The last run cannot tell when its login failed, for example.
        judged = judged_by.get(finding.id, Judged(first, False, ()))
        run = last if previous is not None else judged.run
        told = count_from(run, what, *names)
        if not history.kept_steps(run):
            # Made without a database, or before the steps were kept (store schema 9).
            earlier, had = history.last_that_kept(run, finding, {what, *names})
            if earlier is None:
                told = now.get(what, {}) | told  # told, unless something says at which step
            elif had:
                told = count_from(earlier, what, *names)
            else:  # it was new in a run that could not know whether it is exploited
                told = {c: min(s, Step.SERIOUS) for c, s in now.get(what, {}).items()} | told
        before[what] = told
        kept.add(what)
        # One login names fewer flaws of the same Windows than another, and older data does.
        # A finding without flaws that was told is not worse whatever that walk finds.
        unnamed = bool(finding.cve) and told.keys() == {""}
        if what != finding.id and (unnamed or notice.Urgency(before, now).worse(what)):
            before[what] = count_from(history.same_since(finding), what)
        # A program has one finding for all its flaws: a new way of comparing adds some to it.
        more = finding.plugin_id in PROGRAM_FLAWS and notice.Urgency(before, now).worse(what)
        if more and compared_anew(finding, ScanSnapshot.from_store(store, run), new):
            anew.add(finding.id)
    # The operator accepted what the scans until then showed, also those outside this schedule.
    triage = store.active_triage(datetime.fromisoformat(new.scan.started_at).date())
    for finding in (*news, *(entry.finding for entry in known)):
        if (decision := decision_on(finding, triage)) is not None:
            what = thing(finding)
            seen = history.seen_until(decision.decided_at).get(what, {})
            told = before.get(what, {})
            before[what] = {
                cve: max(seen.get(cve, Step.NONE), told.get(cve, Step.NONE)) for cve in seen | told
            }
    decided = decided_by(store, new.scan.id)
    return notice.Urgency(before, now, compared, decided, kept, new_at, anew)


class _History:
    """The engagement's scans before ``new``, asked for what they told and what they saw."""

    def __init__(self, store: EngagementStore, engagement_id: str, new: ScanSnapshot) -> None:
        self._store, self._engagement_id, self._new = store, engagement_id, new
        scans = [scan.id for scan in store.scans(engagement_id)]
        self.scans = scans[: scans.index(new.scan.id)]
        self._infos = {scan_id: store.scan_info(scan_id) for scan_id in self.scans}
        # A run that died before its notice told nobody anything, and no run told what it
        # held back.
        self._untold = {i: one[HELD_BACK] for i, one in self._infos.items() if HELD_BACK in one}
        # Nor did a scan outside this schedule tell it anything: its own notice may have had a
        # higher limit, or none, as after a scan by hand and the first run of a schedule.
        mine = new.info.get("schedule")
        self._untold |= {i: None for i, one in self._infos.items() if one.get("schedule") != mine}
        self._told: dict[str, tuple[dict[str, dict[str, Step]], dict[str, set[str]]]] = {}
        self._seen: dict[str, dict[str, dict[str, Step]]] = {}
        self._had: dict[str, dict[str, set[str]]] = {}
        self._programs: dict[str, dict[str, dict[str, Any]]] = {}

    def told_since(self, run: str) -> tuple[dict[str, dict[str, Step]], dict[str, set[str]]]:
        if run not in self._told:
            self._told[run] = told_before(
                self._store, self._engagement_id, run, self._new, self._untold
            )
        return self._told[run]

    def seen_until(self, moment: str) -> dict[str, dict[str, Step]]:
        """What the scans that started before ``moment`` said, whether told or not."""
        if moment not in self._seen:
            until = datetime.fromisoformat(moment)
            later = {
                scan.id: None
                for scan in self._store.scans(self._engagement_id)
                if datetime.fromisoformat(scan.started_at) > until
            }
            self._seen[moment], _ = told_before(
                self._store, self._engagement_id, self.scans[0], self._new, later
            )
        return self._seen[moment]

    def kept_steps(self, run: str) -> bool:
        return "matching" in self._infos[run]

    def last_that_kept(
        self, run: str, finding: Finding, names: Set[str]
    ) -> tuple[str | None, bool]:
        """The last scan before ``run`` that kept its steps and could tell of ``finding``, and
        whether it had it, also under other ``names``. Not one that held it back, or that died
        before its notice. One without it can tell only when the check ran there, by every name
        of the finding that it asked by: a scan of another host cannot, nor a check that was
        sent on to a site that gave no answer."""
        asked = (finding.host, finding.proto, finding.port, finding.plugin_id)
        # The checks of a web program and the matching have one run for all names.
        whole = finding.via == PRODUCT_CHECK or finding.plugin_id in MATCHED_PLUGIN_IDS
        sites = {""} if whole else set(finding.sites or ("",))
        without = None
        for scan_id in reversed(self.scans[: self.scans.index(run)]):
            held = self._untold.get(scan_id, ())
            if held is None or not self.kept_steps(scan_id):
                continue
            ids = {one for name in names for one in self._things_of(scan_id).get(name, ())}
            if ids and not ids <= set(held):
                return scan_id, True
            if not ids:
                without = without or scan_id
                answers = {
                    r.status
                    for r in self._store.check_runs(scan_id)
                    if (r.host, r.proto, r.port, r.plugin_id) == asked
                    if r.site in sites and REST not in r.moved_to
                }
                if answers == {"ran"}:
                    break
        return without, False

    def _things_of(self, scan_id: str) -> dict[str, set[str]]:
        """The ids of a scan's findings, by ``thing``."""
        if scan_id not in self._had:
            had = self._had[scan_id] = {}
            for f in self._store.findings(scan_id):
                had.setdefault(thing(f), set()).add(f.id)
        return self._had[scan_id]

    def same_since(self, finding: Finding) -> str:
        """The first scan after the last one that showed another build of the Windows host,
        another .NET Framework, another OpenSSH server, or an installed program that was gone or
        repaired. What was told before that is of something else: a flaw that comes back is
        news."""
        record = self._new.ssh_hosts.get(finding.host) or {}
        first = self._new.scan.id
        for scan_id in reversed(self.scans):
            if finding.plugin_id == OPENSSH_PLUGIN_ID:
                then = ScanSnapshot.from_store(self._store, scan_id)
                other = shown_gone(finding, self._new, then)
            elif finding.plugin_id in PROGRAM_FLAWS:
                other = self._program_was_other(finding, scan_id)
            else:
                other = read_another(finding, record, _login_of(self._store, scan_id, finding.host))
            if other:
                # That scan has no finding on the program: only what ``watch`` told of it counts.
                return scan_id if finding.plugin_id in PROGRAM_FLAWS else first
            first = scan_id
        return first

    def _program_was_other(self, finding: Finding, scan_id: str) -> bool:
        """Whether a scan showed that the host did not have the installed program then, or had
        another version of it without a known flaw. A list that was not read whole says nothing,
        nor does a name in it that Sussus could not read as the program."""
        program, then = program_of(finding), self._programs_of(scan_id).get(finding.host)
        if program is None or then is None or thing(finding) in self._things_of(scan_id):
            return False
        about = [p for p in PROGRAMS if p.key == program[0]]
        others = (*then["not_compared"], *then["resembling"])
        if any(is_about(name, p, program[1]) for name in others for p in about):
            return False
        # The finding shows that the program is there, also when a list was not read whole.
        record = self._new.ssh_hosts.get(finding.host) or {}
        login = _login_of(self._store, scan_id, finding.host)
        if program_now(finding, login, record).unsure == "not_read":
            return False  # its own command gave no answer
        now = (record.get("matching") or {}).get("programs") or {"judged": []}
        had, has = (
            [
                (o["versions"], o.get("parts"))
                for o in one["judged"]
                if (o["program"], o["line"]) == program
            ]
            for one in (then, now)
        )
        return had != has

    def _programs_of(self, scan_id: str) -> dict[str, dict[str, Any]]:
        """What a scan judged of the installed programs, by host: where the list was read whole
        and compared."""
        if scan_id not in self._programs:
            judged = {
                str(one.get("host")): (one.get("matching") or {}).get("programs") or {}
                for one in self._store.ssh_hosts(scan_id)
            }
            self._programs[scan_id] = {
                host: one
                for host, one in judged.items()
                if one.get("checked") and not one["unread"]
            }
        return self._programs[scan_id]


def _login_of(store: EngagementStore, scan_id: str, host: str) -> dict[str, Any]:
    return next((one for one in store.ssh_hosts(scan_id) if one.get("host") == host), {})


def _logins_due(store: EngagementStore, new: ScanSnapshot) -> frozenset[str]:
    """Where the scan was to log in: the hosts with a login result, and the hosts that the
    report names as gaps. A name counts only when DNS gave no answer for it: another one is a gap
    of the place it leads to, which may be a host that is down or an address out of scope."""
    gaps = scan_ssh_gaps(
        list(new.ssh_hosts.values()), store.tasks(new.scan.id), new.hosts, new.info
    )
    answered: dict[str, list[str]] = new.info.get("resolved_names") or {}
    return frozenset(new.ssh_hosts) | (
        {normalize_hostname(gap.host) for gap in gaps} - answered.keys()
    )


def _login_due(host: str, run: ScanSnapshot, due: frozenset[str]) -> bool:
    """Whether a login was to tell of ``host``, so that a later one may. ``run`` is an earlier
    scan: a listed name without an answer from DNS may still lead where it did then. One that
    leads elsewhere now does not, and the host may be another machine."""
    names: dict[str, list[str]] = run.info.get("resolved_names") or {}
    return host in due or any(host in at and name in due for name, at in names.items())


def _same(f: Finding, new: ScanSnapshot, run: ScanSnapshot) -> list[Finding]:
    """The findings of an earlier ``run`` that say what ``f`` says, at any name."""
    return [g for g in run.findings if says_again(f, new, g, run) or same_weakness(f, g)]


def _standing(
    f: Finding, new: ScanSnapshot, run: ScanSnapshot, held: set[str], due: frozenset[str]
) -> str:
    """What an earlier ``run`` says of ``f``: that it is "news", "known" or to be "held" back, or
    "" when an older run has to tell. A login's finding is compared with the last run that could
    tell, others with the last run. ``held``: what that run held back itself. ``due``: where
    ``new`` was to log in. Nothing is held back elsewhere: no later login would tell it."""
    if same := _same(f, new, run):
        if held.issuperset(g.id for g in same):
            return ""
        return "news" if new_names(f, same, run, new) else "known"
    if f.plugin_id in MATCHED_PLUGIN_IDS and run.info.get("vulndb") is None:
        return ""  # it had no database, or the comparison with it failed
    if held_back(f, run, new) and _login_due(f.host, run, due):
        return "held"
    if not f.via.startswith("ssh:") and f.plugin_id != OPENSSH_PLUGIN_ID:
        return "news"
    return "news" if shown_gone(f, new, run) else ""


def run_schedule(
    path: Path,
    *,
    identity: dict[str, str],
    notify: Notifier | None = None,
    now: Callable[[], datetime] = _now,
) -> RunResult:
    """One unattended run. Never raises for a refusal: the result says why, and a
    notice is left (docs/scheduled-scans.md section 5)."""
    schedule = model.load(path)
    started = now()
    result = RunResult(notice.Notice(started, schedule.engagement_id, schedule.name))
    data_dir = Path(schedule.data_dir)
    try:
        _run(path, schedule, result, identity, started)
    except Exception as exc:
        result.notice.status, result.notice.kind = "failed", "problem"
        result.notice.problems.append(f"the run failed: {type(exc).__name__}")
        raise
    finally:
        _deliver(schedule, result, data_dir, notify)
        if result.held_back is not None and result.notice.scan_id is not None:
            # The last step: from here on the next run compares with this one.
            store = EngagementStore(store_path_for(data_dir, schedule.engagement_id))
            try:
                store.update_scan_info(result.notice.scan_id, **{HELD_BACK: result.held_back})
            finally:
                store.close()
    return result


def _run(
    path: Path, schedule: Schedule, result: RunResult, identity: dict[str, str], started: datetime
) -> None:
    try:
        loaded = load_engagement(Path(schedule.engagement_file))
    except (EngagementError, RecursionError) as exc:
        _refuse(schedule, result, f"cannot read the engagement file: {exc}", identity)
        return
    try:
        profile: ScanProfile | None = _profile(Path(schedule.profiles_dir), schedule.profile)
    except ScheduleError:
        profile = None
    window = loaded.engagement.info.window.state(started)
    logins = None if profile is None else ssh_plan(loaded, profile)
    reason = model.refusal(
        schedule,
        now=started,
        engagement_sha256=loaded.sha256,
        profile_hash=None if profile is None else model.profile_sha256(profile.record()),
        window_state=window,
        previous_run=model.last_run(path),
        login_level=logins.level if logins is not None and logins.enabled else None,
    )
    if reason is None and profile is not None:
        creds = None if schedule.ssh_credentials is None else Path(schedule.ssh_credentials)
        try:
            check_schedulable(loaded, profile, creds)
        except ScheduleError as exc:
            reason = str(exc)
    if reason is not None or profile is None:
        _refuse(schedule, result, reason or "the profile cannot be read", identity)
        return
    model.mark_run(path, started, None)
    _scan(path, schedule, loaded, profile, result, identity, started)


def _scan(
    path: Path,
    schedule: Schedule,
    loaded: LoadedEngagement,
    profile: ScanProfile,
    result: RunResult,
    identity: dict[str, str],
    started: datetime,
) -> None:
    eng = loaded.engagement
    data_dir, audit_dir, db = Path(schedule.data_dir), Path(schedule.audit_dir), Path(schedule.db)
    store_path = store_path_for(data_dir, eng.info.id)
    credentials = None
    try:
        plugins = checks_for(profile)
        ports = schedule.ports or profile.ports
        planned = plan_scan(loaded, ports, checks=plugins, profile=profile)
        if schedule.ssh_credentials is not None:
            credentials = load_credentials(
                Path(schedule.ssh_credentials), ssh_credential_names(loaded, profile), None
            )
        request = ScanRequest(
            loaded=loaded,
            planned=planned,
            identity={
                **identity,
                "schedule": schedule.name,
                "schedule_confirmed_by": schedule.confirmed.operator,
                "schedule_confirmed_at": schedule.confirmed.at.isoformat(),
            },
            audit_path=audit_path_for(audit_dir, eng.info.id),
            store_path=store_path,
            vulndb_path=db,
            engine=schedule.engine,
            skip_discovery=profile.skip_discovery,
            plugins=plugins,
            profile=profile,
            ssh_credentials=credentials,
        )
        # The window, the SSH plan and its files, as for `sussus scan`; the
        # engagement id stands for the confirmation given at `schedule add`.
        confirm(request, eng.info.id, None)
        session = open_scan(request, f"schedule:{schedule.name}")
    except (ScanRefused, CredentialsFileError) as exc:
        _refuse(schedule, result, getattr(exc, "message", str(exc)), identity)
        return
    except AuditError as exc:
        _refuse(schedule, result, f"the audit log is busy or damaged: {exc}", identity)
        return
    scan_id = session.scan_id
    result.notice.scan_id = scan_id
    model.mark_run(path, started, scan_id)
    store = EngagementStore(store_path)
    try:
        store.update_scan_info(scan_id, schedule=schedule.name, **{HELD_BACK: None})
    finally:
        store.close()
    # The schedule's hours end like the engagement window: the scan stops and keeps
    # what it finished; its unfinished hosts are "not re-tested" in the diff.
    left = schedule.window.remaining(started.astimezone())
    timer = threading.Timer(max(1.0, left.total_seconds()) if left else 1.0, session.request_stop)
    timer.daemon = True
    timer.start()
    try:
        outcome = session.run()
    except (ScanRefused, ScanAborted) as exc:
        result.notice.status = "failed"
        result.notice.kind = "problem"
        result.notice.problems.append(f"the scan stopped: {getattr(exc, 'message', exc)}")
        return
    finally:
        timer.cancel()
    summary = outcome.summary
    result.notice.status = summary.status
    result.notice.audit_head = outcome.audit_head
    findings = finalize_findings(summary, scan_id, store_path, db)
    if findings.error is not None:
        what = NOT_COMPARED if findings.findings else "findings could not be computed"
        result.notice.problems.append(f"{what}: {findings.error}")
    _compare(schedule, loaded, request, scan_id, summary.status, result, started)


def _compare(
    schedule: Schedule,
    loaded: LoadedEngagement,
    request: ScanRequest,
    scan_id: str,
    status: str,
    result: RunResult,
    started: datetime,
) -> None:
    eng = loaded.engagement
    store = EngagementStore(request.store_path)
    try:
        previous = _previous_scan(store, eng.info.id, schedule.name, scan_id)
        new = ScanSnapshot.from_store(store, scan_id)
        old = None if previous is None else ScanSnapshot.from_store(store, previous)
        comparison = None if old is None else diff_scans(old, new)
        result.notice.previous_scan = previous
        result.notice.previous_at = None if old is None else old.scan.started_at
        unfinished = _unfinished(store, eng.info.id, schedule.name, previous, scan_id)
        held: list[str] = []
        if old is not None and comparison is not None:
            judged_by: dict[str, Judged] = {}
            news, held = _news(store, eng.info.id, schedule.name, comparison, new, judged_by)
            known = _known(comparison, news, held)
            notice.changes(
                result.notice,
                news,
                old.hosts,
                new.hosts,
                store.active_triage(started.date()),
                schedule.notify.min_severity,
                _urgency(store, eng.info.id, comparison, new, news, known, judged_by),
                [entry.finding for entry in known],
                {e.finding.id: e.detail for e in comparison.entries if e.change is Change.NEW},
            )
        result.held_back = held
        if outdated := new.info.get("vulndb_outdated"):
            result.notice.problems.append(outdated_text(outdated))
        incomplete = _not_to_the_end(store, new)
        no_login = _login_problems(store, new)
        lang = eng.report.language
        plugins = {p.meta.id: p.meta for p in request.plugins or ()}
        try:
            written = write_reports(
                loaded,
                store,
                scan_id,
                lang=lang,
                plugins=plugins,
                out_dir=Path(schedule.data_dir) / eng.info.id / "reports",
                formats=("html", "actions"),
                baseline=previous,
            )
            result.notice.report = str(written.paths[0])
        except ReportError as exc:
            result.notice.problems.append(f"the report could not be written: {exc}")
    finally:
        store.close()
    stale: list[str] = []
    db = Path(schedule.db)
    if db.is_file():
        with VulnDb(db, read_only=True) as vdb:
            stale = stale_sources(vdb, started)
    else:
        stale = ["no database"]
    notice.housekeeping(
        result.notice,
        now=started,
        expires=schedule.expires,
        stale=stale,
        incomplete=incomplete,
        status=status,
        no_login=no_login,
        unfinished=unfinished,
    )


def _deliver(
    schedule: Schedule, result: RunResult, data_dir: Path, notify: Notifier | None
) -> None:
    item = result.notice
    if not item.worth_telling:
        return
    notice.append(notice.notices_path(data_dir, schedule.engagement_id), item)
    result.written = True
    if notify is not None and schedule.notify.toast:
        result.shown = notify(f"Sussus: {schedule.name}", item.headline())
