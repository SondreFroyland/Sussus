"""Everything a report shows about one scan, gathered from the engagement store.

The writers (HTML, JSON, CSV) only format a ``ReportData``; they never query
the store or the network. Text that depends on the language (plugin names,
descriptions, remediation) is resolved here, so every writer shows the same
words.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from sussus import __version__
from sussus.discovery.models import Host
from sussus.engagement.models import Engagement, EngagementError, parse_engagement
from sussus.engagement.ssh import SshLevel
from sussus.engagement.web import LEVELS, WebLevel, level_rank
from sussus.findings.models import CheckRun, ComponentSeen, Finding, ProgramSeen, Severity
from sussus.findings.priority import priority, sort_key
from sussus.findings.verdict import StageGap
from sussus.matching.windows_settings import TRANSLATIONS as SETTINGS_TEXTS
from sussus.plugins.api import PluginMeta
from sussus.report.diff import DiffResult, about_another_name, sites_not_asked
from sussus.report.since import SinceScan, since_scan
from sussus.report.verdict import (
    HostVerdict,
    assess_hosts,
    counted_runs,
    scan_ssh_gaps,
    scan_stage_gaps,
)
from sussus.scope.addresses import by_address, normalize_ip
from sussus.ssh.inventory import SshGap
from sussus.store.db import EngagementStore, ScanRecord, TaskRecord, TriageRecord, decision_on
from sussus.web.checks import page_check_metas
from sussus.web.dom import DOM_META
from sussus.web.intrusive import intrusive_metas
from sussus.web.probes import probe_metas
from sussus.web.submit import form_metas

type Lang = Literal["nb", "en"]
LANGUAGES: tuple[Lang, ...] = ("nb", "en")


@dataclass(frozen=True, slots=True)
class ReportFinding:
    finding: Finding
    priority: float | None  # None: unrated
    first_seen: str  # ISO time this finding id was first seen in any scan of the store
    # In the report's language when the plugin offers a translation, else English.
    name: str
    description: str
    remediation: str
    translated: bool  # False: the text above is the plugin's English
    # The decision that held on this finding when the report was built. None
    # when there is none or it has expired: an expired decision changes nothing.
    triage: TriageRecord | None = None


@dataclass(frozen=True, slots=True)
class SshNotRun:
    """The engagement asks for SSH login, but the scan's profile turned it off.

    A coverage gap of the whole scan, stated in the report only. It is not one of
    ``ssh_gaps`` and does not touch the host assessment: the operator chose the
    narrower profile, which is not a login that was tried and failed."""

    level: SshLevel  # what the engagement asks for
    hosts: tuple[str, ...]  # hosts this scan recorded that an ``ssh.targets`` entry names

    def record(self) -> dict[str, object]:
        """JSON-native form, for the JSON report."""
        return {
            "reason": "level_off_in_profile",
            "level": self.level,
            "hosts": list(self.hosts),
        }


@dataclass(frozen=True, slots=True)
class WebReduced:
    """The scan's profile turned off or lowered the web testing the engagement asks for.

    Like ``SshNotRun`` a coverage gap of the whole scan, stated in the report only:
    the host assessment does not count it."""

    level: WebLevel  # what the engagement asks for
    scan_level: WebLevel  # what the scan ran at; "off": no web testing
    intrusive_off: bool  # the engagement allows intrusive probes, the scan had none
    targets: tuple[str, ...]  # labels of the engagement's ``web.targets``

    @property
    def reason(self) -> str:
        if self.scan_level == "off":
            return "level_off_in_profile"
        if level_rank(self.scan_level) < level_rank(self.level):
            return "level_lowered_in_profile"
        return "intrusive_off_in_profile"

    def record(self) -> dict[str, object]:
        """JSON-native form, for the JSON report."""
        return {
            "reason": self.reason,
            "level": self.level,
            "scan_level": self.scan_level,
            "intrusive_off": self.intrusive_off,
            "targets": list(self.targets),
        }


@dataclass(frozen=True, slots=True)
class Baseline:
    """What the list of actions needs of the scan that the report compares with, beside its
    findings, which are in ``ReportData.diff``."""

    hosts: list[Host]
    ssh_hosts: list[dict[str, Any]]
    components: list[ComponentSeen]


@dataclass(frozen=True, slots=True)
class ReportData:
    lang: Lang
    generated_at: datetime
    sussus_version: str  # of the report; the scan's own is in ``info``
    scan: ScanRecord
    # Parsed from the engagement file stored with the scan. None for a scan made
    # before schema 2 when no file was given, or when the stored file no longer
    # parses (``engagement_note`` says why).
    engagement: Engagement | None
    engagement_sha256: str
    engagement_note: str
    info: dict[str, Any]  # store.scan_info: ports, engine, checks, vulndb, notes, ...
    hosts: list[Host]
    findings: list[ReportFinding]  # open, sorted by priority, highest first
    # Findings a triage decision held on when the report was built: shown in
    # their own section with the reason, and counted on the cover, never
    # dropped. An expired decision leaves its finding in ``findings``.
    suppressed: list[ReportFinding]
    check_runs: list[CheckRun]
    tasks: list[TaskRecord]
    diff: DiffResult | None = None  # set when the report compares with a baseline scan
    baseline: Baseline | None = None  # set together with ``diff``
    # Check name in the report's language per plugin id, for findings this scan
    # lacks (a baseline's closed findings).
    check_names: Mapping[str, str] = field(default_factory=dict)
    # The checks of one web program each (``PluginMeta.program``).
    program_checks: frozenset[str] = frozenset()
    # One summary per web target the scan finished (store.web_targets).
    web_targets: list[dict[str, Any]] = field(default_factory=list)
    # One record per host the SSH stage handled (store.ssh_hosts), logged in or not.
    ssh_hosts: list[dict[str, Any]] = field(default_factory=list)
    # The hosts among them, and those without a record, that were not read to the end.
    ssh_gaps: list[SshGap] = field(default_factory=list)
    # Checks and web applications that did not run to their end, or were turned off.
    stage_gaps: list[StageGap] = field(default_factory=list)
    # Set when the profile turned off the SSH login the engagement asks for: there
    # are no ``ssh_hosts`` then, and nothing else in the data says why.
    ssh_not_run: SshNotRun | None = None
    # Set when the profile turned off or lowered the web testing the engagement asks
    # for: ``web_targets`` shows what was crawled, not what the engagement wanted.
    web_reduced: WebReduced | None = None
    # (host, port, URL): sites that a port sends visitors to and the checks did not ask.
    sites_not_asked: list[tuple[str, int, str]] = field(default_factory=list)
    # Every decision that held when the report was built, also on findings this
    # scan does not have (a baseline's closed or not re-tested ones), for ``diff``.
    triage: dict[str, TriageRecord] = field(default_factory=dict)
    # One assessment per host (report/verdict.py): Sussus's suggestion and, where
    # set, the operator's level for this scan.
    verdicts: list[HostVerdict] = field(default_factory=list)
    # The web programs recognised, at each name asked, and what their checks answered.
    programs: list[ProgramSeen] = field(default_factory=list)
    # The products read on each service, which matching looked up when there was a database.
    components: list[ComponentSeen] = field(default_factory=list)
    # What ``sussus watch`` found on this scan's data afterwards; None: never compared.
    since: SinceScan | None = None
    # By host, made when they are first asked for: the tables have a row for each host.
    _by_host: dict[str, list[ReportFinding]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )
    _runs: dict[str, list[CheckRun]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )

    def count(self, severity: Severity) -> int:
        """Open findings of this severity. Suppressed ones are counted apart."""
        return sum(1 for f in self.findings if f.finding.severity is severity)

    def count_suppressed(self, severity: Severity) -> int:
        return sum(1 for f in self.suppressed if f.finding.severity is severity)

    def all_findings(self) -> list[ReportFinding]:
        """Everything the scan found, open first; what JSON and CSV must carry."""
        return [*self.findings, *self.suppressed]

    def found_on(self, host: str) -> Sequence[ReportFinding]:
        """Everything the scan found on a host, open first."""
        if not self._by_host:
            for item in self.all_findings():
                self._by_host.setdefault(item.finding.host, []).append(item)
        return self._by_host.get(host, ())

    def runs_on(self, host: str) -> Sequence[CheckRun]:
        if not self._runs:
            for run in self.check_runs:
                self._runs.setdefault(run.host, []).append(run)
        return self._runs.get(host, ())


def shown_at(host: str, port: int | None, proto: str) -> str:
    """ "192.0.2.5:443/tcp", "[2001:db8::1]:53/udp", "192.0.2.5/tcp"."""
    shown = f"[{host}]" if ":" in host and port is not None else host
    return f"{shown}/{proto}" if port is None else f"{shown}:{port}/{proto}"


PRODUCT_PLUGIN_ID = "web-product"
_PRODUCT_TITLE = " recognised"


def kev_known(report: ReportData) -> bool:
    """Whether CISA's catalogue was in the database that the scan was compared with."""
    sources = report.info.get("vulndb") or []
    return any(
        isinstance(s, dict) and s.get("source") == "kev" and s.get("last_success") for s in sources
    )


def with_product(finding: Finding, name: str) -> str:
    """``name``, the check's name in the report's language, with the program a
    ``web-product`` finding is about: "Webprogram gjenkjent" says nothing alone."""
    if (
        finding.plugin_id != PRODUCT_PLUGIN_ID
        or name == finding.title
        or not finding.title.endswith(_PRODUCT_TITLE)
    ):
        return name
    return f"{name}: {finding.title.removesuffix(_PRODUCT_TITLE)}"


def _texts(finding: Finding, meta: PluginMeta | None, lang: Lang) -> tuple[str, str, str, bool]:
    if meta is None:
        local = SETTINGS_TEXTS.get(finding.plugin_id, {}).get(lang)
        if local is not None:
            return local.name, local.description, local.remediation, True
        return finding.title, finding.description, finding.remediation, lang == "en"
    if lang != "en" and lang in meta.translations:
        text = meta.translations[lang]
        return with_product(finding, text.name), text.description, text.remediation, True
    return with_product(finding, meta.name), finding.description, finding.remediation, lang == "en"


def _texts_name(meta: PluginMeta, lang: Lang) -> str:
    text = meta.translations.get(lang) if lang != "en" else None
    return meta.name if text is None else text.name


def _baseline(store: EngagementStore, scan_id: str) -> Baseline:
    return Baseline(store.hosts(scan_id), store.ssh_hosts(scan_id), store.components(scan_id))


def _ssh_not_run(
    engagement: Engagement | None, info: Mapping[str, Any], hosts: list[Host]
) -> SshNotRun | None:
    """Whether the scan's profile turned the engagement's SSH login off.

    Read from what the scan stored: its copy of the engagement and its profile. Both
    are as old as the ``ssh`` section itself, so this holds for every scan that could
    have logged in. A scan without a recorded profile gives None: not known. A host
    carries one of the names that resolved to it; ``resolved_names`` has them all."""
    profile = info.get("profile")
    if engagement is None or not isinstance(profile, dict) or profile.get("ssh") != "off":
        return None
    plan = engagement.ssh.plan()
    if not plan.enabled:
        return None
    listed = engagement.scope.include_hostnames
    resolved: dict[str, list[str]] = info.get("resolved_names") or {}
    named: list[str] = []
    for host in hosts:
        names = {*host.hostnames, *(name for name, at in resolved.items() if host.address in at)}
        if plan.entries_for(normalize_ip(host.address), listed & names):
            named.append(host.address)
    return SshNotRun(plan.level, tuple(named))


def _web_reduced(engagement: Engagement | None, info: Mapping[str, Any]) -> WebReduced | None:
    """Whether the scan's profile turned off or lowered the engagement's web testing.

    Read from what the scan stored: its copy of the engagement against the web plan it
    ran with. Only the profile makes the two differ (``service.scan.web_plan``). All
    three are at least as old as the ``web`` section itself. When one is missing or
    not readable, None: not known. An engagement file given now does not stand in for
    a missing copy, as it may ask for something else than the scan did."""
    ran = info.get("web")
    if not isinstance(info.get("engagement_yaml"), str):
        return None
    if engagement is None or not isinstance(info.get("profile"), dict) or not isinstance(ran, dict):
        return None
    asked = engagement.web.plan()
    scan_level = next((level for level in LEVELS if level == ran.get("level")), None)
    if scan_level is None:
        return None
    reduced = WebReduced(
        level=asked.level,
        scan_level=scan_level,
        intrusive_off=asked.intrusive and ran.get("intrusive") is False,
        targets=tuple(target.label for target in asked.targets),
    )
    lowered = level_rank(scan_level) < level_rank(asked.level)
    return reduced if lowered or reduced.intrusive_off else None


def build_report(
    store: EngagementStore,
    scan_id: str,
    *,
    lang: Lang,
    plugins: Mapping[str, PluginMeta],
    now: datetime,
    engagement_file: bytes | None = None,
    diff: DiffResult | None = None,
) -> ReportData:
    """Gather the report for ``scan_id``. ``plugins`` maps plugin id to metadata
    (for translated text); ``engagement_file`` is used only for a scan that has
    no stored copy (made before schema 2)."""
    with store.snapshot():
        return _gather(store, scan_id, lang, plugins, now, engagement_file, diff)


def _gather(
    store: EngagementStore,
    scan_id: str,
    lang: Lang,
    plugins: Mapping[str, PluginMeta],
    now: datetime,
    engagement_file: bytes | None,
    diff: DiffResult | None,
) -> ReportData:
    scan = store.get_scan(scan_id)
    if scan is None:
        raise KeyError(scan_id)
    # The page checks and probes are not plugins; their text comes from the same
    # metadata model.
    plugins = {
        **page_check_metas(),
        **probe_metas(),
        **intrusive_metas(),
        **form_metas(),
        DOM_META.id: DOM_META,
        **plugins,
    }
    info = store.scan_info(scan_id)
    findings = sorted(store.findings(scan_id), key=sort_key)
    mine = {f.id: f for f in findings}
    first = store.first_seen(mine, other=lambda f: about_another_name(f, mine[f.id]))
    # Triage is read when the report is built, not snapshotted with the scan:
    # rebuilding an old scan's report applies today's decisions, which is what
    # "this is what we live with" means. The cover says how many held.
    decisions = store.active_triage(now.date())

    stored = info.get("engagement_yaml")
    raw = stored.encode("utf-8") if isinstance(stored, str) else engagement_file
    engagement: Engagement | None = None
    note = ""
    sha = str(info.get("engagement_sha256") or scan.engagement_sha256)
    if raw is None:
        note = "no copy of the engagement file is stored with this scan"
    else:
        try:
            loaded = parse_engagement(raw, Path(f"engagement of scan {scan_id}"))
        except EngagementError as exc:
            note = str(exc).splitlines()[0]
        else:
            engagement = loaded.engagement
            if loaded.sha256 != scan.engagement_sha256 and stored is None:
                note = "the engagement file given differs from the one this scan used"

    items: list[ReportFinding] = []
    for f in findings:
        items.append(
            ReportFinding(
                f,
                priority(f),
                first.get(f.id, f.first_seen.isoformat()),
                *_texts(f, plugins.get(f.plugin_id), lang),
                triage=decision_on(f, decisions),
            )
        )

    hosts = sorted(store.hosts(scan_id), key=lambda host: by_address(host.address))
    runs = store.check_runs(scan_id)
    tasks = store.tasks(scan_id)
    ssh_hosts = sorted(store.ssh_hosts(scan_id), key=lambda r: by_address(str(r.get("host"))))
    gaps = scan_ssh_gaps(ssh_hosts, tasks, hosts, info)
    stages = scan_stage_gaps(tasks, hosts, info, ssh_hosts, completed=scan.status == "completed")
    overrides = store.verdicts(scan_id)
    counted = counted_runs(runs, info)
    since = since_scan(store, scan_id, decisions)
    verdicts = assess_hosts(
        hosts, findings, counted, stages, gaps, decisions, overrides, ssh_hosts, since
    )
    return ReportData(
        lang=lang,
        generated_at=now,
        sussus_version=__version__,
        scan=scan,
        engagement=engagement,
        engagement_sha256=sha,
        engagement_note=note,
        info=info,
        hosts=hosts,
        findings=[item for item in items if item.triage is None],
        suppressed=[item for item in items if item.triage is not None],
        triage=decisions,
        check_runs=runs,
        tasks=tasks,
        diff=diff,
        baseline=None if diff is None else _baseline(store, diff.old.id),
        check_names={k: texts[lang].name for k, texts in SETTINGS_TEXTS.items() if lang in texts}
        | {key: _texts_name(meta, lang) for key, meta in plugins.items()},
        program_checks=frozenset(key for key, meta in plugins.items() if meta.program),
        web_targets=store.web_targets(scan_id),
        ssh_hosts=ssh_hosts,
        ssh_gaps=gaps,
        stage_gaps=stages,
        ssh_not_run=_ssh_not_run(engagement, info, hosts),
        web_reduced=_web_reduced(engagement, info),
        sites_not_asked=sites_not_asked(runs, store.programs(scan_id)),
        verdicts=verdicts,
        programs=[seen for seen in store.programs(scan_id) if seen.program],
        components=store.components(scan_id),
        since=since,
    )
