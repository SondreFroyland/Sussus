"""JSON and CSV forms of a report.

Both only format a ``ReportData``. Text from targets (titles, evidence,
hostnames) is passed through as data: it is never evaluated or used as a
format string. The formats are described in ``docs/report-format.md``.
"""

from __future__ import annotations

import csv
import dataclasses
import io
import json
import re
from typing import Any

from sussus.findings.models import Severity
from sussus.report.actions import actions_record, build_actions, finding_ids
from sussus.report.gaps import gap_hosts, not_scanned
from sussus.report.model import ReportData, ReportFinding
from sussus.report.packages import package_summaries
from sussus.report.programs import program_rows
from sussus.watch import text as watch_text

FORMAT = "sussus-report"
# Bumped on a breaking change (a key removed, renamed or given another type).
# Adding a key is not breaking: readers ignore keys they do not know.
FORMAT_VERSION = 1

_SCAN_INFO_KEYS = (
    "checks_enabled",
    "checks",
    "profile",
    "vulndb",
    "vulndb_stale",
    "vulndb_outdated",
    "notes",
    "scope_changed_on_resume",
)


def _engagement(report: ReportData) -> dict[str, Any]:
    e = report.engagement
    if e is None:
        return {"sha256": report.engagement_sha256, "note": report.engagement_note}
    info = e.info
    return {
        "id": info.id,
        "client": info.client,
        "agreement_ref": info.agreement_ref,
        "authorized_by": {
            "name": info.authorized_by.name,
            "role": info.authorized_by.role,
            "contact": info.authorized_by.contact,
        },
        "operator_contact": info.operator_contact,
        "window": {"start": info.window.start.isoformat(), "end": info.window.end.isoformat()},
        "scope": {
            # The entries as written in the engagement file.
            "include": [target.raw for target in e.scope.include],
            "exclude": [target.raw for target in e.scope.exclude],
            "allow_public": e.scope.allow_public,
        },
        "sha256": report.engagement_sha256,
        "note": report.engagement_note,
    }


def _scan(report: ReportData) -> dict[str, Any]:
    scan, info = report.scan, report.info
    # Named keys only: ``info`` also holds the engagement file as text.
    return {
        "id": scan.id,
        "status": scan.status,
        "engine": info.get("engine") or scan.engine,
        "operator": scan.operator,
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "ports": info.get("ports"),
        "scan_sussus_version": info.get("sussus_version"),
        **{key: info.get(key) for key in _SCAN_INFO_KEYS},
        "ssh_not_run": None if report.ssh_not_run is None else report.ssh_not_run.record(),
        "web_reduced": None if report.web_reduced is None else report.web_reduced.record(),
        "sites_not_asked": [
            {"host": host, "port": port, "url": url} for host, port, url in report.sites_not_asked
        ],
    }


def _finding(rf: ReportFinding, lang: str) -> dict[str, Any]:
    return rf.finding.model_dump(mode="json") | {
        "priority": rf.priority,
        "first_seen_any_scan": rf.first_seen,
        "report_text": {
            "language": lang,
            "name": rf.name,
            "description": rf.description,
            "remediation": rf.remediation,
            "translated": rf.translated,
        },
        # null when the finding is open. A decision that has expired leaves the
        # finding open and is not reported here.
        "triage": None if rf.triage is None else rf.triage.record(),
    }


def _since(report: ReportData) -> dict[str, Any] | None:
    since = report.since
    if since is None:
        return None
    return {
        "compared_at": since.compared_at.isoformat(),
        "newer_scan": list(since.newer),
        "older_scans": [
            {"scan_id": one.scan_id, "programs": watch_text.tally(one.found)[0]}
            for one in since.older
        ],
        "programs": [_program(line) for line in watch_text.lines(since.found)],
        "accepted": [
            _program(line) | {"triage": decision.record()}
            for one, decision in since.accepted
            for line in watch_text.lines([one])
        ],
        "findings": [
            one.finding.model_dump(mode="json")
            for one in (*since.found, *(one for one, _ in since.accepted))
        ],
    }


def _program(line: watch_text.Line) -> dict[str, Any]:
    row = watch_text.program(line)
    return row | {
        "vulnerabilities": [
            {k: v for k, v in one.items() if k != "new"} for one in row["vulnerabilities"]
        ]
    }


def report_to_dict(report: ReportData) -> dict[str, Any]:
    """The report as JSON-native values (str, int, float, bool, None, list, dict)."""
    findings = [rf.finding for rf in report.findings]
    # Hosts and web targets list the ids of every finding of the scan, suppressed
    # ones included: a consumer that drops them would lose data the scan has.
    every = [rf.finding for rf in report.all_findings()]
    verdicts = {v.host.address: v for v in report.verdicts}
    summaries = {s.host: s for s in package_summaries(report)}
    return {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "generated_at": report.generated_at.isoformat(),
        "sussus_version": report.sussus_version,
        "language": report.lang,
        "engagement": _engagement(report),
        "scan": _scan(report),
        "summary": {
            "findings": len(findings),
            "by_severity": {s.value: report.count(s) for s in Severity},
            "kev": sum(1 for f in findings if f.kev),
            "hosts_scanned": len(report.hosts),
            "hosts_with_findings": len({f.host for f in findings}),
            "suppressed": len(report.suppressed),
            "suppressed_by_severity": {s.value: report.count_suppressed(s) for s in Severity},
        },
        "hosts": [
            host.model_dump(mode="json")
            | {"finding_ids": [rf.finding.id for rf in report.found_on(host.address)]}
            | ({"verdict": verdicts[host.address].record()} if host.address in verdicts else {})
            for host in report.hosts
        ],
        # What to do with them (report/actions.py).
        "action_list": actions_record(build_actions(report))
        | {"gap_hosts": gap_hosts(report), "not_scanned": not_scanned(report)},
        "findings": [_finding(rf, report.lang) for rf in report.findings],
        # Findings a triage decision held on: recorded by the scan, set aside by
        # a decision. Same shape as ``findings``.
        "suppressed": [_finding(rf, report.lang) for rf in report.suppressed],
        # Each web program recognised, and each program with open version matches
        # (report/programs.py): the findings themselves are in ``findings``.
        "programs": [row.record() for row in program_rows(report)],
        # What ``sussus watch`` found on the scan's data afterwards; null: never compared.
        "since_scan": _since(report),
        "check_runs": [run.model_dump(mode="json") for run in report.check_runs],
        "web_targets": [
            target | {"finding_ids": [f.id for f in every if f.web_target == target["label"]]}
            for target in report.web_targets
        ],
        "incomplete_tasks": [
            {k: v for k, v in dataclasses.asdict(task).items() if k != "updated_at"}
            for task in report.tasks
            if task.status != "done"
        ],
        # Each SSH host with open package findings gets its summary
        # (docs/report-package-summary.md); the findings themselves are above.
        "ssh_hosts": [
            record
            | (
                {"package_summary": summaries[str(record.get("host"))].record()}
                if str(record.get("host")) in summaries
                else {}
            )
            for record in report.ssh_hosts
        ],
    }


def to_json(report: ReportData) -> str:
    return json.dumps(report_to_dict(report), indent=2, ensure_ascii=False, sort_keys=False)


MAX_CSV_IDS = 1000
CSV_HEADER = (
    "priority",
    "severity",
    "confidence",
    "kev",
    "epss",
    "host",
    "hostname",
    "port",
    "proto",
    "plugin_id",
    "finding_id",
    "name",
    "title",
    "cve",
    "cwe",
    "cvss_score",
    "cvss_vector",
    "severity_source",
    "evidence_summary",
    "remediation",
    "first_seen",
    "last_seen",
    "location",
    "parameter",
    # Empty for an open finding. A suppressed finding is kept in the file, at
    # the end: a work list that silently dropped rows would hide scan data.
    "triage",
    "triage_reason",
    "sites",
    "action",  # the key in the list of actions; empty when none takes care of it
)

# One row per action, host and place: for a ticket system, or several customers' in one sheet.
ACTIONS_CSV_HEADER = (
    "engagement",
    "client",
    "scan_id",
    "scan_started_at",
    "action",
    "name",
    "kind",
    "severity",
    "exploited",
    "check_first",
    "state",
    "advice",
    "command",
    "host",
    "hostname",
    "about",
    "line",
    "place",
    "port",
    "proto",
    "finding_ids",
    "later_finding_ids",
    "found_after_scan",
)

# A spreadsheet reads a cell starting with one of these as a formula (OWASP
# "CSV Injection"), also after leading whitespace. The fullwidth forms are
# folded to ASCII by some spreadsheet programs.
_FORMULA_START = "=+-@\uff1d\uff0b\uff0d\uff20"
_CONTROL_START = "\t\r\n"
# Excel opens a double-clicked .csv with the locale's list separator, which is
# ";" in Norwegian Windows. It then ignores our "," and starts a new cell at
# every ";", and a new row at every line break (a quote in the middle of its
# cell does not protect it). So a formula character after ";", CR or LF inside
# a value starts a cell too; optional whitespace and quotes may come between.
_INNER_FORMULA = re.compile(r'([;\r\n][\s"]*)([=+\-@\uff1d\uff0b\uff0d\uff20])')


def guard_cell(value: str | float | None) -> str | float | None:
    """Neutralise text that a spreadsheet could read as a formula with ``'``.

    The ``'`` goes before the whole cell when it starts with a formula or
    control character, and before every formula character that follows ";",
    CR or LF inside it. Numbers and None are returned unchanged: they are
    written as numbers or as an empty cell, which a spreadsheet does not
    evaluate.
    """
    if not isinstance(value, str) or not value:
        return value
    value = _INNER_FORMULA.sub(r"\1'\2", value)
    stripped = value.lstrip()
    if value[0] in _CONTROL_START or (stripped and stripped[0] in _FORMULA_START):
        return "'" + value
    return value


def _ids(ids: tuple[str, ...]) -> str:
    """Excel cuts a cell at 32,767 characters: at most 1,000, and how many more there are."""
    more = len(ids) - MAX_CSV_IDS
    return " ".join(ids[:MAX_CSV_IDS]) + (f" (+{more} more)" if more > 0 else "")


def _row(rf: ReportFinding, action: str) -> list[str | float | None]:
    f = rf.finding
    top = max(f.cvss, key=lambda metric: metric.base_score, default=None)
    cells: list[str | float | None] = [
        rf.priority,
        f.severity.value,
        f.confidence.value,
        "true" if f.kev else "false",
        f.epss,
        f.host,
        f.hostname or "",
        f.port,
        f.proto,
        f.plugin_id,
        f.id,
        rf.name,
        f.title,
        _ids(f.cve),
        " ".join(f.cwe),
        None if top is None else top.base_score,
        "" if top is None else top.vector,
        f.severity_source,
        f.evidence.summary,
        rf.remediation,
        rf.first_seen,
        f.last_seen.isoformat(),
        f.location,
        f.parameter,
        "" if rf.triage is None else rf.triage.state,
        ""
        if rf.triage is None
        else f"{rf.triage.reason} ({rf.triage.operator}"
        + (f", through {rf.triage.until}" if rf.triage.until else "")
        + ")",
        f.shown_as,
        action,
    ]
    return [guard_cell(cell) for cell in cells]


def to_csv(report: ReportData) -> str:
    """One row per finding, highest priority first. Write the result with
    ``encoding="utf-8-sig"`` and ``newline=""`` (rows already end in CRLF)."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(CSV_HEADER)
    # ``report.findings`` is already in ``sort_key`` order: unrated findings sit
    # just below a High with CVSS 7.0 and no EPSS (inside the KEV range when in
    # KEV), confidence breaks ties. Sorting on the score column would undo that.
    listed = {i: a.key for a in build_actions(report).actions for i in finding_ids(a)}
    writer.writerows(_row(rf, listed.get(rf.finding.id, "")) for rf in report.all_findings())
    return out.getvalue()


def to_actions_csv(report: ReportData) -> str:
    """One row per action, host and place, in the order of the list, and then what the earlier
    scan asked for and this one does not. Written as ``to_csv``."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(ACTIONS_CSV_HEADER)
    scan, engagement = report.scan, report.engagement
    client = engagement.info.client if engagement is not None else ""
    actions = build_actions(report)
    for action in actions.actions:
        for group in action.groups:
            for row in group.hosts:
                for place in row.places:
                    cells = [
                        scan.engagement_id,
                        client,
                        scan.id,
                        scan.started_at,
                        action.key,
                        action.name,
                        group.kind,
                        group.severity.value,
                        "true" if group.exploited else "false",
                        "true" if group.check_first else "false",
                        row.state,
                        group.text,
                        group.command,
                        row.host,
                        row.hostname,
                        row.about,
                        row.line,
                        place.full,
                        place.port,
                        place.proto,
                        _ids(place.finding_ids),
                        _ids(place.later_ids),
                        "" if place.found is None else place.found.isoformat(),
                    ]
                    writer.writerow([guard_cell(cell) for cell in cells])
    for state, some in (("done", actions.done), ("not_retested", actions.not_retested)):
        for past in some:
            for host, ids in past.finding_ids.items():
                cells = [
                    scan.engagement_id,
                    client,
                    scan.id,
                    scan.started_at,
                    past.key,
                    past.name,
                    "",
                    past.severity.value,
                    "true" if past.exploited else "false",
                    "",
                    state,
                    "",
                    "",
                    host,
                    "",
                    "",
                    "",
                    host,
                    None,
                    "",
                    _ids(ids),
                    "",
                    "",
                ]
                writer.writerow([guard_cell(cell) for cell in cells])
    return out.getvalue()
