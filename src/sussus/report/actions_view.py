"""The list of actions as the HTML report shows it (``report/actions.py`` makes the list)."""

from __future__ import annotations

from typing import Any

from sussus.findings.models import Severity
from sussus.report.actions import Action, ActionList, Done, Group, HostRow, Place
from sussus.report.gaps import by_profile, checks_off, gap_hosts, untested_web
from sussus.report.i18n import format_count, format_date, format_datetime, severity_label, t
from sussus.report.model import Lang, ReportData

MAX_HOSTS_OPEN = 10  # a larger group is folded, unless it is urgent


def action_anchor(number: int) -> str:
    return f"a-{number}"


def actions_view(report: ReportData, actions: ActionList) -> dict[str, Any]:
    lang = report.lang
    since = "" if report.diff is None else _day(lang, report.diff.old.started_at)
    limits = _limits(report)
    marked = any(r.state == "new" for a in actions.actions for g in a.groups for r in g.hosts)
    return {
        "covers": _covers(report, actions),
        "later_only": t(lang, "act_later_only", n=format_count(lang, actions.later_only))
        if actions.later_only
        else "",
        "states": t(lang, "act_states", date=since) if since and marked else "",
        "done_since": t(lang, "act_done", date=since) if actions.done else "",
        "done": [_done(lang, one) for one in actions.done],
        "rows": [_row(lang, n, action) for n, action in enumerate(actions.actions, 1)],
        "questions": [
            {"name": q.name, "places": [_place(p) | {"id": p.finding_ids[0]} for p in q.places]}
            for q in actions.questions
        ],
        "accept": t(lang, "act_accept"),
        "limits": limits,
        "see_gaps": bool(gap_hosts(report) or untested_web(report) or not report.check_runs),
    }


def _day(lang: Lang, when: str) -> str:
    return format_datetime(lang, when).split(" kl.")[0].split(",")[0]


def _covers(report: ReportData, actions: ActionList) -> list[str]:
    """How much the list covers, and what the rest of the open findings are."""
    lang, total, n = report.lang, len(report.findings), len(actions.actions)
    said = t(lang, "act_one") if n == 1 else t(lang, "act_n", n=n)
    if not n:
        first = f"{t(lang, 'act_none')} {t(lang, 'act_not_safe')}"
    elif actions.covered == total:
        first = t(lang, "act_all", actions=said, total=format_count(lang, total))
    else:
        covered = format_count(lang, actions.covered)
        first = t(lang, "act_some", actions=said, covered=covered, total=format_count(lang, total))
    rest = []
    if actions.seen:
        rest.append(t(lang, "act_seen", n=format_count(lang, len(actions.seen))))
    if asked := sum(len(q.places) for q in actions.questions):
        rest.append(t(lang, "act_asked", n=asked))
    out = [" ".join([first, *rest])]
    if actions.later:
        out.append(t(lang, "act_later", n=format_count(lang, actions.later)))
    return out


def _limits(report: ReportData) -> list[str]:
    """Why a short list is no proof of a safe network."""
    lang, out = report.lang, []
    if hosts := gap_hosts(report):
        out.append(t(lang, "act_gaps", hosts=", ".join(hosts)))
    if web := untested_web(report):
        out.append(t(lang, "act_gaps_web", n=web))
    if checks_off(report):
        out.append(t(lang, "act_checks_off"))
    out += by_profile(report)
    if report.suppressed:
        out.append(t(lang, "act_set_aside", n=format_count(lang, len(report.suppressed))))
    return out


def _done(lang: Lang, one: Done) -> str:
    if len(one.hosts) < one.of:
        return f"{one.name}: {t(lang, 'act_done_some', n=len(one.hosts), of=one.of)}"
    if one.of > 1:
        return f"{one.name}: {t(lang, 'act_done_all', n=one.of)}"
    return f"{one.name}: {one.hosts[0]}"


def _row(lang: Lang, number: int, action: Action) -> dict[str, Any]:
    n = len(action.hosts)
    return {
        "anchor": action_anchor(number),
        "name": action.name,
        "hosts": t(lang, "act_host") if n == 1 else t(lang, "act_hosts", n=format_count(lang, n)),
        "groups": [_group(lang, group) for group in action.groups],
    }


def _group(lang: Lang, group: Group) -> dict[str, Any]:
    many = len(group.hosts) > MAX_HOSTS_OPEN
    urgent = group.exploited or group.severity is Severity.CRITICAL
    return {
        "severity": severity_label(lang, group.severity),
        "css": f"sev-{group.severity.value}",
        "exploited": group.exploited,
        "check_first": group.check_first,
        "advice": group.advice,
        "command": group.command,
        "notes": group.notes,
        "folded": t(lang, "act_shown_hosts", n=format_count(lang, len(group.hosts)))
        if many and not urgent
        else "",
        "hosts": [_host(lang, row) for row in group.hosts],
    }


def _host(lang: Lang, row: HostRow) -> dict[str, Any]:
    marks = [t(lang, f"act_{row.state}")] if row.state else []
    if row.found is not None:
        marks.append(t(lang, "act_found", date=format_date(lang, row.found)))
    return {
        "name": row.hostname,
        "about": row.about,
        "marks": marks,
        "places": [_place(place) for place in row.places],
    }


def _place(place: Place) -> dict[str, str]:
    """A finding that became known after the scan has no article of its own."""
    anchor = f"f-{place.finding_ids[0]}" if place.finding_ids else "since"
    return {"label": place.label, "anchor": anchor}
