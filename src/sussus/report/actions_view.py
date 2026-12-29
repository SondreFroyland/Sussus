"""The list of actions as the HTML report shows it (``report/actions.py`` makes the list)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from sussus.findings.models import Severity
from sussus.report.actions import Action, ActionList, Group, HostRow, Past, Place
from sussus.report.gaps import (
    by_profile,
    checks_off,
    gap_hosts,
    not_scanned,
    untested_web,
)
from sussus.report.i18n import (
    format_count,
    format_date,
    format_datetime,
    severity_label,
    status_label,
    t,
)
from sussus.report.model import Lang, ReportData
from sussus.scope.addresses import by_address

MAX_HOSTS_OPEN = 10  # a larger group is folded, unless it is urgent
MAX_HOSTS_NAMED = 10  # in a sentence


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
        "past": _past(lang, actions, since),
        "rows": [_row(lang, since, n, action) for n, action in enumerate(actions.actions, 1)],
        "questions": [
            {"name": q.name, "places": [_place(p) | {"id": p.finding_ids[0]} for p in q.places]}
            for q in actions.questions
        ],
        "accept": t(lang, "act_accept"),
        "limits": limits,
        "see_gaps": bool(
            gap_hosts(report)
            or untested_web(report)
            or not_scanned(report)
            or not report.check_runs
        ),
    }


def _day(lang: Lang, when: str) -> str:
    return format_datetime(lang, when).split(" kl.")[0].split(",")[0]


def _covers(report: ReportData, actions: ActionList) -> list[str]:
    """How much the list covers, and what the rest of the open findings are."""
    lang, total, n = report.lang, len(report.findings), len(actions.actions)
    if not n:
        first = f"{t(lang, 'act_none')} {t(lang, 'act_not_safe')}"
    elif not actions.covered:
        first = t(lang, "act_covers_later", n=n)
    else:
        covered = format_count(lang, actions.covered)
        first = t(lang, "act_covers", n=n, covered=covered, total=format_count(lang, total))
    rest = []
    if actions.seen:
        rest.append(t(lang, "act_seen", n=format_count(lang, len(actions.seen))))
    if asked := sum(len(q.places) for q in actions.questions):
        rest.append(t(lang, "act_asked", n=asked))
    out = [" ".join([first, *rest])]
    if kept := actions.kept:
        hosts = _hosts(lang, [item.finding.host for item in kept])
        many, name = format_count(lang, len(kept)), t(lang, "act_packages")
        out.append(t(lang, "act_kept", n=many, hosts=hosts, packages=name))
    if actions.later:
        out.append(t(lang, "act_later", n=format_count(lang, actions.later)))
    return out


def _limits(report: ReportData) -> list[str]:
    """Why a short list is no proof of a safe network."""
    lang, out = report.lang, list[str]()
    if report.scan.status != "completed":
        out.append(
            t(lang, "risk_not_completed", status=status_label(lang, "status", report.scan.status))
        )
    if left := not_scanned(report):
        out.append(t(lang, "act_not_scanned", n=format_count(lang, len(left))))
    if hosts := gap_hosts(report):
        out.append(t(lang, "act_gaps", hosts=_hosts(lang, hosts)))
    if web := untested_web(report):
        out.append(t(lang, "act_gaps_web", n=web))
    if checks_off(report):
        out.append(t(lang, "act_checks_off"))
    out += by_profile(report)
    accepted = () if report.since is None else report.since.accepted
    if aside := len(report.suppressed) + len(accepted):
        out.append(t(lang, "act_set_aside", n=format_count(lang, aside)))
    return out


def _hosts(lang: Lang, hosts: Sequence[str]) -> str:
    """Their addresses, each once: the first ones, and how many there are more."""
    some = sorted(set(hosts), key=by_address)
    shown, more = some[:MAX_HOSTS_NAMED], len(some) - MAX_HOSTS_NAMED
    if more > 0:
        shown.append(t(lang, "since_more", n=format_count(lang, more)))
    return ", ".join(shown)


def _past(lang: Lang, actions: ActionList, since: str) -> list[dict[str, Any]]:
    """What the earlier scan asked for, in three lists: a row whose name is a weakness is not
    "done", and what nobody looked at is neither."""
    lists: tuple[tuple[str, str, list[str]], ...] = (
        ("act_done", "", [_done(lang, one) for one in actions.done if not one.weakness]),
        ("act_gone", "", [_done(lang, one) for one in actions.done if one.weakness]),
        ("act_unseen", "act_unseen_note", [_unseen(lang, one) for one in actions.not_retested]),
    )
    return [
        {"heading": t(lang, key, date=since), "lines": lines, "note": t(lang, note) if note else ""}
        for key, note, lines in lists
        if lines
    ]


def _done(lang: Lang, one: Past) -> str:
    if len(one.hosts) < one.of:
        said = t(lang, "act_done_some", n=len(one.hosts), of=one.of)
        return f"{one.name}: {said} ({_hosts(lang, one.hosts)})"
    if one.of > 1:
        return f"{one.name}: {t(lang, 'act_done_all', n=one.of)}"
    return f"{one.name}: {one.hosts[0]}"


def _unseen(lang: Lang, one: Past) -> str:
    mark = severity_label(lang, one.severity)
    if one.exploited:
        mark += f", {t(lang, 'act_exploited')}"
    return f"{one.name} ({mark}): {_hosts(lang, one.hosts)}"


def _row(lang: Lang, since: str, number: int, action: Action) -> dict[str, Any]:
    n = len(action.hosts)
    return {
        "anchor": action_anchor(number),
        "name": action.name,
        "hosts": t(lang, "act_host") if n == 1 else t(lang, "act_hosts", n=format_count(lang, n)),
        "groups": [_group(lang, since, group) for group in action.groups],
    }


def _group(lang: Lang, since: str, group: Group) -> dict[str, Any]:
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
        "hosts": [_host(lang, since, row) for row in group.hosts],
    }


def _host(lang: Lang, since: str, row: HostRow) -> dict[str, Any]:
    later, found = len(row.later_ids), ""
    if row.found is not None:
        found = t(lang, "act_found", date=format_date(lang, row.found))
        if row.finding_ids:
            of = format_count(lang, later + len(row.finding_ids))
            found = t(lang, "act_found_some", n=format_count(lang, later), of=of, found=found)
    return {
        "name": row.seen_as or row.hostname,
        "about": row.about,
        "state": t(lang, f"act_{row.state}", date=since) if row.state else "",
        # What is new in it stands in the section about what became known later.
        "found": found,
        "places": [_place(place) for place in row.places],
    }


def _place(place: Place) -> dict[str, str]:
    """A finding that became known after the scan has no article of its own."""
    anchor = f"f-{place.finding_ids[0]}" if place.finding_ids else "since"
    return {"label": place.label, "anchor": anchor}
