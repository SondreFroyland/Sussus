"""What the report says of the installed programs of a logged-in Windows host
(docs/ssh-windows-programs.md, sections 2 and 6), from the host's own record: the report does
not read the vulnerability database. The names and versions are the table's own words, never
the text of the host's list.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from typing import Any

from sussus.findings.models import Finding, Severity
from sussus.matching.eol import PLUGIN_ID as NETWORK_EOL_PLUGIN_ID
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.matching.program_findings import (
    EOL_PLUGIN_ID,
    MAX_WORST,
    NO_UPDATE_PLUGIN_ID,
    OUTDATED_PLUGIN_ID,
    PLUGIN_IDS,
    program_of,
)
from sussus.matching.windows_gaps import nothing_judged, program_gaps, said_of, without_build
from sussus.matching.windows_programs import PROGRAMS
from sussus.report.i18n import format_count, label, t, why_unread
from sussus.report.model import Lang, ReportData, ReportFinding
from sussus.report.verdict import had_no_database
from sussus.ssh.inventory import LOGGED_IN
from sussus.ssh.windows_programs import BUILDS, OWN_COMMAND, ProgramList, list_of

# One program and version line: the host, the program's key and the line.
type Place = tuple[str, str, str]

# What the network scan finds from the version that a port shows.
_BY_VERSION = frozenset({MATCH_PLUGIN_ID, NETWORK_EOL_PLUGIN_ID})


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _judged(record: Mapping[str, Any]) -> dict[str, Any]:
    return _dict(_dict(record.get("matching")).get("programs"))


def _judged_ones(judged: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [_dict(one) for one in judged.get("judged") or []]


def _named(lang: Lang, cves: Collection[str], shown: int) -> str:
    more = len(cves) - shown
    names = ", ".join([*cves][:shown])
    return names + (f" {t(lang, 'and_more', n=format_count(lang, more))}" if more > 0 else "")


# -- what could not be told ------------------------------------------------------------------


def _never_reached(lists: ProgramList) -> bool:
    """The login ended before the list: its own gap says where."""
    return {view.reason for view in lists.views.values()} == {"not_run"}


def _unread(lang: Lang, lists: ProgramList) -> list[str]:
    if _never_reached(lists):
        return [t(lang, "wprog_not_run")]
    return [
        t(
            lang,
            f"wprog_unread_{name}" if name in BUILDS else "wprog_unread",
            bits=name,
            reason=why_unread(lang, reason),
        )
        for name, reason in lists.unread.items()
    ]


def _not_matched(lang: Lang, judged: dict[str, Any], lists: ProgramList, no_db: bool) -> list[str]:
    """Why the programs were compared with nothing. Not when there was no list to compare."""
    if judged.get("checked") or _nothing_known(lists):
        return []
    reason = str(judged.get("reason") or ("no_database" if no_db else "matching_not_run"))
    return [t(lang, "wprog_not_matched", reason=label(lang, "wprog_reason", reason))]


def _nothing_known(lists: ProgramList) -> bool:
    """Neither list was read, and no program's own command found it either."""
    known = lists.whole()
    unread = all(view.reason for view in lists.views.values())
    return unread and not (known.installed or known.not_compared)


def _reasons(lang: Lang, left_out: Mapping[str, Any]) -> str:
    return _listed(f"{n} ({label(lang, 'wprog_why', str(why))})" for n, why in left_out.items())


def _without_version(
    lang: Lang, record: Mapping[str, Any], lists: ProgramList, told: Collection[str]
) -> list[str]:
    unread = [p for p in PROGRAMS if OWN_COMMAND.get(p.key) in lists.unread]  # told already
    left_out = {
        name: why
        for name, why in without_build(record, lists).items()
        if why != "elsewhere" or not any(name.startswith(p.name) for p in unread)
    }
    said = [t(lang, "wprog_left_out", names=_reasons(lang, left_out))] if left_out else []
    if old := [_shown(lang, one) for one in nothing_judged(record, told)]:
        said.append(t(lang, "wprog_nothing_judged", names=_listed(old)))
    return said


def _with_later(report: ReportData) -> list[Finding]:
    """The findings of the scan, and those that ``sussus watch`` made of it afterwards."""
    later = [] if report.since is None else report.since.later()
    return [*(item.finding for item in report.all_findings()), *later]


def program_gap_texts(report: ReportData) -> dict[str, str]:
    """The hosts whose list was not read whole, was compared with nothing, or has a program
    where the data leaves an exploited flaw open, with that in words. Not where the login ended
    before the list: the login's own gap says so."""
    lang, scanned = report.lang, {host.address for host in report.hosts}
    findings, texts = _with_later(report), {}
    for record in report.ssh_hosts:
        host, lists = str(record.get("host")), list_of(record)
        if host not in scanned or record.get("status") != LOGGED_IN or lists is None:
            continue
        told = said_of(findings, host)
        if _never_reached(lists) or not program_gaps(record, told):
            continue
        judged = _judged(record)
        said = _unread(lang, lists)
        if not told.intersection(PLUGIN_IDS):
            said += _not_matched(lang, judged, lists, had_no_database(report.info))
        said += _without_version(lang, record, lists, told)
        for one in _judged_ones(judged):
            if cves := one.get("not_settled_exploited"):
                names = _named(lang, cves, MAX_WORST)
                said.append(t(lang, "wprog_open", name=_shown(lang, one), names=names))
        texts[host] = t(lang, "gaps_windows_programs", what="; ".join(said))
    return texts


# -- under the host --------------------------------------------------------------------------


def _shown(lang: Lang, one: Mapping[str, Any]) -> str:
    """ "Python 3.14.1 and 3.14.3"."""
    versions = [str(version) for version in one.get("shown") or []]
    last = versions[-1:]
    listed = [", ".join(versions[:-1]), *last] if len(versions) > 1 else last
    return " ".join([str(one.get("name") or ""), f" {t(lang, 'and')} ".join(listed)]).strip()


def _found(findings: Iterable[ReportFinding]) -> dict[Place, dict[str, ReportFinding]]:
    """The findings on each program, by their check."""
    found: dict[Place, dict[str, ReportFinding]] = {}
    for item in findings:
        if (about := program_of(item.finding)) is not None:
            found.setdefault((item.finding.host, *about), {})[item.finding.plugin_id] = item
    return found


def _line(text: str, item: ReportFinding | None = None, flag: bool = False) -> dict[str, Any]:
    """One line of a program's cell, with the finding that says more of it."""
    return {
        "text": text,
        "flag": flag,
        "anchor": "" if item is None else f"f-{item.finding.id}",
        "suppressed": item is not None and item.triage is not None,
    }


def _said(
    lang: Lang, one: dict[str, Any], mine: Mapping[str, ReportFinding]
) -> list[dict[str, Any]]:
    """What the data says of one program: a line for each thing."""
    lines: list[dict[str, Any]] = []

    def say(key: str, about: str = "", flag: bool = False, **values: object) -> None:
        lines.append(_line(t(lang, key, **values), mine.get(about), flag))

    def number(name: str) -> str:
        return format_count(lang, int(one.get(name) or 0))

    sure = bool(one.get("affected"))
    flaws = number("affected" if sure else "possible")
    if one.get("at_least"):
        flaws = t(lang, "wprog_at_least", n=flaws)
    told = one.get("exploited") and not one.get("only_possible")  # those have their own line
    used = t(lang, "win_exploited", n=number("exploited")) if told else ""
    kind = "" if sure else "_maybe"
    if one.get("outdated"):
        say(f"wprog_flaws{kind}", OUTDATED_PLUGIN_ID, n=flaws, kev=used)
    elif sure or one.get("possible"):
        advice, later = _dict(one.get("advice")), _dict(one.get("later"))
        without = int(later.get("without") or 0)
        if not advice:
            newest = "wprog_newest" if one.get("newest") else "wprog_newest_known"
            say(f"{newest}_line" if one.get("line") else newest)
        no_fix = f"wprog_no_fix{'_line' if later else ''}{kind}"
        say(no_fix, NO_UPDATE_PLUGIN_ID, n=flaws, kev=used)
        if advice:  # a later release that does not have fewer of them
            say(f"wprog_later_same{kind}", version=advice.get("version"))
        if without:
            say("wprog_later", version=later.get("version"), n=format_count(lang, without))
    if sure and one.get("possible"):
        say("wprog_also_maybe", n=number("possible"))
        if cves := one.get("possible_exploited"):
            about = OUTDATED_PLUGIN_ID if one.get("outdated") else NO_UPDATE_PLUGIN_ID
            say("wprog_maybe_exploited", about, flag=True, names=_named(lang, cves, MAX_WORST))
    if one.get("support") in ("ended", "paid"):
        say(f"wprog_{one['support']}", EOL_PLUGIN_ID)
    if one.get("only_support"):
        say("wprog_only_support")
    if one.get("not_settled"):
        say("wprog_not_settled", n=number("not_settled"))
    if cves := one.get("not_settled_exploited"):
        say("wprog_not_settled_exploited", flag=True, names=_named(lang, cves, MAX_WORST))
    return lines


def _on_ports(
    lang: Lang, host: str, one: dict[str, Any], items: list[ReportFinding], told: bool
) -> list[dict[str, Any]]:
    """The ports where the program answers too, with the network scan's finding on it there: the
    same flaws can stand in both. ``told``: the program has something to say already; a port
    with the list's own version is no reason to name a program."""
    lines = []
    for port, seen in _dict(one.get("ports")).items():
        there = (i for i in items if (i.finding.host, str(i.finding.port)) == (host, port))
        item = next((i for i in there if i.finding.plugin_id in _BY_VERSION), None)
        version, listed = _dict(seen).get("version"), bool(_dict(seen).get("listed"))
        if told or not listed:
            key = "wprog_port_same" if listed else "wprog_port"
            lines.append(_line(t(lang, key, port=port, version=version), item, not listed))
    return lines


def _to_do(lang: Lang, one: dict[str, Any]) -> str:
    """For a program that the list of what to do says nothing of: a decision set its findings
    aside, or it updates itself."""
    advice = _dict(one.get("advice"))
    if one.get("outdated") and advice:
        if advice.get("later_than"):
            return t(lang, "wprog_later_than", version=advice.get("version"))
        text = t(lang, "wprog_update", version=advice.get("version"))
        if pack := advice.get("service_pack"):
            text = t(lang, "wprog_service_pack", version=advice.get("version"), n=pack)
        if other := advice.get("otherwise"):
            text = t(lang, "wprog_either", version=advice.get("version"), otherwise=other)
        if last := one.get("last_of_line"):  # .NET: the next line leaves the old one there
            return t(lang, "act_last_of_line", version=last)
        left = int(advice.get("left") or 0)
        return f"{text} {t(lang, 'wprog_left', n=format_count(lang, left))}" if left else text
    used = int(one.get("exploited") or 0) or len(one.get("possible_exploited") or [])
    for there, key in ((advice, "wprog_update"), (_dict(one.get("later")), "wprog_move_line")):
        if used and there.get("exploited") == used:
            return t(lang, key, version=there.get("version"))
    if one.get("support") in ("ended", "paid"):
        return t(lang, "wprog_move_on")
    if used:
        return t(lang, "wprog_ask_vendor")
    return t(lang, "wprog_ask_if") if one.get("not_settled_exploited") else ""


def _listed(items: Iterable[str]) -> str:
    return ", ".join(sorted(dict.fromkeys(items), key=str.casefold))


def _lines_known(lists: ProgramList) -> int:
    """How many programs, by version line, Sussus knows of those the host has."""
    known = lists.whole()
    lines = {(one.program.key, one.line) for one in known.installed}
    return len(lines) + len(known.not_compared)


def _seen(lang: Lang, lists: ProgramList, compared: int) -> str:
    """How much of the list Sussus knows, and what the list does not have."""
    total = _lines_known(lists)
    whole = "wprog_entries" if lists.read else "wprog_entries_part"
    how = "none" if not total else "all" if compared == total else "some"
    # Without either list, SQL Server's or Office's own key can still have been read.
    some = any(not view.reason for view in lists.views.values())
    return " ".join(
        [
            *([t(lang, whole, n=format_count(lang, lists.entries))] if some else []),
            t(lang, f"wprog_known_{how}", n=total, compared=compared),
            t(lang, "wprog_unseen"),
        ]
    )


def _rows(
    lang: Lang,
    host: str,
    judged: dict[str, Any],
    items: list[ReportFinding],
    told: Mapping[Place, str],
) -> list[dict[str, Any]]:
    """The programs with something to say: first those with the findings that weigh most in the
    report, then those that are only told of."""
    found = _found(items)
    rank = {item.finding.id: at for at, item in enumerate(items)}
    rows: list[tuple[int, dict[str, Any]]] = []
    for one in _judged_ones(judged):
        place = (host, str(one.get("program")), str(one.get("line")))
        mine = found.get(place, {})
        lines = _said(lang, one, mine)
        lines += _on_ports(lang, host, one, items, bool(lines))
        if not lines:
            continue
        # A finding that was set aside says nothing of the program while another is open.
        about = [i.finding for i in mine.values() if i.triage is None]
        about = about or [i.finding for i in mine.values()]
        row = {
            "name": _shown(lang, one),
            "lines": lines,
            "to_do": told.get(place) or _to_do(lang, one),
            "severity": min((f.severity for f in about), key=[*Severity].index, default=None),
            "kev": any(f.kev for f in about),
        }
        rows.append((min((rank[i.finding.id] for i in mine.values()), default=len(rank)), row))
    return [row for _, row in sorted(rows, key=lambda one: one[0])]


def _notes(lang: Lang, record: Mapping[str, Any], lists: ProgramList, rows: int) -> list[str]:
    """What the table does not have: how many programs are fine, and what was not judged."""
    if _nothing_known(lists):
        return []
    known = lists.whole()
    judged, notes = _judged(record), []
    ones = _judged_ones(judged)
    if fine := len(ones) - rows:
        key = "wprog_fine" if rows else "wprog_only_fine"
        notes.append(t(lang, key, n=format_count(lang, fine)))
    # The comparison can add some: a version far above all that the data knows. The gaps are
    # told of by themselves.
    every, gaps = _dict(judged.get("not_compared")), without_build(record, lists)
    left_out = {n: why for n, why in (every or known.not_compared).items() if n not in gaps}
    if left_out:
        notes.append(t(lang, "wprog_not_compared", names=_reasons(lang, left_out)))
    if known.resembling:
        notes.append(t(lang, "wprog_resembling", names=_listed(known.resembling)))
    unknown = [str(one.get("name")) for one in ones if one.get("support") == "unknown"]
    if unknown and judged.get("eol"):
        notes.append(t(lang, "wprog_support_unknown", names=_listed(unknown)))
    return [*notes, _seen(lang, lists, _compared(ones))]


def _compared(ones: Iterable[Mapping[str, Any]]) -> int:
    """How many had their known flaws looked up. Of the oldest only the support is told."""
    return sum(1 for one in ones if not one.get("only_support"))


def program_blocks(report: ReportData, told: Mapping[Place, str]) -> list[dict[str, Any]]:
    """One block per host whose login was to read the list, in the order of the hosts.
    ``told``: what the list of what to do says of each program."""
    lang, blocks = report.lang, []
    items = report.all_findings()  # the open ones first, by priority
    findings = _with_later(report)
    for record in report.ssh_hosts:
        lists = list_of(record)
        if record.get("status") != LOGGED_IN or lists is None:
            continue
        host, judged = str(record.get("host")), _judged(record)
        ones, rows = _judged_ones(judged), _rows(lang, host, judged, items, told)
        no_database = had_no_database(report.info)
        problems = _unread(lang, lists) + _not_matched(lang, judged, lists, no_database)
        problems += _without_version(lang, record, lists, said_of(findings, host))
        blocks.append(
            {
                "host": host,
                "problems": [text[:1].upper() + text[1:] + "." for text in problems],
                "rows": rows,
                "notes": _notes(lang, record, lists, len(rows)),
                "known": _lines_known(lists),
                "compared": _compared(ones),
                "outdated": sum(1 for one in ones if one.get("outdated")),
                "ended": sum(1 for one in ones if one.get("support") in ("ended", "paid")),
            }
        )
    return blocks


def program_notes(report: ReportData) -> list[str]:
    """What was missing in the database when the programs were compared, and the hosts whose
    list was not asked for."""
    judged = [one for record in report.ssh_hosts if (one := _judged(record)).get("checked")]
    lacks = {
        "wprog_no_cvelist": any(one.get("cvelist") is False for one in judged),
        "wprog_no_kev": any(one.get("exploited") is None for one in judged),
        "wprog_no_eol": any(one.get("eol") is False for one in judged),
    }
    notes = [t(report.lang, key) for key, missing in lacks.items() if missing]
    # A login is not repeated when a scan resumes, so a newer Sussus does not read the list there.
    older = [
        str(record.get("host"))
        for record in report.ssh_hosts
        if record.get("status") == LOGGED_IN and record.get("windows") and list_of(record) is None
    ]
    return [*notes, t(report.lang, "wprog_older_login", hosts=", ".join(older))] if older else notes
