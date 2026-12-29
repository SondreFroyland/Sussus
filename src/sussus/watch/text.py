"""``sussus watch`` in words: one line per program and host, worst first, never one per
vulnerability (docs/new-cves.md section 2)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import date, datetime, timedelta
from typing import Any, Literal

from sussus.discovery.nmap_xml import sanitize_text
from sussus.findings.models import Finding
from sussus.matching.distro import NO_UPDATE_PLUGIN_ID, finding_package
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.matching.program_findings import NO_UPDATE_PLUGIN_ID as PROGRAM_NO_UPDATE_PLUGIN_ID
from sussus.matching.program_findings import program_of
from sussus.matching.windows import KEV_PLUGIN_ID as WINDOWS_KEV_PLUGIN_ID
from sussus.matching.windows_missing import DOTNET_PLUGIN_ID, UPDATE_PLUGIN_ID
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.report.i18n import format_date, t
from sussus.vulndb.sync import outdated_text
from sussus.watch.compare import Comparison, Found, Told
from sussus.watch.steps import END_OF_LIFE, Doubt, Step

RECENT = timedelta(days=7)  # an older reading gets its age beside the date
_NAME, _PLACE = 30, 22
_NAMED = 3  # vulnerabilities by name in a row; JSON has all of them
_NEW = "new: "  # before the new ones when more urgent, known ones are named
_IS_NEW = " (new)"
_PLACES = 5  # and hosts, in a notice
# Those that are no product's name: their keys in ``report/i18n.py``.
_IN_WORDS = {
    UPDATE_PLUGIN_ID: "since_windows_updates",
    DOTNET_PLUGIN_ID: "since_dotnet_updates",
}
_WINDOWS_NAMES = {
    WINDOWS_KEV_PLUGIN_ID: "Windows",
    **{plugin_id: t("en", words) for plugin_id, words in _IN_WORDS.items()},
}
# The update that a finding of matching/windows_missing.py asks for: "At least KB5143584 (...".
_KB = re.compile(r"\bKB[0-9]{6,8}\b")
# "OpenSSH server for Windows without updates (version 8.1)"
_OPENSSH_VERSION = re.compile(r"\(version ([0-9.]+)\)$")
# "PuTTY 0.78: 5 known flaws (update to 0.84)": matching/program_findings.py
# "SQL Server 2022 CU 16.0.4250.1: 3 known flaws (update to 16.0.4335.5 (KB5133578))"
# "SQL Server 2016 (13.0.5026.0): 9 known flaws (update to Service Pack 3, and then to 13.0.6485.1)"
_PROGRAM_FIX = re.compile(r"\((update to|look for a version later than) (.+)\)$")
_SERVICE_PACK = re.compile(r"Service Pack ([0-9]+), and then to (.+)")

type Lang = Literal["nb", "en"]


@dataclass(frozen=True, slots=True)
class Line:
    """What is told about one program on one host (Windows: one vulnerability on every host)."""

    step: Step
    name: str
    places: tuple[str, ...]
    told: tuple[Told, ...]
    fix: tuple[str, str]  # a text's key in ``report/i18n.py`` (``fix_...``), and its value
    read: datetime
    ids: tuple[str, ...]  # the findings, for ``sussus triage``
    # What it is counted as: Windows once, and a program once for its end of life and its
    # vulnerabilities.
    program: tuple[object, ...] = ()
    without_cve: str = "update"  # what an entry without a CVE is: also ``end_of_life``, ``openssh``
    words: str = ""  # the name's key in ``report/i18n.py``, when it is one to translate
    no_version: int = 0  # of these the sources name no version, so the fix says nothing of them

    @property
    def new(self) -> bool:
        return any(one.new for one in self.told)

    @property
    def reads_more(self) -> bool:
        return all(one.reads_more for one in self.told)

    @property
    def urgent(self) -> bool:
        return any(one.urgent for one in self.told)

    @property
    def doubts(self) -> list[Doubt]:
        return list(dict.fromkeys(d for one in self.told if (d := one.item.doubt) is not None))

    @property
    def exploited(self) -> bool:
        """Whether one of them is in KEV, whatever the line's step: a listed one can be."""
        return any(one.in_kev_since is not None for one in self.told)

    def fix_text(self, lang: Lang = "en") -> str:
        text = fix_text(lang, self.fix)
        if not self.no_version:
            return text
        return t(lang, "prog_no_version", version=text, n=self.no_version)


def lines(found: Iterable[Found]) -> list[Line]:
    """What Sussus reads more than before has a line of its own: behind years of old
    vulnerabilities nobody would see the one from today."""
    groups: dict[tuple[object, ...], list[Found]] = {}
    for one in found:
        for more in (False, True):
            if some := tuple(t for t in one.told if t.reads_more is more):
                part = replace(one, told=some)
                groups.setdefault((*_group(one.finding), more), []).append(part)
    out = []
    for group in groups.values():
        by_cve: dict[str, Told] = {}
        for one in group:
            for told in one.told:
                kept = by_cve.get(told.item.cve)
                if kept is None or (told.new, told.item.step) > (kept.new, kept.item.step):
                    by_cve[told.item.cve] = told
        ordered = sorted(
            by_cve.values(),
            key=lambda t: (-t.item.step, not t.new, t.in_kev_since is None, t.item.cve),
        )
        first = max(group, key=lambda one: one.step)
        # A flaw whose sources name no version has no advice: the others' is the line's.
        named = [one for one in group if fix_of(one.finding) != _NOT_NAMED]
        advice = max(named or group, key=lambda one: one.step)
        out.append(
            Line(
                step=ordered[0].item.step,
                name=_name(first.finding),
                places=tuple(dict.fromkeys(_place(one.finding) for one in group)),
                told=tuple(ordered),
                fix=fix_of(advice.finding),
                read=min(one.read for one in group),
                ids=tuple(one.finding.id for one in group),
                program=_program(first.finding),
                without_cve=_without_cve(first.finding),
                words=_IN_WORDS.get(first.finding.plugin_id, ""),
                no_version=len(group) - len(named) if named else 0,
            )
        )
    return sorted(out, key=lambda line: (-line.step, not line.new, line.places, line.name))


def _group(f: Finding) -> tuple[object, ...]:
    if f.plugin_id == WINDOWS_KEV_PLUGIN_ID:
        return (f.plugin_id, *f.cve)
    if f.plugin_id == MATCH_PLUGIN_ID:
        return (f.plugin_id, f.host, f.proto, f.port, f.component)
    return (f.id,)


def _program(f: Finding) -> tuple[object, ...]:
    if f.plugin_id == WINDOWS_KEV_PLUGIN_ID:
        return ("windows",)
    return (f.host, f.proto, f.port, f.component or f.id)


def _without_cve(f: Finding) -> str:
    if f.plugin_id in END_OF_LIFE:
        return "end_of_life"
    return "openssh" if f.plugin_id == OPENSSH_PLUGIN_ID else "update"


def _name(f: Finding) -> str:
    if f.plugin_id == OPENSSH_PLUGIN_ID:
        version = _OPENSSH_VERSION.search(f.title)
        return "OpenSSH for Windows" + (f" {version[1]}" if version else "")
    if f.matched is not None:
        return f"{f.matched.name} {f.matched.version}"
    if (package := finding_package(f.title)) is not None:
        return package
    if f.plugin_id in _WINDOWS_NAMES:
        return _WINDOWS_NAMES[f.plugin_id]
    if program_of(f) is not None:  # "PuTTY 0.78: 5 known flaws", "MySQL 5.7 is out of support"
        return f.title.partition(": ")[0].partition(" is out of support")[0]
    # "Grafana 9 is end-of-life since ...", "Grafana runs here": the subject says enough.
    return f.title.partition(" is ")[0].partition(" runs ")[0]


def _place(f: Finding) -> str:
    if f.port is None:
        return f.host
    host = f"[{f.host}]" if ":" in f.host else f.host
    return f"{host}:{f.port}" + ("" if f.proto == "tcp" else f"/{f.proto}")


_NOT_NAMED = ("not_named", "")


def fix_text(lang: Lang, fix: tuple[str, str]) -> str:
    """What ``fix_of`` says, in words."""
    key, value = fix
    # Two answers (Visual Studio 2026), or a build and the service pack that it needs.
    first, _, other = value.partition(" or ")
    two = key in ("either", "service_pack")
    return t(lang, f"fix_{key}", value=first if two else value, other=other)


def fix_of(f: Finding) -> tuple[str, str]:
    """What a finding asks for: a text's key in ``report/i18n.py`` (``fix_...``), and its
    value."""
    if f.matched is not None:
        clean = f.matched.clean_version
        if clean.startswith("> "):
            return "later_than", clean[2:]
        return ("at_least", clean) if clean else _NOT_NAMED
    _, _, command = f.remediation.partition("for example: ")
    if command:
        return "command", command.partition(". If not,")[0].removesuffix(".")
    if f.plugin_id in (UPDATE_PLUGIN_ID, DOTNET_PLUGIN_ID):
        update = _KB.search(f.remediation)
        if update is not None:
            return "windows_update", update[0]
        if "has ended" in f.remediation:
            return "supported", ""
        waits = "waits for a restart" in f.remediation
        return "windows_restart" if waits else "windows_current", ""
    if f.plugin_id == OPENSSH_PLUGIN_ID:
        return "openssh_windows", ""
    if program_of(f) is not None and (fix := _PROGRAM_FIX.search(f.title)) is not None:
        if fix[1] != "update to":
            return "later_than", fix[2]
        if pack := _SERVICE_PACK.match(fix[2]):
            return "service_pack", f"{pack[2]} or {pack[1]}"
        return "either" if " or " in fix[2] else "at_least", fix[2]
    if f.plugin_id == PROGRAM_NO_UPDATE_PLUGIN_ID:
        return "not_released", ""
    if f.plugin_id in END_OF_LIFE:
        return "supported", ""
    if f.plugin_id == NO_UPDATE_PLUGIN_ID:
        return "none_yet", ""
    return "windows" if f.plugin_id == WINDOWS_KEV_PLUGIN_ID else "own", ""


def day(moment: date) -> str:
    return f"{moment.day} {moment:%B %Y}"


def _what(line: Line) -> str:
    """Of the line's vulnerabilities: the most urgent by name, the rest as a number."""
    cves = [one for one in line.told if one.item.cve]
    if not cves:
        return _WITHOUT_CVE[line.without_cve]
    worst = [one for one in cves if one.item.step is cves[0].item.step]
    parts = []
    mixed = line.new and not all(one.new for one in worst[:_NAMED])
    for one in worst[:_NAMED]:
        since = one.in_kev_since
        kev = "" if since is None else ", in KEV"
        kev += f" since {day(since)}" if since and _dated(since) else ""
        parts.append(one.item.cve + kev + (_IS_NEW if mixed and one.new else ""))
    if len(worst) > _NAMED:
        parts.append(f"{len(worst) - _NAMED} more")
    if less := len(cves) - len(worst):
        parts.append(f"{less} less urgent")
    if line.new and not any(one.new for one in worst[:_NAMED]):
        fresh = [one.item.cve for one in cves if one.new]
        more = f" and {len(fresh) - _NAMED} more" if len(fresh) > _NAMED else ""
        parts.append(f"{_NEW}{', '.join(fresh[:_NAMED])}{more}")
    return "; ".join(parts)


_WITHOUT_CVE = {
    "end_of_life": "no longer gets security updates",
    "openssh": "no update since October 2024",
    "update": "a security update without a CVE",
}


def _dated(since: date) -> bool:
    return since != date.min  # an entry whose date could not be read


def _shorten(text: str, width: int) -> str:
    text = sanitize_text(text, 200)  # a banner can hold anything
    return text if len(text) <= width else text[: width - 3] + "..."


def _line_text(line: Line, now: datetime, with_ids: bool) -> list[str]:
    places = line.places[0] + (f" and {len(line.places) - 1} more" if line.places[1:] else "")
    head = f"{line.step.name:<10} {_shorten(line.name, _NAME):<{_NAME}} {places:<{_PLACE}} "
    what = _what(line)
    said = _NEW in what or _IS_NEW in what
    mark = _IS_NEW if line.new and not said else ""
    out = [f"{head}{what}{mark}".rstrip()]
    age = (now - line.read).days
    seen = f"seen {day(line.read)}"
    if now - line.read > RECENT:
        seen += f", {age} days ago: may have been updated since"
    notes = [line.fix_text(), *(t("en", f"doubt_{doubt.value}") for doubt in line.doubts)]
    out.append(" " * 11 + "; ".join([seen, *(sanitize_text(note, 300) for note in notes if note)]))
    if with_ids:
        out += [" " * 11 + f"id {', '.join(line.ids)}"]
    return out


def counted(found: Iterable[Line]) -> str:
    """Counts only, no host, program or CVE. Empty without lines."""
    fresh: list[Line] = []
    more: list[Line] = []
    for line in found:
        (more if line.reads_more and not line.urgent else fresh).append(line)
    news = [max(line.step for line in one) for one in _programs(fresh)]
    parts = []
    if news:
        by = [f"{news.count(s)} {s.name.lower()}" for s in reversed(Step) if s in news]
        parts.append(f"{len(news)} program(s) with new vulnerabilities: {', '.join(by)}")
    if more:
        parts.append(f"{len(_programs(more))} program(s) that Sussus reads more about than before")
    return "; ".join(parts)


def _programs(found: Iterable[Line]) -> list[list[Line]]:
    programs: dict[tuple[object, ...], list[Line]] = {}
    for line in found:
        programs.setdefault(line.program, []).append(line)
    return list(programs.values())


def tally(found: Iterable[Found]) -> tuple[int, int]:
    """How many programs, and how many of them with something in KEV."""
    programs = _programs(lines(found))
    return len(programs), sum(any(line.exploited for line in one) for one in programs)


def headline(comparisons: Iterable[Comparison]) -> str:
    """What a desktop notice shows. Empty when nothing is urgent."""
    return counted(line for one in comparisons for line in lines(one.news) if line.urgent)


def counted_first(comparison: Comparison) -> str:
    """What the first comparison of a scan without a database found. Said once."""
    fresh = [one for found in comparison.first.values() for one in found if one.new]
    if not fresh:
        return ""
    programs, exploited = tally(fresh)
    return (
        f"{programs} program(s) with known vulnerabilities in a scan made without a database,"
        f" {exploited} of them exploited: see its report"
    )


def summary(comparison: Comparison) -> str:
    """One line with counts only, for output that somebody else keeps."""
    c = comparison
    parts = [counted(lines(c.news)) or "nothing new"]
    if told := counted_first(c):
        parts.append(told)
    if c.stale:
        parts.append(f"old data from {len(c.stale)} source(s)")
    if c.outdated:
        parts.append(f"{len(c.outdated)} source(s) to be read again: sussus db sync")
    if c.unwritten:
        parts.append("the notice could not be written")
    return f"{sanitize_text(c.engagement_id, 64)}: {'; '.join(parts)}. See: sussus notices"


def render(comparison: Comparison, *, everything: bool = False) -> str:
    """Plain English text for the terminal."""
    c = comparison
    synced = max((s for s in c.sources.values() if s), default="")[:16].replace("T", " ")
    starts = sorted(start for start, _ in c.scans.values())
    scans = "no scan of the last 90 days"
    if starts:
        between = day(starts[0]) if len(starts) == 1 else f"{day(starts[0])} to {day(starts[-1])}"
        scans = f"{len(starts)} scan(s), {between}; {c.hosts} host(s)"
    out = [f"{sanitize_text(c.engagement_id, 64)}  data synced {synced or 'never'} UTC  {scans}"]
    if c.stale:
        out.append(f"OLD DATA: {', '.join(c.stale)}. Nothing new is then not known: sussus db sync")
    if c.outdated:
        out.append(f"TO BE READ AGAIN: {outdated_text(c.outdated)}.")
    all_lines = lines(c.found)
    ordinary = [line for line in all_lines if not line.reads_more]
    shown = [line for line in ordinary if everything or line.step > Step.LISTED]
    out.append("")
    for line in shown:
        out += _line_text(line, c.at, everything)
    listed = [line for line in ordinary if line.step is Step.LISTED]
    if listed and not everything:
        fresh = sum(line.new for line in listed)
        out.append(
            f"{'LISTED':<10} {len(listed)} less urgent or less certain, {fresh} of them new: --all"
        )
    if not ordinary:
        out.append("Nothing new since the scans.")
    more = [line for line in all_lines if line.reads_more]
    if more:
        out += ["", "Sussus reads more than before (the program is newer, not the flaws):"]
        for line in more if everything else [one for one in more if one.step > Step.LISTED]:
            out += _line_text(line, c.at, everything)
        if not everything and (rest := sum(one.step is Step.LISTED for one in more)):
            out.append(f"{'LISTED':<10} {rest} less urgent or less certain: --all")
    out += _notes(c)
    return "\n".join(out) + "\n"


def _notes(c: Comparison) -> list[str]:
    notes = [f"Never fetched: {', '.join(c.never_synced)}."] if c.never_synced else []
    if c.unwritten:
        notes.append(f"NOT KEPT, so it is told again next time: cannot write {c.unwritten}")
    notes += [
        f"The scan of {day(c.scans[scan][0])} was made without a database: {len(found)}"
        " match(es) now, told here as a number only (sussus report shows them)."
        for scan, found in c.first.items()
    ]
    if c.silenced:
        notes.append(f"Held back by a decision (sussus triage list): {c.silenced} finding(s).")
    if c.too_old:
        old = [f"{host} (last seen {(c.at - at).days} days ago)" for host, at in c.too_old.items()]
        more = f" and {len(old) - 10} more" if len(old) > 10 else ""
        notes.append(f"Not compared: {', '.join(sorted(old)[:10])}{more}.")
    for scan, start in c.unfinished.items():
        late = "what it read after its findings were computed is" if scan in c.scans else "it is"
        notes.append(f"Scan {scan} of {day(start)} was not finished: {late} not used.")
    uncovered = []
    if c.versions_unread:
        uncovered.append(f"{c.versions_unread} program(s) without a version (only what enters KEV)")
    if c.unrecognised:
        uncovered.append(f"{c.unrecognised} web page(s) that Sussus does not recognise")
    if uncovered:
        notes.append(f"Not covered: {', '.join(uncovered)}.")
    return ["", *notes] if notes else []


def rows(found: Iterable[Found]) -> list[dict[str, Any]]:
    """For the list of notices."""
    return [
        {
            "step": line.step.name.lower(),
            "name": sanitize_text(line.name, 100),
            "places": list(line.places[:_PLACES]),
            "more_places": max(0, len(line.places) - _PLACES),
            "what": _what(line),
            "fix": sanitize_text(line.fix_text(), 300),
            "doubts": [t("en", f"doubt_{doubt.value}") for doubt in line.doubts],
            "seen": line.read.date().isoformat(),
            "reads_more": line.reads_more,
            "ids": list(line.ids),
        }
        for line in lines(found)
    ]


def table(found: Iterable[Found], lang: Lang) -> list[dict[str, Any]]:
    """For the report and the scan page: one row per program and host, worst first."""
    rows = []
    for line in lines(found):
        what = []
        first = line.told[0].found.date()
        for one in line.told[:_NAMED]:
            since = one.in_kev_since
            if not one.item.cve:
                what.append(t(lang, f"since_{line.without_cve}"))
            elif since is not None and _dated(since):
                kev = t(lang, "since_kev", date=format_date(lang, since))
                what.append(f"{one.item.cve}, {kev}")
            else:
                what.append(one.item.cve + ("" if since is None else ", KEV"))
            if one.found.date() != first:
                what[-1] += (
                    f" ({t(lang, 'since_col_found').lower()} {format_date(lang, one.found.date())})"
                )
        if len(line.told) > _NAMED:
            what.append(t(lang, "since_more", n=len(line.told) - _NAMED))
        notes = [t(lang, f"doubt_{doubt.value}") for doubt in line.doubts]
        if line.reads_more:
            notes.append(t(lang, "since_reads_more"))
        rows.append(
            {
                "step": line.step.name.lower(),
                "step_text": t(lang, f"step_{line.step.name.lower()}"),
                "name": t(lang, line.words) if line.words else sanitize_text(line.name, 100),
                "places": list(line.places),
                "what": what,
                "fix": line.fix_text(lang),
                "notes": notes,
                "found": format_date(lang, line.told[0].found.date()),
            }
        )
    return rows


def program(line: Line) -> dict[str, Any]:
    """JSON-native, here and in the JSON report."""
    return {
        "step": line.step.name.lower(),
        "name": line.name,
        "places": list(line.places),
        "read": line.read.isoformat(),
        "found_at": line.told[0].found.isoformat(),
        "fix": line.fix_text(),
        "finding_ids": list(line.ids),
        "vulnerabilities": [
            {
                "cve": one.item.cve,
                "step": one.item.step.name.lower(),
                "why": one.why,
                "found_at": one.found.isoformat(),
                "new": one.new,
                "doubt": None if one.item.doubt is None else one.item.doubt.value,
                "kev_since": one.in_kev_since.isoformat() if one.in_kev_since else None,
            }
            for one in line.told
        ],
    }


def to_dict(comparison: Comparison) -> dict[str, Any]:
    """JSON-native form."""
    c = comparison
    return {
        "engagement_id": c.engagement_id,
        "at": c.at.isoformat(),
        "sources": c.sources,
        "stale": c.stale,
        "outdated": c.outdated,
        "never_synced": c.never_synced,
        "scans": {key: start.isoformat() for key, (start, _) in c.scans.items()},
        "hosts": c.hosts,
        "programs": [
            program(line) | {"new": line.new, "reads_more": line.reads_more}
            for line in lines(c.found)
        ],
        "first": {scan: len(found) for scan, found in c.first.items()},
        "silenced": c.silenced,
        "not_compared": {host: at.isoformat() for host, at in c.too_old.items()},
        "unfinished_scans": list(c.unfinished),
        "versions_unread": c.versions_unread,
        "unrecognised": c.unrecognised,
        "unwritten": c.unwritten,
    }
