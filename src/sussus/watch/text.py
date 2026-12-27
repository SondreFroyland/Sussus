"""``sussus watch`` in words: one line per program and host, worst first, never one per
vulnerability (docs/new-cves.md section 2)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any

from sussus.discovery.nmap_xml import sanitize_text
from sussus.findings.models import Finding
from sussus.matching.distro import finding_package
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.matching.windows import KEV_PLUGIN_ID as WINDOWS_KEV_PLUGIN_ID
from sussus.watch.compare import Comparison, Found, Told
from sussus.watch.steps import END_OF_LIFE, Doubt, Step

RECENT = timedelta(days=7)  # an older reading gets its age beside the date
_NAME, _PLACE = 30, 22
_DOUBTS = {
    Doubt.OTHER_PART: "listed only together with another component",
    Doubt.EDITION: "listed for one edition only, and yours is not known",
    Doubt.PACKAGED: "a distribution's package: its number does not show whether the fix is in",
    Doubt.PATCH_LEVEL: "whether the update is installed cannot be seen from the network",
    Doubt.VERSION_UNREAD: "the version was not read: check it by hand",
    Doubt.REBUILD: "Red Hat has the fix, the host's distribution names none",
    Doubt.SELF_UPDATING: "the machine installs updates by itself: probably done by now",
    Doubt.NOT_SEEN: "a newer scan saw something else there",
}


@dataclass(frozen=True, slots=True)
class Line:
    """What is told about one program on one host (Windows: one vulnerability on every host)."""

    step: Step
    name: str
    places: tuple[str, ...]
    told: tuple[Told, ...]
    fix: str
    read: datetime
    ids: tuple[str, ...]  # the findings, for ``sussus triage``

    @property
    def new(self) -> bool:
        return any(one.new for one in self.told)

    @property
    def reads_more(self) -> bool:
        fresh = [one for one in self.told if one.new]
        return bool(fresh) and all(one.reads_more for one in fresh)

    @property
    def urgent(self) -> bool:
        return any(one.urgent for one in self.told)


def lines(found: Iterable[Found]) -> list[Line]:
    groups: dict[tuple[object, ...], list[Found]] = {}
    for one in found:
        groups.setdefault(_group(one.finding), []).append(one)
    out = []
    for group in groups.values():
        by_cve: dict[str, Told] = {}
        for one in group:
            for told in one.told:
                kept = by_cve.get(told.item.cve)
                if kept is None or (told.new, told.item.step) > (kept.new, kept.item.step):
                    by_cve[told.item.cve] = told
        ordered = sorted(by_cve.values(), key=lambda t: (-t.item.step, not t.new, t.item.cve))
        first = max(group, key=lambda one: one.step)
        out.append(
            Line(
                step=ordered[0].item.step,
                name=_name(first.finding),
                places=tuple(dict.fromkeys(_place(one.finding) for one in group)),
                told=tuple(ordered),
                fix=_fix(first.finding),
                read=min(one.read for one in group),
                ids=tuple(one.finding.id for one in group),
            )
        )
    return sorted(out, key=lambda line: (-line.step, not line.new, line.places, line.name))


def _group(f: Finding) -> tuple[object, ...]:
    if f.plugin_id == WINDOWS_KEV_PLUGIN_ID:
        return (f.plugin_id, *f.cve)
    if f.plugin_id == MATCH_PLUGIN_ID:
        return (f.plugin_id, f.host, f.proto, f.port, f.component)
    return (f.id,)


def _name(f: Finding) -> str:
    if f.matched is not None:
        return f"{f.matched.name} {f.matched.version}"
    if (package := finding_package(f.title)) is not None:
        return package
    if f.plugin_id == WINDOWS_KEV_PLUGIN_ID:
        return "Windows"
    # "Grafana 9 is end-of-life since ...", "Grafana runs here": the subject says enough.
    return f.title.partition(" is ")[0].partition(" runs ")[0]


def _place(f: Finding) -> str:
    if f.port is None:
        return f.host
    host = f"[{f.host}]" if ":" in f.host else f.host
    return f"{host}:{f.port}" + ("" if f.proto == "tcp" else f"/{f.proto}")


def _fix(f: Finding) -> str:
    if f.matched is not None:
        clean = f.matched.clean_version
        if clean.startswith("> "):
            return f"update to a release later than {clean[2:]}"
        return f"update to {clean} or later" if clean else "no fixed release is named"
    _, _, command = f.remediation.partition("for example: ")
    if command:
        return command.partition(". If not,")[0].removesuffix(".")
    if f.plugin_id in END_OF_LIFE:
        return f.remediation.partition(". ")[0].removesuffix(".")
    if f.plugin_id == WINDOWS_KEV_PLUGIN_ID:
        return "check that its updates are installed"
    return ""


def day(moment: date) -> str:
    return f"{moment.day} {moment:%B %Y}"


def _what(line: Line) -> str:
    """Of the line's vulnerabilities: the exploited one by name, the rest as a number."""
    cves = [one for one in line.told if one.item.cve]
    if not cves:
        if any(one.item.step is Step.LISTED for one in line.told):
            return "a security update that names no CVE"
        return "no longer gets security updates"
    worst = [one for one in cves if one.item.step is cves[0].item.step]
    names = ", ".join(one.item.cve for one in worst[:3])
    if len(worst) > 3:
        names += f" and {len(worst) - 3} more"
    since = worst[0].in_kev_since
    if worst[0].item.step is Step.EXPLOITED and since is not None:
        names += f", in KEV since {day(since)}" if since != date.min else ", in KEV"
    less = len(cves) - len(worst)
    return names + (f"; {less} less urgent" if less else "")


def _shorten(text: str, width: int) -> str:
    text = sanitize_text(text, 200)  # a banner can hold anything
    return text if len(text) <= width else text[: width - 3] + "..."


def _line_text(line: Line, now: datetime, with_ids: bool) -> list[str]:
    places = line.places[0] + (f" and {len(line.places) - 1} more" if line.places[1:] else "")
    head = f"{line.step.name:<10} {_shorten(line.name, _NAME):<{_NAME}} {places:<{_PLACE}} "
    out = [f"{head}{_what(line)}{' (new)' if line.new else ''}".rstrip()]
    age = (now - line.read).days
    seen = f"seen {day(line.read)}"
    if now - line.read > RECENT:
        seen += f", {age} days ago: may have been updated since"
    doubts = dict.fromkeys(one.item.doubt for one in line.told if one.item.doubt is not None)
    notes = [line.fix, *(_DOUBTS[doubt] for doubt in doubts)]
    out.append(" " * 11 + "; ".join([seen, *(sanitize_text(note, 300) for note in notes if note)]))
    if with_ids:
        out += [" " * 11 + f"id {', '.join(line.ids)}"]
    return out


def counted(found: Iterable[Line]) -> str:
    """Counts only, no host, program or CVE. Empty without lines."""
    news: list[Step] = []
    more = 0
    for line in found:
        if line.reads_more and not line.urgent:
            more += 1
        else:
            news.append(line.step)
    parts = []
    if news:
        by = [f"{news.count(s)} {s.name.lower()}" for s in reversed(Step) if s in news]
        parts.append(f"{len(news)} program(s) with new vulnerabilities: {', '.join(by)}")
    if more:
        parts.append(f"{more} program(s) that Sussus reads more about than before")
    return "; ".join(parts)


def headline(comparisons: Iterable[Comparison]) -> str:
    """What a desktop notice shows. Empty when nothing is urgent."""
    return counted(line for one in comparisons for line in lines(one.news) if line.urgent)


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
        out += ["", "Sussus reads more than before (the data is the same, the program is newer):"]
        for line in more if everything else [one for one in more if one.step > Step.LISTED]:
            out += _line_text(line, c.at, everything)
        if not everything and (rest := sum(one.step is Step.LISTED for one in more)):
            out.append(f"{'LISTED':<10} {rest} less urgent or less certain: --all")
    out += _notes(c)
    return "\n".join(out) + "\n"


def _notes(c: Comparison) -> list[str]:
    notes = [f"Never fetched: {', '.join(c.never_synced)}."] if c.never_synced else []
    notes += [
        f"The scan of {day(c.scans[scan][0])} was made without a database: {len(found)}"
        " match(es) now, told here as a number only (sussus report shows them)."
        for scan, found in c.first.items()
    ]
    if c.silenced:
        notes.append(f"Held back by a decision (sussus triage list): {c.silenced} finding(s).")
    if c.too_old:
        old = [f"{host} (last scan {(c.at - at).days} days ago)" for host, at in c.too_old.items()]
        more = f" and {len(old) - 10} more" if len(old) > 10 else ""
        notes.append(f"Not compared: {', '.join(sorted(old)[:10])}{more}.")
    for scan, start in c.unfinished.items():
        notes.append(f"Not used: scan {scan} of {day(start)} was not finished.")
    if c.versions_unread or c.unrecognised:
        notes.append(
            f"Not covered: {c.versions_unread} program(s) without a version (only what enters KEV),"
            f" {c.unrecognised} web page(s) that Sussus does not recognise."
        )
    return ["", *notes] if notes else []


def rows(found: Iterable[Found]) -> list[dict[str, Any]]:
    """For the list of notices."""
    return [
        {
            "step": line.step.name.lower(),
            "name": sanitize_text(line.name, 100),
            "places": list(line.places[:5]),
            "what": _what(line),
            "fix": sanitize_text(line.fix, 300),
            "seen": line.read.date().isoformat(),
            "reads_more": line.reads_more,
            "ids": list(line.ids),
        }
        for line in lines(found)
    ]


def to_dict(comparison: Comparison) -> dict[str, Any]:
    """JSON-native form."""
    c = comparison
    return {
        "engagement_id": c.engagement_id,
        "at": c.at.isoformat(),
        "sources": c.sources,
        "stale": c.stale,
        "never_synced": c.never_synced,
        "scans": {key: start.isoformat() for key, (start, _) in c.scans.items()},
        "hosts": c.hosts,
        "programs": [
            {
                "step": line.step.name.lower(),
                "name": line.name,
                "places": list(line.places),
                "new": line.new,
                "reads_more": line.reads_more,
                "read": line.read.isoformat(),
                "fix": line.fix,
                "finding_ids": list(line.ids),
                "vulnerabilities": [
                    {
                        "cve": one.item.cve,
                        "step": one.item.step.name.lower(),
                        "why": one.why,
                        "new": one.new,
                        "doubt": None if one.item.doubt is None else one.item.doubt.value,
                        "kev_since": one.in_kev_since.isoformat() if one.in_kev_since else None,
                    }
                    for one in line.told
                ],
            }
            for line in lines(c.found)
        ],
        "first": {scan: len(found) for scan, found in c.first.items()},
        "silenced": c.silenced,
        "not_compared": {host: at.isoformat() for host, at in c.too_old.items()},
        "unfinished_scans": list(c.unfinished),
        "versions_unread": c.versions_unread,
        "unrecognised": c.unrecognised,
    }
