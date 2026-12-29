"""What a scan did not look at, or did not get an answer to, for the section of that name and
for the sentence below the list of actions: a short list must not read as a safe network.
"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_address
from typing import Literal
from urllib.parse import urlsplit

from sussus.findings.verdict import ssh_reason
from sussus.report.diff import gaps_of
from sussus.report.i18n import stage_status_text, t, verdict_reason_text
from sussus.report.installed import program_gap_texts
from sussus.report.model import ReportData, shown_at
from sussus.report.windows import open_windows_hosts, openssh_gaps, unread_settings_hosts

MAX_SITES_SHOWN = 3  # per port: a target can name a new one in every answer
_HOST_STAGES = ("discovery", "ports")  # of the scan's tasks (scan/runner.py)

type GapKind = Literal["scan", "checks", "web", "ssh", "openssh"]


@dataclass(frozen=True, slots=True)
class HostGap:
    """One host, or web application, that was not read to the end or not judged."""

    kind: GapKind
    hosts: tuple[str, ...]  # none: a web application whose host the scan did not find
    reason: str  # in the report's language
    label: str = ""  # the web application's, or the server's port


def by_address(host: str) -> tuple[int, int, str]:
    """The order of a list of hosts: 10.0.0.9 before 10.0.0.11."""
    try:
        address = ip_address(host)
    except ValueError:
        return 0, 0, host
    return address.version, int(address), ""


def host_gaps(report: ReportData) -> list[HostGap]:
    """The hosts with a gap that no check run tells of: those whose scan stopped early, whose
    checks or web applications did not run to the end, and those that the ``ssh`` section
    names and that were not read to the end, or whose packages, updates, settings or programs
    were compared with nothing or not judged."""
    lang = report.lang
    gaps = [HostGap("scan", (h.address,), h.note) for h in report.hosts if not h.complete]
    for stage in report.stage_gaps:
        said = stage_status_text(lang, stage.reason)
        if stage.key == "checks_incomplete":
            gaps.append(HostGap("checks", stage.hosts[:1], said))
        elif stage.key == "web_incomplete":
            gaps.append(HostGap("web", stage.hosts, said, stage.web_target))
    gaps += [
        HostGap("ssh", (g.host,), verdict_reason_text(lang, ssh_reason(g))) for g in report.ssh_gaps
    ]
    gaps += [HostGap("ssh", (a,), t(lang, "gaps_windows")) for a in open_windows_hosts(report)]
    gaps += [
        HostGap("ssh", (a,), t(lang, "gaps_windows_settings"))
        for a in unread_settings_hosts(report)
    ]
    gaps += [HostGap("ssh", (a,), why) for a, why in program_gap_texts(report).items()]
    gaps += [
        HostGap("openssh", (host,), t(lang, f"gaps_openssh_{why}"), server)
        for why, servers in openssh_gaps(report).items()
        for host, server in servers
    ]
    return gaps


def gap_hosts(report: ReportData) -> list[str]:
    """The hosts where the scan did not get to the end, a check got no answer that it could use
    (as in the host assessment), or something that was read was not judged."""
    found = {host for gap in host_gaps(report) for host in gap.hosts}
    found |= {r.host for r in gaps_of(report.check_runs) if r.status in ("no_result", "error")}
    return sorted(found, key=by_address)


def not_scanned(report: ReportData) -> list[str]:
    """The addresses that the scan was to look at and did not finish, and that have no entry
    of their own as a host: nothing else in the report names them."""
    known = {host.address for host in report.hosts}
    left = {t.target for t in report.tasks if t.status != "done" and t.stage in _HOST_STAGES}
    return sorted(left - known, key=by_address)


def untested_web(report: ReportData) -> int:
    """How many web applications were not tested to the end."""
    return sum(1 for gap in host_gaps(report) if gap.kind == "web")


def checks_off(report: ReportData) -> bool:
    return report.info.get("checks_enabled") is False


def by_profile(report: ReportData) -> list[str]:
    """What the scan's profile turned off or lowered of what the engagement asks for."""
    return [*_web_reduced(report), *_ssh_not_run(report)]


def profile_name(report: ReportData) -> str:
    """The scan profile as recorded with the scan, in the report language."""
    profile = report.info.get("profile")
    if not isinstance(profile, dict) or not isinstance(profile.get("id"), str):
        return ""
    name = profile.get("name")
    translations = profile.get("translations")
    if report.lang != "en" and isinstance(translations, dict):
        local = translations.get(report.lang)
        if isinstance(local, dict) and isinstance(local.get("name"), str):
            name = local["name"]
    return f"{name} ({profile['id']})" if isinstance(name, str) and name else profile["id"]


def sites_texts(report: ReportData) -> list[str]:
    """The sites that ports send visitors to and nobody asked. The target chose the names, so
    the advice is to look at the agreement, not to list them."""
    lang = report.lang
    named: dict[tuple[str, int], list[str]] = {}
    for host, port, url in report.sites_not_asked:
        named.setdefault((host, port), []).append(url)
    lines = []
    for (host, port), urls in named.items():
        more = len(urls) - MAX_SITES_SHOWN
        shown = ", ".join(urls[:MAX_SITES_SHOWN])
        if more > 0:
            shown = t(lang, "gaps_site_more", urls=shown, n=more)
        lines.append(t(lang, "gaps_site", target=shown_at(host, port, "tcp"), urls=shown))
    listed = report.info.get("resolved_names") or {}
    if any(urlsplit(url).hostname not in listed for _, _, url in report.sites_not_asked):
        lines.append(t(lang, "gaps_site_scope"))
    return lines


def _web_reduced(report: ReportData) -> list[str]:
    """That the scan's profile turned off or lowered the engagement's web testing, what
    the scan did not do because of it, and the web applications the engagement lists."""
    web, lang = report.web_reduced, report.lang
    if web is None:
        return []
    profile = profile_name(report)
    if web.reason == "level_off_in_profile":
        lines = [t(lang, "gaps_web_off", level=web.level, profile=profile)]
    else:
        lines = []
        if web.reason == "level_lowered_in_profile":
            key = f"gaps_web_lowered_{web.scan_level}"  # to passive or to active
            lines.append(t(lang, key, level=web.level, profile=profile))
        if web.intrusive_off:
            lines.append(t(lang, "gaps_web_no_intrusive", profile=profile))
    if web.targets:
        lines.append(t(lang, "gaps_web_targets", targets=", ".join(web.targets)))
    return lines


def _ssh_not_run(report: ReportData) -> list[str]:
    """That the scan's profile turned the engagement's SSH login off, and for which hosts."""
    off, lang = report.ssh_not_run, report.lang
    if off is None:
        return []
    lines = [t(lang, "gaps_ssh_off", level=off.level, profile=profile_name(report))]
    if off.hosts:
        lines.append(t(lang, "gaps_ssh_off_hosts", hosts=", ".join(off.hosts)))
    return lines
