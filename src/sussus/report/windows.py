"""What the report says of the updates of a logged-in Windows host (docs/ssh-windows.md 6.6)
and of its settings (docs/ssh-windows-config.md 6), from the host's own record: the report
does not read the vulnerability database."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from sussus.discovery.models import Host
from sussus.findings.models import Finding
from sussus.matching.program_findings import MAX_WORST, program_of
from sussus.matching.windows_gaps import openssh_untold, settings_gaps, windows_gaps
from sussus.matching.windows_missing import DOTNET_PLUGIN_ID, MAX_NAMED, UPDATE_PLUGIN_ID
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.matching.windows_settings import network_answer
from sussus.report.i18n import format_count, label, month_label, t, why_unread
from sussus.report.model import Lang, ReportData
from sussus.ssh.inventory import LOGGED_IN
from sussus.ssh.windows_programs import PROGRAM_COMMANDS
from sussus.ssh.windows_settings import (
    LSA_PLUGIN_ID,
    NLA_PLUGIN_ID,
    SETTINGS,
    SMB1_PLUGIN_ID,
    judge,
    not_run,
    settings_of,
    value_name,
)

MAX_UNDECIDED = 10  # CVEs named in the host's row; the JSON report has them all


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _month(lang: Lang, value: object) -> str:
    return month_label(lang, value) if isinstance(value, str) and value else "?"


def _exploited(lang: Lang, judged: dict[str, Any]) -> str:
    """How many are exploited; nothing when CISA's catalogue was not in the database."""
    if judged.get("exploited") is None:
        return ""
    return t(lang, "win_exploited", n=format_count(lang, _int(judged.get("exploited"))))


# What to say of the CVEs that the login left open, by the reason (matching/windows_update.py).
_UNDECIDED = {
    "not_in_hotpatch": "win_next_baseline",
    "hotpatch_only": "win_hotpatch_only",
    "kind_unknown": "win_undecided_kind",
}


def _undecided(lang: Lang, updates: dict[str, Any]) -> list[str]:
    """One line per reason. The CVEs come exploited ones first."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for item in updates.get("undecided") or []:
        if isinstance(item, dict):
            key = _UNDECIDED.get(str(item.get("why")), "win_undecided")
            groups.setdefault(key, []).append(item)
    lines = []
    for key, items in groups.items():
        named = []
        for u in items[:MAX_UNDECIDED]:
            kbs = ", ".join(f"KB{kb}" for kb in u.get("kbs") or [])
            named.append(f"{u.get('cve')} ({kbs})" if kbs else str(u.get("cve")))
        more = len(items) - MAX_UNDECIDED
        names = ", ".join(named) + (f" {t(lang, 'and_more', n=more)}" if more > 0 else "")
        lines.append(t(lang, key, n=format_count(lang, len(items)), names=names))
    return lines


def update_lines(lang: Lang, record: dict[str, Any], report: ReportData) -> list[dict[str, Any]]:
    """The cell of the SSH table: one line per thing to know, those to act on flagged."""
    lines: list[dict[str, Any]] = []
    matching, info = _dict(record.get("matching")), _dict(record.get("windows"))

    def say(key: str, flag: bool = False, **values: Any) -> None:
        lines.append({"text": t(lang, key, **values), "flag": flag})

    def build(revision: object) -> str:
        return f"{info.get('build')}.{revision}"

    if not matching:
        # "vulndb" is None when there was no database, and missing when matching never ran.
        no_database = "vulndb" in report.info and report.info["vulndb"] is None
        say("win_no_database" if no_database else "win_not_matched", True)
        return lines
    updates, dotnet = _dict(matching.get("updates")), _dict(matching.get("dotnet"))
    if not updates.get("checked"):
        reason = label(lang, "win_reason", str(updates.get("reason") or "not_judged"))
        say("win_not_checked", True, reason=reason)
    else:
        missing, data = _int(updates.get("missing")), _month(lang, updates.get("data_month"))
        undecided = _undecided(lang, updates)
        if missing:
            kev = _exploited(lang, updates)
            say("win_missing", True, n=format_count(lang, missing), kev=kev, month=data)
        elif any(_dict(u).get("why") != "elsewhere" for u in updates.get("undecided") or []):
            say("win_none_shown", True, month=data)
        else:
            say("win_none_missing", month=data)
        if n := _int(updates.get("undecided_exploited")):
            say("win_undecided_exploited", True, n=format_count(lang, n))
        if updates.get("data_ends"):
            say("win_data_ends", True, month=data)
        if updates.get("older_not_counted"):
            say("win_older", True)
        kind = updates.get("kind")
        if kind == "hotpatch":
            say("win_hotpatch", build=build(updates.get("baseline")))
        elif kind != "ordinary":
            read = isinstance(info.get("packages"), list)
            say("win_kind_unknown" if read else "win_packages_not_read", True)
        if updates.get("waiting"):
            say("win_waiting", True, build=build(updates.get("waiting")))
        lines += [{"text": text, "flag": True} for text in undecided]
    if dotnet.get("checked"):
        values: dict[str, Any] = {k: str(dotnet.get(k)) for k in ("version", "revision")}
        if n := _int(dotnet.get("missing")):
            kev = _exploited(lang, dotnet)
            say("win_dotnet_missing", True, n=format_count(lang, n), kev=kev, **values)
        elif not dotnet.get("undecided"):
            say("win_dotnet_none", **values)
        if n := len(dotnet.get("undecided") or []):
            m = _int(dotnet.get("undecided_exploited"))
            kev = t(lang, "win_exploited", n=format_count(lang, m)) if m else ""
            say("win_dotnet_restart", True, n=format_count(lang, n), kev=kev, **values)
    elif updates.get("checked"):
        if dotnet.get("reason") == "in_windows":
            say("win_dotnet_in_windows")
        else:
            reason = label(lang, "win_reason", str(dotnet.get("reason") or "not_judged"))
            say("win_dotnet_not_checked", True, reason=reason)
    told = report.found_on(str(record.get("host")))
    if any(item.finding.plugin_id == OPENSSH_PLUGIN_ID for item in told):
        say("win_openssh_outdated", True)
    return lines


_SETTINGS = {SMB1_PLUGIN_ID: "smb1", NLA_PLUGIN_ID: "nla", LSA_PLUGIN_ID: "lsa"}


def _not_told(lang: Lang, name: str, settings: dict[str, Any], commands: Iterable[str]) -> str:
    """Which values of a setting were not read, by the reason: an administrator who gives the
    account more access has to know where."""
    why: dict[str, list[str]] = {}
    for command in commands:
        reason = str(_dict(settings.get(command)).get("reason") or "not_run")
        why.setdefault(reason, []).append(value_name(command))
    what = t(lang, f"wset_{name}")
    if why.keys() == {"not_run"}:
        return t(lang, "wset_not_run", what=what)
    values = "; ".join(f"{', '.join(names)} ({why_unread(lang, r)})" for r, names in why.items())
    return t(lang, "wset_not_read", what=what, values=values)


def settings_read(record: dict[str, Any]) -> bool:
    """Whether the login got an answer on at least one of a Windows host's settings."""
    entries = (settings_of(record) or {}).values()
    return any(_dict(entry).get("state") in ("set", "absent") for entry in entries)


def settings_lines(lang: Lang, record: dict[str, Any], report: ReportData) -> list[dict[str, Any]]:
    """The configuration cell of a Windows host: one line per setting, weak ones and those that
    could not be told flagged. Empty when the scan was not to read them."""
    settings = settings_of(record)
    if settings is None:
        return []
    host = str(record.get("host"))
    findings = [item.finding for item in report.found_on(host)]
    runs = report.runs_on(host)
    lines = []
    for plugin_id, judged in judge(settings).items():
        name, weak = _SETTINGS[plugin_id], judged.verdict == "weak"
        if judged.verdict == "not_read":
            text = _not_told(lang, name, settings, judged.not_read)
        else:
            text = t(lang, f"wset_{name}_{judged.why or judged.verdict}")
        if weak and network_answer(plugin_id, record, findings, runs) == "refused":
            text = f"{text} {t(lang, f'wset_{name}_refused')}"
        lines.append({"text": text, "flag": judged.gap or weak})
    return lines


def unread_settings_hosts(report: ReportData) -> list[str]:
    """Hosts where a login read the settings to the end and could not judge them all. Where a
    command broke off, or the login ended before the settings, the login's own gap names it."""
    hosts = {host.address for host in report.hosts}
    return [
        str(record["host"])
        for record in report.ssh_hosts
        if record.get("host") in hosts
        and record.get("status") == LOGGED_IN
        and not any(
            run.get("error") and run.get("id") not in PROGRAM_COMMANDS  # they come after
            for run in map(_dict, record.get("commands") or [])
        )
        and settings_of(record) != not_run()
        and settings_gaps(record)
    ]


def shown_cves(lang: Lang, f: Finding, report: ReportData) -> str:
    """A finding's CVE list. A Windows host far behind lacks thousands of fixes, and so does an
    old program: the exploited ones, which come first, and the next few are named."""
    part = {UPDATE_PLUGIN_ID: "updates", DOTNET_PLUGIN_ID: "dotnet"}.get(f.plugin_id)
    record = next((r for r in report.ssh_hosts if r.get("host") == f.host), {})
    matching = _dict(record.get("matching"))
    if part is not None:
        judged, named = _dict(matching.get(part)), MAX_NAMED
    elif (about := program_of(f)) is not None:
        judged, named = judged_program(record, *about), MAX_WORST
    else:
        return ", ".join(f.cve)
    shown = f.cve[: _int(judged.get("exploited")) + named]
    more = len(f.cve) - len(shown)
    return ", ".join(shown) + (
        f" {t(lang, 'and_more', n=format_count(lang, more))}" if more else ""
    )


def judged_program(record: dict[str, Any], program: str, line: str) -> dict[str, Any]:
    """What the login's record says of one installed program and version line."""
    items = _dict(_dict(record.get("matching")).get("programs")).get("judged") or []
    about = (program, line)
    return next((o for o in map(_dict, items) if (o.get("program"), o.get("line")) == about), {})


def open_windows_hosts(report: ReportData) -> list[str]:
    """Hosts whose updates were left open, wholly or in part, and whose login has no gap that
    says so. That of a setting, or of the list of programs, says nothing of the updates."""
    records = {str(r.get("host")): r for r in report.ssh_hosts}
    later = {*SETTINGS, *PROGRAM_COMMANDS}
    named = {g.host for g in report.ssh_gaps if g.reason.partition(":")[0] not in later}

    def gaps(host: Host) -> set[str]:
        findings = [item.finding for item in report.found_on(host.address)]
        return set(windows_gaps(host, records.get(host.address), findings))

    return [
        host.address
        for host in report.hosts
        if host.address not in named and {UPDATE_PLUGIN_ID, DOTNET_PLUGIN_ID} & gaps(host)
    ]


def openssh_gaps(report: ReportData) -> dict[str, list[tuple[str, str]]]:
    """The OpenSSH servers for Windows whose updates are not known, by the reason: each with
    its host."""
    records = {str(r.get("host")): r for r in report.ssh_hosts}
    found: dict[str, list[tuple[str, str]]] = {}
    for host in report.hosts:
        address = f"[{host.address}]" if ":" in host.address else host.address
        findings = [item.finding for item in report.found_on(host.address)]
        for port, why in openssh_untold(host, records.get(host.address), findings).items():
            found.setdefault(why, []).append((host.address, f"{address}:{port}"))
    return found
