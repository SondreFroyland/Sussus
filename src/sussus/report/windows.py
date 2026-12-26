"""What the report says of the updates of a logged-in Windows host (docs/ssh-windows.md 6.6),
from the host's own record: the report does not read the vulnerability database."""

from __future__ import annotations

from typing import Any

from sussus.findings.models import Finding
from sussus.matching.windows_missing import DOTNET_PLUGIN_ID, MAX_NAMED, UPDATE_PLUGIN_ID
from sussus.matching.windows_openssh import FIRST_UPDATED, server_version
from sussus.report.i18n import format_count, label, month_label, t
from sussus.report.model import Lang, ReportData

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


def update_lines(lang: Lang, matching: dict[str, Any]) -> list[dict[str, Any]]:
    """The cell of the SSH table: one line per thing to know, those to act on flagged."""
    lines: list[dict[str, Any]] = []

    def say(key: str, flag: bool = False, **values: Any) -> None:
        lines.append({"text": t(lang, key, **values), "flag": flag})

    if not matching:
        say("win_no_database", True)
        return lines
    updates, dotnet = _dict(matching.get("updates")), _dict(matching.get("dotnet"))
    if not updates.get("checked"):
        reason = label(lang, "win_reason", str(updates.get("reason") or "not_judged"))
        say("win_not_checked", True, reason=reason)
    else:
        missing, data = _int(updates.get("missing")), _month(lang, updates.get("data_month"))
        if missing:
            kev = _exploited(lang, updates)
            say("win_missing", True, n=format_count(lang, missing), kev=kev, month=data)
        else:
            say("win_none_missing", month=data)
        if updates.get("older_not_counted"):
            say("win_older", True)
        kind = updates.get("kind")
        if kind == "hotpatch":
            say("win_hotpatch", build=updates.get("baseline"))
        elif kind != "ordinary":
            say("win_kind_unknown", True)
        if updates.get("waiting"):
            say("win_waiting", True, build=updates.get("waiting"))
        undecided = [_dict(u) for u in updates.get("undecided") or []]
        if undecided:
            named = [
                f"{u.get('cve')} ({', '.join(f'KB{kb}' for kb in u.get('kbs') or [])})"
                if u.get("kbs")
                else str(u.get("cve"))
                for u in undecided[:MAX_UNDECIDED]
            ]
            more = len(undecided) - MAX_UNDECIDED
            names = ", ".join(named) + (f" {t(lang, 'and_more', n=more)}" if more > 0 else "")
            say("win_undecided", True, n=len(undecided), names=names)
    if dotnet.get("checked"):
        values: dict[str, Any] = {k: str(dotnet.get(k)) for k in ("version", "revision")}
        if n := _int(dotnet.get("missing")):
            kev = _exploited(lang, dotnet)
            say("win_dotnet_missing", True, n=format_count(lang, n), kev=kev, **values)
        else:
            say("win_dotnet_none", **values)
    elif updates.get("checked"):
        reason = label(lang, "win_reason", str(dotnet.get("reason") or "not_judged"))
        say("win_dotnet_not_checked", True, reason=reason)
    return lines


def shown_cves(lang: Lang, f: Finding, report: ReportData) -> str:
    """A finding's CVE list. A Windows host far behind lacks thousands of fixes: the
    exploited ones, which come first, and the next few are named."""
    part = {UPDATE_PLUGIN_ID: "updates", DOTNET_PLUGIN_ID: "dotnet"}.get(f.plugin_id)
    if part is None:
        return ", ".join(f.cve)
    record = next((r for r in report.ssh_hosts if r.get("host") == f.host), {})
    exploited = _int(_dict(_dict(record.get("matching")).get(part)).get("exploited"))
    shown = f.cve[: exploited + MAX_NAMED]
    more = len(f.cve) - len(shown)
    return ", ".join(shown) + (
        f" {t(lang, 'and_more', n=format_count(lang, more))}" if more else ""
    )


def openssh_not_told(report: ReportData) -> list[str]:
    """Windows' SSH servers that say 9.5 or higher, on hosts without a login: every version
    since October 2024 does, so their updates are not known."""
    logged_in = {r.get("host") for r in report.ssh_hosts if r.get("status") == "ok"}
    return [
        f"[{h.address}]:{s.port}" if ":" in h.address else f"{h.address}:{s.port}"
        for h in report.hosts
        for s in h.services
        if h.address not in logged_in
        and s.proto == "tcp"
        and s.state == "open"
        and (server_version(s) or (0, 0)) >= FIRST_UPDATED
    ]
