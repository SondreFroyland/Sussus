"""The customer-facing HTML report: one self-contained file.

Much of what the report shows is attacker-controlled (evidence, titles,
banners, host names, CPEs, reference URLs, check details). Therefore:

* Jinja2 escapes every printed value (``autoescape=True`` set explicitly, not
  chosen by file extension) and nothing from the scan is ever marked safe;
* this module turns ``ReportData`` into plain strings, lists and dicts, and the
  template only loops and prints them. A key missing from an older scan's info
  is handled here, so ``StrictUndefined`` only catches template mistakes;
* a reference becomes a link only for an http(s) URL with a host;
* the page carries a CSP that allows no scripts, no external loads and no forms.

Templates are files of this package, read through ``PackageLoader``; their
names are literals here, never derived from report data.
"""

from __future__ import annotations

from functools import partial
from typing import Any
from urllib.parse import urlsplit

from jinja2 import Environment, PackageLoader, StrictUndefined

from sussus.findings.models import CheckRun, Confidence, Finding, Severity
from sussus.findings.priority import priority
from sussus.findings.verdict import ssh_reason
from sussus.matching.distro import (
    OS_EOL_PLUGIN_ID,
    PACKAGE_PLUGIN_ID,
    REBOOT_PLUGIN_ID,
    UPSTREAM_PLUGIN_ID,
    finding_package,
)
from sussus.matching.eol import PLUGIN_ID as EOL_PLUGIN_ID
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.matching.program_findings import EOL_PLUGIN_ID as PROGRAM_EOL_PLUGIN_ID
from sussus.matching.program_findings import NO_UPDATE_PLUGIN_ID as PROGRAM_NO_UPDATE_PLUGIN_ID
from sussus.matching.program_findings import OUTDATED_PLUGIN_ID as PROGRAM_PLUGIN_ID
from sussus.matching.program_findings import PLUGIN_IDS as PROGRAM_PLUGIN_IDS
from sussus.matching.windows import EOL_PLUGIN_ID as WINDOWS_EOL_PLUGIN_ID
from sussus.matching.windows import KEV_OTHER_PLUGIN_ID as WINDOWS_KEV_OTHER_PLUGIN_ID
from sussus.matching.windows import KEV_PLUGIN_ID as WINDOWS_KEV_PLUGIN_ID
from sussus.matching.windows_missing import DOTNET_PLUGIN_ID, UPDATE_PLUGIN_ID
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.report.diff import NOT_DECIDED, Change, DiffEntry, DiffResult, gaps_of
from sussus.report.i18n import (
    change_label,
    confidence_label,
    format_count,
    format_date,
    format_datetime,
    format_number,
    format_percent,
    label,
    reason_label,
    severity_label,
    stage_status_text,
    status_label,
    t,
    verdict_reason_text,
)
from sussus.report.installed import program_blocks, program_gap_texts, program_notes
from sussus.report.model import Lang, ReportData, ReportFinding, kev_known, with_product
from sussus.report.packages import keeps_article, package_summaries
from sussus.report.programs import place, program_rows
from sussus.report.since import SinceScan
from sussus.report.verdict import had_no_database
from sussus.report.windows import (
    open_windows_hosts,
    openssh_gaps,
    settings_lines,
    settings_read,
    shown_cves,
    unread_settings_hosts,
    update_lines,
)
from sussus.ssh.checks import (
    EMPTY_PASSWORDS_PLUGIN_ID,
    PASSWORD_AUTH_PLUGIN_ID,
    ROOT_LOGIN_PLUGIN_ID,
    SUDO_NOPASSWD_PLUGIN_ID,
    WORLD_WRITABLE_PLUGIN_ID,
)
from sussus.ssh.inventory import LOGGED_IN, not_matched
from sussus.ssh.windows_settings import SETTINGS_PLUGIN_IDS
from sussus.store.db import TriageRecord, decision_on
from sussus.watch import text as watch_text
from sussus.web.urls import AUDITED_SKIPS

# Report order (priority.sort_key): unrated sorts just below a High with CVSS 7.0
# and no EPSS (inside the KEV range when in KEV), because unrated is not "low".
SEVERITY_ORDER = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.UNRATED,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)
# CSS classes come from this fixed table, never from report data.
_SEVERITY_CSS = {severity: f"sev-{severity.value}" for severity in Severity}
_KIND_LABEL = {
    MATCH_PLUGIN_ID: "label_cve_match",
    EOL_PLUGIN_ID: "label_eol",
    PACKAGE_PLUGIN_ID: "label_ssh_package",
    UPSTREAM_PLUGIN_ID: "label_ssh_upstream",
    OS_EOL_PLUGIN_ID: "label_os_eol",
    REBOOT_PLUGIN_ID: "label_kernel_reboot",
    ROOT_LOGIN_PLUGIN_ID: "label_sshd_config",
    PASSWORD_AUTH_PLUGIN_ID: "label_sshd_config",
    EMPTY_PASSWORDS_PLUGIN_ID: "label_sshd_config",
    WORLD_WRITABLE_PLUGIN_ID: "label_world_writable",
    SUDO_NOPASSWD_PLUGIN_ID: "label_sudoers",
    WINDOWS_KEV_PLUGIN_ID: "label_windows_kev",
    WINDOWS_KEV_OTHER_PLUGIN_ID: "label_windows_kev",
    WINDOWS_EOL_PLUGIN_ID: "label_windows_eol",
    UPDATE_PLUGIN_ID: "label_windows_updates",
    DOTNET_PLUGIN_ID: "label_windows_updates",
    PROGRAM_PLUGIN_ID: "label_windows_program",
    PROGRAM_NO_UPDATE_PLUGIN_ID: "label_windows_program_no_update",
    PROGRAM_EOL_PLUGIN_ID: "label_windows_program_eol",
    OPENSSH_PLUGIN_ID: "label_windows_openssh",
    **dict.fromkeys(SETTINGS_PLUGIN_IDS, "label_windows_settings"),
}
MAX_SITES_SHOWN = 3  # per port: a target can name a new one in every answer
_LIMITS = (
    "global_rps",
    "per_host_rps",
    "per_host_concurrency",
    "max_hosts_parallel",
    "port_scan_pps",
    "connect_timeout_s",
    "read_timeout_s",
    "host_timeout_s",
)
_TOP = 5

_ENV = Environment(
    loader=PackageLoader("sussus.report", "templates"),
    autoescape=True,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)


def safe_href(url: str) -> str | None:
    """``url`` if it may become a link (http or https with a host), else None.

    Whitespace or control characters anywhere also rule it out: browsers strip
    some of them, so what the reader sees could differ from what is checked.
    """
    if any(ord(char) <= 0x20 or ord(char) == 0x7F for char in url):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    return url


def render_html(report: ReportData) -> str:
    """The whole report as one HTML document."""
    lang = report.lang
    context = {
        "lang": lang,
        "t": partial(t, lang),
        "client": report.engagement.info.client if report.engagement else "",
        "engagement_id": report.scan.engagement_id,
        "cover": _cover(report),
        "engagement_missing": (
            t(lang, "engagement_missing", note=report.engagement_note or t(lang, "not_available"))
            if report.engagement is None
            else ""
        ),
        "counts": [
            {
                "label": severity_label(lang, severity),
                "css": _SEVERITY_CSS[severity],
                "count": report.count(severity),
            }
            for severity in SEVERITY_ORDER
        ],
        "total": len(report.findings),
        "kev": _kev_count(report),
        "risk": _risk_statement(report),
        "scope": _scope(report),
        "method": _method(report),
        "method_text": _method_text(report),
        "checks": _checks(report),
        "gaps": _gaps(report),
        "vulndb": _vulndb(report),
        # Only when CVE text from the database can be in the report.
        "cve_english": isinstance(report.info.get("vulndb"), list)
        or any(f.finding.plugin_id == MATCH_PLUGIN_ID for f in report.all_findings()),
        "limits": _limits(report),
        "confidence_levels": [
            (confidence_label(lang, c), t(lang, f"conf_{c.value}_desc")) for c in Confidence
        ],
        "findings": [_finding(report, f) for f in report.findings],
        **_package_views(report),
        **_program_views(report),
        **_installed_views(report),
        "suppressed": [_finding(report, f) for f in report.suppressed],
        "suppressed_count": len(report.suppressed),
        "suppressed_intro": t(lang, "suppressed_intro"),
        "suppressed_as_of": t(lang, "suppressed_as_of", n=len(report.suppressed)),
        "top_count": _TOP,
        "hosts": _hosts(report),
        "verdicts": _verdicts(report),
        "ssh": (ssh_rows := _ssh(report)),
        "ssh_config": any(r["config"] for r in ssh_rows),
        # What was done on Linux hosts is told only when there is one, and how packages
        # are matched only when some host's were.
        "ssh_matching": any(r["advisory_data"] and not r["windows"] for r in ssh_rows),
        "ssh_config_text": any(r["config"] and not r["windows"] for r in ssh_rows),
        "ssh_sudo_text": any(r["sudo"] and not r["windows"] for r in ssh_rows),
        "ssh_windows": any(r["windows_read"] for r in ssh_rows),
        # A scan from before Sussus read the list of installed programs says so.
        "ssh_windows_list": any("programs" in r for r in report.ssh_hosts),
        "ssh_windows_settings": any(map(settings_read, report.ssh_hosts)),
        "ssh_windows_compared": any(r["windows_compared"] for r in ssh_rows),
        "ssh_windows_eol": any(r["windows_read"] and r["judged"] for r in ssh_rows),
        "web": _web(report),
        "left_behind": _left_behind(report),
        "since": _since(report),
        "verdict_since": _verdict_since(report),
        "changes": None if report.diff is None else _changes(report, report.diff),
        "appendix": _appendix(report),
        "footer": t(
            lang,
            "generated_by",
            version=report.sussus_version,
            when=format_datetime(lang, report.generated_at),
        ),
    }
    return _ENV.get_template("report.html.j2").render(context)


# --- small helpers -----------------------------------------------------------


def _text(value: object) -> str:
    """A value from ``scan_info`` as display text ('' for None)."""
    return "" if value is None else str(value)


def _target(host: str, port: int | None, proto: str) -> str:
    shown = f"[{host}]" if ":" in host and port is not None else host
    return f"{shown}/{proto}" if port is None else f"{shown}:{port}/{proto}"


def _run_target(run: CheckRun) -> str:
    target = _target(run.host, run.port, run.proto)
    return f"{target} ({run.site})" if run.site else target


def _priority_text(lang: Lang, score: float | None) -> str:
    return t(lang, "unrated_score") if score is None else format_number(lang, score)


def _check_names(info: dict[str, Any]) -> dict[str, str]:
    checks = info.get("checks")
    names: dict[str, str] = {}
    if isinstance(checks, list):
        for check in checks:
            if isinstance(check, dict) and "id" in check:
                names[str(check["id"])] = str(check.get("name", ""))
    return names


def _program_of(info: dict[str, Any], check_id: str) -> str:
    """The web program a check is about, as the scan stored it; "" for any other check."""
    checks = info.get("checks")
    listed = (c for c in checks if isinstance(c, dict)) if isinstance(checks, list) else ()
    return next((str(c.get("program", "")) for c in listed if c.get("id") == check_id), "")


def _check_label(names: dict[str, str], plugin_id: str) -> str:
    name = names.get(plugin_id)
    return f"{name} ({plugin_id})" if name else plugin_id


# --- sections ----------------------------------------------------------------


def _cover(report: ReportData) -> list[tuple[str, str]]:
    lang, scan, eng = report.lang, report.scan, report.engagement
    missing = t(lang, "not_available")
    rows: list[tuple[str, str]] = []
    if eng is not None:
        person = eng.info.authorized_by
        who = ", ".join(part for part in (person.name, person.role, person.contact) if part)
        window = t(
            lang,
            "window_range",
            start=format_datetime(lang, eng.info.window.start),
            end=format_datetime(lang, eng.info.window.end),
        )
        rows += [
            (t(lang, "f_client"), eng.info.client),
            (t(lang, "f_engagement"), eng.info.id),
            (t(lang, "f_agreement"), eng.info.agreement_ref),
            (t(lang, "f_authorized_by"), who),
        ]
        if eng.info.basis == "own_system":
            rows.append((t(lang, "f_basis"), t(lang, "basis_own_system")))
    else:
        rows += [
            (t(lang, "f_client"), missing),
            (t(lang, "f_engagement"), scan.engagement_id),
            (t(lang, "f_agreement"), missing),
            (t(lang, "f_authorized_by"), missing),
        ]
        window = missing
    rows += [
        (t(lang, "f_operator"), scan.operator),
        (t(lang, "f_window"), window),
        (t(lang, "f_scan_id"), scan.id),
        (t(lang, "f_started"), format_datetime(lang, scan.started_at)),
        (
            t(lang, "f_finished"),
            format_datetime(lang, scan.finished_at)
            if scan.finished_at
            else t(lang, "not_finished"),
        ),
        (t(lang, "f_status"), status_label(lang, "status", scan.status)),
        (t(lang, "f_engine"), _engine(report)),
    ]
    return rows


def _engine(report: ReportData) -> str:
    engine = report.info.get("engine")
    return engine if isinstance(engine, str) and engine else report.scan.engine


def _risk_statement(report: ReportData) -> list[str]:
    """Plain sentences derived from the counts only: no claim the data does not carry."""
    lang = report.lang
    findings = [f.finding for f in report.findings]
    sentences: list[str] = []
    if report.scan.status != "completed":
        sentences.append(
            t(lang, "risk_not_completed", status=status_label(lang, "status", report.scan.status))
        )
    if not findings:
        sentences.append(t(lang, "risk_none"))
    else:
        sentences.append(
            t(
                lang,
                "risk_total",
                total=len(findings),
                hosts=len({f.host for f in findings}),
                scanned=len(report.hosts),
            )
        )
        kev = sum(1 for f in findings if f.kev)
        if kev:
            sentences.append(t(lang, "risk_kev", n=kev))
        critical = report.count(Severity.CRITICAL)
        high = report.count(Severity.HIGH)
        if critical or high:
            sentences.append(t(lang, "risk_critical_high", critical=critical, high=high))
        elif not _suppressed_serious(report):
            # With a suppressed Critical or High finding, "none are rated
            # Critical or High" would be read as "nothing serious was found".
            # The sentence about suppressed findings carries the number instead.
            sentences.append(t(lang, "risk_no_critical_high"))
        unrated = report.count(Severity.UNRATED)
        if unrated:
            sentences.append(t(lang, "risk_unrated", n=unrated))
        possible = sum(1 for f in findings if f.confidence is Confidence.POSSIBLE)
        if possible:
            sentences.append(t(lang, "risk_possible", n=possible))
    if report.since is not None and report.since.found:
        programs, exploited = watch_text.tally(report.since.found)
        sentences.append(t(lang, "risk_since", n=programs, exploited=exploited))
    if report.suppressed:
        sentences.append(
            t(
                lang,
                "risk_suppressed",
                n=len(report.suppressed),
                accepted=sum(
                    1 for f in report.suppressed if f.triage and f.triage.state == "accepted_risk"
                ),
                false_positive=sum(
                    1 for f in report.suppressed if f.triage and f.triage.state == "false_positive"
                ),
                serious=_suppressed_serious(report),
            )
        )
    gaps = len(gaps_of(report.check_runs))
    if gaps:
        sentences.append(t(lang, "risk_gaps", n=gaps))
    incomplete = sum(1 for host in report.hosts if not host.complete)
    if incomplete:
        sentences.append(t(lang, "risk_incomplete_hosts", n=incomplete))
    if had_no_database(report.info):
        sentences.append(t(lang, "risk_no_vulndb"))
    return sentences


def _suppressed_serious(report: ReportData) -> int:
    return report.count_suppressed(Severity.CRITICAL) + report.count_suppressed(Severity.HIGH)


def _scope(report: ReportData) -> dict[str, Any] | None:
    eng = report.engagement
    if eng is None:
        return None
    lang = report.lang
    return {
        "include": [target.raw for target in eng.scope.include],
        "exclude": [target.raw for target in eng.scope.exclude],
        "public": t(lang, "yes") if eng.scope.allow_public else t(lang, "no"),
    }


def _method(report: ReportData) -> list[tuple[str, str]]:
    lang = report.lang
    ports = report.info.get("ports")
    rows = [
        (t(lang, "f_ports"), _text(ports) if ports else t(lang, "not_recorded")),
        (t(lang, "f_engine"), _engine(report)),
    ]
    profile = _profile_name(report)
    if profile:
        rows.insert(0, (t(lang, "f_profile"), profile))
    return rows


def _profile_name(report: ReportData) -> str:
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


def _method_text(report: ReportData) -> list[str]:
    """What the scan did, one sentence per step it recorded: nothing it did not record."""
    lang, info = report.lang, report.info
    sentences = [t(lang, "method_discovery")]
    if info.get("checks_enabled") is not False and _check_names(info):
        sentences.append(t(lang, "method_checks"))
    if isinstance(info.get("vulndb"), list):
        sentences.append(t(lang, "method_matching"))
    sentences.append(t(lang, "method_safety"))
    return sentences


def _checks(report: ReportData) -> dict[str, Any]:
    lang, info = report.lang, report.info
    enabled = info.get("checks_enabled")
    if enabled is False:
        return {"text": t(lang, "checks_disabled"), "items": []}
    # The checks of one web program each are listed for the programs that were found.
    found = {seen.program for seen in report.programs}
    names = {
        key: name
        for key, name in _check_names(info).items()
        if not (program := _program_of(info, key)) or program in found
    }
    if enabled is None and not names:
        return {"text": t(lang, "checks_unknown"), "items": []}
    items = [{"id": key, "name": value} for key, value in sorted(names.items())]
    text = t(lang, "checks_loaded", n=len(items))
    if left := len(_check_names(info)) - len(items):
        text += " " + t(lang, "checks_of_programs", n=left)
    return {"text": text, "items": items}


def _gaps(report: ReportData) -> dict[str, Any]:
    """Checks that did not run or gave no answer, grouped by check, status and detail,
    hosts whose scan stopped early, hosts and web applications whose tests did not run
    to the end, and hosts listed for SSH that were not read to the end or whose packages
    were compared with nothing: no check run is
    recorded for what such a scan missed, so the check runs alone would call the
    coverage complete. The same holds for a scan whose profile turned off the
    engagement's SSH login, or turned off or lowered its web testing."""
    lang = report.lang
    hosts = [{"address": h.address, "note": h.note} for h in report.hosts if not h.complete]
    ssh = [
        {"address": g.host, "reason": verdict_reason_text(lang, ssh_reason(g))}
        for g in report.ssh_gaps
    ]
    ssh += [{"address": a, "reason": t(lang, "gaps_windows")} for a in open_windows_hosts(report)]
    ssh += [
        {"address": a, "reason": t(lang, "gaps_windows_settings")}
        for a in unread_settings_hosts(report)
    ]
    ssh += [{"address": a, "reason": why} for a, why in program_gap_texts(report).items()]
    off = report.info.get("checks_enabled") is False
    checks = [
        {"address": g.hosts[0], "reason": stage_status_text(lang, g.reason)}
        for g in report.stage_gaps
        if g.key == "checks_incomplete"
    ]
    web = [
        {"label": g.web_target, "reason": stage_status_text(lang, g.reason)}
        for g in report.stage_gaps
        if g.key == "web_incomplete"
    ]
    rows: dict[str, Any] = {
        "off": t(lang, "gaps_checks_off") if off else "",
        "hosts": hosts,
        "checks": checks,
        "web": web,
        "by_profile": [*_web_reduced(report), *_ssh_not_run(report)],
        "sites": _sites_not_asked(report),
        "ssh": ssh,
        "openssh": openssh_gaps(report),
    }
    if not report.check_runs:
        # Nothing recorded, and the lines above do not say why.
        text = "" if off or checks else t(lang, "gaps_no_data")
        return {"text": text, "groups": [], **rows}
    names = _check_names(report.info)
    grouped: dict[tuple[str, str, str], list[str]] = {}
    for run in gaps_of(report.check_runs):
        key = (run.plugin_id, run.status, run.detail)
        grouped.setdefault(key, []).append(_run_target(run))
    if not grouped:
        return {"text": "" if any(rows.values()) else t(lang, "gaps_none"), "groups": [], **rows}
    groups = [
        {
            "check": _check_label(names, plugin_id),
            "status": status_label(lang, "check", status),
            "detail": detail,
            "count": len(targets),
            "targets": ", ".join(targets),
        }
        for (plugin_id, status, detail), targets in sorted(grouped.items())
    ]
    return {"text": t(lang, "gaps_intro"), "groups": groups, **rows}


def _sites_not_asked(report: ReportData) -> list[str]:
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
        lines.append(t(lang, "gaps_site", target=_target(host, port, "tcp"), urls=shown))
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
    profile = _profile_name(report)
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
    lines = [t(lang, "gaps_ssh_off", level=off.level, profile=_profile_name(report))]
    if off.hosts:
        lines.append(t(lang, "gaps_ssh_off_hosts", hosts=", ".join(off.hosts)))
    return lines


def _vulndb(report: ReportData) -> dict[str, Any]:
    lang, info = report.lang, report.info
    if "vulndb" not in info:
        return {"text": t(lang, "vulndb_unknown"), "rows": [], "notes": [], "used": False}
    sources = info["vulndb"]
    if not isinstance(sources, list):
        return {"text": t(lang, "vulndb_none"), "rows": [], "notes": [], "used": False}
    rows = []
    for source in sources:
        if not isinstance(source, dict):
            continue
        last = source.get("last_success")
        records = source.get("records")
        rows.append(
            {
                "source": _text(source.get("source")),
                "last": format_datetime(lang, last) if last else t(lang, "never"),
                "records": format_count(lang, records)
                if isinstance(records, int) and not isinstance(records, bool)
                else _text(records),
            }
        )
    notes = [
        t(lang, key, sources=", ".join(_text(s) for s in named))
        for key in ("vulndb_stale", "vulndb_outdated")
        if isinstance(named := info.get(key), list) and named
    ]
    return {"text": t(lang, "vulndb_intro"), "rows": rows, "notes": notes, "used": True}


def _limits(report: ReportData) -> list[tuple[str, str]] | None:
    if report.engagement is None:
        return None
    lang = report.lang
    limits = report.engagement.limits
    rows = []
    for name in _LIMITS:
        value = float(getattr(limits, name))
        # The configured value exactly (shortest round-trip form): never rounded.
        shown = str(int(value)) if value.is_integer() else repr(value)
        rows.append((t(lang, f"limit_{name}"), shown.replace(".", ",") if lang == "nb" else shown))
    return rows


def _triage(lang: Lang, record: TriageRecord | None) -> dict[str, str] | None:
    """The decision as display text, or None when the finding is open."""
    if record is None:
        return None
    state = t(lang, f"triage_{record.state}")
    end = t(lang, "triage_until", until=record.until) if record.until else t(lang, "triage_no_end")
    return {
        "state": state,
        "badge": t(lang, "triage_suppressed_badge"),
        "banner": t(
            lang,
            "triage_banner",
            state=state,
            operator=record.operator,
            decided=format_datetime(lang, record.decided_at),
            end=end,
        ),
        "reason_label": t(lang, "triage_reason"),
        "reason": record.reason,
    }


def _kev_count(report: ReportData) -> str:
    """0 only when CISA's catalogue was there to say so, or when no finding names a CVE."""
    count = sum(1 for f in report.findings if f.finding.kev)
    unknown = not count and not kev_known(report) and any(f.finding.cve for f in report.findings)
    return "–" if unknown else str(count)  # noqa: RUF001


def _finding(report: ReportData, item: ReportFinding) -> dict[str, Any]:
    lang, f = report.lang, item.finding
    kind = _KIND_LABEL.get(f.plugin_id)
    return {
        "id": f.id,
        "anchor": f"f-{f.id}",
        "heading": item.name,
        "kind": t(lang, kind) if kind else "",
        "stored_title": f.title if f.title != item.name else "",
        "priority": _priority_text(lang, item.priority),
        "severity": severity_label(lang, f.severity),
        "css": _SEVERITY_CSS[f.severity],
        "severity_source": t(lang, "rated_by", source=f.severity_source)
        if f.severity_source
        else "",
        "confidence": confidence_label(lang, f.confidence),
        "kev": f.kev,
        # A CVE is only known not to be exploited when CISA's catalogue was in the database.
        "no_kev": t(lang, "kev_unknown" if f.cve and not kev_known(report) else "no"),
        "epss": "" if f.epss is None else format_percent(lang, f.epss),
        "cvss": [
            {
                "score": format_number(lang, m.base_score),
                "version": m.version,
                "vector": m.vector,
                "source": m.source,
            }
            for m in f.cvss
        ],
        "cve": shown_cves(lang, f, report),
        "cwe": ", ".join(f.cwe),
        "target": _where(f),
        "hostname": f.hostname or "",
        "shown_as": f.shown_as,
        "first_seen": format_datetime(lang, item.first_seen),
        "check": f.plugin_id if not f.via else f"{f.plugin_id} ({f.via})",
        "evidence": {
            "summary": f.evidence.summary,
            "excerpt": f.evidence.excerpt,
            "request": f.evidence.request,
            "redacted": f.evidence.redacted,
        },
        "description": item.description,
        "remediation": item.remediation,
        # The plugin's English text in a report in another language.
        "text_lang": "en" if lang != "en" and not item.translated else "",
        "references": [
            {"text": ref.title or ref.url, "url": ref.url, "href": safe_href(ref.url)}
            for ref in f.references
        ],
        "triage": _triage(lang, item.triage),
    }


_LEVEL_CSS = {
    "likely_vulnerable": "sev-critical",
    "somewhat_vulnerable": "sev-medium",
    "likely_not_vulnerable": "sev-info",
}


def _verdicts(report: ReportData) -> list[dict[str, Any]]:
    """One row per host: the level that holds, why it was suggested, and any override."""
    lang = report.lang
    # Examples are finding titles; show the check's name in the report's language.
    titles = {item.finding.title: item.name for item in report.all_findings()}
    rows = []
    for verdict in report.verdicts:
        basis = [verdict_reason_text(lang, r, titles) for r in verdict.suggested.reasons] or [
            t(lang, "verdict_reason_none")
        ]
        override = verdict.override
        rows.append(
            {
                "address": verdict.host.address,
                "level": t(lang, f"level_{verdict.level}"),
                "css": _LEVEL_CSS[verdict.level],
                "basis": basis,
                "override": ""
                if override is None
                else t(
                    lang,
                    "verdict_override",
                    operator=override.operator,
                    date=override.decided_at[:10],
                    suggested=t(lang, f"level_{verdict.suggested.level}"),
                    reason=override.reason,
                ),
            }
        )
    return rows


def _folded_label(lang: Lang, items: list[ReportFinding]) -> str:
    f = items[0].finding
    if f.plugin_id == PROGRAM_PLUGIN_ID:
        return t(lang, "wprog_folded", n=len(items), host=f.host)
    if f.matched is None:
        return t(lang, "pkg_folded", n=len(items), host=f.host)
    name = f"{f.matched.name} {f.matched.version}"
    return t(lang, "prog_folded", n=len(items), name=name, where=_where(f))


def _program_views(report: ReportData) -> dict[str, Any]:
    """One row per program that was recognised or whose version matches known
    vulnerabilities (``report/programs.py``), and the line under the summary tiles."""
    lang = report.lang
    rows, summaries = [], []
    for r in program_rows(report):
        names = [site or t(lang, "prog_by_address") for site in r.sites]
        only = [site or t(lang, "prog_by_address") for site in r.access_sites]
        row: dict[str, Any] = {
            "name": f"{r.name} {r.version}".strip(),
            "where": _target(r.host, r.port, r.proto),
            "sites": ", ".join(names) if any(r.sites) else "",
            "access": t(lang, f"access_{r.access}") if r.access else "",
            "access_sites": ", ".join(only) if len(only) < len(names) else "",
            "accepted": r.accepted,
            "weak": [{"anchor": f"f-{i.finding.id}", "name": i.name} for i in r.weak],
            "matches": 0,
            "compared": r.compared,
            "suppressed": t(lang, "prog_suppressed", n=r.suppressed) if r.suppressed else "",
        }
        if (s := r.summary) is not None:
            summaries.append(s)
            clean = s.clean_version
            if clean.startswith("> "):
                clean = t(lang, "prog_after", version=clean[2:])
            if s.no_version:
                clean = t(lang, "prog_no_version", version=clean, n=s.no_version)
            row |= {
                "matches": t(lang, "prog_at_least", n=s.matches) if r.at_least else s.matches,
                "kev": "–" if s.kev is None else s.kev,  # noqa: RUF001
                "epss_high": s.epss_high,
                "highest": severity_label(lang, s.highest or Severity.UNRATED),
                "css": _SEVERITY_CSS[s.highest or Severity.UNRATED],
                "clean": clean,
                "top": [
                    {"anchor": f"f-{i.finding.id}", "name": ", ".join(i.finding.cve) or i.name}
                    for i in s.top
                ],
            }
        rows.append(row)
    matches = sum(s.matches for s in summaries)
    return {
        "programs": rows,
        "program_count_note": t(lang, "prog_count_note", n=matches, m=len(summaries))
        if summaries
        else "",
    }


def _installed_views(report: ReportData) -> dict[str, Any]:
    """The installed programs of each Windows host, and the line under the summary tiles."""
    lang, blocks = report.lang, program_blocks(report)
    for block in blocks:
        for row in block["rows"]:
            f = None if row["item"] is None else row["item"].finding
            row["severity"] = "" if f is None else severity_label(lang, f.severity)
            row["css"] = "" if f is None else _SEVERITY_CSS[f.severity]
            row["kev"] = f is not None and f.kev
        sums = {key: format_count(lang, block[key]) for key in ("outdated", "ended")}
        key = "_open" if block["problems"] else "" if block["compared"] else "_none"
        block["cell"] = t(lang, f"wprog_cell{key}", n=format_count(lang, block["compared"]), **sums)
    hosts = [f.finding.host for f in report.findings if f.finding.plugin_id in PROGRAM_PLUGIN_IDS]
    return {
        "installed": blocks,
        "installed_by_host": {block["host"]: block for block in blocks},
        "installed_notes": program_notes(report),
        "installed_count_note": t(lang, "wprog_count_note", n=len(hosts), m=len(set(hosts)))
        if hosts
        else "",
    }


def _package_views(report: ReportData) -> dict[str, Any]:
    """The per-host package summaries and the findings section's open and folded
    articles (docs/report-package-summary.md)."""
    lang = report.lang
    summaries = package_summaries(report)
    top_ids = {item.finding.id for item in report.findings[:_TOP]}
    folding = {s.host for s in summaries}
    open_items: list[dict[str, Any]] = []
    folded: dict[tuple[Any, ...], list[ReportFinding]] = {}
    for item in report.findings:
        where: tuple[Any, ...] | None = place(item.finding)
        if item.finding.plugin_id == PROGRAM_PLUGIN_ID:
            where = (item.finding.host, PROGRAM_PLUGIN_ID)
        elif where is None and item.finding.host in folding:
            where = (item.finding.host,)
        if where is None or keeps_article(item, top_ids):
            open_items.append(_finding(report, item))
        else:
            folded.setdefault(where, []).append(item)
    views = []
    for s in summaries:
        facts = [t(lang, "pkg_sentence", host=s.host, os=s.os or s.release, n=s.packages)]
        if s.kev:
            facts.append(t(lang, "pkg_kev", n=len(s.kev), names=", ".join(s.kev)))
        if s.epss_high:
            facts.append(t(lang, "pkg_epss", n=s.epss_high))
        facts.append(
            t(lang, "pkg_highest", severity=severity_label(lang, s.highest))
            if s.highest
            else t(lang, "pkg_unrated")
        )
        views.append(
            {
                "host": s.host,
                "text": " ".join(facts),
                "upstream": t(lang, "pkg_upstream", n=s.upstream) if s.upstream else "",
                "command": s.command,
                "command_all": "" if s.security_only else t(lang, "pkg_command_all"),
                "reboot": t(lang, "pkg_reboot") if s.reboot else "",
                "top": [
                    {
                        "anchor": f"f-{i.finding.id}",
                        "name": finding_package(i.finding.title) or i.name,
                        "priority": _priority_text(lang, i.priority),
                    }
                    for i in s.top
                ],
            }
        )
    packages = sum(s.packages for s in summaries)
    return {
        "package_summaries": views,
        "package_by_host": {v["host"]: v for v in views},
        "package_count_note": (
            t(lang, "pkg_count_note", n=packages, m=len(summaries)) if summaries else ""
        ),
        "findings_open": open_items,
        "findings_folded": [
            {"label": _folded_label(lang, items), "findings": [_finding(report, i) for i in items]}
            for items in folded.values()
        ],
    }


def _hosts(report: ReportData) -> list[dict[str, Any]]:
    lang = report.lang
    by_host: dict[str, list[ReportFinding]] = {}
    for item in report.all_findings():  # suppressed ones too, marked
        if not item.finding.web_target:  # web findings are listed per web application
            by_host.setdefault(item.finding.host, []).append(item)
    views = []
    for host in report.hosts:
        views.append(
            {
                "address": host.address,
                "names": ", ".join(host.hostnames),
                "up": host.up_reason,
                "complete": host.complete,
                "note": host.note,
                "services": [
                    {
                        "port": f"{s.port}/{s.proto}",
                        "name": s.name,
                        # Nmap had no answer: the name is only the port table's guess.
                        "state": "" if s.state == "open" else t(lang, "service_open_filtered"),
                        "product": s.product,
                        "version": " ".join(p for p in (s.version, s.extra_info) if p),
                        "cpe": ", ".join(s.cpe23),
                    }
                    for s in host.services
                ],
                "findings": [_host_finding(lang, item) for item in by_host.pop(host.address, [])],
            }
        )
    # Findings on an address with no host record (should not happen; never hide them).
    for address, items in sorted(by_host.items()):
        views.append(
            {
                "address": address,
                "names": "",
                "up": "",
                "complete": True,
                "note": "",
                "services": [],
                "findings": [_host_finding(lang, item) for item in items],
            }
        )
    return views


_SKIP_ORDER = (
    "deny_list",
    "debug_endpoint",
    "excluded",
    "outside_base",
    "other_origin",
    "too_deep",
    "variants",
    "extension",
    "invalid",
)
_MAX_SKIPPED_SHOWN = 50


def _count(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _ssh(report: ReportData) -> list[dict[str, Any]]:
    """One row per host the SSH stage handled (docs/ssh-auth-scanning.md 8.2)."""
    lang = report.lang
    no_database = had_no_database(report.info)
    rows = []
    for record in report.ssh_hosts:
        status = _text(record.get("status"))
        os_data = _dict(record.get("os"))
        kernel = _dict(record.get("kernel"))
        packages = record.get("packages")
        commands = [c for c in record.get("commands") or [] if isinstance(c, dict)]
        matching = _dict(record.get("matching"))
        unmatched = not_matched(record, no_database=no_database)
        config = _dict(record.get("config"))
        sshd = _dict(config.get("sshd"))
        writable = _dict(config.get("world_writable"))
        sudo = _dict(config.get("sudo"))
        sudo_parts = [_dict(sudo.get(p)) for p in ("sshd", "sudoers")]
        rows.append(
            {
                "host": _text(record.get("host")),
                "logged_in": status == "ok",
                "login": label(lang, "ssh_status", status),
                "account": f"{_text(record.get('user'))} ({_text(record.get('credential'))})",
                "os": _text(os_data.get("pretty_name"))
                or " ".join(
                    filter(None, (_text(os_data.get("id")), _text(os_data.get("version_id"))))
                ),
                "kernel": _text(kernel.get("release")),
                "packages": len(packages) if isinstance(packages, list) else 0,
                "complete": bool(record.get("inventory_complete")),
                "windows": record.get("platform") == "windows",
                "windows_read": bool(record.get("windows")),
                "windows_compared": bool(_dict(matching.get("updates")).get("checked")),
                "windows_updates": (
                    update_lines(lang, record, report)
                    if record.get("platform") == "windows" and status == "ok"
                    else []
                ),
                "commands": ", ".join(
                    _text(c.get("id"))
                    + (
                        ""
                        if c.get("exit_status") == 0 and not c.get("error")
                        else f" ({_text(c.get('error')) or 'exit ' + str(c.get('exit_status'))})"
                    )
                    for c in commands
                ),
                "notes": [_text(n) for n in record.get("notes") or []]
                + [_text(n) for n in matching.get("notes") or []],
                "judged": bool(matching),  # Windows: the end of support, with a database
                # What matching against the distribution's advisories did (S2).
                "advisory_data": status == LOGGED_IN and unmatched is None,
                "unmatched": "" if unmatched is None else label(lang, "ssh_gap", unmatched),
                "release": _text(matching.get("release")),
                "missing": _count(matching.get("packages_missing_updates")),
                "no_fix": _count(matching.get("no_fix_cves")),
                # Rocky and AlmaLinux: Red Hat's fixes the rebuild does not name;
                # None when Red Hat's advisories were not read.
                "upstream": (
                    _count(matching.get("upstream_fixes"))
                    if matching.get("upstream_fixes") is not None
                    else None
                ),
                "kernel_package": _text(matching.get("kernel")),
                # Level config (S3): whether each part ran, and why not.
                "config": bool(config),
                "settings": settings_lines(lang, record, report),
                "sshd_checked": bool(sshd.get("checked")),
                "sshd_reason": _text(sshd.get("reason")),
                "ww_checked": bool(writable.get("checked")),
                "ww_reason": _text(writable.get("reason")),
                "ww_count": _count(writable.get("count")),
                "ww_partial": bool(writable.get("partial")),
                "ww_at_least": bool(writable.get("count_at_least")),
                # ssh.sudo (S4): used, or why not (the first reason of the two).
                "sudo": bool(sudo),
                "sudo_checked": bool(sudo) and all(p.get("checked") for p in sudo_parts),
                "sudo_reason": next(
                    (_text(p.get("reason")) for p in sudo_parts if not p.get("checked")), ""
                ),
            }
        )
    return rows


def _web(report: ReportData) -> list[dict[str, Any]]:
    """One view per web application the scan crawled (docs/web-app-testing.md 7.1)."""
    lang = report.lang
    by_target: dict[str, list[ReportFinding]] = {}
    for item in report.all_findings():  # suppressed ones too, marked
        if item.finding.web_target:
            by_target.setdefault(item.finding.web_target, []).append(item)
    views = []
    for target in report.web_targets:
        name = _text(target.get("label"))
        skips = _dict(target.get("skip_counts"))
        checks = _dict(target.get("checks"))
        others = _dict(target.get("other_origins"))
        raw_skipped = target.get("skipped")
        skipped = [s for s in (raw_skipped if isinstance(raw_skipped, list) else []) if _dict(s)]
        stopped = _text(target.get("stopped"))
        environment = _text(target.get("environment")) or "unknown"
        views.append(
            {
                "label": name,
                "environment": label(lang, "web_env", environment),
                "auto": bool(target.get("auto")),
                "pages": _count(target.get("pages")),
                "requests": _count(target.get("requests")),
                "errors": _count(target.get("errors")),
                "stopped": label(lang, "web_stopped", stopped) if stopped else "",
                "not_fetched": _count(target.get("not_fetched")),
                "skips": [
                    {"reason": label(lang, "web_skip", reason), "count": _count(skips.get(reason))}
                    for reason in _SKIP_ORDER
                    if _count(skips.get(reason))
                ],
                "skipped": [
                    {
                        "url": _text(s.get("url")),
                        "reason": label(lang, "web_skip", _text(s.get("reason"))),
                    }
                    for s in skipped
                    if s.get("reason") in AUDITED_SKIPS
                ][:_MAX_SKIPPED_SHOWN],
                "other_origins": ", ".join(f"{host} ({n})" for host, n in others.items()),
                "checks_ran": sum(1 for v in checks.values() if v == "ran"),
                "checks_failed": sorted(str(k) for k, v in checks.items() if v != "ran"),
                "findings": [_host_finding(lang, item) for item in by_target.pop(name, [])],
            }
        )
    return views


_REFUSAL_ORDER = (
    "password_field",
    "file_field",
    "deny_list",
    "method_override",
    "unusual_path",
    "not_in_forms_allow",
    "outside_target",
    "not_urlencoded",
    "no_usable_action",
    "too_many_forms",
)


def _left_behind(report: ReportData) -> list[dict[str, Any]]:
    """Level "full": every form submission that may have stored data, per web
    application, so the owner can find and remove it (docs/web-app-testing.md 6.4).
    Only targets where forms were submitted at all (the ``forms`` summary)."""
    lang = report.lang
    views = []
    for target in report.web_targets:
        forms = _dict(target.get("forms"))
        if not forms:
            continue
        raw = forms.get("submissions")
        rows = [s for s in (raw if isinstance(raw, list) else []) if isinstance(s, dict)]
        refused = _dict(forms.get("refused"))
        stopped = _text(forms.get("stopped"))
        views.append(
            {
                "label": _text(target.get("label")),
                "origin": _text(target.get("origin")),
                "submitted": _count(forms.get("submitted")),
                "budget": _count(forms.get("budget")),
                "session": t(lang, "yes" if forms.get("session") else "no"),
                "stopped": label(lang, "left_stopped", stopped) if stopped else "",
                "refused": [
                    {"reason": label(lang, "form_refused", r), "count": _count(refused.get(r))}
                    for r in (*_REFUSAL_ORDER, *sorted(set(refused) - set(_REFUSAL_ORDER)))
                    if _count(refused.get(r))
                ],
                "rows": [
                    {
                        "path": _text(s.get("path")),
                        "field": _text(s.get("field")),
                        "markers": ", ".join(
                            _text(m) for m in s.get("markers") or [] if isinstance(m, str)
                        ),
                        "check": _text(s.get("check")),
                        "status": _text(s.get("status")),
                    }
                    for s in rows
                ],
            }
        )
    return views


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _web_location(f: Finding) -> str:
    """The page or form, and for a probe finding the parameter probed."""
    return f"{f.location} [{f.parameter}]" if f.parameter else f.location


def _where(f: Finding) -> str:
    return _web_location(f) or _target(f.host, f.port, f.proto) + f.only_at


def _host_finding(lang: Lang, item: ReportFinding) -> dict[str, str]:
    f = item.finding
    return {
        "anchor": f"f-{f.id}",
        "id": f.id,
        "port": "" if f.port is None else f"{f.port}/{f.proto}",
        "location": _web_location(f),
        "title": item.name,
        "severity": severity_label(lang, f.severity),
        "css": _SEVERITY_CSS[f.severity],
        "priority": _priority_text(lang, item.priority),
        "suppressed": "" if item.triage is None else t(lang, "triage_suppressed_badge"),
    }


def _detail(lang: Lang, entry: DiffEntry) -> str:
    if entry.reason == "updates_not_judged":
        return label(lang, "win_reason", entry.detail)
    if entry.reason == "programs_not_judged":
        return label(lang, "diff_program", entry.detail)
    if entry.detail.startswith(NOT_DECIDED):
        return t(lang, "not_decided", names=entry.detail.removeprefix(NOT_DECIDED))
    return entry.detail


_STEP_CSS = {"exploited": "sev-critical", "serious": "sev-high", "listed": "sev-unrated"}


def since_rows(since: SinceScan, lang: Lang) -> list[dict[str, Any]]:
    """What became known after the scan, for the report and the scan page. Last those that
    have been accepted."""
    rows = watch_text.table(since.found, lang)
    for one, decision in since.accepted:
        for row in watch_text.table([one], lang):
            row["notes"].append(t(lang, "since_accepted", reason=decision.reason))
            rows.append(row)
    return rows


def since_elsewhere(since: SinceScan, lang: Lang) -> list[str]:
    """What stands with newer and older scans of the same hosts, one sentence each."""
    out = [t(lang, "since_newer", n=len(since.newer))] if since.newer else []
    return out + [
        t(
            lang,
            "since_older",
            n=watch_text.tally(one.found)[0],
            date=format_date(lang, one.started.date()),
        )
        for one in since.older
    ]


def _since(report: ReportData) -> dict[str, Any] | None:
    """What became known after the scan: one row per program and host, worst first."""
    lang, since = report.lang, report.since
    if since is None or not (since.found or since.accepted):
        return None
    rows = since_rows(since, lang)
    intro = t(lang, "since_intro", date=format_date(lang, since.compared_at.date()))
    intro = " ".join([intro, *since_elsewhere(since, lang)])
    return {"intro": intro, "rows": [row | {"css": _STEP_CSS[row["step"]]} for row in rows]}


def _verdict_since(report: ReportData) -> str:
    lang, since = report.lang, report.since
    if since is None:
        return ""
    parts = []
    if len(since.newer) < len(report.hosts) or since.found or since.accepted:
        day = format_date(lang, since.compared_at.date())
        parts.append(t(lang, "verdict_since", date=day))
    return " ".join([*parts, *since_elsewhere(since, lang)])


def _changes(report: ReportData, diff: DiffResult) -> dict[str, Any]:
    lang = report.lang
    # The report's (localised) name: of this scan's finding, else of its check, else the title.
    names = {item.finding.id: item.name for item in report.all_findings()}
    badge = t(lang, "triage_suppressed_badge")
    groups = []
    for change in (Change.NEW, Change.CLOSED, Change.NOT_RETESTED, Change.UNCHANGED):
        entries = diff.of(change)
        rows = []
        for entry in entries:
            f = entry.finding
            was = ""
            if entry.previous is not None and entry.previous.severity is not f.severity:
                was = t(
                    lang, "severity_was", severity=severity_label(lang, entry.previous.severity)
                )
            reason = reason_label(lang, entry.reason) if entry.reason else ""
            rows.append(
                {
                    "target": _where(f),
                    "title": names.get(f.id)
                    or with_product(f, report.check_names.get(f.plugin_id, f.title)),
                    "severity": severity_label(lang, f.severity),
                    "css": _SEVERITY_CSS[f.severity],
                    "priority": _priority_text(lang, priority(f)),
                    "was": was,
                    "reason": reason,
                    "detail": _detail(lang, entry),
                    "told": t(lang, "diff_told", date=format_date(lang, entry.told.date()))
                    if entry.told
                    else "",
                    "suppressed": badge if decision_on(f, report.triage) else "",
                }
            )
        groups.append(
            {
                "label": change_label(lang, change),
                "css": f"change-{change.value}",
                "count": len(entries),
                "rows": rows,
                "show_reason": change in (Change.CLOSED, Change.NOT_RETESTED)
                or any(row["reason"] for row in rows),
            }
        )
    return {
        "intro": t(
            lang,
            "changes_intro",
            old=diff.old.id,
            old_start=format_datetime(lang, diff.old.started_at),
        ),
        "groups": groups,
    }


def _check_run_row(lang: Lang, names: dict[str, str], run: CheckRun) -> dict[str, str]:
    return {
        "target": _run_target(run),
        "check": _check_label(names, run.plugin_id),
        "status": status_label(lang, "check", run.status),
        "detail": run.detail,
    }


def _appendix(report: ReportData) -> dict[str, Any]:
    lang, info, scan = report.lang, report.info, report.scan
    notes = info.get("notes")
    names = _check_names(info)
    changed = info.get("scope_changed_on_resume")
    scan_version = info.get("sussus_version")
    return {
        "notes": [_text(n) for n in notes] if isinstance(notes, list) else [],
        "tasks": [
            {
                "target": task.target,
                "stage": task.stage,
                "key": task.key,
                "status": status_label(lang, "task", task.status),
                "detail": task.detail,
            }
            for task in report.tasks
            if task.status != "done"
        ],
        "check_runs": [_check_run_row(lang, names, run) for run in report.check_runs],
        "scan_rows": [
            (t(lang, "f_scan_id"), scan.id),
            (t(lang, "f_engagement"), scan.engagement_id),
            (t(lang, "app_engagement_sha"), report.engagement_sha256 or t(lang, "not_recorded")),
            (t(lang, "f_operator"), scan.operator),
            (t(lang, "f_engine"), _engine(report)),
            (t(lang, "f_status"), status_label(lang, "status", scan.status)),
            (t(lang, "f_started"), format_datetime(lang, scan.started_at)),
            (
                t(lang, "f_finished"),
                format_datetime(lang, scan.finished_at)
                if scan.finished_at
                else t(lang, "not_finished"),
            ),
            (
                t(lang, "app_scan_version"),
                _text(scan_version) if scan_version else t(lang, "not_recorded"),
            ),
            (t(lang, "app_report_version"), report.sussus_version),
            (t(lang, "app_generated"), format_datetime(lang, report.generated_at)),
        ],
        "engagement_note": report.engagement_note,
        "scope_changed": t(lang, "app_scope_changed", sha=changed)
        if isinstance(changed, str) and changed
        else "",
        "notices": _source_notices(report),
    }


def _source_notices(report: ReportData) -> list[str]:
    """The notice each data source's terms ask for, taken from the adapter itself.

    One per source in the scan's ``vulndb`` info that held data (a successful
    sync or records), plus the CVE List notice whenever a finding names a CVE.
    A source that never synced was not used, and a source name no adapter
    knows has no notice to print: both are skipped.
    """
    # Imported here, as in ``sync``, so only rendering a report loads the adapters.
    from sussus.vulndb.sync import default_sources

    attribution = {name: source.attribution for name, source in default_sources(None).items()}
    sources = report.info.get("vulndb")
    used = [
        str(s["source"])
        for s in (sources if isinstance(sources, list) else [])
        if isinstance(s, dict) and "source" in s and (s.get("last_success") or s.get("records"))
    ]
    if any(f.finding.cve for f in report.all_findings()):
        used.append("cvelist")
    notices: list[str] = []
    for name in used:
        notice = attribution.get(name)
        if notice and notice not in notices:
            notices.append(notice)
    return notices
