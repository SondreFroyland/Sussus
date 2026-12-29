"""Command line interface."""

from __future__ import annotations

import getpass
import io
import json
import os
import shutil
import signal
import sqlite3
import sys
from collections.abc import Iterable, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer
import yaml

from sussus import __version__
from sussus.audit.log import AuditError, AuditLog, verify_audit_log
from sussus.cli import wizard
from sussus.discovery.models import Host
from sussus.engagement.builder import (
    DraftError,
    EngagementDraft,
    OperatorSettings,
    build_in,
    default_settings_path,
    write_engagement,
)
from sussus.engagement.models import EngagementError, LoadedEngagement, load_engagement
from sussus.findings.models import Severity
from sussus.findings.priority import priority, sort_key
from sussus.findings.verdict import Level
from sussus.logging import add_secrets, configure_logging
from sussus.net.desktop import (
    desktop_notice,
    on_wsl,
    register_task,
    shell_line,
    task_arguments,
    windows_line,
)
from sussus.net.sync_client import SyncClient
from sussus.net.ui_server import UiServer, open_browser
from sussus.plugins.api import Plugin
from sussus.plugins.programs import PRODUCT_CHECK
from sussus.report.diff import ScanSnapshot, diff_scans, diff_to_dict, render_diff_text
from sussus.report.model import LANGUAGES
from sussus.report.verdict import host_verdicts
from sussus.scan.plan import ScanPlan
from sussus.scan.profiles import (
    DEFAULT_PROFILE,
    ProfileError,
    ScanProfile,
    get_profile,
    load_profiles,
    profile_to_yaml,
    select_plugins,
)
from sussus.scan.runner import ScanSummary
from sussus.schedule import model as schedule_model
from sussus.schedule import notice as schedule_notice
from sussus.schedule.model import Schedule, ScheduleError
from sussus.scope.addresses import classify_network
from sussus.scope.targets import HostnameTarget
from sussus.service.report import FORMATS, ReportError, write_reports
from sussus.service.scan import (
    EXIT_INCOMPLETE as EXIT_INCOMPLETE,
)
from sussus.service.scan import (
    EXIT_INVALID as EXIT_INVALID,
)
from sussus.service.scan import (
    NOT_COMPARED,
    ScanAborted,
    ScanRefused,
    ScanRequest,
    audit_path_for,
    checks_for,
    dry_run_record,
    finalize_findings,
    load_checks,
    plan_scan,
    ssh_confirmation_lines,
    ssh_credential_names,
    ssh_fingerprints,
    ssh_plan,
    start_scan,
    store_path_for,
    write_dry_run,
)
from sussus.service.schedule import (
    ScheduleSetup,
    add_schedule,
    remove_schedule,
    run_schedule,
)
from sussus.service.watch import WatchError, last_compared, watch_folder
from sussus.service.watch import watch as watch_engagement
from sussus.ssh.credentials import (
    Credentials,
    CredentialsFileError,
    SecretKind,
    load_credentials,
    prompt_text,
)
from sussus.store.db import EngagementStore, TriageRecord, TriageState, VerdictRecord
from sussus.ui.app import UiApp, UiConfig
from sussus.ui.security import Gate
from sussus.vulndb.db import VulnDb
from sussus.vulndb.sync import (
    SOURCE_ORDER,
    SyncFailure,
    default_sources,
    outdated_text,
    run_sync,
    stale_sources,
)
from sussus.watch import text as watch_text
from sussus.web.session import SessionCookie, SessionFileError, read_session_file
from sussus.web.urls import AUDITED_SKIPS

DEFAULT_VULNDB = Path("vulndb") / "vulndb.sqlite"

DEFAULT_PROFILES_DIR = Path("profiles")
EXIT_SYNC = 4  # at least one data source could not be synced

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Sussus: vulnerability scanner for AUTHORISED security testing only.",
)
scope_app = typer.Typer(no_args_is_help=True, help="Inspect and validate engagement files.")
db_app = typer.Typer(no_args_is_help=True, help="Local vulnerability database.")
plugins_app = typer.Typer(no_args_is_help=True, help="Check plugins.")
audit_app = typer.Typer(no_args_is_help=True, help="Audit log tools.")
profiles_app = typer.Typer(no_args_is_help=True, help="Scan profiles (kinds of scan).")
triage_app = typer.Typer(
    no_args_is_help=True,
    help="Record what the owner decided about a finding: accepted risk or false positive.",
)
app.add_typer(scope_app, name="scope")
app.add_typer(db_app, name="db")
app.add_typer(plugins_app, name="plugins")
app.add_typer(audit_app, name="audit")
app.add_typer(profiles_app, name="profiles")
app.add_typer(triage_app, name="triage")
verdict_app = typer.Typer(
    no_args_is_help=True,
    help="Assess each host: most likely, somewhat or most likely not vulnerable.",
)
app.add_typer(verdict_app, name="verdict")
ssh_app = typer.Typer(no_args_is_help=True, help="Authenticated SSH scanning helpers.")
app.add_typer(ssh_app, name="ssh")

EngagementArg = Annotated[Path, typer.Argument(help="Path to engagement.yaml", show_default=False)]
ProfilesDirOption = Annotated[
    Path, typer.Option("--profiles-dir", help="Directory of custom scan profiles (<id>.yaml).")
]

_HEAD_ADVICE = (
    "Store the head (record count and last hash) outside the scan host: the chain alone "
    "cannot show that the tail was removed or the last record edited."
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _fail(message: str, code: int = EXIT_INVALID) -> NoReturn:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code)


def _load(path: Path) -> LoadedEngagement:
    try:
        return load_engagement(path)
    except EngagementError as exc:
        _fail(str(exc))
    except RecursionError:
        # The YAML parser recurses once per nesting level. A broken or hostile
        # file must end as a refusal, not as a traceback.
        _fail(f"{path}: not a valid engagement file (nested too deeply)")


def _tolerant_output() -> None:
    # Redirected output on Windows uses the ANSI code page, and Linux hands
    # undecodable file-name bytes to Python as lone surrogates. Neither may
    # turn a finished command into a traceback, so such characters are escaped.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")


def _os_user() -> str:
    """The account the process runs as; recorded next to --operator, never replaced by it.

    Asked from the operating system, never from the environment: LOGNAME, USER
    and USERNAME are set by whoever starts the process, so a name taken from
    them (``getpass.getuser()``) could attribute the run to anyone.
    """
    if sys.platform == "win32":
        try:
            return os.getlogin()  # GetUserNameW: the account of the process, not %USERNAME%
        except OSError:
            return "unknown"
    # The numeric id is what the kernel knows. Its name is in the passwd
    # database (``pwd``), which is not on the import allow-list of this package.
    uid = os.getuid()
    if uid == 0:
        # Under sudo, "uid:0" names nobody. sudo records who called it; only
        # root's environment is read, and root could claim anything anyway, so
        # it is shown as sudo's word beside the kernel's id, never instead of it.
        user = os.environ.get("SUDO_USER", "")
        caller = os.environ.get("SUDO_UID", "")
        plain = all(c.isascii() and (c.isalnum() or c in "._-") for c in user)
        if 0 < len(user) <= 32 and plain and caller.isascii() and caller.isdigit():
            return f"uid:0 (sudo from {user}, uid:{caller})"
    return f"uid:{uid}"


def _shell_argument(path: Path) -> str:
    """``path`` as one argument of a command line that the operator copies into a shell."""
    text = str(path)
    plain = "_-./+=,@:" + ("\\" if sys.platform == "win32" else "")
    if text and all(c.isalnum() or c in plain for c in text):
        return text
    if sys.platform == "win32":
        # cmd and PowerShell both take double quotes, and no Windows path contains one.
        return f'"{text}"'
    return "'" + text.replace("'", "'\\''") + "'"


def _version(value: bool) -> None:
    if value:
        typer.echo(f"sussus {__version__}")
        raise typer.Exit


@app.callback()
def main(
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Debug logging.")] = False,
    log_json: Annotated[bool, typer.Option("--log-json", help="Log as JSON lines.")] = False,
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version.")
    ] = False,
) -> None:
    _tolerant_output()
    configure_logging(verbose=verbose, json_output=log_json)


def _describe_scope(loaded: LoadedEngagement) -> list[str]:
    eng = loaded.engagement
    info = eng.info
    now = datetime.now(UTC)
    lines = [
        f"Engagement : {info.id} ({info.client})",
        *(
            ["Basis      : own system or lab (the operator vouches for ownership)"]
            if info.basis == "own_system"
            else []
        ),
        f"Authorised : {info.authorized_by.name}"
        + (f", {info.authorized_by.role}" if info.authorized_by.role else "")
        + f" <{info.authorized_by.contact}>",
        f"Agreement  : {info.agreement_ref}",
        f"Window     : {info.window.start.isoformat()} -> {info.window.end.isoformat()} "
        f"[{info.window.state(now)}]",
        f"SHA-256    : {loaded.sha256}",
        f"User-Agent : {eng.user_agent}",
        f"Limits     : {eng.limits.global_rps:g} req/s total, {eng.limits.per_host_rps:g} "
        f"req/s and {eng.limits.per_host_concurrency} connection(s) per host",
        "Include    :",
    ]
    for target in eng.scope.include:
        if isinstance(target, HostnameTarget):
            lines.append(f"  {target.raw:<32} hostname (resolved and re-checked at scan time)")
            continue
        nets = target.networks()
        classes = sorted({classify_network(n).value for n in nets})
        count = sum(n.num_addresses for n in nets)
        lines.append(f"  {target.raw:<32} {'/'.join(classes)}, {count} address(es)")
    lines.append("Exclude    :" + ("" if eng.scope.exclude else " (none)"))
    lines.extend(f"  {target.raw}" for target in eng.scope.exclude)
    if eng.scope.has_public:
        lines.append(
            "WARNING    : scope contains PUBLIC addresses. A live scan requires the operator "
            "to confirm the engagement id."
        )
    web = eng.web
    if web.level == "off":
        lines.append("Web        : off")
    else:
        extra = ", intrusive probes" if web.intrusive else ""
        lines.append(f"Web        : level {web.level}{extra}")
        lines.extend(f"  {t.label:<40} {t.environment}" for t in web.targets)
        if web.auto_targets:
            lines.append("  + HTTP services found by the port scan (level passive)")
        production = web.plan().production_targets
        if production:
            lines.append(
                "WARNING    : PRODUCTION web target(s) get "
                + ("form submission" if web.level == "full" else "intrusive probes")
                + ". A live scan asks for a separate yes (or --confirm-production)."
            )
    return lines


@scope_app.command("validate")
def scope_validate(file: EngagementArg) -> None:
    """Validate an engagement file and show how its scope is interpreted."""
    loaded = _load(file)
    for line in _describe_scope(loaded):
        typer.echo(line)
    typer.echo("OK: engagement file is valid.")


def _print_plan(plan: ScanPlan, profile: ScanProfile) -> None:
    typer.echo("")
    typer.echo("DRY RUN: nothing below has been sent. No packets, no DNS lookups.")
    typer.echo(f"Profile    : {profile.id} ({profile.name})")
    typer.echo(f"Engine     : {plan.engine}")
    typer.echo("Stages     :")
    for number, stage in enumerate(plan.stages, start=1):
        typer.echo(f"  {number}. {stage}")
    typer.echo(f"Port rate  : {plan.port_rate:g} probes/s per host, more when few hosts are up")
    for warning in plan.warnings:
        typer.echo(f"WARNING    : {warning}")
    typer.echo(f"Would scan : {len(plan.targets)} address(es)")
    for target in plan.targets:
        typer.echo(f"  {target.address:<40} from {target.source}")
    typer.echo(f"Skipped    : {len(plan.skipped)} address(es)")
    for skipped in plan.skipped:
        typer.echo(f"  {skipped.address:<40} {skipped.reason}")
    if plan.deferred:
        typer.echo("Deferred   :")
        for entry in plan.deferred:
            typer.echo(f"  {entry.entry}: {entry.note}")
    if plan.window_state != "open":
        typer.echo(
            f"NOTE       : the time window is '{plan.window_state}'. A live scan would "
            "refuse to send traffic right now."
        )


@app.command()
def scan(
    file: EngagementArg,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Show exactly what would be scanned; send nothing.")
    ] = False,
    profile_id: Annotated[
        str,
        typer.Option(
            "--profile",
            help="Kind of scan: discovery, quick, basic, full, web, tls, infrastructure or a "
            "custom profile (see: sussus profiles list).",
        ),
    ] = DEFAULT_PROFILE,
    ports: Annotated[
        str | None,
        typer.Option(
            "--ports",
            help="Override the profile's ports: 'top-N' or a list such as 22,80,443,8000-8100.",
        ),
    ] = None,
    operator: Annotated[
        str | None, typer.Option("--operator", help="Operator name for the audit log.")
    ] = None,
    confirm_authorization: Annotated[
        str | None,
        typer.Option(
            "--confirm-authorization",
            metavar="ENGAGEMENT_ID",
            help="Confirm authorisation non-interactively by repeating the engagement id.",
        ),
    ] = None,
    confirm_production: Annotated[
        str | None,
        typer.Option(
            "--confirm-production",
            metavar="ENGAGEMENT_ID",
            help="Confirm non-interactively that production web targets may get form "
            "submission or intrusive probes, by repeating the engagement id.",
        ),
    ] = None,
    web_session_file: Annotated[
        Path | None,
        typer.Option(
            "--web-session-file",
            metavar="PATH",
            help="Session cookie(s) of a test account (name=value, chmod 600) for web targets "
            "with 'session: cookie'. Sent to those targets only; never stored or logged.",
        ),
    ] = None,
    ssh_credentials: Annotated[
        Path | None,
        typer.Option(
            "--ssh-credentials",
            metavar="PATH",
            help="Credentials for the engagement's ssh targets (YAML, chmod 600): key files, "
            "agent key fingerprints or password prompts by credential name. Never stored.",
        ),
    ] = None,
    audit_dir: Annotated[
        Path, typer.Option("--audit-dir", help="Directory for audit logs.")
    ] = Path("audit"),
    as_json: Annotated[bool, typer.Option("--json", help="Print the plan as JSON.")] = False,
    engine: Annotated[
        str, typer.Option("--engine", help="auto (Nmap if installed), nmap or connect.")
    ] = "auto",
    plugin_dir: Annotated[
        list[Path] | None,
        typer.Option("--plugin-dir", help="Extra directory of check plugins (repeatable)."),
    ] = None,
    trust_plugin_code: Annotated[
        bool,
        typer.Option(
            "--trust-plugin-code",
            help="Load Python plugins from --plugin-dir: they run with the scanner's network "
            "access, so read them first. Their file hashes are written to the audit log.",
        ),
    ] = False,
    no_checks: Annotated[
        bool, typer.Option("--no-checks", help="Discovery and version matching only.")
    ] = False,
    record_dir: Annotated[
        Path | None,
        typer.Option(
            "--record-dir",
            help="Save a replayable transcript of every check run, for making tests. It holds "
            "what the services answered, also a password in a file that a check found open. "
            "Left out: cookies, and the pages of recognised programs known to hold keys.",
        ),
    ] = None,
    record_secrets: Annotated[
        bool,
        typer.Option(
            "--record-secrets",
            help="With --record-dir: keep those too. For a lab of your own only.",
        ),
    ] = False,
    skip_discovery: Annotated[
        bool, typer.Option("--skip-discovery", help="Port-scan every target without pinging.")
    ] = False,
    resume: Annotated[
        str | None, typer.Option("--resume", metavar="SCAN_ID", help="Continue a stopped scan.")
    ] = None,
    accept_scope_change: Annotated[
        bool,
        typer.Option(
            "--accept-scope-change",
            help="Resume although the engagement file changed; the current file is enforced.",
        ),
    ] = False,
    data_dir: Annotated[
        Path, typer.Option("--data-dir", help="Directory for per-engagement scan data.")
    ] = Path("engagements"),
    db_path: Annotated[
        Path, typer.Option("--db", help="Local vulnerability database (see: sussus db sync).")
    ] = DEFAULT_VULNDB,
    profiles_dir: ProfilesDirOption = DEFAULT_PROFILES_DIR,
) -> None:
    """Find live hosts, open ports and services in scope. Sends nothing with --dry-run."""
    loaded = _load(file)
    if engine not in ("auto", "nmap", "connect"):
        _fail("--engine must be auto, nmap or connect")
    eng = loaded.engagement
    profile = _profile_or_fail(profiles_dir, profile_id)
    plugin_files: list[tuple[str, str]] = []
    os_user = _os_user()
    identity = {"os_user": os_user, "operator": (operator or "").strip() or os_user}
    audit_path = audit_path_for(audit_dir, eng.info.id)
    try:
        plugins = checks_for(
            profile,
            plugin_dirs=plugin_dir or [],
            trust_code=trust_plugin_code,
            no_checks=no_checks,
            files=plugin_files,
        )
        planned = plan_scan(loaded, ports or profile.ports, checks=plugins, profile=profile)
    except ScanRefused as exc:
        _fail(exc.message, exc.code)

    if record_secrets and record_dir is None:
        _fail("--record-secrets goes with --record-dir")
    if record_dir is not None and not dry_run:
        kept = (
            "also cookies and keys"
            if record_secrets
            else "but not cookies, or pages of web programs known to hold keys"
        )
        if not record_secrets and PRODUCT_CHECK not in {p.meta.id for p in plugins or ()}:
            kept = f"also keys, because {PRODUCT_CHECK} (which knows where they are) does not run"
        typer.echo(
            f"Note: {record_dir} will hold what the services answer, {kept}. Keep it private.",
            err=True,
        )

    if not dry_run:
        web_session = None
        if web_session_file is not None:
            try:
                web_session = read_session_file(web_session_file)
            except SessionFileError as exc:
                _fail(f"--web-session-file: {exc}")
        credentials = None
        if ssh_credentials is not None:
            credentials = _ssh_credentials(loaded, profile, ssh_credentials)
        request = ScanRequest(
            loaded=loaded,
            planned=planned,
            identity=identity,
            audit_path=audit_path,
            store_path=store_path_for(data_dir, eng.info.id),
            vulndb_path=db_path,
            engine=engine,
            skip_discovery=skip_discovery or profile.skip_discovery,
            plugins=plugins,
            plugin_files=plugin_files,
            record_dir=record_dir,
            record_secrets=record_secrets,
            resume=resume,
            accept_scope_change=accept_scope_change,
            profile=profile,
            production_confirmation=confirm_production,
            web_session=web_session,
            ssh_credentials=credentials,
        )
        for line in ssh_confirmation_lines(request.ssh):
            typer.echo(line)
        _live_scan(request, confirm_authorization)
        return
    try:
        head_records, head_hash = write_dry_run(
            audit_path,
            dry_run_record(loaded, planned, identity=identity, profile=profile, checks=plugins),
        )
    except ScanRefused as exc:
        _fail(exc.message, exc.code)

    audit_lines = [
        f"Audit log  : {audit_path}",
        f"Audit head : {head_records} record(s), last hash {head_hash}",
        f"             {_HEAD_ADVICE}",
        f"             Check it later with: sussus audit verify {_shell_argument(audit_path)} "
        f"--expect-records {head_records} --expect-hash {head_hash}",
    ]
    if as_json:
        typer.echo(json.dumps(planned.plan.to_dict(), indent=2))
        # stdout carries only the plan so it stays machine-readable.
        for line in audit_lines:
            typer.echo(line, err=True)
        return
    for line in _describe_scope(loaded):
        typer.echo(line)
    _print_plan(planned.plan, profile)
    for line in ssh_confirmation_lines(ssh_plan(loaded, profile)):
        typer.echo(line)
    typer.echo("")
    for line in audit_lines:
        typer.echo(line)


def _print_host(host: Host) -> None:
    names = f"  ({', '.join(host.hostnames)})" if host.hostnames else ""
    typer.echo(f"{host.address}{names}  [{host.up_reason or 'up'}]")
    for service in host.services:
        what = " ".join(part for part in (service.product, service.version) if part)
        cpe = f"  {service.cpe23[0]}" if service.cpe23 else ""
        typer.echo(f"  {service.port:>5}/{service.proto:<4} {service.name or '?':<12} {what}{cpe}")
    if not host.services:
        typer.echo("  no open ports found")
    if host.note:
        typer.echo(f"  note: {host.note}")


def _print_web(store_path: Path, scan_id: str) -> None:
    """One line per web application crawled (details are in the report)."""
    try:
        store = EngagementStore.read_only(store_path)
    except sqlite3.Error:
        return
    try:
        targets = store.web_targets(scan_id)
    finally:
        store.close()
    for target in targets:
        stopped = f", stopped: {target['stopped']}" if target.get("stopped") else ""
        skips = target.get("skip_counts") or {}
        denied = sum(skips.get(reason, 0) for reason in AUDITED_SKIPS)
        typer.echo(
            f"Web        : {target.get('label')}  {target.get('pages', 0)} page(s), "
            f"{target.get('requests', 0)} request(s), {denied} link(s) refused{stopped}"
        )


def _report_findings(
    summary: ScanSummary, scan_id: str, store_path: Path, vulndb_path: Path
) -> None:
    """Add version-based findings from the local database (no network) and list them all."""
    result = finalize_findings(summary, scan_id, store_path, vulndb_path)
    if result.error is not None and not result.findings:
        typer.echo(f"Findings   : could not be computed: {result.error}")
        return
    if result.error is not None:
        typer.echo(f"WARNING    : {NOT_COMPARED}: {result.error}")
    if result.vulndb_missing:
        typer.echo(f"Note       : no vulnerability database at {vulndb_path}; CVE and")
        typer.echo("             end-of-life findings skipped. Run: sussus db sync")
    found = result.findings
    severities = [f.severity.value for f in found]
    counts = {s.value: severities.count(s.value) for s in Severity}
    typer.echo(
        f"Findings   : {len(found)} ("
        + ", ".join(f"{counts[s.value]} {s.value}" for s in Severity if counts[s.value])
        + ")"
    )
    if result.stale:
        typer.echo(
            f"WARNING    : vulnerability data is stale or missing: {', '.join(result.stale)}"
        )
    if result.outdated:
        typer.echo(f"WARNING    : {outdated_text(result.outdated)}.")
    for finding in sorted(found, key=sort_key)[:15]:
        score = priority(finding)
        marks = " KEV" if finding.kev else ""
        marks += f" EPSS {finding.epss:.2f}" if finding.epss is not None else ""
        where = finding.location or f"{finding.host}:{finding.port}{finding.only_at}"
        typer.echo(
            f"  {'  n/a' if score is None else f'{score:5.1f}'} {finding.severity.value:<8} "
            f"{finding.confidence.value:<9} {where} "
            f"{finding.title[:70]}{marks}"
        )
    if len(found) > 15:
        typer.echo(f"  ... and {len(found) - 15} more (stored with the scan)")


def _ssh_credentials(loaded: LoadedEngagement, profile: ScanProfile, path: Path) -> Credentials:
    """Read --ssh-credentials, asking for passphrases and passwords without echo."""
    if not ssh_plan(loaded, profile).enabled:
        _fail(
            "--ssh-credentials was given, but this scan logs in nowhere (ssh level off in the "
            "engagement or the profile; nothing was sent)"
        )

    def ask(name: str, kind: SecretKind) -> str:
        return getpass.getpass(prompt_text(name, kind))

    prompt = ask if sys.stdin.isatty() else None
    try:
        credentials = load_credentials(path, ssh_credential_names(loaded, profile), prompt)
    except CredentialsFileError as exc:
        _fail(f"--ssh-credentials: {exc}")
    for length in add_secrets(credentials.secrets):
        typer.echo(
            f"Warning: an SSH password or passphrase of {length} characters is too short to be "
            "redacted from logs by value",
            err=True,
        )
    return credentials


@ssh_app.command("fingerprints")
def ssh_fingerprints_command(
    file: Annotated[Path, typer.Argument(help="Engagement YAML file.")],
    confirm_authorization: Annotated[
        str | None,
        typer.Option(
            "--confirm-authorization",
            metavar="ENGAGEMENT_ID",
            help="Confirm authorisation non-interactively by repeating the engagement id.",
        ),
    ] = None,
    operator: Annotated[
        str | None, typer.Option("--operator", help="Name recorded in the audit log.")
    ] = None,
    audit_dir: Annotated[
        Path, typer.Option("--audit-dir", help="Directory for audit logs.")
    ] = Path("audit"),
) -> None:
    """Print the host keys the engagement's SSH hosts offer, to pin them.

    Completes SSH key exchange only: no credential is sent and nothing is written
    but the audit log. A key seen over the network is only as trustworthy as the
    network: compare it with the one on the host before pinning it.
    """
    loaded = _load(file)
    os_user = _os_user()
    identity = {"os_user": os_user, "operator": (operator or "").strip() or os_user}
    interactive = sys.stdin.isatty()
    try:
        rows = ssh_fingerprints(
            loaded,
            identity=identity,
            audit_path=audit_path_for(audit_dir, loaded.engagement.info.id),
            confirmation=confirm_authorization,
            prompt=(lambda text: str(typer.prompt(text, prompt_suffix="")))
            if interactive
            else None,
        )
    except ScanRefused as exc:
        _fail(exc.message, exc.code)
    for row in rows:
        where = f"{row.ip}:{row.port}" if row.ip else f"{row.target}:{row.port}"
        if row.problem:
            typer.echo(f"{where}  no key: {row.problem}")
            continue
        state = "pinned" if row.pinned else "not pinned"
        typer.echo(f"{where}  {row.key_line}  {row.fingerprint}  ({state})")
    typer.echo(
        "Compare each fingerprint with the server's own before pinning it: "
        "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub "
        "(on Windows C:\\ProgramData\\ssh\\ssh_host_ed25519_key.pub)"
    )


def _live_scan(
    request: ScanRequest, confirmation: str | None, *, interactive: bool | None = None
) -> None:
    if interactive is None:
        interactive = sys.stdin.isatty()
    try:
        session = start_scan(
            request,
            confirmation=confirmation,
            prompt=(lambda text: str(typer.prompt(text, prompt_suffix="")))
            if interactive
            else None,
        )
    except ScanRefused as exc:
        _fail(exc.message, exc.code)
    scan_id = session.scan_id

    def on_interrupt(*_: object) -> None:
        if session.stop_requested:
            raise KeyboardInterrupt  # second Ctrl+C: abort now
        session.request_stop()
        typer.echo("\nStopping cleanly (Ctrl+C again to abort)...", err=True)

    for line in _describe_scope(request.loaded):
        typer.echo(line)
    typer.echo(f"Scan id    : {scan_id}\n")
    previous_handler = signal.signal(signal.SIGINT, on_interrupt)
    try:
        # Looked up at call time, so tests can replace it.
        outcome = session.run(on_host=lambda host: _print_host(host))
    except ScanAborted:
        _fail(f"aborted. Resume with: sussus scan ... --resume {scan_id}", EXIT_INCOMPLETE)
    except ScanRefused as exc:
        _fail(exc.message, exc.code)
    finally:
        signal.signal(signal.SIGINT, previous_handler)
    summary = outcome.summary
    head_records, head_hash = outcome.audit_head

    typer.echo("")
    typer.echo(f"Engine     : {summary.engine}")
    typer.echo(
        f"Result     : {summary.status}: {summary.targets} address(es) probed, "
        f"{summary.hosts_up} up, {len(summary.hosts)} scanned"
    )
    for note in summary.notes:
        typer.echo(f"Note       : {note}")
    _print_web(request.store_path, scan_id)
    _report_findings(summary, scan_id, request.store_path, request.vulndb_path)
    typer.echo(f"Audit log  : {request.audit_path}")
    typer.echo(f"Audit head : {head_records} record(s), last hash {head_hash}")
    typer.echo(f"             {_HEAD_ADVICE}")
    if summary.status != "completed":
        typer.echo(f"Resume with: sussus scan <engagement file> --resume {scan_id}")
        raise typer.Exit(EXIT_INCOMPLETE)


@app.command()
def new(
    profile_id: Annotated[
        str | None,
        typer.Option("--profile", help="Scan profile; asked for when not given."),
    ] = None,
    data_dir: Annotated[
        Path,
        typer.Option("--data-dir", help="Directory for engagement files and scan data."),
    ] = Path("engagements"),
    audit_dir: Annotated[
        Path, typer.Option("--audit-dir", help="Directory for audit logs.")
    ] = Path("audit"),
    profiles_dir: ProfilesDirOption = DEFAULT_PROFILES_DIR,
    engine: Annotated[
        str, typer.Option("--engine", help="auto (Nmap if installed), nmap or connect.")
    ] = "auto",
    db_path: Annotated[
        Path, typer.Option("--db", help="Local vulnerability database (see: sussus db sync).")
    ] = DEFAULT_VULNDB,
    settings_path: Annotated[
        Path | None,
        typer.Option("--settings", help="Remembered answers (default: ~/.sussus/operator.json)."),
    ] = None,
) -> None:
    """Set up a scan by answering questions: no YAML to write. Can start it right away."""
    if engine not in ("auto", "nmap", "connect"):
        _fail("--engine must be auto, nmap or connect")
    profiles = _profiles_or_fail(profiles_dir)
    if profile_id is not None and profile_id not in profiles:
        _fail(f"unknown profile {profile_id!r}; choose from: {', '.join(profiles)}")
    settings_file = settings_path or default_settings_path()
    settings = OperatorSettings.load(settings_file)
    now = _utc_now()
    built: list[LoadedEngagement] = []

    def check(draft: EngagementDraft) -> None:
        built.append(build_in(data_dir, draft, now))

    draft, profile = wizard.ask(settings, profiles, profile_id=profile_id, check=check)
    loaded = built[-1]
    try:
        path = write_engagement(loaded)
    except DraftError as exc:
        _fail("; ".join(exc.problems))
    except OSError as exc:
        _fail(f"cannot write {loaded.path}: {exc}")
    settings.remember(draft)
    settings.profile = profile.id
    try:
        settings.save(settings_file)
    except OSError as exc:
        typer.echo(f"note: answers not remembered ({exc})", err=True)
    typer.echo("")
    typer.echo(f"{wizard.TEXT['written']} {path}")

    eng = loaded.engagement
    os_user = _os_user()
    identity = {"os_user": os_user, "operator": draft.operator_name.strip() or os_user}
    audit_path = audit_path_for(audit_dir, eng.info.id)
    try:
        plugins = checks_for(profile)
        planned = plan_scan(loaded, profile.ports, checks=plugins, profile=profile)
        write_dry_run(
            audit_path,
            dry_run_record(loaded, planned, identity=identity, profile=profile, checks=plugins),
        )
    except ScanRefused as exc:
        _fail(exc.message, exc.code)
    for line in _describe_scope(loaded):
        typer.echo(line)
    _print_plan(planned.plan, profile)
    typer.echo("")
    request = ScanRequest(
        loaded=loaded,
        planned=planned,
        identity=identity,
        audit_path=audit_path,
        store_path=store_path_for(data_dir, eng.info.id),
        vulndb_path=db_path,
        engine=engine,
        skip_discovery=profile.skip_discovery,
        plugins=plugins,
        profile=profile,
    )
    # Web targets of this scan that log in: the session file is asked for at the
    # start, as --web-session-file is given to `sussus scan`.
    web = request.web
    wanting = [t.url for t in web.targets if t.session == "cookie"] if web.enabled else []
    command = (
        f"sussus scan {_shell_argument(path)} --profile {profile.id}"
        + ("" if audit_dir == Path("audit") else f" --audit-dir {_shell_argument(audit_dir)}")
        + ("" if data_dir == Path("engagements") else f" --data-dir {_shell_argument(data_dir)}")
        + (" --web-session-file <PATH>" if wanting else "")
    )
    if not typer.confirm(wizard.TEXT["start_now"], default=False):
        typer.echo(f"{wizard.TEXT['later']} {command}")
        return
    if wanting:
        request.web_session = _ask_session_file(wanting)
        if request.web_session is None:
            typer.echo(f"{wizard.TEXT['later']} {command}")
            return
    _live_scan(request, None, interactive=True)


def _ask_session_file(targets: list[str]) -> SessionCookie | None:
    """The session file for ``sussus new``'s scan, read with the checks of
    --web-session-file. None when the operator leaves it empty (start later)."""
    question = wizard.TEXT["web_session_file"].format(targets=", ".join(targets))
    while True:
        raw = str(typer.prompt(question, default="", show_default=False)).strip()
        if not raw:
            return None
        try:
            return read_session_file(Path(raw).expanduser())
        except SessionFileError as exc:
            typer.echo(f"  {exc}")


@app.command()
def ui(
    port: Annotated[
        int, typer.Option("--port", min=0, max=65535, help="Port on 127.0.0.1 (0: any free port).")
    ] = 0,
    no_browser: Annotated[
        bool, typer.Option("--no-browser", help="Only print the address; do not open a browser.")
    ] = False,
    data_dir: Annotated[
        Path,
        typer.Option("--data-dir", help="Directory for engagement files and scan data."),
    ] = Path("engagements"),
    audit_dir: Annotated[
        Path, typer.Option("--audit-dir", help="Directory for audit logs.")
    ] = Path("audit"),
    profiles_dir: ProfilesDirOption = DEFAULT_PROFILES_DIR,
    reports_dir: Annotated[
        Path, typer.Option("--reports-dir", help="Directory for reports.")
    ] = Path("reports"),
    engine: Annotated[
        str, typer.Option("--engine", help="auto (Nmap if installed), nmap or connect.")
    ] = "auto",
    db_path: Annotated[
        Path, typer.Option("--db", help="Local vulnerability database (see: sussus db sync).")
    ] = DEFAULT_VULNDB,
    settings_path: Annotated[
        Path | None,
        typer.Option("--settings", help="Remembered answers (default: ~/.sussus/operator.json)."),
    ] = None,
) -> None:
    """Open the web interface: choose a kind of scan, fill in a form, follow it live.

    Listens on 127.0.0.1 only. Access needs the secret link printed here.
    """
    if engine not in ("auto", "nmap", "connect"):
        _fail("--engine must be auto, nmap or connect")
    config = UiConfig(
        data_dir=data_dir,
        audit_dir=audit_dir,
        profiles_dir=profiles_dir,
        reports_dir=reports_dir,
        vulndb_path=db_path,
        settings_path=settings_path or default_settings_path(),
        engine=engine,
        os_user=_os_user(),
    )
    application = UiApp(config, Gate(port=0))
    try:
        server = UiServer(application, port)
    except OSError as exc:
        _fail(f"cannot listen on 127.0.0.1:{port}: {exc.strerror or exc}")
    application.gate = Gate(port=server.port)
    url = application.gate.start_url
    typer.echo("Sussus web UI on this machine only (127.0.0.1). Open this link:")
    typer.echo(f"  {url}")
    typer.echo("The link holds a secret key: do not share it. Stop with Ctrl+C.")
    if not no_browser and not open_browser(url):
        typer.echo("(could not open a browser; copy the link above)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        job = application.job
        if job is not None and job.alive:
            typer.echo("\nStopping the running scan cleanly (Ctrl+C again to abort)...", err=True)
            job.stop()
            try:
                job.join()
            except KeyboardInterrupt:
                typer.echo(f"Aborted. Resume scan {job.scan_id} from the UI or the CLI.", err=True)
                raise typer.Exit(EXIT_INCOMPLETE) from None
    finally:
        server.close()


@audit_app.command("verify")
def audit_verify(
    file: Annotated[Path, typer.Argument(help="Audit log (.jsonl)", show_default=False)],
    expect_records: Annotated[
        int | None,
        typer.Option(
            "--expect-records",
            min=1,
            metavar="N",
            help="Record count of the head noted after an earlier run (with --expect-hash).",
        ),
    ] = None,
    expect_hash: Annotated[
        str | None,
        typer.Option(
            "--expect-hash",
            metavar="HEX",
            help="Last hash of the head noted after an earlier run (with --expect-records).",
        ),
    ] = None,
) -> None:
    """Verify the hash chain of an audit log, and its head when one is given."""
    if (expect_records is None) != (expect_hash is None):
        # Half a head must not read as "anchor matched": a count alone is met by any
        # log that is long enough, a hash alone by the all-zero start of every chain.
        _fail("--expect-records and --expect-hash must be given together (the head is the pair)")
    try:
        result = verify_audit_log(file, expect_records=expect_records, expect_hash=expect_hash)
    except OSError as exc:
        _fail(f"cannot read {file}: {exc.strerror or exc}")
    if not result.ok:
        _fail(f"{file}: {result.message}")
    if result.records == 0:
        # Every run writes at least one record, so an empty file is a log that
        # was emptied, not a log with nothing to report.
        _fail(f"{file}: empty log (every run writes at least one record)")
    typer.echo(f"OK: {file}: {result.message}")
    typer.echo(f"head: {result.records} {result.last_hash}")
    typer.echo(_HEAD_ADVICE)
    if expect_hash is None:
        typer.echo(
            "note: head not anchored. Without --expect-records and --expect-hash from an "
            "earlier run, a removed tail or an edited last record cannot be detected.",
            err=True,
        )


DbOption = Annotated[Path, typer.Option("--db", help="Local vulnerability database file.")]


@db_app.command("sync")
def db_sync(
    source: Annotated[
        list[str] | None,
        typer.Option("--source", help=f"Sync only this source ({', '.join(SOURCE_ORDER)})."),
    ] = None,
    db_path: DbOption = DEFAULT_VULNDB,
    compare: Annotated[
        bool,
        typer.Option("--watch", help="Then compare every engagement's scans with the new data."),
    ] = False,
    quiet: Annotated[
        bool,
        typer.Option(
            "--quiet",
            help="With --watch: print counts only. For a timer, whose output the system keeps.",
        ),
    ] = False,
    data_dir: DataDirOption = Path("engagements"),
) -> None:
    """Download public vulnerability data into the local database.

    Whole datasets only: nothing about any scanned target is ever sent. The
    first run downloads about 1.8 GB.
    """
    names = _sources_or_fail(source)
    if compare and db_path.is_file():
        # What a newer Sussus reads out of the old data, apart from what is new in the data.
        _watch_all(data_dir, db_path, quiet, code_changed_only=True)
    # The key is read here and handed to the adapter; it is never printed or stored.
    sources = default_sources(os.environ.get("SUSSUS_NVD_API_KEY") or None)
    client = SyncClient(f"Sussus/{__version__} (vulnerability data sync)")
    try:
        with VulnDb(db_path) as db:
            outcomes = run_sync(db, client, db_path.parent / "cache", sources, names, typer.echo)
    except (sqlite3.Error, OSError, ValueError) as exc:
        _fail(f"cannot use vulnerability database {db_path}: {exc}")
    finally:
        client.close()
    complete = _watch_all(data_dir, db_path, quiet) if compare else True
    failed = [outcome.source for outcome in outcomes if isinstance(outcome, SyncFailure)]
    if failed:
        _fail(f"sync failed for: {', '.join(failed)} (their previous data is kept)", EXIT_SYNC)
    if not complete:
        raise typer.Exit(EXIT_INCOMPLETE)


def _sources_or_fail(chosen: list[str] | None) -> list[str]:
    names = chosen or list(SOURCE_ORDER)
    unknown = sorted(set(names) - set(SOURCE_ORDER))
    if unknown:
        _fail(f"unknown source(s): {', '.join(unknown)}. Choose from: {', '.join(SOURCE_ORDER)}")
    return names


def _watch_all(
    data_dir: Path, db_path: Path, quiet: bool, *, code_changed_only: bool = False
) -> bool:
    """Compare every engagement, and show one desktop notice for all of them. False: one
    that should have been compared was not."""
    compared, complete = [], True
    for one in watch_folder(data_dir, db_path, _utc_now(), code_changed_only=code_changed_only):
        typer.echo("")
        if one.comparison is None:
            typer.echo(f"{one.engagement_id}: not compared: {one.skipped}", err=True)
            complete &= not one.failed
            continue
        compared.append(one.comparison)
        complete &= not one.comparison.unwritten
        if quiet:
            typer.echo(watch_text.summary(one.comparison))
        else:
            typer.echo(watch_text.render(one.comparison), nl=False)
    if body := watch_text.headline(compared):
        shown = desktop_notice(
            "Sussus: new since your scans", f"{body}. See: sussus notices <engagement.yaml>"
        )
        if not shown and on_wsl():
            typer.echo("the desktop notice could not be shown", err=True)
    return complete


@db_app.command("status")
def db_status(db_path: DbOption = DEFAULT_VULNDB) -> None:
    """Show what the local vulnerability database holds and how old it is."""
    if not db_path.is_file():
        _fail(f"no vulnerability database at {db_path}; run: sussus db sync")
    try:
        with VulnDb(db_path, read_only=True) as db:
            states = db.all_sync_states()
            counts = db.counts()
            stale = stale_sources(db)
            outdated = db.outdated_sources()
    except (sqlite3.Error, OSError, ValueError) as exc:
        _fail(f"cannot read vulnerability database {db_path}: {exc}")
    typer.echo(f"Database : {db_path}")
    for state in states:
        typer.echo(
            f"  {state.source:<8} synced {state.last_success[:19] or 'never':<19} "
            f"{state.records:>8} record(s)  {state.detail}"
        )
    typer.echo("Rows     : " + ", ".join(f"{table} {count}" for table, count in counts.items()))
    if stale:
        typer.echo(f"WARNING  : stale or missing: {', '.join(stale)}. Run: sussus db sync")
    if outdated:
        typer.echo(f"WARNING  : {outdated_text(outdated)}.")
    typer.echo("Notices  :")
    for name, adapter in default_sources(None).items():
        typer.echo(f"  {name}: {adapter.attribution}")


def _load_plugins_or_fail(
    extra: list[Path], trust_code: bool = False, files: list[tuple[str, str]] | None = None
) -> list[Plugin]:
    try:
        return load_checks(extra, trust_code=trust_code, files=files)
    except ScanRefused as exc:
        _fail(exc.message, exc.code)


def _profiles_or_fail(directory: Path) -> dict[str, ScanProfile]:
    try:
        return load_profiles(directory)
    except ProfileError as exc:
        _fail(str(exc))


def _profile_or_fail(directory: Path, profile_id: str) -> ScanProfile:
    try:
        return get_profile(_profiles_or_fail(directory), profile_id)
    except ProfileError as exc:
        _fail(str(exc))


@plugins_app.command("list")
def plugins_list(
    plugin_dir: Annotated[
        list[Path] | None, typer.Option("--plugin-dir", help="Extra plugin directory.")
    ] = None,
    trust_plugin_code: Annotated[
        bool,
        typer.Option(
            "--trust-plugin-code",
            help="Load Python plugins from --plugin-dir: they run with the scanner's network "
            "access, so read them first. Their file hashes are written to the audit log.",
        ),
    ] = False,
) -> None:
    """List and validate the available checks."""
    plugins = _load_plugins_or_fail(plugin_dir or [], trust_plugin_code)
    for plugin in plugins:
        meta = plugin.meta
        score = f"{meta.score:4.1f}" if meta.score is not None else "  - "
        applies = meta.program or ",".join(
            meta.applies_to.services + tuple(map(str, meta.applies_to.ports))
        )
        typer.echo(
            f"{meta.id:<34} {meta.category:<8} {meta.severity.value:<8} {score}  "
            f"{meta.name[:50]:<50} [{applies[:40]}]"
        )
    typer.echo(f"{len(plugins)} plugin(s) loaded and valid.")


@profiles_app.command("list")
def profiles_list(
    profiles_dir: ProfilesDirOption = DEFAULT_PROFILES_DIR,
    lang: Annotated[str, typer.Option("--lang", help="nb or en.")] = "en",
) -> None:
    """List the built-in and custom scan profiles."""
    profiles = _profiles_or_fail(profiles_dir)
    plugins = _load_plugins_or_fail([])
    for profile in profiles.values():
        text = profile.text(lang)
        try:
            chosen = select_plugins(plugins, profile)
            checks = "no checks" if chosen is None else f"{len(chosen)} checks"
        except ProfileError as exc:
            checks = f"invalid: {exc}"
        default = " (default)" if profile.id == DEFAULT_PROFILE else ""
        typer.echo(f"{profile.id:<16} {text.name}{default}")
        typer.echo(f"{'':<16} ports {profile.ports}; {checks}")
        if text.description:
            typer.echo(f"{'':<16} {text.description}")
    typer.echo(f"{len(profiles)} profile(s). Use one with: sussus scan <file> --profile <id>")


@profiles_app.command("show")
def profiles_show(
    profile_id: Annotated[str, typer.Argument(help="Profile id", show_default=False)],
    profiles_dir: ProfilesDirOption = DEFAULT_PROFILES_DIR,
) -> None:
    """Show a profile as YAML and the checks it runs (a starting point for your own)."""
    profile = _profile_or_fail(profiles_dir, profile_id)
    typer.echo(profile_to_yaml(profile), nl=False)
    try:
        chosen = select_plugins(_load_plugins_or_fail([]), profile)
    except ProfileError as exc:
        _fail(str(exc))
    typer.echo("# checks: " + ("none" if chosen is None else ", ".join(p.meta.id for p in chosen)))


DataDirOption = Annotated[
    Path, typer.Option("--data-dir", help="Directory for per-engagement scan data.")
]
_FORMATS = FORMATS


def _open_store(eng: LoadedEngagement, data_dir: Path) -> EngagementStore:
    path = data_dir / eng.engagement.info.id / "engagement.sqlite"
    if not path.is_file():
        # EngagementStore would create an empty database: refuse instead.
        _fail(f"no scans for engagement {eng.engagement.info.id} in {path}")
    try:
        return EngagementStore(path)
    except (sqlite3.Error, OSError) as exc:
        _fail(f"cannot open {path}: {exc}")


def _scan_or_fail(store: EngagementStore, engagement_id: str, scan_id: str | None) -> str:
    scans = store.scans(engagement_id)
    if scan_id is None:
        if not scans:
            _fail(f"no scans for engagement {engagement_id}")
        return scans[-1].id
    if not any(s.id == scan_id for s in scans):
        _fail(f"no scan {scan_id!r} for engagement {engagement_id}")
    return scan_id


@app.command()
def report(
    file: EngagementArg,
    scan_id: Annotated[
        str | None,
        typer.Option("--scan", metavar="SCAN_ID", help="Scan to report (default: latest)."),
    ] = None,
    formats: Annotated[
        str, typer.Option("--format", help="Comma-separated: html, json, csv, actions.")
    ] = "html,json,csv,actions",
    lang: Annotated[
        str | None, typer.Option("--lang", help="nb or en (default: from the engagement file).")
    ] = None,
    baseline: Annotated[
        str | None,
        typer.Option("--baseline", metavar="SCAN_ID", help="Add changes since this earlier scan."),
    ] = None,
    out_dir: Annotated[
        Path | None,
        typer.Option("--out", help="Output directory (default: reports/<engagement id>)."),
    ] = None,
    plugin_dir: Annotated[
        list[Path] | None,
        typer.Option("--plugin-dir", help="Extra plugin directory, for its report texts."),
    ] = None,
    trust_plugin_code: Annotated[
        bool,
        typer.Option(
            "--trust-plugin-code",
            help="Load Python plugins from --plugin-dir: they run with the scanner's network "
            "access, so read them first. Their file hashes are written to the audit log.",
        ),
    ] = False,
    data_dir: DataDirOption = Path("engagements"),
) -> None:
    """Write HTML, JSON and CSV reports of a scan, and its list of actions as CSV. Reads
    local data only; sends nothing."""
    loaded = _load(file)
    eng = loaded.engagement
    wanted = [f.strip().lower() for f in formats.split(",") if f.strip()]
    if not wanted or any(f not in _FORMATS for f in wanted):
        _fail(f"--format takes a comma-separated list of: {', '.join(_FORMATS)}")
    language = lang or eng.report.language
    if language not in LANGUAGES:
        _fail(f"--lang must be one of: {', '.join(LANGUAGES)}")
    plugins = {
        p.meta.id: p.meta for p in _load_plugins_or_fail(plugin_dir or [], trust_plugin_code)
    }
    store = _open_store(loaded, data_dir)
    try:
        chosen = _scan_or_fail(store, eng.info.id, scan_id)
        if baseline is not None:
            _scan_or_fail(store, eng.info.id, baseline)
        written = write_reports(
            loaded,
            store,
            chosen,
            lang=language,
            plugins=plugins,
            out_dir=out_dir or Path("reports") / eng.info.id,
            formats=wanted,
            baseline=baseline,
        )
    except ReportError as exc:
        _fail(str(exc))
    finally:
        store.close()
    for path in written.paths:
        typer.echo(f"Wrote {path}")
    data = written.data
    if data.engagement_note:
        typer.echo(f"Note: {data.engagement_note}")
    if data.scan.status != "completed":
        typer.echo(f"Note: scan {chosen} is {data.scan.status}; the report says so on its cover.")


@app.command()
def diff(
    file: EngagementArg,
    old: Annotated[
        str | None, typer.Argument(help="Older scan id (default: the second latest).")
    ] = None,
    new: Annotated[str | None, typer.Argument(help="Newer scan id (default: the latest).")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
    data_dir: DataDirOption = Path("engagements"),
) -> None:
    """Compare two scans: new, closed, unchanged and not re-tested findings."""
    loaded = _load(file)
    engagement_id = loaded.engagement.info.id
    store = _open_store(loaded, data_dir)
    try:
        scans = [s.id for s in store.scans(engagement_id)]
        if old is None and new is None:
            if len(scans) < 2:
                _fail(f"engagement {engagement_id} has {len(scans)} scan(s); diff needs two")
            old, new = scans[-2], scans[-1]
        old = _scan_or_fail(store, engagement_id, old)
        new = _scan_or_fail(store, engagement_id, new)
        if old == new:
            _fail("give two different scans")
        result = diff_scans(
            ScanSnapshot.from_store(store, old), ScanSnapshot.from_store(store, new)
        )
        # Decisions that hold today are marked on the entries. What the scans
        # saw is not changed by them: a suppressed finding is still new, closed
        # or unchanged, and says so.
        decisions = store.active_triage(_utc_now().date())
    except (sqlite3.Error, ValueError) as exc:
        _fail(f"cannot read scan data: {exc}")
    finally:
        store.close()
    if as_json:
        typer.echo(json.dumps(diff_to_dict(result, decisions), indent=2, ensure_ascii=False))
    else:
        typer.echo(render_diff_text(result, decisions))


@app.command()
def watch(
    file: Annotated[
        Path | None, typer.Argument(help="Path to engagement.yaml", show_default=False)
    ] = None,
    everything: Annotated[
        bool, typer.Option("--all", help="Also what is less urgent, with the finding ids.")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
    install: Annotated[
        str | None,
        typer.Option(
            "--install",
            metavar="HH:MM",
            help="Print the task that fetches new data and compares every engagement each day.",
        ),
    ] = None,
    apply: Annotated[
        bool, typer.Option("--apply", help="With --install: create it with schtasks.exe now.")
    ] = False,
    source: Annotated[
        list[str] | None,
        typer.Option("--source", help="With --install: fetch only this source each day."),
    ] = None,
    db_path: DbOption = DEFAULT_VULNDB,
    data_dir: DataDirOption = Path("engagements"),
) -> None:
    """What has become known about the scanned hosts since they were scanned.

    Compares the stored scans with the local vulnerability database. Contacts nothing;
    run "sussus db sync" first for today's data, or --install to have both done every day.
    """
    if install is not None:
        _install_watch(install, apply, source, db_path, data_dir)
        return
    if file is None:
        _fail("give the engagement file, or --install HH:MM")
    loaded = _load(file)
    store_path = store_path_for(data_dir, loaded.engagement.info.id)
    try:
        result = watch_engagement(loaded, store_path, db_path, _utc_now())
    except WatchError as exc:
        _fail(str(exc))
    if as_json:
        typer.echo(json.dumps(watch_text.to_dict(result), indent=2, ensure_ascii=False))
    else:
        typer.echo(watch_text.render(result, everything=everything), nl=False)
    if result.unwritten:
        raise typer.Exit(EXIT_INCOMPLETE)


# -- triage -------------------------------------------------------------------
#
# A decision belongs to the engagement, not to a scan: it is keyed by finding
# id, which is stable for the same weakness on the same service, so it carries
# over to the next scan. Nothing is deleted. Reports move a suppressed finding
# into its own section, with the reason, and still count it on the cover.

TriageIdArg = Annotated[
    str, typer.Argument(metavar="FINDING_ID", help="Finding id (see the report or a scan).")
]
ReasonOption = Annotated[str, typer.Option("--reason", help="Why. Goes into the report.")]
UntilOption = Annotated[
    str | None,
    typer.Option("--until", metavar="YYYY-MM-DD", help="Last day it holds (default: no end)."),
]
OperatorOption = Annotated[
    str | None, typer.Option("--operator", help="Who decided (default: the account running this).")
]
AuditDirOption = Annotated[Path, typer.Option("--audit-dir", help="Directory for audit logs.")]


def _triage_store(file: Path, data_dir: Path) -> tuple[LoadedEngagement, EngagementStore]:
    loaded = _load(file)
    return loaded, _open_store(loaded, data_dir)


def _audit_triage(audit_dir: Path, engagement_id: str, event: str, data: dict[str, Any]) -> None:
    """Record the decision in the hash-chained log, and print the new head.

    The head moves, so a head stored after the last scan no longer verifies:
    the operator needs this one.
    """
    path = audit_path_for(audit_dir, engagement_id)
    try:
        with AuditLog(path) as audit:
            audit.write(event, data, durable=True)
            records, digest = audit.head
    except (AuditError, OSError) as exc:
        _fail(f"cannot write audit log: {exc}")
    typer.echo(f"Audit log  : {path}")
    typer.echo(f"Audit head : {records} record(s), last hash {digest}")
    typer.echo(f"             {_HEAD_ADVICE}")
    typer.echo(
        f"             Check it later with: sussus audit verify {_shell_argument(path)} "
        f"--expect-records {records} --expect-hash {digest}"
    )


def _until_or_fail(until: str | None, today: date) -> str | None:
    if until is None:
        return None
    try:
        parsed = date.fromisoformat(until)
    except ValueError:
        _fail("--until must be a date, as YYYY-MM-DD")
    if parsed < today:
        _fail(f"--until {until} is in the past: such a decision would change nothing")
    return parsed.isoformat()


def _decide(
    file: Path,
    finding_id: str,
    state: TriageState,
    reason: str,
    until: str | None,
    operator: str | None,
    data_dir: Path,
    audit_dir: Path,
) -> None:
    if len(reason.strip()) < 3:
        _fail("--reason must say why; a report shows it to the client")
    now = _utc_now()
    expiry = _until_or_fail(until, now.date())
    loaded, store = _triage_store(file, data_dir)
    try:
        if not store.first_seen([finding_id]) and not store.watch_found(finding_id):
            eid = loaded.engagement.info.id
            _fail(f"no finding {finding_id!r} in the scans of engagement {eid}")
        record = TriageRecord(
            finding_id=finding_id,
            state=state,
            reason=reason.strip(),
            until=expiry,
            operator=operator or _os_user(),
            decided_at=now.isoformat(),
            sites=store.finding_sites(finding_id),
        )
        store.set_triage(record)
    except sqlite3.Error as exc:
        _fail(f"cannot store the decision: {exc}")
    finally:
        store.close()
    _audit_triage(
        audit_dir,
        loaded.engagement.info.id,
        "triage",
        {
            "engagement": loaded.engagement.info.id,
            "finding_id": finding_id,
            "state": state,
            "reason": record.reason,
            "until": record.until,
            "operator": record.operator,
            "os_user": _os_user(),
        }
        | ({"sites": list(record.sites)} if record.sites else {}),
    )
    end = "no end date" if record.until is None else f"through {record.until}"
    typer.echo(f"{finding_id}: {state} ({end}). Reports list it as suppressed, with the reason.")
    if record.sites:
        typer.echo(f"It holds for: {_names(record.sites)}. At another name it is open again.")


@triage_app.command("accept")
def triage_accept(
    file: EngagementArg,
    finding_id: TriageIdArg,
    reason: ReasonOption,
    until: UntilOption = None,
    operator: OperatorOption = None,
    data_dir: DataDirOption = Path("engagements"),
    audit_dir: AuditDirOption = Path("audit"),
) -> None:
    """Accepted risk: the weakness is real and the owner chose to live with it."""
    _decide(file, finding_id, "accepted_risk", reason, until, operator, data_dir, audit_dir)


@triage_app.command("false-positive")
def triage_false_positive(
    file: EngagementArg,
    finding_id: TriageIdArg,
    reason: ReasonOption,
    until: UntilOption = None,
    operator: OperatorOption = None,
    data_dir: DataDirOption = Path("engagements"),
    audit_dir: AuditDirOption = Path("audit"),
) -> None:
    """False positive: the finding is wrong. Say what was checked and how."""
    _decide(file, finding_id, "false_positive", reason, until, operator, data_dir, audit_dir)


@triage_app.command("clear")
def triage_clear(
    file: EngagementArg,
    finding_id: TriageIdArg,
    data_dir: DataDirOption = Path("engagements"),
    audit_dir: AuditDirOption = Path("audit"),
) -> None:
    """Undo a decision: the finding counts as open again."""
    loaded, store = _triage_store(file, data_dir)
    try:
        if not store.clear_triage(finding_id):
            _fail(f"no decision stored for finding {finding_id!r}")
    except sqlite3.Error as exc:
        _fail(f"cannot clear the decision: {exc}")
    finally:
        store.close()
    _audit_triage(
        audit_dir,
        loaded.engagement.info.id,
        "triage_cleared",
        {
            "engagement": loaded.engagement.info.id,
            "finding_id": finding_id,
            "os_user": _os_user(),
        },
    )
    typer.echo(f"{finding_id}: decision removed; it counts as open again.")


@triage_app.command("list")
def triage_list(
    file: EngagementArg,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
    data_dir: DataDirOption = Path("engagements"),
) -> None:
    """Show every decision in this engagement, and whether it still holds."""
    _, store = _triage_store(file, data_dir)
    try:
        records = store.triage()
        targets = store.finding_targets(records)
    except sqlite3.Error as exc:
        _fail(f"cannot read the decisions: {exc}")
    finally:
        store.close()
    today = _utc_now().date()
    rows = [
        {
            "finding_id": r.finding_id,
            "state": r.state,
            "reason": r.reason,
            "until": r.until,
            "active": r.active(today),
            "operator": r.operator,
            "decided_at": r.decided_at,
            "sites": list(r.sites),
            "target": _triage_target(targets.get(r.finding_id)),
        }
        for r in sorted(records.values(), key=lambda r: (r.decided_at, r.finding_id))
    ]
    if as_json:
        typer.echo(json.dumps(rows, indent=2, ensure_ascii=False))
        return
    if not rows:
        typer.echo("No decisions recorded.")
        return
    for row in rows:
        end = "no end date" if row["until"] is None else f"through {row['until']}"
        if not row["active"]:
            end += " (expired: it counts as open again)"
        typer.echo(f"{row['finding_id']}  {row['state']}  {end}")
        typer.echo(f"    {row['target']}  decided by {row['operator']} on {row['decided_at']}")
        if sites := records[str(row["finding_id"])].sites:
            typer.echo(f"    holds for: {_names(sites)}")
        typer.echo(f"    {row['reason']}")


def _names(sites: Iterable[str]) -> str:
    return ", ".join(site or "by address" for site in sites)


def _triage_target(target: tuple[str, int | None, str] | None) -> str:
    if target is None:
        return "no scan in this store holds that finding any more"
    host, port, plugin_id = target
    return f"{host}{'' if port is None else f':{port}'} {plugin_id}"


# -- verdict ------------------------------------------------------------------
#
# Sussus suggests a level per host from the scan's findings and coverage
# (findings/verdict.py); the operator may set another for that scan. Reports
# show both, with who set it and why. The decision is written to the audit log.

LEVEL_NAMES: dict[str, Level] = {
    "likely": "likely_vulnerable",
    "somewhat": "somewhat_vulnerable",
    "unlikely": "likely_not_vulnerable",
}
_LEVEL_TEXT: dict[Level, str] = {
    "likely_vulnerable": "most likely vulnerable",
    "somewhat_vulnerable": "somewhat vulnerable",
    "likely_not_vulnerable": "most likely not vulnerable",
}
ScanIdOption = Annotated[
    str | None, typer.Option("--scan", metavar="SCAN_ID", help="Scan (default: latest).")
]
HostArg = Annotated[str, typer.Argument(metavar="HOST", help="Host address as the scan lists it.")]


def _verdict_scan(
    file: Path, scan_id: str | None, data_dir: Path
) -> tuple[LoadedEngagement, EngagementStore, str]:
    loaded, store = _triage_store(file, data_dir)
    try:
        chosen = _scan_or_fail(store, loaded.engagement.info.id, scan_id)
    except BaseException:
        store.close()
        raise
    return loaded, store, chosen


@verdict_app.command("list")
def verdict_list(
    file: EngagementArg,
    scan_id: ScanIdOption = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
    data_dir: DataDirOption = Path("engagements"),
) -> None:
    """Show each host's suggested level, and the operator's where one is set."""
    _, store, chosen = _verdict_scan(file, scan_id, data_dir)
    try:
        rows = host_verdicts(store, chosen, _utc_now().date())
    except sqlite3.Error as exc:
        _fail(f"cannot read the scan: {exc}")
    finally:
        store.close()
    if as_json:
        data = {"scan": chosen, "hosts": [{"host": v.host.address} | v.record() for v in rows]}
        typer.echo(json.dumps(data, indent=2, ensure_ascii=False))
        return
    if not rows:
        typer.echo(f"Scan {chosen} has no hosts.")
        return
    typer.echo(f"Scan {chosen}")
    for row in rows:
        typer.echo(f"{row.host.address}  {_LEVEL_TEXT[row.level]}")
        suggested = _LEVEL_TEXT[row.suggested.level]
        for reason in row.suggested.reasons:
            examples = f": {'; '.join(reason.examples)}" if reason.examples else ""
            typer.echo(f"    {reason.key} x{reason.count}{examples}")
        if row.override is not None:
            o = row.override
            typer.echo(f"    set by {o.operator} on {o.decided_at} (suggested: {suggested})")
            typer.echo(f"    {o.reason}")


@verdict_app.command("set")
def verdict_set(
    file: EngagementArg,
    host: HostArg,
    level: Annotated[
        str, typer.Argument(metavar="LEVEL", help="likely, somewhat or unlikely (vulnerable).")
    ],
    reason: ReasonOption,
    scan_id: ScanIdOption = None,
    operator: OperatorOption = None,
    data_dir: DataDirOption = Path("engagements"),
    audit_dir: AuditDirOption = Path("audit"),
) -> None:
    """Set the level of one host in a scan, in place of the suggested one."""
    stored = LEVEL_NAMES.get(level)
    if stored is None:
        _fail(f"LEVEL must be one of: {', '.join(LEVEL_NAMES)}")
    if len(reason.strip()) < 3:
        _fail("--reason must say why; a report shows it to the client")
    loaded, store, chosen = _verdict_scan(file, scan_id, data_dir)
    try:
        if host not in {h.address for h in store.hosts(chosen)}:
            _fail(f"scan {chosen} has no host {host!r}")
        record = VerdictRecord(
            scan_id=chosen,
            host=host,
            level=stored,
            reason=reason.strip(),
            operator=operator or _os_user(),
            decided_at=_utc_now().isoformat(),
        )
        store.set_verdict(record)
    except sqlite3.Error as exc:
        _fail(f"cannot store the level: {exc}")
    finally:
        store.close()
    _audit_triage(
        audit_dir,
        loaded.engagement.info.id,
        "host_verdict",
        {
            "engagement": loaded.engagement.info.id,
            "scan_id": chosen,
            "host": host,
            "level": record.level,
            "reason": record.reason,
            "operator": record.operator,
            "os_user": _os_user(),
        },
    )
    typer.echo(f"{host} in scan {chosen}: {_LEVEL_TEXT[stored]}. Reports show it with the reason.")


@verdict_app.command("clear")
def verdict_clear(
    file: EngagementArg,
    host: HostArg,
    scan_id: ScanIdOption = None,
    data_dir: DataDirOption = Path("engagements"),
    audit_dir: AuditDirOption = Path("audit"),
) -> None:
    """Remove the operator's level for one host: the suggested one holds again."""
    loaded, store, chosen = _verdict_scan(file, scan_id, data_dir)
    try:
        if not store.clear_verdict(chosen, host):
            _fail(f"no level was set for {host!r} in scan {chosen}")
    except sqlite3.Error as exc:
        _fail(f"cannot remove the level: {exc}")
    finally:
        store.close()
    _audit_triage(
        audit_dir,
        loaded.engagement.info.id,
        "host_verdict_cleared",
        {
            "engagement": loaded.engagement.info.id,
            "scan_id": chosen,
            "host": host,
            "os_user": _os_user(),
        },
    )
    typer.echo(f"{host} in scan {chosen}: the suggested level holds again.")


# -- schedules (docs/scheduled-scans.md) -------------------------------------------

schedule_app = typer.Typer(no_args_is_help=True, help="Scheduled scans of an engagement.")
app.add_typer(schedule_app, name="schedule")
ScheduleNameArg = Annotated[
    str, typer.Argument(metavar="NAME", help="Schedule name (a-z, 0-9, '-', '_').")
]


def _schedule_path(file: Path, name: str, data_dir: Path) -> Path:
    loaded = _load(file)
    try:
        return schedule_model.schedule_path(data_dir, loaded.engagement.info.id, name)
    except ScheduleError as exc:
        _fail(str(exc))


@schedule_app.command("add")
def schedule_add(
    file: EngagementArg,
    name: ScheduleNameArg,
    every: Annotated[
        str, typer.Option("--every", help="'daily HH:MM' or days: 'mon,thu HH:MM' (local time).")
    ],
    hours: Annotated[
        str,
        typer.Option("--hours", help="Local hours a run may be in progress: 'HH:MM-HH:MM'."),
    ],
    profile_id: Annotated[str, typer.Option("--profile", help="Scan profile.")] = DEFAULT_PROFILE,
    ports: Annotated[str | None, typer.Option("--ports", help="Override the profile's ports.")] = (
        None
    ),
    expires: Annotated[
        str | None,
        typer.Option("--expires", metavar="YYYY-MM-DD", help="End sooner than the 90-day limit."),
    ] = None,
    min_severity: Annotated[
        str, typer.Option("--min-severity", help="Notify on new findings from this severity.")
    ] = "medium",
    no_toast: Annotated[
        bool, typer.Option("--no-toast", help="Notices file and web UI only, no desktop toast.")
    ] = False,
    ssh_credentials: Annotated[
        Path | None,
        typer.Option(
            "--ssh-credentials", help="Credentials file: key files without a passphrase only."
        ),
    ] = None,
    engine: Annotated[str, typer.Option("--engine", help="auto, nmap or connect.")] = "auto",
    operator: Annotated[
        str | None, typer.Option("--operator", help="Operator name for the audit log.")
    ] = None,
    data_dir: DataDirOption = Path("engagements"),
    audit_dir: Annotated[Path, typer.Option("--audit-dir", help="Audit logs.")] = Path("audit"),
    db_path: Annotated[Path, typer.Option("--db", help="Local vulnerability database.")] = (
        DEFAULT_VULNDB
    ),
    profiles_dir: ProfilesDirOption = DEFAULT_PROFILES_DIR,
) -> None:
    """Confirm a recurring, unattended scan (typed twice). Sends nothing."""
    if not sys.stdin.isatty():
        _fail("a schedule is confirmed by typing at a terminal; no terminal is attached")
    if engine not in ("auto", "nmap", "connect"):
        _fail("--engine must be auto, nmap or connect")
    try:
        severity = Severity(min_severity.lower())
    except ValueError:
        _fail(f"--min-severity {min_severity!r}: one of {', '.join(s.value for s in Severity)}")
    wanted = None
    if expires is not None:
        try:
            wanted = datetime.fromisoformat(expires).astimezone()
        except ValueError:
            _fail(f"--expires {expires!r}: give a date as YYYY-MM-DD")
    setup = ScheduleSetup(
        engagement_file=file,
        profile_id=profile_id,
        profiles_dir=profiles_dir,
        ports=ports,
        engine=engine,
        ssh_credentials=ssh_credentials,
        data_dir=data_dir,
        audit_dir=audit_dir,
        db=db_path,
        every=every,
        hours=hours,
        expires=wanted,
        min_severity=severity,
        toast=not no_toast,
    )
    os_user = _os_user()
    identity = {"os_user": os_user, "operator": (operator or "").strip() or os_user}
    try:
        path, schedule = add_schedule(
            setup,
            name,
            identity=identity,
            prompt=lambda text: str(typer.prompt(text, prompt_suffix="")),
        )
    except (ScheduleError, EngagementError, AuditError) as exc:
        _fail(str(exc))
    typer.echo(f"Schedule   : {path}")
    typer.echo(f"Runs       : {schedule.every}, within {schedule.hours} (local time)")
    typer.echo(f"Expires    : {schedule.expires.isoformat(timespec='minutes')}")
    typer.echo(f"Next       : sussus schedule install {_shell_argument(file)} {name}")


@schedule_app.command("list")
def schedule_list(file: EngagementArg, data_dir: DataDirOption = Path("engagements")) -> None:
    """The engagement's schedules and their last runs."""
    loaded = _load(file)
    found = schedule_model.all_schedules(data_dir, loaded.engagement.info.id)
    if not found:
        typer.echo("no schedules")
    for path, item in found:
        if isinstance(item, str):
            typer.echo(f"{path.stem:<20} unreadable: {item}")
            continue
        last = schedule_model.last_run(path)
        typer.echo(
            f"{item.name:<20} {item.every:<18} {item.hours:<12} expires "
            f"{item.expires.date().isoformat()}  last run "
            f"{'never' if last is None else last.isoformat(timespec='minutes')}"
        )


@schedule_app.command("show")
def schedule_show(
    file: EngagementArg, name: ScheduleNameArg, data_dir: DataDirOption = Path("engagements")
) -> None:
    """Print a schedule file."""
    path = _schedule_path(file, name, data_dir)
    try:
        typer.echo(yaml.safe_dump(schedule_model.load(path).record(), sort_keys=False))
    except ScheduleError as exc:
        _fail(str(exc))


@schedule_app.command("remove")
def schedule_remove(
    file: EngagementArg, name: ScheduleNameArg, data_dir: DataDirOption = Path("engagements")
) -> None:
    """Delete a schedule (audited). Remove its Windows task as well (schtasks /Delete)."""
    path = _schedule_path(file, name, data_dir)
    try:
        schedule = remove_schedule(path, {"os_user": _os_user()})
    except (ScheduleError, AuditError, OSError) as exc:
        _fail(str(exc))
    typer.echo(f"removed {schedule.name}; delete its task too: schtasks.exe /Delete /TN "
               f"\"{_task_name(schedule)}\"")  # fmt: skip


def _task_name(schedule: Schedule) -> str:
    return f"Sussus\\{schedule.engagement_id}-{schedule.name}"


@schedule_app.command("run")
def schedule_run(
    schedule_file: Annotated[
        Path, typer.Argument(help="The schedule file (what the scheduled task passes).")
    ],
) -> None:
    """One unattended run: what Windows Task Scheduler (or a systemd timer) starts."""
    os_user = _os_user()
    try:
        result = run_schedule(
            schedule_file.resolve(),
            identity={"os_user": os_user, "operator": os_user},
            notify=desktop_notice,
        )
    except ScheduleError as exc:
        _fail(str(exc))
    item = result.notice
    typer.echo(f"Schedule   : {item.schedule} ({item.engagement_id})")
    if result.refused:
        typer.echo(f"Refused    : {result.refused}")
    if item.scan_id:
        typer.echo(f"Scan id    : {item.scan_id} ({item.status})")
    typer.echo(f"Notice     : {item.headline()}")
    if result.shown is False and on_wsl():
        typer.echo("the desktop notice could not be shown", err=True)
    if item.report:
        typer.echo(f"Report     : {item.report}")
    if item.audit_head:
        typer.echo(f"Audit head : {item.audit_head[0]} record(s), last hash {item.audit_head[1]}")
    if result.refused or item.status not in ("completed", ""):
        raise typer.Exit(EXIT_INCOMPLETE)


@schedule_app.command("install")
def schedule_install(
    file: EngagementArg,
    name: ScheduleNameArg,
    apply: Annotated[
        bool, typer.Option("--apply", help="Create the task with schtasks.exe now.")
    ] = False,
    data_dir: DataDirOption = Path("engagements"),
) -> None:
    """Print (or with --apply, create) the Windows Task Scheduler task that runs it."""
    path = _schedule_path(file, name, data_dir)
    try:
        schedule = schedule_model.load(path)
    except ScheduleError as exc:
        _fail(str(exc))
    cadence = schedule.cadence
    run = ["schedule", "run", str(path.resolve())]
    _install_task(_task_name(schedule), cadence.days, f"{cadence.at:%H:%M}", run, apply)


def _install_watch(
    at: str, apply: bool, source: list[str] | None, db_path: Path, data_dir: Path
) -> None:
    names = _sources_or_fail(source) if source else []
    if not data_dir.is_dir():
        _fail(
            f"there is no folder {data_dir.resolve()}: give the one the scans are in (--data-dir)"
        )
    run = ["db", "sync", "--watch", "--quiet", "--db", str(db_path.resolve())]
    run += ["--data-dir", str(data_dir.resolve())]
    run += [part for name in names for part in ("--source", name)]
    _install_task("Sussus\\watch", (), at, run, apply)
    typer.echo(
        "Each day it fetches what has changed. NVD, the CVE List, KEV, EPSS, end of life and "
        "JavaScript are about 10 MB a day. Microsoft changes older documents too: 177 MB in one "
        "week. The Linux distributions publish whole files, up to 310 MB on a day when all of "
        "them have changed. --source limits it."
    )


def _install_task(
    name: str, days: Sequence[str], at: str, arguments: list[str], apply: bool
) -> None:
    """Print, or with ``apply`` create, the task that runs ``sussus`` with ``arguments``."""
    program = Path(sys.argv[0]).resolve()
    if program.name != "sussus":
        found = shutil.which("sussus")
        program = Path(found).resolve() if found else program
    run = [str(program), *arguments]
    distro = os.environ.get("WSL_DISTRO_NAME", "")
    command = ["wsl.exe", *(["-d", distro] if distro else []), "--", *run] if on_wsl() else run
    try:
        task = task_arguments(name, days, at, command)
    except ValueError as exc:
        _fail(f"cannot build the task: {exc}")

    typer.echo(windows_line(["schtasks.exe", *task]))
    if len(task[-1]) > 260:
        # Microsoft documents 262 for the path in /TR and nothing for the arguments.
        typer.echo("The command is over 260 characters: Windows may refuse it. Use shorter paths.")
    typer.echo(
        "Then, in Task Scheduler, tick 'Wake the computer to run this task' and 'Run task as "
        "soon as possible after a scheduled start is missed' (not set by this command, and "
        "probably cleared when it replaces a task)."
    )
    if not on_wsl():
        typer.echo(f"Not on WSL: run from a systemd timer or cron instead: {shell_line(run)}")
        if any("%" in word for word in run):
            typer.echo("Write each % as \\% in a crontab, and as %% in a systemd unit.")
    if apply:
        ok, output = register_task(task)
        typer.echo(output)
        if not ok:
            _fail("the task was not created")


@app.command()
def notices(
    file: EngagementArg,
    last: Annotated[int, typer.Option("--last", help="How many to show.")] = 10,
    data_dir: DataDirOption = Path("engagements"),
) -> None:
    """The notices scheduled runs and "sussus watch" left (newest last), on this machine only."""
    loaded = _load(file)
    engagement_id = loaded.engagement.info.id
    try:
        compared = last_compared(data_dir / engagement_id / "engagement.sqlite")
        items = schedule_notice.read(schedule_notice.notices_path(data_dir, engagement_id))
    except (OSError, WatchError) as exc:
        _fail(str(exc))
    if compared is None:
        typer.echo("the scans have never been compared with newer data (sussus watch)")
    else:
        typer.echo(f"scans last compared with newer data: {compared.date().isoformat()}")
    if not items:
        typer.echo("no notices")
    for item in items[-last:]:
        typer.echo(f"{item.get('at')}  {item.get('schedule')}  {item.get('headline')}")
        for finding in item.get("new_findings") or []:
            typer.echo(f"    new {finding.get('severity')}: {finding.get('where')} "
                       f"{finding.get('title')}")  # fmt: skip
        for finding in item.get("worse_findings") or []:
            why = "exploited now" if finding.get("exploited") else "new vulnerabilities"
            typer.echo(f"    {why}: {finding.get('where')} {finding.get('title')}"
                       f" ({', '.join(finding.get('cves') or [])})")  # fmt: skip
        for row in item.get("after_scan") or []:
            places = " ".join(row.get("places") or [])
            if more := row.get("more_places"):
                places += f" and {more} more"
            notes = [row.get("fix"), f"seen {row.get('seen')}", *(row.get("doubts") or [])]
            typer.echo(f"    {row.get('step')}: {row.get('name')} {places}  {row.get('what')}")
            typer.echo("        " + "; ".join(str(note) for note in notes if note))
        for service in item.get("new_services") or []:
            typer.echo(f"    new open port: {service}")
        for host in item.get("new_hosts") or []:
            typer.echo(f"    new host: {host}")
        for problem in item.get("problems") or []:
            typer.echo(f"    {problem}")
        if item.get("previous_at"):
            typer.echo(f"    compared with the run of {item['previous_at']}")
        if item.get("report"):
            typer.echo(f"    report: {item['report']}")
