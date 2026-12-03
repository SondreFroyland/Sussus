"""Command line interface."""

from __future__ import annotations

import asyncio
import io
import json
import os
import signal
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from sussus import __version__
from sussus.audit.log import AuditError, AuditLog, verify_audit_log
from sussus.discovery.base import Scanner
from sussus.discovery.connect_scanner import (
    ConnectScanner,
    port_connect_timeout,
    port_scan_limiter,
)
from sussus.discovery.models import Host, Service
from sussus.discovery.nmap_scanner import NmapScanner
from sussus.discovery.nmap_xml import parse_script_output
from sussus.engagement.confirm import AuthorizationNotConfirmedError, confirm_authorization
from sussus.engagement.models import EngagementError, LoadedEngagement, load_engagement
from sussus.findings.models import CheckRun, Finding, Severity
from sussus.findings.priority import priority, sort_key
from sussus.logging import configure_logging
from sussus.matching.eol import PLUGIN_ID as EOL_PLUGIN_ID
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.matching.matcher import component_findings, findings_for_host
from sussus.net.backend import LiveBackend
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.net.local import local_addresses
from sussus.net.nmap import NmapOptionError, build_command, find_nmap
from sussus.net.sync_client import SyncClient
from sussus.plugins.api import Component, Plugin, ProbeContext
from sussus.plugins.context import LiveProbeContext, NseRunner, RecordingContext
from sussus.plugins.engine import CheckEngine
from sussus.plugins.loader import PluginError, load_plugins
from sussus.plugins.replay import transcript
from sussus.ratelimit.limiter import RateLimiter
from sussus.report.diff import ScanSnapshot, diff_scans, diff_to_dict, render_diff_text
from sussus.report.exports import report_to_dict, to_csv
from sussus.report.html import render_html
from sussus.report.model import LANGUAGES, ReportData, build_report
from sussus.scan.plan import PlanError, PortSpec, ScanPlan, build_plan, parse_ports
from sussus.scan.runner import ScanRunner, ScanSummary
from sussus.scope.addresses import IPAddress, classify_network
from sussus.scope.guard import ScopeDecision, ScopeGuard
from sussus.scope.targets import HostnameTarget
from sussus.store.db import EngagementStore
from sussus.vulndb.db import VulnDb
from sussus.vulndb.sync import SOURCE_ORDER, SyncFailure, default_sources, run_sync, stale_sources

DEFAULT_VULNDB = Path("vulndb") / "vulndb.sqlite"

EXIT_INVALID = 2
EXIT_SYNC = 4  # at least one data source could not be synced
EXIT_INCOMPLETE = 5  # the scan was stopped or paused; it can be resumed

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Sussus: vulnerability scanner for AUTHORISED security testing only.",
)
scope_app = typer.Typer(no_args_is_help=True, help="Inspect and validate engagement files.")
db_app = typer.Typer(no_args_is_help=True, help="Local vulnerability database.")
plugins_app = typer.Typer(no_args_is_help=True, help="Check plugins.")
audit_app = typer.Typer(no_args_is_help=True, help="Audit log tools.")
app.add_typer(scope_app, name="scope")
app.add_typer(db_app, name="db")
app.add_typer(plugins_app, name="plugins")
app.add_typer(audit_app, name="audit")

EngagementArg = Annotated[Path, typer.Argument(help="Path to engagement.yaml", show_default=False)]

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
    return f"uid:{os.getuid()}"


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
    return lines


@scope_app.command("validate")
def scope_validate(file: EngagementArg) -> None:
    """Validate an engagement file and show how its scope is interpreted."""
    loaded = _load(file)
    for line in _describe_scope(loaded):
        typer.echo(line)
    typer.echo("OK: engagement file is valid.")


def _print_plan(plan: ScanPlan) -> None:
    typer.echo("")
    typer.echo("DRY RUN: nothing below has been sent. No packets, no DNS lookups.")
    typer.echo(f"Engine     : {plan.engine}")
    typer.echo("Stages     :")
    for number, stage in enumerate(plan.stages, start=1):
        typer.echo(f"  {number}. {stage}")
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
    ports: Annotated[
        str, typer.Option("--ports", help="'top-N' or a list such as 22,80,443,8000-8100.")
    ] = "top-1000",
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
        typer.Option("--record-dir", help="Save a replayable transcript of every check run."),
    ] = None,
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
) -> None:
    """Find live hosts, open ports and services in scope. Sends nothing with --dry-run."""
    loaded = _load(file)
    if engine not in ("auto", "nmap", "connect"):
        _fail("--engine must be auto, nmap or connect")
    eng = loaded.engagement
    try:
        own_addresses = local_addresses()
    except OSError as exc:
        # Without them the "never scan the scanner itself" rule cannot be
        # applied, so the plan is refused instead of being built without it.
        _fail(f"cannot list this machine's network addresses: {exc}")
    try:
        port_spec = parse_ports(ports)
        guard = ScopeGuard(eng, loaded.sha256, own_addresses=own_addresses)
        plan = build_plan(
            guard,
            loaded.sha256,
            port_spec,
            now_state=eng.info.window.state(datetime.now(UTC)),
        )
    except PlanError as exc:
        _fail(str(exc))

    os_user = _os_user()
    audit_path = audit_dir / f"{eng.info.id}.jsonl"
    if not dry_run:
        plugin_files: list[tuple[str, str]] = []
        plugins = (
            None
            if no_checks
            else _load_plugins_or_fail(plugin_dir or [], trust_plugin_code, plugin_files)
        )
        _live_scan(
            loaded,
            plan,
            port_spec,
            own_addresses,
            identity={"os_user": os_user, "operator": (operator or "").strip() or os_user},
            confirmation=confirm_authorization,
            audit_path=audit_path,
            store_path=data_dir / eng.info.id / "engagement.sqlite",
            engine=engine,
            skip_discovery=skip_discovery,
            resume=resume,
            plugins=plugins,
            plugin_files=plugin_files,
            record_dir=record_dir,
            accept_scope_change=accept_scope_change,
            vulndb_path=db_path,
        )
        return
    # Everything the operator is shown goes into the record, so the plan can be
    # reconstructed from the log alone: the engine and the scanner's own
    # addresses depend on this machine, not on the engagement file.
    record = {
        "os_user": os_user,
        "operator": (operator or "").strip() or os_user,
        "engagement_id": eng.info.id,
        "engagement_sha256": loaded.sha256,
        "engagement_file": str(loaded.path),
        "ports": port_spec.raw,
        "engine": plan.engine,
        "window_state": plan.window_state,
        "targets": [t.address for t in plan.targets],
        "skipped": [{"address": s.address, "reason": s.reason} for s in plan.skipped],
        "deferred": [d.entry for d in plan.deferred],
        "sussus_version": __version__,
    }
    try:
        with AuditLog(audit_path) as audit:
            audit.write("dry_run", record, durable=True)
            head_records, head_hash = audit.head
    except (AuditError, OSError) as exc:
        _fail(f"cannot write audit log: {exc}")

    audit_lines = [
        f"Audit log  : {audit_path}",
        f"Audit head : {head_records} record(s), last hash {head_hash}",
        f"             {_HEAD_ADVICE}",
        f"             Check it later with: sussus audit verify {_shell_argument(audit_path)} "
        f"--expect-records {head_records} --expect-hash {head_hash}",
    ]
    if as_json:
        typer.echo(json.dumps(plan.to_dict(), indent=2))
        # stdout carries only the plan so it stays machine-readable.
        for line in audit_lines:
            typer.echo(line, err=True)
        return
    for line in _describe_scope(loaded):
        typer.echo(line)
    _print_plan(plan)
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


def _report_findings(
    summary: ScanSummary, scan_id: str, store_path: Path, vulndb_path: Path
) -> None:
    """Add version-based findings from the local database (no network) and list them all."""
    now = datetime.now(UTC)
    stale: list[str] = []
    try:
        store = EngagementStore(store_path)
        try:
            store.update_scan_info(scan_id, engine=summary.engine, notes=summary.notes[:200])
            if vulndb_path.is_file():
                with VulnDb(vulndb_path, read_only=True) as db:
                    stale = stale_sources(db, now)
                    states = db.all_sync_states()
                    matched = [f for h in summary.hosts for f in findings_for_host(db, h, now)]
                store.save_findings(scan_id, matched)
                # Matching ran on every service found: absent matches are "not affected".
                store.save_check_runs(
                    scan_id,
                    [
                        CheckRun(
                            host=h.address, port=s.port, proto=s.proto, plugin_id=i, status="ran"
                        )
                        for h in summary.hosts
                        for s in h.services
                        for i in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID)
                    ],
                )
                store.update_scan_info(
                    scan_id,
                    vulndb=[
                        {"source": s.source, "last_success": s.last_success, "records": s.records}
                        for s in states
                    ],
                    vulndb_stale=stale,
                )
            else:
                store.update_scan_info(scan_id, vulndb=None, vulndb_stale=[])
                typer.echo(f"Note       : no vulnerability database at {vulndb_path}; CVE and")
                typer.echo("             end-of-life findings skipped. Run: sussus db sync")
            found = store.findings(scan_id)
        finally:
            store.close()
    except (sqlite3.Error, OSError, ValueError) as exc:
        typer.echo(f"Findings   : could not be computed: {exc}")
        return
    severities = [f.severity.value for f in found]
    counts = {s.value: severities.count(s.value) for s in Severity}
    typer.echo(
        f"Findings   : {len(found)} ("
        + ", ".join(f"{counts[s.value]} {s.value}" for s in Severity if counts[s.value])
        + ")"
    )
    if stale:
        typer.echo(f"WARNING    : vulnerability data is stale or missing: {', '.join(stale)}")
    for finding in sorted(found, key=sort_key)[:15]:
        score = priority(finding)
        marks = " KEV" if finding.kev else ""
        marks += f" EPSS {finding.epss:.2f}" if finding.epss is not None else ""
        typer.echo(
            f"  {'  n/a' if score is None else f'{score:5.1f}'} {finding.severity.value:<8} "
            f"{finding.confidence.value:<9} {finding.host}:{finding.port} "
            f"{finding.title[:70]}{marks}"
        )
    if len(found) > 15:
        typer.echo(f"  ... and {len(found) - 15} more (stored with the scan)")


def _live_scan(
    loaded: LoadedEngagement,
    plan: ScanPlan,
    ports: PortSpec,
    own_addresses: frozenset[IPAddress],
    *,
    identity: dict[str, str],
    confirmation: str | None,
    audit_path: Path,
    store_path: Path,
    engine: str,
    skip_discovery: bool,
    plugins: list[Plugin] | None,
    plugin_files: list[tuple[str, str]],
    record_dir: Path | None,
    resume: str | None,
    accept_scope_change: bool,
    vulndb_path: Path,
) -> None:
    eng = loaded.engagement
    limits = eng.limits
    if plan.window_state != "open":
        _fail(f"the time window is '{plan.window_state}': nothing was sent")
    try:
        confirmed_by = confirm_authorization(
            eng,
            supplied=confirmation,
            prompt=(lambda text: str(typer.prompt(text, prompt_suffix="")))
            if sys.stdin.isatty()
            else None,
        )
    except AuthorizationNotConfirmedError as exc:
        _fail(str(exc))

    info = None if engine == "connect" else asyncio.run(find_nmap())
    if engine == "nmap" and info is None:
        _fail("--engine nmap was requested, but Nmap was not found on PATH")

    store = EngagementStore(store_path)
    if resume is None:
        scan_id = store.create_scan(
            engagement_id=eng.info.id,
            engagement_sha256=loaded.sha256,
            operator=identity["operator"],
            engine="nmap" if info else "connect",
        )
    else:
        previous = store.get_scan(resume)
        if previous is None or previous.engagement_id != eng.info.id:
            _fail(f"no scan {resume!r} for engagement {eng.info.id} in {store_path}")
        if previous.status == "completed":
            # Its findings and diff describe one moment; a later pass belongs in a new scan.
            _fail(f"scan {resume} is completed; start a new scan instead")
        if previous.engagement_sha256 != loaded.sha256 and not accept_scope_change:
            _fail(
                "the engagement file changed since this scan started; check the scope and "
                "pass --accept-scope-change to continue under the current file"
            )
        # Hosts finished before the stop were scanned with the original port list;
        # recording another would make diff treat unprobed ports as probed.
        started_with = store.scan_info(resume).get("ports")
        if started_with is not None and started_with != ports.raw:
            _fail(f"scan {resume} started with --ports {started_with}; resume it with the same")
        scan_id = resume
        store.set_scan_status(scan_id, "running")
        if previous.engagement_sha256 != loaded.sha256:
            store.update_scan_info(scan_id, scope_changed_on_resume=previous.engagement_sha256)
    # What the report needs to describe this scan without the engagement file
    # or the plugin directories at hand. On resume the current file wins: it is
    # the one enforced from here on.
    store.update_scan_info(
        scan_id,
        engagement_yaml=loaded.raw.decode("utf-8", "replace"),
        engagement_sha256=loaded.sha256,
        ports=ports.raw,
        sussus_version=__version__,
        checks_enabled=plugins is not None,
        checks=[{"id": p.meta.id, "name": p.meta.name} for p in plugins or ()],
    )

    have_vulndb = vulndb_path.is_file()

    async def run(audit: AuditLog) -> ScanSummary:
        def report(decision: ScopeDecision) -> None:
            # Allowed decisions show up as the action they permit; denials
            # would otherwise leave no trace.
            if not decision.allowed:
                audit.write("scope_denied", decision.as_audit())

        guard = ScopeGuard(eng, loaded.sha256, own_addresses=own_addresses, on_decision=report)
        backend = LiveBackend(guard)
        net = GuardedNet(
            guard,
            RateLimiter(
                global_rps=limits.global_rps,
                per_host_rps=limits.per_host_rps,
                per_host_concurrency=limits.per_host_concurrency,
            ),
            backend,
            audit,
            connect_timeout=limits.connect_timeout_s,
        )
        scanner: Scanner
        exclusions = [net_ for target in eng.scope.exclude_ip for net_ in target.networks()]
        if info is not None:
            scanner = NmapScanner(net, info, limits, exclusions)
        else:
            # Port scanning has its own budget and no circuit breaker: an
            # unanswered port is a result, not a failing host.
            scan_net = GuardedNet(
                guard,
                port_scan_limiter(limits),
                backend,
                audit,
                connect_timeout=port_connect_timeout(limits),
            )
            scanner = ConnectScanner(scan_net, limits, eng.user_agent)

        engine_: CheckEngine | None = None
        if plugins:
            http = GuardedHttpClient(
                net,
                eng.user_agent,
                connect_timeout=limits.connect_timeout_s,
                read_timeout=limits.read_timeout_s,
            )
            listed = eng.scope.include_hostnames
            nse: NseRunner | None = None
            if info is not None:
                nmap_info = info

                async def run_scripts(
                    address: str, port: int, scripts: tuple[str, ...], check: str
                ) -> dict[str, str]:
                    command = build_command(
                        nmap_info,
                        mode="scripts",
                        ports=parse_ports(str(port)),
                        ipv6=":" in address,
                        max_rate=max(1.0, limits.port_scan_pps / limits.max_hosts_parallel),
                        host_timeout_s=limits.host_timeout_s,
                        exclude_networks=exclusions,
                        scripts=scripts,
                        max_parallelism=limits.per_host_concurrency,
                    )
                    result = await net.run_nmap(
                        command,
                        [address],
                        run_timeout=limits.host_timeout_s + 60,
                        purpose=f"check {check}",
                    )
                    return parse_script_output(result.stdout, address, port)

                nse = run_scripts

            def context(host: Host, service: Service, plugin: Plugin) -> ProbeContext:
                name = next((h for h in host.hostnames if h in listed), None)
                live = LiveProbeContext(
                    net, http, host.address, service, plugin.meta.id, hostname=name, nse=nse
                )
                return live if record_dir is None else RecordingContext(live)

            def save(plugin: Plugin, ctx: ProbeContext) -> None:
                if record_dir is None or not isinstance(ctx, RecordingContext):
                    return
                record_dir.mkdir(parents=True, exist_ok=True)
                port = ctx.service.port
                safe = ctx.address.replace(":", "_")
                data = transcript(
                    plugin.meta.id, ctx.address, ctx.hostname, ctx.service, ctx.events
                )
                (record_dir / f"{plugin.meta.id}__{safe}_{port}.json").write_text(
                    json.dumps(data, indent=1), encoding="utf-8"
                )

            def components(host: Host, service: Service, part: Component) -> list[Finding]:
                # Local lookup only: the library and version never leave this machine.
                with VulnDb(vulndb_path, read_only=True) as vdb:
                    return component_findings(vdb, host, service, part, _utc_now())

            engine_ = CheckEngine(
                plugins,
                context,
                nmap_available=info is not None,
                clock=_utc_now,
                on_run=save,
                on_component=components if have_vulndb else None,
            )

        stop = asyncio.Event()
        loop = asyncio.get_running_loop()

        def on_interrupt(*_: object) -> None:
            if stop.is_set():
                raise KeyboardInterrupt  # second Ctrl+C: abort now
            loop.call_soon_threadsafe(stop.set)
            typer.echo("\nStopping cleanly (Ctrl+C again to abort)...", err=True)

        previous_handler = signal.signal(signal.SIGINT, on_interrupt)
        try:
            return await ScanRunner(
                scan_id=scan_id,
                guard=guard,
                net=net,
                scanner=scanner,
                store=store,
                audit=audit,
                plan=plan,
                ports=ports,
                stop=stop,
                skip_discovery=skip_discovery,
                on_host=_print_host,
                checks=None if engine_ is None else engine_.check_host,
            ).run(resume=resume is not None)
        finally:
            signal.signal(signal.SIGINT, previous_handler)

    for line in _describe_scope(loaded):
        typer.echo(line)
    typer.echo(f"Scan id    : {scan_id}\n")
    try:
        with AuditLog(audit_path) as audit:
            audit.write(
                "scan_authorized",
                {
                    **identity,
                    "confirmed_by": confirmed_by,
                    "scan_id": scan_id,
                    "engagement_id": eng.info.id,
                    "engagement_sha256": loaded.sha256,
                    "engagement_file": str(loaded.path),
                    "sussus_version": __version__,
                    # What ran besides the built-in checks, exactly as loaded.
                    "external_plugins": [{"file": f, "sha256": h} for f, h in plugin_files],
                },
                durable=True,
            )
            try:
                summary = asyncio.run(run(audit))
            finally:
                head_records, head_hash = audit.head
    except KeyboardInterrupt:
        store.set_scan_status(scan_id, "interrupted")
        _fail(f"aborted. Resume with: sussus scan ... --resume {scan_id}", EXIT_INCOMPLETE)
    except NmapOptionError as exc:
        _fail(f"cannot build a safe Nmap command from these limits: {exc}")
    except (AuditError, OSError) as exc:
        _fail(f"scan stopped: {exc}")
    finally:
        store.close()

    typer.echo("")
    typer.echo(f"Engine     : {summary.engine}")
    typer.echo(
        f"Result     : {summary.status}: {summary.targets} address(es) probed, "
        f"{summary.hosts_up} up, {len(summary.hosts)} scanned"
    )
    for note in summary.notes:
        typer.echo(f"Note       : {note}")
    _report_findings(summary, scan_id, store_path, vulndb_path)
    typer.echo(f"Audit log  : {audit_path}")
    typer.echo(f"Audit head : {head_records} record(s), last hash {head_hash}")
    typer.echo(f"             {_HEAD_ADVICE}")
    if summary.status != "completed":
        typer.echo(f"Resume with: sussus scan <engagement file> --resume {scan_id}")
        raise typer.Exit(EXIT_INCOMPLETE)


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
) -> None:
    """Download public vulnerability data into the local database.

    Whole datasets only: nothing about any scanned target is ever sent. The
    first run downloads about 1 GB.
    """
    names = source or list(SOURCE_ORDER)
    unknown = sorted(set(names) - set(SOURCE_ORDER))
    if unknown:
        _fail(f"unknown source(s): {', '.join(unknown)}. Choose from: {', '.join(SOURCE_ORDER)}")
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
    failed = [outcome.source for outcome in outcomes if isinstance(outcome, SyncFailure)]
    if failed:
        _fail(f"sync failed for: {', '.join(failed)} (their previous data is kept)", EXIT_SYNC)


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
    typer.echo("Notices  :")
    for name, adapter in default_sources(None).items():
        typer.echo(f"  {name}: {adapter.attribution}")


def _load_plugins_or_fail(
    extra: list[Path], trust_code: bool = False, files: list[tuple[str, str]] | None = None
) -> list[Plugin]:
    try:
        return load_plugins(extra, trust_code=trust_code, files=files)
    except PluginError as exc:
        _fail(f"plugin not loaded, nothing was scanned: {exc}")
    except (OSError, UnicodeDecodeError) as exc:
        _fail(f"cannot read plugins: {exc}")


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
        applies = ",".join(meta.applies_to.services + tuple(map(str, meta.applies_to.ports)))
        typer.echo(
            f"{meta.id:<34} {meta.category:<8} {meta.severity.value:<8} {score}  "
            f"{meta.name[:50]:<50} [{applies[:40]}]"
        )
    typer.echo(f"{len(plugins)} plugin(s) loaded and valid.")


DataDirOption = Annotated[
    Path, typer.Option("--data-dir", help="Directory for per-engagement scan data.")
]
_FORMATS = ("html", "json", "csv")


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


def _write_private(path: Path, data: bytes) -> None:
    """Reports hold customer data: owner-only on POSIX, like the engagement store."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(data)


@app.command()
def report(
    file: EngagementArg,
    scan_id: Annotated[
        str | None,
        typer.Option("--scan", metavar="SCAN_ID", help="Scan to report (default: latest)."),
    ] = None,
    formats: Annotated[
        str, typer.Option("--format", help="Comma-separated: html, json, csv.")
    ] = "html,json,csv",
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
    """Write HTML, JSON and CSV reports of a scan. Reads local data only; sends nothing."""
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
        comparison = None
        if baseline is not None:
            _scan_or_fail(store, eng.info.id, baseline)
            comparison = diff_scans(
                ScanSnapshot.from_store(store, baseline), ScanSnapshot.from_store(store, chosen)
            )
        data = build_report(
            store,
            chosen,
            lang=language,
            plugins=plugins,
            now=_utc_now(),
            engagement_file=loaded.raw,
            diff=comparison,
        )
    except (sqlite3.Error, ValueError) as exc:
        _fail(f"cannot read scan data: {exc}")
    finally:
        store.close()

    target = out_dir or Path("reports") / eng.info.id
    stem = f"{eng.info.id}-{chosen}-{language}"
    rendered = {
        "html": lambda: render_html(data).encode("utf-8"),
        "json": lambda: _json_report(data).encode("utf-8"),
        "csv": lambda: to_csv(data).encode("utf-8-sig"),  # the BOM makes Excel read UTF-8
    }
    try:
        for fmt in wanted:
            path = target / f"{stem}.{fmt}"
            _write_private(path, rendered[fmt]())
            typer.echo(f"Wrote {path}")
    except OSError as exc:
        _fail(f"cannot write report: {exc}")
    if data.engagement_note:
        typer.echo(f"Note: {data.engagement_note}")
    if data.scan.status != "completed":
        typer.echo(f"Note: scan {chosen} is {data.scan.status}; the report says so on its cover.")


def _json_report(data: ReportData) -> str:
    document = report_to_dict(data)
    if data.diff is not None:
        document["diff"] = diff_to_dict(data.diff)
    return json.dumps(document, indent=2, ensure_ascii=False)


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
    except (sqlite3.Error, ValueError) as exc:
        _fail(f"cannot read scan data: {exc}")
    finally:
        store.close()
    if as_json:
        typer.echo(json.dumps(diff_to_dict(result), indent=2, ensure_ascii=False))
    else:
        typer.echo(render_diff_text(result))
