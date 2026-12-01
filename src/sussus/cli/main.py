"""Command line interface."""

from __future__ import annotations

import getpass
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from sussus import __version__
from sussus.audit.log import AuditError, AuditLog, verify_audit_log
from sussus.engagement.models import EngagementError, LoadedEngagement, load_engagement
from sussus.logging import configure_logging
from sussus.net.local import local_addresses
from sussus.scan.plan import PlanError, ScanPlan, build_plan, parse_ports
from sussus.scope.addresses import classify_network
from sussus.scope.guard import ScopeGuard
from sussus.scope.targets import HostnameTarget

EXIT_INVALID = 2
EXIT_NOT_IMPLEMENTED = 3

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


def _fail(message: str, code: int = EXIT_INVALID) -> NoReturn:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code)


def _not_yet(phase: int) -> NoReturn:
    _fail(f"not implemented yet (planned for phase {phase})", EXIT_NOT_IMPLEMENTED)


def _load(path: Path) -> LoadedEngagement:
    try:
        return load_engagement(path)
    except EngagementError as exc:
        _fail(str(exc))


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
) -> None:
    """Scan the targets of an engagement (phase 1: --dry-run only)."""
    loaded = _load(file)
    if not dry_run:
        _fail(
            "live scanning is not available yet (planned for phase 2). "
            "Use --dry-run to see what would be scanned.",
            EXIT_NOT_IMPLEMENTED,
        )
    eng = loaded.engagement
    try:
        port_spec = parse_ports(ports)
        guard = ScopeGuard(eng, loaded.sha256, own_addresses=local_addresses())
        plan = build_plan(
            guard,
            loaded.sha256,
            port_spec,
            now_state=eng.info.window.state(datetime.now(UTC)),
        )
    except PlanError as exc:
        _fail(str(exc))

    try:
        with AuditLog(audit_dir / f"{eng.info.id}.jsonl") as audit:
            audit.write(
                "dry_run",
                {
                    "operator": operator or getpass.getuser(),
                    "engagement_id": eng.info.id,
                    "engagement_sha256": loaded.sha256,
                    "engagement_file": str(loaded.path),
                    "ports": port_spec.raw,
                    "targets": [t.address for t in plan.targets],
                    "skipped": len(plan.skipped),
                    "sussus_version": __version__,
                },
                durable=True,
            )
    except (AuditError, OSError) as exc:
        _fail(f"cannot write audit log: {exc}")

    if as_json:
        typer.echo(json.dumps(plan.to_dict(), indent=2))
        return
    for line in _describe_scope(loaded):
        typer.echo(line)
    _print_plan(plan)


@audit_app.command("verify")
def audit_verify(
    file: Annotated[Path, typer.Argument(help="Audit log (.jsonl)", show_default=False)],
) -> None:
    """Verify the hash chain of an audit log."""
    try:
        result = verify_audit_log(file)
    except OSError as exc:
        _fail(f"cannot read {file}: {exc.strerror}")
    if not result.ok:
        _fail(f"{file}: {result.message}")
    typer.echo(f"OK: {file}: {result.message}")


@db_app.command("sync")
def db_sync() -> None:
    """Download vulnerability data into the local database."""
    _not_yet(3)


@plugins_app.command("list")
def plugins_list() -> None:
    """List available checks."""
    _not_yet(4)


@app.command()
def report() -> None:
    """Generate HTML, JSON and CSV reports from a scan."""
    _not_yet(5)


@app.command()
def diff() -> None:
    """Compare two scans: new, closed and unchanged findings."""
    _not_yet(5)
