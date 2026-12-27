"""Planning and running a scan, for every front end (CLI, wizard, web UI).

This is a composition root: it is one of the two places allowed to build a
network backend (see ``tests/scope/test_architecture.py``). It holds no user
interface. Every refusal is a :class:`ScanRefused` with the message and exit
code the CLI prints; nothing is sent and nothing is written before the time
window and the operator's confirmation have been checked.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sussus import __version__
from sussus.audit.log import AuditError, AuditLog
from sussus.discovery.base import Scanner
from sussus.discovery.connect_scanner import (
    ConnectScanner,
    port_connect_timeout,
    port_scan_limiter,
)
from sussus.discovery.models import Host, Service
from sussus.discovery.nmap_scanner import NmapScanner
from sussus.discovery.nmap_xml import parse_script_output
from sussus.engagement.confirm import (
    AuthorizationNotConfirmedError,
    confirm_authorization,
    confirm_production,
)
from sussus.engagement.models import LoadedEngagement
from sussus.engagement.ssh import SshPlan, single_address
from sussus.engagement.web import WebPlan
from sussus.findings.models import CheckRun, Finding
from sussus.matching.distro import HostMatch
from sussus.matching.distro import host_findings as ssh_host_findings
from sussus.matching.eol import PLUGIN_ID as EOL_PLUGIN_ID
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.matching.matcher import component_findings, exploit_data, findings_for_host
from sussus.matching.windows import KEV_PLUGIN_ID, correlate, windows_findings
from sussus.matching.windows_gaps import older_data
from sussus.matching.windows_host import finding_build, replaced_by_login
from sussus.matching.windows_missing import HostUpdates, MsrcData, answer_guesses, windows_match
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.matching.windows_openssh import openssh_findings, openssh_runs
from sussus.net.backend import LiveBackend
from sussus.net.browser import BrowserInfo, BrowserUnavailableError, find_browser
from sussus.net.callback import CallbackPool
from sussus.net.forms import GuardedFormSubmitter
from sussus.net.guarded import GuardedNet, UnresolvableHostError
from sussus.net.http import GuardedHttpClient
from sussus.net.local import local_addresses
from sussus.net.nmap import NmapInfo, NmapOptionError, build_command, find_nmap
from sussus.net.ssh import GuardedSsh, KnownHosts, SshCredentialError, SshFailure
from sussus.plugins.api import Component, Plugin, ProbeContext
from sussus.plugins.context import (
    LiveProbeContext,
    NseRunner,
    RecordingContext,
    port_answers,
)
from sussus.plugins.engine import CheckEngine
from sussus.plugins.loader import PluginError, load_plugins
from sussus.plugins.replay import transcript
from sussus.ratelimit.limiter import RateLimiter
from sussus.scan.plan import PlanError, PortSpec, ScanPlan, build_plan, parse_ports
from sussus.scan.profiles import ProfileError, ScanProfile, select_plugins
from sussus.scan.runner import ScanRunner, ScanSummary
from sussus.scope.addresses import AddressClass, IPAddress, classify_ip, normalize_ip
from sussus.scope.guard import OutOfScopeError, ScopeDecision, ScopeGuard
from sussus.scope.targets import HostnameTarget, parse_target
from sussus.ssh.credentials import Credentials
from sussus.ssh.inventory import SshHostResult
from sussus.ssh.stage import SshStage
from sussus.store.db import EngagementStore
from sussus.vulndb.db import VulnDb
from sussus.vulndb.sync import stale_sources
from sussus.web.session import SessionCookie
from sussus.web.stage import WebStage

EXIT_INVALID = 2
EXIT_INCOMPLETE = 5  # the scan was stopped or paused; it can be resumed


class ScanRefused(Exception):
    """The scan cannot start or continue; ``message`` says why."""

    def __init__(self, message: str, code: int = EXIT_INVALID) -> None:
        super().__init__(message)
        self.message = message
        self.code = code


class ScanAborted(Exception):
    """A second stop request aborted the scan at once; it can be resumed."""

    def __init__(self, scan_id: str) -> None:
        super().__init__(f"scan {scan_id} aborted")
        self.scan_id = scan_id


def utc_now() -> datetime:
    return datetime.now(UTC)


def store_path_for(data_dir: Path, engagement_id: str) -> Path:
    return data_dir / engagement_id / "engagement.sqlite"


def audit_path_for(audit_dir: Path, engagement_id: str) -> Path:
    return audit_dir / f"{engagement_id}.jsonl"


# -- planning (no traffic) ------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PlannedScan:
    ports: PortSpec
    plan: ScanPlan
    own_addresses: frozenset[IPAddress]


def plan_scan(
    loaded: LoadedEngagement,
    ports: str,
    *,
    checks: list[Plugin] | None = None,
    profile: ScanProfile | None = None,
) -> PlannedScan:
    """The exact plan of a scan. Sends nothing and resolves no name."""
    eng = loaded.engagement
    try:
        own_addresses = local_addresses()
    except OSError as exc:
        # Without them the "never scan the scanner itself" rule cannot be
        # applied, so the plan is refused instead of being built without it.
        raise ScanRefused(f"cannot list this machine's network addresses: {exc}") from exc
    try:
        port_spec = parse_ports(ports)
        guard = ScopeGuard(eng, loaded.sha256, own_addresses=own_addresses)
        plan = build_plan(
            guard,
            loaded.sha256,
            port_spec,
            now_state=eng.info.window.state(utc_now()),
            checks=None if checks is None else [p.meta.id for p in checks],
            profile=None if profile is None else profile.id,
            web=web_plan(loaded, profile).describe() if eng.web.level != "off" else None,
        )
    except PlanError as exc:
        raise ScanRefused(str(exc)) from exc
    if not own_addresses and (
        plan.deferred
        or any(
            classify_ip(normalize_ip(t.address)) is not AddressClass.LOOPBACK for t in plan.targets
        )
    ):
        # WSL fell back to "networkingMode None" after a reboot (2026-12-05): a
        # scan would have reported every host down, which reads like a result.
        raise ScanRefused(
            "this machine has no network address besides loopback, so no target in scope "
            "can be reached; check its network connection (nothing was scanned)"
        )
    return PlannedScan(port_spec, plan, own_addresses)


def web_plan(loaded: LoadedEngagement, profile: ScanProfile | None) -> WebPlan:
    """The web part of a scan: the engagement's web section capped by the profile."""
    web = loaded.engagement.web
    if profile is None:
        return web.plan()
    return web.plan(profile.web, allow_intrusive=profile.web_intrusive)


def ssh_plan(loaded: LoadedEngagement, profile: ScanProfile | None) -> SshPlan:
    """The SSH part of a scan: the engagement's ssh section capped by the profile."""
    return loaded.engagement.ssh.plan("config" if profile is None else profile.ssh)


def ssh_credential_names(loaded: LoadedEngagement, profile: ScanProfile | None) -> set[str]:
    """The credential names the scan's SSH plan uses: what --ssh-credentials must hold."""
    return {t.credential for t in ssh_plan(loaded, profile).targets}


def ssh_confirmation_lines(plan: SshPlan) -> list[str]:
    """Shown before the operator confirms (docs/ssh-auth-scanning.md 2.3)."""
    if not plan.enabled:
        return []
    lines = [
        f"SSH login: level {plan.level.upper()} as {t.user!r} (credential {t.credential}) "
        f"on {t.label}" + ("" if t.port == 22 else f", port {t.port}")
        for t in plan.targets
    ]
    # The engagement does not say which hosts are Windows, so both lists are shown.
    commands = "os-release, uname, dpkg-query | rpm -qa | apk"
    if plan.level == "config":
        commands += ", sshd_config, world-writable system paths"
    if plan.sudo:
        commands += "; sudo -n: sshd -T, cvtsudoers -f json /etc/sudoers"
    lines.append(f"           commands: {commands} (read-only; listed in the report)")
    lines.append(
        "           a Windows host instead gets only: reg.exe query, eight times (build, "
        "revision, type, edition, update packages, .NET version, OpenSSH, pending restart)"
    )
    return lines


@dataclass(frozen=True, slots=True)
class OfferedKey:
    """One line of ``sussus ssh fingerprints``."""

    target: str  # the ssh.targets host entry
    ip: str
    port: int
    key_line: str = ""  # "<type> <base64>", ready to paste into host_keys
    fingerprint: str = ""
    pinned: bool = False  # the key is one of the entry's host_keys already
    problem: str = ""  # why there is no key


@dataclass(frozen=True, slots=True)
class KeyRequest:
    """Hosts whose offered host keys to fetch: one ``ssh.targets`` entry, or one
    login row of the web UI's form before its keys are pinned."""

    hosts: tuple[str, ...]  # scope entries as typed: addresses, networks, listed names
    port: int = 22
    pins: frozenset[str] = frozenset()  # fingerprints already pinned


def ssh_fingerprints(
    loaded: LoadedEngagement,
    *,
    identity: dict[str, str],
    audit_path: Path,
    confirmation: str | None,
    prompt: Callable[[str], str] | None,
) -> list[OfferedKey]:
    """The host keys the engagement's SSH hosts offer (``sussus ssh fingerprints``)."""
    eng = loaded.engagement
    if not eng.ssh.targets:
        raise ScanRefused("the engagement has no ssh.targets")
    requests = [
        KeyRequest(
            tuple(h.raw for h in t.hosts), t.port, frozenset(k.fingerprint for k in t.host_keys)
        )
        for t in eng.ssh.targets
    ]
    return fetch_host_keys(
        loaded,
        requests,
        identity=identity,
        audit_path=audit_path,
        confirmation=confirmation,
        prompt=prompt,
    )


def fetch_host_keys(
    loaded: LoadedEngagement,
    requests: list[KeyRequest],
    *,
    identity: dict[str, str],
    audit_path: Path,
    confirmation: str | None,
    prompt: Callable[[str], str] | None,
    via: str | None = None,
) -> list[OfferedKey]:
    """The host keys the requested hosts offer: key exchange only, no
    credential, nothing written but the audit log (docs/ssh-auth-scanning.md 4.3).
    Single addresses and listed names only; a network entry is reported, not swept.
    Every host goes through the scope guard: ``loaded`` decides what may be
    contacted, whatever ``requests`` names."""
    eng = loaded.engagement
    if not requests:
        raise ScanRefused("no SSH hosts to fetch host keys from")
    if eng.info.window.state(utc_now()) != "open":
        raise ScanRefused("the time window is not open: nothing was sent")
    try:
        confirmed_by = confirm_authorization(eng, supplied=confirmation, prompt=prompt)
    except AuthorizationNotConfirmedError as exc:
        raise ScanRefused(str(exc)) from exc
    try:
        own = local_addresses()
    except OSError as exc:
        raise ScanRefused(f"cannot list this machine's network addresses: {exc}") from exc

    async def run(audit: AuditLog) -> list[OfferedKey]:
        guard = ScopeGuard(eng, loaded.sha256, own_addresses=own)
        limits = eng.limits
        net = GuardedNet(
            guard,
            RateLimiter(
                global_rps=limits.global_rps,
                per_host_rps=limits.per_host_rps,
                per_host_concurrency=limits.per_host_concurrency,
            ),
            LiveBackend(guard),
            audit,
            connect_timeout=limits.connect_timeout_s,
        )
        rows: list[OfferedKey] = []
        for target in requests:
            pins = target.pins
            for raw in target.hosts:
                try:
                    entry = parse_target(raw)
                except ValueError as exc:
                    rows.append(OfferedKey(raw, "", target.port, problem=str(exc)))
                    continue
                addresses: list[tuple[str, str | None]] = []
                if isinstance(entry, HostnameTarget):
                    try:
                        permits = await net.authorize_hostname(entry.name, target.port)
                    except (OutOfScopeError, UnresolvableHostError) as exc:
                        rows.append(OfferedKey(entry.raw, "", target.port, problem=str(exc)))
                        continue
                    addresses = [(str(p.ip), entry.name) for p in permits]
                else:
                    single = single_address(entry)
                    if single is None:
                        rows.append(
                            OfferedKey(
                                entry.raw, "", target.port,
                                problem="a network: list its hosts one by one to fetch their keys",
                            )
                        )  # fmt: skip
                        continue
                    addresses = [(str(single), None)]
                for ip, name in addresses:
                    try:
                        key = await net.ssh_host_key(ip, target.port, hostname=name)
                    except SshFailure as exc:
                        rows.append(OfferedKey(entry.raw, ip, target.port, problem=exc.code))
                        continue
                    except OutOfScopeError as exc:
                        rows.append(OfferedKey(entry.raw, ip, target.port, problem=str(exc)))
                        continue
                    rows.append(
                        OfferedKey(
                            entry.raw, ip, target.port, key.line, key.fingerprint,
                            pinned=key.fingerprint in pins,
                        )
                    )  # fmt: skip
        return rows

    try:
        with AuditLog(audit_path) as audit:
            audit.write(
                "ssh_fingerprints",
                {
                    **identity,
                    "confirmed_by": confirmed_by,
                    "engagement_id": eng.info.id,
                    "engagement_sha256": loaded.sha256,
                    "hosts": [f"{h}:{r.port}" for r in requests for h in r.hosts],
                    "sussus_version": __version__,
                    **({"via": via} if via else {}),
                },
                durable=True,
            )
            return asyncio.run(run(audit))
    except (AuditError, OSError) as exc:
        raise ScanRefused(f"cannot write audit log: {exc}") from exc


def load_checks(
    plugin_dirs: list[Path],
    *,
    trust_code: bool = False,
    files: list[tuple[str, str]] | None = None,
) -> list[Plugin]:
    try:
        return load_plugins(plugin_dirs, trust_code=trust_code, files=files)
    except PluginError as exc:
        raise ScanRefused(f"plugin not loaded, nothing was scanned: {exc}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise ScanRefused(f"cannot read plugins: {exc}") from exc


def checks_for(
    profile: ScanProfile,
    *,
    plugin_dirs: list[Path] | None = None,
    trust_code: bool = False,
    no_checks: bool = False,
    files: list[tuple[str, str]] | None = None,
) -> list[Plugin] | None:
    """The checks a scan with ``profile`` runs (None: discovery and matching only)."""
    if no_checks or not profile.checks.enabled:
        return None
    plugins = load_checks(plugin_dirs or [], trust_code=trust_code, files=files)
    try:
        return select_plugins(plugins, profile)
    except ProfileError as exc:
        raise ScanRefused(str(exc)) from exc


def dry_run_record(
    loaded: LoadedEngagement,
    planned: PlannedScan,
    *,
    identity: dict[str, str],
    profile: ScanProfile | None,
    checks: list[Plugin] | None,
) -> dict[str, Any]:
    """Everything the operator is shown, so the plan can be rebuilt from the log alone."""
    plan = planned.plan
    record: dict[str, Any] = {
        **identity,
        "engagement_id": loaded.engagement.info.id,
        "engagement_sha256": loaded.sha256,
        "engagement_file": str(loaded.path),
        "ports": planned.ports.raw,
        "engine": plan.engine,
        "window_state": plan.window_state,
        "targets": [t.address for t in plan.targets],
        "skipped": [{"address": s.address, "reason": s.reason} for s in plan.skipped],
        "deferred": [d.entry for d in plan.deferred],
        "sussus_version": __version__,
    }
    if profile is not None:
        record["profile"] = profile.id
        record["checks"] = None if checks is None else [p.meta.id for p in checks]
    if loaded.engagement.web.level != "off":
        record["web"] = web_plan(loaded, profile).record()
    if loaded.engagement.ssh.level != "off":
        record["ssh"] = ssh_plan(loaded, profile).record()
    return record


def write_dry_run(audit_path: Path, record: dict[str, Any]) -> tuple[int, str]:
    """Write the ``dry_run`` audit record; returns the audit head."""
    try:
        with AuditLog(audit_path) as audit:
            audit.write("dry_run", record, durable=True)
            return audit.head
    except (AuditError, OSError) as exc:
        raise ScanRefused(f"cannot write audit log: {exc}") from exc


# -- a live scan ------------------------------------------------------------------


@dataclass(slots=True)
class ScanRequest:
    loaded: LoadedEngagement
    planned: PlannedScan
    identity: dict[str, str]
    audit_path: Path
    store_path: Path
    vulndb_path: Path
    engine: str = "auto"  # auto, nmap or connect
    skip_discovery: bool = False
    plugins: list[Plugin] | None = None
    plugin_files: list[tuple[str, str]] = field(default_factory=list)
    record_dir: Path | None = None
    resume: str | None = None
    accept_scope_change: bool = False
    profile: ScanProfile | None = None
    # ``--confirm-production <engagement id>`` for non-interactive runs.
    production_confirmation: str | None = None
    # Set by :func:`confirm`: how a production target was confirmed, if one was.
    production_confirmed: str | None = None
    # ``--web-session-file``, read by the caller: sent to ``session: cookie``
    # targets only, never recorded (the audit gets the cookie names).
    web_session: SessionCookie | None = None
    # ``--ssh-credentials``, read by the caller with the names of ``ssh``. Only
    # names and key fingerprints are recorded.
    ssh_credentials: Credentials | None = None
    # The engagement's ssh.known_hosts file, read by :func:`confirm`.
    known_hosts: KnownHosts | None = None

    @property
    def web(self) -> WebPlan:
        return web_plan(self.loaded, self.profile)

    @property
    def ssh(self) -> SshPlan:
        return ssh_plan(self.loaded, self.profile)

    def ssh_record(self) -> dict[str, Any] | None:
        """The SSH part of scan_authorized and scan_info; None when there is no login."""
        if not self.ssh.enabled:
            return None
        return {
            "plan": self.ssh.record(),
            "known_hosts_sha256": None if self.known_hosts is None else self.known_hosts.sha256,
            "identities": None if self.ssh_credentials is None else self.ssh_credentials.record(),
        }


def confirm(
    request: ScanRequest,
    supplied: str | None,
    prompt: Callable[[str], str] | None,
    *,
    production_prompt: Callable[[str], str] | None = None,
) -> str:
    """Check the time window and the operator's confirmation. Sends and writes nothing.

    A production web target that gets form submission or intrusive probes needs
    a second answer: ``production_prompt`` when given (the web UI's checkbox),
    otherwise ``prompt``, or ``request.production_confirmation`` (the flag).
    """
    eng = request.loaded.engagement
    if request.planned.plan.window_state != "open":
        raise ScanRefused(
            f"the time window is '{request.planned.plan.window_state}': nothing was sent"
        )
    _check_session(request)
    _check_ssh(request)
    try:
        confirmed_by = confirm_authorization(eng, supplied=supplied, prompt=prompt)
        request.production_confirmed = confirm_production(
            eng,
            request.web,
            supplied=request.production_confirmation,
            prompt=production_prompt or prompt,
        )
    except AuthorizationNotConfirmedError as exc:
        raise ScanRefused(str(exc)) from exc
    return confirmed_by


def _check_session(request: ScanRequest) -> None:
    """A ``session: cookie`` target needs the session file, and a session file
    needs such a target: either half alone would run a scan the operator
    believes is something it is not."""
    web = request.web
    wanting = [t.url for t in web.targets if t.session == "cookie"] if web.enabled else []
    if wanting and request.web_session is None:
        raise ScanRefused(
            f"web target {wanting[0]} has 'session: cookie': give the session with "
            "--web-session-file (nothing was sent)"
        )
    if request.web_session is not None and not wanting:
        raise ScanRefused(
            "--web-session-file was given, but no web target in this scan has "
            "'session: cookie' (nothing was sent)"
        )


def _check_ssh(request: ScanRequest) -> None:
    """An SSH plan needs exactly its credentials, and its known_hosts file is
    read now: its hash is part of what the operator confirms."""
    plan = request.ssh
    creds = request.ssh_credentials
    if plan.enabled and creds is None:
        raise ScanRefused(
            f"the engagement's ssh section (level {plan.level}) needs --ssh-credentials "
            "(nothing was sent)"
        )
    if creds is not None and not plan.enabled:
        raise ScanRefused(
            "--ssh-credentials was given, but this scan logs in nowhere (ssh level off in the "
            "engagement or the profile; nothing was sent)"
        )
    if creds is not None and set(creds.by_name) != {t.credential for t in plan.targets}:
        raise ScanRefused("--ssh-credentials does not hold exactly the names the ssh plan uses")
    request.known_hosts = None
    if plan.enabled and plan.known_hosts is not None:
        path = request.loaded.path.parent / plan.known_hosts
        try:
            request.known_hosts = KnownHosts.read(path)
        except SshCredentialError as exc:
            raise ScanRefused(
                f"ssh.known_hosts {plan.known_hosts}: {exc} (nothing was sent)"
            ) from None


def open_scan(request: ScanRequest, confirmed_by: str) -> ScanSession:
    """Find Nmap and create (or reopen, for a resume) the scan in the engagement store."""
    eng = request.loaded.engagement
    loaded = request.loaded
    if request.engine not in ("auto", "nmap", "connect"):
        raise ScanRefused("--engine must be auto, nmap or connect")
    info = None if request.engine == "connect" else asyncio.run(find_nmap())
    if request.engine == "nmap" and info is None:
        raise ScanRefused("--engine nmap was requested, but Nmap was not found on PATH")

    ports = request.planned.ports
    store = EngagementStore(request.store_path)
    try:
        resume = request.resume
        if resume is None:
            scan_id = store.create_scan(
                engagement_id=eng.info.id,
                engagement_sha256=loaded.sha256,
                operator=request.identity["operator"],
                engine="nmap" if info else "connect",
            )
        else:
            previous = store.get_scan(resume)
            if previous is None or previous.engagement_id != eng.info.id:
                raise ScanRefused(
                    f"no scan {resume!r} for engagement {eng.info.id} in {request.store_path}"
                )
            if previous.status == "completed":
                # Its findings and diff describe one moment; a later pass belongs in a new scan.
                raise ScanRefused(f"scan {resume} is completed; start a new scan instead")
            if previous.engagement_sha256 != loaded.sha256 and not request.accept_scope_change:
                raise ScanRefused(
                    "the engagement file changed since this scan started; check the scope and "
                    "pass --accept-scope-change to continue under the current file"
                )
            # Hosts finished before the stop were scanned with the original port
            # list and checks; recording others would make diff treat unprobed
            # ports and checks as probed.
            started = store.scan_info(resume)
            started_with = started.get("ports")
            if started_with is not None and started_with != ports.raw:
                raise ScanRefused(
                    f"scan {resume} started with --ports {started_with}; resume it with the same"
                )
            started_profile = (started.get("profile") or {}).get("id")
            if (
                started_profile is not None
                and request.profile is not None
                and started_profile != request.profile.id
            ):
                raise ScanRefused(
                    f"scan {resume} started with --profile {started_profile}; "
                    "resume it with the same"
                )
            # Pages and parameters finished before the stop were tested at the
            # level the scan started with; another level would mix two scans.
            started_web = started.get("web")
            if started_web is not None and started_web != request.web.record():
                raise ScanRefused(
                    f"scan {resume} started with other web settings "
                    f"(level {started_web.get('level')}); resume it with the same "
                    "engagement web section and profile"
                )
            # Hosts logged in to before the stop were read at the plan's level
            # with its accounts; another plan would mix two scans.
            started_ssh = started.get("ssh")
            now_ssh = request.ssh_record()
            if (started_ssh or {}).get("plan") != (now_ssh or {}).get("plan"):
                raise ScanRefused(
                    f"scan {resume} started with other ssh settings; resume it with the same "
                    "engagement ssh section and profile"
                )
            if (
                started_ssh is not None
                and now_ssh is not None
                and started_ssh.get("known_hosts_sha256") != now_ssh["known_hosts_sha256"]
                and not request.accept_scope_change
            ):
                raise ScanRefused(
                    "the ssh.known_hosts file changed since this scan started; check it and "
                    "pass --accept-scope-change to continue with the current file"
                )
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
            checks_enabled=request.plugins is not None,
            checks=[{"id": p.meta.id, "name": p.meta.name} for p in request.plugins or ()],
            profile=None if request.profile is None else request.profile.record(),
            skip_discovery=request.skip_discovery,
            web=request.web.record(),
            ssh=request.ssh_record(),
        )
    finally:
        # The scan opens its own connection: it may run in another thread.
        store.close()
    return ScanSession(request, scan_id, info, confirmed_by)


def start_scan(
    request: ScanRequest,
    *,
    confirmation: str | None,
    prompt: Callable[[str], str] | None,
) -> ScanSession:
    """Window, confirmation, then the scan record. Raises :class:`ScanRefused`."""
    return open_scan(request, confirm(request, confirmation, prompt))


@dataclass(slots=True)
class ScanOutcome:
    summary: ScanSummary
    audit_head: tuple[int, str]


class ScanSession:
    """One scan, created by :func:`start_scan`. ``run`` may be called once.

    ``request_stop`` may be called from any thread or from a signal handler:
    the first call stops scheduling and keeps finished work (the scan can be
    resumed); ``stop_requested`` tells a caller that one was already made.
    """

    def __init__(
        self,
        request: ScanRequest,
        scan_id: str,
        nmap: NmapInfo | None,
        confirmed_by: str,
    ) -> None:
        self.request = request
        self.scan_id = scan_id
        self.confirmed_by = confirmed_by
        self._nmap = nmap
        self._stop_requested = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop: asyncio.Event | None = None

    @property
    def stop_requested(self) -> bool:
        return self._stop_requested

    def request_stop(self) -> None:
        # No lock: this runs in signal handlers. The run loop publishes the
        # loop before it reads the flag, and this sets the flag before it reads
        # the loop, so at least one side sees the other.
        self._stop_requested = True
        loop, stop = self._loop, self._stop
        if loop is not None and stop is not None:
            loop.call_soon_threadsafe(stop.set)

    def run(
        self,
        *,
        on_host: Callable[[Host], None] | None = None,
        on_ports: Callable[[str, int, int], None] | None = None,
    ) -> ScanOutcome:
        """Run the scan to its end (completed, interrupted or paused). Closes the store.

        Raises :class:`ScanAborted` after an abort (``KeyboardInterrupt``) and
        :class:`ScanRefused` when the scan cannot go on (audit log unwritable,
        no safe Nmap command).
        """
        request = self.request
        loaded = request.loaded
        eng = loaded.engagement
        # Opened here, in the thread that runs the scan (SQLite connections
        # belong to the thread that made them).
        self._store = EngagementStore(request.store_path)
        try:
            with AuditLog(request.audit_path) as audit:
                audit.write(
                    "scan_authorized",
                    {
                        **request.identity,
                        "confirmed_by": self.confirmed_by,
                        "scan_id": self.scan_id,
                        "engagement_id": eng.info.id,
                        "engagement_sha256": loaded.sha256,
                        "engagement_file": str(loaded.path),
                        "sussus_version": __version__,
                        # What ran besides the built-in checks, exactly as loaded.
                        "external_plugins": [
                            {"file": f, "sha256": h} for f, h in request.plugin_files
                        ],
                        **(
                            {}
                            if request.profile is None
                            else {
                                "profile": request.profile.id,
                                "checks": None
                                if request.plugins is None
                                else [p.meta.id for p in request.plugins],
                            }
                        ),
                        **(
                            {}
                            if not request.web.enabled
                            else {
                                "web": request.web.record(),
                                "production_confirmed": request.production_confirmed,
                                # Names only: the values never leave memory.
                                "session": None
                                if request.web_session is None
                                else request.web_session.record(),
                            }
                        ),
                        # Names, fingerprints and hashes only: no secret.
                        **({} if not request.ssh.enabled else {"ssh": request.ssh_record()}),
                    },
                    durable=True,
                )
                try:
                    summary = asyncio.run(self._run(audit, on_host, on_ports))
                finally:
                    head = audit.head
        except KeyboardInterrupt:
            self._store.set_scan_status(self.scan_id, "interrupted")
            raise ScanAborted(self.scan_id) from None
        except NmapOptionError as exc:
            raise ScanRefused(f"cannot build a safe Nmap command from these limits: {exc}") from exc
        except (AuditError, OSError) as exc:
            raise ScanRefused(f"scan stopped: {exc}") from exc
        finally:
            self._store.close()
        return ScanOutcome(summary, head)

    async def _run(
        self,
        audit: AuditLog,
        on_host: Callable[[Host], None] | None,
        on_ports: Callable[[str, int, int], None] | None = None,
    ) -> ScanSummary:
        request = self.request
        loaded = request.loaded
        eng = loaded.engagement
        limits = eng.limits
        info = self._nmap
        plugins = request.plugins
        record_dir = request.record_dir
        vulndb_path = request.vulndb_path
        have_vulndb = vulndb_path.is_file()

        def report(decision: ScopeDecision) -> None:
            # Allowed decisions show up as the action they permit; denials
            # would otherwise leave no trace.
            if not decision.allowed:
                audit.write("scope_denied", decision.as_audit())

        guard = ScopeGuard(
            eng, loaded.sha256, own_addresses=request.planned.own_addresses, on_decision=report
        )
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
            scanner = NmapScanner(
                net, info, limits, exclusions, port_rate=request.planned.plan.port_rate
            )
        else:
            # Port scanning has its own budget and no circuit breaker: an
            # unanswered port is a result, not a failing host.
            scan_net = GuardedNet(
                guard,
                port_scan_limiter(limits, port_rate=request.planned.plan.port_rate),
                backend,
                audit,
                connect_timeout=port_connect_timeout(limits),
            )
            scanner = ConnectScanner(scan_net, limits, eng.user_agent)

        http = GuardedHttpClient(
            net,
            eng.user_agent,
            connect_timeout=limits.connect_timeout_s,
            read_timeout=limits.read_timeout_s,
        )
        web = request.web
        web_stage = None
        if web.enabled:
            browser: BrowserInfo | None = None
            browser_problem = ""
            if web.browser and web.level in ("active", "full"):
                try:
                    browser = find_browser()
                except BrowserUnavailableError as exc:
                    browser_problem = str(exc)
            web_stage = WebStage(
                web,
                eng.web.limits,
                http,
                net,
                browser=browser,
                browser_problem=browser_problem,
                user_agent=eng.user_agent,
                callbacks=(
                    CallbackPool(
                        net, address=eng.web.callback.address, port=eng.web.callback.port
                    ).open
                    if web.intrusive
                    else None
                ),
                # The only sender of POST: built for the effective level "full" only.
                submitter=GuardedFormSubmitter(http, net) if web.level == "full" else None,
                session=None if request.web_session is None else request.web_session.header,
            )
        ssh_stage = None
        if request.ssh.enabled:
            assert request.ssh_credentials is not None  # checked by confirm()
            ssh_stage = SshStage(
                GuardedSsh(net, request.ssh, request.ssh_credentials.by_name, request.known_hosts),
                eng.scope.include_hostnames,
            )
        engine_: CheckEngine | None = None
        if plugins:
            nse: NseRunner | None = None
            if info is not None:
                nmap_info = info

                async def run_scripts(
                    address: str,
                    port: int,
                    scripts: tuple[str, ...],
                    check: str,
                    hostname: str | None,
                ) -> dict[str, str]:
                    command = build_command(
                        nmap_info,
                        mode="scripts",
                        ports=parse_ports(str(port)),
                        ipv6=":" in address,
                        max_rate=request.planned.plan.port_rate
                        or max(1.0, limits.port_scan_pps / limits.max_hosts_parallel),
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
                        hostnames={address: hostname} if hostname else None,
                    )
                    return parse_script_output(result.stdout, address, port)

                nse = run_scripts

            def context(host: Host, service: Service, plugin: Plugin) -> ProbeContext:
                name = guard.listed_name(host.hostnames)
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

            spec = request.planned.ports
            # The TCP ports the port list names; a top-N list is not known here.
            scanned = frozenset(spec.ports) if spec.top is None else None

            def components(host: Host, service: Service, part: Component) -> list[Finding]:
                # Local lookup only: the library and version never leave this machine.
                with VulnDb(vulndb_path, read_only=True) as vdb:
                    if part.ecosystem == "windows":
                        return windows_findings(vdb, host, service, part, utc_now(), scanned)
                    return component_findings(vdb, host, service, part, utc_now())

            engine_ = CheckEngine(
                plugins,
                context,
                nmap_available=info is not None,
                clock=utc_now,
                on_run=save,
                on_component=components if have_vulndb else None,
                port_answers=lambda host, service: port_answers(net, http, host, service),
            )

        stop = asyncio.Event()
        self._stop = stop
        self._loop = asyncio.get_running_loop()
        if self._stop_requested:
            stop.set()
        try:
            return await ScanRunner(
                scan_id=self.scan_id,
                guard=guard,
                net=net,
                scanner=scanner,
                store=self._store,
                audit=audit,
                plan=request.planned.plan,
                ports=request.planned.ports,
                stop=stop,
                skip_discovery=request.skip_discovery,
                on_host=on_host,
                on_ports=on_ports,
                checks=None if engine_ is None else engine_.check_host,
                web=web_stage,
                ssh=ssh_stage,
            ).run(resume=request.resume is not None)
        finally:
            await http.aclose()
            self._loop = None
            self._stop = None


# -- after the scan: version matching (local database only) ------------------------


@dataclass(slots=True)
class FindingsResult:
    findings: list[Finding] = field(default_factory=list)
    stale: list[str] = field(default_factory=list)
    vulndb_missing: bool = False
    error: str | None = None


def _answer_guesses(
    store: EngagementStore,
    scan_id: str,
    vulndb_path: Path,
    updates: dict[str, HostUpdates],
    tested: list[tuple[str, int, str]],
) -> None:
    """Drop the network's guesses that a login settled, and note in the host's record
    which those were: a diff must not call them fixed without it. ``tested``: those that
    ``correlate`` has dropped already (``_tested_guesses``)."""
    earlier = {
        str(r["host"]): (r.get("matching") or {}).get("answered") or {}
        for r in store.ssh_hosts(scan_id)
    }
    with VulnDb(vulndb_path, read_only=True) as db:
        guesses = answer_guesses(db, updates, store.findings(scan_id), earlier, tested)
    store.delete_findings(scan_id, guesses.dropped)
    store.save_findings(scan_id, guesses.changed)
    for record in store.ssh_hosts(scan_id):
        host = str(record["host"])
        if host not in updates or not isinstance(record.get("matching"), dict):
            continue
        matching = record["matching"] | {"answered": guesses.answered.get(host, {})}
        store.save_ssh_host(scan_id, host, record | {"matching": matching})


def _tested_guesses(
    store: EngagementStore, scan_id: str, dropped: Iterable[Finding]
) -> list[tuple[str, int, str]]:
    """Host, build and CVE of every guess that the direct tests have removed in this scan. They
    are stored: a scan that was stopped before its logins asks these when it is resumed."""
    stored = store.scan_info(scan_id).get("tested_guesses") or []
    tested = {(str(host), int(build), str(cve)) for host, build, cve in stored}
    for f in dropped:
        if f.plugin_id == KEV_PLUGIN_ID and (build := finding_build(f)) is not None:
            tested |= {(f.host, build, cve) for cve in f.cve}
    if len(tested) > len(stored):
        store.update_scan_info(scan_id, tested_guesses=[list(t) for t in sorted(tested)])
    return sorted(tested)


def _judged_more(earlier: dict[str, Any], match: HostMatch) -> bool:
    """Whether an earlier round of the scan judged something of a Windows host that this
    one could not, with a database that has lost a source or has older data. Without CISA's
    catalogue a finding would lose its exploited CVEs, and its id."""
    if earlier.get("eol_checked") and not match.eol_checked:
        return True
    if older_data(earlier, match.record()):
        return True
    now = {"updates": match.updates or {}, "dotnet": match.dotnet or {}}
    return any(
        (earlier.get(part) or {}).get("checked")
        and (
            not judged.get("checked")
            or (judged.get("exploited") is None and earlier[part].get("exploited") is not None)
        )
        for part, judged in now.items()
    )


def finalize_findings(
    summary: ScanSummary, scan_id: str, store_path: Path, vulndb_path: Path
) -> FindingsResult:
    """Add version-based findings from the local database (no network); return them all."""
    now = utc_now()
    result = FindingsResult()
    updates: dict[str, HostUpdates] = {}  # logged-in Windows hosts, by address
    try:
        store = EngagementStore(store_path)
        try:
            store.update_scan_info(scan_id, engine=summary.engine, notes=summary.notes[:200])
            if vulndb_path.is_file():
                ssh_records = store.ssh_hosts(scan_id)
                with VulnDb(vulndb_path, read_only=True) as db:
                    result.stale = stale_sources(db, now)
                    states = db.all_sync_states()
                    matched = [f for h in summary.hosts for f in findings_for_host(db, h, now)]
                    network = store.findings(scan_id)
                    microsoft = MsrcData(db)
                    logins: dict[str, SshHostResult] = {}
                    # A resumed scan is matched again, perhaps against newer data: what an
                    # earlier round said of a Windows host goes, once this one has judged it.
                    openssh = [f for f in network if f.plugin_id == OPENSSH_PLUGIN_ID]
                    stands: set[str] = set()  # hosts where the earlier round's word stands
                    dropped: list[str] = []
                    ssh_matching: list[tuple[dict[str, Any], HostMatch]] = []
                    # Authenticated hosts: packages, kernel and OS end of life
                    # (docs/ssh-auth-scanning.md 6.1, 6.2; docs/ssh-windows.md 6.4). The
                    # host record keeps what matching did, for the report and the diff.
                    for record in ssh_records:
                        ssh_result = SshHostResult.load(record)
                        if not ssh_result.logged_in:
                            continue  # nothing to match: the record's status says why
                        if ssh_result.platform == "windows":
                            logins[ssh_result.host] = ssh_result
                            ssh_match, judged = windows_match(microsoft, ssh_result, now)
                            earlier = record.get("matching") or {}
                            if _judged_more(earlier, ssh_match):
                                stands.add(ssh_result.host)
                                continue
                            # The guesses it answered are gone: _answer_guesses reads these.
                            ssh_match.answered = earlier.get("answered") or {}
                            if judged is not None:
                                updates[ssh_result.host] = judged
                            dropped += [
                                f.id
                                for f in network
                                if f.host == ssh_result.host and f.via.startswith("ssh:win-")
                            ]
                            dropped += replaced_by_login(network, ssh_result, ssh_match)
                        else:
                            ssh_match = ssh_host_findings(db, ssh_result, now)
                        matched += ssh_match.findings
                        ssh_matching.append((record, ssh_match))
                    # Without the data, or with older data, what an earlier round said of the
                    # servers' flaws would be gone too.
                    month = str(store.scan_info(scan_id).get("windows_month") or "")
                    kept = {
                        (f.host, f.port)
                        for f in openssh
                        if f.host in stands
                        or (f.cve and (not microsoft.synced or microsoft.month < month))
                        or (f.kev and not microsoft.kev_known)
                    }
                    dropped += [f.id for f in openssh if (f.host, f.port) not in kept]
                    for h in summary.hosts:
                        matched += [
                            f
                            for f in openssh_findings(
                                microsoft, h, logins.get(h.address), network, now
                            )
                            if (f.host, f.port) not in kept
                        ]
                    store.delete_findings(scan_id, dropped)
                    store.save_findings(scan_id, matched)
                    if microsoft.month > month:
                        store.update_scan_info(scan_id, windows_month=microsoft.month)
                    for record, ssh_match in ssh_matching:
                        store.save_ssh_host(
                            scan_id, record["host"], record | {"matching": ssh_match.record()}
                        )
                    # The checks' own CVE findings (smb-ms17-010): KEV and EPSS, so
                    # that a confirmed flaw ranks with the exploited ones
                    # (findings/priority.py).
                    store.save_findings(scan_id, exploit_data(db, store.findings(scan_id)))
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
                    ]
                    + [run for h in summary.hosts for run in openssh_runs(h)],
                )
                store.update_scan_info(
                    scan_id,
                    vulndb=[
                        {"source": s.source, "last_success": s.last_success, "records": s.records}
                        for s in states
                    ],
                    vulndb_stale=result.stale,
                )
            else:
                store.update_scan_info(scan_id, vulndb=None, vulndb_stale=[])
                result.vulndb_missing = True
            # Direct tests replace version guesses about the same Windows flaw.
            found = store.findings(scan_id)
            correlated = correlate(found, store.check_runs(scan_id), store.hosts(scan_id))
            store.delete_findings(scan_id, correlated.dropped)
            store.save_findings(scan_id, correlated.changed)
            tested = _tested_guesses(
                store, scan_id, (f for f in found if f.id in correlated.dropped)
            )
            if updates:
                _answer_guesses(store, scan_id, vulndb_path, updates, tested)
            result.findings = store.findings(scan_id)
        finally:
            store.close()
    except (sqlite3.Error, OSError, ValueError) as exc:
        result.error = str(exc)
    return result
