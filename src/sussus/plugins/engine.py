"""Run the applicable plugins against one host and turn observations into findings."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from functools import partial

import structlog

from sussus.audit.log import AuditError
from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    CheckRun,
    CheckStatus,
    ComponentSeen,
    CvssMetric,
    Evidence,
    Finding,
    ProgramSeen,
    Reference,
)
from sussus.plugins.api import (
    Component,
    NoResult,
    NothingFound,
    NotRun,
    Observation,
    Plugin,
    ProbeContext,
    band,
)
from sussus.plugins.cvss import base_score
from sussus.plugins.programs import (
    PRODUCT_CHECK,
    Judged,
    ProgramCheck,
    as_run,
    checks_by_site,
    observations,
    programs_seen,
    run_checks,
)
from sussus.ratelimit.limiter import HostDegradedError
from sussus.scope.guard import OutOfScopeError, PermitError

log = structlog.get_logger(__name__)

PLUGIN_TIMEOUT = 60.0
MAX_OBSERVATIONS = 50  # per plugin run; more is a broken plugin, not more evidence
# Consecutive checks on one port that got no answer before the port is asked
# once whether it answers at all (``PortProbe``: HEAD / for a web service, a
# TCP connect otherwise). If it does not, the rest of that port's checks are
# recorded as no_result without being sent. A port that rejects every request
# (a TLS port that wants a client certificate: under TLS 1.3 about half the
# rejections arrive as a reset) must not trip the host's circuit breaker on
# its own: three failures are one trip (a 2 s backoff), four trips mark the
# host degraded. A port that only drops some paths (a WAF, nginx's 444) still
# answers the probe and keeps all its checks. Handshake-only checks (category
# ``tls``) are never skipped: a failed handshake never counts against the host.
SILENT_PORT_LIMIT = 3

NO_ANSWER_DETAIL = (
    f"not sent: the port did not answer {SILENT_PORT_LIMIT} checks before it, nor a request "
    "to see whether it answers at all"
)

type ContextFactory = Callable[[Host, Service, Plugin], ProbeContext]
# Does the port answer at all? Asked once, after SILENT_PORT_LIMIT silent checks.
type PortProbe = Callable[[Host, Service], Awaitable[bool]]
type RunHook = Callable[[Plugin, ProbeContext], None]
# Findings for a component a check identified (local database lookup, no network).
type ComponentHook = Callable[[Host, Service, Component], list[Finding]]
# These stop the whole host (or scan); everything else is one failed check.
_STOP = (OutOfScopeError, AuditError, PermitError)


@dataclass(slots=True)
class HostResult:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    runs: int = 0
    checks: list[CheckRun] = field(default_factory=list)
    components: list[ComponentSeen] = field(default_factory=list)
    programs: list[ProgramSeen] = field(default_factory=list)
    # The host stopped answering (circuit breaker): the checks after this
    # point did not run, and the ones before it are kept.
    degraded: bool = False


@dataclass(slots=True)
class _Port:
    """How the port has behaved towards the checks so far."""

    silent: int = 0  # consecutive checks without an answer
    answers: bool | None = None  # the port probe's verdict, asked at most once


def to_finding(
    plugin: Plugin,
    host: Host,
    service: Service,
    obs: Observation,
    now: datetime,
    hostname: str | None,
) -> Finding:
    meta = plugin.meta
    vector = obs.cvss_v31 or meta.cvss_v31
    score = base_score(vector) if vector else None  # a bad vector is a plugin error
    severity = band(score) if obs.cvss_v31 and score is not None else meta.severity
    cvss: tuple[CvssMetric, ...] = ()
    if score is not None:
        metric = CvssMetric(
            version="3.1", vector=vector, base_score=score, source=f"plugin:{meta.id}"
        )
        cvss = (metric,)
    return Finding(
        id=Finding.new_id(host.address, service.proto, service.port, meta.id, obs.discriminator),
        host=host.address,
        hostname=hostname,
        port=service.port,
        proto=service.proto,
        plugin_id=meta.id,
        title=(obs.title or meta.name)[:200],
        severity=severity,
        severity_source=f"plugin {meta.id}" + (" (CVSS 3.1)" if score is not None else ""),
        cvss=cvss,
        cve=meta.cve,
        cwe=meta.cwe,
        confidence=obs.confidence,
        evidence=Evidence(
            summary=obs.summary[:1000],
            excerpt=obs.excerpt[:4000],
            request=obs.request[:500],
            redacted=obs.redacted,
        ),
        description=meta.description,
        remediation=meta.remediation,
        references=tuple(Reference(url=url) for url in meta.references),
        component="" if obs.component is None else obs.component.key,
        first_seen=now,
        last_seen=now,
    )


def _record(
    into: list[CheckRun],
    host: Host,
    service: Service,
    plugin: Plugin,
    status: CheckStatus,
    detail: str = "",
) -> None:
    into.append(
        CheckRun(
            host=host.address,
            port=service.port,
            proto=service.proto,
            plugin_id=plugin.meta.id,
            status=status,
            detail=detail,
        )
    )


def _answered_on(port: int) -> str:
    """The detail of a per-host check on the ports it did not need (``report.diff`` reads it)."""
    return f"answered for the host on port {port}"


def _settle_earlier_ports(result: HostResult, plugin: Plugin, host: Host, port: int) -> None:
    """A per-host check that answers on ``port`` answers for the host, so the ports where it
    could not tell before are no gap either, just like the ports after. An ``error`` stays:
    it is a bug to look at, not a missing answer."""
    for i, run in enumerate(result.checks):
        if run.plugin_id == plugin.meta.id and run.status == "no_result":
            settled = {"status": "ran", "detail": _answered_on(port)}
            result.checks[i] = run.model_copy(update=settled)
    start = f"{plugin.meta.id} on {host.address}:"
    result.notes[:] = [
        n for n in result.notes if not (n.startswith(start) and ": no result (" in n)
    ]


class CheckEngine:
    def __init__(
        self,
        plugins: Sequence[Plugin],
        make_context: ContextFactory,
        *,
        nmap_available: bool,
        clock: Callable[[], datetime],
        plugin_timeout: float = PLUGIN_TIMEOUT,
        on_run: RunHook | None = None,
        on_component: ComponentHook | None = None,
        port_answers: PortProbe | None = None,
    ) -> None:
        # web-product goes first: what a transcript of a later check may hold depends on
        # which program is there (``service.scan``: --record-dir).
        self._plugins = sorted(plugins, key=lambda p: p.meta.id != PRODUCT_CHECK)
        self._programs = [p for p in plugins if isinstance(p, ProgramCheck)]
        self._make_context = make_context
        self._nmap = nmap_available
        self._clock = clock
        self._timeout = plugin_timeout
        self._on_run = on_run
        self._on_component = on_component
        # Without a probe, SILENT_PORT_LIMIT silent checks are taken as a silent port.
        self._port_answers = port_answers

    def _component(
        self, host: Host, service: Service, plugin: Plugin, part: Component, result: HostResult
    ) -> None:
        result.components.append(
            ComponentSeen(
                host=host.address,
                port=service.port,
                proto=service.proto,
                product=part.key,
                version=part.version,
                plugin_id=plugin.meta.id,
                label=part.display_name,
                edition=part.edition,
                seen_at=part.seen_at,
            )
        )
        if part.version and self._on_component is not None:
            via = {"via": plugin.meta.id, "component": part.key}
            result.findings += [
                f.model_copy(update=via) for f in self._on_component(host, service, part)
            ]

    async def check_host(self, host: Host) -> HostResult:
        """Run every applicable plugin on every service, one at a time (gentle on the host).

        A plugin that fails is noted and skipped. Scope denials (including a
        closed time window) and audit failures propagate: the scan must stop.
        A host that stops answering ends the run: what was found until then is
        returned with ``degraded`` set, and the remaining checks are not run.
        """
        result = HostResult()
        try:
            await self._check_services(host, result)
        except HostDegradedError:
            result.degraded = True
            result.notes.append(f"{host.address}: stopped answering; remaining checks not run")
        return result

    async def _check_services(self, host: Host, result: HostResult) -> None:
        answered: dict[str, int] = {}  # per-host plugins that already gave an answer: port
        for service in host.services:
            port = _Port()
            for plugin in self._plugins:
                if plugin.applies(service):
                    await self._check(host, service, plugin, port, answered, result)

    async def _check(
        self,
        host: Host,
        service: Service,
        plugin: Plugin,
        port: _Port,
        answered: dict[str, int],
        result: HostResult,
    ) -> None:
        record = partial(_record, result.checks, host, service)
        if plugin.meta.id in answered:
            record(plugin, "ran", _answered_on(answered[plugin.meta.id]))
            return
        where = f"{plugin.meta.id} on {host.address}:{service.port}"
        if "nmap" in plugin.meta.requires and not self._nmap:
            result.notes.append(f"{where}: not run, needs Nmap")
            record(plugin, "not_run", "needs Nmap")
            return
        handshake_only = plugin.meta.category == "tls"
        if not handshake_only and port.answers is None and port.silent >= SILENT_PORT_LIMIT:
            port.answers = (
                await self._port_answers(host, service) if self._port_answers is not None else False
            )
        if not handshake_only and port.answers is False:
            result.notes.append(f"{where}: no result (port did not answer)")
            record(plugin, "no_result", NO_ANSWER_DETAIL)
            return
        ctx = self._make_context(host, service, plugin)
        result.runs += 1
        try:
            await self._run(host, service, plugin, port, answered, result, ctx)
            if plugin.meta.id == PRODUCT_CHECK:
                await self._check_programs(host, service, ctx, result)
        finally:
            if self._on_run is not None:
                self._on_run(plugin, ctx)

    async def _run(
        self,
        host: Host,
        service: Service,
        plugin: Plugin,
        port: _Port,
        answered: dict[str, int],
        result: HostResult,
        ctx: ProbeContext,
    ) -> None:
        record = partial(_record, result.checks, host, service)
        where = f"{plugin.meta.id} on {host.address}:{service.port}"
        gap = ""  # what the check could not tell, next to what it found
        detail = ""  # what a clean run leaves open
        try:
            async with asyncio.timeout(self._timeout):
                observations = await plugin.run(ctx)
            # A 503 is an answer, but not the application's (api.NOT_SERVED).
            gap = getattr(ctx, "http_gap", "")
            if gap:
                result.notes.append(f"{where}: no result ({gap})")
        except _STOP:
            raise
        except HostDegradedError:
            record(plugin, "no_result", "host stopped answering")
            raise
        except NotRun as exc:
            # Nothing was sent, so this says nothing about the port. No note: it
            # follows from the engagement, and would be one line per port.
            result.runs -= 1
            record(plugin, "not_run", exc.detail)
            return
        except NothingFound as exc:
            # An answer, and no finding; what the answer leaves open is for the
            # diff and the correlation, not a gap.
            if gap := getattr(ctx, "http_gap", ""):
                result.notes.append(f"{where}: no result ({gap})")
            observations, detail = [], exc.detail
        except NoResult as exc:
            # The port answered, but the check cannot vouch for "not found".
            result.notes.append(f"{where}: no result ({exc.detail})")
            gap = exc.detail or "no result"
            observations = list(exc.observations)
        except (OSError, TimeoutError) as exc:
            # Refused, reset, timed out, TLS failed: the check got no answer.
            result.notes.append(f"{where}: no result ({type(exc).__name__})")
            record(plugin, "no_result", type(exc).__name__)
            port.silent += 0 if plugin.meta.category == "tls" else 1
            return
        except Exception as exc:
            # A bug in the plugin, or an answer it could not handle. Visible,
            # but one broken check must not stop the others.
            result.notes.append(f"{where}: plugin error ({type(exc).__name__})")
            log.warning("plugin_error", check=where, error=repr(exc)[:300])
            record(plugin, "error", type(exc).__name__)
            port.silent = 0  # it got an answer, one it could not read
            return
        port.silent = 0
        failed = False
        for obs in observations[:MAX_OBSERVATIONS]:
            try:
                finding = to_finding(plugin, host, service, obs, self._clock(), ctx.hostname)
            except ValueError as exc:  # e.g. an invalid CVSS vector in the observation
                result.notes.append(f"{where}: plugin error (ValueError)")
                log.warning("plugin_error", check=where, error=repr(exc)[:300])
                failed = True
                continue
            result.findings.append(finding)
            for part in (obs.component, *obs.parts):
                if part is not None:
                    self._component(host, service, plugin, part, result)
        # An observation that could not become a finding is a result lost:
        # the check cannot vouch for "nothing found".
        if failed:
            record(plugin, "error", "ValueError")
            return
        if plugin.meta.per_host and not gap:
            answered[plugin.meta.id] = service.port
            _settle_earlier_ports(result, plugin, host, service.port)
        record(plugin, "no_result" if gap else "ran", gap or detail)

    async def _check_programs(
        self, host: Host, service: Service, ctx: ProbeContext, result: HostResult
    ) -> None:
        """The checks of the programs ``web-product`` recognised on the service, on the
        pages it fetched (``plugins/programs.py``). What was judged before the host stopped
        answering is kept."""
        judged: list[Judged] = []
        try:
            async with asyncio.timeout(self._timeout):
                await run_checks(self._programs, ctx.visit, ctx.for_check, judged)
        except TimeoutError:
            result.notes.append(f"program checks on {host.address}:{service.port}: timed out")
        finally:
            self._programs_seen(host, service, ctx, judged, result)

    def _programs_seen(
        self,
        host: Host,
        service: Service,
        ctx: ProbeContext,
        judged: list[Judged],
        result: HostResult,
    ) -> None:
        where = f"{host.address}:{service.port}"
        for check, sites, obs in observations(judged):
            name = next((site for site in sites if site), None)
            finding = to_finding(check, host, service, obs, self._clock(), name)
            update = {"via": PRODUCT_CHECK, "sites": sites}
            result.findings.append(finding.model_copy(update=update))
        by_site = checks_by_site(judged)
        # A check that was not reached is a gap: the host stopped answering, or time ran out.
        expected: dict[ProgramCheck, list[Judged | None]] = {}
        for site in ctx.visit.sites:
            for program in site.programs:
                got = by_site.get((id(site), program.name), {})
                for check in self._programs:
                    if check.spec.program == program.name:
                        expected.setdefault(check, []).append(got.get(check.meta.id))
            result.programs += programs_seen(
                host.address, service.port, service.proto, site, by_site, self._programs
            )
        for check, results in expected.items():
            status, detail = as_run(results)
            if status == "not_applicable":
                continue
            result.runs += 1
            _record(result.checks, host, service, check, status, detail)
            if status in ("no_result", "error"):
                result.notes.append(f"{check.meta.id} on {where}: {status} ({detail})")
