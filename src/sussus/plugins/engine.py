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
from sussus.findings.models import CheckRun, CheckStatus, CvssMetric, Evidence, Finding, Reference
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
    # The host stopped answering (circuit breaker): the checks after this
    # point did not run, and the ones before it are kept.
    degraded: bool = False


def component_key(component: Component | None) -> str:
    """``Finding.component``: which product, whatever the version."""
    if component is None:
        return ""
    name = component.name
    return (name if component.ecosystem == "cpe" else f"{component.ecosystem}:{name}")[:200]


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
        component=component_key(obs.component),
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
        self._plugins = plugins
        self._make_context = make_context
        self._nmap = nmap_available
        self._clock = clock
        self._timeout = plugin_timeout
        self._on_run = on_run
        self._on_component = on_component
        # Without a probe, SILENT_PORT_LIMIT silent checks are taken as a silent port.
        self._port_answers = port_answers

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
            record = partial(_record, result.checks, host, service)
            silent = 0  # consecutive checks on this port without an answer
            answers: bool | None = None  # the port probe's verdict, asked at most once
            for plugin in self._plugins:
                if not plugin.applies(service):
                    continue
                if plugin.meta.id in answered:
                    record(plugin, "ran", _answered_on(answered[plugin.meta.id]))
                    continue
                where = f"{plugin.meta.id} on {host.address}:{service.port}"
                if "nmap" in plugin.meta.requires and not self._nmap:
                    result.notes.append(f"{where}: not run, needs Nmap")
                    record(plugin, "not_run", "needs Nmap")
                    continue
                handshake_only = plugin.meta.category == "tls"
                if not handshake_only and answers is None and silent >= SILENT_PORT_LIMIT:
                    answers = (
                        await self._port_answers(host, service)
                        if self._port_answers is not None
                        else False
                    )
                if not handshake_only and answers is False:
                    result.notes.append(f"{where}: no result (port did not answer)")
                    record(plugin, "no_result", NO_ANSWER_DETAIL)
                    continue
                ctx = self._make_context(host, service, plugin)
                result.runs += 1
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
                    continue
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
                    silent += 0 if handshake_only else 1
                    continue
                except Exception as exc:
                    # A bug in the plugin, or an answer it could not handle. Visible,
                    # but one broken check must not stop the others.
                    result.notes.append(f"{where}: plugin error ({type(exc).__name__})")
                    log.warning("plugin_error", check=where, error=repr(exc)[:300])
                    record(plugin, "error", type(exc).__name__)
                    silent = 0  # it got an answer, one it could not read
                    continue
                finally:
                    if self._on_run is not None:
                        self._on_run(plugin, ctx)
                silent = 0
                failed = False
                for obs in observations[:MAX_OBSERVATIONS]:
                    try:
                        finding = to_finding(
                            plugin, host, service, obs, self._clock(), ctx.hostname
                        )
                    except ValueError as exc:  # e.g. an invalid CVSS vector in the observation
                        result.notes.append(f"{where}: plugin error (ValueError)")
                        log.warning("plugin_error", check=where, error=repr(exc)[:300])
                        failed = True
                        continue
                    result.findings.append(finding)
                    if obs.component is not None and self._on_component is not None:
                        via = {"via": plugin.meta.id, "component": finding.component}
                        result.findings += [
                            f.model_copy(update=via)
                            for f in self._on_component(host, service, obs.component)
                        ]
                # An observation that could not become a finding is a result lost:
                # the check cannot vouch for "nothing found".
                if failed:
                    record(plugin, "error", "ValueError")
                    continue
                if plugin.meta.per_host and not gap:
                    answered[plugin.meta.id] = service.port
                    _settle_earlier_ports(result, plugin, host, service.port)
                record(plugin, "no_result" if gap else "ran", gap or detail)
