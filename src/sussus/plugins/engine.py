"""Run the applicable plugins against one host and turn observations into findings."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from functools import partial

import structlog

from sussus.audit.log import AuditError
from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun, CheckStatus, CvssMetric, Evidence, Finding, Reference
from sussus.plugins.api import Component, Observation, Plugin, ProbeContext, band
from sussus.plugins.cvss import base_score
from sussus.ratelimit.limiter import HostDegradedError
from sussus.scope.guard import OutOfScopeError, PermitError

log = structlog.get_logger(__name__)

PLUGIN_TIMEOUT = 60.0
MAX_OBSERVATIONS = 50  # per plugin run; more is a broken plugin, not more evidence

type ContextFactory = Callable[[Host, Service, Plugin], ProbeContext]
type RunHook = Callable[[Plugin, ProbeContext], None]
# Findings for a component a check identified (local database lookup, no network).
type ComponentHook = Callable[[Host, Service, Component], list[Finding]]
# These stop the whole host (or scan); everything else is one failed check.
_STOP = (OutOfScopeError, AuditError, PermitError, HostDegradedError)


@dataclass(slots=True)
class HostResult:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    runs: int = 0
    checks: list[CheckRun] = field(default_factory=list)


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
    ) -> None:
        self._plugins = plugins
        self._make_context = make_context
        self._nmap = nmap_available
        self._clock = clock
        self._timeout = plugin_timeout
        self._on_run = on_run
        self._on_component = on_component

    async def check_host(self, host: Host) -> HostResult:
        """Run every applicable plugin on every service, one at a time (gentle on the host).

        A plugin that fails is noted and skipped. Scope denials (including a
        closed time window) and audit failures propagate: the scan must stop.
        """
        result = HostResult()
        answered: dict[str, int] = {}  # per-host plugins that already gave an answer: port
        for service in host.services:
            record = partial(_record, result.checks, host, service)
            for plugin in self._plugins:
                if not plugin.applies(service):
                    continue
                if plugin.meta.id in answered:
                    record(
                        plugin, "ran", f"answered for the host on port {answered[plugin.meta.id]}"
                    )
                    continue
                where = f"{plugin.meta.id} on {host.address}:{service.port}"
                if "nmap" in plugin.meta.requires and not self._nmap:
                    result.notes.append(f"{where}: not run, needs Nmap")
                    record(plugin, "not_run", "needs Nmap")
                    continue
                ctx = self._make_context(host, service, plugin)
                result.runs += 1
                try:
                    async with asyncio.timeout(self._timeout):
                        observations = await plugin.run(ctx)
                except _STOP:
                    raise
                except (OSError, TimeoutError) as exc:
                    # Refused, reset, timed out, TLS failed: the check got no answer.
                    result.notes.append(f"{where}: no result ({type(exc).__name__})")
                    record(plugin, "no_result", type(exc).__name__)
                    continue
                except Exception as exc:
                    # A bug in the plugin, or an answer it could not handle. Visible,
                    # but one broken check must not stop the others.
                    result.notes.append(f"{where}: plugin error ({type(exc).__name__})")
                    log.warning("plugin_error", check=where, error=repr(exc)[:300])
                    record(plugin, "error", type(exc).__name__)
                    continue
                finally:
                    if self._on_run is not None:
                        self._on_run(plugin, ctx)
                if plugin.meta.per_host:
                    answered[plugin.meta.id] = service.port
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
                        via = {"via": plugin.meta.id}
                        result.findings += [
                            f.model_copy(update=via)
                            for f in self._on_component(host, service, obs.component)
                        ]
                # An observation that could not become a finding is a result lost:
                # the check cannot vouch for "nothing found".
                record(plugin, "error" if failed else "ran", "ValueError" if failed else "")
        return result
