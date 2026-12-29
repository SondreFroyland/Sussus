"""Run the applicable plugins against one host and turn observations into findings."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Container, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from functools import partial

import structlog

from sussus.audit.log import AuditError
from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    REST,
    CheckRun,
    CheckStatus,
    ComponentSeen,
    Confidence,
    CvssMetric,
    Evidence,
    Finding,
    ProgramSeen,
    Reference,
)
from sussus.plugins.api import (
    EXCLUDED,
    Component,
    NoResult,
    NothingFound,
    NotRun,
    Observation,
    Plugin,
    ProbeContext,
    band,
    excluded_gap,
)
from sussus.plugins.context import Pointer, Trail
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
# Sites (a port asked by a name) per host. A redirect is the target's choice, and each one
# costs as many requests as the port did by address.
MAX_SITES = 6
# The check whose finding holds for a redirect too: the cookie is set, whatever comes after.
ON_A_REDIRECT = frozenset({"http-insecure-cookie"})
NO_SITE = "the site of this name did not answer"

NO_ANSWER_DETAIL = (
    f"not sent: the port did not answer {SILENT_PORT_LIMIT} checks before it, nor a request "
    "to see whether it answers at all"
)

# Called with the host, service and plugin, and the name to ask by when it is not the address.
type ContextFactory = Callable[..., ProbeContext]
# Does the port answer at all? Asked once, after SILENT_PORT_LIMIT silent checks.
# Called with the host and service, and the name to ask by when it is not the address.
type PortProbe = Callable[..., Awaitable[bool]]
# Before the first request by a name: the host, service and name, what led to it, and why
# the site is not asked after all (empty when it is).
type SiteHook = Callable[[Host, Service, str, str, str], None]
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
    site: str,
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
            site=site,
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


def _where(plugin: Plugin, host: Host, done: _Round) -> str:
    where = f"{plugin.meta.id} on {host.address}:{done.service.port}"
    return f"{where} as {done.site}" if done.site else where


def _page(path: str) -> str:
    return path.rstrip("/")


def _whole_gap(detail: str, met: str) -> str:
    """What a check says it left open, with what its requests ``met``. An exclusion alone
    lets ``diff`` close findings on the other paths, so it must not hide more than that."""
    if not detail.endswith(EXCLUDED) or not met:
        return detail or "no result"
    if not met.endswith(EXCLUDED):
        return met
    return excluded_gap(p for gap in (met, detail) for p in gap.removesuffix(EXCLUDED).split(" ; "))


@dataclass(slots=True)
class _Round:
    """What the checks met on one service, by its address or by one name (``site``)."""

    service: Service
    site: str
    pointers: list[Pointer] = field(default_factory=list)
    moved: dict[str, dict[str, Pointer]] = field(default_factory=dict)  # check -> path -> site
    home: Pointer | None = None  # where the start page is
    front: set[str] = field(default_factory=set)  # where "/" leads on this service itself
    # "/" led to another page of a name that is not the host's: check -> it, and whether that
    # was all it asked for. ``_send_on`` tells a start page from a login service.
    start: dict[str, tuple[Pointer, bool]] = field(default_factory=dict)
    answered: bool = False  # some check got an HTTP answer
    itself: bool = False  # some check got one that was the service's own (``Trail.own``)
    refused: set[str] = field(default_factory=set)  # got one of ``context.SHUT_OUT``
    no_answer: set[str] = field(default_factory=set)
    only_moved: set[str] = field(default_factory=set)  # every answer led to a name
    not_http: set[str] = field(default_factory=set)  # sent no HTTP request
    silent: int = 0  # consecutive checks without an answer
    answers: bool | None = None  # the port probe's verdict, asked at most once

    def add(self, check: str, trail: Trail) -> None:
        front, at = set[str](), "/"
        while (at := trail.via.get(at, "/")) not in {"/", *front}:
            front.add(at)
        self.front |= {_page(path) for path in front}
        trail.follow()
        own = trail.own - trail.moved.keys()
        if trail.start is not None and "/" in own:
            own -= {"/"}
            self.start[check] = trail.start, trail.paths == {"/"}
        self.answered |= trail.answers > 0
        self.itself |= bool(own)
        if trail.moved:
            self.lead_on(check, trail.moved, trail.moved.keys() == trail.paths)
        if trail.refused:
            self.refused.add(check)
        if trail.only_pointed:
            self.only_moved.add(check)
        if not trail.paths:
            self.not_http.add(check)

    def lead_on(self, check: str, moved: dict[str, Pointer], alone: bool) -> None:
        """Note where the paths of a check led; ``alone``: these were all it asked for."""
        sites = list(dict.fromkeys(moved.values()))
        self.pointers += [p for p in (s.site for s in sites) if p not in self.pointers]
        if self.home is None and "/" in moved:
            self.home = moved["/"].site
        self.moved[check] = {REST: sites[0]} if alone and len(sites) == 1 else moved


def _sites(
    first: dict[int, _Round],
    rounds: list[_Round],
    known: Iterable[tuple[int, str]],
    seen: Container[tuple[int, str]],
) -> Iterator[tuple[_Round, str, str]]:
    """The sites still to ask: the service (as its round by address), the name, and why."""
    for done in rounds:
        for p in done.pointers:
            if not p.own:
                continue
            there = first.get(p.port)
            for by_address in (there if there and there.service.tls == p.tls else None, done):
                if by_address is None or (by_address.service.port, p.name) in seen:
                    continue
                yield first[by_address.service.port], p.name, f"port {done.service.port} -> {p.url}"
    for port, name in known:
        if port in first and (port, name) not in seen:
            yield first[port], name, "asked in an earlier scan"


def _shut_out(
    run: CheckRun, done: _Round, rounds: list[_Round], judged: Callable[[Pointer], int]
) -> dict[str, Pointer]:
    """Where a check that a service shut out has to ask instead, path -> site.

    Where the service sends visitors of its start page. When it sends them nowhere, where the
    other ports send visitors of theirs, if that is this port, and per path where they sent
    this check. Failing that, where the service sends anyone. When they name two sites, the
    one that says least counts (``judged``).
    """
    if done.home and done.home.name != run.site:
        return {REST: done.home}
    here = (done.service.tls, done.service.port)
    others = [other for other in rounds if other is not done]
    leading = [p for other in others for p in other.pointers if (p.tls, p.port) == here]
    homes = [other.home for other in others if other.home and other.home in leading]
    out: dict[str, Pointer] = {}
    if at_all := homes or done.pointers:
        out[REST] = min(at_all, key=judged)
    sent = [
        {path: to for path, to in other.moved.get(run.plugin_id, {}).items() if to.site in leading}
        for other in others
    ]
    for path in dict.fromkeys(path for moved in sent for path in moved):
        led = [to for moved in sent if (to := moved.get(path, moved.get(REST)))]
        out[path] = min(led, key=judged)
    return {path: to for path, to in out.items() if to.name != run.site}


def _send_on(result: HostResult, rounds: list[_Round]) -> None:
    """Note on each run where the site is that it could not see (``CheckRun.moved_to``).

    A check is sent on by a redirect. One that was shut out is too, by a service that shows
    nobody anything without the name: a refusal (``context.SHUT_OUT``) where no check got an
    answer of the service's own, or silence where none got any answer at all. Silence of a
    site that was asked by its name is its own.
    """
    where = {(d.service.port, d.site): d for d in rounds if d.service.proto == "tcp"}
    names = {p.name for done in rounds for p in done.pointers}
    for done in rounds:
        for check, (to, alone) in done.start.items():
            if to.name in names:  # other paths lead to that name too: its start page
                done.lead_on(check, done.moved.get(check, {}) | {"/": to}, alone)
            else:  # a login service: this server has no page of its own there
                done.itself = True
    status = {(r.plugin_id, r.port, r.site): r.status for r in result.checks if r.proto == "tcp"}

    def url(to: Pointer) -> str:
        there = where.get((to.port, to.name))
        # The checks asked the site for "/", and that leads to this page.
        return (to.site if there and _page(to.path) in there.front else to).url

    for i, run in enumerate(result.checks):
        at = where.get((run.port or 0, run.site))
        if at is None or run.proto != "tcp" or run.plugin_id in at.not_http:
            continue

        def judged(to: Pointer, check: str = run.plugin_id) -> int:
            """0 when nobody asked the site, 1 when it gave no answer, 2 when it did."""
            # ``web-product`` asks by every name in the one run.
            site = "" if check == PRODUCT_CHECK and to.own else to.name
            return {None: 0, "ran": 2}.get(status.get((check, to.port, site)), 1)

        moved = at.moved.get(run.plugin_id, {})
        silent = run.plugin_id in at.no_answer and not at.answered and not at.site
        refused = run.plugin_id in at.refused and run.status == "ran" and not at.itself
        if REST not in moved and (silent or refused):
            moved = _shut_out(run, at, rounds, judged) | moved
        if moved:
            urls = {path: url(to) for path, to in moved.items()}
            result.checks[i] = run.model_copy(update={"moved_to": urls})


def _weight(f: Finding) -> tuple[float, bool]:
    score = max((c.base_score for c in f.cvss), default=0.0)
    return score, f.confidence is Confidence.CONFIRMED


def _requests(kept: Finding, *copies: Finding) -> str:
    """The requests that showed a finding by any name: ``diff`` looks at each path again."""
    each = [r for f in (kept, *copies) for r in f.evidence.request.split(" ; ") if r]
    return " ; ".join(dict.fromkeys(each))


def _add_round(result: HostResult, second: HostResult, site: str, by_address: _Round) -> None:
    """Add what a service showed when it was asked as ``site``."""
    port = by_address.service.port
    ran = {r.plugin_id for r in second.checks if r.status == "ran"}
    # What the address showed of these is the redirect to this site: the site is what visitors
    # get. But software that named itself there does run there.
    replaced = {
        check
        for check in (ran & by_address.only_moved) - ON_A_REDIRECT
        if any(to.name == site for to in by_address.moved[check].values())
    }
    result.findings[:] = [
        f
        for f in result.findings
        if f.port != port or f.sites or f.component or not replaced & {f.plugin_id, f.via}
    ]
    at = {f.id: i for i, f in enumerate(result.findings)}
    for found in second.findings:
        i = at.get(found.id)
        if i is None:
            result.findings.append(found.model_copy(update={"sites": (site,)}))
            continue
        before = result.findings[i]
        # The worse of the two, then the confirmed one, then the site's own.
        kept = max(found, before, key=_weight)
        sites = dict.fromkeys((*(before.sites or ("",)), site))
        evidence = kept.evidence.model_copy(update={"request": _requests(kept, before, found)})
        result.findings[i] = kept.model_copy(update={"sites": tuple(sites), "evidence": evidence})
    read = {(c.port, c.product, c.version, c.plugin_id): c for c in result.components}
    for part in second.components:
        key = (part.port, part.product, part.version, part.plugin_id)
        sites = {} if key not in read else dict.fromkeys(read[key].sites or ("",))
        read[key] = part.model_copy(update={"sites": (*sites, site)})
    result.components[:] = read.values()
    result.runs += second.runs
    result.notes += second.notes
    result.checks += second.checks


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
        known_sites: Callable[[Host], Iterable[tuple[int, str]]] = lambda host: (),
        on_site: SiteHook = lambda *what: None,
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
        self._known_sites = known_sites  # (port, name): sites an earlier scan asked
        self._on_site = on_site

    def _component(
        self, host: Host, service: Service, by: Finding, part: Component, result: HostResult
    ) -> None:
        result.components.append(
            ComponentSeen(
                host=host.address,
                port=service.port,
                proto=service.proto,
                product=part.key,
                version=part.version,
                plugin_id=by.plugin_id,
                label=part.display_name,
                edition=part.edition,
                seen_at=part.seen_at,
            )
        )
        if part.version and self._on_component is not None:
            via = {"via": by.plugin_id, "component": part.key, "hostname": by.hostname}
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
        rounds: list[_Round] = []
        try:
            for service in host.services:
                await self._round(host, service, "", self._plugins, result, answered, rounds)
            await self._ask_by_name(host, result, rounds, answered)
        finally:
            _send_on(result, rounds)

    async def _ask_by_name(
        self, host: Host, result: HostResult, rounds: list[_Round], answered: dict[str, int]
    ) -> None:
        """Ask again by the names of the host that its redirects gave.

        A server that sends everyone from its address to its own name shows nothing at the
        address. Every HTTP check runs once more with that name as ``Host`` and SNI, on the
        port that sent it on and on the port the redirect names. A name can lead to the next
        (example.org -> www.example.org), so ``rounds`` grows on the way. No comparison of
        the two sites saves a round: they can look the same and still differ in one path.
        """
        first = {done.service.port: done for done in rounds if done.service.proto == "tcp"}
        seen: set[tuple[int, str]] = set()
        asked = 0
        while (
            todo := next(_sites(first, rounds, self._known_sites(host), seen), None)
        ) is not None:
            by_address, name, why = todo
            service = by_address.service
            seen.add((service.port, name))
            plugins = [
                p
                for p in self._plugins
                if p.applies(service)
                # web-product asked by every name already.
                and p.meta.id not in {*by_address.not_http, PRODUCT_CHECK}
            ]
            if not plugins:
                continue
            asked += 1
            skipped = "" if asked <= MAX_SITES else f"more than {MAX_SITES} sites on the host"
            self._on_site(host, service, name, why, skipped)
            if skipped:
                result.notes.append(f"{host.address}:{service.port}: {name} not asked: {skipped}")
                continue
            # Kept apart until the round is over: a host that stops answering in the middle
            # leaves the rest of this site's checks as gaps.
            second = HostResult()
            try:
                if self._port_answers is None or await self._port_answers(host, service, name):
                    await self._round(host, service, name, plugins, second, answered, rounds)
                else:
                    # A dead site must not cost the host: one request that the address
                    # answers settles the circuit breaker.
                    await self._port_answers(host, service)
            finally:
                ran = {run.plugin_id for run in second.checks}
                for plugin in plugins:
                    if plugin.meta.id not in ran:
                        _record(second.checks, host, service, name, plugin, "no_result", NO_SITE)
                _add_round(result, second, name, by_address)

    async def _round(
        self,
        host: Host,
        service: Service,
        site: str,
        plugins: Sequence[Plugin],
        result: HostResult,
        answered: dict[str, int],
        rounds: list[_Round],
    ) -> None:
        """Run the applicable ``plugins`` on one service, asked by its address or, with
        ``site``, by that name. ``rounds`` gets what they met, also when the host stops
        answering on the way."""
        done = _Round(service, site)
        rounds.append(done)
        for plugin in plugins:
            if plugin.applies(service):
                await self._check(host, plugin, done, answered, result)

    async def _check(
        self,
        host: Host,
        plugin: Plugin,
        done: _Round,
        answered: dict[str, int],
        result: HostResult,
    ) -> None:
        service, site = done.service, done.site
        by_name = (site,) if site else ()
        record = partial(_record, result.checks, host, service, site)
        if plugin.meta.id in answered and not site:
            record(plugin, "ran", _answered_on(answered[plugin.meta.id]))
            done.not_http.add(plugin.meta.id)
            return
        where = _where(plugin, host, done)
        if "nmap" in plugin.meta.requires and not self._nmap:
            result.notes.append(f"{where}: not run, needs Nmap")
            record(plugin, "not_run", "needs Nmap")
            done.not_http.add(plugin.meta.id)
            return
        handshake_only = plugin.meta.category == "tls"
        if not handshake_only and done.answers is None and done.silent >= SILENT_PORT_LIMIT:
            done.answers = (
                await self._port_answers(host, service, *by_name)
                if self._port_answers is not None
                else False
            )
        if not handshake_only and done.answers is False:
            result.notes.append(f"{where}: no result (port did not answer)")
            record(plugin, "no_result", NO_ANSWER_DETAIL)
            done.no_answer.add(plugin.meta.id)
            return
        ctx = self._make_context(host, service, plugin, *by_name)
        result.runs += 1
        try:
            await self._run(host, plugin, done, answered, result, ctx)
            if plugin.meta.id == PRODUCT_CHECK:
                await self._check_programs(host, service, ctx, result)
        finally:
            if self._on_run is not None:
                self._on_run(plugin, ctx)
            trail = getattr(ctx, "trail", None) or Trail()
            if plugin.meta.id == PRODUCT_CHECK:
                trail.only_the_start_page()
            done.add(plugin.meta.id, trail)

    async def _run(
        self,
        host: Host,
        plugin: Plugin,
        done: _Round,
        answered: dict[str, int],
        result: HostResult,
        ctx: ProbeContext,
    ) -> None:
        service = done.service
        record = partial(_record, result.checks, host, service, done.site)
        where = _where(plugin, host, done)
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
            gap = _whole_gap(exc.detail, getattr(ctx, "http_gap", ""))
            result.notes.append(f"{where}: no result ({gap})")
            observations = list(exc.observations)
        except (OSError, TimeoutError) as exc:
            # Refused, reset, timed out, TLS failed: the check got no answer.
            result.notes.append(f"{where}: no result ({type(exc).__name__})")
            record(plugin, "no_result", type(exc).__name__)
            done.no_answer.add(plugin.meta.id)
            done.silent += 0 if plugin.meta.category == "tls" else 1
            return
        except Exception as exc:
            # A bug in the plugin, or an answer it could not handle. Visible,
            # but one broken check must not stop the others.
            result.notes.append(f"{where}: plugin error ({type(exc).__name__})")
            log.warning("plugin_error", check=where, error=repr(exc)[:300])
            record(plugin, "error", type(exc).__name__)
            done.silent = 0  # it got an answer, one it could not read
            return
        done.silent = 0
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
                    self._component(host, service, finding, part, result)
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
            _record(result.checks, host, service, "", check, status, detail)
            if status in ("no_result", "error"):
                result.notes.append(f"{check.meta.id} on {where}: {status} ({detail})")
