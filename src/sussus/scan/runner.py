"""Scan execution: discovery, then a port scan per live host.

The runner knows nothing about Nmap or sockets. It drives a ``Scanner`` and
records progress as tasks in the engagement store, so an interrupted scan can
continue where it stopped.

Stopping is always clean. Three things can stop a scan early: the operator
(Ctrl+C sets ``stop``), the end of the engagement's time window, and a fatal
error. In each case work in flight is cancelled (which terminates Nmap),
finished hosts are already saved, and unfinished tasks stay ``pending``.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

import structlog

from sussus.audit.log import AuditError, AuditLog
from sussus.discovery.base import Scanner, ScanTarget
from sussus.discovery.models import Host
from sussus.net.guarded import GuardedNet, UnresolvableHostError
from sussus.plugins.engine import HostResult
from sussus.ratelimit.limiter import HostDegradedError
from sussus.scan.plan import PortSpec, ScanPlan
from sussus.scope.addresses import normalize_ip
from sussus.scope.guard import OutOfScopeError, Reason, ScopeGuard
from sussus.scope.targets import HostnameTarget
from sussus.ssh.checks import config_findings
from sussus.ssh.stage import SshStage
from sussus.store.db import EngagementStore
from sussus.web.crawl import CrawlTarget
from sussus.web.stage import WebOutcome, WebStage, keep_earlier_submissions

log = structlog.get_logger(__name__)

STAGE_DISCOVERY = "discovery"
STAGE_PORTS = "ports"
STAGE_CHECKS = "checks"
STAGE_WEB = "web"  # task target: the origin host; key: the web target label
STAGE_SSH = "ssh"  # task target: the host; one login per host and scan
# Login results that end the host's SSH stage for this scan (task done): a
# retry needs a new scan. Transport failures mark the task failed instead.
_SSH_FAILED = frozenset({"connect_failed", "timeout", "protocol_error"})

type FinalStatus = Literal["completed", "interrupted", "paused"]
_WINDOW_REASONS = (Reason.DENIED_WINDOW_ENDED, Reason.DENIED_WINDOW_NOT_STARTED)


@dataclass(slots=True)
class ScanSummary:
    scan_id: str
    status: FinalStatus
    engine: str
    targets: int = 0
    hosts_up: int = 0
    hosts: list[Host] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    pending: int = 0


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ScanRunner:
    def __init__(
        self,
        *,
        scan_id: str,
        guard: ScopeGuard,
        net: GuardedNet,
        scanner: Scanner,
        store: EngagementStore,
        audit: AuditLog,
        plan: ScanPlan,
        ports: PortSpec,
        stop: asyncio.Event,
        skip_discovery: bool = False,
        clock: Callable[[], datetime] = _utc_now,
        on_host: Callable[[Host], None] | None = None,
        on_ports: Callable[[str, int, int], None] | None = None,
        checks: Callable[[Host], Awaitable[HostResult]] | None = None,
        web: WebStage | None = None,
        ssh: SshStage | None = None,
    ) -> None:
        self._scan_id = scan_id
        self._guard = guard
        self._net = net
        self._scanner = scanner
        self._store = store
        self._audit = audit
        self._plan = plan
        self._ports = ports
        self._stop = stop
        self._skip_discovery = skip_discovery
        self._clock = clock
        self._on_host = on_host
        self._on_ports = on_ports
        self._checks = checks
        self._web = web
        self._ssh = ssh
        self._window_closed = False
        # Set when a stop cut hostname resolution short: part of the scope has
        # no tasks yet, so "no pending tasks" does not mean "done".
        self._unregistered = False
        self._notes: list[str] = []
        self._parallel = guard.engagement.limits.max_hosts_parallel
        # Per address, the in-scope names that resolve to it (_register_targets).
        self._names: dict[str, tuple[str, ...]] = {}
        self._port_numbers: dict[str, str] = {}
        # Per address, the names that led to it earlier in the scan and no longer do.
        self._left: dict[str, list[str]] = {}
        # Per stage and address, the keys its pending tasks were registered with.
        self._keys: dict[str, dict[str, list[str]]] = {}

    # -- stopping -----------------------------------------------------------

    async def _stop_signal(self) -> None:
        """Return when the operator stops the scan or the time window ends."""
        remaining = (self._guard.engagement.info.window.end - self._clock()).total_seconds()
        stop_wait = asyncio.create_task(self._stop.wait())
        try:
            done, _ = await asyncio.wait({stop_wait}, timeout=max(0.0, remaining))
        finally:
            stop_wait.cancel()
        if not done:
            self._window_closed = True

    async def _cancellable[T](self, work: Awaitable[T]) -> T | None:
        """Run ``work``; cancel it and return ``None`` if the scan must stop."""
        task = asyncio.ensure_future(work)
        stopper = asyncio.create_task(self._stop_signal())
        try:
            await asyncio.wait({task, stopper}, return_when=asyncio.FIRST_COMPLETED)
            if not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
                return None
            return task.result()
        finally:
            stopper.cancel()
            if not task.done():
                task.cancel()

    def _should_stop(self) -> bool:
        return self._stop.is_set() or self._window_closed

    def _note(self, message: str) -> None:
        self._notes.append(message)
        log.warning("scan_note", note=message)

    def _handle_out_of_scope(self, exc: OutOfScopeError, what: str) -> None:
        if exc.decision.reason in _WINDOW_REASONS:
            self._window_closed = True
        else:
            self._note(f"{what}: {exc.decision.reason.value}")

    # -- stages -------------------------------------------------------------

    async def _resolve_names(self, known: Mapping[str, set[str]]) -> dict[str, set[str]]:
        """The in-scope hostnames DNS has an answer for, with the addresses of each that
        the guard allows: none when the name now leads out of the scope.

        A name without an answer is left out: what is ``known`` of it still holds."""
        answers: dict[str, set[str]] = {}
        scope = self._guard.engagement.scope
        for entry in scope.include:
            if not isinstance(entry, HostnameTarget):
                continue
            if self._should_stop():
                self._unregistered = True
                break
            try:
                permits = await self._net.authorize_hostname(entry.name, None)
            except UnresolvableHostError:
                earlier = ", ".join(sorted(known.get(entry.name, ())))
                self._note(
                    f"{entry.name}: does not resolve; "
                    + (
                        f"used as resolved earlier in the scan ({earlier})"
                        if earlier
                        else "skipped"
                    )
                )
            except OutOfScopeError as exc:
                self._handle_out_of_scope(exc, f"{entry.name} resolves outside scope; skipped")
                if exc.decision.reason in _WINDOW_REASONS:
                    self._unregistered = True  # not resolved, not refused: redo on resume
                else:
                    answers[entry.name] = set()
            else:
                answers[entry.name] = {str(p.ip) for p in permits}
        return answers

    async def _register_targets(self) -> None:
        """One discovery task per address, and every in-scope name that resolves to it.

        An address is scanned once, however many names it has. All of them are kept:
        an ``ssh.targets`` entry may list any one of them, and a dropped name would be
        a login that silently never happens, or two entries for one host unnoticed.

        A resume runs this again and adds only what is missing. The names are stored
        with the scan, so one that no longer resolves on the resume still counts. One
        that now resolves to other addresses counts for those only: the guard allows
        any private address that comes with a listed name, and the address the name had
        may be another machine's by now.
        """
        # Per name its addresses, as the report reads them too (report/verdict.py).
        stored = self._store.scan_info(self._scan_id).get("resolved_names") or {}
        resolved = {name: set(addresses) for name, addresses in stored.items()}
        registered: set[str] = set()
        for task in self._store.tasks(self._scan_id):
            if task.stage != STAGE_DISCOVERY:
                continue
            if task.status != "skipped":  # skipped: out of scope then, perhaps not now
                registered.add(task.target)
            if task.key and task.key not in stored:
                # The one name kept by a scan begun before all were stored.
                resolved.setdefault(task.key, set()).add(task.target)
        for name, addresses in (await self._resolve_names(resolved)).items():
            self._name_moved(name, resolved.get(name, set()) - addresses, addresses)
            resolved[name] = addresses
        self._store.update_scan_info(
            self._scan_id,
            resolved_names={name: sorted(addresses) for name, addresses in resolved.items()},
        )
        # Names still in scope, the last listed first: SNI and Host use the first.
        order = dict.fromkeys(
            entry.name
            for entry in reversed(self._guard.engagement.scope.include)
            if isinstance(entry, HostnameTarget)
        )
        names: dict[str, list[str]] = {}
        for name in order:
            for address in sorted(resolved.get(name, ())):
                names.setdefault(address, []).append(name)
        self._names = {address: tuple(found) for address, found in names.items()}
        targets = [*(t.address for t in self._plan.targets), *self._names]
        self._store.add_tasks(
            self._scan_id,
            [
                (address, STAGE_DISCOVERY, self._hostname(address) or "")
                for address in dict.fromkeys(targets)
                if address not in registered
            ],
        )
        # Hosts scanned before the stop, when a name of theirs was not known yet, or was
        # theirs and is not any more.
        for host in self._store.hosts(self._scan_id):
            named = self._with_names(host)
            if named != host:
                self._store.save_host(self._scan_id, named)

    def _keep_port_numbers(self) -> None:
        """What "top-1000" stood for, per engine: the diff needs the numbers to say that a
        port was closed when the older scan had another port list."""
        engine, ports = self._scanner.engine, self._scanner.tcp_ports
        if ports and engine not in self._port_numbers:
            self._port_numbers[engine] = ports
            stored = self._store.scan_info(self._scan_id).get("port_numbers") or {}
            self._store.update_scan_info(self._scan_id, port_numbers=stored | {engine: ports})

    def _hostname(self, address: str) -> str | None:
        """The name used for SNI and Host at ``address``."""
        return next(iter(self._names.get(address, ())), None)

    def _name_moved(self, name: str, left: set[str], now: set[str]) -> None:
        """Record that ``name`` no longer leads to the addresses in ``left``."""
        if not left:
            return
        for address in left:
            self._left.setdefault(address, []).append(name)
        before, after = ", ".join(sorted(left)), ", ".join(sorted(now)) or "no address in scope"
        self._note(f"{name}: resolved to {before} earlier in the scan, now to {after}")
        self._audit.write(
            "name_moved",
            {"scan_id": self._scan_id, "hostname": name, "left": sorted(left), "now": sorted(now)},
        )

    def _with_names(self, host: Host) -> Host:
        """``host`` with the in-scope names that lead to it, and any other name it has.

        The later stages authorise the host by these names, so an in-scope name that
        has moved to another address must not stay."""
        listed = self._guard.engagement.scope.include_hostnames
        others = [name for name in host.hostnames if name not in listed]
        names = dict.fromkeys([*self._names.get(host.address, ()), *others])
        return host.model_copy(update={"hostnames": tuple(names)})

    def _pending(self, stage: str) -> list[ScanTarget]:
        """The addresses with a pending task in ``stage``, each once."""
        keys: dict[str, list[str]] = {}
        for task in self._store.tasks(self._scan_id, "pending"):
            if task.stage == stage:
                keys.setdefault(task.target, []).append(task.key)
        self._keys[stage] = keys
        return [ScanTarget(normalize_ip(address), self._hostname(address)) for address in keys]

    def _mark(
        self,
        target: ScanTarget,
        stage: str,
        status: Literal["done", "skipped", "failed"],
        detail: str,
    ) -> None:
        address = str(target.address)
        for key in self._keys.get(stage, {}).get(address, [""]):
            self._store.mark_task(self._scan_id, address, stage, key, status, detail)

    def _in_scope(self, targets: list[ScanTarget], stage: str) -> list[ScanTarget]:
        """Targets the current engagement still covers; the rest are marked skipped.

        On a resume, a task can name a host that is no longer in scope: the scope was
        narrowed, or the host was in scope through a name that has moved. Discovery is
        one batch, which the guard refuses as a whole, so such a task would stay
        pending (and the scan incomplete) forever. The window is the caller's
        business: it pauses, not skips.
        """
        kept: list[ScanTarget] = []
        for target in targets:
            decision = self._guard.check(
                target.address, hostname=target.hostname, ignore_window=True
            )
            if decision.allowed:
                kept.append(target)
                continue
            self._audit.write("scope_denied", decision.as_audit())
            self._close(target, stage, decision.reason.value)
        return kept

    def _close(self, target: ScanTarget, stage: str, reason: str) -> None:
        """End a pending task that cannot run any more, with the reason."""
        names = self._left.get(str(target.address))
        if names:
            reason += f" ({', '.join(names)} no longer resolves to it)"
        self._note(f"{target.address}: {stage} skipped: {reason}")
        self._mark(target, stage, "skipped", reason)

    def _pending_hosts(self, stage: str, hosts: Mapping[str, Host], gone: str) -> list[Host]:
        """The hosts with a pending task in ``stage``.

        A task that none of ``hosts`` matches any more is closed with the reason
        ``gone``: left pending, it would keep the scan from ever completing."""
        found: list[Host] = []
        for target in self._in_scope(self._pending(stage), stage):
            host = hosts.get(str(target.address))
            if host is None:
                self._close(target, stage, gone)
            else:
                found.append(host)
        return found

    async def _discover(self) -> None:
        pending = self._in_scope(self._pending(STAGE_DISCOVERY), STAGE_DISCOVERY)
        if not pending or self._should_stop():
            return
        if self._skip_discovery:
            up = {str(t.address): "assumed up (--skip-discovery)" for t in pending}
        else:
            try:
                result = await self._cancellable(self._scanner.discover(pending))
            except OutOfScopeError as exc:
                self._handle_out_of_scope(exc, "host discovery")
                return
            except AuditError:
                raise  # cannot record: stop the scan
            except Exception as exc:
                # E.g. every Nmap run failed. Discovery stays pending so that
                # a resume retries it; nothing is scanned on a guess.
                self._note(f"host discovery failed: {exc}"[:300])
                log.exception("discovery_failed")
                return
            if result is None:
                return  # stopped: discovery tasks stay pending and are redone on resume
            up = result
        live: list[tuple[str, str, str]] = []
        for target in pending:
            address = str(target.address)
            reason = up.get(address)
            self._mark(target, STAGE_DISCOVERY, "done", f"up: {reason}" if reason else "down")
            if reason:
                live.append((address, STAGE_PORTS, target.hostname or ""))
        self._store.add_tasks(self._scan_id, live)
        self._audit.write(
            "discovery_done",
            {"scan_id": self._scan_id, "probed": len(pending), "up": sorted(up)},
            durable=True,
        )

    async def _scan_one(self, target: ScanTarget, gate: asyncio.Semaphore) -> None:
        async with gate:
            if self._should_stop():
                return
            try:
                on_ports = self._on_ports
                if on_ports is None:
                    host = await self._scanner.scan_host(target, self._ports)
                else:
                    address = str(target.address)
                    host = await self._scanner.scan_host(
                        target,
                        self._ports,
                        progress=lambda done, total: on_ports(address, done, total),
                    )
            except OutOfScopeError as exc:
                self._handle_out_of_scope(exc, f"{target.address}")
                if not self._window_closed:
                    self._mark(target, STAGE_PORTS, "skipped", exc.decision.reason.value)
                return
            except AuditError:
                raise  # cannot record: stop the scan
            except Exception as exc:
                # One broken host must not take the whole scan down.
                self._mark(target, STAGE_PORTS, "failed", f"{type(exc).__name__}: {exc}"[:300])
                self._note(f"{target.address}: scan failed ({type(exc).__name__})")
                log.exception("host_scan_failed", host=str(target.address))
                return
            host = self._with_names(host)
            self._store.save_host(self._scan_id, host)
            self._keep_port_numbers()
            self._mark(target, STAGE_PORTS, "done", host.note or "complete")
            self._audit.write(
                "host_scanned",
                {
                    "scan_id": self._scan_id,
                    "host": host.address,
                    "open": [f"{s.port}/{s.proto}" for s in host.services],
                    "complete": host.complete,
                },
            )
            if self._on_host is not None:
                self._on_host(host)

    async def _scan_ports(self, targets: Sequence[ScanTarget]) -> None:
        if not targets or self._should_stop():
            return
        # Discovery has told which hosts are up: an address range with one
        # live host gives that host the whole budget, not a tenth of it.
        rate = self._scanner.share_port_budget(len(targets))
        self._audit.write(
            "port_budget",
            {"scan_id": self._scan_id, "hosts": len(targets), "probes_per_second_per_host": rate},
        )
        gate = asyncio.Semaphore(self._parallel)

        async def all_hosts() -> None:
            await asyncio.gather(*(self._scan_one(t, gate) for t in targets))

        await self._cancellable(all_hosts())

    async def _check_one(self, host: Host, gate: asyncio.Semaphore) -> None:
        assert self._checks is not None
        target = ScanTarget(normalize_ip(host.address))
        async with gate:
            if self._should_stop():
                return
            try:
                result = await self._checks(host)
            except AuditError:
                raise  # cannot record: stop the scan
            except OutOfScopeError as exc:
                self._handle_out_of_scope(exc, f"checks on {host.address}")
                if not self._window_closed:
                    self._mark(target, STAGE_CHECKS, "skipped", exc.decision.reason.value)
                return
            except HostDegradedError:
                # The check engine returns a partial result instead; this is
                # for a check function that does not.
                self._note(f"{host.address}: stopped answering during checks; remaining skipped")
                self._mark(target, STAGE_CHECKS, "skipped", "host stopped answering")
                return
            except Exception as exc:
                self._mark(target, STAGE_CHECKS, "failed", f"{type(exc).__name__}: {exc}"[:300])
                self._note(f"{host.address}: checks failed ({type(exc).__name__})")
                log.exception("host_checks_failed", host=host.address)
                return
            # A host that stopped answering keeps what was found before; the
            # task stays "skipped", so the report lists it as incomplete.
            self._store.save_findings(self._scan_id, result.findings)
            self._store.save_check_runs(self._scan_id, result.checks)
            # The name these checks asked about (SNI, the zone), for the diff: a resume can
            # change the host's names after the checks are done. No await in between, so
            # hosts checked in parallel do not overwrite each other.
            asked = dict(self._store.scan_info(self._scan_id).get("checked_names") or {})
            asked[host.address] = self._guard.listed_name(host.hostnames)
            self._store.update_scan_info(self._scan_id, checked_names=asked)
            self._store.save_components(self._scan_id, result.components)
            self._store.save_programs(self._scan_id, result.programs)
            for note in result.notes:
                if "plugin error" in note or "needs Nmap" in note:
                    self._note(note)
            counts = f"{result.runs} check(s), {len(result.findings)} finding(s)"
            if result.degraded:
                self._note(f"{host.address}: stopped answering during checks; remaining skipped")
                self._mark(
                    target, STAGE_CHECKS, "skipped", f"host stopped answering after {counts}"
                )
            else:
                self._mark(target, STAGE_CHECKS, "done", counts)
            self._audit.write(
                "host_checked",
                {
                    "scan_id": self._scan_id,
                    "host": host.address,
                    "checks_run": result.runs,
                    "findings": sorted({f.plugin_id for f in result.findings}),
                    "degraded": result.degraded,
                    "notes": result.notes[:50],
                },
            )

    async def _run_checks(self) -> None:
        if self._checks is None:
            return
        hosts = {h.address: h for h in self._store.hosts(self._scan_id) if h.services}
        # Registered before the stop test: a Ctrl+C right after the port stage
        # must leave the checks pending, not a "completed" scan without them.
        self._store.add_tasks(self._scan_id, [(a, STAGE_CHECKS, "") for a in hosts])
        if self._should_stop():
            return
        pending = self._pending_hosts(STAGE_CHECKS, hosts, "the host has no open services")
        if not pending:
            return
        gate = asyncio.Semaphore(self._parallel)

        async def all_hosts() -> None:
            await asyncio.gather(*(self._check_one(h, gate) for h in pending))

        await self._cancellable(all_hosts())

    async def _ssh_one(self, host: Host, gate: asyncio.Semaphore) -> None:
        assert self._ssh is not None
        target = ScanTarget(normalize_ip(host.address))
        async with gate:
            if self._should_stop():
                return
            try:
                result = await self._ssh.run(host)
            except AuditError:
                raise  # cannot record: stop the scan
            except OutOfScopeError as exc:
                self._handle_out_of_scope(exc, f"ssh on {host.address}")
                if not self._window_closed:
                    self._mark(target, STAGE_SSH, "skipped", exc.decision.reason.value)
                return
            except HostDegradedError:
                self._note(f"{host.address}: stopped answering; ssh skipped")
                self._mark(target, STAGE_SSH, "skipped", "host stopped answering")
                return
            except Exception as exc:
                # Only the type: the SSH layer's own failures carry fixed codes,
                # anything else may quote what it should not.
                self._mark(target, STAGE_SSH, "failed", type(exc).__name__)
                self._note(f"{host.address}: ssh failed ({type(exc).__name__})")
                log.error("host_ssh_failed", host=host.address, error=type(exc).__name__)
                return
            self._store.save_ssh_host(self._scan_id, host.address, result.record())
            # Level config's findings need no database (packages are matched
            # after the scan, in service.scan.finalize_findings).
            self._store.save_findings(self._scan_id, config_findings(result, self._clock()))
            detail = result.status
            if result.logged_in:
                detail = (
                    f"{len(result.packages)} package(s)"
                    if result.platform != "windows"
                    else f"Windows build {result.windows.version if result.windows else 'unknown'}"
                ) + ("" if result.inventory_complete else ", inventory incomplete")
            else:
                self._note(f"{host.address}: ssh login not done ({result.status})")
            for note in result.notes:
                self._note(f"{host.address}: ssh: {note}")
            failed = result.status in _SSH_FAILED
            self._mark(target, STAGE_SSH, "failed" if failed else "done", detail)
            self._audit.write(
                "ssh_host_done",
                {
                    "scan_id": self._scan_id,
                    "ip": host.address,
                    "status": result.status,
                    "os": None if result.os is None else f"{result.os.id} {result.os.version_id}",
                    "packages": len(result.packages),
                    "inventory_complete": result.inventory_complete,
                },
            )

    async def _run_ssh(self) -> None:
        if self._ssh is None or not self._ssh.plan.enabled:
            return
        hosts = {h.address: h for h in self._store.hosts(self._scan_id) if self._ssh.wants(h)}
        # Registered before the stop test, as for the checks.
        self._store.add_tasks(self._scan_id, [(a, STAGE_SSH, "") for a in hosts])
        if self._should_stop():
            return
        gone = "no ssh.targets entry names this host any more"
        pending = self._pending_hosts(STAGE_SSH, hosts, gone)
        if not pending:
            return
        gate = asyncio.Semaphore(self._parallel)

        async def all_hosts() -> None:
            await asyncio.gather(*(self._ssh_one(h, gate) for h in pending))

        await self._cancellable(all_hosts())

    async def _web_one(self, target: CrawlTarget, gate: asyncio.Semaphore) -> None:
        assert self._web is not None
        host = target.origin.host

        def mark(status: Literal["done", "skipped", "failed"], detail: str) -> None:
            self._store.mark_task(self._scan_id, host, STAGE_WEB, target.label, status, detail)

        async with gate:
            if self._should_stop():
                return
            try:
                try:
                    outcome = await self._web.run(target)
                except BaseException:
                    # An error, a stop or the window closing after form POSTs:
                    # what was sent is still stored (data left behind).
                    self._keep_partial_web(target)
                    raise
            except AuditError:
                raise  # cannot record: stop the scan
            except OutOfScopeError as exc:
                self._handle_out_of_scope(exc, f"web target {target.label}")
                if not self._window_closed:
                    mark("skipped", exc.decision.reason.value)
                return
            except UnresolvableHostError:
                self._note(f"web target {target.label}: host does not resolve; skipped")
                mark("skipped", "does not resolve")
                return
            except HostDegradedError:
                self._note(f"web target {target.label}: stopped answering; skipped")
                mark("skipped", "host stopped answering")
                return
            except Exception as exc:
                mark("failed", f"{type(exc).__name__}: {exc}"[:300])
                self._note(f"web target {target.label}: failed ({type(exc).__name__})")
                log.exception("web_target_failed", target=target.label)
                return
            self._save_web(target, outcome)
            mark("done", f"{len(outcome.pages)} page(s), {len(outcome.findings)} finding(s)")
            self._audit.write(
                "web_target_done",
                {
                    "scan_id": self._scan_id,
                    **{k: v for k, v in outcome.summary.items() if k != "skipped"},
                    "findings": sorted({f.plugin_id for f in outcome.findings}),
                },
            )

    def _save_web(self, target: CrawlTarget, outcome: WebOutcome) -> None:
        earlier = [
            s for s in self._store.web_targets(self._scan_id) if s.get("label") == target.label
        ]
        if earlier:  # a target redone on resume
            keep_earlier_submissions(earlier[0], outcome.summary)
        self._store.save_web_target(self._scan_id, target.label, outcome.summary, outcome.pages)
        if outcome.findings:
            self._store.save_findings(self._scan_id, outcome.findings)
        for note in outcome.notes:
            self._note(note)

    def _keep_partial_web(self, target: CrawlTarget) -> None:
        assert self._web is not None
        partial = self._web.interrupted(target)
        if partial is None:
            return
        try:
            self._save_web(target, partial)
        except Exception:
            log.exception("web_partial_not_saved", target=target.label)

    def _close_web(self, web: WebStage, host: str, label: str, hosts: Sequence[Host]) -> None:
        """End a pending task whose target the stage no longer has.

        A service found by its address leaves the targets when the scan learns the host's
        name on a resume and a listed target has that name. The listed target's own task
        says how the service was tested, so this one is done, not a gap of its own."""
        listed = web.covered_by(label, hosts)
        if listed is not None:
            detail = f"covered by the listed target {listed}"
            self._store.mark_task(self._scan_id, host, STAGE_WEB, label, "done", detail)
            return
        detail = "no longer a web target of this scan"
        self._note(f"web target {label}: {detail}; skipped")
        self._store.mark_task(self._scan_id, host, STAGE_WEB, label, "skipped", detail)

    async def _run_web(self) -> None:
        if self._web is None or not self._web.plan.enabled:
            return
        hosts = self._store.hosts(self._scan_id)
        targets = {t.label: t for t in self._web.targets(hosts)}
        # Registered before the stop test, as for the checks.
        self._store.add_tasks(
            self._scan_id, [(t.origin.host, STAGE_WEB, t.label) for t in targets.values()]
        )
        if self._should_stop():
            return
        pending: list[CrawlTarget] = []
        for task in self._store.tasks(self._scan_id, "pending"):
            if task.stage != STAGE_WEB:
                continue
            if task.key in targets:
                pending.append(targets[task.key])
            else:
                self._close_web(self._web, task.target, task.key, hosts)
        if not pending:
            return
        gate = asyncio.Semaphore(self._parallel)

        async def all_targets() -> None:
            await asyncio.gather(*(self._web_one(t, gate) for t in pending))

        await self._cancellable(all_targets())

    # -- entry point --------------------------------------------------------

    async def run(self, *, resume: bool = False) -> ScanSummary:
        engine = self._scanner.describe()
        self._audit.write(
            "scan_resume" if resume else "scan_start",
            {
                "scan_id": self._scan_id,
                "engagement_id": self._guard.engagement.info.id,
                "engagement_sha256": self._guard.engagement_sha256,
                "engine": engine,
                "ports": self._ports.raw,
                "planned_targets": len(self._plan.targets),
                "skip_discovery": self._skip_discovery,
            },
            durable=True,
        )
        outside_window = self._guard.engagement.info.window.state(self._clock()) != "open"
        if outside_window:
            self._window_closed = True
        else:
            # Also on resume: a stop during hostname resolution registered only
            # part of the scope. Registering again only adds what is missing.
            await self._register_targets()
            await self._discover()
            await self._scan_ports(self._in_scope(self._pending(STAGE_PORTS), STAGE_PORTS))
            await self._run_checks()
            await self._run_ssh()
            await self._run_web()

        # Partial failures an engine survived (e.g. one Nmap batch of several).
        for warning in getattr(self._scanner, "warnings", ()):
            self._note(str(warning))
        engine = self._scanner.describe()  # may be more precise after the scan
        pending = len(self._store.tasks(self._scan_id, "pending"))
        unfinished = pending > 0 or self._unregistered
        status: FinalStatus
        if outside_window or (self._window_closed and unfinished):
            status = "paused"
            self._note("time window is closed: scan paused, resume inside the window")
        elif self._stop.is_set() and unfinished:
            status = "interrupted"
        elif unfinished:
            status = "interrupted"
            self._note(f"{pending} task(s) did not finish")
        else:
            status = "completed"
        self._store.set_scan_status(self._scan_id, status)

        hosts = self._store.hosts(self._scan_id)
        all_tasks = self._store.tasks(self._scan_id)
        summary = ScanSummary(
            scan_id=self._scan_id,
            status=status,
            engine=engine,
            targets=sum(1 for t in all_tasks if t.stage == STAGE_DISCOVERY),
            hosts_up=sum(1 for t in all_tasks if t.stage == STAGE_PORTS),
            hosts=hosts,
            notes=list(self._notes),
            pending=pending,
        )
        self._audit.write(
            "scan_end",
            {
                "scan_id": self._scan_id,
                "status": status,
                "targets": summary.targets,
                "hosts_up": summary.hosts_up,
                "hosts_scanned": len(hosts),
                "pending_tasks": pending,
                "notes": summary.notes,
            },
            durable=True,
        )
        return summary
