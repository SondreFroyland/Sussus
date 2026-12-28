"""Discovery engine that drives Nmap.

Nmap is only ever started through ``GuardedNet.run_nmap``, which authorises
each address with the scope guard and hands Nmap nothing but the IP literals
that passed. This module adds three things on top: it builds every command
with ``sussus.net.nmap.build_command`` (the allow-list), it repeats the
engagement's exclusions as ``--exclude``, and it refuses to believe Nmap
about any host it did not ask about. A host in the output that was not
among the addresses the scope guard let through is written to the audit log
and dropped, and the run counts as failed: output that names a host nobody
asked about is not trusted to be complete about the hosts that were.

TCP ports take two runs: a sweep that finds the open ports, then service
detection on those alone. If the second fails, the open ports are kept and
the host is marked incomplete.

A failed or interrupted Nmap run never raises for a single host: the host is
returned as incomplete with a note saying what happened.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, replace
from typing import Final, Literal

import structlog

from sussus.discovery.base import PortProgress, ScanTarget
from sussus.discovery.models import Host, Service
from sussus.discovery.nmap_xml import (
    NmapHost,
    NmapOutputError,
    NmapRun,
    parse_nmap_xml,
    sanitize_text,
)
from sussus.engagement.models import Limits
from sussus.net.backend import NmapCommand
from sussus.net.guarded import GuardedNet
from sussus.net.nmap import (
    DISCOVERY_TCP_PORTS,
    MAX_RETRIES,
    UDP_PORTS,
    NmapInfo,
    NmapOptionError,
    build_command,
)
from sussus.scan.plan import PlanError, PortSpec, parse_ports, port_rate_per_host
from sussus.scope.addresses import IPNetwork, normalize_ip

log = structlog.get_logger(__name__)

# Addresses per discovery run. Small enough that one failed run costs little
# and that the command line stays short.
DISCOVERY_CHUNK: Final = 256
# Time allowed for Nmap to start, finish version detection after its own
# --host-timeout fired, and write its output.
RUN_GRACE_S: Final = 60.0
DISCOVERY_BASE_TIMEOUT_S: Final = 300.0
# Probes the TCP sweep keeps outstanding to one host, as many as the connect
# engine (MAX_PORT_WORKERS). A firewall that drops probes makes each one wait
# for its timeout, so with per_host_concurrency (2) the sweep ran far below
# the port-scan budget. Service detection keeps per_host_concurrency.
SWEEP_PARALLELISM: Final = 8
# Service detection gets what the sweep left of the host timeout, but at least this.
MIN_DETECTION_S: Final = 60.0
_MAX_NOTE: Final = 300
_MAX_STDERR: Final = 200


# The <taskprogress> tasks that are the port scan itself (names as Nmap 7.94
# writes them, checked 2026-12-07). Others (Service scan, NSE) come after it.
_PORT_TASKS: Final = frozenset({"Connect Scan", "SYN Stealth Scan", "UDP Scan"})
_SCANINFO = re.compile(rb'<scaninfo [^>]*\bnumservices="(\d{1,6})"')
_TASK = re.compile(rb'<taskprogress task="([^"]{1,64})"[^>]*?\bpercent="(\d{1,3}(?:\.\d{1,4})?)"')
_TAIL: Final = 512

# Sees Nmap's stdout as it arrives (net.backend.OutputListener).
type OutputListener = Callable[[bytes], None]


class _PortCount:
    """Ports checked on one host, read from Nmap's XML as it arrives.

    Nmap reports a percentage of its port-scan task, so the count is that
    share of the run's ports (``<scaninfo numservices>``). A run's ports count
    in full once the run has ended, whatever it reported before."""

    def __init__(self, progress: PortProgress, expected: list[int]) -> None:
        self._progress = progress
        self._expected = expected  # ports per run, replaced by Nmap's own count
        self._run = -1
        self._done_before = 0
        self._in_run = 0
        self._tail = b""
        self._report()

    def _report(self) -> None:
        self._progress(self._done_before + self._in_run, sum(self._expected))

    def listener(self) -> OutputListener:
        self._run += 1
        self._in_run = 0
        self._tail = b""
        return self._feed

    def _feed(self, chunk: bytes) -> None:
        text = self._tail + chunk
        # Keep an unfinished element for the next chunk; a complete one ends in ">".
        cut = text.rfind(b">") + 1
        self._tail = text[cut:][-_TAIL:]
        for match in _SCANINFO.finditer(text, 0, cut):
            if self._run < len(self._expected):
                self._expected[self._run] = int(match.group(1))
        ports = self._expected[self._run] if self._run < len(self._expected) else 0
        changed = False
        for match in _TASK.finditer(text, 0, cut):
            task = match.group(1).decode("ascii", "replace")
            share = 1.0 if task not in _PORT_TASKS else min(float(match.group(2)), 100.0) / 100
            count = max(self._in_run, round(share * ports))
            if count != self._in_run:
                self._in_run, changed = count, True
        if changed:
            self._report()

    def run_ended(self) -> None:
        if 0 <= self._run < len(self._expected):
            self._done_before += self._expected[self._run]
        self._in_run = 0
        self._report()


def top_port_numbers(xml: str) -> tuple[int, ...]:
    """The TCP ports a run without a target was for (``net.nmap.list_top_ports``); none when
    the output does not say."""
    try:
        return parse_ports(parse_nmap_xml(xml.encode()).tcp_ports).ports
    except (NmapOutputError, PlanError):
        return ()


class NmapRunError(RuntimeError):
    """Host discovery could not be carried out at all (not: a host is down)."""


@dataclass(frozen=True, slots=True)
class _Outcome:
    """What one Nmap run produced, with the reason when it went wrong."""

    run: NmapRun | None
    problem: str = ""  # empty when Nmap ran to completion and the output parsed


class NmapScanner:
    engine: Literal["nmap", "connect"] = "nmap"

    def __init__(
        self,
        net: GuardedNet,
        info: NmapInfo,
        limits: Limits,
        exclude_networks: Sequence[IPNetwork] = (),
        *,
        port_rate: float = 0.0,
        top_ports: Collection[int] = (),
    ) -> None:
        self._net = net
        # What Nmap's --top-ports stands for, for a scan that adds ports to them; see
        # ``top_port_numbers``.
        self._top_ports = frozenset(top_ports)
        # Probes per second for one host. The plan's rate (ScanPlan.port_rate)
        # until share_port_budget knows how many hosts are up; 0: the budget
        # split over max_hosts_parallel.
        self._port_rate = port_rate
        self._info = info
        self._limits = limits
        self._exclude = tuple(exclude_networks)
        # Fail before the first packet, not in the middle of a scan: limits or
        # exclusions that cannot be expressed as Nmap options raise here.
        for ipv6 in (False, True):
            build_command(
                info,
                mode="discovery",
                ipv6=ipv6,
                max_rate=limits.port_scan_pps,
                host_timeout_s=limits.host_timeout_s,
                exclude_networks=self._exclude,
            )
        # Why each host was considered up, so that the port scan (which runs
        # with -Pn and would only say "user-set") can report the real reason.
        self._up_reasons: dict[str, str] = {}
        self.tcp_ports = ""
        self._warnings: list[str] = []

    @property
    def warnings(self) -> tuple[str, ...]:
        """Problems that did not fit in a result, e.g. a failed discovery run."""
        return tuple(self._warnings)

    def describe(self) -> str:
        if self._info.privileged and self._info.wsl:
            how = (
                "TCP connect scan with version detection, no UDP scan "
                "(WSL: replies to raw port probes are unreliable; discovery as root)"
            )
        elif self._info.privileged:
            how = (
                "TCP SYN scan with version detection, "
                f"UDP scan of {len(UDP_PORTS)} common ports (privileged)"
            )
        else:
            how = "TCP connect scan with version detection (unprivileged)"
        return f"Nmap {self._info.version_text}, {how}"

    # -- running Nmap -------------------------------------------------------

    def _numbers(self, spec: PortSpec) -> PortSpec:
        """``spec`` as one Nmap run can take it: a top-N with ports added is a plain list."""
        if spec.top is None or not spec.ports:
            return spec
        if not self._top_ports:
            message = "Nmap did not say which ports are its most common: the checks' own "
            message += f"ports were left out of {spec.raw}"
            if message not in self._warnings:
                self._warn(message)
            return replace(spec, ports=())
        return replace(spec, top=None, ports=tuple(sorted(self._top_ports.union(spec.ports))))

    def _warn(self, message: str) -> None:
        self._warnings.append(message)
        log.warning("nmap_scanner", problem=message)

    async def _run(
        self,
        command: NmapCommand,
        requested: Sequence[ScanTarget],
        run_timeout: float,
        purpose: str,
        on_output: OutputListener | None = None,
    ) -> _Outcome:
        """Run Nmap and parse its output. Only scope errors propagate."""
        # What Nmap may legitimately report on: the requested addresses that
        # the scope allows, not everything that was requested. run_nmap drops
        # denied targets without saying which, so the same question is put to
        # the guard here. check() mints no permit and reports nothing, so no
        # decision is audited twice; the denials themselves are recorded by
        # run_nmap, which is why it still gets the full list. The time window
        # is left out on purpose: whether the run may start is run_nmap's
        # decision alone. Reading the clock a second time here could disagree
        # with it at the moment the window opens, and a legitimate run would
        # then have every result thrown away as "not asked for".
        asked = {
            str(target.address)
            for target in requested
            if self._net.in_scope(target.address, hostname=target.hostname)
        }
        try:
            result = await self._net.run_nmap(
                command,
                [target.address for target in requested],
                run_timeout=run_timeout,
                purpose=purpose,
                on_output=on_output,
                hostnames={str(t.address): t.hostname for t in requested if t.hostname},
            )
        except TimeoutError:
            # The backend has already terminated Nmap; its output is gone.
            return _Outcome(None, f"Nmap did not finish within {run_timeout:.0f} s and was stopped")
        except OSError as exc:
            return _Outcome(None, f"Nmap could not be started ({type(exc).__name__})")

        try:
            # In a worker thread: a host that answers on every port yields
            # tens of megabytes of XML, and parsing that takes seconds. On
            # the event loop it would stall Ctrl+C handling, the time-window
            # check and every other host's scan for that long. The parser is
            # a pure function with no shared state.
            run = await asyncio.to_thread(parse_nmap_xml, result.stdout)
        except NmapOutputError as exc:
            detail = sanitize_text(result.stderr.decode("utf-8", errors="replace"), _MAX_STDERR)
            problem = f"Nmap exited with status {result.returncode}: " if result.returncode else ""
            return _Outcome(None, f"{problem}{exc}" + (f" [{detail}]" if detail else ""))

        unexpected = sorted(host.address for host in run.hosts if host.address not in asked)
        if unexpected:
            # Defence in depth: Nmap was given IP literals and -n, so this
            # should be impossible. If it happens, those hosts are dropped
            # and the run is reported as failed further down.
            self._net.audit(
                "nmap_unexpected_host",
                {"purpose": purpose, "hosts": unexpected, "requested": sorted(asked)},
            )
            run = NmapRun(
                version=run.version,
                hosts=tuple(host for host in run.hosts if host.address in asked),
                warnings=run.warnings,
                truncated=run.truncated,
                finished=run.finished,
                error=run.error,
                hosts_up=run.hosts_up,
                hosts_down=run.hosts_down,
                hosts_total=run.hosts_total,
            )
        if run.warnings:
            self._net.audit(
                "nmap_output_warnings", {"purpose": purpose, "warnings": list(run.warnings)}
            )

        if unexpected:
            # Not a complete result even when Nmap exited cleanly: its host
            # counters include the foreign hosts, so "the target is missing
            # from an --open scan" can no longer be read as "nothing is open".
            return _Outcome(run, f"Nmap reported {len(unexpected)} host(s) that were not asked for")
        if result.returncode != 0:
            return _Outcome(run, f"Nmap exited with status {result.returncode}")
        if run.error:
            return _Outcome(run, f"Nmap reported an error: {run.error}")
        if run.truncated or not run.finished:
            return _Outcome(run, "Nmap output is incomplete")
        return _Outcome(run)

    # -- host discovery -----------------------------------------------------

    def _discovery_timeout(self, hosts: int, rate: float) -> float:
        # Worst case every probe to every address is sent and retransmitted.
        packets = hosts * (len(DISCOVERY_TCP_PORTS) + 1) * (1 + MAX_RETRIES)
        return DISCOVERY_BASE_TIMEOUT_S + 4 * packets / rate

    async def discover(self, targets: Sequence[ScanTarget]) -> dict[str, str]:
        wanted: dict[str, ScanTarget] = {}
        for target in targets:
            address = normalize_ip(target.address)
            wanted.setdefault(str(address), ScanTarget(address, target.hostname))

        rate = self._limits.port_scan_pps
        found: dict[str, str] = {}
        runs = 0
        failures: list[str] = []
        # One address family per run: Nmap needs -6 for IPv6 and then accepts
        # nothing else.
        for version in (4, 6):
            family = [t for t in wanted.values() if t.address.version == version]
            for start in range(0, len(family), DISCOVERY_CHUNK):
                chunk = family[start : start + DISCOVERY_CHUNK]
                command = build_command(
                    self._info,
                    mode="discovery",
                    ipv6=version == 6,
                    max_rate=rate,
                    host_timeout_s=self._limits.host_timeout_s,
                    exclude_networks=self._exclude,
                )
                purpose = f"host discovery (IPv{version})"
                # OutOfScopeError (every address of the run denied, typically
                # because the time window closed) propagates on purpose. The
                # caller then leaves discovery unfinished, which is safer than
                # a partial answer that reads as "the other hosts are down".
                outcome = await self._run(
                    command, chunk, self._discovery_timeout(len(chunk), rate), purpose
                )
                runs += 1
                if outcome.problem:
                    message = f"{purpose} of {len(chunk)} address(es): {outcome.problem}"
                    failures.append(message)
                    self._net.audit(
                        "nmap_run_failed",
                        {
                            "purpose": purpose,
                            "problem": outcome.problem,
                            "targets": [str(t.address) for t in chunk],
                        },
                    )
                    self._warn(message)
                if outcome.run is None:
                    continue
                # Hosts that a partly failed run did report are still real.
                for host in outcome.run.hosts:
                    if host.up:
                        found[host.address] = host.reason or "up"

        if runs and len(failures) == runs and not found:
            # Returning {} here would claim "no host is up" when in fact
            # nothing was tested. That is an engine failure, not a result.
            raise NmapRunError(f"host discovery failed: {failures[0]}"[:_MAX_NOTE])
        self._up_reasons.update(found)
        return found

    # -- port scan ----------------------------------------------------------

    async def _scan_protocol(
        self,
        target: ScanTarget,
        command: NmapCommand,
        label: str,
        purpose: str,
        *,
        open_only: bool,
        host_timeout: float,
        count: _PortCount | None = None,
        sweep: bool = False,
    ) -> tuple[NmapHost | None, str]:
        """Run one port scan. Returns the host record and a note ("" = complete)."""
        try:
            outcome = await self._run(
                command,
                [target],
                host_timeout + RUN_GRACE_S,
                purpose,
                on_output=None if count is None else count.listener(),
            )
        finally:
            if count is not None:
                count.run_ended()
        run = outcome.run
        host = run.host(str(target.address)) if run is not None else None
        if sweep and run is not None:
            self.tcp_ports = run.tcp_ports or self.tcp_ports
        if outcome.problem:
            return host, f"{label}: {outcome.problem}"
        if host is None:
            # With --open Nmap leaves out hosts that have no open port
            # (nmap.cc: "--open means don't show any hosts without open
            # ports"), so on a run that ended normally and counted the host
            # as scanned, absence is a result: nothing is open. Otherwise the
            # host was not scanned and the result is incomplete.
            if open_only and run is not None and (run.hosts_up or 0) >= 1:
                return None, ""
            return None, f"{label}: host is missing from the Nmap output"
        if host.timed_out:
            return host, (
                f"{label}: gave up after the host timeout of "
                f"{host_timeout:.0f} s; no ports reported"
            )
        if not host.up:
            # With -Pn every target is "up" by definition, so any other
            # state means Nmap did not scan the host's ports.
            return host, f"{label}: Nmap reported the host as {host.state}"
        return host, ""

    def share_port_budget(self, hosts: int) -> float:
        self._port_rate = port_rate_per_host(self._limits, hosts, deferred=False)
        return self._port_rate

    async def scan_host(
        self, target: ScanTarget, ports: PortSpec, progress: PortProgress | None = None
    ) -> Host:
        address = normalize_ip(target.address)
        target = ScanTarget(address, target.hostname)
        ports = self._numbers(ports)
        ipv6 = address.version == 6
        # The port-scan budget is shared by the hosts scanned in parallel.
        rate = self._port_rate or max(
            1.0, self._limits.port_scan_pps / self._limits.max_hosts_parallel
        )

        host_timeout = self._limits.host_timeout_s
        concurrency = self._limits.per_host_concurrency

        def command(
            mode: Literal["sweep", "ports", "udp"],
            wanted: PortSpec | None = None,
            timeout: float = host_timeout,
        ) -> NmapCommand:
            return build_command(
                self._info,
                mode=mode,
                ports=wanted,
                ipv6=ipv6,
                max_rate=rate,
                host_timeout_s=timeout,
                exclude_networks=self._exclude,
                # One target per run, so Nmap's cap on outstanding probes is
                # a per-host cap. It is what keeps version detection, which
                # --max-rate does not govern, within the engagement's limit
                # on simultaneous connections to one host.
                max_parallelism=(
                    max(SWEEP_PARALLELISM, concurrency) if mode == "sweep" else concurrency
                ),
            )

        records: list[tuple[NmapHost | None, Literal["tcp", "udp"]]] = []
        notes: list[str] = []
        count = None
        if progress is not None:
            expected = [ports.top if ports.top is not None else len(ports.ports)]
            if self._info.raw_port_scan:
                expected.append(len(UDP_PORTS))
            count = _PortCount(progress, expected)
        clock = asyncio.get_running_loop().time
        started = clock()
        tcp, note = await self._scan_protocol(
            target,
            command("sweep", ports),
            "TCP scan",
            "tcp port scan",
            open_only=True,
            host_timeout=host_timeout,
            count=count,
            sweep=True,
        )
        notes.append(note)
        found = () if tcp is None else tuple(s.port for s in tcp.services if s.proto == "tcp")
        if tcp is not None and found:
            left = max(host_timeout - (clock() - started), min(MIN_DETECTION_S, host_timeout))
            try:
                detect = command("ports", PortSpec("open ports", None, found), left)
            except NmapOptionError:
                # Thousands of scattered open ports (a host that answers on
                # everything) do not fit a command line: use the same list again.
                detect = command("ports", ports, left)
            identified, note = await self._scan_protocol(
                target,
                detect,
                "service detection",
                "tcp version detection",
                open_only=True,
                host_timeout=left,
            )
            notes.append(note)
            if identified is not None:
                # First, so that its services win. Only ports the sweep found
                # count; one it no longer sees keeps the sweep's record.
                wanted = tuple(
                    s for s in identified.services if s.proto == "tcp" and s.port in found
                )
                records.append((replace(identified, services=wanted), "tcp"))
        records.append((tcp, "tcp"))
        if self._info.raw_port_scan:
            udp, note = await self._scan_protocol(
                target,
                command("udp"),
                "UDP scan",
                "udp port scan with version detection",
                open_only=False,
                host_timeout=host_timeout,
                count=count,
            )
            records.append((udp, "udp"))
            notes.append(note)

        services: dict[tuple[str, int], Service] = {}
        hostnames: list[str] = [target.hostname] if target.hostname else []
        reason = self._up_reasons.get(str(address), "")
        for record, proto in records:
            if record is None:
                continue
            for service in record.services:
                # A TCP run has no business reporting UDP ports, and the
                # other way round.
                if service.proto == proto:
                    services.setdefault((service.proto, service.port), service)
            hostnames += [name for name in record.hostnames if name not in hostnames]
            reason = reason or record.reason

        problems = [note for note in notes if note]
        return Host(
            address=str(address),
            hostnames=tuple(hostnames),
            services=tuple(services[key] for key in sorted(services)),
            engine="nmap",
            up_reason=reason,
            complete=not problems,
            note="; ".join(problems)[:_MAX_NOTE],
            udp_ports=UDP_PORTS if self._info.raw_port_scan else (),
        )
