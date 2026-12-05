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

A failed or interrupted Nmap run never raises for a single host: the host is
returned as incomplete with a note saying what happened.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Literal

import structlog

from sussus.discovery.base import ScanTarget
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
    build_command,
)
from sussus.scan.plan import PortSpec
from sussus.scope.addresses import IPAddress, IPNetwork, normalize_ip

log = structlog.get_logger(__name__)

# Addresses per discovery run. Small enough that one failed run costs little
# and that the command line stays short.
DISCOVERY_CHUNK: Final = 256
# Time allowed for Nmap to start, finish version detection after its own
# --host-timeout fired, and write its output.
RUN_GRACE_S: Final = 60.0
DISCOVERY_BASE_TIMEOUT_S: Final = 300.0
_MAX_NOTE: Final = 300
_MAX_STDERR: Final = 200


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
    ) -> None:
        self._net = net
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

    def _warn(self, message: str) -> None:
        self._warnings.append(message)
        log.warning("nmap_scanner", problem=message)

    async def _run(
        self,
        command: NmapCommand,
        requested: Sequence[IPAddress],
        run_timeout: float,
        purpose: str,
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
        asked = {str(address) for address in requested if self._net.in_scope(address)}
        try:
            result = await self._net.run_nmap(
                command, requested, run_timeout=run_timeout, purpose=purpose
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
        addresses: dict[str, IPAddress] = {}
        for target in targets:
            address = normalize_ip(target.address)
            addresses.setdefault(str(address), address)

        rate = self._limits.port_scan_pps
        found: dict[str, str] = {}
        runs = 0
        failures: list[str] = []
        # One address family per run: Nmap needs -6 for IPv6 and then accepts
        # nothing else.
        for version in (4, 6):
            family = [a for a in addresses.values() if a.version == version]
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
                            "targets": [str(a) for a in chunk],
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
        address: IPAddress,
        command: NmapCommand,
        proto: Literal["tcp", "udp"],
        *,
        open_only: bool,
    ) -> tuple[NmapHost | None, str]:
        """Run one port scan. Returns the host record and a note ("" = complete)."""
        label = f"{proto.upper()} scan"
        outcome = await self._run(
            command,
            [address],
            self._limits.host_timeout_s + RUN_GRACE_S,
            f"{proto} port scan with version detection",
        )
        run = outcome.run
        host = run.host(str(address)) if run is not None else None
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
                f"{self._limits.host_timeout_s:.0f} s; no ports reported"
            )
        if not host.up:
            # With -Pn every target is "up" by definition, so any other
            # state means Nmap did not scan the host's ports.
            return host, f"{label}: Nmap reported the host as {host.state}"
        return host, ""

    async def scan_host(self, target: ScanTarget, ports: PortSpec) -> Host:
        address = normalize_ip(target.address)
        ipv6 = address.version == 6
        # The port-scan budget is shared by the hosts scanned in parallel.
        rate = max(1.0, self._limits.port_scan_pps / self._limits.max_hosts_parallel)

        def command(mode: Literal["ports", "udp"]) -> NmapCommand:
            return build_command(
                self._info,
                mode=mode,
                ports=ports if mode == "ports" else None,
                ipv6=ipv6,
                max_rate=rate,
                host_timeout_s=self._limits.host_timeout_s,
                exclude_networks=self._exclude,
                # One target per run, so Nmap's cap on outstanding probes is
                # a per-host cap. It is what keeps version detection, which
                # --max-rate does not govern, within the engagement's limit
                # on simultaneous connections to one host.
                max_parallelism=self._limits.per_host_concurrency,
            )

        records: list[tuple[NmapHost | None, Literal["tcp", "udp"]]] = []
        notes: list[str] = []
        tcp, note = await self._scan_protocol(address, command("ports"), "tcp", open_only=True)
        records.append((tcp, "tcp"))
        notes.append(note)
        if self._info.raw_port_scan:
            udp, note = await self._scan_protocol(address, command("udp"), "udp", open_only=False)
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
        )
