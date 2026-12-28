"""The interface every discovery engine implements.

Two engines exist: Nmap (preferred) and a plain asyncio connect scanner used
when Nmap is not installed. The scan runner only knows this protocol, so the
choice of engine never leaks into the rest of the code.

Contract for implementations:

* Touch only the targets passed in, and only through ``sussus.net`` so that
  every address is authorised by the scope guard immediately before use.
* Let ``OutOfScopeError`` propagate. The runner uses it to stop cleanly when
  the time window closes.
* Never raise for an unreachable host: report it as down or incomplete.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal, Protocol

from sussus.discovery.models import Host
from sussus.scan.plan import PortSpec
from sussus.scope.addresses import IPAddress

# Told (ports checked so far, ports to check) while one host's port scan runs.
# For Nmap the count comes from its own percentage, so it is approximate.
type PortProgress = Callable[[int, int], None]


@dataclass(frozen=True, slots=True)
class ScanTarget:
    address: IPAddress
    # Set when the address came from resolving an in-scope hostname: the name for SNI
    # and Host. The runner adds the address's other in-scope names to the ``Host``.
    hostname: str | None = None


class Scanner(Protocol):
    engine: Literal["nmap", "connect"]
    # The TCP ports every host of the scan is asked on ("1,3-4,6-7"), "" until a host has
    # been scanned: what "top-1000" stands for is the engine's to say.
    tcp_ports: str

    def describe(self) -> str:
        """One line for the report and audit log: engine, version, scan type."""
        ...

    async def discover(self, targets: Sequence[ScanTarget]) -> dict[str, str]:
        """Find which targets are up.

        Returns ``{address: reason}`` for responsive hosts only, where the
        address is ``str(target.address)`` and the reason says what answered
        (for example ``"syn-ack"`` or ``"conn-refused"``).
        """
        ...

    def share_port_budget(self, hosts: int) -> float:
        """Split ``port_scan_pps`` over the ``hosts`` about to be port-scanned.

        Called once, before the first ``scan_host``, with every host the port
        stage will scan. Returns the probes per second each host gets.
        """
        ...

    async def scan_host(
        self, target: ScanTarget, ports: PortSpec, progress: PortProgress | None = None
    ) -> Host:
        """Port-scan one host and identify its services. ``progress``, when
        given, is called as ports are checked; it must not raise."""
        ...
