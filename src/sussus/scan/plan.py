"""Scan planning: turn an engagement into the exact list of what would be touched.

Planning does no network I/O at all. ``--dry-run`` prints this plan; a live
scan executes it. Because both use the same function, the dry run cannot
drift from what a real scan does.
"""

from __future__ import annotations

import re
import shutil
from dataclasses import asdict, dataclass, field
from typing import Any

from sussus.scope.guard import ScopeGuard
from sussus.scope.targets import HostnameTarget

# More addresses than this are never enumerated up front.
MAX_ENUMERATED_ADDRESSES = 65_536

_TOP = re.compile(r"^top-(\d{1,5})$")


class PlanError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class PortSpec:
    raw: str
    top: int | None
    ports: tuple[int, ...]

    def describe(self) -> str:
        if self.top is not None:
            return f"{self.top} most common TCP ports"
        return f"{len(self.ports)} TCP port(s): {self.raw}"


def parse_ports(raw: str) -> PortSpec:
    """Parse ``top-1000`` or a list such as ``22,80,443,8000-8100``."""
    text = raw.strip().lower()
    match = _TOP.match(text)
    if match:
        count = int(match.group(1))
        if not 1 <= count <= 65535:
            raise PlanError(f"invalid port specification: {raw!r}")
        return PortSpec(text, count, ())
    ports: set[int] = set()
    for part in text.split(","):
        lo_text, sep, hi_text = part.strip().partition("-")
        try:
            lo = int(lo_text)
            hi = int(hi_text) if sep else lo
        except ValueError as exc:
            raise PlanError(f"invalid port specification: {raw!r}") from exc
        if not 1 <= lo <= hi <= 65535:
            raise PlanError(f"invalid port range in {raw!r}: {part!r}")
        ports.update(range(lo, hi + 1))
    return PortSpec(text, None, tuple(sorted(ports)))


@dataclass(frozen=True, slots=True)
class PlannedTarget:
    address: str
    source: str


@dataclass(frozen=True, slots=True)
class SkippedTarget:
    address: str
    source: str
    reason: str


@dataclass(frozen=True, slots=True)
class DeferredEntry:
    entry: str
    note: str


@dataclass(frozen=True, slots=True)
class ScanPlan:
    engagement_id: str
    engagement_sha256: str
    window_state: str
    engine: str
    ports: PortSpec
    stages: tuple[str, ...]
    targets: tuple[PlannedTarget, ...]
    skipped: tuple[SkippedTarget, ...]
    deferred: tuple[DeferredEntry, ...] = field(default=())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def detect_engine() -> str:
    """Which discovery engine a live scan would use. Looks at PATH only."""
    return "nmap" if shutil.which("nmap") else "connect (Nmap not found on PATH)"


def build_plan(guard: ScopeGuard, sha256: str, ports: PortSpec, *, now_state: str) -> ScanPlan:
    engagement = guard.engagement
    targets: dict[str, PlannedTarget] = {}
    skipped: dict[str, SkippedTarget] = {}
    deferred: list[DeferredEntry] = []

    for entry in engagement.scope.include:
        if isinstance(entry, HostnameTarget):
            if entry.name in engagement.scope.exclude_hostnames:
                skipped[entry.name] = SkippedTarget(
                    entry.name, entry.raw, "denied: listed in scope.exclude"
                )
            else:
                deferred.append(
                    DeferredEntry(
                        entry.name,
                        "hostname: resolved at scan time; every resolved address is "
                        "checked against scope before any traffic is sent",
                    )
                )
            continue
        for net in entry.networks():
            if len(targets) + len(skipped) + net.num_addresses > MAX_ENUMERATED_ADDRESSES:
                if net.version == 6:
                    deferred.append(
                        DeferredEntry(
                            str(net),
                            "IPv6 range too large to enumerate: it defines what is in "
                            "scope, but only addresses or hostnames listed individually "
                            "are scanned",
                        )
                    )
                    continue
                raise PlanError(
                    f"scope expands to more than {MAX_ENUMERATED_ADDRESSES} addresses; "
                    "split the engagement into smaller scans"
                )
            # Every address of the entry is a target. An entry is a scope
            # statement, not necessarily one subnet, so its first and last
            # address are not assumed to be network/broadcast addresses.
            for ip in net:
                address = str(ip)
                if address in targets or address in skipped:
                    continue
                decision = guard.check(ip, ignore_window=True)
                if decision.allowed:
                    targets[address] = PlannedTarget(address, entry.raw)
                else:
                    skipped[address] = SkippedTarget(address, entry.raw, decision.reason.value)

    return ScanPlan(
        engagement_id=engagement.info.id,
        engagement_sha256=sha256,
        window_state=now_state,
        engine=detect_engine(),
        ports=ports,
        stages=(
            "host discovery",
            f"port scan ({ports.describe()})",
            "service and version detection",
            "checks: none yet (plugins arrive in phase 4)",
        ),
        targets=tuple(targets.values()),
        skipped=tuple(skipped.values()),
        deferred=tuple(deferred),
    )
