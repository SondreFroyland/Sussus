"""Scan planning: turn an engagement into the exact list of what would be touched.

Planning does no network I/O at all. ``--dry-run`` prints this plan; a live
scan executes it. Because both use the same function, the dry run cannot
drift from what a real scan does.
"""

from __future__ import annotations

import re
import shutil
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field, replace
from typing import Any

from sussus.engagement.models import Limits
from sussus.scope.guard import ScopeGuard
from sussus.scope.targets import HostnameTarget, IPTarget, TargetIndex

# More addresses than this are never enumerated up front. The cap applies to
# one entry on its own and to the distinct addresses of all entries together.
MAX_ENUMERATED_ADDRESSES = 65_536

_TOP = re.compile(r"^top-(\d{1,5})(\+checks)?$")


class PlanError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class PortSpec:
    raw: str
    top: int | None  # the N most common, by the engine's list
    ports: tuple[int, ...]  # with ``top``: these as well
    # "top-N+checks": the ports the scan's checks are for belong to it. Nmap's thousand
    # leave out Redis, MongoDB, the Docker API and most programs a home server runs.
    checks: bool = False

    def with_check_ports(self, ports: Iterable[int]) -> PortSpec:
        return replace(self, ports=tuple(sorted(set(ports)))) if self.checks else self

    def describe(self) -> str:
        if self.top is not None:
            more = ", and every port the checks are for" if self.ports else ""
            return f"{self.top} most common TCP ports{more}"
        return f"{len(self.ports)} TCP port(s): {self.raw}"


def parse_ports(raw: str) -> PortSpec:
    """Parse ``top-1000``, ``top-1000+checks`` or a list such as ``22,80,443,8000-8100``."""
    text = raw.strip().lower()
    match = _TOP.match(text)
    if match:
        count = int(match.group(1))
        if not 1 <= count <= 65535:
            raise PlanError(f"invalid port specification: {raw!r}")
        return PortSpec(text, count, (), checks=match.group(2) is not None)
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
    profile: str | None = None
    # Ids of the checks that would run; None when no checks run.
    checks: tuple[str, ...] | None = None
    # Port-scan probes per second each host gets if every planned address is
    # up (the budget shared by the hosts scanned at once), and a warning when
    # that cannot cover the ports within the host timeout. The scan splits the
    # budget again over the hosts discovery found (Scanner.share_port_budget),
    # so a host gets this rate or more.
    port_rate: float = 0.0
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def detect_engine() -> str:
    """Which discovery engine a live scan would use. Looks at PATH only."""
    return "nmap" if shutil.which("nmap") else "connect (Nmap not found on PATH)"


def build_plan(
    guard: ScopeGuard,
    sha256: str,
    ports: PortSpec,
    *,
    now_state: str,
    checks: Sequence[str] | None = None,
    profile: str | None = None,
    web: str | None = None,
) -> ScanPlan:
    engagement = guard.engagement
    too_many = PlanError(
        f"scope expands to more than {MAX_ENUMERATED_ADDRESSES} addresses; "
        "split the engagement into smaller scans"
    )
    deferred: list[DeferredEntry] = []
    enumerated: list[IPTarget] = []

    for entry in engagement.scope.include:
        if isinstance(entry, HostnameTarget):
            deferred.append(
                DeferredEntry(
                    entry.name,
                    "hostname: resolved at scan time; every resolved address is "
                    "checked against scope before any traffic is sent",
                )
            )
            continue
        # Each entry is judged on its own size, so the outcome does not depend
        # on where in the file it stands.
        version, first, last = entry.span()
        if last - first + 1 > MAX_ENUMERATED_ADDRESSES:
            if version != 6:
                raise too_many
            deferred.append(
                DeferredEntry(
                    entry.raw,
                    "IPv6 range too large to enumerate: it defines what is in "
                    "scope, but only addresses or hostnames listed individually "
                    "are scanned",
                )
            )
            continue
        enumerated.append(entry)

    # The index yields every address once, credited to the first entry that
    # lists it, so overlapping entries cost nothing and count once.
    index = TargetIndex(enumerated)
    if index.address_count > MAX_ENUMERATED_ADDRESSES:
        raise too_many

    targets: list[PlannedTarget] = []
    skipped: list[SkippedTarget] = []
    # Every address of an entry is a target. An entry is a scope statement,
    # not necessarily one subnet, so its first and last address are not
    # assumed to be network/broadcast addresses.
    for ip, entry in index.addresses():
        decision = guard.check(ip, ignore_window=True)
        if decision.allowed:
            targets.append(PlannedTarget(str(ip), entry.raw))
        else:
            skipped.append(SkippedTarget(str(ip), entry.raw, decision.reason.value))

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
            "version matching against the local vulnerability database",
            "checks: none" if checks is None else f"checks: {len(checks)} selected",
            *(() if web is None else (web,)),
        ),
        targets=tuple(targets),
        skipped=tuple(skipped),
        deferred=tuple(deferred),
        profile=profile,
        checks=None if checks is None else tuple(checks),
        port_rate=port_rate_per_host(engagement.limits, len(targets), bool(deferred)),
        warnings=port_scan_warnings(engagement.limits, ports, len(targets), bool(deferred)),
    )


def port_scan_hosts(limits: Limits, targets: int, deferred: bool) -> int:
    """How many hosts share the port-scan budget at once: the engagement's
    max_hosts_parallel, or fewer when the plan has fewer addresses. Names
    resolved at scan time can add addresses, so then the maximum counts."""
    if deferred:
        return limits.max_hosts_parallel
    return max(1, min(limits.max_hosts_parallel, targets))


def port_rate_per_host(limits: Limits, targets: int, deferred: bool) -> float:
    """Probes per second for one host's port scan. The hosts scanned at once
    never send more than ``port_scan_pps`` together."""
    return max(1.0, limits.port_scan_pps / port_scan_hosts(limits, targets, deferred))


def port_scan_warnings(
    limits: Limits, ports: PortSpec, targets: int, deferred: bool
) -> tuple[str, ...]:
    """A warning when one host's port scan cannot finish within the host
    timeout: Nmap then gives up on the host and keeps none of its ports."""
    count = (ports.top or 0) + len(ports.ports)
    rate = port_rate_per_host(limits, targets, deferred)
    seconds = count / rate
    # Version detection comes on top of the sweep, so warn with some margin.
    if seconds < 0.8 * limits.host_timeout_s:
        return ()
    return (
        f"the port scan of one host takes at least {seconds / 60:.0f} min ({count} ports at "
        f"{rate:g} probes/s, the rate with {port_scan_hosts(limits, targets, deferred)} host(s) "
        f"up), against a host timeout of {limits.host_timeout_s / 60:.0f} min: "
        "a host that does not finish in time is reported with no open ports and no checks. "
        "Choose fewer ports, a faster speed, or a longer host timeout",
    )
