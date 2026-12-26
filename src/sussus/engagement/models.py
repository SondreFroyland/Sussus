"""The engagement file: who authorised what, when, and how gently.

The scanner refuses to start without a valid engagement file. Everything the
scope guard enforces comes from this model, and its SHA-256 ties audit records
and scan results to the exact text that was approved.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Hashable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PlainValidator,
    StringConstraints,
    ValidationError,
    model_validator,
)
from yaml.constructor import ConstructorError

from sussus import __version__
from sussus.engagement.ssh import SshConfig, single_address
from sussus.engagement.web import WebConfig
from sussus.scope.addresses import AddressClass, classify_network, count_public
from sussus.scope.targets import (
    HostnameTarget,
    IPTarget,
    NetworkTarget,
    RangeTarget,
    Target,
    TargetIndex,
    parse_target,
)

# Largest public block accepted without ``allow_large_public_ranges``. The
# limit is applied to the number of public addresses in an entry, so it is the
# same for a CIDR block and for a range.
MAX_PUBLIC_PREFIX_V4 = 24
MAX_PUBLIC_PREFIX_V6 = 120

# Date, "T", time and an explicit offset. Anything looser (a bare date, a
# number, a missing offset) leaves the instant open to interpretation.
_INSTANT = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,6})?)?"
    r"(?:Z|[+-][0-9]{2}:[0-9]{2})"
)


class EngagementError(Exception):
    """The engagement file is missing, unreadable or invalid."""


def _coerce_target(value: Any) -> Target:
    if isinstance(value, NetworkTarget | RangeTarget | HostnameTarget):
        return value
    if not isinstance(value, str):
        raise ValueError(f"scope entries must be strings, got {type(value).__name__}")
    return parse_target(value)


def _coerce_exclusion(value: Any) -> IPTarget:
    target = _coerce_target(value)
    if isinstance(target, HostnameTarget):
        # Exclusions are enforced on addresses. A name would only stop requests
        # that use exactly that name; the host would still be reached by an
        # address sweep, an IP-literal URL, an alias or a redirect.
        raise ValueError(
            f"scope.exclude entry {target.raw!r} is a hostname; exclusions must be IP "
            "addresses, networks or ranges, so list the address(es) of the host instead"
        )
    return target


def _parse_instant(value: Any) -> datetime:
    # Strings only: pydantic would read a number as a Unix timestamp, and an
    # unquoted compact date (20261205) would open the window in 1970.
    if not isinstance(value, str):
        raise ValueError(
            "must be an ISO 8601 string with an explicit UTC offset, "
            f'e.g. "2026-12-05T18:00:00+01:00", not a {type(value).__name__}'
        )
    text = value.strip()
    if not _INSTANT.fullmatch(text):
        raise ValueError(
            f"{value!r} is not an ISO 8601 date-time with an explicit UTC offset, "
            'e.g. "2026-12-05T18:00:00+01:00"'
        )
    try:
        return datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"{value!r} is not a valid date-time: {exc}") from exc


TargetField = Annotated[
    NetworkTarget | RangeTarget | HostnameTarget, PlainValidator(_coerce_target)
]
ExclusionField = Annotated[NetworkTarget | RangeTarget, PlainValidator(_coerce_exclusion)]
Instant = Annotated[datetime, PlainValidator(_parse_instant)]


def _public_addresses(target: IPTarget) -> int:
    if isinstance(target, NetworkTarget):
        net = target.network
        return count_public(net.network_address, net.broadcast_address)
    return count_public(target.first, target.last)


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)


# Who authorised the test and under which agreement is the point of the file:
# a value of only spaces names nobody.
Named = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class Person(_Model):
    name: Named
    role: str = ""
    contact: Named


class Window(_Model):
    start: Instant
    end: Instant

    @model_validator(mode="after")
    def _ordered(self) -> Window:
        if self.end <= self.start:
            raise ValueError("window.end must be after window.start")
        return self

    def state(self, now: datetime) -> Literal["not_started", "open", "ended"]:
        if now < self.start:
            return "not_started"
        if now >= self.end:
            return "ended"
        return "open"


class EngagementInfo(_Model):
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    # "agreement": a client authorised the test in writing (the default).
    # "own_system": the operator tests systems they own or run themselves,
    # such as a lab. Allowed for private addresses only (see Engagement).
    basis: Literal["agreement", "own_system"] = "agreement"
    client: Named
    authorized_by: Person
    agreement_ref: Named
    # Sent in the User-Agent of every HTTP request, so it must be header-safe.
    operator_contact: str = Field(pattern=r"^[\x21-\x7e]{3,128}$")
    window: Window
    # The written agreement allows repeated, unattended scans (docs/scheduled-scans.md):
    # needed for a schedule when basis is "agreement".
    recurring: bool = False


class Scope(_Model):
    include: tuple[TargetField, ...] = Field(min_length=1)
    exclude: tuple[ExclusionField, ...] = ()
    allow_public: bool = False
    allow_large_public_ranges: bool = False

    @model_validator(mode="after")
    def _check_public(self) -> Scope:
        for target in self.include_ip:
            if any(classify_network(net) is AddressClass.FORBIDDEN for net in target.networks()):
                raise ValueError(
                    f"scope entry {target.raw!r} overlaps a range that can never be "
                    "scanned (multicast, reserved, 0.0.0.0/8 or unspecified)"
                )
            public = _public_addresses(target)
            if public == 0:
                continue
            if not self.allow_public:
                raise ValueError(
                    f"scope entry {target.raw!r} contains public addresses; "
                    "set scope.allow_public: true if the agreement covers them"
                )
            # Counted over the whole entry: a range that summarises into many
            # small blocks is as large as the same addresses written as one.
            version = target.span()[0]
            prefix = MAX_PUBLIC_PREFIX_V4 if version == 4 else MAX_PUBLIC_PREFIX_V6
            limit = 2 ** ((32 if version == 4 else 128) - prefix)
            if public > limit and not self.allow_large_public_ranges:
                raise ValueError(
                    f"scope entry {target.raw!r} is a public range larger than /{prefix} "
                    f"({public} public addresses, at most {limit} per entry); "
                    "list smaller ranges or set scope.allow_large_public_ranges: true"
                )
        return self

    @property
    def include_ip(self) -> tuple[IPTarget, ...]:
        return tuple(t for t in self.include if not isinstance(t, HostnameTarget))

    @property
    def include_hostnames(self) -> frozenset[str]:
        return frozenset(t.name for t in self.include if isinstance(t, HostnameTarget))

    @property
    def exclude_ip(self) -> tuple[IPTarget, ...]:
        return self.exclude

    @property
    def exclude_hostnames(self) -> frozenset[str]:
        # Always empty: hostnames are refused in scope.exclude. Kept until the
        # remaining callers are gone.
        return frozenset()

    @property
    def has_public(self) -> bool:
        return any(_public_addresses(target) > 0 for target in self.include_ip)


class Limits(_Model):
    global_rps: float = Field(default=50, gt=0, le=1000)
    per_host_rps: float = Field(default=5, gt=0, le=100)
    per_host_concurrency: int = Field(default=2, ge=1, le=16)
    max_hosts_parallel: int = Field(default=10, ge=1, le=64)
    connect_timeout_s: float = Field(default=5, gt=0, le=60)
    read_timeout_s: float = Field(default=10, gt=0, le=120)
    # Port scanning sends many tiny probes, so it has its own budget: total
    # probes per second across all hosts. It is split evenly between the
    # hosts scanned in parallel: max_hosts_parallel, or the number of hosts
    # that are up when that is smaller (scan.plan.port_rate_per_host).
    port_scan_pps: float = Field(default=300, ge=1, le=10000)
    # Give up on a host whose port scan takes longer than this.
    host_timeout_s: float = Field(default=900, ge=30, le=7200)


class ReportConfig(_Model):
    language: Literal["nb", "en"] = "nb"


class Engagement(_Model):
    info: EngagementInfo = Field(alias="engagement")
    scope: Scope
    limits: Limits = Limits()
    report: ReportConfig = ReportConfig()
    web: WebConfig = WebConfig()
    ssh: SshConfig = SshConfig()

    @model_validator(mode="after")
    def _web_targets_in_scope(self) -> Engagement:
        # A web target names an application; the scope says which hosts may be
        # touched. The URL never widens the scope: its host must be listed.
        included = TargetIndex(self.scope.include_ip)
        excluded = TargetIndex(self.scope.exclude_ip)
        for target in self.web.targets:
            origin = target.origin
            if not origin.is_ip:
                if origin.host not in self.scope.include_hostnames:
                    raise ValueError(
                        f"web target {target.url!r}: hostname {origin.host!r} is not listed "
                        "in scope.include (only listed hostnames are ever resolved)"
                    )
                continue
            address = ipaddress.ip_address(origin.host)
            if excluded.first(address) is not None or included.first(address) is None:
                raise ValueError(
                    f"web target {target.url!r}: address {origin.host} is not in scope"
                )
        return self

    @model_validator(mode="after")
    def _ssh_hosts_in_scope(self) -> Engagement:
        # As for web targets: the ssh section names hosts to log in to, the
        # scope says which hosts may be touched. It never widens the scope.
        include = self.scope.include_ip
        covered = TargetIndex(include).address_count
        excluded = TargetIndex(self.scope.exclude_ip)
        for target in self.ssh.targets:
            for host in target.hosts:
                if isinstance(host, HostnameTarget):
                    if host.name not in self.scope.include_hostnames:
                        raise ValueError(
                            f"ssh host {host.raw!r} is not listed in scope.include (only "
                            "listed hostnames are ever resolved)"
                        )
                    continue
                # Inside the scope when adding it covers no new address.
                if TargetIndex((*include, host)).address_count != covered:
                    raise ValueError(f"ssh host {host.raw!r} is not inside scope.include")
                address = single_address(host)
                if address is not None and excluded.first(address) is not None:
                    raise ValueError(f"ssh host {host.raw!r} is in scope.exclude")
        return self

    @model_validator(mode="after")
    def _own_system_is_private(self) -> Engagement:
        # An operator can vouch for a lab or their own machines, not for
        # anything on the internet: public targets need a client's agreement.
        if self.info.basis == "own_system" and (self.scope.allow_public or self.scope.has_public):
            raise ValueError(
                "engagement.basis 'own_system' covers private addresses only; a scan of "
                "public addresses needs basis 'agreement' with the owner's written authorisation"
            )
        return self

    @property
    def user_agent(self) -> str:
        return (
            f"Sussus/{__version__} (authorized security scan; "
            f"engagement {self.info.id}; contact {self.info.operator_contact})"
        )


@dataclass(frozen=True, slots=True)
class LoadedEngagement:
    engagement: Engagement
    sha256: str
    path: Path
    raw: bytes = b""  # the file as hashed: stored with each scan for its report


def _format_errors(exc: ValidationError) -> str:
    lines = []
    for err in exc.errors():
        loc = ".".join(str(part) for part in err["loc"]) or "<root>"
        lines.append(f"  {loc}: {err['msg']}")
    return "\n".join(lines)


_MERGE_TAG = "tag:yaml.org,2002:merge"
_TIMESTAMP_TAG = "tag:yaml.org,2002:timestamp"


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses repeated mapping keys and merge keys.

    Plain ``safe_load`` keeps the last of two equal keys, which would silently
    drop an earlier ``scope.exclude`` (or a whole ``scope`` block) from a file
    whose text, and SHA-256, show both.
    """

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Hashable, Any]:
        if isinstance(node, yaml.MappingNode):
            seen: set[Hashable] = set()
            # Runs before super(): that is where "<<" would be expanded.
            for key_node, _ in node.value:
                if key_node.tag == _MERGE_TAG:
                    raise ConstructorError(
                        "while constructing a mapping",
                        node.start_mark,
                        "merge keys ('<<') are not allowed in an engagement file",
                        key_node.start_mark,
                    )
                key = self.construct_object(key_node, deep=True)
                if not isinstance(key, Hashable):
                    continue  # reported by the base class
                if key in seen:
                    raise ConstructorError(
                        "while constructing a mapping",
                        node.start_mark,
                        f"duplicate key {key!r}",
                        key_node.start_mark,
                    )
                seen.add(key)
        return super().construct_mapping(node, deep=deep)


# Unquoted timestamps stay text, so window.start and window.end are judged by
# one rule (ours) whether or not the operator quoted them.
_StrictLoader.yaml_implicit_resolvers = {
    first: [(tag, pattern) for tag, pattern in resolvers if tag != _TIMESTAMP_TAG]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def load_strict_yaml(raw: bytes | str) -> Any:
    """Parse YAML refusing repeated keys, merge keys and implicit timestamps.

    Raises ``yaml.YAMLError``. Shared by every file an operator writes by hand
    (engagement files, scan profiles), so one rule set applies to all of them.
    """
    # A SafeLoader subclass: no arbitrary object construction.
    return yaml.load(raw, Loader=_StrictLoader)  # noqa: S506


def parse_engagement(raw: bytes, path: Path) -> LoadedEngagement:
    try:
        data = load_strict_yaml(raw)
    except yaml.YAMLError as exc:
        raise EngagementError(f"{path}: not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise EngagementError(f"{path}: expected a YAML mapping at the top level")
    try:
        engagement = Engagement.model_validate(data)
    except ValidationError as exc:
        raise EngagementError(f"{path}: invalid engagement file:\n{_format_errors(exc)}") from exc
    return LoadedEngagement(engagement, hashlib.sha256(raw).hexdigest(), path, raw)


def load_engagement(path: Path) -> LoadedEngagement:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise EngagementError(f"cannot read engagement file {path}: {exc.strerror}") from exc
    return parse_engagement(raw, path)
