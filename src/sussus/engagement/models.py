"""The engagement file: who authorised what, when, and how gently.

The scanner refuses to start without a valid engagement file. Everything the
scope guard enforces comes from this model, and its SHA-256 ties audit records
and scan results to the exact text that was approved.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    PlainValidator,
    ValidationError,
    model_validator,
)

from sussus import __version__
from sussus.scope.addresses import AddressClass, classify_network
from sussus.scope.targets import (
    HostnameTarget,
    IPTarget,
    NetworkTarget,
    RangeTarget,
    Target,
    parse_target,
)

# Largest public block accepted without ``allow_large_public_ranges``.
MAX_PUBLIC_PREFIX_V4 = 24
MAX_PUBLIC_PREFIX_V6 = 120


class EngagementError(Exception):
    """The engagement file is missing, unreadable or invalid."""


def _coerce_target(value: Any) -> Target:
    if isinstance(value, NetworkTarget | RangeTarget | HostnameTarget):
        return value
    if not isinstance(value, str):
        raise ValueError(f"scope entries must be strings, got {type(value).__name__}")
    return parse_target(value)


TargetField = Annotated[
    NetworkTarget | RangeTarget | HostnameTarget, PlainValidator(_coerce_target)
]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)


class Person(_Model):
    name: str = Field(min_length=1)
    role: str = ""
    contact: str = Field(min_length=1)


class Window(_Model):
    start: AwareDatetime
    end: AwareDatetime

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
    client: str = Field(min_length=1)
    authorized_by: Person
    agreement_ref: str = Field(min_length=1)
    # Sent in the User-Agent of every HTTP request, so it must be header-safe.
    operator_contact: str = Field(pattern=r"^[\x21-\x7e]{3,128}$")
    window: Window


class Scope(_Model):
    include: tuple[TargetField, ...] = Field(min_length=1)
    exclude: tuple[TargetField, ...] = ()
    allow_public: bool = False
    allow_large_public_ranges: bool = False

    @model_validator(mode="after")
    def _check_public(self) -> Scope:
        for target in self.include:
            if isinstance(target, HostnameTarget):
                continue
            for net in target.networks():
                cls = classify_network(net)
                if cls is AddressClass.FORBIDDEN:
                    raise ValueError(
                        f"scope entry {target.raw!r} overlaps a range that can never be "
                        "scanned (multicast, reserved, 0.0.0.0/8 or unspecified)"
                    )
                if cls is not AddressClass.PUBLIC:
                    continue
                if not self.allow_public:
                    raise ValueError(
                        f"scope entry {target.raw!r} contains public addresses; "
                        "set scope.allow_public: true if the agreement covers them"
                    )
                limit = MAX_PUBLIC_PREFIX_V4 if net.version == 4 else MAX_PUBLIC_PREFIX_V6
                if net.prefixlen < limit and not self.allow_large_public_ranges:
                    raise ValueError(
                        f"scope entry {target.raw!r} is a public range larger than /{limit}; "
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
        return tuple(t for t in self.exclude if not isinstance(t, HostnameTarget))

    @property
    def exclude_hostnames(self) -> frozenset[str]:
        return frozenset(t.name for t in self.exclude if isinstance(t, HostnameTarget))

    @property
    def has_public(self) -> bool:
        return any(
            classify_network(net) is AddressClass.PUBLIC
            for target in self.include_ip
            for net in target.networks()
        )


class Limits(_Model):
    global_rps: float = Field(default=50, gt=0, le=1000)
    per_host_rps: float = Field(default=5, gt=0, le=100)
    per_host_concurrency: int = Field(default=2, ge=1, le=16)
    max_hosts_parallel: int = Field(default=10, ge=1, le=64)
    connect_timeout_s: float = Field(default=5, gt=0, le=60)
    read_timeout_s: float = Field(default=10, gt=0, le=120)
    # Port scanning sends many tiny probes, so it has its own budget: total
    # probes per second across all hosts. It is split evenly between the
    # hosts scanned in parallel.
    port_scan_pps: float = Field(default=300, gt=0, le=10000)
    # Give up on a host whose port scan takes longer than this.
    host_timeout_s: float = Field(default=900, ge=30, le=7200)


class ReportConfig(_Model):
    language: Literal["nb", "en"] = "nb"


class Engagement(_Model):
    info: EngagementInfo = Field(alias="engagement")
    scope: Scope
    limits: Limits = Limits()
    report: ReportConfig = ReportConfig()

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


def _format_errors(exc: ValidationError) -> str:
    lines = []
    for err in exc.errors():
        loc = ".".join(str(part) for part in err["loc"]) or "<root>"
        lines.append(f"  {loc}: {err['msg']}")
    return "\n".join(lines)


def parse_engagement(raw: bytes, path: Path) -> LoadedEngagement:
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise EngagementError(f"{path}: not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise EngagementError(f"{path}: expected a YAML mapping at the top level")
    try:
        engagement = Engagement.model_validate(data)
    except ValidationError as exc:
        raise EngagementError(f"{path}: invalid engagement file:\n{_format_errors(exc)}") from exc
    return LoadedEngagement(engagement, hashlib.sha256(raw).hexdigest(), path)


def load_engagement(path: Path) -> LoadedEngagement:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise EngagementError(f"cannot read engagement file {path}: {exc.strerror}") from exc
    return parse_engagement(raw, path)
