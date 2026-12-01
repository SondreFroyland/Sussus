"""The scope guard: the single place that decides whether an address may be touched.

Design: code that sends traffic needs a :class:`Permit`, and a permit can only
be minted here. ``authorize`` always takes an IP address. Hostnames are
resolved by the caller, and every resolved address is authorised on its own,
so a DNS answer can never widen the scope.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Literal

from sussus.engagement.models import Engagement
from sussus.scope.addresses import (
    AddressClass,
    InvalidAddressError,
    IPAddress,
    classify_ip,
    classify_network,
    normalize_ip,
)
from sussus.scope.targets import normalize_hostname

type Proto = Literal["tcp", "udp", "icmp"]

# A permit is short-lived so that a long-running task re-checks the time window.
PERMIT_TTL = timedelta(seconds=60)


class Reason(StrEnum):
    ALLOWED_INCLUDE = "allowed: address is listed in scope"
    ALLOWED_HOSTNAME = "allowed: private address of a hostname listed in scope"
    DENIED_INVALID = "denied: not a valid address or port"
    DENIED_FORBIDDEN = "denied: address class can never be scanned"
    DENIED_OWN_ADDRESS = "denied: address belongs to the scanner itself"
    DENIED_EXCLUDED = "denied: listed in scope.exclude"
    DENIED_NOT_IN_SCOPE = "denied: not listed in scope.include"
    DENIED_PUBLIC_NOT_ALLOWED = "denied: public address and allow_public is false"
    DENIED_SPECIAL_NOT_EXPLICIT = "denied: loopback/link-local must be listed explicitly"
    DENIED_HOSTNAME_OUT_OF_SCOPE = (
        "denied: hostname is in scope but resolves to an address that is not"
    )
    DENIED_WINDOW_NOT_STARTED = "denied: time window has not started"
    DENIED_WINDOW_ENDED = "denied: time window has ended"


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    allowed: bool
    reason: Reason
    target: str
    ip: IPAddress | None
    port: int | None
    proto: Proto
    hostname: str | None
    matched: str | None = None

    def as_audit(self) -> dict[str, object]:
        return {
            "allowed": self.allowed,
            "reason": self.reason.name,
            "target": self.target,
            "ip": str(self.ip) if self.ip is not None else None,
            "port": self.port,
            "proto": self.proto,
            "hostname": self.hostname,
            "matched": self.matched,
        }


class OutOfScopeError(Exception):
    """Raised instead of returning a permit. Carries the decision for logging."""

    def __init__(self, decision: ScopeDecision) -> None:
        super().__init__(f"{decision.target}: {decision.reason.value}")
        self.decision = decision


class PermitError(Exception):
    """A permit is forged, expired or belongs to another engagement."""


@dataclass(frozen=True, slots=True)
class Permit:
    """Proof that one (ip, port, proto) was authorised.

    The tag is an HMAC over the other fields with a key that lives only inside
    the issuing guard. A permit built by hand, or copied with a different
    address, fails :meth:`ScopeGuard.verify`.
    """

    ip: IPAddress
    port: int | None
    proto: Proto
    hostname: str | None
    expires_at: datetime
    engagement_sha256: str
    tag: bytes = field(repr=False)


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ScopeGuard:
    def __init__(
        self,
        engagement: Engagement,
        engagement_sha256: str,
        *,
        own_addresses: Iterable[IPAddress] = (),
        clock: Callable[[], datetime] = _utc_now,
        on_decision: Callable[[ScopeDecision], None] | None = None,
    ) -> None:
        self._engagement = engagement
        self._sha256 = engagement_sha256
        self._scope = engagement.scope
        self._window = engagement.info.window
        self._own = frozenset(normalize_ip(a) for a in own_addresses)
        self._clock = clock
        self._on_decision = on_decision
        self._key = secrets.token_bytes(32)

    def _tag(
        self, ip: IPAddress, port: int | None, proto: str, hostname: str | None, expires: datetime
    ) -> bytes:
        message = "\x1f".join(
            (str(ip), str(port), proto, hostname or "", expires.isoformat(), self._sha256)
        )
        return hmac.new(self._key, message.encode("utf-8"), hashlib.sha256).digest()

    @property
    def engagement(self) -> Engagement:
        return self._engagement

    @property
    def engagement_sha256(self) -> str:
        return self._sha256

    def check(
        self,
        target: str | IPAddress,
        port: int | None = None,
        proto: Proto = "tcp",
        *,
        hostname: str | None = None,
        ignore_window: bool = False,
    ) -> ScopeDecision:
        """Decide without minting a permit.

        ``ignore_window`` exists for planning (``--dry-run``, ``scope
        validate``) where we want to show the plan outside the window. It is
        not available on :meth:`authorize`.
        """
        raw = str(target)

        def decide(
            allowed: bool, reason: Reason, ip: IPAddress | None, matched: str | None = None
        ) -> ScopeDecision:
            return ScopeDecision(allowed, reason, raw, ip, port, proto, hostname, matched)

        try:
            ip = normalize_ip(target)
            host = normalize_hostname(hostname) if hostname is not None else None
        except (InvalidAddressError, ValueError):
            return decide(False, Reason.DENIED_INVALID, None)
        if port is not None and not 1 <= port <= 65535:
            return decide(False, Reason.DENIED_INVALID, ip)

        cls = classify_ip(ip)
        if cls is AddressClass.FORBIDDEN:
            return decide(False, Reason.DENIED_FORBIDDEN, ip)
        if ip in self._own:
            return decide(False, Reason.DENIED_OWN_ADDRESS, ip)

        for excluded in self._scope.exclude_ip:
            if excluded.contains(ip):
                return decide(False, Reason.DENIED_EXCLUDED, ip, excluded.raw)
        if host is not None and host in self._scope.exclude_hostnames:
            return decide(False, Reason.DENIED_EXCLUDED, ip, host)

        matches = [t for t in self._scope.include_ip if t.contains(ip)]
        if matches:
            if cls in (AddressClass.LOOPBACK, AddressClass.LINK_LOCAL):
                # 127.0.0.1 or 169.254.169.254 must be named on purpose, not
                # swept in by a wide range.
                explicit = [
                    t for t in matches if all(classify_network(n) is cls for n in t.networks())
                ]
                if not explicit:
                    return decide(False, Reason.DENIED_SPECIAL_NOT_EXPLICIT, ip, matches[0].raw)
                matches = explicit
            if cls is AddressClass.PUBLIC and not self._scope.allow_public:
                return decide(False, Reason.DENIED_PUBLIC_NOT_ALLOWED, ip, matches[0].raw)
            verdict = decide(True, Reason.ALLOWED_INCLUDE, ip, matches[0].raw)
        elif host is not None and host in self._scope.include_hostnames:
            # A hostname in scope covers the private addresses it resolves to.
            # Anything else (public, loopback, link-local) must be listed as an
            # address: a DNS record is not an authorisation.
            if cls is not AddressClass.PRIVATE:
                return decide(False, Reason.DENIED_HOSTNAME_OUT_OF_SCOPE, ip, host)
            verdict = decide(True, Reason.ALLOWED_HOSTNAME, ip, host)
        else:
            return decide(False, Reason.DENIED_NOT_IN_SCOPE, ip)

        if not ignore_window:
            state = self._window.state(self._clock())
            if state == "not_started":
                return decide(False, Reason.DENIED_WINDOW_NOT_STARTED, ip, verdict.matched)
            if state == "ended":
                return decide(False, Reason.DENIED_WINDOW_ENDED, ip, verdict.matched)
        return verdict

    def authorize(
        self,
        target: str | IPAddress,
        port: int | None = None,
        proto: Proto = "tcp",
        *,
        hostname: str | None = None,
    ) -> Permit:
        """Return a permit or raise :class:`OutOfScopeError`. Every call is reported."""
        decision = self.check(target, port, proto, hostname=hostname)
        if self._on_decision is not None:
            self._on_decision(decision)
        if not decision.allowed or decision.ip is None:
            raise OutOfScopeError(decision)
        expires = min(self._clock() + PERMIT_TTL, self._window.end)
        return Permit(
            ip=decision.ip,
            port=port,
            proto=proto,
            hostname=decision.hostname,
            expires_at=expires,
            engagement_sha256=self._sha256,
            tag=self._tag(decision.ip, port, proto, decision.hostname, expires),
        )

    def verify(self, permit: Permit) -> None:
        """Re-check a permit immediately before it is used."""
        if permit.engagement_sha256 != self._sha256:
            raise PermitError("permit was issued for a different engagement file")
        expected = self._tag(
            permit.ip, permit.port, permit.proto, permit.hostname, permit.expires_at
        )
        if not hmac.compare_digest(expected, permit.tag):
            raise PermitError("permit was not issued by this scope guard")
        if self._clock() >= permit.expires_at:
            raise PermitError("permit has expired; authorise again")
