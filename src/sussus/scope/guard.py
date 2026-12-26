"""The scope guard: the single place that decides whether an address may be touched.

Design: code that sends traffic needs a :class:`Permit`, and a permit can only
be minted here. ``authorize`` always takes an IP address. Hostnames are
resolved by the caller, after ``authorize_lookup`` has approved the name, and
every resolved address is authorised on its own. A name listed in scope covers
the private addresses it resolves to; a DNS answer never brings a public,
loopback, link-local or metadata address into scope.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Literal

from sussus.engagement.models import Engagement
from sussus.scope.addresses import (
    LINK_LOCAL_NETS,
    LOOPBACK_NETS,
    METADATA_NETS,
    AddressClass,
    InvalidAddressError,
    IPAddress,
    IPNetwork,
    classify_ip,
    normalize_ip,
)
from sussus.scope.targets import IPTarget, TargetIndex, is_valid_hostname, normalize_hostname

type Proto = Literal["tcp", "udp", "icmp"]
# A decision is about traffic to an address, or about sending a name to a resolver.
type DecisionProto = Proto | Literal["dns"]

# A permit is short-lived so that a long-running task re-checks the time window.
PERMIT_TTL = timedelta(seconds=60)

# Classes that a wide range must never sweep in: an address of such a class is
# only in scope through an entry that lies entirely inside the class's blocks.
_EXPLICIT_ONLY: dict[AddressClass, tuple[IPNetwork, ...]] = {
    AddressClass.LOOPBACK: LOOPBACK_NETS,
    AddressClass.LINK_LOCAL: LINK_LOCAL_NETS,
    AddressClass.METADATA: METADATA_NETS,
}


def _lies_within(entry: IPTarget, nets: tuple[IPNetwork, ...]) -> bool:
    # Judged on the entry's first and last address, not on the blocks a range
    # summarises into: how a range happens to split must not change the answer.
    version, first, last = entry.span()
    return any(
        net.version == version
        and int(net.network_address) <= first
        and last <= int(net.broadcast_address)
        for net in nets
    )


class Reason(StrEnum):
    ALLOWED_INCLUDE = "allowed: address is listed in scope"
    ALLOWED_HOSTNAME = "allowed: private address of a hostname listed in scope"
    ALLOWED_LOOKUP = "allowed: hostname is listed in scope and may be resolved"
    DENIED_INVALID = "denied: not a valid address, port or hostname"
    DENIED_FORBIDDEN = "denied: address class can never be scanned"
    DENIED_OWN_ADDRESS = "denied: address belongs to the scanner itself"
    DENIED_EXCLUDED = "denied: listed in scope.exclude"
    DENIED_NOT_IN_SCOPE = "denied: not listed in scope.include"
    DENIED_PUBLIC_NOT_ALLOWED = "denied: public address and allow_public is false"
    DENIED_SPECIAL_NOT_EXPLICIT = "denied: loopback/link-local/metadata must be listed explicitly"
    DENIED_HOSTNAME_OUT_OF_SCOPE = (
        "denied: hostname is in scope but resolves to an address that is not"
    )
    DENIED_HOSTNAME_NOT_LISTED = (
        "denied: hostname is not listed in scope.include, so it is not resolved"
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
    proto: DecisionProto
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


@dataclass(frozen=True, slots=True)
class SubmissionPermit:
    """Proof that one form may be submitted (web level ``full``).

    Names the origin (``scheme://host[:port]`` as ``Origin`` writes it), the
    action path and the form's fingerprint (action path, method and field
    names). Issued only when the engagement's web level is ``full`` and a web
    target of that origin lists the path under ``forms.allow``; the HMAC is
    the guard's, as for :class:`Permit`. It grants no address: every request
    still needs its own :class:`Permit`.
    """

    origin: str
    path: str
    fingerprint: str
    expires_at: datetime
    engagement_sha256: str
    tag: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class LoginPermit:
    """Proof that Sussus may log in to one host over SSH, once, in this scan.

    Names the address, port, account and credential name. Issued only when
    the engagement's ``ssh`` level is not ``off``, exactly one ``ssh.targets``
    entry lists the address (or the listed name it was resolved from) with
    that port, account and credential, the time window is open, and no login
    permit was issued for the address before in this guard's life (one scan
    run). The HMAC is the guard's, as for :class:`Permit`; the TCP connection
    still needs its own :class:`Permit`.
    """

    ip: IPAddress
    port: int
    user: str
    credential: str
    expires_at: datetime
    engagement_sha256: str
    tag: bytes = field(repr=False)


def _utc_now() -> datetime:
    return datetime.now(UTC)


_UNUSUAL_PATH = re.compile(r";|\\|//|%(?:2[EeFf5]|5[Cc]|00)")


def unusual_path(path: str) -> bool:
    """Dot segments, path parameters (Tomcat's ``/app/..;/admin``), empty
    segments, backslashes or encoded separators: spellings a server may read
    as another path than the one ``forms.allow`` was matched against."""
    if _UNUSUAL_PATH.search(path):
        return True
    return any(segment in (".", "..") for segment in path.split("/"))


def form_allowed(rules: Iterable[str], path: str) -> bool:
    """Whether a form action path is under one of ``forms.allow`` ("*" for all).

    A rule allows its own path and the paths below it, on a segment boundary:
    ``/app/comment`` allows ``/app/comment`` and ``/app/comment/new``, never
    ``/app/commentadmin``. A rule ending in ``/`` allows what is below it.
    """
    for rule in rules:
        if rule == "*" or path == rule:
            return True
        if path.startswith(rule if rule.endswith("/") else rule + "/"):
            return True
    return False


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
        self._window = engagement.info.window
        self._own = frozenset(normalize_ip(a) for a in own_addresses)
        self._clock = clock
        self._on_decision = on_decision
        self._key = secrets.token_bytes(32)
        # The scope model is frozen, so it is indexed once. A check then costs
        # a few bisections instead of a walk over every entry.
        scope = engagement.scope
        include_ip = scope.include_ip
        self._excluded = TargetIndex(scope.exclude_ip)
        self._included = TargetIndex(include_ip)
        self._explicit = {
            cls: TargetIndex(entry for entry in include_ip if _lies_within(entry, nets))
            for cls, nets in _EXPLICIT_ONLY.items()
        }
        self._hostnames = scope.include_hostnames
        self._allow_public = scope.allow_public
        # Addresses a login permit was issued for: one login per host per scan.
        self._logins: set[IPAddress] = set()

    def _tag(
        self, ip: IPAddress, port: int | None, proto: str, hostname: str | None, expires: datetime
    ) -> bytes:
        # JSON keeps the fields apart whatever they contain, and keeps None
        # distinct from "". A plain join could be split differently, so two
        # different permits could share one tag.
        message = json.dumps(
            [str(ip), port, proto, hostname, expires.isoformat(), self._sha256],
            separators=(",", ":"),
        )
        return hmac.new(self._key, message.encode("ascii"), hashlib.sha256).digest()

    @property
    def engagement(self) -> Engagement:
        return self._engagement

    @property
    def engagement_sha256(self) -> str:
        return self._sha256

    def listed_name(self, names: Iterable[str]) -> str | None:
        """The first of a host's ``names`` that ``scope.include`` lists.

        It goes with the address into :meth:`authorize`: a host in scope only
        through a name is refused without it.
        """
        return next((name for name in names if name in self._hostnames), None)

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
        # As supplied until it has been validated, then the normalised name.
        name = hostname

        def decide(
            allowed: bool, reason: Reason, ip: IPAddress | None, matched: str | None = None
        ) -> ScopeDecision:
            return ScopeDecision(allowed, reason, raw, ip, port, proto, name, matched)

        try:
            ip = normalize_ip(target)
            host = normalize_hostname(hostname) if hostname is not None else None
        except (InvalidAddressError, ValueError):
            return decide(False, Reason.DENIED_INVALID, None)
        # The name ends up in the permit and from there in SNI and Host
        # headers, so anything that is not a plain hostname is refused.
        if host is not None and not is_valid_hostname(host):
            return decide(False, Reason.DENIED_INVALID, ip)
        name = host
        if port is not None and not 1 <= port <= 65535:
            return decide(False, Reason.DENIED_INVALID, ip)

        cls = classify_ip(ip)
        if cls is AddressClass.FORBIDDEN:
            return decide(False, Reason.DENIED_FORBIDDEN, ip)
        if ip in self._own:
            return decide(False, Reason.DENIED_OWN_ADDRESS, ip)

        excluded = self._excluded.first(ip)
        if excluded is not None:
            return decide(False, Reason.DENIED_EXCLUDED, ip, excluded.raw)

        match = self._included.first(ip)
        if match is not None:
            if cls in _EXPLICIT_ONLY:
                # 127.0.0.1 or 169.254.169.254 must be named on purpose, not
                # swept in by a wide range.
                explicit = self._explicit[cls].first(ip)
                if explicit is None:
                    return decide(False, Reason.DENIED_SPECIAL_NOT_EXPLICIT, ip, match.raw)
                match = explicit
            if cls is AddressClass.PUBLIC and not self._allow_public:
                return decide(False, Reason.DENIED_PUBLIC_NOT_ALLOWED, ip, match.raw)
            verdict = decide(True, Reason.ALLOWED_INCLUDE, ip, match.raw)
        elif host is not None and host in self._hostnames:
            # A hostname in scope covers the private addresses it resolves to.
            # Anything else (public, loopback, link-local, metadata) must be
            # listed as an address: a DNS record is not an authorisation.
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

    def _lookup_decision(self, hostname: str) -> ScopeDecision:
        def decide(
            allowed: bool, reason: Reason, name: str, matched: str | None = None
        ) -> ScopeDecision:
            return ScopeDecision(allowed, reason, hostname, None, None, "dns", name, matched)

        try:
            host = normalize_hostname(hostname)
        except ValueError:
            return decide(False, Reason.DENIED_INVALID, hostname)
        if not is_valid_hostname(host):
            return decide(False, Reason.DENIED_INVALID, hostname)
        if host not in self._hostnames:
            return decide(False, Reason.DENIED_HOSTNAME_NOT_LISTED, host)
        state = self._window.state(self._clock())
        if state == "not_started":
            return decide(False, Reason.DENIED_WINDOW_NOT_STARTED, host, host)
        if state == "ended":
            return decide(False, Reason.DENIED_WINDOW_ENDED, host, host)
        return decide(True, Reason.ALLOWED_LOOKUP, host, host)

    def authorize_lookup(self, hostname: str) -> str:
        """Return the normalised name if it may be sent to a resolver, else raise.

        A DNS query is traffic, and the name in it can be chosen by a target
        (a redirect ``Location``). Only names listed in ``scope.include`` are
        resolved, and only inside the time window. Every call is reported,
        like :meth:`authorize`. The answer grants nothing: each resolved
        address still needs its own permit.
        """
        decision = self._lookup_decision(hostname)
        if self._on_decision is not None:
            self._on_decision(decision)
        if not decision.allowed or decision.hostname is None:
            raise OutOfScopeError(decision)
        return decision.hostname

    def _submission_tag(self, origin: str, path: str, fingerprint: str, expires: datetime) -> bytes:
        message = json.dumps(
            ["submit", origin, path, fingerprint, expires.isoformat(), self._sha256],
            separators=(",", ":"),
        )
        return hmac.new(self._key, message.encode("ascii"), hashlib.sha256).digest()

    def _submission_refusal(self, origin: str, path: str) -> str | None:
        web = self._engagement.web
        if web.level != "full":
            return "web.level is not 'full'"
        if not path.startswith("/") or not path.isascii():
            return "not an absolute path"
        if unusual_path(path):
            return "the path has dot segments, parameters or encoded separators"
        allowed = [
            t
            for t in web.targets
            if str(t.origin) == origin and path.startswith(t.base_path)
            and form_allowed(t.forms.allow, path)
        ]  # fmt: skip
        if not allowed:
            return "no web target of this origin lists the path under forms.allow"
        state = self._window.state(self._clock())
        if state != "open":
            return f"time window {state.replace('_', ' ')}"
        return None

    def authorize_submission(self, origin: str, path: str, fingerprint: str) -> SubmissionPermit:
        """A permit to submit one form, or :class:`PermitError` saying why not."""
        refusal = self._submission_refusal(origin, path)
        if refusal is not None:
            raise PermitError(f"form submission refused: {refusal}")
        expires = min(self._clock() + PERMIT_TTL, self._window.end)
        return SubmissionPermit(
            origin=origin,
            path=path,
            fingerprint=fingerprint,
            expires_at=expires,
            engagement_sha256=self._sha256,
            tag=self._submission_tag(origin, path, fingerprint, expires),
        )

    def verify_submission(self, permit: SubmissionPermit) -> None:
        """Re-check a submission permit immediately before the form is sent."""
        if not isinstance(permit, SubmissionPermit):
            raise PermitError("not a submission permit")
        if permit.engagement_sha256 != self._sha256:
            raise PermitError("permit was issued for a different engagement file")
        try:
            expected = self._submission_tag(
                permit.origin, permit.path, permit.fingerprint, permit.expires_at
            )
        except (AttributeError, TypeError, ValueError, UnicodeEncodeError):
            raise PermitError("permit was not issued by this scope guard") from None
        if not isinstance(permit.tag, bytes) or not hmac.compare_digest(expected, permit.tag):
            raise PermitError("permit was not issued by this scope guard")
        if self._clock() >= permit.expires_at:
            raise PermitError("permit has expired; authorise again")
        refusal = self._submission_refusal(permit.origin, permit.path)
        if refusal is not None:
            raise PermitError(f"form submission refused: {refusal}")

    def _login_tag(
        self, ip: IPAddress, port: int, user: str, credential: str, expires: datetime
    ) -> bytes:
        message = json.dumps(
            ["login", str(ip), port, user, credential, expires.isoformat(), self._sha256],
            separators=(",", ":"),
        )
        return hmac.new(self._key, message.encode("ascii"), hashlib.sha256).digest()

    def _login_refusal(
        self, ip: IPAddress, port: int, user: str, credential: str, hostname: str | None
    ) -> str | None:
        ssh = self._engagement.ssh
        if ssh.level == "off":
            return "ssh.level is 'off'"
        entries = [t for t in ssh.targets if t.lists(ip, hostname)]
        if not entries:
            return "no ssh target lists this host"
        if len(entries) > 1:
            return "more than one ssh target lists this host (one credential per host)"
        entry = entries[0]
        if (entry.port, entry.user, entry.credential) != (port, user, credential):
            return "the ssh target of this host names another port, account or credential"
        state = self._window.state(self._clock())
        if state != "open":
            return f"time window {state.replace('_', ' ')}"
        return None

    def authorize_login(self, permit: Permit, user: str, credential: str) -> LoginPermit:
        """A permit to log in once to the host of ``permit``, or :class:`PermitError`.

        ``permit`` is the TCP permit for the SSH port; its hostname (set when the
        address came from a listed name) is what a hostname entry matches.
        """
        self.verify(permit)
        if permit.proto != "tcp" or permit.port is None:
            raise PermitError("login refused: the permit is not for a TCP port")
        refusal = self._login_refusal(permit.ip, permit.port, user, credential, permit.hostname)
        if refusal is None and permit.ip in self._logins:
            refusal = "a login to this host was already permitted in this scan"
        if refusal is not None:
            raise PermitError(f"login refused: {refusal}")
        self._logins.add(permit.ip)
        expires = min(self._clock() + PERMIT_TTL, self._window.end)
        return LoginPermit(
            ip=permit.ip,
            port=permit.port,
            user=user,
            credential=credential,
            expires_at=expires,
            engagement_sha256=self._sha256,
            tag=self._login_tag(permit.ip, permit.port, user, credential, expires),
        )

    def verify_login(self, login: LoginPermit, permit: Permit) -> None:
        """Re-check a login permit, and that ``permit`` is for the same host and port."""
        if not isinstance(login, LoginPermit):
            raise PermitError("not a login permit")
        self.verify(permit)
        if login.engagement_sha256 != self._sha256:
            raise PermitError("permit was issued for a different engagement file")
        try:
            expected = self._login_tag(
                login.ip, login.port, login.user, login.credential, login.expires_at
            )
        except (AttributeError, TypeError, ValueError, UnicodeEncodeError):
            raise PermitError("permit was not issued by this scope guard") from None
        if not isinstance(login.tag, bytes) or not hmac.compare_digest(expected, login.tag):
            raise PermitError("permit was not issued by this scope guard")
        if (permit.ip, permit.port) != (login.ip, login.port):
            raise PermitError("the login permit was issued for another host or port")
        if self._clock() >= login.expires_at:
            raise PermitError("permit has expired; authorise again")
        refusal = self._login_refusal(
            login.ip, login.port, login.user, login.credential, permit.hostname
        )
        if refusal is not None:
            raise PermitError(f"login refused: {refusal}")

    def verify(self, permit: Permit) -> None:
        """Re-check a permit immediately before it is used."""
        if permit.engagement_sha256 != self._sha256:
            raise PermitError("permit was issued for a different engagement file")
        try:
            expected = self._tag(
                permit.ip, permit.port, permit.proto, permit.hostname, permit.expires_at
            )
        except (AttributeError, TypeError, ValueError):
            # Field types no guard would have issued: forged, not a crash.
            # Raised here: comparing against a placeholder tag would let a
            # permit carrying that same placeholder through.
            raise PermitError("permit was not issued by this scope guard") from None
        if not isinstance(permit.tag, bytes) or not hmac.compare_digest(expected, permit.tag):
            raise PermitError("permit was not issued by this scope guard")
        if self._clock() >= permit.expires_at:
            raise PermitError("permit has expired; authorise again")
