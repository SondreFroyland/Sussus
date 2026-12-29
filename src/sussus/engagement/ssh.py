"""The engagement's ``ssh`` section: which hosts Sussus may log in to, as whom.

Design and rules: ``docs/ssh-auth-scanning.md``. The section is part of the
engagement file, so the authoriser signs the level, the hosts, the account,
the credential *name* and the host keys together with the scope. Secrets are
never here: they come from the ``--ssh-credentials`` file at run time.
Whether a target's hosts are in scope is checked by ``Engagement`` (it needs
the scope); everything that can be judged from the section alone is here.

Levels, each including the one before:

* ``off``        no login (the default: older engagement files are unchanged);
* ``inventory``  log in; read the OS release, the kernel and the package list, on Windows the
  version, the updates, the list of installed programs and the versions of SQL Server and Office;
* ``config``     also read world-readable configuration (``docs`` 6.3).

``sudo: true`` is a separate switch on top of ``config`` (``docs/ssh-sudo.md``):
two table commands run as ``sudo -n``, which the target's own sudoers rule
limits to exactly those commands.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import struct
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, PlainValidator, field_validator, model_validator

from sussus.scope.addresses import IPAddress
from sussus.scope.targets import HostnameTarget, IPTarget, NetworkTarget, RangeTarget, parse_target

type SshLevel = Literal["off", "inventory", "config"]
LEVELS: tuple[SshLevel, ...] = ("off", "inventory", "config")
# What a server's name says it is; each command is for one of the two (docs/ssh-windows.md).
type SshPlatform = Literal["posix", "windows"]
# Host-key algorithms a pin may name. Certificates are not accepted: the client
# trusts the listed keys themselves, never a CA.
HOST_KEY_TYPES = frozenset(
    {"ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
     "ecdsa-sha2-nistp521", "ssh-ed448"}
)  # fmt: skip
MAX_KEY_BLOB = 4096


def level_rank(level: SshLevel) -> int:
    return LEVELS.index(level)


def lower_level(a: SshLevel, b: SshLevel) -> SshLevel:
    return a if level_rank(a) <= level_rank(b) else b


def fingerprint(blob: bytes) -> str:
    """OpenSSH's SHA-256 fingerprint of a public-key blob: ``SHA256:<base64>``."""
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return f"SHA256:{digest}"


@dataclass(frozen=True, slots=True)
class HostKey:
    """A pinned host public key: ``<type> <base64 blob>`` (no comment)."""

    type: str
    blob: bytes

    @property
    def line(self) -> str:
        return f"{self.type} {base64.b64encode(self.blob).decode('ascii')}"

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.blob)


def parse_host_key(text: str) -> HostKey:
    """Read an OpenSSH public-key line; a trailing comment is dropped."""
    parts = text.split()
    if len(parts) < 2:
        raise ValueError(
            "a host key is an OpenSSH public-key line '<type> <base64>', as in "
            "/etc/ssh/ssh_host_ed25519_key.pub (fingerprints are not accepted: the key is "
            "compared during key exchange)"
        )
    kind, data = parts[0], parts[1]
    if kind not in HOST_KEY_TYPES:
        raise ValueError(f"host key type {kind[:40]!r} is not one Sussus pins")
    if len(data) > MAX_KEY_BLOB * 2:
        raise ValueError("host key is too long")
    try:
        blob = base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("host key is not valid base64") from None
    # The blob starts with its own type as an SSH string; it must agree.
    if len(blob) < 4:
        raise ValueError("host key blob is too short")
    (length,) = struct.unpack(">I", blob[:4])
    if blob[4 : 4 + length] != kind.encode("ascii"):
        raise ValueError(f"host key blob does not hold a {kind} key")
    return HostKey(kind, blob)


def _coerce_host(value: Any) -> IPTarget | HostnameTarget:
    if isinstance(value, NetworkTarget | RangeTarget | HostnameTarget):
        return value
    if not isinstance(value, str):
        raise ValueError(f"ssh hosts must be strings, got {type(value).__name__}")
    return parse_target(value)


def _coerce_key(value: Any) -> HostKey:
    if isinstance(value, HostKey):
        return value
    if not isinstance(value, str):
        raise ValueError("host keys must be strings")
    return parse_host_key(value)


HostField = Annotated[NetworkTarget | RangeTarget | HostnameTarget, PlainValidator(_coerce_host)]
HostKeyField = Annotated[HostKey, PlainValidator(_coerce_key)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SshTarget(_Model):
    hosts: tuple[HostField, ...] = Field(min_length=1, max_length=256)
    port: int = Field(default=22, ge=1, le=65535)
    # POSIX portable user names, plus "." (common in directory-backed accounts).
    user: str = Field(pattern=r"^[a-z_][a-z0-9_.-]{0,31}$")
    credential: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    host_keys: tuple[HostKeyField, ...] = Field(default=(), max_length=16)
    allow_root_login: bool = False

    @model_validator(mode="after")
    def _root(self) -> SshTarget:
        # Windows' own administrator too: the file does not say which hosts are Windows.
        if self.user in ("root", "administrator") and not self.allow_root_login:
            raise ValueError(
                f"ssh target user {self.user!r}: a scan account should not be {self.user}; set "
                "allow_root_login: true on the target if the authoriser agreed to it"
            )
        return self

    @property
    def ip_hosts(self) -> tuple[IPTarget, ...]:
        return tuple(h for h in self.hosts if not isinstance(h, HostnameTarget))

    @property
    def hostnames(self) -> frozenset[str]:
        return frozenset(h.name for h in self.hosts if isinstance(h, HostnameTarget))

    def lists(self, ip: IPAddress, hostname: str | None) -> bool:
        """Whether this entry names ``ip`` (or the listed name it was resolved from)."""
        if hostname is not None and hostname in self.hostnames:
            return True
        return any(h.contains(ip) for h in self.ip_hosts)

    @property
    def label(self) -> str:
        return ", ".join(h.raw for h in self.hosts)


class SshLimits(_Model):
    command_timeout: float = Field(default=60, gt=0, le=600)
    max_output: int = Field(default=16 * 1024 * 1024, ge=64 * 1024, le=64 * 1024 * 1024)


@dataclass(frozen=True, slots=True)
class SshPlan:
    """What one scan does over SSH: the engagement capped by the scan profile."""

    level: SshLevel
    targets: tuple[SshTarget, ...]
    known_hosts: str | None
    limits: SshLimits
    sudo: bool = False  # only with level config

    @property
    def enabled(self) -> bool:
        return self.level != "off"

    def target_for(self, ip: IPAddress, hostname: str | None = None) -> SshTarget | None:
        """The one entry that lists ``ip``; None when none or more than one does
        (two entries would mean two credentials for one host)."""
        found = [t for t in self.targets if t.lists(ip, hostname)]
        return found[0] if len(found) == 1 else None

    def entries_for(self, ip: IPAddress, hostnames: Iterable[str]) -> list[SshTarget]:
        """Every entry naming the host by address or by one of ``hostnames`` (the
        names the scope lists that the host was resolved from)."""
        names = set(hostnames)
        return [t for t in self.targets if t.lists(ip, None) or names & t.hostnames]

    def describe(self) -> str:
        if not self.enabled:
            return "SSH login: off"
        return (
            f"SSH login: level {self.level}{' with sudo' if self.sudo else ''}, "
            f"{len(self.targets)} target entr" + ("y" if len(self.targets) == 1 else "ies")
        )

    def record(self) -> dict[str, object]:
        """JSON-native, for ``scan_info`` and the audit log. Holds no secret."""
        record: dict[str, object] = {
            "level": self.level,
            "known_hosts": self.known_hosts,
            "targets": [
                {
                    "hosts": [h.raw for h in t.hosts],
                    "port": t.port,
                    "user": t.user,
                    "credential": t.credential,
                    "host_keys": [k.fingerprint for k in t.host_keys],
                }
                for t in self.targets
            ],
        }
        if self.sudo:
            # Only when set, so that a plan recorded before S4 still compares
            # equal on resume.
            record["sudo"] = True
        return record


class SshConfig(_Model):
    level: SshLevel = "off"
    # Run the table's sudo commands as ``sudo -n`` (docs/ssh-sudo.md); needs level config.
    sudo: bool = False
    # A path to an OpenSSH known_hosts file, relative to the engagement file.
    known_hosts: str | None = Field(default=None, min_length=1, max_length=4096)
    targets: tuple[SshTarget, ...] = Field(default=(), max_length=50)
    limits: SshLimits = SshLimits()

    @field_validator("known_hosts")
    @classmethod
    def _path(cls, value: str | None) -> str | None:
        if value is not None and ("\x00" in value or not value.strip()):
            raise ValueError("ssh.known_hosts must be a file path")
        return value

    @model_validator(mode="after")
    def _consistent(self) -> SshConfig:
        if self.level != "off" and not self.targets:
            raise ValueError(
                f"ssh.level {self.level!r} needs at least one entry in ssh.targets: Sussus "
                "logs in only to hosts listed with their account and credential"
            )
        if self.sudo and self.level != "config":
            raise ValueError(
                "ssh.sudo needs ssh.level 'config': sudo reads configuration as root, "
                "on top of what level config reads"
            )
        for target in self.targets:
            if not target.host_keys and self.known_hosts is None:
                raise ValueError(
                    f"ssh target {target.label}: give host_keys or ssh.known_hosts; "
                    "a host key is always verified before a credential is sent"
                )
        # One credential per host: the same host in two entries is refused here
        # where it can be seen (same name, overlapping addresses); a name that
        # resolves into another entry's addresses is refused at login time.
        names: set[str] = set()
        spans: list[tuple[int, int, int, str]] = []
        for target in self.targets:
            for host in target.hosts:
                if isinstance(host, HostnameTarget):
                    if host.name in names:
                        raise ValueError(f"ssh host {host.raw!r} is listed twice")
                    names.add(host.name)
                    continue
                version, lo, hi = host.span()
                for v, a, b, raw in spans:
                    if v == version and a <= hi and lo <= b:
                        raise ValueError(
                            f"ssh hosts {raw!r} and {host.raw!r} overlap: each host gets "
                            "one account and one credential"
                        )
                spans.append((version, lo, hi, host.raw))
        return self

    def plan(self, cap: SshLevel = "config") -> SshPlan:
        level = lower_level(self.level, cap)
        return SshPlan(
            level=level,
            targets=self.targets if level != "off" else (),
            known_hosts=self.known_hosts,
            limits=self.limits,
            sudo=self.sudo and level == "config",
        )


def single_address(target: IPTarget) -> IPAddress | None:
    """The address when ``target`` names exactly one, else None."""
    version, lo, hi = target.span()
    if lo != hi:
        return None
    return ipaddress.IPv4Address(lo) if version == 4 else ipaddress.IPv6Address(lo)
