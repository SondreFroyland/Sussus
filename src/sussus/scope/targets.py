"""Parsing of scope entries: networks, address ranges and hostnames."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from sussus.scope.addresses import IPAddress, IPNetwork

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def normalize_hostname(name: str) -> str:
    """Lower-case, strip the trailing dot and IDNA-encode a hostname."""
    text = name.strip().lower().rstrip(".")
    try:
        return text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid hostname: {name!r}") from exc


def is_valid_hostname(name: str) -> bool:
    if not name or len(name) > 253:
        return False
    labels = name.split(".")
    if not all(_LABEL.match(label) for label in labels):
        return False
    # A numeric last label means a malformed IP address ("10.20.0"), not a name.
    return not labels[-1].isdigit()


@dataclass(frozen=True, slots=True)
class NetworkTarget:
    raw: str
    network: IPNetwork

    def contains(self, ip: IPAddress) -> bool:
        return ip.version == self.network.version and ip in self.network

    def networks(self) -> tuple[IPNetwork, ...]:
        return (self.network,)


@dataclass(frozen=True, slots=True)
class RangeTarget:
    raw: str
    first: IPAddress
    last: IPAddress

    def contains(self, ip: IPAddress) -> bool:
        return ip.version == self.first.version and int(self.first) <= int(ip) <= int(self.last)

    def networks(self) -> tuple[IPNetwork, ...]:
        if isinstance(self.first, ipaddress.IPv4Address) and isinstance(
            self.last, ipaddress.IPv4Address
        ):
            return tuple(ipaddress.summarize_address_range(self.first, self.last))
        if isinstance(self.first, ipaddress.IPv6Address) and isinstance(
            self.last, ipaddress.IPv6Address
        ):
            return tuple(ipaddress.summarize_address_range(self.first, self.last))
        raise AssertionError("range endpoints have different IP versions")


@dataclass(frozen=True, slots=True)
class HostnameTarget:
    raw: str
    name: str


type IPTarget = NetworkTarget | RangeTarget
type Target = NetworkTarget | RangeTarget | HostnameTarget


def _parse_plain_ip(text: str) -> IPAddress | None:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        raise ValueError(f"write IPv4-mapped address {text!r} as plain IPv4")
    return ip


def parse_target(raw: str) -> Target:
    """Parse one scope entry.

    Accepted forms: ``10.0.0.5``, ``10.0.0.0/24``, ``fd00::/64``,
    ``10.0.0.10-10.0.0.20`` and hostnames. Networks with host bits set
    (``10.0.0.5/24``) are rejected because the intent is ambiguous.
    """
    text = raw.strip()
    if not text:
        raise ValueError("empty scope entry")
    if "%" in text:
        raise ValueError(f"zone ids are not allowed: {raw!r}")

    if "-" in text and "/" not in text:
        left, _, right = text.partition("-")
        first, last = _parse_plain_ip(left.strip()), _parse_plain_ip(right.strip())
        if first is not None and last is not None:
            if first.version != last.version:
                raise ValueError(f"range mixes IPv4 and IPv6: {raw!r}")
            if int(first) > int(last):
                raise ValueError(f"range start is after range end: {raw!r}")
            return RangeTarget(raw=text, first=first, last=last)

    if "/" in text or _parse_plain_ip(text) is not None:
        try:
            network = ipaddress.ip_network(text, strict=True)
        except ValueError as exc:
            raise ValueError(f"invalid network {raw!r}: {exc}") from exc
        if isinstance(network, ipaddress.IPv6Network) and network.network_address.ipv4_mapped:
            raise ValueError(f"write IPv4-mapped network {raw!r} as plain IPv4")
        return NetworkTarget(raw=text, network=network)

    name = normalize_hostname(text)
    if not is_valid_hostname(name):
        raise ValueError(f"not an IP address, network, range or hostname: {raw!r}")
    return HostnameTarget(raw=text, name=name)
