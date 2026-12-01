"""Address normalisation and classification.

Classification is deliberately explicit instead of relying on
``ipaddress.is_private``: that property changes between Python versions and
includes ranges (documentation nets, CGNAT in some versions) that we do not
want to treat as "private by default".
"""

from __future__ import annotations

import ipaddress
from enum import StrEnum

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
type IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class InvalidAddressError(ValueError):
    """Raised when a value cannot be used as a scan address."""


class AddressClass(StrEnum):
    PRIVATE = "private"
    PUBLIC = "public"
    LOOPBACK = "loopback"
    LINK_LOCAL = "link-local"
    FORBIDDEN = "forbidden"


def _nets(*values: str) -> tuple[IPNetwork, ...]:
    return tuple(ipaddress.ip_network(v) for v in values)


# RFC 1918 and IPv6 ULA. CGNAT (100.64.0.0/10) is intentionally absent: it is
# shared provider space, not the client's own network.
PRIVATE_NETS = _nets("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
LOOPBACK_NETS = _nets("127.0.0.0/8", "::1/128")
# Includes the cloud metadata address 169.254.169.254.
LINK_LOCAL_NETS = _nets("169.254.0.0/16", "fe80::/10")
# Never scannable, whatever the engagement file says: "this network",
# multicast, reserved/broadcast, and the unspecified address.
FORBIDDEN_NETS = _nets("0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4", "ff00::/8", "::/128")


def normalize_ip(value: str | IPAddress) -> IPAddress:
    """Parse and canonicalise an address.

    IPv4-mapped IPv6 (``::ffff:a.b.c.d``) is unwrapped so it is judged by the
    IPv4 rules and cannot slip past an IPv4 exclusion. Zone ids are rejected:
    they make the destination depend on a local interface.
    """
    if isinstance(value, str):
        text = value.strip()
        if "%" in text:
            raise InvalidAddressError(f"zone ids are not allowed: {value!r}")
        try:
            ip: IPAddress = ipaddress.ip_address(text)
        except ValueError as exc:
            raise InvalidAddressError(f"not an IP address: {value!r}") from exc
    else:
        ip = value
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.scope_id is not None:
            raise InvalidAddressError(f"zone ids are not allowed: {value!r}")
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
    return ip


def _bounds(net: IPNetwork) -> tuple[int, int]:
    return int(net.network_address), int(net.broadcast_address)


def net_within(inner: IPNetwork, outer: IPNetwork) -> bool:
    if inner.version != outer.version:
        return False
    lo, hi = _bounds(inner)
    olo, ohi = _bounds(outer)
    return olo <= lo and hi <= ohi


def net_overlaps(a: IPNetwork, b: IPNetwork) -> bool:
    if a.version != b.version:
        return False
    alo, ahi = _bounds(a)
    blo, bhi = _bounds(b)
    return alo <= bhi and blo <= ahi


def _ip_in(ip: IPAddress, nets: tuple[IPNetwork, ...]) -> bool:
    return any(ip.version == n.version and ip in n for n in nets)


def classify_ip(ip: IPAddress) -> AddressClass:
    if _ip_in(ip, FORBIDDEN_NETS):
        return AddressClass.FORBIDDEN
    if _ip_in(ip, LOOPBACK_NETS):
        return AddressClass.LOOPBACK
    if _ip_in(ip, LINK_LOCAL_NETS):
        return AddressClass.LINK_LOCAL
    if _ip_in(ip, PRIVATE_NETS):
        return AddressClass.PRIVATE
    return AddressClass.PUBLIC


def classify_network(net: IPNetwork) -> AddressClass:
    """Classify a whole network conservatively.

    A network is only private/loopback/link-local when it lies *entirely*
    inside that class. Anything straddling a boundary is treated as public,
    which is the class with the strictest requirements.
    """
    if any(net_overlaps(net, f) for f in FORBIDDEN_NETS):
        return AddressClass.FORBIDDEN
    for cls, nets in (
        (AddressClass.LOOPBACK, LOOPBACK_NETS),
        (AddressClass.LINK_LOCAL, LINK_LOCAL_NETS),
        (AddressClass.PRIVATE, PRIVATE_NETS),
    ):
        if any(net_within(net, n) for n in nets):
            return cls
    return AddressClass.PUBLIC
