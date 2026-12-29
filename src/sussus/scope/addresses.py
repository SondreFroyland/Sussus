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
    METADATA = "metadata"
    FORBIDDEN = "forbidden"


def _nets(*values: str) -> tuple[IPNetwork, ...]:
    return tuple(ipaddress.ip_network(v) for v in values)


# RFC 1918 and IPv6 ULA. CGNAT (100.64.0.0/10) is intentionally absent: it is
# shared provider space, not the client's own network.
PRIVATE_NETS = _nets("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
LOOPBACK_NETS = _nets("127.0.0.0/8", "::1/128")
LINK_LOCAL_NETS = _nets("169.254.0.0/16", "fe80::/10")
# Cloud instance metadata services: 169.254.169.254 (IPv4, most providers),
# the AWS IPv6 instance-service block (fd00:ec2::254 is the metadata endpoint)
# and the IPv6 metadata servers of Google Cloud (fd20:ce::254), Oracle Cloud
# (fd00:c1::a9fe:a9fe) and Scaleway (fd00:42::42).
# They answer on the scanner's own machine, so they get a class of their own
# that sits inside link-local and ULA space: a wider entry never covers them.
# Other IPv4 metadata addresses (Scaleway 169.254.42.42) are link-local, which
# is explicit-only as well.
METADATA_NETS = _nets(
    "169.254.169.254/32",
    "fd00:ec2::/32",
    "fd20:ce::254/128",
    "fd00:c1::a9fe:a9fe/128",
    "fd00:42::42/128",
)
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


def by_address(host: str) -> tuple[int, int, str]:
    """The order of a list of hosts: 10.0.0.9 before 10.0.0.11."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return 0, 0, host
    return address.version, int(address), ""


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
    # Before link-local and private: the metadata blocks lie inside them.
    if _ip_in(ip, METADATA_NETS):
        return AddressClass.METADATA
    if _ip_in(ip, LOOPBACK_NETS):
        return AddressClass.LOOPBACK
    if _ip_in(ip, LINK_LOCAL_NETS):
        return AddressClass.LINK_LOCAL
    if _ip_in(ip, PRIVATE_NETS):
        return AddressClass.PRIVATE
    return AddressClass.PUBLIC


def classify_network(net: IPNetwork) -> AddressClass:
    """Classify a whole network conservatively.

    A network is only private/loopback/link-local/metadata when it lies
    *entirely* inside that class. Anything straddling a boundary is treated as
    public, which is the class with the strictest requirements. A network that
    merely contains a metadata address keeps the class of its surroundings;
    the address itself is still judged by :func:`classify_ip`.
    """
    if any(net_overlaps(net, f) for f in FORBIDDEN_NETS):
        return AddressClass.FORBIDDEN
    for cls, nets in (
        (AddressClass.METADATA, METADATA_NETS),
        (AddressClass.LOOPBACK, LOOPBACK_NETS),
        (AddressClass.LINK_LOCAL, LINK_LOCAL_NETS),
        (AddressClass.PRIVATE, PRIVATE_NETS),
    ):
        if any(net_within(net, n) for n in nets):
            return cls
    return AddressClass.PUBLIC


_NON_PUBLIC = (*FORBIDDEN_NETS, *METADATA_NETS, *LOOPBACK_NETS, *LINK_LOCAL_NETS, *PRIVATE_NETS)
# Every non-public block per IP version, merged so that nested blocks (the
# metadata addresses inside link-local and ULA space) are not counted twice.
_NON_PUBLIC_NETS: dict[int, tuple[IPNetwork, ...]] = {
    4: tuple(
        ipaddress.collapse_addresses(n for n in _NON_PUBLIC if isinstance(n, ipaddress.IPv4Network))
    ),
    6: tuple(
        ipaddress.collapse_addresses(n for n in _NON_PUBLIC if isinstance(n, ipaddress.IPv6Network))
    ),
}


def count_public(first: IPAddress, last: IPAddress) -> int:
    """Number of public addresses in the inclusive range ``first``..``last``.

    Exact, unlike :func:`classify_network`, so that a size limit on public
    ranges cannot be dodged by writing a block as an unaligned range.
    """
    if first.version != last.version:
        raise ValueError("range endpoints have different IP versions")
    lo, hi = int(first), int(last)
    non_public = 0
    for net in _NON_PUBLIC_NETS[first.version]:
        net_lo, net_hi = _bounds(net)
        non_public += max(0, min(hi, net_hi) - max(lo, net_lo) + 1)
    return max(0, hi - lo + 1 - non_public)
