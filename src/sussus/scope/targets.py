"""Parsing of scope entries: networks, address ranges and hostnames."""

from __future__ import annotations

import bisect
import ipaddress
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

from sussus.scope.addresses import IPAddress, IPNetwork

# Used with fullmatch: "$" would also match before a trailing newline.
_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
# Three leading numeric labels ("10.20.0.l", "10.20.0.1-10.20.0.2O") or a last
# label that starts with a digit ("10.20.0.200-210", "10.20.0.0x5", "1-2") is
# a damaged IP address or an Nmap-style range, never a name we want to guess
# at. Top-level domains do not start with a digit.
_IP_LOOKALIKE = re.compile(r"^(?:[0-9]+\.){3}|(?:^|\.)[0-9][a-z0-9-]*$")


def normalize_hostname(name: str) -> str:
    """Lower-case a hostname and strip surrounding space and the trailing dot.

    Non-ASCII names are refused, not IDNA-encoded: IDNA 2003 and IDNA 2008
    map some names ("straße") to different DNS names, so the name enforced
    could differ from the name written. With A-labels nothing is interpreted.
    """
    if not name.isascii():
        raise ValueError(
            f"hostname {name!r} is not ASCII; write its A-label form (xn--...) instead"
        )
    return name.strip().lower().rstrip(".")


def is_valid_hostname(name: str) -> bool:
    if not name or len(name) > 253:
        return False
    labels = name.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels):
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

    def span(self) -> tuple[int, int, int]:
        """``(IP version, first address, last address)`` with addresses as integers."""
        net = self.network
        return net.version, int(net.network_address), int(net.broadcast_address)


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

    def span(self) -> tuple[int, int, int]:
        """``(IP version, first address, last address)`` with addresses as integers."""
        return self.first.version, int(self.first), int(self.last)


@dataclass(frozen=True, slots=True)
class HostnameTarget:
    raw: str
    name: str


type IPTarget = NetworkTarget | RangeTarget
type Target = NetworkTarget | RangeTarget | HostnameTarget


class TargetIndex:
    """Answers "which IP entry, first in file order, contains this address?".

    The guard and the planner ask this once per address, so a linear walk over
    the entries makes large scopes quadratic. Here every entry is laid onto
    the address line in file order, only where no earlier entry already lies.
    That leaves disjoint segments, each owned by the first entry covering it,
    which are found by bisection.
    """

    def __init__(self, targets: Iterable[IPTarget]) -> None:
        # (version, first, last, entry): in file order, every address once.
        self._segments: list[tuple[int, int, int, IPTarget]] = []
        # Per IP version: the area covered so far, as sorted disjoint intervals.
        covered: dict[int, tuple[list[int], list[int]]] = {4: ([], []), 6: ([], [])}
        for target in targets:
            version, lo, hi = target.span()
            starts, ends = covered[version]
            # Intervals are disjoint, so their ends are sorted too: everything
            # before index i ends before this entry begins.
            i = j = bisect.bisect_left(ends, lo)
            cursor = lo
            while j < len(starts) and starts[j] <= hi:
                if starts[j] > cursor:
                    self._segments.append((version, cursor, starts[j] - 1, target))
                cursor = ends[j] + 1
                j += 1
            if cursor <= hi:
                self._segments.append((version, cursor, hi, target))
            if j > i:
                lo, hi = min(lo, starts[i]), max(hi, ends[j - 1])
            starts[i:j] = [lo]
            ends[i:j] = [hi]
        self._sorted = sorted(self._segments, key=lambda segment: segment[:2])
        self._keys = [segment[:2] for segment in self._sorted]

    def first(self, ip: IPAddress) -> IPTarget | None:
        """The first entry (in file order) that contains ``ip``, if any."""
        value = int(ip)
        k = bisect.bisect_right(self._keys, (ip.version, value)) - 1
        if k < 0:
            return None
        version, _, last, target = self._sorted[k]
        return target if version == ip.version and value <= last else None

    @property
    def address_count(self) -> int:
        """Number of distinct addresses covered by the entries."""
        return sum(last - first + 1 for _, first, last, _ in self._segments)

    def addresses(self) -> Iterator[tuple[IPAddress, IPTarget]]:
        """Every covered address exactly once, with the first entry that lists it.

        Grouped by entry in file order, ascending within an entry.
        """
        for version, first, last, target in self._segments:
            make: Callable[[int], IPAddress] = (
                ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
            )
            for value in range(first, last + 1):
                yield make(value), target


def _parse_plain_ip(text: str) -> IPAddress | None:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        raise ValueError(f"write IPv4-mapped address {text!r} as plain IPv4")
    return ip


def is_address(text: str) -> bool:
    """Whether a URL's host is an IP address, not a name."""
    return _parse_plain_ip(text.strip("[]")) is not None


def parse_target(raw: str) -> Target:
    """Parse one scope entry.

    Accepted forms: ``10.0.0.5``, ``10.0.0.0/24``, ``fd00::/64``,
    ``10.0.0.10-10.0.0.20`` and ASCII hostnames. Networks with host bits set
    (``10.0.0.5/24``) are rejected because the intent is ambiguous, and so is
    anything that looks like an address but is not one (``10.0.0.200-210``):
    read as a hostname it would silently match nothing.
    """
    text = raw.strip()
    if not text:
        raise ValueError("empty scope entry")
    if not text.isascii():
        raise ValueError(
            f"scope entry {raw!r} contains non-ASCII characters; use plain digits and "
            "'-' in addresses and write an internationalised hostname as its A-label "
            "(xn--...)"
        )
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
    if _IP_LOOKALIKE.search(name):
        raise ValueError(
            f"{raw!r} looks like a malformed IP address or an unsupported range "
            "shorthand; write a range as two full addresses, e.g. 10.0.0.10-10.0.0.20. "
            "A name that starts with three numeric labels, or whose last label starts "
            "with a digit, is not accepted as a hostname: list its address instead"
        )
    return HostnameTarget(raw=text, name=name)
