"""Addresses of the machine running the scanner (never valid targets)."""

from __future__ import annotations

import psutil

from sussus.scope.addresses import (
    AddressClass,
    InvalidAddressError,
    IPAddress,
    classify_ip,
    normalize_ip,
)


def local_addresses() -> frozenset[IPAddress]:
    """Interface addresses of this host, excluding loopback.

    Loopback is left out because it is governed by its own rule: it is only
    scannable when listed explicitly in the engagement file.
    """
    found: set[IPAddress] = set()
    for addresses in psutil.net_if_addrs().values():
        for entry in addresses:
            try:
                ip = normalize_ip(entry.address.split("%", 1)[0])
            except InvalidAddressError:
                continue  # MAC addresses and other non-IP families
            if classify_ip(ip) is not AddressClass.LOOPBACK:
                found.add(ip)
    return frozenset(found)
