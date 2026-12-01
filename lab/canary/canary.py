"""Canary: log every packet addressed to this container.

It sniffs at the link layer instead of listening on ports, so a probe to ANY
port or protocol is recorded: TCP SYN, UDP, ICMP echo, and ARP / neighbour
solicitations asking for this address. Each event is one JSON line in
/log/<name>.jsonl. Linux only (AF_PACKET).
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import struct
import time
from pathlib import Path

ETH_IPV4 = 0x0800
ETH_ARP = 0x0806
ETH_IPV6 = 0x86DD
PACKET_OUTGOING = 4
PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}

NAME = os.environ.get("CANARY_NAME", "canary")
OWN = {ipaddress.ip_address(a) for a in os.environ["CANARY_ADDRESSES"].split(",")}
LOG = Path("/log") / f"{NAME}.jsonl"


def ports(proto: int, payload: bytes) -> tuple[int | None, int | None]:
    if proto in (6, 17) and len(payload) >= 4:
        sport, dport = struct.unpack("!HH", payload[:4])
        return sport, dport
    return None, None


def parse(frame: bytes) -> dict[str, object] | None:
    if len(frame) < 14:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    body = frame[14:]
    if ethertype == ETH_IPV4 and len(body) >= 20:
        ihl = (body[0] & 0x0F) * 4
        proto = body[9]
        src, dst = ipaddress.ip_address(body[12:16]), ipaddress.ip_address(body[16:20])
        sport, dport = ports(proto, body[ihl:])
    elif ethertype == ETH_IPV6 and len(body) >= 40:
        proto = body[6]
        src, dst = ipaddress.ip_address(body[8:24]), ipaddress.ip_address(body[24:40])
        sport, dport = ports(proto, body[40:])
        if proto == 58 and len(body) >= 64 and body[40] == 135:
            # Neighbour solicitation goes to a multicast address; the address
            # being asked for is in the ICMPv6 body.
            dst = ipaddress.ip_address(body[48:64])
    elif ethertype == ETH_ARP and len(body) >= 28:
        if struct.unpack("!H", body[6:8])[0] != 1:  # requests only
            return None
        src, dst = ipaddress.ip_address(body[14:18]), ipaddress.ip_address(body[24:28])
        if dst not in OWN or src in OWN:
            return None
        return {"kind": "arp", "src": str(src), "dst": str(dst)}
    else:
        return None
    if dst not in OWN or src in OWN:
        return None
    return {
        "kind": PROTO_NAMES.get(proto, str(proto)),
        "src": str(src),
        "dst": str(dst),
        "sport": sport,
        "dport": dport,
    }


def main() -> None:
    sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("a", encoding="utf-8") as out:
        out.write(json.dumps({"kind": "ready", "name": NAME, "ts": time.time()}) + "\n")
        out.flush()
        while True:
            frame, meta = sniffer.recvfrom(65535)
            if meta[2] == PACKET_OUTGOING:
                continue
            event = parse(frame)
            if event is not None:
                event["ts"] = time.time()
                out.write(json.dumps(event) + "\n")
                out.flush()


if __name__ == "__main__":
    main()
