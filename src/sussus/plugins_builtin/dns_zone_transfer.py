"""DNS server allows a zone transfer (AXFR) to an unauthenticated client.

Native AXFR over TCP (RFC 5936; messages and TCP framing per RFC 1035
sections 4.1 and 4.2.2: every message is preceded by a two-octet length).
Zone names come only from the scope hostname of the host (``ctx.hostname``):
for ``ns1.example.org`` the parent ``example.org`` is asked for first, then the
name itself (a scope hostname may be a zone apex); each open zone is a finding of its
own. Without a hostname to take a zone
from, the check does not run (``NotRun``). Names seen in the answer are never queried.

The check stops reading after 20 resource records and keeps the count and at
most five owner names as evidence. It reports only when the server sent the
zone's SOA and at least one more record; records sent before the server
aborted (an error RCODE or a malformed message) still count. A server that
says nothing, or nothing readable, has not refused the transfer: ``NoResult``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    NoResult,
    NotRun,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Session,
    Severity,
)

QUERY_ID = 0x5375
TYPE_SOA = 6
TYPE_AXFR = 252
CLASS_IN = 1
MAX_RECORDS = 20
MAX_OWNERS = 5
MAX_MESSAGES = 20
MAX_POINTERS = 16


class Malformed(ValueError):
    """The answer is not a DNS message this check can trust."""


def encode_name(name: str) -> bytes:
    labels = name.rstrip(".").split(".")
    if len(name) > 253 or any(not 1 <= len(label) <= 63 or not label.isascii() for label in labels):
        raise ValueError(f"not a DNS name: {name!r}")
    return b"".join(bytes([len(label)]) + label.encode() for label in labels) + b"\x00"


def axfr_query(zone: str) -> bytes:
    """One AXFR query (RD clear), with the TCP length prefix."""
    body = struct.pack("!6H", QUERY_ID, 0, 1, 0, 0, 0) + encode_name(zone)
    body += struct.pack("!2H", TYPE_AXFR, CLASS_IN)
    return struct.pack("!H", len(body)) + body


def read_name(msg: bytes, offset: int) -> tuple[str, int]:
    """Decode a possibly compressed name; returns (name, offset after it)."""
    labels: list[str] = []
    end = -1
    hops = 0
    pos = offset
    length = 0
    while True:
        if pos >= len(msg):
            raise Malformed("name runs past the message")
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            if pos + 1 >= len(msg):
                raise Malformed("truncated pointer")
            target = ((size & 0x3F) << 8) | msg[pos + 1]
            if target >= pos or hops >= MAX_POINTERS:
                raise Malformed("compression pointer does not point backwards")
            hops += 1
            if end < 0:
                end = pos + 2
            pos = target
            continue
        if size & 0xC0:
            raise Malformed("unknown label type")
        if size == 0:
            name = ".".join(labels).lower()
            return name, end if end >= 0 else pos + 1
        label = msg[pos + 1 : pos + 1 + size]
        if len(label) != size:
            raise Malformed("label runs past the message")
        length += size + 1
        if length > 255:
            raise Malformed("name longer than 255 octets")
        # Presentation format: anything but printable ASCII becomes \DDD.
        labels.append("".join(chr(b) if 33 <= b < 127 else f"\\{b:03d}" for b in label))
        pos += 1 + size


@dataclass
class Transfer:
    records: int = 0
    owners: tuple[str, ...] = ()
    complete: bool = False  # the closing SOA was seen


def parse_message(msg: bytes, zone: str, first: bool, state: Transfer) -> bool | None:
    """Fold one AXFR response message into ``state``.

    Returns None when the server refused or the answer is not an AXFR of
    ``zone``, True when reading should stop, False to read the next message.
    """
    if len(msg) < 12:
        raise Malformed("short header")
    ident, flags, qdcount, ancount, _, _ = struct.unpack("!6H", msg[:12])
    if ident != QUERY_ID or not flags & 0x8000 or (flags >> 11) & 0xF != 0:
        raise Malformed("not a response to this query")
    if flags & 0xF != 0:
        # REFUSED, NOTAUTH, ...: no transfer; later in a transfer, an abort that
        # keeps what was already sent (as a malformed message does).
        return None if state.records == 0 else True
    if qdcount > 1 or (first and qdcount != 1):
        raise Malformed("unexpected question section")
    pos = 12
    for _ in range(qdcount):
        name, pos = read_name(msg, pos)
        if pos + 4 > len(msg) or name != zone:
            raise Malformed("question does not echo the query")
        if struct.unpack("!2H", msg[pos : pos + 4]) != (TYPE_AXFR, CLASS_IN):
            raise Malformed("question does not echo the query")
        pos += 4
    owners = list(state.owners)
    for _ in range(ancount):
        owner, pos = read_name(msg, pos)
        if pos + 10 > len(msg):
            raise Malformed("record header runs past the message")
        rtype, _, _, rdlength = struct.unpack("!HHIH", msg[pos : pos + 10])
        pos += 10 + rdlength
        if pos > len(msg):
            raise Malformed("record data runs past the message")
        if state.records == 0 and (rtype != TYPE_SOA or owner != zone):
            return None  # RFC 5936 2.2: a transfer starts with the zone's SOA
        state.records += 1
        if owner not in owners and len(owners) < MAX_OWNERS:
            owners.append(owner)
        state.owners = tuple(owners)
        if state.records > 1 and rtype == TYPE_SOA and owner == zone:
            state.complete = True
            return True
        if state.records >= MAX_RECORDS:
            return True
    return None if state.records == 0 else False


async def read_message(session: Session) -> bytes | None:
    prefix = await session.read_exactly(2, wait=5.0)
    if len(prefix) < 2:
        return None
    (size,) = struct.unpack("!H", prefix)
    if size < 12:
        raise Malformed("message shorter than a DNS header")
    msg = await session.read_exactly(size, wait=5.0)
    if len(msg) < size:
        raise Malformed("connection closed inside a message")
    return msg


def candidate_zones(hostname: str | None) -> list[str]:
    """Parent zone of the scope hostname, then the hostname itself (never a TLD alone)."""
    if not hostname:
        return []
    labels = hostname.rstrip(".").lower().split(".")
    if len(labels) < 2 or labels[-1].isdigit():
        return []
    zones = [".".join(labels[1:])] if len(labels) >= 3 else []
    return [*zones, ".".join(labels)]


async def transfer(ctx: ProbeContext, zone: str) -> tuple[Transfer, str]:
    """Ask for ``zone``: the records read, and why there is no answer (empty when there is).

    A refusal is an answer; so are records that parsed before the server aborted.
    """
    state = Transfer()
    async with ctx.tcp() as session:
        await session.send(axfr_query(zone))
        try:
            for index in range(MAX_MESSAGES):
                msg = await read_message(session)
                if msg is None:
                    break
                had = state.records
                if parse_message(msg, zone, index == 0, state) is not False:
                    return state, ""  # refused, not a transfer, or read far enough
                if state.records == had:
                    break  # a message without records: this transfer goes nowhere
        except Malformed as exc:
            # Not an answer this check can trust; records that parsed before
            # it (starting with the zone's SOA) were still transferred.
            why = f"unreadable answer to the AXFR query for {zone}: {exc}"
            return state, "" if state.records >= 2 else why
    if state.records >= 2:
        return state, ""
    if state.records:
        return state, f"the transfer of {zone} stopped after its first record"
    return state, f"no answer to the AXFR query for {zone}"


class DnsZoneTransfer(Plugin):
    meta = PluginMeta(
        id="dns-zone-transfer",
        name="DNS zone transfer (AXFR) allowed to anyone",
        category="dns",
        severity=Severity.MEDIUM,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        cwe=("CWE-200",),
        description=(
            "The name server hands out a complete copy of a zone (AXFR) to any client. The "
            "zone lists every name and address in it, including internal hosts that are not "
            "meant to be discoverable, and gives an attacker a ready-made target list."
        ),
        remediation=(
            "Allow zone transfers only to the secondary name servers that need them, ideally "
            "authenticated with TSIG (BIND: allow-transfer { <secondaries>; }; Windows DNS: "
            "Zone Transfers 'Only to servers listed on the Name Servers tab')."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc5936",
            "https://www.rfc-editor.org/rfc/rfc1035",
        ),
        applies_to=AppliesTo(services=("domain",), ports=(53,)),
        translations={
            "nb": LocalizedText(
                name="DNS-soneoverføring (AXFR) tillatt for alle",
                description=(
                    "Navneserveren utleverer en fullstendig kopi av en sone (AXFR) til hvilken som "
                    "helst klient. Sonen inneholder alle navn og adresser i den, også interne "
                    "verter som ikke er ment å kunne oppdages, og gir en angriper en ferdig liste "
                    "over mål."
                ),
                remediation=(
                    "Tillat soneoverføringer bare til de sekundære navneserverne som trenger dem, "
                    "helst autentisert med TSIG (BIND: allow-transfer { <secondaries>; }; Windows "
                    "DNS: Zone Transfers 'Only to servers listed on the Name Servers tab')."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        zones = candidate_zones(ctx.hostname)
        if not zones:
            raise NotRun("needs a host name in scope to take the zone from")
        found: list[Observation] = []
        gap = ""  # the first zone the server did not answer for
        failure: OSError | None = None
        for zone in zones:
            try:
                state, unanswered = await transfer(ctx, zone)
            except OSError as exc:  # refused, reset or timed out: what was found stands
                failure = failure or exc
                state, unanswered = Transfer(), f"{type(exc).__name__} on the AXFR query for {zone}"
            gap = gap or unanswered
            # A lone SOA is what any SOA query returns: the zone's content was
            # disclosed only if the server sent at least one more record.
            if state.records >= 2:
                found.append(self.observation(zone, state))
        if found and gap:
            raise NoResult(gap, found)
        if failure is not None:
            raise failure
        return self.no_answer(ctx.service, gap) if gap else found

    @staticmethod
    def observation(zone: str, state: Transfer) -> Observation:
        if state.complete:
            end = "the whole zone"
        elif state.records >= MAX_RECORDS:
            end = f"the check stopped after {MAX_RECORDS} records"
        else:
            end = "the server ended the transfer early"
        return Observation(
            summary=(
                f"The server transferred zone {zone} (AXFR) to an unauthenticated "
                f"client: {state.records} records read ({end})."
            ),
            excerpt=f"records read: {state.records}; first owner names: " + ", ".join(state.owners),
            request=f"AXFR {zone} over TCP",
            confidence=Confidence.CONFIRMED,
            discriminator=zone,
        )


PLUGIN = DnsZoneTransfer()
