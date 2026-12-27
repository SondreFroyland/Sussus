"""DNS server performs recursion for any client (open resolver).

Sends exactly one query over TCP (RFC 1035 sections 4.1 and 4.2.2): the
fixed, IANA-reserved name ``example.com``, type A, with RD (recursion
desired) set, as approved by the owner (ARCHITECTURE.md section 17). The
query makes the target contact other name servers once; nothing else is sent.

- RA set, NOERROR, not authoritative, at least one answer: confirmed.
- RA set but no answer came back (NOERROR without answers, SERVFAIL, or
  NXDOMAIN): probable; the server says it recurses for us. A resolver behind
  an internal root zone, or a filter, says NXDOMAIN for ``example.com`` and
  still resolves other names for the same client (seen with Unbound 1.19).
- RA clear, or REFUSED: nothing to report.
"""

from __future__ import annotations

import struct

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
)

QUERY_ID = 0x5373
QNAME = "example.com"
TYPE_A = 1
CLASS_IN = 1
FLAG_QR, FLAG_AA, FLAG_RD, FLAG_RA = 0x8000, 0x0400, 0x0100, 0x0080
MAX_POINTERS = 16
MAX_ANSWERS = 10
# FORMERR, NOTIMP, REFUSED: Unbound refuses a client with a bare header, without the
# question (seen with 1.19).
NO_QUESTION = (1, 4, 5)
QUESTION = b"\x07example\x03com\x00" + struct.pack("!2H", TYPE_A, CLASS_IN)


class Malformed(ValueError):
    """The answer is not a DNS message this check can trust."""


def query() -> bytes:
    body = struct.pack("!6H", QUERY_ID, FLAG_RD, 1, 0, 0, 0) + QUESTION
    return struct.pack("!H", len(body)) + body


def skip_name(msg: bytes, pos: int) -> int:
    """Offset after a (possibly compressed) name; pointers must point backwards."""
    hops = 0
    end = -1
    while True:
        if pos >= len(msg):
            raise Malformed("name runs past the message")
        size = msg[pos]
        if size & 0xC0 == 0xC0:
            if pos + 1 >= len(msg):
                raise Malformed("truncated pointer")
            target = ((size & 0x3F) << 8) | msg[pos + 1]
            if target >= pos or hops >= MAX_POINTERS:
                raise Malformed("bad compression pointer")
            hops += 1
            end = pos + 2 if end < 0 else end
            pos = target
        elif size & 0xC0:
            raise Malformed("unknown label type")
        elif size == 0:
            return end if end >= 0 else pos + 1
        else:
            pos += 1 + size


def parse_response(msg: bytes) -> tuple[int, int, list[str]]:
    """(flags, answer count, A addresses) of a response to :func:`query`."""
    if len(msg) < 12:
        raise Malformed("short header")
    ident, flags, qdcount, ancount, _, _ = struct.unpack("!6H", msg[:12])
    if ident != QUERY_ID or not flags & FLAG_QR or (flags >> 11) & 0xF != 0:
        raise Malformed("not a response to this query")
    if qdcount == ancount == 0 and flags & 0xF in NO_QUESTION:
        return flags, 0, []
    # The question must be echoed exactly (names compare case-insensitively).
    end = 12 + len(QUESTION)
    if qdcount != 1 or msg[12:end].lower() != QUESTION:
        raise Malformed("question does not echo the query")
    pos = end
    addresses: list[str] = []
    for _ in range(min(ancount, MAX_ANSWERS)):
        pos = skip_name(msg, pos)
        if pos + 10 > len(msg):
            raise Malformed("record header runs past the message")
        rtype, rclass, _, rdlength = struct.unpack("!HHIH", msg[pos : pos + 10])
        rdata = msg[pos + 10 : pos + 10 + rdlength]
        if len(rdata) != rdlength:
            raise Malformed("record data runs past the message")
        if rtype == TYPE_A and rclass == CLASS_IN and rdlength == 4:
            addresses.append(".".join(str(b) for b in rdata))
        pos += 10 + rdlength
    return flags, ancount, addresses


class DnsOpenResolver(Plugin):
    meta = PluginMeta(
        id="dns-open-resolver",
        name="DNS server is an open resolver",
        category="dns",
        severity=Severity.MEDIUM,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:L",
        cwe=("CWE-406",),
        description=(
            "The name server resolves names recursively for any client that can reach it. "
            "Open resolvers are used to amplify denial-of-service attacks against third "
            "parties (spoofed queries, large answers), are exposed to cache poisoning "
            "attempts, and reveal which names their users look up."
        ),
        remediation=(
            "Disable recursion on authoritative servers. On resolvers, allow recursion only "
            "for the organisation's own clients (BIND: allow-recursion and "
            "allow-query-cache; Windows DNS: disable recursion or use recursion scopes)."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc5358",
            "https://www.cisa.gov/news-events/alerts/2013/03/29/dns-amplification-attacks",
        ),
        applies_to=AppliesTo(services=("domain",), ports=(53,)),
        translations={
            "nb": LocalizedText(
                name="DNS-server er en åpen resolver",
                description=(
                    "Navneserveren utfører rekursive oppslag for alle klienter som kan nå den. "
                    "Åpne resolvere brukes til å forsterke tjenestenektangrep mot tredjeparter "
                    "(forfalskede forespørsler, store svar), er utsatt for forsøk på "
                    "cache-forgiftning og avslører hvilke navn brukerne slår opp."
                ),
                remediation=(
                    "Slå av rekursjon på autoritative servere. På resolvere skal rekursjon bare "
                    "tillates for virksomhetens egne klienter (BIND: allow-recursion og "
                    "allow-query-cache; Windows DNS: slå av rekursjon eller bruk recursion "
                    "scopes)."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        async with ctx.tcp() as session:
            await session.send(query())
            prefix = await session.read_exactly(2, wait=5.0)
            if len(prefix) < 2:
                return self.no_answer(ctx.service, "no answer to the query")
            (size,) = struct.unpack("!H", prefix)
            msg = await session.read_exactly(size, wait=5.0) if size >= 12 else b""
        try:
            flags, ancount, addresses = parse_response(msg)
        except Malformed as exc:
            return self.no_answer(ctx.service, f"unreadable answer to the query: {exc}")
        rcode = flags & 0xF
        if not flags & FLAG_RA or rcode not in (0, 2, 3):
            return []
        request = f"one recursive query (RD=1) for {QNAME} A over TCP"
        if rcode == 0 and ancount > 0 and not flags & FLAG_AA:
            shown = ", ".join(addresses) or f"{ancount} records"
            return [
                Observation(
                    summary=(
                        f"The server resolved {QNAME} recursively for an outside client "
                        f"(RA set, answer: {shown})."
                    ),
                    excerpt=f"flags 0x{flags:04x}, rcode {rcode}, answers {ancount}: {shown}",
                    request=request,
                    confidence=Confidence.CONFIRMED,
                )
            ]
        why = (
            "answered authoritatively, so the answer proves no recursion"
            if flags & FLAG_AA
            else f"returned no answer (rcode {rcode})"
        )
        return [
            Observation(
                summary=(
                    f"The server offers recursion to an outside client (RA set) but {why} "
                    f"for {QNAME}."
                ),
                excerpt=f"flags 0x{flags:04x}, rcode {rcode}, answers {ancount}",
                request=request,
                confidence=Confidence.PROBABLE,
            )
        ]


PLUGIN = DnsOpenResolver()
