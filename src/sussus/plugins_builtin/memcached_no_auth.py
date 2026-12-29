"""Memcached answers the text protocol without authentication.

Sends ``stats`` (doc/protocol.txt, "General-purpose statistics"), which
returns counters and settings and touches no cached item. An open server
answers ``STAT <name> <value>`` lines ending in ``END``; one with ASCII
authentication (``-Y``) answers ``CLIENT_ERROR``. Never ``get`` or ``set``.

A server that speaks only the binary protocol (``-S`` for SASL, or ``-B binary``) says
nothing to that, so silence is followed by the same question in the binary protocol
(opcodes and status codes as in memcached's ``protocol_binary.h``; checked with 1.6.24).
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
    Session,
    Severity,
    answers_in_tls,
)

REQUEST = b"stats\r\n"
TOO_MANY = b"ERROR Too many open connections"  # the connection limit (-c) is reached
# Header: magic, opcode, key length, extras length, data type, vbucket or status, body
# length, opaque, CAS.
HEADER = struct.Struct("!BBHBBHIIQ")
BINARY_REQUEST = HEADER.pack(0x80, 0x10, 0, 0, 0, 0, 0, 0, 0)  # Stat, no key
OK, AUTH_ERROR = 0x00, 0x20
MAX_STATS = 200
SHOWN = ("version", "uptime", "curr_items", "total_items", "threads")


def parse_stats(data: bytes) -> dict[str, str] | None:
    """The STAT lines of a complete ``stats`` reply, or None if it is not one."""
    text = data.decode("utf-8", "replace")
    if not text.endswith("END\r\n"):
        return None
    stats: dict[str, str] = {}
    for line in text.split("\r\n")[:-2]:
        parts = line.split(" ", 2)
        if len(parts) != 3 or parts[0] != "STAT":
            return None
        stats[parts[1][:40]] = "".join(c for c in parts[2] if c.isprintable())[:80]
    return stats if "pid" in stats and "version" in stats else None


async def binary_stats(session: Session) -> tuple[int, dict[str, str]] | None:
    """(status, statistics) from the binary protocol, or None without a whole answer."""
    await session.send(BINARY_REQUEST)
    stats: dict[str, str] = {}
    for _ in range(MAX_STATS):
        header = await session.read_exactly(HEADER.size, wait=3.0)
        if len(header) < HEADER.size:
            return None
        magic, opcode, key_length, extras, _, status, size, _, _ = HEADER.unpack(header)
        if (magic, opcode) != (0x81, 0x10) or size > 4096 or key_length + extras > size:
            return None
        body = await session.read_exactly(size, wait=3.0) if size else b""
        if len(body) < size:
            return None
        if status != OK or not key_length:  # the last one has no key
            return status, stats
        name, value = body[extras : extras + key_length], body[extras + key_length :]
        text = value.decode("utf-8", "replace")
        shown = "".join(c for c in text if c.isprintable())[:80]
        stats[name.decode("ascii", "replace")[:40]] = shown
    return None


class MemcachedNoAuth(Plugin):
    meta = PluginMeta(
        id="memcached-no-auth",
        name="Memcached accepts commands without authentication",
        category="service",
        severity=Severity.HIGH,
        # Anyone can read every cached item (sessions, tokens, query results:
        # C:H), overwrite entries (I:L, the cache is not the source of truth)
        # and flush the cache (A:L, the application falls back to its database).
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
        cwe=("CWE-306",),
        description=(
            "The Memcached server answers the text protocol from any client that can reach it. "
            "Anyone on the network can read and overwrite cached items, which often include "
            "session data, and flush the cache."
        ),
        remediation=(
            "Bind memcached to localhost or a private interface (-l), block port 11211 at the "
            "firewall, disable UDP (-U 0), and enable SASL or ASCII authentication (-S / -Y) "
            "where remote clients are needed."
        ),
        references=(
            "https://raw.githubusercontent.com/memcached/memcached/master/doc/protocol.txt",
            "https://github.com/memcached/memcached/wiki/ReleaseNotes1515",
        ),
        applies_to=AppliesTo(services=("memcached", "memcache"), ports=(11211,)),
        translations={
            "nb": LocalizedText(
                name="Memcached godtar kommandoer uten autentisering",
                description=(
                    "Memcached-serveren svarer på tekstprotokollen fra alle klienter som kan nå "
                    "den. Hvem som helst i nettverket kan lese og overskrive elementer i cachen, "
                    "som ofte inkluderer sesjonsdata, og tømme cachen."
                ),
                remediation=(
                    "Bind memcached til localhost eller et privat grensesnitt (-l), blokker port "
                    "11211 i brannmuren, slå av UDP (-U 0), og slå på SASL- eller "
                    "ASCII-autentisering (-S / -Y) der eksterne klienter trengs."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        async with ctx.tcp() as session:
            await session.send(REQUEST)
            reply = await session.read_until(b"END\r\n", 65536, wait=3.0)
        stats, asked = parse_stats(reply), "stats"
        if not reply:
            async with ctx.tcp() as session:
                answer = await binary_stats(session)
            if answer is not None and answer[0] == AUTH_ERROR:
                return []  # SASL authentication is on
            if answer is None or answer[0] != OK or "version" not in answer[1]:
                return self.no_answer(ctx.service, "no answer to the stats command")
            stats, asked = answer[1], "stats (binary protocol)"
        if stats is None:
            if answers_in_tls(reply):
                return self.no_answer(ctx.service, "the port wants TLS; asked without it")
            if reply.startswith((b"STAT ", b"SERVER_ERROR", TOO_MANY)):
                return self.no_answer(ctx.service, "the stats command got no complete answer")
            return []  # CLIENT_ERROR (authentication on), or not memcached
        version = stats["version"]
        return [
            Observation(
                summary=(
                    f"Memcached {version} answered '{asked}' without authentication; a server "
                    "with authentication refuses it."
                ),
                excerpt="\n".join(f"STAT {k} {stats[k]}" for k in SHOWN if k in stats),
                request=asked,
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = MemcachedNoAuth()
