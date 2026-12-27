"""Memcached answers the text protocol without authentication.

Sends ``stats`` (doc/protocol.txt, "General-purpose statistics"), which
returns counters and settings and touches no cached item. An open server
answers ``STAT <name> <value>`` lines ending in ``END``; one with ASCII
authentication (``-Y``) answers ``CLIENT_ERROR``. Never ``get`` or ``set``.
"""

from __future__ import annotations

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
    answers_in_tls,
)

REQUEST = b"stats\r\n"
TOO_MANY = b"ERROR Too many open connections"  # the connection limit (-c) is reached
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
        stats = parse_stats(reply)
        if stats is None:
            if not reply:
                # Also a server that speaks the binary protocol only.
                return self.no_answer(ctx.service, "no answer to the stats command")
            if answers_in_tls(reply):
                return self.no_answer(ctx.service, "the port wants TLS; asked without it")
            if reply.startswith((b"STAT ", b"SERVER_ERROR", TOO_MANY)):
                return self.no_answer(ctx.service, "the stats command got no complete answer")
            return []  # CLIENT_ERROR (authentication on), or not memcached
        version = stats["version"]
        return [
            Observation(
                summary=(
                    f"Memcached {version} answered 'stats' without authentication; a server "
                    "with ASCII authentication answers CLIENT_ERROR."
                ),
                excerpt="\n".join(f"STAT {k} {stats[k]}" for k in SHOWN if k in stats),
                request="stats",
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = MemcachedNoAuth()
