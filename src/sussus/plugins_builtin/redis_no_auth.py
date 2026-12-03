"""Reference Python plugin: Redis answers commands without authentication.

Sends one read-only command, ``INFO server``, which reports the server version
and nothing about the stored data. An unauthenticated server answers with a
bulk string; a protected one answers ``-NOAUTH``.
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
    redact_pairs,
)

REQUEST = b"INFO server\r\n"


class RedisNoAuth(Plugin):
    meta = PluginMeta(
        id="redis-no-auth",
        name="Redis accepts commands without authentication",
        category="service",
        severity=Severity.CRITICAL,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe=("CWE-306",),
        description=(
            "The Redis server executes commands from any client that can reach it, without a "
            "password or ACL user. Anyone on the network can read and change all data, and "
            "Redis features such as CONFIG and MODULE LOAD commonly lead to code execution."
        ),
        remediation=(
            "Require authentication (requirepass or ACL users with protected-mode yes), bind "
            "Redis to localhost or a private interface, and restrict access with a firewall."
        ),
        references=("https://redis.io/docs/latest/operate/oss_and_stack/management/security/",),
        applies_to=AppliesTo(services=("redis",), ports=(6379,)),
        translations={
            "nb": LocalizedText(
                name="Redis godtar kommandoer uten autentisering",
                description=(
                    "Redis-serveren utfører kommandoer fra alle klienter som kan nå den, uten "
                    "passord eller ACL-bruker. Hvem som helst i nettverket kan lese og endre alle "
                    "data, og Redis-funksjoner som CONFIG og MODULE LOAD fører ofte til "
                    "kodekjøring."
                ),
                remediation=(
                    "Krev autentisering (requirepass eller ACL-brukere med protected-mode yes), "
                    "bind Redis til localhost eller et privat grensesnitt, og begrens tilgangen "
                    "med brannmur."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        async with ctx.tcp() as session:
            await session.send(REQUEST)
            reply = await session.read_until(b"\r\n\r\n", 16384, wait=3.0)
        text = reply.decode("utf-8", "replace")
        # A bulk-string reply that is Redis INFO output: the command was executed.
        if not (text.startswith("$") and "redis_version:" in text):
            return []
        version = next(
            (line.split(":", 1)[1].strip() for line in text.splitlines()
             if line.startswith("redis_version:")),
            "unknown",
        )  # fmt: skip
        return [
            Observation(
                summary=(
                    f"Redis {version} executed INFO server without authentication; "
                    "a protected server answers -NOAUTH."
                ),
                excerpt=redact_pairs(text.split("\r\n", 1)[-1]),
                request="INFO server",
                confidence=Confidence.CONFIRMED,
                redacted=True,
            )
        ]


PLUGIN = RedisNoAuth()
