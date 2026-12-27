"""Reference Python plugin: Redis answers commands without authentication.

Sends one read-only command, ``INFO server``, which reports the server version
and nothing about the stored data. An unauthenticated server answers with a
bulk string; a protected one refuses (``REFUSED``). Any other error ("max
number of clients reached", "unknown command": INFO is renamed) and no answer
say nothing about the password: ``NoResult``. So does ``-NOPERM``: a default user
that needs a password answers ``-NOAUTH`` to everything, so this one was let in
without one, but INFO is not among the commands it may run (seen with Redis 7.0
after ``ACL SETUSER default -@dangerous``, which leaves the data open).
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
    redact_pairs,
)

REQUEST = b"INFO server\r\n"
# requirepass or ACL, protected mode, and requirepass before Redis 2.8.
REFUSED = ("-NOAUTH", "-DENIED", "-ERR operation not permitted")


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
            if not reply:
                return self.no_answer(ctx.service, "no answer to INFO server")
            if answers_in_tls(reply):
                return self.no_answer(ctx.service, "the port wants TLS; asked without it")
            if text.startswith("-NOPERM"):
                return self.no_answer(
                    ctx.service,
                    "the default user needs no password, but may not run INFO server",
                )
            if text.startswith(("-", "$")) and not text.startswith(REFUSED):
                line = "".join(c for c in text.split("\r\n", 1)[0] if c.isprintable())
                return self.no_answer(ctx.service, f"INFO server was answered with {line[:80]!r}")
            return []  # refused, or not Redis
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
