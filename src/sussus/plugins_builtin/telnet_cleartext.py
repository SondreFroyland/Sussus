"""A Telnet service: logins and sessions travel in clear text.

Telnet servers open with option negotiation (RFC 854, RFC 855): IAC (255)
followed by WILL, WON'T, DO or DON'T (251-254) and an option code. The check
only reads what the server sends first; it sends nothing and never logs in.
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
)

IAC = 255
VERBS = {251: "WILL", 252: "WONT", 253: "DO", 254: "DONT"}
# The usual opening options (IANA Telnet option registry).
OPTIONS = {0: "BINARY", 1: "ECHO", 3: "SUPPRESS-GO-AHEAD", 5: "STATUS", 24: "TERMINAL-TYPE",
           31: "NAWS", 32: "TERMINAL-SPEED", 33: "REMOTE-FLOW-CONTROL", 34: "LINEMODE",
           35: "X-DISPLAY-LOCATION", 36: "ENVIRON", 39: "NEW-ENVIRON"}  # fmt: skip


def negotiations(data: bytes) -> list[str]:
    """The option negotiation commands in ``data``, e.g. ``["DO TERMINAL-TYPE"]``."""
    found: list[str] = []
    for i in range(len(data) - 2):
        if data[i] == IAC and data[i + 1] in VERBS and (i == 0 or data[i - 1] != IAC):
            option = data[i + 2]
            found.append(f"{VERBS[data[i + 1]]} {OPTIONS.get(option, f'option {option}')}")
    return found[:20]


def printable(data: bytes) -> str:
    """The text part of the opening, without commands: e.g. a login prompt."""
    out = bytearray()
    i = 0
    while i < len(data):
        if data[i] == IAC and i + 1 < len(data):
            i += 3 if data[i + 1] in VERBS else 2
            continue
        if 32 <= data[i] < 127 or data[i] == 10:
            out.append(data[i])
        i += 1
    return out.decode("ascii").strip()[:200]


class TelnetCleartext(Plugin):
    meta = PluginMeta(
        id="telnet-cleartext",
        name="Telnet service (clear-text logins)",
        category="service",
        severity=Severity.MEDIUM,
        # Someone on the network path (AC:H) captures the credentials and the
        # session when a user logs in (UI:R); with them they read and change
        # what that account can (C:H/I:H).
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
        cwe=("CWE-319",),
        description=(
            "A Telnet server is running. Telnet sends user names, passwords and the whole "
            "session unencrypted, so anyone who can observe the traffic can capture them."
        ),
        remediation="Disable Telnet and use SSH for remote administration.",
        references=(
            "https://www.rfc-editor.org/rfc/rfc854",
            "https://www.rfc-editor.org/rfc/rfc855",
        ),
        applies_to=AppliesTo(services=("telnet",), ports=(23,)),
        translations={
            "nb": LocalizedText(
                name="Telnet-tjeneste (pålogging i klartekst)",
                description=(
                    "En Telnet-server kjører. Telnet sender brukernavn, passord og hele sesjonen "
                    "ukryptert, slik at alle som kan observere trafikken, kan fange dem opp."
                ),
                remediation="Slå av Telnet og bruk SSH til fjernadministrasjon.",
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        async with ctx.tcp() as session:
            opening = await session.read(1024, wait=3.0)
        if not opening:
            return self.no_answer(ctx.service, "the server sent nothing")
        # A Telnet server opens with a command; random binary data rarely does. Where Nmap
        # knew the server by its greeting, a command may come after the text as well.
        recognised = ctx.service.name == "telnet" and ctx.service.detection != "table"
        found = negotiations(opening) if recognised or opening[:1] == bytes([IAC]) else []
        if not found:
            if recognised or (len(opening) < 3 and opening[:1] == bytes([IAC])):
                # A login prompt alone, or "another session is in progress".
                return self.no_answer(ctx.service, "a greeting without option negotiation")
            return []  # something else on this port
        text = printable(opening)
        excerpt = "negotiation: " + ", ".join(found) + (f"\ntext: {text}" if text else "")
        return [
            Observation(
                summary=(
                    "A Telnet server answered with option negotiation "
                    f"({', '.join(found[:3])}); logins on it are sent in clear text."
                ),
                excerpt=excerpt,
                request="(connect and read only)",
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = TelnetCleartext()
