"""A VNC server offers the security type "None".

RFB handshake (RFC 6143 7.1): the server sends ``RFB xxx.yyy\\n``, the client
answers with a version no higher than the server's, and the server lists its
security types (3.7 and later) or decides one itself (3.3, a U32). Type 1 is
"None": no authentication. The check reads the list and closes; it never
selects a type, so no session is opened. A server that refuses the connection
before that (no types, only a reason: "Too many authentication failures") has
not said whether it wants a password: ``NoResult``.
"""

from __future__ import annotations

import re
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

_VERSION = re.compile(rb"^RFB ([0-9]{3})\.([0-9]{3})\n$")
NAMES = {0: "Invalid", 1: "None", 2: "VNC Authentication"}


def client_version(server: bytes) -> bytes | None:
    """The fixed version to answer with, or None if this is no RFB greeting."""
    match = _VERSION.match(server)
    if match is None:
        return None
    major, minor = int(match.group(1)), int(match.group(2))
    if major < 3:
        return None
    if major > 3 or minor >= 8:
        return b"RFB 003.008\n"
    return b"RFB 003.007\n" if minor == 7 else b"RFB 003.003\n"


def type_name(number: int) -> str:
    return NAMES.get(number, f"type {number}")


class VncNoAuth(Plugin):
    meta = PluginMeta(
        id="vnc-no-auth",
        name="VNC server allows access without authentication",
        category="service",
        severity=Severity.CRITICAL,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe=("CWE-306",),
        description=(
            "The VNC server offers the RFB security type 'None', so anyone who can reach it can "
            "view and control the remote desktop without a password."
        ),
        remediation=(
            "Require authentication (for example TigerVNC -SecurityTypes VncAuth,TLSVnc or a "
            "system login), and reach VNC only through an SSH tunnel or VPN."
        ),
        references=("https://www.rfc-editor.org/rfc/rfc6143",),
        applies_to=AppliesTo(services=("vnc",), ports=(5900, 5901, 5902, 5903)),
        translations={
            "nb": LocalizedText(
                name="VNC-server gir tilgang uten autentisering",
                description=(
                    "VNC-serveren tilbyr RFB-sikkerhetstypen 'None', slik at alle som kan nå den, "
                    "kan se og styre det eksterne skrivebordet uten passord."
                ),
                remediation=(
                    "Krev autentisering (for eksempel TigerVNC -SecurityTypes VncAuth,TLSVnc eller "
                    "systempålogging), og gjør VNC tilgjengelig bare gjennom en SSH-tunnel eller "
                    "VPN."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        async with ctx.tcp() as session:
            server = await session.read_exactly(12, wait=3.0)
            answer = client_version(server)
            if answer is None:
                if not server or (len(server) < 12 and server.startswith(b"RFB")):
                    return self.no_answer(ctx.service, "no RFB greeting")
                return []  # not RFB
            await session.send(answer)
            wanted = 1
            if answer == b"RFB 003.003\n":
                raw = await session.read_exactly(4, wait=3.0)
                types = list(struct.unpack(">I", raw)) if len(raw) == 4 else []
            else:
                count = await session.read_exactly(1, wait=3.0)
                wanted = count[0] if count else 0
                types = list(await session.read_exactly(wanted, wait=3.0)) if wanted else []
        if not types or 0 in types or (len(types) < wanted and 1 not in types):
            return self.no_answer(ctx.service, "the server did not name its security types")
        if 1 not in types:
            return []  # authentication required
        offered = ", ".join(type_name(t) for t in types)
        version = server.decode("ascii").strip()
        return [
            Observation(
                summary=(
                    f"The VNC server ({version}) offers the security type None: the desktop "
                    "is reachable without a password."
                ),
                excerpt=f"server version: {version}\nsecurity types: {offered}",
                request=f"RFB version exchange ({answer.decode().strip()}), security types read",
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = VncNoAuth()
