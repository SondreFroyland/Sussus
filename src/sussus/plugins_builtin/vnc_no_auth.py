"""A VNC server offers the security type "None", in the open or inside VeNCrypt.

RFB handshake (RFC 6143 7.1): the server sends ``RFB xxx.yyy\\n``, the client
answers with a version no higher than the server's, and the server lists its
security types (3.7 and later) or decides one itself (3.3, a U32). Type 1 is
"None": no authentication. A server that refuses the connection before that (no
types, only a reason: "Too many authentication failures") has not said whether it
wants a password: ``NoResult``.

Type 19, VeNCrypt, is a second list: encryption (TLS, X509) with a password or
without one (TLSNone, X509None). The outer list cannot tell them apart, so when 19 is
offered and 1 is not, the check selects 19, exchanges the VeNCrypt version (0.2) and
reads the subtypes. It closes before it selects one: no TLS, no login and no session is
started, and a server that counts failed logins counts these connections as it counts
the plain handshake (Xvnc of TigerVNC 1.13.1). TLSNone means no authentication.
X509None may still ask for a client certificate inside TLS (QEMU can), so it is only
probable. Type 18 ("TLS", older GNOME desktops) puts the list inside TLS, where the
check does not look: a server that offers nothing else is ``NoResult``.

Sources: RFC 6143; the VeNCrypt and TLS sections of the community's RFB protocol
description (github.com/rfbproto/rfbproto).
"""

from __future__ import annotations

import re
import struct

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Session,
    Severity,
)

_VERSION = re.compile(rb"^RFB ([0-9]{3})\.([0-9]{3})\n$")
NAMES = {0: "Invalid", 1: "None", 2: "VNC Authentication", 18: "TLS", 19: "VeNCrypt"}
VENCRYPT, TLS = 19, 18
VENCRYPT_VERSION = b"\x00\x02"
TLS_NONE, X509_NONE = 257, 260
SUBTYPES = {
    256: "Plain",
    257: "TLSNone",
    258: "TLSVnc",
    259: "TLSPlain",
    260: "X509None",
    261: "X509Vnc",
    262: "X509Plain",
    263: "TLSSASL",
    264: "X509SASL",
}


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


async def vencrypt_subtypes(session: Session) -> list[int]:
    """The subtypes behind type 19, read without selecting one; empty when not named."""
    await session.send(bytes([VENCRYPT]))
    if await session.read_exactly(2, wait=3.0) != VENCRYPT_VERSION:
        return []
    await session.send(VENCRYPT_VERSION)
    head = await session.read_exactly(2, wait=3.0)  # 0 (accepted), then how many
    if len(head) < 2 or head[0] != 0:
        return []
    raw = await session.read_exactly(4 * head[1], wait=3.0) if head[1] else b""
    return list(struct.unpack(f">{head[1]}I", raw)) if len(raw) == 4 * head[1] else []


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
            inside: list[int] | None = None
            if VENCRYPT in types and not {0, 1} & set(types) and len(types) == wanted:
                try:
                    inside = await vencrypt_subtypes(session)
                except OSError:  # reset: the server did not take part
                    inside = []
        if not types or 0 in types or (len(types) < wanted and 1 not in types):
            return self.no_answer(ctx.service, "the server did not name its security types")
        offered = ", ".join(type_name(t) for t in types)
        version = server.decode("ascii").strip()
        request = f"RFB version exchange ({answer.decode().strip()}), security types read"
        if inside is not None:
            return self.behind_vencrypt(ctx, inside, version, offered, request)
        if types == [TLS]:
            raise NoResult("the server names its security types only inside TLS (type 18)")
        if 1 not in types:
            return []  # authentication required
        return [
            Observation(
                summary=(
                    f"The VNC server ({version}) offers the security type None: the desktop "
                    "is reachable without a password."
                ),
                excerpt=f"server version: {version}\nsecurity types: {offered}",
                request=request,
                confidence=Confidence.CONFIRMED,
            )
        ]

    def behind_vencrypt(
        self, ctx: ProbeContext, subtypes: list[int], version: str, offered: str, request: str
    ) -> list[Observation]:
        if not subtypes:
            return self.no_answer(ctx.service, "the server did not name its VeNCrypt subtypes")
        if TLS_NONE in subtypes:
            confidence, name = Confidence.CONFIRMED, SUBTYPES[TLS_NONE]
            what = "the desktop is reachable without a password, over an encrypted connection"
        elif X509_NONE in subtypes:
            confidence, name = Confidence.PROBABLE, SUBTYPES[X509_NONE]
            what = (
                "it asks for no password, unless it wants a client certificate when the "
                "encryption starts, which was not tried"
            )
        else:
            return []  # authentication required
        listed = ", ".join(SUBTYPES.get(s, f"subtype {s}") for s in subtypes)
        return [
            Observation(
                summary=(
                    f"The VNC server ({version}) offers VeNCrypt with the subtype {name}: {what}."
                ),
                excerpt=(
                    f"server version: {version}\nsecurity types: {offered}\n"
                    f"VeNCrypt subtypes: {listed}"
                ),
                request=f"{request}; VeNCrypt selected, subtypes read, none selected",
                confidence=confidence,
            )
        ]


PLUGIN = VncNoAuth()
