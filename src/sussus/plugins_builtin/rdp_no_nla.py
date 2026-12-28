"""RDP server accepts connections without Network Level Authentication (CredSSP).

Runs Nmap's ``rdp-enum-encryption`` script (safe, discovery). It sends one
X.224 Connection Request per security protocol (MS-RDPBCGR RDP_NEG_REQ:
standard RDP = 0, SSL = 1, CredSSP = 3, RDSTLS = 4, CredSSP with Early User
Auth = 8) and, without debugging, lists those the server answered with a
negotiation response rather than a failure (it does not check which protocol
the server selected, so a server that ignores the request, such as xrdp,
shows SUCCESS for all of them):

    Security layer
      CredSSP (NLA): SUCCESS
      Native RDP: SUCCESS
      SSL: SUCCESS
    RDP Encryption level: Client Compatible
      ...

(Nmap 7.93; the scanner collapses whitespace.) "Unknown" means the server
sent no negotiation data at all, which only a server older than RDP 5.2 does.
A server that enforces NLA refuses "Native RDP" and "SSL" with
HYBRID_REQUIRED_BY_SERVER, so they do not appear. A request that gets no
readable answer ends the script with an error text (Nmap 7.94), so a protocol
missing from a table was refused, not left unanswered.

When the script output is not that table (Nmap 7.93's script fails with an
asn1.lua error on xrdp in TLS mode, which accepts TLS without NLA, while it
enumerates RDP ciphers), the check sends one fixed X.224 Connection Request
itself (MS-RDPBCGR 2.2.1.1, no cookie or routing token) with an RDP_NEG_REQ
offering only TLS (requestedProtocols = PROTOCOL_SSL) and reads the X.224
Connection Confirm (2.2.1.2; layout as in the annotated dumps of 4.1.1 and
4.1.2: TPKT header, X.224 TPDU, 8-byte negotiation data). An RDP_NEG_RSP
selecting TLS or standard RDP security means NLA is not enforced (confirmed);
no negotiation data or SSL_NOT_ALLOWED_BY_SERVER means standard RDP security
only (probable). The connection is closed before any TLS or MCS data.

"No finding" is a claim too: that the server enforces NLA
(``matching.windows`` says so on the BlueKeep guess). Two answers show it:

* the script's table has "CredSSP (NLA): SUCCESS" and neither "Native RDP" nor
  "SSL";
* the check's own request is refused with HYBRID_REQUIRED_BY_SERVER, failure
  code 5: the server requires a client that supports CredSSP (MS-RDPBCGR
  2.2.1.2.2).

Everything else is ``NoResult``, a coverage gap: no script output (Nmap 7.94
prints nothing when the server refuses every protocol), a table that shows
neither state, a closed or silent connection, bytes that are not a
well-formed confirm, a protocol that was not offered, and the other failure
codes. Of those, 6 (SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER) asks for TLS with a
client certificate and 7 (ENTRA_AUTH_REQUIRED_BY_SERVER) for Entra ID; neither
is CredSSP.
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
    Severity,
)

SCRIPT = "rdp-enum-encryption"
MAX_TEXT = 4096
_PROTOCOL = re.compile(
    r"(CredSSP \(NLA\)|CredSSP with Early User Auth|Native RDP|RDSTLS|SSL): (SUCCESS|Unknown)"
)
_LEVEL = re.compile(r"RDP Encryption level: (None|Low|Client Compatible|High|FIPS Compliant)")

# TPKT (version 3, length 19) + X.224 CR TPDU (LI 14, code 0xE0, DST-REF 0,
# SRC-REF 0, class 0) + RDP_NEG_REQ (type 1, flags 0, length 8, PROTOCOL_SSL).
NEG_REQ_SSL = bytes.fromhex("030000130ee000000000000100080001000000")
NO_NEGOTIATION = (
    "The RDP server sent no security negotiation data, which only servers that support "
    "standard RDP security alone do; NLA is not available."
)
HYBRID_REQUIRED_BY_SERVER = 5
# The other RDP_NEG_FAILURE codes of MS-RDPBCGR 2.2.1.2.2, for the reason given.
_FAILURES = {
    1: "SSL_REQUIRED_BY_SERVER",
    3: "SSL_CERT_NOT_ON_SERVER",
    4: "INCONSISTENT_FLAGS",
    6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
    7: "ENTRA_AUTH_REQUIRED_BY_SERVER",
}


def judge_confirm(pdu: bytes) -> tuple[str, Confidence] | None:
    """(summary, confidence) for a Server X.224 Connection Confirm PDU.

    None when the server enforces NLA (HYBRID_REQUIRED_BY_SERVER). ``NoResult``
    when the bytes show neither state.
    """
    if not pdu:
        raise NoResult("the RDP server closed the connection or did not answer")
    unreadable = NoResult(
        f"the answer is not a readable X.224 Connection Confirm (starts {pdu[:8].hex(' ')})"
    )
    if len(pdu) < 11 or pdu[0] != 3 or pdu[1] != 0 or struct.unpack("!H", pdu[2:4])[0] != len(pdu):
        raise unreadable
    indicator, code = pdu[4], pdu[5]
    if code & 0xF0 != 0xD0 or indicator != len(pdu) - 5:
        raise unreadable
    if indicator == 6:  # no rdpNegData: standard RDP security is implied
        return (NO_NEGOTIATION, Confidence.PROBABLE)
    if indicator != 14:
        raise unreadable
    kind, _, size, value = struct.unpack("<BBHI", pdu[11:19])
    if size != 8 or kind not in (2, 3):
        raise unreadable
    if kind == 2 and value in (0, 1):  # RDP_NEG_RSP: PROTOCOL_RDP or PROTOCOL_SSL
        chosen = "standard RDP security" if value == 0 else "TLS without CredSSP"
        return (
            f"The RDP server accepted a client offering only TLS (no CredSSP) and selected "
            f"{chosen}; NLA is not enforced.",
            Confidence.CONFIRMED,
        )
    if kind == 3 and value == 2:  # RDP_NEG_FAILURE: SSL_NOT_ALLOWED_BY_SERVER
        return (
            "The RDP server refused TLS because it is configured for standard RDP security "
            "only; NLA is not available.",
            Confidence.PROBABLE,
        )
    if kind == 3 and value == HYBRID_REQUIRED_BY_SERVER:
        return None
    if kind == 3:
        name = _FAILURES.get(value, "not a documented code")
        raise NoResult(
            f"the RDP server refused TLS with failure code {value} ({name}), which does not "
            "say whether it requires NLA"
        )
    raise NoResult(f"the RDP server selected protocol 0x{value:08x}, which was not offered")


class RdpNoNla(Plugin):
    meta = PluginMeta(
        id="rdp-no-nla",
        name="RDP accepts connections without Network Level Authentication",
        category="rdp",
        severity=Severity.MEDIUM,
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
        cwe=("CWE-757",),
        description=(
            "The RDP server lets a client choose the standard RDP security layer or TLS "
            "without CredSSP, so users authenticate only after a full session is set up. "
            "Anyone who can reach the port gets a logon screen and server resources before "
            "authenticating, which widens the pre-authentication attack surface; standard RDP "
            "security does not authenticate the server and is open to man-in-the-middle attacks."
        ),
        remediation=(
            "Require Network Level Authentication: in Windows enable 'Allow connections only "
            "from computers running Remote Desktop with Network Level Authentication' "
            "(policy 'Require user authentication for remote connections by using Network "
            "Level Authentication') and set the security layer to SSL/TLS or Negotiate. "
            "If the server cannot do NLA (for example xrdp), restrict it to a VPN or bastion."
        ),
        references=(
            "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/902b090b-9cb3-4efc-92bf-ee13373371e3",
            "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/13757f8f-66db-4273-9d2c-385c33b1e483",
            "https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-access",
            "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc732713(v=ws.11)",
        ),
        applies_to=AppliesTo(services=("ms-wbt-server",), ports=(3389,)),
        requires=("nmap",),
        translations={
            "nb": LocalizedText(
                name="RDP godtar tilkoblinger uten Network Level Authentication",
                description=(
                    "RDP-serveren lar klienten velge standard RDP-sikkerhetslag eller TLS uten "
                    "CredSSP, slik at brukerne autentiseres først etter at en full sesjon er satt "
                    "opp. Alle som kan nå porten, får et påloggingsbilde og serverressurser før "
                    "autentisering, noe som gir en større angrepsflate; standard "
                    "RDP-sikkerhet autentiserer ikke serveren og er sårbar for mellommannsangrep."
                ),
                remediation=(
                    "Krev Network Level Authentication: aktiver 'Allow connections only from "
                    "computers running Remote Desktop with Network Level Authentication' i Windows "
                    "(policyen 'Require user authentication for remote connections by using "
                    "Network Level Authentication'), og sett sikkerhetslaget til SSL/TLS eller "
                    "Negotiate. Hvis serveren ikke støtter NLA (for eksempel xrdp), begrens "
                    "tilgangen til VPN eller en bastionvert."
                ),
            )
        },
    )

    @staticmethod
    def parse(text: str) -> dict[str, str] | None:
        """{security protocol: SUCCESS|Unknown}, or None if this is not the script's table."""
        body = " ".join(text[:MAX_TEXT].split())
        if not body.startswith("Security layer"):
            return None
        return {m.group(1): m.group(2) for m in _PROTOCOL.finditer(body)}

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        outputs = await ctx.nse((SCRIPT,))
        text = outputs.get(SCRIPT, "")
        if not text:
            raise NoResult(f"{SCRIPT} printed nothing")
        layers = self.parse(text)
        if layers is None:
            return await self.negotiate(ctx, text)
        weak = [p for p in ("Native RDP", "SSL") if layers.get(p) == "SUCCESS"]
        level = _LEVEL.search(text)
        suffix = f" Encryption level: {level.group(1)}." if level else ""
        if weak:
            names = {"Native RDP": "only standard RDP security", "SSL": "only TLS (no CredSSP)"}
            offered = " and a client offering ".join(names[p] for p in weak)
            summary = (
                f"The RDP server accepted a client offering {offered}; NLA is not enforced.{suffix}"
            )
            confidence = Confidence.CONFIRMED
        elif layers.get("Native RDP") == "Unknown":
            summary = NO_NEGOTIATION + suffix
            confidence = Confidence.PROBABLE
        elif layers.get("CredSSP (NLA)") == "SUCCESS" and not {"Native RDP", "SSL"} & set(layers):
            return []  # CredSSP accepted, the two without it refused: NLA is enforced
        else:
            listed = ", ".join(f"{p}: {state}" for p, state in layers.items())
            raise NoResult(
                f"{SCRIPT} does not show whether NLA is required "
                f"({listed or 'no protocol accepted'})"
            )
        return [
            Observation(
                summary=summary,
                excerpt=f"{SCRIPT}: {text[:800]}",
                request=f"Nmap NSE {SCRIPT} (connection requests per security protocol, no login)",
                confidence=confidence,
            )
        ]

    async def negotiate(self, ctx: ProbeContext, script_text: str) -> list[Observation]:
        """One X.224 Connection Request offering only TLS; read the confirm, then close."""
        async with ctx.tcp() as session:
            await session.send(NEG_REQ_SSL)
            pdu = await session.read_exactly(4, wait=5.0)
            if len(pdu) == 4 and pdu[0] == 3 and 11 <= struct.unpack("!H", pdu[2:4])[0] <= 64:
                pdu += await session.read_exactly(struct.unpack("!H", pdu[2:4])[0] - 4, wait=5.0)
        judged = judge_confirm(pdu)
        if judged is None:
            return []
        return [
            Observation(
                summary=judged[0],
                excerpt=f"X.224 Connection Confirm: {pdu.hex(' ')}; {SCRIPT}: {script_text[:200]}",
                request="X.224 Connection Request with RDP_NEG_REQ (PROTOCOL_SSL only), no login",
                confidence=judged[1],
            )
        ]


PLUGIN = RdpNoNla()
