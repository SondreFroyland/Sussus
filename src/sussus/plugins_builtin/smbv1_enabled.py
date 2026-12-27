"""SMB server accepts SMBv1 (the NT LM 0.12 dialect).

Runs Nmap's ``smb-protocols`` script (safe, discovery), which negotiates each
dialect in turn and lists the ones the server accepted. It returns an output
table with one key, ``dialects``. Nmap 7.93 against the lab's Samba printed

    dialects:
      NT LM 0.12 (SMBv1) [dangerous, but default]
      202
      210
      ...

(the script's own documentation and Nmap's current source print "2.0.2",
"2.1", "3.0"; the Nmap 7.94 Debian package prints "2:0:2" ... "3:1:1",
because its ``stdnse.tohex`` ignores the separator; all three are accepted)
and the scanner collapses whitespace, so the text a plugin sees is
``dialects: NT LM 0.12 (SMBv1) [dangerous, but default] 202 210 ...``. The
script lists only dialects the server accepted in a negotiate response, so a
listed NT LM 0.12 is direct evidence.

A list without NT LM 0.12 says less: the script leaves a dialect out when the
server refused it and also when the server never answered. A filter that drops
only SMBv1 gives the same list as a server without it (Nmap 7.94, 2026-12-26).
The script may also print no list at all (it printed nothing on port 139 of a
Windows Server 2008 R2 - 2012 domain controller that answered Nmap's own SMBv1
version probe, 2026-12-07). The check takes neither as "not accepted":

* on port 445 it sends one SMB1 NEGOTIATE itself, offering only NT LM 0.12
  ([MS-CIFS] 2.2.4.52, Direct TCP framing of [MS-SMB2] 2.1, the same request
  ``smb-ms17-010`` opens with) and reads the reply. An NT LM 0.12 response
  (word count 17) choosing that dialect is SMBv1 accepted;
* on any other port it raises ``NoResult``, and the engine tries the host's next
  SMB port (445 after 139). An answer there stands for the host; without one,
  the report shows a coverage gap.

"Not accepted" is a claim too, so the check makes it only when the server
said so in answer to its own request:

* a negotiate response with dialect index 0xFFFF, "none of these" ([MS-CIFS]
  2.2.4.52.2; Samba with ``server min protocol = SMB2_02``), or an SMB2 message;
* a connection the server ended without a word. A server without SMBv1 "MUST
  disconnect the connection [...] without sending a response" ([MS-SMB2]
  3.3.5.3.2), and Windows does it with a TCP reset
  (https://techcommunity.microsoft.com/blog/filecab/smb-is-dead-long-live-smb/1185401),
  so a reset counts as well as an orderly close.

Everything else is ``NoResult``, a coverage gap: silence (a filter that drops
SMBv1 looks like this), an answer that stops halfway, an SMB error status, and
bytes that are not an SMB answer. One of those is the NetBIOS refusal (0x83)
that Samba sends an address outside its ``hosts allow``: it is about the
scanner, not about SMBv1.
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

SCRIPT = "smb-protocols"
MAX_TEXT = 4096
SMB1 = "NT LM 0.12"
# Dialect names as the script prints them: "NT LM 0.12", and SMB2/3 dialects
# as "202" ... "311" (seen with 7.93), "2:0:2" ... "3:1:1" (7.94) or
# "2.0.2", "2.1" ... "3.1.1" (documented, current source).
_DIALECT = re.compile(r"NT LM 0\.12|\b[23][.:]?[0-9]{1,2}(?:[.:]?[0-9]{1,2})?\b")
# The hex dialect codes (MS-SMB2 2.2.3) as the usual version names.
DIALECT_NAMES = {"202": "2.0.2", "210": "2.1", "300": "3.0", "302": "3.0.2", "311": "3.1.1"}


def dialect_name(token: str) -> str:
    """The usual name of a dialect in any of the script's spellings ("2:1:0" -> "2.1")."""
    parts = re.split(r"[.:]", token)
    code = token if len(parts) == 1 else "".join(parts).ljust(3, "0")
    return DIALECT_NAMES.get(code, token)


# The fallback: SMB1 NEGOTIATE offering NT LM 0.12 only, Direct TCP framed.
# Header ([MS-CIFS] 2.2.3.1): protocol, command, status, flags (case
# insensitive, canonicalized paths), flags2 (NT status, long names), PIDHigh,
# security features, reserved, TID, PIDLow, UID, MID.
_HEADER = struct.Struct("<4sBIBHH8sHHHHH")
_DIALECTS = b"\x02NT LM 0.12\x00"
_NEGOTIATE_SMB = (
    _HEADER.pack(b"\xffSMB", 0x72, 0, 0x18, 0x4001, 0, b"\x00" * 8, 0, 0, 0x5353, 0, 1)
    + b"\x00"
    + struct.pack("<H", len(_DIALECTS))
    + _DIALECTS
)
NEGOTIATE = b"\x00" + len(_NEGOTIATE_SMB).to_bytes(3, "big") + _NEGOTIATE_SMB
MAX_REPLY = 4096
WAIT = 10.0  # seconds for each part of the reply


class Smbv1Enabled(Plugin):
    meta = PluginMeta(
        id="smbv1-enabled",
        name="SMB server accepts SMBv1",
        category="smb",
        severity=Severity.MEDIUM,
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        cwe=("CWE-327",),
        description=(
            "The SMB server accepts the SMBv1 protocol (dialect NT LM 0.12). SMBv1 dates from "
            "the 1990s: it lacks the pre-authentication integrity and encryption of SMB 3, signs "
            "with MD5 and has been the entry point of wormable flaws such as MS17-010. Microsoft "
            "no longer installs it and strongly recommends not using it."
        ),
        remediation=(
            "Disable SMBv1 on the server. Windows: Set-SmbServerConfiguration "
            "-EnableSMB1Protocol $false, or remove the 'SMB 1.0/CIFS File Sharing Support' "
            "feature. Samba: remove 'server min protocol = NT1' (the default is SMB2_02). "
            "Update or replace clients that still need SMBv1."
        ),
        references=(
            "https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3",
            "https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html",
        ),
        applies_to=AppliesTo(services=("microsoft-ds", "netbios-ssn"), ports=(445, 139)),
        requires=("nmap",),
        per_host=True,  # one SMB server answers on 139 and 445
        translations={
            "nb": LocalizedText(
                name="SMB-server godtar SMBv1",
                description=(
                    "SMB-serveren godtar protokollen SMBv1 (dialekt NT LM 0.12). SMBv1 stammer fra "
                    "1990-tallet: den mangler integritetsbeskyttelsen før autentisering "
                    "(pre-authentication integrity) og krypteringen i SMB 3, signerer med MD5 og "
                    "har vært inngangsporten for sårbarheter som kan spre seg som ormer, for "
                    "eksempel MS17-010. Microsoft installerer den ikke lenger og fraråder sterkt å "
                    "bruke den."
                ),
                remediation=(
                    "Slå av SMBv1 på serveren. Windows: Set-SmbServerConfiguration "
                    "-EnableSMB1Protocol $false, eller fjern funksjonen 'SMB 1.0/CIFS File Sharing "
                    "Support'. Samba: fjern 'server min protocol = NT1' (standard er SMB2_02). "
                    "Oppdater eller erstatt klienter som fortsatt trenger SMBv1."
                ),
            )
        },
    )

    @staticmethod
    def parse(text: str) -> list[str] | None:
        """The accepted dialects, or None when the text is not the script's dialect list."""
        body = " ".join(text[:MAX_TEXT].split())
        if not body.startswith("dialects:"):
            return None
        found: list[str] = []
        for match in _DIALECT.finditer(body[len("dialects:") :]):
            if match.group(0) not in found:
                found.append(match.group(0))
        return found or None

    @staticmethod
    def accepts_smb1(reply: bytes) -> bool:
        """Whether ``reply`` (one Direct TCP message body) is an NT LM 0.12 negotiate
        response that chose the one dialect offered."""
        if len(reply) < 32 + 1 + 34 or reply[:5] != b"\xffSMBr":
            return False
        status = struct.unpack_from("<I", reply, 5)[0]
        return status == 0 and reply[32] == 17 and reply[33:35] == b"\x00\x00"

    @staticmethod
    def refuses_smb1(reply: bytes) -> bool:
        """Whether ``reply`` says that the server does not take the one dialect offered:
        dialect index 0xFFFF in a negotiate response, or an SMB2 message."""
        if reply[:4] == b"\xfeSMB":
            return len(reply) >= 64  # a whole SMB2 header ([MS-SMB2] 2.2.1)
        if len(reply) < 32 + 1 + 2 or reply[:5] != b"\xffSMBr":
            return False
        status = struct.unpack_from("<I", reply, 5)[0]
        return status == 0 and reply[32] >= 1 and reply[33:35] == b"\xff\xff"

    @staticmethod
    async def read_reply(session: Session) -> bytes:
        """The message that answers the request, or b"" when the server ended the
        connection instead. ``NoResult`` when it was silent or sent no whole message."""
        try:
            prefix = await session.read_exactly(4, wait=WAIT)
        except ConnectionResetError:
            return b""
        if session.timed_out:
            raise NoResult(f"no answer to an SMBv1 negotiate request within {WAIT:g} seconds")
        if not prefix:
            return b""
        size = int.from_bytes(prefix[1:], "big")
        if len(prefix) < 4 or prefix[0] != 0 or not 32 < size <= MAX_REPLY:
            raise NoResult(
                "the answer to an SMBv1 negotiate request is not an SMB message "
                f"(starts {prefix.hex(' ')})"
            )
        reply = await session.read_exactly(size, wait=WAIT)
        if len(reply) < size:
            raise NoResult(
                f"the answer to an SMBv1 negotiate request stopped after {len(reply)} of "
                f"{size} bytes"
            )
        return reply

    async def negotiate(self, ctx: ProbeContext, script_text: str) -> list[Observation]:
        """One SMB1 NEGOTIATE (NT LM 0.12 only) on port 445; read the reply, then close."""
        async with ctx.tcp() as session:
            await session.send(NEGOTIATE)
            reply = await self.read_reply(session)
        if not reply or self.refuses_smb1(reply):
            return []
        if not self.accepts_smb1(reply):
            raise NoResult(
                "the answer to an SMBv1 negotiate request neither accepts nor refuses it "
                f"(starts {reply[:35].hex(' ')})"
            )
        shown = script_text[:200] or "no output"
        return [
            Observation(
                summary=(
                    f"The SMB server accepted the SMBv1 dialect {SMB1} in a negotiation "
                    "(answered an SMB1 NEGOTIATE offering only that dialect)."
                ),
                excerpt=f"SMB1 NEGOTIATE response: {reply[:40].hex(' ')}; {SCRIPT}: {shown}",
                request="SMB1 NEGOTIATE offering only NT LM 0.12 (no login)",
                confidence=Confidence.CONFIRMED,
            )
        ]

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        outputs = await ctx.nse((SCRIPT,))
        text = outputs.get(SCRIPT, "")
        dialects = self.parse(text)
        if dialects is None or SMB1 not in dialects:
            if ctx.service.port == 445:
                return await self.negotiate(ctx, text)
            raise NoResult(
                f"{SCRIPT} printed no dialect list"
                if dialects is None
                else f"{SCRIPT} lists no SMBv1, which does not tell a refusal from no answer"
            )
        listed = ", ".join(dialect_name(d) for d in dialects)
        return [
            Observation(
                summary=(
                    f"The SMB server accepted the SMBv1 dialect {SMB1} in a negotiation "
                    f"(accepted dialects: {listed})."
                ),
                excerpt=f"{SCRIPT}: {outputs[SCRIPT][:500]}",
                request=f"Nmap NSE {SCRIPT} (dialect negotiation only, no login)",
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = Smbv1Enabled()
