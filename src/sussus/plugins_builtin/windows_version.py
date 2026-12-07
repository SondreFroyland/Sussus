"""Windows version from the NTLM challenge of an SMB2 session setup, without logging in.

Windows puts its version in the NTLM CHALLENGE message it sends in reply to a
client's NEGOTIATE message ([MS-NLMP] 2.2.1.2, the Version field, 2.2.2.10:
major, minor, build), together with its NetBIOS and DNS computer and domain
names (TargetInfo, 2.2.2.1). Nmap's ``smb-os-discovery``, ``rdp-ntlm-info``
and ``http-ntlm-info`` read the same field.

The exchange, on port 445 (Direct TCP framing, [MS-SMB2] 2.1):

1. SMB2 NEGOTIATE ([MS-SMB2] 2.2.3) offering 2.0.2, 2.1, 3.0 and 3.0.2
   (3.1.1 would need negotiate contexts, and the version is the same);
2. SMB2 SESSION_SETUP ([MS-SMB2] 2.2.5) carrying an SPNEGO NegTokenInit
   (RFC 4178) with one mechanism, NTLMSSP, and an NTLM NEGOTIATE message
   ([MS-NLMP] 2.2.1.1) that names no user and no domain;
3. the server answers STATUS_MORE_PROCESSING_REQUIRED with the CHALLENGE; the
   connection is then closed. No AUTHENTICATE message is ever sent, so no
   session is created and no credential, not even an empty one, is offered.

The version is reported as an Info finding and handed to the local
vulnerability data as a ``windows`` component (``matching/windows.py``): the
release's end of life, and every vulnerability in CISA's KEV catalogue that
Microsoft or NVD lists for that release, as "possible" (the build revision,
and so the patch level, is not in the message).

Samba also answers with a Version field (6.1.0 in Samba 4.19, build 0). Build
0 is no Windows release, so such a server gets no finding: it is not Windows,
and Nmap already names Samba.
"""

from __future__ import annotations

import struct

from sussus.plugins.api import (
    AppliesTo,
    Component,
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

SMB2 = b"\xfeSMB"
HEADER = struct.Struct("<4sHHIHHIIQIIQ16s")  # 64 bytes, [MS-SMB2] 2.2.1.2 (sync)
CMD_NEGOTIATE = 0
CMD_SESSION_SETUP = 1
STATUS_MORE_PROCESSING_REQUIRED = 0xC0000016
DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302)
CLIENT_GUID = b"Sussus-scanner\x00\x00"  # 16 bytes, fixed: no client state to hide
MAX_REPLY = 8192
WAIT = 10.0

# NTLM NEGOTIATE flags ([MS-NLMP] 2.2.2.5): UNICODE, REQUEST_TARGET, NTLM,
# ALWAYS_SIGN, EXTENDED_SESSIONSECURITY, VERSION, 128, 56. VERSION asks the
# server to send its version.
NTLM_FLAGS = 0xA2088205
FLAG_VERSION = 0x02000000
NTLMSSP = b"NTLMSSP\x00"
# AV pair ids ([MS-NLMP] 2.2.2.1) that carry names, as UTF-16LE.
AV_NAMES = {
    1: "NetBIOS computer",
    2: "NetBIOS domain",
    3: "DNS computer",
    4: "DNS domain",
    5: "DNS forest",
}
MAX_NAME_CHARS = 64


def header(command: int, message_id: int) -> bytes:
    return HEADER.pack(SMB2, 64, 0, 0, command, 1, 0, 0, message_id, 0, 0, 0, b"\x00" * 16)


def frame(smb: bytes) -> bytes:
    return b"\x00" + len(smb).to_bytes(3, "big") + smb


def negotiate_request() -> bytes:
    body = struct.pack("<HHHHI16sQ", 36, len(DIALECTS), 1, 0, 0, CLIENT_GUID, 0)
    body += b"".join(struct.pack("<H", d) for d in DIALECTS)
    return frame(header(CMD_NEGOTIATE, 0) + body)


def ntlm_negotiate() -> bytes:
    """NTLM NEGOTIATE: no domain, no workstation; Version 0.0.0 revision 15."""
    empty = struct.pack("<HHI", 0, 0, 0)
    version = struct.pack("<BBH3sB", 0, 0, 0, b"\x00" * 3, 15)
    return NTLMSSP + struct.pack("<II", 1, NTLM_FLAGS) + empty + empty + version


def der(tag: int, content: bytes) -> bytes:
    """One DER element; every element here is shorter than 128 bytes."""
    assert len(content) < 128
    return bytes([tag, len(content)]) + content


def spnego_init(token: bytes) -> bytes:
    """GSS-API InitialContextToken with an SPNEGO NegTokenInit offering only NTLMSSP."""
    spnego_oid = der(0x06, bytes.fromhex("2b0601050502"))  # 1.3.6.1.5.5.2
    ntlm_oid = der(0x06, bytes.fromhex("2b06010401823702020a"))  # 1.3.6.1.4.1.311.2.2.10
    mech_types = der(0xA0, der(0x30, ntlm_oid))
    mech_token = der(0xA2, der(0x04, token))
    return der(0x60, spnego_oid + der(0xA0, der(0x30, mech_types + mech_token)))


def session_setup_request() -> bytes:
    blob = spnego_init(ntlm_negotiate())
    body = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(blob), 0) + blob
    return frame(header(CMD_SESSION_SETUP, 1) + body)


async def read_message(session: Session) -> bytes:
    prefix = await session.read_exactly(4, wait=WAIT)
    if len(prefix) < 4 or prefix[0] != 0:
        return b""
    size = int.from_bytes(prefix[1:], "big")
    if not 64 <= size <= MAX_REPLY:
        return b""
    body = await session.read_exactly(size, wait=WAIT)
    return body if len(body) == size else b""


def smb2_status(message: bytes, command: int) -> int | None:
    if len(message) < 64 or message[:4] != SMB2:
        return None
    _p, _s, _c, status, cmd, *_rest = HEADER.unpack_from(message)
    return int(status) if cmd == command else None


def _utf16(data: bytes) -> str:
    text = data.decode("utf-16-le", "replace")
    return "".join(ch if ch.isprintable() else "?" for ch in text)[:MAX_NAME_CHARS]


def parse_challenge(blob: bytes) -> tuple[tuple[int, int, int] | None, dict[str, str]] | None:
    """(version, names) from the NTLM CHALLENGE inside ``blob``, or None if there is none.

    The version is None when the server did not send one (it did not set
    NEGOTIATE_VERSION, as Windows before Vista does)."""
    start = blob.find(NTLMSSP + b"\x02\x00\x00\x00")
    if start < 0 or len(blob) - start < 48:
        return None
    msg = blob[start:]
    flags = struct.unpack_from("<I", msg, 20)[0]
    version = None
    if flags & FLAG_VERSION and len(msg) >= 56:
        major, minor, build = struct.unpack_from("<BBH", msg, 48)
        version = (major, minor, build)
    names: dict[str, str] = {}
    info_len, _max, info_off = struct.unpack_from("<HHI", msg, 40)
    info = msg[info_off : info_off + info_len] if info_off + info_len <= len(msg) else b""
    position = 0
    while position + 4 <= len(info) and len(names) < len(AV_NAMES):
        av_id, av_len = struct.unpack_from("<HH", info, position)
        if av_id == 0:
            break
        value = info[position + 4 : position + 4 + av_len]
        if len(value) != av_len:
            break
        if av_id in AV_NAMES:
            names[AV_NAMES[av_id]] = _utf16(value)
        position += 4 + av_len
    return version, names


class WindowsVersion(Plugin):
    meta = PluginMeta(
        id="windows-version",
        name="Windows version (from the NTLM challenge)",
        category="smb",
        severity=Severity.INFO,
        description=(
            "The SMB server gave its Windows version and its computer and domain names in the "
            "NTLM challenge it sends to any client that begins a login. Sussus begins one and "
            "stops there: no credentials are sent and no session is created. The version is "
            "compared with end-of-life dates and with the vulnerabilities in CISA's catalogue "
            "of known exploited vulnerabilities that list this Windows release."
        ),
        remediation=(
            "Nothing to fix by itself: Windows sends this to every client. Keep the release "
            "supported and fully updated; see the related end-of-life and vulnerability "
            "findings for this host."
        ),
        references=("https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/",),
        applies_to=AppliesTo(services=("microsoft-ds",), ports=(445,)),
        per_host=True,
        translations={
            "nb": LocalizedText(
                name="Windows-versjon (fra NTLM-challengen)",
                description=(
                    "SMB-serveren oppga Windows-versjonen og maskin- og domenenavnene sine i "
                    "NTLM-challengen den sender til alle klienter som begynner en innlogging. "
                    "Sussus begynner en og stopper der: ingen legitimasjon sendes, og ingen "
                    "sesjon opprettes. Versjonen sammenlignes med datoer for slutt på støtte "
                    "og med sårbarhetene i CISAs katalog over aktivt utnyttede sårbarheter som "
                    "gjelder denne Windows-utgaven."
                ),
                remediation=(
                    "Ingenting å rette i seg selv: Windows sender dette til alle klienter. Hold "
                    "utgaven støttet og fullt oppdatert; se funnene om slutt på støtte og "
                    "sårbarheter for denne verten."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        async with ctx.tcp() as session:
            await session.send(negotiate_request())
            reply = await read_message(session)
            if smb2_status(reply, CMD_NEGOTIATE) != 0:
                raise NoResult("no SMB2 negotiate response")
            await session.send(session_setup_request())
            reply = await read_message(session)
        if smb2_status(reply, CMD_SESSION_SETUP) != STATUS_MORE_PROCESSING_REQUIRED:
            raise NoResult("no NTLM challenge in the SMB2 session setup response")
        parsed = parse_challenge(reply[64:])
        if parsed is None:
            raise NoResult("no NTLM challenge in the SMB2 session setup response")
        version, names = parsed
        named = "; ".join(f"{k} name {v}" for k, v in names.items() if v)
        if version is None:
            text = "The NTLM challenge carries no version (Windows before Vista sends none)"
            component = None
        elif version[2] == 0:
            return []  # Samba: build 0 is no Windows release
        else:
            dotted = ".".join(str(n) for n in version)
            text = f"The NTLM challenge reports Windows version {dotted}"
            component = Component(
                ecosystem="windows",
                name="microsoft:windows",
                version=dotted,
                seen_at="the SMB2 NTLM challenge",
                display_name="Windows",
            )
        return [
            Observation(
                summary=f"{text}{'; ' + named if named else ''}.",
                excerpt=f"NTLM CHALLENGE: {reply[64:][-160:].hex(' ')}",
                request=(
                    "SMB2 NEGOTIATE; SMB2 SESSION_SETUP with an NTLM NEGOTIATE (no user, no "
                    "credentials); closed after the challenge"
                ),
                confidence=Confidence.CONFIRMED,
                component=component,
            )
        ]


PLUGIN = WindowsVersion()
