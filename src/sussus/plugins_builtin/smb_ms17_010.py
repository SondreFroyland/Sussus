"""SMBv1 server is missing the MS17-010 update (EternalBlue).

The test is the one Nmap's ``smb-vuln-ms17-010`` and Metasploit's
``auxiliary/scanner/smb/smb_ms17_010`` use: on an anonymous session, connect
to ``IPC$`` and send a TRANS_PEEK_NMPIPE transaction on FID 0, a handle that
was never opened. A server without the MS17-010 update answers
STATUS_INSUFF_SERVER_RESOURCES (0xC0000205); an updated one answers
STATUS_INVALID_HANDLE (0xC0000008) or STATUS_ACCESS_DENIED (0xC0000022).
The transaction carries no data and asks nothing of the pipe; nothing on the
server changes.

Sussus sends the packets itself rather than running the Nmap script, because
Nmap's SMB library logs in as ``guest`` with an empty password when the
anonymous session fails (smbauth.lua, ``init_account``), which is a
default-credential attempt. The only login here is the anonymous one: an
empty account name and empty passwords (ARCHITECTURE.md section 2, rule 3,
the owner's exception of 2026-12-07). There is no fallback to any account.

Every packet is fixed except the UID and TID the server assigns and the
target address in the tree path. Layouts follow [MS-CIFS] (SMB header 2.2.3.1;
NEGOTIATE 2.2.4.52; SESSION_SETUP_ANDX for NT LM 0.12 without extended
security 2.2.4.53; TREE_CONNECT_ANDX 2.2.4.55; TRANSACTION 2.2.4.33;
TREE_DISCONNECT 2.2.4.51; LOGOFF_ANDX 2.2.4.54) and Direct TCP transport
([MS-SMB2] 2.1: a zero byte and a 24-bit big-endian length). The transaction
is byte for byte the one Nmap and Metasploit send (word count 16, parameter
and data offsets 74, setup words 0x0023 and 0x0000, name ``\\PIPE\\``).

Outcomes:

* SMBv1 refused (dialect index 0xFFFF, an SMB2 message, or a connection the
  server ended without a word, which is what Windows without SMBv1 does): no
  finding; MS17-010 is a flaw in the SMBv1 server;
* no answer to the negotiate request, or one that is not an answer to it:
  ``NoResult``. A filter that drops SMBv1 looks like this, and "no finding"
  would also take the MS17-010 guesses off the host (``DIRECT_TESTS`` in
  ``matching.windows``). ``smbv1-enabled`` sends the same request and judges
  the reply the same way; its docstring has the sources;
* the anonymous session or the ``IPC$`` connection refused: ``NoResult``, the
  check cannot tell (the report lists it as a coverage gap);
* 0xC0000205: finding; 0xC0000008 or 0xC0000022: no finding; anything else:
  ``NoResult``.

CVSS: NVD scores CVE-2017-0144 8.8 with PR:L. This check fires only after
the server accepted an anonymous session, so on this host no account is
needed: PR:N, 9.8.
"""

from __future__ import annotations

import struct

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    NoResult,
    NothingFound,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Session,
    Severity,
)

SMB1 = b"\xffSMB"
SMB2 = b"\xfeSMB"
CMD_NEGOTIATE = 0x72
CMD_SESSION_SETUP = 0x73
CMD_LOGOFF = 0x74
CMD_TREE_CONNECT = 0x75
CMD_TREE_DISCONNECT = 0x71
CMD_TRANSACTION = 0x25

STATUS_SUCCESS = 0x00000000
STATUS_INSUFF_SERVER_RESOURCES = 0xC0000205
STATUS_INVALID_HANDLE = 0xC0000008
STATUS_ACCESS_DENIED = 0xC0000022
PATCHED = {
    STATUS_INVALID_HANDLE: "STATUS_INVALID_HANDLE",
    STATUS_ACCESS_DENIED: "STATUS_ACCESS_DENIED",
}

# Flags: SMB_FLAGS_CASE_INSENSITIVE | SMB_FLAGS_CANONICALIZED_PATHS. Flags2:
# SMB_FLAGS2_NT_STATUS | SMB_FLAGS2_LONG_NAMES; no Unicode, no extended
# security, no signing.
FLAGS = 0x18
FLAGS2 = 0x4001
PID = 0x5353
CAP_NT_STATUS = 0x00000040
SESSION_ACTION_GUEST = 0x0001
NATIVE = b"Sussus\x00"  # NativeOS and NativeLanMan: visible in the server's session list

HEADER = struct.Struct("<4sBIBHH8sHHHHH")  # 32 bytes
MAX_REPLY = 4096  # every expected reply is a few hundred bytes at most
WAIT = 10.0
CLEANUP_WAIT = 2.0


def header(command: int, *, tid: int = 0, uid: int = 0, mid: int) -> bytes:
    return HEADER.pack(SMB1, command, 0, FLAGS, FLAGS2, 0, b"\x00" * 8, 0, tid, PID, uid, mid)


def frame(smb: bytes) -> bytes:
    """Direct TCP transport: a zero byte and the 24-bit message length."""
    return b"\x00" + len(smb).to_bytes(3, "big") + smb


def negotiate_request() -> bytes:
    dialects = b"\x02NT LM 0.12\x00"
    return frame(
        header(CMD_NEGOTIATE, mid=1) + b"\x00" + struct.pack("<H", len(dialects)) + dialects
    )


def session_setup_request(session_key: int) -> bytes:
    """Anonymous: empty account name, empty domain, both passwords zero length."""
    words = struct.pack(
        "<BBHHHHIHHII",
        0xFF,  # AndXCommand: none
        0,
        0,  # AndXOffset
        4356,  # MaxBufferSize
        1,  # MaxMpxCount
        0,  # VcNumber
        session_key,
        0,  # OEMPasswordLen
        0,  # UnicodePasswordLen
        0,  # Reserved
        CAP_NT_STATUS,
    )
    data = b"\x00" + b"\x00" + NATIVE + NATIVE  # AccountName, PrimaryDomain, NativeOS, NativeLanMan
    body = bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data
    return frame(header(CMD_SESSION_SETUP, mid=2) + body)


def tree_connect_request(address: str, uid: int) -> bytes:
    words = struct.pack("<BBHHH", 0xFF, 0, 0, 0, 1)  # no AndX, flags 0, PasswordLength 1
    path = b"\\\\" + address.encode("ascii") + b"\\IPC$\x00"
    data = b"\x00" + path + b"?????\x00"
    body = bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data
    return frame(header(CMD_TREE_CONNECT, uid=uid, mid=3) + body)


def peek_request(tid: int, uid: int) -> bytes:
    """SMB_COM_TRANSACTION, TRANS_PEEK_NMPIPE on FID 0, no parameters, no data."""
    words = struct.pack(
        "<HHHHBBHIHHHHHBBHH",
        0,  # TotalParameterCount
        0,  # TotalDataCount
        0xFFFF,  # MaxParameterCount
        0xFFFF,  # MaxDataCount
        0,  # MaxSetupCount
        0,
        0,  # Flags
        0,  # Timeout
        0,
        0,  # ParameterCount
        74,  # ParameterOffset
        0,  # DataCount
        74,  # DataOffset
        2,  # SetupCount
        0,
        0x0023,  # TRANS_PEEK_NMPIPE
        0x0000,  # FID 0
    )
    data = b"\\PIPE\\\x00"
    body = bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data
    return frame(header(CMD_TRANSACTION, tid=tid, uid=uid, mid=4) + body)


# The host was not asked the real question: worth nothing beside a finding that it speaks
# SMBv1 after all (matching/windows.py, report/diff.py).
NO_SMBV1 = "no SMBv1 server answered"


def tree_disconnect_request(tid: int, uid: int) -> bytes:
    return frame(header(CMD_TREE_DISCONNECT, tid=tid, uid=uid, mid=5) + b"\x00\x00\x00")


def logoff_request(uid: int) -> bytes:
    body = b"\x02" + struct.pack("<BBH", 0xFF, 0, 0) + b"\x00\x00"
    return frame(header(CMD_LOGOFF, uid=uid, mid=6) + body)


async def read_message(session: Session, wait: float = WAIT) -> bytes:
    """One Direct TCP message, or b"" when the server closed, timed out or sent
    something that is not one (a length beyond MAX_REPLY is never read)."""
    prefix = await session.read_exactly(4, wait=wait)
    if len(prefix) < 4 or prefix[0] != 0:
        return b""
    size = int.from_bytes(prefix[1:], "big")
    if not 4 <= size <= MAX_REPLY:
        return b""
    body = await session.read_exactly(size, wait=wait)
    return body if len(body) == size else b""


async def read_negotiate_reply(session: Session) -> bytes:
    """The message that answers the negotiate request, or b"" when the server ended the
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
    if len(prefix) < 4 or prefix[0] != 0 or not HEADER.size < size <= MAX_REPLY:
        raise NoResult(
            "the answer to an SMBv1 negotiate request is not an SMB message "
            f"(starts {prefix.hex(' ')})"
        )
    try:
        reply = await session.read_exactly(size, wait=WAIT)
    except ConnectionResetError:
        # The reason ends up in the evidence of the guesses that stay.
        raise NoResult(
            "the connection was reset inside the answer to an SMBv1 negotiate request"
        ) from None
    if len(reply) < size:
        raise NoResult(
            f"the answer to an SMBv1 negotiate request stopped after {len(reply)} of {size} bytes"
        )
    return reply


def parse_header(message: bytes, command: int) -> tuple[int, int, int] | None:
    """(status, tid, uid) of an SMB1 reply to ``command``, or None."""
    if len(message) < HEADER.size + 3:
        return None
    protocol, cmd, status, _flags, _f2, _ph, _sec, _res, tid, _pid, uid, _mid = HEADER.unpack_from(
        message
    )
    if protocol != SMB1 or cmd != command:
        return None
    return status, tid, uid


def parse_negotiate(message: bytes) -> int | None:
    """The SessionKey of an NT LM 0.12 negotiate response that chose our dialect, or None."""
    parsed = parse_header(message, CMD_NEGOTIATE)
    if parsed is None or parsed[0] != STATUS_SUCCESS:
        return None
    if message[32] != 17 or len(message) < 32 + 1 + 34 + 2:
        return None
    dialect = struct.unpack_from("<H", message, 33)[0]
    if dialect != 0:
        return None
    # DialectIndex(2) SecurityMode(1) MaxMpxCount(2) MaxNumberVcs(2) MaxBufferSize(4)
    # MaxRawSize(4) SessionKey(4)
    return int(struct.unpack_from("<I", message, 33 + 15)[0])


def refuses_smb1(message: bytes) -> bool:
    """Whether the server says that it does not take the one dialect offered: dialect
    index 0xFFFF in a negotiate response, or an SMB2 message (a whole 64-byte header)."""
    if message[:4] == SMB2:
        return len(message) >= 64
    parsed = parse_header(message, CMD_NEGOTIATE)
    return (
        parsed is not None
        and parsed[0] == STATUS_SUCCESS
        and message[32] >= 1
        and message[33:35] == b"\xff\xff"
    )


def session_action(message: bytes) -> int:
    """The Action field of a SESSION_SETUP_ANDX response (0 when absent)."""
    if len(message) >= 32 + 1 + 6 and message[32] >= 3:
        return int(struct.unpack_from("<H", message, 33 + 4)[0])
    return 0


async def cleanup(session: Session, tid: int, uid: int) -> None:
    """Close the tree and the session. Courtesy only: closing the TCP connection ends
    both on the server anyway, so a failure here never changes the verdict."""
    try:
        await session.send(tree_disconnect_request(tid, uid))
        await read_message(session, CLEANUP_WAIT)
        await session.send(logoff_request(uid))
        await read_message(session, CLEANUP_WAIT)
    except OSError:
        pass


class SmbMs17010(Plugin):
    meta = PluginMeta(
        id="smb-ms17-010",
        name="SMBv1 server is missing MS17-010 (EternalBlue)",
        category="smb",
        severity=Severity.CRITICAL,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cve=(
            "CVE-2017-0143",
            "CVE-2017-0144",
            "CVE-2017-0145",
            "CVE-2017-0146",
            "CVE-2017-0147",
            "CVE-2017-0148",
        ),
        cwe=("CWE-20",),
        description=(
            "The Windows SMBv1 server answers a transaction on an unopened handle in the way "
            "only servers without security update MS17-010 do. MS17-010 fixes remote code "
            "execution flaws in SMBv1 (EternalBlue, EternalRomance, EternalSynergy, "
            "EternalChampion) that an unauthenticated attacker can exploit over the network to "
            "run code as SYSTEM. They were used by the WannaCry and NotPetya worms and are in "
            "CISA's catalogue of known exploited vulnerabilities. The server also accepted an "
            "anonymous session, which is all an exploit needs."
        ),
        remediation=(
            "Install MS17-010 or any later cumulative update for the Windows version; Windows "
            "versions without support (such as Server 2008 R2 without extended updates) should "
            "be replaced or isolated. Disable SMBv1 (Set-SmbServerConfiguration "
            "-EnableSMB1Protocol $false) and block TCP 139 and 445 from networks that do not "
            "need file sharing. Treat the host as possibly compromised if it has been "
            "reachable from untrusted networks."
        ),
        references=(
            "https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "https://nmap.org/nsedoc/scripts/smb-vuln-ms17-010.html",
        ),
        applies_to=AppliesTo(services=("microsoft-ds",), ports=(445,)),
        per_host=True,
        translations={
            "nb": LocalizedText(
                name="SMBv1-server mangler MS17-010 (EternalBlue)",
                description=(
                    "Windows-serverens SMBv1-tjeneste svarer på en transaksjon mot et uåpnet "
                    "håndtak slik bare servere uten sikkerhetsoppdateringen MS17-010 gjør. "
                    "MS17-010 retter sårbarheter i SMBv1 (EternalBlue, EternalRomance, "
                    "EternalSynergy, EternalChampion) som lar en angriper uten konto kjøre kode "
                    "som SYSTEM over nettverket. De ble brukt av ormene WannaCry og NotPetya og "
                    "står i CISAs katalog over sårbarheter som utnyttes aktivt. Serveren godtok "
                    "også en anonym sesjon, som er alt et angrep trenger."
                ),
                remediation=(
                    "Installer MS17-010 eller en senere samleoppdatering for Windows-versjonen; "
                    "Windows-versjoner uten støtte (for eksempel Server 2008 R2 uten utvidede "
                    "oppdateringer) bør byttes ut eller isoleres. Slå av SMBv1 "
                    "(Set-SmbServerConfiguration -EnableSMB1Protocol $false) og blokker TCP 139 "
                    "og 445 fra nett som ikke trenger fildeling. Regn med at verten kan være "
                    "kompromittert hvis den har vært nåbar fra nett du ikke stoler på."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        async with ctx.tcp() as session:
            await session.send(negotiate_request())
            reply = await read_negotiate_reply(session)
            if not reply or refuses_smb1(reply):
                raise NothingFound(NO_SMBV1)
            session_key = parse_negotiate(reply)
            if session_key is None:
                raise NoResult(
                    "the answer to an SMBv1 negotiate request neither accepts nor refuses it "
                    f"(starts {reply[:35].hex(' ')})"
                )

            await session.send(session_setup_request(session_key))
            reply = await read_message(session)
            parsed = parse_header(reply, CMD_SESSION_SETUP)
            if parsed is None or parsed[0] != STATUS_SUCCESS:
                why = "no reply" if parsed is None else f"status 0x{parsed[0]:08x}"
                raise NoResult(f"anonymous SMB session refused ({why})")
            uid = parsed[2]
            guest = bool(session_action(reply) & SESSION_ACTION_GUEST)

            await session.send(tree_connect_request(ctx.address, uid))
            reply = await read_message(session)
            parsed = parse_header(reply, CMD_TREE_CONNECT)
            if parsed is None or parsed[0] != STATUS_SUCCESS:
                why = "no reply" if parsed is None else f"status 0x{parsed[0]:08x}"
                raise NoResult(f"anonymous connection to IPC$ refused ({why})")
            tid = parsed[1]

            await session.send(peek_request(tid, uid))
            reply = await read_message(session)
            parsed = parse_header(reply, CMD_TRANSACTION)
            await cleanup(session, tid, uid)

        if parsed is None:
            raise NoResult("no SMB_COM_TRANSACTION reply to the FID 0 peek")
        status = parsed[0]
        if status in PATCHED:
            return []
        if status != STATUS_INSUFF_SERVER_RESOURCES:
            raise NoResult(f"unexpected status 0x{status:08x} to the FID 0 peek")
        session_kind = (
            "a Guest session (the server mapped the anonymous login to Guest)"
            if guest
            else "an anonymous (null) session"
        )
        return [
            Observation(
                summary=(
                    "The SMBv1 server answered a TRANS_PEEK_NMPIPE transaction on the unopened "
                    "handle FID 0 with STATUS_INSUFF_SERVER_RESOURCES (0xC0000205), the answer "
                    f"of a server without MS17-010. Reached over {session_kind} to IPC$."
                ),
                excerpt=f"SMB_COM_TRANSACTION reply: {reply[:48].hex(' ')}",
                request=(
                    "SMB1 NEGOTIATE (NT LM 0.12), anonymous SESSION_SETUP_ANDX, "
                    "TREE_CONNECT_ANDX IPC$, SMB_COM_TRANSACTION TRANS_PEEK_NMPIPE FID 0, "
                    "TREE_DISCONNECT, LOGOFF_ANDX"
                ),
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = SmbMs17010()
