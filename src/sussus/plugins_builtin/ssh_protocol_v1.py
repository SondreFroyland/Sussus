"""ssh-protocol-v1: the SSH server's identification string advertises protocol 1.

One conversation: read the server's identification line (RFC 4253 section
4.2), send ours and close. No KEXINIT is read; nothing else is sent.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Session,
    Severity,
)

# --- begin shared ssh conversation (identical in every plugins_dev/ssh plugin) ---
IDENT = b"SSH-2.0-Sussus_scanner\r\n"  # names the tool in the server's logs
WAIT = 5.0  # one read
# All reads of one conversation together. With the send drain (5 s) and the
# close (2 s) of the guarded session this stays well inside the engine's 60 s.
BUDGET = 20.0
MAX_LINES = 16  # lines a server may send before its identification (RFC 4253 4.2)
MAX_IDENT = 255  # identification line including CR LF (RFC 4253 4.2)
MAX_PACKET = 35000  # RFC 4253 6.1
MAX_PACKETS = 4  # SSH_MSG_IGNORE (2) / SSH_MSG_DEBUG (4) tolerated before KEXINIT
MSG_KEXINIT = 20
# RFC 4253 4.2 limits only the whole line (MAX_IDENT); "-" is allowed in the
# software version because real servers send it (e.g. "SSH-2.0-Cisco-1.25").
_IDENT = re.compile(r"SSH-([0-9]{1,3}\.[0-9]{1,3})-[!-~]+(?: [ -~]*)?")
_NAME = re.compile(r"[!-+\--~]{1,64}")  # printable US-ASCII, no comma (RFC 4251 5, 6)


class SshError(ValueError):
    """The answer is not a well-formed SSH server: nothing is reported."""


@dataclass(frozen=True, slots=True)
class Kexinit:
    kex: tuple[str, ...]
    host_key: tuple[str, ...]
    cipher_c2s: tuple[str, ...]
    cipher_s2c: tuple[str, ...]
    mac_c2s: tuple[str, ...]
    mac_s2c: tuple[str, ...]


def parse_ident(line: bytes) -> tuple[str, str]:
    """(protoversion, line) of an identification line without its LF."""
    if len(line) + 1 > MAX_IDENT:
        raise SshError("identification line too long")
    text = line.removesuffix(b"\r").decode("ascii", "replace")
    match = _IDENT.fullmatch(text)
    if match is None:
        raise SshError("malformed identification line")
    return match.group(1), text


def parse_name_list(raw: bytes) -> tuple[str, ...]:
    if not raw:
        return ()
    names = tuple(raw.decode("ascii", "replace").split(","))
    if not all(_NAME.fullmatch(name) for name in names):
        raise SshError("malformed name-list")
    return names


def parse_kexinit(payload: bytes) -> Kexinit:
    """The algorithm name-lists of an SSH_MSG_KEXINIT payload (RFC 4253 7.1)."""
    if len(payload) < 17 or payload[0] != MSG_KEXINIT:
        raise SshError("not a KEXINIT")
    pos = 17  # message number, 16-byte cookie
    lists: list[tuple[str, ...]] = []
    for _ in range(10):
        if pos + 4 > len(payload):
            raise SshError("KEXINIT truncated")
        (size,) = struct.unpack_from(">I", payload, pos)
        pos += 4
        if size > len(payload) - pos:
            raise SshError("name-list longer than the packet")
        lists.append(parse_name_list(payload[pos : pos + size]))
        pos += size
    if pos + 5 > len(payload):  # boolean first_kex_packet_follows, uint32 reserved
        raise SshError("KEXINIT truncated")
    return Kexinit(*lists[:6])


def left(end: datetime) -> float:
    """How long the next read may wait: WAIT, or less near the end of BUDGET."""
    remaining = (end - datetime.now(UTC)).total_seconds()
    if remaining <= 0:  # never pass 0: the session would take it as its default
        raise SshError("the server answers too slowly")
    return min(WAIT, remaining)


async def read_packet(session: Session, buf: bytes, end: datetime) -> tuple[bytes, bytes]:
    """(payload, unread rest) of one unencrypted binary packet (RFC 4253 6)."""
    if len(buf) < 5:
        buf += await session.read_exactly(5 - len(buf), wait=left(end))
    if len(buf) < 5:
        raise SshError("no packet")
    length, padding = struct.unpack_from(">IB", buf)
    if not 12 <= length <= MAX_PACKET - 4 or not 4 <= padding <= length - 2:
        raise SshError("malformed packet header")
    total = 4 + length
    if len(buf) < total:
        buf += await session.read_exactly(total - len(buf), wait=left(end))
    if len(buf) < total:
        raise SshError("packet truncated")
    return buf[5 : total - padding], buf[total:]


async def converse(ctx: ProbeContext, *, kexinit: bool) -> tuple[str, str, Kexinit | None]:
    """(protoversion, identification line, server KEXINIT or None). Raises SshError."""
    end = datetime.now(UTC) + timedelta(seconds=BUDGET)
    async with ctx.tcp() as session:
        buf, ident = b"", None
        for _ in range(MAX_LINES):
            if b"\n" not in buf:
                buf += await session.read_until(b"\n", 4096, wait=left(end))
                if b"\n" not in buf:
                    raise SshError("no complete line")
            line, _, buf = buf.partition(b"\n")
            if line.startswith(b"SSH-"):
                ident = parse_ident(line)
                break
        if ident is None:
            raise SshError("no identification line")
        await session.send(IDENT)
        if not kexinit or ident[0] not in ("2.0", "1.99"):
            return ident[0], ident[1], None
        for _ in range(MAX_PACKETS + 1):  # the KEXINIT itself is the last one
            payload, buf = await read_packet(session, buf, end)
            if payload[0] == MSG_KEXINIT:
                return ident[0], ident[1], parse_kexinit(payload)
            if payload[0] not in (2, 4):
                raise SshError(f"message {payload[0]} before KEXINIT")
        raise SshError("no KEXINIT")


# --- end shared ssh conversation ---


class SshProtocolV1(Plugin):
    meta = PluginMeta(
        id="ssh-protocol-v1",
        name="SSH server accepts protocol version 1",
        category="ssh",
        severity=Severity.HIGH,
        # An attacker on the path who gets a client to use protocol 1 can read and
        # change the session (design flaws such as the CRC-32 integrity check).
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        cwe=("CWE-327", "CWE-757"),
        description=(
            "The SSH server's identification string advertises protocol 1: SSH-1.99 means it "
            "accepts protocol 1 as well as 2 (RFC 4253 section 5.1), SSH-1.x below that "
            "means protocol 1 only. Protocol 1 has design flaws, among them a CRC-32 "
            "integrity check that lets an attacker inject data into encrypted sessions; "
            "OpenSSH removed it from the server in version 7.4."
        ),
        remediation=(
            "Disable protocol 1 (OpenSSH before 7.4: Protocol 2) or upgrade to an SSH server "
            "that no longer implements it."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc4253#section-5.1",
            "https://www.openssh.org/txt/release-7.4",
            "https://www.kb.cert.org/vuls/id/13877",
        ),
        applies_to=AppliesTo(services=("ssh",), ports=(22, 2222)),
        translations={
            "nb": LocalizedText(
                name="SSH-server godtar protokollversjon 1",
                description=(
                    "SSH-serverens identifikasjonsstreng annonserer protokoll 1: SSH-1.99 betyr at "
                    "den godtar både protokoll 1 og 2 (RFC 4253 avsnitt 5.1), mens SSH-1.x under "
                    "dette betyr bare protokoll 1. Protokoll 1 har designsvakheter, blant annet en "
                    "CRC-32-basert integritetskontroll som lar en angriper injisere data i "
                    "krypterte sesjoner; OpenSSH fjernet den fra serveren i versjon 7.4."
                ),
                remediation=(
                    "Slå av protokoll 1 (OpenSSH før 7.4: Protocol 2) eller oppgrader til en "
                    "SSH-server som ikke lenger implementerer den."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        try:
            version, ident, _ = await converse(ctx, kexinit=False)
        except SshError as exc:
            # Also "Exceeded MaxStartups" and "Not allowed at this time", which sshd
            # writes instead of its identification when it turns a connection away.
            return self.no_answer(ctx.service, f"no complete SSH answer: {exc}")
        if not version.startswith("1."):
            return []
        what = "protocol 1 as well as protocol 2" if version == "1.99" else "only protocol 1"
        return [
            Observation(
                summary=f"The SSH server identifies as SSH-{version}: it accepts {what}.",
                excerpt=ident,
                request="SSH identification exchange",
                confidence=Confidence.PROBABLE,
            )
        ]


PLUGIN = SshProtocolV1()
