"""ssh-weak-cipher: the SSH server offers CBC-mode, RC4, 64-bit block or null ciphers.

One conversation: read the server's identification line (RFC 4253 section
4.2), send ours, read the server's SSH_MSG_KEXINIT (sections 6 and 7.1) and
close. Sussus never sends a KEXINIT of its own and never authenticates.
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

# RFC 4344 1 and 6.2: CBC modes of RFC 4253 are open to chosen-plaintext
# attacks. RFC 8758 2: arcfour MUST NOT be used. 64-bit block ciphers hit the
# birthday bound (RFC 4344 3.2; OpenSSH 7.4 dropped 3des-cbc for that reason).
# "none" disables encryption (RFC 4253 6.3: NOT RECOMMENDED).
RC4 = {"arcfour", "arcfour128", "arcfour256"}
BLOCK64_CTR = {"3des-ctr", "blowfish-ctr", "cast128-ctr", "idea-ctr"}


def is_weak_cipher(name: str) -> bool:
    base = name.split("@", 1)[0]  # rijndael-cbc@lysator.liu.se is AES-CBC
    return name == "none" or base.endswith("-cbc") or base in RC4 or base in BLOCK64_CTR


class SshWeakCipher(Plugin):
    meta = PluginMeta(
        id="ssh-weak-cipher",
        name="SSH server offers weak ciphers",
        category="ssh",
        severity=Severity.LOW,
        # Needs an attacker on the path and specific conditions; recovers limited
        # plaintext. Integrity stays with the MAC.
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        cwe=("CWE-327",),
        description=(
            "The SSH server offers ciphers that should no longer be used: CBC modes (open to "
            "chosen-plaintext attacks, RFC 4344), RC4/arcfour (MUST NOT be used, RFC 8758), "
            "64-bit block ciphers (birthday attacks after enough traffic) or no encryption. "
            "A client that prefers them gets a weaker session."
        ),
        remediation=(
            "Offer only chacha20-poly1305@openssh.com, aes128/256-gcm@openssh.com and "
            "aes128/192/256-ctr (OpenSSH: Ciphers)."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc4344",
            "https://www.rfc-editor.org/rfc/rfc8758",
            "https://www.rfc-editor.org/rfc/rfc4253#section-6.3",
            "https://www.openssh.org/txt/release-7.4",
        ),
        applies_to=AppliesTo(services=("ssh",), ports=(22, 2222)),
        translations={
            "nb": LocalizedText(
                name="SSH-server tilbyr svake chiffer",
                description=(
                    "SSH-serveren tilbyr chiffer som ikke lenger bør brukes: CBC-modus (sårbar for "
                    "chosen-plaintext-angrep, RFC 4344), RC4/arcfour (må ikke brukes, RFC 8758), "
                    "64-biters blokkchiffer (fødselsdagsangrep etter tilstrekkelig mye trafikk) "
                    "eller ingen kryptering. En klient som foretrekker disse, får en svakere "
                    "sesjon."
                ),
                remediation=(
                    "Tilby bare chacha20-poly1305@openssh.com, aes128/256-gcm@openssh.com og "
                    "aes128/192/256-ctr (OpenSSH: Ciphers)."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        try:
            _, ident, kexinit = await converse(ctx, kexinit=True)
        except SshError as exc:
            # Also "Exceeded MaxStartups" and "Not allowed at this time", which sshd
            # writes instead of its identification when it turns a connection away.
            return self.no_answer(ctx.service, f"no complete SSH answer: {exc}")
        if kexinit is None:
            return []
        offered = kexinit.cipher_c2s + kexinit.cipher_s2c
        weak = sorted({name for name in offered if is_weak_cipher(name)})
        if not weak:
            return []
        return [
            Observation(
                summary=f"The SSH server offers weak ciphers: {', '.join(weak)}.",
                excerpt=(
                    f"{ident}\nencryption_algorithms_client_to_server: "
                    f"{','.join(kexinit.cipher_c2s)}\nencryption_algorithms_server_to_client: "
                    f"{','.join(kexinit.cipher_s2c)}"
                ),
                request="SSH identification exchange; read the server's KEXINIT",
                confidence=Confidence.PROBABLE,
            )
        ]


PLUGIN = SshWeakCipher()
