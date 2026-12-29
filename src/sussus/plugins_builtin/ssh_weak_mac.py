"""ssh-weak-mac: the SSH server offers MD5-based, truncated, 64-bit or null MACs.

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

# MD5-based HMACs (RFC 6151 2.3: not for new designs), truncated HMACs (OpenSSH
# 7.2 removed "MD5-based and truncated HMAC algorithms" from the client's
# defaults; its sshd already did not offer them by default), UMAC tags of 64
# bits or less and "none". RFC 4418 6.2 calls 64-bit tags appropriate for many
# uses (forgery bound N/2^60) and 96/128-bit tags the conservative choice; the
# family specification lists umac-64 as weak, and stock OpenSSH still offers it,
# so this check reports default OpenSSH installs on purpose.
# umac-32 is defensive (RFC 4418: 1/2^30 is "fairly high"; not in OpenSSH).
# hmac-sha1 is not reported: RFC 4253 lists it as REQUIRED and no fetched
# source deprecates HMAC-SHA1.
WEAK_BASES = {"hmac-md5", "hmac-md5-96", "umac-32", "umac-64", "none"}
# With these ciphers the MAC list is not used (authenticated encryption).
AEAD = {
    "chacha20-poly1305",  # the IANA registry name
    "chacha20-poly1305@openssh.com",
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
    "AEAD_AES_128_GCM",
    "AEAD_AES_256_GCM",
}


def is_weak_mac(name: str) -> bool:
    base = name.split("@", 1)[0].removesuffix("-etm")
    return base in WEAK_BASES or (base.startswith("hmac-") and base.endswith("-96"))


def usable_weak(ciphers: tuple[str, ...], macs: tuple[str, ...]) -> set[str]:
    """Weak MACs in one direction, unless only AEAD ciphers are offered there."""
    if ciphers and all(c in AEAD for c in ciphers):
        return set()
    return {mac for mac in macs if is_weak_mac(mac)}


class SshWeakMac(Plugin):
    meta = PluginMeta(
        id="ssh-weak-mac",
        name="SSH server offers weak MAC algorithms",
        category="ssh",
        severity=Severity.LOW,
        # Forging a packet needs an attacker on the path and many attempts.
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
        cwe=("CWE-327",),
        description=(
            "The SSH server offers weaker message authentication codes: HMAC-MD5 (RFC 6151: "
            "not for new designs), truncated 96-bit HMACs (not in OpenSSH's default lists: "
            "removed from the client's in 7.2, already absent from the server's), UMAC with "
            "a 64-bit tag or no MAC at all. They protect the integrity of the session less "
            "than the SHA-2 based or 128-bit alternatives. RFC 4418 calls 64-bit UMAC tags "
            "appropriate for many uses (forgery bound N/2^60) and 96- or 128-bit tags the "
            "conservative choice; stock OpenSSH still offers umac-64, so default OpenSSH "
            "installs are reported on purpose, at low severity."
        ),
        remediation=(
            "Offer only hmac-sha2-256-etm@openssh.com, hmac-sha2-512-etm@openssh.com and "
            "umac-128-etm@openssh.com (OpenSSH: MACs), or AEAD ciphers."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc6151",
            "https://www.rfc-editor.org/rfc/rfc4418#section-6.2",
            "https://www.rfc-editor.org/rfc/rfc4253#section-6.4",
            "https://www.openssh.org/txt/release-7.2",
        ),
        applies_to=AppliesTo(services=("ssh",), ports=(22, 2222)),
        translations={
            "nb": LocalizedText(
                name="SSH-server tilbyr svake MAC-algoritmer",
                description=(
                    "SSH-serveren tilbyr svakere meldingsautentiseringskoder (MAC): HMAC-MD5 (RFC "
                    "6151: ikke for nye design), avkortede 96-biters HMAC-er (ikke i OpenSSHs "
                    "standardlister: fjernet fra klientens i 7.2, var allerede fjernet fra "
                    "serverens), UMAC med 64-biters tagg eller ingen MAC i det hele tatt. De gir "
                    "svakere integritetsbeskyttelse av sesjonen enn alternativene basert på SHA-2 "
                    "eller med 128 biter. RFC 4418 omtaler 64-biters UMAC-tagger som egnet til "
                    "mange formål (forfalskningsgrense N/2^60) og 96- eller 128-biters tagger som "
                    "det konservative valget; standard OpenSSH tilbyr fortsatt umac-64, så "
                    "standardinstallasjoner av OpenSSH rapporteres med vilje, med lav "
                    "alvorlighetsgrad."
                ),
                remediation=(
                    "Tilby bare hmac-sha2-256-etm@openssh.com, hmac-sha2-512-etm@openssh.com og "
                    "umac-128-etm@openssh.com (OpenSSH: MACs), eller AEAD-chiffer."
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
        weak = sorted(
            usable_weak(kexinit.cipher_c2s, kexinit.mac_c2s)
            | usable_weak(kexinit.cipher_s2c, kexinit.mac_s2c)
        )
        if not weak:
            return []
        return [
            Observation(
                summary=f"The SSH server offers weak MAC algorithms: {', '.join(weak)}.",
                excerpt=(
                    f"{ident}\nmac_algorithms_client_to_server: {','.join(kexinit.mac_c2s)}"
                    f"\nmac_algorithms_server_to_client: {','.join(kexinit.mac_s2c)}"
                ),
                request="SSH identification exchange; read the server's KEXINIT",
                confidence=Confidence.PROBABLE,
            )
        ]


PLUGIN = SshWeakMac()
