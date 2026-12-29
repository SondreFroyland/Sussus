"""ssh-weak-kex: the SSH server offers key-exchange methods that RFC 9142 deprecates.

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

# RFC 9142 table 12 / IANA "OK to Implement": SHOULD NOT and MUST NOT, plus
# diffie-hellman-group14-sha1 (MAY, kept only for legacy interoperability:
# RFC 9142 3.4 says SHA-1 key exchange should be phased out).
WEAK = {
    "diffie-hellman-group1-sha1": "SHOULD NOT",
    "diffie-hellman-group-exchange-sha1": "SHOULD NOT",
    "diffie-hellman-group14-sha1": "MAY, SHA-1",
    "rsa1024-sha1": "MUST NOT",
}
WEAK_PREFIXES = {"gss-group1-sha1-": "SHOULD NOT", "gss-group14-sha1-": "SHOULD NOT",
                 "gss-gex-sha1-": "SHOULD NOT"}  # fmt: skip


def weak_kex(names: tuple[str, ...]) -> list[str]:
    """Offered weak methods, sorted, each with its RFC 9142 guidance."""
    found: set[str] = set()
    for name in names:
        rule = WEAK.get(name) or next(
            (r for p, r in WEAK_PREFIXES.items() if name.startswith(p)), None
        )
        if rule is not None:
            found.add(f"{name} ({rule})")
    return sorted(found)


class SshWeakKex(Plugin):
    meta = PluginMeta(
        id="ssh-weak-kex",
        name="SSH server offers weak key-exchange methods",
        category="ssh",
        severity=Severity.MEDIUM,
        # An attacker must be on the path and break a 1024-bit group or SHA-1:
        # high complexity; the session keys protect both reading and tampering.
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        cwe=("CWE-327",),
        description=(
            "The SSH server's key-exchange proposal includes methods that RFC 9142 "
            "deprecates: Diffie-Hellman over the 1024-bit group1 (about 80 bits of security), "
            "key exchanges that use SHA-1, or rsa1024-sha1. A client that also supports them "
            "can end up with session keys that a well-resourced attacker may recover."
        ),
        remediation=(
            "Remove these methods from the server's key-exchange list (OpenSSH: "
            "KexAlgorithms), keeping curve25519-sha256, ecdh-sha2-nistp256/384/521, "
            "diffie-hellman-group14-sha256 or group16-sha512, or a post-quantum hybrid."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc9142",
            "https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml",
            "https://www.rfc-editor.org/rfc/rfc4253#section-7.1",
        ),
        applies_to=AppliesTo(services=("ssh",), ports=(22, 2222)),
        translations={
            "nb": LocalizedText(
                name="SSH-server tilbyr svake nøkkelutvekslingsmetoder",
                description=(
                    "SSH-serverens forslag til nøkkelutveksling inneholder metoder som RFC 9142 "
                    "markerer som avviklet: Diffie-Hellman over 1024-biters group1 (rundt 80 "
                    "biters sikkerhet), nøkkelutvekslinger som bruker SHA-1, eller rsa1024-sha1. "
                    "En klient som også støtter dem, kan ende opp med sesjonsnøkler som en "
                    "angriper med store ressurser kan klare å gjenopprette."
                ),
                remediation=(
                    "Fjern disse metodene fra serverens liste over nøkkelutvekslingsmetoder "
                    "(OpenSSH: KexAlgorithms), og behold curve25519-sha256, "
                    "ecdh-sha2-nistp256/384/521, diffie-hellman-group14-sha256 eller "
                    "group16-sha512, eller en post-kvante-hybrid."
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
        weak = weak_kex(kexinit.kex) if kexinit else []
        if not kexinit or not weak:
            return []
        return [
            Observation(
                summary=(
                    "The SSH server offers weak key-exchange methods (RFC 9142 guidance in "
                    f"brackets): {', '.join(weak)}."
                ),
                excerpt=f"{ident}\nkex_algorithms: {','.join(kexinit.kex)}",
                request="SSH identification exchange; read the server's KEXINIT",
                confidence=Confidence.PROBABLE,
            )
        ]


PLUGIN = SshWeakKex()
