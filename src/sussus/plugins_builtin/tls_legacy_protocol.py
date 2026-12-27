"""TLS check: the server still negotiates SSL 3.0, TLS 1.0 or TLS 1.1.

Python's ssl module on a current OpenSSL cannot offer these versions, so the
check builds one ClientHello per legacy version by hand, reads the server's
first answer and closes the connection. It never completes a handshake: no
key exchange, no Finished message.

Wire formats, fetched from rfc-editor.org and iana.org on 2026-12-02:
- record: ContentType type; ProtocolVersion version; uint16 length; with
  alert(21) and handshake(22): RFC 5246 s6.2.1 (same in RFC 2246, RFC 4346,
  RFC 6101 s5.2.1). A record is never longer than 2^14 + 2048 (RFC 5246 s6.2.3).
- handshake: HandshakeType msg_type; uint24 length; client_hello(1),
  server_hello(2): RFC 5246 s7.4. ClientHello and ServerHello fields:
  RFC 5246 s7.4.1.2 and s7.4.1.3, the same layout in RFC 2246, 4346 and 6101.
- versions: SSL 3.0 {3,0} RFC 6101; TLS 1.0 {3,1} RFC 2246; TLS 1.1 {3,2} RFC 4346.
- extensions (not sent with SSL 3.0, which has none): server_name(0)
  RFC 6066 s3; supported_groups(10) and ec_point_formats(11) RFC 8422 s5.1.
- TLS_EMPTY_RENEGOTIATION_INFO_SCSV {0x00,0xFF}: RFC 5746 s3.3.
- cipher suite and group numbers: IANA TLS Cipher Suites and Supported Groups.

What counts as a refusal: an alert, or a connection the server closes or resets
(Windows does that) when the port is known to speak TLS, from another answer or
from one ordinary handshake made only then. Silence is not one: a filter between
drops a request the same way. Neither is an alert that may be about the host name
(unrecognized_name, internal_error), unless an ordinary handshake for that name works.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime, timedelta

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Service,
    Session,
    Severity,
)

HANDSHAKE, ALERT = 22, 21
NAME_ALERTS = (80, 112)  # internal_error (Go, when it has no certificate), unrecognized_name
CLIENT_HELLO, SERVER_HELLO = 1, 2
MAX_RECORD = 2**14 + 2048
MAX_RECORDS = 4  # a ServerHello fits in one record; allow a few fragments
READ_WAIT = 5.0
MIN_WAIT = 0.5  # TcpSession reads a wait of 0 as "use the default"
# The engine stops a plugin after 60 s; connect, send and close come on top of
# the reads, so all probes together read for at most this long.
BUDGET = timedelta(seconds=40)
# The handshake is never finished, so the client random protects nothing. A
# fixed value keeps the payload reviewable and replayable byte for byte.
CLIENT_RANDOM = bytes(range(32))
GROUPS = (0x001D, 0x0017, 0x0018, 0x0019)  # x25519, secp256r1, secp384r1, secp521r1
VERSIONS = ((0x0300, "SSL 3.0", "RFC 7568"), (0x0301, "TLS 1.0", "RFC 8996"),
            (0x0302, "TLS 1.1", "RFC 8996"))  # fmt: skip
# A broad list that SSL 3.0 to TLS 1.1 can all negotiate (no GCM, no SHA-256 MACs).
SUITES = {
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
    0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
}
TLS_SERVICES = ("https", "https-alt", "ssl", "smtps", "imaps", "pop3s", "ldapssl")
TLS_PORTS = (443, 8443, 465, 993, 995, 636)


def u16(value: int) -> bytes:
    return value.to_bytes(2, "big")


def vec16(data: bytes) -> bytes:
    return u16(len(data)) + data


def sni_name(hostname: str | None) -> bytes | None:
    """The host_name for server_name: a DNS name as A-labels, never an IP literal (RFC 6066 s3)."""
    if not hostname:
        return None
    try:
        ipaddress.ip_address(hostname)
        return None
    except ValueError:
        pass
    try:
        name = hostname.rstrip(".").encode("idna")
    except UnicodeError:
        return None
    return name if 0 < len(name) <= 253 else None


def client_hello(version: int, record_version: int, suites: tuple[int, ...],
                 host: bytes | None, *, extensions: bool) -> bytes:  # fmt: skip
    body = u16(version) + CLIENT_RANDOM + b"\x00"  # empty session_id
    body += vec16(b"".join(u16(s) for s in suites)) + b"\x01\x00"  # compression: null only
    if extensions:
        ext = b""
        if host is not None:
            ext += u16(0) + vec16(vec16(b"\x00" + vec16(host)))
        ext += u16(10) + vec16(vec16(b"".join(u16(g) for g in GROUPS)))
        ext += u16(11) + vec16(b"\x01\x00")  # ec_point_formats: uncompressed
        body += vec16(ext)
    message = bytes([CLIENT_HELLO]) + len(body).to_bytes(3, "big") + body
    return bytes([HANDSHAKE]) + u16(record_version) + vec16(message)


def parse_server_hello(data: bytes) -> tuple[int, int] | None:
    """(server_version, cipher_suite) from handshake bytes; None if more bytes are needed.

    Raises ValueError when the bytes cannot be a ServerHello.
    """
    if len(data) < 4:
        return None
    if data[0] != SERVER_HELLO:
        raise ValueError("the first handshake message is not a ServerHello")
    length = int.from_bytes(data[1:4], "big")
    if not 38 <= length <= MAX_RECORDS * MAX_RECORD:
        raise ValueError("impossible ServerHello length")
    if len(data) < 4 + length:
        return None
    body = data[4 : 4 + length]
    sid = body[34]
    if sid > 32 or len(body) < 38 + sid:
        raise ValueError("invalid session_id in ServerHello")
    return int.from_bytes(body[0:2], "big"), int.from_bytes(body[35 + sid : 37 + sid], "big")


def now() -> datetime:
    """The clock (a function, so that tests can replace it)."""
    return datetime.now(UTC)


async def read_part(
    session: Session, count: int, deadline: datetime, *, begun: bool
) -> bytes | None:
    """``count`` bytes, fewer at EOF or after READ_WAIT; None once the deadline has passed.
    A reset inside an answer that has ``begun`` cuts it short as a close does."""
    remaining = (deadline - now()).total_seconds()
    if remaining <= 0:
        return None
    try:
        data = await session.read_exactly(count, wait=max(MIN_WAIT, min(READ_WAIT, remaining)))
    except ConnectionResetError:
        if not begun:
            raise
        data = b""
    return None if len(data) < count and now() >= deadline else data


async def read_answer(session: Session, deadline: datetime) -> tuple[str, int, int]:
    """("hello", version, suite), ("alert", 0, description) or (closed|silent|not-tls|
    malformed|timeout, 0, 0)."""
    handshake = b""
    for _ in range(MAX_RECORDS):
        header = await read_part(session, 5, deadline, begun=bool(handshake))
        if header is None:
            return ("timeout", 0, 0)
        if not header:
            if session.timed_out:
                return ("silent", 0, 0)
            return ("closed" if not handshake else "malformed", 0, 0)
        if header[0] not in (HANDSHAKE, ALERT) or (len(header) > 1 and header[1] != 3):
            return ("not-tls", 0, 0)
        length = int.from_bytes(header[3:5], "big")
        if len(header) < 5 or not 0 < length <= MAX_RECORD:
            return ("malformed", 0, 0)
        fragment = await read_part(session, length, deadline, begun=True)
        if fragment is None:
            return ("timeout", 0, 0)
        if len(fragment) < length:
            return ("malformed", 0, 0)
        if header[0] == ALERT and length == 2 and fragment[0] == 1 and fragment[1] != 0:
            continue  # a warning, not a close: some servers send one about the name, then go on
        if header[0] == ALERT:
            return ("alert", 0, fragment[1] if length >= 2 else 0)
        handshake += fragment
        try:
            hello = parse_server_hello(handshake)
        except ValueError:
            return ("malformed", 0, 0)
        if hello is not None:
            return ("hello", *hello)
    return ("malformed", 0, 0)


class TlsLegacyProtocol(Plugin):
    meta = PluginMeta(
        id="tls-legacy-protocol",
        name="Deprecated SSL/TLS protocol version accepted",
        category="tls",
        severity=Severity.MEDIUM,
        # On-path attacker (AC:H): attacks on these versions (POODLE, BEAST, weak
        # MD5/SHA-1 handshake hashes) recover or alter part of the traffic (C:L/I:L).
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        cwe=("CWE-327", "CWE-757"),
        description=(
            "The server completes the start of a handshake with SSL 3.0, TLS 1.0 or TLS 1.1. "
            "SSL 3.0 is prohibited (RFC 7568) and TLS 1.0 and 1.1 are deprecated (RFC 8996): "
            "they lack modern cipher modes and rely on MD5 and SHA-1, and known attacks such "
            "as POODLE and BEAST let an on-path attacker recover parts of the traffic. Checked "
            "on services Nmap marks as TLS, TLS service names and the usual TLS ports."
        ),
        remediation=(
            "Allow only TLS 1.2 and TLS 1.3 (for example ssl_protocols TLSv1.2 TLSv1.3 in "
            "nginx, SSLProtocol -all +TLSv1.2 +TLSv1.3 in Apache httpd)."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc8996",
            "https://www.rfc-editor.org/rfc/rfc7568",
            "https://csrc.nist.gov/pubs/sp/800/52/r2/final",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ),
        applies_to=AppliesTo(services=TLS_SERVICES, ports=TLS_PORTS),
        translations={
            "nb": LocalizedText(
                name="Avviklet SSL/TLS-protokollversjon godtas",
                description=(
                    "Serveren fullfører starten på et håndtrykk med SSL 3.0, TLS 1.0 eller TLS "
                    "1.1. SSL 3.0 er forbudt (RFC 7568), og TLS 1.0 og 1.1 er avviklet (RFC 8996): "
                    "de mangler moderne chiffermoduser og er avhengige av MD5 og SHA-1, og kjente "
                    "angrep som POODLE og BEAST lar en angriper i kommunikasjonsveien gjenskape "
                    "deler av trafikken. Kontrolleres på tjenester Nmap markerer som TLS, på "
                    "TLS-tjenestenavn og på de vanlige TLS-portene."
                ),
                remediation=(
                    "Tillat bare TLS 1.2 og TLS 1.3 (for eksempel ssl_protocols TLSv1.2 TLSv1.3 i "
                    "nginx, SSLProtocol -all +TLSv1.2 +TLSv1.3 i Apache httpd)."
                ),
            )
        },
    )

    def applies(self, service: Service) -> bool:
        # Nmap names a TLS-wrapped service after the inner protocol ("http" with
        # tunnel="ssl", so Service.tls is True); AppliesTo cannot say "any TLS service".
        if service.tls and service.proto == "tcp" and service.state == "open":
            return True
        return super().applies(service)

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        host = sni_name(ctx.hostname)
        found: list[Observation] = []
        unread: list[str] = []  # no answer, or none that can be read
        closed: list[str] = []  # closed or reset: a refusal if this is a TLS server
        doubtful: list[str] = []  # an alert that may be about the name asked for
        speaks_tls = False
        deadline, kind = now() + BUDGET, ""
        for version, name, rfc in VERSIONS:
            if now() >= deadline:
                kind = "timeout"
                break
            hello = client_hello(version, version, tuple(SUITES), host,
                                 extensions=version != 0x0300)  # fmt: skip
            asked = False  # a reset before the question is no answer to it
            try:
                async with ctx.tcp() as session:
                    await session.send(hello)
                    asked = True
                    kind, chosen, suite = await read_answer(session, deadline)
            except (ConnectionResetError, BrokenPipeError):
                kind = "closed" if asked else "silent"
            except OSError:  # no connection this time
                kind = "silent"
            if kind == "timeout":
                break  # a peer this slow gets no more probes; keep what is confirmed
            if kind == "not-tls":
                return found  # not TLS (any more): nothing more to learn here
            if kind == "alert" and suite in NAME_ALERTS:
                doubtful.append(name)
            elif kind == "closed":
                closed.append(name)
            elif kind in ("silent", "malformed"):
                unread.append(name)
            else:
                speaks_tls = True
            if kind != "hello" or chosen != version or suite not in SUITES or suite == 0x00FF:
                continue
            found.append(
                Observation(
                    summary=(
                        f"The server answered a ClientHello offering only {name} with a "
                        f"{name} ServerHello; {name} is deprecated ({rfc})."
                    ),
                    excerpt=f"ServerHello: version 0x{chosen:04x}, cipher suite {SUITES[suite]}",
                    request=f"TLS ClientHello offering only {name}, closed after the ServerHello",
                    confidence=Confidence.CONFIRMED,
                    discriminator=name,
                )
            )
        if kind == "timeout":
            unread.append("the rest")
        if doubtful or (closed and not speaks_tls):
            try:
                await ctx.tls()
            except OSError:
                unread += doubtful + closed
        if unread:
            detail = f"no usable answer to the ClientHello for {', '.join(unread)}"
            if found or ctx.service.tls:
                raise NoResult(detail, found)
            return self.no_answer(ctx.service, detail)
        return found


PLUGIN = TlsLegacyProtocol()
