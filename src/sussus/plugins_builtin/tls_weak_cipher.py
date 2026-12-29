"""TLS check: the server agrees to a weak cipher suite.

For each class of weak suites (NULL, anonymous, EXPORT, RC4, DES/IDEA, 3DES)
the check sends one hand-built ClientHello that offers only that class, reads
the ServerHello and closes the connection: the key exchange never happens.
Nmap's ssl-enum-ciphers is not used (it is in the "intrusive" category).

Wire formats, fetched from rfc-editor.org and iana.org on 2026-12-02: record
layer RFC 5246 s6.2.1, handshake header s7.4, ClientHello/ServerHello
s7.4.1.2/s7.4.1.3, signature_algorithms(13) s7.4.1.4.1 (only offered with
TLS 1.2: "Clients MUST NOT offer it if they are offering prior versions"),
server_name(0) RFC 6066 s3, supported_groups(10) and ec_point_formats(11)
RFC 8422 s5.1, TLS_EMPTY_RENEGOTIATION_INFO_SCSV RFC 5746 s3.3. Suite numbers
and names: IANA TLS Cipher Suites registry; signature scheme numbers: IANA
TLS SignatureScheme registry. EXPORT suites are offered in a TLS 1.0 hello
(RFC 4346 appendix A.5: TLS 1.1 implementations "MUST NOT negotiate these
cipher suites"); DES and
IDEA in a TLS 1.1 hello (removed from TLS 1.2, RFC 5469).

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
MAX_RECORDS = 4
READ_WAIT = 5.0
MIN_WAIT = 0.5  # TcpSession reads a wait of 0 as "use the default"
# The engine stops a plugin after 60 s; connect, send and close come on top of
# the reads, so all probes together read for at most this long.
BUDGET = timedelta(seconds=40)
CLIENT_RANDOM = bytes(range(32))  # never used for keys: the handshake is not finished
GROUPS = (0x001D, 0x0017, 0x0018, 0x0019)  # x25519, secp256r1, secp384r1, secp521r1
# rsa_pkcs1_sha256, _sha384, _sha512; ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384,
# ecdsa_secp521r1_sha512; rsa_pss_rsae_sha256, _sha384, _sha512; rsa_pkcs1_sha1; ecdsa_sha1
SIGNATURE_SCHEMES = (0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603,
                     0x0804, 0x0805, 0x0806, 0x0201, 0x0203)  # fmt: skip
VERSION_NAMES = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2"}
SCSV = 0x00FF
# (class, what is wrong with it, client_version, {suite: IANA name})
CLASSES: tuple[tuple[str, str, int, dict[int, str]], ...] = (
    ("NULL", "no encryption at all", 0x0303, {
        0x0001: "TLS_RSA_WITH_NULL_MD5", 0x0002: "TLS_RSA_WITH_NULL_SHA",
        0x003B: "TLS_RSA_WITH_NULL_SHA256", 0xC001: "TLS_ECDH_ECDSA_WITH_NULL_SHA",
        0xC006: "TLS_ECDHE_ECDSA_WITH_NULL_SHA", 0xC00B: "TLS_ECDH_RSA_WITH_NULL_SHA",
        0xC010: "TLS_ECDHE_RSA_WITH_NULL_SHA", 0xC015: "TLS_ECDH_anon_WITH_NULL_SHA"}),
    ("anonymous", "no server authentication, so any on-path attacker can impersonate "
     "the server", 0x0303, {
        0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA", 0x003A: "TLS_DH_anon_WITH_AES_256_CBC_SHA",
        0x006C: "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
        0x006D: "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
        0x00A6: "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
        0x00A7: "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
        0x0046: "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA",
        0x0089: "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA",
        0x0018: "TLS_DH_anon_WITH_RC4_128_MD5", 0x001A: "TLS_DH_anon_WITH_DES_CBC_SHA",
        0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
        0xC016: "TLS_ECDH_anon_WITH_RC4_128_SHA", 0xC017: "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
        0xC018: "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
        0xC019: "TLS_ECDH_anon_WITH_AES_256_CBC_SHA"}),
    ("EXPORT", "40-bit export-grade encryption", 0x0301, {
        0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5", 0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
        0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
        0x000B: "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
        0x000E: "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA",
        0x0011: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
        0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
        0x0017: "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
        0x0019: "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA"}),
    ("RC4", "the RC4 stream cipher, prohibited by RFC 7465", 0x0303, {
        0x0004: "TLS_RSA_WITH_RC4_128_MD5", 0x0005: "TLS_RSA_WITH_RC4_128_SHA",
        0xC002: "TLS_ECDH_ECDSA_WITH_RC4_128_SHA", 0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
        0xC00C: "TLS_ECDH_RSA_WITH_RC4_128_SHA", 0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA"}),
    ("DES/IDEA", "56-bit single DES or IDEA, no longer recommended (RFC 5469)", 0x0302, {
        0x0007: "TLS_RSA_WITH_IDEA_CBC_SHA", 0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
        0x000C: "TLS_DH_DSS_WITH_DES_CBC_SHA", 0x000F: "TLS_DH_RSA_WITH_DES_CBC_SHA",
        0x0012: "TLS_DHE_DSS_WITH_DES_CBC_SHA", 0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA"}),
    ("3DES", "3DES, a 64-bit block cipher open to birthday attacks (Sweet32)", 0x0303, {
        0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x000D: "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA",
        0x0010: "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA", 0x0013: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
        0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
        0xC003: "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
        0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
        0xC00D: "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA",
        0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"}),
)  # fmt: skip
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


def client_hello(version: int, suites: tuple[int, ...], host: bytes | None) -> bytes:
    body = u16(version) + CLIENT_RANDOM + b"\x00"  # empty session_id
    body += vec16(b"".join(u16(s) for s in suites)) + b"\x01\x00"  # compression: null only
    ext = b""
    if host is not None:
        ext += u16(0) + vec16(vec16(b"\x00" + vec16(host)))
    ext += u16(10) + vec16(vec16(b"".join(u16(g) for g in GROUPS)))
    ext += u16(11) + vec16(b"\x01\x00")  # ec_point_formats: uncompressed
    if version >= 0x0303:
        ext += u16(13) + vec16(vec16(b"".join(u16(s) for s in SIGNATURE_SCHEMES)))
    body += vec16(ext)
    message = bytes([CLIENT_HELLO]) + len(body).to_bytes(3, "big") + body
    # Record version {3,1}: RFC 5246 appendix E.1 allows any {03,XX} in the first record.
    return bytes([HANDSHAKE]) + u16(0x0301) + vec16(message)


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


class TlsWeakCipher(Plugin):
    meta = PluginMeta(
        id="tls-weak-cipher",
        name="Weak TLS cipher suite accepted",
        category="tls",
        severity=Severity.MEDIUM,
        # An on-path attacker (AC:H) can read the traffic: NULL sends it in clear,
        # EXPORT/DES can be brute-forced, RC4 and 3DES leak plaintext (C:H).
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe=("CWE-327", "CWE-326"),
        description=(
            "The server agrees to a cipher suite that gives little or no protection: NULL "
            "(no encryption), anonymous (no server authentication), EXPORT (40-bit keys), "
            "RC4 (prohibited by RFC 7465), single DES or IDEA (RFC 5469) or 3DES (64-bit "
            "blocks, Sweet32). A client or attacker that offers only such suites gets them. "
            "Anonymous and NULL suites are worse than the rating suggests: they also allow "
            "impersonation or tampering."
        ),
        remediation=(
            "Offer only AEAD cipher suites with forward secrecy (ECDHE with AES-GCM or "
            "ChaCha20-Poly1305) and TLS 1.3; remove NULL, aNULL, EXPORT, RC4, DES, IDEA and "
            "3DES from the server's cipher list."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc7465",
            "https://www.rfc-editor.org/rfc/rfc5469",
            "https://www.rfc-editor.org/rfc/rfc7457",
            "https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ),
        applies_to=AppliesTo(services=TLS_SERVICES, ports=TLS_PORTS),
        translations={
            "nb": LocalizedText(
                name="Svak TLS-chifferserie godtas",
                description=(
                    "Serveren godtar en chifferserie som gir liten eller ingen beskyttelse: NULL "
                    "(ingen kryptering), anonym (ingen autentisering av serveren), EXPORT "
                    "(40-biters nøkler), RC4 (forbudt i RFC 7465), enkel DES eller IDEA (RFC 5469) "
                    "eller 3DES (64-biters blokker, Sweet32). En klient eller angriper som bare "
                    "tilbyr slike chifferserier, får dem. Anonyme serier og NULL-serier er verre "
                    "enn alvorlighetsgraden tilsier: de åpner også for at noen utgir seg for å "
                    "være serveren, eller for manipulering."
                ),
                remediation=(
                    "Tilby bare AEAD-chifferserier med forward secrecy (ECDHE med AES-GCM eller "
                    "ChaCha20-Poly1305) og TLS 1.3; fjern NULL, aNULL, EXPORT, RC4, DES, IDEA og "
                    "3DES fra serverens chifferliste."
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
        for label, weakness, version, suites in CLASSES:
            if now() >= deadline:
                kind = "timeout"
                break
            asked = False  # a reset before the question is no answer to it
            try:
                async with ctx.tcp() as session:
                    await session.send(client_hello(version, (*suites, SCSV), host))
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
                doubtful.append(label)
            elif kind == "closed":
                closed.append(label)
            elif kind in ("silent", "malformed"):
                unread.append(label)
            else:
                speaks_tls = True
            if kind != "hello" or suite not in suites or chosen not in VERSION_NAMES:
                continue
            found.append(
                Observation(
                    summary=(
                        f"Offered only {label} cipher suites, the server chose {suites[suite]} "
                        f"under {VERSION_NAMES[chosen]}: {weakness}."
                    ),
                    excerpt=f"ServerHello: version 0x{chosen:04x}, cipher suite 0x{suite:04x}",
                    request=f"TLS ClientHello offering only {label} cipher suites, closed "
                    "after the ServerHello",
                    confidence=Confidence.CONFIRMED,
                    discriminator=label,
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


PLUGIN = TlsWeakCipher()
