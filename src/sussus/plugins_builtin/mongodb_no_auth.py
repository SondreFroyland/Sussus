"""MongoDB answers database commands without authentication.

Two read-only commands over the wire protocol (OP_MSG, opcode 2013, MongoDB
3.6 and later): ``buildInfo`` for the version, then ``listDatabases`` with
``nameOnly: true`` against ``admin``. With access control enabled the second
one fails with code 13 (Unauthorized). Database names are not reported, only
their number and a hash.

A secondary of a replica set answers code 13435 (NotPrimaryNoSecondaryOk) until
the command says that a secondary will do (``$readPreference``). It checks the
rights first: with access control the answer is code 13 there too (checked with
MongoDB 7.0). Any other error, and no answer, leave the question open: ``NoResult``.
"""

from __future__ import annotations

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
    answers_in_tls,
    fingerprint,
)

OP_MSG = 2013
MAX_MESSAGE = 256 * 1024
MAX_DEPTH = 6
WAIT = 3.0
UNAUTHORIZED = 13
NOT_PRIMARY = 13435  # NotPrimaryNoSecondaryOk
NAMES = {"_db": "$db", "_read_preference": "$readPreference"}  # no Python identifiers


class NoReplyError(Exception):
    """The server sent nothing, or stopped in the middle of its answer."""


def bson(**fields: int | bool | str | bytes) -> bytes:
    """A BSON document of int32, boolean and string fields, and of documents already
    encoded by this function (bsonspec.org)."""
    out = b""
    for name, value in fields.items():
        key = NAMES.get(name, name).encode() + b"\x00"
        if isinstance(value, bytes):
            out += b"\x03" + key + value
        elif isinstance(value, bool):
            out += b"\x08" + key + (b"\x01" if value else b"\x00")
        elif isinstance(value, int):
            out += b"\x10" + key + struct.pack("<i", value)
        else:
            out += b"\x02" + key + struct.pack("<i", len(value) + 1) + value.encode() + b"\x00"
    return struct.pack("<i", len(out) + 5) + out + b"\x00"


def op_msg(request_id: int, body: bytes) -> bytes:
    """Header (length, requestID, responseTo, opCode), flagBits 0, one kind-0 section."""
    payload = struct.pack("<I", 0) + b"\x00" + body
    return struct.pack("<iiii", 16 + len(payload), request_id, 0, OP_MSG) + payload


BUILD_INFO = op_msg(1, bson(buildInfo=1, _db="admin"))
LIST_DBS = op_msg(2, bson(listDatabases=1, nameOnly=True, _db="admin"))
LIST_DBS_SECONDARY = op_msg(
    3,
    bson(
        listDatabases=1,
        nameOnly=True,
        _db="admin",
        _read_preference=bson(mode="secondaryPreferred"),
    ),
)

# Fixed-size BSON types (https://bsonspec.org/spec.html): value length in bytes.
_FIXED = {0x01: 8, 0x07: 12, 0x08: 1, 0x09: 8, 0x0A: 0, 0x10: 4, 0x11: 8, 0x12: 8, 0x13: 16}


def parse_bson(data: bytes, depth: int = 0) -> dict[str, object]:
    """A BSON document. Raises ValueError on anything malformed or unexpected."""
    if depth > MAX_DEPTH or len(data) < 5:
        raise ValueError("BSON too deep or too short")
    (size,) = struct.unpack_from("<i", data)
    if size != len(data) or data[-1] != 0:
        raise ValueError("BSON size mismatch")
    out: dict[str, object] = {}
    pos = 4
    while data[pos] != 0:
        kind = data[pos]
        end = data.index(b"\x00", pos + 1)
        name = data[pos + 1 : end].decode("utf-8", "replace")
        pos = end + 1
        value: object
        if kind in (0x02, 0x03, 0x04, 0x05):
            (length,) = struct.unpack_from("<i", data, pos)
            if kind == 0x02:
                if length < 1 or pos + 4 + length > len(data) - 1:
                    raise ValueError("bad string length")
                value = data[pos + 4 : pos + 3 + length].decode("utf-8", "replace")
                pos += 4 + length
            elif kind == 0x05:
                if length < 0 or pos + 5 + length > len(data) - 1:
                    raise ValueError("bad binary length")
                value = None
                pos += 5 + length
            else:
                if length < 5 or pos + length > len(data) - 1:
                    raise ValueError("bad document length")
                inner = parse_bson(data[pos : pos + length], depth + 1)
                value = list(inner.values()) if kind == 0x04 else inner
                pos += length
        elif kind in _FIXED:
            raw = data[pos : pos + _FIXED[kind]]
            if len(raw) != _FIXED[kind]:
                raise ValueError("truncated value")
            value = None  # ObjectId, dates, timestamps, null, decimal: skipped
            if kind == 0x01:
                value = struct.unpack("<d", raw)[0]
            elif kind == 0x08:
                value = raw == b"\x01"
            elif kind in (0x10, 0x12):
                value = struct.unpack("<i" if kind == 0x10 else "<q", raw)[0]
            pos += _FIXED[kind]
        else:
            raise ValueError(f"unsupported BSON type {kind:#x}")
        out[name] = value
    if pos != len(data) - 1:
        raise ValueError("trailing bytes in BSON")
    return out


def parse_reply(header: bytes, rest: bytes, request_id: int) -> dict[str, object]:
    """The body document of an OP_MSG reply. Raises ValueError if it is not one."""
    length, _, response_to, opcode = struct.unpack("<iiii", header)
    if opcode != OP_MSG or response_to != request_id or length != 16 + len(rest):
        raise ValueError("not an OP_MSG reply to our request")
    (flags,) = struct.unpack_from("<I", rest)
    body = rest[4:-4] if flags & 1 else rest[4:]  # checksumPresent: CRC-32C at the end
    if not body or body[0] != 0:
        raise ValueError("first section is not a body")
    (size,) = struct.unpack_from("<i", body, 1)
    return parse_bson(body[1 : 1 + size])


async def command(session: Session, message: bytes, request_id: int) -> dict[str, object] | None:
    """The reply document; None for an answer that is no OP_MSG reply. Raises NoReplyError."""
    await session.send(message)
    header = await session.read_exactly(16, wait=WAIT)
    if not header:
        raise NoReplyError("no answer")
    if answers_in_tls(header):
        raise NoReplyError("the port wants TLS; asked without it")
    if len(header) != 16:
        return None
    (length,) = struct.unpack_from("<i", header)
    if not 21 <= length <= MAX_MESSAGE:
        return None
    rest = await session.read_exactly(length - 16, wait=WAIT)
    if len(rest) < length - 16:
        raise NoReplyError("an answer that stopped halfway")
    try:
        return parse_reply(header, rest, request_id)
    except (ValueError, IndexError, struct.error):
        return None


class MongoDbNoAuth(Plugin):
    meta = PluginMeta(
        id="mongodb-no-auth",
        name="MongoDB accepts commands without authentication",
        category="service",
        severity=Severity.CRITICAL,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe=("CWE-306",),
        description=(
            "The MongoDB server runs commands from any client that can reach it without "
            "authentication: it listed its databases to an anonymous connection. Anyone on the "
            "network can read, change and delete all data."
        ),
        remediation=(
            "Enable access control (security.authorization: enabled) with SCRAM users, bind "
            "mongod to the interfaces that need it (net.bindIp) and restrict access with a "
            "firewall."
        ),
        references=(
            "https://www.mongodb.com/docs/manual/administration/security-checklist/",
            "https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/",
            "https://www.mongodb.com/docs/manual/reference/command/listDatabases/",
        ),
        applies_to=AppliesTo(services=("mongodb", "mongod"), ports=(27017,)),
        translations={
            "nb": LocalizedText(
                name="MongoDB godtar kommandoer uten autentisering",
                description=(
                    "MongoDB-serveren utfører kommandoer fra alle klienter som kan nå den, uten "
                    "autentisering: den listet opp databasene sine for en anonym tilkobling. Hvem "
                    "som helst i nettverket kan lese, endre og slette alle data."
                ),
                remediation=(
                    "Slå på tilgangskontroll (security.authorization: enabled) med SCRAM-brukere, "
                    "bind mongod til grensesnittene som trenger det (net.bindIp), og begrens "
                    "tilgangen med brannmur."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        asked = "buildInfo"
        try:
            async with ctx.tcp() as session:
                info = await command(session, BUILD_INFO, 1)
                if info is None:
                    return []  # not MongoDB
                asked = "listDatabases"
                listing = await command(session, LIST_DBS, 2)
                if listing is not None and listing.get("code") == NOT_PRIMARY:
                    listing = await command(session, LIST_DBS_SECONDARY, 3)
        except NoReplyError as exc:
            # MongoDB before 3.6 does not know OP_MSG and closes the connection.
            if ctx.service.name == "http":
                # What Nmap calls MongoDB when it goes by the text that a browser gets
                # there (4.4 in the lab), so the name does not speak against MongoDB.
                raise NoResult(f"{asked}: {exc}") from exc
            return self.no_answer(ctx.service, f"{asked}: {exc}")
        databases = listing.get("databases") if listing is not None else None
        if listing is None or listing.get("ok") != 1 or not isinstance(databases, list):
            code = listing.get("code") if listing is not None else None
            if code == UNAUTHORIZED:
                return []  # access control is on
            shown = code if isinstance(code, int) else "unknown"
            return self.no_answer(ctx.service, f"listDatabases failed (code {shown})")
        names = sorted(str(d.get("name", "")) for d in databases if isinstance(d, dict))
        version = info.get("version") if info.get("ok") == 1 else None
        shown = version if isinstance(version, str) and version.isprintable() else "unknown"
        digest = fingerprint("\n".join(names).encode())
        return [
            Observation(
                summary=(
                    f"MongoDB {shown[:40]} listed {len(names)} databases to an unauthenticated "
                    "client; a server with access control answers Unauthorized."
                ),
                excerpt=f"version: {shown[:40]}\ndatabases: {len(names)} (names withheld, "
                f"sha256 {digest})",
                request="OP_MSG buildInfo; OP_MSG listDatabases nameOnly (admin)",
                confidence=Confidence.CONFIRMED,
                redacted=True,
            )
        ]


PLUGIN = MongoDbNoAuth()
