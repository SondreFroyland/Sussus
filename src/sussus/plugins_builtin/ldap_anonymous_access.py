"""The LDAP directory answers a search from a client that has not authenticated.

One TCP connection to a plain (non-TLS) port that discovery names ``ldap``, or
to 389 or the global catalog's 3268 whatever its name; nothing written:

1. an anonymous simple bind, version 3, zero-length name and zero-length
   password (RFC 4513 5.1.1). No credential is sent; the owner allowed this
   bind as an exception to rule 3 (2026-12-08). The check carries on whatever
   the server answers: slapd's ``disallow bind_anon`` refuses the bind (48)
   and still answers searches on the same connection, and ``require bind`` is
   satisfied only by a bind, even a refused one;
2. the root DSE (base "", scope base, filter ``(objectClass=*)``), asking
   only for ``namingContexts``, ``defaultNamingContext``,
   ``supportedCapabilities`` and ``vendorName``. Every LDAP server publishes
   it (RFC 4512 5.1), so it is not a finding by itself;
3. on Active Directory only, a search for ``(objectCategory=person)``: listed
   accounts are the High case. Samba AD with anonymous operations allowed
   (dSHeuristics) but default permissions answers it with nothing;
4. searches for ``(objectClass=*)``, made when the directory is not Active
   Directory, or when the people search succeeded with no entries (so never
   after one that listed names or was refused). On Active Directory the base
   is ``defaultNamingContext``; elsewhere each naming context in turn (the
   default first if the root DSE names one, as 389 Directory Server does), at
   most ``MAX_CONTEXTS``, until one is readable: a delta-syncrepl provider lists
   its closed ``cn=accesslog`` database before the data;
5. an unbind (not after the server closed the connection).

Every search is scope wholeSubtree with attribute list ``1.1`` (no attributes,
only the names of the entries, RFC 4511 4.5.1.8) and asks for no more entries
than the check may still read. The check reads at most three entry names in
all, whatever the server's limit is (Samba ignores sizeLimit), and stores
only their number and a hash of the names: a name such as ``uid=jdoe`` is
personal data.

The finding needs an entry below the search base. The base entry alone is
not one, even with sizeLimitExceeded (a ``NoResult``: with a server limit of
1, slapd answers that way both when the children are readable and when
anonymous clients may only search them). Active Directory and Samba with
anonymous operations allowed but default permissions show only the head of
the domain. Names read before the server closed the connection or went silent
still count. References are counted, never followed (they name other
servers). The result code and the diagnostic text never decide on their own
(RFC 4511 4.1.9: clients must not rely on the text).

Encodings: RFC 4511 Appendix B (IMPLICIT TAGS) and 5.1 (definite lengths
only, primitive OCTET STRINGs, TRUE is FF), X.690 8.1.2 and 8.1.3 (one-octet
tags, short and long length forms; a longer form than needed is allowed and
Active Directory sends four length octets). The requests were compared byte
for byte with what ``ldapsearch -x`` (OpenLDAP 2.6.10) sends for the same
operations.

Active Directory (``supportedCapabilities`` 1.2.840.113556.1.4.800, which
Samba AD also announces) gets the High rating: anyone on the network can
list the domain's users, the target list for password spraying. Every other
directory gets the plugin's Medium.

Plain LDAP only: LDAPS (636, 3269) and StartTLS need a TLS session the
plugin API does not offer. When the check cannot tell, it raises
``NoResult``: the server wants a protected connection (confidentialityRequired,
strongerAuthRequired), is busy or unavailable, did not finish a search, closed
the connection or went silent before answering (except that it closes right
after refusing the anonymous bind for another reason, which is a closed
directory), or sent an answer the protocol does not allow.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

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
    fingerprint,
)

# protocolOp tags (RFC 4511 Appendix B; application class, constructed unless noted)
BIND_RESPONSE = 0x61
SEARCH_ENTRY = 0x64
SEARCH_DONE = 0x65
SEARCH_REFERENCE = 0x73
EXTENDED_RESPONSE = 0x78
SEQUENCE = 0x30
SET = 0x31
INTEGER = 0x02
OCTET_STRING = 0x04
ENUMERATED = 0x0A
NOTICE_OF_DISCONNECTION = b"1.3.6.1.4.1.1466.20036"

BIND_ID, ROOT_DSE_ID, PEOPLE_ID, SEARCH_ID, UNBIND_ID = 1, 2, 3, 4, 5
SIZE_LIMIT = 3  # entries asked for, and the most the check reads (both searches together)
TIME_LIMIT = 5  # seconds, asked of the server
MAX_REFERENCES = 10
MAX_CONTEXTS = 4  # naming contexts searched when the root DSE names no default
MAX_MESSAGE = 64 * 1024  # one LDAPMessage
MAX_TOTAL = 256 * 1024  # everything the server sends on the connection
WAIT = 10.0

# LDAP_CAP_ACTIVE_DIRECTORY_OID: "running as AD DS" ([MS-ADTS] 3.1.1.3.4.3.1); Samba AD too.
AD_CAPABILITY = b"1.2.840.113556.1.4.800"
ROOT_ATTRIBUTES = ("namingContexts", "defaultNamingContext", "supportedCapabilities", "vendorName")

# RFC 4511 4.1.9 and Appendix A.
RESULT_NAMES = {
    0: "success", 1: "operationsError", 2: "protocolError", 3: "timeLimitExceeded",
    4: "sizeLimitExceeded", 7: "authMethodNotSupported", 8: "strongerAuthRequired",
    10: "referral", 11: "adminLimitExceeded", 13: "confidentialityRequired",
    32: "noSuchObject", 34: "invalidDNSyntax", 48: "inappropriateAuthentication",
    49: "invalidCredentials", 50: "insufficientAccessRights", 51: "busy",
    52: "unavailable", 53: "unwillingToPerform", 80: "other",
}  # fmt: skip
SUCCESS, SIZE_LIMIT_EXCEEDED = 0, 4
# The server answers only over a protected connection, which this check does not open.
WANTS_PROTECTION = frozenset({8, 13})
# The server could not finish the search; it may or may not let anonymous clients read.
UNFINISHED = frozenset({2, 3, 11, 51, 52, 80})

GENERAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
ACTIVE_DIRECTORY = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class Unreadable(Exception):
    """An answer the protocol does not allow, or more than the check reads."""


# -- encoding (RFC 4511 Appendix B, X.690 8.1.3) ---------------------------------------


def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _length(len(content)) + content


def _integer(value: int, tag: int = INTEGER) -> bytes:
    """A non-negative INTEGER or ENUMERATED in its shortest form (X.690 8.3.2)."""
    return _tlv(tag, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big"))


def _octets(value: bytes, tag: int = OCTET_STRING) -> bytes:
    return _tlv(tag, value)


def _message(message_id: int, operation: bytes) -> bytes:
    return _tlv(SEQUENCE, _integer(message_id) + operation)


def bind_request() -> bytes:
    """BindRequest: version 3, name "", simple authentication with "" (anonymous)."""
    return _message(BIND_ID, _tlv(0x60, _integer(3) + _octets(b"") + _octets(b"", 0x80)))


# Filters (RFC 4511 4.5.1.7): present [7] is primitive; equalityMatch [3] is an
# AttributeValueAssertion, a SEQUENCE of the description and the value.
EVERYTHING = _octets(b"objectClass", 0x87)  # (objectClass=*)
# (objectCategory=person): Active Directory turns a class name given as the value of
# objectCategory into that class's defaultObjectCategory ([MS-ADTS] 3.1.1.3.1.3.5); the
# user and contact classes have CN=Person, so this lists accounts and contacts.
PEOPLE = _tlv(0xA3, _octets(b"objectCategory") + _octets(b"person"))


def search_request(
    message_id: int, base: bytes, scope: int, size_limit: int, time_limit: int,
    filter_: bytes, attributes: tuple[bytes, ...],
) -> bytes:  # fmt: skip
    """SearchRequest with derefAliases never and typesOnly FALSE."""
    body = _octets(base) + _integer(scope, ENUMERATED) + _integer(0, ENUMERATED)
    body += _integer(size_limit) + _integer(time_limit) + _tlv(0x01, b"\x00") + filter_
    body += _tlv(SEQUENCE, b"".join(_octets(a) for a in attributes))
    return _message(message_id, _tlv(0x63, body))


def root_dse_request() -> bytes:
    attributes = tuple(a.encode("ascii") for a in ROOT_ATTRIBUTES)
    return search_request(ROOT_DSE_ID, b"", 0, 0, TIME_LIMIT, EVERYTHING, attributes)


def directory_request(message_id: int, base: bytes, filter_: bytes, limit: int) -> bytes:
    """Subtree search below ``base`` for names only (attribute list "1.1")."""
    return search_request(message_id, base, 2, limit, TIME_LIMIT, filter_, (b"1.1",))


def unbind_request(message_id: int = UNBIND_ID) -> bytes:
    return _message(message_id, b"\x42\x00")  # UnbindRequest [APPLICATION 2] NULL


# -- decoding --------------------------------------------------------------------------


def _element(buf: bytes, pos: int, end: int) -> tuple[int, int, int]:
    """(tag, first content octet, end of content) of the TLV at ``pos``; stays in ``end``."""
    if pos + 2 > end:
        raise Unreadable("truncated element")
    tag, first = buf[pos], buf[pos + 1]
    if tag & 0x1F == 0x1F:
        raise Unreadable(f"multi-octet tag {tag:#04x}")
    pos += 2
    if first < 0x80:
        length = first
    elif 0x81 <= first <= 0x84:
        count = first & 0x7F
        if pos + count > end:
            raise Unreadable("truncated length")
        length = int.from_bytes(buf[pos : pos + count], "big")
        pos += count
    else:
        raise Unreadable(f"length octet {first:#04x}")  # indefinite, reserved or huge
    if pos + length > end:
        raise Unreadable("element longer than its container")
    return tag, pos, pos + length


def _children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out: list[tuple[int, int, int]] = []
    while start < end:
        tag, first, stop = _element(buf, start, end)
        out.append((tag, first, stop))
        start = stop
    return out


def _uint(buf: bytes, first: int, stop: int) -> int:
    if not 1 <= stop - first <= 4 or buf[first] & 0x80:
        raise Unreadable("integer out of range")
    return int.from_bytes(buf[first:stop], "big")


@dataclass(frozen=True, slots=True)
class Message:
    message_id: int
    op: int
    content: bytes  # the protocolOp's content octets


@dataclass(frozen=True, slots=True)
class Result:
    code: int
    diagnostic: str

    @property
    def name(self) -> str:
        return f"{self.code} {RESULT_NAMES.get(self.code, 'unknown')}"

    def text(self) -> str:
        said = f": {self.diagnostic}" if self.diagnostic else ""
        return f"resultCode {self.name}{said}"


def parse_message(body: bytes) -> Message:
    """The messageID and protocolOp of one LDAPMessage body (controls are ignored)."""
    parts = _children(body, 0, len(body))
    if len(parts) < 2 or parts[0][0] != INTEGER:
        raise Unreadable("LDAPMessage without messageID and protocolOp")
    (_, first, stop), (op, op_first, op_stop) = parts[0], parts[1]
    return Message(_uint(body, first, stop), op, body[op_first:op_stop])


def _clean(value: bytes, limit: int = 120) -> str:
    text = _CONTROL.sub(" ", value.decode("utf-8", "replace")).strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def parse_result(content: bytes) -> Result:
    """LDAPResult: resultCode, matchedDN, diagnosticMessage[, referral]."""
    parts = _children(content, 0, len(content))
    if len(parts) < 3 or parts[0][0] != ENUMERATED or parts[2][0] != OCTET_STRING:
        raise Unreadable("LDAPResult without resultCode and diagnosticMessage")
    code = _uint(content, parts[0][1], parts[0][2])
    return Result(code, _clean(content[parts[2][1] : parts[2][2]]))


def parse_entry(content: bytes) -> tuple[bytes, dict[str, list[bytes]]]:
    """SearchResultEntry: objectName and the attributes it carries (names lower-cased)."""
    parts = _children(content, 0, len(content))
    if len(parts) != 2 or parts[0][0] != OCTET_STRING or parts[1][0] != SEQUENCE:
        raise Unreadable("SearchResultEntry without objectName and attributes")
    attributes: dict[str, list[bytes]] = {}
    for tag, first, stop in _children(content, parts[1][1], parts[1][2]):
        pair = _children(content, first, stop)
        if tag != SEQUENCE or len(pair) != 2 or pair[0][0] != OCTET_STRING or pair[1][0] != SET:
            raise Unreadable("malformed PartialAttribute")
        name = content[pair[0][1] : pair[0][2]].decode("ascii", "replace").lower()
        values = [content[a:b] for _, a, b in _children(content, pair[1][1], pair[1][2])]
        attributes.setdefault(name, []).extend(values)
    return content[parts[0][1] : parts[0][2]], attributes


def disconnection(message: Message) -> Result | None:
    """The result of an unsolicited Notice of Disconnection (RFC 4511 4.4.1), else None."""
    if message.message_id != 0:
        return None
    if message.op != EXTENDED_RESPONSE:
        raise Unreadable(f"unsolicited message {message.op:#04x}")
    parts = _children(message.content, 0, len(message.content))
    names = [message.content[a:b] for tag, a, b in parts if tag == 0x8A]
    if names and names[0] != NOTICE_OF_DISCONNECTION:
        raise Unreadable("unsolicited extended response")
    return parse_result(message.content)


class Reader:
    """LDAPMessages from a session, within the check's size limits."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.total = 0
        self.messages = 0  # messages read so far (the bind response is the first)

    async def exactly(self, count: int) -> bytes:
        self.total += count
        if self.total > MAX_TOTAL:
            raise Unreadable(f"more than {MAX_TOTAL // 1024} KiB")
        return await self.session.read_exactly(count, wait=WAIT)

    async def message(self) -> Message | None:
        """The next message, or None when the server closed the connection between two
        or went silent for ``WAIT`` seconds (``session.timed_out`` tells which)."""
        head = await self.exactly(2)
        if not head:
            return None
        if len(head) < 2 or head[0] != SEQUENCE:
            raise Unreadable("not an LDAPMessage")
        if head[1] < 0x80:
            length = head[1]
        elif 0x81 <= head[1] <= 0x84:
            octets = await self.exactly(head[1] & 0x7F)
            if len(octets) < head[1] & 0x7F:
                raise Unreadable("closed inside a message")
            length = int.from_bytes(octets, "big")
        else:
            raise Unreadable(f"length octet {head[1]:#04x}")
        if length == 0:
            raise Unreadable("an empty LDAPMessage")  # and a session read needs >= 1 byte
        if length > MAX_MESSAGE:
            raise Unreadable(f"a message of {length} bytes")
        body = await self.exactly(length)
        if len(body) < length:
            raise Unreadable("closed inside a message")
        self.messages += 1
        return parse_message(body)


class Ended(Exception):
    """The server closed the connection, went silent or sent a Notice of Disconnection."""

    def __init__(self, why: str, notice: Result | None = None) -> None:
        super().__init__(why)
        self.why = why
        self.notice = notice  # the Notice of Disconnection's result, when it sent one


async def _answer(reader: Reader, message_id: int) -> Message:
    message = await reader.message()
    if message is None:
        raise Ended("closed the connection or stopped answering")
    notice = disconnection(message)
    if notice is not None:
        raise Ended(f"sent a Notice of Disconnection ({notice.text()})", notice)
    if message.message_id != message_id:
        raise Unreadable(f"answer to message {message.message_id}, expected {message_id}")
    return message


_SEPARATOR = re.compile(r"([,=+])")


def _normal(dn: bytes) -> str:
    """A DN folded for comparison: case and the spaces around separators do not count.

    Linear in the length of the name (a server chooses it): split on the separators,
    strip each piece. A backtracking pattern such as ``\\s*,\\s*`` is quadratic on a long
    run of spaces and would hold the event loop."""
    pieces = _SEPARATOR.split(dn.decode("utf-8", "replace"))
    return "".join(piece.strip() for piece in pieces).casefold()


@dataclass(slots=True)
class Listing:
    """What one directory search returned, as far as the check read it."""

    base: bytes
    filter_text: str
    names: list[bytes] = field(default_factory=list)
    references: int = 0
    result: Result | None = None  # None when the check stopped reading first
    ended: str = ""  # why the server stopped answering before SearchResultDone
    limit: int = SIZE_LIMIT  # the sizeLimit asked for (what the check still may read)

    def below(self) -> int:
        base = _normal(self.base)
        return sum(1 for n in self.names if _normal(n) != base)

    def readable(self) -> bool:
        return self.below() > 0

    def unsure(self) -> str:
        """Why this search, not readable, says nothing either way; "" when it refused."""
        if self.ended:
            return f"the server {self.ended} during the search of {_clean(self.base, 200)}"
        if self.result is not None and self.result.code in WANTS_PROTECTION:
            return f"the search needs a protected connection: {self.result.text()}"
        if self.result is not None and self.result.code in UNFINISHED:
            return f"the search did not finish: {self.result.text()}"
        if self.result is not None and self.result.code == SIZE_LIMIT_EXCEEDED and self.names:
            # The server's own limit stopped it after the base. It may have had readable
            # entries, or only entries anonymous clients may search but not read: slapd
            # counts an entry against the limit before it checks read access.
            return (
                f"the server's size limit stopped the search of {_clean(self.base, 200)} "
                f"after the base entry ({self.result.text()})"
            )
        if self.result is None:  # cut off at the name budget, nothing below the base yet
            return (
                f"the check stopped reading the search of {_clean(self.base, 200)} after "
                f"{_count(len(self.names), 'entry', 'entries')} (at most {SIZE_LIMIT} names in "
                "all), none below the base"
            )
        return ""


async def bind(reader: Reader) -> Result:
    message = await _answer(reader, BIND_ID)
    if message.op != BIND_RESPONSE:
        raise Unreadable(f"answer {message.op:#04x} to the bind")
    return parse_result(message.content)


async def root_dse(reader: Reader) -> tuple[dict[str, list[bytes]] | None, Result]:
    attributes: dict[str, list[bytes]] | None = None
    references = 0
    while True:
        message = await _answer(reader, ROOT_DSE_ID)
        if message.op == SEARCH_DONE:
            return attributes, parse_result(message.content)
        if message.op == SEARCH_ENTRY and attributes is None:
            name, attributes = parse_entry(message.content)
            if name:
                raise Unreadable("the root DSE answered with a named entry")
        elif message.op == SEARCH_REFERENCE:
            references += 1
            if references > MAX_REFERENCES:
                raise Unreadable(f"more than {MAX_REFERENCES} references to the root DSE")
        else:
            raise Unreadable(f"answer {message.op:#04x} to the root DSE search")


async def search(
    session: Session, reader: Reader, message_id: int, listing: Listing, filter_: bytes,
    limit: int,
) -> Listing:  # fmt: skip
    """Send one subtree search and read at most ``limit`` names of its answer."""
    listing.limit = limit
    await session.send(directory_request(message_id, listing.base, filter_, limit))
    try:
        while len(listing.names) < limit:
            message = await _answer(reader, message_id)
            if message.op == SEARCH_DONE:
                listing.result = parse_result(message.content)
                return listing
            if message.op == SEARCH_ENTRY:
                listing.names.append(parse_entry(message.content)[0])
            elif message.op == SEARCH_REFERENCE:
                listing.references += 1
                if listing.references > MAX_REFERENCES:
                    if listing.readable():
                        return listing  # the answer is in: stop reading
                    raise Unreadable(f"more than {MAX_REFERENCES} references")
            else:
                raise Unreadable(f"answer {message.op:#04x} to the search")
    except Ended as exc:
        listing.ended = exc.why  # names already read still count
    except OSError as exc:  # a reset is a close too
        listing.ended = f"reset the connection ({type(exc).__name__})"
    except Unreadable as exc:
        # A close or a stall inside the next message, or a broken one: what was read
        # still decides, as after a close between two messages.
        if not (listing.readable() or (filter_ == PEOPLE and listing.names)):
            raise
        listing.ended = f"sent an unreadable answer ({exc})"
    return listing  # stopped after ``limit`` entries, or the server stopped: rest unread


def search_bases(attributes: dict[str, list[bytes]]) -> list[bytes]:
    """The naming contexts to search, the default first.

    Active Directory: ``defaultNamingContext`` alone (its other contexts are the
    forest's configuration and schema). Elsewhere the default is only the first of the
    ``namingContexts``: 389 Directory Server publishes one too, its first suffix."""
    default = [v for v in attributes.get("defaultnamingcontext", []) if v.strip()][:1]
    if default and AD_CAPABILITY in attributes.get("supportedcapabilities", []):
        return default
    seen = {_normal(d) for d in default}
    contexts = []
    for value in attributes.get("namingcontexts", []):
        if value.strip() and _normal(value) not in seen:
            seen.add(_normal(value))
            contexts.append(value)
    return default + contexts


def _count(n: int, word: str, plural: str = "") -> str:
    return f"{n} {word}" if n == 1 else f"{n} {plural or word + 's'}"


@dataclass(frozen=True, slots=True)
class Probe:
    bind: Result
    attributes: dict[str, list[bytes]]
    people: Listing | None  # Active Directory only: the (objectCategory=person) search
    listings: tuple[Listing, ...]  # the (objectClass=*) searches, in the order made
    unsearched: int  # naming contexts left unsearched (cap or name budget)

    @property
    def active_directory(self) -> bool:
        return AD_CAPABILITY in self.attributes.get("supportedcapabilities", [])

    @property
    def searches(self) -> tuple[Listing, ...]:
        return ((self.people,) if self.people is not None else ()) + self.listings


async def probe(session: Session) -> Probe | None:
    """Bind, read the root DSE, search. None when anonymous clients may not read at all.

    On Active Directory the first search asks for people: listed accounts are the High
    case. Only when that search succeeds with none do the general searches follow. All
    searches together never read more than ``SIZE_LIMIT`` names."""
    reader = Reader(session)
    bound: Result | None = None
    try:
        await session.send(bind_request())
        bound = await bind(reader)
        await session.send(root_dse_request())
        attributes, done = await root_dse(reader)
    except Ended as exc:
        if bound is None:
            raise NoResult(f"the server {exc.why} before answering the bind") from None
        if bound.code in WANTS_PROTECTION:
            raise NoResult(f"the bind needs a protected connection: {bound.text()}") from None
        # A notice's codes (RFC 4511 4.4.1: unavailable, strongerAuthRequired,
        # protocolError) say nothing about what anonymous clients may read.
        if bound.code in UNFINISHED or bound.code == SUCCESS or exc.notice is not None:
            raise NoResult(f"the server {exc.why} after the bind ({bound.text()})") from None
        if reader.messages > 1:  # it had begun to answer the root DSE search after all
            raise NoResult(
                f"the server {exc.why} during the root DSE search ({bound.text()})"
            ) from None
        if session.timed_out:  # slapd with "disallow bind_anon" may still answer searches
            raise NoResult(
                f"the server did not answer the root DSE search after the bind ({bound.text()})"
            ) from None
        return None  # it refused the anonymous bind and then closed: closed to anonymous
    found: Probe | None = None
    next_id = UNBIND_ID  # unbind gets 5 or the ID after the last search, if higher
    if attributes is None:
        if done.code in WANTS_PROTECTION:
            raise NoResult(f"the root DSE needs a protected connection: {done.text()}")
        if done.code in UNFINISHED:
            raise NoResult(f"the root DSE search did not finish: {done.text()}")
        if done.code == SUCCESS:
            # Hidden rather than refused: OpenLDAP's root DSE has its own access rules,
            # so the data may still be open, and the check never guesses a base.
            raise NoResult("the root DSE search returned no entry: no naming context to search")
        # Refused with an error before anything: closed to anonymous clients.
    elif not (bases := search_bases(attributes)):
        raise NoResult("the root DSE names no naming context to search")
    else:
        budget = SIZE_LIMIT
        people: Listing | None = None
        if AD_CAPABILITY in attributes.get("supportedcapabilities", []):
            people = Listing(bases[0], "(objectCategory=person)")
            await search(session, reader, PEOPLE_ID, people, PEOPLE, budget)
            budget -= len(people.names)
        listings: list[Listing] = []
        message_id = SEARCH_ID
        if people is None or (
            not people.names and people.result is not None and people.result.code == SUCCESS
        ):
            for base in bases[:MAX_CONTEXTS]:
                if budget <= 0 or (listings and (listings[-1].readable() or listings[-1].ended)):
                    break
                listing = Listing(base, "(objectClass=*)")
                await search(session, reader, message_id, listing, EVERYTHING, budget)
                listings.append(listing)
                message_id += 1
                next_id = max(next_id, message_id)
                budget -= len(listing.names)
            unsearched = len(bases) - len(listings)
        else:
            unsearched = 0
        found = Probe(bound, attributes, people, tuple(listings), unsearched)
        if any(s.ended for s in found.searches):
            return found  # the connection is gone: no unbind
    try:  # noqa: SIM105 (contextlib is not on the plugin import allow-list)
        await session.send(unbind_request(next_id))
    except OSError:
        pass  # the answer is in; a server that already closed changes nothing
    return found


class LdapAnonymousAccess(Plugin):
    meta = PluginMeta(
        id="ldap-anonymous-access",
        name="LDAP directory readable without authentication",
        category="service",
        severity=Severity.MEDIUM,
        # The check proves entries can be listed, not which attributes are readable;
        # Active Directory is raised to C:H per finding (the domain's account list).
        cvss_v31=GENERAL,
        cwe=("CWE-306", "CWE-732"),
        description=(
            "The LDAP server lets a client that has not authenticated search the directory. "
            "Anyone who can reach the port can list its entries (people, groups, computers) and "
            "read whatever attributes the access rules grant to anonymous clients. The names are "
            "a ready-made target list for password guessing and phishing, and they are often "
            "personal data. On an Active Directory domain controller this exposes the domain's "
            "users and groups, which Windows Server has blocked by default since 2003."
        ),
        remediation=(
            "Grant anonymous clients only what authentication needs. OpenLDAP: keep the root "
            "DSE and the schema readable, but end the data database's access list with 'to * by "
            "self read by anonymous auth by users read' instead of the 'to * by * read' that "
            "Debian and Ubuntu install, or set 'olcRequires: authc' on that database "
            "('olcDisallows: bind_anon' alone does not stop anonymous searches). 389 Directory "
            "Server: set nsslapd-allow-anonymous-access to rootdse and remove ACIs that grant "
            "ldap:///anyone read. Active Directory and Samba AD: make sure the 7th character of "
            "dSHeuristics is not 2, and remove ANONYMOUS LOGON and Everyone from 'Pre-Windows "
            "2000 Compatible Access' and from any ACE on the domain."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc4513#section-5.1.1",
            "https://www.openldap.org/doc/admin26/access-control.html",
            "https://www.port389.org/docs/389ds/FAQ/anonymous-access-switch.html",
            "https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/anonymous-ldap-operations-active-directory-disabled",
            "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/4e11a7e6-e18c-46e4-a781-3ca2b4de6f30",
            "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/e5899be4-862e-496f-9a38-33950617d2c5",
            "https://attack.mitre.org/techniques/T1087/002/",
        ),
        # Plain LDAP only (Nmap names 636 and 3269 "ldap" with tls=True). 389 and 3268
        # each get their own run: the global catalog can show more than the domain port.
        applies_to=AppliesTo(services=("ldap",), ports=(389, 3268), tls=False),
        translations={
            "nb": LocalizedText(
                name="LDAP-katalogen kan leses uten autentisering",
                description=(
                    "LDAP-serveren lar en klient som ikke har autentisert seg søke i katalogen. "
                    "Hvem som helst som når porten kan liste oppføringene (personer, grupper, "
                    "maskiner) og lese de attributtene tilgangsreglene gir anonyme klienter. "
                    "Navnene er en ferdig liste over mål for passordgjetting og phishing, og de "
                    "er ofte personopplysninger. På en domenekontroller i Active Directory gir "
                    "dette ut domenets brukere og grupper, noe Windows Server har sperret som "
                    "standard siden 2003."
                ),
                remediation=(
                    "Gi anonyme klienter bare det autentisering trenger. OpenLDAP: la rot-DSE og "
                    "skjemaet være lesbare, men avslutt tilgangslisten til databasen med 'to * "
                    "by self read by anonymous auth by users read' i stedet for 'to * by * read' "
                    "som Debian og Ubuntu installerer, eller sett 'olcRequires: authc' på den "
                    "databasen ('olcDisallows: bind_anon' alene stopper ikke anonyme søk). 389 "
                    "Directory Server: sett nsslapd-allow-anonymous-access til rootdse og fjern "
                    "ACI-er som gir ldap:///anyone lesetilgang. Active Directory og Samba AD: "
                    "sørg for at tegn nummer 7 i dSHeuristics ikke er 2, og fjern ANONYMOUS LOGON "
                    "og Everyone fra 'Pre-Windows 2000 Compatible Access' og fra ACE-er på "
                    "domenet."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        try:
            async with ctx.tcp() as session:
                found = await probe(session)
        except Unreadable as exc:
            raise NoResult(f"unreadable LDAP answer: {exc}") from None
        if found is None:
            return []
        if found.people is not None and found.people.names:
            return [observation(found, found.people, people=True)]
        for listing in found.listings:
            if listing.readable():
                return [observation(found, listing, people=False)]
        unsure = [why for searched in found.searches if (why := searched.unsure())]
        if unsure:
            raise NoResult("; ".join(unsure))
        if found.unsearched:
            raise NoResult(
                f"{_count(found.unsearched, 'naming context')} not searched (the check "
                f"searches at most {MAX_CONTEXTS} and reads at most {SIZE_LIMIT} names)"
            )
        return []


def _search_line(listing: Listing) -> str:
    read = len(listing.names)
    if listing.ended:
        ended = f"the server {listing.ended}"
    elif listing.result is None:
        ended = f"the check stopped reading after {_count(read, 'entry', 'entries')}"
    else:
        ended = f"ended with {listing.result.text()}"
    return (
        f"search {_clean(listing.base, 200)} {listing.filter_text} (subtree, sizeLimit "
        f"{listing.limit}, attributes 1.1): {_count(read, 'entry', 'entries')}, "
        f"{listing.below()} below the base, "
        f"{_count(listing.references, 'reference')} (not followed); {ended}"
    )


def observation(found: Probe, listing: Listing, *, people: bool) -> Observation:
    """The finding: accounts listed on Active Directory (High), else entries (Medium)."""
    base, attributes = _clean(listing.base, 200), found.attributes
    read = len(listing.names)
    amount = ("at least " if listing.result is None else "") + _count(read, "entry", "entries")
    vendor = _clean(b" ".join(attributes.get("vendorname", [])), 60)
    refused = (
        f" The anonymous bind itself was refused ({found.bind.text()}), but the server answered "
        "the searches on the same connection anyway."
        if found.bind.code != SUCCESS
        else ""
    )
    lines = [
        f"bind (anonymous simple, empty name and password): {found.bind.text()}",
        "rootDSE: " + "; ".join(
            f"{label}: {value}" for label, value in (
                ("search base", base),
                ("namingContexts", str(len(attributes.get("namingcontexts", [])))),
                ("Active Directory", "yes" if found.active_directory else "no"),
                ("vendorName", vendor),
            ) if value
        ),
        *(_search_line(searched) for searched in found.searches),
    ]  # fmt: skip
    digest = fingerprint(b"\n".join(sorted(_normal(n).encode() for n in listing.names)))
    lines.append(f"entry names withheld, sha256 {digest}")
    searches = (
        "SearchRequest (objectCategory=person) and, if it finds none, (objectClass=*)"
        if found.active_directory
        else "SearchRequest (objectClass=*)"
    )
    request = (
        'LDAP anonymous simple bind; SearchRequest rootDSE (base "", scope base, '
        f"{', '.join(ROOT_ATTRIBUTES)}); {searches} under the naming context (subtree, "
        f"at most {SIZE_LIMIT} names in all, attributes 1.1); unbind"
    )
    who = "An anonymous client (simple bind with an empty name and no password)"
    if people:
        summary = (
            f"{who} listed {amount} of category person (user accounts or contacts) in the "
            f"Active Directory domain {base}; the names were not stored.{refused}"
        )
        title, cvss = "Active Directory accounts listable without authentication", ACTIVE_DIRECTORY
    elif found.active_directory:
        summary = (
            f"{who} listed {amount} under the Active Directory domain {base}, "
            f"{listing.below()} of them below the base; the names were not stored. "
            "A search for people (objectCategory=person) found none, so the permissions hide "
            f"the accounts, but anonymous LDAP operations are allowed (dSHeuristics).{refused}"
        )
        title, cvss = "Active Directory answers anonymous searches", ""
    else:
        summary = (
            f"{who} listed {amount} under {base}, {listing.below()} of them below "
            f"the base; the names were not stored.{refused}"
        )
        title, cvss = "", ""
    return Observation(
        summary=summary,
        excerpt="\n".join(lines),
        request=request,
        confidence=Confidence.CONFIRMED,
        redacted=True,
        title=title,
        cvss_v31=cvss,
    )


PLUGIN = LdapAnonymousAccess()
