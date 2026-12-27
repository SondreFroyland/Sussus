"""ldap-anonymous-access: the fixed requests, the BER reader and hostile answers.

The recordings (OpenLDAP in the lab, Samba AD in a scratch container) are replayed by
test_plugin_recordings.py. Here the requests are compared with what ``ldapsearch -x``
(OpenLDAP 2.6.10) sends for the same operations, and the reader is fed answers a broken
or hostile server could send.
"""

from __future__ import annotations

import re
import sys
import time
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from types import ModuleType

import pytest

from sussus.discovery.models import Service
from sussus.plugins.api import NoResult, Plugin, Session, Severity, band
from sussus.plugins.cvss import base_score
from tests.helpers import builtin_plugins

PLUGIN: Plugin = builtin_plugins("ldap_anonymous_access.py")["ldap-anonymous-access"]
M: ModuleType = sys.modules[type(PLUGIN).__module__]
BASE = b"dc=lab,dc=example"
AD = b"DC=lab,DC=example"


def with_id(hexdata: str, message_id: int) -> bytes:
    """An ldapsearch capture (messageID 2, short form) renumbered: byte 4 is the ID."""
    data = bytearray.fromhex(hexdata)
    assert data[2:5] == b"\x02\x01\x02"
    data[4] = message_id
    return bytes(data)


# -- the requests ----------------------------------------------------------------------

# Captured from ldapsearch -x against a scripted listener (2026-12-08).
LDAPSEARCH_BIND = "300c020101600702010304008000"
LDAPSEARCH_ROOT_DSE = (  # -b '' -s base -l 5 namingContexts defaultNamingContext ...
    "306e020102636904000a01000a0100020100020105010100870b6f626a656374436c6173733049040e6e616d"
    "696e67436f6e7465787473041464656661756c744e616d696e67436f6e746578740415737570706f72746564"
    "4361706162696c6974696573040a76656e646f724e616d65"
)
LDAPSEARCH_PEOPLE = (  # -b DC=lab,DC=example -s sub -z 3 -l 5 '(objectCategory=person)' 1.1
    "30480201026343041144433d6c61622c44433d6578616d706c650a01020a0100020103020105010100a31804"
    "0e6f626a65637443617465676f72790406706572736f6e30050403312e31"
)
LDAPSEARCH_ALL = (  # -b DC=lab,DC=example -s sub -z 3 -l 5 '(objectClass=*)' 1.1
    "303b0201026336041144433d6c61622c44433d6578616d706c650a01020a0100020103020105010100870b6f"
    "626a656374436c61737330050403312e31"
)


def test_requests_are_what_ldapsearch_sends() -> None:
    assert M.bind_request() == bytes.fromhex(LDAPSEARCH_BIND)
    assert M.root_dse_request() == bytes.fromhex(LDAPSEARCH_ROOT_DSE)
    people = M.directory_request(M.PEOPLE_ID, AD, M.PEOPLE, 3)
    assert people == with_id(LDAPSEARCH_PEOPLE, M.PEOPLE_ID)
    everything = M.directory_request(M.SEARCH_ID, AD, M.EVERYTHING, 3)
    assert everything == with_id(LDAPSEARCH_ALL, M.SEARCH_ID)
    assert M.unbind_request() == bytes([0x30, 5, 2, 1, M.UNBIND_ID, 0x42, 0])


def test_the_bind_carries_no_name_and_no_password() -> None:
    message = M.parse_message(M.bind_request()[2:])
    parts = M._children(message.content, 0, len(message.content))
    version, name, password = (message.content[a:b] for _, a, b in parts)
    assert (version, name, password) == (b"\x03", b"", b"")
    assert [tag for tag, _, _ in parts] == [0x02, 0x04, 0x80]  # simple, not SASL


def test_long_base_names_get_a_long_form_length() -> None:
    base = b"ou=" + b"x" * 300 + b",dc=example"
    request = M.directory_request(M.SEARCH_ID, base, M.EVERYTHING, 3)
    message = M.parse_message(request[4:])  # 0x30 0x82 <two length octets>
    assert request[1] == 0x82 and message.op == 0x63
    assert base in message.content


# -- a scripted server -----------------------------------------------------------------


def tlv(tag: int, content: bytes) -> bytes:
    return bytes(M._tlv(tag, content))


def msg(message_id: int, op: bytes) -> bytes:
    return bytes(M._message(message_id, op))


def result(op: int, message_id: int, code: int, text: bytes = b"") -> bytes:
    body = M._integer(code, 0x0A) + M._octets(b"") + M._octets(text)
    return msg(message_id, tlv(op, body))


def bind_ok(code: int = 0) -> bytes:
    return result(0x61, M.BIND_ID, code, b"" if code == 0 else b"anonymous bind disallowed")


def entry(message_id: int, name: bytes, **attributes: list[bytes]) -> bytes:
    parts = b"".join(
        tlv(0x30, M._octets(key.encode()) + tlv(0x31, b"".join(M._octets(v) for v in values)))
        for key, values in attributes.items()
    )
    return msg(message_id, tlv(0x64, M._octets(name) + tlv(0x30, parts)))


def done(message_id: int, code: int = 0, text: bytes = b"") -> bytes:
    return result(0x65, message_id, code, text)


def reference(message_id: int) -> bytes:
    return msg(message_id, tlv(0x73, M._octets(b"ldap://elsewhere.example/dc=x")))


def root(
    *, active_directory: bool = False, base: bytes = BASE, contexts: tuple[bytes, ...] = ()
) -> bytes:
    if contexts:
        attributes = {"namingContexts": list(contexts)}
    elif active_directory:
        attributes = {
            "defaultNamingContext": [base],
            "namingContexts": [base, b"CN=Configuration," + base],
            "supportedCapabilities": [b"1.2.840.113556.1.4.800", b"1.2.840.113556.1.4.1670"],
        }
    else:
        attributes = {"namingContexts": [base]}
    return entry(M.ROOT_DSE_ID, b"", **attributes) + done(M.ROOT_DSE_ID)


def entries(message_id: int, *names: bytes) -> bytes:
    return b"".join(entry(message_id, n) for n in names)


PEOPLE_NAMES = (b"CN=alice,CN=Users," + AD, b"CN=bob,CN=Users," + AD)
OTHER_NAMES = (b"CN=System," + AD, b"CN=MicrosoftDNS,CN=System," + AD)


class FakeSession:
    """Serves a fixed byte stream; reads behave like the guarded session (short at EOF)."""

    def __init__(self, stream: bytes) -> None:
        self.stream = stream
        self.sent: list[bytes] = []
        self.timed_out = False
        self.taken = 0
        self.reset = False  # raise ConnectionResetError at the end of the stream

    async def send(self, data: bytes) -> None:
        self.sent.append(data)

    def _take(self, count: int) -> bytes:
        if not self.stream and self.reset:
            raise ConnectionResetError("reset by peer")
        data, self.stream = self.stream[:count], self.stream[count:]
        self.taken += len(data)
        return data

    async def read(self, max_bytes: int = 4096, *, wait: float | None = None) -> bytes:
        return self._take(max_bytes)

    async def read_exactly(self, count: int, *, wait: float | None = None) -> bytes:
        if count < 1:  # as net/session.py's read budget
            raise ValueError("read size must be at least 1")
        return self._take(count)

    async def read_until(
        self, marker: bytes, max_bytes: int = 65536, *, wait: float | None = None
    ) -> bytes:
        end = self.stream.find(marker)
        return self._take(max_bytes if end < 0 else min(end + len(marker), max_bytes))


class FakeContext:
    def __init__(self, stream: bytes, port: int = 389) -> None:
        self.session = FakeSession(stream)
        self.address, self.hostname = "192.0.2.1", None
        self.service = Service(port=port, proto="tcp", state="open", name="ldap")

    @asynccontextmanager
    async def _tcp(self) -> AsyncIterator[Session]:
        yield self.session

    def tcp(self) -> AbstractAsyncContextManager[Session]:
        return self._tcp()


async def run(stream: bytes) -> tuple[list[str], FakeContext]:
    ctx = FakeContext(stream)
    observations = await PLUGIN.run(ctx)  # type: ignore[arg-type]
    return [o.summary for o in observations], ctx


def sent_ids(ctx: FakeContext) -> list[int]:
    return [M.parse_message(data[2:]).message_id for data in ctx.session.sent]


# -- outcomes ---------------------------------------------------------------------------


def test_applies_to_plain_ldap_only() -> None:
    def svc(port: int, name: str, tls: bool = False) -> Service:
        return Service(port=port, proto="tcp", state="open", name=name, tls=tls)

    assert PLUGIN.applies(svc(389, "ldap")) and PLUGIN.applies(svc(3268, "globalcatLDAP"))
    assert PLUGIN.applies(svc(10389, "ldap"))
    assert not PLUGIN.applies(svc(636, "ldap", tls=True))
    assert not PLUGIN.applies(svc(3269, "ldap", tls=True))
    assert not PLUGIN.applies(svc(636, "ldaps"))


async def test_an_open_directory_is_found_and_names_are_not_kept() -> None:
    names = (BASE, b"ou=people," + BASE, b"uid=alice,ou=people," + BASE)
    stream = bind_ok() + root() + entries(M.SEARCH_ID, *names) + done(M.SEARCH_ID, 4)
    ctx = FakeContext(stream)
    [found] = await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert "listed at least 3 entries under dc=lab,dc=example, 2 of them below" in found.summary
    assert found.redacted and found.cvss_v31 == "" and found.title == ""
    for text in (found.summary, found.excerpt, found.request):
        assert "alice" not in text and "people" not in text
    # It stopped after three entries: the sizeLimitExceeded answer is left unread.
    assert ctx.session.stream == done(M.SEARCH_ID, 4)
    assert sent_ids(ctx) == [M.BIND_ID, M.ROOT_DSE_ID, M.SEARCH_ID, M.UNBIND_ID]


async def test_the_base_entry_alone_is_not_a_finding() -> None:
    stream = bind_ok() + root() + entries(M.SEARCH_ID, BASE) + done(M.SEARCH_ID)
    assert (await run(stream))[0] == []
    # Spelled differently (case, spaces): still the base.
    stream = bind_ok() + root() + entries(M.SEARCH_ID, b"DC=Lab, DC=Example") + done(M.SEARCH_ID)
    assert (await run(stream))[0] == []


async def test_the_base_with_size_limit_exceeded_is_no_result() -> None:
    """A server limit of 1: slapd answers so when the children are readable and when
    anonymous clients may only search them (the limit counts before the read check)."""
    stream = bind_ok() + root() + entries(M.SEARCH_ID, BASE) + done(M.SEARCH_ID, 4)
    with pytest.raises(NoResult, match="size limit stopped the search of dc=lab,dc=example"):
        await run(stream)


@pytest.mark.parametrize(
    "code", [0, 1, 32, 48, 50, 53, 10], ids=lambda c: M.RESULT_NAMES.get(c, str(c))
)
async def test_refused_or_empty_searches_are_not_findings(code: int) -> None:
    stream = bind_ok() + root() + done(M.SEARCH_ID, code, b"refused")
    assert (await run(stream))[0] == []


@pytest.mark.parametrize(("code", "said"), [
    (13, "needs a protected connection"), (8, "needs a protected connection"),
    (3, "did not finish"), (51, "did not finish"), (80, "did not finish"),
])  # fmt: skip
async def test_searches_it_cannot_judge_are_no_result(code: int, said: str) -> None:
    stream = bind_ok() + root() + done(M.SEARCH_ID, code)
    with pytest.raises(NoResult, match=said):
        await run(stream)


async def test_a_refused_bind_does_not_stop_the_searches() -> None:
    """slapd 'disallow bind_anon': 48 for the bind, answers on the same connection."""
    names = (BASE, b"ou=people," + BASE)
    stream = bind_ok(48) + root() + entries(M.SEARCH_ID, *names) + done(M.SEARCH_ID)
    [summary], ctx = await run(stream)
    assert "The anonymous bind itself was refused (resultCode 48" in summary
    assert sent_ids(ctx) == [M.BIND_ID, M.ROOT_DSE_ID, M.SEARCH_ID, M.UNBIND_ID]


async def test_a_closed_root_dse_ends_the_check_quietly() -> None:
    assert (await run(bind_ok() + done(M.ROOT_DSE_ID, 53)))[0] == []
    with pytest.raises(NoResult, match="root DSE needs a protected connection"):
        await run(bind_ok() + done(M.ROOT_DSE_ID, 13))
    # A root DSE hidden (no entry) or without any naming context: the data may still be
    # open (OpenLDAP's root DSE has its own access rules); the check cannot tell.
    empty = entry(M.ROOT_DSE_ID, b"", vendorName=[b"x"]) + done(M.ROOT_DSE_ID)
    with pytest.raises(NoResult, match="names no naming context"):
        await run(bind_ok() + empty)
    with pytest.raises(NoResult, match="returned no entry"):
        await run(bind_ok() + done(M.ROOT_DSE_ID))


async def test_closing_after_a_refused_bind_is_not_readable() -> None:
    assert (await run(bind_ok(48)))[0] == []
    with pytest.raises(NoResult, match="closed the connection or stopped answering after"):
        await run(bind_ok())
    with pytest.raises(NoResult, match="before answering the bind"):
        await run(b"")


@pytest.mark.parametrize(("code", "said"), [
    (13, "the bind needs a protected connection"), (8, "the bind needs a protected connection"),
    (51, "after the bind .resultCode 51 busy"), (52, "after the bind .resultCode 52 unavailable"),
])  # fmt: skip
async def test_a_bind_that_could_not_be_judged_then_a_close_is_no_result(
    code: int, said: str
) -> None:
    with pytest.raises(NoResult, match=said):
        await run(bind_ok(code))


async def test_silence_after_a_refused_bind_is_a_gap() -> None:
    """slapd with "disallow bind_anon" answers searches all the same (tested above)."""
    ctx = FakeContext(bind_ok(48))
    ctx.session.timed_out = True
    with pytest.raises(NoResult, match=re.escape("root DSE search after the bind (resultCode 48")):
        await PLUGIN.run(ctx)  # type: ignore[arg-type]


async def test_names_read_before_the_server_closed_still_count() -> None:
    """slapd 'disallow bind_anon': bind refused, entries below the base, then a close."""
    names = (BASE, b"ou=people," + BASE)
    [summary], ctx = await run(bind_ok(48) + root() + entries(M.SEARCH_ID, *names))
    assert "listed at least 2 entries under dc=lab,dc=example, 1 of them below" in summary
    assert sent_ids(ctx) == [M.BIND_ID, M.ROOT_DSE_ID, M.SEARCH_ID]  # no unbind: gone
    # Only the base before the close: it cannot tell, whatever the bind said.
    for bind_code in (0, 48):
        with pytest.raises(NoResult, match="closed the connection or stopped answering during"):
            await run(bind_ok(bind_code) + root() + entries(M.SEARCH_ID, BASE))


async def test_a_notice_of_disconnection_ends_the_check() -> None:
    notice = msg(0, tlv(0x78, M._integer(52, 0x0A) + M._octets(b"") + M._octets(b"bye")
                        + M._octets(M.NOTICE_OF_DISCONNECTION, 0x8A)))  # fmt: skip
    with pytest.raises(
        NoResult, match=re.escape("Notice of Disconnection (resultCode 52 unavailable")
    ):
        await run(bind_ok() + notice)
    # After a refused bind too: the notice's code says nothing about access.
    with pytest.raises(NoResult, match=re.escape("after the bind (resultCode 48")):
        await run(bind_ok(48) + notice)
    assert (await run(bind_ok(48)))[0] == []  # a bare close after the refusal stays clean


# -- Active Directory -------------------------------------------------------------------


async def test_listed_accounts_on_active_directory_are_high() -> None:
    stream = bind_ok() + root(active_directory=True, base=AD)
    stream += entries(M.PEOPLE_ID, *PEOPLE_NAMES) + done(M.PEOPLE_ID)
    ctx = FakeContext(stream)
    [found] = await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert found.title == "Active Directory accounts listable without authentication"
    assert found.cvss_v31 == M.ACTIVE_DIRECTORY
    assert band(base_score(found.cvss_v31)) == Severity.HIGH
    assert band(base_score(PLUGIN.meta.cvss_v31)) == Severity.MEDIUM
    assert "listed 2 entries of category person" in found.summary
    assert "alice" not in found.summary + found.excerpt
    # Accounts found: the general search is not made.
    assert sent_ids(ctx) == [M.BIND_ID, M.ROOT_DSE_ID, M.PEOPLE_ID, M.UNBIND_ID]


async def test_active_directory_without_listed_accounts_is_medium() -> None:
    stream = bind_ok() + root(active_directory=True, base=AD) + reference(M.PEOPLE_ID)
    stream += done(M.PEOPLE_ID) + entries(M.SEARCH_ID, AD, *OTHER_NAMES) + done(M.SEARCH_ID)
    ctx = FakeContext(stream)
    [found] = await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert found.title == "Active Directory answers anonymous searches"
    assert found.cvss_v31 == ""
    assert "A search for people (objectCategory=person) found none" in found.summary
    assert "1 reference (not followed)" in found.excerpt
    assert sent_ids(ctx) == [M.BIND_ID, M.ROOT_DSE_ID, M.PEOPLE_ID, M.SEARCH_ID, M.UNBIND_ID]


async def test_a_blocked_active_directory_gets_one_search_only() -> None:
    """Windows and Samba answer operationsError to every anonymous search by default."""
    text = b"00002020: Operation unavailable without authentication"
    stream = bind_ok() + root(active_directory=True, base=AD) + done(M.PEOPLE_ID, 1, text)
    summaries, ctx = await run(stream)
    assert summaries == []
    assert sent_ids(ctx) == [M.BIND_ID, M.ROOT_DSE_ID, M.PEOPLE_ID, M.UNBIND_ID]


async def test_never_more_than_three_names_are_read() -> None:
    """Samba ignores sizeLimit: the check stops reading on its own."""
    many = entries(M.PEOPLE_ID, *(b"CN=u%d,CN=Users," % i + AD for i in range(50)))
    stream = bind_ok() + root(active_directory=True, base=AD) + many + done(M.PEOPLE_ID)
    [summary], ctx = await run(stream)
    assert "listed at least 3 entries of category person" in summary
    assert ctx.session.stream.startswith(entry(M.PEOPLE_ID, b"CN=u3,CN=Users," + AD))


# -- hostile and broken answers ---------------------------------------------------------


@pytest.mark.parametrize(
    ("stream", "said"),
    [
        (b"HTTP/1.1 400 Bad Request\r\n\r\n", "not an LDAPMessage"),
        (b"\x30\x80" + bind_ok()[2:], "length octet 0x80"),  # indefinite length
        (b"\x30\xff", "length octet 0xff"),
        (b"\x30\x85\x01\x00\x00\x00\x00", "length octet 0x85"),
        (b"\x30\x83\x01\x00\x01", "a message of 65537 bytes"),
        (bind_ok()[:-3], "closed inside a message"),
        (result(0x61, 7, 0), "answer to message 7, expected 1"),
        (result(0x65, M.BIND_ID, 0), "answer 0x65 to the bind"),
        (msg(1, tlv(0x61, b"\x0a\x01")), "element longer than its container"),
        (msg(1, tlv(0x61, b"\x0a\x01\x00")), "LDAPResult without resultCode"),
        (msg(0, tlv(0x64, b"")), "unsolicited message 0x64"),
        (b"\x30\x09\x02\x05\x01\x00\x00\x00\x00\x42\x00", "integer out of range"),
        (bind_ok() + entry(M.ROOT_DSE_ID, b"cn=x", namingContexts=[BASE]), "named entry"),
    ],
)  # fmt: skip
async def test_unreadable_answers_are_no_result(stream: bytes, said: str) -> None:
    with pytest.raises(NoResult, match=said):
        await run(stream)


async def test_endless_references_are_cut_off() -> None:
    refs = b"".join(reference(M.SEARCH_ID) for _ in range(M.MAX_REFERENCES + 1))
    with pytest.raises(NoResult, match="more than 10 references"):
        await run(bind_ok() + root() + refs + done(M.SEARCH_ID))


async def test_the_total_read_is_capped() -> None:
    """Five references of 60 KB each: fewer than the reference cap, more than 256 KiB."""
    big = msg(M.ROOT_DSE_ID, tlv(0x73, M._octets(b"ldap://x/" + b"r" * 60000)))
    stream = bind_ok() + big * 5 + done(M.ROOT_DSE_ID)
    with pytest.raises(NoResult, match="more than 256 KiB"):
        await run(stream)


async def test_root_dse_references_are_cut_off() -> None:
    refs = b"".join(reference(M.ROOT_DSE_ID) for _ in range(M.MAX_REFERENCES + 1))
    with pytest.raises(NoResult, match="more than 10 references to the root DSE"):
        await run(bind_ok() + refs + done(M.ROOT_DSE_ID))


@pytest.mark.parametrize("head", [b"\x30\x00", b"\x30\x81\x00", b"\x30\x84\x00\x00\x00\x00"])
async def test_an_empty_message_is_unreadable(head: bytes) -> None:
    with pytest.raises(NoResult, match="an empty LDAPMessage"):
        await run(head)
    with pytest.raises(NoResult, match="an empty LDAPMessage"):
        await run(bind_ok() + root() + head)


def test_name_folding_is_linear() -> None:
    """A server chooses the names: a long run of spaces must not hold the event loop."""
    hostile = b"a" + b" " * 60000 + b"b"
    started = time.process_time()
    for _ in range(10):
        M._normal(hostile)
    assert time.process_time() - started < 1.0
    assert M._normal(hostile) == "a" + " " * 60000 + "b"


async def test_a_hostile_base_name_is_handled_quickly() -> None:
    base = b"a" + b" " * 60000 + b"b"
    stream = bind_ok() + root(base=base) + entries(M.SEARCH_ID, b"cn=x", b"cn=y")
    stream += done(M.SEARCH_ID)
    started = time.process_time()
    [summary], _ = await run(stream)
    assert time.process_time() - started < 2.0
    assert "listed 2 entries" in summary


def test_names_are_compared_without_case_or_spaces() -> None:
    assert M._normal(b"DC=Lab , dc=EXAMPLE") == M._normal(BASE)
    assert M._normal(b"ou=people," + BASE) != M._normal(BASE)


def test_text_from_the_server_is_cleaned() -> None:
    assert M._clean(b"bad\x00\x1b[31mtext\n") == "bad  [31mtext"
    assert len(M._clean(b"x" * 500)) == 120


# -- more than one naming context ---------------------------------------------------------

CLOSED, OPEN = b"cn=accesslog", b"dc=open,dc=example"


async def test_a_closed_first_context_does_not_hide_an_open_second() -> None:
    """A delta-syncrepl provider lists its closed cn=accesslog database first."""
    stream = bind_ok() + root(contexts=(CLOSED, OPEN)) + done(M.SEARCH_ID, 32)
    stream += entries(M.SEARCH_ID + 1, OPEN, b"ou=hosts," + OPEN) + done(M.SEARCH_ID + 1)
    [summary], ctx = await run(stream)
    assert "listed 2 entries under dc=open,dc=example, 1 of them below" in summary
    assert sent_ids(ctx) == [1, 2, 4, 5, 6]  # the unbind follows the last search
    excerpt = (await PLUGIN.run(FakeContext(stream)))[0].excerpt  # type: ignore[arg-type]
    assert "search cn=accesslog (objectClass=*) (subtree, sizeLimit 3" in excerpt
    assert "search dc=open,dc=example (objectClass=*) (subtree, sizeLimit 3" in excerpt


async def test_names_read_in_one_context_count_against_the_next() -> None:
    stream = bind_ok() + root(contexts=(CLOSED, OPEN)) + entries(M.SEARCH_ID, CLOSED)
    stream += done(M.SEARCH_ID) + entries(M.SEARCH_ID + 1, OPEN, b"ou=x," + OPEN)
    stream += done(M.SEARCH_ID + 1, 4)
    ctx = FakeContext(stream)
    [found] = await PLUGIN.run(ctx)  # type: ignore[arg-type]
    second = M.parse_message(ctx.session.sent[3][2:])
    assert b"\x02\x01\x02" in second.content  # sizeLimit 2: one name already read
    assert "sizeLimit 2" in found.excerpt and "2 entries" in found.summary


async def test_every_context_closed_is_no_finding() -> None:
    stream = bind_ok() + root(contexts=(CLOSED, OPEN)) + done(M.SEARCH_ID, 32)
    stream += done(M.SEARCH_ID + 1, 50)
    summaries, ctx = await run(stream)
    assert summaries == [] and sent_ids(ctx) == [1, 2, 4, 5, 6]


async def test_a_context_it_could_not_judge_is_no_result() -> None:
    stream = bind_ok() + root(contexts=(CLOSED, OPEN)) + done(M.SEARCH_ID, 51)
    stream += done(M.SEARCH_ID + 1, 32)
    with pytest.raises(NoResult, match="did not finish: resultCode 51 busy"):
        await run(stream)


async def test_contexts_beyond_the_cap_are_a_coverage_gap() -> None:
    contexts = tuple(b"dc=c%d" % i for i in range(6))
    stream = bind_ok() + root(contexts=contexts)
    stream += b"".join(done(M.SEARCH_ID + i, 32) for i in range(M.MAX_CONTEXTS))
    with pytest.raises(NoResult, match="2 naming contexts not searched"):
        await run(stream)


async def test_the_name_budget_holds_across_contexts() -> None:
    contexts = (b"dc=a", b"dc=b", b"dc=c", b"dc=d")
    stream = bind_ok() + root(contexts=contexts)
    stream += b"".join(entries(M.SEARCH_ID + i, c) + done(M.SEARCH_ID + i)
                       for i, c in enumerate(contexts[:3]))  # fmt: skip
    with pytest.raises(NoResult, match="stopped reading the search of dc=c after 1 entry"):
        await run(stream)
    ctx = FakeContext(stream)
    with pytest.raises(NoResult):
        await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert sent_ids(ctx) == [1, 2, 4, 5, 6, 7]  # three searches of 3, 2 and 1 names


async def test_a_default_naming_context_comes_first() -> None:
    """389 Directory Server names its first suffix the default; the others still count."""
    attributes = {"defaultNamingContext": [OPEN], "namingContexts": [CLOSED, OPEN]}
    stream = bind_ok() + entry(M.ROOT_DSE_ID, b"", **attributes) + done(M.ROOT_DSE_ID)
    stream += done(M.SEARCH_ID, 50) + entries(M.SEARCH_ID + 1, CLOSED, b"cn=1," + CLOSED)
    stream += done(M.SEARCH_ID + 1)
    [summary], ctx = await run(stream)
    assert "under cn=accesslog, 1 of them below" in summary
    assert OPEN in ctx.session.sent[2] and CLOSED in ctx.session.sent[3]
    assert sent_ids(ctx) == [1, 2, 4, 5, 6]  # the default once, not twice


async def test_on_active_directory_the_default_is_the_only_base() -> None:
    stream = bind_ok() + root(active_directory=True, base=AD) + done(M.PEOPLE_ID)
    stream += done(M.SEARCH_ID, 32)
    summaries, ctx = await run(stream)
    assert summaries == [] and sent_ids(ctx) == [1, 2, 3, 4, 5]


async def test_a_search_cut_off_by_the_name_budget_is_a_gap() -> None:
    """Two contexts showing only their base leave one name for the third: its base."""
    contexts = (b"dc=a", b"dc=b", b"dc=c")
    stream = bind_ok() + root(contexts=contexts)
    stream += entries(M.SEARCH_ID, b"dc=a") + done(M.SEARCH_ID)
    stream += entries(M.SEARCH_ID + 1, b"dc=b") + done(M.SEARCH_ID + 1)
    stream += entries(M.SEARCH_ID + 2, b"dc=c", b"ou=x,dc=c") + done(M.SEARCH_ID + 2, 4)
    with pytest.raises(NoResult, match="stopped reading the search of dc=c after 1 entry"):
        await run(stream)


@pytest.mark.parametrize("code", sorted(M.UNFINISHED))
async def test_a_root_dse_that_did_not_finish_is_no_result(code: int) -> None:
    with pytest.raises(NoResult, match="the root DSE search did not finish"):
        await run(bind_ok() + done(M.ROOT_DSE_ID, code))


async def test_a_reset_after_readable_names_keeps_them() -> None:
    ctx = FakeContext(bind_ok() + root() + entries(M.SEARCH_ID, BASE, b"ou=x," + BASE))
    ctx.session.reset = True
    [found] = await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert "listed at least 2 entries" in found.summary
    assert "the server reset the connection (ConnectionResetError)" in found.excerpt
    ctx = FakeContext(bind_ok() + root() + entries(M.SEARCH_ID, BASE))
    ctx.session.reset = True
    with pytest.raises(NoResult, match="reset the connection"):
        await PLUGIN.run(ctx)  # type: ignore[arg-type]


async def test_too_many_references_after_readable_names_keep_the_finding() -> None:
    refs = b"".join(reference(M.SEARCH_ID) for _ in range(M.MAX_REFERENCES + 1))
    stream = bind_ok() + root() + entries(M.SEARCH_ID, BASE, b"ou=x," + BASE) + refs
    [summary], _ = await run(stream)
    assert "listed at least 2 entries under dc=lab,dc=example, 1 of them below" in summary


async def test_a_broken_message_after_readable_names_keeps_the_finding() -> None:
    third = entry(M.SEARCH_ID, b"ou=y," + BASE)
    stream = bind_ok() + root() + entries(M.SEARCH_ID, BASE, b"ou=x," + BASE) + third[:5]
    [found] = await PLUGIN.run(FakeContext(stream))  # type: ignore[arg-type]
    assert "listed at least 2 entries" in found.summary
    assert "sent an unreadable answer (closed inside a message)" in found.excerpt
    # Before any name below the base it still cannot tell.
    with pytest.raises(NoResult, match="closed inside a message"):
        await run(bind_ok() + root() + entries(M.SEARCH_ID, BASE) + third[:5])


async def test_a_broken_message_after_listed_people_keeps_the_high_finding() -> None:
    second = entry(M.PEOPLE_ID, PEOPLE_NAMES[1])
    stream = bind_ok() + root(active_directory=True, base=AD)
    stream += entries(M.PEOPLE_ID, PEOPLE_NAMES[0]) + second[:6]
    [found] = await PLUGIN.run(FakeContext(stream))  # type: ignore[arg-type]
    assert found.cvss_v31 == M.ACTIVE_DIRECTORY and "listed at least 1 entry" in found.summary


@pytest.mark.parametrize("bind_code", [1, 48, 49, 50, 53])
async def test_a_close_inside_the_root_dse_answer_is_no_result(bind_code: int) -> None:
    """After a refused bind, only a close before any answer means "closed"."""
    started = entry(M.ROOT_DSE_ID, b"", namingContexts=[BASE])
    with pytest.raises(NoResult, match="during the root DSE search"):
        await run(bind_ok(bind_code) + started)
    with pytest.raises(NoResult, match="during the root DSE search"):
        await run(bind_ok(bind_code) + reference(M.ROOT_DSE_ID))
    assert (await run(bind_ok(bind_code)))[0] == []
