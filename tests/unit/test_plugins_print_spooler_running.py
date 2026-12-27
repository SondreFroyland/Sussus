"""print-spooler-running: the fixed requests, the NDR reader and hostile answers.

The live transcripts (Samba's samba-dcerpcd in a scratch namespace) and the
synthetic Windows-shaped one are replayed by test_plugin_recordings.py. Here
the requests are checked against the bytes impacket sends and Samba
accepted, and every step of the exchange is fed answers a broken or hostile
endpoint mapper could send.
"""

from __future__ import annotations

import base64
import json
import struct
import sys
import uuid
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from sussus.discovery.models import Service
from sussus.findings.models import Confidence
from sussus.plugins.api import NoResult, Plugin
from sussus.plugins.replay import ReplayContext
from tests.helpers import builtin_plugins

ROOT = Path(__file__).parents[2]
FIXTURES = ROOT / "tests/fixtures/plugins/print-spooler-running"
PLUGIN: Plugin = builtin_plugins("print_spooler_running.py")["print-spooler-running"]
M: ModuleType = sys.modules[type(PLUGIN).__module__]
ADDRESS = "10.99.0.2"
NULL = bytes(20)
OPEN_HANDLE = struct.pack("<I", 0) + uuid.UUID("5bd5a2d0-1c63-4b1f-9d6a-0a5b5b6d0e11").bytes_le


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def live(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return data


# -- building answers ------------------------------------------------------------------


def pdu(ptype: int, call_id: int, body: bytes, *, flags: int = 3, drep: bytes = M.DREP) -> bytes:
    return struct.pack("<BBBB4sHHI", 5, 0, ptype, flags, drep, 16 + len(body), 0, call_id) + body


def response(call_id: int, stub: bytes, *, flags: int = 3) -> bytes:
    return pdu(M.PTYPE_RESPONSE, call_id, struct.pack("<IHBB", len(stub), 0, 0, 0) + stub,
               flags=flags)  # fmt: skip


def fault(call_id: int, status: int) -> bytes:
    return pdu(M.PTYPE_FAULT, call_id, struct.pack("<IHBBI", 0, 0, 0, 0, status) + bytes(4))


def bind_ack(*, result: int = 0, reason: int = 0, syntax: bytes | None = None) -> bytes:
    sec = b"135\x00"
    body = struct.pack("<HHIH", 4280, 4280, 0x1234, len(sec)) + sec
    body += bytes((-(16 + len(body))) % 4)
    accepted = M.NDR + struct.pack("<HH", 2, 0)
    body += struct.pack("<BBH", 1, 0, 0) + struct.pack("<HH", result, reason)
    body += accepted if syntax is None else syntax
    return pdu(M.PTYPE_BIND_ACK, 1, body)


def floor(lhs: bytes, rhs: bytes) -> bytes:
    return struct.pack("<H", len(lhs)) + lhs + struct.pack("<H", len(rhs)) + rhs


def tower(interface: bytes, transport: str, endpoint: str = "", *, major: int = 1) -> bytes:
    floors = [
        floor(b"\x0d" + interface + struct.pack("<H", major), b"\x00\x00"),
        floor(b"\x0d" + M.NDR + b"\x02\x00", b"\x00\x00"),
    ]
    if transport == "tcp":
        floors += [floor(b"\x0b", b"\x00\x00"), floor(b"\x07", struct.pack(">H", int(endpoint))),
                   floor(b"\x09", bytes([10, 99, 0, 2]))]  # fmt: skip
    elif transport in ("np", "np10"):  # np10: the legacy SMB pipe id ([MS-RPCE] 2.1.1.2)
        pipe = b"\x0f" if transport == "np" else b"\x10"
        floors += [floor(b"\x0b", b"\x00\x00"), floor(pipe, endpoint.encode() + b"\x00"),
                   floor(b"\x11", b"\x00")]  # fmt: skip
    elif transport == "http":
        floors += [floor(b"\x0b", b"\x00\x00"), floor(b"\x1f", struct.pack(">H", int(endpoint))),
                   floor(b"\x09", bytes([10, 99, 0, 2]))]  # fmt: skip
    elif transport == "udp":
        floors += [floor(b"\x0a", b"\x00\x00"), floor(b"\x08", struct.pack(">H", int(endpoint))),
                   floor(b"\x09", bytes([10, 99, 0, 2]))]  # fmt: skip
    else:
        floors += [floor(b"\x0c", b"\x00\x00"), floor(b"\x10", endpoint.encode() + b"\x00")]
    return struct.pack("<H", len(floors)) + b"".join(floors)


def lookup_stub(
    towers: list[bytes | None],
    *,
    status: int = 0,
    handle: bytes = NULL,
    annotation: bytes = b"\x00",
    referents: list[int] | None = None,
) -> bytes:
    """ept_lookup's out-parameters, NDR as Samba and Windows write them."""
    ids = referents or [0 if t is None else 2 + i for i, t in enumerate(towers)]
    out = bytearray(handle + struct.pack("<I", len(towers)))
    out += struct.pack("<III", 500, 0, len(towers))
    for ref in ids:
        out += bytes((-len(out)) % 4)
        out += bytes(16) + struct.pack("<III", ref, 0, len(annotation)) + annotation
    seen: set[int] = set()
    for ref, octets in zip(ids, towers, strict=True):
        if ref == 0 or ref in seen or octets is None:
            continue
        seen.add(ref)
        out += bytes((-len(out)) % 4)
        out += struct.pack("<II", len(octets), len(octets)) + octets
    out += bytes((-len(out)) % 4) + struct.pack("<I", status)
    return bytes(out)


MISS = lookup_stub([], status=M.EPT_S_NOT_REGISTERED)


def reads(message: bytes) -> list[dict[str, Any]]:
    """How the plugin reads one PDU: the 16-byte header, then the rest if the header is sane."""
    steps: list[dict[str, Any]] = [{"op": "read_exactly", "max": 16, "data": b64(message[:16])}]
    if len(message) < 16:
        return steps
    frag, auth = struct.unpack_from("<HH", message, 8)
    sane = message[0] == 5 and message[1] == 0 and message[4] & 0xF0 == 0x10
    if sane and 16 < frag <= M.FRAG_SIZE and not auth:
        steps.append({"op": "read_exactly", "max": frag - 16, "data": b64(message[16:])})
    return steps


def send(data: bytes) -> dict[str, Any]:
    return {"op": "send", "data": b64(data)}


def ctx_with(steps: list[dict[str, Any]]) -> ReplayContext:
    return ReplayContext(
        {
            "format": 1,
            "plugin": "print-spooler-running",
            "address": ADDRESS,
            "hostname": None,
            "service": {"port": 135, "proto": "tcp", "state": "open", "name": "msrpc"},
            "events": [{"type": "tcp", "steps": steps}],
        }
    )


def exchange(*pairs: tuple[bytes, bytes | list[bytes]]) -> list[dict[str, Any]]:
    """Steps for (request, answer PDU or PDUs) pairs, starting with the accepted bind."""
    steps = [send(M.bind_request()), *reads(bind_ack())]
    for sent, answers in pairs:
        steps.append(send(sent))
        for answer in [answers] if isinstance(answers, bytes) else answers:
            steps += reads(answer)
    return steps


def rprn(call_id: int = 2, handle: bytes = NULL) -> bytes:
    sent: bytes = M.lookup_request(call_id, M.MS_RPRN, handle)
    return sent


def par(call_id: int = 3, handle: bytes = NULL) -> bytes:
    sent: bytes = M.lookup_request(call_id, M.MS_PAR, handle)
    return sent


async def run(steps: list[dict[str, Any]]) -> list[Any]:
    ctx = ctx_with(steps)
    observations = await PLUGIN.run(ctx)
    ctx.finish()
    return list(observations)


async def no_result(steps: list[dict[str, Any]]) -> str:
    ctx = ctx_with(steps)
    with pytest.raises(NoResult) as raised:
        await PLUGIN.run(ctx)
    ctx.finish()
    return raised.value.detail


# -- the requests ----------------------------------------------------------------------


def test_uuids_are_the_wire_form_of_the_specified_ones() -> None:
    assert uuid.UUID("e1af8308-5d1f-11c9-91a4-08002b14a0fa").bytes_le == M.EPMAPPER
    assert uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860").bytes_le == M.NDR
    for interface in M.INTERFACES:
        assert uuid.UUID(interface.uuid).bytes_le == interface.wire
    assert [i.name for i in M.INTERFACES] == ["MS-RPRN", "MS-PAR"]


def test_bind_is_the_one_impacket_sends() -> None:
    # impacket 0.13.1 DCERPC_v5.bind() to MSRPC_UUID_PORTMAP over ncacn_ip_tcp, captured.
    assert M.bind_request().hex() == (
        "05000b031000000048000000010000"
        "00b810b81000000000010000000000"
        "01000883afe11f5dc91191a408002b"
        "14a0fa03000000045d888aeb1cc911"
        "9fe808002b10486002000000"
    )


def test_lookup_request_layout() -> None:
    # Accepted by Samba 4.19.5. impacket's hept_lookup sends the same bytes except a
    # random referent id and call id 1 (it also loses the version, sending 0.0 as here).
    assert rprn().hex() == (
        "050000031000000054000000020000003c00000000000200"  # request, call 2, opnum 2
        "01000000" "00000000" "01000000"  # MATCH_BY_IF, object NULL, Ifid referent 1
        "785634123412cdabef000123456789ab" "0000" "0000"  # MS-RPRN, version 0.0
        "01000000"  # RPC_C_VERS_ALL
        + "00" * 20  # entry_handle: NULL
        + "f4010000"  # max_ents 500
    )  # fmt: skip
    assert par()[36:52] == M.MS_PAR


def test_handle_free_request_layout() -> None:
    assert M.handle_free_request(9, OPEN_HANDLE) == (
        bytes.fromhex("05000003100000002c000000090000001400000000000400") + OPEN_HANDLE
    )


def test_applies_to_the_endpoint_mapper_once_per_host() -> None:
    assert PLUGIN.meta.per_host
    assert PLUGIN.applies(Service(port=135, proto="tcp", state="open", name="msrpc"))
    assert not PLUGIN.applies(Service(port=445, proto="tcp", state="open", name="microsoft-ds"))
    # Nmap names Windows' dynamic RPC ports msrpc too; they are not the endpoint mapper.
    assert not PLUGIN.applies(Service(port=49664, proto="tcp", state="open", name="msrpc"))


# -- reading Samba's answers -------------------------------------------------------------


def test_samba_answer_is_read_exactly() -> None:
    steps = live("10.99.0.2_135.json")["events"][0]["steps"]
    body = base64.b64decode(steps[5]["data"])
    reply = M.parse_lookup(body[8:])
    assert reply.handle == NULL
    assert reply.status == M.EPT_S_NOT_REGISTERED  # Samba's status with its last entries
    towers = [M.parse_tower(e.tower) for e in reply.entries]
    assert [(e.annotation, t.binding) for e, t in zip(reply.entries, towers, strict=True)] == [
        ("spoolss", "ncacn_np:[\\pipe\\spoolss]"),
        ("spoolss", "ncalrpc:[rpcd_spoolss]"),
    ]
    assert {(t.interface, t.major, t.minor) for t in towers} == {(M.MS_RPRN, 1, 0)}


def test_bindings_of_every_transport() -> None:
    def binding(octets: bytes) -> str:
        text: str = M.parse_tower(octets).binding
        return text

    assert binding(tower(M.MS_PAR, "tcp", "49675")) == "ncacn_ip_tcp:10.99.0.2[49675]"
    assert binding(tower(M.MS_RPRN, "np", "\\pipe\\spoolss")) == "ncacn_np:[\\pipe\\spoolss]"
    assert binding(tower(M.MS_RPRN, "lrpc", "LRPC-ed93")) == "ncalrpc:[LRPC-ed93]"
    assert binding(tower(M.MS_RPRN, "np10", "\\pipe\\spoolss")) == "ncacn_np:[\\pipe\\spoolss]"
    assert binding(tower(M.MS_RPRN, "http", "593")) == "ncacn_http:10.99.0.2[593]"
    assert binding(tower(M.MS_RPRN, "udp", "1234")) == "ncadg_ip_udp:10.99.0.2[1234]"
    odd = tower(M.MS_RPRN, "lrpc", "x").replace(b"\x01\x00\x0c", b"\x01\x00\x0e")
    assert binding(odd).startswith("unknown binding")
    # 0x0F (an SMB pipe) after the ncalrpc protocol floor is no binding we know.
    lrpc_pipe = tower(M.MS_RPRN, "lrpc", "x").replace(b"\x01\x00\x10", b"\x01\x00\x0f")
    assert binding(lrpc_pipe) == "unknown binding (protocol 0x0c, endpoint 0x0f)"


@pytest.mark.parametrize(
    "octets",
    [
        b"",
        struct.pack("<H", 0),
        struct.pack("<H", 1) + struct.pack("<H", 50),  # lhs longer than the tower
        struct.pack("<H", 1) + floor(b"\x09" + bytes(18), b""),  # first floor not an interface
    ],
)
def test_unreadable_towers(octets: bytes) -> None:
    with pytest.raises(M.Unreadable):
        M.parse_tower(octets)


def test_floor_limit() -> None:
    nine = struct.pack("<H", 9) + floor(b"", b"") * 9
    with pytest.raises(M.Unreadable, match="tower with 9 floors"):
        M.parse_tower(nine)
    eight = struct.pack("<H", 8) + floor(b"", b"") * 8
    with pytest.raises(M.Unreadable, match="first floor is not an interface"):
        M.parse_tower(eight)  # read to the end: the floor count was accepted


# -- outcomes ----------------------------------------------------------------------------


async def test_registered_with_a_remote_binding_is_confirmed() -> None:
    steps = exchange(
        (rprn(), response(2, lookup_stub([tower(M.MS_RPRN, "lrpc", "LRPC-1")]))),
        (par(), response(3, lookup_stub([tower(M.MS_PAR, "tcp", "49675")]))),
    )
    [obs] = await run(steps)
    assert obs.confidence is Confidence.CONFIRMED
    assert "MS-RPRN" in obs.summary and "MS-PAR" in obs.summary
    assert "ncacn_ip_tcp:10.99.0.2[49675]" in obs.summary
    assert "76F03F96-CDFD-44FC-A22C-64950A001209 v1.0 ncacn_ip_tcp" in obs.excerpt


async def test_only_local_bindings_are_probable() -> None:
    steps = exchange(
        (rprn(), response(2, lookup_stub([tower(M.MS_RPRN, "lrpc", "LRPC-1")]))),
        (par(), response(3, MISS)),
    )
    [obs] = await run(steps)
    assert obs.confidence is Confidence.PROBABLE
    assert "only local (ncalrpc) bindings" in obs.summary


async def test_neither_registered_is_no_finding() -> None:
    assert await run(exchange((rprn(), response(2, MISS)), (par(), response(3, MISS)))) == []


async def test_status_zero_with_a_null_handle_and_no_entries_is_absent() -> None:
    empty = lookup_stub([], status=0)
    assert await run(exchange((rprn(), response(2, empty)), (par(), response(3, empty)))) == []


async def test_entries_of_other_interfaces_are_not_trusted() -> None:
    netlogon = uuid.UUID("12345678-1234-ABCD-EF00-01234567CFFB").bytes_le
    foreign = lookup_stub([tower(netlogon, "np", "\\pipe\\netlogon")], status=0)
    assert await run(exchange((rprn(), response(2, foreign)), (par(), response(3, MISS)))) == []


async def test_http_binding_is_remote_and_udp_is_not() -> None:
    lrpc = tower(M.MS_RPRN, "lrpc", "LRPC-1")
    http = lookup_stub([tower(M.MS_PAR, "http", "593"), lrpc], status=0)
    [obs] = await run(exchange((rprn(), response(2, MISS)), (par(), response(3, http))))
    assert obs.confidence is Confidence.CONFIRMED and "only local" not in obs.summary
    udp = lookup_stub([tower(M.MS_PAR, "udp", "1234"), lrpc], status=0)
    [obs] = await run(exchange((rprn(), response(2, MISS)), (par(), response(3, udp))))
    assert obs.confidence is Confidence.PROBABLE


async def test_par_towers_in_the_rprn_lookup_are_not_rprn() -> None:
    stub = lookup_stub([tower(M.MS_PAR, "tcp", "49675")], status=0)
    assert await run(exchange((rprn(), response(2, stub)), (par(), response(3, MISS)))) == []


async def test_samba_style_status_with_entries_counts() -> None:
    stub = lookup_stub([tower(M.MS_RPRN, "np", "\\pipe\\spoolss")], status=M.EPT_S_NOT_REGISTERED)
    [obs] = await run(exchange((rprn(), response(2, stub)), (par(), response(3, MISS))))
    assert obs.confidence is Confidence.CONFIRMED


async def test_pages_are_followed_through_empty_ones() -> None:
    empty_page = lookup_stub([], status=0, handle=OPEN_HANDLE)
    last = lookup_stub([tower(M.MS_RPRN, "np", "\\pipe\\spoolss")], status=0)
    steps = exchange(
        (rprn(2), response(2, empty_page)),
        (rprn(3, OPEN_HANDLE), response(3, last)),
        (par(4), response(4, MISS)),
    )
    [obs] = await run(steps)
    assert "\\pipe\\spoolss" in obs.summary


async def test_a_match_on_an_earlier_page_survives_an_empty_last_page() -> None:
    first = lookup_stub([tower(M.MS_RPRN, "np", "\\pipe\\spoolss")], status=0, handle=OPEN_HANDLE)
    last = lookup_stub([], status=M.EPT_S_NOT_REGISTERED)
    steps = exchange(
        (rprn(2), response(2, first)),
        (rprn(3, OPEN_HANDLE), response(3, last)),
        (par(4), response(4, MISS)),
    )
    [obs] = await run(steps)
    assert "\\pipe\\spoolss" in obs.summary


async def test_a_map_that_never_ends_is_no_result_and_the_handle_is_freed() -> None:
    page = lookup_stub([], status=0, handle=OPEN_HANDLE)
    pairs = [(rprn(2, NULL), response(2, page))]
    pairs += [(rprn(n, OPEN_HANDLE), response(n, page)) for n in range(3, 2 + M.MAX_PAGES)]
    freed = 2 + M.MAX_PAGES
    pairs.append(
        (M.handle_free_request(freed, OPEN_HANDLE), response(freed, OPEN_HANDLE + bytes(4)))
    )
    detail = await no_result(exchange(*pairs))
    assert "did not end" in detail and "MS-RPRN" in detail


async def test_an_error_status_is_no_result_and_a_left_handle_is_freed() -> None:
    # Samba answers an option it does not know with 0x6D8 and a live handle.
    stub = lookup_stub([], status=0x6D8, handle=OPEN_HANDLE)
    steps = exchange(
        (rprn(2), response(2, stub)),
        (M.handle_free_request(3, OPEN_HANDLE), response(3, OPEN_HANDLE + bytes(4))),
    )
    assert await no_result(steps) == "ept_lookup for MS-RPRN answered status 0x000006d8"


async def test_a_free_that_gets_no_answer_does_not_change_the_result() -> None:
    page = lookup_stub([tower(M.MS_RPRN, "np", "\\pipe\\spoolss")], status=0x6D8,
                       handle=OPEN_HANDLE)  # fmt: skip
    steps = exchange((rprn(2), response(2, page)))
    steps += [send(M.handle_free_request(3, OPEN_HANDLE)), {"op": "read_exactly", "max": 16,
              "data": ""}]  # fmt: skip
    steps += [send(par(4)), *reads(response(4, MISS))]
    [obs] = await run(steps)
    assert "MS-RPRN" in obs.summary


async def test_a_late_answer_to_the_free_is_skipped() -> None:
    # The free's answer misses CLEANUP_WAIT and arrives before the next lookup's answer.
    page = lookup_stub([tower(M.MS_RPRN, "np", "\\pipe\\spoolss")], status=0x6D8,
                       handle=OPEN_HANDLE)  # fmt: skip
    steps = exchange((rprn(2), response(2, page)))
    steps += [send(M.handle_free_request(3, OPEN_HANDLE)), {"op": "read_exactly", "max": 16,
              "data": ""}]  # fmt: skip
    steps += [send(par(4)), *reads(response(3, OPEN_HANDLE + bytes(4))), *reads(response(4, MISS))]
    [obs] = await run(steps)
    assert "could not finish" not in obs.summary


async def test_a_failed_second_lookup_keeps_the_first_finding() -> None:
    found = response(2, lookup_stub([tower(M.MS_RPRN, "np", "\\pipe\\spoolss")], status=0))
    for answer, gap in (
        (fault(3, M.ACCESS_DENIED), "refused the anonymous lookup"),
        (response(3, MISS[:30]), "unreadable endpoint mapper answer: ept_lookup answer ends early"),
    ):
        [obs] = await run(exchange((rprn(), found), (par(), answer)))
        assert "\\pipe\\spoolss" in obs.summary
        assert "The other lookup could not finish" in obs.summary and gap in obs.summary
    steps = exchange((rprn(), found))
    steps += [send(par()), {"op": "read_exactly", "max": 16, "error": "ConnectionResetError"}]
    [obs] = await run(steps)
    assert "ConnectionResetError during the lookup for MS-PAR" in obs.summary


async def test_a_failed_first_lookup_is_a_gap_and_stops() -> None:
    # Nothing more is asked on an association that just failed.
    assert "refused" in await no_result(exchange((rprn(), fault(2, M.ACCESS_DENIED))))


async def test_header_only_pdus_are_refusals_not_crashes() -> None:
    shutdown = struct.pack("<BBBB4sHHI", 5, 0, 17, 3, M.DREP, 16, 0, 0)
    detail = await no_result([send(M.bind_request()), *reads(shutdown)])
    assert (
        detail == "the endpoint mapper did not accept the bind: PDU type 17 in answer to the bind"
    )
    assert "PDU type 17" in await no_result(exchange((rprn(), shutdown)))


async def test_fragments_are_reassembled_at_any_boundary() -> None:
    stub = lookup_stub([tower(M.MS_RPRN, "np", "\\pipe\\spoolss"),
                        tower(M.MS_RPRN, "lrpc", "LRPC-2")], status=0)  # fmt: skip
    first, second = response(2, stub[:37], flags=1), response(2, stub[37:], flags=2)
    [obs] = await run(exchange((rprn(), [first, second]), (par(), response(3, MISS))))
    assert "ncalrpc:[LRPC-2]" in obs.summary


async def test_full_pointer_aliases_and_null_towers() -> None:
    octets = tower(M.MS_RPRN, "np", "\\pipe\\spoolss")
    stub = lookup_stub([octets, octets, None], referents=[2, 2, 0], status=0)
    [obs] = await run(exchange((rprn(), response(2, stub)), (par(), response(3, MISS))))
    assert obs.excerpt.count("\\pipe\\spoolss") == 2


async def test_a_bad_tower_among_good_ones_is_skipped() -> None:
    stub = lookup_stub([b"\x00\x00", tower(M.MS_RPRN, "np", "\\pipe\\spoolss")], status=0)
    [obs] = await run(exchange((rprn(), response(2, stub)), (par(), response(3, MISS))))
    assert "\\pipe\\spoolss" in obs.summary


# -- refusals and broken answers ---------------------------------------------------------


async def test_restrict_remote_clients_fault_is_a_gap() -> None:
    steps = exchange((rprn(), fault(2, M.ACCESS_DENIED)))
    assert "refused the anonymous lookup" in await no_result(steps)


async def test_other_fault_is_a_gap() -> None:
    detail = await no_result(exchange((rprn(), fault(2, 0x1C010003))))
    assert detail == "the endpoint mapper answered the lookup with fault 0x1c010003"


async def test_bind_nak_is_a_gap() -> None:
    nak = pdu(M.PTYPE_BIND_NAK, 1, struct.pack("<HBBB", 4, 1, 5, 0) + bytes(3))
    steps = [send(M.bind_request()), *reads(nak)]
    detail = await no_result(steps)
    assert detail == "the endpoint mapper did not accept the bind: bind_nak (reason 4)"


async def test_bind_ack_for_another_call_is_a_gap() -> None:
    ack = bind_ack()
    other = ack[:12] + struct.pack("<I", 7) + ack[16:]
    detail = await no_result([send(M.bind_request()), *reads(other)])
    assert detail.endswith("PDU type 12 in answer to the bind")


async def test_rejected_context_is_a_gap() -> None:
    steps = [send(M.bind_request()), *reads(bind_ack(result=2, reason=1, syntax=bytes(20)))]
    assert "context rejected (result 2, reason 1)" in await no_result(steps)


async def test_ack_of_a_syntax_not_offered_is_unreadable() -> None:
    steps = [send(M.bind_request()), *reads(bind_ack(syntax=bytes(20)))]
    assert "not offered" in await no_result(steps)


async def test_silence_after_the_bind_is_a_gap() -> None:
    steps = [send(M.bind_request()), {"op": "read_exactly", "max": 16, "data": ""}]
    assert await no_result(steps) == (
        "the endpoint mapper did not accept the bind: no answer to the bind"
    )


async def test_close_during_the_lookup_is_a_gap() -> None:
    steps = exchange()
    steps += [send(rprn()), {"op": "read_exactly", "max": 16, "data": ""}]
    assert "closed the connection" in await no_result(steps)


@pytest.mark.parametrize(
    ("answer", "detail"),
    [
        (pdu(M.PTYPE_RESPONSE, 2, bytes(40), drep=b"\x00\x00\x00\x00"), "big-endian"),
        (struct.pack("<BBBB4sHHI", 5, 0, 2, 3, M.DREP, 9000, 0, 2), "fragment length 9000"),
        (struct.pack("<BBBB4sHHI", 5, 0, 2, 3, M.DREP, 60, 16, 2), "authentication verifier"),
        (struct.pack("<BBBB4sHHI", 4, 0, 2, 3, M.DREP, 60, 0, 2), "not DCE/RPC 5.0"),
        (response(9, MISS), "call 9 in answer to 2"),
        (pdu(M.PTYPE_RESPONSE, 2, bytes(4)), "short response"),
        (response(2, MISS[:30]), "ends early"),
        (response(2, NULL + struct.pack("<IIIII", 0, 500, 0, 5, 0)), "entries array 500/0/5"),
        (response(2, NULL + struct.pack("<IIIII", 1, 1, 1, 1, 0)), "entries array 1/1/1"),
        (response(2, NULL + struct.pack("<IIIII", 2, 1, 0, 2, 0)), "entries array 1/0/2"),
        (response(2, NULL + struct.pack("<IIII", 1, 500, 0, 1) + bytes(16)
                  + struct.pack("<III", 0, 1, 1) + b"\x00"), "annotation 1/1"),
        (response(2, NULL + struct.pack("<IIII", 1, 500, 0, 1) + bytes(16)
                  + struct.pack("<III", 2, 0, 1) + b"\x00" + bytes(3)
                  + struct.pack("<II", 10, 9) + bytes(12)), "tower of 9 octets in 10"),
        (struct.pack("<BBBB4sHHI", 5, 0, 2, 3, M.DREP, 8, 0, 2), "fragment length 8"),
        (fault(9, M.ACCESS_DENIED), "PDU type 3, call 9 in answer to 2"),
        (response(2, lookup_stub([tower(M.MS_RPRN, "np", "x")], annotation=b"a" * 65)),
         "annotation 0/65"),
    ],
    ids=["drep", "frag", "auth", "version", "call", "short", "truncated", "array", "offset",
         "max-count", "annotation-offset", "tower-size", "frag-8", "fault-other-call",
         "annotation"],
)  # fmt: skip
async def test_broken_answers_are_unreadable(answer: bytes, detail: str) -> None:
    text = await no_result(exchange((rprn(), answer)))
    assert text.startswith("unreadable endpoint mapper answer: ")
    assert detail in text


async def test_an_oversized_tower_is_unreadable() -> None:
    stub = lookup_stub([bytes(2001)], status=0)
    assert "tower of 2001 octets" in await no_result(exchange((rprn(), response(2, stub))))


async def test_a_response_larger_than_the_cap_is_unreadable() -> None:
    chunk = response(2, bytes(4000), flags=1)
    answers = [chunk] * (M.MAX_STUB // 4000 + 1)
    assert "larger than the check reads" in await no_result(exchange((rprn(), answers)))


async def test_summary_lists_a_bounded_number_of_bindings() -> None:
    many: list[bytes | None] = [tower(M.MS_PAR, "tcp", str(49000 + n)) for n in range(30)]
    steps = exchange(
        (rprn(), response(2, MISS)), (par(), [response(3, lookup_stub(many, status=0))])
    )
    [obs] = await run(steps)
    assert "and 18 more" in obs.summary
    assert obs.excerpt.count("\n") == M.MAX_BINDINGS - 1
