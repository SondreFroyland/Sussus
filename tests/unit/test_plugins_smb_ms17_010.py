"""smb-ms17-010: the fixed packets, the one login it may make, and hostile answers.

The live transcripts (Samba in a scratch namespace) and the synthetic positive
are replayed by test_plugin_recordings.py; here the requests are checked
against [MS-CIFS] and the bytes Nmap's smb-vuln-ms17-010 sends, and every
step of the exchange is fed answers a hostile or broken server could send.
"""

from __future__ import annotations

import base64
import json
import struct
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from sussus.findings.models import Confidence
from sussus.plugins.api import NoResult, Plugin
from sussus.plugins.replay import ReplayContext
from tests.helpers import builtin_plugins

ROOT = Path(__file__).parents[2]
PLUGIN: Plugin = builtin_plugins("smb_ms17_010.py")["smb-ms17-010"]
M: ModuleType = sys.modules[type(PLUGIN).__module__]
LIVE = json.loads(
    (ROOT / "tests/fixtures/plugins/smb-ms17-010/10.99.0.2_445.json").read_text(encoding="utf-8")
)
ADDRESS = "10.99.0.2"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text)


def live_steps() -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = LIVE["events"][0]["steps"]
    return [dict(step) for step in steps]


def ctx_with(steps: list[dict[str, Any]]) -> ReplayContext:
    return ReplayContext(
        {
            "format": 1,
            "plugin": "smb-ms17-010",
            "address": ADDRESS,
            "hostname": None,
            "service": {"port": 445, "proto": "tcp", "state": "open", "name": "microsoft-ds"},
            "events": [{"type": "tcp", "steps": steps}],
        }
    )


def reply_steps(message: bytes) -> list[dict[str, Any]]:
    """How the plugin reads one framed reply: the 4-byte prefix, then the body."""
    steps: list[dict[str, Any]] = [{"op": "read_exactly", "max": 4, "data": b64(message[:4])}]
    if len(message) >= 4 and message[0] == 0:
        size = int.from_bytes(message[1:4], "big")
        if 4 <= size <= M.MAX_REPLY:
            steps.append({"op": "read_exactly", "max": size, "data": b64(message[4:])})
    return steps


def smb_reply(
    command: int, status: int = 0, *, words: bytes = b"", tid: int = 0, uid: int = 0
) -> bytes:
    header = struct.pack(
        "<4sBIBHH8sHHHHH", b"\xffSMB", command, status, 0x88, 0x4001, 0, b"\x00" * 8, 0, tid,
        M.PID, uid, 0,
    )  # fmt: skip
    smb = header + bytes([len(words) // 2]) + words + b"\x00\x00"
    return b"\x00" + len(smb).to_bytes(3, "big") + smb


def with_reply(index: int, message: bytes, *, keep: int | None = None) -> list[dict[str, Any]]:
    """The live exchange up to the send before reply ``index`` (0-based among replies),
    that reply replaced by ``message``, then the live steps from ``keep`` on (if given)."""
    steps = live_steps()
    out: list[dict[str, Any]] = []
    replies = 0
    position = 0
    while position < len(steps):
        step = steps[position]
        if step["op"] == "read_exactly" and step["max"] == 4:
            if replies == index:
                out += reply_steps(message)
                position += 2  # the live prefix and body
                if keep is not None:
                    out += steps[keep:]
                return out
            replies += 1
        out.append(step)
        position += 1
    raise AssertionError("no such reply")


# --- the requests -------------------------------------------------------------


def live_ids() -> tuple[int, int, int]:
    """(session key, uid, tid) the live server handed out."""
    bodies = [
        unb64(st["data"]) for st in live_steps() if st["op"] == "read_exactly" and st["max"] > 4
    ]
    key = M.parse_negotiate(bodies[0])
    session = M.parse_header(bodies[1], M.CMD_SESSION_SETUP)
    tree = M.parse_header(bodies[2], M.CMD_TREE_CONNECT)
    assert key is not None and session is not None and tree is not None
    return key, session[2], tree[1]


KEY, UID, TID = live_ids()


def test_requests_are_the_recorded_live_ones() -> None:
    sent = [unb64(s["data"]) for s in live_steps() if s["op"] == "send"]
    assert sent == [
        M.negotiate_request(),
        M.session_setup_request(KEY),
        M.tree_connect_request(ADDRESS, UID),
        M.peek_request(TID, UID),
        M.tree_disconnect_request(TID, UID),
        M.logoff_request(UID),
    ]


def test_peek_is_byte_for_byte_nmaps_transaction() -> None:
    # smb-vuln-ms17-010.nse packs these big-endian (">I2 ..."), so 0x4a00 is the
    # little-endian 74 on the wire; the SMB header fields differ and are skipped.
    peek = M.peek_request(tid=0x0800, uid=0x0801)
    assert len(peek) == 4 + 74 and peek[:4] == b"\x00\x00\x00\x4a"
    assert peek[8] == 0x25 and peek[36] == 16  # SMB_COM_TRANSACTION, word count 16
    nmap_words = struct.pack(
        ">HHHHBBHIHHHHHBBHHH",
        0x0, 0x0, 0xFFFF, 0xFFFF, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x4A00, 0x0, 0x4A00, 0x02, 0x0,
        0x2300, 0x0, 0x0700,
    )  # fmt: skip
    assert peek[37:] == nmap_words + b"\\PIPE\\\x00"


def test_the_only_login_is_anonymous() -> None:
    request = M.session_setup_request(0x12345678)
    smb = request[4:]
    assert smb[4] == 0x73 and smb[32] == 13  # SESSION_SETUP_ANDX, NT LM 0.12 without ext. sec.
    session_key, oem_len, unicode_len = struct.unpack_from("<IHH", smb, 33 + 10)
    assert (session_key, oem_len, unicode_len) == (0x12345678, 0, 0)
    flags2 = struct.unpack_from("<H", smb, 10)[0]
    assert flags2 & 0x0800 == 0 and flags2 & 0x8000 == 0  # no extended security, no Unicode
    byte_count = struct.unpack_from("<H", smb, 33 + 26)[0]
    data = smb[33 + 28 :]
    assert len(data) == byte_count
    # Empty account name and domain, then NativeOS and NativeLanMan.
    assert data == b"\x00\x00Sussus\x00Sussus\x00"
    assert b"guest" not in request.lower()


def test_tree_connect_names_only_ipc() -> None:
    request = M.tree_connect_request("192.0.2.7", uid=5)
    assert request.endswith(b"\x00\\\\192.0.2.7\\IPC$\x00?????\x00")


# --- the verdicts -------------------------------------------------------------


async def test_insufficient_resources_is_a_finding() -> None:
    steps = live_steps()
    for step in steps:
        if step["op"] == "read_exactly" and step["max"] > 4:
            body = bytearray(unb64(step["data"]))
            if body[4] == M.CMD_TRANSACTION:
                struct.pack_into("<I", body, 5, M.STATUS_INSUFF_SERVER_RESOURCES)
                step["data"] = b64(bytes(body))
    ctx = ctx_with(steps)
    [obs] = await PLUGIN.run(ctx)
    ctx.finish()
    assert obs.confidence is Confidence.CONFIRMED
    assert "0xC0000205" in obs.summary and "anonymous (null) session" in obs.summary
    assert obs.excerpt.startswith("SMB_COM_TRANSACTION reply: ff 53 4d 42 25 05 02 00 c0")


@pytest.mark.parametrize("status", [M.STATUS_INVALID_HANDLE, M.STATUS_ACCESS_DENIED])
async def test_patched_answers_are_no_finding(status: int) -> None:
    trans = smb_reply(M.CMD_TRANSACTION, status, tid=TID, uid=UID)
    ctx = ctx_with(with_reply(3, trans, keep=12))
    assert await PLUGIN.run(ctx) == []
    ctx.finish()


async def test_guest_mapping_is_named() -> None:
    steps = live_steps()
    for step in steps:
        if step["op"] == "read_exactly" and step["max"] > 4:
            body = bytearray(unb64(step["data"]))
            if body[4] == M.CMD_SESSION_SETUP:
                struct.pack_into("<H", body, 33 + 4, M.SESSION_ACTION_GUEST)
            if body[4] == M.CMD_TRANSACTION:
                struct.pack_into("<I", body, 5, M.STATUS_INSUFF_SERVER_RESOURCES)
            step["data"] = b64(bytes(body))
    [obs] = await PLUGIN.run(ctx_with(steps))
    assert "Guest session" in obs.summary


@pytest.mark.parametrize(
    "reply",
    [
        b"",  # closed
        smb_reply(M.CMD_NEGOTIATE, words=b"\xff\xff"),  # no dialect chosen
        b"\x00\x00\x00\x48\xfeSMB" + b"\x00" * 0x44,  # SMB2
    ],
)
async def test_no_smbv1_means_no_finding_and_nothing_more_sent(reply: bytes) -> None:
    ctx = ctx_with([{"op": "send", "data": b64(M.negotiate_request())}, *reply_steps(reply)])
    assert await PLUGIN.run(ctx) == []
    ctx.finish()  # nothing after the negotiate


# Silence, cut-off answers and more of these over a socket: test_smb_ms17_010_answers.py.
@pytest.mark.parametrize(
    "reply",
    [
        smb_reply(M.CMD_NEGOTIATE, 0xC0000022, words=b"\x00" * 34),
        smb_reply(M.CMD_NEGOTIATE, words=b"\x01\x00" + b"\x00" * 32),  # not our dialect
        smb_reply(M.CMD_SESSION_SETUP, words=b"\x00" * 34),  # wrong command
        smb_reply(M.CMD_SESSION_SETUP, words=b"\xff\xff"),  # a refusal of something else
        b"\x00\xff\xff\xff",  # beyond the cap
        b"\x85\x00\x00\x00",  # NetBIOS keep-alive, not a message
    ],
)
async def test_an_unreadable_negotiate_reply_is_no_result_and_nothing_more_sent(
    reply: bytes,
) -> None:
    ctx = ctx_with([{"op": "send", "data": b64(M.negotiate_request())}, *reply_steps(reply)])
    with pytest.raises(NoResult, match=r"^the answer to an SMBv1 negotiate request "):
        await PLUGIN.run(ctx)
    ctx.finish()  # nothing after the negotiate


SESSION = "anonymous SMB session refused"
IPC = "anonymous connection to IPC$ refused"


@pytest.mark.parametrize(
    ("index", "message", "detail"),
    [
        (1, smb_reply(M.CMD_SESSION_SETUP, 0xC000006D), f"{SESSION} (status 0xc000006d)"),
        (1, b"", f"{SESSION} (no reply)"),
        (2, smb_reply(M.CMD_TREE_CONNECT, 0xC0000022, uid=UID), f"{IPC} (status 0xc0000022)"),
        (2, smb_reply(M.CMD_TRANSACTION, uid=UID), f"{IPC} (no reply)"),
        (
            3,
            smb_reply(M.CMD_TRANSACTION, 0xC0000001, tid=TID, uid=UID),
            "unexpected status 0xc0000001 to the FID 0 peek",
        ),
        (
            3,
            smb_reply(M.CMD_TREE_CONNECT, tid=TID, uid=UID),
            "no SMB_COM_TRANSACTION reply to the FID 0 peek",
        ),
    ],
)
async def test_steps_it_cannot_complete_are_no_result(
    index: int, message: bytes, detail: str
) -> None:
    keep = 12 if index == 3 else None  # after the peek, the cleanup still runs
    ctx = ctx_with(with_reply(index, message, keep=keep))
    with pytest.raises(NoResult) as raised:
        await PLUGIN.run(ctx)
    ctx.finish()
    assert raised.value.detail == detail


async def test_cleanup_failure_does_not_change_the_verdict() -> None:
    steps = live_steps()[:12]  # through the peek reply; the tree disconnect fails
    for step in steps:
        if step["op"] == "read_exactly" and step["max"] > 4:
            body = bytearray(unb64(step["data"]))
            if body[4] == M.CMD_TRANSACTION:
                struct.pack_into("<I", body, 5, M.STATUS_INSUFF_SERVER_RESOURCES)
                step["data"] = b64(bytes(body))
    steps.append(
        {
            "op": "send",
            "data": b64(M.tree_disconnect_request(TID, UID)),
            "error": "ConnectionResetError",
        }
    )
    [obs] = await PLUGIN.run(ctx_with(steps))
    assert obs.confidence is Confidence.CONFIRMED


def test_parsers_never_read_past_a_short_message() -> None:
    for size in range(0, 70):
        message = (b"\xffSMBr" + b"\x00" * 100)[:size]
        assert M.parse_negotiate(message) is None
        M.session_action(message)
        M.parse_header(message, M.CMD_NEGOTIATE)
