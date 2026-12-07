"""windows-version: the requests it sends, the challenge it reads, and hostile answers.

The live transcript (Samba in a scratch namespace) and the synthetic Windows
positive are replayed by test_plugin_recordings.py; here the requests are
checked against [MS-SMB2] and [MS-NLMP], and the challenge parser is fed what a
hostile or broken server could send.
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

from sussus.plugins.api import NoResult, Plugin
from sussus.plugins.replay import ReplayContext
from tests.helpers import builtin_plugins

ROOT = Path(__file__).parents[2]
PLUGIN: Plugin = builtin_plugins("windows_version.py")["windows-version"]
M: ModuleType = sys.modules[type(PLUGIN).__module__]
FIXTURES = ROOT / "tests/fixtures/plugins/windows-version"
LIVE = json.loads((FIXTURES / "10.99.0.2_445.json").read_text(encoding="utf-8"))


def steps_of(data: dict[str, Any]) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = data["events"][0]["steps"]
    return [dict(step) for step in steps]


def ctx_with(steps: list[dict[str, Any]]) -> ReplayContext:
    return ReplayContext(
        {
            "format": 1,
            "plugin": "windows-version",
            "address": "10.99.0.2",
            "hostname": None,
            "service": {"port": 445, "proto": "tcp", "state": "open", "name": "microsoft-ds"},
            "events": [{"type": "tcp", "steps": steps}],
        }
    )


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def with_last_reply(message: bytes) -> list[dict[str, Any]]:
    """The live exchange with the session setup reply replaced by ``message``."""
    steps = steps_of(LIVE)[:4]
    steps.append(
        {"op": "read_exactly", "max": 4, "data": b64(b"\x00" + len(message).to_bytes(3, "big"))}
    )
    steps.append({"op": "read_exactly", "max": len(message), "data": b64(message)})
    return steps


def smb2_reply(command: int, status: int, body: bytes = b"") -> bytes:
    head: bytes = M.HEADER.pack(
        b"\xfeSMB", 64, 0, status, command, 1, 1, 0, 1, 0, 0, 0, b"\x00" * 16
    )
    return head + body


def challenge(
    *, version: tuple[int, int, int] | None = (6, 1, 7601), info: bytes = b"", info_off: int = 56
) -> bytes:
    flags = 0x00028233 | (M.FLAG_VERSION if version else 0)
    msg: bytes = M.NTLMSSP + struct.pack("<I", 2) + struct.pack("<HHI", 0, 0, 56)
    msg += struct.pack("<I", flags) + b"\x11" * 8 + b"\x00" * 8
    msg += struct.pack("<HHI", len(info), len(info), info_off)
    msg += struct.pack("<BBH3sB", *(version or (0, 0, 0)), b"\x00" * 3, 15)
    return msg + info


def av(av_id: int, value: bytes) -> bytes:
    return struct.pack("<HH", av_id, len(value)) + value


def test_requests_are_the_recorded_live_ones() -> None:
    steps = steps_of(LIVE)
    sent = [base64.b64decode(s["data"]) for s in steps if s["op"] == "send"]
    assert sent == [M.negotiate_request(), M.session_setup_request()]


def test_ntlm_negotiate_names_nobody_and_asks_for_the_version() -> None:
    token = M.ntlm_negotiate()
    assert token[:12] == M.NTLMSSP + b"\x01\x00\x00\x00"
    flags = struct.unpack_from("<I", token, 12)[0]
    assert flags & M.FLAG_VERSION
    # Domain and workstation fields: length 0, offset 0.
    assert token[16:32] == b"\x00" * 16
    assert len(token) == 40


def test_no_authenticate_message_is_ever_sent() -> None:
    """Only NTLM message type 1 leaves the scanner; type 3 carries credentials."""
    for request in (M.negotiate_request(), M.session_setup_request()):
        assert M.NTLMSSP + b"\x03\x00\x00\x00" not in request


def test_parse_challenge_reads_version_and_names() -> None:
    info = av(2, "LAB".encode("utf-16-le")) + av(1, "DC01".encode("utf-16-le")) + av(0, b"")
    version, names = M.parse_challenge(b"junk" + challenge(info=info))
    assert version == (6, 1, 7601)
    assert names == {"NetBIOS domain": "LAB", "NetBIOS computer": "DC01"}


def test_parse_challenge_without_version_flag() -> None:
    assert M.parse_challenge(challenge(version=None)) == (None, {})


@pytest.mark.parametrize(
    "blob",
    [
        b"",
        M.NTLMSSP,
        M.NTLMSSP + b"\x02\x00\x00\x00" + b"\x00" * 30,  # shorter than the fixed fields
        M.NTLMSSP + b"\x01\x00\x00\x00" + b"\x00" * 60,  # a NEGOTIATE, not a CHALLENGE
    ],
)
def test_parse_challenge_without_a_challenge(blob: bytes) -> None:
    assert M.parse_challenge(blob) is None


@pytest.mark.parametrize(
    "info, info_off",
    [
        (av(1, b"\x41\x00"), 0xFFFFFFF0),  # offset far past the message
        (struct.pack("<HH", 1, 400) + b"\x41\x00", 56),  # pair longer than the data
        (b"\x01\x00", 56),  # truncated pair header
    ],
)
def test_parse_challenge_with_broken_target_info(info: bytes, info_off: int) -> None:
    version, names = M.parse_challenge(challenge(info=info, info_off=info_off))
    assert version == (6, 1, 7601)
    assert names == {}


def test_names_are_bounded_and_printable() -> None:
    hostile = ("‮" + "A" * 500 + "\n").encode("utf-16-le")
    _version, names = M.parse_challenge(challenge(info=av(1, hostile) + av(0, b"")))
    assert len(names["NetBIOS computer"]) == M.MAX_NAME_CHARS
    assert names["NetBIOS computer"].isprintable()


async def test_windows_build_is_a_component() -> None:
    reply = smb2_reply(M.CMD_SESSION_SETUP, M.STATUS_MORE_PROCESSING_REQUIRED, challenge())
    ctx = ctx_with(with_last_reply(reply))
    [observation] = await PLUGIN.run(ctx)
    ctx.finish()
    assert observation.component is not None
    assert observation.component.ecosystem == "windows"
    assert observation.component.version == "6.1.7601"


async def test_no_version_is_a_finding_without_a_component() -> None:
    reply = smb2_reply(
        M.CMD_SESSION_SETUP, M.STATUS_MORE_PROCESSING_REQUIRED, challenge(version=None)
    )
    ctx = ctx_with(with_last_reply(reply))
    [observation] = await PLUGIN.run(ctx)
    assert observation.component is None
    assert "no version" in observation.summary


@pytest.mark.parametrize(
    "reply",
    [
        smb2_reply(M.CMD_SESSION_SETUP, 0xC000006D),  # logon failure
        smb2_reply(M.CMD_SESSION_SETUP, M.STATUS_MORE_PROCESSING_REQUIRED, b"no challenge"),
        smb2_reply(M.CMD_NEGOTIATE, M.STATUS_MORE_PROCESSING_REQUIRED, challenge()),
    ],
)
async def test_answers_without_a_challenge_are_no_result(reply: bytes) -> None:
    ctx = ctx_with(with_last_reply(reply))
    with pytest.raises(NoResult):
        await PLUGIN.run(ctx)


async def test_no_smb2_negotiate_is_no_result_and_nothing_more_sent() -> None:
    steps = steps_of(LIVE)[:1]
    steps.append({"op": "read_exactly", "max": 4, "data": ""})
    ctx = ctx_with(steps)
    with pytest.raises(NoResult, match="negotiate"):
        await PLUGIN.run(ctx)
    ctx.finish()
