"""The lab's SYNTHETIC Windows responder (lab/netsvc/winreplay, docs/lab-windows.md):
its conversations are the checks' recordings retargeted to the lab address, it
answers only the exact recorded requests, and it closes on anything else."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).parents[2]
WINREPLAY = ROOT / "lab" / "netsvc" / "winreplay"


def _module(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"lab_{name}", WINREPLAY / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


replay = _module("winreplay")
make = _module("make_conversations")
CONVERSATIONS = replay.load(WINREPLAY / "conversations.json")


async def test_committed_conversations_are_the_retargeted_recordings() -> None:
    committed = json.loads((WINREPLAY / "conversations.json").read_text(encoding="utf-8"))
    assert committed == await make.build()
    ms17, version = committed["conversations"]
    assert (ms17["check"], version["check"]) == ("smb-ms17-010", "windows-version")
    # The TREE_CONNECT_ANDX path names the lab address, not the recording's.
    requests = [base64.b64decode(s["request"]) for s in ms17["steps"]]
    assert sum(b"\\\\172.28.0.109\\IPC$" in r for r in requests) == 1
    assert not any(b"10.99.0.2" in r for r in requests)


@pytest.mark.parametrize("index", [0, 1])
def test_each_recorded_request_gets_its_recorded_answer(index: int) -> None:
    session = replay.Replay(CONVERSATIONS)
    for request, answer in CONVERSATIONS[index]:
        assert session.feed(request) == [answer]


def test_a_request_may_arrive_in_pieces() -> None:
    session = replay.Replay(CONVERSATIONS)
    request, answer = CONVERSATIONS[1][0]
    for byte in request[:-1]:
        assert session.feed(bytes([byte])) == []
    assert session.feed(request[-1:]) == [answer]


@pytest.mark.parametrize("index", [0, 1])
def test_one_changed_byte_closes_the_connection(index: int) -> None:
    request = bytearray(CONVERSATIONS[index][0][0])
    request[-1] ^= 0x01
    assert replay.Replay(CONVERSATIONS).feed(bytes(request)) is None


def test_more_than_the_recording_closes_the_connection() -> None:
    session = replay.Replay(CONVERSATIONS)
    for request, _ in CONVERSATIONS[1]:
        session.feed(request)
    assert session.feed(b"\x00") is None


def test_nmaps_smb_probe_is_not_answered() -> None:
    # nmap-service-probes "SMBProgNeg": a NetBIOS session message with SMB1 NEGOTIATE
    # offering several dialects; only the first bytes matter here.
    probe = b"\x00\x00\x00\xa4\xffSMBr\x00\x00\x00\x00\x08\x01\x40"
    assert replay.Replay(CONVERSATIONS).feed(probe) is None


async def test_the_server_answers_on_127_0_0_1_and_then_closes() -> None:
    server = await asyncio.start_server(
        lambda r, w: replay.serve(CONVERSATIONS, r, w), "127.0.0.1", 0
    )
    port = server.sockets[0].getsockname()[1]
    async with server:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        for request, answer in CONVERSATIONS[0]:
            writer.write(request)
            await writer.drain()
            assert await asyncio.wait_for(reader.readexactly(len(answer)), 5) == answer
        writer.write(b"\xff")  # nothing more is expected
        await writer.drain()
        assert await asyncio.wait_for(reader.read(), 5) == b""
        writer.close()
