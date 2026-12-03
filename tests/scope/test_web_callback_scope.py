"""The callback listener (``sussus.net.callback``) on 127.0.0.1.

It answers only ``GET /<marker>[.txt]`` for markers a probe announced, with
fixed text; everything else gets an error, nothing is read past 1 KiB, and
each served connection is audited with JSON-native values.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from sussus.audit.log import AuditLog
from sussus.net import callback as cb
from sussus.net.callback import CallbackError, CallbackListener, CallbackPool, route_source
from sussus.net.guarded import GuardedNet
from tests.helpers import FakeBackend, fast_limiter, make_guard

MARKER = "susabcdefghij"


def make_net(tmp_path: Path) -> tuple[GuardedNet, AuditLog]:
    audit = AuditLog(tmp_path / "audit.jsonl")
    return GuardedNet(make_guard(["10.20.0.0/24"]), fast_limiter(), FakeBackend(), audit), audit


async def ask(listener: CallbackListener, raw: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", listener.port)
    writer.write(raw)
    await writer.drain()
    try:
        return await asyncio.wait_for(reader.read(4096), 10)
    except ConnectionResetError:  # closed with our bytes unread
        return b""
    finally:
        writer.close()


def records(tmp_path: Path) -> list[dict[str, object]]:
    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    return [json.loads(line) for line in lines]


async def test_known_marker_gets_fixed_text_and_is_seen(tmp_path: Path) -> None:
    net, audit = make_net(tmp_path)
    pool = CallbackPool(net, address="127.0.0.1")
    async with pool.open("10.20.0.5") as listener:
        listener.expect(MARKER)
        assert listener.url(MARKER, ".txt") == f"http://127.0.0.1:{listener.port}/{MARKER}.txt"
        answer = await ask(listener, f"GET /{MARKER}.txt HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        assert answer.startswith(b"HTTP/1.0 200 OK\r\n")
        assert answer.endswith(f"{MARKER}-rfi-ok\n".encode())
        assert b"<?php" not in answer
        assert await listener.wait_for(MARKER, 1) == "127.0.0.1"
        plain = await ask(listener, f"GET /{MARKER} HTTP/1.0\r\n\r\n".encode())
        assert plain.endswith(b"\r\n\r\nok\n")
    audit.close()
    served = [r for r in records(tmp_path) if r["event"] == "web_callback"]
    assert len(served) == 2
    for record in served:
        data = record["data"]
        assert isinstance(data, dict)
        assert data["source"] == "127.0.0.1" and data["marker"] == MARKER and data["known"]
    events = [r["event"] for r in records(tmp_path)]
    assert events[0] == "web_callback_listening" and events[-1] == "web_callback_closed"


async def test_anything_else_gets_an_error_and_counts_for_nothing(tmp_path: Path) -> None:
    net, audit = make_net(tmp_path)
    async with CallbackPool(net, address="127.0.0.1").open("10.20.0.5") as listener:
        listener.expect(MARKER)
        other = "suszzzzzzzzzz"
        assert b" 404 " in await ask(listener, f"GET /{other} HTTP/1.1\r\n\r\n".encode())
        assert b" 404 " in await ask(listener, b"GET /etc/passwd HTTP/1.1\r\n\r\n")
        assert b" 400 " in await ask(listener, f"POST /{MARKER} HTTP/1.1\r\n\r\n".encode())
        assert b" 400 " in await ask(listener, b"hello\r\n\r\n")
        # Over 1 KiB of headers: no answer at all.
        big = f"GET /{MARKER} HTTP/1.1\r\nX: {'a' * 2000}\r\n\r\n".encode()
        assert await ask(listener, big) == b""
        assert await listener.wait_for(MARKER, 0.2) is None
        assert await listener.wait_for(other, 0.2) is None
    audit.close()
    served = [r["data"] for r in records(tmp_path) if r["event"] == "web_callback"]
    # The raw path is never recorded; only a marker-shaped one is.
    assert "/etc/passwd" not in (tmp_path / "audit.jsonl").read_text()
    assert all(isinstance(d, dict) and not d["known"] for d in served)


async def test_connection_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cb, "MAX_CONNECTIONS", 2)
    net, audit = make_net(tmp_path)
    async with CallbackPool(net, address="127.0.0.1").open("10.20.0.5") as listener:
        listener.expect(MARKER)
        for _ in range(2):
            assert b" 200 " in await ask(listener, f"GET /{MARKER} HTTP/1.1\r\n\r\n".encode())
        assert await ask(listener, f"GET /{MARKER} HTTP/1.1\r\n\r\n".encode()) == b""
        assert listener.connections == 2 and listener.refused == 1
    audit.close()


async def test_one_listener_shared_and_closed_after_the_last_user(tmp_path: Path) -> None:
    net, audit = make_net(tmp_path)
    pool = CallbackPool(net, address="127.0.0.1")
    async with pool.open("10.20.0.5") as first, pool.open("10.20.0.6") as second:
        assert first is second
        port = first.port
    with pytest.raises(RuntimeError):
        _ = first.port
    with pytest.raises(OSError):
        await asyncio.open_connection("127.0.0.1", port)
    audit.close()


async def test_a_port_in_use_is_a_callback_error(tmp_path: Path) -> None:
    net, audit = make_net(tmp_path)
    async with CallbackPool(net, address="127.0.0.1").open("10.20.0.5") as listener:
        taken = listener.port
        with pytest.raises(CallbackError):
            async with CallbackPool(net, address="127.0.0.1", port=taken).open("10.20.0.5"):
                pass
    audit.close()


def test_route_source_sends_nothing() -> None:
    # A UDP connect only picks a route.
    assert route_source("127.0.0.1") == "127.0.0.1"
    with pytest.raises(ValueError):
        route_source("not-an-address")
