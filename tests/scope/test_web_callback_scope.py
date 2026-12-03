"""The callback listener (``sussus.net.callback``) on 127.0.0.1.

It answers only ``GET /<marker>[.txt]`` for markers a probe announced, with
fixed text; everything else gets an error, nothing is read past 1 KiB, and
each served connection is audited with JSON-native values.
"""

from __future__ import annotations

import asyncio
import json
import socket
import struct
from pathlib import Path
from typing import Any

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


async def ask(listener: CallbackListener, raw: bytes, source: str = "127.0.0.1") -> bytes:
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", listener.port, local_addr=(source, 0)
    )
    writer.write(raw)
    await writer.drain()
    try:
        return await asyncio.wait_for(reader.read(4096), 10)
    except ConnectionResetError:  # closed with our bytes unread
        return b""
    finally:
        writer.close()


def records(tmp_path: Path) -> list[dict[str, Any]]:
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


async def test_one_source_cannot_use_up_the_listener(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A per-source cap over the listener's life: a hostile host that calls
    many times is refused, and a genuine callback from another host is still
    served (the review found one shared lifetime cap blinding every target)."""
    monkeypatch.setattr(cb, "MAX_PER_SOURCE", 2)
    net, audit = make_net(tmp_path)
    request = f"GET /{MARKER} HTTP/1.1\r\n\r\n".encode()
    async with CallbackPool(net, address="127.0.0.1").open("10.20.0.5") as listener:
        listener.expect(MARKER)
        for _ in range(2):
            assert b" 200 " in await ask(listener, request)
        assert await ask(listener, request) == b""
        assert b" 200 " in await ask(listener, request, source="127.0.0.2")
        assert listener.connections == 3 and listener.refused == 1
    audit.close()
    refused = [r["data"] for r in records(tmp_path) if r["event"] == "web_callback_refused"]
    assert refused == [{"listener": listener.base, "source": "127.0.0.1", "reason": "source_limit"}]
    closed = [r["data"] for r in records(tmp_path) if r["event"] == "web_callback_closed"]
    assert closed[0]["refused"] == 1


async def test_open_connections_are_capped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cb, "MAX_CONNECTIONS", 2)
    net, audit = make_net(tmp_path)
    async with CallbackPool(net, address="127.0.0.1").open("10.20.0.5") as listener:
        listener.expect(MARKER)
        held = [await asyncio.open_connection("127.0.0.1", listener.port) for _ in range(2)]
        await asyncio.sleep(0.05)
        assert await ask(listener, f"GET /{MARKER} HTTP/1.1\r\n\r\n".encode()) == b""
        for _, writer in held:
            writer.close()
        await asyncio.sleep(0.05)
        # Closed ones free their place.
        assert b" 200 " in await ask(listener, f"GET /{MARKER} HTTP/1.1\r\n\r\n".encode())
        assert listener.refused == 1
    audit.close()


async def test_a_reset_connection_is_still_audited(tmp_path: Path) -> None:
    net, audit = make_net(tmp_path)
    async with CallbackPool(net, address="127.0.0.1").open("10.20.0.5") as listener:
        _, writer = await asyncio.open_connection("127.0.0.1", listener.port)
        writer.write(b"GET /susabc")
        await writer.drain()
        sock = writer.get_extra_info("socket")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # RST
        writer.close()
        await asyncio.sleep(0.1)
    audit.close()
    served = [r["data"] for r in records(tmp_path) if r["event"] == "web_callback"]
    assert len(served) == 1 and served[0]["status"] == 0


async def test_a_callback_finishing_while_the_listener_closes_is_audited(
    tmp_path: Path,
) -> None:
    """The review found ``base`` failing after ``close()`` began: the genuine
    callback of a slow back end then left no record."""
    net, audit = make_net(tmp_path)
    pool = CallbackPool(net, address="127.0.0.1")
    async with pool.open("10.20.0.5") as listener:
        listener.expect(MARKER)
        reader, writer = await asyncio.open_connection("127.0.0.1", listener.port)
        writer.write(f"GET /{MARKER} HTTP/1.1\r\n".encode())  # not finished yet
        await writer.drain()
        await asyncio.sleep(0.05)

        async def finish() -> bytes:
            await asyncio.sleep(0.2)
            writer.write(b"\r\n")
            await writer.drain()
            return await reader.read(4096)

        late = asyncio.ensure_future(finish())
    answer = await late
    writer.close()
    audit.close()
    assert b" 200 " in answer
    served = [r["data"] for r in records(tmp_path) if r["event"] == "web_callback"]
    assert [d["marker"] for d in served] == [MARKER]


async def test_auto_address_refuses_a_private_route_to_a_public_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Behind NAT the target would be sent to a private address in its own network."""
    monkeypatch.setattr(cb, "route_source", lambda target: "192.168.1.20")
    net, audit = make_net(tmp_path)
    with pytest.raises(CallbackError, match=r"NAT\); set web\.callback\.address"):
        async with CallbackPool(net).open("8.8.8.8"):
            pass
    # A private target behind the same route is fine.
    assert cb.auto_address("10.20.0.5") == "192.168.1.20"
    audit.close()


async def test_one_listener_shared_and_closed_after_the_last_user(tmp_path: Path) -> None:
    net, audit = make_net(tmp_path)
    pool = CallbackPool(net, address="127.0.0.1")
    async with pool.open("10.20.0.5") as first, pool.open("10.20.0.6") as second:
        assert first is second
        port = first.port
    assert first.port == port and first.base.endswith(f":{port}/")  # still readable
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
