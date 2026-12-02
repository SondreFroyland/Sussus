"""The real backend, exercised against servers on 127.0.0.1 only.

Loopback is listed explicitly in the test engagement, which is the only way
it can ever be in scope. Nothing here leaves the machine.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

import pytest

from sussus.net.backend import LiveBackend
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.scope.guard import OutOfScopeError
from tests.helpers import fast_limiter, make_guard

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"


@pytest.fixture
async def http_server() -> AsyncIterator[tuple[int, list[bytes]]]:
    seen: list[bytes] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        request = await reader.readuntil(b"\r\n\r\n")
        seen.append(request)
        if request.startswith(b"GET /away"):
            writer.write(b"HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1/\r\n")
            writer.write(b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        else:
            body = b"hello from the lab"
            writer.write(b"HTTP/1.1 200 OK\r\nServer: lab/1.0\r\n")
            writer.write(f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode())
            writer.write(body)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        yield port, seen


def live_net() -> GuardedNet:
    guard = make_guard(["127.0.0.1"])
    return GuardedNet(guard, fast_limiter(), LiveBackend(guard), connect_timeout=2)


async def test_tcp_connect_and_banner(http_server: tuple[int, list[bytes]]) -> None:
    port, _ = http_server
    reader, writer = await live_net().connect_tcp("127.0.0.1", port)
    writer.write(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    await writer.drain()
    assert (await reader.readline()).startswith(b"HTTP/1.1 200")
    writer.close()


async def test_http_get_sends_identifying_user_agent(http_server: tuple[int, list[bytes]]) -> None:
    port, seen = http_server
    client = GuardedHttpClient(live_net(), UA)
    result = await client.get(f"http://127.0.0.1:{port}/")
    await client.aclose()
    assert result.status == 200
    assert result.body == b"hello from the lab"
    assert result.header("server") == "lab/1.0"
    assert f"User-Agent: {UA}".encode() in seen[0]
    assert f"Host: 127.0.0.1:{port}".encode() in seen[0]


async def test_real_redirect_out_of_scope_is_not_followed(
    http_server: tuple[int, list[bytes]],
) -> None:
    port, seen = http_server
    client = GuardedHttpClient(live_net(), UA)
    result = await client.get(f"http://127.0.0.1:{port}/away")
    await client.aclose()
    assert result.status == 302
    assert result.blocked_redirect is not None
    assert result.blocked_redirect.location == "http://192.0.2.1/"
    assert len(seen) == 1


async def test_other_loopback_address_is_out_of_scope(http_server: tuple[int, list[bytes]]) -> None:
    port, seen = http_server
    with pytest.raises(OutOfScopeError):
        await live_net().connect_tcp("127.0.0.2", port)
    assert seen == []
