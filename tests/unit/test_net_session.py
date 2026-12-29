"""TCP sessions and TLS handshakes for checks, against servers on 127.0.0.1 only."""

from __future__ import annotations

import asyncio
import datetime
import socket
import ssl
import struct
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from sussus.net.backend import LiveBackend
from sussus.net.guarded import GuardedNet
from sussus.ratelimit.limiter import RateLimiter
from sussus.scope.guard import OutOfScopeError
from tests.helpers import make_guard


def live_net(per_host_concurrency: int = 4) -> GuardedNet:
    guard = make_guard(["127.0.0.1"])
    limiter = RateLimiter(
        global_rps=1000, per_host_rps=1000, per_host_concurrency=per_host_concurrency
    )
    return GuardedNet(guard, limiter, LiveBackend(guard), connect_timeout=2)


@pytest.fixture
async def echo_server() -> AsyncIterator[tuple[int, list[bytes]]]:
    received: list[bytes] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"+GREETING\r\n")
        await writer.drain()
        data = await reader.read(100)
        received.append(data)
        writer.write(b"you said: " + data + b"\r\nEND\r\n")
        await writer.drain()
        await asyncio.sleep(0.2)
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    async with server:
        yield server.sockets[0].getsockname()[1], received


async def test_session_conversation(echo_server: tuple[int, list[bytes]]) -> None:
    port, received = echo_server
    async with live_net().tcp_session("127.0.0.1", port, check="test") as session:
        assert await session.read_until(b"\r\n") == b"+GREETING\r\n"
        await session.send(b"PING")
        assert (await session.read_until(b"END")).startswith(b"you said: PING")
        assert session.sent == 4
    assert received == [b"PING"]


async def test_reads_time_out_instead_of_hanging(echo_server: tuple[int, list[bytes]]) -> None:
    port, _ = echo_server
    async with live_net().tcp_session("127.0.0.1", port, read_timeout=0.3) as session:
        await session.read_until(b"\r\n")
        # The server waits for us; nothing more arrives.
        assert await session.read(10, wait=0.2) == b""
        assert await session.read_exactly(50, wait=0.2) == b""


async def test_session_holds_the_per_host_slot_while_open(
    echo_server: tuple[int, list[bytes]],
) -> None:
    port, _ = echo_server
    net = live_net(per_host_concurrency=1)
    order: list[str] = []

    async def first() -> None:
        async with net.tcp_session("127.0.0.1", port):
            order.append("first open")
            await asyncio.sleep(0.3)
            order.append("first close")

    async def second() -> None:
        await asyncio.sleep(0.05)
        async with net.tcp_session("127.0.0.1", port):
            order.append("second open")

    await asyncio.gather(first(), second())
    assert order == ["first open", "first close", "second open"]


async def test_out_of_scope_session_is_refused() -> None:
    with pytest.raises(OutOfScopeError):
        async with live_net().tcp_session("127.0.0.2", 80):
            pass


def self_signed(tmp_path: Path) -> tuple[Path, Path, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path, cert.public_bytes(serialization.Encoding.DER)


async def test_tls_handshake_reports_version_cipher_and_certificate(tmp_path: Path) -> None:
    cert_path, key_path, der = self_signed(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(1)
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=context)
    async with server:
        port = server.sockets[0].getsockname()[1]
        result = await live_net().tls_handshake("127.0.0.1", port, check="test")
    assert result.version.startswith("TLSv1.")
    assert result.cipher
    assert result.bits >= 128
    assert result.cert_der == der  # self-signed and unverified, still reported


async def test_tls_handshake_with_a_plain_service_fails_cleanly(
    echo_server: tuple[int, list[bytes]],
) -> None:
    port, _ = echo_server
    with pytest.raises((ssl.SSLError, OSError, TimeoutError)):
        await live_net().tls_handshake("127.0.0.1", port, handshake_timeout=2)


@pytest.mark.parametrize("marker", [None, b"END"])
async def test_what_came_before_a_reset_is_still_the_answer(marker: bytes | None) -> None:
    # Redis in protected mode writes its refusal and closes with our command unread.
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"-DENIED")
        await writer.drain()
        await asyncio.sleep(0.1)
        linger = struct.pack("ii", 1, 0)
        writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
        writer.transport.abort()

    async with await asyncio.start_server(handle, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        async with live_net().tcp_session("127.0.0.1", port, check="test") as session:
            read = session.read_until(marker) if marker else session.read_exactly(50)
            assert await read == b"-DENIED"
            assert not session.timed_out
            with pytest.raises(ConnectionResetError):  # and then nothing: that is a reset
                await session.read_exactly(1)
