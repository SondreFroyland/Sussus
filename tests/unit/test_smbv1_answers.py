"""The SMBv1 negotiate request of ``smbv1-enabled`` and ``smb-ms17-010``, against
servers on 127.0.0.1.

Both checks open with the same request. "SMBv1 not accepted" is a claim, so only a
server that refuses or hangs up may give it. Silence is what a filter that drops
SMBv1 looks like: ``no_result``.
Every case runs through the check engine with the real backend, is recorded,
and is then replayed: a transcript must keep the difference between a server
that hung up and one that never answered.
"""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import sys
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager, nullcontext

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import Confidence, Evidence, Finding, Severity
from sussus.matching.windows import KEV_PLUGIN_ID, NO_SMBV1, correlate
from sussus.net.backend import LiveBackend
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.net.session import TcpSession
from sussus.plugins.api import NoResult, NothingFound, Plugin, ProbeContext, Session
from sussus.plugins.context import LiveProbeContext, RecordingContext
from sussus.plugins.engine import CheckEngine, HostResult
from sussus.plugins.replay import ReplayContext, transcript
from tests.helpers import NOW, builtin_plugins, fast_limiter, make_guard

CHECKS = builtin_plugins("smbv1_enabled.py", "smb_ms17_010.py")
SMBV1, MS17 = CHECKS["smbv1-enabled"], CHECKS["smb-ms17-010"]
REQUEST: bytes = sys.modules[type(SMBV1).__module__].NEGOTIATE
SMB = Service(port=445, proto="tcp", state="open", name="microsoft-ds")
# What Nmap 7.94 prints when nothing gets through, and when only SMBv1 does not.
NO_LIST = "No dialects accepted. Something may be blocking the responses"
SMB2_ONLY = "dialects: 2:0:2 2:1:0 3:0:0 3:0:2 3:1:1"
WAIT = 0.3

type Behaviour = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


def frame(message: bytes) -> bytes:
    return b"\x00" + len(message).to_bytes(3, "big") + message


def negotiate_response(dialect: int, *, words: int = 17, status: int = 0) -> bytes:
    """[MS-CIFS] 2.2.4.52.2, with everything the check does not read left zero."""
    header = struct.pack("<4sBI", b"\xffSMB", 0x72, status).ljust(32, b"\x00")
    parameters = struct.pack("<H", dialect).ljust(2 * words, b"\x00") if words else b""
    return frame(header + bytes([words]) + parameters + b"\x00\x00")


ACCEPTS = negotiate_response(0)


def says(data: bytes, then: Behaviour | None = None) -> Behaviour:
    """A server that sends ``data`` once it has the request, and then hangs up."""

    async def behave(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(data)
        await writer.drain()
        if then is not None:
            await then(reader, writer)

    return behave


async def silence(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await reader.read()  # until the scanner gives up


async def reset(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """How Windows without SMBv1 ends the connection: close with SO_LINGER 0 sends RST."""
    linger = struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0)
    writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
    writer.transport.abort()


async def reset_later(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await asyncio.sleep(0.05)  # so that what was sent arrives before the reset
    await reset(reader, writer)


@asynccontextmanager
async def server(behave: Behaviour) -> AsyncIterator[tuple[int, list[bytes]]]:
    """(port, every request received) of a server that reads one request, then ``behave``s."""
    seen: list[bytes] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        seen.append(await reader.readexactly(len(REQUEST)))
        await behave(reader, writer)
        writer.close()

    listener = await asyncio.start_server(handle, "127.0.0.1", 0)
    async with listener:
        yield listener.sockets[0].getsockname()[1], seen


class Context(LiveProbeContext):
    """Port 445 for the check, an unprivileged port for the connection."""

    real_port = 0

    def tcp(self) -> AbstractAsyncContextManager[Session]:
        return self._net.tcp_session(self._address, self.real_port, check=self._check)


@pytest.fixture(
    params=[(SMBV1, NO_LIST), (SMBV1, SMB2_ONLY), (MS17, "")],
    ids=["smbv1-no-list", "smbv1-smb2-list", "ms17-010"],
)
def case(request: pytest.FixtureRequest) -> tuple[Plugin, str]:
    """A check, and what Nmap's script told it (``smb-ms17-010`` does not use Nmap)."""
    check, nmap_says = request.param
    return check, nmap_says


async def scan(
    port: int, monkeypatch: pytest.MonkeyPatch, check: Plugin = SMBV1, nmap_says: str = SMB2_ONLY
) -> tuple[HostResult, ReplayContext]:
    """One engine run of ``check`` against ``port``, and its transcript for replay."""
    monkeypatch.setattr(sys.modules[type(check).__module__], "WAIT", WAIT)
    guard = make_guard(["127.0.0.1"])
    net = GuardedNet(guard, fast_limiter(), LiveBackend(guard), connect_timeout=2)
    client = GuardedHttpClient(net, "Sussus/test")
    recorded: list[RecordingContext] = []

    async def nse(*_: object) -> dict[str, str]:
        return {"smb-protocols": nmap_says}

    def context(host: Host, service: Service, plugin: Plugin) -> ProbeContext:
        live = Context(net, client, host.address, service, plugin.meta.id, nse=nse)
        live.real_port = port
        recorded.append(RecordingContext(live))
        return recorded[-1]

    engine = CheckEngine([check], context, nmap_available=True, clock=lambda: NOW)
    result = await engine.check_host(Host(address="127.0.0.1", services=(SMB,)))
    await client.aclose()
    [ctx] = recorded
    data = json.dumps(transcript(check.meta.id, ctx.address, None, SMB, ctx.events))
    return result, ReplayContext(json.loads(data))


SILENT = "no answer to an SMBv1 negotiate request within 0.3 seconds"
NOT_SMB = "the answer to an SMBv1 negotiate request is not an SMB message (starts "
UNCLEAR = "the answer to an SMBv1 negotiate request neither accepts nor refuses it (starts "


@pytest.mark.parametrize(
    ("behave", "detail"),
    [
        pytest.param(silence, SILENT, id="silent"),
        pytest.param(says(ACCEPTS[:2], silence), SILENT, id="silent-in-the-length"),
        pytest.param(
            says(ACCEPTS[:40], silence),
            "the answer to an SMBv1 negotiate request stopped after 36 of 69 bytes",
            id="silent-halfway",
        ),
        pytest.param(
            says(ACCEPTS[:40]),
            "the answer to an SMBv1 negotiate request stopped after 36 of 69 bytes",
            id="closed-halfway",
        ),
        pytest.param(says(b"SSH-2.0-OpenSSH_9.6\r\n"), NOT_SMB + "53 53 48 2d)", id="ssh"),
        pytest.param(says(b"\x00\xff"), NOT_SMB + "00 ff)", id="two-bytes"),
        pytest.param(says(b"\x00\xff\xff\xff"), NOT_SMB + "00 ff ff ff)", id="length-too-large"),
        pytest.param(says(b"\x00\x00\x00\x10"), NOT_SMB + "00 00 00 10)", id="length-too-small"),
        # Samba's answer to an address outside "hosts allow", whatever it asks for.
        pytest.param(says(b"\x83\x00\x00\x01\x81"), NOT_SMB + "83 00 00 01)", id="netbios-refusal"),
        pytest.param(says(frame(b"\xa5" * 60)), UNCLEAR, id="garbage"),
        pytest.param(says(REQUEST), UNCLEAR, id="echo"),
        pytest.param(says(negotiate_response(0, words=0)), UNCLEAR, id="no-dialect-index"),
        pytest.param(says(negotiate_response(1)), UNCLEAR, id="dialect-never-offered"),
        pytest.param(says(negotiate_response(0, words=1)), UNCLEAR, id="not-nt-lm-0.12"),
        # An error to the request says nothing of the dialect (here: out of resources).
        pytest.param(
            says(negotiate_response(0xFFFF, status=0xC0000205)), UNCLEAR, id="error-status"
        ),
        pytest.param(says(frame(b"\xfeSMB" + b"\x00" * 40)), UNCLEAR, id="half-an-smb2-header"),
    ],
)
async def test_no_readable_answer_is_a_gap(
    behave: Behaviour, detail: str, case: tuple[Plugin, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    async with server(behave) as (port, seen):
        result, replay = await scan(port, monkeypatch, *case)
    [run] = result.checks
    assert (run.status, result.findings) == ("no_result", [])
    assert run.detail.startswith(detail)
    assert seen == [REQUEST]  # one request, nothing after it
    with pytest.raises(NoResult) as raised:
        await case[0].run(replay)
    replay.finish()
    assert raised.value.detail == run.detail


@pytest.mark.parametrize(
    "behave",
    [
        pytest.param(says(b""), id="closed"),
        pytest.param(reset, id="reset"),
        pytest.param(says(negotiate_response(0xFFFF, words=1)), id="refused-as-samba-does"),
        pytest.param(says(negotiate_response(0xFFFF)), id="refused-with-17-words"),
        pytest.param(says(frame(b"\xfeSMB" + b"\x00" * 68)), id="smb2-answer"),
    ],
)
async def test_a_refusal_or_a_closed_connection_is_no_finding(
    behave: Behaviour, case: tuple[Plugin, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    async with server(behave) as (port, seen):
        result, replay = await scan(port, monkeypatch, *case)
    [run] = result.checks
    # The EternalBlue check says that it never got to its question.
    detail = NO_SMBV1 if case[0] is MS17 else ""
    assert (run.status, run.detail, result.findings) == ("ran", detail, [])
    assert seen == [REQUEST]
    with pytest.raises(NothingFound) if detail else nullcontext():
        assert await case[0].run(replay) == []
    replay.finish()


@pytest.mark.parametrize(
    "then", [None, silence, reset_later], ids=["closes", "stays-open", "resets"]
)
async def test_an_accepting_server_is_found_whatever_it_does_next(
    then: Behaviour | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with server(says(ACCEPTS, then)) as (port, _):
        result, replay = await scan(port, monkeypatch)
    [finding] = result.findings
    assert (finding.plugin_id, result.checks[0].status) == ("smbv1-enabled", "ran")
    assert len(await SMBV1.run(replay)) == 1
    replay.finish()


STOPPED = "the answer to an SMBv1 negotiate request stopped after 36 of 69 bytes"


@pytest.mark.parametrize(
    ("check", "sent", "detail"),
    [
        (SMBV1, ACCEPTS[:40], STOPPED),
        (MS17, ACCEPTS[:40], STOPPED),
        # Only the length arrived, so there is nothing to count.
        (SMBV1, ACCEPTS[:4], "ConnectionResetError"),
        (
            MS17,
            ACCEPTS[:4],
            "the connection was reset inside the answer to an SMBv1 negotiate request",
        ),
    ],
)
async def test_a_reset_inside_the_answer_is_a_gap(
    check: Plugin, sent: bytes, detail: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with server(says(sent, reset_later)) as (port, _):
        result, _ = await scan(port, monkeypatch, check)
    assert [(r.status, r.detail) for r in result.checks] == [("no_result", detail)]


async def test_silence_leaves_the_eternalblue_guess_and_a_refusal_removes_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guess = Finding(
        id="guess",
        host="127.0.0.1",
        port=445,
        plugin_id=KEV_PLUGIN_ID,
        title="CVE-2017-0144",
        severity=Severity.CRITICAL,
        severity_source="test",
        confidence=Confidence.POSSIBLE,
        cve=("CVE-2017-0144",),
        evidence=Evidence(summary="Windows 6.1.7601."),
        first_seen=NOW,
        last_seen=NOW,
    )
    host = Host(address="127.0.0.1", services=(SMB,))

    async with server(silence) as (port, _):
        result, _ = await scan(port, monkeypatch, MS17)
    outcome = correlate([guess], result.checks, [host])
    assert outcome.dropped == []
    [kept] = outcome.changed
    assert kept.evidence.summary.endswith(f"The direct test smb-ms17-010 could not tell: {SILENT}.")

    async with server(reset) as (port, _):
        result, _ = await scan(port, monkeypatch, MS17)
    assert correlate([guess], result.checks, [host]).dropped == ["guess"]


# --- what the checks rely on: the session tells silence from a closed connection ------


@pytest.mark.parametrize("read", ["read", "read_exactly", "read_until"])
@pytest.mark.parametrize(("then", "timed_out"), [(None, False), (silence, True)])
async def test_a_session_says_why_a_read_came_back_short(
    read: str, then: Behaviour | None, timed_out: bool
) -> None:
    guard = make_guard(["127.0.0.1"])
    net = GuardedNet(guard, fast_limiter(), LiveBackend(guard), connect_timeout=2)

    async def take(session: TcpSession, count: int, until: bytes) -> bytes:
        if read == "read":
            return await session.read(count, wait=WAIT)
        if read == "read_exactly":
            return await session.read_exactly(count, wait=WAIT)
        return await session.read_until(until, wait=WAIT)

    async with (
        server(says(b"abc", then)) as (port, _),
        net.tcp_session("127.0.0.1", port) as session,
    ):
        await session.send(REQUEST)
        assert (await take(session, 3, b"c"), session.timed_out) == (b"abc", False)
        assert (await take(session, 3, b"c"), session.timed_out) == (b"", timed_out)


async def test_a_late_answer_clears_the_flag() -> None:
    async def later(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readexactly(1)
        await says(b"late")(reader, writer)

    guard = make_guard(["127.0.0.1"])
    net = GuardedNet(guard, fast_limiter(), LiveBackend(guard), connect_timeout=2)
    async with server(later) as (port, _), net.tcp_session("127.0.0.1", port) as session:
        await session.send(REQUEST)
        assert (await session.read(4, wait=0.1), session.timed_out) == (b"", True)
        await session.send(b"!")
        assert (await session.read_exactly(4), session.timed_out) == (b"late", False)
