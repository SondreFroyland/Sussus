"""The ssh check family (sussus/plugins_builtin): lab recordings and the parsers.

The recordings come from the lab (lab/compose.d/ssh.yml) with an ``expect``
block added by hand. Every other test feeds hand-made and hostile server
answers through the same code: a target's answer is untrusted.
"""

from __future__ import annotations

import json
import random
import struct
import sys
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from sussus.discovery.models import Service
from sussus.plugins.api import NoResult, Plugin, Session
from sussus.plugins.loader import BUILTIN_DIR, load_dir
from sussus.plugins.replay import ReplayContext

ROOT = Path(__file__).parents[2]
PLUGIN_DIR = BUILTIN_DIR
FIXTURES = ROOT / "tests" / "fixtures" / "plugins"
IDS = ("ssh-weak-kex", "ssh-weak-cipher", "ssh-weak-mac", "ssh-protocol-v1")
PLUGINS = {p.meta.id: p for p in load_dir(PLUGIN_DIR, trusted=True) if p.meta.id in IDS}
RECORDINGS = sorted(path for plugin_id in IDS for path in (FIXTURES / plugin_id).glob("*.json"))
DATA = {path: json.loads(path.read_text(encoding="utf-8")) for path in RECORDINGS}
BEGIN, END = "# --- begin shared ssh conversation", "# --- end shared ssh conversation ---"


def module(plugin_id: str) -> ModuleType:
    return sys.modules[type(PLUGINS[plugin_id]).__module__]


KEX = module("ssh-weak-kex")  # the shared parser; identical in every file (tested below)


# --- recordings --------------------------------------------------------------


def test_the_family_is_complete() -> None:
    assert set(PLUGINS) == set(IDS)


def test_every_plugin_has_a_positive_and_a_negative_recording() -> None:
    for plugin_id in IDS:
        kinds = {
            DATA[p]["expect"]["observations"] > 0 for p in RECORDINGS if p.parent.name == plugin_id
        }
        assert kinds == {True, False}, plugin_id


@pytest.mark.parametrize("path", RECORDINGS, ids=lambda p: f"{p.parent.name}/{p.stem}")
async def test_replay(path: Path) -> None:
    data: dict[str, Any] = DATA[path]
    plugin = PLUGINS[data["plugin"]]
    ctx = ReplayContext(data)
    assert plugin.applies(ctx.service)
    observations = await plugin.run(ctx)
    ctx.finish()
    expect = data["expect"]
    assert len(observations) == expect["observations"], expect.get("note", "")
    if "contains" in expect:
        assert any(expect["contains"] in o.summary for o in observations)
    for observation in observations:
        assert observation.summary and observation.confidence and observation.excerpt


def test_the_shared_conversation_is_identical_in_every_plugin() -> None:
    blocks = set()
    for path in PLUGIN_DIR.glob("ssh_*.py"):
        text = path.read_text(encoding="utf-8")
        blocks.add(text[text.index(BEGIN) : text.index(END)])
    assert len(blocks) == 1


@pytest.mark.parametrize("plugin_id", IDS)
def test_applies_to_ssh_by_name_or_usual_port(plugin_id: str) -> None:
    plugin = PLUGINS[plugin_id]
    assert plugin.applies(Service(port=4022, proto="tcp", state="open", name="ssh"))
    assert plugin.applies(Service(port=2222, proto="tcp", state="open", name="unknown"))
    assert not plugin.applies(Service(port=80, proto="tcp", state="open", name="http"))


# --- a scripted server ---------------------------------------------------------


class FakeSession:
    """Serves a fixed byte stream; reads behave like the guarded session."""

    def __init__(self, stream: bytes) -> None:
        self.stream = stream
        self.sent: list[bytes] = []
        self.timed_out = False

    async def send(self, data: bytes) -> None:
        self.sent.append(data)

    def _take(self, count: int) -> bytes:
        data, self.stream = self.stream[:count], self.stream[count:]
        return data

    async def read(self, max_bytes: int = 4096, *, wait: float | None = None) -> bytes:
        return self._take(max_bytes)

    async def read_exactly(self, count: int, *, wait: float | None = None) -> bytes:
        return self._take(count)

    async def read_until(
        self, marker: bytes, max_bytes: int = 65536, *, wait: float | None = None
    ) -> bytes:
        end = self.stream.find(marker)
        return self._take(max_bytes if end < 0 else min(end + len(marker), max_bytes))


class FakeContext:
    def __init__(self, stream: bytes) -> None:
        self.session = FakeSession(stream)
        self.address, self.hostname = "192.0.2.1", None
        self.service = Service(port=22, proto="tcp", state="open", name="ssh")

    @asynccontextmanager
    async def _tcp(self) -> AsyncIterator[Session]:
        yield self.session

    def tcp(self) -> AbstractAsyncContextManager[Session]:
        return self._tcp()


def name_list(names: str) -> bytes:
    return struct.pack(">I", len(names)) + names.encode()


def kexinit(
    kex: str = "curve25519-sha256",
    ciphers: str = "aes128-ctr",
    macs: str = "hmac-sha2-256",
) -> bytes:
    lists = [kex, "ssh-ed25519", ciphers, ciphers, macs, macs, "none", "none", "", ""]
    return bytes([20]) + bytes(16) + b"".join(name_list(n) for n in lists) + b"\x00" + bytes(4)


def packet(payload: bytes) -> bytes:
    padding = 8 - (len(payload) + 5) % 8
    padding += 8 if padding < 4 else 0
    return struct.pack(">IB", len(payload) + padding + 1, padding) + payload + bytes(padding)


BANNER = b"SSH-2.0-OpenSSH_9.9\r\n"


async def run(plugin_id: str, stream: bytes) -> tuple[list[str], list[bytes]]:
    ctx = FakeContext(stream)
    observations = await PLUGINS[plugin_id].run(ctx)  # type: ignore[arg-type]
    return [o.summary for o in observations], ctx.session.sent


async def gap(plugin_id: str, stream: bytes) -> tuple[str, list[bytes]]:
    """The reason a check gives when it cannot tell, and what it had sent by then."""
    ctx = FakeContext(stream)
    with pytest.raises(NoResult) as raised:
        await PLUGINS[plugin_id].run(ctx)  # type: ignore[arg-type]
    return raised.value.detail, ctx.session.sent


# --- identification line -------------------------------------------------------


def test_parse_ident() -> None:
    assert KEX.parse_ident(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10\r") == (
        "2.0",
        "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10",
    )
    assert KEX.parse_ident(b"SSH-1.99-OpenSSH_6.7p1")[0] == "1.99"  # no CR (RFC 4253 5.1)
    assert KEX.parse_ident(b"SSH-2.0-Cisco-1.25")[0] == "2.0"  # minus in the software field


def test_parse_ident_accepts_the_longest_legal_line() -> None:
    """RFC 4253 4.2 limits only the whole line: 255 characters including CR LF."""
    line = b"SSH-2.0-" + b"x" * 245 + b"\r"  # 255 bytes with the LF the caller removed
    assert KEX.parse_ident(line) == ("2.0", "SSH-2.0-" + "x" * 245)
    with pytest.raises(KEX.SshError):
        KEX.parse_ident(b"SSH-2.0-" + b"x" * 246 + b"\r")  # 256 bytes


async def test_a_255_byte_identification_line_is_scanned() -> None:
    stream = b"SSH-2.0-" + b"x" * 245 + b"\r\n" + packet(kexinit(ciphers="3des-cbc"))
    summaries, _ = await run("ssh-weak-cipher", stream)
    assert summaries == ["The SSH server offers weak ciphers: 3des-cbc."]


@pytest.mark.parametrize(
    "line",
    [
        b"SSH-2.0-" + b"A" * 300,  # longer than 255 bytes
        b"SSH-2.0-",  # no software version
        b"SSH-x.y-OpenSSH",
        b"SSH-2.0-Open\x00SSH",
        b"SSH-2.0-OpenSSH\x1b[31m",
        "SSH-2.0-Öpen".encode(),
        b"SSH-2.0-OpenSSH\r\r",
    ],
)
def test_parse_ident_refuses(line: bytes) -> None:
    with pytest.raises(KEX.SshError):
        KEX.parse_ident(line)


# --- name-lists and KEXINIT ----------------------------------------------------


def test_parse_name_list() -> None:
    assert KEX.parse_name_list(b"") == ()
    assert KEX.parse_name_list(b"a,b@example.com") == ("a", "b@example.com")


@pytest.mark.parametrize(
    "raw", [b"a,,b", b",a", b"a,", b"a b", b"x" * 65, "ä".encode(), b"a\x00", b"a\x7f"]
)
def test_parse_name_list_refuses(raw: bytes) -> None:
    with pytest.raises(KEX.SshError):
        KEX.parse_name_list(raw)


def test_parse_kexinit() -> None:
    parsed = KEX.parse_kexinit(kexinit(kex="a,b", ciphers="c", macs="d,e"))
    assert parsed.kex == ("a", "b")
    assert parsed.cipher_c2s == parsed.cipher_s2c == ("c",)
    assert parsed.mac_c2s == ("d", "e")


def test_parse_kexinit_refuses_every_truncation_and_bad_lengths() -> None:
    payload = kexinit()
    for cut in range(len(payload) - 4):  # trailing reserved bytes must be there too
        with pytest.raises(KEX.SshError):
            KEX.parse_kexinit(payload[:cut])
    huge = bytes([20]) + bytes(16) + b"\xff\xff\xff\xff" + b"x" * 64
    with pytest.raises(KEX.SshError):
        KEX.parse_kexinit(huge)
    with pytest.raises(KEX.SshError):
        KEX.parse_kexinit(b"\x15" + payload[1:])  # not message 20


async def test_hostile_answers_never_crash_a_plugin() -> None:
    """Corrupted and truncated server answers: no exception, at most one observation."""
    rng = random.Random(4253)
    good = BANNER + packet(kexinit(kex="diffie-hellman-group1-sha1", macs="hmac-md5"))
    for _ in range(500):
        data = bytearray(good)
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        stream = bytes(data[: rng.randint(0, len(data))]) if rng.random() < 0.3 else bytes(data)
        for plugin_id in IDS:
            try:
                summaries, sent = await run(plugin_id, stream)
            except NoResult:
                continue
            assert len(summaries) <= 1 and len(sent) <= 1


# --- the conversation ----------------------------------------------------------


async def test_sends_only_our_identification_and_finds_weak_kex() -> None:
    stream = BANNER + packet(kexinit(kex="curve25519-sha256,diffie-hellman-group1-sha1"))
    summaries, sent = await run("ssh-weak-kex", stream)
    assert sent == [b"SSH-2.0-Sussus_scanner\r\n"]
    assert summaries == [
        "The SSH server offers weak key-exchange methods (RFC 9142 guidance in brackets): "
        "diffie-hellman-group1-sha1 (SHOULD NOT)."
    ]


async def test_lines_before_the_identification_are_skipped() -> None:
    stream = b"Welcome\r\nauthorised use only\r\n" + BANNER + packet(kexinit(kex="rsa1024-sha1"))
    summaries, _ = await run("ssh-weak-kex", stream)
    assert summaries == [
        "The SSH server offers weak key-exchange methods (RFC 9142 guidance in brackets): "
        "rsa1024-sha1 (MUST NOT)."
    ]


async def test_ignore_and_debug_messages_before_kexinit() -> None:
    stream = BANNER + packet(b"\x02" + name_list("x")) + packet(b"\x04\x00" + name_list("d"))
    stream += packet(kexinit(ciphers="aes128-cbc"))
    summaries, _ = await run("ssh-weak-cipher", stream)
    assert summaries == ["The SSH server offers weak ciphers: aes128-cbc."]


@pytest.mark.parametrize("plugin_id", ["ssh-weak-kex", "ssh-weak-cipher", "ssh-weak-mac"])
async def test_up_to_max_packets_ignore_messages_before_kexinit(plugin_id: str) -> None:
    """MAX_PACKETS IGNORE/DEBUG packets are tolerated; one more is refused (case below)."""
    assert module(plugin_id).MAX_PACKETS == 4
    weak = kexinit(kex="diffie-hellman-group1-sha1", ciphers="3des-cbc", macs="hmac-md5")
    stream = BANNER + packet(b"\x02" + name_list("x")) * 4 + packet(weak)
    summaries, _ = await run(plugin_id, stream)
    assert len(summaries) == 1


@pytest.mark.parametrize(
    "stream",
    [
        b"",  # closed at once
        b"Exceeded MaxStartups\r\n",  # OpenSSH when too many logins are pending
        b"Not allowed at this time\r\n",  # OpenSSH 9.8 and later (PerSourcePenalties)
        b"HTTP/1.1 400 Bad Request\r\n\r\n",  # another protocol on the port
        b"\r\n" * 40,  # endless lines, never an identification
        b"x" * 5000,  # no line end
        BANNER,  # closed before KEXINIT
        BANNER + packet(b"\x01" + bytes(12)),  # SSH_MSG_DISCONNECT
        BANNER + b"\x00\x00\x00\x05\x04xxxx",  # packet shorter than 16 bytes
        BANNER + b"\xff\xff\xff\xff\x04",  # absurd length
        BANNER + b"\x00\x00\x01\x00\x04" + b"x" * 10,  # truncated packet
        BANNER + packet(b"\x02") * 5 + packet(kexinit(kex="diffie-hellman-group1-sha1")),
    ],
)
async def test_no_verdict_without_a_well_formed_ssh_server(stream: bytes) -> None:
    for plugin_id in ("ssh-weak-kex", "ssh-weak-cipher", "ssh-weak-mac"):
        detail, sent = await gap(plugin_id, stream)
        assert detail.startswith("no complete SSH answer: ")
        assert sent in ([], [b"SSH-2.0-Sussus_scanner\r\n"])
        if not stream.startswith(b"SSH-"):
            assert sent == []  # nothing is sent to a service that is not SSH


class SlowSession(FakeSession):
    """Each read takes ``delay`` seconds on a fake clock, or all of its wait if less."""

    def __init__(self, stream: bytes, clock: list[float], delay: float | None) -> None:
        super().__init__(stream)
        self.clock, self.delay = clock, delay
        self.waits: list[float] = []

    def _tick(self, wait: float | None) -> None:
        assert wait is not None and wait > 0  # 0 would mean the 5 s default in TcpSession
        self.waits.append(wait)
        self.clock[0] += wait if self.delay is None else min(self.delay, wait)

    async def read_exactly(self, count: int, *, wait: float | None = None) -> bytes:
        self._tick(wait)
        return await super().read_exactly(count)

    async def read_until(
        self, marker: bytes, max_bytes: int = 65536, *, wait: float | None = None
    ) -> bytes:
        self._tick(wait)
        return await super().read_until(marker, max_bytes)


@pytest.mark.parametrize("plugin_id", IDS)
async def test_the_whole_conversation_has_a_deadline(
    plugin_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A server that sends a line just before every read times out must not hold the
    check until the engine's 60 s backstop: the conversation gives up after BUDGET."""
    mod = module(plugin_id)
    clock = [0.0]
    start = datetime(2026, 1, 1, tzinfo=UTC)

    class FakeDatetime(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:  # type: ignore[override]
            assert tz is UTC
            return start + timedelta(seconds=clock[0])

    monkeypatch.setattr(mod, "datetime", FakeDatetime, raising=False)
    banner = b"SSH-1.99-OpenSSH_6.7p1\r\n" if plugin_id == "ssh-protocol-v1" else BANNER
    weak = kexinit(kex="diffie-hellman-group1-sha1", ciphers="3des-cbc", macs="hmac-md5")
    stream = b"Please wait\r\n" * 15 + banner + packet(weak)
    ctx = FakeContext(stream)
    ctx.session = SlowSession(stream, clock, 0.01)  # positive control first
    assert len(await PLUGINS[plugin_id].run(ctx)) == 1  # type: ignore[arg-type]
    clock[0] = 0.0
    ctx = FakeContext(stream)
    ctx.session = SlowSession(stream, clock, None)
    with pytest.raises(NoResult, match="answers too slowly"):
        await PLUGINS[plugin_id].run(ctx)  # type: ignore[arg-type]
    assert clock[0] <= mod.BUDGET == 20.0  # time the server held us


@pytest.mark.parametrize("plugin_id", ["ssh-weak-kex", "ssh-weak-cipher", "ssh-weak-mac"])
async def test_the_deadline_also_covers_the_packet_reads(
    plugin_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A prompt identification, then packets that each arrive just before the read times
    out: the deadline must run out inside read_packet, not after the engine's 60 s."""
    clock = [0.0]
    start = datetime(2026, 1, 1, tzinfo=UTC)

    class FakeDatetime(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:  # type: ignore[override]
            return start + timedelta(seconds=clock[0])

    monkeypatch.setattr(module(plugin_id), "datetime", FakeDatetime, raising=False)
    weak = kexinit(kex="diffie-hellman-group1-sha1", ciphers="3des-cbc", macs="hmac-md5")
    stream = BANNER + packet(b"\x02" + name_list("x")) * 4 + packet(weak)
    ctx = FakeContext(stream)
    ctx.session = SlowSession(stream, clock, 0.01)  # positive control first
    assert len(await PLUGINS[plugin_id].run(ctx)) == 1  # type: ignore[arg-type]
    clock[0] = 0.0
    ctx = FakeContext(stream)
    ctx.session = session = SlowSession(stream, clock, None)
    with pytest.raises(NoResult, match="answers too slowly"):
        await PLUGINS[plugin_id].run(ctx)  # type: ignore[arg-type]
    assert clock[0] <= module(plugin_id).BUDGET
    # The banner (5 s), then header and body reads until 20 s are spent.
    assert len(session.waits) == 4 and session.stream != b""


async def test_protocol_1_only_server_has_no_kexinit_to_read() -> None:
    summaries, sent = await run("ssh-weak-kex", b"SSH-1.5-OpenSSH_6.7p1\n")
    assert summaries == [] and len(sent) == 1


@pytest.mark.parametrize(
    ("banner", "expected"),
    [
        (b"SSH-1.99-OpenSSH_6.7p1\n", "SSH-1.99: it accepts protocol 1 as well as protocol 2."),
        (b"SSH-1.5-OpenSSH_6.7p1\n", "SSH-1.5: it accepts only protocol 1."),
        (b"SSH-2.0-OpenSSH_9.9\r\n", None),
    ],
)
async def test_protocol_v1(banner: bytes, expected: str | None) -> None:
    summaries, _ = await run("ssh-protocol-v1", banner)
    assert summaries == ([f"The SSH server identifies as {expected}"] if expected else [])


# --- which algorithms are weak --------------------------------------------------


def test_weak_kex_selection() -> None:
    names = (
        "curve25519-sha256",
        "diffie-hellman-group14-sha256",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group-exchange-sha1",
        "gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g==",
        "rsa2048-sha256",
        "kex-strict-s-v00@openssh.com",
    )
    assert KEX.weak_kex(names) == [
        "diffie-hellman-group-exchange-sha1 (SHOULD NOT)",
        "gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g== (SHOULD NOT)",
    ]


def test_weak_cipher_selection() -> None:
    weak = module("ssh-weak-cipher").is_weak_cipher
    for name in ("3des-cbc", "aes256-cbc", "rijndael-cbc@lysator.liu.se", "arcfour256", "none",
                 "blowfish-ctr", "3des-ctr", "des-cbc"):  # fmt: skip
        assert weak(name), name
    for name in ("aes128-ctr", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"):
        assert not weak(name), name


def test_weak_mac_selection() -> None:
    mac = module("ssh-weak-mac")
    for name in ("hmac-md5", "hmac-md5-96-etm@openssh.com", "hmac-sha1-96", "umac-64@openssh.com",
                 "umac-64-etm@openssh.com", "hmac-ripemd160-96", "none"):  # fmt: skip
        assert mac.is_weak_mac(name), name
    for name in ("hmac-sha1", "hmac-sha2-256", "hmac-sha2-512-etm@openssh.com",
                 "umac-128@openssh.com"):  # fmt: skip
        assert not mac.is_weak_mac(name), name


async def test_weak_macs_are_not_reported_when_only_aead_ciphers_are_offered() -> None:
    aead = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com"
    summaries, _ = await run(
        "ssh-weak-mac", BANNER + packet(kexinit(ciphers=aead, macs="hmac-md5"))
    )
    assert summaries == []
    mixed = aead + ",aes128-ctr"
    summaries, _ = await run(
        "ssh-weak-mac", BANNER + packet(kexinit(ciphers=mixed, macs="hmac-md5"))
    )
    assert summaries == ["The SSH server offers weak MAC algorithms: hmac-md5."]


def test_the_iana_chacha20_poly1305_name_is_aead() -> None:
    """The IANA registry lists "chacha20-poly1305" without the @openssh.com suffix."""
    mac = module("ssh-weak-mac")
    assert mac.usable_weak(("chacha20-poly1305",), ("hmac-md5",)) == set()
    assert mac.usable_weak(("chacha20-poly1305", "aes128-ctr"), ("hmac-md5",)) == {"hmac-md5"}


def test_plugins_are_plain_plugin_instances() -> None:
    assert all(isinstance(p, Plugin) for p in PLUGINS.values())
