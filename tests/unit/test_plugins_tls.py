"""TLS check family (sussus/plugins_builtin): lab transcripts and the parsing behind them.

Replays every transcript in tests/fixtures/plugins/<tls plugin id>/ with the
same assertions as test_plugin_recordings.py, then tests the hand-built
ClientHello, the ServerHello parser (hostile and malformed answers included)
and the certificate logic directly.
"""

from __future__ import annotations

import ipaddress
import json
import sys
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from sussus.discovery.models import Service
from sussus.net.session import TlsResult
from sussus.plugins.api import Confidence, NoResult, NotRun, Plugin
from sussus.plugins.replay import ReplayContext
from tests.helpers import builtin_plugins

ROOT = Path(__file__).parents[2]
PLUGINS = builtin_plugins("tls_*.py")
FIXTURES = ROOT / "tests" / "fixtures" / "plugins"
RECORDINGS = sorted(p for plugin_id in PLUGINS for p in (FIXTURES / plugin_id).glob("*.json"))
DATA = {path: json.loads(path.read_text(encoding="utf-8")) for path in RECORDINGS}


def module(plugin_id: str) -> ModuleType:
    return sys.modules[type(PLUGINS[plugin_id]).__module__]


LEGACY = module("tls-legacy-protocol")
WEAK = module("tls-weak-cipher")
EXPIRED = module("tls-cert-expired")
SELF = module("tls-cert-self-signed")
NAME = module("tls-cert-hostname-mismatch")
KEY = module("tls-weak-key")


# --- lab recordings -----------------------------------------------------------


def test_family_has_six_plugins_with_recordings() -> None:
    assert set(PLUGINS) == {
        "tls-legacy-protocol",
        "tls-weak-cipher",
        "tls-cert-expired",
        "tls-cert-self-signed",
        "tls-cert-hostname-mismatch",
        "tls-weak-key",
    }
    assert {path.parent.name for path in RECORDINGS} == set(PLUGINS)


def test_every_plugin_has_a_positive_and_a_negative_recording() -> None:
    kinds: dict[str, set[bool]] = {}
    for path in RECORDINGS:
        if "observations" in DATA[path]["expect"]:
            kinds.setdefault(path.parent.name, set()).add(DATA[path]["expect"]["observations"] > 0)
    assert {p for p, k in kinds.items() if k != {True, False}} == set()


@pytest.mark.parametrize("path", RECORDINGS, ids=lambda p: f"{p.parent.name}/{p.stem}")
async def test_replay(path: Path) -> None:
    data: dict[str, Any] = DATA[path]
    plugin = PLUGINS[data["plugin"]]
    assert data["plugin"] == path.parent.name
    ctx = ReplayContext(data)
    assert plugin.applies(ctx.service)
    expect = data["expect"]
    if "not_run" in expect:
        with pytest.raises(NotRun) as skipped:
            await plugin.run(ctx)
        ctx.finish()
        assert not data["events"] and skipped.value.detail == expect["not_run"]
        return
    observations = await plugin.run(ctx)
    ctx.finish()
    assert len(observations) == expect["observations"], expect.get("note", "")
    if "contains" in expect:
        assert any(expect["contains"] in o.summary for o in observations)
    for observation in observations:
        assert observation.summary and observation.confidence
    discriminators = [o.discriminator for o in observations]
    assert len(set(discriminators)) == len(discriminators)  # distinct finding ids


def test_synthetic_recordings_are_labelled() -> None:
    for path in RECORDINGS:
        if "synthetic" in path.stem:
            assert DATA[path]["expect"]["note"].startswith("synthetic:")


# --- applicability --------------------------------------------------------------


def svc(port: int, name: str, *, tls: bool = False, state: str = "open") -> Service:
    return Service(port=port, proto="tcp", state=state, name=name, tls=tls)


@pytest.mark.parametrize("plugin", PLUGINS.values(), ids=lambda p: p.meta.id)
def test_applies_to_tls_services_names_and_ports(plugin: Plugin) -> None:
    assert plugin.applies(svc(8444, "http", tls=True))  # Nmap: name "http", tunnel ssl
    assert plugin.applies(svc(443, "https"))  # connect engine: port table, tls False
    assert plugin.applies(svc(10993, "imaps"))
    assert plugin.applies(svc(636, "unknown"))
    assert not plugin.applies(svc(80, "http"))
    assert not plugin.applies(svc(3389, "ms-wbt-server"))  # RDP: TLS only after X.224
    assert not plugin.applies(svc(443, "https", tls=True, state="open|filtered"))
    assert not plugin.applies(Service(port=443, proto="udp", state="open", name="https"))


# --- ClientHello ----------------------------------------------------------------


def split_hello(record: bytes) -> tuple[int, int, bytes]:
    """(record version, client_version, extensions block) with every length checked."""
    assert record[0] == 22
    assert int.from_bytes(record[3:5], "big") == len(record) - 5
    message = record[5:]
    assert message[0] == 1
    assert int.from_bytes(message[1:4], "big") == len(message) - 4
    body = message[4:]
    assert body[2:34] == bytes(range(32))  # fixed random
    assert body[34] == 0  # no session id
    suites_len = int.from_bytes(body[35:37], "big")
    rest = body[37 + suites_len :]
    assert rest[:2] == b"\x01\x00"
    extensions = rest[2:]
    if extensions:
        assert int.from_bytes(extensions[:2], "big") == len(extensions) - 2
    return int.from_bytes(record[1:3], "big"), int.from_bytes(body[:2], "big"), extensions[2:]


def extension_types(block: bytes) -> list[int]:
    types, i = [], 0
    while i < len(block):
        types.append(int.from_bytes(block[i : i + 2], "big"))
        i += 4 + int.from_bytes(block[i + 2 : i + 4], "big")
    assert i == len(block)
    return types


def test_legacy_hello_layout() -> None:
    suites = tuple(LEGACY.SUITES)
    record_v, client_v, ext = split_hello(LEGACY.client_hello(0x0301, 0x0301, suites, None,
                                                               extensions=True))  # fmt: skip
    assert (record_v, client_v) == (0x0301, 0x0301)
    assert extension_types(ext) == [10, 11]  # no SNI without a hostname, no sig algs < 1.2
    _, client_v, ext = split_hello(
        LEGACY.client_hello(0x0300, 0x0300, suites, b"a.test", extensions=False)
    )
    assert client_v == 0x0300 and ext == b""  # SSL 3.0 has no extensions


def test_weak_cipher_hello_sends_signature_algorithms_only_with_tls12() -> None:
    _, client_v, ext = split_hello(WEAK.client_hello(0x0303, (0x0001,), b"www.lab.test"))
    assert client_v == 0x0303 and extension_types(ext) == [0, 10, 11, 13]
    assert b"\x00\x00\x0cwww.lab.test" in ext  # host_name(0), length 12
    _, client_v, ext = split_hello(WEAK.client_hello(0x0301, (0x0003,), None))
    assert client_v == 0x0301 and extension_types(ext) == [10, 11]


@pytest.mark.parametrize("mod", [LEGACY, WEAK], ids=["legacy", "weak"])
def test_sni_name(mod: ModuleType) -> None:
    assert mod.sni_name("WWW.lab.test.") == b"WWW.lab.test"
    assert mod.sni_name(None) is None
    assert mod.sni_name("172.28.0.40") is None  # RFC 6066: no IP literals
    assert mod.sni_name("fd00:28::10") is None
    assert mod.sni_name("bücher.example") == b"xn--bcher-kva.example"
    assert mod.sni_name("a" * 64 + ".test") is None  # label too long for IDNA


def test_weak_cipher_classes_do_not_overlap() -> None:
    seen: set[int] = set()
    for _label, _why, version, suites in WEAK.CLASSES:
        assert version in WEAK.VERSION_NAMES
        assert not seen & set(suites)
        seen |= set(suites)
    assert WEAK.SCSV not in seen


# --- ServerHello parsing ----------------------------------------------------------


def server_hello(version: int = 0x0301, suite: int = 0xC013, sid: bytes = b"") -> bytes:
    body = version.to_bytes(2, "big") + bytes(32) + bytes([len(sid)]) + sid
    body += suite.to_bytes(2, "big") + b"\x00"
    return b"\x02" + len(body).to_bytes(3, "big") + body


def record(content: bytes, ctype: int = 22, version: int = 0x0301) -> bytes:
    return bytes([ctype]) + version.to_bytes(2, "big") + len(content).to_bytes(2, "big") + content


@pytest.mark.parametrize("mod", [LEGACY, WEAK], ids=["legacy", "weak"])
def test_parse_server_hello(mod: ModuleType) -> None:
    hello = server_hello(0x0302, 0x002F, sid=bytes(32))
    assert mod.parse_server_hello(hello) == (0x0302, 0x002F)
    assert mod.parse_server_hello(hello + b"\x0b\x00\x00\x00") == (0x0302, 0x002F)
    assert mod.parse_server_hello(hello[:3]) is None
    assert mod.parse_server_hello(hello[:20]) is None  # needs more bytes
    for bad in (
        b"\x0b" + hello[1:],  # not a ServerHello
        b"\x02\x00\x00\x05" + bytes(5),  # too short to be one
        b"\x02\xff\xff\xff",  # longer than we would ever read
        server_hello(sid=bytes(33)),  # session_id longer than 32
        b"\x02\x00\x00\x26" + bytes(34) + b"\x20" + bytes(3),  # sid runs past the end
    ):
        with pytest.raises(ValueError):
            mod.parse_server_hello(bad)


class Reset(bytes):
    """What the server sends before it resets the connection."""


class FakeSession:
    """Serves a byte stream to read_exactly, like TcpSession: fewer bytes at EOF, and an
    error for a reset with nothing before it."""

    def __init__(self, stream: bytes) -> None:
        self.reset = isinstance(stream, Reset)
        self.stream = stream
        self.sent: list[bytes] = []
        self.timed_out = False

    async def send(self, data: bytes) -> None:
        self.sent.append(data)

    async def read(self, max_bytes: int = 4096, *, wait: float | None = None) -> bytes:
        return await self.read_exactly(max_bytes)

    async def read_exactly(self, count: int, *, wait: float | None = None) -> bytes:
        assert 1 <= count <= 256 * 1024  # TcpSession refuses other sizes
        data, self.stream = self.stream[:count], self.stream[count:]
        if self.reset and not data:
            raise ConnectionResetError
        return data

    async def read_until(
        self, marker: bytes, max_bytes: int = 65536, *, wait: float | None = None
    ) -> bytes:
        raise AssertionError("not used")


ANSWERS = [
    (record(server_hello()), ("hello", 0x0301, 0xC013)),
    (record(b"\x02\x28", ctype=21), ("alert", 0, 40)),
    (record(b"\x02", ctype=21), ("alert", 0, 0)),
    # A warning (OpenSSL sends unrecognized_name so) is followed by the real answer ...
    (record(b"\x01\x70", ctype=21) + record(server_hello()), ("hello", 0x0301, 0xC013)),
    (record(b"\x01\x70", ctype=21) + record(b"\x02\x28", ctype=21), ("alert", 0, 40)),
    (record(b"\x01\x70", ctype=21), ("closed", 0, 0)),
    (record(b"\x01\x00", ctype=21), ("alert", 0, 0)),  # ... except close_notify
    (b"", ("closed", 0, 0)),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n", ("not-tls", 0, 0)),
    (b"SSH-2.0-OpenSSH_9.2\r\n", ("not-tls", 0, 0)),
    (b"\x16\x02\x00\x00\x10", ("not-tls", 0, 0)),  # major version is not 3
    (b"\x16\x03", ("malformed", 0, 0)),  # EOF inside the header
    (b"\x16\x03\x01\x00\x00", ("malformed", 0, 0)),  # empty record
    (b"\x16\x03\x01\xff\xff" + bytes(100), ("malformed", 0, 0)),  # over 2^14 + 2048
    (record(server_hello())[:30], ("malformed", 0, 0)),  # truncated record
    (record(b"\x0b\x00\x00\x02ab"), ("malformed", 0, 0)),  # Certificate first
    (record(server_hello()[:10]), ("malformed", 0, 0)),  # then EOF
    (record(server_hello()[:10]) + record(server_hello()[10:]), ("hello", 0x0301, 0xC013)),
    (b"".join(record(server_hello()[i : i + 2]) for i in range(0, 8, 2)), ("malformed", 0, 0)),
]


@pytest.mark.parametrize("mod", [LEGACY, WEAK], ids=["legacy", "weak"])
@pytest.mark.parametrize(("stream", "expected"), ANSWERS)
async def test_read_answer(mod: ModuleType, stream: bytes, expected: tuple[str, int, int]) -> None:
    deadline = mod.now() + mod.BUDGET
    assert await mod.read_answer(FakeSession(stream), deadline) == expected


SILENT = b"(nothing, and the time runs out)"


class FakeContext:
    """Answers each TCP session with the next scripted stream (or OSError).

    ``speaks_tls``: whether an ordinary handshake works; None when none may be made."""

    def __init__(
        self,
        answers: list[bytes | OSError],
        hostname: str | None = None,
        *,
        speaks_tls: bool | None = None,
    ) -> None:
        self.answers = list(answers)
        self.speaks_tls = speaks_tls
        self.handshakes = 0
        self.sessions: list[FakeSession] = []
        self.hostname = hostname
        self.address = "172.28.0.40"
        self.service = svc(443, "https")

    @asynccontextmanager
    async def _tcp(self) -> AsyncIterator[FakeSession]:
        answer = self.answers.pop(0)
        if isinstance(answer, OSError):
            raise answer
        session = FakeSession(b"" if answer == SILENT else answer)
        session.timed_out = answer == SILENT
        self.sessions.append(session)
        yield session

    def tcp(self) -> AbstractAsyncContextManager[FakeSession]:
        return self._tcp()

    async def tls(self) -> TlsResult:
        assert self.speaks_tls is not None, "no handshake is needed here"
        self.handshakes += 1
        if not self.speaks_tls:
            raise ConnectionResetError
        return TlsResult("TLSv1.3", "TLS_AES_256_GCM_SHA384", 256, None)


ALERT = record(b"\x02\x46", ctype=21)
NO_NAME = record(b"\x02\x70", ctype=21)  # unrecognized_name


async def test_legacy_reports_only_exact_version_with_an_offered_suite() -> None:
    plugin = PLUGINS["tls-legacy-protocol"]
    ctx = FakeContext([
        record(server_hello(0x0301, 0xC013)),  # SSL 3.0 offered, TLS 1.0 answer: not SSL 3.0
        record(server_hello(0x0301, 0x00FF)),  # the SCSV is not a cipher suite
        record(server_hello(0x0302, 0x002F)),  # TLS 1.1 accepted
    ])  # fmt: skip
    observations = await plugin.run(ctx)  # type: ignore[arg-type]
    assert [o.discriminator for o in observations] == ["TLS 1.1"]
    assert "TLS_RSA_WITH_AES_128_CBC_SHA" in observations[0].excerpt
    assert observations[0].confidence is Confidence.CONFIRMED


async def test_legacy_reports_ssl3_from_a_hand_built_answer() -> None:
    # Not plantable in the lab (no SSL 3.0 in OpenSSL 3.0): a ServerHello built
    # from RFC 6101 s5.6.1.3 stands in for a real server.
    ctx = FakeContext([record(server_hello(0x0300, 0x000A), version=0x0300), ALERT, ALERT])
    observations = await PLUGINS["tls-legacy-protocol"].run(ctx)  # type: ignore[arg-type]
    assert [o.discriminator for o in observations] == ["SSL 3.0"]
    assert "RFC 7568" in observations[0].summary


async def test_weak_cipher_reports_classes_the_lab_cannot_plant() -> None:
    # RC4, single DES, 3DES and EXPORT are absent from the lab's OpenSSL 3.0.
    labels = [label for label, *_ in WEAK.CLASSES]
    chosen = {"EXPORT": (0x0301, 0x0003), "DES/IDEA": (0x0302, 0x0009), "3DES": (0x0303, 0xC012)}
    answers: list[bytes | OSError] = [
        record(server_hello(*chosen[label])) if label in chosen else ALERT for label in labels
    ]
    observations = await PLUGINS["tls-weak-cipher"].run(FakeContext(answers))  # type: ignore[arg-type]
    assert [o.discriminator for o in observations] == ["EXPORT", "DES/IDEA", "3DES"]
    assert "TLS_RSA_EXPORT_WITH_RC4_40_MD5 under TLS 1.0" in observations[0].summary


async def test_legacy_sends_sni_only_for_a_hostname() -> None:
    ctx = FakeContext([ALERT] * 3, hostname="tls-weak.lab.test")
    assert await PLUGINS["tls-legacy-protocol"].run(ctx) == []  # type: ignore[arg-type]
    ssl3, tls10, _ = (s.sent[0] for s in ctx.sessions)
    assert b"tls-weak.lab.test" not in ssl3 and b"tls-weak.lab.test" in tls10


@pytest.mark.parametrize("plugin_id", ["tls-legacy-protocol", "tls-weak-cipher"])
async def test_stops_at_the_first_answer_that_is_not_tls(plugin_id: str) -> None:
    ctx = FakeContext([b"HTTP/1.1 400 Bad Request\r\n\r\n"])
    assert await PLUGINS[plugin_id].run(ctx) == []  # type: ignore[arg-type]
    assert len(ctx.sessions) == 1


@pytest.mark.parametrize("plugin_id", ["tls-legacy-protocol", "tls-weak-cipher"])
@pytest.mark.parametrize(
    ("first", "rest", "speaks_tls", "judged"),
    [
        # A reset or a close is a refusal once another answer shows a TLS server ...
        (Reset(), ALERT, None, True),
        (b"", ALERT, None, True),
        # ... or an ordinary handshake does (Windows resets old versions, no alert).
        (Reset(), Reset(), True, True),
        (b"", b"", True, True),
        (b"", Reset(), False, False),
        # ... but not one that came before the question, or inside the answer.
        (ConnectionResetError(), ALERT, None, False),
        (Reset(record(server_hello())[:5]), ALERT, None, False),
        (Reset(record(server_hello()[:10])), ALERT, None, False),
        # Silence is no refusal, whatever the other probes say.
        (SILENT, ALERT, None, False),
        (SILENT, SILENT, None, False),
        (TimeoutError(), ALERT, None, False),
        (ConnectionRefusedError(), ConnectionRefusedError(), None, False),
        (record(server_hello())[:30], ALERT, None, False),  # half a ServerHello
        # "I have no certificate for that name" says nothing about the version or suite,
        # unless the same name works in an ordinary handshake.
        (NO_NAME, NO_NAME, False, False),
        (NO_NAME, ALERT, False, False),
        (NO_NAME, NO_NAME, True, True),
    ],
)
async def test_what_counts_as_a_refusal(
    plugin_id: str,
    first: bytes | OSError,
    rest: bytes | OSError,
    speaks_tls: bool | None,
    judged: bool,
) -> None:
    count = 3 if plugin_id == "tls-legacy-protocol" else len(WEAK.CLASSES)
    ctx = FakeContext([first, *[rest] * (count - 1)], speaks_tls=speaks_tls)
    if judged:
        assert await PLUGINS[plugin_id].run(ctx) == []  # type: ignore[arg-type]
    else:
        with pytest.raises(NoResult, match=r"answer to the ClientHello for (SSL|NULL)"):
            await PLUGINS[plugin_id].run(ctx)  # type: ignore[arg-type]
    assert ctx.handshakes == (0 if speaks_tls is None else 1)


async def test_silence_for_one_version_keeps_the_finding_for_another() -> None:
    ctx = FakeContext([SILENT, record(server_hello(0x0301, 0x002F)), ALERT])
    with pytest.raises(NoResult, match=r"ClientHello for SSL 3\.0$") as raised:
        await PLUGINS["tls-legacy-protocol"].run(ctx)  # type: ignore[arg-type]
    assert [o.discriminator for o in raised.value.observations] == ["TLS 1.0"]


async def test_a_tls_service_named_after_its_inner_protocol_is_still_a_gap() -> None:
    # Nmap calls HTTPS "http" with a tunnel: that name must not turn silence into "clean".
    ctx = FakeContext([SILENT] * 3)
    ctx.service = svc(8443, "http", tls=True).model_copy(update={"detection": "probed"})
    with pytest.raises(NoResult):
        await PLUGINS["tls-legacy-protocol"].run(ctx)  # type: ignore[arg-type]


async def test_weak_cipher_ignores_a_suite_it_did_not_offer() -> None:
    answers: list[bytes | OSError] = [ALERT] * len(WEAK.CLASSES)
    answers[0] = record(server_hello(0x0303, 0xC02F))  # NULL offered, GCM chosen
    answers[3] = record(server_hello(0x0303, 0x0005))  # RC4 offered and chosen
    answers[4] = record(server_hello(0x0399, 0x0009))  # DES chosen under an unknown version
    observations = await PLUGINS["tls-weak-cipher"].run(FakeContext(answers))  # type: ignore[arg-type]
    assert [o.discriminator for o in observations] == ["RC4"]
    assert "TLS_RSA_WITH_RC4_128_SHA" in observations[0].summary


GARBAGE = b"\x00\x00\x00\x00\x00"  # e.g. a middlebox answering one probe


async def test_a_non_tls_answer_after_a_finding_keeps_the_finding() -> None:
    # Review finding: "not-tls" on a later probe used to discard confirmed results.
    ctx = FakeContext([ALERT, record(server_hello(0x0301, 0x002F)), GARBAGE])
    observations = await PLUGINS["tls-legacy-protocol"].run(ctx)  # type: ignore[arg-type]
    assert [o.discriminator for o in observations] == ["TLS 1.0"]
    ctx = FakeContext([record(server_hello(0x0303, 0x0001)), GARBAGE, *[ALERT] * 4])
    observations = await PLUGINS["tls-weak-cipher"].run(ctx)  # type: ignore[arg-type]
    assert [o.discriminator for o in observations] == ["NULL"]
    assert len(ctx.sessions) == 2  # no probes after the non-TLS answer


class FakeClock:
    def __init__(self) -> None:
        self.time = datetime(2026, 12, 2, tzinfo=UTC)
        self.waits: list[float] = []

    def now(self) -> datetime:
        return self.time

    def elapsed(self) -> float:
        return (self.time - datetime(2026, 12, 2, tzinfo=UTC)).total_seconds()


class DripSession(FakeSession):
    """A peer that sends each requested piece after DRIP seconds (below READ_WAIT)."""

    DRIP = 4.0

    def __init__(self, stream: bytes, clock: FakeClock) -> None:
        super().__init__(stream)
        self.clock = clock

    async def read_exactly(self, count: int, *, wait: float | None = None) -> bytes:
        assert wait is not None
        self.clock.waits.append(wait)
        if not self.stream or wait < self.DRIP:
            self.clock.time += timedelta(seconds=wait)  # the read times out
            return b""
        self.clock.time += timedelta(seconds=self.DRIP)
        return await super().read_exactly(count)


class DripContext(FakeContext):
    """Answers with the scripted streams, then with a drip-feeding peer for every probe."""

    def __init__(self, answers: list[bytes | OSError], clock: FakeClock) -> None:
        super().__init__(answers)
        self.clock = clock

    @asynccontextmanager
    async def _tcp(self) -> AsyncIterator[FakeSession]:
        if self.answers:
            async with super()._tcp() as session:
                yield session
            return
        # Four one-byte handshake records: never a complete ServerHello.
        drip = b"".join(record(server_hello()[i : i + 1]) for i in range(4))
        session = DripSession(drip, self.clock)
        self.sessions.append(session)
        yield session


@pytest.mark.parametrize("plugin_id", ["tls-legacy-protocol", "tls-weak-cipher"])
async def test_drip_feeding_peer_cannot_outlast_the_budget(
    plugin_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Review finding: 4 s per piece kept each read under READ_WAIT, and the plugin
    # ran for 96 s (legacy) or about 190 s (weak cipher) against the engine's 60 s.
    mod, clock = module(plugin_id), FakeClock()
    monkeypatch.setattr(mod, "now", clock.now)
    with pytest.raises(NoResult):  # nothing confirmed: "no result", not "nothing found"
        await PLUGINS[plugin_id].run(DripContext([], clock))  # type: ignore[arg-type]
    assert clock.elapsed() <= mod.BUDGET.total_seconds() + mod.MIN_WAIT
    assert all(mod.MIN_WAIT <= wait <= mod.READ_WAIT for wait in clock.waits)
    assert min(clock.waits) < mod.READ_WAIT  # the last waits were cut to the budget


async def test_budget_keeps_what_was_confirmed_before_the_slow_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = FakeClock()
    monkeypatch.setattr(LEGACY, "now", clock.now)
    ctx = DripContext([ALERT, record(server_hello(0x0301, 0x002F))], clock)
    with pytest.raises(NoResult, match=r"TLS 1\.1") as raised:  # a gap, next to the finding
        await PLUGINS["tls-legacy-protocol"].run(ctx)  # type: ignore[arg-type]
    assert [o.discriminator for o in raised.value.observations] == ["TLS 1.0"]
    clock = FakeClock()
    monkeypatch.setattr(WEAK, "now", clock.now)
    ctx = DripContext([record(server_hello(0x0303, 0x0001))], clock)
    with pytest.raises(NoResult, match="the rest") as raised:
        await PLUGINS["tls-weak-cipher"].run(ctx)  # type: ignore[arg-type]
    assert [o.discriminator for o in raised.value.observations] == ["NULL"]
    assert len(ctx.sessions) < len(WEAK.CLASSES)  # it stopped probing


# --- certificates -------------------------------------------------------------------

NOW = datetime(2026, 12, 2, tzinfo=UTC)


def make_cert(
    cn: str = "www.lab.test",
    *,
    key: Any = None,
    issuer_key: Any = None,
    issuer: str | None = None,
    san: list[x509.GeneralName] | None = None,
    start: datetime = NOW - timedelta(days=1),
    end: datetime = NOW + timedelta(days=365),
) -> x509.Certificate:
    key = key or ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer or cn)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
    )
    if san is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    signer = issuer_key or key
    algorithm = None if isinstance(signer, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return builder.sign(signer, algorithm)


def test_validity_problems() -> None:
    assert EXPIRED.validity_problems(make_cert(), NOW) == []
    expired = make_cert(start=NOW - timedelta(days=30), end=NOW - timedelta(days=3))
    old = EXPIRED.validity_problems(expired, NOW)
    assert [o.discriminator for o in old] == ["expired"] and "3 days ago" in old[0].summary
    future = EXPIRED.validity_problems(make_cert(start=NOW + timedelta(days=10)), NOW)
    assert [o.discriminator for o in future] == ["not-yet-valid"]
    assert future[0].title == "TLS certificate not yet valid"


def test_self_signed_detection() -> None:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    assert SELF.self_signed(make_cert()) is Confidence.CONFIRMED
    assert SELF.self_signed(make_cert(key=ed25519.Ed25519PrivateKey.generate())) is (
        Confidence.CONFIRMED
    )
    # A CA-issued leaf: different issuer name.
    assert SELF.self_signed(make_cert(issuer="Lab CA", issuer_key=ca_key)) is None
    # Same name as the subject but signed by another key: a CA that shares the name.
    assert SELF.self_signed(make_cert(issuer_key=ca_key)) is None


RSA_2048 = rsa.generate_private_key(65537, 2048)


@pytest.mark.parametrize(
    ("leaf_key", "issuer_key"),
    [
        (RSA_2048, ec.generate_private_key(ec.SECP256R1())),  # the reviewer's case 8
        (ec.generate_private_key(ec.SECP256R1()), RSA_2048),
        (RSA_2048, ed25519.Ed25519PrivateKey.generate()),
        (ed25519.Ed25519PrivateKey.generate(), ec.generate_private_key(ec.SECP384R1())),
    ],
    ids=["rsa-leaf-ecdsa-sig", "ec-leaf-rsa-sig", "rsa-leaf-ed25519-sig", "ed25519-leaf-ecdsa"],
)
async def test_a_signature_of_another_key_type_is_not_self_signed(
    leaf_key: Any, issuer_key: Any
) -> None:
    # Review finding: the leaf has the CA's DN and no AKI, so the key-identifier
    # fallback said "probable", although its own key cannot have made the signature.
    cert = make_cert("Corp CA", key=leaf_key, issuer_key=issuer_key, issuer="Corp CA")
    assert SELF.signed_by_own_key(cert) is False
    assert SELF.self_signed(cert) is None

    class Ctx(FakeContext):
        async def tls(self) -> TlsResult:
            return TlsResult("TLSv1.2", "X", 128, cert.public_bytes(Encoding.DER))

    assert await PLUGINS["tls-cert-self-signed"].run(Ctx([])) == []  # type: ignore[arg-type]


PSS_SHA1 = (FIXTURES / "tls-weak-key" / "pss_sha1_selfsigned.der").read_bytes()


def test_pss_certificates() -> None:
    # pss_sha1_selfsigned.der (certificate only, the key was thrown away), made with
    # OpenSSL 3.5.7 because cryptography refuses to sign with SHA-1:
    #   openssl req -new -x509 -key k.pem -subj "/CN=pss-sha1.lab.test" -days 36500
    #     -sha1 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:20 -outform DER
    cert = x509.load_der_x509_certificate(PSS_SHA1)
    assert SELF.self_signed(cert) is Confidence.CONFIRMED  # PSS is in the RSA family
    found = KEY.weaknesses(cert)
    assert [o.discriminator for o in found] == ["signature"]  # review finding: was []
    assert "SHA-1 with RSASSA-PSS" in found[0].summary
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    builder = (
        x509.CertificateBuilder()
        .subject_name(cert.subject)
        .issuer_name(cert.subject)
        .public_key(RSA_2048.public_key())
        .serial_number(1)
        .not_valid_before(NOW)
        .not_valid_after(NOW + timedelta(days=1))
    )
    strong = builder.sign(RSA_2048, hashes.SHA256(), rsa_padding=pss)
    assert KEY.weaknesses(strong) == []
    assert SELF.self_signed(strong) is Confidence.CONFIRMED


@pytest.mark.filterwarnings("ignore::cryptography.utils.CryptographyDeprecationWarning")
def test_self_signed_falls_back_to_key_identifiers() -> None:
    # DSA signatures are not checked by the plugin: the key identifiers decide.
    key = dsa.generate_private_key(2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dsa.lab.test")])
    other = ec.generate_private_key(ec.SECP256R1())

    def build(aki_key: Any) -> x509.Certificate:
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(7)
            .not_valid_before(NOW)
            .not_valid_after(NOW + timedelta(days=1))
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        )
        if aki_key is not None:
            aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(aki_key.public_key())
            builder = builder.add_extension(aki, critical=False)
        return builder.sign(key, hashes.SHA256())

    assert SELF.self_signed(build(None)) is Confidence.PROBABLE
    assert SELF.self_signed(build(key)) is Confidence.PROBABLE
    assert SELF.self_signed(build(other)) is None  # names another issuer key


def test_hostile_certificate_text_is_cleaned() -> None:
    cert = make_cert("evil\r\nInjected: yes\x1b[31m")
    observations = EXPIRED.validity_problems(cert, NOW + timedelta(days=400))
    assert "\n" not in observations[0].summary and "\x1b" not in observations[0].summary
    assert len(EXPIRED.clean("x" * 5000)) == 200


async def test_garbage_certificate_is_a_plugin_error_not_a_finding() -> None:
    class Ctx(FakeContext):
        async def tls(self) -> TlsResult:
            return TlsResult("TLSv1.2", "X", 128, b"\x30\x03\x02\x01\x00")

    for plugin_id in ("tls-cert-expired", "tls-cert-self-signed", "tls-weak-key"):
        with pytest.raises(ValueError):
            await PLUGINS[plugin_id].run(Ctx([]))  # type: ignore[arg-type]


async def test_no_certificate_means_nothing_to_check() -> None:
    class Ctx(FakeContext):
        async def tls(self) -> TlsResult:
            return TlsResult("TLSv1.2", "AECDH-AES128-SHA", 128, None)

    for plugin_id in ("tls-cert-expired", "tls-cert-self-signed", "tls-weak-key"):
        assert await PLUGINS[plugin_id].run(Ctx([])) == []  # type: ignore[arg-type]
    hostname_ctx = Ctx([], hostname="www.lab.test")
    assert await PLUGINS["tls-cert-hostname-mismatch"].run(hostname_ctx) == []  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("presented", "reference", "result"),
    [
        ("www.lab.test", "www.lab.test", True),
        ("WWW.LAB.TEST.", "www.lab.test", True),
        ("*.lab.test", "www.lab.test", True),
        ("*.lab.test", "a.b.lab.test", False),  # one label only
        ("*.lab.test", "lab.test", False),
        ("*.test", "lab.test", False),  # would cover a whole top-level domain
        ("w*.lab.test", "www.lab.test", False),  # partial wildcard: invalid (RFC 9525)
        ("*w.lab.test", "www.lab.test", False),
        ("*.*.lab.test", "a.b.lab.test", False),
        ("www.*.test", "www.lab.test", False),
        ("lab.test", "www.lab.test", False),
        ("www.lab.test.evil", "www.lab.test", False),
        ("www..lab.test", "www..lab.test", False),
        ("bücher.example", "xn--bcher-kva.example", False),  # dNSName must be A-labels
        ("xn--bcher-kva.example", "xn--bcher-kva.example", True),
        ("", "www.lab.test", False),
    ],
)
def test_hostname_matching(presented: str, reference: str, result: bool) -> None:
    assert NAME.matches(presented, reference) is result


def test_reference_name() -> None:
    assert NAME.reference_name("WWW.Lab.Test.") == "www.lab.test"
    assert NAME.reference_name("bücher.example") == "xn--bcher-kva.example"
    assert NAME.reference_name("172.28.0.40") is None
    assert NAME.reference_name("a" * 64 + ".test") is None


def test_presented_names_use_cn_only_without_san_identifiers() -> None:
    dns = x509.DNSName("www.lab.test")
    ip = x509.IPAddress(ipaddress.ip_address("172.28.0.41"))
    assert NAME.presented_names(make_cert("cn.lab.test", san=[dns])) == ["www.lab.test"]
    assert NAME.presented_names(make_cert("cn.lab.test")) == ["cn.lab.test"]
    assert NAME.presented_names(make_cert("cn.lab.test", san=[ip])) == ["cn.lab.test"]
    uri = x509.UniformResourceIdentifier("https://www.lab.test/")
    assert NAME.presented_names(make_cert("cn.lab.test", san=[uri])) == []


@pytest.mark.parametrize("hostname", [None, "192.0.2.5", "a..example.test"])
async def test_hostname_check_needs_a_hostname(hostname: str | None) -> None:
    ctx = FakeContext([], hostname=hostname)  # no tls() call may happen
    with pytest.raises(NotRun, match="needs a host name in scope"):
        await PLUGINS["tls-cert-hostname-mismatch"].run(ctx)  # type: ignore[arg-type]


def test_weak_key_thresholds() -> None:
    small_ec = make_cert(key=ec.generate_private_key(ec.SECP192R1()))
    assert [o.discriminator for o in KEY.weaknesses(small_ec)] == ["key"]
    assert "secp192r1" in KEY.weaknesses(small_ec)[0].summary
    assert KEY.weaknesses(make_cert(key=ec.generate_private_key(ec.SECP224R1()))) == []
    assert KEY.weaknesses(make_cert(key=rsa.generate_private_key(65537, 2048))) == []
    assert KEY.weaknesses(make_cert(key=ed25519.Ed25519PrivateKey.generate())) == []
    small_rsa = make_cert(key=rsa.generate_private_key(65537, 1024))
    assert [o.discriminator for o in KEY.weaknesses(small_rsa)] == ["key"]
