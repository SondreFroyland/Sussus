"""The "services" check family (sussus/plugins_builtin) against lab recordings.

Every transcript in tests/fixtures/plugins/<id>/ for these plugins is
replayed (same assertions as test_plugin_recordings.py). Some nfs-exports
transcripts are synthetic (no NFS server in the lab); their notes say so.
The parsing tests feed hostile and malformed answers: a target is untrusted.
"""

from __future__ import annotations

import base64
import json
import struct
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from sussus.discovery.models import Service
from sussus.plugins.api import MAX_SCRIPT_OUTPUT, NoResult, Observation
from sussus.plugins.replay import ReplayContext
from tests.helpers import builtin_plugins

REPO = Path(__file__).parents[2]
FIXTURES = REPO / "tests" / "fixtures" / "plugins"
PLUGINS = builtin_plugins(
    "docker_api_*.py",
    "elasticsearch_*.py",
    "ftp_*.py",
    "memcached_*.py",
    "mongodb_*.py",
    "nfs_*.py",
    "rsync_*.py",
    "telnet_*.py",
    "vnc_*.py",
)
RECORDINGS = sorted(path for pid in PLUGINS for path in (FIXTURES / pid).glob("*.json"))
DATA = {path: json.loads(path.read_text(encoding="utf-8")) for path in RECORDINGS}


def module(plugin_id: str) -> ModuleType:
    return sys.modules[type(PLUGINS[plugin_id]).__module__]


def test_the_family_is_complete() -> None:
    assert set(PLUGINS) == {
        "docker-api-exposed",
        "elasticsearch-no-auth",
        "ftp-anonymous",
        "memcached-no-auth",
        "mongodb-no-auth",
        "nfs-exports",
        "rsync-modules-listed",
        "telnet-cleartext",
        "vnc-no-auth",
    }


def test_every_plugin_has_a_positive_and_a_negative_recording() -> None:
    kinds: dict[str, set[bool]] = {pid: set() for pid in PLUGINS}
    for path in RECORDINGS:
        assert DATA[path]["plugin"] == path.parent.name
        if "no_result" not in DATA[path]["expect"]:
            kinds[path.parent.name].add(DATA[path]["expect"]["observations"] > 0)
    assert {pid for pid, seen in kinds.items() if seen != {True, False}} == set()


def test_synthetic_transcripts_say_so() -> None:
    for path in RECORDINGS:
        synthetic = DATA[path]["expect"].get("note", "").startswith("SYNTHETIC")
        assert synthetic == ("_synthetic" in path.stem), path


@pytest.mark.parametrize("path", RECORDINGS, ids=lambda p: f"{p.parent.name}/{p.stem}")
async def test_replay(path: Path) -> None:
    data: dict[str, Any] = DATA[path]
    plugin = PLUGINS[data["plugin"]]
    ctx = ReplayContext(data)
    assert plugin.applies(ctx.service)
    expect = data["expect"]
    if "no_result" in expect:
        assert await gap(ctx, data["plugin"]) == expect["no_result"]
        return
    observations = await plugin.run(ctx)
    ctx.finish()
    assert len(observations) == expect["observations"], expect.get("note", "")
    if "contains" in expect:
        assert any(expect["contains"] in o.summary for o in observations)
    for observation in observations:
        assert observation.summary and observation.confidence


async def gap(ctx: ReplayContext, plugin_id: str) -> str:
    """The reason a check gives when it cannot tell (a coverage gap, not "not found")."""
    with pytest.raises(NoResult) as raised:
        await PLUGINS[plugin_id].run(ctx)
    ctx.finish()
    return raised.value.detail


# --- Hand-made transcripts with hostile answers --------------------------------


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def transcript(plugin_id: str, name: str, port: int, events: list[dict[str, Any]]) -> ReplayContext:
    service = {"port": port, "proto": "tcp", "state": "open", "name": name, "tls": False}
    return ReplayContext(
        {
            "format": 1,
            "plugin": plugin_id,
            "address": "192.0.2.1",
            "hostname": None,
            "service": service,
            "events": events,
        }
    )


def tcp(*steps: tuple[Any, ...]) -> dict[str, Any]:
    """Steps: ("send", data), ("read_until", marker, max, data), (op, data, max)."""
    out: list[dict[str, Any]] = []
    for step in steps:
        if step[0] == "send":
            out.append({"op": "send", "data": b64(step[1])})
        elif step[0] == "read_until":
            _, marker, size, data = step
            out.append({"op": "read_until", "marker": b64(marker), "max": size, "data": b64(data)})
        else:
            op, data, size = step
            out.append({"op": op, "max": size, "data": b64(data)})
    return {"type": "tcp", "steps": out}


def http(path: str, status: int, body: bytes) -> dict[str, Any]:
    response = {
        "url": f"http://192.0.2.1{path}",
        "status": status,
        "headers": [],
        "body": b64(body),
        "truncated": False,
        "blocked_redirect": None,
    }
    return {
        "type": "http",
        "method": "GET",
        "path": path,
        "headers": {},
        "follow_redirects": False,
        "response": response,
    }


class OneAnswer:
    """A context whose service gives ``answer`` to whatever is asked, then nothing."""

    hostname = None
    address = "192.0.2.1"

    def __init__(self, service: Service, answer: bytes) -> None:
        self.service = service
        self.answer = answer
        self.timed_out = False

    @asynccontextmanager
    async def tcp(self) -> AsyncIterator[OneAnswer]:
        yield self

    async def send(self, data: bytes) -> None:
        pass

    async def read(self, max_bytes: int = 4096, *, wait: float | None = None) -> bytes:
        out, self.answer = self.answer[:max_bytes], self.answer[max_bytes:]
        return out

    async def read_exactly(self, count: int, *, wait: float | None = None) -> bytes:
        return await self.read(count)

    async def read_until(
        self, marker: bytes, max_bytes: int = 65536, *, wait: float | None = None
    ) -> bytes:
        end = self.answer.find(marker)
        return await self.read(end + len(marker) if end >= 0 else len(self.answer))


def first_answer(name: str, port: int, answer: bytes) -> Any:
    return OneAnswer(Service(port=port, proto="tcp", state="open", name=name), answer)


async def run(ctx: ReplayContext, plugin_id: str) -> int:
    observations = await PLUGINS[plugin_id].run(ctx)
    ctx.finish()
    return len(observations)


# FTP


def test_ftp_reply_parser() -> None:
    parse = module("ftp-anonymous").parse_reply
    assert parse(b"220 ready\r\n") == (220, ["220 ready"], 11)
    multi = b"230-Welcome\r\n text\r\n230 Login successful.\r\n221 x\r\n"
    code, lines, used = parse(multi)
    assert code == 230 and len(lines) == 3 and multi[used:] == b"221 x\r\n"
    assert parse(b"230-Welcome\r\n") is True  # more to come
    assert parse(b"22") is True
    assert parse(b"") is True
    assert parse(b"SSH-2.0-OpenSSH\r\n") is None
    assert parse(b"x" * 600) is None  # an endless first line is not FTP
    assert parse(b"999 nope\r\n") is None


async def test_ftp_not_ftp_and_refusals() -> None:
    plugin = "ftp-anonymous"
    garbage = transcript(
        plugin, "ftp", 21, [tcp(("read_until", b"\n", 4096, b"\x00\xff garbage\n"))]
    )
    assert await run(garbage, plugin) == 0
    busy = transcript(
        plugin, "ftp", 21, [tcp(("read_until", b"\n", 4096, b"421 Too many users\r\n"))]
    )
    assert await gap(busy, plugin) == "no service: greeted with '421 Too many users'"
    # 331 then 530: anonymous refused.
    refused = transcript(
        plugin,
        "ftp",
        21,
        [
            tcp(
                ("read_until", b"\n", 4096, b"220 hi\r\n"),
                ("send", b"USER anonymous\r\n"),
                ("read_until", b"\n", 4096, b"331 pw\r\n"),
                ("send", b"PASS sussus@scan.invalid\r\n"),
                ("read_until", b"\n", 4096, b"530 no\r\n"),
                ("send", b"QUIT\r\n"),
                ("read_until", b"\n", 4096, b""),
            )
        ],
    )
    assert await run(refused, plugin) == 0
    accepted = transcript(
        plugin,
        "ftp",
        21,
        [
            tcp(
                ("read_until", b"\n", 4096, b"220-multi\r\n220 line greeting\r\n"),
                ("send", b"USER anonymous\r\n"),
                ("read_until", b"\n", 4096, b"331 pw\r\n"),
                ("send", b"PASS sussus@scan.invalid\r\n"),
                ("read_until", b"\n", 4096, b"230-ok\r\n"),
                ("read_until", b"\n", 4096, b"230 in\r\n"),
                ("send", b"QUIT\r\n"),
                ("read_until", b"\n", 4096, b"221 bye\r\n"),
            )
        ],
    )
    assert await run(accepted, plugin) == 1


def one_per_read(lines: list[bytes]) -> list[tuple[Any, ...]]:
    return [("read_until", b"\n", 4096, line) for line in lines]


def ftp_login(greeting: list[bytes], login: list[bytes]) -> ReplayContext:
    return transcript(
        "ftp-anonymous",
        "ftp",
        21,
        [
            tcp(
                *one_per_read(greeting),
                ("send", b"USER anonymous\r\n"),
                ("read_until", b"\n", 4096, b"331 pw\r\n"),
                ("send", b"PASS sussus@scan.invalid\r\n"),
                *one_per_read(login),
                ("send", b"QUIT\r\n"),
                ("read_until", b"\n", 4096, b"221 bye\r\n"),
            )
        ],
    )


@pytest.mark.parametrize(
    ("login", "goodbye", "outcome"),
    [
        (b"230 in\r\n", b"221 bye\r\n", 1),
        (b"530 Login incorrect.\r\n", b"221 bye\r\n", 0),
        # vsftpd with ssl_enable, and others: refused for want of TLS, not for the account.
        (
            b"530 Anonymous sessions must use encryption.\r\n",
            b"221 bye\r\n",
            "USER anonymous was answered with '530 Anonymous sessions must use encryption.'",
        ),
        (
            b"421 Too many users\r\n",
            b"",
            "USER anonymous was answered with '421 Too many users'",
        ),
        # ProFTPD's MaxClients: 530 like a refused login, but only for now.
        (
            b"530 Sorry, the maximum number of allowed clients (10) are already connected.\r\n",
            b"",
            "USER anonymous was answered with '530 Sorry, the maximum number of allowed clients "
            "(10) are already connected.'",
        ),
        (b"421 Login incorrect.\r\n", b"", 0),
        (b"430 Invalid username or password\r\n", b"221 bye\r\n", 0),
        (b"530 Login incorrect (auth failure).\r\n", b"221 bye\r\n", 0),
        # The login reply comes only after QUIT was sent: still the login reply.
        (b"", b"230 in\r\n", 1),
        (b"", b"530 no\r\n", 0),
        (b"", b"221 bye\r\n", "no answer after PASS sussus@scan.invalid"),
        (b"", b"", "no answer after PASS sussus@scan.invalid"),
    ],
)
async def test_ftp_login_answers(login: bytes, goodbye: bytes, outcome: int | str) -> None:
    ctx = transcript(
        "ftp-anonymous",
        "ftp",
        21,
        [
            tcp(
                ("read_until", b"\n", 4096, b"220 hi\r\n"),
                ("send", b"USER anonymous\r\n"),
                ("read_until", b"\n", 4096, b"331 pw\r\n"),
                ("send", b"PASS sussus@scan.invalid\r\n"),
                ("read_until", b"\n", 4096, login),
                ("send", b"QUIT\r\n"),
                ("read_until", b"\n", 4096, goodbye),
            )
        ],
    )
    if isinstance(outcome, str):
        assert await gap(ctx, "ftp-anonymous") == outcome
    else:
        assert await run(ctx, "ftp-anonymous") == outcome


TLS_ALERT = bytes.fromhex("15030100020246")


@pytest.mark.parametrize(
    ("answer", "refused"),
    [
        (b"CLIENT_ERROR unauthenticated\r\n", True),
        (b"HTTP/1.1 400 Bad Request\r\n", True),  # something else on the port
        (b"ERROR Too many open connections\r\n", False),
        (b"SERVER_ERROR out of memory\r\n", False),
        (b"STAT pid 1\r\nSTAT upt", False),
        (TLS_ALERT, False),
        (b"", False),
    ],
)
async def test_memcached_refusals_and_gaps(answer: bytes, refused: bool) -> None:
    ctx = first_answer("memcached", 11211, answer)
    if refused:
        assert await PLUGINS["memcached-no-auth"].run(ctx) == []
    else:
        with pytest.raises(NoResult):
            await PLUGINS["memcached-no-auth"].run(ctx)


def stat(key: bytes, value: bytes, status: int = 0) -> bytes:
    m = module("memcached-no-auth")
    size = len(key) + len(value)
    header: bytes = m.HEADER.pack(0x81, 0x10, len(key), 0, 0, status, size, 0, 0)
    return header + key + value


@pytest.mark.parametrize(
    ("answer", "outcome"),
    [
        (stat(b"", b"Auth failure.", 0x20), 0),
        (stat(b"pid", b"1") + stat(b"version", b"1.6.24") + stat(b"", b""), 1),
        (stat(b"pid", b"1") + stat(b"version", b"1.6.24"), None),  # no end
        (stat(b"pid", b"1") + stat(b"", b""), None),
        (stat(b"", b"Unknown command", 0x81), None),
        (stat(b"version", b"1.6.24")[:28], None),
        (b"ERROR\r\n" * 9, None),
        (stat(b"version", b"x" * 5000), None),
        (b"", None),
    ],
)
async def test_memcached_binary_protocol(answer: bytes, outcome: int | None) -> None:
    class Binary(OneAnswer):
        async def send(self, data: bytes) -> None:
            self.answer = answer if data[:1] == b"\x80" else b""

    service = Service(port=11211, proto="tcp", state="open", name="memcached")
    ctx: Any = Binary(service, b"")
    if outcome is None:
        with pytest.raises(NoResult):
            await PLUGINS["memcached-no-auth"].run(ctx)
    else:
        assert len(await PLUGINS["memcached-no-auth"].run(ctx)) == outcome


@pytest.mark.parametrize("extra", [5, 9, 40])
async def test_ftp_long_multiline_replies_one_line_per_read(extra: int) -> None:
    """Regression: replies longer than about five reads were dropped.

    RFC 959 4.2 multi-line replies; each line arrives in its own read. With
    extra=5 the reply completes on exactly the read the old loop never parsed.
    """
    greeting = [b"220-Welcome\r\n"] + [b" line %d\r\n" % i for i in range(extra)] + [b"220 ok\r\n"]
    login = [b"230-Hello\r\n"] + [b" note %d\r\n" % i for i in range(extra)] + [b"230 in\r\n"]
    assert await run(ftp_login(greeting, [b"230 in\r\n"]), "ftp-anonymous") == 1
    assert await run(ftp_login([b"220 hi\r\n"], login), "ftp-anonymous") == 1


async def test_ftp_endless_multiline_reply_gives_up() -> None:
    """A '220-' reply that never ends is dropped at MAX_BUFFER or MAX_LINES."""
    m = module("ftp-anonymous")
    line = b"220-" + b"x" * 200 + b"\r\n"
    reads = m.MAX_BUFFER // len(line) + 1
    ctx = transcript(
        "ftp-anonymous", "ftp", 21, [tcp(*one_per_read([b"220-start\r\n"] + [line] * reads))]
    )
    assert await gap(ctx, "ftp-anonymous") == "no complete FTP greeting"
    short = [b"220-start\r\n"] + [b"220-x\r\n"] * (m.MAX_LINES - 1)
    ctx = transcript("ftp-anonymous", "ftp", 21, [tcp(*one_per_read(short))])
    assert await gap(ctx, "ftp-anonymous") == "no complete FTP greeting"


# MongoDB


def test_bson_parser_rejects_malformed() -> None:
    m = module("mongodb-no-auth")
    doc = m.bson(a=1, s="x", t=True)
    assert m.parse_bson(doc) == {"a": 1, "s": "x", "t": True}
    for bad in (
        b"",
        doc[:-1],  # size mismatch
        struct.pack("<i", 5) + b"\x01",  # no terminator
        struct.pack("<i", 12) + b"\x02s\x00" + struct.pack("<i", 1000) + b"\x00",  # string overrun
        struct.pack("<i", 8) + b"\x7fz\x00\x00",  # unknown type
    ):
        with pytest.raises((ValueError, IndexError, struct.error)):
            m.parse_bson(bad)
    nested = m.bson(x=1)
    for _ in range(10):
        element = b"\x03d\x00" + nested  # {"d": <the previous document>}
        nested = struct.pack("<i", len(element) + 5) + element + b"\x00"
    assert m.parse_bson(m.bson(x=1)) == {"x": 1}
    with pytest.raises(ValueError):
        m.parse_bson(nested)


async def test_mongodb_hostile_lengths() -> None:
    m = module("mongodb-no-auth")
    huge = struct.pack("<iiii", 0x7FFFFFFF, 5, 1, 2013)
    ctx = transcript(
        "mongodb-no-auth",
        "mongodb",
        27017,
        [tcp(("send", m.BUILD_INFO), ("read_exactly", huge, 16))],
    )
    assert await run(ctx, "mongodb-no-auth") == 0
    negative = struct.pack("<iiii", -5, 5, 1, 2013)
    ctx = transcript(
        "mongodb-no-auth",
        "mongodb",
        27017,
        [tcp(("send", m.BUILD_INFO), ("read_exactly", negative, 16))],
    )
    assert await run(ctx, "mongodb-no-auth") == 0
    # A reply to another request id is not ours.
    body = m.bson(ok=1)
    rest = struct.pack("<I", 0) + b"\x00" + body
    wrong = struct.pack("<iiii", 16 + len(rest), 5, 99, 2013)
    ctx = transcript(
        "mongodb-no-auth",
        "mongodb",
        27017,
        [
            tcp(
                ("send", m.BUILD_INFO),
                ("read_exactly", wrong, 16),
                ("read_exactly", rest, len(rest)),
            )
        ],
    )
    assert await run(ctx, "mongodb-no-auth") == 0


@pytest.mark.parametrize(
    ("listing", "secondary", "outcome"),
    [
        ({"ok": 1.0, "databases": []}, None, 1),
        ({"ok": 0.0, "code": 13}, None, 0),
        # A secondary refuses reads until the client says they may go there.
        ({"ok": 0.0, "code": 13435}, {"ok": 1.0, "databases": []}, 1),
        ({"ok": 0.0, "code": 13435}, {"ok": 0.0, "code": 13}, 0),
        ({"ok": 0.0, "code": 13435}, {"ok": 0.0, "code": 13436}, "code 13436"),  # recovering
        ({"ok": 0.0, "code": 11600}, None, "code 11600"),  # shutting down
        ({"ok": 0.0, "code": "\x1b[2J plugin error"}, None, r"\(code unknown\)"),
        (None, None, "listDatabases: "),
    ],
)
async def test_mongodb_answers(
    monkeypatch: pytest.MonkeyPatch,
    listing: dict[str, Any] | None,
    secondary: dict[str, Any] | None,
    outcome: int | str,
) -> None:
    m = module("mongodb-no-auth")
    asked: list[bytes] = []
    answers = {m.BUILD_INFO: {"ok": 1.0, "version": "7.0.50"}, m.LIST_DBS: listing}

    async def command(session: object, body: bytes, request_id: int) -> dict[str, Any]:
        asked.append(body)
        answer = secondary if body == m.LIST_DBS_SECONDARY else answers[body]
        if answer is None:
            raise m.NoReplyError("the server closed the connection")
        return answer

    monkeypatch.setattr(m, "command", command)
    ctx = first_answer("mongodb", 27017, b"")
    if isinstance(outcome, str):
        with pytest.raises(NoResult, match=outcome):
            await PLUGINS["mongodb-no-auth"].run(ctx)
    else:
        assert len(await PLUGINS["mongodb-no-auth"].run(ctx)) == outcome
    assert (m.LIST_DBS_SECONDARY in asked) == (secondary is not None)


def test_mongodb_reply_with_checksum() -> None:
    m = module("mongodb-no-auth")
    body = m.bson(ok=1)
    rest = struct.pack("<I", 1) + b"\x00" + body + b"CRC!"
    header = struct.pack("<iiii", 16 + len(rest), 7, 2, 2013)
    assert m.parse_reply(header, rest, 2) == {"ok": 1}


# Elasticsearch and Docker (HTTP)


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[1,2]",
        b'{"tagline": "You Know, for Search"}',
        b"[" * 5000 + b"]" * 5000,
        b'{"tagline": "x", "cluster_name": "c", "version": {"number": "1"}}',
        b"\xff\xfe",
    ],
)
async def test_elasticsearch_not_reported_for_other_answers(body: bytes) -> None:
    ctx = transcript("elasticsearch-no-auth", "http", 9200, [http("/", 200, body)])
    assert await run(ctx, "elasticsearch-no-auth") == 0


async def test_elasticsearch_index_listing_forbidden_or_failing() -> None:
    root = (
        b'{"tagline": "You Know, for Search", "cluster_name": "c", "version": {"number": "8.1.0"}}'
    )
    forbidden = transcript(
        "elasticsearch-no-auth",
        "http",
        9200,
        [http("/", 200, root), http("/_cat/indices?h=index", 403, b"")],
    )
    assert await run(forbidden, "elasticsearch-no-auth") == 0
    failing = transcript(
        "elasticsearch-no-auth",
        "http",
        9200,
        [http("/", 200, root), http("/_cat/indices?h=index", 500, b"")],
    )
    observations = await PLUGINS["elasticsearch-no-auth"].run(failing)
    assert len(observations) == 1 and observations[0].confidence.value == "probable"


def test_docker_version_parser() -> None:
    parse = module("docker-api-exposed").version_info
    assert parse(b'{"Version": "1\\u0007x", "ApiVersion": "1.40", "Os": 5}') == {
        "Version": "1x",
        "ApiVersion": "1.40",
    }
    for body in (
        b"",
        b"null",
        b'{"Version": "1"}',
        b'{"ApiVersion": 1.4, "Version": "1"}',
        b"\xff",
    ):
        assert parse(body) is None


# Memcached, rsync, VNC, Telnet, NFS


def test_memcached_stats_parser() -> None:
    parse = module("memcached-no-auth").parse_stats
    assert parse(b"STAT pid 1\r\nSTAT version 1.6\x07\r\nEND\r\n") == {"pid": "1", "version": "1.6"}
    assert parse(b"CLIENT_ERROR unauthenticated\r\n") is None
    assert parse(b"STAT pid 1\r\nSTAT version 1\r\n") is None  # incomplete
    assert parse(b"STAT pid 1\r\nERROR\r\nSTAT version 1\r\nEND\r\n") is None
    assert parse(b"STAT version 1\r\nEND\r\n") is None  # no pid: not a stats reply
    assert parse(b"END\r\n") is None


def pad(name: bytes) -> bytes:
    """A module line's name column as send_listing() writes it ("%-15s\\t")."""
    return name.ljust(15) + b"\t"


def test_rsync_module_names() -> None:
    names = module("rsync-modules-listed").module_names
    listing = (
        b"Welcome, MOTD\n\n"
        + pad(b"pub")
        + b"Public\n"
        + pad(b"x\x1b[31m")  # control characters are not shown
        + b"bad\n"
        + pad(b"")  # no name
        + b"empty\n"
        + b"@RSYNCD: EXIT\n"
        + pad(b"late")
        + b"after\n"
    )
    assert names(listing) == ["pub", "x?[31m"]
    # Regression: names outside ASCII were left out, and a daemon with no others was
    # "nothing found". The daemon pads in bytes: "Lønn" takes five.
    norwegian = pad("Lønn".encode()) + b"c\n" + pad("Økonomi".encode("latin-1")) + b"\n"
    assert names(norwegian + b"@RSYNCD: EXIT\n") == ["Lønn", "\ufffdkonomi"]
    assert names(b"@ERROR: access denied to  from x\n") is None
    assert names(b"@RSYNCD: EXIT\n") == []
    many = b"".join(pad(b"m%d" % i) + b"c\n" for i in range(500))
    assert len(names(many)) == 50
    long_name = b"a-very-long-module-name"  # longer than 15: the TAB follows it
    assert names(long_name + b"\tc\n@RSYNCD: EXIT\n") == [long_name.decode()]


async def test_rsync_text_without_a_listing_is_a_gap() -> None:
    """Names outside ASCII count, so a line of text with a TAB in it could be one."""

    async def run(answer: str) -> list[Observation]:
        greeting = b"@RSYNCD: 31.0\n"
        steps = tcp(
            ("read_until", b"\n", 1024, greeting),
            ("send", greeting + b"\n"),
            ("read_until", b"@RSYNCD: EXIT\n", 65536, answer.encode()),
        )
        ctx = transcript("rsync-modules-listed", "rsync", 873, [steps])
        return await PLUGINS["rsync-modules-listed"].run(ctx)

    end = "@RSYNCD: EXIT\n"
    with pytest.raises(NoResult, match="does not read as a module list"):
        await run("Velkommen til filtjeneren på Øya\t- kontakt drift\nlinje to\n" + end)
    assert await run("Velkommen til filtjeneren på Øya\t- kontakt drift\n\n" + end) == []
    [obs] = await run("Lønn           \tlønnsfiler\nØkonomi        \t\n" + end)
    assert obs.excerpt == "Lønn\nØkonomi"


def test_rsync_motd_is_not_a_module() -> None:
    """Regression: a motd line with a TAB was reported as a module.

    rsyncd sends the motd file and then an extra newline before the listing
    (clientserver.c exchange_protocols()); module lines are "%-15s\\t%s\\n".
    """
    names = module("rsync-modules-listed").module_names
    assert names(b"Mirror of\tlab files\n\n@RSYNCD: EXIT\n") == []
    # A motd line padded like a module line, ended by the empty line.
    assert names(pad(b"Contact") + b"admin@example.org\n\n@RSYNCD: EXIT\n") == []
    motd = b"Welcome\tto the mirror\n" + pad(b"Welcome") + b"x\n\n"
    assert names(motd + pad(b"public") + b"p\n" + pad(b"b") + b"\n@RSYNCD: EXIT\n") == [
        "public",
        "b",
    ]
    # Unpadded TAB lines (no empty line seen): never a module.
    assert names(b"Contact\tadmin@example.org\n@RSYNCD: EXIT\n") == []
    # Motd lines that look like protocol lines stop nothing.
    motd = b"@ERROR in the motd\n@RSYNCD: 99.0 in the motd\n\n"
    assert names(motd + pad(b"public") + b"p\n@RSYNCD: EXIT\n") == ["public"]
    # A real refusal comes after the listing request, not before an empty line.
    assert names(b"motd\n\n@ERROR: access denied\n") is None
    # Incomplete last line (read cut off): not parsed.
    assert names(pad(b"public") + b"p\n" + pad(b"cut")) == ["public"]


RSYNC_HELLO = b"@RSYNCD: 31.0\n\n"


def rsync(greeting: bytes, listing: bytes) -> ReplayContext:
    return transcript(
        "rsync-modules-listed",
        "rsync",
        873,
        [
            tcp(
                ("read_until", b"\n", 1024, greeting),
                ("send", RSYNC_HELLO),
                ("read_until", b"@RSYNCD: EXIT\n", 65536, listing),
            )
        ],
    )


async def test_rsync_motd_replays() -> None:
    """The motd arrives with the greeting read or with the listing read."""
    plugin = "rsync-modules-listed"
    hello = b"@RSYNCD: 32.0 md5 md4\n"
    with_greeting = rsync(hello + b"Mirror of\tlab files\n\n", b"@RSYNCD: EXIT\n")
    assert await run(with_greeting, plugin) == 0
    with_listing = rsync(hello, b"Contact\tadmin@example.org\n\n@RSYNCD: EXIT\n")
    assert await run(with_listing, plugin) == 0
    listed = rsync(
        hello + b"Welcome\tto the lab\n" + pad(b"Welcome") + b"x\n\n",
        pad(b"public") + b"p\n" + pad(b"b") + b"\n@RSYNCD: EXIT\n",
    )
    observations = await PLUGINS[plugin].run(listed)
    listed.finish()
    assert len(observations) == 1
    assert "2 modules" in observations[0].summary
    assert observations[0].excerpt == "public\nb"


async def test_rsync_not_a_daemon() -> None:
    ctx = transcript(
        "rsync-modules-listed", "rsync", 873, [tcp(("read_until", b"\n", 1024, b"SSH-2.0-x\r\n"))]
    )
    assert await run(ctx, "rsync-modules-listed") == 0
    silent = transcript(
        "rsync-modules-listed", "rsync", 873, [tcp(("read_until", b"\n", 1024, b""))]
    )
    assert await gap(silent, "rsync-modules-listed") == "no rsync greeting"  # in time


def test_rsync_waits_for_a_slow_greeting() -> None:
    """Regression: rsyncd's reverse lookup delayed the greeting past a 3 s read."""
    assert module("rsync-modules-listed").GREETING_WAIT >= 10


def test_vnc_client_version() -> None:
    version = module("vnc-no-auth").client_version
    assert version(b"RFB 003.008\n") == b"RFB 003.008\n"
    assert version(b"RFB 003.889\n") == b"RFB 003.008\n"  # Apple Remote Desktop
    assert version(b"RFB 005.000\n") == b"RFB 003.008\n"
    assert version(b"RFB 003.007\n") == b"RFB 003.007\n"
    assert version(b"RFB 003.005\n") == b"RFB 003.003\n"
    assert version(b"RFB 002.000\n") is None
    assert version(b"HTTP/1.1 400") is None
    assert version(b"") is None


async def test_nfs_export_open_to_everyone_is_found_after_the_first_fifty() -> None:
    # Regression: the check stopped reading at 50 exports, so it did not mention this one.
    text = " ".join(f"/e{i} h" for i in range(60)) + " /open *"
    events = [{"type": "nse", "scripts": ["nfs-showmount"], "result": {"nfs-showmount": text}}]
    ctx = transcript("nfs-exports", "rpcbind", 111, events)
    [obs] = await PLUGINS["nfs-exports"].run(ctx)
    assert obs.title == "NFS export open to every host"
    assert "61 exports" in obs.summary and "exported to everyone: /open" in obs.summary
    lines = obs.excerpt.splitlines()
    assert lines[0] == "/open *" and len(lines) == 51 and lines[-1] == "... and 11 more"


async def test_an_nfs_export_list_that_was_cut_claims_nothing_about_its_end() -> None:
    """``ctx.nse`` gives 16 KB. The export at the cut has lost its clients, and an export
    without clients is open to everyone."""

    async def run(text: str) -> tuple[Observation, str]:
        cut = text[:MAX_SCRIPT_OUTPUT].rstrip()
        events = [{"type": "nse", "scripts": ["nfs-showmount"], "result": {"nfs-showmount": cut}}]
        with pytest.raises(NoResult) as raised:
            await PLUGINS["nfs-exports"].run(transcript("nfs-exports", "rpcbind", 111, events))
        [obs] = raised.value.observations
        return obs, raised.value.detail

    homes = [f"/export/home/user{i:04} 10.20.{i // 250}.{i % 250}" for i in range(700)]
    for cut_at in range(40):  # wherever the cut falls: in the path, after it, in the client
        obs, detail = await run(" ".join(["/" + "x" * cut_at + " h", *homes]))
        assert obs.title == "" and "everyone" not in obs.summary
        assert detail.startswith("the export list was longer than ")
    obs, _ = await run(" ".join(["/open *", *homes]))
    assert "exported to everyone: /open." in obs.summary  # what was read stands


def vencrypt(*after: tuple[Any, ...], types: bytes = b"\x13") -> ReplayContext:
    v38 = b"RFB 003.008\n"
    start = [("read_exactly", v38, 12), ("send", v38), ("read_exactly", bytes([len(types)]), 1)]
    listed = ("read_exactly", types, len(types))
    return transcript("vnc-no-auth", "vnc", 5900, [tcp(*start, listed, *after)])


def subtypes(*numbers: int) -> list[tuple[Any, ...]]:
    """What TigerVNC 1.13.1 answers when type 19 is selected."""
    return [
        ("send", b"\x13"),
        ("read_exactly", b"\x00\x02", 2),
        ("send", b"\x00\x02"),
        ("read_exactly", bytes([0, len(numbers)]), 2),
        ("read_exactly", struct.pack(f">{len(numbers)}I", *numbers), 4 * len(numbers)),
    ]


async def test_vnc_reads_the_subtypes_of_vencrypt() -> None:
    # Regression: a list of [19] was "authentication required", although TLSNone and
    # X509None let anyone in.
    plugin = PLUGINS["vnc-no-auth"]
    for numbers, confidence in (((257, 258), "confirmed"), ((260,), "probable")):
        ctx = vencrypt(*subtypes(*numbers))
        [obs] = await plugin.run(ctx)
        ctx.finish()  # nothing was selected after the list
        assert obs.confidence == confidence and "None" in obs.summary
    for types in (b"\x13", b"\x13\x02"):  # the second is TigerVNC's default
        ctx = vencrypt(*subtypes(258, 261), types=types)
        assert await plugin.run(ctx) == []
        ctx.finish()


async def test_vnc_type_lists_the_check_cannot_see_into() -> None:
    unnamed = "the server did not name its VeNCrypt subtypes"
    closed = vencrypt(("send", b"\x13"), ("read_exactly", b"", 2))
    assert await gap(closed, "vnc-no-auth") == unnamed
    old = vencrypt(("send", b"\x13"), ("read_exactly", b"\x00\x01", 2))  # version 0.1
    assert await gap(old, "vnc-no-auth") == unnamed
    refused = subtypes()[:3]
    assert await gap(vencrypt(*refused, ("read_exactly", b"\xff", 2)), "vnc-no-auth") == unnamed
    assert "only inside TLS" in await gap(vencrypt(types=b"\x12"), "vnc-no-auth")


async def test_vnc_hostile_answers() -> None:
    v38 = b"RFB 003.008\n"
    # Zero types: failure (a reason string would follow); nothing is read beyond the count.
    zero = transcript(
        "vnc-no-auth",
        "vnc",
        5900,
        [tcp(("read_exactly", v38, 12), ("send", v38), ("read_exactly", b"\x00", 1))],
    )
    unnamed = "the server did not name its security types"
    assert await gap(zero, "vnc-no-auth") == unnamed
    # 255 types announced, fewer sent: "None" may have been among the rest.
    short = transcript(
        "vnc-no-auth",
        "vnc",
        5900,
        [
            tcp(
                ("read_exactly", v38, 12),
                ("send", v38),
                ("read_exactly", b"\xff", 1),
                ("read_exactly", b"\x02\x10", 255),
            )
        ],
    )
    assert await gap(short, "vnc-no-auth") == unnamed
    # RFB 3.3: the server decides; type 1 is None.
    v33 = b"RFB 003.003\n"
    none33 = transcript(
        "vnc-no-auth",
        "vnc",
        5900,
        [tcp(("read_exactly", v33, 12), ("send", v33), ("read_exactly", b"\x00\x00\x00\x01", 4))],
    )
    assert await run(none33, "vnc-no-auth") == 1
    cut33 = transcript(
        "vnc-no-auth",
        "vnc",
        5900,
        [tcp(("read_exactly", v33, 12), ("send", v33), ("read_exactly", b"\x00", 4))],
    )
    assert await gap(cut33, "vnc-no-auth") == unnamed


def test_telnet_parsing() -> None:
    m = module("telnet-cleartext")
    assert m.negotiations(b"\xff\xfd\x18\xff\xfb\x01") == ["DO TERMINAL-TYPE", "WILL ECHO"]
    assert m.negotiations(b"\xff\xfb") == []  # truncated
    assert m.negotiations(b"a\xff\xff\xfb\x01") == []  # IAC IAC is a data byte 255
    assert m.negotiations(b"\xff\xfd\xc8") == ["DO option 200"]
    assert m.printable(b"\xff\xfd\x01login: \x1b[0m\xff\xf1") == "login: [0m"
    assert len(m.negotiations(b"\xff\xfb\x01" * 100)) == 20


@pytest.mark.parametrize(
    ("opening", "detection", "found"),
    [
        (b"\xff\xfd\x18", "table", 1),
        (b"\xff\xfd\x18", "probed", 1),
        # Some servers write first and negotiate after (Nmap knows them by the text).
        (b"\r\nUser Access Verification\r\n\xff\xfb\x01Username: ", "probed", 1),
        (b"\r\nUser Access Verification\r\n\xff\xfb\x01Username: ", "table", 0),
        (b"\r\nUser Access Verification\r\n\r\nUsername: ", "probed", None),
        (b"Another telnet session is in progress.\r\n", "probed", None),
        (b"Another telnet session is in progress.\r\n", "table", 0),  # any text service
        (b"\xff", "table", None),  # the first byte of a command
        (b"\xff\xff\xff\xff", "table", 0),
    ],
)
async def test_telnet_greetings(opening: bytes, detection: str, found: int | None) -> None:
    ctx = first_answer("telnet", 23, opening)
    ctx.service = ctx.service.model_copy(update={"detection": detection})
    if found is None:
        with pytest.raises(NoResult):
            await PLUGINS["telnet-cleartext"].run(ctx)
    else:
        assert len(await PLUGINS["telnet-cleartext"].run(ctx)) == found


async def test_telnet_requires_a_leading_command() -> None:
    ctx = transcript(
        "telnet-cleartext", "telnet", 23, [tcp(("read", b"SSH-2.0-x \xff\xfb\x01", 1024))]
    )
    assert await run(ctx, "telnet-cleartext") == 0


def rpc_reply(*programs: int, end: bool = True, accept: int = 0) -> bytes:
    m = module("nfs-exports")
    entries = [word for number in programs for word in (1, number, 3, 6, 2049)]
    words = [m.XID, 1, 0, 0, 0, accept, *entries, *([0] if end else [])]
    return struct.pack(f"!{len(words)}I", *words)


@pytest.mark.parametrize(
    ("reply", "programs"),
    [
        (rpc_reply(100000, 100005), {100000, 100005}),
        (rpc_reply(), set()),  # an empty list is a list
        (rpc_reply(100000, end=False), None),  # cut short: mountd may have come next
        (rpc_reply(100000)[:-6], None),
        (rpc_reply(accept=2), None),  # PROG_MISMATCH
        (struct.pack("!3I", 1, 1, 0) + rpc_reply()[12:], None),  # another call's answer
        (struct.pack("!3I", 0x53555353, 1, 1) + rpc_reply()[12:], None),  # denied
        (struct.pack("!5I", 0x53555353, 1, 0, 0, 0xFFFFFFFC), None),  # verifier runs past
        (b"", None),
        (b"SSH-2.0-OpenSSH_9.6\r\n" * 3, None),
    ],
)
def test_nfs_program_list(reply: bytes, programs: set[int] | None) -> None:
    assert module("nfs-exports").registered_programs(reply) == programs


@pytest.mark.parametrize(
    ("reads", "detail"),
    [
        ([(4, b"")], "rpcbind did not list its programs"),
        ([(4, b"\x00\x00\x00")], "rpcbind did not list its programs"),
        ([(4, b"\xff\xff\xff\xff")], "rpcbind did not list its programs"),  # 2 GiB: not read
        # Two fragments: the first header has the last-fragment bit clear.
        (
            [
                (4, struct.pack("!I", 28)),
                (28, rpc_reply(100005)[:28]),
                (4, struct.pack("!I", 0x80000000 | 20)),
                (20, rpc_reply(100005)[28:]),
            ],
            "mountd gave no export list (it hangs, or its port is filtered)",
        ),
    ],
)
async def test_nfs_without_a_list(reads: list[tuple[int, bytes]], detail: str) -> None:
    m = module("nfs-exports")
    call = struct.pack("!I", 0x80000000 | 40) + m.DUMP_CALL
    steps = [("send", call), *[("read_exactly", data, count) for count, data in reads]]
    events = [{"type": "nse", "scripts": ["nfs-showmount"], "result": {}}, tcp(*steps)]
    assert await gap(transcript("nfs-exports", "rpcbind", 111, events), "nfs-exports") == detail


def test_nfs_export_parser() -> None:
    m = module("nfs-exports")
    exports = m.parse_exports("/a * /b 10.0.0.0/255.0.0.0 host1 /c")
    assert exports == {"/a": ["*"], "/b": ["10.0.0.0/255.0.0.0", "host1"], "/c": []}
    assert [p for p, c in exports.items() if m.open_to_everyone(c)] == ["/a", "/c"]
    assert m.parse_exports("No NFS mounts available") == {}
    assert m.parse_exports("ERROR: /x failed") == {}
    assert m.parse_exports("") == {}
    assert len(m.parse_exports(" ".join(f"/e{i} h" for i in range(500)))) == 500
    assert m.parse_exports("/x\x07y *") == {"/xy": ["*"]}
