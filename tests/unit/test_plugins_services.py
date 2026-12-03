"""The "services" check family (sussus/plugins_builtin) against lab recordings.

Every transcript in tests/fixtures/plugins/<id>/ for these plugins is
replayed (same assertions as test_plugin_recordings.py). The nfs-exports
transcripts are synthetic (no NFS server in the lab); their notes say so.
The parsing tests feed hostile and malformed answers: a target is untrusted.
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
        kinds[path.parent.name].add(DATA[path]["expect"]["observations"] > 0)
    assert {pid for pid, seen in kinds.items() if seen != {True, False}} == set()


def test_synthetic_transcripts_say_so() -> None:
    for path in RECORDINGS:
        if path.parent.name == "nfs-exports":
            assert DATA[path]["expect"]["note"].startswith("SYNTHETIC")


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
        assert observation.summary and observation.confidence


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
    assert await run(busy, plugin) == 0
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
    assert await run(ctx, "ftp-anonymous") == 0
    short = [b"220-start\r\n"] + [b"220-x\r\n"] * (m.MAX_LINES - 1)
    ctx = transcript("ftp-anonymous", "ftp", 21, [tcp(*one_per_read(short))])
    assert await run(ctx, "ftp-anonymous") == 0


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
        + pad(b"x\x1b[31m")  # control characters: not a name
        + b"bad\n"
        + pad(b"")  # no name
        + b"empty\n"
        + b"@RSYNCD: EXIT\n"
        + pad(b"late")
        + b"after\n"
    )
    assert names(listing) == ["pub"]
    assert names(b"@ERROR: access denied to  from x\n") is None
    assert names(b"@RSYNCD: EXIT\n") == []
    many = b"".join(pad(b"m%d" % i) + b"c\n" for i in range(500))
    assert len(names(many)) == 50
    long_name = b"a-very-long-module-name"  # longer than 15: the TAB follows it
    assert names(long_name + b"\tc\n@RSYNCD: EXIT\n") == [long_name.decode()]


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
    assert await run(silent, "rsync-modules-listed") == 0  # no greeting in time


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


async def test_vnc_hostile_answers() -> None:
    v38 = b"RFB 003.008\n"
    # Zero types: failure (a reason string would follow); nothing is read beyond the count.
    zero = transcript(
        "vnc-no-auth",
        "vnc",
        5900,
        [tcp(("read_exactly", v38, 12), ("send", v38), ("read_exactly", b"\x00", 1))],
    )
    assert await run(zero, "vnc-no-auth") == 0
    # 255 types announced, fewer sent: only what arrived counts.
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
    assert await run(short, "vnc-no-auth") == 0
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
    assert await run(cut33, "vnc-no-auth") == 0


def test_telnet_parsing() -> None:
    m = module("telnet-cleartext")
    assert m.negotiations(b"\xff\xfd\x18\xff\xfb\x01") == ["DO TERMINAL-TYPE", "WILL ECHO"]
    assert m.negotiations(b"\xff\xfb") == []  # truncated
    assert m.negotiations(b"a\xff\xff\xfb\x01") == []  # IAC IAC is a data byte 255
    assert m.negotiations(b"\xff\xfd\xc8") == ["DO option 200"]
    assert m.printable(b"\xff\xfd\x01login: \x1b[0m\xff\xf1") == "login: [0m"
    assert len(m.negotiations(b"\xff\xfb\x01" * 100)) == 20


async def test_telnet_requires_a_leading_command() -> None:
    ctx = transcript(
        "telnet-cleartext", "telnet", 23, [tcp(("read", b"SSH-2.0-x \xff\xfb\x01", 1024))]
    )
    assert await run(ctx, "telnet-cleartext") == 0


def test_nfs_export_parser() -> None:
    m = module("nfs-exports")
    exports = m.parse_exports("/a * /b 10.0.0.0/255.0.0.0 host1 /c")
    assert exports == {"/a": ["*"], "/b": ["10.0.0.0/255.0.0.0", "host1"], "/c": []}
    assert [p for p, c in exports.items() if m.open_to_everyone(c)] == ["/a", "/c"]
    assert m.parse_exports("No NFS mounts available") == {}
    assert m.parse_exports("ERROR: /x failed") == {}
    assert m.parse_exports("") == {}
    assert len(m.parse_exports(" ".join(f"/e{i} h" for i in range(500)))) == 50
    assert m.parse_exports("/x\x07y *") == {"/xy": ["*"]}
