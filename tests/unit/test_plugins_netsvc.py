"""Check family "netsvc" (SMB, RDP, DNS): lab recordings and hostile-input parsing.

The plugins live in sussus/plugins_builtin until the family moves to the built-in
directory. They are loaded the way ``--plugin-dir`` loads them (including the
safety check), every lab transcript of the family is replayed, and the
parsers are fed malformed and hostile answers: a target's reply is untrusted.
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

from sussus.findings.models import Confidence
from sussus.plugins.api import NoResult, NothingFound, NotRun, Plugin
from sussus.plugins.replay import ReplayContext
from tests.helpers import builtin_plugins

ROOT = Path(__file__).parents[2]
PLUGINS: dict[str, Plugin] = builtin_plugins("dns_*.py", "rdp_*.py", "smb*.py")
FIXTURES = ROOT / "tests" / "fixtures" / "plugins"
RECORDINGS = sorted(path for pid in PLUGINS for path in (FIXTURES / pid).glob("*.json"))
DATA = {path: json.loads(path.read_text(encoding="utf-8")) for path in RECORDINGS}


def module(plugin_id: str) -> ModuleType:
    return sys.modules[type(PLUGINS[plugin_id]).__module__]


AXFR = module("dns-zone-transfer")
RESOLVER = module("dns-open-resolver")


def test_family_has_its_six_plugins() -> None:
    assert set(PLUGINS) == {
        "smbv1-enabled",
        "smb-ms17-010",
        "smb-signing-not-required",
        "rdp-no-nla",
        "dns-zone-transfer",
        "dns-open-resolver",
    }


def test_every_plugin_has_a_positive_and_a_negative_recording() -> None:
    kinds: dict[str, set[bool]] = {pid: set() for pid in PLUGINS}
    for path in RECORDINGS:
        assert DATA[path]["plugin"] == path.parent.name
        if "observations" in DATA[path]["expect"]:
            kinds[path.parent.name].add(DATA[path]["expect"]["observations"] > 0)
    assert all(k == {True, False} for k in kinds.values()), kinds


@pytest.mark.parametrize("path", RECORDINGS, ids=lambda p: f"{p.parent.name}/{p.stem}")
async def test_replay(path: Path) -> None:
    data: dict[str, Any] = DATA[path]
    plugin = PLUGINS[data["plugin"]]
    ctx = ReplayContext(data)
    assert plugin.applies(ctx.service)
    expect = data["expect"]
    if "not_run" in expect:
        with pytest.raises(NotRun) as skipped:
            await plugin.run(ctx)
        ctx.finish()
        assert not data["events"] and skipped.value.detail == expect["not_run"]
        return
    if "no_result" in expect:
        # The check reached the service but cannot tell: a coverage gap, not "not found".
        with pytest.raises(NoResult) as raised:
            await plugin.run(ctx)
        ctx.finish()
        assert raised.value.detail == expect["no_result"], expect.get("note", "")
        return
    if "leaves_open" in expect:
        with pytest.raises(NothingFound) as clean:
            await plugin.run(ctx)
        ctx.finish()
        assert expect["observations"] == 0 and clean.value.detail == expect["leaves_open"]
        return
    observations = await plugin.run(ctx)
    ctx.finish()
    assert len(observations) == expect["observations"], expect.get("note", "")
    if "contains" in expect:
        assert any(expect["contains"] in o.summary for o in observations)
    for observation in observations:
        assert observation.summary and observation.confidence


# --- helpers ------------------------------------------------------------------


def service(port: int, name: str) -> dict[str, Any]:
    return {"port": port, "proto": "tcp", "state": "open", "name": name}


def nse_ctx(plugin_id: str, port: int, name: str, script: str, output: str | None) -> ReplayContext:
    result = {} if output is None else {script: output}
    events = [{"type": "nse", "scripts": [script], "result": result}]
    return ReplayContext(
        {"format": 1, "plugin": plugin_id, "address": "192.0.2.5", "hostname": None,
         "service": service(port, name), "events": events}
    )  # fmt: skip


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def tcp_event(sent: bytes, replies: list[bytes]) -> dict[str, Any]:
    """A TCP session as the DNS plugins read it: a length prefix, then the message."""
    steps: list[dict[str, Any]] = [{"op": "send", "data": b64(sent)}]
    for reply in replies:
        steps.append({"op": "read_exactly", "max": 2, "data": b64(reply[:2])})
        if len(reply) >= 2:
            size = struct.unpack("!H", reply[:2])[0]
            if size >= 12:
                steps.append({"op": "read_exactly", "max": size, "data": b64(reply[2:])})
    return {"type": "tcp", "steps": steps}


def dns_ctx(plugin_id: str, hostname: str | None, events: list[dict[str, Any]]) -> ReplayContext:
    return ReplayContext(
        {"format": 1, "plugin": plugin_id, "address": "192.0.2.53", "hostname": hostname,
         "service": service(53, "domain"), "events": events}
    )  # fmt: skip


def name(text: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".")) + b"\x00"


def rr(owner: bytes, rtype: int, rdata: bytes = b"\x00" * 4) -> bytes:
    return owner + struct.pack("!HHIH", rtype, 1, 300, len(rdata)) + rdata


def message(ident: int, flags: int, question: bytes, answers: list[bytes]) -> bytes:
    qd = 1 if question else 0
    body = struct.pack("!6H", ident, flags, qd, len(answers), 0, 0) + question + b"".join(answers)
    return struct.pack("!H", len(body)) + body


ZONE = "netsvc.lab.test"
AXFR_Q = name(ZONE) + struct.pack("!2H", 252, 1)
SOA = rr(name(ZONE), 6, b"\x00" * 22)


def axfr_reply(answers: list[bytes], *, flags: int = 0x8400, question: bytes = AXFR_Q) -> bytes:
    return message(AXFR.QUERY_ID, flags, question, answers)


def _claims_65535() -> bytes:
    body = struct.pack("!6H", AXFR.QUERY_ID, 0x8400, 1, 0xFFFF, 0, 0) + AXFR_Q + SOA
    return struct.pack("!H", len(body)) + body


SOA_CLAIMS_65535 = _claims_65535()
REFUSED = axfr_reply([], flags=0x8005)


# --- SMB ----------------------------------------------------------------------

SMB1_LAB = "dialects: NT LM 0.12 (SMBv1) [dangerous, but default] 202 210 300 302 311"
SMB2_ONLY = "dialects: 2:0:2 2:1:0 3:0:0 3:0:2 3:1:1"


def test_smb_dialects_parse_both_spellings() -> None:
    parse = type(PLUGINS["smbv1-enabled"]).parse  # type: ignore[attr-defined]
    assert parse(SMB1_LAB) == ["NT LM 0.12", "202", "210", "300", "302", "311"]
    documented = (
        "\n  dialects:\n    NT LM 0.12 (SMBv1) [dangerous, but default]\n    2.0.2\n    3.1.1"
    )
    assert parse(documented) == ["NT LM 0.12", "2.0.2", "3.1.1"]
    assert parse("dialects: 210 300 302 311") == ["210", "300", "302", "311"]
    nmap_794 = "dialects: NT LM 0.12 (SMBv1) [dangerous, but default] 2:0:2 2:1:0 3:0:0 3:1:1"
    assert parse(nmap_794) == ["NT LM 0.12", "2:0:2", "2:1:0", "3:0:0", "3:1:1"]
    current = "dialects: 2.0.2 2.1 3.0 3.0.2 3.1.1"
    assert parse(current) == ["2.0.2", "2.1", "3.0", "3.0.2", "3.1.1"]
    name = module("smbv1-enabled").dialect_name
    for spellings, usual in (
        (("202", "2.0.2", "2:0:2"), "2.0.2"),
        (("210", "2.1", "2:1:0"), "2.1"),
        (("300", "3.0", "3:0:0"), "3.0"),
        (("311", "3.1.1", "3:1:1"), "3.1.1"),
    ):
        assert {name(s) for s in spellings} == {usual}
    assert name("NT LM 0.12") == "NT LM 0.12" and name("9:9:9") == "9:9:9"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "ERROR: Script execution failed (use -d to debug)",
        "No dialects accepted. Something may be blocking the responses",
        "banner NT LM 0.12 dialects: 311",  # dialect outside the table
        "dialects:",
        "dialects: \x00\x01 nothing here",
        "x" * 100_000 + " dialects: NT LM 0.12",
    ],
)
def test_smb_dialects_refuse_other_text(text: str) -> None:
    parse = type(PLUGINS["smbv1-enabled"]).parse  # type: ignore[attr-defined]
    assert parse(text) is None


async def test_smbv1_without_a_dialect_list() -> None:
    # Port 139: no fallback; a coverage gap, so the engine tries the host's 445.
    for text in (None, "", "ERROR: Script execution failed (use -d to debug)"):
        ctx = nse_ctx("smbv1-enabled", 139, "netbios-ssn", "smb-protocols", text)
        with pytest.raises(NoResult, match="printed no dialect list"):
            await PLUGINS["smbv1-enabled"].run(ctx)
        ctx.finish()
    # Nmap lists the same dialects for a server that refused SMBv1 and one that never answered.
    ctx = nse_ctx("smbv1-enabled", 139, "netbios-ssn", "smb-protocols", SMB2_ONLY)
    with pytest.raises(NoResult, match="lists no SMBv1, which does not tell a refusal from"):
        await PLUGINS["smbv1-enabled"].run(ctx)
    ctx = nse_ctx("smbv1-enabled", 139, "netbios-ssn", "smb-protocols", SMB1_LAB)
    [obs] = await PLUGINS["smbv1-enabled"].run(ctx)
    assert "NT LM 0.12, 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1)" in obs.summary
    assert obs.confidence is Confidence.CONFIRMED


def smbv1_fallback_ctx(reply: bytes, script: str | None = None) -> ReplayContext:
    smbv1 = module("smbv1-enabled")
    steps: list[dict[str, Any]] = [
        {"op": "send", "data": b64(smbv1.NEGOTIATE)},
        {"op": "read_exactly", "max": 4, "data": b64(reply[:4])},
    ]
    if len(reply) >= 4 and reply[0] == 0 and 32 < int.from_bytes(reply[1:4], "big") <= 4096:
        size = int.from_bytes(reply[1:4], "big")
        steps.append({"op": "read_exactly", "max": size, "data": b64(reply[4:])})
    result = {} if script is None else {"smb-protocols": script}
    return ReplayContext(
        {"format": 1, "plugin": "smbv1-enabled", "address": "192.0.2.5", "hostname": None,
         "service": service(445, "microsoft-ds"),
         "events": [{"type": "nse", "scripts": ["smb-protocols"], "result": result},
                    {"type": "tcp", "steps": steps}]}
    )  # fmt: skip


def smb1_negotiate_reply(word_count: int = 17, dialect: int = 0, status: int = 0) -> bytes:
    header = struct.pack("<4sBIBHH8sHHHHH", b"\xffSMB", 0x72, status, 0x88, 0x4001, 0,
                         b"\x00" * 8, 0, 0, 0x5353, 0, 1)  # fmt: skip
    words = struct.pack("<H", dialect) + b"\x00" * (2 * word_count - 2)
    smb = header + bytes([word_count]) + words + b"\x00\x00"
    return b"\x00" + len(smb).to_bytes(3, "big") + smb


@pytest.mark.parametrize(
    ("reply", "found"),
    [
        # Silence and unreadable answers: tests/unit/test_smbv1_answers.py.
        (smb1_negotiate_reply(), True),
        (smb1_negotiate_reply(word_count=1, dialect=0xFFFF), False),  # dialect refused
        (b"\x00\x00\x00\x48\xfeSMB" + b"\x00" * 0x44, False),  # SMB2 answer
        (b"", False),  # connection closed
    ],
)
async def test_smbv1_negotiate_fallback_on_445(reply: bytes, found: bool) -> None:
    ctx = smbv1_fallback_ctx(reply)
    observations = await PLUGINS["smbv1-enabled"].run(ctx)
    ctx.finish()
    assert len(observations) == int(found)
    if found:
        assert observations[0].confidence is Confidence.CONFIRMED
        assert "smb-protocols: no output" in observations[0].excerpt


async def test_smbv1_own_request_unless_the_list_shows_smbv1() -> None:
    # A list with SMBv1 is evidence enough: no connection of its own.
    ctx = nse_ctx("smbv1-enabled", 445, "microsoft-ds", "smb-protocols", SMB1_LAB)
    assert len(await PLUGINS["smbv1-enabled"].run(ctx)) == 1
    ctx.finish()
    # A list without it, or no list, says nothing of a request that went unanswered.
    for text in (SMB2_ONLY, "No dialects accepted. Something may be"):
        ctx = smbv1_fallback_ctx(smb1_negotiate_reply(), text)
        [obs] = await PLUGINS["smbv1-enabled"].run(ctx)
        ctx.finish()
        assert text in obs.excerpt


def test_smbv1_negotiate_is_the_documented_request() -> None:
    # [MS-CIFS] 2.2.4.52.1: word count 0, byte count 12, one dialect "NT LM 0.12".
    request = module("smbv1-enabled").NEGOTIATE
    assert request[:4] == b"\x00\x00\x00\x2f" and len(request) == 4 + 0x2F
    assert request[4:9] == b"\xffSMBr" and request[36:39] == b"\x00\x0c\x00"
    assert request[39:] == b"\x02NT LM 0.12\x00"
    assert request == module("smb-ms17-010").negotiate_request()


@pytest.mark.parametrize(
    ("text", "reported"),
    [
        ("311: Message signing enabled but not required", True),
        ("3.1.1: Message signing enabled but not required", True),
        ("3:1:1: Message signing enabled but not required", True),  # Nmap 7.94
        ("202: Message signing is disabled and not required!", True),
        ("2:0:2: Message signing is disabled and not required!", True),
        ("311: Message signing enabled and required", False),
        ("3:1:1: Message signing enabled and required", False),
        ("311: Message signing is disabled!", False),
    ],
)
async def test_smb_signing_states(text: str, reported: bool) -> None:
    ctx = nse_ctx("smb-signing-not-required", 445, "microsoft-ds", "smb2-security-mode", text)
    observations = await PLUGINS["smb-signing-not-required"].run(ctx)
    assert len(observations) == int(reported)
    if reported:
        assert "SMB 3.1.1" in observations[0].summary or "SMB 2.0.2" in observations[0].summary


@pytest.mark.parametrize(
    "text",
    [
        None,
        "",
        "311: Message signing enabled but not required trailing",
        "Couldn't establish a SMBv2 connection.",
        "ERROR: Script execution failed (use -d to debug)",
        "4:0:0: Message signing enabled but not required",
    ],
)
async def test_smb_signing_unreadable_output_is_no_result(text: str | None) -> None:
    ctx = nse_ctx("smb-signing-not-required", 139, "netbios-ssn", "smb2-security-mode", text)
    with pytest.raises(NoResult, match="printed no signing state"):
        await PLUGINS["smb-signing-not-required"].run(ctx)


# --- RDP ----------------------------------------------------------------------

RDP_XRDP = (
    "Security layer CredSSP (NLA): SUCCESS CredSSP with Early User Auth: SUCCESS "
    "Native RDP: SUCCESS RDSTLS: SUCCESS SSL: SUCCESS RDP Encryption level: Low "
    "40-bit RC4: SUCCESS RDP Protocol Version: RDP 5.x, 6.x, 7.x, or 8.x server"
)


@pytest.mark.parametrize(
    ("text", "confidence", "contains"),
    [
        (RDP_XRDP, Confidence.CONFIRMED, "only standard RDP security"),
        ("Security layer CredSSP (NLA): SUCCESS SSL: SUCCESS", Confidence.CONFIRMED, "only TLS"),
        (
            "Security layer CredSSP (NLA): Unknown Native RDP: Unknown SSL: Unknown",
            Confidence.PROBABLE,
            "no security negotiation data",
        ),
        ("Security layer CredSSP (NLA): SUCCESS RDP Protocol Version: RDP 5.x", None, ""),
        ("Security layer CredSSP (NLA): SUCCESS CredSSP with Early User Auth: SUCCESS", None, ""),
    ],
)
async def test_rdp_layers(text: str, confidence: Confidence | None, contains: str) -> None:
    ctx = nse_ctx("rdp-no-nla", 3389, "ms-wbt-server", "rdp-enum-encryption", text)
    observations = await PLUGINS["rdp-no-nla"].run(ctx)
    if confidence is None:
        assert observations == []
    else:
        [obs] = observations
        assert obs.confidence is confidence and contains in obs.summary


@pytest.mark.parametrize(
    ("text", "said"),
    [
        (None, "rdp-enum-encryption printed nothing"),
        ("", "rdp-enum-encryption printed nothing"),
        ("Security layer", "(no protocol accepted)"),
        ("Security layer RDP Encryption level: Unknown", "(no protocol accepted)"),
        ("Security layer RDSTLS: SUCCESS", "(RDSTLS: SUCCESS)"),
        ("Security layer CredSSP (NLA): Unknown", "(CredSSP (NLA): Unknown)"),
        # CredSSP itself was refused: not the answer of a server that asks for NLA.
        ("Security layer CredSSP with Early User Auth: SUCCESS", "(CredSSP with Early User Auth"),
        ("Security layer CredSSP (NLA): SUCCESS SSL: Unknown", "SSL: Unknown)"),
    ],
)
async def test_rdp_table_that_shows_neither_state_is_no_result(text: str | None, said: str) -> None:
    ctx = nse_ctx("rdp-no-nla", 3389, "ms-wbt-server", "rdp-enum-encryption", text)
    with pytest.raises(NoResult) as raised:
        await PLUGINS["rdp-no-nla"].run(ctx)
    ctx.finish()  # and no connection of its own
    assert said in raised.value.detail


RDP = module("rdp-no-nla")
NSE_ERROR = "ERROR: Script execution failed (use -d to debug)"
# Live X.224 Connection Confirm PDUs from the lab for the fixed request (PROTOCOL_SSL only).
CONFIRM_RDP = bytes.fromhex("03 00 00 13 0e d0 00 00 12 34 00 02 01 08 00 00 00 00 00")  # .102
CONFIRM_SSL = bytes.fromhex("03 00 00 13 0e d0 00 00 12 34 00 02 01 08 00 01 00 00 00")  # .103
CONFIRM_HYBRID_REQUIRED = bytes.fromhex("03 00 00 13 0e d0 00 00 00 00 00 03 00 08 00 05 00 00 00")


def rdp_fallback_ctx(reply: bytes, script_text: str = NSE_ERROR) -> ReplayContext:
    steps: list[dict[str, Any]] = [
        {"op": "send", "data": b64(RDP.NEG_REQ_SSL)},
        {"op": "read_exactly", "max": 4, "data": b64(reply[:4])},
    ]
    if len(reply) >= 4 and reply[0] == 3 and 11 <= struct.unpack("!H", reply[2:4])[0] <= 64:
        size = struct.unpack("!H", reply[2:4])[0] - 4
        steps.append({"op": "read_exactly", "max": size, "data": b64(reply[4:])})
    events = [
        {
            "type": "nse",
            "scripts": ["rdp-enum-encryption"],
            "result": {"rdp-enum-encryption": script_text},
        },
        {"type": "tcp", "steps": steps},
    ]
    return ReplayContext(
        {"format": 1, "plugin": "rdp-no-nla", "address": "192.0.2.5", "hostname": None,
         "service": service(3389, "ms-wbt-server"), "events": events}
    )  # fmt: skip


def test_rdp_request_is_the_documented_one() -> None:
    # MS-RDPBCGR 4.1.1 layout without the cookie; RDP_NEG_REQ with PROTOCOL_SSL.
    assert RDP.NEG_REQ_SSL == (
        b"\x03\x00\x00\x13" + b"\x0e\xe0\x00\x00\x00\x00\x00" + b"\x01\x00\x08\x00\x01\x00\x00\x00"
    )
    assert b"mstshash" not in RDP.NEG_REQ_SSL


@pytest.mark.parametrize(
    ("reply", "confidence", "contains"),
    [
        (CONFIRM_SSL, Confidence.CONFIRMED, "selected TLS without CredSSP"),
        (CONFIRM_RDP, Confidence.CONFIRMED, "selected standard RDP security"),
        (bytes.fromhex("0300000b06d00000123400"), Confidence.PROBABLE, "no security negotiation"),
        (
            bytes.fromhex("030000130ed000000000000300080002000000"),  # SSL_NOT_ALLOWED_BY_SERVER
            Confidence.PROBABLE,
            "standard RDP security only",
        ),
        (CONFIRM_HYBRID_REQUIRED, None, ""),
    ],
)
async def test_rdp_x224_fallback(
    reply: bytes, confidence: Confidence | None, contains: str
) -> None:
    ctx = rdp_fallback_ctx(reply)
    observations = await PLUGINS["rdp-no-nla"].run(ctx)
    ctx.finish()
    if confidence is None:
        assert observations == []
    else:
        [obs] = observations
        assert obs.confidence is confidence and contains in obs.summary


@pytest.mark.parametrize(
    ("reply", "said"),
    [
        (b"", "closed the connection or did not answer"),
        # The failure codes that do not ask for CredSSP (MS-RDPBCGR 2.2.1.2.2).
        ("030000130ed000000000000300080001000000", "code 1 (SSL_REQUIRED_BY_SERVER)"),
        ("030000130ed000000000000300080003000000", "code 3 (SSL_CERT_NOT_ON_SERVER)"),
        ("030000130ed000000000000300080004000000", "code 4 (INCONSISTENT_FLAGS)"),
        (
            "030000130ed000000000000300080006000000",
            "code 6 (SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER)",
        ),
        ("030000130ed000000000000300080007000000", "code 7 (ENTRA_AUTH_REQUIRED_BY_SERVER)"),
        ("030000130ed000000000000300080000000000", "code 0 (not a documented code)"),
        ("030000130ed0000000000003000800ffffffff", "not a documented code"),
        # A protocol the request did not offer.
        ("030000130ed000000000000200080002000000", "selected protocol 0x00000002"),  # HYBRID
        ("030000130ed000000000000200080008000000", "selected protocol 0x00000008"),  # HYBRID_EX
        # Not a well-formed confirm.
        ("030000130ee000000000000200080001000000", "starts 03 00 00 13 0e e0 00 00"),  # CR, not CC
        ("030000130ed000000000000400080001000000", "not a readable"),  # unknown type
        ("030000130ed000000000000500080005000000", "not a readable"),  # unknown type, value 5
        ("030000130ed000000000000200090001000000", "not a readable"),  # length 9
        ("030000130ed000000000000300090005000000", "not a readable"),  # length 9, code 5
        ("030000130fd000000000000200080001000000", "not a readable"),  # LI 15
        ("020000130ed000000000000200080001000000", "not a readable"),  # TPKT version 2
        ("030100130ed000000000000200080001000000", "not a readable"),  # reserved set
        ("030000140ed00000000000020008000100000000", "not a readable"),  # LI vs length
        ("030000130ed0000000000002000800010000", "not a readable"),  # truncated body
        ("0300ffff", "not a readable"),  # length beyond the cap: body never read
        ("03000005", "not a readable"),  # length too short
        (b"SSH-2.0-OpenSSH\r\n"[:4], "starts 53 53 48 2d"),  # not TPKT
        (b"\x03\x00", "starts 03 00)"),  # connection closed inside the header
    ],
)
async def test_rdp_answer_that_shows_neither_state_is_no_result(
    reply: bytes | str, said: str
) -> None:
    ctx = rdp_fallback_ctx(bytes.fromhex(reply) if isinstance(reply, str) else reply)
    with pytest.raises(NoResult) as raised:
        await PLUGINS["rdp-no-nla"].run(ctx)
    ctx.finish()
    assert said in raised.value.detail


async def test_rdp_fallback_only_when_the_script_table_is_missing() -> None:
    # A real table never opens a connection (empty output: the test for tables above).
    for text in (RDP_XRDP, "Security layer CredSSP (NLA): SUCCESS"):
        ctx = nse_ctx("rdp-no-nla", 3389, "ms-wbt-server", "rdp-enum-encryption", text)
        await PLUGINS["rdp-no-nla"].run(ctx)
        ctx.finish()
    for other in ("Failed to connect to server", "Native RDP: SUCCESS", "x" * 10_000):
        ctx = rdp_fallback_ctx(CONFIRM_SSL, other)
        [obs] = await PLUGINS["rdp-no-nla"].run(ctx)
        ctx.finish()
        assert other[:50] in obs.excerpt and "02 01 08 00 01" in obs.excerpt
        assert len(obs.excerpt) < 400


# --- DNS zone transfer ----------------------------------------------------------


@pytest.mark.parametrize(
    ("hostname", "zones"),
    [
        (None, []),
        ("", []),
        ("localhost", []),
        ("lab.test", ["lab.test"]),
        ("NS1.Netsvc.Lab.Test.", ["netsvc.lab.test", "ns1.netsvc.lab.test"]),
        ("10.0.0.1", []),
    ],
)
def test_candidate_zones(hostname: str | None, zones: list[str]) -> None:
    assert AXFR.candidate_zones(hostname) == zones


@pytest.mark.parametrize("hostname", [None, "dc1"])
async def test_axfr_without_a_zone_to_ask_for_does_not_run(hostname: str | None) -> None:
    ctx = dns_ctx("dns-zone-transfer", hostname, [])
    with pytest.raises(NotRun, match="needs a host name in scope"):
        await PLUGINS["dns-zone-transfer"].run(ctx)
    ctx.finish()


OWN_NAME_REFUSED = tcp_event(AXFR.axfr_query(f"ns1.{ZONE}"), [REFUSED])


async def test_axfr_stops_after_twenty_records_and_keeps_five_names() -> None:
    hosts = [rr(name(f"h{i}.{ZONE}"), 1) for i in range(30)]
    first = axfr_reply([SOA, *hosts[:10]])
    second = axfr_reply(hosts[10:], question=b"")
    events = [tcp_event(AXFR.axfr_query(ZONE), [first, second]), OWN_NAME_REFUSED]
    ctx = dns_ctx("dns-zone-transfer", f"ns1.{ZONE}", events)
    [obs] = await PLUGINS["dns-zone-transfer"].run(ctx)
    ctx.finish()
    assert "20 records read (the check stopped after 20 records)" in obs.summary
    assert obs.excerpt.count(",") == 4 and obs.confidence is Confidence.CONFIRMED


async def test_axfr_of_empty_messages_ends_and_keeps_the_open_zone() -> None:
    """One every few seconds used the check's whole minute, and the engine then drops
    what the first zone gave."""
    own = f"ns1.{ZONE}"
    own_q = name(own) + struct.pack("!2H", 252, 1)
    start = message(AXFR.QUERY_ID, 0x8400, own_q, [rr(name(own), 6, b"\x00" * 22)])
    empty = message(AXFR.QUERY_ID, 0x8400, own_q, [])
    whole = axfr_reply([SOA, rr(name(f"h.{ZONE}"), 1), SOA])
    events = [
        tcp_event(AXFR.axfr_query(ZONE), [whole]),
        tcp_event(AXFR.axfr_query(own), [start, empty]),  # and no read after it
    ]
    ctx = dns_ctx("dns-zone-transfer", own, events)
    with pytest.raises(NoResult, match="stopped after its first record") as raised:
        await PLUGINS["dns-zone-transfer"].run(ctx)
    ctx.finish()
    assert len(raised.value.observations) == 1


async def test_axfr_refused_then_tries_the_hostname_itself() -> None:
    refused = axfr_reply([], flags=0x8005)
    own_q = name(f"ns1.{ZONE}") + struct.pack("!2H", 252, 1)
    soa = rr(name(f"ns1.{ZONE}"), 6, b"\x00" * 22)
    whole = message(AXFR.QUERY_ID, 0x8400, own_q, [soa, rr(name(f"ns1.{ZONE}"), 1), soa])
    events = [
        tcp_event(AXFR.axfr_query(ZONE), [refused]),
        tcp_event(AXFR.axfr_query(f"ns1.{ZONE}"), [whole]),
    ]
    ctx = dns_ctx("dns-zone-transfer", f"ns1.{ZONE}", events)
    [obs] = await PLUGINS["dns-zone-transfer"].run(ctx)
    ctx.finish()
    assert "3 records read (the whole zone)" in obs.summary


@pytest.mark.parametrize(
    "reply",
    [
        axfr_reply([rr(name(ZONE), 2), SOA]),  # first record is not the SOA
        axfr_reply([rr(name("other.test"), 6)]),  # SOA of another zone
        axfr_reply([]),  # no records at all
        axfr_reply([SOA], flags=0x8009),  # NOTAUTH
        REFUSED,
    ],
)
async def test_axfr_refused_answers(reply: bytes) -> None:
    # Hostname ns1.<zone>: the zone is tried first, then the name itself.
    events = [
        tcp_event(AXFR.axfr_query(ZONE), [reply]),
        tcp_event(AXFR.axfr_query(f"ns1.{ZONE}"), [REFUSED]),
    ]
    ctx = dns_ctx("dns-zone-transfer", f"ns1.{ZONE}", events)
    assert await PLUGINS["dns-zone-transfer"].run(ctx) == []
    ctx.finish()


@pytest.mark.parametrize(
    "reply",
    [
        axfr_reply([SOA], flags=0x0400),  # QR clear
        axfr_reply([SOA], flags=0x8400 | (4 << 11)),  # opcode not QUERY
        axfr_reply([SOA], question=name("other.test") + struct.pack("!2H", 252, 1)),
        axfr_reply([SOA], question=b""),  # first message without the question
        message(0x1234, 0x8400, AXFR_Q, [SOA]),  # wrong ID
        axfr_reply([SOA])[:-5],  # record data runs past the message
        b"\x00\x05hello",  # shorter than a header
        b"\x00",  # connection closed inside the length prefix
        b"",  # nothing at all
        SOA_CLAIMS_65535,  # ANCOUNT 65535 with only the SOA in the message
    ],
)
async def test_axfr_hostile_answers(reply: bytes) -> None:
    # No finding, and no "the transfer was refused" either.
    events = [
        tcp_event(AXFR.axfr_query(ZONE), [reply]),
        tcp_event(AXFR.axfr_query(f"ns1.{ZONE}"), [REFUSED]),
    ]
    ctx = dns_ctx("dns-zone-transfer", f"ns1.{ZONE}", events)
    with pytest.raises(NoResult, match=f"answer to the AXFR query for {ZONE}"):
        await PLUGINS["dns-zone-transfer"].run(ctx)
    ctx.finish()


@pytest.mark.parametrize(
    ("replies", "gap"),
    [
        # Only the SOA, which is what any SOA query returns, then EOF: no transfer, and
        # no refusal either.
        ([axfr_reply([SOA]), b""], f"the transfer of {ZONE} stopped after its first record"),
        # Only the SOA, then a malformed message.
        ([axfr_reply([SOA]), b"\x00\x05hello"], f"unreadable answer to the AXFR query for {ZONE}"),
        # The SOA, then SERVFAIL: the server said no.
        ([axfr_reply([SOA]), axfr_reply([], flags=0x8402, question=b"")], ""),
    ],
)
async def test_axfr_lone_soa_is_not_a_transfer(replies: list[bytes], gap: str) -> None:
    # Regression: one SOA record was reported as a confirmed zone transfer.
    events = [
        tcp_event(AXFR.axfr_query(ZONE), replies),
        tcp_event(AXFR.axfr_query(f"ns1.{ZONE}"), [REFUSED]),
    ]
    ctx = dns_ctx("dns-zone-transfer", f"ns1.{ZONE}", events)
    if not gap:
        assert await PLUGINS["dns-zone-transfer"].run(ctx) == []
    else:
        with pytest.raises(NoResult, match=gap):
            await PLUGINS["dns-zone-transfer"].run(ctx)
    ctx.finish()


async def test_axfr_without_an_answer_for_one_zone_is_a_gap() -> None:
    silent = tcp_event(AXFR.axfr_query(ZONE), [b""])
    refused = tcp_event(AXFR.axfr_query(f"ns1.{ZONE}"), [REFUSED])
    ctx = dns_ctx("dns-zone-transfer", f"ns1.{ZONE}", [silent, refused])
    with pytest.raises(NoResult, match=f"no answer to the AXFR query for {ZONE}"):
        await PLUGINS["dns-zone-transfer"].run(ctx)
    ctx.finish()


async def test_axfr_reports_every_open_zone() -> None:
    # Regression: the check returned at the first zone, so the other one was never
    # reported, and the diff closed its earlier finding.
    own = f"ns1.{ZONE}"
    soa = rr(name(own), 6, b"\x00" * 22)
    question = name(own) + struct.pack("!2H", 252, 1)
    whole = message(AXFR.QUERY_ID, 0x8400, question, [soa, rr(name(own), 1), soa])
    parent = tcp_event(AXFR.axfr_query(ZONE), [axfr_reply([SOA, rr(name(own), 1), SOA])])
    ctx = dns_ctx("dns-zone-transfer", own, [parent, tcp_event(AXFR.axfr_query(own), [whole])])
    observations = await PLUGINS["dns-zone-transfer"].run(ctx)
    ctx.finish()
    assert [o.discriminator for o in observations] == [ZONE, own]
    # One zone open, no answer for the other: the finding stays, and so does the gap.
    silent = tcp_event(AXFR.axfr_query(ZONE), [b""])
    ctx = dns_ctx("dns-zone-transfer", own, [silent, tcp_event(AXFR.axfr_query(own), [whole])])
    with pytest.raises(NoResult, match=f"no answer to the AXFR query for {ZONE}") as raised:
        await PLUGINS["dns-zone-transfer"].run(ctx)
    assert [o.discriminator for o in raised.value.observations] == [own]


async def test_axfr_compressed_owner_names_are_followed() -> None:
    # Owner "netsvc.lab.test" as a pointer to the question name at offset 12.
    soa = b"\xc0\x0c" + SOA[len(name(ZONE)) :]
    host = b"\x03www\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + b"\x00" * 4
    events = [tcp_event(AXFR.axfr_query(ZONE), [axfr_reply([soa, host, soa])]), OWN_NAME_REFUSED]
    ctx = dns_ctx("dns-zone-transfer", f"ns1.{ZONE}", events)
    [obs] = await PLUGINS["dns-zone-transfer"].run(ctx)
    ctx.finish()
    assert f"www.{ZONE}" in obs.excerpt and "the whole zone" in obs.summary


async def test_axfr_keeps_records_read_before_a_malformed_message() -> None:
    first = axfr_reply([SOA, rr(name(f"a.{ZONE}"), 1)])
    events = [tcp_event(AXFR.axfr_query(ZONE), [first, b"\x00\x05hello"]), OWN_NAME_REFUSED]
    ctx = dns_ctx("dns-zone-transfer", f"ns1.{ZONE}", events)
    [obs] = await PLUGINS["dns-zone-transfer"].run(ctx)
    ctx.finish()
    assert "2 records read (the server ended the transfer early)" in obs.summary


async def test_axfr_keeps_records_read_before_an_error_rcode() -> None:
    # Regression: a SERVFAIL partway through used to discard the records already sent.
    first = axfr_reply([SOA, *(rr(name(f"h{i}.{ZONE}"), 1) for i in range(5))])
    servfail = axfr_reply([], flags=0x8402, question=b"")
    events = [tcp_event(AXFR.axfr_query(ZONE), [first, servfail]), OWN_NAME_REFUSED]
    ctx = dns_ctx("dns-zone-transfer", f"ns1.{ZONE}", events)
    [obs] = await PLUGINS["dns-zone-transfer"].run(ctx)
    ctx.finish()
    assert "6 records read (the server ended the transfer early)" in obs.summary
    assert obs.confidence is Confidence.CONFIRMED


async def test_axfr_empty_zone_is_still_a_transfer() -> None:
    # SOA, SOA: a complete transfer of a zone with nothing else in it.
    events = [tcp_event(AXFR.axfr_query(ZONE), [axfr_reply([SOA, SOA])]), OWN_NAME_REFUSED]
    ctx = dns_ctx("dns-zone-transfer", f"ns1.{ZONE}", events)
    [obs] = await PLUGINS["dns-zone-transfer"].run(ctx)
    ctx.finish()
    assert "2 records read (the whole zone)" in obs.summary


@pytest.mark.parametrize(
    ("data", "offset"),
    [
        (b"\xc0\x00", 0),  # points at itself
        (b"\x00" * 12 + b"\xc0\x0e\x00", 12),  # points forward
        (b"\x00" * 12 + b"\x03abc\xc0\x0c", 12),  # loop through an earlier label
        (b"\x00" * 12 + b"\x40abc\x00", 12),  # reserved label type 01
        (b"\x00" * 12 + b"\x80abc\x00", 12),  # reserved label type 10
        (b"\x00" * 12 + b"\x05ab", 12),  # label runs past the message
        (b"\x00" * 12 + b"\x03abc", 12),  # no terminating zero
        (b"\x00" * 12 + b"\xc0", 12),  # truncated pointer
        (b"\x00" * 12 + (b"\x3f" + b"a" * 63) * 4 + b"\x00", 12),  # longer than 255 octets
    ],
)
def test_read_name_rejects_malformed(data: bytes, offset: int) -> None:
    with pytest.raises(AXFR.Malformed):
        AXFR.read_name(data, offset)


def test_read_name_escapes_unprintable_bytes() -> None:
    owner, end = AXFR.read_name(b"\x04a\nb\x00\x04TEST\x00", 0)
    assert owner == "a\\010b\\000.test" and end == 11


def test_axfr_query_is_fixed() -> None:
    assert AXFR.axfr_query(ZONE) == message(AXFR.QUERY_ID, 0, AXFR_Q, [])
    with pytest.raises(ValueError):
        AXFR.encode_name("bad..name")
    with pytest.raises(ValueError):
        AXFR.encode_name("æ.test")


# --- DNS open resolver ----------------------------------------------------------

Q = RESOLVER.QUESTION


def resolver_ctx(reply: bytes) -> ReplayContext:
    return dns_ctx("dns-open-resolver", None, [tcp_event(RESOLVER.query(), [reply])])


def a_record(address: bytes = bytes([192, 0, 2, 1])) -> bytes:
    return b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + address


@pytest.mark.parametrize(
    ("flags", "answers", "confidence", "contains"),
    [
        (0x8180, [a_record()], Confidence.CONFIRMED, "192.0.2.1"),
        (0x8182, [], Confidence.PROBABLE, "rcode 2"),  # SERVFAIL, RA set
        (0x8180, [], Confidence.PROBABLE, "rcode 0"),  # NODATA, RA set
        (0x8580, [a_record()], Confidence.PROBABLE, "authoritatively"),  # AA and RA
        (0x8100, [a_record()], None, ""),  # RA clear
        (0x8185, [], None, ""),  # REFUSED with RA set
        (0x8183, [], Confidence.PROBABLE, "rcode 3"),  # NXDOMAIN: it may resolve other names
        (0x8583, [], Confidence.PROBABLE, "rcode 3"),  # Unbound's local-zone: AA as well
        (0x8103, [], None, ""),  # NXDOMAIN, RA clear
    ],
)
async def test_resolver_flags(
    flags: int, answers: list[bytes], confidence: Confidence | None, contains: str
) -> None:
    reply = message(RESOLVER.QUERY_ID, flags, Q, answers)
    observations = await PLUGINS["dns-open-resolver"].run(resolver_ctx(reply))
    if confidence is None:
        assert observations == []
    else:
        [obs] = observations
        assert obs.confidence is confidence and contains in obs.summary + obs.excerpt


@pytest.mark.parametrize(
    "reply",
    [
        message(0x1111, 0x8180, Q, [a_record()]),  # wrong ID
        message(RESOLVER.QUERY_ID, 0x0180, Q, [a_record()]),  # QR clear
        message(RESOLVER.QUERY_ID, 0x8180 | (2 << 11), Q, [a_record()]),  # opcode STATUS
        message(RESOLVER.QUERY_ID, 0x8180, name("example.org") + Q[-4:], [a_record()]),
        message(RESOLVER.QUERY_ID, 0x8180, b"", [a_record()]),  # no question
        message(RESOLVER.QUERY_ID, 0x8180, Q, [a_record()])[:-2],  # truncated message
        message(RESOLVER.QUERY_ID, 0x8180, Q, [b"\xc0\x30" + a_record()[2:]]),  # forward ptr
        b"\x00\x04abcd",
        b"",
    ],
)
async def test_resolver_unreadable_answers(reply: bytes) -> None:
    # No finding, and no "not an open resolver" either.
    with pytest.raises(NoResult, match="answer to the query"):
        await PLUGINS["dns-open-resolver"].run(resolver_ctx(reply))


@pytest.mark.parametrize(
    ("rcode", "refused"),
    [(1, True), (4, True), (5, True), (0, False), (2, False), (3, False)],
)
async def test_a_refusal_may_leave_out_the_question(rcode: int, refused: bool) -> None:
    # Unbound answers a client it does not serve with the header alone.
    ctx = resolver_ctx(message(RESOLVER.QUERY_ID, 0x8180 | rcode, b"", []))
    if refused:
        assert await PLUGINS["dns-open-resolver"].run(ctx) == []
    else:
        with pytest.raises(NoResult):
            await PLUGINS["dns-open-resolver"].run(ctx)


def test_resolver_question_is_case_insensitive() -> None:
    upper = b"\x07EXAMPLE\x03COM\x00" + Q[-4:]
    reply = message(RESOLVER.QUERY_ID, 0x8180, upper, [a_record()])
    flags, count, addresses = RESOLVER.parse_response(reply[2:])
    assert (flags, count, addresses) == (0x8180, 1, ["192.0.2.1"])


def test_resolver_sends_one_fixed_query() -> None:
    assert RESOLVER.query() == message(RESOLVER.QUERY_ID, 0x0100, Q, [])
