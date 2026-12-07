"""The Print Spooler's RPC interfaces are registered with the endpoint mapper.

The check asks the DCE/RPC endpoint mapper on TCP 135 the question
``rpcdump.py @host | egrep 'MS-RPRN|MS-PAR'`` answers, without the rest of
the map: an anonymous bind (no authentication; nothing is logged in to) and
one ``ept_lookup`` per interface with ``inquiry_type`` RPC_C_EP_MATCH_BY_IF,
for

* MS-RPRN, Print System Remote Protocol, 12345678-1234-ABCD-EF00-0123456789AB
  v1.0 ([MS-RPRN] 1.9 and its IDL), and
* MS-PAR, Print System Asynchronous Remote Protocol,
  76F03F96-CDFD-44FC-A22C-64950A001209 v1.0 ([MS-PAR] 1.9; dynamic TCP
  endpoints, so it is in the map whenever the spooler accepts remote calls).

A registration means a spooler is running: the endpoint map drops a server's
entries when it stops (RpcEpRegister remarks). Any domain user can then make
the host authenticate to a machine of their choice (the "printer bug",
MS-RPRN RpcRemoteFindFirstPrinterChangeNotificationEx), which is why
Microsoft (Defender for Identity) wants the spooler off on domain
controllers; and the spooler is what PrintNightmare (CVE-2021-34527) and its
successors attack. The check does not tell the patch level.

Layouts: connection-oriented PDUs from C706 chapter 12 (common header
12.6.3.1, bind 12.6.4.3, bind_ack 12.6.4.4, bind_nak 12.6.4.5, request
12.6.4.9, response 12.6.4.10, fault 12.6.4.7); NDR from C706 chapter 14 (little
endian, alignment from the first stub byte, top-level full pointers, deferred
referents, conformant-varying arrays, varying strings); ``ept_lookup`` (opnum
2) and ``ept_lookup_handle_free`` (opnum 4) from C706 Appendix O and [MS-RPCE]
2.2.1.2.4/2.2.1.2.8; towers from C706 Appendices L and I and [MS-RPCE] 2.1.1.
The bind is byte for byte the one impacket sends (epmapper v3.0, NDR v2.0,
4280-byte fragments); the lookup sends the interface with version 0.0 and
RPC_C_VERS_ALL, which [MS-RPCE] says matches every version, and which is the
only form Samba's endpoint mapper answers (its IDL numbers ``vers_option``
from 0 and it compares the requested major version with the registered
minor). Both were checked against Samba 4.19.5's samba-dcerpcd.

Read with care, because servers differ from the specification:

* Samba returns ept_s_not_registered (0x16C9A0D6) together with the last
  entries, so the entries decide, not the status alone.
* The server's own filter is not trusted: an entry counts only when its
  tower's first floor names the interface.
* A non-null handle with status 0 means more pages, even when this page is
  empty (Samba pages over the whole map before filtering). The walk stops
  after ``MAX_PAGES`` and releases an open handle with
  ``ept_lookup_handle_free``.

Outcomes:

* an entry for either interface: a finding (confirmed when a remote
  binding, ncacn_ip_tcp, ncacn_np or ncacn_http, is listed; probable when only
  local ncalrpc bindings are);
* both interfaces absent (no entries and status 0 with a finished walk, or
  0x16C9A0D6): no finding;
* anything else (bind refused, a fault such as access denied under
  RestrictRemoteClients, an unexpected status, an unreadable answer): the
  check cannot tell, ``NoResult``. When the first lookup found the spooler and
  the second one fails, the finding stands and says so.

Only port 135 is asked: Nmap names Windows' dynamic RPC ports "msrpc" too.

Section 2, rule 3: the bind carries no credentials and no authentication
verifier, so nothing logs in; the lookup reads the endpoint map, the same
public directory every RPC client reads before it connects. Nothing on the
server changes (the lookup handle, when one is left, is released).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Session,
    Severity,
)

# UUIDs as they go on the wire (C706 Appendix N, uuid_t: the first three fields
# little-endian, the last eight bytes in order), i.e. Python's UUID.bytes_le.
EPMAPPER = bytes.fromhex("0883afe11f5dc91191a408002b14a0fa")  # e1af8308-5d1f-11c9-91a4-08002b14a0fa
NDR = bytes.fromhex("045d888aeb1cc9119fe808002b104860")  # 8a885d04-1ceb-11c9-9fe8-08002b104860
MS_RPRN = bytes.fromhex("785634123412cdabef000123456789ab")
MS_PAR = bytes.fromhex("963ff076fdcdfc44a22c64950a001209")


@dataclass(frozen=True, slots=True)
class Interface:
    name: str
    title: str
    uuid: str
    wire: bytes


INTERFACES = (
    Interface("MS-RPRN", "Print System Remote Protocol", "12345678-1234-ABCD-EF00-0123456789AB",
              MS_RPRN),
    Interface("MS-PAR", "Print System Asynchronous Remote Protocol",
              "76F03F96-CDFD-44FC-A22C-64950A001209", MS_PAR),
)  # fmt: skip

PTYPE_REQUEST = 0
PTYPE_RESPONSE = 2
PTYPE_FAULT = 3
PTYPE_BIND = 11
PTYPE_BIND_ACK = 12
PTYPE_BIND_NAK = 13
PFC_FIRST_FRAG = 0x01
PFC_LAST_FRAG = 0x02
DREP = b"\x10\x00\x00\x00"  # little-endian integers, ASCII, IEEE floats
COMMON = struct.Struct("<BBBB4sHHI")  # 16 bytes

FRAG_SIZE = 4280  # max_xmit_frag and max_recv_frag we offer (impacket's value)
MAX_STUB = 64 * 1024
MAX_PAGES = 8
MAX_ENTS = 500  # [MS-RPCE] 2.2.1.2.4: range(0, 500)
MAX_TOWER = 2000  # [MS-RPCE] 2.2.1.2.2: tower_length range(0, 2000)
MAX_ANNOTATION = 64  # C706 Appendix O: ept_max_annotation_size
MAX_FLOORS = 8
MAX_BINDINGS = 12
OP_LOOKUP = 2
OP_LOOKUP_HANDLE_FREE = 4
RPC_C_EP_MATCH_BY_IF = 1
RPC_C_VERS_ALL = 1
EPT_S_NOT_REGISTERED = 0x16C9A0D6
NULL_HANDLE = bytes(20)
ACCESS_DENIED = 0x00000005
WAIT = 10.0
CLEANUP_WAIT = 2.0

REMOTE = ("ncacn_ip_tcp", "ncacn_np", "ncacn_http")


class Unreadable(Exception):
    """An answer that is not what the protocol allows."""


def common_header(ptype: int, frag_length: int, call_id: int) -> bytes:
    flags = PFC_FIRST_FRAG | PFC_LAST_FRAG
    return COMMON.pack(5, 0, ptype, flags, DREP, frag_length, 0, call_id)


def bind_request() -> bytes:
    """Bind to the endpoint mapper (v3.0) with NDR v2.0, no authentication."""
    body = struct.pack("<HHI", FRAG_SIZE, FRAG_SIZE, 0)  # max_xmit, max_recv, new group
    body += struct.pack("<BBH", 1, 0, 0)  # one context element
    body += struct.pack("<HBB", 0, 1, 0)  # p_cont_id 0, one transfer syntax
    body += EPMAPPER + struct.pack("<HH", 3, 0) + NDR + struct.pack("<HH", 2, 0)
    return common_header(PTYPE_BIND, 16 + len(body), 1) + body


def request(call_id: int, opnum: int, stub: bytes) -> bytes:
    header = common_header(PTYPE_REQUEST, 24 + len(stub), call_id)
    return header + struct.pack("<IHH", len(stub), 0, opnum) + stub


def lookup_request(call_id: int, interface: bytes, handle: bytes = NULL_HANDLE) -> bytes:
    """ept_lookup(MATCH_BY_IF, object NULL, Ifid = interface v0.0, VERS_ALL, handle, 500)."""
    stub = struct.pack("<III", RPC_C_EP_MATCH_BY_IF, 0, 1)  # object NULL; Ifid referent 1
    stub += interface + struct.pack("<HH", 0, 0)
    stub += struct.pack("<I", RPC_C_VERS_ALL) + handle + struct.pack("<I", MAX_ENTS)
    return request(call_id, OP_LOOKUP, stub)


def handle_free_request(call_id: int, handle: bytes) -> bytes:
    return request(call_id, OP_LOOKUP_HANDLE_FREE, handle)


def is_null(handle: bytes) -> bool:
    """A context handle is null when its UUID part is all zero (impacket's test)."""
    return not any(handle[4:20])


@dataclass(frozen=True, slots=True)
class Pdu:
    ptype: int
    flags: int
    call_id: int
    body: bytes  # everything after the 16-byte common header


async def read_pdu(session: Session, wait: float = WAIT) -> Pdu | None:
    """One PDU, or None when the server closed or did not answer in time."""
    head = await session.read_exactly(16, wait=wait)
    if len(head) < 16:
        return None
    vers, minor, ptype, flags, drep, frag_length, auth_length, call_id = COMMON.unpack(head)
    if vers != 5 or minor != 0:
        raise Unreadable(f"not DCE/RPC 5.0 (version {vers}.{minor})")
    if drep[0] & 0xF0 != 0x10:
        raise Unreadable("big-endian NDR, which this check does not read")
    if not 16 <= frag_length <= FRAG_SIZE:
        raise Unreadable(f"fragment length {frag_length}")
    if auth_length:
        raise Unreadable("an authentication verifier on an unauthenticated association")
    # A header-only PDU (a shutdown, PTYPE 17) has no body to read.
    body = await session.read_exactly(frag_length - 16, wait=wait) if frag_length > 16 else b""
    if len(body) < frag_length - 16:
        return None
    return Pdu(ptype, flags, call_id, body)


def fault_status(pdu: Pdu) -> int:
    return int(struct.unpack_from("<I", pdu.body, 8)[0]) if len(pdu.body) >= 12 else 0


def bind_refusal(pdu: Pdu | None) -> str | None:
    """Why the bind failed, or None when the endpoint mapper accepted NDR."""
    if pdu is None:
        return "no answer to the bind"
    if pdu.ptype == PTYPE_BIND_NAK:
        reason = struct.unpack_from("<H", pdu.body, 0)[0] if len(pdu.body) >= 2 else -1
        return f"bind_nak (reason {reason})"
    if pdu.ptype != PTYPE_BIND_ACK or pdu.call_id != 1:
        return f"PDU type {pdu.ptype} in answer to the bind"
    body = pdu.body
    if len(body) < 10:
        raise Unreadable("short bind_ack")
    sec_addr = struct.unpack_from("<H", body, 8)[0]
    start = (26 + sec_addr + 3) // 4 * 4 - 16  # p_result_list, 4-aligned from the PDU start
    if len(body) < start + 4 + 24:
        raise Unreadable("bind_ack without a result")
    if body[start] < 1:
        raise Unreadable("bind_ack with no results")
    result, reason = struct.unpack_from("<HH", body, start + 4)
    syntax = body[start + 8 : start + 28]
    if result != 0:
        return f"context rejected (result {result}, reason {reason})"
    if syntax != NDR + struct.pack("<HH", 2, 0):
        raise Unreadable("bind_ack accepted a transfer syntax that was not offered")
    return None


async def read_response(session: Session, call_id: int, late: set[int] | None = None) -> bytes:
    """The reassembled stub of the response to ``call_id``.

    A fault ends the check with NoResult; anything else unexpected is
    Unreadable. ``late`` holds earlier calls whose answer did not come in time:
    one answer to each is skipped."""
    stub = b""
    while True:
        pdu = await read_pdu(session)
        if pdu is not None and late and pdu.call_id in late and not stub:
            late.discard(pdu.call_id)
            continue
        if pdu is None:
            raise NoResult("the endpoint mapper closed the connection or did not answer")
        if pdu.ptype == PTYPE_FAULT and pdu.call_id == call_id:
            status = fault_status(pdu)
            if status == ACCESS_DENIED:
                raise NoResult(
                    "the endpoint mapper refused the anonymous lookup (fault 0x00000005, "
                    "access denied: RestrictRemoteClients)"
                )
            raise NoResult(f"the endpoint mapper answered the lookup with fault 0x{status:08x}")
        if pdu.ptype != PTYPE_RESPONSE or pdu.call_id != call_id:
            raise Unreadable(f"PDU type {pdu.ptype}, call {pdu.call_id} in answer to {call_id}")
        if len(pdu.body) < 8:
            raise Unreadable("short response")
        stub += pdu.body[8:]  # after alloc_hint, p_cont_id, cancel_count, reserved
        if len(stub) > MAX_STUB:
            raise Unreadable("response larger than the check reads")
        if pdu.flags & PFC_LAST_FRAG:
            return stub


class Ndr:
    """A bounded little-endian NDR reader; alignment counts from the stub's start."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.at = 0

    def align(self, n: int) -> None:
        self.at = (self.at + n - 1) // n * n

    def take(self, n: int) -> bytes:
        if n < 0 or self.at + n > len(self.data):
            raise Unreadable("ept_lookup answer ends early")
        chunk = self.data[self.at : self.at + n]
        self.at += n
        return chunk

    def u32(self) -> int:
        self.align(4)
        return int(struct.unpack("<I", self.take(4))[0])


@dataclass(frozen=True, slots=True)
class Entry:
    annotation: str
    tower: bytes | None


@dataclass(frozen=True, slots=True)
class LookupReply:
    handle: bytes
    entries: tuple[Entry, ...]
    status: int


def parse_lookup(stub: bytes) -> LookupReply:
    """The out-parameters of ept_lookup (C706 Appendix O; NDR as in chapter 14)."""
    r = Ndr(stub)
    handle = r.take(20)
    num_ents = r.u32()
    max_count, offset, actual = r.u32(), r.u32(), r.u32()
    if actual != num_ents or offset != 0 or actual > max_count or actual > MAX_ENTS:
        raise Unreadable(f"entries array {max_count}/{offset}/{actual} for {num_ents} entries")
    raw: list[tuple[int, str]] = []
    for _ in range(actual):
        r.align(4)
        r.take(16)  # object UUID
        referent = r.u32()
        text_offset, length = r.u32(), r.u32()
        if text_offset != 0 or length > MAX_ANNOTATION:
            raise Unreadable(f"annotation {text_offset}/{length}")
        text = r.take(length).split(b"\x00", 1)[0].decode("ascii", "replace")
        raw.append((referent, "".join(c for c in text if c.isprintable())))
    towers: dict[int, bytes] = {}
    for referent, _ in raw:
        if referent == 0 or referent in towers:  # null, or a full pointer seen before
            continue
        size = r.u32()
        length = r.u32()
        if length != size or length > MAX_TOWER:
            raise Unreadable(f"tower of {length} octets in {size}")
        towers[referent] = r.take(length)
    status = r.u32()
    entries = tuple(Entry(text, towers.get(referent)) for referent, text in raw)
    return LookupReply(handle, entries, status)


@dataclass(frozen=True, slots=True)
class Tower:
    interface: bytes  # 16 bytes, wire order
    major: int
    minor: int
    binding: str


def _floors(octets: bytes) -> list[tuple[bytes, bytes]]:
    if len(octets) < 2:
        raise Unreadable("empty tower")
    count = struct.unpack_from("<H", octets, 0)[0]
    if not 1 <= count <= MAX_FLOORS:
        raise Unreadable(f"tower with {count} floors")
    at, floors = 2, []
    for _ in range(count):
        parts = []
        for _side in range(2):
            if at + 2 > len(octets):
                raise Unreadable("tower ends early")
            size = struct.unpack_from("<H", octets, at)[0]
            if at + 2 + size > len(octets):
                raise Unreadable("tower ends early")
            parts.append(octets[at + 2 : at + 2 + size])
            at += 2 + size
        floors.append((parts[0], parts[1]))
    return floors


def _text(value: bytes, limit: int = 80) -> str:
    text = value.split(b"\x00", 1)[0].decode("ascii", "replace")
    return "".join(c for c in text if c.isprintable())[:limit]


def _port(rhs: bytes) -> str:
    return str(struct.unpack(">H", rhs)[0]) if len(rhs) == 2 else "?"


def _ipv4(floors: list[tuple[bytes, bytes]]) -> str:
    if len(floors) > 4 and floors[4][0][:1] == b"\x09" and len(floors[4][1]) == 4:
        return ".".join(str(b) for b in floors[4][1])
    return ""


def binding_text(floors: list[tuple[bytes, bytes]]) -> str:
    """A string binding for the protocol floors (C706 Appendix I; [MS-RPCE] 2.1.1)."""
    if len(floors) < 4 or not floors[2][0] or not floors[3][0]:
        return "unknown binding"
    protocol, endpoint = floors[2][0][0], floors[3][0][0]
    rhs = floors[3][1]
    if protocol == 0x0B and endpoint == 0x07:
        return f"ncacn_ip_tcp:{_ipv4(floors)}[{_port(rhs)}]"
    if protocol == 0x0B and endpoint == 0x1F:
        return f"ncacn_http:{_ipv4(floors)}[{_port(rhs)}]"
    if protocol == 0x0B and endpoint in (0x0F, 0x10):  # 0x10: legacy SMB pipe id
        return f"ncacn_np:[{_text(rhs)}]"
    if protocol == 0x0C and endpoint == 0x10:
        return f"ncalrpc:[{_text(rhs)}]"
    if protocol == 0x0A and endpoint == 0x08:
        return f"ncadg_ip_udp:{_ipv4(floors)}[{_port(rhs)}]"
    return f"unknown binding (protocol 0x{protocol:02x}, endpoint 0x{endpoint:02x})"


def parse_tower(octets: bytes) -> Tower:
    floors = _floors(octets)
    lhs, rhs = floors[0]
    if len(lhs) != 19 or lhs[0] != 0x0D:
        raise Unreadable("tower whose first floor is not an interface")
    major = int(struct.unpack_from("<H", lhs, 17)[0])
    minor = int(struct.unpack("<H", rhs)[0]) if len(rhs) == 2 else 0
    return Tower(lhs[1:17], major, minor, binding_text(floors))


@dataclass(frozen=True, slots=True)
class Registered:
    interface: Interface
    towers: tuple[tuple[Tower, str], ...]  # (tower, annotation)


class Lookup:
    """One association with the endpoint mapper: call ids in order."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.call_id = 1
        self.late: set[int] = set()  # handle frees whose answer did not come in time

    def next_call(self) -> int:
        self.call_id += 1
        return self.call_id

    async def interface(self, interface: Interface) -> Registered | None:
        """The entries for ``interface``, or None when it is not registered."""
        handle = NULL_HANDLE
        found: list[tuple[Tower, str]] = []
        status = 0
        try:
            for _ in range(MAX_PAGES):
                call_id = self.next_call()
                await self.session.send(lookup_request(call_id, interface.wire, handle))
                reply = parse_lookup(await read_response(self.session, call_id, self.late))
                handle, status = reply.handle, reply.status
                for entry in reply.entries:
                    if entry.tower is None:
                        continue
                    try:
                        tower = parse_tower(entry.tower)
                    except Unreadable:
                        continue  # another entry's tower; ours are checked by interface
                    if tower.interface == interface.wire:
                        found.append((tower, entry.annotation))
                if status != 0 or is_null(handle):
                    break
            else:
                if not found:
                    raise NoResult(
                        f"the endpoint map did not end after {MAX_PAGES} pages for {interface.name}"
                    )
        finally:
            if not is_null(handle):
                await self.release(handle)
        if found:
            return Registered(interface, tuple(found))
        if status in (0, EPT_S_NOT_REGISTERED):
            return None
        raise NoResult(f"ept_lookup for {interface.name} answered status 0x{status:08x}")

    async def release(self, handle: bytes) -> None:
        """ept_lookup_handle_free. Courtesy: the handle ends with the association."""
        call_id = self.next_call()
        try:
            await self.session.send(handle_free_request(call_id, handle))
            if await read_pdu(self.session, CLEANUP_WAIT) is None:
                self.late.add(call_id)
        except (OSError, Unreadable):
            pass


def describe(registered: list[Registered]) -> tuple[str, str, bool]:
    """(summary text, excerpt, whether a remote binding is listed)."""
    parts, lines, remote = [], [], False
    for reg in registered:
        bindings = list(dict.fromkeys(t.binding for t, _ in reg.towers))
        remote = remote or any(b.startswith(REMOTE) for b in bindings)
        shown = bindings[:MAX_BINDINGS]
        more = f" and {len(bindings) - len(shown)} more" if len(bindings) > len(shown) else ""
        parts.append(f"{reg.interface.name} ({reg.interface.title}) at {', '.join(shown)}{more}")
        for tower, annotation in reg.towers[:MAX_BINDINGS]:
            note = f' "{annotation}"' if annotation else ""
            lines.append(f"{reg.interface.uuid} v{tower.major}.{tower.minor} {tower.binding}{note}")
    return "; ".join(parts), "\n".join(lines), remote


class PrintSpoolerRunning(Plugin):
    meta = PluginMeta(
        id="print-spooler-running",
        name="Print Spooler is running (listed by the RPC endpoint mapper)",
        category="smb",
        severity=Severity.MEDIUM,
        # The printer bug: a domain user (PR:L) makes the host authenticate elsewhere
        # (C:L/I:L for the host; relays and delegation go further, case by case).
        # windows.correlate raises it to High on a domain controller.
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
        description=(
            "The RPC endpoint mapper lists the Print Spooler's interfaces (MS-RPRN, MS-PAR), so "
            "the spooler service is running. Any domain user can make a host that runs it "
            "authenticate to a machine of the user's choice (the 'printer bug'), which on a "
            "domain controller can hand over the domain; the spooler is also what PrintNightmare "
            "(CVE-2021-34527) and later spooler flaws attack. Microsoft recommends disabling it on "
            "domain controllers and on servers that do not share printers. Samba's spoolss "
            "service registers the same interface."
        ),
        remediation=(
            "Stop and disable the Print Spooler where nothing prints (Stop-Service Spooler; "
            "Set-Service Spooler -StartupType Disabled), always on domain controllers (keep it on "
            "one per site only if printer pruning is needed). Where printing is needed, install "
            "the current cumulative update, keep the Point and Print restrictions of KB5005010, "
            "and disable 'Allow Print Spooler to accept client connections' on hosts that do not "
            "share printers. On Samba, remove the spoolss service where nothing prints."
        ),
        references=(
            "https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/identity-infrastructure",
            "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527",
            "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rprn/848b8334-134a-4d02-aea4-03b673d6c515",
            "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/290c38b1-92fe-4229-91e6-4fc376610c15",
        ),
        # Port 135 only: Nmap also names Windows' dynamic RPC ports "msrpc", and a
        # per-host check that gets no result moves on to the host's next matching port.
        applies_to=AppliesTo(ports=(135,)),
        per_host=True,
        translations={
            "nb": LocalizedText(
                name="Print Spooler kjører (står i RPC-endepunktkartet)",
                description=(
                    "RPC-endepunktkartet viser grensesnittene til Print Spooler (MS-RPRN, MS-PAR), "
                    "så utskriftstjenesten kjører. Enhver domenebruker kan få en vert som kjører "
                    "den til å autentisere seg mot en maskin brukeren velger («printer bug»), "
                    "noe som på en domenekontroller kan gi bort domenet; tjenesten er også det "
                    "PrintNightmare (CVE-2021-34527) og senere spooler-sårbarheter angriper. "
                    "Microsoft anbefaler å slå den av på domenekontrollere og på servere som ikke "
                    "deler skrivere. Samba sin spoolss-tjeneste registrerer det samme "
                    "grensesnittet."
                ),
                remediation=(
                    "Stopp og slå av Print Spooler der ingenting skrives ut (Stop-Service Spooler; "
                    "Set-Service Spooler -StartupType Disabled), alltid på domenekontrollere (la "
                    "den bare stå på én per område hvis skriveropprydding trengs). Der utskrift "
                    "trengs: installer siste samleoppdatering, behold Point and Print-"
                    "begrensningene fra KB5005010, og slå av «Allow Print Spooler to accept "
                    "client connections» på verter som ikke deler skrivere. På Samba: fjern "
                    "spoolss-tjenesten der ingenting skrives ut."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        registered: list[Registered] = []
        gap = ""
        try:
            async with ctx.tcp() as session:
                await session.send(bind_request())
                refusal = bind_refusal(await read_pdu(session))
                if refusal is not None:
                    raise NoResult(f"the endpoint mapper did not accept the bind: {refusal}")
                lookup = Lookup(session)
                for interface in INTERFACES:
                    # A failed lookup ends the association, but keeps what an earlier
                    # one found: one registered interface is the finding.
                    try:
                        reg = await lookup.interface(interface)
                    except NoResult as exc:
                        gap = exc.detail
                    except Unreadable as exc:
                        gap = f"unreadable endpoint mapper answer: {exc}"
                    except OSError as exc:
                        gap = f"{type(exc).__name__} during the lookup for {interface.name}"
                    else:
                        if reg is not None:
                            registered.append(reg)
                        continue
                    break
        except Unreadable as exc:
            raise NoResult(f"unreadable endpoint mapper answer: {exc}") from None
        if not registered:
            if gap:
                raise NoResult(gap)
            return []
        text, excerpt, remote = describe(registered)
        where = (
            "including bindings other hosts can reach"
            if remote
            else "with only local (ncalrpc) bindings listed; remote calls may still reach it "
            "over the well-known pipe \\pipe\\spoolss"
        )
        return [
            Observation(
                summary=(
                    f"The RPC endpoint mapper lists {text}, {where}. The Print Spooler is "
                    "running." + (f" The other lookup could not finish: {gap}." if gap else "")
                ),
                excerpt=excerpt,
                request=(
                    "DCE/RPC bind to the endpoint mapper (no authentication), ept_lookup "
                    "(RPC_C_EP_MATCH_BY_IF) for MS-RPRN and MS-PAR"
                ),
                confidence=Confidence.CONFIRMED if remote else Confidence.PROBABLE,
            )
        ]


PLUGIN = PrintSpoolerRunning()
