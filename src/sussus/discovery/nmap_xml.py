"""Parser for Nmap's XML output (``-oX -``): bytes in, typed models out.

Pure parsing, no I/O. Nmap writes the document, but much of its content is
dictated by the hosts being scanned (banners, version strings, host names),
so it is treated as hostile input: parsed with ``defusedxml`` (no entities,
no external references), size-capped before parsing, streamed so that a huge
port table is never held in memory at once, and every string is stripped of
control characters and cut to a fixed length before it enters a model.

Nmap may be stopped in the middle of a run (timeout, Ctrl+C). The hosts it
had finished writing are still returned, with ``truncated`` set, because a
half-finished discovery sweep is worth more than nothing. Input that is not
Nmap output at all raises ``NmapOutputError``.

Element and attribute names follow https://svn.nmap.org/nmap/docs/nmap.dtd.
"""

from __future__ import annotations

import io
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Final, Literal
from xml.etree.ElementTree import Element, ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import iterparse

from sussus.discovery.banners import CONFIDENCE_PROTOCOL
from sussus.discovery.cpe import service_cpes
from sussus.discovery.models import MAX_BANNER_CHARS, Service
from sussus.scope.addresses import InvalidAddressError, normalize_ip
from sussus.scope.targets import is_valid_hostname, normalize_hostname

# A full 65 535-port table with version information stays well below this.
MAX_XML_BYTES: Final = 64 * 1024 * 1024
# Bounds memory and time for a document made of millions of tiny elements.
MAX_ELEMENTS: Final = 1_000_000
# Nmap's own nesting is shallow; script output tables add a few levels.
MAX_DEPTH: Final = 32
MAX_HOSTS: Final = 4096
MAX_HOSTNAMES: Final = 8
MAX_CPES: Final = 8
MAX_WARNINGS: Final = 50

_MAX_NAME: Final = 64
_MAX_PRODUCT: Final = 128
_MAX_VERSION: Final = 64
_MAX_EXTRA: Final = 256
_MAX_REASON: Final = 64
_MAX_CPE: Final = 256

# States worth reporting. Everything else Nmap knows about is simply not a
# service; a state outside both sets is reported as a warning.
_SERVICE_STATES: Final[frozenset[str]] = frozenset({"open", "open|filtered"})
_OTHER_STATES: Final[frozenset[str]] = frozenset(
    {"closed", "filtered", "unfiltered", "closed|filtered"}
)

# Nmap escapes every byte below 0x20 as a numeric character reference
# (xml.cc, escape()), but XML 1.0 only allows that for tab, LF and CR. One
# stray control byte in a banner would otherwise make the whole document
# unparseable and let a single service hide every host after it, so the
# invalid references are replaced with U+FFFD before parsing. Bounded
# quantifier, no alternation overlap: linear time.
_INVALID_CHAR_REF: Final = re.compile(rb"&#x0{0,6}(?:[0-8bBcCeEfF]|1[0-9a-fA-F]);")
_CPE_URI: Final = re.compile(r"cpe:/[aho][\x21-\x7e]{0,250}")

# Version strings Nmap prints that name no release. nmap-service-probes matches
# Samba's answer to the SMBv1 NEGOTIATE probe with dialect index 0xFFFF (it refuses
# every SMBv1 dialect: SMB1 off, the default since Samba 4.11) as "Samba smbd 4.6.2"
# (Nmap 7.94, line 13842, cpe:/a:samba:samba:4.6.2) or "4" (the current master's
# file, cpe:/a:samba:samba:4). Every SMB1-less Samba gets it, 4.19 included (the
# Windows lab, 2026-12-08), and it matched Samba CVE ranges such as Zerologon's. The
# product is kept; the version, and the version in Nmap's CPE, are not.
_NOT_A_VERSION: Final = {("Samba smbd", "4.6.2"), ("Samba smbd", "4")}
_NOT_A_VERSION_NOTE: Final = "SMBv1 refused; Nmap's version {version} names no Samba release"

# An HTTP/1.x status line at the start of a probe response in a service
# fingerprint. Nmap writes each response as %r(<probe>,<length in hex>,"<bytes>")
# and escapes the bytes (service_scan.cc, addToServiceFingerprint): letters
# and digits as they are, "." as "\.", a space as "\x20", "/" as it is. The
# output code drops the line breaks ("\nSF:") from the XML attribute
# (output.cc, servicefp_sf_remove). No nested quantifiers: linear time.
_FP_HTTP_STATUS: Final = re.compile(
    r'%r\([A-Za-z0-9_-]{1,40},[0-9A-F]{1,8},"HTTP/1\\\.([01])\\x20([1-5][0-9]{2})'
)
# Nmap stops adding responses at about 2 200 characters and cuts each one at
# 900 bytes, which escaping ("\xHH") can make four times longer. Anything
# past this is not Nmap's.
_MAX_SERVICEFP: Final = 8192

_HOST_PATH: Final = ("nmaprun", "host")
_PORT_PATH: Final = ("nmaprun", "host", "ports", "port")
_RUNSTATS_PATH: Final = ("nmaprun", "runstats")
_SCANINFO_PATH: Final = ("nmaprun", "scaninfo")
_PORT_LIST: Final = re.compile(r"[0-9][0-9,-]{0,400000}")  # "1,3-4,6-7"


class NmapOutputError(Exception):
    """The data is not usable Nmap XML output."""


@dataclass(frozen=True, slots=True)
class NmapHost:
    address: str  # canonical IPv4 or IPv6 text; MAC addresses are ignored
    up: bool
    state: str  # "up", "down", "unknown" or "skipped"
    reason: str  # what made Nmap decide, e.g. "syn-ack", "echo-reply", "user-set"
    hostnames: tuple[str, ...] = ()
    # Nmap gave up on the host (--host-timeout) and printed no port table.
    timed_out: bool = False
    services: tuple[Service, ...] = ()


@dataclass(frozen=True, slots=True)
class NmapRun:
    version: str
    hosts: tuple[NmapHost, ...] = ()
    warnings: tuple[str, ...] = ()
    # True when the document ended early or became unparseable part-way.
    truncated: bool = False
    # True when Nmap wrote its closing <runstats>, i.e. ended the run itself.
    finished: bool = False
    # Non-empty when Nmap reported exit="error" in <finished>.
    error: str = ""
    hosts_up: int | None = None
    hosts_down: int | None = None
    hosts_total: int | None = None
    # The TCP ports the run was for, as Nmap lists them: "1,3-4,6-7". The only place that
    # says which ports --top-ports stands for.
    tcp_ports: str = ""

    def host(self, address: str) -> NmapHost | None:
        for host in self.hosts:
            if host.address == address:
                return host
        return None


def sanitize_text(value: str | None, limit: int) -> str:
    """Remove control and format characters, collapse whitespace, cap the length.

    Whitespace of any kind (including line breaks, which are control
    characters) becomes a single space, so that words stay apart and a value
    can never span lines in a log or report.
    """
    if not value:
        return ""
    # Slice first so a megabyte-long attribute costs a bounded amount of work.
    kept = "".join(
        " " if ch.isspace() else ch
        for ch in value[: limit * 4]
        if ch.isspace() or unicodedata.category(ch)[0] != "C"
    )
    return " ".join(kept.split())[:limit].rstrip()


def _decimal(value: str | None, lo: int, hi: int) -> int | None:
    if value is None or not value.isascii() or not value.isdigit() or len(value) > 10:
        return None
    number = int(value)
    return number if lo <= number <= hi else None


@dataclass(slots=True)
class _Warnings:
    items: list[str] = field(default_factory=list)
    dropped: int = 0

    def add(self, message: str) -> None:
        if len(self.items) < MAX_WARNINGS:
            self.items.append(message)
        else:
            self.dropped += 1

    def result(self) -> tuple[str, ...]:
        if self.dropped:
            return (*self.items, f"{self.dropped} further warning(s) suppressed")
        return tuple(self.items)


def http_status_in_fingerprint(servicefp: str | None) -> str:
    """The first HTTP status line ("HTTP/1.1 302") that starts a response in a
    service fingerprint, or "" when no response does."""
    if not servicefp:
        return ""
    match = _FP_HTTP_STATUS.search(servicefp[:_MAX_SERVICEFP])
    if match is None:
        return ""
    return f"HTTP/1.{match.group(1)} {match.group(2)}"


def _parse_service(
    port: Element, number: int, proto: Literal["tcp", "udp"], state: str, warnings: _Warnings
) -> Service:
    where = f"{proto}/{number}"
    kept_state: Literal["open", "open|filtered"] = "open" if state == "open" else "open|filtered"
    service = port.find("service")
    if service is None:
        return Service(port=number, proto=proto, state=kept_state)

    product = sanitize_text(service.get("product"), _MAX_PRODUCT)
    version = sanitize_text(service.get("version"), _MAX_VERSION)
    extra = sanitize_text(service.get("extrainfo"), _MAX_EXTRA)

    method = service.get("method")
    detection: Literal["probed", "banner", "table"] = "probed" if method == "probed" else "table"
    if method not in ("probed", "table"):
        warnings.add(f"{where}: unknown detection method, treated as port-table guess")

    confidence = _decimal(service.get("conf"), 0, 10)
    if confidence is None:
        warnings.add(f"{where}: invalid confidence value, using 0")
        confidence = 0

    cpes: list[str] = []
    for index, cpe in enumerate(service.iterfind("cpe")):
        if index >= MAX_CPES:
            warnings.add(f"{where}: more than {MAX_CPES} CPE entries, the rest ignored")
            break
        text = (cpe.text or "")[: _MAX_CPE + 1].strip()
        if _CPE_URI.fullmatch(text):
            cpes.append(text)
        else:
            warnings.add(f"{where}: malformed CPE entry ignored")

    if (product, version) in _NOT_A_VERSION:
        note = _NOT_A_VERSION_NOTE.format(version=version)
        extra = f"{extra}; {note}" if extra else note
        cpes = [_without_version(cpe) for cpe in cpes]
        version = ""

    name = sanitize_text(service.get("name"), _MAX_NAME)
    # Only a version probe produces text that came from the service itself.
    # For a port-table guess only the fingerprint can say anything.
    banner = ""
    if detection == "probed":
        parts = [product, version, f"({extra})" if extra else ""]
        banner = " ".join(part for part in parts if part)[:MAX_BANNER_CHARS].rstrip()
    elif proto == "tcp":
        # No version match: the name is the port table's ("unknown" when it
        # has none), e.g. "fmtp" for Consul on 8500. When a probe response in
        # the fingerprint begins with an HTTP status line, the service speaks
        # HTTP, so it is named so the HTTP checks select it (decision log,
        # 2026-12-04). Nmap writes no product, version or extra info here.
        status = http_status_in_fingerprint(service.get("servicefp"))
        if status:
            extra = f"no Nmap version match (Nmap name: {name or 'unknown'})"
            name = "http"
            banner = status
            detection = "banner"
            confidence = CONFIDENCE_PROTOCOL

    return Service(
        port=number,
        proto=proto,
        state=kept_state,
        name=name,
        product=product,
        version=version,
        extra_info=extra,
        os_hint=sanitize_text(service.get("ostype"), _MAX_NAME),
        banner=banner,
        tls=service.get("tunnel") == "ssl",
        cpe23=tuple(service_cpes(cpes, product, version)),
        detection=detection,
        confidence=confidence,
    )


def _without_version(uri: str) -> str:
    """``cpe:/a:samba:samba:4.6.2`` -> ``cpe:/a:samba:samba``."""
    parts = uri.split(":")
    return ":".join(parts[:4]) if len(parts) > 4 else uri


@dataclass(slots=True)
class _HostBuilder:
    """Collects the ports of the <host> currently being read."""

    services: dict[tuple[str, int], Service] = field(default_factory=dict)

    def add_port(self, port: Element, warnings: _Warnings) -> None:
        protocol = port.get("protocol")
        number = _decimal(port.get("portid"), 1, 65535)
        if number is None:
            warnings.add("port with an invalid number skipped")
            return
        if protocol == "tcp":
            proto: Literal["tcp", "udp"] = "tcp"
        elif protocol == "udp":
            proto = "udp"
        else:
            warnings.add(f"port {number}: protocol other than tcp/udp skipped")
            return
        state_element = port.find("state")
        state = state_element.get("state") if state_element is not None else None
        if state not in _SERVICE_STATES:
            if state not in _OTHER_STATES:
                warnings.add(f"{proto}/{number}: missing or unknown port state skipped")
            return
        if (proto, number) in self.services:
            warnings.add(f"{proto}/{number}: listed twice, first entry kept")
            return
        self.services[(proto, number)] = _parse_service(port, number, proto, state, warnings)

    def build(self, host: Element, warnings: _Warnings) -> NmapHost | None:
        address: str | None = None
        for element in host.iterfind("address"):
            # The DTD defaults addrtype to "ipv4".
            if element.get("addrtype", "ipv4") not in ("ipv4", "ipv6"):
                continue  # MAC address
            try:
                address = str(normalize_ip((element.get("addr") or "")[:64]))
            except InvalidAddressError:
                continue
            break
        if address is None:
            warnings.add("host without a usable IP address skipped")
            return None

        status = host.find("status")
        state = status.get("state") if status is not None else None
        if state not in ("up", "down", "unknown", "skipped"):
            warnings.add(f"{address}: missing or unknown host state, treated as not up")
            state = "unknown"
        reason = sanitize_text(status.get("reason") if status is not None else None, _MAX_REASON)

        hostnames: list[str] = []
        for element in host.iterfind("hostnames/hostname"):
            if len(hostnames) >= MAX_HOSTNAMES:
                warnings.add(f"{address}: more than {MAX_HOSTNAMES} host names, the rest ignored")
                break
            try:
                name = normalize_hostname((element.get("name") or "")[:256])
            except ValueError:
                name = ""
            if not is_valid_hostname(name):
                warnings.add(f"{address}: invalid host name ignored")
            elif name not in hostnames:
                hostnames.append(name)

        return NmapHost(
            address=address,
            up=state == "up",
            state=state,
            reason=reason,
            hostnames=tuple(hostnames),
            timed_out=host.get("timedout") == "true",
            services=tuple(self.services[key] for key in sorted(self.services)),
        )


@dataclass(slots=True)
class _RunState:
    version: str = ""
    finished: bool = False
    error: str = ""
    hosts_up: int | None = None
    hosts_down: int | None = None
    hosts_total: int | None = None
    tcp_ports: str = ""

    def read_runstats(self, runstats: Element) -> None:
        self.finished = True
        finished = runstats.find("finished")
        if finished is not None and finished.get("exit") == "error":
            self.error = sanitize_text(finished.get("errormsg"), _MAX_EXTRA) or "unknown error"
        counts = runstats.find("hosts")
        if counts is not None:
            self.hosts_up = _decimal(counts.get("up"), 0, 2**32)
            self.hosts_down = _decimal(counts.get("down"), 0, 2**32)
            self.hosts_total = _decimal(counts.get("total"), 0, 2**32)


def parse_nmap_xml(data: bytes) -> NmapRun:
    """Parse the XML that Nmap printed on stdout.

    Raises ``NmapOutputError`` when the data is empty, oversized, uses a
    forbidden XML feature or is not an ``<nmaprun>`` document. A document
    that starts correctly but ends early yields the hosts completed so far
    with ``truncated=True``.
    """
    if len(data) > MAX_XML_BYTES:
        raise NmapOutputError(f"Nmap output is larger than {MAX_XML_BYTES} bytes")
    if not data or data.isspace():
        raise NmapOutputError("Nmap produced no XML output")
    if b"&#x" in data:
        data = _INVALID_CHAR_REF.sub(b"&#xfffd;", data)

    warnings = _Warnings()
    run = _RunState()
    hosts: dict[str, NmapHost] = {}
    stack: list[str] = []
    builder: _HostBuilder | None = None
    elements = 0
    root_seen = False
    truncated = False

    try:
        for event, element in iterparse(io.BytesIO(data), events=("start", "end")):
            if event == "start":
                elements += 1
                if elements > MAX_ELEMENTS:
                    raise NmapOutputError(f"Nmap output has more than {MAX_ELEMENTS} elements")
                stack.append(element.tag)
                if len(stack) > MAX_DEPTH:
                    raise NmapOutputError("Nmap output is nested implausibly deep")
                if len(stack) == 1:
                    if element.tag != "nmaprun":
                        raise NmapOutputError("not Nmap XML output: root element is not <nmaprun>")
                    root_seen = True
                    run.version = sanitize_text(element.get("version"), 32)
                elif tuple(stack) == _HOST_PATH:
                    builder = _HostBuilder()
                continue

            path = tuple(stack)
            stack.pop()
            if path == _PORT_PATH:
                if builder is not None:
                    builder.add_port(element, warnings)
                # Drop the subtree now: a table of tens of thousands of ports
                # must not accumulate under its <host>.
                element.clear()
            elif path == _HOST_PATH:
                if builder is not None:
                    host = builder.build(element, warnings)
                    builder = None
                    if host is None:
                        pass
                    elif host.address in hosts:
                        warnings.add(f"{host.address}: listed twice, first entry kept")
                    elif len(hosts) >= MAX_HOSTS:
                        warnings.add(f"more than {MAX_HOSTS} hosts, the rest ignored")
                    else:
                        hosts[host.address] = host
                element.clear()
            elif path == _RUNSTATS_PATH:
                run.read_runstats(element)
                element.clear()
            elif path == _SCANINFO_PATH and element.get("protocol") == "tcp":
                listed = element.get("services") or ""
                if _PORT_LIST.fullmatch(listed):
                    run.tcp_ports = listed
            elif len(path) == 2:
                # <hosthint>, <taskprogress>, <output>, ...: not used.
                element.clear()
    except DefusedXmlException as exc:
        # Entity declarations or external references never occur in real
        # Nmap output. Nothing from such a document is trusted.
        raise NmapOutputError(
            f"Nmap output uses a forbidden XML feature ({type(exc).__name__})"
        ) from exc
    except (ParseError, ValueError, LookupError) as exc:
        if not root_seen:
            raise NmapOutputError("Nmap output is not well-formed XML") from exc
        truncated = True
        warnings.add("XML ended early or is malformed; only hosts completed before that are kept")

    if not root_seen:
        raise NmapOutputError("Nmap output contains no <nmaprun> element")
    if not truncated and not run.finished:
        warnings.add("no <runstats> element: Nmap did not report the end of the run")

    return NmapRun(
        version=run.version,
        hosts=tuple(hosts.values()),
        warnings=warnings.result(),
        truncated=truncated,
        finished=run.finished,
        error=run.error,
        hosts_up=run.hosts_up,
        hosts_down=run.hosts_down,
        hosts_total=run.hosts_total,
        tcp_ports=run.tcp_ports,
    )


MAX_SCRIPT_OUTPUT: Final = 16 * 1024


def parse_script_output(data: bytes, address: str, port: int) -> dict[str, str]:
    """NSE script outputs for one port of one host: ``{script id: output text}``.

    Used for check runs, which scan a single port of a single host. Host
    scripts (``hostrule``, e.g. smb-protocols) are included: the run covers
    only this port, so their output is about the service being checked.
    Output is sanitised and capped; anything for another host or port is ignored.
    """
    try:
        wanted = str(normalize_ip(address))
    except InvalidAddressError:
        return {}
    if len(data) > MAX_XML_BYTES:
        raise NmapOutputError("Nmap output is too large")
    found: dict[str, str] = {}
    current: str | None = None
    try:
        for event, element in iterparse(io.BytesIO(data), events=("start", "end")):
            if event == "start" and element.tag == "address":
                if element.get("addrtype") in ("ipv4", "ipv6"):
                    try:
                        current = str(normalize_ip(element.get("addr", "")))
                    except InvalidAddressError:
                        current = None
            elif event == "end" and element.tag in ("port", "hostscript"):
                if current == wanted and (
                    element.tag == "hostscript" or element.get("portid") == str(port)
                ):
                    for script in element.iter("script"):
                        name = script.get("id", "")
                        if name and len(found) < 16:
                            found[name] = sanitize_text(script.get("output"), MAX_SCRIPT_OUTPUT)
                element.clear()
    except (ParseError, DefusedXmlException) as exc:
        raise NmapOutputError(f"Nmap output is not valid XML: {exc}") from None
    return found
