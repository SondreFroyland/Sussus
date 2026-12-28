"""Nmap command lines: the only place where Nmap options are produced.

Design: an Nmap invocation is assembled from a short, fixed allow-list of
options, and every value that goes into one is a validated number, an
``ipaddress`` network or a vetted script name. Free text never reaches the
command line. ``check_options`` re-reads the finished option list against the
same allow-list before it is returned, so a future edit that adds an evasion
or exploitation option fails at once instead of reaching a target.

Targets are deliberately absent: ``NetBackend.run_nmap`` appends the IP
literals of the permits it is handed, and nothing else.

The option syntax was checked against the Nmap reference guide
(https://nmap.org/book/man.html) and, where the guide is silent, the Nmap
source (``targets.cc`` for ``--exclude``, ``nmap.cc`` for ``--open``,
``timing.cc`` and ``service_scan.cc`` for ``--max-parallelism``,
``payload.cc`` and ``nmap-service-probes`` for what a UDP scan sends).

This module runs exactly one local command, ``nmap --version``, which sends
no traffic.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import math
import os
import re
import shutil
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from sussus.net.backend import NmapCommand
from sussus.scan.plan import PortSpec
from sussus.scope.addresses import IPNetwork

type NmapMode = Literal["discovery", "sweep", "ports", "scripts", "udp"]

_MODES: Final[frozenset[str]] = frozenset({"discovery", "sweep", "ports", "scripts", "udp"})

# TCP ports probed during host discovery. A host counts as up when any of them
# answers, open (SYN/ACK) or closed (RST). The list is fixed so that discovery
# costs a known, small number of packets per address.
DISCOVERY_TCP_PORTS: Final[tuple[int, ...]] = (
    21,
    22,
    23,
    25,
    80,
    135,
    139,
    443,
    445,
    3389,
    8080,
    8443,
)

# The short UDP list from ARCHITECTURE.md section 9: DNS, rpcbind, NTP, NFS
# and memcached. UDP scanning is slow and noisy, so it is not configurable.
#
# SNMP (161) is on the list in the architecture but deliberately NOT here.
# Nmap cannot look at UDP/161 without sending the SNMPv1 community string
# "public": nmap-service-probes registers the probe "SNMPv1public" to port
# 161, a probe registered to the target port is tried whatever the version
# intensity (reference guide, --version-intensity), and since Nmap 7.94 the
# plain UDP port scan sends the same registered probes as its payloads
# (payload.cc), so leaving out -sV does not help. A community string is a
# password and "public" is the default one, which makes this a credential
# guess. The owner's rule is "no credential guessing", and the decision log
# approves anonymous FTP but says nothing about SNMP. Add 161 back only when
# that approval is recorded in ARCHITECTURE.md section 17.
UDP_PORTS: Final[tuple[int, ...]] = (53, 111, 123, 2049, 11211)

# Retransmissions per probe. Nmap's default is up to ten, which multiplies the
# traffic towards a filtered host.
MAX_RETRIES: Final = 2
# Version intensity for UDP only (the alias of --version-light). TCP uses
# Nmap's default intensity.
UDP_VERSION_INTENSITY: Final = 2

MIN_RATE_PPS: Final = 0.01
MAX_RATE_PPS: Final = 10_000.0
MIN_HOST_TIMEOUT_S: Final = 1.0
MAX_HOST_TIMEOUT_S: Final = 86_400.0
# Upper bound for --max-parallelism. 100 is what Nmap's version detection
# allows itself when the option is absent, so a larger value limits nothing.
MAX_PARALLELISM: Final = 100
# Keeps "-p" and "--exclude" far below the kernel's per-argument limit
# (128 KiB on Linux) whatever the port specification or scope looks like.
MAX_PORT_RANGES: Final = 4096
MAX_EXCLUDE_NETWORKS: Final = 1000

VERSION_TIMEOUT_S: Final = 10.0
MAX_VERSION_OUTPUT_BYTES: Final = 4096
MAX_LOCAL_OUTPUT_BYTES: Final = 512 * 1024  # a list of all 65535 ports is smaller
MAX_SCRIPT_DB_BYTES: Final = 4 * 1024 * 1024

# NSE scripts Sussus may run, by exact name. A script must be listed here AND
# pass ``validate_nse_scripts`` against the installed script.db. Each one was
# read in script.db of Nmap 7.93 and 7.95 (2026-12-03): categories discovery
# and safe, plus default for smb2-security-mode. ssl-enum-ciphers and
# dns-zone-transfer are "intrusive" there, so those checks are native code.
# How often a port scan writes a <taskprogress> element (the web UI's port
# count). Nmap 7.94 writes them only when it has a controlling terminal
# (checked 2026-12-07): under a service or in CI the count stays at 0 until the
# host is done.
STATS_EVERY: Final = "2s"
ALLOWED_NSE_SCRIPTS: frozenset[str] = frozenset(
    {"nfs-showmount", "rdp-enum-encryption", "smb-protocols", "smb2-security-mode"}
)

# A script in any of these categories is refused, even if it is also "safe".
#
# exploit, brute, dos, intrusive: the owner's rule (detection only, no
#   credential guessing, nothing that can take a service down).
# fuzzer, malware: ARCHITECTURE.md section 5.
# external: such scripts "may send data to a third-party database or other
#   network resource" (NSE documentation). That would be traffic to a host
#   outside the engagement scope and would leak target data.
# broadcast: discovers hosts "not listed on the command line by broadcasting
#   on the local network"; broadcast and multicast are on the hard-deny list.
#
# "vuln" is deliberately NOT here. The NSE documentation
# (https://nmap.org/book/nse-usage.html) defines it by subject, not by risk:
# scripts that "check for specific known vulnerabilities". Risk is expressed
# by the safe/intrusive pair: every script outside the special "version"
# category is one or the other. A vuln script that attacks the target is
# therefore also tagged intrusive, exploit or dos and is refused through
# those, while a script tagged both "safe" and "vuln" (smb-vuln-ms17-010,
# ssl-heartbleed) only observes, which is exactly what a detection-only
# scanner needs. Requiring "safe" is what keeps the dangerous ones out.
FORBIDDEN_NSE_CATEGORIES: Final[frozenset[str]] = frozenset(
    {"exploit", "brute", "dos", "intrusive", "fuzzer", "malware", "external", "broadcast"}
)
REQUIRED_NSE_CATEGORY: Final = "safe"

# Words that --script would read as a category or a Boolean operator rather
# than as a script name.
_NSE_RESERVED_WORDS: Final[frozenset[str]] = frozenset(
    {
        "all",
        "and",
        "or",
        "not",
        "auth",
        "broadcast",
        "brute",
        "default",
        "discovery",
        "dos",
        "exploit",
        "external",
        "fuzzer",
        "intrusive",
        "malware",
        "safe",
        "version",
        "vuln",
    }
)

# Deliberately narrow: no "*" (wildcard), "," or space (lists and Boolean
# expressions), "/" or a backslash (file and directory names) and no "+"
# (force prefix). A dot is allowed because a stock script is called
# "http-robots.txt"; without a path separator it cannot name a file elsewhere.
# Only a plain name from script.db can match.
_SCRIPT_NAME: Final = re.compile(r"[a-z0-9][a-z0-9._-]{0,95}")
# One line of script.db as written by "nmap --script-updatedb". Every
# quantifier is bounded and no two parts can match the same text, so a
# hostile file cannot make this backtrack.
_SCRIPT_DB_ENTRY: Final = re.compile(
    r'Entry \{ filename = "([a-z0-9][a-z0-9._-]{0,95})\.nse", '
    r'categories = \{((?: "[a-z]{1,24}",){0,32}) \} \}\s{0,4}'
)
_CATEGORY: Final = re.compile(r'"([a-z]{1,24})"')

_VERSION_LINE: Final = re.compile(
    r"^Nmap version (\d{1,4}(?:\.\d{1,4}){0,3})((?:[A-Za-z][A-Za-z0-9+._-]{0,15})?)(?=\s|$)",
    re.MULTILINE,
)

_PORT_LIST_PATTERN: Final = r"\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*"

# --- The allow-list ---------------------------------------------------------
#
# Options without a value.
ALLOWED_FLAGS: Final[frozenset[str]] = frozenset(
    {
        "-n",  # never resolve names: DNS would be traffic the guard did not approve
        "-6",
        "-T3",  # Nmap's normal timing; nothing faster is ever used
        "-sn",  # host discovery only
        "-PE",  # ICMP echo
        "-Pn",  # the host is already known to be up
        "-sS",
        "-sT",
        "-sU",
        "-sV",
        "--open",
        # Sent whenever Sussus treats Nmap as unprivileged, so Nmap agrees: on
        # Windows Nmap assumes raw sockets (NmapOps.cc sets isr00t on WIN32) and
        # with Npcap would send raw SYN probes and an ARP sweep; elsewhere
        # NMAP_PRIVILEGED in the environment would do the same.
        "--unprivileged",
    }
)
# Options followed by one value, with the exact shape the value must have.
ALLOWED_VALUE_OPTIONS: Final[Mapping[str, re.Pattern[str]]] = {
    "-oX": re.compile(r"-"),  # XML to stdout only; never a file
    "--max-rate": re.compile(r"\d{1,5}(?:\.\d{1,2})?"),
    "--max-retries": re.compile(str(MAX_RETRIES)),
    "--host-timeout": re.compile(r"\d{1,5}s"),
    # An upper bound only. Its counterpart --min-parallelism would push Nmap
    # to send faster than it judges safe and is forbidden below.
    "--max-parallelism": re.compile(r"[1-9]\d{0,2}"),
    "--top-ports": re.compile(r"\d{1,5}"),
    "-p": re.compile(_PORT_LIST_PATTERN),
    "--version-intensity": re.compile(str(UDP_VERSION_INTENSITY)),
    "--exclude": re.compile(r"[0-9a-f:./]{1,64}(?:,[0-9a-f:./]{1,64})*"),
    "--script": re.compile(r"[a-z0-9][a-z0-9._-]{0,95}(?:,[a-z0-9][a-z0-9._-]{0,95})*"),
    # Progress lines (<taskprogress>) in the XML; output only, no probe.
    "--stats-every": re.compile(re.escape(STATS_EVERY)),
}
# Options whose value is attached to the option itself ("-PS22,80").
ALLOWED_OPTION_PREFIXES: Final[Mapping[str, re.Pattern[str]]] = {
    "-PS": re.compile(_PORT_LIST_PATTERN),
}
# Every option name that may appear, for tests and documentation.
ALLOWED_OPTIONS: Final[frozenset[str]] = ALLOWED_FLAGS | frozenset(ALLOWED_VALUE_OPTIONS)

# Never emitted, whatever the input. The allow-list above already excludes
# them; naming them keeps the intent reviewable and gives ``check_options``
# and the tests a second, independent check. Matching is by prefix and
# case-sensitive because several take an attached value ("-D decoy" can be
# written "-Ddecoy") and case matters ("-S" spoofs the source address, "-sS"
# is a SYN scan).
FORBIDDEN_OPTIONS: Final[tuple[str, ...]] = (
    "-f",  # fragmentation
    "--mtu",
    "-D",  # decoys
    "-S",  # spoofed source address
    "-g",  # source port
    "--source-port",
    "--data",  # also covers --data-string and --data-length
    "--data-string",
    "--data-length",
    "--spoof-mac",
    "--badsum",
    "--proxies",
    "--ttl",
    "--ip-options",
    "-sI",  # idle scan through a third host
    "-b",  # FTP bounce
    "-sC",  # scripts by category
    "-A",  # implies -sC and -O
    "-O",
    "-T4",
    "-T5",
    "--min-rate",
    "--min-parallelism",
    "--script-args",
    "--randomize-hosts",
    "-iR",  # random targets
    "-iL",  # targets from a file
)


class NmapOptionError(ValueError):
    """An Nmap command was requested that Sussus refuses to build."""


@dataclass(frozen=True, slots=True)
class NmapInfo:
    """The Nmap installation found on this machine."""

    path: str
    version: tuple[int, ...]
    version_text: str
    # True when Nmap can use raw sockets (SYN scan, ICMP, UDP).
    privileged: bool
    script_db: Path | None = None
    # Running under the Windows Subsystem for Linux. There, with mirrored
    # networking, the replies to raw SYN probes were lost: open ports came back
    # as nothing while -sT from the same distro found them (decision log, "First
    # real-network scan"). Discovery as root (ARP, ICMP) worked.
    wsl: bool = False

    @property
    def raw_port_scan(self) -> bool:
        """Whether port scans may use raw probes (SYN scan, UDP scan)."""
        return self.privileged and not self.wsl


# --- Finding Nmap -----------------------------------------------------------


def parse_nmap_version(output: str) -> tuple[tuple[int, ...], str] | None:
    """Extract the version from the output of ``nmap --version``.

    Returns ``((7, 95), "7.95")`` for ``Nmap version 7.95 ( https://nmap.org )``
    and keeps a suffix such as ``SVN`` in the text only.
    """
    match = _VERSION_LINE.search(output[:MAX_VERSION_OUTPUT_BYTES])
    if match is None:
        return None
    numbers = tuple(int(part) for part in match.group(1).split("."))
    return numbers, match.group(1) + match.group(2)


def is_privileged() -> bool:
    """Whether Nmap started by this process may use raw sockets.

    Only root counts. A capability-based setup (CAP_NET_RAW on the binary)
    would also need Nmap's --privileged option, which is not on the
    allow-list, so such a setup is treated as unprivileged. On Windows there
    is no effective uid and the answer is always False. Nmap is then started
    with --unprivileged, because Nmap itself assumes raw sockets on Windows.
    """
    geteuid = getattr(os, "geteuid", None)
    return geteuid is not None and geteuid() == 0


def is_wsl(
    osrelease: Path = Path("/proc/sys/kernel/osrelease"),
    dockerenv: Path = Path("/.dockerenv"),
) -> bool:
    """Whether this runs in a WSL distro itself: a kernel built for WSL
    ("...-microsoft-standard-WSL2", or "...-Microsoft" on WSL1), read from /proc,
    which sudo cannot hide the way it drops WSL_DISTRO_NAME. A Docker container
    under WSL sees the same kernel but has a network namespace of its own (the
    lab's scanner container: SYN and UDP scans work there), so ``/.dockerenv``
    rules it out; both were checked in the owner's WSL2 (2026-12-05)."""
    try:
        release = osrelease.read_text(encoding="ascii", errors="replace")
    except OSError:
        return False
    return "microsoft" in release.lower() and not dockerenv.exists()


def locate_script_db(executable: str, environ: Mapping[str, str] | None = None) -> Path | None:
    """Find the ``scripts/script.db`` that this Nmap would load, or None.

    Follows the search order from the NSE documentation ($NMAPDIR, ~/.nmap,
    the executable's directory, ``../share/nmap`` next to it) and ends with
    the usual compiled-in data directories on Linux. The file is only
    needed when NSE scripts are requested, so a missing file is not an error.
    """
    env = os.environ if environ is None else environ
    roots: list[Path] = []
    nmapdir = env.get("NMAPDIR")
    if nmapdir:
        roots.append(Path(nmapdir))
    with contextlib.suppress(RuntimeError, OSError):
        roots.append(Path.home() / ".nmap")
    locations = [Path(executable)]
    with contextlib.suppress(OSError, RuntimeError):
        # A symlink such as /usr/local/bin/nmap must be followed to find the
        # data directory of the real installation.
        resolved = Path(executable).resolve()
        if resolved not in locations:
            locations.append(resolved)
    for location in locations:
        roots.append(location.parent)
        roots.append(location.parent.parent / "share" / "nmap")
    roots += [Path("/usr/share/nmap"), Path("/usr/local/share/nmap")]
    for root in roots:
        candidate = root / "scripts" / "script.db"
        with contextlib.suppress(OSError):
            if candidate.is_file():
                return candidate
    return None


async def _stop(process: asyncio.subprocess.Process) -> None:
    if process.returncode is not None:
        return
    with contextlib.suppress(ProcessLookupError):
        process.kill()
    await process.wait()


async def _local_output(executable: str, *options: str) -> str | None:
    """What Nmap prints when it is given no target: no packet is sent."""
    try:
        process = await asyncio.create_subprocess_exec(
            executable,
            *options,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except OSError:
        return None
    try:
        async with asyncio.timeout(VERSION_TIMEOUT_S):
            stdout, _ = await process.communicate()
    except TimeoutError:
        return None
    finally:
        await asyncio.shield(_stop(process))
    return stdout[:MAX_LOCAL_OUTPUT_BYTES].decode("utf-8", errors="replace")


async def list_top_ports(executable: str, count: int) -> str:
    """Nmap's XML for a scan of its ``count`` most common TCP ports without a target: it says
    which ports they are. ``--top-ports`` cannot be given together with other ports, so a scan
    of both needs the numbers. "" when Nmap does not answer."""
    options = ("--top-ports", str(_port(count)), "-sT", "-n", "-Pn", "-oX", "-")
    return await _local_output(executable, *options) or ""


async def find_nmap() -> NmapInfo | None:
    """Locate Nmap on PATH and learn its version. None when it is unusable."""
    executable = shutil.which("nmap")
    if executable is None:
        return None
    output = await _local_output(executable, "--version")
    if output is None:
        return None
    parsed = parse_nmap_version(output)
    if parsed is None:
        return None
    version, version_text = parsed
    return NmapInfo(
        path=executable,
        version=version,
        version_text=version_text,
        privileged=is_privileged(),
        script_db=locate_script_db(executable),
        wsl=is_wsl(),
    )


# --- NSE script vetting -----------------------------------------------------


def parse_script_db(script_db_text: str) -> dict[str, frozenset[str]]:
    """Map script name (without ``.nse``) to its categories.

    Lines that do not look exactly like an entry are ignored, which makes
    the scripts on them unknown and therefore refused.
    """
    if len(script_db_text) > MAX_SCRIPT_DB_BYTES:
        raise NmapOptionError("script.db is implausibly large; refusing to use it")
    scripts: dict[str, frozenset[str]] = {}
    for line in script_db_text.splitlines():
        match = _SCRIPT_DB_ENTRY.fullmatch(line)
        if match is None:
            continue
        categories = frozenset(_CATEGORY.findall(match.group(2)))
        # A name listed twice gets the union, so a duplicate entry can only
        # make a script less acceptable, never more.
        scripts[match.group(1)] = scripts.get(match.group(1), frozenset()) | categories
    return scripts


def validate_nse_scripts(names: Iterable[str], script_db_text: str) -> None:
    """Raise ``ValueError`` unless every script is a known, safe NSE script.

    A script is accepted only when it is listed in script.db, is in category
    ``safe`` and is in none of ``FORBIDDEN_NSE_CATEGORIES``.
    """
    known = parse_script_db(script_db_text)
    for name in names:
        if not isinstance(name, str) or _SCRIPT_NAME.fullmatch(name) is None:
            raise NmapOptionError(f"not a valid NSE script name: {name!r}")
        if name in _NSE_RESERVED_WORDS:
            raise NmapOptionError(
                f"{name!r} is an NSE category or operator; scripts are selected by name only"
            )
        categories = known.get(name)
        if categories is None:
            raise NmapOptionError(f"NSE script {name!r} is not listed in script.db")
        forbidden = sorted(categories & FORBIDDEN_NSE_CATEGORIES)
        if forbidden:
            raise NmapOptionError(
                f"NSE script {name!r} is in forbidden category {', '.join(forbidden)}"
            )
        if REQUIRED_NSE_CATEGORY not in categories:
            raise NmapOptionError(f"NSE script {name!r} is not in category 'safe'")


def _read_script_db(path: Path) -> str:
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_SCRIPT_DB_BYTES + 1)
    except OSError as exc:
        raise NmapOptionError(f"cannot read Nmap's script.db: {exc.strerror}") from exc
    return raw.decode("utf-8", errors="replace")


# --- Building the command ---------------------------------------------------


def _number(value: object, what: str) -> float:
    # bool is an int subclass; "max_rate=True" must not become 1 packet/s.
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise NmapOptionError(f"{what} must be a number, got {type(value).__name__}")
    number = float(value)
    if not math.isfinite(number):
        raise NmapOptionError(f"{what} must be finite")
    return number


def _format_rate(max_rate: float) -> str:
    rate = _number(max_rate, "max_rate")
    if not MIN_RATE_PPS <= rate <= MAX_RATE_PPS:
        raise NmapOptionError(
            f"max_rate must be between {MIN_RATE_PPS} and {MAX_RATE_PPS:.0f} packets per second"
        )
    # Round down: the formatted value must never exceed the requested limit.
    floored = math.floor(rate * 100) / 100
    return f"{floored:.2f}".rstrip("0").rstrip(".")


def _format_host_timeout(host_timeout_s: float) -> str:
    seconds = _number(host_timeout_s, "host_timeout_s")
    if not MIN_HOST_TIMEOUT_S <= seconds <= MAX_HOST_TIMEOUT_S:
        raise NmapOptionError(
            f"host_timeout_s must be between {MIN_HOST_TIMEOUT_S:.0f} and "
            f"{MAX_HOST_TIMEOUT_S:.0f} seconds"
        )
    # Nmap reads a bare number as seconds too; the unit is spelled out so the
    # audit log is unambiguous.
    return f"{int(seconds)}s"


def _format_parallelism(max_parallelism: object) -> str:
    if isinstance(max_parallelism, bool) or not isinstance(max_parallelism, int):
        raise NmapOptionError(
            f"max_parallelism must be an integer, got {type(max_parallelism).__name__}"
        )
    if not 1 <= max_parallelism <= MAX_PARALLELISM:
        raise NmapOptionError(f"max_parallelism must be between 1 and {MAX_PARALLELISM}")
    return str(max_parallelism)


def _port(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise NmapOptionError(f"not a valid port number: {value!r}")
    return value


def format_port_list(ports: Iterable[int]) -> str:
    """Render ports as Nmap's ``-p`` syntax with ranges, e.g. ``22,80,8000-8100``."""
    numbers = sorted({_port(p) for p in ports})
    if not numbers:
        raise NmapOptionError("the port list is empty")
    ranges: list[tuple[int, int]] = []
    for number in numbers:
        if ranges and number == ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], number)
        else:
            ranges.append((number, number))
    if len(ranges) > MAX_PORT_RANGES:
        raise NmapOptionError(
            f"the port list has more than {MAX_PORT_RANGES} separate ranges; "
            "use wider ranges or top-N"
        )
    return ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ranges)


def _port_options(ports: PortSpec) -> list[str]:
    if ports.top is not None:
        if ports.ports:
            raise NmapOptionError("a port specification is either top-N or a list, not both")
        return ["--top-ports", str(_port(ports.top))]
    return ["-p", format_port_list(ports.ports)]


def _format_exclusions(networks: Sequence[IPNetwork], ipv6: bool) -> str:
    """Comma-separated CIDR blocks of the scanned family, or "" when none apply.

    Nmap parses each ``--exclude`` item with the address family of the run
    and aborts on an item of the other family (``targets.cc``,
    ``load_exclude_string``), so IPv4 exclusions are left out of an IPv6 run
    and the other way round. Nothing is lost: an IPv4 run cannot reach an
    IPv6 address.
    """
    for network in networks:
        if not isinstance(network, ipaddress.IPv4Network | ipaddress.IPv6Network):
            raise NmapOptionError(f"exclusions must be ipaddress networks, got {network!r}")
    if ipv6:
        v6 = [n for n in networks if isinstance(n, ipaddress.IPv6Network)]
        blocks = [str(n) for n in ipaddress.collapse_addresses(v6)]
    else:
        v4 = [n for n in networks if isinstance(n, ipaddress.IPv4Network)]
        blocks = [str(n) for n in ipaddress.collapse_addresses(v4)]
    if len(blocks) > MAX_EXCLUDE_NETWORKS:
        raise NmapOptionError(
            f"more than {MAX_EXCLUDE_NETWORKS} exclusion blocks cannot be passed to Nmap"
        )
    return ",".join(blocks)


def _script_options(info: NmapInfo, scripts: Sequence[str]) -> list[str]:
    names = sorted(set(scripts))
    not_listed = [name for name in names if name not in ALLOWED_NSE_SCRIPTS]
    if not_listed:
        raise NmapOptionError(
            f"NSE script(s) not on the Sussus allow-list: {', '.join(map(repr, not_listed))}"
        )
    if info.script_db is None:
        raise NmapOptionError(
            "Nmap's script.db was not found, so NSE scripts cannot be checked and are not run"
        )
    # Checked against the installed database on every build: an allow-listed
    # name is only as safe as the script file this Nmap would actually load.
    validate_nse_scripts(names, _read_script_db(info.script_db))
    return ["--script", ",".join(names)]


def option_names(options: Sequence[str]) -> tuple[str, ...]:
    """The option names in ``options``, without their values.

    Raises ``NmapOptionError`` for anything that is not on the allow-list,
    so it doubles as the parser behind ``check_options``.
    """
    names: list[str] = []
    index = 0
    while index < len(options):
        token = options[index]
        index += 1
        if any(token.startswith(forbidden) for forbidden in FORBIDDEN_OPTIONS):
            raise NmapOptionError(f"forbidden Nmap option: {token!r}")
        if token in ALLOWED_FLAGS:
            names.append(token)
            continue
        pattern = ALLOWED_VALUE_OPTIONS.get(token)
        if pattern is not None:
            if index >= len(options) or pattern.fullmatch(options[index]) is None:
                raise NmapOptionError(f"Nmap option {token} has a missing or malformed value")
            names.append(token)
            index += 1
            continue
        for prefix, attached in ALLOWED_OPTION_PREFIXES.items():
            if token.startswith(prefix) and attached.fullmatch(token[len(prefix) :]):
                names.append(prefix)
                break
        else:
            raise NmapOptionError(f"Nmap option not on the allow-list: {token!r}")
    return tuple(names)


def check_options(options: Sequence[str]) -> None:
    """Raise unless ``options`` consists only of allow-listed options.

    Also insists on the options every run must carry, so that a command
    without "-n" or with a second output target cannot leave this module.
    """
    names = option_names(options)
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise NmapOptionError(f"Nmap option given more than once: {', '.join(duplicates)}")
    missing = [
        name for name in ("-n", "-oX", "-T3", "--max-rate", "--max-retries") if name not in names
    ]
    if missing:
        raise NmapOptionError(f"mandatory Nmap option missing: {', '.join(missing)}")


def build_command(
    info: NmapInfo,
    *,
    mode: NmapMode,
    ports: PortSpec | None = None,
    ipv6: bool,
    max_rate: float,
    host_timeout_s: float,
    exclude_networks: Sequence[IPNetwork] = (),
    scripts: Sequence[str] = (),
    max_parallelism: int | None = None,
) -> NmapCommand:
    """Build the Nmap invocation for one stage of a scan. Targets are added later.

    ``discovery`` finds hosts that are up, ``sweep`` finds the open TCP ports
    of a host already known to be up, ``ports`` scans TCP ports and identifies
    the services on them (``-sV``), ``udp`` does the same for
    the short fixed UDP list and needs raw sockets. ``scripts`` runs NSE
    scripts against known open TCP ports, without version detection.

    ``max_parallelism`` (port scans only) caps how many probes Nmap keeps
    outstanding at once. ``--max-rate`` does not do that: it limits the port
    scan's packets per second but not version detection, which at -T3 holds
    up to 20 connections open at the same time unless this option says
    otherwise (``service_scan.cc``). The cap counts probes of the whole
    run, so it is a per-host limit only when the run has one target.
    """
    if mode not in _MODES:
        raise NmapOptionError(f"unknown Nmap mode: {mode!r}")
    if not isinstance(ipv6, bool):
        raise NmapOptionError("ipv6 must be a bool")
    if isinstance(scripts, str):
        raise NmapOptionError("scripts must be a sequence of names, not one string")
    # Validated in every mode so a bad limit is caught at the first run.
    host_timeout = _format_host_timeout(host_timeout_s)
    parallelism = (
        ["--max-parallelism", _format_parallelism(max_parallelism)]
        if max_parallelism is not None
        else []
    )

    options = ["-n", "-oX", "-", "-T3", "--max-rate", _format_rate(max_rate)]
    options += ["--max-retries", str(MAX_RETRIES)]
    if not info.privileged:
        options.append("--unprivileged")
    if ipv6:
        options.append("-6")

    if mode == "discovery":
        if ports is not None:
            raise NmapOptionError("host discovery takes no port specification")
        if scripts:
            raise NmapOptionError("NSE scripts are not run during host discovery")
        if parallelism:
            # A discovery run covers many addresses, and the cap is counted
            # over the run: it would throttle the sweep without bounding
            # what any single host sees.
            raise NmapOptionError("max_parallelism applies to port scans, not host discovery")
        # No -Pn here: the point is to learn which hosts answer. Without raw
        # sockets Nmap implements -PS with connect(), so this works
        # unprivileged; ICMP echo needs raw sockets.
        options += ["-sn", "-PS" + ",".join(str(p) for p in DISCOVERY_TCP_PORTS)]
        if info.privileged:
            options.append("-PE")
    elif mode in ("sweep", "ports", "scripts"):
        if ports is None:
            raise NmapOptionError("a port scan needs a port specification")
        if mode == "scripts" and not scripts:
            raise NmapOptionError("a script run needs at least one script")
        # A sweep only finds open ports, so that its --max-parallelism can be
        # higher than version detection's without opening more connections to
        # a service. A script run checks a service that is already identified: version
        # detection again would only add probes (and once took 80 s of a
        # check's 60 s budget against an NLA-only RDP server).
        version = ["-sV"] if mode == "ports" else []
        options += ["-Pn", "-sS" if info.raw_port_scan else "-sT", *version]
        options += ["--host-timeout", host_timeout, *parallelism]
        options += ["--open", *_port_options(ports)]
        if mode != "scripts":
            options += ["--stats-every", STATS_EVERY]
    else:
        if not info.privileged:
            raise NmapOptionError("UDP scanning needs raw sockets (run as root)")
        if not info.raw_port_scan:
            raise NmapOptionError("UDP scanning is not run under WSL: raw replies are unreliable")
        if ports is not None:
            raise NmapOptionError("the UDP port list is fixed")
        options += ["-Pn", "-sU", "-sV", "--version-intensity", str(UDP_VERSION_INTENSITY)]
        options += ["--host-timeout", host_timeout, *parallelism]
        options += ["-p", format_port_list(UDP_PORTS)]
        options += ["--stats-every", STATS_EVERY]

    excluded = _format_exclusions(exclude_networks, ipv6)
    if excluded:
        # Second barrier: the scope guard has already removed excluded
        # addresses from the target list, and Nmap is told to refuse them too.
        options += ["--exclude", excluded]
    if scripts:
        options += _script_options(info, scripts)

    check_options(options)
    return NmapCommand(info.path, tuple(options))
