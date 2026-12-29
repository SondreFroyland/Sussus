"""Normalised rows that every source adapter produces.

Each datum keeps the name of the source that asserted it (rule: provenance on
every datum). Sources are never merged into one "truth" row; the matcher
chooses by a documented precedence and reports which source it used.

Source naming: ``nvd`` (NVD's own analysis), ``cna:<shortName>`` (the CVE
record's CNA container), ``adp:<shortName>`` (an ADP container such as
``adp:CISA-ADP``).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

# ``Affected.platforms`` holds at most this many names; ANY_PLATFORM stands for more.
MAX_PLATFORMS = 24
ANY_PLATFORM = "*"


@dataclass(frozen=True, slots=True)
class Metric:
    source: str
    cvss_version: str  # "4.0", "3.1", "3.0" or "2.0"
    vector: str
    base_score: float
    severity: str = ""  # as given by the source, lower-case; "" when not given


@dataclass(frozen=True, slots=True)
class Affected:
    """One statement that a product (and version range) is or is not affected.

    ``vendor``/``product`` are CPE-style names (lower-case) when the source
    gives a CPE; otherwise ``product`` is the source's free-text product name
    normalised by :func:`normalize_name` and ``vendor`` may be empty. Range
    bounds are raw version strings; an empty string means "no bound".
    """

    source: str
    vendor: str
    product: str
    cpe: str = ""
    version: str = ""  # exact version, "" when a range or "all versions"
    start_incl: str = ""
    start_excl: str = ""
    end_incl: str = ""
    end_excl: str = ""
    version_type: str = ""  # e.g. "semver", "rpm", "custom"; "" for NVD
    status: str = "affected"  # "affected", "unaffected" or "unknown"
    # True when the product is only vulnerable together with another component
    # (an AND configuration in NVD). A match is then weaker evidence.
    conditional: bool = False
    raw_product: str = ""  # vendor/product as written by the source, for display
    # The systems the row holds for, "|"-joined and lower-case, as the source names them.
    # NVD: "vendor:product" of the operating systems the program must run on
    # ("google:android"). CVE List: the entry's ``platforms`` through normalize_name()
    # ("windows|macos"); some name a processor there ("x64-based_systems") or a series of
    # devices. "" when the source names none, ANY_PLATFORM when it says "all" or names
    # more than MAX_PLATFORMS.
    platforms: str = ""


@dataclass(frozen=True, slots=True)
class CveRecord:
    cve_id: str
    state: str = "PUBLISHED"  # "PUBLISHED" or "REJECTED"
    published: str = ""
    # In the database: when any source last changed what it says of the CVE. Not known of a
    # source that is among ``VulnDb.outdated_sources``.
    modified: str = ""
    title: str = ""
    description: str = ""
    assigner: str = ""
    tags: tuple[str, ...] = ()  # e.g. "disputed", "unsupported-when-assigned"
    nvd_status: str = ""  # NVD vulnStatus; "" when the record is not from NVD
    metrics: tuple[Metric, ...] = ()
    cwes: tuple[tuple[str, str], ...] = ()  # (source, "CWE-79")
    references: tuple[tuple[str, str], ...] = ()  # (source, url)
    affected: tuple[Affected, ...] = ()


@dataclass(frozen=True, slots=True)
class KevEntry:
    cve_id: str
    date_added: str
    due_date: str = ""
    ransomware: str = ""  # "Known", "Unknown" or ""
    vendor_project: str = ""
    product: str = ""
    name: str = ""
    required_action: str = ""
    notes: str = ""


@dataclass(frozen=True, slots=True)
class EolRelease:
    name: str  # release cycle, e.g. "2.4" or "12"
    label: str = ""
    release_date: str = ""
    eol_from: str = ""  # ISO date; "" when unknown or not planned
    eoas_from: str = ""  # end of active support
    eoes_from: str = ""  # end of extended (paid) support
    is_eol: bool | None = None  # as stated by the source at build time
    is_maintained: bool | None = None
    latest: str = ""
    lts: bool = False


@dataclass(frozen=True, slots=True)
class EolProduct:
    name: str  # endoflife.date product id, e.g. "apache-http-server"
    label: str = ""
    category: str = ""
    link: str = ""
    eol_label: str = ""  # what "eol" means for this product, e.g. "Debian LTS"
    # CPE (vendor, product) pairs that identify this product.
    identifiers: tuple[tuple[str, str], ...] = ()
    releases: tuple[EolRelease, ...] = ()


@dataclass(frozen=True, slots=True)
class DistroFix:
    """A distribution's fixed version of one source package in one release.

    ``release`` is ``<distribution>:<release>`` (``debian:12``,
    ``ubuntu:24.04``, ``alpine:3.17``); ``package`` the source package
    (Debian, Ubuntu) or origin (Alpine). ``kind`` is ``advisory`` for a
    published update (DSA, DLA, DTSA, USN; every Alpine record) and
    ``tracker`` for the per-CVE tracker records (``DEBIAN-CVE-*``,
    ``UBUNTU-CVE-*``). ``cve_id`` is "" when the advisory names no CVE.

    RHEL family (``rhel:9``, ``rocky:9``, ``almalinux:8``): ``package`` is the
    binary RPM; ``kind`` is ``advisory``, or ``module`` for a module build, whose
    ``urgency`` then holds the module streams the advisory names
    (``nodejs:22``, space-separated; docs/ssh-rpm.md section 3).

    SUSE (``sles:15.7/basesystem``, ``sles:15.6/ltss``, ``sles:12.5``, ``opensuse-leap:15.6``,
    ``opensuse-tumbleweed:rolling``; docs/ssh-suse.md): ``package`` is the binary
    RPM and ``fixed`` that binary's own version. Stored with ``cve_id`` ``*``
    and the advisory's CVE ids once in ``distro_advisory_cve``; read back one
    row per CVE.
    """

    release: str
    package: str
    cve_id: str
    advisory: str
    kind: str  # "advisory" or "tracker"
    fixed: str
    urgency: str = ""  # Debian tracker urgency; for kind "module" the module streams

    @property
    def streams(self) -> frozenset[str]:
        """The module streams of a ``module`` row (empty otherwise)."""
        return frozenset(self.urgency.split()) if self.kind == "module" else frozenset()

    @property
    def url(self) -> str:
        """The advisory's page. Patterns from the records' own references, each
        fetched on 2026-12-06 (docs/data-sources.md); not stored per row."""
        head = self.advisory.split("-", 1)[0]
        if head in ("DSA", "DLA", "DTSA"):
            return f"https://security-tracker.debian.org/tracker/{self.advisory}"
        if head == "USN":
            return f"https://ubuntu.com/security/notices/{self.advisory}"
        if head in ("RHSA", "RHBA", "RHEA"):
            return f"https://access.redhat.com/errata/{self.advisory}"
        if head in ("RLSA", "RLBA", "RLEA"):
            return f"https://errata.rockylinux.org/{self.advisory}"
        if head in ("ALSA", "ALBA", "ALEA"):
            major = self.release.removeprefix("almalinux:")
            return f"https://errata.almalinux.org/{major}/{self.advisory.replace(':', '-')}.html"
        if head == "SUSE" and (m := _SUSE_ANNOUNCEMENT.fullmatch(self.advisory)):
            # The ADVISORY reference of 23,717 of 23,928 SUSE records (2026-12-08).
            kind, year, number, revision = m[1].lower(), m[2], m[3], m[4]
            return (
                "https://www.suse.com/support/update/announcement/"
                f"{year}/suse-{kind}-{year}{number}-{revision}/"
            )
        if not self.cve_id:
            return ""
        if head == "openSUSE":
            # openSUSE-SU records since 2024 link no announcement (Tumbleweed's have
            # an ADVISORY reference without a URL): SUSE's page for the CVE.
            return f"https://www.suse.com/security/cve/{self.cve_id}.html"
        if head in ("DEBIAN", "CVE"):
            return f"https://security-tracker.debian.org/tracker/{self.cve_id}"
        if head == "UBUNTU":
            return f"https://ubuntu.com/security/{self.cve_id}"
        if head == "ALPINE":
            return f"https://security.alpinelinux.org/vuln/{self.cve_id}"
        return ""


_SUSE_ANNOUNCEMENT = re.compile(r"SUSE-(SU|RU|FU|OU)-([0-9]{4}):([0-9]{1,6})-([0-9]{1,3})")


@dataclass(frozen=True, slots=True)
class WindowsFix:
    """One row of Microsoft's Security Update Guide: this CVE is fixed for this Windows
    release by this update (``vulndb/sources/msrc.py``)."""

    document: str  # Microsoft's id of the monthly document, "2026-Dec"
    month: str  # "2026-12"
    release: str  # key of matching/windows.py: "server-2022", "11-24h2"
    arch: str  # "x64", "arm64", "x86"; "" for Windows Server
    cve_id: str
    # "ordinary", "hotpatch", "standalone", "servicing"; .NET Framework's rows are
    # "dotnet-4.8" (with the update's own revision) or "dotnet" when no version is named
    kind: str
    revision: int  # 6019 in 10.0.20348.6019; 0 when the row names no build
    kb: str  # "5143584"; "" when the row names none
    component: str  # Microsoft's name of the part, "OpenSSH for Windows"


# ``ProgramFix.state``.
FIXED = "fixed"  # the vendor names an update
PREVIEW = "preview"  # the fix is in a test version that came before the release ``build``
# Microsoft lists the product as affected, and the document has no row about a fix for it.
# That is not "there is no update": Edge's rows of 2021 were never filled in.
NAMED = "named"
UNKNOWN_NAME = "?"  # begins ``ProgramFix.program`` when the product's name was not understood


@dataclass(frozen=True, slots=True)
class ProgramFix:
    """One row of Microsoft's Security Update Guide about a program of its own
    (``vulndb/sources/msrc_programs.py``)."""

    document: str  # Microsoft's id of the monthly document, "2026-Dec"
    month: str  # "2026-12"
    program: str  # "edge", "sql-server-2022", "visual-studio-2022"
    line: str  # as Microsoft names it: "17.14", "GDR", "CU27"; "" when it names none
    cve_id: str
    state: str  # FIXED, PREVIEW or NAMED
    build: str  # digits and dots, "17.14.46"; "" when the row has none that can be read
    kb: str  # "5136059"; "" when the row names none


@dataclass(frozen=True, slots=True)
class ProgramCve:
    """What such a document says of the flaw itself. NVD can have it days later, or never."""

    cve_id: str
    published: str  # the first day in its history, "2026-12-08"; "" when it has none
    changed: str  # and the last one
    title: str


@dataclass(frozen=True, slots=True)
class SyncState:
    source: str
    last_success: str = ""
    cursor: dict[str, str] = field(default_factory=dict)
    records: int = 0
    detail: str = ""


def joined_platforms(names: Iterable[str]) -> str:
    """The value of ``Affected.platforms`` for these names, each once and in their order."""
    distinct = dict.fromkeys(name for name in names if name)
    if ANY_PLATFORM in distinct or len(distinct) > MAX_PLATFORMS:
        return ANY_PLATFORM
    return "|".join(distinct)


def normalize_name(text: str) -> str:
    """CPE-style spelling of a free-text vendor or product name.

    "Apache HTTP Server" -> "apache_http_server". Used only as a fallback join
    key when a source gives no CPE; it is a heuristic, not an identity.
    """
    out = []
    for char in text.strip().lower():
        if char.isascii() and (char.isalnum() or char in "._-+"):
            out.append(char)
        elif out and out[-1] != "_":
            out.append("_")
    return "".join(out).strip("_")
