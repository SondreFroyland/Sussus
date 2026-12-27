"""Distribution advisories for authenticated SSH scanning: Debian, Ubuntu, Alpine,
and the RHEL family (Red Hat, Rocky Linux, AlmaLinux).

Layout, fields and rules are from docs/data-sources.md, "OSV (distribution
advisories)" (checked 2026-12-06), not from memory:

* Debian and Alpine: OSV's per-ecosystem export
  (``osv-vulnerabilities/<Ecosystem>/all.zip``) with its newest-first
  ``modified_id.csv``, read first so an unchanged export is not downloaded.
* Ubuntu: Canonical's own ``osv-all.tar.xz`` (70 MB instead of OSV's 932 MB
  zip; the same records, up to about two days older). Its ``upstream`` holds
  only ``UBUNTU-CVE-x``, so the CVE id is derived from it. Livepatch (LSN)
  records are skipped: they name kernel modules, not packages.
* Red Hat, Rocky Linux, AlmaLinux: OSV's exports, as for Debian; binary RPM
  names, checked 2026-12-07 (docs/data-sources.md, "Checked for the RHEL
  family"; rules in docs/ssh-rpm.md).
* SUSE and openSUSE: OSV's ``SUSE`` and ``openSUSE`` exports in one source
  (records in both are read once); binary RPMs from
  ``ecosystem_specific.binaries``, each at its own version, checked 2026-12-08
  (docs/data-sources.md, "Checked for SUSE and openSUSE"; rules in
  docs/ssh-suse.md).

Every row keeps its advisory id. What the rows mean is decided at match time
(``matching/distro.py``): a published advisory (DSA, DLA, DTSA, USN, Alpine)
wins over the tracker (``DEBIAN-CVE-*``, ``UBUNTU-CVE-*``), and a Debian
tracker row with urgency ``unimportant`` is not a fix to install. Ubuntu
Pro, FIPS and other variant ecosystems are skipped: a host is matched against
its plain release (``Ubuntu:24.04:LTS``).

Tracker entries without a fix are kept per (release, package) as a list of
CVE ids, for the report's counts only.
"""

from __future__ import annotations

import json
import lzma
import re
import tarfile
import zipfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sussus.matching.pkgversion import BadVersion, PackageFormat, compare
from sussus.net.sync_client import SyncClient, SyncNotModified
from sussus.vulndb.db import ADVISORY_CVES, VulnDb
from sussus.vulndb.models import DistroFix
from sussus.vulndb.source import SourceError, SyncResult

OSV_BASE = "https://storage.googleapis.com/osv-vulnerabilities/"
UBUNTU_URL = "https://security-metadata.canonical.com/osv/osv-all.tar.xz"
MAX_ZIP = 512 * 1024 * 1024
MAX_TARBALL = 512 * 1024 * 1024
MAX_INDEX = 64 * 1024 * 1024
MAX_RECORD = 16 * 1024 * 1024  # an UBUNTU-CVE kernel record lists hundreds of flavours

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_UBUNTU_CVE = re.compile(r"UBUNTU-(CVE-[0-9]{4}-[0-9]{4,19})")
_ADVISORY_ID = re.compile(r"[A-Z]{2,10}(?:-[A-Za-z0-9.]{1,20}){1,4}")
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.\-_]{0,127}")
_RPM_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9+.\-_]{0,127}")  # NetworkManager, SLOF
_VERSION = re.compile(r"[A-Za-z0-9.+~:_\-^]{1,128}")
_INDEX_HEAD = re.compile(rb"([0-9T:.\-]{19,40}Z),")

# Ecosystem -> release key (docs/data-sources.md).
_DEBIAN_ECOSYSTEM = re.compile(r"Debian:([0-9]{1,2})")
_UBUNTU_ECOSYSTEM = re.compile(r"Ubuntu:([0-9]{2}\.[0-9]{2})(?::LTS)?")
_ALPINE_ECOSYSTEM = re.compile(r"Alpine:v([0-9]{1,2}\.[0-9]{1,3})")

DEBIAN_ADVISORIES = ("DSA", "DLA", "DTSA")


@dataclass(slots=True)
class Parsed:
    """What one export yields, deduplicated by (release, package, cve, advisory)."""

    fmt: PackageFormat
    fixes: dict[tuple[str, str, str, str], DistroFix] = field(default_factory=dict)
    open_cves: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    records: int = 0
    skipped_modules: int = 0  # module rows whose record names no stream
    # SUSE: an advisory's CVE ids, stored once (rows carry cve_id ADVISORY_CVES),
    # and the ids already read (a record can be in both exports).
    advisory_cves: dict[str, list[str]] = field(default_factory=dict)
    ids: set[str] = field(default_factory=set)
    # RHEL 10: per (release, package, CVE) only the newest minor release's rows.
    _minor: dict[tuple[str, str, str], int] = field(default_factory=dict)
    _keys: dict[tuple[str, str, str], set[tuple[str, str, str, str]]] = field(default_factory=dict)

    def add_rpm_fix(self, fix: DistroFix, minor: int) -> None:
        triple = (fix.release, fix.package, fix.cve_id)
        best = self._minor.get(triple)
        if best is not None and minor < best:
            return
        if best is not None and minor > best:
            for key in self._keys.pop(triple, set()):
                self.fixes.pop(key, None)
        self._minor[triple] = minor
        self._keys.setdefault(triple, set()).add((*triple, fix.advisory))
        self.add_fix(fix)

    def add_fix(self, fix: DistroFix) -> None:
        key = (fix.release, fix.package, fix.cve_id, fix.advisory)
        old = self.fixes.get(key)
        if old is not None:
            if old.kind != fix.kind:
                return  # a module build and a plain build under one key: keep the first
            try:  # one advisory naming a package twice: its lowest fixed version
                if compare(self.fmt, old.fixed, fix.fixed) <= 0:
                    return
            except BadVersion:
                return
        self.fixes[key] = fix


def _events(entry: dict[str, Any]) -> tuple[bool, list[str]]:
    """(any ECOSYSTEM range, its fixed versions) of one affected entry."""
    seen, fixed = False, []
    for rng in entry.get("ranges") or ():
        if not isinstance(rng, dict) or rng.get("type") != "ECOSYSTEM":
            continue
        seen = True
        for event in rng.get("events") or ():
            value = event.get("fixed") if isinstance(event, dict) else None
            if isinstance(value, str) and _VERSION.fullmatch(value):
                fixed.append(value)
    return seen, fixed


def _package(entry: Any, names: re.Pattern[str] = _PACKAGE) -> tuple[str, str] | None:
    """(ecosystem, package name) of an affected entry, or None."""
    if not isinstance(entry, dict) or not isinstance(entry.get("package"), dict):
        return None
    ecosystem, name = entry["package"].get("ecosystem"), entry["package"].get("name")
    if not isinstance(ecosystem, str) or not isinstance(name, str):
        return None
    if not names.fullmatch(name):
        return None
    return ecosystem, name


def _strings(doc: dict[str, Any], key: str) -> list[str]:
    value = doc.get(key)
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _record_id(doc: Any) -> str | None:
    if not isinstance(doc, dict) or doc.get("withdrawn"):
        return None
    if not str(doc.get("schema_version") or "1.0.0").startswith("1."):
        return None
    record_id = doc.get("id")
    if not isinstance(record_id, str) or not _ADVISORY_ID.fullmatch(record_id):
        return None
    return record_id


# -- Debian ------------------------------------------------------------------------


def parse_debian(doc: Any, out: Parsed) -> None:
    record_id = _record_id(doc)
    if record_id is None:
        return
    kind_prefix = record_id.split("-", 1)[0]
    if kind_prefix in DEBIAN_ADVISORIES:
        kind = "advisory"
        cves = sorted({u for u in _strings(doc, "upstream") if _CVE.fullmatch(u)}) or [""]
    elif kind_prefix == "DEBIAN" and record_id.startswith("DEBIAN-CVE-"):
        kind = "tracker"
        cves = [record_id.removeprefix("DEBIAN-")]
    elif _CVE.fullmatch(record_id):  # 290 old records named by the CVE itself
        kind = "tracker"
        cves = [record_id]
    else:
        return
    if not all(c == "" or _CVE.fullmatch(c) for c in cves):
        return
    out.records += 1
    for entry in doc.get("affected") or ():
        found = _package(entry)
        if found is None:
            continue
        ecosystem, name = found
        match = _DEBIAN_ECOSYSTEM.fullmatch(ecosystem)
        if match is None:
            continue
        release = f"debian:{match[1]}"
        specific = entry.get("ecosystem_specific")
        urgency = specific.get("urgency") if isinstance(specific, dict) else None
        urgency = urgency[:40] if isinstance(urgency, str) else ""
        seen, fixed = _events(entry)
        if not seen:
            continue
        for cve in cves:
            if not fixed:
                if cve:
                    out.open_cves.setdefault((release, name), set()).add(cve)
                continue
            for version in fixed:
                out.add_fix(DistroFix(release, name, cve, record_id, kind, version, urgency))


# -- Ubuntu ------------------------------------------------------------------------


def parse_ubuntu(doc: Any, out: Parsed) -> None:
    record_id = _record_id(doc)
    if record_id is None:
        return
    if record_id.startswith("USN-"):
        kind = "advisory"
        cves = sorted(
            {m[1] for u in _strings(doc, "upstream") if (m := _UBUNTU_CVE.fullmatch(u))}
            | {u for u in _strings(doc, "upstream") if _CVE.fullmatch(u)}
        ) or [""]
    elif (match := _UBUNTU_CVE.fullmatch(record_id)) is not None:
        kind = "tracker"
        cves = [match[1]]
    else:
        return  # LSN (Livepatch) and anything else
    out.records += 1
    for entry in doc.get("affected") or ():
        found = _package(entry)
        if found is None:
            continue
        ecosystem, name = found
        eco = _UBUNTU_ECOSYSTEM.fullmatch(ecosystem)
        if eco is None:  # Pro, FIPS, Realtime, BlueField ... variants
            continue
        release = f"ubuntu:{eco[1]}"
        seen, fixed = _events(entry)
        if not seen:
            continue
        for cve in cves:
            if not fixed:
                if cve:
                    out.open_cves.setdefault((release, name), set()).add(cve)
                continue
            for version in fixed:
                out.add_fix(DistroFix(release, name, cve, record_id, kind, version))


# -- Alpine ------------------------------------------------------------------------


def parse_alpine(doc: Any, out: Parsed) -> None:
    record_id = _record_id(doc)
    if record_id is None or not record_id.startswith("ALPINE-CVE-"):
        return
    cve = record_id.removeprefix("ALPINE-")
    if not _CVE.fullmatch(cve):
        return
    out.records += 1
    for entry in doc.get("affected") or ():
        found = _package(entry)
        if found is None:
            continue
        ecosystem, name = found
        match = _ALPINE_ECOSYSTEM.fullmatch(ecosystem)
        if match is None:
            continue
        release = f"alpine:{match[1]}"
        _, fixed = _events(entry)
        for version in fixed:  # fix-only data: no entry without a fixed version
            out.add_fix(DistroFix(release, name, cve, record_id, "advisory", version))


# -- RHEL family (Red Hat, Rocky Linux, AlmaLinux) ---------------------------------
#
# docs/data-sources.md, "Checked for the RHEL family"; rules in docs/ssh-rpm.md.
# The records name binary RPMs; every entry has a fixed version (no "no fix"
# data). Module builds (``.module`` in the release) are kept only when the
# summary names their stream(s), and as kind ``module`` with the streams in
# ``urgency``: the matcher compares them only with packages of those streams.

_RPM_ID = re.compile(r"(RH|RL|AL)(SA|BA|EA)-[0-9]{4}:[A-Z0-9]{1,12}")
_RPM_SECURITY = ("RHSA", "RLSA", "ALSA")
# ``nodejs:22`` in "nodejs:22 security update"; not "Advisory: nodejs" (space).
_MODULE_STREAM = re.compile(
    r"(?<![\w:.+-])([a-z][a-z0-9_.+-]{0,63}):([A-Za-z0-9][A-Za-z0-9_.+-]{0,63})(?=[ ,])"
)
_REDHAT_ECOSYSTEM = re.compile(
    r"Red Hat:enterprise_linux:(8|9|10)(?:\.([0-9]{1,2}))?(?:::[a-z0-9_]{1,40})?"
)
_ROCKY_ECOSYSTEM = re.compile(r"Rocky Linux:([0-9]{1,2})")
_ALMA_ECOSYSTEM = re.compile(r"AlmaLinux:([0-9]{1,2})")
MAX_STREAMS = 8


def module_streams(summary: str) -> str:
    """The ``module:stream`` names a summary gives, space-separated, sorted."""
    found = {f"{m[1]}:{m[2]}" for m in _MODULE_STREAM.finditer(summary[:400])}
    return " ".join(sorted(found)[:MAX_STREAMS])


def _rpm_record(doc: Any) -> tuple[str, list[str]] | None:
    """(id, CVE ids or [""]) of a record the RHEL-family adapters read."""
    if not isinstance(doc, dict) or doc.get("withdrawn"):
        return None
    if not str(doc.get("schema_version") or "1.0.0").startswith("1."):
        return None
    record_id = doc.get("id")
    if not isinstance(record_id, str) or not _RPM_ID.fullmatch(record_id):
        return None
    cves = sorted(
        {c for c in _strings(doc, "upstream") + _strings(doc, "related") if _CVE.fullmatch(c)}
    )
    if not cves:
        if record_id[:4] not in _RPM_SECURITY:
            return None  # a bug-fix or enhancement erratum without a CVE
        cves = [""]
    return record_id, cves


def _parse_rpm_family(
    doc: Any, out: Parsed, release_of: Callable[[str], tuple[str, int] | None]
) -> None:
    found = _rpm_record(doc)
    if found is None:
        return
    record_id, cves = found
    summary = doc.get("summary")
    streams = module_streams(summary) if isinstance(summary, str) else ""
    out.records += 1
    for entry in doc.get("affected") or ():
        package = _package(entry, _RPM_PACKAGE)
        if package is None:
            continue
        ecosystem, name = package
        where = release_of(ecosystem)
        if where is None:
            continue
        release, minor = where
        _, fixed = _events(entry)
        for version in fixed:
            module = ".module" in version
            if module and not streams:
                out.skipped_modules += 1
                continue
            kind, note = ("module", streams) if module else ("advisory", "")
            for cve in cves:
                fix = DistroFix(release, name, cve, record_id, kind, version, note)
                out.add_rpm_fix(fix, minor)


def _redhat_release(ecosystem: str) -> tuple[str, int] | None:
    """``rhel:<major>`` and the minor release (RHEL 10's ecosystems name one)."""
    match = _REDHAT_ECOSYSTEM.fullmatch(ecosystem)
    if match is None:
        return None
    major, minor = match[1], match[2]
    if major == "10":
        # ``enterprise_linux:10::fastdatapath`` has no minor: below every minor's rows.
        return "rhel:10", int(minor) if minor is not None else -1
    if minor is not None:
        return None
    return f"rhel:{major}", 0


def _major_release(
    pattern: re.Pattern[str], prefix: str
) -> Callable[[str], tuple[str, int] | None]:
    def release_of(ecosystem: str) -> tuple[str, int] | None:
        match = pattern.fullmatch(ecosystem)
        return (f"{prefix}:{match[1]}", 0) if match else None

    return release_of


def parse_redhat(doc: Any, out: Parsed) -> None:
    _parse_rpm_family(doc, out, _redhat_release)


def parse_rocky(doc: Any, out: Parsed) -> None:
    # RXSA (Rocky's cloud SIG kernels) is not matched by _RPM_ID: other builds of ``kernel``.
    _parse_rpm_family(doc, out, _major_release(_ROCKY_ECOSYSTEM, "rocky"))


def parse_alma(doc: Any, out: Parsed) -> None:
    _parse_rpm_family(doc, out, _major_release(_ALMA_ECOSYSTEM, "almalinux"))


# -- SUSE and openSUSE --------------------------------------------------------------
#
# ``affected.package.name`` is the source package; ``ecosystem_specific.binaries``
# lists the binary RPMs of the update with their own versions (a subpackage can
# have another version than its source: bash's libreadline7 is 7.0-...), so rows
# are per binary at that version, and ``ranges[].fixed`` is not used. Which
# ecosystems make a release (docs/ssh-suse.md section 1):
#
# * ``sles:15.N/<module>``: ``SUSE:Linux Enterprise Module for <Module> 15 SPN``
#   (SLES 15 has no plain server ecosystem, and one binary can have other builds in
#   another module: rpm-ndb in Public Cloud). A host is matched only against the
#   modules whose ``sle-module-<module>-release`` package it has (``MODULES``);
#   ``sles:15.N/ltss``: ``SUSE:Linux Enterprise Server 15 SPN-LTSS``, only for hosts
#   with an LTSS product;
# * ``sles:12.5`` / ``sles:12.5/ltss``: ``SUSE:Linux Enterprise Server 12 SP5``
#   and its ``-LTSS``; ``sles:16.N``: ``SUSE:Linux Enterprise Server 16.N``;
# * ``opensuse-leap:N.N``: ``openSUSE:Leap N.N``; ``opensuse-tumbleweed:rolling``.
#
# Older service packs and Leap releases are not stored (their hosts get os-eol).

SUSE_PREFIXES = ("sles:", "opensuse-leap:", "opensuse-tumbleweed:")
TUMBLEWEED_RELEASE = "opensuse-tumbleweed:rolling"
SLES15_FIRST_SP = 4
LEAP_FIRST = (15, 5)
_SUSE_ID = re.compile(r"(?:SUSE|openSUSE)-(SU|RU|FU|OU)-[0-9]{4}:[0-9]{1,6}-[0-9]{1,3}")
_SUSE_MODULE = re.compile(r"SUSE:Linux Enterprise Module for ([A-Za-z0-9 .+\-]{1,60}) 15 SP([0-9])")
# OSV's module name -> the ``<module>`` of the module's release package
# ``sle-module-<module>-release``: the release packages of SUSE:SLE-15-SP7:GA
# (000release-packages on build.opensuse.org, read 2026-12-08), whose product
# summaries name the modules ("Basesystem Module", "Python 3 Module" ...). Package
# Hub is not here: which release package marks it was not checked.
MODULES = {
    "Basesystem": "basesystem",
    "Certifications": "certifications",
    "Confidential Computing Technical Preview": "confidential-computing",
    "Containers": "containers",
    "Desktop Applications": "desktop-applications",
    "Development Tools": "development-tools",
    "HPC": "hpc",
    "Legacy": "legacy",
    "Public Cloud": "public-cloud",
    "Python 3": "python3",
    "SAP Applications": "sap-applications",
    "Server Applications": "server-applications",
    "Systems Management": "systems-management",
    "Transactional Server": "transactional-server",
    "Web and Scripting": "web-scripting",
}
_SUSE_SERVER = re.compile(r"SUSE:Linux Enterprise Server (12|15) SP([0-9])(-LTSS)?")
_SUSE_SERVER_16 = re.compile(r"SUSE:Linux Enterprise Server (16\.[0-9])")
_LEAP = re.compile(r"openSUSE:Leap (1[5-9])\.([0-9])")


def suse_release(ecosystem: str) -> str | None:
    """The release key an ecosystem's rows belong to, or None when not stored."""
    if ecosystem == "openSUSE:Tumbleweed":
        return TUMBLEWEED_RELEASE
    if match := _SUSE_MODULE.fullmatch(ecosystem):
        module = MODULES.get(match[1])
        if module is None or int(match[2]) < SLES15_FIRST_SP:
            return None
        return f"sles:15.{match[2]}/{module}"
    if match := _SUSE_SERVER.fullmatch(ecosystem):
        major, sp, ltss = match[1], int(match[2]), "/ltss" if match[3] else ""
        if major == "15":  # only the LTSS stream: general support is per module
            return f"sles:15.{sp}{ltss}" if ltss and sp >= SLES15_FIRST_SP else None
        return f"sles:12.5{ltss}" if sp == 5 else None
    if match := _SUSE_SERVER_16.fullmatch(ecosystem):
        return f"sles:{match[1]}"
    if match := _LEAP.fullmatch(ecosystem):
        version = (int(match[1]), int(match[2]))
        return f"opensuse-leap:{version[0]}.{version[1]}" if version >= LEAP_FIRST else None
    return None


def _binaries(entry: dict[str, Any]) -> list[tuple[str, str]]:
    """(binary RPM, its version) of an affected entry's ``ecosystem_specific``."""
    specific = entry.get("ecosystem_specific")
    listed = specific.get("binaries") if isinstance(specific, dict) else None
    out = []
    for item in listed if isinstance(listed, list) else ():
        if not isinstance(item, dict):
            continue
        for name, version in item.items():
            if (
                isinstance(name, str)
                and isinstance(version, str)
                and _RPM_PACKAGE.fullmatch(name)
                and _VERSION.fullmatch(version)
            ):
                out.append((name, version))
    return out


def parse_suse(doc: Any, out: Parsed) -> None:
    if not isinstance(doc, dict) or doc.get("withdrawn"):
        return
    if not str(doc.get("schema_version") or "1.0.0").startswith("1."):
        return
    record_id = doc.get("id")
    if not isinstance(record_id, str) or record_id in out.ids:
        return
    match = _SUSE_ID.fullmatch(record_id)
    if match is None:
        return
    cves = sorted(
        {c for c in _strings(doc, "upstream") + _strings(doc, "related") if _CVE.fullmatch(c)}
    )
    if not cves and match[1] != "SU":
        return  # a recommended, feature or optional update without a CVE
    out.ids.add(record_id)
    out.records += 1
    cve_id = ADVISORY_CVES if cves else ""
    stored = False
    for entry in doc.get("affected") or ():
        package = _package(entry, _RPM_PACKAGE)
        if package is None:
            continue
        release = suse_release(package[0])
        if release is None:
            continue
        for binary, version in _binaries(entry):
            out.add_fix(DistroFix(release, binary, cve_id, record_id, "advisory", version))
            stored = True
    if stored and cves:
        out.advisory_cves[record_id] = cves


# -- archives ----------------------------------------------------------------------


def zip_docs(path: Path) -> Iterator[Any]:
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            name = info.filename
            if "/" in name or not name.endswith(".json") or info.file_size > MAX_RECORD:
                continue
            with archive.open(info) as member:
                data = member.read(MAX_RECORD + 1)
            try:
                yield json.loads(data)
            except (ValueError, RecursionError):
                continue


_TAR_MEMBER = re.compile(r"osv/(?:usn|cve/[0-9]{4})/[A-Z0-9-]{5,40}\.json")


def tarball_docs(path: Path) -> Iterator[Any]:
    """Records of Canonical's tarball: ``osv/usn/*.json`` and ``osv/cve/<year>/*.json``.

    Members are read in memory only, never extracted: a link, a device or an
    odd path is skipped by name and type.
    """
    with tarfile.open(path, mode="r:xz") as archive:
        for member in archive:
            if not member.isfile() or member.size > MAX_RECORD:
                continue
            if not _TAR_MEMBER.fullmatch(member.name):
                continue
            handle = archive.extractfile(member)
            if handle is None:
                continue
            with handle:
                data = handle.read(MAX_RECORD + 1)
            try:
                yield json.loads(data)
            except (ValueError, RecursionError):
                continue


def parse_all(
    docs: Iterable[Any], parser: Callable[[Any, Parsed], None], fmt: PackageFormat
) -> Parsed:
    out = Parsed(fmt)
    for doc in docs:
        parser(doc, out)
    return out


# -- sources -----------------------------------------------------------------------


def _store(db: VulnDb, name: str, prefix: str, parsed: Parsed, cursor: dict[str, str]) -> int:
    releases = sorted({key[0] for key in parsed.fixes} | {key[0] for key in parsed.open_cves})
    if not releases:
        raise SourceError("the export holds no release this adapter reads")
    with db.transaction():
        written = db.replace_distro(prefix, parsed.fixes.values(), parsed.open_cves)
        db.set_sync_state(
            name, cursor=cursor, records=written, detail="releases: " + " ".join(releases)
        )
    return written


def _unchanged(db: VulnDb, name: str, detail: str) -> SyncResult:
    """The server has nothing newer: only the time of the sync moves."""
    state = db.sync_state(name)
    with db.transaction():
        db.set_sync_state(name, cursor=state.cursor, records=state.records, detail=state.detail)
    return SyncResult(name, False, state.records, detail)


class _OsvZipSource:
    name: str
    attribution: str
    ecosystem: str
    prefix: str
    fmt: PackageFormat
    size_hint: str

    def parse(self, doc: Any, out: Parsed) -> None:
        raise NotImplementedError

    def sync(
        self, client: SyncClient, db: VulnDb, cache_dir: Path, progress: Callable[[str], None]
    ) -> SyncResult:
        base = f"{OSV_BASE}{self.ecosystem}/"
        index = client.get(base + "modified_id.csv", max_bytes=MAX_INDEX)
        if index.status != 200:
            raise SourceError(f"index: HTTP {index.status}")
        head = _INDEX_HEAD.match(index.body)
        if head is None:
            raise SourceError("the change index has no timestamp on its first line")
        newest = head[1].decode("ascii")
        unchanged = db.sync_state(self.name).cursor.get("modified") == newest
        if unchanged and db.distro_releases(self.prefix):
            return _unchanged(db, self.name, f"index as of {newest}")
        progress(f"downloading the {self.ecosystem} export ({self.size_hint})")
        download = client.download(base + "all.zip", cache_dir / "all.zip", max_bytes=MAX_ZIP)
        try:
            parsed = parse_all(zip_docs(download.path), self.parse, self.fmt)
        except zipfile.BadZipFile as exc:
            raise SourceError(f"the {self.ecosystem} export is not a valid zip: {exc}") from None
        finally:
            download.path.unlink(missing_ok=True)
        written = _store(db, self.name, self.prefix, parsed, {"modified": newest})
        detail = f"{parsed.records} records, index as of {newest}"
        if parsed.skipped_modules:
            detail += f"; {parsed.skipped_modules} module rows without a named stream skipped"
        return SyncResult(self.name, True, written, detail)


class DebianSource(_OsvZipSource):
    name = "debian"
    ecosystem = "Debian"
    prefix = "debian:"
    fmt: PackageFormat = "dpkg"
    size_hint = "about 90 MB"
    attribution = (
        "Debian security advisories (DSA, DLA, DTSA) and the Debian security tracker "
        "(https://security-tracker.debian.org), via OSV.dev (https://osv.dev), "
        "licensed CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)."
    )

    def parse(self, doc: Any, out: Parsed) -> None:
        parse_debian(doc, out)


class AlpineSource(_OsvZipSource):
    name = "alpine"
    ecosystem = "Alpine"
    prefix = "alpine:"
    fmt: PackageFormat = "apk"
    size_hint = "about 10 MB"
    attribution = (
        "Alpine Linux security database (https://secdb.alpinelinux.org, "
        "https://security.alpinelinux.org), via OSV.dev (https://osv.dev), licensed "
        "CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/)."
    )

    def parse(self, doc: Any, out: Parsed) -> None:
        parse_alpine(doc, out)


class UbuntuSource:
    name = "ubuntu"
    prefix = "ubuntu:"
    attribution = (
        "Ubuntu security notices (USN) and the Ubuntu CVE tracker, from Canonical's "
        "security metadata (https://security-metadata.canonical.com, "
        "https://ubuntu.com/security), licensed CC BY-SA 4.0 "
        "(https://creativecommons.org/licenses/by-sa/4.0/)."
    )

    def sync(
        self, client: SyncClient, db: VulnDb, cache_dir: Path, progress: Callable[[str], None]
    ) -> SyncResult:
        have = db.sync_state(self.name).cursor.get("last_modified", "")
        stored = bool(have and db.distro_releases(self.prefix))
        progress("downloading Canonical's OSV tarball if it has changed (about 76 MB)")
        try:
            download = client.download(
                UBUNTU_URL,
                cache_dir / "osv-all.tar.xz",
                max_bytes=MAX_TARBALL,
                headers={"If-Modified-Since": have} if stored else None,
            )
        except SyncNotModified:
            return _unchanged(db, self.name, f"published {have}")
        modified = str(download.headers.get("last-modified", ""))[:64]
        try:
            progress("reading the tarball (a few minutes)")
            parsed = parse_all(tarball_docs(download.path), parse_ubuntu, "dpkg")
        except (tarfile.TarError, lzma.LZMAError, EOFError) as exc:
            raise SourceError(f"the Ubuntu tarball is not readable: {exc}") from None
        finally:
            download.path.unlink(missing_ok=True)
        cursor = {"last_modified": modified, "sha256": download.sha256}
        written = _store(db, self.name, self.prefix, parsed, cursor)
        return SyncResult(
            self.name, True, written, f"{parsed.records} records, published {modified}"
        )


class RedHatSource(_OsvZipSource):
    name = "redhat"
    ecosystem = "Red Hat"
    prefix = "rhel:"
    fmt: PackageFormat = "rpm"
    size_hint = "about 31 MB"
    attribution = (
        "Red Hat Security Data (https://access.redhat.com/security/data), via OSV.dev "
        "(https://osv.dev), licensed CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)."
    )

    def parse(self, doc: Any, out: Parsed) -> None:
        parse_redhat(doc, out)


class RockySource(_OsvZipSource):
    name = "rocky"
    ecosystem = "Rocky Linux"
    prefix = "rocky:"
    fmt: PackageFormat = "rpm"
    size_hint = "about 7 MB"
    attribution = (
        "Rocky Linux errata (https://errata.rockylinux.org), via OSV.dev (https://osv.dev), "
        "BSD licence."
    )

    def parse(self, doc: Any, out: Parsed) -> None:
        parse_rocky(doc, out)


class SuseSource:
    """SUSE and openSUSE from OSV's two exports, which overlap (4,104 records,
    identical, on 2026-12-08): read together, each record once."""

    name = "suse"
    ecosystems = ("SUSE", "openSUSE")
    prefixes = SUSE_PREFIXES
    size_hint = "about 51 MB and 23 MB"
    attribution = (
        "SUSE and openSUSE security data (https://www.suse.com/support/security/), via "
        "OSV.dev (https://osv.dev), licensed CC BY 4.0 "
        "(https://creativecommons.org/licenses/by/4.0/)."
    )

    def sync(
        self, client: SyncClient, db: VulnDb, cache_dir: Path, progress: Callable[[str], None]
    ) -> SyncResult:
        cursor: dict[str, str] = {}
        for ecosystem in self.ecosystems:
            index = client.get(f"{OSV_BASE}{ecosystem}/modified_id.csv", max_bytes=MAX_INDEX)
            if index.status != 200:
                raise SourceError(f"{ecosystem} index: HTTP {index.status}")
            head = _INDEX_HEAD.match(index.body)
            if head is None:
                raise SourceError(
                    f"the {ecosystem} change index has no timestamp on its first line"
                )
            cursor[ecosystem] = head[1].decode("ascii")
        stored = db.sync_state(self.name).cursor
        if all(stored.get(e) == cursor[e] for e in self.ecosystems) and any(
            db.distro_releases(p) for p in self.prefixes
        ):
            return _unchanged(db, self.name, "indexes as of " + ", ".join(cursor.values()))
        progress(f"downloading the SUSE and openSUSE exports ({self.size_hint})")
        parsed = Parsed("rpm")
        for ecosystem in self.ecosystems:
            download = client.download(
                f"{OSV_BASE}{ecosystem}/all.zip", cache_dir / f"{ecosystem}.zip", max_bytes=MAX_ZIP
            )
            try:
                for doc in zip_docs(download.path):
                    parse_suse(doc, parsed)
            except zipfile.BadZipFile as exc:
                raise SourceError(f"the {ecosystem} export is not a valid zip: {exc}") from None
            finally:
                download.path.unlink(missing_ok=True)
        releases = sorted({key[0] for key in parsed.fixes})
        if not releases:
            raise SourceError("the exports hold no release this adapter reads")
        with db.transaction():
            written = db.replace_distro(
                self.prefixes, parsed.fixes.values(), {}, parsed.advisory_cves, source=self.name
            )
            db.set_sync_state(
                self.name, cursor=cursor, records=written, detail="releases: " + " ".join(releases)
            )
        detail = f"{parsed.records} records, indexes as of " + ", ".join(cursor.values())
        return SyncResult(self.name, True, written, detail)


class AlmaSource(_OsvZipSource):
    name = "almalinux"
    ecosystem = "AlmaLinux"
    prefix = "almalinux:"
    fmt: PackageFormat = "rpm"
    size_hint = "about 8 MB"
    attribution = (
        "AlmaLinux errata (https://errata.almalinux.org), via OSV.dev (https://osv.dev), "
        "MIT licence."
    )

    def parse(self, doc: Any, out: Parsed) -> None:
        parse_alma(doc, out)
