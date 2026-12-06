"""Distribution advisories for authenticated SSH scanning: Debian, Ubuntu, Alpine.

Layout, fields and rules are from docs/data-sources.md, "OSV (distribution
advisories)" (checked 2026-12-06), not from memory:

* Debian and Alpine: OSV's per-ecosystem export
  (``osv-vulnerabilities/<Ecosystem>/all.zip``) with its newest-first
  ``modified_id.csv``, read first so an unchanged export is not downloaded.
* Ubuntu: Canonical's own ``osv-all.tar.xz`` (70 MB instead of OSV's 932 MB
  zip; the same records, up to about two days older). Its ``upstream`` holds
  only ``UBUNTU-CVE-x``, so the CVE id is derived from it. Livepatch (LSN)
  records are skipped: they name kernel modules, not packages.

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
from sussus.net.sync_client import SyncClient
from sussus.vulndb.db import VulnDb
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

    def add_fix(self, fix: DistroFix) -> None:
        key = (fix.release, fix.package, fix.cve_id, fix.advisory)
        old = self.fixes.get(key)
        if old is not None:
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


def _package(entry: Any) -> tuple[str, str] | None:
    """(ecosystem, package name) of an affected entry, or None."""
    if not isinstance(entry, dict) or not isinstance(entry.get("package"), dict):
        return None
    ecosystem, name = entry["package"].get("ecosystem"), entry["package"].get("name")
    if not isinstance(ecosystem, str) or not isinstance(name, str):
        return None
    if not _PACKAGE.fullmatch(name):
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
            return SyncResult(self.name, False, 0, f"index as of {newest}")
        progress(f"downloading the {self.ecosystem} export ({self.size_hint})")
        download = client.download(base + "all.zip", cache_dir / "all.zip", max_bytes=MAX_ZIP)
        try:
            parsed = parse_all(zip_docs(download.path), self.parse, self.fmt)
        except zipfile.BadZipFile as exc:
            raise SourceError(f"the {self.ecosystem} export is not a valid zip: {exc}") from None
        finally:
            download.path.unlink(missing_ok=True)
        written = _store(db, self.name, self.prefix, parsed, {"modified": newest})
        return SyncResult(
            self.name, True, written, f"{parsed.records} records, index as of {newest}"
        )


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
        progress("downloading Canonical's OSV tarball (about 70 MB)")
        download = client.download(UBUNTU_URL, cache_dir / "osv-all.tar.xz", max_bytes=MAX_TARBALL)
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
