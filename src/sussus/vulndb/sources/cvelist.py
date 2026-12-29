"""CVE List V5: every CVE record with its CNA and ADP containers.

Mirrored from the GitHub release assets of CVEProject/cvelistV5: one baseline
zip, then small cumulative delta zips. Asset names, zip layouts, field paths
and the timing rules around midnight UTC are taken from docs/data-sources.md
("CVE List V5" and its corrections, checked 2026-12-02), not from memory. The
release-list field names (tag_name, assets[].name/size/digest) were read from
the live API the same day; see tests/fixtures/vulndb/cvelist/README.md.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from sussus.discovery.cpe import cpe22_uri_to_23, parse_cpe23
from sussus.matching.versions import compare
from sussus.net.sync_client import SyncClient, SyncHttpError
from sussus.vulndb.db import READER_KEY, READERS, VulnDb
from sussus.vulndb.models import (
    ANY_PLATFORM,
    Affected,
    CveRecord,
    Metric,
    joined_platforms,
    normalize_name,
)
from sussus.vulndb.source import SourceError, SyncResult

# Five releases always include an hourly one with a baseline; one API call per run.
RELEASES_URL = "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=5"
DOWNLOAD_URL = "https://github.com/CVEProject/cvelistV5/releases/download"
MAX_LISTING_BYTES = 8 * 1024 * 1024  # 55 KB to 330 KB seen, depending on release bodies
MAX_BASELINE_BYTES = 4 * 1024**3  # 681 MB on 2026-12-02
MAX_INNER_BYTES = 4 * 1024**3  # the inner cves.zip was 753 MB
MAX_DELTA_BYTES = 64 * 1024 * 1024  # the largest seen (a 2300Z delta) was 7.3 MB
MAX_MEMBER_BYTES = 8 * 1024 * 1024  # one record; the largest sample is 47 KB
MAX_GAP_DAYS = 30  # beyond this a new baseline is cheaper and safer than the deltas
BATCH = 2000
PROGRESS_EVERY = 10_000
MAX_REFERENCES = 40
MAX_VERSIONS = 2000  # per affected entry
MAX_CHANGES = 64  # per versions[] item; real items have a handful
MAX_CPES = 64  # per affected entry
MAX_AFFECTED = 5000  # rows per record: entries x CPE products x versions multiply

_DAY = r"([0-9]{4}-[0-9]{2}-[0-9]{2})"
_TAG = re.compile(rf"cve_{_DAY}_([0-9]{{4}}Z|at_end_of_day)")
# The real asset is named ".zip.zip"; the upstream README says ".zip".
_BASELINE = re.compile(rf"{_DAY}_all_CVEs_at_midnight\.zip(\.zip)?")
_HOURLY = re.compile(rf"{_DAY}_delta_CVEs_at_[0-9]{{4}}Z\.zip")
_DIGEST = re.compile(r"sha256:([0-9a-f]{64})")
_CVE = r"(CVE-[0-9]{4}-[0-9]{4,19})"
_CVE_ID = re.compile(_CVE)
_BASELINE_MEMBER = re.compile(rf"cves/[0-9]{{4}}/[0-9]{{1,16}}xxx/{_CVE}\.json")
_DELTA_MEMBER = re.compile(rf"deltaCves/{_CVE}\.json")
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})?"
)
_CWE = re.compile(r"CWE-[1-9][0-9]{0,9}(?![0-9])")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{1,64}")
_CVSS_KEYS = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")
_CVSS_VERSIONS = frozenset({"4.0", "3.1", "3.0", "2.0"})
_SEVERITIES = frozenset({"none", "low", "medium", "high", "critical"})
_STATUSES = frozenset({"affected", "unaffected", "unknown"})
_PLACEHOLDERS = frozenset({"", "n/a", "unknown", "unspecified", "-"})
# A range whose "version" is one of these states no start. "0" does: the record format uses
# it for "from the first version on", while Oracle writes "* up to 8.4.3" and means the 8.4 line.
_NO_LOWER_BOUND = frozenset({"", "*", "unspecified", "n/a"})
# A "version" that is one of these, without bounds, names every version.
_EVERY_VERSION_TEXT = frozenset({"*", "all", "all versions"})
# The whole of a ``platforms`` item that names every system, after normalize_name().
_EVERY_PLATFORM = frozenset({"all", "any", "all_platforms"})
_Range = tuple[str, str, str, str, str, str]
_EVERY_VERSION: _Range = ("", "", "", "", "", "affected")


# -- one record ---------------------------------------------------------------


def _text(value: object, limit: int = 512) -> str:
    """``value`` if it is a string, cut to ``limit``; "" otherwise.

    A JSON escape can produce a lone surrogate, which SQLite refuses; one such
    string must not stop a whole sync, so it is replaced here.
    """
    if not isinstance(value, str):
        return ""
    return value[:limit].encode("utf-8", "replace").decode("utf-8")


def _dicts(value: object) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _timestamp(value: object) -> str:
    text = _text(value, 40)
    return text if _TIMESTAMP.fullmatch(text) else ""


def _english(items: object) -> str:
    for item in _dicts(items):
        if _text(item.get("lang"), 16).lower().startswith("en"):
            return _text(item.get("value"), 16_000)
    return ""


def _short_name(container: dict[str, Any], fallback: str) -> str:
    provider = container.get("providerMetadata")
    name = _text(provider.get("shortName"), 64) if isinstance(provider, dict) else ""
    return name.strip() or fallback.strip() or "unknown"


def _metrics(source: str, container: dict[str, Any]) -> Iterator[Metric]:
    for item in _dicts(container.get("metrics")):
        # The schema allows several scoring keys in one item. "other" (SSVC,
        # the KEV marker, vendor ratings) is not a score and is not read here.
        for key in _CVSS_KEYS:
            cvss = item.get(key)
            if not isinstance(cvss, dict):
                continue
            version, vector = _text(cvss.get("version"), 8), _text(cvss.get("vectorString"), 256)
            score = cvss.get("baseScore")
            if version not in _CVSS_VERSIONS or not vector:
                continue
            if isinstance(score, bool) or not isinstance(score, int | float):
                continue
            if not 0 <= score <= 10:  # also false for NaN
                continue
            # cvssV2_0 has no baseSeverity in its schema: "" and never a guess.
            severity = _text(cvss.get("baseSeverity"), 16).lower()
            yield Metric(
                source, version, vector, float(score), severity if severity in _SEVERITIES else ""
            )


def _products(
    entry: dict[str, Any], vendor: str, product: str, per_version: bool
) -> list[tuple[str, str, str]]:
    """(vendor, product, CPE) rows for one affected entry: from its CPEs, else from its text.

    Several CPEs of one product are one row when the entry states versions
    itself (the matcher then ignores the CPE's version). With ``per_version``
    the CPE is the only version statement, so each version keeps its row.
    """
    found: dict[tuple[str, ...], tuple[str, str, str]] = {}
    cpes = entry.get("cpes")
    for raw in (cpes if isinstance(cpes, list) else [])[:MAX_CPES]:
        if not isinstance(raw, str):
            continue
        try:
            cpe = parse_cpe23(raw if raw.startswith("cpe:2.3:") else cpe22_uri_to_23(raw) or "")
        except ValueError:
            continue
        cpe_vendor, cpe_product = cpe.vendor.lower(), cpe.product.lower()
        if cpe_product not in ("*", "-"):
            cpe_vendor = "" if cpe_vendor in ("*", "-") else cpe_vendor
            key = (cpe_vendor, cpe_product, *((cpe.version, cpe.update) if per_version else ()))
            found.setdefault(key, (cpe_vendor, cpe_product, cpe.format()))
    if not found and product.strip().lower() not in _PLACEHOLDERS:
        name = normalize_name(product)
        if name:
            is_placeholder = vendor.strip().lower() in _PLACEHOLDERS
            return [("" if is_placeholder else normalize_name(vendor), name, "")]
    return list(found.values())


def _first_change(item: dict[str, Any], status: str) -> str | None:
    """Where an open-ended range stops having ``status``: "" for nowhere, None for unknown.

    changes[] lists the versions at which the status changes inside the range.
    Read in version order the status holds up to the lowest change point; the
    later ones (fixes on newer release branches) need branch knowledge we do
    not have, so versions after the first fix are not reported.
    """
    points = [
        _text(change.get("at"), 256).strip()
        for change in _dicts(item.get("changes"))[:MAX_CHANGES]
        if change.get("status") != status
    ]
    lowest = points[0] if points else ""
    for point in points[1:]:
        order = compare(point, lowest)
        if order is None:
            return None  # commit ids, vendor-specific schemes: no order, so no bound
        if order < 0:
            lowest = point
    return None if points and not lowest else lowest


def _platforms(entry: dict[str, Any]) -> str:
    """The entry's ``platforms``: free text ("Windows", "x64-based Systems", "MX Series")."""
    items = entry.get("platforms")
    names = []
    for item in items if isinstance(items, list) else []:
        text = _text(item, 256).strip()
        if text.lower() not in _PLACEHOLDERS:
            name = normalize_name(text)
            names.append(ANY_PLATFORM if name in _EVERY_PLATFORM else name)
    return joined_platforms(names)


def _ranges(entry: dict[str, Any], own_versions: bool) -> list[_Range]:
    """(version, start_incl, end_incl, end_excl, version_type, status) per versions[] item.

    ``own_versions``: versions[] counts the product's own releases, not those
    of a package inside a platform named by a CPE.
    """
    rows: list[_Range] = []
    items = _dicts(entry.get("versions"))[:MAX_VERSIONS]
    for item in items:
        version = _text(item.get("version"), 256).strip()
        below = _text(item.get("lessThan"), 256).strip()
        up_to = _text(item.get("lessThanOrEqual"), 256).strip()
        status = _text(item.get("status"), 16)
        status = status if status in _STATUSES else "unknown"
        version_type = _text(item.get("versionType"), 64)
        if below or up_to:
            start = "" if version.lower() in _NO_LOWER_BOUND else version
            # An upper bound of "*" means "no upper bound", which is "" in our rows.
            end_incl, end_excl = ("" if bound == "*" else bound for bound in (up_to, below))
            if not end_incl and not end_excl:
                # An open-ended range is closed only by changes[] ("17.0 and
                # later, fixed at 27.3.4.20"); without them every fixed and
                # future release would count as affected. A range with a real
                # upper bound is trusted as written and its changes ignored.
                stop = _first_change(item, status)
                if stop is None:
                    status = "unknown"  # never "affected" without a bound we can place
                else:
                    end_excl = stop
            if start == "0" and not end_incl and not end_excl:
                start = ""  # "0 to *" names no version, like "all versions"
            rows.append(("", start, end_incl, end_excl, version_type, status))
        elif status == "affected" and version.lower() in _EVERY_VERSION_TEXT:
            rows.append(_EVERY_VERSION)  # as an exact version this text would match nothing
        elif version:
            rows.append((version, "", "", "", version_type, status))
    # The default covers every version that versions[] does not mention, which
    # matters when versions[] lists the fixed releases (Movable Type, the Linux
    # kernel). It is not added when versions[] lists only affected ones ("before
    # 4.6.3" with a default of affected: the range is what was meant), nor
    # under a platform CPE (Red Hat), where versions[] are package versions
    # and an every-version row would flag the whole platform.
    lists_unaffected = own_versions and any(row[5] == "unaffected" for row in rows)
    if entry.get("defaultStatus") == "affected" and (lists_unaffected or not items):
        rows.append(_EVERY_VERSION)
    return list(dict.fromkeys(rows))


def _affected(source: str, container: dict[str, Any]) -> Iterator[Affected]:
    for entry in _dicts(container.get("affected")):
        vendor = _text(entry.get("vendor"), 256)
        # Some entries name a package instead of a product (OpenSSH in CVE-2024-6387).
        product = _text(entry.get("product"), 256) or _text(entry.get("packageName"), 256)
        raw_product = " ".join(part for part in (vendor.strip(), product.strip()) if part)
        ranges = _ranges(entry, own_versions=not entry.get("cpes"))
        products = _products(entry, vendor, product, per_version=ranges == [_EVERY_VERSION])
        platforms = _platforms(entry)
        for cpe_vendor, cpe_product, cpe in products:
            for version, start, end_incl, end_excl, version_type, status in ranges:
                yield Affected(
                    source=source,
                    vendor=cpe_vendor,
                    product=cpe_product,
                    cpe=cpe,
                    version=version,
                    start_incl=start,
                    end_incl=end_incl,
                    end_excl=end_excl,
                    version_type=version_type,
                    status=status,
                    raw_product=raw_product,
                    platforms=platforms,
                )


def parse_record(doc: dict[str, Any]) -> CveRecord | None:
    """One CVE JSON 5.x document as a CveRecord; None when it is not a usable record."""
    if not isinstance(doc, dict):
        return None
    meta, containers = doc.get("cveMetadata"), doc.get("containers")
    if not isinstance(meta, dict) or not isinstance(containers, dict):
        return None
    cve_id, state, cna = meta.get("cveId"), meta.get("state"), containers.get("cna")
    if not isinstance(cve_id, str) or not _CVE_ID.fullmatch(cve_id) or not isinstance(cna, dict):
        return None
    published, modified = _timestamp(meta.get("datePublished")), _timestamp(meta.get("dateUpdated"))
    assigner = _text(meta.get("assignerShortName"), 64).strip()
    if state == "REJECTED":
        # Kept so that a finding can say "rejected"; a rejected record has no other content.
        reason = _english(cna.get("rejectedReasons"))
        return CveRecord(cve_id, "REJECTED", published, modified, "", reason, assigner)
    if state != "PUBLISHED":
        return None

    named = [(f"cna:{_short_name(cna, assigner)}", cna)]
    for adp in _dicts(containers.get("adp")):
        named.append((f"adp:{_short_name(adp, _text(adp.get('title'), 64))}", adp))
    metrics: list[Metric] = []
    cwes: dict[tuple[str, str], None] = {}
    references: dict[str, str] = {}  # url -> first source; the CVE container repeats the CNA's
    affected: dict[Affected, None] = {}  # as a set that keeps order: entries are often repeated
    for source, container in named:
        metrics.extend(_metrics(source, container))
        for problem in _dicts(container.get("problemTypes")):
            for item in _dicts(problem.get("descriptions")):
                found = _CWE.fullmatch(_text(item.get("cweId"), 32)) or _CWE.search(
                    _text(item.get("description"), 2000)
                )
                if found:
                    cwes[source, found[0]] = None
        for reference in _dicts(container.get("references")):
            url = _text(reference.get("url"), 2049)
            if (
                len(references) < MAX_REFERENCES
                and len(url) <= 2048
                and url.startswith(("http://", "https://"))
                and not any(char <= " " for char in url)
            ):
                references.setdefault(url, source)
        for row in _affected(source, container):
            if len(affected) >= MAX_AFFECTED:
                break
            affected[row] = None
    tags = cna.get("tags")
    # An ADP container has a day of its own, and the one of the record need not follow it.
    providers = [container.get("providerMetadata") for _, container in named]
    days = [_timestamp(p.get("dateUpdated")) for p in providers if isinstance(p, dict)]
    return CveRecord(
        cve_id=cve_id,
        published=published,
        modified=max([modified, *days]),
        title=_text(cna.get("title")),
        description=_english(cna.get("descriptions")),
        assigner=assigner,
        tags=tuple(
            dict.fromkeys(
                tag
                for tag in (tags if isinstance(tags, list) else [])[:16]
                if isinstance(tag, str) and _TOKEN.fullmatch(tag)
            )
        ),
        metrics=tuple(metrics),
        cwes=tuple(cwes),
        references=tuple((source, url) for url, source in references.items()),
        affected=tuple(affected),
    )


# -- sync ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Asset:
    tag: str
    name: str
    size: int = -1  # -1 and "": not known (a constructed URL, or an old release)
    sha256: str = ""

    @property
    def url(self) -> str:
        return f"{DOWNLOAD_URL}/{self.tag}/{self.name}"


class _MissingDay(Exception):
    """The end-of-day delta of a day before yesterday is not there."""


def _verify(asset: _Asset, size: int, sha256: str) -> None:
    if asset.size >= 0 and size != asset.size:
        raise SourceError(f"{asset.name}: {size} bytes, the release says {asset.size}")
    if asset.sha256 and sha256 != asset.sha256:
        raise SourceError(f"{asset.name}: sha256 does not match the release's digest")


def _listing(client: SyncClient) -> tuple[dict[str, _Asset], dict[str, _Asset]]:
    """Baselines and the newest hourly delta in the newest releases, by the date in the name."""
    try:
        response = client.get(RELEASES_URL, max_bytes=MAX_LISTING_BYTES)
    except SyncHttpError as exc:
        raise SourceError(str(exc)) from exc
    if response.status != 200:
        # 403 or 429 is the unauthenticated API limit (60 per hour and address).
        raise SourceError(f"HTTP {response.status} from api.github.com for the release list")
    try:
        releases = json.loads(response.body)
    except (ValueError, RecursionError) as exc:
        raise SourceError("the release list is not valid JSON") from exc
    baselines: dict[str, _Asset] = {}
    hourly: dict[str, _Asset] = {}
    for release in _dicts(releases):
        tag = release.get("tag_name")
        if not isinstance(tag, str) or not _TAG.fullmatch(tag):
            continue
        for item in _dicts(release.get("assets")):
            name, size = _text(item.get("name")), item.get("size")
            digest = _DIGEST.fullmatch(_text(item.get("digest")))  # null on old releases
            asset = _Asset(
                tag, name, size if type(size) is int else -1, digest[1] if digest else ""
            )
            # Keyed by the date in the file name: the 0000Z release of a day
            # still carries the baseline of the day before.
            if match := _BASELINE.fullmatch(name):
                baselines.setdefault(match[1], asset)
            elif (match := _HOURLY.fullmatch(name)) and (
                match[1] not in hourly or name > hourly[match[1]].name
            ):
                hourly[match[1]] = asset
    return baselines, hourly


def _fetch_delta(client: SyncClient, asset: _Asset) -> bytes | None:
    """The delta zip, or None when it is not published (404)."""
    try:
        response = client.get(asset.url, max_bytes=MAX_DELTA_BYTES)
    except SyncHttpError as exc:
        raise SourceError(str(exc)) from exc
    if response.status == 404:
        return None
    if response.status != 200:
        raise SourceError(f"HTTP {response.status} for {asset.name}")
    _verify(asset, len(response.body), hashlib.sha256(response.body).hexdigest())
    return response.body


def _records(archive: zipfile.ZipFile, member: re.Pattern[str]) -> Iterator[CveRecord | None]:
    """Each record in the archive; None for a member that cannot be used.

    Member names are only matched, never used as paths, and nothing is
    extracted to disk. The declared size of a member is the archive's own
    claim and zipfile would inflate all of it, so the read itself is bounded.
    """
    for info in archive.infolist():
        match = member.fullmatch(info.filename)
        if match is None:
            continue  # directories, and whatever else may be in there
        record = None
        if info.file_size <= MAX_MEMBER_BYTES:
            try:
                with archive.open(info) as stream:
                    data = stream.read(MAX_MEMBER_BYTES + 1)
                if len(data) <= MAX_MEMBER_BYTES:
                    record = parse_record(json.loads(data))
            except (ValueError, RuntimeError, zipfile.BadZipFile, zlib.error, EOFError):
                # Bad JSON or encoding, nesting too deep, a failed CRC, an
                # unsupported or encrypted member: skipped and counted.
                record = None
        yield record if record is not None and record.cve_id == match[1] else None


def _store(
    db: VulnDb, records: Iterable[CveRecord | None], progress: Callable[[str], None], label: str
) -> tuple[int, int]:
    written = skipped = 0
    batch: list[CveRecord] = []
    for record in records:
        if record is None:
            skipped += 1
            continue
        batch.append(record)
        if len(batch) == BATCH:
            written += db.upsert_cves("cvelist", batch)
            batch.clear()
            if written % PROGRESS_EVERY == 0:
                progress(f"{label}: {written} records")
    written += db.upsert_cves("cvelist", batch)
    return written, skipped


def _load_baseline(
    client: SyncClient, db: VulnDb, cache_dir: Path, asset: _Asset, progress: Callable[[str], None]
) -> tuple[int, int]:
    for old in cache_dir.glob("*_all_CVEs_at_midnight.zip*"):
        if old.name not in (asset.name, asset.name + ".part"):
            old.unlink()  # a partial download of an earlier day can never be continued
    outer = cache_dir / asset.name  # the name matched _BASELINE: no separators
    inner = cache_dir / "cves.zip.tmp"  # fixed name, not the member's
    try:
        download = client.download(asset.url, outer, max_bytes=MAX_BASELINE_BYTES)
        _verify(asset, download.size, download.sha256)
        progress("unpacking the baseline")
        with zipfile.ZipFile(outer) as archive:
            members = archive.infolist()
            if len(members) != 1 or members[0].file_size > MAX_INNER_BYTES:
                raise SourceError("the baseline is not a zip with one member of a sane size")
            # The outer member has a data descriptor, so it cannot be read
            # while downloading; it is inflated to disk, never into memory.
            with archive.open(members[0]) as source, inner.open("wb") as target:
                shutil.copyfileobj(source, target, 1024 * 1024)
        with zipfile.ZipFile(inner) as archive:
            return _store(db, _records(archive, _BASELINE_MEMBER), progress, "baseline")
    except SyncHttpError as exc:
        raise SourceError(str(exc)) from exc
    except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError) as exc:
        raise SourceError("the baseline is not the documented zip inside a zip") from exc
    finally:
        # A failed download leaves only the ".part" file, which the next run continues.
        outer.unlink(missing_ok=True)
        inner.unlink(missing_ok=True)


class CveListSource:
    name = "cvelist"
    # The CVE Program Terms of Use (https://www.cve.org/Legal/TermsOfUse, read
    # 2026-12-02) allow copies on the condition that the copyright designation
    # and the licence are reproduced in them, so both are quoted in full.
    attribution = (
        "CVE records: CVE List V5 (https://github.com/CVEProject/cvelistV5), used under the "
        "CVE Program Terms of Use (https://www.cve.org/Legal/TermsOfUse) and provided as is. "
        "Copyright © 1999-2026, The MITRE Corporation. CVE Usage: MITRE hereby grants you a "
        "perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright "
        "license to reproduce, prepare derivative works of, publicly display, publicly "
        "perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). "
        "Any copy you make for such purposes is authorized provided that you reproduce "
        "MITRE's copyright designation and this license in any such copy. Values from "
        "adp:CISA-ADP are CISA Vulnrichment data (CC0 1.0)."
    )

    def __init__(self, now: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self._now = now  # release names follow the UTC date; tests set the clock

    def sync(
        self,
        client: SyncClient,
        db: VulnDb,
        cache_dir: Path,
        progress: Callable[[str], None],
    ) -> SyncResult:
        today = self._now().astimezone(UTC).date()
        cursor = db.sync_state(self.name).cursor
        if self.name in db.outdated_sources():
            progress(
                "the stored records were read by another version of Sussus:"
                " all of them are read again from a new baseline"
            )
            cursor = {}
        try:
            start = date.fromisoformat(cursor.get("date", ""))
        except ValueError:
            start = None
        if start is not None and start > today:
            raise SourceError(f"the stored cursor ({start}) is in the future; check the clock")
        fresh = start is None or (today - start).days > MAX_GAP_DAYS
        listing = _listing(client)
        if not fresh:
            try:
                return self._run(client, db, cache_dir, progress, today, listing, start, cursor)
            except _MissingDay as exc:
                progress(f"no end-of-day delta for {exc}: loading a new baseline instead")
        try:
            return self._run(client, db, cache_dir, progress, today, listing, None, {})
        except _MissingDay as exc:
            raise SourceError(f"no end-of-day delta for {exc}, and no newer baseline") from exc

    def _run(
        self,
        client: SyncClient,
        db: VulnDb,
        cache_dir: Path,
        progress: Callable[[str], None],
        today: date,
        listing: tuple[dict[str, _Asset], dict[str, _Asset]],
        start: date | None,
        cursor: dict[str, str],
    ) -> SyncResult:
        """One attempt in one transaction; ``start`` None means "load a baseline first"."""
        baselines, hourly = listing
        tag = cursor.get("tag", "")
        written = skipped = 0
        changed = start is None
        with db.transaction():
            if start is None:
                # Just after midnight UTC the newest pair is yesterday's: that is fine.
                paired = sorted(set(baselines) & set(hourly))
                if not paired:
                    raise SourceError(
                        "no baseline with a delta of the same date in the newest releases; "
                        "try again later"
                    )
                start, asset = date.fromisoformat(paired[-1]), baselines[paired[-1]]
                progress(f"downloading {asset.name} ({asset.size} bytes)")
                written, skipped = _load_baseline(client, db, cache_dir, asset, progress)
                if not written:
                    raise SourceError("the baseline holds no usable CVE record")
            day = start
            while True:
                # A finished day has an end-of-day delta at a fixed URL. It is
                # published about 00:40Z, so yesterday's may not be there yet:
                # then, as for today, the newest hourly delta is applied and the
                # cursor stays on that day. Deltas are cumulative per day and
                # hold complete records, so applying one again is harmless.
                delta: _Asset | None = None
                body = None
                if day < today:
                    delta = _Asset(
                        f"cve_{day}_at_end_of_day", f"{day}_delta_CVEs_at_end_of_day.zip"
                    )
                    body = _fetch_delta(client, delta)
                    if body is None and (today - day).days > 1:
                        raise _MissingDay(day)
                finished = body is not None
                if not finished:
                    delta = hourly.get(day.isoformat())
                    if delta is not None and delta.tag != tag:
                        body = _fetch_delta(client, delta)
                if delta is not None and body is not None:
                    try:
                        with zipfile.ZipFile(io.BytesIO(body)) as archive:
                            counts = _store(
                                db, _records(archive, _DELTA_MEMBER), progress, delta.name
                            )
                    except zipfile.BadZipFile as exc:
                        raise SourceError(f"{delta.name} is not a zip file") from exc
                    progress(f"{delta.name}: {counts[0]} records")
                    written, skipped = written + counts[0], skipped + counts[1]
                    tag, changed = delta.tag, True
                if not finished:
                    break
                day += timedelta(days=1)
            detail = f"CVE List as of {tag or day}; {written} written, {skipped} skipped"
            db.set_sync_state(
                self.name,
                cursor={"date": day.isoformat(), "tag": tag, READER_KEY: READERS[self.name]},
                records=db.counts()["cve"],
                detail=detail,
            )
        return SyncResult(self.name, changed, written, detail)
