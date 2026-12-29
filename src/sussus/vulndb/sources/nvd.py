"""NVD: CPE applicability statements and NVD's own scores, from the JSON 2.0 feeds.

URLs, field names, the .meta layout and the feed windows are taken from
docs/data-sources.md ("NVD CVE API 2.0" with its corrections, checked
2026-12-02) and from the official schema
(https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema), not from
memory.

Only the bulk feeds are used. The API is not paged for sync: its result set
shifts while paging, so records can be skipped. The feed envelope "timestamp"
is US Eastern local time and is not read at all; the only clock used is the
.meta "lastModifiedDate", which carries an explicit offset.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import time
import zlib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TextIO

from sussus.discovery.cpe import ANY, NA, parse_cpe23
from sussus.net.sync_client import SyncClient, SyncHttpError
from sussus.vulndb.db import READER_KEY, READERS, VulnDb
from sussus.vulndb.models import MAX_PLATFORMS, Affected, CveRecord, Metric, joined_platforms
from sussus.vulndb.source import SourceError, SyncResult

FEED_BASE = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-"
FIRST_YEAR = 2002
# The "modified" feed holds the records changed in the previous eight days.
# One day of margin: it is rebuilt only about every two hours.
MODIFIED_COVERS = timedelta(days=7)
# The largest feed on 2026-12-02 was 51 MB compressed and 608 MB uncompressed.
MAX_GZ_BYTES = 512 * 1024 * 1024
MAX_JSON_BYTES = 4 * 1024 * 1024 * 1024
MAX_ITEM_CHARS = 64 * 1024 * 1024  # one record; real ones are below 2 MB
MAX_REFERENCES = 40
# No interval is documented for the feed files (only "under 200 requests a
# day"); one second between requests keeps a first sync of ~52 requests gentle.
REQUEST_PAUSE = 1.0

_NVD = "nvd@nist.gov"  # "source" of NVD's own metrics and weaknesses in every sample
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?")
_CWE = re.compile(r"CWE-[0-9]{1,7}")
_URL = re.compile(r"https?://[\x21-\x7e]{1,2040}")
_WORD = re.compile(r"[A-Za-z0-9 _-]{1,40}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_QUOTED = re.compile(r"\\(.)")
# Free text that reaches the database is printable ASCII only: a lone surrogate
# is valid JSON but cannot be stored, and would fail the whole transaction.
_VECTOR = re.compile(r"[\x21-\x7e]{1,400}")
_BOUND = re.compile(r"[\x21-\x7e]{1,128}")
_ARRAY_START = re.compile(r'"vulnerabilities"\s*:\s*\[')
_CVSS_VERSIONS = frozenset({"2.0", "3.0", "3.1", "4.0"})
_RANGE_KEYS = (
    "versionStartIncluding",
    "versionStartExcluding",
    "versionEndIncluding",
    "versionEndExcluding",
)


def _dicts(value: object) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _timestamp(value: object) -> str:
    # Record timestamps have no zone suffix and are documented as UTC; the "Z"
    # makes that explicit next to CVE List timestamps.
    return f"{value}Z" if isinstance(value, str) and _TIMESTAMP.fullmatch(value) else ""


def _metrics(cve: dict[str, Any]) -> tuple[Metric, ...]:
    # Only NVD's own analysis. Scores that NVD copied from a CNA or ADP are
    # skipped: the CVE List adapter stores those under their real source.
    # Keyed on "source" alone: "Primary" also marks CNA scores, and NVD's own
    # score is occasionally "Secondary". Primary wins if a version has both.
    block = cve.get("metrics")
    found: dict[str, Metric] = {}
    for items in block.values() if isinstance(block, dict) else ():
        for item in _dicts(items):
            data = item.get("cvssData")  # absent on non-CVSS entries such as ssvcV203
            if item.get("source") != _NVD or not isinstance(data, dict):
                continue
            version, vector, score = (
                data.get("version"),
                data.get("vectorString"),
                data.get("baseScore"),
            )
            if (
                not isinstance(version, str)
                or version not in _CVSS_VERSIONS
                or not isinstance(vector, str)
                or not _VECTOR.fullmatch(vector)
                or isinstance(score, bool)
                or not isinstance(score, int | float)
                or not 0.0 <= score <= 10.0
            ):
                continue
            # CVSS 2 has baseSeverity beside cvssData, later versions inside it.
            severity = data.get("baseSeverity", item.get("baseSeverity"))
            if version not in found or item.get("type") == "Primary":
                found[version] = Metric(
                    source="nvd",
                    cvss_version=version,
                    vector=vector,
                    base_score=float(score),
                    severity=severity.lower()
                    if isinstance(severity, str) and _WORD.fullmatch(severity)
                    else "",
                )
    return tuple(found.values())


def _affected_row(match: dict[str, Any], conditional: bool, platforms: str) -> Affected | None:
    criteria = match.get("criteria")
    try:
        cpe = parse_cpe23(criteria) if isinstance(criteria, str) else None
    except ValueError:
        cpe = None
    if cpe is None or cpe.product in (ANY, NA):
        return None
    bounds: list[str] = []
    for key in _RANGE_KEYS:
        bound = match.get(key, "")
        if key in match and not (isinstance(bound, str) and _BOUND.fullmatch(bound)):
            # A limit that cannot be read must not turn the row into "all versions".
            return None
        bounds.append(bound)
    start_incl, start_excl, end_incl, end_excl = bounds
    if any(bounds):
        # The matcher reads a version inside the CPE before any bounds, so a
        # ranged row is stored with the version as a wildcard.
        cpe = replace(cpe, version=ANY)
    exact = "" if cpe.version in (ANY, NA) else _QUOTED.sub(r"\1", cpe.version)
    return Affected(
        source="nvd",
        vendor=cpe.vendor.lower(),
        product=cpe.product.lower(),
        cpe=cpe.format(),  # keeps update, edition, target_sw ... for the matcher
        version=exact,
        start_incl=start_incl,
        start_excl=start_excl,
        end_incl=end_incl,
        end_excl=end_excl,
        conditional=conditional,
        platforms=platforms,
    )


def _givers(groups: Iterable[Iterable[str]]) -> dict[str, set[int]]:
    """Each name, and the numbers of the groups that have it."""
    out: dict[str, set[int]] = {}
    for number, names in enumerate(groups):
        for name in names:
            if name:
                out.setdefault(name, set()).add(number)
    return out


def _from_others(givers: dict[str, set[int]], number: int) -> list[str]:
    """The names that another group than ``number`` has. No more than it takes to say that
    there are too many: a record can hold thousands, and this is asked for each of them."""
    out: list[str] = []
    for name, groups in givers.items():
        if groups != {number}:
            out.append(name)
        if len(out) > MAX_PLATFORMS:
            break
    return out


def _system(match: dict[str, Any]) -> str:
    """ "vendor:product" of the operating system an entry names, "" when it names none."""
    criteria = match.get("criteria")
    if not isinstance(criteria, str) or not criteria.startswith("cpe:2.3:o:"):
        return ""
    try:
        cpe = parse_cpe23(criteria)
    except ValueError:
        return ""
    if ANY in (cpe.vendor, cpe.product) or NA in (cpe.vendor, cpe.product):
        return ""
    return f"{cpe.vendor}:{cpe.product}".lower()


def _systems(node: dict[str, Any]) -> list[str]:
    """The operating systems that one side of an AND configuration asks for.

    Empty when the side can also be something else ("Docker or Linux" in
    CVE-2026-102490): the program then need not run on any of the systems.
    """
    if node.get("negate") is True:
        return []
    names = [_system(match) for match in _dicts(node.get("cpeMatch"))]
    if node.get("operator") != "AND" and "" in names:
        return []
    return names


def _affected(cve: dict[str, Any]) -> tuple[Affected, ...]:
    """One row per cpeMatch entry with vulnerable true.

    NVD documents no evaluation algorithm; the schema only gives the shape:
    configuration {operator?, negate?, nodes[]}, node {operator, negate?,
    cpeMatch[]}. What is done here is our reading of it:

    - conditional: the entry must hold together with something else, i.e. the
      configuration joins more than one node with AND (in every sample:
      firmware "running on" hardware), or a node joins more than one entry
      with AND. A lone node or a lone entry has nothing to be combined with.
    - vulnerable false marks the "running on / with" side and is not a
      statement that the product is affected, so it gives no row.
    - platforms: the operating systems among what the entry must hold together
      with, vulnerable or not.
    - negate true inverts a node or configuration ("not on ..."), which a row
      cannot express; emitting it would turn an exclusion into a match.
    """
    rows: dict[Affected, None] = {}  # the same criterion can recur across configurations
    for config in _dicts(cve.get("configurations")):
        nodes = _dicts(config.get("nodes"))
        if config.get("negate") is True:
            continue
        config_and = config.get("operator") == "AND" and len(nodes) > 1
        sides = _givers(_systems(node) for node in nodes if config_and)
        for number, node in enumerate(nodes):
            if node.get("negate") is True:
                continue
            matches = _dicts(node.get("cpeMatch"))
            node_and = node.get("operator") == "AND" and len(matches) > 1
            beside = _from_others(sides, number)
            systems = _givers([_system(match)] for match in matches if node_and)
            for position, match in enumerate(matches):
                if match.get("vulnerable") is not True:
                    continue
                platforms = joined_platforms(beside + _from_others(systems, position))
                row = _affected_row(match, config_and or node_and, platforms)
                if row is not None:
                    rows[row] = None
    return tuple(rows)


def parse_cve(item: dict[str, Any]) -> CveRecord | None:
    """One element of "vulnerabilities" (feed or API) as NVD's view of a CVE.

    None when the element has no usable CVE id. The CNA "affected" block that
    NVD relays is not read: the CVE List adapter owns it.
    """
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        return None
    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not _CVE_ID.fullmatch(cve_id):
        return None
    status = cve.get("vulnStatus")
    # Not an enum in the schema: an unknown value is stored, not refused.
    status = status if isinstance(status, str) and _WORD.fullmatch(status) else ""
    published, modified = _timestamp(cve.get("published")), _timestamp(cve.get("lastModified"))
    if status == "Rejected":
        # A tombstone, so that an earlier finding can still be explained.
        return CveRecord(
            cve_id, state="REJECTED", published=published, modified=modified, nvd_status=status
        )
    description = next(
        (
            d["value"][:10_000].encode("utf-8", "replace").decode()  # no lone surrogates
            for d in _dicts(cve.get("descriptions"))
            if d.get("lang") == "en" and isinstance(d.get("value"), str)
        ),
        "",
    )
    cwes = {
        ("nvd", d["value"]): None
        for weakness in _dicts(cve.get("weaknesses"))
        if weakness.get("source") == _NVD
        for d in _dicts(weakness.get("description"))
        # The placeholders NVD-CWE-Other and NVD-CWE-noinfo name no weakness.
        if isinstance(d.get("value"), str) and _CWE.fullmatch(d["value"])
    }
    urls = {
        ("nvd", ref["url"]): None
        for ref in _dicts(cve.get("references"))
        if isinstance(ref.get("url"), str) and _URL.fullmatch(ref["url"])
    }
    return CveRecord(
        cve_id,
        published=published,
        modified=modified,
        description=description,
        nvd_status=status,
        metrics=_metrics(cve),
        cwes=tuple(cwes),
        references=tuple(urls)[:MAX_REFERENCES],
        affected=_affected(cve),
    )


def _int(text: str) -> int | None:
    # int() refuses more than 4300 digits with a ValueError that would abort
    # the feed; no integer read from a record is anywhere near 20 digits.
    return int(text) if len(text) <= 20 else None


def iter_vulnerabilities(stream: TextIO, chunk_chars: int = 1024 * 1024) -> Iterator[Any]:
    """Yield the elements of the "vulnerabilities" array one at a time.

    A year feed is about 600 MB of JSON, so it is never loaded whole: the
    buffer holds one chunk plus the element being decoded. Raises ValueError
    when the array is missing, cut short, or an element is over the cap, and
    RecursionError when an element is nested deeper than Python's json accepts
    (its end cannot be found, so the feed cannot be read past it).
    """
    decoder = json.JSONDecoder(parse_int=_int)
    buffer = ""
    while (start := _ARRAY_START.search(buffer)) is None:
        more = stream.read(chunk_chars)
        if not more or len(buffer) > 4096:  # the envelope head is about 200 characters
            raise ValueError('no "vulnerabilities" array at the start of the feed')
        buffer += more
    position = start.end()
    while True:
        while position < len(buffer) and buffer[position] in " \t\r\n,":
            position += 1
        if position < len(buffer):
            if buffer[position] == "]":
                return
            try:
                element, position = decoder.raw_decode(buffer, position)
            except json.JSONDecodeError:
                pass  # incomplete (or broken): more input decides which
            else:
                yield element
                continue
        more = stream.read(chunk_chars)
        if not more:
            raise ValueError("the feed ends inside the vulnerabilities array")
        buffer = buffer[position:] + more
        position = 0
        if len(buffer) > MAX_ITEM_CHARS + chunk_chars:
            raise ValueError("a record in the feed is malformed or too large")


@dataclass(frozen=True, slots=True)
class FeedMeta:
    built: datetime  # with the offset given in the file (US Eastern, -05:00 or -04:00)
    size: int  # uncompressed bytes
    sha256: str  # of the uncompressed file, lower-case hex


def parse_meta(body: bytes) -> FeedMeta:
    """Parse a .meta file: "key:value" lines, CRLF or LF. Raises ValueError."""
    fields = dict(
        line.strip().split(":", 1)
        for line in body.decode("ascii", errors="replace").splitlines()
        if ":" in line
    )
    built = datetime.fromisoformat(fields["lastModifiedDate"])
    size, sha256 = fields["size"], fields["sha256"].lower()  # upper case in the CVE feed metas
    if (
        built.tzinfo is None
        or not (size.isascii() and size.isdecimal() and 0 < int(size) <= MAX_JSON_BYTES)
        or not _SHA256.fullmatch(sha256)
    ):
        raise ValueError("unusable .meta value")
    return FeedMeta(built, int(size), sha256)


def _verified(path: Path, meta: FeedMeta) -> bool:
    """True when ``path`` decompresses to exactly the file the .meta describes."""
    digest = hashlib.sha256()
    size = 0
    try:
        with gzip.open(path, "rb") as stream:
            while block := stream.read(1024 * 1024):
                size += len(block)
                if size > meta.size:
                    return False
                digest.update(block)
    except (OSError, EOFError, zlib.error):
        return False
    return size == meta.size and digest.hexdigest() == meta.sha256


class NvdSource:
    name = "nvd"
    # The wording of the NVD API Terms of Use (the governing document).
    attribution = "This product uses the NVD API but is not endorsed or certified by the NVD."

    def __init__(
        self, api_key: str | None = None, *, sleep: Callable[[float], None] = time.sleep
    ) -> None:
        # The key is accepted for the caller's sake and deliberately not kept:
        # the feeds need none, and a key that is not stored cannot leak.
        del api_key
        self._sleep = sleep
        self._requests = 0

    def _pause(self) -> None:
        if self._requests:
            self._sleep(REQUEST_PAUSE)
        self._requests += 1

    def _meta(self, client: SyncClient, feed: str) -> FeedMeta | None:
        """The feed's .meta, or None when the server has no such feed (404)."""
        self._pause()
        try:
            # A .meta is about 130 bytes. The cap leaves room for the 403 block
            # page (5,658 bytes), so that a block is reported by its status.
            response = client.get(f"{FEED_BASE}{feed}.meta", max_bytes=64 * 1024)
        except SyncHttpError as exc:
            raise SourceError(str(exc)) from exc
        if response.status == 404:
            return None
        if response.status != 200:
            # A block by the NIST website is 403 with an HTML page.
            raise SourceError(f"HTTP {response.status} for nvdcve-2.0-{feed}.meta")
        try:
            return parse_meta(response.body)
        except (KeyError, ValueError):
            raise SourceError(f"nvdcve-2.0-{feed}.meta is not as documented") from None

    def _fetch(self, client: SyncClient, feed: str, meta: FeedMeta, cache_dir: Path) -> Path:
        # The build is part of the name: client.download() continues a ".part"
        # without checking it against the remote file, and feeds are rebuilt.
        # Files of other builds go, which also keeps the cache at one per feed.
        path = cache_dir / f"nvdcve-2.0-{feed}-{meta.sha256[:12]}.json.gz"
        for other in cache_dir.glob(f"nvdcve-2.0-{feed}-*"):
            if other.name not in (path.name, f"{path.name}.part") and other.is_file():
                other.unlink()
        # A verified copy left by a failed run is used again, so a first sync
        # that breaks at feed 20 does not download the other 19 twice.
        if not (path.exists() and _verified(path, meta)):
            self._pause()
            try:
                client.download(f"{FEED_BASE}{feed}.json.gz", path, max_bytes=MAX_GZ_BYTES)
            except SyncHttpError as exc:
                raise SourceError(str(exc)) from exc
            if not _verified(path, meta):
                path.unlink(missing_ok=True)
                raise SourceError(
                    f"nvdcve-2.0-{feed}.json.gz does not match the sha256 and size in its "
                    ".meta (damaged, or rebuilt during the download: run the sync again)"
                )
        return path

    def sync(
        self,
        client: SyncClient,
        db: VulnDb,
        cache_dir: Path,
        progress: Callable[[str], None],
    ) -> SyncResult:
        state = db.sync_state(self.name)
        cursor = dict(state.cursor)
        if self.name in db.outdated_sources():
            progress(
                "the stored records were read by another version of Sussus:"
                " every feed is read again, also the unchanged ones"
            )
            cursor = {}
        modified = self._meta(client, "modified")
        if modified is None:
            raise SourceError("HTTP 404 for nvdcve-2.0-modified.meta")
        # The year decides how many feeds are requested, so it must be sane.
        if not FIRST_YEAR <= modified.built.year <= datetime.now(UTC).year + 1:
            raise SourceError("nvdcve-2.0-modified.meta has an implausible date")
        try:
            gap = modified.built - datetime.fromisoformat(cursor["covered_until"])
        except (KeyError, ValueError, TypeError):
            gap = None  # never synced, or not by this reader
        feeds = ["modified"]
        if gap is None or gap > MODIFIED_COVERS:
            # First load, or away for too long: every year feed is checked by
            # its .meta, and the modified feed then adds the last hours.
            feeds += [str(year) for year in range(FIRST_YEAR, modified.built.year + 1)]

        # Everything is downloaded and verified before the database is touched.
        ready: list[tuple[str, FeedMeta, Path]] = []
        for feed in feeds:
            meta = modified if feed == "modified" else self._meta(client, feed)
            if meta is None:
                if feed != str(modified.built.year) or feed in state.cursor:
                    raise SourceError(f"HTTP 404 for nvdcve-2.0-{feed}.meta")
                progress(f"nvdcve-2.0-{feed}: not published yet")  # first days of January
            elif cursor.get(feed) == meta.sha256:
                progress(f"nvdcve-2.0-{feed}: unchanged")
            else:
                progress(f"nvdcve-2.0-{feed}: fetching {meta.size // 1_000_000} MB (uncompressed)")
                ready.append((feed, meta, self._fetch(client, feed, meta, cache_dir)))

        written = malformed = 0
        # The modified feed goes first and is remembered: it can be hours newer
        # than a year feed, whose copy of the same CVE must not replace it.
        newest: dict[str, str] = {}

        def records(path: Path, remember: bool) -> Iterator[CveRecord]:
            nonlocal malformed
            with gzip.open(path, "rt", encoding="utf-8") as stream:
                for item in iter_vulnerabilities(stream):
                    record = parse_cve(item)
                    if record is None:
                        malformed += 1
                    elif remember:
                        newest[record.cve_id] = record.modified
                        yield record
                    elif record.cve_id not in newest or record.modified > newest[record.cve_id]:
                        yield record

        with db.transaction():
            for feed, meta, path in ready:
                try:
                    count = db.upsert_cves("nvd", records(path, feed == "modified"))
                except (ValueError, RecursionError, OSError, EOFError, zlib.error) as exc:
                    raise SourceError(f"nvdcve-2.0-{feed}.json.gz: {exc}") from exc
                progress(f"nvdcve-2.0-{feed}: {count} record(s)")
                written += count
                cursor[feed] = meta.sha256
            cursor["covered_until"] = modified.built.isoformat()
            cursor[READER_KEY] = READERS[self.name]
            detail = f"feeds as of {modified.built.isoformat()}, {len(ready)} feed(s) read"
            if malformed:
                detail += f", {malformed} malformed record(s) skipped"
            db.set_sync_state(
                self.name, cursor=cursor, records=written or state.records, detail=detail
            )
        return SyncResult(self.name, bool(ready), written, detail)
