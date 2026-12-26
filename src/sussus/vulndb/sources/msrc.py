"""Microsoft's Security Update Guide: which Windows update fixes which CVE.

URLs, fields and their meaning are from docs/data-sources.md, "MSRC (Windows
updates)" (checked 2026-12-26), not from memory; the design is docs/ssh-windows.md
section 4. One JSON document per month, no key.

Microsoft adds new fixes to old documents, so every monthly document is read. The
list names each document's ``CurrentReleaseDate``: a later sync reads only those
that changed. A downloaded document stays in the cache until the sync is complete,
so an interrupted first sync (371 MB) does not start over.

Rows are stored as Microsoft states them, sorted into kinds. What they mean for a
host is decided at match time (``matching/windows_update.py``), because it takes
every row of a release together.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sussus.net.sync_client import SyncClient, SyncHttpError
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import WindowsFix
from sussus.vulndb.source import SourceError, SyncResult

API = "https://api.msrc.microsoft.com/cvrf/v3.0/"
LIST_URL = API + "updates"
JSON = {"Accept": "application/json"}  # XML without it
MAX_LIST = 8 * 1024 * 1024  # 56 kB in December 2026
MAX_DOCUMENT = 256 * 1024 * 1024  # the largest is 33 MB
# Monthly documents have only been added. A list without half of the stored ones is not
# the whole list. One without a few is read, and their rows stay.
MAX_SHRINK = 0.5
# A document that Microsoft changed keeps its rows. One that had this many and now has
# less than half of them has another format.
SOLID_DOCUMENT = 50
# From this month on every row names a build (docs/data-sources.md, "FixedBuild").
FIRST_BUILD_MONTH = "2021-05"
# Which rows this file reads from a document: another number makes the next sync read
# every document again.
READER = "1"
_READER = "reader"  # its key in the cursor, beside the documents

_ID = re.compile(r"[A-Za-z0-9-]{1,32}")
# "2026-12-26T01:20:41Z" in the list, without the Z in the document.
_DATE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{1,8})[0-9.]{0,10}Z?")
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
_MONTH_FIRST = re.compile(r"([A-Za-z]{3})-([0-9]{4})(?:-.*)?")  # Dec-2026
_YEAR_FIRST = re.compile(r"([0-9]{4})-([A-Za-z]{3})(?:-.*)?")  # 2026-Dec, 2017-May-B, 2018-FEB
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_KB = re.compile(r"(?:KB)?([0-9]{6,8})", re.IGNORECASE)
_BUILD = re.compile(r"10\.0\.([0-9]{5})\.([0-9]{1,6})")
_NOT_BUILD = re.compile(r"[^0-9.]")  # a few values hold zero-width characters
_VENDOR_FIX = 2  # Remediations[].Type
_COMPONENT = 7  # Notes[].Type: the title is the component's name

# The builds whose rows can stand under each release. Releases that share their
# system files carry each other's (docs/data-sources.md, "Sibling builds").
_WIN10 = frozenset({19041, 19042, 19043, 19044, 19045})
_WIN11_22 = frozenset({22621, 22631})
_WIN11_24 = frozenset({26100, 26200, 26300})
_BUILDS: Mapping[str, frozenset[int]] = {
    "server-2016": frozenset({14393}),
    "server-2019": frozenset({17763}),
    "server-2022": frozenset({20348}),
    "server-2025": frozenset({26100}),
    "10-1507": frozenset({10240}),
    "10-1607": frozenset({14393}),
    "10-1809": frozenset({17763}),
    "10-21h2": _WIN10,
    "10-22h2": _WIN10,
    "11-22h2": _WIN11_22,
    "11-23h2": _WIN11_22,
    "11-24h2": _WIN11_24,
    "11-25h2": _WIN11_24,
    "11-26h2": _WIN11_24,
    "11-26h1": frozenset({28000}),
}
RELEASES = frozenset(_BUILDS)
# Windows Server 2025 and Windows 11 share build 26100. Their revisions were the same
# until 7462 (December 2025); the server's went on at 32230.
_CLIENT_REVISIONS = range(7463, 32230)

_SERVER = re.compile(
    r"windows server (2016|2019|2022|2025)(?: \(server core installation\))?", re.IGNORECASE
)
_CLIENT = re.compile(
    r"windows (10|11)(?: version ([0-9a-z]{4}))? for (x64|arm64|32-bit)(?:-based)? systems",
    re.IGNORECASE,
)
# Without a processor: .NET Framework's products since August 2026.
_CLIENT_ANY = re.compile(r"windows (10|11) version ([0-9a-z]{4})", re.IGNORECASE)
_ARCHES = {"x64": "x64", "arm64": "arm64", "32-bit": "x86"}
# A name that starts as a release Sussus matches does and goes on in a way it does not
# know. Two are known to be something else.
_LIKE_RELEASE = re.compile(
    r"windows (?:server (?:2016|2019|2022|2025)|(?P<client>1[01]) version (?P<version>\w{4}))"
    r"\b(?!.* for hololens)(?!, 23h2 edition)",
    re.IGNORECASE,
)
_DOTNET = re.compile(r"microsoft \.net framework (.{1,60}?) on (windows .+)", re.IGNORECASE)
# A .NET Framework FixedBuild can name several versions, joined by "AND", "and" or "&":
# "2.0.50727.9192 AND 4.8.4813.0", "4.8.1.09321.01", "10.0.04614.06", "04590.04".
_NUMBER = re.compile(r"[0-9.]+")
_NOT_DOTNET_4 = re.compile(r"[23]\.0\.")  # .NET Framework 2.0 and 3.0, the parts of 3.5
_WINDOWS_BUILD = re.compile(r"10\.0\.[1-9][0-9]{4}\.")  # .NET inside Windows' own update
_MISPRINT = re.compile(r"4\.8\.1(0[0-9]{4})\.")  # 4.8.109277.02 for 4.8.1.09277.02


def _date(value: object) -> str:
    """A CurrentReleaseDate, the same text from the list and from the document; "" without."""
    found = _DATE.fullmatch(value) if isinstance(value, str) else None
    return found[1] if found else ""


def month_of(document: str) -> str:
    """ "2026-12" for the ids Microsoft uses; "" for anything else."""
    if m := _YEAR_FIRST.fullmatch(document):
        year, name = m[1], m[2]
    elif m := _MONTH_FIRST.fullmatch(document):
        year, name = m[2], m[1]
    else:
        return ""
    return f"{year}-{_MONTHS.index(name.lower()) + 1:02d}" if name.lower() in _MONTHS else ""


def product_releases(name: str) -> tuple[tuple[str, str], ...]:
    """(release key, processor) of a Windows product Sussus matches: one, all of the
    release's processors when the name has none, or nothing.

    Full and Server Core installation are one release: their rows differ only by what
    Microsoft forgot to list (July 2026 lacks most Server Core rows).
    """
    text = " ".join(name.split())
    if m := _SERVER.fullmatch(text):
        return ((f"server-{m[1]}", ""),)
    arches: tuple[str, ...]
    if m := _CLIENT.fullmatch(text):
        version, arches = m[2] or {"10": "1507", "11": "21h2"}[m[1]], (_ARCHES[m[3].lower()],)
    elif m := _CLIENT_ANY.fullmatch(text):
        version, arches = m[2], ("x64", "arm64", "x86") if m[1] == "10" else ("x64", "arm64")
    else:
        return ()
    key = f"{m[1]}-{version.lower()}"
    return tuple((key, arch) for arch in arches) if key in RELEASES else ()


def looks_like_release(name: str) -> bool:
    """A product of a release Sussus matches, in a spelling ``product_releases`` misses."""
    text = " ".join(name.split())
    if (m := _LIKE_RELEASE.match(text)) is None or product_releases(text):
        return False
    return m["client"] is None or f"{m['client']}-{m['version'].lower()}" in RELEASES


def dotnet_versions(fixed: str) -> list[tuple[str, int]]:
    """The .NET Framework 4 versions and revisions of a FixedBuild: [("4.8", 4813)].

    The revision's range names the version, not the digits before it, which Microsoft
    sometimes takes from another product (docs/data-sources.md, ".NET Framework").
    """
    found = []
    for text in _NUMBER.findall(fixed):
        if _NOT_DOTNET_4.match(text) or _WINDOWS_BUILD.match(text):
            continue
        if m := _MISPRINT.match(text):
            text = f"4.8.1.{m[1]}"
        for part in text.split("."):
            number = int(part) if 4 <= len(part) <= 5 else 0
            if version := dotnet_version(number):
                found.append((version, number))
                break
    return found


def _dotnet_kinds(fixed: str, dropped: dict[str, int]) -> list[tuple[str, int]]:
    """A row's kinds: "dotnet" when no version of .NET Framework 4 can be compared."""
    if found := dotnet_versions(fixed):
        return [(f"dotnet-{version}", number) for version, number in found]
    texts = _NUMBER.findall(fixed)
    if not all(_NOT_DOTNET_4.match(t) or _WINDOWS_BUILD.match(t) for t in texts):
        _drop(dropped, "unreadable .NET Framework version")
    return [("dotnet", 0)]


def dotnet_version(revision: int) -> str:
    """The version a .NET Framework 4 update belongs to, by its revision's range."""
    if 3900 <= revision < 4200:
        return "4.7.2"
    if 4400 <= revision < 5000:
        return "4.8"
    return "4.8.1" if 9000 <= revision < 11000 else ""


@dataclass(slots=True)
class Parsed:
    changed: str = ""  # the document's own CurrentReleaseDate
    fixes: set[WindowsFix] = field(default_factory=set)
    dropped: dict[str, int] = field(default_factory=dict)  # reason -> rows


def _dicts(value: object) -> Iterator[dict[str, Any]]:
    if isinstance(value, list):
        yield from (item for item in value if isinstance(item, dict))


def _text(value: object) -> str:
    """The text of Microsoft's {"Value": ...} wrapper or of a plain string."""
    if isinstance(value, dict):
        value = value.get("Value")
    return value if isinstance(value, str) else ""


def _kind(sub_type: str) -> str:
    text = "".join(sub_type.split()).lower()  # five spellings of the hotpatch
    if "servicingstack" in text:
        return "servicing"
    if text.startswith("standalone"):
        return "standalone"
    return "hotpatch" if "hotpatch" in text else "ordinary"


def _component(vulnerability: Mapping[str, Any]) -> str:
    for note in _dicts(vulnerability.get("Notes")):
        if note.get("Type") == _COMPONENT:
            text = " ".join(_text(note.get("Title")).split())
            return text[:120] if text.isprintable() else ""
    return ""


def parse_document(document: str, body: bytes) -> Parsed:
    """The rows of one monthly document that concern a Windows release Sussus matches.

    Raises SourceError for another document than the one asked for, and for one whose
    format has changed: rows that are lost would read as updates a host does not lack.
    """
    try:
        data = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise SourceError(f"{document}: not valid JSON") from exc
    tree = data.get("ProductTree") if isinstance(data, dict) else None
    if not isinstance(tree, dict):
        raise SourceError(f"{document}: lacks ProductTree")
    tracking = data.get("DocumentTracking")
    tracking = tracking if isinstance(tracking, dict) else {}
    identification = tracking.get("Identification")
    own = _text(identification.get("ID") if isinstance(identification, dict) else None)
    if own != document:
        raise SourceError(f"{document}: the answer is another document ({own[:32]!r})")
    changed = _date(tracking.get("CurrentReleaseDate"))
    if not changed:
        raise SourceError(f"{document}: no usable CurrentReleaseDate")
    parsed = Parsed(changed)
    vulnerabilities = data.get("Vulnerability")
    if not isinstance(vulnerabilities, list) or not vulnerabilities:
        if tree.get("FullProductName") or vulnerabilities:
            raise SourceError(f"{document}: names products but no vulnerability")
        return parsed  # 2017-May-B is an empty document
    month = month_of(document)
    windows: dict[str, tuple[tuple[str, str], ...]] = {}
    dotnet: dict[str, tuple[tuple[str, str], ...]] = {}
    unknown: set[str] = set()
    for named in _dicts(tree.get("FullProductName")):
        product_id, name = named.get("ProductID"), _text(named.get("Value"))
        if not isinstance(product_id, str):
            continue
        on = _DOTNET.fullmatch(" ".join(name.split()))
        if found := product_releases(on[2] if on else name):
            (dotnet if on else windows)[product_id] = found
        elif looks_like_release(on[2] if on else name):
            unknown.add(product_id)
    rows = unbuilt = 0
    for vulnerability in _dicts(vulnerabilities):
        cve = vulnerability.get("CVE")
        if not isinstance(cve, str) or not _CVE.fullmatch(cve):
            continue  # an advisory (ADV260001) names no CVE to match
        component = _component(vulnerability)
        for fix in _dicts(vulnerability.get("Remediations")):
            products = fix.get("ProductID")
            if fix.get("Type") != _VENDOR_FIX or not isinstance(products, list):
                continue
            kb = _KB.fullmatch(_text(fix.get("Description")).strip())
            fixed = _text(fix.get("FixedBuild"))
            for product_id in products:
                if not isinstance(product_id, str):
                    continue
                if product_id in windows:
                    releases = windows[product_id]
                    revision = _revision(releases[0][0], fixed, parsed.dropped)
                    rows, unbuilt = rows + 1, unbuilt + (revision == 0)
                    if revision is None or (kb is None and not revision):
                        continue  # no build and no KB: nothing to compare or to install
                    kinds = [(_kind(_text(fix.get("SubType"))), revision)]
                elif product_id in dotnet:
                    releases = dotnet[product_id]
                    kinds = _dotnet_kinds(fixed, parsed.dropped)
                else:
                    if product_id in unknown:
                        _drop(parsed.dropped, "a product name Sussus does not know")
                    continue
                pairs = [(r, k) for r in releases for k in kinds]
                for (release, arch), (kind, number) in pairs:
                    parsed.fixes.add(
                        WindowsFix(
                            document=document,
                            month=month,
                            release=release,
                            arch=arch,
                            cve_id=cve,
                            kind=kind,
                            revision=number,
                            kb=kb[1] if kb else "",
                            component=component,
                        )
                    )
    if month >= FIRST_BUILD_MONTH and unbuilt:
        if unbuilt * 2 > rows:
            raise SourceError(f"{document}: {unbuilt} of {rows} Windows rows have no build")
        _drop(parsed.dropped, "no build", unbuilt)
    return parsed


def _drop(dropped: dict[str, int], reason: str, rows: int = 1) -> None:
    dropped[reason] = dropped.get(reason, 0) + rows


def _revision(release: str, fixed: str, dropped: dict[str, int]) -> int | None:
    """The revision of a row's build, 0 when the row has none, None when the build is
    another release's."""
    digits = _NOT_BUILD.sub("", fixed)
    if not digits:
        return 0
    found = _BUILD.fullmatch(digits)
    if found is None:
        _drop(dropped, "unreadable build")
        return None
    build, revision = int(found[1]), int(found[2])
    if build not in _BUILDS[release] or (
        release == "server-2025" and revision in _CLIENT_REVISIONS
    ):
        _drop(dropped, "another release's build")
        return None
    return revision


def parse_list(body: bytes) -> dict[str, str]:
    """Document id -> CurrentReleaseDate of every monthly Windows document."""
    try:
        data = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise SourceError("the document list is not valid JSON") from exc
    items = data.get("value") if isinstance(data, dict) else None
    if not isinstance(items, list) or not items:
        raise SourceError("the document list has no entries")
    documents = {}
    for item in items:
        entry = item if isinstance(item, dict) else {}
        document, changed = entry.get("ID"), _date(entry.get("CurrentReleaseDate"))
        if "mariner" in _text(entry.get("DocumentTitle")).lower():
            continue  # Microsoft's Linux
        if not isinstance(document, str) or not _ID.fullmatch(document) or not month_of(document):
            raise SourceError("the document list has an entry without a usable id")
        if not changed:
            raise SourceError(f"{document}: no usable CurrentReleaseDate in the list")
        documents[document] = changed
    return documents


def _clear(cache_dir: Path) -> None:
    """The downloaded documents: 371 MB that the database replaces."""
    for pattern in ("*.json", "*.part"):
        for path in cache_dir.glob(pattern):
            path.unlink(missing_ok=True)


class MsrcSource:
    name = "msrc"
    # No licence is stated (docs/data-sources.md, "Terms"): named for provenance.
    attribution = (
        "Windows updates: Microsoft Security Response Center, Security Update Guide "
        "(https://msrc.microsoft.com/update-guide). Not endorsed by Microsoft."
    )

    def sync(
        self,
        client: SyncClient,
        db: VulnDb,
        cache_dir: Path,
        progress: Callable[[str], None],
    ) -> SyncResult:
        state = db.sync_state(self.name)
        progress("reading the list of documents from api.msrc.microsoft.com")
        try:
            response = client.get(LIST_URL, headers=JSON, max_bytes=MAX_LIST)
        except SyncHttpError as exc:
            raise SourceError(str(exc)) from exc
        if response.status != 200:
            raise SourceError(f"HTTP {response.status} for the list of documents")
        listed = parse_list(response.body)
        stored = dict(state.cursor)
        same_reader = stored.pop(_READER, "") == READER
        gone = set(stored) - set(listed)
        if len(gone) > len(stored) * MAX_SHRINK:
            raise SourceError(
                f"the list lacks {len(gone)} of the {len(stored)} stored documents; "
                "refusing to use it"
            )
        changed = sorted(
            d for d, date in listed.items() if stored.get(d) != date or not same_reader
        )
        parsed: dict[str, Parsed] = {}
        for number, document in enumerate(changed, 1):
            if number == 1 or number % 10 == 0:
                progress(f"document {number} of {len(changed)} ({document})")
            path = cache_dir / f"{document}.{_NOT_BUILD.sub('', listed[document])}.json"
            body = self._document(client, path, document)
            try:
                parsed[document] = parse_document(document, body)
            except SourceError:
                path.unlink(missing_ok=True)  # never read a broken copy twice
                raise
            before = db.count_windows_fixes(document)
            if before >= SOLID_DOCUMENT and len(parsed[document].fixes) * 2 < before:
                path.unlink(missing_ok=True)
                raise SourceError(
                    f"{document}: {len(parsed[document].fixes)} Windows rows, {before} before:"
                    " the format has changed"
                )
        written = sum(len(p.fixes) for p in parsed.values())
        if len(changed) == len(listed) and not written:
            _clear(cache_dir)
            raise SourceError("no Windows row in any document: the format has changed")
        # The same month under a new id (2018-FEB) replaces the old document. Any other one
        # that is missing from the list keeps its rows: without them its updates would look
        # installed.
        renamed = [
            d
            for d in sorted(gone)
            if any(
                new not in stored
                and month_of(new) == month_of(d)
                and len(read.fixes) * 2 >= db.count_windows_fixes(d)
                for new, read in parsed.items()
            )
        ]
        kept = gone.difference(renamed)
        with db.transaction():
            for document in renamed:
                db.replace_windows_fixes(document, ())
            for document, result in parsed.items():
                db.replace_windows_fixes(document, result.fixes)
            records = db.count_windows_fixes()
            newest = db.newest_windows_month()
            detail = f"{len(listed) + len(kept)} documents, newest {newest}, {records} rows"
            if kept:
                detail += f", {len(kept)} not in Microsoft's list any more and kept"
            dropped: dict[str, int] = {}
            for read in parsed.values():
                for reason, count in read.dropped.items():
                    _drop(dropped, reason, count)
            if dropped:
                detail += ", not used in this sync: " + ", ".join(
                    f"{count} with {reason}" for reason, count in sorted(dropped.items())
                )
            # The document's own date: one that is older than the list's is read again.
            cursor = {_READER: READER, **{d: stored[d] for d in kept}, **listed}
            cursor |= {document: read.changed for document, read in parsed.items()}
            db.set_sync_state(self.name, cursor=cursor, records=records, detail=detail)
        _clear(cache_dir)
        return SyncResult(self.name, bool(changed or renamed), written, detail)

    def _document(self, client: SyncClient, path: Path, document: str) -> bytes:
        """One document, from the cache when an interrupted sync left it there."""
        if path.exists():
            return path.read_bytes()
        try:
            response = client.get(API + "cvrf/" + document, headers=JSON, max_bytes=MAX_DOCUMENT)
        except SyncHttpError as exc:
            raise SourceError(str(exc)) from exc
        if response.status != 200:
            raise SourceError(f"HTTP {response.status} for document {document}")
        part = path.with_suffix(".part")
        part.write_bytes(response.body)
        part.replace(path)
        return response.body
