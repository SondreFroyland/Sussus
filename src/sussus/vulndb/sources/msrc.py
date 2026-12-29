"""Microsoft's Security Update Guide: which update of Windows or of one of Microsoft's own
programs fixes which CVE.

URLs, fields and their meaning are from docs/data-sources.md, "MSRC (Windows
updates)" (checked 2026-12-26), not from memory; the design is docs/ssh-windows.md
section 4. One JSON document per month, no key.

Microsoft adds new fixes to old documents, so every monthly document is read. The
list names each document's ``CurrentReleaseDate``: a later sync reads only those
that changed. A downloaded document stays in the cache until the sync is complete,
so an interrupted first sync (371 MB) does not start over.

Rows are stored as Microsoft states them, sorted into kinds. What they mean for a
host is decided at match time (``matching/windows_update.py``), because it takes
every row of a release together. The rows about programs (Edge, SQL Server, ...) stand in
a table of their own; ``msrc_programs.py`` reads their names and builds.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sussus.net.sync_client import SyncClient, SyncHttpError
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import NAMED, UNKNOWN_NAME, ProgramCve, ProgramFix, WindowsFix
from sussus.vulndb.source import SourceError, SyncResult
from sussus.vulndb.sources.msrc_programs import (
    ADDRESS,
    family_of,
    looks_like_program,
    program_builds,
    program_product,
)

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
# So has one where a program, or a version line of it, that had this many flaws has none of them
# any more. Fewer than that are taken as withdrawn. SQL Server
# 2017 had 12 in 2026-10, and PowerShell never had more than 6 in one document.
SOLID_PROGRAM = 5
# From this month on every row names a build (docs/data-sources.md, "FixedBuild").
FIRST_BUILD_MONTH = "2021-05"
# Which rows this file reads from a document: another number makes the next sync read
# every document again.
READER = "2"  # 2: Microsoft's own programs too
_READER = "reader"  # its key in the cursor, beside the documents
# In place of a document's date, when rows of an earlier copy are kept: by which reader.
_ROWS_OF = "rows of reader "

_ID = re.compile(r"[A-Za-z0-9-]{1,32}")
# "2026-12-26T01:20:41Z" in the list, without the Z in the document.
_DATE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{1,8})[0-9.]{0,10}Z?")
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
_MONTH_FIRST = re.compile(r"([A-Za-z]{3})-(2[0-9]{3})(?:-.*)?")  # Dec-2026
_YEAR_FIRST = re.compile(r"(2[0-9]{3})-([A-Za-z]{3})(?:-.*)?")  # 2026-Dec, 2017-May-B, 2018-FEB
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_KB = re.compile(r"(?:KB)?([0-9]{6,8})", re.IGNORECASE)
_BUILD = re.compile(r"10\.0\.([0-9]{5})\.([0-9]{1,6})")
_NOT_BUILD = re.compile(r"[^0-9.]")  # a few values hold zero-width characters
_VENDOR_FIX = 2  # Remediations[].Type
_AFFECTED = 3  # ProductStatuses[].Type: the only one in the 132 documents
_COMPONENT = 7  # Notes[].Type: the title is the component's name
_ACTION = 6  # Notes[].Type: "Customer Action Required", "Yes" or "No"
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_MAX_TITLE = 300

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
    programs: set[ProgramFix] = field(default_factory=set)
    program_cves: dict[str, ProgramCve] = field(default_factory=dict)  # the flaws in them
    # Rows about programs that are stored without a build: reason -> rows.
    unbuilt: dict[str, int] = field(default_factory=dict)
    # Programs that most of the document's rows have no build for.
    vague: list[str] = field(default_factory=list)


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
    """The rows of one monthly document that concern a Windows release or a program Sussus
    matches.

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
    _read_programs(parsed, document, tree, vulnerabilities)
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


def _read_programs(
    parsed: Parsed, document: str, tree: Mapping[str, Any], vulnerabilities: list[Any]
) -> None:
    """The rows about Microsoft's own programs, into ``parsed.programs``.

    A row without a usable build is kept with the build "": that there is a fix is known, but
    not from which version on. A product that Microsoft lists as affected without a row about
    a fix is kept as NAMED, and so is one whose name is not understood, under UNKNOWN_NAME.
    Nothing here refuses the document: its Windows rows would go with it.
    """
    products: dict[str, tuple[str, str]] = {}
    unknown: dict[str, tuple[str, str]] = {}  # (program, the name)
    for named in _dicts(tree.get("FullProductName")):
        product_id, name = named.get("ProductID"), _text(named.get("Value"))
        if not isinstance(product_id, str):
            continue
        if found := program_product(name):
            products[product_id] = found
        elif family := looks_like_program(name):
            text = " ".join(name.split())[:_MAX_TITLE]
            unknown[product_id] = (family, text if text.isprintable() else "")
    month = month_of(document)
    rows: dict[str, list[bool]] = {}  # program -> whether each row has a build
    fixed: set[tuple[str, str, str]] = set()
    named_only: set[tuple[str, str, str]] = set()
    for vulnerability in _dicts(vulnerabilities):
        cve = vulnerability.get("CVE")
        if not isinstance(cve, str) or not _CVE.fullmatch(cve) or _nothing_to_do(vulnerability):
            continue
        with_fix: set[str] = set()
        for fix in _dicts(vulnerability.get("Remediations")):
            ids = fix.get("ProductID")
            if fix.get("Type") != _VENDOR_FIX or not isinstance(ids, list):
                continue
            kb = _KB.fullmatch(_text(fix.get("Description")).strip())
            for product_id in (i for i in ids if isinstance(i, str)):
                with_fix.add(product_id)
                if product_id in unknown:
                    _drop(parsed.dropped, "a program name Sussus does not know")
                    named_only.add((cve, *unknown[product_id]))
                if product_id not in products:
                    continue
                program, line = products[product_id]
                builds, why = program_builds(program, line, _text(fix.get("FixedBuild")))
                if why:
                    _drop(parsed.unbuilt, why)
                # A web address is what Office named until August 2026, and never a build.
                rows.setdefault(program, []).append(why in ("", ADDRESS))
                fixed.add((cve, program, line))
                for state, build in builds:
                    parsed.programs.add(
                        ProgramFix(
                            document=document,
                            month=month,
                            program=program,
                            line=line,
                            cve_id=cve,
                            state=state,
                            build=build,
                            kb=kb[1] if kb else "",
                        )
                    )
        for status in _dicts(vulnerability.get("ProductStatuses")):
            ids = status.get("ProductID")
            for product_id in ids if isinstance(ids, list) else ():
                if not isinstance(product_id, str) or product_id in with_fix:
                    continue
                if product_id in unknown:
                    _drop(parsed.dropped, "a program name Sussus does not know")
                    named_only.add((cve, *unknown[product_id]))
                elif product_id in products and status.get("Type") == _AFFECTED:
                    named_only.add((cve, *products[product_id]))
                elif product_id in products:
                    _drop(parsed.dropped, "a product status Sussus does not know")
    # Two names of one program can stand in a document, and only one of them with the fix.
    for cve, program, line in named_only - fixed:
        parsed.programs.add(ProgramFix(document, month, program, line, cve, NAMED, "", ""))
    about = {fix.cve_id for fix in parsed.programs}
    for vulnerability in _dicts(vulnerabilities):
        cve = vulnerability.get("CVE")
        if isinstance(cve, str) and cve in about:
            parsed.program_cves[cve] = _program_cve(cve, vulnerability)
    if month >= FIRST_BUILD_MONTH:
        parsed.vague = [
            program
            for program, read in sorted(rows.items())
            if len(read) >= SOLID_DOCUMENT and sum(read) * 2 < len(read)
        ]


def _nothing_to_do(vulnerability: Mapping[str, Any]) -> bool:
    """Whether Microsoft fixed it on its own side: "Customer Action Required: No"."""
    return any(
        note.get("Type") == _ACTION and _text(note).strip().lower() == "no"
        for note in _dicts(vulnerability.get("Notes"))
    )


def _program_cve(cve: str, vulnerability: Mapping[str, Any]) -> ProgramCve:
    history = _dicts(vulnerability.get("RevisionHistory"))
    days = [found[0] for one in history if (found := _DAY.match(str(one.get("Date"))))]
    title = " ".join(_text(vulnerability.get("Title")).split())
    title = "".join(c for c in title if c.isprintable())
    return ProgramCve(cve, min(days, default=""), max(days, default=""), title[:_MAX_TITLE])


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


_Place = tuple[str, str]  # a version line, and a flaw in it


def _keep_lost(
    read: Parsed, had: list[ProgramFix], cves: list[ProgramCve], same_reader: bool
) -> str:
    """Put the stored rows back for the programs that lost theirs in a new copy of a document,
    and say which, when the format may have changed. What the copy says of the others is used:
    one program under another name must not hold back the rest. Another reader can name the
    programs in another way, so then it is all of them or none.

    A few flaws that stand under a name nobody understands any more keep their old row too, and
    that is no reason to read the document again: the name is told with the others like it."""
    before, now = _by_program(had), _by_program(read.programs)
    halved = len(had) >= SOLID_DOCUMENT and len(read.programs) * 2 < len(had)
    if not same_reader:
        if not halved:
            return ""
        told = f"{len(read.programs)} rows about programs and had {len(had)}"
        read.programs, read.program_cves = set(had), _merged(cves, read.program_cves, had)
        return told
    gone: dict[str, set[_Place]] = {}
    unread: dict[str, set[_Place]] = {}
    for program, places in before.items():
        family = family_of(program)
        if program.startswith(UNKNOWN_NAME):  # they can be understood now
            theirs = (places for other, places in now.items() if family_of(other) == family)
            still = {cve for places in theirs for _, cve in places}
            left = {place for place in places if place[1] not in still}
        else:
            left = places - now.get(program, set())
            odd = UNKNOWN_NAME + family
            # A name that the flaw had before is another product: a new year of SQL Server.
            unknown = {cve for _, cve in now.get(odd, set()) - before.get(odd, set())}
            unread[program] = {place for place in left if place[1] in unknown}
        if left:
            gone[program] = left
    # With one program of a family, the few rows of another are lost under the same new name.
    families = {
        family_of(program)
        for program in gone
        if halved or _is_another_format(program, before, gone)
    }
    lost = {program for program in gone if family_of(program) in families}
    built = {_place(fix) for fix in read.programs if fix.build}

    def keeps(fix: ProgramFix) -> bool:
        program, *_ = place = _place(fix)
        if place[1:] in (gone if program in lost else unread).get(program, ()):
            return True
        # What the copy has of the others is newer, unless it can no longer be read.
        unreadable = bool(fix.build) and place not in built
        return program in lost and unreadable and not program.startswith(UNKNOWN_NAME)

    kept = {fix for fix in had if keeps(fix)}
    if not kept:
        return ""
    answered = {_place(fix) for fix in kept}
    names = {(family_of(program), cve) for program, _, cve in answered}

    def is_used(fix: ProgramFix) -> bool:
        program, line, cve = place = _place(fix)
        if program.startswith(UNKNOWN_NAME) and (line, cve) not in before.get(program, ()):
            return (family_of(program), cve) not in names  # it says less than the old row
        return place not in answered

    new = {fix for fix in read.programs if is_used(fix)}
    read.programs = kept | new
    read.program_cves = _merged(cves, read.program_cves, read.programs)
    counts = []
    for family in sorted(families):  # .NET has 20 packages of its own
        mine = [one for one in before if family_of(one) == family]
        had_rows = sum(len(before[one]) for one in mine)
        left_rows = had_rows - sum(len(gone.get(one, ())) for one in mine)
        counts.append(f"{left_rows} of {had_rows} rows about {family}")
    return ", ".join(counts)


def _is_another_format(
    program: str, before: Mapping[str, set[_Place]], gone: Mapping[str, set[_Place]]
) -> bool:
    """Whether a program lost so much that Microsoft did not only withdraw a few flaws. A line
    that lost everything is enough: ".NET 11.0" can be understood when ".NET 8" is not. The
    packages of .NET are one program here: each of them has only a few flaws."""
    kind = program.partition(":")[0]
    mine = [one for one in before if one.partition(":")[0] == kind]
    had = {(one, *place) for one in mine for place in before[one]}
    left = {(one, *place) for one in mine for place in gone.get(one, ())}
    if len(had) >= SOLID_DOCUMENT and len(left) * 2 > len(had):
        return True
    lines = {line for _, line, _ in had} - {line for _, line, _ in had - left}
    emptied = [{cve for _, line, cve in had if line == one} for one in lines]
    if had == left:
        emptied.append({cve for *_, cve in had})
    return any(len(flaws) >= SOLID_PROGRAM for flaws in emptied)


def _place(fix: ProgramFix) -> tuple[str, str, str]:
    return _merge(fix.program), fix.line, fix.cve_id


def _merge(program: str) -> str:
    """.NET has two names in the documents: ".NET 8.0" and ".NET 8.0 runtime"."""
    return "dotnet" if program == "dotnet-runtime" else program


def _by_program(rows: Iterable[ProgramFix]) -> dict[str, set[_Place]]:
    found: dict[str, set[_Place]] = {}
    for fix in rows:
        found.setdefault(_merge(fix.program), set()).add((fix.line, fix.cve_id))
    return found


def _merged(
    old: Iterable[ProgramCve], new: Mapping[str, ProgramCve], rows: Iterable[ProgramFix]
) -> dict[str, ProgramCve]:
    """What is known of the flaws in these rows. An empty title does not replace one."""
    used = {fix.cve_id for fix in rows}
    found = {cve.cve_id: cve for cve in old if cve.cve_id in used}
    for cve_id, cve in new.items():
        if cve_id in used:
            was = found.get(cve_id, cve)
            found[cve_id] = ProgramCve(
                cve_id,
                cve.published or was.published,
                cve.changed or was.changed,
                cve.title or was.title,
            )
    return found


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
        reader = str(stored.pop(_READER, ""))
        same_reader = reader == READER
        # The reader of the rows that are stored, also where a new copy was not used.
        reader_of = {
            document: date.removeprefix(_ROWS_OF) if date.startswith(_ROWS_OF) else reader
            for document, date in stored.items()
        }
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
        # Lost rows about programs do not hold the updates of Windows back: the old ones stay,
        # and the document is read again next time.
        windows = sum(len(p.fixes) for p in parsed.values())
        programs = sum(len(p.programs) for p in parsed.values())
        fewer: dict[str, str] = {}  # what was lost, in words
        for document, read in parsed.items():
            same = reader_of.get(document, READER) == READER
            if lost := _keep_lost(read, *db.program_fixes_in(document), same):
                fewer[document] = lost
        for what, written in (("Windows row", windows), ("row about a program", programs)):
            if len(changed) == len(listed) and not written:
                _clear(cache_dir)
                raise SourceError(f"no {what} in any document: the format has changed")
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
                and len(read.programs) * 2 >= db.count_program_fixes(d)
                for new, read in parsed.items()
            )
        ]
        kept = gone.difference(renamed)
        with db.transaction():
            for document in renamed:
                db.replace_windows_fixes(document, ())
                db.replace_program_fixes(document, ())
            for document, result in parsed.items():
                db.replace_windows_fixes(document, result.fixes)
                cves = result.program_cves.values()
                db.replace_program_fixes(document, result.programs, cves)
            of_windows, of_programs = db.count_windows_fixes(), db.count_program_fixes()
            records = of_windows + of_programs
            newest = db.newest_windows_month()
            detail = (
                f"{len(listed) + len(kept)} documents, newest {newest}, {of_windows} rows about "
                f"Windows and {of_programs} about Microsoft's programs"
            )
            if kept:
                detail += f", {len(kept)} not in Microsoft's list any more and kept"
                if not same_reader:
                    detail += " as an older Sussus read them"
            for what, of_document in (
                ("not used in this sync", [read.dropped for read in parsed.values()]),
                (
                    "rows about programs without a usable build",
                    [read.unbuilt for read in parsed.values()],
                ),
            ):
                total: dict[str, int] = {}
                for counts in of_document:
                    for reason, count in counts.items():
                        _drop(total, reason, count)
                if total:
                    detail += f", {what}: " + ", ".join(
                        f"{count} with {reason}" for reason, count in sorted(total.items())
                    )
            for document, read in parsed.items():
                for program in read.vague:
                    detail += f", {document} has no build for most rows about {program}"
            for document, lost in fewer.items():
                detail += (
                    f", {document} has {lost}: the format may have changed, and the old ones are"
                    " kept"
                )
            # The document's own date: one that is older than the list's is read again.
            # A document that this reader has not read is read when it is listed again.
            old = {
                document: stored[document] if same_reader else _ROWS_OF + reader_of[document]
                for document in kept
            }
            cursor = {_READER: READER, **old, **listed}
            cursor |= {document: read.changed for document, read in parsed.items()}
            # And one with old rows is read again until it is whole.
            cursor |= {doc: _ROWS_OF + reader_of.get(doc, READER) for doc in fewer}
            db.set_sync_state(self.name, cursor=cursor, records=records, detail=detail)
        _clear(cache_dir)
        return SyncResult(self.name, bool(changed or renamed), windows + programs, detail)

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
