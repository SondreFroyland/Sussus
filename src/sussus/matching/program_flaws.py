"""What the database says of one installed program: its flaws, each as spans of versions.

NVD and the vendors write versions in many ways ("8.0.21 and prior", "1.8.0 update391",
"Oracle Java SE:8u391"). Here every row becomes a ``Span`` with bounds that
``versions.compare`` can order, or an unread text that is kept as such: a text nobody read
must not look like "not affected". Which spans count for an installed version is decided in
``program_verdict.py``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from functools import cmp_to_key, lru_cache
from typing import Literal

from sussus.discovery.cpe import ANY, NA, parse_cpe23
from sussus.matching.rows import meant, whole_ranges
from sussus.matching.versions import compare, is_prerelease
from sussus.matching.windows_programs import Program, numbers
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import ANY_PLATFORM, Affected, CveRecord, EolRelease

NVD, VENDOR, CISA = "nvd", "vendor", "cisa"
# ``Span.line`` of a program without lines that has two channels (Edge).
ORDINARY, EXTENDED = "ordinary", "Extended Stable"


class Why(StrEnum):
    # Possible: the reason stands in the report.
    ANOTHER_SYSTEM = "another_system"  # one source names another system than Windows
    DISAGREE = "disagree"  # NVD and the vendor disagree about exactly this version
    OTHER_LINES = "other_lines"  # the vendor names other version lines, and not this one
    ANOTHER_LINE = "another_line"  # the range ends in another line and starts nowhere
    NO_FIX_NAMED = "no_fix_named"  # a whole branch, or its last affected release
    ONLY_THE_TEXT = "only_the_text"  # the rows end lower than the flaw's text says
    ONLY_ESR = "only_esr"  # the fix is named for the ESR lines only
    NEEDS_MORE = "needs_more"  # only together with something the list does not show
    DISPUTED = "disputed"
    PROCESSOR = "processor"
    ONE_BUILD = "one_build"  # one build of a release is named, and the list does not show it
    ABSENT_PART = "absent_part"  # a part that the Windows installer leaves out
    # Not settled.
    LINE_NOT_NAMED = "line_not_named"  # an old line, and only others are named
    EXTENDED_STABLE = "extended_stable"
    NO_END = "no_end"  # a start and no end
    SINGLE_VERSIONS = "single_versions"  # only the versions that were tried
    NOT_READ = "not_read"  # a text that Sussus cannot read
    # Microsoft's own programs (``matching/microsoft``).
    LATER_UPDATE = "later_update"  # possible: a second, later update is named for the flaw
    PART_OF_IT = "part_of_it"  # possible: in a part that may not be installed
    NO_BUILD = "no_build"  # not settled: a fix is known, and not from which build on
    CHROMES_FIX = "chromes_fix"  # possible: only the number of Chrome's fix is known
    EDGE_IS_NAMED = "edge_is_named"  # possible: Edge is named, and this is WebView2
    ONLY_NVD = "only_nvd"  # possible: Microsoft's documents do not name the program for it
    PART_IS_OLDER = "part_is_older"  # possible: another part of the program has the fix


type Answer = Literal["affected", "possible", "not_affected", "not_settled"]


@dataclass(frozen=True, slots=True)
class Span:
    """The versions that one row speaks of."""

    source: str
    status: str = "affected"  # "affected", "unaffected" or "unknown"
    start: str = ""  # "" from the first version
    above_start: bool = False  # the start itself is not in it
    end: str = ""  # "" without an end
    with_end: bool = False
    line: str = ""  # speaks of this version line only
    branch: bool = False  # ends with a whole branch ("8.*"): no fixed version is named
    last: bool = False  # the vendor names only the last affected release of the line
    elsewhere: bool = False  # for another system than Windows
    named_windows: bool = False  # the row itself says Windows
    windows_alone: bool = False  # and no other system
    needs: bool = False  # only together with something else, which is not known here
    processor: bool = False  # for one kind of processor
    from_zero: bool = False  # the vendor wrote the start "0" itself: every older line is meant
    one_build: bool = False  # one build of a release, which the list does not show
    edition: str = ""  # NVD's sw_edition
    entry: int = 0  # the entry of the vendor's record that it stands in
    # What it says of the versions in it, for a flaw that is ``settled``.
    answer: Answer = "affected"
    why: Why | None = None
    part: str = ""  # of the program, when the part has a version of its own (``Installed.of``)

    @property
    def single(self) -> bool:
        return bool(self.end) and self.start == self.end


@dataclass(frozen=True, slots=True)
class Flaw:
    cve_id: str
    record: CveRecord
    spans: tuple[Span, ...]
    unread: tuple[str, ...]  # the vendor's version texts that Sussus cannot read
    elsewhere: bool  # the text gives it to another system
    names_a_system: bool  # the text names another system at all
    fixed: tuple[str, ...]  # versions that the text calls fixed
    # The spans are the answer: Microsoft's own programs, which its own rows decide.
    settled: bool = False

    def of(self, source: str) -> list[Span]:
        return [span for span in self.spans if span.source == source]


@dataclass(frozen=True, slots=True)
class Line:
    """A version line of the program in the end-of-life data."""

    release: EolRelease
    last_fix: str = ""  # the month of the newest update in Microsoft's rows: "2026-12"

    def ended(self, day: str) -> bool:
        return bool(self.release.eol_from) and self.release.eol_from <= day

    def alive(self, day: str) -> bool:
        return self.release.release_date <= day and not self.ended(day)

    def over(self, day: str) -> bool:
        """Ended, and the vendor sells no longer support for it either: with that, the line
        still gets releases (Oracle's JDK 17)."""
        return self.ended(day) and self.release.eoes_from <= day

    def sources_only(self, day: str) -> bool:
        """Whether the line got security fixes only by that day."""
        return bool(self.release.eoas_from) and self.release.eoas_from <= day


@dataclass(frozen=True, slots=True)
class ProgramData:
    program: Program
    flaws: tuple[Flaw, ...]
    # Versions that the data calls fixed or that the end-of-life data knows as released.
    releases: tuple[str, ...]
    lines: dict[str, Line]
    updates: Mapping[str, str] = field(default_factory=dict)  # release -> "KB5133578"
    # Whether a build is of the vendor's slower channel. None: there is none.
    extended: Callable[[str], bool] | None = None
    # Lines whose flaws Sussus does not read: only their support is told.
    only_support: frozenset[str] = frozenset()

    def is_extended(self, version: str) -> bool:
        return self.extended is not None and self.extended(version)

    @property
    def newest(self) -> int:
        return max((numbers(version)[0] for version in self.releases), default=0)

    def line(self, version_line: str) -> Line | None:
        """The end-of-life data's row for a line. Tomcat has "7" there beside "9.0"."""
        parts = version_line.split(".")
        return next(
            (
                self.lines[name]
                for count in range(len(parts), 0, -1)
                if (name := ".".join(parts[:count])) in self.lines
            ),
            None,
        )

    def latest(self, version_line: str) -> str:
        """The newest release of a line by the end-of-life data, "" when it has none."""
        known = self.line(version_line)
        return _number(self.program, known.release.latest) if known else ""

    def newest_of_each(self) -> list[str]:
        """The newest release of every line in the end-of-life data."""
        read = (_number(self.program, line.release.latest) for line in self.lines.values())
        return [version for version in read if version]

    def is_long_term(self, version_line: str) -> bool:
        known = self.line(version_line)
        return known is not None and known.release.lts

    def alive(self, version_line: str, day: str) -> bool:
        """Whether the line still got releases on that day, as far as the data knows."""
        known = self.line(version_line)
        return known is not None and known.alive(day)


# -- the systems ----------------------------------------------------------------------------

_SYSTEM = re.compile(
    r"\b(?:linux|mac ?os(?: x)?|os ?x|mac|macintosh|ios|ipados|iphone(?: os)?|android|unix"
    r"|posix|forticlient(?:mac\w*|linux|ios|android)|\w*bsd|solaris|chrome ?os|apple"
    r"|x11|wayland|gtk\w*|gnome|cocoa|itanium|sparc|openvms)\b",
    re.IGNORECASE,
)
_WINDOWS = re.compile(r"\bwin(?:dows|32|64)?\b|\bmicrosoft\b", re.IGNORECASE)
_ONLY = re.compile(
    r"(?:only (?:affect|impact|concern)(?:s|ed)?|(?:affect|impact)(?:s|ed) only)\s+([^.;]{3,120})"
    r"|applies to ([^.;]{3,80}?) (?:hosts?|systems?|platforms?|installations?) only"
    r"|\bon ([^.;,]{3,40}?) only\b",
    re.IGNORECASE,
)
_NOT_WINDOWS = re.compile(
    r"\bWindows(?: systems)? (?:is|are) (?:not affected|unaffected)"
    r"|does not (?:apply to|affect) Windows(?: systems)?\b",
    re.IGNORECASE,
)
_OTHER = r"(?:linux|mac ?os(?: x)?|os ?x|unix|solaris|android|ios)"
# Read only when the text does not name Windows. "Before 10.1.1 (and before 4.1.1 on macOS)" and
# "on Linux" in the middle of a sentence do not say that the flaw is nowhere else.
_FOR_ANOTHER = re.compile(
    rf"\A\W*on {_OTHER}(?: and other unix-like systems)?,"
    rf"|\bfor {_OTHER} (?:are affected|versions)\b"
    rf"|\bmust be running on {_OTHER}\b"
    rf"|\bissue is {_OTHER}[- ]specific\b"
    rf"|\bon {_OTHER} in versions\b"
    rf"|\bbefore [0-9.]+ on {_OTHER}\.(?: |$)"
    r"|\bRPM packages\b",
    re.IGNORECASE,
)
_CHROME_ON = re.compile(
    r"Google Chrome (?:on|for) ([A-Za-z, ]{2,60}?)(?: \(|,? (?:prior|before|allowed)|$)"
)
_OTHER_EDGE = re.compile(
    r"\bMicrosoft Edge (?:\(Chromium-based\) )?for (?:Android|iOS)\b", re.IGNORECASE
)
_MOZILLA = r"(?:Firefox(?: Focus)?|Thunderbird|Focus|Klar)"
_MOZILLA_SYSTEM = r"(?:Android|iOS|iPadOS|mac ?OS(?: X)?|OS X|Linux)"
_MOZILLA_FIXED = re.compile(r"This (?:vulnerability|issue|bug) (?:was fixed in|affects)\b.*$", re.S)
_MOZILLA_ELSEWHERE = re.compile(
    rf"\b{_MOZILLA} (?:(?:for|on) )?{_MOZILLA_SYSTEM}\b|component (?:of [A-Za-z ]{{1,40}} )?on"
    rf" {_MOZILLA_SYSTEM}\b|\bWidget: (?:Gtk|Cocoa) component|\b(?:Fenix|GeckoView)\b",
    re.IGNORECASE,
)
_DEMONSTRATED = re.compile(r"as demonstrated (?:on|by|in|against) [^,.;]*", re.IGNORECASE)


def another_system(text: str) -> bool:
    return bool(_SYSTEM.search(text)) and not _WINDOWS.search(text)


def given_elsewhere(text: str, program: Program) -> bool:
    """Whether the flaw's own text gives it to another system than Windows."""
    for found in _ONLY.finditer(text):
        if another_system(found[1] or found[2] or found[3]):
            return True
    if _NOT_WINDOWS.search(text):
        return True
    if _FOR_ANOTHER.search(text) and not _WINDOWS.search(text):
        return True
    if program.key in ("chrome", "edge", "webview2"):
        if _OTHER_EDGE.search(text):
            return True
        found_on = _CHROME_ON.search(text)
        return found_on is not None and another_system(found_on[1])
    if program.key in ("firefox", "thunderbird"):
        fixed = _MOZILLA_FIXED.search(text)
        elsewhere = rf"\b{_MOZILLA} (?:for|on) {_MOZILLA_SYSTEM}(?: ?<? ?[0-9.]+)?"
        if fixed is not None:
            rest = re.sub(elsewhere, "", fixed[0])
            if re.search(elsewhere, fixed[0]):  # "Firefox for iOS < 126" and nothing beside it
                return not re.search(rf"\b{_MOZILLA}(?: ESR)? ?<? ?[0-9]", rest)
        body = _DEMONSTRATED.sub("", _MOZILLA_FIXED.sub("", text))
        named = re.search(r"\bWindows\b|\bdesktop\b|\bFirefox and ", body)
        return bool(_MOZILLA_ELSEWHERE.search(body)) and not named
    return False


# -- the versions ---------------------------------------------------------------------------

_V = r"v?[0-9][0-9a-z._+-]*(?:[ _](?:update|beta|rc|alpha|milestone)[ _]?[0-9]*)?"
_OLDER = r"(?:prior|earlier|eariler|below|previous|older|lower|before)"
_BEFORE = r"(?:<|before|prior to|earlier than|older than)"
_FORMS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (kind, re.compile(pattern))
    for kind, pattern in (
        ("before", rf"(?:all )?(?:{_BEFORE}|fixed in) ?({_V})"),
        ("until", rf"(?:<=|up to(?: and including)?|(?:all )?prior and including) ?({_V})"),
        ("until", rf"({_V}) ?(?:,|and|or)? ?(?:all )?{_OLDER}(?: versions?| releases?)?"),
        ("branch before", rf"(?:all )?([0-9]+(?:\.[0-9]+)*)(?:\.x)+ ?{_BEFORE} ?({_V})"),
        ("from before", rf"(?:>= ?)?({_V}) ?(?:to ?)?{_BEFORE} ?({_V})"),
        ("from until", rf"(?:from )?({_V}?) ?(?:-| - | to |through|<=) ?({_V})"),
        ("branch", r"(?:all )?([0-9]+(?:\.[0-9]+)*)(?:\.[x*])+"),
        ("one", rf"=? ?({_V})"),
    )
)
_FIXED_IN = re.compile(r"fixed in [a-z ]*[0-9][0-9a-z.]* ?\(affected ([^)]*)\)")
_NO_BOUND = frozenset({"", "-", "0", "*", "n/a", "none", "unspecified"})
_NO_VERSION = _NO_BOUND | {"unknown", "all", "all versions"}
_UPDATE = re.compile(r"(alpha|beta|rc|milestone|m)[ ._-]?([0-9]*)")
_ARCHITECTURE = re.compile(
    r" ?\((?:x64|x86|win|windows|legacy|64-bit|32-bit|32 bit)[^)]*\)|\b32 bit\b"
)


@lru_cache(maxsize=200_000)
def _number(program: Program, text: str) -> str:
    """A version of the data in the form that ``compare`` orders, "" when it is none."""
    text = text.strip().lower().replace("\\", "")
    if text[:1] == "v" and text[1:2].isdigit():
        text = text[1:]
    if program.numbered_tests:  # 7-Zip 15.05 beta is 15.05: no final release has that number
        text = re.sub(r"[ ._-]?(?:alpha|beta)$", "", text)
    text = program.number(re.sub(r"\.windows\.", ".windows.", text))
    if " " in text or "_" in text:  # "9.0.0 milestone1", "5.60 beta 1"
        head, _, tail = text.replace("_", " ").partition(" ")
        update = _UPDATE.fullmatch(tail.strip())
        if update is None:
            return ""
        name = "m" if update[1].startswith("m") else update[1]
        text = f"{head}-{name}{update[2]}"
    return text if compare(text, text) == 0 else ""


def _branch(text: str) -> str:
    """The first version after a branch: 9 after "8.*", 2.581 after "2.580.x"."""
    have = numbers(text)
    return ".".join(map(str, (*have[:-1], have[-1] + 1))) if have else ""


def _read(program: Program, text: str) -> list[Span] | None:
    """The spans that a vendor's version text states; None when it cannot be read."""
    text = _ARCHITECTURE.sub("", re.sub(r"\s+", " ", text.lower().replace("\u2013", "-"))).strip()
    if found := _FIXED_IN.search(text):
        text = found[1]
    if another_system(text):
        return []
    spans: list[Span] = []
    text = re.sub(rf",? and (?=v?[0-9]|{_BEFORE} |(?:{program.label or '-'}))", ",", text)
    before = False  # "prior to 6.15.0, 8.14.0 and 10.14.0"
    for item in re.split(r"[;,|]", text):
        item = re.sub(r"^(?:and |affects? )", "", item.strip(" .:"))
        if program.beside and re.search(program.beside, item):
            continue
        if program.label:
            item = re.sub(rf"(?:^|(?<= ))(?:{program.label}) ?:?", "", item)
        item = re.sub(r"\b(?:all )?(?:supported )?versions?\b|\breleases?\b", " ", item)
        item = re.sub(r"\s+", " ", item).strip(" .:")
        if item in _NO_VERSION:
            continue
        if item in ("prior", "earlier", "and earlier", "and prior") and spans:
            spans[-1] = replace(spans[-1], start="")
            continue
        span = _one(program, item)
        if span is None:
            return None
        if before and span.single:
            span = Span(VENDOR, end=span.end)
        elif not span.start and not span.with_end:
            before = item[0] not in "v0123456789"
        spans.append(span)
    return spans


def _one(program: Program, item: str) -> Span | None:
    for kind, form in _FORMS:
        found = form.fullmatch(item)
        if found is None:
            continue
        dashed = kind == "from until" and "-" in item and " " not in item
        if dashed and (program.key == "imagemagick" or "." not in found[1]):
            continue  # 7.1.2-36 is one version
        if kind == "branch":
            end = _branch(found[1])
            return Span(VENDOR, start=found[1], end=end, branch=True) if end else None
        read = [_number(program, group) for group in found.groups()]
        if not all(read):
            continue
        match kind:
            case "before":
                return Span(VENDOR, end=read[0])
            case "until":
                return Span(VENDOR, end=read[0], with_end=True)
            case "one":
                return Span(VENDOR, start=read[0], end=read[0], with_end=True)
            case "from until":
                return Span(VENDOR, start=read[0], end=read[1], with_end=True)
            case _:
                return Span(VENDOR, start=read[0], end=read[1])
    return None


# -- the rows -------------------------------------------------------------------------------

_PROCESSORS = frozenset({"x86", "x64", "arm", "arm64", "itanium", "sparc"})


def _of_nvd(program: Program, row: Affected) -> Span | None:
    """None for a row without a version (it says nothing), and for another product's."""
    cpe = parse_cpe23(row.cpe)
    if cpe.part != "a" or cpe.sw_edition in program.other_editions:
        return None
    names = [name for name in row.platforms.split("|") if name]
    windows = any(name.startswith("microsoft:windows") for name in names)
    software = "" if cpe.target_sw in (ANY, NA) else cpe.target_sw.replace("_", " ")
    if software and not _SYSTEM.search(software) and not _WINDOWS.search(software):
        return None  # a package of the same name: "git" for Ruby
    elsewhere = bool(names) and not windows and row.platforms != ANY_PLATFORM
    elsewhere = elsewhere or bool(software and not _WINDOWS.search(software))
    elsewhere = elsewhere or cpe.target_hw in ("sparc", "itanium")
    elsewhere = elsewhere or another_system(cpe.edition.replace("_", " "))
    span = Span(
        NVD,
        elsewhere=elsewhere,
        named_windows=windows or bool(software),
        windows_alone=windows and not _SYSTEM.search(" ".join(names).replace("_", " ")),
        needs=row.conditional and not names,
        processor=cpe.target_hw in ("x86", "arm", "arm64"),
        edition="" if cpe.sw_edition in (ANY,) else cpe.sw_edition,
    )
    if row.version:
        update = "" if cpe.update in (ANY, NA) else cpe.update
        text = _number(program, f"{row.version} {update}".strip())
        text = text or _number(program, row.version)
        if not text:
            return None
        build = _is_one_build(program, update or row.version)
        return replace(span, start=text, end=text, with_end=True, one_build=build)
    return _bounded(program, row, span)


def _is_one_build(program: Program, text: str) -> bool:
    return program.one_build is not None and bool(program.one_build.search(text))


def _bounded(program: Program, row: Affected, span: Span) -> Span | None:
    """The span with the row's bounds; None when one cannot be read, or there is none."""
    start, end = row.start_incl or row.start_excl, row.end_incl or row.end_excl
    if start == "0" and row.source != "nvd":
        span = replace(span, from_zero=True)
    if start.lower() in _NO_BOUND:
        start = ""
    if end.lower() in _NO_BOUND:
        end = ""
    if end and (branch := re.fullmatch(r"([0-9]+(?:\.[0-9]+)*)\.[x*]", end)):
        first = _number(program, start) if start else ""
        after = _branch(branch[1])
        if not after:
            return None
        return replace(span, start=first or branch[1], end=after, branch=True)
    read = [bound and _number(program, _unlabelled(program, bound)) for bound in (start, end)]
    if (start and not read[0]) or (end and not read[1]) or not (start or end):
        return None
    if start and end and compare(read[0], read[1]) == 1:
        return None
    with_end = bool(row.end_incl) and bool(end)
    if read[0] == read[1] and not with_end:
        read[0] = ""  # Google writes "126.0.6478.182 before 126.0.6478.182" for all before it
    return replace(
        span, start=read[0], above_start=bool(row.start_excl), end=read[1], with_end=with_end
    )


def _unlabelled(program: Program, bound: str) -> str:
    """ "< 26.2.7" and "FortiClient 7.4.x" as bounds: the number alone."""
    bound = _ARCHITECTURE.sub("", bound.lower()).lstrip("<>= ").removesuffix(".x").strip(" .")
    return re.sub(rf"^(?:{program.label}) ?:?", "", bound).strip() if program.label else bound


def _of_vendor(program: Program, row: Affected, entry: int) -> list[Span] | None:
    names = [name.replace("_", " ") for name in row.platforms.split("|") if name]
    software = parse_cpe23(row.cpe).target_sw if row.cpe else ANY
    if not names and software not in (ANY, NA):
        names = [software.replace("_", " ")]
    spoken = " | ".join(names)
    base = Span(
        CISA if row.source.startswith("adp") else VENDOR,
        status=row.status,
        elsewhere=another_system(spoken),
        named_windows=bool(_WINDOWS.search(spoken)),
        entry=entry,
    )
    row = meant(row)
    if another_system(_shown(row)):
        return []
    if row.version:
        if row.end_incl or row.end_excl:
            row = replace(row, start_incl=row.start_incl or row.version, version="")
        else:
            read = _read(program, row.version)
            if read is None:
                return None
            return [
                replace(
                    base,
                    start=span.start,
                    end=span.end,
                    with_end=span.with_end,
                    branch=span.branch,
                    one_build=_is_one_build(program, row.version),
                )
                for span in read
            ]
    if not any((row.start_incl, row.start_excl, row.end_incl, row.end_excl)):
        return [base]  # every version: only what the other rows leave of it
    span = _bounded(program, row, base)
    if span is not None:
        return [span]
    texts = [row.start_incl or row.start_excl, row.end_incl or row.end_excl]
    return [] if all(text.lower() in _NO_BOUND for text in texts) else None


def _shown(row: Affected) -> str:
    return " ".join(
        part
        for part in (
            row.version,
            row.start_incl and f">= {row.start_incl}",
            row.start_excl and f"> {row.start_excl}",
            row.end_incl and f"<= {row.end_incl}",
            row.end_excl and f"< {row.end_excl}",
        )
        if part
    )


def _of_one_line(span: Span) -> bool:
    """Oracle's "5.6.34 and earlier and 5.7.16 and earlier" are the supported lines."""
    return span.source == VENDOR and not span.start


def _by_line(program: Program, spans: list[Span]) -> list[Span]:
    """Rows that name one release of a line and mean the older ones too."""
    if program.names_newest or program.own_lines:
        return [
            replace(span, start="", line=program.line(span.end))
            if span.status == "affected"
            and span.end
            and (_of_one_line(span) or (span.single and program.names_newest))
            else span
            for span in spans
        ]
    bounded = [s for s in spans if s.status == "affected" and s.end and not s.branch]
    if program.names_last and bounded and all(span.single for span in bounded):
        ends = {span.end for span in bounded}
        if len({program.line(end) for end in ends}) == len(ends):  # one release of each line
            return [
                replace(span, start="", line=program.line(span.end), last=True)
                if span.single and span.status == "affected"
                else span
                for span in spans
            ]
    return spans


# -- a flaw's text --------------------------------------------------------------------------

# The build in ImageMagick's "7.1.2-21" and Git's "2.53.0.windows.3". Not "7.0.1-7.0.5".
_BUILD = r"(?:-|\.windows\.)[0-9]+(?!\.?[0-9])"
_LISTED = rf"v?[0-9]+(?:\.[0-9]+)+[a-z]{{0,2}}(?:{_BUILD})?(?: ?\([^)]{{0,40}}\))?"
_NO_MORE = r"\.x| before| through| prior"
_TEXT_FIXED = re.compile(
    rf"(?:\b(?:before|prior to|earlier than|older than)|\bfixed in)(?: versions?| builds?)? "
    rf"(?P<list>(?>{_LISTED})(?:(?:, and |,? and |, or |, )(?>{_LISTED})(?!{_NO_MORE}))*)"
)
_NUMBER = re.compile(rf"(?<![0-9.])v?([0-9]+(?:\.[0-9]+)+[a-z]{{0,2}})({_BUILD})?(?![0-9a-z])")
_IS_FIXED = re.compile(r"\b(?:issue|vulnerability|flaw|bug) (?:is|was|has been) $")
_BETWEEN = re.compile(
    r"(?:versions?|releases?|builds?|for|on|windows|win32|x64|desktop|server|client|host|lts|weekly"
    r"|community|edition|the|and|in|or|is|are|all|pro|dc|reader|media|player|through|from|x|any"
    r"|branch(?:es)?|affected|vulnerable|package|binary|application|software|up|to|issue"
    r"|v?[0-9].*)"
)


def _nothing_else(text: str) -> bool:
    """Whether only words like "versions" and numbers stand between a name and "before"."""
    words = re.findall(r"[^\s,.\"'()&]+", text.lower())
    return all(_BETWEEN.fullmatch(word) for word in words)


def _fixed_by_text(program: Program, text: str) -> tuple[str, ...]:
    """The versions that a text calls fixed, when it says so of the program: "Git before
    2.24.1, 2.23.1". Its name must stand before them with nothing of another in between."""
    if not program.word:
        return ()
    word = re.compile(program.word, re.IGNORECASE)
    found: list[str] = []
    last = -1
    for one in _TEXT_FIXED.finditer(text):
        since = max([last, *(name.end() for name in word.finditer(text, 0, one.start()))])
        said = _IS_FIXED.search(text, 0, one.start()) is not None
        if since < 0 or not (said or _nothing_else(text[since : one.start()])):
            last = -1
            continue
        last = one.end()
        listed = re.sub(r"\([^)]*\)", "", one["list"])
        for number, build in _NUMBER.findall(listed):
            whole = _number(program, number + build)
            version = _number(program, number) if "-" in whole else whole
            if version and program.ours(version):
                found.append(version)
    return tuple(dict.fromkeys(found))


# -- loading --------------------------------------------------------------------------------


def _flaw(program: Program, record: CveRecord, rows: Sequence[Affected]) -> Flaw | None:
    spans: list[Span] = []
    unread: list[str] = []
    entries: dict[tuple[str, ...], int] = {}
    text = record.description
    if program.another is not None and program.another.search(text):
        return None
    vendors = [row for row in rows if row.source != "nvd"]
    by_nvd = [row for row in rows if row.source == "nvd"]
    for row in by_nvd:
        span = _of_nvd(program, row)
        if span is not None and (not span.end or program.ours(span.end)):
            spans.append(span)
    grouped: dict[int, list[Affected]] = {}
    for row in vendors:
        key = (row.source, row.vendor, row.product, row.platforms)
        grouped.setdefault(entries.setdefault(key, len(entries) + 1), []).append(row)
    for entry, own in grouped.items():
        for row in whole_ranges(own):
            if row.end_excl == "unspecified" and len(own) > 1:
                continue  # half of a range whose other half is the next row
            read = _of_vendor(program, row, entry)
            if read is None:
                unread.append(_shown(row))
                continue
            spans += [span for span in read if not span.end or program.ours(span.end)]
    if program.word:  # Fortinet: "FortiClientWindows 7.2 all versions"
        whole = re.compile(
            rf"((?:{program.word})[a-z ]*) ([0-9]{{1,9}}\.[0-9]{{1,9}}) all versions", re.I
        )
        for name, line in whole.findall(text):
            if not another_system(name):
                spans.append(Span(VENDOR, start=line, end=_branch(line), branch=True))
    spans = _by_line(program, list(dict.fromkeys(spans)))
    if not spans and not unread:
        return None
    mozilla = program.key in ("firefox", "thunderbird")
    return Flaw(
        record.cve_id,
        record,
        tuple(spans),
        tuple(unread),
        given_elsewhere(text, program),
        bool(_SYSTEM.search(_DEMONSTRATED.sub("", _MOZILLA_FIXED.sub("", text)))),
        () if mozilla else _fixed_by_text(program, text),
    )


def load(db: VulnDb, program: Program) -> ProgramData:
    """Everything the database knows of the program. Load it once for all hosts."""
    rows = db.affected_by_name(program.names)
    records = db.cve_texts(rows)
    flaws = []
    for cve_id, own in rows.items():
        record = records.get(cve_id)
        if record is None or record.state == "REJECTED":
            continue
        flaw = _flaw(program, record, own)
        if flaw is not None:
            flaws.append(flaw)
    rows_by_line = lines_of(db, program)
    lines = {name: line for name, line in rows_by_line.items() if name not in program.no_line}
    releases = _releases(program, flaws, rows_by_line.values())
    return ProgramData(program, tuple(flaws), releases, lines)


def lines_of(db: VulnDb, program: Program) -> dict[str, Line]:
    product = db.eol_product(program.eol) if program.eol else None
    releases = product.releases if product else ()
    return {one.name: Line(one) for one in releases}


def _releases(program: Program, flaws: Iterable[Flaw], lines: Iterable[Line]) -> tuple[str, ...]:
    """The versions that are known to be out, in order: each fix that is named, and the newest
    release of each line."""
    found = {_number(program, line.release.latest) for line in lines if line.release.latest}
    for flaw in flaws:
        if flaw.elsewhere:
            continue  # Chrome for Android has builds of its own
        # AnyDesk 9.0.6 stands in a text only.
        named = set() if program.eol or program.only_newest else set(flaw.fixed)
        for span in flaw.spans:
            if span.elsewhere:
                continue
            if span.status == "affected" and span.end and not span.with_end and not span.branch:
                named.add(span.end)
            if span.status == "unaffected" and span.start:
                named.add(span.start)
        found.update(in_order(named)[-1:] if program.only_newest else named)
    ours = [v for v in found if v and any(numbers(v)) and not is_prerelease(v) and program.ours(v)]
    found_once: list[str] = []
    for version in in_order(ours):
        if not found_once or compare(found_once[-1], version) != 0:
            found_once.append(version)
        elif len(numbers(version)) == program.parts:
            found_once[-1] = version  # Firefox 153.9.0 and not 153.9; 7-Zip 25.00 and not 25.0.0
    return tuple(found_once)


def in_order(versions: Iterable[str]) -> list[str]:
    """The oldest first. OpenSSL 1.1.1w is after 1.1.1k, and their numbers are the same."""

    def order(one: str, other: str) -> int:
        return compare(one, other) or (one > other) - (one < other)

    return sorted(set(versions), key=cmp_to_key(order))
