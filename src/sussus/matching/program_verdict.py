"""Whether an installed program has a flaw: the ten rules of ``docs/ssh-windows-programs.md``,
section 5.2.

The answers are ``affected``, ``possible`` (with the reason), ``not_affected`` and
``not_settled``: the data does not say, which is counted and never a finding. NVD decides,
and the vendor's own record fills in where NVD's does not reach the installed version.
Firefox and Thunderbird are judged by themselves: their flaws are lists of fixes, one for
each slower line (ESR) and one for the rest.

Nothing here reads a host or the database: see ``windows_programs.py`` and
``program_flaws.py``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Literal

from sussus.matching.program_flaws import (
    CISA,
    EXTENDED,
    NVD,
    ORDINARY,
    VENDOR,
    Answer,
    Flaw,
    ProgramData,
    Span,
    Why,
)
from sussus.matching.versions import compare
from sussus.matching.windows_programs import Installed, Program, is_esr, numbers


@dataclass(frozen=True, slots=True)
class Verdict:
    answer: Answer
    why: Why | None = None
    span: Span | None = None  # the row it rests on
    source: str = ""


_NO = Verdict("not_affected")


def _hit(span: Span, why: Why | None = None) -> Verdict:
    return Verdict("possible" if why else "affected", why, span, span.source)


def _open(why: Why, span: Span | None = None) -> Verdict:
    return Verdict("not_settled", why, span)


# -- one version against one span -----------------------------------------------------------


def _cut(installed: Installed, bound: str) -> str:
    """The installed number with as many parts as the vendor's releases have, or the bound:
    Foxit's 2026.2.1.39815 is not newer than "2026.2.1 and earlier"."""
    keep = max(installed.program.parts, len(bound.partition("-")[0].split(".")))
    return ".".join(installed.version.split(".")[:keep])


def _covers(span: Span, installed: Installed) -> bool:
    if span.line and span.line != installed.line:
        return False
    if installed.program.tracks and span.end and not _same_track(span, installed):
        return False
    if span.one_build and not _at_end(span, installed):
        return False  # an older release may have it too: nothing says so
    if span.start:
        order = compare(_cut(installed, span.start), span.start)
        if order is None or order < 0 or (order == 0 and span.above_start):
            return False
    if not span.end:
        return False
    if not span.with_end:
        return compare(installed.version, span.end) == -1
    order = compare(_cut(installed, span.end), span.end)
    return order is not None and order <= 0


def _same_track(span: Span, installed: Installed) -> bool:
    """Acrobat's classic 2020 is before 2024 in one count. The continuous track has its own."""
    return bool(installed.line) == bool(installed.program.line(span.end))


def _at_end(span: Span, installed: Installed) -> bool:
    return compare(_cut(installed, span.end), span.end) == 0


def _past(span: Span, installed: Installed) -> bool:
    """Whether the version is after the span's end, or is the fixed version itself."""
    if not span.end or span.branch:
        return False
    order = compare(_cut(installed, span.end), span.end)
    return order == 1 or (order == 0 and not span.with_end)


def _in_line(span: Span, installed: Installed) -> bool:
    """Whether the span ends in the version's own line."""
    program = installed.program
    return bool(span.end) and not span.branch and program.line(span.end) == installed.line


def _lines(program: Program, span: Span) -> set[str]:
    """The lines that a span names. "Before 8.0.0" does not name 8.0."""
    found = {program.line(span.start)} if span.start else set()
    if span.end and not span.branch:
        inside = span.with_end or any(numbers(span.end)[program.line(span.end).count(".") + 1 :])
        if inside:
            found.add(program.line(span.end))
    return found


def _below(line: str, other: str) -> bool:
    return numbers(line) < numbers(other)


def on_another(text: str) -> bool:
    """Whether the text gives the flaw to another system, and does not name Windows."""
    said = _ON_A_SYSTEM.search(_AND_ANOTHER.sub("", text)) is not None
    return said and not _FOR_ALL.search(text)


# -- a flaw for one version -----------------------------------------------------------------


@dataclass(slots=True)
class _Case:
    """One flaw against one installed version."""

    data: ProgramData
    installed: Installed
    flaw: Flaw
    nvd: list[Span] = field(init=False)
    vendor: list[Span] = field(init=False)
    # Answers that are the same for every row: a record can have thousands of them.
    _asked: dict[str, bool] = field(default_factory=dict)
    _named: list[Why | None] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.nvd = [span for span in self.flaw.of(NVD) if self._of_edition(span)]
        self.vendor = self.flaw.of(VENDOR)
        if not self.vendor and not self.flaw.unread:
            self.vendor = self.flaw.of(CISA)

    def _of_edition(self, span: Span) -> bool:
        """Jenkins' long-term and weekly releases are "lts" and "-" to NVD."""
        if self.data.program.key != "jenkins" or not span.edition:
            return True
        return (span.edition == "lts") == (self.installed.line != "weekly")

    def _once(self, question: str, ask: Callable[[], bool]) -> bool:
        if question not in self._asked:
            self._asked[question] = ask()
        return self._asked[question]

    @property
    def day(self) -> str:
        return self.flaw.record.published[:10]

    @property
    def alive(self) -> bool:
        """Whether the installed line got releases when the flaw was published."""
        return self.data.alive(self.installed.line, self.day)

    # Rule 1: other systems.

    def _here(self, spans: Iterable[Span]) -> list[Span]:
        return [span for span in spans if not span.elsewhere]

    def judge(self) -> Verdict:
        verdict = self._judge()
        if verdict.answer != "affected":
            return verdict
        return _hit(verdict.span, why) if verdict.span and (why := self._doubt()) else verdict

    def _doubt(self) -> Why | None:
        """Rule 10: what makes any sure answer a possible one."""
        text, program = self.flaw.record.description, self.data.program
        if "disputed" in self.flaw.record.tags or _DISPUTED.search(text):
            return Why.DISPUTED
        if program.absent_part is not None and program.absent_part.search(text):
            return Why.ABSENT_PART
        if program.unseen_part is not None and program.unseen_part.search(text):
            return Why.NEEDS_MORE
        if any(not _both_kinds(text, found[0]) for found in _PROCESSOR.finditer(text)):
            return Why.PROCESSOR
        if self.flaw.names_a_system and on_another(text):
            return Why.ANOTHER_SYSTEM
        since = [first or other for first, other in _SINCE.findall(text)]
        if since and all(compare(self.installed.version, first) == -1 for first in since):
            return Why.DISAGREE
        return None

    def _judge(self) -> Verdict:
        came = _UNAFFECTED_BEFORE.search(self.flaw.record.description)
        if came and compare(self.installed.version, came[1]) == -1:
            return _NO
        vendor_here = self._here(self.vendor)
        if self.vendor and not vendor_here and not self._for_windows():
            covers = any(_covers(span, self.installed) for span in self.vendor)
            # AnyDesk's record names Linux, where the flaw was shown; its text names no system.
            silent = not self.nvd and not self.flaw.names_a_system and not self.flaw.elsewhere
            return _open(Why.ANOTHER_SYSTEM) if covers and silent else _NO
        found = self._by_nvd()
        if found is not None:
            return found
        elsewhere = [span for span in self.nvd if span.elsewhere and _covers(span, self.installed)]
        if elsewhere:
            # NVD ties it to another system. The vendor may name none (7-Zip, CVE-2023-31102).
            named = [s for s in vendor_here if s.status == "affected"]
            hits = [span for span in named if _covers(span, self.installed)]
            speaks = self.flaw.names_a_system or self.flaw.elsewhere
            if any(s.named_windows for s in hits) or (not speaks and (hits or not named)):
                return _hit(elsewhere[0], Why.ANOTHER_SYSTEM)
            return _NO
        if self.flaw.elsewhere:
            return _NO
        beside = bool(self._here(self.nvd))
        return self._by_vendor(beside) or self._by_cisa_in_track() or self._leftover()

    def _for_windows(self) -> Span | None:
        """NVD's range of its own for Windows, when it reaches the version: a row with Windows
        alone, or one with Windows beside a row for the other system. Chrome's exploited
        CVE-2025-14174 is "on Mac" in the text, and NVD gives Windows another end."""
        here = self._here(self.nvd)
        apart = any(span.elsewhere for span in self.nvd)
        if not any(s.windows_alone or (apart and s.named_windows) for s in here):
            return None
        return next((span for span in here if _covers(span, self.installed)), None)

    # Rules 2, 3 and 4 from NVD's side.

    def _by_nvd(self) -> Verdict | None:
        hits = [s for s in self._here(self.nvd) if _covers(s, self.installed)]
        if not hits:
            return None
        doubts = [(self._reservation(span), span) for span in hits]
        why, span = next((d for d in doubts if d[0] is None), doubts[0])
        vendor = self._here(self.vendor)
        if self.flaw.elsewhere or (self.vendor and not vendor):
            own = self._for_windows()
            return _hit(own, Why.ANOTHER_SYSTEM) if own else _NO
        said = [s for s in vendor if self._vendor_says(s)]
        if any(s.from_zero or self._reaches(s) for s in said):
            return _hit(span, why)
        if said:
            return _hit(span, why or self._not_named(vendor))
        by_rows, by_text = self._cleared_by_rows(vendor), self._cleared_by_text()
        named = vendor or ([] if self._reaches(span) else self._here(self.nvd))
        if by_rows and (by_text or not self._reaches(span)):
            return _NO
        if by_rows or by_text:
            return _hit(span, Why.DISAGREE)
        return _hit(span, why or self._not_named(named))

    def _reaches(self, span: Span) -> bool:
        """Whether a range speaks of the installed line: it starts somewhere, or ends in it."""
        return bool(span.start) or not self.installed.line or _in_line(span, self.installed)

    def _vendor_says(self, span: Span) -> bool:
        return span.status == "affected" and _covers(span, self.installed)

    def _reservation(self, span: Span) -> Why | None:
        if span.needs:
            return Why.NEEDS_MORE
        if span.processor:
            return Why.PROCESSOR
        if span.branch and self.alive:
            return Why.NO_FIX_NAMED
        if span.one_build:
            return Why.ONE_BUILD
        if span.last and not _at_end(span, self.installed):
            return Why.NO_FIX_NAMED
        return None

    def _not_named(self, vendor: Sequence[Span]) -> Why | None:
        """Rule 4: the vendor names other supported lines and not the installed one."""
        line, program = self.installed.line, self.data.program
        if not line or not self.alive:
            return None
        ranges = [s for s in vendor if s.status == "affected" and not s.single]
        named = {line for span in ranges for line in _lines(program, span)}
        named.discard("")
        if not named or line in named or not any(_below(line, other) for other in named):
            return None
        return Why.OTHER_LINES

    def _cleared_by_rows(self, vendor: Sequence[Span]) -> bool:
        """Whether the vendor's record calls exactly this version fixed."""
        installed = self.installed
        if any(s.status != "unaffected" and _covers(s, installed) for s in vendor):
            return False
        for span in vendor:
            if span.status == "unaffected" and self._clears(span):
                return True
            if span.status != "affected" or span.single:
                continue
            own = installed.line and self.data.program.line(span.start) == installed.line
            if own and compare(installed.version, span.start) == -1:
                return True  # the vendor names this line from a later version on
            if not _past(span, installed):
                continue
            if _in_line(span, installed) if installed.line else not span.with_end:
                return True
        return False

    def _clears(self, span: Span) -> bool:
        """An unaffected row without an end reaches every later version."""
        installed = self.installed
        if span.end:
            return _covers(span, installed)
        return bool(span.start) and compare(_cut(installed, span.start), span.start) in (0, 1)

    def _own_text(self) -> list[str]:
        """The fixes in the flaw's text that are about the installed line."""
        have = numbers(self.installed.version)
        same = [v for v in self.flaw.fixed if numbers(v)[:2] == have[:2]]
        if same:
            return same
        line, program = self.installed.line, self.data.program
        if line:
            return [v for v in self.flaw.fixed if program.line(v) == line]
        return [v for v in self.flaw.fixed if numbers(v)[0] == have[0]]

    def _cleared_by_text(self) -> bool:
        return self._once("text", self._has_all_in_text)

    def _has_all_in_text(self) -> bool:
        fixes = self._own_text()
        return bool(fixes) and all(compare(self.installed.version, v) in (0, 1) for v in fixes)

    # Rules 2, 3 and 4 from the vendor's side, when NVD's rows do not cover the version.

    def _by_vendor(self, beside: bool) -> Verdict | None:
        """``beside``: NVD has rows for Windows, and they do not reach this version."""
        vendor = self._here(self.vendor)
        entries: dict[int, list[Span]] = {}
        for span in vendor:
            entries.setdefault(span.entry, []).append(span)
        found: list[Verdict] = []
        for own in (entries[entry] for entry in sorted(entries)):
            if any(s.status == "unaffected" and self._clears(s) for s in own):
                continue
            hits = [s for s in own if self._vendor_says(s)]
            found += [v for s in hits if (v := self._vendor_hit(s, vendor, beside)) is not None]
            if not hits and not beside and (older := self._older_than_fixed(own)):
                found.append(_hit(older))
        found.sort(key=lambda v: (v.answer == "not_settled", v.why is not None))
        return found[0] if found else None

    def _by_cisa_in_track(self) -> Verdict | None:
        """Adobe can name one track in its record, and NVD start at the wrong build of the
        other (CVE-2024-39383). CISA's row for the installed track is read then."""
        if not self.data.program.tracks:
            return None
        installed = self.installed
        by_nvd = [s for s in self._here(self.nvd) if _in_line(s, installed)]
        if any(_past(span, installed) for span in by_nvd):
            return None
        rows = [s for s in self._here(self.flaw.of(CISA)) if self._vendor_says(s)]
        found = next((s for s in rows if _in_line(s, installed)), None)
        return _hit(found, Why.DISAGREE) if found else None

    def _vendor_hit(self, span: Span, vendor: Sequence[Span], beside: bool) -> Verdict | None:
        installed, reaches = self.installed, self._reaches(span)
        whole = span.branch and installed.program.line(span.start) == installed.line
        in_line = _in_line(span, installed)
        if not whole and not in_line and self._once("passed", lambda: self._passed(vendor)):
            return None  # the vendor names a fix in this line, and the version has it
        why = self._reservation(span)
        if beside:
            if self._nvd_disagrees(span):
                return _hit(span, Why.DISAGREE)
            if self._fixed_by_nvd() and not in_line:
                return None  # NVD names the fix of this line; the vendor "v9.6 to v14"
            if not reaches or (why and span.branch):
                if self._fixed_by_nvd():
                    return None
                if self._later_only():  # the vendor says "everything before", and NVD does not
                    return _open(Why.DISAGREE, span) if span.from_zero else None
                return _hit(span, Why.ANOTHER_LINE)
        program = self.data.program
        if why is None and (program.tracks or installed.line in program.kept):
            why = None if in_line else Why.OTHER_LINES
        if why is None and self._cleared_by_text() and (beside or not reaches):
            why = Why.DISAGREE
        if why is None and not reaches and not span.from_zero:
            self._named = self._named or [self._not_named(vendor)]
            why = self._named[0]
        return _hit(span, why)

    def _passed(self, vendor: Sequence[Span]) -> bool:
        installed = self.installed
        ends = (s for s in vendor if s.status == "affected" and _in_line(s, installed))
        return any(_past(span, installed) for span in ends)

    def _nvd_disagrees(self, span: Span) -> bool:
        """Rule 3: NVD calls exactly this version fixed, and the vendor calls it affected."""
        return bool(span.end) and self._once("fixed by nvd at", self._fixed_here_by_nvd)

    def _fixed_here_by_nvd(self) -> bool:
        line = self.installed.line
        return any(
            _at_end(other, self.installed)
            and (not line or line in _lines(self.data.program, other))
            for other in self._here(self.nvd)
            if other.end and not other.with_end and not other.branch
        )

    def _fixed_by_nvd(self) -> bool:
        """Whether NVD names a fix in the installed line, or the only one there is."""
        return self._once("fixed by nvd", self._past_nvd)

    def _past_nvd(self) -> bool:
        here = [s for s in self._here(self.nvd) if s.end and not s.with_end and not s.branch]
        if self.installed.line:
            here = [s for s in here if _in_line(s, self.installed)]
        return any(_past(span, self.installed) for span in here)

    def _later_only(self) -> bool:
        """Whether everything NVD names starts above a version that was still maintained."""
        return self.alive and self._once("above", self._all_above)

    def _all_above(self) -> bool:
        here = self._here(self.nvd)
        return all(s.start and compare(s.start, self.installed.version) == 1 for s in here)

    def _older_than_fixed(self, own: Sequence[Span]) -> Span | None:
        """The vendor calls every version affected but those from its fixes on."""
        every = any(s.status == "affected" and not s.start and not s.end for s in own)
        others = [s for s in own if s.status == "affected" and (s.start or s.end)]
        fixes = [s for s in own if s.status == "unaffected" and s.start]
        if not every or others or not fixes:
            return None
        newest = max(fixes, key=lambda span: numbers(span.start))
        if compare(self.installed.version, newest.start) != -1:
            return None
        return Span(VENDOR, end=newest.start, entry=newest.entry)

    # What is left when no row covers the version.

    def _leftover(self) -> Verdict:
        installed, vendor = self.installed, self._here(self.vendor)
        here = [s for s in (*self._here(self.nvd), *vendor) if s.status == "affected"]
        fixes = self._own_text()
        later = [v for v in fixes if compare(installed.version, v) == -1]
        passed = [s for s in here if not s.single and _past(s, installed)]
        if installed.line:
            passed = [s for s in passed if _in_line(s, installed)]
        if later and len(later) == len(fixes) and passed:
            end = min(later, key=numbers)
            return _hit(Span(VENDOR, end=end), Why.ONLY_THE_TEXT)
        if any(s.status == "unaffected" and self._clears(s) for s in vendor):
            return _NO
        if self._cleared_by_rows(vendor) or self._fixed_by_nvd() or self._cleared_by_text():
            return _NO
        if any(self._may_reach(text) for text in self.flaw.unread) and not self.nvd:
            return _open(Why.NOT_READ)
        unknown = [s for s in vendor if s.status == "unknown" and _covers(s, installed)]
        starts = [
            s for s in here if s.start and not s.end and compare(installed.version, s.start) != -1
        ]
        if unknown or starts:
            return _open(Why.NO_END, (unknown or starts)[0])
        builds = [s for s in here if s.one_build and s.line in ("", installed.line)]
        if any(compare(installed.version, span.end) == -1 for span in builds):
            return _open(Why.ONE_BUILD, builds[0])
        if between := self._between(here):
            return _open(Why.LINE_NOT_NAMED, between)
        return self._single_versions(here)

    def _between(self, here: Sequence[Span]) -> Span | None:
        """A line that had ended when the flaw came out, and that nobody names, with affected
        ones on both sides: JDK 24 for a flaw in 21 and 25. The vendors name only the lines
        that they still support."""
        line, program = self.installed.line, self.data.program
        known = self.data.line(line) if line else None
        if known is None or not known.ended(self.day):
            return None
        ranges = [span for span in here if not span.single or program.names_newest]
        named = {line for span in ranges for line in _lines(program, span)} - {""}
        below = [other for other in named if _below(other, line)]
        above = [span for span in ranges if _below(line, program.line(span.end or span.start))]
        return above[0] if below and above and line not in named else None

    def _may_reach(self, text: str) -> bool:
        """Whether an unread text can be about the version: not when its highest number is
        lower."""
        have = numbers(self.installed.version)
        named = [
            tuple(int(part) for part in re.split(r"[._]", number))
            for number in re.findall(r"(?<![0-9.])[0-9]{1,9}(?:[._][0-9]{1,9})*", text)
        ]
        named = [
            (n[0] - 2000, *n[1:]) if have[0] < 40 and 2015 <= n[0] <= 2040 else n for n in named
        ]
        return not named or max(named) >= have[: max(len(max(named)), 1)]

    def _single_versions(self, here: Sequence[Span]) -> Verdict:
        """Only the versions that somebody tried are named. The older ones may have the flaw."""
        program, installed = self.data.program, self.installed
        if not here or not all(span.single for span in here):
            return _NO
        ends = {re.sub(r"(\.0)+$", "", span.end) for span in here}  # 6.11.0 and 6.11.0.0
        by_vendor = [span for span in here if span.source == VENDOR]
        if len(ends) > 1 and len(by_vendor) < len(here):
            return _NO  # NVD agrees that it is these versions and no other
        if len(ends) > 1:
            oldest = min(here, key=lambda span: numbers(span.end))
            newest = max(here, key=lambda span: numbers(span.end))
            inside = compare(installed.version, newest.end) == -1
            return _open(Why.SINGLE_VERSIONS, newest if inside else oldest)
        lines = [program.line(end) for end in ends]
        if installed.line not in lines and not by_vendor:
            return _NO  # NVD's old lists of another line say nothing about this one
        if len(lines) != len(set(lines)) and installed.line:
            return _NO
        newest = max(here, key=lambda span: numbers(span.end))
        if len(ends) > 1 and not installed.line:
            return _NO
        if compare(installed.version, newest.end) == -1:
            return _open(Why.SINGLE_VERSIONS, newest)
        return _NO


# "(3.14+, ...)" and "(Python 3.15+)": what came with a version cannot fail in an older one.
# GitHub writes "From 8.9.7 until 8.9.8, the updater can ..." and "Starting in version 2.44".
# "Starting with 4.39.0, Docker Desktop no longer ..." is a fix.
_SINCE = re.compile(
    r"(?<![0-9.])([0-9]+\.[0-9]+(?:\.[0-9]+)*)\+"
    r"|(?:\b(?:[Ff]rom(?= \S+ (?:until|and prior to)\b)|[Ss]tarting in"
    r"|(?:affected|vulnerable|present|introduced|exists?) since)|\(since)"
    r"(?: version)? v?([0-9]+\.[0-9]+(?:\.[0-9]+)*)(?![0-9])"
)
# "On Linux allows", "running on Solaris", "Use after free in iOS in Google Chrome". Not "in the
# Linux kernel" and "in FreeBSD": those name what else has the flaw.
_A_SYSTEM = (
    r"(?:Linux|mac ?OS|OS X|Mac|iOS|iPadOS|Android|Chrome ?OS|Debian|Red Hat|Ubuntu|Gentoo|Solaris"
    r"|FreeBSD|Unix)\b"
)
_ON_A_SYSTEM = re.compile(
    rf"\b(?:on|for|under) (?:the )?(?:other )?{_A_SYSTEM}"
    rf"|\bin {_A_SYSTEM}[\w ,]* in Google Chrome\b",
    re.IGNORECASE,
)
# "Foxit Reader before 10.1.1 (and before 4.1.1 on macOS)" is about Windows too.
_AND_ANOTHER = re.compile(r"\(and [^)]*\)")
_FOR_ALL = re.compile(r"\b(?:Windows|win32|desktop|all platforms|cross-platform)\b", re.IGNORECASE)
# "Versions before PostgreSQL 18 are unaffected."
_UNAFFECTED_BEFORE = re.compile(
    r"\b[Vv]ersions? (?:before|prior to) (?:[A-Za-z]+ )?([0-9]+(?:\.[0-9]+)*) (?:are|is) "
    r"(?:unaffected|not affected)\b"
)
# The second is VulDB's sentence.
_DISPUTED = re.compile(r"^\** ?DISPUTED\b|existence of this vulnerability is still doubted")
_PROCESSOR = re.compile(
    r"\b(?:on|for|with|only)\b[^.;]{0,40}?\b(?:ARM(?:64|32|v[0-9]\S*)?|AArch64|PowerPC\S*|PPC(?:64\w*)?"
    r"|POWER ?[0-9]+|MIPS\S*|RISC-?V|s390x?|SPARC\S*|Itanium|LoongArch\S*|x86-32"
    r"|32-bit (?:\w+ )?(?:builds?|systems?|platforms?|machines?|architectures?|targets?|processors?"
    r"|installations?|versions?|environments?|process(?:es)?|hosts?|Windows|ImageMagick))\b"
    r"(?! Windows)",
    re.IGNORECASE,
)


_OTHER_KIND = r"\b(?:64-bit|x64|x86[-_]64)\b"


def _both_kinds(text: str, found: str) -> bool:
    """Whether a text that names 32-bit builds gives the flaw to the 64-bit ones too."""
    return (
        "32-bit" in found
        and re.search(_OTHER_KIND, text) is not None
        and not re.search(rf"{_OTHER_KIND}[^.;]{{0,80}}\b(?:not|un)[ -]?(?:affected|vuln)", text)
        and not re.search(r"\bonly (?:on |in |affects )?32-bit", text)
    )


# -- Mozilla --------------------------------------------------------------------------------


@dataclass(slots=True)
class _Fixes:
    """The first fixed versions that one source names."""

    esr: dict[str, Span] = field(default_factory=dict)  # by line, the last fix of each
    release: Span | None = None  # the last one for the ordinary edition

    def __bool__(self) -> bool:
        return bool(self.esr) or self.release is not None


def _mozilla_fixes(spans: Iterable[Span]) -> _Fixes:
    """A fix is where an affected row ends, or where an unaffected one starts."""
    fixes = _Fixes()
    for span in spans:
        if span.status == "affected" and span.end:
            fix = span
        elif span.status == "unaffected" and span.start:
            fix = Span(span.source, end=span.start)
        else:
            continue
        line = str(numbers(fix.end)[0])
        if is_esr(fix.end) or span.edition == "esr":
            old = fixes.esr.get(line)
            if old is None or compare(fix.end, old.end) == 1:
                fixes.esr[line] = fix
        elif fixes.release is None or compare(fix.end, fixes.release.end) == 1:
            fixes.release = fix
    return fixes


_NOTHING = Span(VENDOR)


class _Mozilla(_Case):
    """Rule 6: a flaw is a list of fixes, and an old line is seldom named."""

    __slots__ = ()

    def _judge(self) -> Verdict:
        nvd = self._here(self.nvd)
        if self.flaw.elsewhere or (self.nvd and not nvd and self.flaw.names_a_system):
            return _NO
        vendor = _mozilla_fixes(self.vendor)
        named = [span for span in nvd if span.end]
        whole = named and not all(span.single for span in named)
        fixes = _mozilla_fixes(named) if whole else _Fixes()
        if self.installed.esr:
            return self._esr(vendor, fixes)
        return self._release(vendor, fixes)

    def _before(self, fix: Span | None) -> bool:
        if fix is None:
            return False
        order = compare(self.installed.version, fix.end)
        return order == -1 or (order == 0 and fix.with_end)

    def _esr(self, vendor: _Fixes, nvd: _Fixes) -> Verdict:
        line = self.installed.line
        if own := vendor.esr.get(line):
            if self._before(own):
                return _hit(own)
            other = nvd.esr.get(line)
            return _hit(other, Why.DISAGREE) if other and self._before(other) else _NO
        if own := nvd.esr.get(line):
            return _hit(own) if self._before(own) else _NO
        fixes = vendor or nvd
        if fixes.release and numbers(fixes.release.end)[0] <= int(line):
            return _NO  # fixed before this line began
        higher = [other for other in fixes.esr if _below(line, other)]
        if not higher and fixes.release is None:
            unread = any(self._may_reach(text) for text in self.flaw.unread)
            return _open(Why.NOT_READ) if unread and not fixes else _NO
        lower = [other for other in fixes.esr if _below(other, line)]
        if lower and not self.alive:
            return _hit(fixes.esr[max(lower, key=int)], Why.OTHER_LINES)
        return _open(Why.LINE_NOT_NAMED, fixes.release or fixes.esr[min(higher, key=int)])

    def _release(self, vendor: _Fixes, nvd: _Fixes) -> Verdict:
        installed = self.installed
        ordinary = [s for s in self._here(self.nvd) if s.edition != "esr"]
        by_nvd = next((s for s in ordinary if _covers(s, installed)), None)
        if not vendor:
            own = nvd.esr.get(str(numbers(installed.version)[0]))
            if by_nvd is None and own is not None and self._before(own):
                by_nvd = own
            return _hit(by_nvd, self._reservation(by_nvd)) if by_nvd else _NO
        own = vendor.esr.get(str(numbers(installed.version)[0]))
        if own is not None and self._before(own):
            return _hit(own)
        if any(s.status == "unaffected" and s.end and _covers(s, installed) for s in self.vendor):
            after = vendor.release is not None and numbers(vendor.release.end)[0]
            # Fixed in 161.0.2 and 162. "157 and 159" is a first fix and a second.
            if by_nvd is None and after and after > numbers(installed.version)[0] + 1:
                return _hit(vendor.release or _NOTHING, Why.DISAGREE)
            return _hit(by_nvd, Why.DISAGREE) if by_nvd else _NO
        if vendor.release is None:
            newest = max(vendor.esr.values(), key=lambda span: numbers(span.end))
            if not self._before(newest):
                return _NO
            # Thunderbird had no other edition than the slow one until 2024.
            only = self.data.program.key == "thunderbird" and numbers(installed.version)[0] < 129
            return _hit(newest, None if only else Why.ONLY_ESR)
        if not self._before(vendor.release):
            return _hit(by_nvd, Why.DISAGREE) if by_nvd else _NO
        if by_nvd is not None:
            return _hit(vendor.release, self._reservation(by_nvd))
        starts = [s for s in ordinary if s.end]
        later = bool(starts) and all(
            s.start and compare(installed.version, s.start) == -1 for s in starts
        )
        if later:
            return _hit(vendor.release, Why.DISAGREE)
        return _hit(vendor.release)

    def _doubt(self) -> Why | None:
        why = _Case._doubt(self)
        if why is None and self.nvd and not self._here(self.nvd):
            return Why.ANOTHER_SYSTEM
        if why is None and self.flaw.names_a_system:
            text = self.flaw.record.description
            if not re.search(r"\bWindows\b|\bdesktop\b", text):
                return Why.ANOTHER_SYSTEM
        return why


# -- the program ----------------------------------------------------------------------------

type TooHigh = Literal["too_high"]

EXTENDED_STABLE_WEEKS = 12


def is_too_high(data: ProgramData, installed: Installed) -> bool:
    """Rule 8: a number far above all that the data knows is another way of counting (or
    255.255.65535), and silence would look like "no known flaws"."""
    return numbers(installed.version)[0] > 2 * data.newest + 10


def is_extended_stable(data: ProgramData, installed: Installed, today: str) -> bool:
    """Rule 9: whether a Chrome is a build of the slower channel for companies.

    It stays on an older version for eight weeks and gets the fixes there, with builds that
    the data does not name. One build above the newest that is named is not enough: Google
    often gives Windows two, and the records name the lower.
    """
    if data.program.key != "chrome":
        return data.is_extended(installed.version)
    have = numbers(installed.version)
    named = [
        number
        for version in data.releases
        if len(number := numbers(version)) == 4 and number[0] == have[0]
    ]
    known = data.lines.get(str(have[0]))
    if len(have) != 4 or not named or known is None or not known.release.release_date:
        return False
    newest = max(named)
    if have[:3] < newest[:3] or (have[:3] == newest[:3] and have[3] <= newest[3] + 1):
        return False
    try:
        released = date.fromisoformat(known.release.release_date)
        limit = date.fromisoformat(today) - timedelta(weeks=EXTENDED_STABLE_WEEKS)
    except ValueError:
        return False
    return released > limit


@dataclass(slots=True)
class Judged:
    """What the data says of one installed version."""

    affected: list[tuple[Flaw, Verdict]] = field(default_factory=list)
    possible: list[tuple[Flaw, Verdict]] = field(default_factory=list)
    not_settled: list[tuple[Flaw, Verdict]] = field(default_factory=list)


_ORDER: tuple[Answer, ...] = ("affected", "possible", "not_settled")


def _settled(installed: Installed, flaw: Flaw, extended: bool) -> Verdict:
    """The answer of a flaw whose spans were made to be read as they stand."""
    line = EXTENDED if extended else installed.line or ORDINARY
    holding = [s for s in flaw.spans if _holds(s, installed.of(s.part), line)]
    found = min(holding, key=lambda span: _ORDER.index(span.answer), default=None)
    if found is None or found.answer == "not_settled":
        older = [s for s in flaw.spans if not s.part and _holds(s, installed.version, line)]
        hit = next((span for span in older if span.answer == "affected"), None)
        if hit is not None:  # by a part that is older than the one the vendor names
            return Verdict("possible", Why.PART_IS_OLDER, hit, hit.source)
        if installed.main_unread:  # what the data leaves open of it is still open
            found = found or min(older, key=lambda one: _ORDER.index(one.answer), default=None)
    return _NO if found is None else Verdict(found.answer, found.why, found, found.source)


def _holds(span: Span, version: str, line: str) -> bool:
    if not version or (span.line and span.line != line):
        return False
    if span.start and compare(version, span.start) not in (0, 1):
        return False
    return not span.end or compare(version, span.end) == -1


def judge(
    data: ProgramData, installed: Installed, flaw: Flaw, *, extended: bool = False
) -> Verdict:
    if flaw.settled:
        return _settled(installed, flaw, extended)
    case = _Mozilla if data.program.key in ("firefox", "thunderbird") else _Case
    verdict = case(data, installed, flaw).judge()
    span = verdict.span
    if not extended or span is None or verdict.answer not in ("affected", "possible"):
        return verdict
    newer = bool(span.end) and numbers(span.end)[0] > numbers(installed.version)[0]
    return _open(Why.EXTENDED_STABLE, span) if newer else verdict


def judge_all(data: ProgramData, installed: Installed, today: str) -> Judged | TooHigh:
    """Every flaw of the program against the installed version. ``today`` is the day of the
    scan, as an ISO date."""
    if is_too_high(data, installed):
        return "too_high"
    extended = is_extended_stable(data, installed, today)
    result = Judged()
    for flaw in data.flaws:
        verdict = judge(data, installed, flaw, extended=extended)
        if verdict.answer == "affected":
            result.affected.append((flaw, verdict))
        elif verdict.answer == "possible":
            result.possible.append((flaw, verdict))
        elif verdict.answer == "not_settled":
            result.not_settled.append((flaw, verdict))
    return result
