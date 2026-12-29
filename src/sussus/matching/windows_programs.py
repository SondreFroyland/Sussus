"""Which program an entry in Windows' list of installed programs is, and its version.

One row of ``PROGRAMS`` per program, written by hand (``docs/ssh-windows-programs.md``,
section 4). The name and the version of each were seen in a real registry
(docs/data-sources.md, "Names and versions seen in the list"). A program that is not in the
table is counted and never guessed, and no text from the host is ever passed on: what is
shown is the table's own name and the version that was read out of the entry.

The number in the list is often not the version: Python 3.11.9 stands there as
3.11.9150.0. So each row says where the version stands and how to read it. A version is
written the way ``versions.compare`` reads it: ImageMagick 7.1.2-25 is 7.1.2.25.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Literal

from sussus.matching.versions import MAX_VERSION_CHARS, is_prerelease, release_numbers

# Longer than any name in the list on a real machine; the patterns below are linear.
MAX_NAME_CHARS = 256
# Of one program on one host. A real one has a handful of Pythons; a list can be made up.
MAX_VERSIONS = 50

type Reader = Callable[[str, str], str]
type NotRead = Literal[
    "test_version",
    "not_read",
    "other_generation",
    "too_many",
    "elsewhere",  # the list shows it, and its version is read by a command of its own
    "no_builds",  # the vendor does not name the builds that have its fixes
]


@dataclass(frozen=True, slots=True)
class Program:
    key: str  # part of the findings' ids: never change one
    name: str  # what the report calls it
    entry: re.Pattern[str]  # the exact forms of the entry's name
    names: tuple[str, ...]  # "vendor:product" in NVD and in the CVE List
    resembles: re.Pattern[str]  # a name that may be this program in a form not known yet
    # Names that resemble it and are something else, or a part of it.
    others: re.Pattern[str] | None = None
    read: Reader = lambda _, version: version
    parts: int = 3  # how many parts the vendor's own release numbers have
    line: Callable[[str], str] = lambda _: ""  # the version line; "" when there is only one
    # Whether each line counts by itself: Acrobat 24.002.20759 is not later than 24.001.30123.
    tracks: bool = False
    # Lines inside another that get fixes of their own: TeamViewer 15.64 beside 15.84.
    kept: frozenset[str] = frozenset()
    # Oracle's "5.6.34 and earlier and 5.7.16 and earlier": each speaks of its own line.
    own_lines: bool = False
    # A vendor's or NVD's text in the form that versions.compare reads; "" when it says nothing.
    number: Callable[[str], str] = lambda text: text
    label: str = ""  # what vendors write before a version ("Oracle Java SE:"), a pattern
    # What a flaw's text calls the program, a pattern. "" when its texts name no versions.
    word: str = ""
    # A text with this in it is about another product in the same record.
    beside: str = ""
    # A flaw with this in its text is about another product, filed under this one's name.
    another: re.Pattern[str] | None = None
    ours: Callable[[str], bool] = lambda _: True  # whether it can be a version of this program
    show: Callable[[str], str] = lambda version: version
    # Oracle's "8u511" and VirtualBox' "7.0.22" cover everything older in the line too.
    names_newest: bool = False
    # A version text that means one build and not the release ("8u471-b50", "11.0.33.0.2").
    one_build: re.Pattern[str] | None = None
    # Node.js names the last affected release of each line and says nothing of the older ones.
    names_last: bool = False
    # A test version has a number of its own, and no final release followed (7-Zip 9.38).
    numbered_tests: bool = False
    eol: str = ""  # endoflife.date's product, "" when it has none
    # Its rows that are no version line: "2" stands for all of Jenkins' weekly releases.
    no_line: frozenset[str] = frozenset()
    # A flaw's fixes in the older lines are releases of the sources only: there is no Git for
    # Windows 2.50.2, and support dates of Git's own lines say nothing about it.
    only_newest: bool = False
    # No Windows installer is made once a line gets security fixes only (python.org).
    sources_only_at_the_end: bool = False
    # The data calls each version ended when the next one comes: never a finding (the ESR lines
    # of Firefox have dates of their own).
    ends_with_next: bool = False
    updates_itself: bool = False
    # An update can replace the program and leave the old version in the list.
    entry_can_stay: bool = False
    # A flaw that needs something the list does not show, or a part that the Windows
    # installer leaves out: a pattern for the flaw's text.
    absent_part: re.Pattern[str] | None = None
    # NVD's "sw_edition" of a sister product with versions of its own.
    other_editions: frozenset[str] = frozenset()
    unseen_part: re.Pattern[str] | None = None
    # -- Microsoft's own programs, which are judged by Microsoft's rows (matching/microsoft) --
    microsoft: tuple[str, ...] = ()  # the programs of ``vulndb/sources/msrc_programs.py``
    # The entry's key, for one whose name is in the host's language.
    by_key: re.Pattern[str] | None = None
    # The list's number is not the version: a command of its own reads it. The year that a
    # version belongs to, by which an entry of the list finds it.
    year: Callable[[str], str] | None = None
    build: Callable[[str], str] | None = None  # what an update is called, when not as ``show``
    # Whether one can go from a line to another one. None: upwards, to any.
    leads: Callable[[str, str], bool] | None = None
    # Its long-term lines are another channel, and no update of the ordinary ones, which each
    # end when the next one comes.
    channels: bool = False
    # Microsoft's release notes have flaws that its documents do not name for the program.
    has_more: bool = False
    # The parts that are installed one by one and run at their newest version: the entry's part.
    part: Callable[[str], str] = lambda _: ""


@dataclass(frozen=True, slots=True)
class Entry:
    """One entry of the list: only what Sussus asks the host for."""

    name: str
    version: str = ""
    key: str = ""


MAIN_PART = "runtime"
PARTS = {MAIN_PART: ".NET Runtime", "aspnetcore": "ASP.NET Core", "desktop": "Desktop Runtime"}


@dataclass(frozen=True, slots=True)
class Installed:
    program: Program
    version: str  # as versions.compare reads it
    line: str
    esr: bool = False  # Mozilla's slower edition
    part: str = ""  # which part of the program the entry is: "runtime x64"
    # The version of each part, for a program whose parts are installed one by one.
    parts: tuple[tuple[str, str], ...] = ()
    # The kind of processor that ``version`` is for, when the same part is newer for another.
    processor: str = ""
    # And the lowest version for each kind of processor: ("x64", "8.0.34"), ("x86", "8.0.20").
    processors: tuple[tuple[str, str], ...] = ()
    # Its main part was not seen, and a list was not read: it can be there, in any version.
    main_unread: bool = False

    @property
    def name(self) -> str:
        return f"{self.program.name} ESR" if self.esr else self.program.name

    @property
    def each_shown(self) -> tuple[str, ...]:
        """The version, or with parts that differ each of them: "8.0.20 (ASP.NET Core)" and
        "8.0.34 (.NET Runtime)". And "8.0.20 (x86)", when the one for x64 is newer."""
        parts = dict(self.parts)
        versions = sorted(set(parts.values()), key=numbers)
        having: dict[str, list[str]] = {}
        if len(versions) > 1:
            for v in versions:
                having[v] = [name for part, name in PARTS.items() if parts.get(part) == v]
        else:
            having[self.version] = []
        if self.processor:
            having[self.version].append(self.processor)
        return tuple(
            self.program.show(v) + (f" ({', '.join(names)})" if names else "")
            for v, names in having.items()
        )

    @property
    def shown(self) -> str:
        return " and ".join(self.each_shown)

    def of(self, part: str) -> str:
        """The version of a part, "" when it is not installed. ``part`` "": the main one."""
        if not self.parts:
            return self.version
        unknown = "" if part or self.main_unread else self.version
        return dict(self.parts).get(part or MAIN_PART, unknown)

    @property
    def update(self) -> str:
        """The release as the one to update to."""
        return (self.program.build or self.program.show)(self.version)


@dataclass(slots=True)
class Known:
    """What the table makes of a whole list."""

    installed: list[Installed] = field(default_factory=list)  # each version once
    not_compared: dict[str, NotRead] = field(default_factory=dict)  # by the table's name
    resembling: list[str] = field(default_factory=list)  # the table's names, never the host's
    unknown: int = 0


# -- reading a version ----------------------------------------------------------------------


def numbers(version: str) -> tuple[int, ...]:
    return release_numbers(version) or ()


def _first(count: int) -> Reader:
    """The first parts of the number in the list: the rest is the packager's."""
    return lambda _, version: ".".join(version.split(".")[:count])


def _named(pattern: str, otherwise: Reader = lambda _, __: "") -> Reader:
    """The version in the entry's name; the number in the list is another one, or missing."""
    compiled = re.compile(pattern)

    def read(name: str, version: str) -> str:
        found = compiled.search(name)
        return found[1] if found else otherwise(name, version)

    return read


def _python(name: str, version: str) -> str:
    """3.11.9150.0 is 3.11.9: patch x 1000, plus 150 in a final release (CPython's field3.py)."""
    if found := re.search(r"Python ([0-9]+\.[0-9]+\.[0-9]+)(?![0-9a-z])", name):
        return found[1]
    have = numbers(version)
    if len(have) < 3 or have[2] % 1000 != 150:
        return ""
    return f"{have[0]}.{have[1]}.{have[2] // 1000}"


def _openvpn(name: str, version: str) -> str:
    """2.6.1601 is 2.6.16, build 01. Before 2.6 the number counts something else."""
    if found := re.search(r"OpenVPN ([0-9]+\.[0-9]+\.[0-9]+)", name):
        return found[1]
    have = numbers(version)
    if len(have) < 3 or have[:2] < (2, 6) or have[2] < 100:
        return ""
    return f"{have[0]}.{have[1]}.{have[2] // 100}"


def _java8(name: str, version: str) -> str:
    """8.0.3910.13 is update 391."""
    if found := re.search(r"Update ([0-9]+)", name):
        return f"8.0.{found[1]}"
    have = numbers(version)
    return f"8.0.{have[2] // 10}" if len(have) > 2 and have[0] == 8 else ""


def _jenkins(name: str, version: str) -> str:
    """The name wins: 2.426.1 stands in the list as 2.255.4261."""
    found = re.search(r"Jenkins ([0-9]+(?:\.[0-9]+)+)$", name)
    have = numbers(found[1] if found else version)
    if len(have) > 2 and not have[2]:
        have = have[:2]
    return ".".join(map(str, have[:3]))


def _git(_: str, version: str) -> str:
    """2.56.1.2 is the second build of Git for Windows 2.56.1."""
    version = re.sub(r"-preview[0-9]{8}$", "", version)  # final releases until 2015
    return _git_number(version.replace(".windows.", "."))


def _imagemagick(name: str, version: str) -> str:
    """The number in the list can lack the last part: 7.0.8 for 7.0.8-12."""
    found = re.search(r"ImageMagick ([0-9]+(?:\.[0-9]+)+-[0-9]+)", name)
    return (found[1] if found else version).replace("-", ".")


def _track(version: str) -> str:
    """Acrobat's third part tells the track: 3xxxx classic, with its year, else continuous."""
    have = numbers(version)
    return f"classic {2000 + have[0]}" if len(have) > 2 and have[2] >= 30000 else ""


def is_esr(version: str) -> bool:
    """Whether a version of Firefox or Thunderbird is an ESR by its number: a release never has
    a second number (33.1 and 50.1 are the two that did), and an ESR has one from its second
    month on."""
    have = (*numbers(version), 0, 0)
    return have[0] >= 10 and have[1] > 0 and have[0] not in (33, 50)


def _mozilla_line(version: str) -> str:
    return str(numbers(version)[0]) if is_esr(version) else ""


def _line(count: int) -> Callable[[str], str]:
    def line(version: str) -> str:
        have = numbers(version)
        return ".".join(map(str, (*have, *(0,) * count)[:count]))

    return line


def _postgresql_line(version: str) -> str:
    return _line(1 if (numbers(version) or (0,))[0] >= 10 else 2)(version)


def _openssl_line(version: str) -> str:
    return _line(2 if (numbers(version) or (0,))[0] >= 3 else 3)(version)


def _jenkins_line(version: str) -> str:
    """A long-term release has three numbers, a weekly one two."""
    have = numbers(version)
    return f"{have[0]}.{have[1]}" if len(have) > 2 else "weekly"


def _teamviewer_line(version: str) -> str:
    """15.64 is kept for Windows 7 and 8 beside the later 15.x."""
    return "15.64" if numbers(version)[:2] == (15, 64) else _line(1)(version)


# SQL Server's service packs and branches, by the third number of the build
# (https://sqlserverbuilds.blogspot.com, and Microsoft's own rows). The highest that is not
# above it counts.
_SQL_PACKS: dict[str, tuple[tuple[int, str], ...]] = {
    "2008": ((0, ""), (2531, " SP1"), (4000, " SP2"), (5500, " SP3"), (6000, " SP4")),
    "2008 R2": ((0, ""), (2500, " SP1"), (4000, " SP2"), (6000, " SP3")),
    "2012": ((0, ""), (3000, " SP1"), (5058, " SP2"), (6020, " SP3"), (7001, " SP4")),
    "2014": ((0, ""), (4100, " SP1"), (5000, " SP2"), (6024, " SP3")),
    "2016": (
        (0, " GDR"),
        (2000, " CU"),
        (4000, " SP1 GDR"),
        (4400, " SP1 CU"),
        (5000, " SP2 GDR"),
        (5149, " SP2 CU"),
        (6300, " SP3 GDR"),
        (7000, " SP3 Azure Connect"),
    ),
    "2017": ((0, " GDR"), (3000, " CU")),
    "2019": ((0, " GDR"), (4000, " CU")),
    "2022": ((0, " GDR"), (4000, " CU")),
    "2025": ((0, " GDR"), (4000, " CU")),
}
SQL_YEARS = {
    11: "2012", 12: "2014", 13: "2016", 14: "2017", 15: "2019", 16: "2022", 17: "2025",
}  # fmt: skip
# The build of each year's first release. What is lower is a test version.
SQL_FIRST = {
    13: (13, 0, 1601, 5),
    14: (14, 0, 1000, 169),
    15: (15, 0, 2000, 5),
    16: (16, 0, 1000, 6),
    17: (17, 0, 1000, 7),
}


def sql_year(version: str) -> str:
    have = (*numbers(version), 0, 0)
    if have[0] == 10:
        return "2008 R2" if have[1] >= 50 else "2008"
    return SQL_YEARS.get(have[0], "")


def without_branch(line: str) -> str:
    """ "2016 SP3" of "2016 SP3 GDR": support ends for both branches on the same day."""
    return re.sub(r" (GDR|CU|Azure Connect)$", "", line)


def sql_line(version: str) -> str:
    """The year, the service pack and the branch: "2022 CU", "2016 SP3 GDR", "2014 SP3"."""
    year, have = sql_year(version), numbers(version)
    if len(have) < 3 or not year:
        return ""
    packs = _SQL_PACKS[year]
    return year + max(pack for pack in packs if pack[0] <= have[2])[1]


def sql_number(version: str) -> str:
    """13.3.6300.2 and 13.0.6300.2 are the same build: Microsoft writes the service pack as
    the second number too."""
    have = numbers(version)
    if len(have) != 4:
        return ""
    second = 50 if have[0] == 10 and have[1] >= 50 else 0
    return ".".join(map(str, (have[0], second, *have[2:])))


def _sql_leads(own: str, other: str) -> bool:
    """To the same year's Service Pack 3. A server on the security updates alone is never
    sent to the cumulative ones: there is no way back."""
    return own.startswith("2016 ") and "SP3" not in own and other == "2016 SP3 GDR"


def office_line(version: str) -> str:
    """The year of an Office LTSC, by the thousands of the build's third number."""
    have = (*numbers(version), 0, 0, 0)
    return {14: "2021", 17: "2024"}.get(have[2] // 1000, "")


def _never(own: str, other: str) -> bool:
    return False


def _dotnet_part(name: str) -> str:
    """Which runtime, and for which processor: each is installed by itself."""
    kind = "desktop" if "Windows Desktop" in name else MAIN_PART
    kind = "aspnetcore" if "ASP.NET" in name else kind
    found = re.search(r"\((x64|x86|arm64)\)$", name.lower())
    return f"{kind} {found[1] if found else ''}".strip()


def _studio(name: str, version: str) -> str:
    """17.14.46. The number with four parts is the installation's (17.14.38010.16)."""
    have = numbers(version)
    return version if len(have) == 3 and have[2] < 1000 else ""


# -- reading the data's texts ---------------------------------------------------------------


def _git_number(text: str) -> str:
    text = re.sub(r"\.windows\.([0-9]+)$|\(([0-9]+)\)$", lambda m: f".{m[1] or m[2]}", text)
    return f"{text}.1" if len(numbers(text)) == 3 and "-" not in text else text


def _imagemagick_number(text: str) -> str:
    return re.sub(r"(?<=[0-9])q(?:8|16)$", "", text).replace("-", ".")


def _python_number(text: str) -> str:
    names = {"a": "alpha", "b": "beta", "c": "rc", "rc": "rc"}
    return re.sub(r"(?<=[0-9])(a|b|c|rc)([0-9]+)$", lambda m: f"-{names[m[1]]}{m[2]}", text)


def _java_number(text: str) -> str:
    """8u511, 1.8.0_511 and "8 Update 511" are 8.0.511. 8u511-b51 is one build of it."""
    text = re.sub(r"[-_ ]?b[0-9]+$", "", text)
    if m := re.fullmatch(r"(?:1\.)?([0-9]+)(?:\.0)?(?:_|u| update[ _]?)([0-9]+)", text):
        return f"{m[1]}.0.{int(m[2])}"
    if m := re.fullmatch(r"1\.([0-9])\.0", text):
        return f"{m[1]}.0.0"
    return text


def _tomcat_number(text: str) -> str:
    return re.sub(r"^([0-9]+\.[0-9]+)\.0\.([0-9]+)$", r"\1.\2", text)  # 9.0.0.30 (CVE-2020-1938)


def _acrobat_number(text: str) -> str:
    return re.sub(r"^20(?=[12][0-9](?:\.|$))", "", text)  # 2020.009.20074


def _libreoffice_number(text: str) -> str:
    return re.sub(r"^([0-9]+)-([0-9]+)$", r"\1.\2", text.removesuffix(" series"))


def _openvpn_number(text: str) -> str:
    return re.sub(r"_(?=alpha|beta|rc)", "-", re.sub(r"-i[0-9]+$", "", text))


def _plex_number(text: str) -> str:
    return re.sub(r"-[0-9a-f]{7,12}$", "", text)  # a commit after the number


# -- the table ------------------------------------------------------------------------------

_BITS = r"( \((x64|x86|arm64|64-bit|32-bit|ARM 64-bit)\))?"
_LANGUAGE = r"( \([a-z0-9]{2,8} [a-zA-Z-]{2,12}\))?"  # "(x64 nb-NO)"
_JAVA = (
    "oracle:jre",
    "oracle:jdk",
    "sun:jre",
    "sun:jdk",
    "oracle_corporation:oracle_java_se",
    "oracle_corporation:java",
    "oracle_corporation:java_se_jdk_and_jre",
    "oracle_corporation:oracle_java_se_oracle_graalvm_for_jdk_oracle_graalvm_enterprise_edition",
)
_JAVA_LABEL = r"(?:oracle )?java(?: se)?(?: jdk and jre)?"
_NOT_JAVA = r"graalvm|embedded|management console|jrockit|-perf"
_PERFORMANCE_PACK = frozenset({"enterprise_performance_pack"})
_JAVA_BUILD = re.compile(r"u(?:pdate)?[0-9]+[-_]?b[0-9]+$|[0-9]+\.0\.[0-9]+\.0\.[0-9]+$")


def _pattern(text: str) -> re.Pattern[str]:
    return re.compile(text, re.IGNORECASE)


# "8.0.34", and "8.0.0 Release Candidate 2 Build rc.2.23480.2" of a test version
_DOTNET = (
    r"[0-9]+\.[0-9]+\.[0-9]+"
    r"(?: (?:RC|Release Candidate|Preview|Alpha|Beta)\b[^()]{0,60}?)?"
)
_ON = r" \((?:x64|x86|arm64)\)"
_CLICK_TO_RUN = r" - [a-z]{2,3}(?:-[a-z0-9]{2,8}){0,2}"  # behind the product in an entry's key

PROGRAMS: tuple[Program, ...] = (
    # Microsoft's own (section 9). WebView2 before Edge: its name can be in another language.
    Program(
        "webview2",
        "Microsoft Edge WebView2 Runtime",
        _pattern(r"Microsoft Edge WebView2(?: Runtime|-Laufzeit)"),
        ("google:chrome",),
        _pattern(r"Microsoft Edge WebView2\b"),
        by_key=_pattern(r"Microsoft EdgeWebView"),
        parts=4,
        ends_with_next=True,
        updates_itself=True,
        microsoft=("edge", "?edge"),
    ),
    Program(
        "edge",
        "Microsoft Edge",
        _pattern(r"Microsoft Edge"),
        ("google:chrome",),
        _pattern(r"Microsoft Edge\b"),
        others=_pattern(r"Microsoft Edge (Beta|Dev|Canary|SxS|Update).*"),
        parts=4,
        ends_with_next=True,
        updates_itself=True,
        microsoft=("edge", "?edge"),
    ),
    Program(
        "sql-server",
        "SQL Server",
        _pattern(r"SQL Server 20[0-9]{2}( R2)? Database Engine Services"),
        (),
        _pattern(r"SQL Server 20[0-9]{2}( R2)? Database Engine\b"),
        parts=4,
        line=sql_line,
        number=sql_number,
        show=lambda version: f"{sql_year(version)} ({version})",
        build=lambda version: version,
        eol="mssqlserver",
        microsoft=(
            *(f"sql-server-{year}" for year in (2016, 2017, 2019, 2022, 2025)),
            "?sql-server",
        ),
        year=sql_year,
        leads=_sql_leads,
    ),
    Program(
        "office-ltsc",
        "Microsoft Office LTSC",
        _pattern(r"Microsoft Office LTSC (Standard|Professional Plus) (2021|2024)" + _CLICK_TO_RUN),
        (),
        _pattern(r"Microsoft Office LTSC\b"),
        by_key=_pattern(r"(ProPlus|Standard)(SPLA)?(2021|2024)Volume" + _CLICK_TO_RUN),
        parts=4,
        line=office_line,
        show=lambda version: f"{office_line(version)} ({version})",
        build=lambda version: version,
        eol="office",
        microsoft=("office-ltsc-2021", "office-ltsc-2024", "?office-ltsc"),
        year=office_line,
        leads=_never,
    ),
    Program(
        "dotnet",
        ".NET",
        _pattern(
            rf"Microsoft (?:\.NET(?: Core)? Runtime - {_DOTNET}"
            rf"|Windows Desktop Runtime(?: -)? {_DOTNET}"
            rf"|ASP\.NET Core Runtime - {_DOTNET}"
            rf"|ASP\.NET Core {_DOTNET}(?: -)? Shared Framework){_ON}"
        ),
        ("microsoft:.net", "microsoft:.net_core", "microsoft:asp.net_core"),
        _pattern(
            r"Microsoft (?:\.NET(?: Core)? Runtime\b|Windows Desktop Runtime\b"
            r"|ASP\.NET Core Runtime\b|ASP\.NET Core [0-9.]+(?: -)? Shared Framework)"
        ),
        read=_named(r" ([0-9]+\.[0-9]+\.[0-9]+)(?= |$)"),
        line=_line(2),
        eol="dotnet",
        microsoft=("dotnet", "dotnet-runtime", "aspnetcore", "dotnet-package:%", "?dotnet"),
        part=_dotnet_part,
    ),
    *(
        Program(
            f"visual-studio-{year}",
            f"Visual Studio {year}",
            _pattern(rf"Visual Studio (Enterprise|Professional|Community) {year}"),
            (f"microsoft:visual_studio_{year}",),
            _pattern(rf"Visual Studio (Enterprise|Professional|Community) {year}\b"),
            read=_studio,
            line=_line(2),
            eol="visual-studio",
            microsoft=(f"visual-studio-{year}", "?visual-studio"),
            channels=True,
            has_more=True,
        )
        for year in (2022, 2026)
    ),
    Program(
        "powershell",
        "PowerShell",
        _pattern(r"PowerShell 7-(x64|x86|arm64)"),
        ("microsoft:powershell", "microsoft:powershell_core"),
        _pattern(r"PowerShell [7-9]\b"),
        read=_first(3),
        line=_line(2),
        eol="powershell",
        microsoft=("powershell", "?powershell"),
    ),
    # Browsers and mail
    Program(
        "chrome",
        "Google Chrome",
        _pattern(r"Google Chrome"),
        ("google:chrome",),
        _pattern(r"Google Chrome"),
        word="chrome",
        others=_pattern(r"Google Chrome (Beta|Dev|Canary|SxS).*"),
        parts=4,
        eol="chrome",
        ends_with_next=True,
        updates_itself=True,
    ),
    Program(
        "firefox",
        "Mozilla Firefox",
        _pattern(rf"Mozilla Firefox( [0-9.]+)?( ESR)?{_LANGUAGE}"),
        ("mozilla:firefox", "mozilla:firefox_esr", ":firefox", ":mozilla_firefox"),
        _pattern(r"Mozilla Firefox"),
        ours=lambda version: numbers(version)[0] < 1000,
        others=_pattern(r"Mozilla Firefox (Beta|Nightly|Developer).*"),
        read=lambda _, version: version.removesuffix("esr"),
        line=_mozilla_line,
        label=r"(?:mozilla )?firefox(?: esr)?|esr",
        eol="firefox",
        ends_with_next=True,
        updates_itself=True,
    ),
    Program(
        "thunderbird",
        "Mozilla Thunderbird",
        _pattern(rf"Mozilla Thunderbird( [0-9.]+)?( ESR)?{_LANGUAGE}"),
        ("mozilla:thunderbird", "mozilla:thunderbird_esr"),
        _pattern(r"Mozilla Thunderbird"),
        ours=lambda version: numbers(version)[0] < 1000,
        others=_pattern(r"Mozilla Thunderbird (Beta|Daily).*"),
        read=lambda _, version: version.removesuffix("esr"),
        line=_mozilla_line,
        label=r"(?:mozilla )?thunderbird(?: esr)?",
        updates_itself=True,
    ),
    # Documents
    Program(
        "acrobat",
        "Adobe Acrobat",
        _pattern(
            r"Adobe Acrobat( Reader)?( DC| 20[0-9]{2}| Classic)?( \(2015\))?( MUI)?( \(64-bit\))?"
            r"( - [^0-9]{1,40})?"
        ),
        (
            "adobe:acrobat",
            "adobe:acrobat_dc",
            "adobe:acrobat_reader",
            "adobe:acrobat_reader_dc",
            "adobe:acrobat_2017",
            "adobe:acrobat_reader_2017",
            "adobe:acrobat_2020",
            "adobe:acrobat_reader_2020",
            "adobe:acrobat_2024",
            "adobe:reader",
            "adobe:adobe_acrobat",
            "adobe:adobe_acrobat_and_reader",
            "adobe:acrobat_and_reader",
            "adobe_systems_incorporated:acrobat_reader",
            ":adobe_acrobat_and_reader",
        ),
        _pattern(r"Adobe (Acrobat|Reader)\b"),
        word="acrobat|reader",
        others=_pattern(r"Adobe (Acrobat|Reader).*(Update|Language|Font|Spelling|Dictionar).*"),
        read=lambda _, version: _acrobat_number(version),
        line=_track,
        number=_acrobat_number,
        label=r"(?:adobe )?(?:acrobat|reader)",
        ours=lambda version: 15 <= numbers(version)[0] < 40,
        updates_itself=True,
        tracks=True,
    ),
    Program(
        "foxit-reader",
        "Foxit PDF Reader",
        _pattern(r"Foxit (PDF )?Reader( [0-9.]+)?"),
        (
            "foxit:pdf_reader",
            "foxit:reader",
            "foxit:foxit_reader",
            "foxit:foxit_pdf_reader",
            "foxitsoftware:foxit_reader",
            "foxitsoftware:pdf_reader",
            "foxitsoftware:reader",
            "foxit_software:foxit_pdf_reader",
            "foxit_software:foxit_reader",
            "foxit_software:reader",
            "foxit_software_inc.:foxit_pdf_reader",
        ),
        _pattern(r"Foxit (PDF )?Reader"),
        word="reader",
        label=r"(?:foxit (?:software )?)*(?:pdf )?reader(?: for windows)?",
    ),
    Program(
        "libreoffice",
        "LibreOffice",
        _pattern(r"LibreOffice [0-9.]+"),
        (
            "libreoffice:libreoffice",
            "the_document_foundation:libreoffice",
            "document_foundation:libreoffice",
            "thedocumentfoundation:libreoffice",
            ":libreoffice",
        ),
        _pattern(r"LibreOffice\b"),
        word="libreoffice",
        others=_pattern(r"LibreOffice.*(Help Pack|SDK|Language Pack).*"),
        line=_line(2),
        number=_libreoffice_number,
        label=r"libreoffice",
        eol="libreoffice",
    ),
    # Tools
    Program(
        "7-zip",
        "7-Zip",
        _pattern(r"7-Zip [0-9.]+( beta)?( \([^)]{1,20}\))?"),
        ("7-zip:7-zip", "7-zip:7zip", "igor_pavlov:7-zip", "ipavlov:7-zip"),
        _pattern(r"7-?Zip\b"),
        word="7-?zip",
        read=_named(r"7-Zip ([0-9.]+)"),
        parts=2,
        numbered_tests=True,
    ),
    Program(
        "winrar",
        "WinRAR",
        _pattern(r"WinRAR( archiver| [0-9.]+( beta [0-9]+)?( \([^)]{1,20}\))?)?"),
        (
            "rarlab:winrar",
            "win-rar:winrar",
            "win.rar_gmbh:winrar",
            "check_point_software_technologies_ltd.:winrar",
        ),
        _pattern(r"WinRAR\b"),
        word="winrar",
        read=_named(r"WinRAR ([0-9.]+)", _first(2)),
        parts=2,
        label=r"winrar",
    ),
    Program(
        "notepad++",
        "Notepad++",
        _pattern(r"Notepad\+\+( \([^)]{1,20}\))?"),
        (
            "notepad-plus-plus:notepad\\+\\+",  # as NVD writes it
            "notepad-plus-plus:notepad++",
            "notepad-plus-plus:notepad-plus-plus",
            "notepad++:notepad++",
            "notepad++_project:notepad++",
            "don_ho:notepad++",
            ":notepad++",
        ),
        _pattern(r"Notepad\+\+"),
        word=r"notepad\+\+",
        parts=4,
        eol="notepad-plus-plus",
        ends_with_next=True,
    ),
    Program(
        "putty",
        "PuTTY",
        _pattern(r"PuTTY (release|version) [0-9.]+( \([^)]{1,20}\))?"),
        ("putty:putty", "simon_tatham:putty", ":putty"),
        _pattern(r"PuTTY\b"),
        word="putty",
        read=_named(r"(?:release|version) ([0-9.]+)"),
        parts=2,
        other_editions=frozenset({"development_snapshot"}),
        label=r"putty",
    ),
    Program(
        "winscp",
        "WinSCP",
        _pattern(r"WinSCP( [0-9.]+)?( (beta|RC))?"),
        ("winscp:winscp",),
        _pattern(r"WinSCP\b"),
        word="winscp",
        read=_first(3),
    ),
    Program(
        "keepass",
        "KeePass",
        _pattern(r"KeePass (Password Safe )?2[0-9.]+"),
        ("keepass:keepass", "keepass:password_safe", "keepass:keepass_password_safe", ":keepass"),
        _pattern(r"KeePass\b"),
        word="keepass(?: password safe)?",
        read=_first(3),
        ours=lambda version: numbers(version)[0] == 2,
    ),
    Program(
        "vlc",
        "VLC media player",
        _pattern(r"VLC media player( [0-9.]+)?"),
        ("videolan:vlc_media_player", "videolan:vlc", ":vlc_media_player", ":vlc"),
        _pattern(r"VLC\b"),
        word="vlc(?: media player)?",
        parts=4,
        label=r"vlc(?: media player)?",
    ),
    Program(
        "wireshark",
        "Wireshark",
        _pattern(r"Wireshark( [0-9.]+(rc[0-9]+)?)?( x64| arm64| \([^)]{1,20}\)| (64|32)-bit)?"),
        (
            "wireshark:wireshark",
            "wireshark_foundation:wireshark",
            "the_wireshark_foundation:wireshark",
            "sharkfest_foundation:wireshark",
        ),
        _pattern(r"Wireshark\b"),
        word="wireshark",
        read=_first(3),
        line=_line(2),
        label=r"wireshark",
        eol="wireshark",
    ),
    Program(
        "imagemagick",
        "ImageMagick",
        _pattern(r"ImageMagick 7\.[0-9.]+(-[0-9]+)?( [^0-9].*)?"),
        ("imagemagick:imagemagick", ":imagemagick"),
        _pattern(r"ImageMagick\b"),
        word="imagemagick",
        read=_imagemagick,
        parts=4,
        number=_imagemagick_number,
        label=r"imagemagick",
        # 14.10.2 is Magick.NET's.
        ours=lambda version: (7,) <= numbers(version)[:2] <= (7, 1),
        show=lambda version: re.sub(r"^(\d+\.\d+\.\d+)\.", r"\1-", version),
    ),
    # Used by other programs
    Program(
        "java-8",
        "Java",  # its versions say the rest: "8 Update 202"
        _pattern(r"(Java|Java SE Development Kit) 8( Update [0-9]+)?" + _BITS),
        _JAVA,
        _pattern(r"Java 8\b"),
        read=_java8,
        parts=3,
        line=_line(1),
        number=_java_number,
        label=_JAVA_LABEL,
        beside=_NOT_JAVA,
        other_editions=_PERFORMANCE_PACK,
        one_build=_JAVA_BUILD,
        ours=lambda version: numbers(version)[0] < 40,
        show=lambda version: f"8 Update {numbers(version)[2]}",
        names_newest=True,
        eol="oracle-jdk",
        own_lines=True,
    ),
    Program(
        "java",
        "Java (JDK)",
        _pattern(
            r"Java(\(TM\))? SE (Development Kit|Runtime Environment) [1-9][0-9][0-9.]*" + _BITS
        ),
        _JAVA,
        _pattern(r"Java(\(TM\))? (SE|[1-9][0-9])\b"),
        read=_named(r"(?:Kit|Environment) ([0-9.]+)"),
        parts=4,
        line=_line(1),
        number=_java_number,
        label=_JAVA_LABEL,
        beside=_NOT_JAVA,
        other_editions=_PERFORMANCE_PACK,
        one_build=_JAVA_BUILD,
        ours=lambda version: numbers(version)[0] < 40,
        names_newest=True,
        eol="oracle-jdk",
        own_lines=True,
    ),
    Program(
        "nodejs",
        "Node.js",
        _pattern(r"Node\.js"),
        (
            "nodejs:node.js",
            "nodejs:node",
            "nodejs:nodejs",
            "node.js:node.js",
            "joyent:node.js",
            "the_node.js_project:node.js",
        ),
        _pattern(r"Node\.?js\b"),
        word=r"node(?:\.?js)?\b",
        line=_line(1),
        label=r"node(?:\.?js)?",
        names_last=True,
        eol="nodejs",
    ),
    Program(
        "python",
        "Python",
        # The core and not the parts beside it: they have the same version, and any of them
        # alone is no Python.
        _pattern(r"Python [0-9]+\.[0-9]+\.[0-9]+(\w{1,8})?( Core Interpreter)?( \([^)]{1,30}\))?"),
        (
            "python:python",
            "python:cpython",
            "python_software_foundation:cpython",
            "python_software_foundation:python",
            "the_python_project:python",
            ":python",
        ),
        _pattern(r"Python [0-9]"),
        word=r"python\b",
        others=_pattern(r"Python [0-9.]+(\w{1,8})? [A-Za-z].*"),
        read=_python,
        line=_line(2),
        number=_python_number,
        label=r"c?python",
        ours=lambda version: (*numbers(version), 0, 0)[2] < 100,
        eol="python",
        sources_only_at_the_end=True,
    ),
    Program(
        "git",
        "Git",
        _pattern(r"Git( version [0-9.]+(-preview[0-9]+)?)?"),
        (
            "git-scm:git",
            "git:git",
            "git_project:git",
            "gitforwindows:git",
            "git-for-windows:git",
            "git_for_windows_project:git_for_windows",
            "microsoft_corporation:git",
            "j6t:git-gui",  # both come with it, and have its version
            "j6t:gitk",
        ),
        _pattern(r"Git (version|for Windows)\b"),
        word=r"\bgit(?: for windows)?\b",
        read=_git,
        line=_line(2),
        number=_git_number,
        only_newest=True,
        show=lambda version: version.removesuffix(".1") if version.count(".") == 3 else version,
    ),
    Program(
        "openssl",
        "OpenSSL",
        _pattern(r"OpenSSL (Light )?[0-9][0-9a-z.]*( Light| for ARM| FIPS)?" + _BITS),
        (
            "openssl:openssl",
            "openssl_software_foundation:openssl",
            "the_openssl_project:openssl",
            "openssl_projects:openssl_library",
        ),
        _pattern(r"OpenSSL (Light )?[0-9]"),
        word="openssl",
        read=_named(r"OpenSSL (?:Light )?([0-9][0-9a-z.]*)"),
        line=_openssl_line,
        label=r"openssl[ -]?",
        eol="openssl",
    ),
    Program(
        "docker-desktop",
        "Docker Desktop",
        _pattern(r"Docker Desktop"),
        ("docker:docker_desktop", "docker:desktop", "docker_inc.:docker_desktop"),
        _pattern(r"Docker Desktop"),
        word="docker desktop",
        read=_first(3),
        unseen_part=re.compile(
            r"WSL ?2 is (?:unaffected|not affected)"
            r"|only (?:affects |when using )?(?:the )?Hyper-V backend"
        ),
    ),
    # Servers
    Program(
        "mysql",
        "MySQL Server",
        _pattern(r"MySQL Server [0-9.]+"),
        (
            "oracle:mysql",
            "oracle:mysql_server",
            "oracle_corporation:mysql_server",
            "mysql:mysql",
            "mysql:mysql_server",
            "oracle:mysql_client",  # mysqldump and the others are in the server's package
            "oracle_corporation:mysql_client",
        ),
        _pattern(r"MySQL Server\b"),
        word="mysql(?: server)?",
        line=_line(2),
        label=r"mysql(?: server)?",
        eol="mysql",
        own_lines=True,
        # NVD files Oracle's other products under the server's name.
        another=re.compile(
            r"\bin the MySQL (?:Cluster|Shell(?: for VS Code)?|Connectors|Installer) product of\b"
        ),
    ),
    Program(
        "mariadb",
        "MariaDB",
        _pattern(r"MariaDB [0-9.]+" + _BITS),
        (
            "mariadb:mariadb",
            "mariadb:server",
            "mariadb:mariadb_server",
            "mariadb_foundation:mariadb_server",
            ":mariadb",
        ),
        _pattern(r"MariaDB [0-9]"),
        word="mariadb(?: server)?",
        read=_first(3),
        line=_line(2),
        label=r"mariadb(?: server)?",
        eol="mariadb",
        absent_part=re.compile(r"\bGalera\b|\bwsrep|\bsystemd\b", re.IGNORECASE),
    ),
    Program(
        "postgresql",
        "PostgreSQL",
        _pattern(r"PostgreSQL [0-9.]+ ?" + _BITS),
        (
            "postgresql:postgresql",
            "postgresql_global_development_group:postgresql",
            "the_postgresql_global_development_group:postgresql",
            "postgresql_project:postgresql",
            "the_postgresql_project:postgresql",
            ":postgresql",  # its own records name no vendor
        ),
        _pattern(r"PostgreSQL [0-9]"),
        word="postgres(?:ql)?",
        read=lambda _, version: version.partition("-")[0],
        parts=3,
        line=_postgresql_line,
        label=r"postgresql",
        ours=lambda version: numbers(version)[0] < 42,  # 42.7.7 is the JDBC driver
        eol="postgresql",
    ),
    Program(
        "mongodb",
        "MongoDB",
        _pattern(
            r"MongoDB [0-9.]+(-[a-z0-9]+)?( Enterprise)?( 2008R2Plus)?( SSL)?( \([^)]{1,20}\))?"
        ),
        (
            "mongodb:mongodb",
            "mongodb:mongodb_server",
            "mongodb_inc:mongodb_server",
            "mongodb_inc.:mongodb_server",
        ),
        _pattern(r"MongoDB [0-9]"),
        word="mongodb(?: server)?",
        read=_named(r"MongoDB ([0-9.]+)"),
        line=_line(2),
        label=r"mongodb(?: server)?",
        eol="mongodb",
        absent_part=re.compile(r"\bMongoDB Enterprise Server v|\bEnterprise builds of MongoDB\b"),
    ),
    Program(
        "tomcat",
        "Apache Tomcat",
        # "Apache Tomcat 9.0 Tomcat9 (remove only)" has the name of the service in it, which the
        # person who installs it chooses: with several on one machine it is another.
        _pattern(
            r"Apache Tomcat [0-9.]+( Tomcat[^ ]{0,40})?( \(remove only\))?"
            r"|Apache Tomcat [0-9.]+ [^ ].{0,80} \(remove only\)"
        ),
        (
            "apache:tomcat",
            "apache:apache_tomcat",
            "apache_tomcat:apache_tomcat",
            "apache_software_foundation:apache_tomcat",
        ),
        _pattern(r"Apache Tomcat\b"),
        word="tomcat",
        read=_first(3),
        line=_line(2),
        number=_tomcat_number,
        label=r"apache tomcat(?: [0-9.]+(?= ))?",
        eol="tomcat",
    ),
    Program(
        "jenkins",
        "Jenkins",
        _pattern(r"Jenkins( [0-9.]+)?"),
        ("jenkins:jenkins", "jenkins_project:jenkins", "cloudbees:jenkins"),
        _pattern(r"Jenkins\b"),
        word="jenkins",
        read=_jenkins,
        line=_jenkins_line,
        label=r"(?:jenkins )?(?:lts|weekly)|jenkins",
        ours=lambda version: numbers(version)[0] < 3 and (*numbers(version), 0)[1] < 1000,
        other_editions=frozenset({"enterprise"}),
        eol="jenkins",
        no_line=frozenset({"2"}),
        ends_with_next=True,
        entry_can_stay=True,
    ),
    # Remote access
    Program(
        "teamviewer",
        "TeamViewer",
        _pattern(r"TeamViewer( [0-9]+)?( Host)?( \(MSI Wrapper\))?"),
        (
            "teamviewer:teamviewer",
            "teamviewer:remote",
            "teamviewer:full_client",
            "teamviewer:full_client_v13.2",
            "teamviewer:full_client_v14.7",
            "teamviewer:full_client_v15.64_windows_7_8",
            "teamviewer:full_client_win7_8",
            "teamviewer:full_client_host_quicksupport_portable",
            "teamviewer:full_client_host_quicksupport_portable_for_windows_7_8",
            "teamviewer:full_client_host_quicksupport_portable_v13_for_windows",
            "teamviewer:full_client_host_quicksupport_v14_for_windows",
            "teamviewer:host",
            "teamviewer:host_v13.2",
            "teamviewer:host_v14.7",
            "teamviewer:host_v15.64_windows_7_8",
            "teamviewer:host_win7_8",
            "teamviewer:remote_client",
            "teamviewer:remote_full_client",
            "teamviewer:remote_host",
        ),
        _pattern(r"TeamViewer\b"),
        word="teamviewer",
        others=_pattern(r"TeamViewer (Meeting|Outlook|VPN|Patch|Printer).*"),
        line=_teamviewer_line,
        updates_itself=True,
        kept=frozenset({"15.64"}),
    ),
    Program(
        "anydesk",
        "AnyDesk",
        _pattern(r"AnyDesk( MSI|-[0-9a-f]{1,16}(_msi)?)?"),
        ("anydesk:anydesk",),
        _pattern(r"AnyDesk\b"),
        word="anydesk",
        read=lambda _, version: re.sub(r"^ad(_msi)? ", "", version),
        updates_itself=True,
    ),
    Program(
        "openvpn",
        "OpenVPN",
        _pattern(r"OpenVPN( [0-9][0-9a-z._]*(-I[0-9]+)?(-Win[0-9]+)?( [a-z0-9]{3,6})?)?"),
        (
            "openvpn:openvpn",
            "openvpn:openvpn2",
            "openvpn:openvpn_2",
            "openvpn:openvpn_2_community",
            "openvpn_technologies_inc:openvpn",
            "openvpn:openvpn-gui",  # with the version of the installer that has it
        ),
        _pattern(r"OpenVPN\b"),
        word="openvpn",
        others=_pattern(r"OpenVPN Connect.*"),
        read=_openvpn,
        line=_line(2),
        number=_openvpn_number,
        label=r"openvpn",
        ours=lambda version: numbers(version)[0] < 3,  # 3.x is OpenVPN Connect's
        eol="openvpn",
        one_build=re.compile(r"-i[0-9]+$", re.IGNORECASE),
        absent_part=re.compile(r"\b(?:mbed ?TLS|PolarSSL)\b", re.IGNORECASE),
    ),
    Program(
        "forticlient",
        "FortiClient",
        _pattern(r"FortiClient( VPN)?"),
        (
            "fortinet:forticlient",
            "forticlient:forticlient",
            "fortinet:forticlient_for_windows",
            "fortinet:forticlientwindows",
            "fortinet:forticlient_virtual_private_network",
            "fortinet:fortinet_forticlient",
            "fortinet:fortinet_forticlient_for_windows",
            "fortinet:fortinet_forticlientwindows",
            "fortinet:fortinet_forticlientwindows_forticlientems",
            "fortinet:fortinet_forticlientems_forticlientwindows_forticlientlinux_forticlientmac",
            "fortinet_inc.:forticlient_for_windows",
            "fortinet_inc.:forticlientwindows",
            "fortinet_inc.:fortinet_forticlientwindows",
        ),
        _pattern(r"FortiClient\b"),
        word="forticlient(?! ?ems)",
        others=_pattern(r"FortiClient ?(EMS|Enterprise|Endpoint).*"),
        read=_first(3),
        line=_line(2),
        label=r"forticlient ?(?:windows|for windows)?",
        beside=r"ems|linux|mac",
    ),
    # Other
    Program(
        "virtualbox",
        "Oracle VirtualBox",
        _pattern(r"Oracle (VM )?VirtualBox [0-9.]+"),
        (
            "oracle:vm_virtualbox",
            "oracle:virtualbox",
            "oracle_corporation:vm_virtualbox",
            "oracle_corporation:oracle_vm_virtualbox",
        ),
        _pattern(r"Oracle (VM )?VirtualBox\b"),
        word="virtualbox",
        others=_pattern(r"Oracle (VM )?VirtualBox Guest Additions.*"),
        read=_first(3),
        line=_line(2),
        label=r"(?:oracle )?(?:vm )?virtualbox",
        names_newest=True,
        eol="virtualbox",
        own_lines=True,
    ),
    Program(
        "plex",
        "Plex Media Server",
        _pattern(r"Plex Media Server( [0-9.]+)?" + _BITS),
        ("plex:media_server", "plex:plex_media_server", "plex:plex_media_server_windows"),
        _pattern(r"Plex Media Server\b"),
        word=r"plex media server|\bpms\b",
        parts=4,
        another=re.compile(r"\bplex\.tv backend\b"),  # Plex's own service
        number=_plex_number,
        updates_itself=True,
    ),
)

# Microsoft gives no build for the fixes in these. The first word that fits an entry's key.
NO_BUILDS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Microsoft 365 Apps", _pattern(r"[OM]365[a-z0-9]{0,40}Retail" + _CLICK_TO_RUN)),
    (
        "Microsoft Visio or Project",
        _pattern(r"(Visio|Project)[a-z0-9]{0,40}(Retail|Volume)" + _CLICK_TO_RUN),
    ),
    (
        "Microsoft Office in another edition than LTSC",
        _pattern(r"[a-z0-9]{3,40}(Retail|Volume)" + _CLICK_TO_RUN),
    ),
)
# Not in the table until one real entry is known (section 4 of the note), or old versions
# that were never seen in a list. Told of, and not judged.
WAITING: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Veeam Backup & Replication", _pattern(r"Veeam Backup")),
    ("VMware Tools", _pattern(r"VMware Tools\b")),
    ("ScreenConnect", _pattern(r"(ConnectWise )?ScreenConnect\b|ConnectWise Control\b")),
    ("PaperCut", _pattern(r"PaperCut\b")),
    ("MOVEit", _pattern(r"(Progress |Ipswitch )?MOVEit\b")),
    ("FortiClient EMS", _pattern(r"FortiClient ?(EMS|Enterprise|Endpoint)")),
    ("TeamCity", _pattern(r"(JetBrains )?TeamCity\b")),
    ("Serv-U", _pattern(r"(SolarWinds )?Serv-U\b")),
    ("SolarWinds Web Help Desk", _pattern(r"(SolarWinds )?Web Help Desk\b")),
    # Generations that the table does not cover.
    ("Java 5, 6 or 7", _pattern(r"Java(\(TM\))?( SE Development Kit)? [5-7]\b")),
    ("Adobe Acrobat or Reader 11 or older", _pattern(r"Adobe (Acrobat|Reader) ([6-9]|XI?)\b")),
    ("KeePass 1", _pattern(r"KeePass (Password Safe )?1\.")),
    ("ImageMagick 6", _pattern(r"ImageMagick 6\.")),
    ("Microsoft Exchange Server", _pattern(r"Microsoft Exchange Server\b")),
    ("SharePoint", _pattern(r"Microsoft SharePoint (Server|Foundation)\b")),
    (
        "Microsoft Office from before Click-to-Run",
        _pattern(
            r"Microsoft Office (Professional|Standard|Home|Enterprise|Small|Ultimate|Personal"
            r"|Basic)\b"
        ),
    ),
    ("SQL Server LocalDB", _pattern(r"(Microsoft )?SQL Server 20[0-9]{2} (Express )?LocalDB\b")),
    (
        "SQL Server Reporting Services",
        _pattern(
            r"(Microsoft )?(SQL Server (20[0-9]{2} )?|Power BI )Report(ing Services| Server)\b"
        ),
    ),
    ("SQL Server Analysis Services", _pattern(r"SQL Server 20[0-9]{2} Analysis Services$")),
    ("Visual Studio Build Tools", _pattern(r"Visual Studio Build Tools 20[0-9]{2}\b")),
    (
        "Visual Studio 2019 or older",
        _pattern(r"Visual Studio (Enterprise|Professional|Community|Ultimate|Premium) 201[0-9]\b"),
    ),
)

_TEST_VERSION = _pattern(
    r"(?<![a-z])(?:alpha|beta|rc|release candidate|preview|nightly|snapshot|canary)(?![a-z])"
    r"|[0-9](?:a|b|rc)[0-9]"
)


def recognise(name: str, key: str = "") -> Program | None:
    name = name.strip()
    if len(name) > MAX_NAME_CHARS or len(key) > MAX_NAME_CHARS:
        return None
    return next(
        (
            p
            for p in PROGRAMS
            if p.entry.fullmatch(name) or (p.by_key is not None and p.by_key.fullmatch(key))
        ),
        None,
    )


def at(program: Program, version: str) -> Installed:
    """A release of the program, as if it were installed."""
    esr = program.line is _mozilla_line and is_esr(version)
    return Installed(program, version, program.line(version), esr)


_BY_KEY = {program.key: program for program in PROGRAMS}


def program_named(key: str) -> Program:
    return _BY_KEY[key]


def stored(key: str, version: str, esr: bool, part: str = "") -> Installed | None:
    """A program as a scan stored it. None when it is no longer in the table."""
    program = _BY_KEY.get(key)
    if program is None:
        return None
    line = str(numbers(version)[0]) if esr else program.line(version)
    return Installed(program, version, line, esr, part)


def digits(line: str) -> tuple[int, ...]:
    """The numbers in a line's name: 2024 in Acrobat's "classic 2024"."""
    return tuple(int(part) for part in re.findall(r"[0-9]+", line))


def installed(program: Program, entry: Entry) -> Installed | NotRead:
    """The version that an entry of the program says is installed."""
    name, version = entry.name.strip(), entry.version.strip()
    if program.year is not None:
        return "elsewhere"
    if len(version) > MAX_VERSION_CHARS:
        return "not_read"
    final = re.sub(r"-preview[0-9]{8}$", "", version)  # Git's, until 2015
    if not program.numbered_tests and (
        _TEST_VERSION.search(re.sub(r"-preview[0-9]{8}$", "", name)) or _TEST_VERSION.search(final)
    ):
        return "test_version"
    found = program.read(name, version)
    if found[:1] in ("v", "V"):
        found = found[1:]
    if not any(numbers(found)):
        return "not_read"
    if not program.ours(found):
        return "other_generation"  # Acrobat 11 under a name without its number
    if is_prerelease(found):
        return "test_version"
    esr = program.line is _mozilla_line and (is_esr(found) or " ESR" in name.upper())
    line = str(numbers(found)[0]) if esr else program.line(found)
    return Installed(program, found, line, esr, program.part(name))


def known(entries: Iterable[Entry]) -> Known:
    """What Sussus knows of a host's list. An entry without a name is no program."""
    result = Known()
    resembling: dict[str, None] = {}
    seen: set[str] = set()
    versions: dict[Installed, None] = {}
    count: dict[str, int] = {}
    for entry in entries:
        name = entry.name.strip()
        if not name:
            continue
        program = recognise(name, entry.key)
        if program is None:
            if word := _without_builds(entry.key):
                result.not_compared.setdefault(word, "no_builds")
            elif word := _resembles(name):
                resembling[word] = None
            else:
                result.unknown += 1
            continue
        seen.add(program.name)
        one = installed(program, entry)
        if isinstance(one, str):
            result.not_compared.setdefault(_named_by(program, entry, one), one)
        elif one not in versions:
            count[program.key] = count.get(program.key, 0) + 1
            if count[program.key] > MAX_VERSIONS:
                result.not_compared.setdefault(program.name, "too_many")
            else:
                versions[one] = None
    result.installed = list(versions)
    result.resembling = [word for word in resembling if word not in seen]
    return result


def _named_by(program: Program, entry: Entry, why: NotRead) -> str:
    """The program's name, with the year for one whose version is read elsewhere, and with the
    line for a test version of .NET: the other lines beside it are judged."""
    if program.year is None:
        version = program.read(entry.name.strip(), entry.version.strip())
        apart = why == "test_version" and program.part(entry.name) and any(numbers(version))
        return with_line(program, program.line(version)) if apart else program.name
    text = entry.name if program.entry.fullmatch(entry.name.strip()) else entry.key
    found = re.search(r"20[0-9]{2}(?: R2)?", text)
    return with_year(program, found[0]) if found else program.name


def with_line(program: Program, line: str) -> str:
    """ ".NET 11.0", for ``Known.not_compared``: its lines are installed side by side."""
    return f"{program.name} {line}"


def with_year(program: Program, year: str) -> str:
    return f"{program.name} {year}"


def is_about(name: str, program: Program, line: str) -> bool:
    """Whether a name in ``Known.not_compared`` or ``Known.resembling`` can be the program of
    that version line."""
    if name in (program.name, f"{program.name} ESR"):
        return True
    rest = name.removeprefix(f"{program.name} ")  # the year, or the line of a .NET
    return rest != name and f"{line} ".startswith(f"{rest} ")


def _without_builds(key: str) -> str:
    if len(key) > MAX_NAME_CHARS:
        return ""
    return next((word for word, pattern in NO_BUILDS if pattern.fullmatch(key)), "")


def _resembles(name: str) -> str:
    """The table's own word for a program that the name may be, "" for none."""
    if len(name) > MAX_NAME_CHARS:
        return ""
    for word, pattern in WAITING:
        if pattern.match(name):
            return word
    for program in PROGRAMS:
        if program.resembles.match(name):
            return "" if program.others and program.others.fullmatch(name) else program.name
    return ""
