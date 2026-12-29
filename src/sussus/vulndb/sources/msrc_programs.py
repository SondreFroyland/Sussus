"""Microsoft's own programs in its Security Update Guide: their product names and builds.

The names and the texts of ``FixedBuild`` are from all 132 monthly documents of 2026-12-26,
not from memory. ``msrc.py`` walks through a document; here a name becomes a program and
its line, and a text becomes a build that ``versions.compare`` can order. What a row means
for a host is decided at match time.

A name that starts like one of these programs and is neither understood nor known to be
something else is stored as such: the hosts with that program are then "not settled" for
the flaw, never clean.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping

from sussus.vulndb.models import FIXED, PREVIEW, UNKNOWN_NAME

EDGE = "edge"
OFFICE = "office-ltsc-"
# A part of .NET that is delivered as a package of its own, with the package's name behind it.
# Its builds are the package's, not those of .NET.
PACKAGE = "dotnet-package:"

_ON_WINDOWS = r"(?: installed on Windows)?"
_LINE = r"[0-9]{1,4}\.[0-9]{1,4}"  # "10.0": never so long that int() refuses it
_CU = r"C(?:umulative )?U(?:pdate)? ?"
_SQL = re.compile(
    r"(?:Microsoft )?SQL Server (?P<year>2016|2017|2019|2022|2025)"
    r"(?: Service Pack (?P<before>[0-9]))? for x64-based Systems"
    r"(?: Service Pack (?P<pack>[0-9]))? \(?(?:(?P<gdr>GDR)|"
    r"(?P<azure>Azure Connect Feature Pack)|CU ?(?P<cu>[0-9]{0,3}))\)?(?: on Windows)?",
    re.IGNORECASE,
)
_EXCHANGE = re.compile(
    rf"(?:Microsoft )?Exchange Server (?P<year>2016|2019)(?: {_CU}(?P<cu>[0-9]{{1,3}}))?",
    re.IGNORECASE,
)
_EXCHANGE_SE = re.compile(
    rf"(?:Microsoft )?Exchange Server Subscription Edition (?:RTM|{_CU}(?P<cu>[0-9]{{1,3}}))",
    re.IGNORECASE,
)
_STUDIO = re.compile(
    r"(?:Microsoft )?Visual Studio (?P<year>2017|2019|2022|2026)"
    r"(?: version (?P<line>[0-9]{1,4}\.[0-9]{1,4}(?:\.[0-9]{1,4})?))?"
    r"(?: \(includes [0-9.]+ . [0-9.]+\))?",
    re.IGNORECASE,
)
# The program, and the pattern of its name with the line in the first group.
_BY_LINE = tuple(
    (program, re.compile(pattern, re.IGNORECASE))
    for program, pattern in (
        ("dotnet-runtime", rf"\.NET ({_LINE}) runtime installed on Windows"),
        ("dotnet", rf"\.NET (?:Core )?({_LINE})" + _ON_WINDOWS),
        ("dotnet", rf"\.NET Core SDK [0-9.]+ on \.NET Core ({_LINE})"),  # 2019
        ("aspnetcore", rf"ASP\.NET Core ({_LINE})" + _ON_WINDOWS),
        ("powershell", r"PowerShell (?:Core )?(7\.[0-9]{1,4})" + _ON_WINDOWS),
        ("office-ltsc-2021", r"(?:Microsoft )?Office LTSC 2021 for (?:32|64)-bit editions()"),
        ("office-ltsc-2024", r"(?:Microsoft )?Office LTSC 2024 for (?:32|64)-bit editions()"),
        (EDGE, r"(?:Microsoft )?Edge (?:\(Chromium-based\)|for Windows)( Extended Stable)?"),
    )
)
_PACKAGE = re.compile(
    rf"([A-Za-z][A-Za-z0-9]{{0,40}}(?:\.[A-Za-z0-9]{{1,40}}){{1,9}}) on \.NET ({_LINE})"
    r"(?:(?: runtime)? installed on Windows)?"
)

# How a name of one of them starts, by the program: "sql-server" for them all.
_LIKE = tuple(
    (family, re.compile(pattern, re.IGNORECASE))
    for family, pattern in (
        (EDGE, r"(?:Microsoft )?Edge\b"),
        ("dotnet", r"(?:Microsoft )?(?:\.NET (?:Core )?(?:SDK )?[0-9]|ASP\.NET Core\b)"),
        ("dotnet", r"[A-Za-z0-9.]+ on \.NET [0-9]"),
        ("visual-studio", r"(?:Microsoft )?Visual Studio 20"),
        ("powershell", r"(?:Microsoft )?PowerShell (?:Core )?[0-9]"),
        ("sql-server", r"(?:Microsoft )?SQL Server 20"),
        ("office-ltsc", r"(?:Microsoft )?Office LTSC\b"),
        ("exchange", r"(?:Microsoft )?Exchange Server\b"),
    )
)
# What starts like that and is something else: another system, a generation that is too old,
# a product with versions of its own, or a flaw that an update of Windows fixes.
_OTHER = re.compile(
    r"(?:Microsoft )?(?:.*\b(?:for|on) (?:Android|iOS|Linux|Mac(?: ?OS)?)\b.*"
    r"|ASP\.NET Core runtime and .* Linux tarballs.*"
    r"|Edge \(EdgeHTML-based\).*|Edge \(Chromium-based\) (?:in IE Mode .*|Updater)"
    r"|Edge Update Setup"
    r"|Visual Studio 201[0-5]\b.*|PowerShell Core 6\..*"
    r"|SQL Server 20(?:0[0-9]|1[0-4])\b.*"
    r"|SQL Server 20[0-9]{2} (?:Reporting Services|Big Data Clusters)"
    r"|Exchange Server 20(?:0[0-9]|1[0-3])\b.*)",
    re.IGNORECASE,
)

# The first numbers of every build of a program.
_SERIES: Mapping[str, tuple[int, ...]] = {
    "sql-server-2016": (13, 0),
    "sql-server-2017": (14, 0),
    "sql-server-2019": (15, 0),
    "sql-server-2022": (16, 0),
    "sql-server-2025": (17, 0),
    "visual-studio-2017": (15,),
    "visual-studio-2019": (16,),
    "visual-studio-2022": (17,),
    "visual-studio-2026": (18,),
    "exchange-2016": (15, 1),
    "exchange-2019": (15, 2),
    "exchange-se": (15, 2),
    "office-ltsc-2021": (16, 0),
    "office-ltsc-2024": (16, 0),
}
# The third number of a SQL Server build is 1050 to 2220 for security updates alone (GDR), and
# 3445 to 5075 with a cumulative one.
_FIRST_CU = 3000
_SP3 = {"SP3 GDR": 6, "SP3 Azure Connect": 7}  # thousands, SQL Server 2016
_OFFICE = {"office-ltsc-2021": 14, "office-ltsc-2024": 17}  # 14332 and 14334; 17932
# These have builds of four numbers, the others of three; a fourth is known from PowerShell
# ("7.5.10.0") and possible in a package.
_FOUR = (OFFICE, "sql-server-", "exchange-")
# The third number of an Edge build is 9 to 28 times the first one (89.0.774 to 159.0.4402),
# Chrome's is 49 times and more (91.0.4472, 112.0.5615): some rows name Chrome's.
_CHROME = 40

_AND = re.compile(r"\s*(?:[,;&\n]|\band\b|\bor\b)\s*", re.IGNORECASE)
_BUILD = re.compile(r"v?([0-9]{1,9}(?:\.[0-9]{1,9}){2,3})(?:-servicing[0-9.]*)?", re.IGNORECASE)
_EDGE_BUILD = re.compile(r"v?([0-9]{2,3}\.[0-9]{1,5}\.[0-9]{2,5}\.[0-9]{1,5})(?:/\.?[0-9]+)?")
# "145.3800.99" and "96.0 1954.29", which was 96.0.1054.29: only the first number is true.
_EDGE_VERSION = re.compile(r"v?([0-9]{2,3})\.")
_TEST_VERSION = re.compile(
    r"v?([0-9]{1,9}(?:\.[0-9]{1,9}){1,2})[- ](?:rc|preview|insiders|alpha|beta)[0-9. ]*",
    re.IGNORECASE,
)

ADDRESS = "a web address in place of the build"
NO_BUILD = "no build"
UNREADABLE = "a build that cannot be read"
ANOTHER = "another product's build"


def _clean(text: str) -> str:
    """Without the zero-width characters that a few values hold."""
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def program_product(name: str) -> tuple[str, str] | None:
    """(program, line) of a product name; the line is "" when the name has none.

    The line is the one Microsoft names: "17.14", "GDR", "CU27", "SP3 GDR", "Extended Stable".
    """
    text = " ".join(_clean(name).split())
    for program, pattern in _BY_LINE:
        if m := pattern.fullmatch(text):
            return program, (m[1] or "").strip()
    if m := _STUDIO.fullmatch(text):
        return f"visual-studio-{m['year']}", m["line"] or ""
    if m := _SQL.fullmatch(text):
        pack = m["before"] or m["pack"]
        update = "GDR" if m["gdr"] else "Azure Connect" if m["azure"] else f"CU{m['cu']}"
        return f"sql-server-{m['year']}", f"SP{pack} {update}" if pack else update
    if m := _EXCHANGE.fullmatch(text):
        return f"exchange-{m['year']}", f"CU{m['cu']}" if m["cu"] else ""
    if m := _EXCHANGE_SE.fullmatch(text):
        return "exchange-se", f"CU{m['cu']}" if m["cu"] else "RTM"
    if m := _PACKAGE.fullmatch(text):
        return PACKAGE + m[1], m[2]
    return None


def family_of(program: str) -> str:
    """ "visual-studio" for "visual-studio-2022" and for "?visual-studio"."""
    name = program.removeprefix(UNKNOWN_NAME)
    if name == "aspnetcore":
        return "dotnet"
    return next((family for family, _ in _LIKE if name.startswith(family)), name)


def looks_like_program(name: str) -> str:
    """What ``ProgramFix.program`` is for a name that starts like one of the programs, in a
    form ``program_product`` misses: "?sql-server". "" for any other name."""
    text = " ".join(_clean(name).split())
    if program_product(text) is not None or _OTHER.fullmatch(text):
        return ""
    return next((UNKNOWN_NAME + family for family, like in _LIKE if like.match(text)), "")


def program_builds(program: str, line: str, fixed: str) -> tuple[list[tuple[str, str]], str]:
    """The (state, build) pairs of a row's FixedBuild, never none, and why a build is "".

    One text can name several builds: "9.0.319, 9.0.122", one for each band of the SDK.
    A fix in a test version ("11.0.100-rc.3") names the release that it came before.
    Of an Edge build that is not Edge's own, the version is still true: "112".
    """
    text = _clean(fixed).strip()  # a few have a tab or a line break too
    if not text:
        return [(FIXED, "")], NO_BUILD
    if program == EDGE:
        return _edge_build(text)
    if program.startswith(OFFICE) and text.lower().startswith(("http://", "https://")):
        return [(FIXED, "")], ADDRESS  # until August 2026
    found: list[tuple[str, str]] = []
    why = ""
    for part in _AND.split(text):
        state, m = FIXED, _BUILD.fullmatch(part)
        if m is None:
            state, m = PREVIEW, _TEST_VERSION.fullmatch(part)
        numbers = tuple(int(n) for n in m[1].split(".")) if m else ()
        if not numbers or (program.startswith(_FOUR) and len(numbers) != 4):
            found, why = [*found, (FIXED, "")], UNREADABLE
        elif not _own_build(program, line, numbers):
            found, why = [*found, (FIXED, "")], why or ANOTHER
        else:
            found.append((state, ".".join(map(str, numbers))))  # Exchange: 15.01.2507.071
    return found, why


def _edge_build(text: str) -> tuple[list[tuple[str, str]], str]:
    if m := _EDGE_BUILD.fullmatch(text):
        numbers = [int(n) for n in m[1].split(".")]
        if numbers[2] <= numbers[0] * _CHROME:
            return [(FIXED, ".".join(map(str, numbers)))], ""
        return [(FIXED, str(numbers[0]))], ANOTHER
    version = _EDGE_VERSION.match(text)
    return [(FIXED, version[1] if version else "")], UNREADABLE


def _own_build(program: str, line: str, numbers: tuple[int, ...]) -> bool:
    """Whether a build can be the fix for that product.

    A few rows have the number of another one: 17.6.9 for Visual Studio 17.7 (every 17.7 is
    above it). A later line of the same program is a true answer: the flaw in Visual Studio
    16.4 is fixed in 16.11.55.
    """
    if program.startswith(PACKAGE):
        return True
    series = _SERIES.get(program, ())
    if numbers[: len(series)] != series:
        return False
    third = numbers[2] if len(numbers) > 2 else 0
    if program.startswith("sql-server-") and program != "sql-server-2016":
        # An update of the other branch would accuse, or clear, every server of this one.
        return (third < _FIRST_CU) == (line == "GDR")
    if program == "sql-server-2016" and line in _SP3:
        return third // 1000 == _SP3[line]
    if program.startswith(OFFICE):
        return third // 1000 == _OFFICE[program]
    if not line[:1].isdigit():
        return True
    own = tuple(int(n) for n in line.split("."))
    return numbers[0] == own[0] and numbers[: len(own)] >= own
