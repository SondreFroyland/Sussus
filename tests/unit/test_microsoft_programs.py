"""Microsoft's own programs (docs/ssh-windows-programs.md, section 9): measured answers on
Microsoft's real rows (tests/cases/windows_programs/microsoft.json), the two commands that read
what the list does not show, and what the host's answers say together."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from sussus.matching import microsoft
from sussus.matching.program_advice import Advisor
from sussus.matching.program_flaws import ProgramData, Why
from sussus.matching.program_verdict import Judged, judge_all
from sussus.matching.windows_programs import (
    MAX_VERSIONS,
    PROGRAMS,
    Entry,
    Installed,
    Program,
    at,
    installed,
    is_about,
    known,
    program_named,
    recognise,
)
from sussus.ssh.windows_programs import ListAnswer, ProgramList, read_lists
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import WindowsFix

from ..installed import (
    NO_SUCH_KEY,
    SQL_KEY,
    fill,
    program_answers,
    program_lines,
    program_list,
    read_case,
    reg_values,
)

CASES = read_case("microsoft.json")
OWN = [program for program in PROGRAMS if program.microsoft]
LINES = ("dotnet", "mssqlserver", "office", "powershell", "visual-studio")
TODAY = "2026-12-29"


def database(path: Path, records: Mapping[str, Any]) -> VulnDb:
    db = VulnDb(path)
    fill(db, records)
    with db.transaction():
        db.replace_eol([program_lines(name) for name in LINES])
    return db


@pytest.fixture(scope="module")
def real(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, ProgramData]]:
    with database(tmp_path_factory.mktemp("own") / "v.sqlite", CASES["records"]) as db:
        yield {program.key: microsoft.load(db, program) for program in OWN}


def answers(data: ProgramData, one: Installed) -> dict[str, tuple[str, Why | None]]:
    judged = judge_all(data, one, TODAY)
    assert isinstance(judged, Judged)
    return {
        flaw.cve_id: (answer, verdict.why)
        for answer, found in (
            ("hit", judged.affected),
            ("possible", judged.possible),
            ("undecided", judged.not_settled),
        )
        for flaw, verdict in found
    }


@pytest.mark.parametrize(
    "case", CASES["verdicts"], ids=lambda case: f"{case['program']} {case['version']} {case['cve']}"
)
def test_a_version_has_the_flaws_that_microsofts_rows_give_it(
    real: dict[str, ProgramData], case: dict[str, str]
) -> None:
    data = real[case["program"]]
    said = answers(data, at(data.program, case["version"]))
    assert said.get(case["cve"], ("no", None))[0] == case["expect"], case["about"]


def test_every_one_of_them_has_a_case() -> None:
    assert {case["program"] for case in CASES["verdicts"]} == {program.key for program in OWN}


@pytest.mark.parametrize(
    "case", CASES["readings"], ids=lambda case: f"{case['name']} {case['version']}"
)
def test_an_entry_is_one_of_them_or_a_part_that_is_not_judged(case: dict[str, str]) -> None:
    program = recognise(case["name"])
    assert (program.key if program else "none") == case["program"]
    if program is not None:
        found = installed(program, Entry(case["name"], case["version"]))
        assert (found if isinstance(found, str) else found.version) == case["read"]


# -- SQL Server and Office have a command of their own ------------------------------------------


def shown(lists: ProgramList) -> list[tuple[str, str, str]]:
    return [(i.program.key, i.version, i.line) for i in lists.whole().installed]


@pytest.mark.parametrize(
    ("key", "build", "read"),
    [
        (r"MSSQL16.SQLEXPRESS\Setup", "16.0.4325.4", "2022 CU"),
        (r"MSSQL16.SQLEXPRESS\Setup", "16.0.1000.6", "2022 GDR"),
        (r"MSSQL15.MSSQLSERVER\Setup", "15.0.2000.5", "2019 GDR"),
        (r"MSSQL14.A_B-1\Setup", "14.0.3456.2", "2017 CU"),
        (r"MSSQL13.X\Setup", "13.0.6300.2", "2016 SP3 GDR"),
        (r"MSSQL12.MSSQLSERVER\Setup", "12.0.6449.1", "2014 SP3"),
        (r"MSSQL10_50.MSSQLSERVER\Setup", "10.50.6785.2", "2008 R2 SP3"),
        # Parts of an instance keep the number that they were installed with.
        (r"MSSQL16.SQLEXPRESS\Setup\SQL_Engine_Core_Inst", "16.0.4325.4", ""),
        (r"MSSQL16.SQLEXPRESS\Setup\SQL_Engine_Core_Inst\1033", "16.0.1000.6", ""),
        (r"160\Bootstrap\Setup", "16.0.4325.4", ""),
        (r"SqlWriter\CurrentVersion", "16.0.1000.6", ""),
        (r"SharedManagementObjects\CurrentVersion", "13.2.5026.0", ""),
        (r"MSODBCSQL17\CurrentVersion", "17.10.6.1", ""),
        # Windows' own database, and a customer's that only looks like it.
        (r"MSSQL16.MICROSOFT##WID\Setup", "16.0.1000.6", ""),
        (r"MSSQL15.SQLWID\Setup", "15.0.2000.5", ""),
        (r"MSSQL16.SQLWIDGETS\Setup", "16.0.1000.6", "2022 GDR"),
        # The second byte of some letters is a backslash in the code pages of Japan and Taiwan.
        ("MSSQL16.\ufffd\\\ufffd\ufffd\\Setup", "16.0.1000.6", "2022 GDR"),
        ("MSSQL16.A\ufffd\\\\Setup", "16.0.1000.6", "2022 GDR"),
        ("MSSQL16.\ufffd\ufffd\\Setup\\Part\\Setup", "16.0.1000.6", ""),
    ],
)
def test_an_instance_is_read_from_its_own_key(key: str, build: str, read: str) -> None:
    lists = program_list([], sql={key: build})
    assert shown(lists) == ([("sql-server", build, read)] if read else [])
    assert lists.whole().not_compared == {}


@pytest.mark.parametrize(
    ("key", "build", "said"),
    [
        (r"MSSQL15E.LOCALDB\Setup", "15.0.4382.1", {"SQL Server LocalDB": "no_builds"}),
        (r"MSAS16.X\Setup", "16.0.4325.4", {"SQL Server Analysis Services": "no_builds"}),
        (r"MSRS13.X\Setup", "13.0.6500.1", {"SQL Server Reporting Services": "no_builds"}),
        (r"MSSQL.1\Setup", "9.4.5000", {"SQL Server 2005 or older": "no_builds"}),
        (r"MSSQL16.X\Setup", "15.0.4430.1", {"SQL Server 2022": "not_read"}),
        (r"MSSQL16.X\Setup", "unknown", {"SQL Server 2022": "not_read"}),
        (r"MSSQL16.X\Setup", "16.0.700.4", {"SQL Server 2022": "test_version"}),
        (r"MSSQL18.X\Setup", "18.0.1000.1", {"SQL Server": "other_generation"}),
    ],
)
def test_what_is_not_compared_is_told(key: str, build: str, said: dict[str, str]) -> None:
    lists = program_list([], sql={key: build})
    assert (shown(lists), lists.whole().not_compared) == ([], said)


def test_an_answer_with_thousands_of_instances_is_not_read_to_its_end() -> None:
    builds = {rf"MSSQL16.I{n}\Setup": f"16.0.4{n:04}.1" for n in range(5000)}
    whole = program_list([], sql=builds).whole()
    assert len(whole.installed) == MAX_VERSIONS
    assert whole.not_compared == {"SQL Server": "too_many"}


def test_the_names_of_the_instances_are_not_kept() -> None:
    """The customer chose them."""
    keys = {r"MSSQL16.PAYROLL\Setup": "16.0.4325.4", r"MSAS15.SECRETS\Setup": "15.0.1.1"}
    record = program_list([], sql=keys).record()
    assert "PAYROLL" not in repr(record) and "SECRETS" not in repr(record)
    loaded = ProgramList.load(record)
    assert loaded is not None and shown(loaded) == [("sql-server", "16.0.4325.4", "2022 CU")]


SQL_2019 = ("SQL Server 2019 Database Engine Services", "15.0.2000.5")
LTSC = ("Microsoft Office LTSC Professional Plus 2024 - en-us", "16.0.17932.20910")
BY_KEY = ("Ein ganz anderer Name", "16.0.17932.20910", "ProPlus2024Volume - de-de")
OFFICE = "Microsoft Office LTSC 2024"


def test_the_list_says_that_sql_server_is_there_and_not_which_version() -> None:
    """The list keeps the number of the installation, 15.0.2000.5, after every update."""
    alone = program_list([SQL_2019])
    assert (shown(alone), alone.whole().not_compared) == ([], {"SQL Server 2019": "elsewhere"})
    read = program_list([SQL_2019], sql={r"MSSQL15.X\Setup": "15.0.4430.1"})
    assert shown(read) == [("sql-server", "15.0.4430.1", "2019 CU")]
    assert read.whole().not_compared == {}
    # Another year's instance does not answer for this one.
    other = program_list([SQL_2019], sql={r"MSSQL16.X\Setup": "16.0.4325.4"})
    assert other.whole().not_compared == {"SQL Server 2019": "elsewhere"}


@pytest.mark.parametrize("entry", [LTSC, BY_KEY])
def test_offices_number_counts_for_the_edition_that_the_list_names(entry: Any) -> None:
    lists = program_list([entry], office="16.0.17932.21236")
    assert shown(lists) == [("office-ltsc", "16.0.17932.21236", "2024")]
    # Of another update channel, which gets other fixes.
    other = program_list([entry], office="16.0.20625.20254")
    assert (shown(other), other.whole().not_compared) == ([], {OFFICE: "no_builds"})
    nothing = program_list([entry])
    assert (shown(nothing), nothing.whole().not_compared) == ([], {OFFICE: "elsewhere"})
    # Without an LTSC edition in the list Office's number is nobody's.
    assert shown(program_list([], office="16.0.17932.21236")) == []


@pytest.mark.parametrize(
    ("key", "word"),
    [
        ("O365ProPlusRetail - en-us", "Microsoft 365 Apps"),
        ("HomeBusiness2024Retail - nb-no", "Microsoft Office in another edition than LTSC"),
        ("ProPlus2019Volume - en-us", "Microsoft Office in another edition than LTSC"),
        ("VisioPro2024Volume - en-us", "Microsoft Visio or Project"),
        ("ProjectStd2021Retail - nb-no", "Microsoft Visio or Project"),
    ],
)
def test_other_editions_of_office_are_not_compared(key: str, word: str) -> None:
    said = known([Entry("Whatever it is called there", "16.0.20625.20254", key)])
    assert (said.installed, said.not_compared) == ([], {word: "no_builds"})


def test_a_host_without_them_has_no_gap() -> None:
    """The commands then answer that there is no such key, as on most hosts."""
    lists = program_list([("7-Zip 26.01 (x64)", "26.01")])
    assert {name: view.reason for name, view in lists.builds.items()} == {
        "sql": "no_answer",
        "office": "no_answer",
    }
    assert lists.unread == {} and lists.whole().not_compared == {}


def test_an_answer_that_was_cut_is_a_gap() -> None:
    answers = program_answers([], sql={r"MSSQL16.X\Setup": "16.0.4325.4"})
    whole = answers["win-sql-builds"]
    answers["win-sql-builds"] = replace(whole, text=whole.text[: len(whole.text) // 2])
    assert set(read_lists(answers).unread) == {"sql"}
    # Refused, and with nothing in the list that needs it: as when the key is not there.
    answers["win-sql-builds"] = NO_SUCH_KEY
    assert read_lists(answers).unread == {}
    # Not run: the login ended before it.
    del answers["win-sql-builds"]
    assert read_lists(answers).unread == {"sql": "not_run"}


@pytest.mark.parametrize(
    "text",
    [
        reg_values({f"{SQL_KEY}\\MSSQL16.{'X' * 9000}\\Setup": "16.0.1.1"}, "PatchLevel"),
        reg_values({f"{SQL_KEY}\\MSSQL16.X\\Setup": "16." * 3000}, "PatchLevel"),
        reg_values({f"{SQL_KEY}\\MSSQL16.X\\Setup": "16.0.4325.4" + "9" * 5000}, "PatchLevel"),
        "\r\nEnd of search: 12 match(es) found.\r\n",
        "\x00\xff" * 500,
    ],
)
def test_no_answer_of_a_host_stops_the_reader(text: str) -> None:
    answers = program_answers([]) | {"win-sql-builds": ListAnswer(text, 0)}
    lists = read_lists(answers)
    assert shown(lists) == [] and ProgramList.load(lists.record()) is not None


# -- .NET is installed in parts ------------------------------------------------------------------


def parts(*names: str) -> list[tuple[str, tuple[tuple[str, str], ...], str]]:
    found = program_list([(name, "80.64.63230") for name in names]).whole().installed
    return [(i.version, i.parts, i.shown) for i in found]


def test_a_program_runs_with_the_newest_patch_of_its_line() -> None:
    entries = [
        "Microsoft .NET Runtime - 8.0.0 (x64)",
        "Microsoft .NET Runtime - 8.0.34 (x64)",
        "Microsoft .NET Runtime - 10.0.16 (x64)",
    ]
    assert [(version, said) for version, _, said in parts(*entries)] == [
        ("8.0.34", "8.0.34"),
        ("10.0.16", "10.0.16"),
    ]


@pytest.mark.parametrize(
    ("names", "said"),
    [
        ((".NET Runtime - 8.0.34 (x64)", ".NET Runtime - 8.0.20 (x86)"), "8.0.20 (x86)"),
        ((".NET Runtime - 8.0.20 (x64)", ".NET Runtime - 8.0.20 (x86)"), "8.0.20"),
        ((".NET Runtime - 8.0.20 (x86)",), "8.0.20"),
        # Two old ones, and a third that was updated.
        (
            (
                ".NET Runtime - 8.0.20 (x86)",
                ".NET Runtime - 8.0.20 (x64)",
                ".NET Runtime - 8.0.34 (arm64)",
            ),
            "8.0.20 (x64 and x86)",
        ),
        (
            (
                ".NET Runtime - 8.0.34 (x64)",
                ".NET Runtime - 8.0.34 (x86)",
                "ASP.NET Core Runtime - 8.0.34 (x64)",
                "ASP.NET Core Runtime - 8.0.20 (x86)",
            ),
            "8.0.20 (ASP.NET Core, x86) and 8.0.34 (.NET Runtime)",
        ),
    ],
)
def test_each_kind_of_processor_has_its_own_runtime(names: tuple[str, ...], said: str) -> None:
    ((version, _, shown_as),) = parts(*(f"Microsoft {name}" for name in names))
    assert (version, shown_as) == ("8.0.20", said)


def test_a_part_that_was_not_updated_is_told_by_its_name() -> None:
    ((version, _, said),) = parts(
        "Microsoft .NET Runtime - 8.0.34 (x64)",
        "Microsoft ASP.NET Core Runtime - 8.0.20 (x64)",
    )
    assert version == "8.0.20"
    assert said == "8.0.20 (ASP.NET Core) and 8.0.34 (.NET Runtime)"


@pytest.mark.parametrize("words", ["RC 2", "Release Candidate 2", "Preview 1"])
def test_a_test_version_is_not_judged_as_the_release(words: str) -> None:
    whole = program_list([(f"Microsoft .NET Runtime - 11.0.0 {words} (x64)", "88.1.1")]).whole()
    assert (whole.installed, whole.not_compared) == ([], {".NET 11.0": "test_version"})


def test_a_test_version_whose_name_does_not_say_so() -> None:
    """The desktop runtime of 11.0.0 RC 2 calls itself "11.0.0"."""
    whole = program_list([("Microsoft Windows Desktop Runtime - 11.0.0 (x64)", "11.0.0.1")]).whole()
    assert (whole.installed, whole.not_compared) == ([], {".NET 11.0": "test_version"})


# -- which name in a gap is about which program ---------------------------------------------------


@pytest.mark.parametrize(
    ("name", "key", "line", "about"),
    [
        ("SQL Server 2022", "sql-server", "2022 CU", True),
        ("SQL Server 2019", "sql-server", "2022 CU", False),
        ("SQL Server 2008", "sql-server", "2008 R2 SP3", True),
        ("SQL Server LocalDB", "sql-server", "2022 CU", False),
        ("SQL Server", "sql-server", "2022 CU", True),
        ("Microsoft Office LTSC 2024", "office-ltsc", "2024", True),
        ("Microsoft Office LTSC 2021", "office-ltsc", "2024", False),
        ("Microsoft Edge", "edge", "", True),
        ("Microsoft Edge WebView2 Runtime", "edge", "", False),
        ("Mozilla Firefox ESR", "firefox", "", True),
        # The lines of .NET are installed side by side: a test version is of its own only.
        (".NET 11.0", "dotnet", "11.0", True),
        (".NET 11.0", "dotnet", "8.0", False),
        (".NET 1.0", "dotnet", "10.0", False),
        (".NET", "dotnet", "8.0", True),
    ],
)
def test_a_name_in_a_gap_is_about_its_own_program(
    name: str, key: str, line: str, about: bool
) -> None:
    assert is_about(name, program_named(key), line) is about


# -- what the rows of the developer tools leave out -----------------------------------------------


def said_of(
    path: Path, key: str, version: str, *fixes: tuple[str, ...], day: str, title: str = "A flaw"
) -> dict[str, tuple[str, Why | None]]:
    """What one flaw with these rows is for a version: (program, line, state, build)."""
    record = {
        "microsoft": [f"{day[:7]}-doc", day, "", title],
        "published": day,
        "rows": [],
        "fixes": [
            [name, line, f"{day[:7]}-doc", day[:7], state, build, ""]
            for name, line, state, build in fixes
        ],
    }
    with database(path, {"CVE-2026-1000": record}) as db:
        data = microsoft.load(db, program_named(key))
        return answers(data, at(data.program, version))


def test_the_newest_release_is_the_highest_that_either_source_names(tmp_path: Path) -> None:
    """The end-of-life data can be a release behind. Then the fix was "not out yet"."""
    newest = next(
        one.latest for one in program_lines("visual-studio").releases if one.name == "17.14"
    )
    later = f"17.14.{int(newest.rpartition('.')[2]) + 1}"
    rows = {
        "CVE-2026-1000": {
            "microsoft": ["2026-Dec", "2026-12-20", "", "A flaw"],
            "rows": [],
            "fixes": [["visual-studio-2022", "17.14", "2026-Dec", "2026-12", "fixed", later, ""]],
        }
    }
    with database(tmp_path / "v.sqlite", rows) as db:
        data = microsoft.load(db, program_named("visual-studio-2022"))
        installed_now = at(data.program, newest)
        advice = Advisor(data, TODAY).advise(installed_now)
        assert data.latest("17.14") == later and not Advisor(data, TODAY).is_newest(installed_now)
    assert advice is not None and advice.version == later and not advice.left


def test_a_fix_from_after_the_end_of_a_line_is_not_its_last_release(tmp_path: Path) -> None:
    last = next(one for one in program_lines("dotnet").releases if one.name == "6")
    rows = {
        "CVE-2026-1000": {
            "microsoft": ["2026-Dec", "2026-12-08", "", "A flaw"],
            "rows": [],
            "fixes": [["aspnetcore", "6.0", "2026-Dec", "2026-12", "fixed", "6.0.99", ""]],
        }
    }
    with database(tmp_path / "v.sqlite", rows) as db:
        assert microsoft.load(db, program_named("dotnet")).latest("6.0") == last.latest


@pytest.mark.parametrize(
    ("title", "runtime_has_it"),
    [
        ("ASP.NET Core Denial of Service Vulnerability", False),
        ("Microsoft ASP.NET Core Security Feature Bypass Vulnerability", False),
        (".NET and ASP.NET Core Denial of Service Vulnerability", True),
        (".NET Denial of Service Vulnerability", True),
    ],
)
@pytest.mark.parametrize("name", ["dotnet", "dotnet-runtime"])
def test_a_flaw_in_aspnet_core_is_in_that_part_only(
    tmp_path: Path, title: str, runtime_has_it: bool, name: str
) -> None:
    rows = {
        "CVE-2026-1000": {
            "microsoft": ["2026-Dec", "2026-12-08", "", title],
            "rows": [],
            "fixes": [[name, "10.0", "2026-Dec", "2026-12", "fixed", "10.0.16", ""]],
        }
    }
    runtime = "Microsoft .NET Runtime - {} (x64)"
    aspnetcore = "Microsoft ASP.NET Core Runtime - {} (x64)"
    with database(tmp_path / "v.sqlite", rows) as db:
        data = microsoft.load(db, program_named("dotnet"))

        def of(*entries: str) -> tuple[str, Why | None] | None:
            found = program_list([(entry, "80.1.1") for entry in entries])
            return answers(data, found.whole().installed[0]).get("CVE-2026-1000")

        only_runtime = of(runtime.format("10.0.15"))
        old_part = of(runtime.format("10.0.16"), aspnetcore.format("10.0.15"))
        old_runtime = of(runtime.format("10.0.15"), aspnetcore.format("10.0.16"))
    if runtime_has_it:
        assert only_runtime == ("hit", None) and old_part is not None and old_part[0] == "possible"
    else:
        assert only_runtime is old_runtime is None and old_part == ("hit", None)


def test_a_flaw_of_dotnet_framework_too_is_in_the_runtime_whatever_its_title(
    tmp_path: Path,
) -> None:
    """CVE-2026-96233 is called "ASP.NET Core Denial of Service", and .NET Framework has it."""
    rows = {
        "CVE-2026-1000": {
            "microsoft": ["2026-Dec", "2026-12-08", "", "ASP.NET Core Denial of Service"],
            "rows": [],
            "fixes": [["dotnet", "10.0", "2026-Dec", "2026-12", "fixed", "10.0.16", ""]],
        }
    }
    runtime = program_list([("Microsoft .NET Runtime - 10.0.15 (x64)", "80.60.1")])
    (installed,) = runtime.whole().installed
    with database(tmp_path / "v.sqlite", rows) as db:
        assert not answers(microsoft.load(db, program_named("dotnet")), installed)
        fix = WindowsFix(
            "2026-Dec",
            "2026-12",
            "server-2022",
            "",
            "CVE-2026-1000",
            "dotnet-4.8",
            0,
            "5140000",
            ".NET Framework",
        )
        with db.transaction():
            db.replace_windows_fixes("2026-Dec", [fix])
        said = answers(microsoft.load(db, program_named("dotnet")), installed)
    assert said == {"CVE-2026-1000": ("hit", None)}


def test_the_newest_build_counts_from_the_month_that_named_it_first(tmp_path: Path) -> None:
    rows = {
        f"CVE-2026-100{n}": {
            "microsoft": [f"2026-{month}", "2026-10-13", "", "A flaw"],
            "rows": [],
            "fixes": [
                ["sql-server-2022", "CU", f"2026-{month}", f"2026-{n}", "fixed", "16.0.4335.5", ""]
            ],
        }
        for n, month in ((10, "Oct"), (11, "Nov"), (12, "Dec"))
    }
    with database(tmp_path / "v.sqlite", rows) as db:
        assert microsoft.load(db, program_named("sql-server")).lines["2022 CU"].last_fix == (
            "2026-10"
        )


def test_an_old_document_that_names_a_new_build_does_not_date_it(tmp_path: Path) -> None:
    """2024-01 names the updates of September 2025 for a flaw in a library."""
    months = [("Jan", 2024, "16.0.4335.5"), ("Oct", 2025, "16.0.4225.2"), ("Sep", 2026, "")]
    months.append(("Nov", 2026, "16.0.4335.5"))
    names = {"Jan": "01", "Oct": "10", "Sep": "09", "Nov": "11"}
    rows = {
        f"CVE-2026-10{number:02}": {
            "microsoft": [f"{year}-{month}", f"{year}-{names[month]}-13", "", "A flaw"],
            "rows": [],
            "fixes": [
                [
                    *("sql-server-2022", "CU", f"{year}-{month}", f"{year}-{names[month]}"),
                    *("fixed", build or "16.0.4240.1", ""),
                ]
            ],
        }
        for number, (month, year, build) in enumerate(months)
    }
    with database(tmp_path / "v.sqlite", rows) as db:
        assert microsoft.load(db, program_named("sql-server")).lines["2022 CU"].last_fix == (
            "2026-11"
        )


def test_a_line_that_is_only_said_to_have_a_flaw_is_a_line_too(tmp_path: Path) -> None:
    """Visual Studio 2026 18.14, which the end-of-life data did not have yet."""
    key, day = "visual-studio-2026", "2026-12-20"
    rows = [(key, "18.13", "named", ""), (key, "18.99", "named", "")]
    said = said_of(tmp_path / "a.sqlite", key, "18.99.0", *rows, day=day)
    assert said == {"CVE-2026-1000": ("undecided", Why.NO_FIX_NAMED)}


def test_a_line_that_a_package_row_leaves_out_is_not_settled(tmp_path: Path) -> None:
    rows = [("dotnet-package:System.X", "10.0", "fixed", "10.0.16")]
    said = said_of(tmp_path / "a.sqlite", "dotnet", "6.0.36", *rows, day="2026-12-08")
    assert said == {"CVE-2026-1000": ("undecided", Why.LINE_NOT_NAMED)}
    early = said_of(tmp_path / "b.sqlite", "dotnet", "6.0.36", *rows, day="2020-12-08")
    assert early == {}  # it was known before there was a 6.0


# -- rows that nobody foresaw ---------------------------------------------------------------------

HOSTILE = ("9" * 400, "0", "1." * 40 + "1", "16.0.4335.5", "99999.99999.99999.99999", "17.14.0")


@pytest.mark.parametrize("program", OWN, ids=lambda program: program.key)
def test_a_row_that_nobody_foresaw_costs_itself_only(tmp_path: Path, program: Program) -> None:
    names = [name for name in program.microsoft if not name.startswith("?") and "%" not in name]
    lines = ("", "GDR", "CU" + "9" * 300, "17.14", "8.0", "Extended Stable", "9" * 300)
    records = {
        f"CVE-2026-{1000 + n}": {
            "microsoft": ["2026-Dec", "2026-12-08", "", "on Mac " * 900],
            "rows": [],
            "fixes": [
                [name, line, "2026-Dec", "2026-12", state, build, "5" * 50]
                for name in names
                for line in lines
                for state in ("fixed", "preview", "named", "?")
            ],
        }
        for n, build in enumerate(HOSTILE)
    }
    with database(tmp_path / "v.sqlite", records) as db:
        data = microsoft.load(db, program)
        for version in ("16.0.4325.4", "17.14.46", "8.0.20", "159.0.4402.55"):
            one = at(program, version)
            judge_all(data, one, TODAY)
            Advisor(data, TODAY).advise(one)
