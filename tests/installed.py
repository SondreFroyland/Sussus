"""Windows' list of installed programs for the tests: the answers of ``reg.exe``, what a login
stored of them, and a database with the records of ``tests/cases/windows_programs``."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from sussus.ssh.windows_programs import ListAnswer, ProgramList, read_lists
from sussus.vulndb.db import READER_KEY, READERS, VulnDb
from sussus.vulndb.models import (
    Affected,
    CveRecord,
    EolProduct,
    EolRelease,
    KevEntry,
    Metric,
    ProgramCve,
    ProgramFix,
)

CASES = Path(__file__).parent / "cases" / "windows_programs"
KEY = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
# Those of the cases that are in CISA's catalogue: WinRAR, 7-Zip and Chrome, and flaws in
# Microsoft's own programs.
EXPLOITED = (
    "CVE-2025-8088",
    "CVE-2025-0411",
    "CVE-2025-14174",
    "CVE-2019-1068",
    "CVE-2021-21224",
    "CVE-2023-38180",
    "CVE-2023-44487",
    "CVE-2024-4947",
    "CVE-2026-105519",
    "CVE-2026-111497",
    "CVE-2026-124194",
    "CVE-2026-125350",
    "CVE-2026-21509",
    "CVE-2026-96951",
)

SQL_KEY = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Microsoft SQL Server"
OFFICE_KEY = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Office\ClickToRun\Inventory\Office\16.0"
NO_SUCH_KEY = ListAnswer("", 1, error_text=1)  # what a host without the program answers

# The name and the version in the list, and the entry's own key where it matters.
type Entries = Iterable[tuple[str, str] | tuple[str, str, str]]


def read_case(name: str) -> Any:
    return json.loads((CASES / name).read_text(encoding="utf-8"))


def reg_answer(entries: Entries, value: str) -> str:
    """What ``reg.exe query ... /s /v <value>`` prints."""
    rows = {
        f"{KEY}\\{row[2] if len(row) > 2 else f'{{{n}}}'}": row[value == "DisplayVersion"]
        for n, row in enumerate(entries)
    }
    return reg_values(rows, value)


def reg_values(rows: Mapping[str, str], value: str) -> str:
    said = [
        f"\r\n{key}\r\n    {value}    REG_SZ    {text}\r\n" for key, text in rows.items() if text
    ]
    return "".join(said) + f"\r\nEnd of search: {len(said)} match(es) found.\r\n"


def sql_answer(builds: Mapping[str, str]) -> ListAnswer:
    """``PatchLevel`` below SQL Server's own key, by the key: ``MSSQL16.SALES\\Setup``."""
    if not builds:
        return NO_SUCH_KEY
    rows = {f"{SQL_KEY}\\{key}": build for key, build in builds.items()}
    return ListAnswer(reg_values(rows, "PatchLevel"), 0)


def office_answer(build: str) -> ListAnswer:
    if not build:
        return NO_SUCH_KEY
    return ListAnswer(reg_values({OFFICE_KEY: build}, "OfficePackageVersion"), 0)


def program_answers(
    wide: Entries, narrow: Entries = (), sql: Mapping[str, str] | None = None, office: str = ""
) -> dict[str, ListAnswer]:
    """The answers to the six commands: the 64-bit list and the 32-bit one, SQL Server's
    builds and Office's."""
    answers = {"win-sql-builds": sql_answer(sql or {}), "win-office-build": office_answer(office)}
    for view, entries in (("64", list(wide)), ("32", list(narrow))):
        for command, value in (("programs", "DisplayName"), ("versions", "DisplayVersion")):
            text = reg_answer(entries, value)
            # reg.exe ends with 1 when it found nothing, as it does on an error.
            answers[f"win-{command}-{view}"] = ListAnswer(text, 0 if entries else 1)
    return answers


def program_list(
    wide: Entries, narrow: Entries = (), sql: Mapping[str, str] | None = None, office: str = ""
) -> ProgramList:
    return read_lists(program_answers(wide, narrow, sql, office))


def program_lines(name: str) -> EolProduct:
    return EolProduct(
        name,
        label=name.title(),
        link=f"https://endoflife.date/{name}",
        releases=tuple(
            EolRelease(
                line,
                release_date=begun,
                eol_from=end,
                eoes_from=paid,
                latest=latest,
                lts=lts,
                eoas_from=active[0] if active else "",
            )
            for line, begun, end, paid, latest, lts, *active in read_case("lines.json")[name]
        ),
    )


def fill(db: VulnDb, records: Mapping[str, Any]) -> None:
    """Records in the form of ``database.json``, or of ``records`` in ``microsoft.json``:
    those have what Microsoft's monthly documents say too."""
    documents: dict[str, tuple[list[ProgramFix], list[ProgramCve]]] = {}
    for cve, one in records.items():
        if "microsoft" in one:
            document, published, changed, title = one["microsoft"]
            said = ProgramCve(cve, published, changed, title)
            documents.setdefault(document, ([], []))[1].append(said)
        for program, line, document, month, state, build, kb in one.get("fixes", ()):
            fix = ProgramFix(document, month, program, line, cve, state, build, kb)
            documents.setdefault(document, ([], []))[0].append(fix)
    with db.transaction():
        for family in ("cvelist", "nvd"):
            db.upsert_cves(
                family,
                [
                    CveRecord(
                        cve,
                        published=one.get("published", "2026-06-01"),
                        modified=one.get("modified", ""),
                        description=one.get("text", ""),
                        tags=tuple(one.get("tags", ())),
                        metrics=tuple(Metric("nvd", "3.1", v, n) for v, n in one.get("cvss", ())),
                        affected=tuple(
                            Affected(**{"vendor": "", **row})
                            for row in one["rows"]
                            if (row["source"] == "nvd") == (family == "nvd")
                        ),
                    )
                    for cve, one in records.items()
                ],
            )
        for document, (fixes, cves) in documents.items():
            db.replace_program_fixes(document, fixes, cves)


def programs_db(
    path: Path, records: Mapping[str, Any] | None = None, *, without: Iterable[str] = ()
) -> VulnDb:
    """A database with these records, those of the cases when none are given, where the
    sources in ``without`` were never synced."""
    db = VulnDb(path)
    fill(db, read_case("database.json") if records is None else records)
    if records is None and "msrc" not in without:
        fill(db, read_case("microsoft.json")["records"])
    with db.transaction():
        if "eol" not in without:
            db.replace_eol([program_lines(name) for name in read_case("lines.json")])
        db.replace_kev([KevEntry(cve, "2025-08-12") for cve in EXPLOITED if "kev" not in without])
        for source in sorted({"nvd", "cvelist", "kev", "epss", "eol", "msrc"} - set(without)):
            cursor = {READER_KEY: READERS[source]} if source in READERS else {}
            db.set_sync_state(source, cursor=cursor, records=1)
    return db
