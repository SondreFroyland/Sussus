"""Windows' list of installed programs for the tests: the answers of ``reg.exe``, what a login
stored of them, and a database with the records of ``tests/cases/windows_programs``."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from sussus.ssh.windows_programs import ListAnswer, ProgramList, read_lists
from sussus.vulndb.db import READER_KEY, READERS, VulnDb
from sussus.vulndb.models import Affected, CveRecord, EolProduct, EolRelease, KevEntry

CASES = Path(__file__).parent / "cases" / "windows_programs"
KEY = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
# Those of the cases that are in CISA's catalogue: WinRAR, 7-Zip and Chrome.
EXPLOITED = ("CVE-2025-8088", "CVE-2025-0411", "CVE-2025-14174")

type Entries = Iterable[tuple[str, str]]  # the name and the version in the list


def read_case(name: str) -> Any:
    return json.loads((CASES / name).read_text(encoding="utf-8"))


def reg_answer(entries: Entries, value: str) -> str:
    """What ``reg.exe query ... /s /v <value>`` prints."""
    rows = [(f"{KEY}\\{{{n}}}", row[value == "DisplayVersion"]) for n, row in enumerate(entries)]
    said = [f"\r\n{key}\r\n    {value}    REG_SZ    {text}\r\n" for key, text in rows if text]
    return "".join(said) + f"\r\nEnd of search: {len(said)} match(es) found.\r\n"


def program_answers(wide: Entries, narrow: Entries = ()) -> dict[str, ListAnswer]:
    """The answers to the four commands, for the 64-bit list and the 32-bit one."""
    answers = {}
    for view, entries in (("64", list(wide)), ("32", list(narrow))):
        for command, value in (("programs", "DisplayName"), ("versions", "DisplayVersion")):
            text = reg_answer(entries, value)
            # reg.exe ends with 1 when it found nothing, as it does on an error.
            answers[f"win-{command}-{view}"] = ListAnswer(text, 0 if entries else 1)
    return answers


def program_list(wide: Entries, narrow: Entries = ()) -> ProgramList:
    return read_lists(program_answers(wide, narrow))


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
    """Records in the form of ``database.json``."""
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
                        affected=tuple(
                            Affected(**{"vendor": "", **row})
                            for row in one["rows"]
                            if (row["source"] == "nvd") == (family == "nvd")
                        ),
                    )
                    for cve, one in records.items()
                ],
            )


def programs_db(
    path: Path, records: Mapping[str, Any] | None = None, *, without: Iterable[str] = ()
) -> VulnDb:
    """A database with these records, those of the cases when none are given, where the
    sources in ``without`` were never synced."""
    db = VulnDb(path)
    fill(db, read_case("database.json") if records is None else records)
    with db.transaction():
        if "eol" not in without:
            db.replace_eol([program_lines(name) for name in read_case("lines.json")])
        db.replace_kev([KevEntry(cve, "2025-08-12") for cve in EXPLOITED if "kev" not in without])
        for source in sorted({"nvd", "cvelist", "kev", "epss", "eol"} - set(without)):
            cursor = {READER_KEY: READERS[source]} if source in READERS else {}
            db.set_sync_state(source, cursor=cursor, records=1)
    return db
