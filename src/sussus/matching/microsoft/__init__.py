"""The flaws of Microsoft's own programs, by Microsoft's own rows (docs/ssh-windows-programs.md,
section 9).

NVD does not decide here, as it does for every other program: for these it has builds that do
not exist, SDK numbers as runtimes, and Chrome's numbers as Edge's. The Security Update Guide
names the build that has each fix, but in another way for each program. So each family has a
module that turns its rows into spans that already hold the answer (``Flaw.settled``), and the
verdict only looks which of them hold the installed version.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace

from sussus.matching.microsoft.edge import edge, webview2
from sussus.matching.microsoft.rows import Reading, Rows
from sussus.matching.microsoft.servers import office_ltsc, sql_server
from sussus.matching.microsoft.tools import dotnet, powershell, visual_studio
from sussus.matching.program_flaws import Flaw, ProgramData, in_order, lines_of
from sussus.matching.versions import is_prerelease
from sussus.matching.windows_programs import Program, numbers
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import CveRecord, ProgramCve, ProgramFix

_FAMILIES: Mapping[str, Callable[[Rows], Reading]] = {
    "dotnet": dotnet,
    "edge": edge,
    "office-ltsc": office_ltsc,
    "powershell": powershell,
    "sql-server": sql_server,
    "visual-studio-2022": visual_studio,
    "visual-studio-2026": visual_studio,
    "webview2": webview2,
}


def load(db: VulnDb, program: Program) -> ProgramData:
    """Everything the database knows of one of Microsoft's programs. Load it once."""
    fixes: dict[str, list[ProgramFix]] = {}
    for fix in db.program_fixes(*program.microsoft):
        fixes.setdefault(fix.cve_id, []).append(fix)
    said = db.program_cves()
    known: dict[str, CveRecord] = {}
    for cve_id, record in _records(db, fixes, said).items():
        if record.state != "REJECTED":
            known[cve_id] = record
    fixes = {cve_id: own for cve_id, own in fixes.items() if cve_id in known}
    rows = Rows(db, program, fixes, known, said, lines_of(db, program))
    reading = _FAMILIES[program.key](rows)
    known |= db.cve_texts(cve_id for cve_id in reading.spans if cve_id not in known)
    flaws = tuple(
        Flaw(c, known[c], tuple(spans), (), False, False, (), settled=True)
        for c, spans in reading.spans.items()
        if spans and c in known and known[c].state != "REJECTED"
    )
    latest = {line.release.latest for line in reading.lines.values()}
    releases = {v for v in reading.releases | latest if numbers(v) and not is_prerelease(v)}
    return ProgramData(
        program,
        flaws,
        tuple(in_order(releases)),
        reading.lines,
        reading.updates,
        reading.extended,
        reading.only_support,
    )


def _records(
    db: VulnDb, cve_ids: Iterable[str], said: Mapping[str, ProgramCve]
) -> dict[str, CveRecord]:
    """The CVEs' records. NVD has some of them days later, or never: then Microsoft's title and
    day. A record has changed when Microsoft changed what it says, too."""
    records = db.cve_texts(cve_ids)
    for cve_id in cve_ids:
        own = said.get(cve_id)
        record = records.get(cve_id)
        if own is None:
            records.setdefault(cve_id, CveRecord(cve_id))
        elif record is None:
            records[cve_id] = CveRecord(
                cve_id,
                published=own.published,
                modified=own.changed,
                title=own.title,
                description=own.title,
                assigner="microsoft",
            )
        elif own.changed > record.modified[:10]:
            records[cve_id] = replace(record, modified=own.changed)
    return records
