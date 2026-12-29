"""Do the versions of the programs Sussus knows still match as they should?
(docs/realworld-check.md)

uv run python lab/realworld/matches.py DB [--summary FILE]

Vendors write their ranges in many ways, and a new way fails without a word: a newest
release matches flaws that it has the fix for, or a CVE matches no version at all. Two looks
at a synced database (nvd, cvelist, eol):

1. The newest release of every maintained line (endoflife.date). A match on it that rests on a
   range with one end only ("before 9.0") is doubtful: whoever writes so means the last line.
   The newest line of all must have none, an older one few.
2. The CVEs of the last year that match none of the versions their own records name. A program
   where that is more than half has records that Sussus cannot read.

Exits with 1 when either look finds something that is not listed as known here.
"""

from __future__ import annotations

import argparse
import re
import sqlite3
import sys
from collections.abc import Iterable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from sussus.discovery.models import Service
from sussus.matching.matcher import CveMatch, match_service
from sussus.matching.versions import compare
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import EolRelease

sys.path.insert(0, str(Path(__file__).parent))
from names import Name, groups

NEEDED = frozenset({"nvd", "cvelist", "eol"})
RECENT = timedelta(days=365)
MOST_DOUBTFUL = 10  # on the newest release of an older line that is still maintained
FEWEST = 5  # recent CVEs, before their share says anything
MOST_VERSIONS = 400  # tried for one program
VERSION = re.compile(r"\d+(?:\.\d+){0,4}(?:[a-z]\d*)?")

# Looked at. The program (its first name), and why.
KNOWN_DOUBTFUL = {
    ("wordpress", "wordpress"): "fixes go back to every old line, and NVD names the newest one",
    ("metabase", "metabase"): "one record gives both editions' numbers, without a start",
    ("dovecot", "dovecot"): "2.3 is maintained by its vendor alone; the records name 2.4's fixes",
}
KNOWN_UNREAD = {
    ("microsoft", "exchange_server"): "NVD names cumulative updates, a server its build",
    ("redhat", "keycloak"): "Red Hat names the packages of its own build",
}
# Two editions with their own numbers: a scan reads which one it is (recognition/products.py).
EDITION = {("metabase", "metabase"): "-"}


def cpes(group: Iterable[Name], version: str) -> tuple[str, ...]:
    return tuple(
        f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:{EDITION.get((vendor, product), '*')}:*:*:*"
        for vendor, product in group
    )


def matches(db: VulnDb, group: Iterable[Name], version: str) -> list[CveMatch]:
    return match_service(db, Service(port=80, cpe23=cpes(group, version)))


def doubtful(match: CveMatch) -> bool:
    """Whether every range that covers the version has one end only."""
    return all(("<" in text) != (">" in text) for text in match.criteria)


def maintained(db: VulnDb, group: Iterable[Name], today: date) -> list[str]:
    """The newest release of each line that still gets fixes, the newest line first."""
    products = [p for vendor, product in group for p in db.eol_products_for(vendor, product)]
    lines = (
        [r for r in products[0].releases if r.latest and _gets_fixes(r, today)] if products else []
    )
    newest: list[str] = []
    for line in lines:
        place = sum(compare(line.latest, other) == -1 for other in newest)
        newest.insert(place, line.latest)
    return newest


def _gets_fixes(release: EolRelease, today: date) -> bool:
    if release.eol_from:
        return release.eol_from >= today.isoformat()
    return release.is_eol is not True


def recent(raw: sqlite3.Connection, group: Iterable[Name], today: date) -> dict[str, set[str]]:
    """The CVEs of the last year under the program's names, with the versions they name."""
    found: dict[str, set[str]] = {}
    for vendor, product in group:
        rows = raw.execute(
            "SELECT a.cve_id, a.version, a.start_incl, a.start_excl, a.end_incl, a.end_excl"
            " FROM affected a JOIN cve c USING (cve_id)"
            " WHERE a.product = ? AND a.vendor = ? AND c.published >= ? AND a.status = 'affected'",
            (product, vendor, (today - RECENT).isoformat()),
        )
        for cve, *texts in rows:
            found.setdefault(cve, set()).update(VERSION.findall(" ".join(texts)))
    return found


def with_the_one_before(version: str) -> set[str]:
    """A range can end before the version it names: 8.0.9, and 8.0.8."""
    last = re.fullmatch(r"(.*?)(\d+)", version)
    if last is None or last[2] == "0":
        return {version}
    return {version, f"{last[1]}{int(last[2]) - 1}"}


def unread(db: VulnDb, raw: sqlite3.Connection, group: tuple[Name, ...], today: date) -> list[str]:
    """``<number> of <number>`` and examples, when more than half of the CVEs match nothing."""
    named = recent(raw, group, today)
    left = set(named)
    versions = {
        one for texts in named.values() for text in texts for one in with_the_one_before(text)
    }
    for version in ["1.0", *sorted(versions)[:MOST_VERSIONS]]:
        if not left:
            break
        left -= {match.cve_id for match in matches(db, group, version)}
    if len(named) < FEWEST or len(left) * 2 <= len(named):
        return []
    return [f"{len(left)} of {len(named)}", ", ".join(sorted(left)[:3])]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("db", type=Path)
    parser.add_argument("--summary", type=Path, help="append Markdown tables to this file")
    args = parser.parse_args()
    today = datetime.now(UTC).date()
    raw = sqlite3.connect(f"{args.db.resolve().as_uri()}?mode=ro", uri=True)
    lines = [
        "| Program | Newest release of a line | Doubtful matches | Known |",
        "|---|---|---|---|",
    ]
    gaps = [
        "| Program | Recent CVEs that match no version | Such as | Known |",
        "|---|---|---|---|",
    ]
    fail = tried = 0
    with VulnDb(args.db, read_only=True) as db:
        synced = {state.source for state in db.all_sync_states() if state.last_success}
        if lacking := sorted(NEEDED - synced | set(db.outdated_sources())):
            raise SystemExit(f"sync first, with this version of Sussus: {', '.join(lacking)}")
        for group in groups():
            name = ":".join(group[0])
            for number, version in enumerate(maintained(db, group, today)):
                tried += 1
                found = [match.cve_id for match in matches(db, group, version) if doubtful(match)]
                if len(found) > (MOST_DOUBTFUL if number else 0):
                    known = next((KNOWN_DOUBTFUL[n] for n in group if n in KNOWN_DOUBTFUL), "")
                    fail += not known
                    examples = f"{len(found)}: {', '.join(found[:3])}"
                    lines.append(f"| {name} | {version} | {examples} | {known or '**no**'} |")
            if gap := unread(db, raw, group, today):
                known = next((KNOWN_UNREAD[n] for n in group if n in KNOWN_UNREAD), "")
                fail += not known
                gaps.append(f"| {name} | {' | '.join(gap)} | {known or '**no**'} |")
    if not tried:
        raise SystemExit("no release of any program: has endoflife.date changed its names?")
    text = "\n".join(
        [f"{tried} releases tried, {fail} finding(s) not known.", "", *lines, "", *gaps]
    )
    print(text)  # noqa: T201
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as file:
            file.write(f"### Versions that match\n\n{text}\n")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
