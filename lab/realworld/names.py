"""Has NVD given a program Sussus knows another name? (docs/realworld-check.md)

uv run python lab/realworld/names.py DB [--summary FILE]

Sussus finds a program's CVEs by the vendor and product NVD files them under. When NVD
moves a program to a new name, nothing fails: there are just no new CVEs any more. This
compares, for every program Sussus has a name for, the newest CVE under its names with the
newest under names like them (the same words, or the same vendor and more words), and exits
with 1 when such a name has gone on where Sussus's have stopped.
"""

from __future__ import annotations

import argparse
import re
import sqlite3
import sys
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

from sussus.discovery.cpe import PRODUCT_CPES, WEB_PRODUCT_NAMES
from sussus.recognition.products import PRODUCTS

Name = tuple[str, str]  # vendor, product

STOPPED = timedelta(days=120)  # that much older than the newest under the other name
RECENT = timedelta(days=365)
FEWEST = 2  # CVEs under the other name in the last year: one may be a slip

# They say nothing about which program it is.
FILLER = frozenset({"server", "project", "community", "enterprise", "edition", "open", "source"})
# Looked at, and another program.
OTHER_PROGRAMS: frozenset[Name] = frozenset()


@dataclass(frozen=True, slots=True)
class Use:
    newest: date
    in_a_year: int


def plain(name: str) -> str:
    return name.replace("\\", "")


def words(product: str) -> frozenset[str]:
    return frozenset(re.findall(r"[a-z0-9]+", product.lower()))


def groups() -> list[tuple[Name, ...]]:
    """The names of each program, as Sussus has them."""
    known = [*PRODUCT_CPES.values(), *WEB_PRODUCT_NAMES]
    listed = {name for group in known for name in group}
    for product in PRODUCTS:
        if product.cpe and (name := tuple(product.cpe.split(":")[:2])) not in listed:
            known.append(((name[0], name[1]),))
    return sorted({tuple((plain(v), plain(p)) for v, p in group) for group in known})


def used(db: sqlite3.Connection) -> dict[Name, Use]:
    today = date.fromisoformat(db.execute("SELECT max(published) FROM cve").fetchone()[0][:10])
    rows = db.execute(
        "SELECT a.vendor, a.product, max(c.published),"
        " count(DISTINCT CASE WHEN c.published >= ? THEN a.cve_id END)"
        " FROM affected a JOIN cve c USING (cve_id) WHERE a.source = 'nvd' GROUP BY 1, 2",
        ((today - RECENT).isoformat(),),
    )
    return {(plain(v), plain(p)): Use(date.fromisoformat(m[:10]), n) for v, p, m, n in rows if m}


def moved(group: tuple[Name, ...], names: dict[Name, Use]) -> list[Name]:
    """Other names that have gone on where the group's have stopped, most used first."""
    ours = max((names[name].newest for name in group if name in names), default=date.min)
    vendors = {vendor for vendor, _ in group}
    wanted = [words(product) for _, product in group]
    found = [
        name
        for name, use in names.items()
        if use.in_a_year >= FEWEST
        and use.newest - STOPPED > ours
        and name not in group
        and name not in OTHER_PROGRAMS
        and any(
            want <= words(name[1]) and (name[0] in vendors or words(name[1]) - want <= FILLER)
            for want in wanted
        )
    ]
    return sorted(found, key=lambda name: -names[name].in_a_year)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("db", type=Path)
    parser.add_argument("--summary", type=Path, help="append a Markdown table to this file")
    args = parser.parse_args()
    db = sqlite3.connect(f"{args.db.resolve().as_uri()}?mode=ro", uri=True)
    names = used(db)
    rows = ["| Sussus's names | Newest CVE | Another name | Its CVEs in a year | Newest |"]
    rows.append("|---|---|---|---|---|")
    checked = groups()
    for group in checked:
        ours = max((names[name].newest for name in group if name in names), default=None)
        others = moved(group, names)
        if ours is None and not others:
            # Every program had a CVE when its names were written down. NVD has taken them
            # along to a name that has other words.
            rows.append(f"| {', '.join(':'.join(n) for n in group)} | none | not found | | |")
        for name in others:
            use = names[name]
            rows.append(
                f"| {', '.join(':'.join(n) for n in group)} | {ours or 'none'} |"
                f" {':'.join(name)} | {use.in_a_year} | {use.newest} |"
            )
    fail = len(rows) > 2
    text = "\n".join(rows) if fail else f"{len(checked)} programs, none has moved."
    print(text)  # noqa: T201
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as file:
            file.write(f"### Names in NVD\n\n{text}\n")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
