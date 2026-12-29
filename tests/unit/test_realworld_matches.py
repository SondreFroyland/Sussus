"""The weekly look at the versions that match (lab/realworld/matches.py)."""

from __future__ import annotations

import importlib.util
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

import pytest

from sussus.vulndb.db import READERS, VulnDb
from sussus.vulndb.models import Affected, CveRecord, EolProduct, EolRelease

REPO = Path(__file__).resolve().parents[2]
GROUP = (("acme", "widget"),)
TODAY = datetime.now(UTC).date()
LATELY = (TODAY - timedelta(days=30)).isoformat()


@pytest.fixture(scope="module")
def module() -> ModuleType:
    path = REPO / "lab" / "realworld" / "matches.py"
    spec = importlib.util.spec_from_file_location("realworld_matches", path)
    assert spec is not None and spec.loader is not None
    loaded = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = loaded
    spec.loader.exec_module(loaded)
    return loaded


def database(path: Path, *flaws: tuple[str, tuple[Affected, ...]], outdated: bool = False) -> Path:
    """Acme Widget with two maintained lines (9.1.4 and 8.0.9) and one that has ended."""
    releases = (
        EolRelease("7", eol_from="2020-01-01", latest="7.9.9"),
        EolRelease("8.0", eol_from=(TODAY + timedelta(days=9)).isoformat(), latest="8.0.9"),
        EolRelease("9.1", latest="9.1.4"),
        EolRelease("9.0", is_eol=True, latest="9.0.7"),
    )
    with VulnDb(path) as db, db.transaction():
        db.replace_eol([EolProduct("widget", identifiers=GROUP, releases=releases)])
        for number, (published, rows) in enumerate(flaws):
            record = CveRecord(f"CVE-2026-{number:04}", published=published, affected=rows)
            for family in ("nvd", "cvelist"):
                kept = tuple(r for r in rows if (r.source == "nvd") == (family == "nvd"))
                db.upsert_cves(
                    family, [CveRecord(record.cve_id, published=published, affected=kept)]
                )
        for source in READERS:
            cursor = {} if outdated else {"reader": READERS[source]}
            db.set_sync_state(source, cursor=cursor, records=1)
        db.set_sync_state("eol", cursor={}, records=1)
    return path


def said(**fields: str) -> Affected:
    return Affected("cna:x", "acme", "widget", raw_product="Widget", **fields)  # type: ignore[arg-type]


def run(
    module: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    db: Path,
) -> tuple[int, str]:
    monkeypatch.setattr(module, "groups", lambda: [GROUP])
    monkeypatch.setattr(sys, "argv", ["matches.py", str(db), "--summary", f"{db}.md"])
    code = module.main()
    printed = capsys.readouterr().out
    assert printed.strip() in Path(f"{db}.md").read_text(encoding="utf-8")
    return code, printed


def test_only_maintained_lines_are_tried_the_newest_first(
    module: ModuleType, tmp_path: Path
) -> None:
    with VulnDb(database(tmp_path / "v.sqlite"), read_only=True) as db:
        assert module.maintained(db, GROUP, TODAY) == ["9.1.4", "8.0.9"]
        assert module.maintained(db, (("acme", "gadget"),), TODAY) == []


@pytest.mark.parametrize(
    ("rows", "code"),
    [
        ((said(end_excl="9.1.4"),), 0),
        ((said(end_excl="9.2"),), 1),  # whoever has the newest release has the fix
        ((said(start_incl="8.0"),), 1),
        ((said(start_incl="0", end_incl="9.1.4"),), 0),  # said outright: not fixed yet
        ((said(version="9.1.4"),), 0),
        ((said(),), 0),  # no version at all: another matter
    ],
)
def test_the_newest_release_must_have_no_doubtful_match(
    module: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    rows: tuple[Affected, ...],
    code: int,
) -> None:
    found = run(module, monkeypatch, capsys, database(tmp_path / "v.sqlite", ("2020-01-01", rows)))
    assert found[0] == code
    assert ("| 9.1.4 | 1: CVE-2026-0000 |" in found[1]) is bool(code)


def test_an_older_line_may_have_some(
    module: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    flaws = [("2020-01-01", (said(end_excl="9.0.5"),))] * (module.MOST_DOUBTFUL + 1)
    some = database(tmp_path / "some.sqlite", *flaws[1:])
    assert run(module, monkeypatch, capsys, some)[0] == 0
    many = database(tmp_path / "many.sqlite", *flaws)
    code, text = run(module, monkeypatch, capsys, many)
    assert code == 1 and "| acme:widget | 8.0.9 | 11:" in text
    monkeypatch.setitem(module.KNOWN_DOUBTFUL, GROUP[0], "looked at")
    code, text = run(module, monkeypatch, capsys, many)
    assert code == 0 and "| looked at |" in text


def test_records_that_match_no_version_are_told(
    module: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """As PostgreSQL's own were, marked as the versions of a package."""
    package = said(start_incl="8.0", end_excl="8.0.9", version_type="rpm")
    plain = said(start_incl="8.0", end_excl="8.0.9")
    old = ("2020-01-01", (package,))
    three = [(LATELY, (package,))] * 3 + [(LATELY, (plain,))] * 2 + [old]
    code, text = run(module, monkeypatch, capsys, database(tmp_path / "3.sqlite", *three))
    assert code == 1 and "| acme:widget | 3 of 5 | CVE-2026-0000, CVE-2026-0001," in text
    two = [(LATELY, (package,))] * 2 + [(LATELY, (plain,))] * 3
    assert run(module, monkeypatch, capsys, database(tmp_path / "2.sqlite", *two))[0] == 0
    few = [(LATELY, (package,))] * 4
    assert run(module, monkeypatch, capsys, database(tmp_path / "f.sqlite", *few))[0] == 0


def test_an_end_that_is_not_included_is_tried_one_lower(module: ModuleType) -> None:
    assert module.with_the_one_before("8.0.10") == {"8.0.10", "8.0.9"}
    assert module.with_the_one_before("8.0.0") == {"8.0.0"}
    assert module.with_the_one_before("9.2p") == {"9.2p"}


def test_an_unsynced_database_is_no_answer(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    old = database(tmp_path / "old.sqlite", outdated=True)
    monkeypatch.setattr(sys, "argv", ["matches.py", str(old)])
    with pytest.raises(SystemExit, match="sync first"):
        module.main()
    # NVD's file for the year was gone for a while on 2026-12-29: that is no clean answer.
    part = database(tmp_path / "part.sqlite")
    with VulnDb(part) as db, db.transaction():
        db._db.execute("DELETE FROM source_sync WHERE source = 'nvd'")
    monkeypatch.setattr(sys, "argv", ["matches.py", str(part)])
    with pytest.raises(SystemExit, match=r"sync first.*: nvd$"):
        module.main()
    monkeypatch.setattr(module, "groups", lambda: [(("acme", "gadget"),)])
    monkeypatch.setattr(sys, "argv", ["matches.py", str(database(tmp_path / "new.sqlite"))])
    with pytest.raises(SystemExit, match="has endoflife"):
        module.main()


@pytest.mark.parametrize("known", ["KNOWN_DOUBTFUL", "KNOWN_UNREAD", "EDITION"])
def test_what_is_known_is_a_program_sussus_has(module: ModuleType, known: str) -> None:
    listed = {name for group in module.groups() for name in group}
    assert set(getattr(module, known)) <= listed
