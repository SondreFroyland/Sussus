"""CISA KEV adapter: whole-file replace, validated before the database is touched."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import KevEntry, SyncState
from sussus.vulndb.source import SourceError
from sussus.vulndb.sources import kev
from sussus.vulndb.sources.kev import FEED_URL, KevSource
from tests.helpers import FakeSyncClient

SAMPLE = (
    Path(__file__).parent.parent
    / "fixtures"
    / "vulndb"
    / "kev"
    / "known_exploited_vulnerabilities.sample.json"
)
LAST_MODIFIED = "Mon, 30 Nov 2026 19:44:39 GMT"  # the header recorded with the sample


def synthetic(number: int, **fields: object) -> dict[str, object]:
    """A hand-built entry with only the fields CISA's schema requires."""
    return {
        "cveID": f"CVE-2026-{number:04d}",
        "vendorProject": "Example",
        "product": "Widget",
        "vulnerabilityName": "Example Widget Vulnerability",
        "dateAdded": "2026-11-01",
        "shortDescription": "Synthetic.",
        "requiredAction": "Apply updates.",
        "dueDate": "2026-11-22",
        **fields,
    }


def feed(entries: list[Any] | None = None, **top: object) -> bytes:
    """The recorded feed. The trimmed sample still says count 1810, so count is set here."""
    data = json.loads(SAMPLE.read_bytes())
    if entries is not None:
        data["vulnerabilities"] = entries
    data["count"] = len(data["vulnerabilities"])
    data.update(top)
    return json.dumps(data).encode()


def serve(body: bytes, status: int = 200) -> FakeSyncClient:
    return FakeSyncClient({FEED_URL: (status, {"Last-Modified": LAST_MODIFIED}, body)})


def run(db: VulnDb, client: FakeSyncClient, tmp_path: Path) -> tuple[bool, int, str]:
    result = KevSource().sync(client, db, tmp_path, lambda line: None)
    return result.changed, result.records, result.detail


@pytest.fixture
def db(tmp_path: Path) -> VulnDb:
    return VulnDb(tmp_path / "vulndb.sqlite")


def loaded(db: VulnDb, tmp_path: Path) -> SyncState:
    """Sync the recorded sample and return the state it left behind."""
    run(db, serve(feed()), tmp_path)
    return db.sync_state("kev")


def test_recorded_sample_is_stored(db: VulnDb, tmp_path: Path) -> None:
    client = serve(feed())
    changed, records, detail = run(db, client, tmp_path)

    assert (changed, records) == (True, 5)
    assert detail == "catalog 2026.11.30, released 2026-11-30T19:44:39.2733Z, 5 entries"
    assert client.requests == [(FEED_URL, {})]  # one request, nothing conditional the first time
    assert db.kev("CVE-2021-41773") == KevEntry(
        cve_id="CVE-2021-41773",
        date_added="2021-11-03",
        due_date="2021-11-17",
        ransomware="Known",
        vendor_project="Apache",
        product="HTTP Server",
        name="Apache HTTP Server Path Traversal Vulnerability",
        required_action="Apply updates per vendor instructions.",
        notes="https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
    )
    newest = db.kev("CVE-2026-61500")
    assert newest is not None
    assert newest.ransomware == "Unknown"
    # The feed escapes every non-ASCII character; U+2019 must come out decoded.
    assert f"CISA{chr(0x2019)}s BOD 26-04" in newest.required_action
    assert newest.notes.endswith("; https://nvd.nist.gov/vuln/detail/CVE-2026-61500")
    state = db.sync_state("kev")
    assert state.records == 5 and state.detail == detail and state.last_success
    assert state.cursor == {
        "last_modified": LAST_MODIFIED,
        "catalog_version": "2026.11.30",
        "date_released": "2026-11-30T19:44:39.2733Z",
    }
    assert (tmp_path / "known_exploited_vulnerabilities.json").read_bytes() == feed()


def test_trimmed_sample_as_recorded_fails_the_count_check(db: VulnDb, tmp_path: Path) -> None:
    # count is 1810 with five entries: exactly what a truncated download looks like.
    with pytest.raises(SourceError, match="count"):
        run(db, serve(SAMPLE.read_bytes()), tmp_path)
    assert db.kev("CVE-2021-41773") is None
    assert db.sync_state("kev") == SyncState("kev")


def test_second_sync_is_conditional_and_304_changes_nothing(db: VulnDb, tmp_path: Path) -> None:
    before = loaded(db, tmp_path)
    client = FakeSyncClient({FEED_URL: (304, {}, b"")})

    assert run(db, client, tmp_path) == (False, 0, before.detail)
    # cisa.gov ignores If-None-Match: the stored Last-Modified string is the validator.
    assert client.requests == [(FEED_URL, {"If-Modified-Since": LAST_MODIFIED})]
    assert db.kev("CVE-2021-41773") is not None
    after = db.sync_state("kev")
    assert (after.cursor, after.records, after.detail) == (
        before.cursor,
        before.records,
        before.detail,
    )


def test_replace_removes_and_edits_entries(db: VulnDb, tmp_path: Path) -> None:
    run(db, serve(feed([synthetic(n) for n in range(40)])), tmp_path)
    kept = [synthetic(n) for n in range(1, 40)]  # one of forty gone: within tolerance
    kept[0] = synthetic(1, knownRansomwareCampaignUse="Known")

    assert run(db, serve(feed(kept)), tmp_path)[:2] == (True, 39)
    assert db.kev("CVE-2026-0000") is None
    entry = db.kev("CVE-2026-0001")
    assert entry is not None and entry.ransomware == "Known"


def test_irregular_notes_are_stored_verbatim(db: VulnDb, tmp_path: Path) -> None:
    # Synthetic: the separators the second check counted in the live feed
    # (";" with zero to two blanks, commas, an empty segment).
    notes = (
        "please see: ; https://a.example/x;https://b.example/y;  https://c.example/z , "
        "https://d.example/w  ;  https://nvd.nist.gov/vuln/detail/CVE-2026-0001"
    )
    run(db, serve(feed([synthetic(1, notes=notes)])), tmp_path)
    entry = db.kev("CVE-2026-0001")
    assert entry is not None and entry.notes == notes


def test_optional_fields_may_be_missing_and_unknown_ones_are_ignored(
    db: VulnDb, tmp_path: Path
) -> None:
    # Synthetic: no live entry lacks an optional field.
    entries = [
        synthetic(1),
        synthetic(2, forensicTriage="Yes", cwes=["CWE-22"], somethingNew={"a": [1, 2]}),
        synthetic(3, knownRansomwareCampaignUse="Maybe", notes=None),
    ]
    changed, records, detail = run(db, serve(feed(entries, somethingNewOnTop=True)), tmp_path)

    assert (changed, records) == (True, 3) and "malformed" not in detail
    assert db.kev("CVE-2026-0001") == KevEntry(
        cve_id="CVE-2026-0001",
        date_added="2026-11-01",
        due_date="2026-11-22",
        vendor_project="Example",
        product="Widget",
        name="Example Widget Vulnerability",
        required_action="Apply updates.",
    )
    assert db.kev("CVE-2026-0002") is not None
    third = db.kev("CVE-2026-0003")
    assert third is not None and (third.ransomware, third.notes) == ("", "")


def test_entry_with_a_malformed_date_is_kept_and_counted(db: VulnDb, tmp_path: Path) -> None:
    entries = [synthetic(1, dueDate="22 November 2026"), synthetic(2, dateAdded=20261101)]
    _, records, detail = run(db, serve(feed(entries)), tmp_path)

    assert records == 2
    assert detail.endswith("2 entries, 2 with a missing or malformed required field")
    first = db.kev("CVE-2026-0001")
    assert first is not None and (first.date_added, first.due_date) == ("2026-11-01", "")


def test_impossible_calendar_dates_are_not_stored_as_dates(db: VulnDb, tmp_path: Path) -> None:
    # Right shape, no such day: a consumer calling date.fromisoformat must not get these.
    entries = [synthetic(1, dateAdded="9999-99-99", dueDate="0000-00-00"), synthetic(2)]
    _, _, detail = run(db, serve(feed(entries)), tmp_path)

    assert detail.endswith("2 entries, 1 with a missing or malformed required field")
    first = db.kev("CVE-2026-0001")
    assert first is not None and (first.date_added, first.due_date) == ("", "")


def test_empty_catalog_is_refused_on_a_first_sync(db: VulnDb, tmp_path: Path) -> None:
    # Nothing stored yet, so the shrink ratio alone would let an empty catalog through.
    with pytest.raises(SourceError, match="shrank from 0 to 0"):
        run(db, serve(feed([])), tmp_path)
    assert db.kev("CVE-2021-41773") is None
    assert db.sync_state("kev") == SyncState("kev")


def test_entries_and_state_are_written_in_one_transaction(
    db: VulnDb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = loaded(db, tmp_path)

    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(db, "set_sync_state", fail)
    with pytest.raises(RuntimeError, match="disk full"):
        run(db, serve(feed([synthetic(n) for n in range(5)])), tmp_path)
    monkeypatch.undo()
    # The replace was rolled back together with the failed state write.
    assert db.kev("CVE-2021-41773") is not None
    assert db.kev("CVE-2026-0001") is None
    assert db.sync_state("kev") == before


def test_control_characters_in_version_fields_do_not_reach_the_operator(
    db: VulnDb, tmp_path: Path
) -> None:
    body = feed(catalogVersion="2026\x1b[2J", dateReleased="x" * 500)
    assert run(db, serve(body), tmp_path)[2] == "catalog ?, released ?, 5 entries"


# What is served after the recorded sample was stored, and the reason expected.
BAD_FEEDS: dict[str, tuple[bytes, str]] = {
    "not json": (b"<html>Access Denied</html>", "not valid JSON"),
    "empty": (b"", "not valid JSON"),
    "truncated": (feed()[:2000], "not valid JSON"),
    "nested too deep": (b"[" * 200_000, "not valid JSON"),
    "a list": (b"[]", "top-level key"),
    "missing top-level key": (
        json.dumps({"catalogVersion": "1", "count": 0, "vulnerabilities": []}).encode(),
        "top-level key",
    ),
    "count too high": (feed(count=6), "count"),
    "count is a string": (feed(count="5"), "count"),
    "count is true": (feed([synthetic(1)], count=True), "count"),
    "entries not a list": (feed(vulnerabilities={}, count=0), "count"),
    "no entries": (feed([]), "shrank from 5 to 0"),
    "entry is not an object": (feed([synthetic(1), "CVE-2026-0002"]), "well-formed cveID"),
    "entry without cveID": (feed([{"vendorProject": "Example"}]), "well-formed cveID"),
    "cveID is a number": (feed([synthetic(1, cveID=20260001)]), "well-formed cveID"),
    "cveID too short": (feed([synthetic(1, cveID="CVE-2026-123")]), "well-formed cveID"),
    "cveID lower case": (feed([synthetic(1, cveID="cve-2026-0001")]), "well-formed cveID"),
    "cveID with trailing newline": (
        feed([synthetic(1, cveID="CVE-2026-0001\n")]),
        "well-formed cveID",
    ),
    "duplicate cveID": (feed([synthetic(1), synthetic(2), synthetic(1)]), "more than once"),
    # Five stored, four offered: more than the tolerated share is gone.
    "shrank": (feed([synthetic(n) for n in range(4)]), "shrank from 5 to 4"),
}


@pytest.mark.parametrize("name", BAD_FEEDS)
def test_refused_feed_leaves_data_and_cursor_intact(db: VulnDb, tmp_path: Path, name: str) -> None:
    before = loaded(db, tmp_path)
    body, reason = BAD_FEEDS[name]
    with pytest.raises(SourceError, match=reason):
        run(db, serve(body), tmp_path)
    assert db.kev("CVE-2021-41773") is not None
    assert db.kev("CVE-2026-0001") is None
    assert db.sync_state("kev") == before


def test_shrink_guard_scales_with_the_stored_count(db: VulnDb, tmp_path: Path) -> None:
    run(db, serve(feed([synthetic(n) for n in range(40)])), tmp_path)
    with pytest.raises(SourceError, match="shrank from 40 to 37"):
        run(db, serve(feed([synthetic(n) for n in range(37)])), tmp_path)
    assert db.kev("CVE-2026-0039") is not None


@pytest.mark.parametrize("status", [301, 304, 403, 404, 429, 503])
def test_unexpected_status_is_an_error(db: VulnDb, tmp_path: Path, status: int) -> None:
    # 304 is unexpected too here: nothing is stored, so no validator was sent.
    with pytest.raises(SourceError, match=f"HTTP {status}"):
        run(db, serve(feed(), status), tmp_path)
    assert db.sync_state("kev") == SyncState("kev")
    assert not (tmp_path / "known_exploited_vulnerabilities.json").exists()


def test_oversized_body_is_refused(
    db: VulnDb, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = loaded(db, tmp_path)
    monkeypatch.setattr(kev, "MAX_BYTES", 1000)
    with pytest.raises(SourceError, match="larger than 1000 bytes"):
        run(db, serve(feed()), tmp_path)
    assert db.sync_state("kev") == before


def test_attribution_names_the_source_without_implying_endorsement() -> None:
    assert KevSource.name == "kev"
    assert "CISA Known Exploited Vulnerabilities" in KevSource.attribution
    assert "CC0" in KevSource.attribution and "Not endorsed" in KevSource.attribution
