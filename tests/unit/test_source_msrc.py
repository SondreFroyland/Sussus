"""Microsoft's Security Update Guide: documents, rows and the sync that reads only changes.

``tests/fixtures/vulndb/msrc`` is cut from Microsoft's own documents of 2026-12-26: a few CVEs
per combination of updates, five Windows releases, the fields the adapter reads."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from sussus.vulndb.db import VulnDb
from sussus.vulndb.source import SourceError
from sussus.vulndb.sources.msrc import (
    API,
    LIST_URL,
    MsrcSource,
    dotnet_versions,
    month_of,
    parse_document,
    parse_list,
    product_release,
)
from tests.helpers import FakeSyncClient

SLICE = Path(__file__).parents[1] / "fixtures" / "vulndb" / "msrc"
DOCUMENTS = sorted(p.stem for p in SLICE.glob("*-*.json"))


def serve(listed: bytes | None = None, **changed: bytes) -> FakeSyncClient:
    answers: dict[str, bytes | tuple[int, dict[str, str], bytes]] = {
        LIST_URL: listed or (SLICE / "updates.json").read_bytes()
    }
    for document in DOCUMENTS:
        body = changed.get(document.replace("-", "_"), (SLICE / f"{document}.json").read_bytes())
        answers[API + "cvrf/" + document] = body
    return FakeSyncClient(answers)


@pytest.fixture
def db(tmp_path: Path) -> VulnDb:
    return VulnDb(tmp_path / "vulndb.sqlite")


def listing(**dates: str) -> bytes:
    """The recorded list with other change dates (``None``-like "" removes the document)."""
    data = json.loads((SLICE / "updates.json").read_bytes())
    for entry in data["value"]:
        entry["CurrentReleaseDate"] = dates.get(
            entry["ID"].replace("-", "_"), entry["CurrentReleaseDate"]
        )
    data["value"] = [e for e in data["value"] if e["CurrentReleaseDate"]]
    return json.dumps(data).encode()


def row(fixed: str, **changes: Any) -> dict[str, Any]:
    return {
        "Description": {"Value": "5143584"},
        "ProductID": ["1"],
        "Type": 2,
        "SubType": "Security Update",
        "FixedBuild": fixed,
        **changes,
    }


def document(product: str, *rows: dict[str, Any], cve: str = "CVE-2026-0001") -> bytes:
    return json.dumps(
        {
            "ProductTree": {"FullProductName": [{"ProductID": "1", "Value": product}]},
            "Vulnerability": [
                {"CVE": cve, "Notes": [{"Type": 7, "Title": "X"}], "Remediations": list(rows)}
            ],
        }
    ).encode()


def parsed(product: str, *rows: dict[str, Any]) -> list[tuple[str, str, str, int, str]]:
    fixes = parse_document("2026-Dec", document(product, *rows)).fixes
    return sorted((f.release, f.arch, f.kind, f.revision, f.kb) for f in fixes)


def test_sync_stores_the_documents_and_then_reads_only_what_changed(
    db: VulnDb, tmp_path: Path
) -> None:
    client = serve()
    result = MsrcSource().sync(client, db, tmp_path, lambda _: None)
    assert result.changed and result.records == db.count_windows_fixes() > 2000
    urls = [url for url, _ in client.requests]
    # The list first, then every Windows document in it; not the one for Microsoft's Linux.
    assert urls == [LIST_URL, *(API + "cvrf/" + d for d in DOCUMENTS)]
    assert all(headers == {"Accept": "application/json"} for _, headers in client.requests)
    state = db.sync_state("msrc")
    assert sorted(state.cursor) == DOCUMENTS and "newest 2026-12" in state.detail
    assert list(tmp_path.glob("*.json")) == []  # 371 MB of documents are not kept
    before = db.windows_fixes("server-2022", "")
    (one,) = [f for f in before if f.cve_id == "CVE-2026-125570" and f.document == "2026-Dec"]
    assert (one.revision, one.kind, one.month) == (6016, "ordinary", "2026-12")
    assert one.component == "OpenSSH for Windows" and one.kb == "5133464"

    client = serve()
    result = MsrcSource().sync(client, db, tmp_path, lambda _: None)
    assert not result.changed and [url for url, _ in client.requests] == [LIST_URL]
    assert db.windows_fixes("server-2022", "") == before

    # One document changed and one is gone from the list.
    fixed = document("Windows Server 2022", row("10.0.20348.9999"))
    client = serve(listing(**{"2026_Dec": "2027-01-02T08:00:00Z"}), **{"2026_Dec": fixed})
    result = MsrcSource().sync(client, db, tmp_path, lambda _: None)
    assert [url for url, _ in client.requests] == [LIST_URL, API + "cvrf/2026-Dec"]
    after = db.windows_fixes("server-2022", "")
    assert [f.revision for f in after if f.document == "2026-Dec"] == [9999]
    assert [f for f in after if f.document != "2026-Dec"] == [
        f for f in before if f.document != "2026-Dec"
    ]


def test_an_interrupted_sync_keeps_what_it_downloaded(db: VulnDb, tmp_path: Path) -> None:
    whole = serve()
    # The last two documents: one is not there, the one before it arrives broken.
    broken = FakeSyncClient({k: v for k, v in whole.routes.items() if "2026-Sep" not in k})
    with pytest.raises(SourceError, match="HTTP 404 for document 2026-Sep"):
        MsrcSource().sync(broken, db, tmp_path, lambda _: None)
    broken = FakeSyncClient(whole.routes | {API + "cvrf/2026-Sep": b"<html>try later</html>"})
    with pytest.raises(SourceError, match="2026-Sep: not valid JSON"):
        MsrcSource().sync(broken, db, tmp_path, lambda _: None)
    assert db.count_windows_fixes() == 0 and db.sync_state("msrc").last_success == ""
    assert MsrcSource().sync(whole, db, tmp_path, lambda _: None).changed
    asked = [url.rsplit("/", 1)[-1] for url, _ in whole.requests]
    assert asked == ["updates", "2026-Sep", "Dec-2026"]  # the others came from the cache


def test_a_shorter_list_or_no_rows_at_all_leaves_the_data(db: VulnDb, tmp_path: Path) -> None:
    MsrcSource().sync(serve(), db, tmp_path, lambda _: None)
    rows = db.count_windows_fixes()
    with pytest.raises(SourceError, match="shrank from 9 to 7"):
        MsrcSource().sync(
            serve(listing(**{"2026_Dec": "", "2026_Nov": ""})), db, tmp_path, lambda _: None
        )
    assert db.count_windows_fixes() == rows
    with VulnDb(tmp_path / "other.sqlite") as empty:
        nothing = {d.replace("-", "_"): document("Windows 95", row("4.0")) for d in DOCUMENTS}
        (tmp_path / "c").mkdir()
        with pytest.raises(SourceError, match="the format has changed"):
            MsrcSource().sync(serve(**nothing), empty, tmp_path / "c", lambda _: None)
        assert empty.sync_state("msrc").last_success == "" and not list((tmp_path / "c").iterdir())


@pytest.mark.parametrize(
    "body",
    [
        b"<xml/>",
        b"[]",
        b'{"value": []}',
        b'{"value": [{"ID": "../../etc", "CurrentReleaseDate": "2026-12-08T08:00:00Z"}]}',
        b'{"value": [{"ID": "2026-Dec", "CurrentReleaseDate": "now"}]}',
        b'{"value": [7]}',
    ],
)
def test_an_unusable_list_is_refused(body: bytes) -> None:
    with pytest.raises(SourceError):
        parse_list(body)


@pytest.mark.parametrize(
    "body", [b"<xml/>", b"[]", b"{}", b'{"ProductTree": {"FullProductName": [{"ProductID": "1"}]}}']
)
def test_an_unusable_document_is_refused(body: bytes) -> None:
    with pytest.raises(SourceError):
        parse_document("2026-Dec", body)


def test_an_empty_document_has_no_rows() -> None:
    # 2017-May-B, as Microsoft serves it: no products, no "Vulnerability" at all.
    assert parse_document("2017-May-B", b'{"ProductTree": {}}').fixes == set()


@pytest.mark.parametrize(
    ("name", "month"),
    [
        ("2026-Dec", "2026-12"),
        ("Dec-2026", "2026-12"),
        ("2017-May-B", "2017-05"),
        ("2018-FEB", "2018-02"),
        ("2026-Foo", ""),
        ("December", ""),
    ],
)
def test_months(name: str, month: str) -> None:
    assert month_of(name) == month


@pytest.mark.parametrize(
    ("name", "found"),
    [
        ("Windows Server 2022", ("server-2022", "")),
        ("Windows Server 2019  (Server Core installation)", ("server-2019", "")),
        ("Windows Server 2022, 23H2 Edition (Server Core installation)", None),
        ("Windows Server 2012 R2", None),
        ("Windows 10 Version 22H2 for x64-based Systems", ("10-22h2", "x64")),
        ("Windows 10 Version 1809 for 32-bit Systems", ("10-1809", "x86")),
        ("Windows 10 for x64-based Systems", ("10-1507", "x64")),
        ("Windows 11 version 26H1 for x64-based Systems", ("11-26h1", "x64")),
        ("Windows 11 Version 24H2 for ARM64-based Systems", ("11-24h2", "arm64")),
        ("Windows 11 for x64-based Systems", None),  # 21H2, long out of support
        ("Windows 10 Version 1903 for x64-based Systems", None),
        ("Windows Admin Center", None),
    ],
)
def test_products(name: str, found: tuple[str, str] | None) -> None:
    assert product_release(name) == found


def test_kinds_and_builds() -> None:
    server = "Windows Server 2025"
    assert parsed(
        server,
        row("10.0.26100.34034"),
        row("10.0.26100.33922", SubType="Security HotPatch Update"),
        row("10.0.26100.33222", SubType="AzureHotpatch"),
        row("10.0.26100.33991", SubType="Standalone Security Update"),
        row("10.0.26100.34029", SubType="Servicing Stack Update"),
        row("10.0.26100.100​", Description={"Value": "KB5000001"}),  # a zero-width character
        row(""),
    ) == [
        ("server-2025", "", "hotpatch", 33222, "5143584"),
        ("server-2025", "", "hotpatch", 33922, "5143584"),
        ("server-2025", "", "ordinary", 0, "5143584"),
        ("server-2025", "", "ordinary", 100, "5000001"),
        ("server-2025", "", "ordinary", 34034, "5143584"),
        ("server-2025", "", "servicing", 34029, "5143584"),
        ("server-2025", "", "standalone", 33991, "5143584"),
    ]
    # Another release's build, an answer that is no vendor fix, and no KB and no build.
    other = parse_document(
        "2026-Jun",
        document(
            server,
            row("10.0.26200.4349"),
            row("10.0.26100.8655"),  # Windows 11's, under Server 2025 (CVE-2026-50507)
            row("6.3.9600.1"),
            row("10.0.26100.34034", Type=6),
            row("", Description={"Value": "Release Notes"}),
        ),
    )
    assert other.fixes == set()
    assert other.dropped == Counter({"another release's build": 2, "unreadable build": 1})
    # Versions that share their files carry each other's builds.
    assert parsed("Windows 10 Version 21H2 for x64-based Systems", row("10.0.19041.3570")) == [
        ("10-21h2", "x64", "ordinary", 3570, "5143584")
    ]


def test_dotnet_framework_rows() -> None:
    assert dotnet_versions("2.0.50727.9192 AND 4.8.4813.0") == [("4.8", 4813)]
    assert dotnet_versions("4.7.4152.0 & 3.0.6920.9181") == [("4.7.2", 4152)]
    assert dotnet_versions("4.8.1.09321.01") == [("4.8.1", 9321)]
    assert dotnet_versions("4.8.10008.0") == [("4.8.1", 10008)]
    assert dotnet_versions("4.8.4813.0 and 4.8.9366.0") == [("4.8", 4813), ("4.8.1", 9366)]
    assert dotnet_versions("10.0.14393.9782") == [] and dotnet_versions("") == []
    product = "Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2022"
    assert parsed(product, row("4.8.4813.0")) == [
        ("server-2022", "", "dotnet-4.8", 4813, "5143584")
    ]
    assert parsed(product, row("")) == [("server-2022", "", "dotnet", 0, "5143584")]


def test_an_advisory_without_a_cve_number_is_left_out() -> None:
    body = document("Windows Server 2022", row("10.0.20348.6019"), cve="ADV260001")
    assert parse_document("2026-Dec", body).fixes == set()


def test_a_database_from_before_windows_updates_opens(tmp_path: Path) -> None:
    path = tmp_path / "old.sqlite"
    with VulnDb(path) as db:
        db._db.execute("DROP TABLE windows_fix")
        db._db.execute("UPDATE meta SET value = '3' WHERE key = 'schema_version'")
        db._db.commit()
    with VulnDb(path, read_only=True) as db:
        assert db.windows_fixes("server-2022", "") == [] and db.newest_windows_month() == ""
    with VulnDb(path) as db:  # `db sync` adds the table
        assert db.count_windows_fixes() == 0 and db.has_windows
