"""Microsoft's Security Update Guide: documents, rows and the sync that reads only changes.

``tests/fixtures/vulndb/msrc`` is cut from Microsoft's own documents of 2026-12-26: a few CVEs
per combination of updates, five Windows releases, the fields the adapter reads."""

from __future__ import annotations

import json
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
    looks_like_release,
    month_of,
    parse_document,
    parse_list,
    product_releases,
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


def tracking(name: str, changed: str) -> dict[str, Any]:
    return {
        "DocumentTracking": {
            "Identification": {"ID": {"Value": name}},
            "CurrentReleaseDate": changed,
        }
    }


def document(
    product: str,
    *rows: dict[str, Any],
    cve: str = "CVE-2026-0001",
    name: str = "2026-Dec",
    changed: str = "2026-12-26T01:20:41",
) -> bytes:
    return json.dumps(
        {
            **tracking(name, changed),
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
    assert sorted(set(state.cursor) - {"reader"}) == DOCUMENTS and "newest 2026-12" in state.detail
    assert list(tmp_path.glob("*.json")) == []  # 371 MB of documents are not kept
    before = db.windows_fixes("server-2022", "")
    (one,) = [f for f in before if f.cve_id == "CVE-2026-125570" and f.document == "2026-Dec"]
    assert (one.revision, one.kind, one.month) == (6016, "ordinary", "2026-12")
    assert one.component == "OpenSSH for Windows" and one.kb == "5133464"

    client = serve()
    result = MsrcSource().sync(client, db, tmp_path, lambda _: None)
    assert not result.changed and [url for url, _ in client.requests] == [LIST_URL]
    assert db.windows_fixes("server-2022", "") == before

    # One document changed: its rows are replaced, and no other's.
    data = json.loads((SLICE / "2026-Dec.json").read_bytes())
    data["DocumentTracking"]["CurrentReleaseDate"] = "2027-01-02T08:00:00Z"
    (one,) = [v for v in data["Vulnerability"] if v["CVE"] == "CVE-2026-125570"]
    one["CVE"] = "CVE-2027-0001"
    client = serve(
        listing(**{"2026_Dec": "2027-01-02T08:00:00Z"}), **{"2026_Dec": json.dumps(data).encode()}
    )
    assert MsrcSource().sync(client, db, tmp_path, lambda _: None).changed
    assert [url for url, _ in client.requests] == [LIST_URL, API + "cvrf/2026-Dec"]
    after = db.windows_fixes("server-2022", "")
    assert {f.document for f in set(after) ^ set(before)} == {"2026-Dec"}
    assert "CVE-2027-0001" in {f.cve_id for f in after}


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


def test_a_document_missing_from_the_list_keeps_its_rows(db: VulnDb, tmp_path: Path) -> None:
    # Without them the updates they name would look installed.
    MsrcSource().sync(serve(), db, tmp_path, lambda _: None)
    rows, state = db.count_windows_fixes(), db.sync_state("msrc")
    short = listing(**{"2026_Dec": "", "Dec_2026": "", "2026_Nov": ""})
    result = MsrcSource().sync(serve(short), db, tmp_path, lambda _: None)
    assert not result.changed and "3 not in Microsoft's list any more and kept" in result.detail
    assert db.count_windows_fixes() == rows and db.sync_state("msrc").cursor == state.cursor
    # Back in the list: nothing to read again.
    client = serve()
    MsrcSource().sync(client, db, tmp_path, lambda _: None)
    assert [url for url, _ in client.requests] == [LIST_URL]
    # "Dec-2026" is an empty document that Microsoft also lists: it replaces nothing.
    result = MsrcSource().sync(serve(listing(**{"2026_Dec": ""})), db, tmp_path, lambda _: None)
    assert not result.changed and db.newest_windows_month() == "2026-12"

    gone = {d.replace("-", "_"): "" for d in DOCUMENTS[:5]}
    with pytest.raises(SourceError, match="the list lacks 5 of the 9 stored documents"):
        MsrcSource().sync(serve(listing(**gone)), db, tmp_path, lambda _: None)


def test_a_document_under_a_new_id_replaces_the_old_one(db: VulnDb, tmp_path: Path) -> None:
    MsrcSource().sync(serve(), db, tmp_path, lambda _: None)
    rows = db.count_windows_fixes()
    renamed = json.loads((SLICE / "2026-Nov.json").read_bytes())
    renamed["DocumentTracking"]["Identification"]["ID"]["Value"] = "2026-NOV"
    client = serve(listing().replace(b"2026-Nov", b"2026-NOV"))
    client.routes[API + "cvrf/2026-NOV"] = json.dumps(renamed).encode()
    result = MsrcSource().sync(client, db, tmp_path, lambda _: None)
    assert result.changed and "kept" not in result.detail
    assert db.count_windows_fixes() == rows and db.count_windows_fixes("2026-Nov") == 0


def test_a_document_in_another_format_is_refused(db: VulnDb, tmp_path: Path) -> None:
    """Rows that are lost would read as fixes that no host lacks."""
    MsrcSource().sync(serve(), db, tmp_path, lambda _: None)
    rows, state = db.count_windows_fixes(), db.sync_state("msrc")
    changed = "2027-01-02T08:00:00Z"
    whole = json.loads((SLICE / "2026-Dec.json").read_bytes())
    whole["DocumentTracking"]["CurrentReleaseDate"] = changed
    no_builds = json.loads(json.dumps(whole).replace('"FixedBuild"', '"Fixed"'))
    for body, why in (
        (whole | {"Vulnerability": []}, "names products but no vulnerability"),
        (whole | {"Vulnerability": {}}, "names products but no vulnerability"),
        (whole | {"Vulnerability": whole["Vulnerability"][:5]}, "the format has changed"),
        (no_builds, "Windows rows have no build"),
        (whole | tracking("2026-Nov", changed), "the answer is another document"),
        (whole | {"DocumentTracking": {}}, "the answer is another document"),
        (whole | tracking("2026-Dec", "soon"), "no usable CurrentReleaseDate"),
    ):
        client = serve(listing(**{"2026_Dec": changed}), **{"2026_Dec": json.dumps(body).encode()})
        with pytest.raises(SourceError, match=why):
            MsrcSource().sync(client, db, tmp_path, lambda _: None)
        assert db.count_windows_fixes() == rows and db.sync_state("msrc").cursor == state.cursor
        assert not list(tmp_path.glob("2026-Dec*"))  # a broken copy is not read twice


def test_an_older_copy_and_another_reader_are_read_again(db: VulnDb, tmp_path: Path) -> None:
    # The list says 27 December, the document 26: the next sync asks for it once more.
    MsrcSource().sync(
        serve(listing(**{"2026_Dec": "2026-12-27T08:00:00Z"})), db, tmp_path, lambda _: None
    )
    client = serve(listing(**{"2026_Dec": "2026-12-27T08:00:00Z"}))
    MsrcSource().sync(client, db, tmp_path, lambda _: None)
    assert [url for url, _ in client.requests] == [LIST_URL, API + "cvrf/2026-Dec"]
    # Rows that an older version of this file read differently.
    state = db.sync_state("msrc")
    db.set_sync_state("msrc", cursor=state.cursor | {"reader": "0"}, records=1)
    client = serve()
    MsrcSource().sync(client, db, tmp_path, lambda _: None)
    assert len(client.requests) == 1 + len(DOCUMENTS)


def test_no_rows_at_all_is_another_format(tmp_path: Path) -> None:
    with VulnDb(tmp_path / "other.sqlite") as empty:
        nothing = {
            d.replace("-", "_"): document("Windows 95", row("4.0"), name=d) for d in DOCUMENTS
        }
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
    "body",
    [
        b"<xml/>",
        b"[]",
        b"{}",
        json.dumps(
            tracking("2026-Dec", "2026-12-26T01:20:41")
            | {"ProductTree": {"FullProductName": [{"ProductID": "1"}]}}
        ).encode(),
    ],
)
def test_an_unusable_document_is_refused(body: bytes) -> None:
    with pytest.raises(SourceError):
        parse_document("2026-Dec", body)


def test_an_empty_document_has_no_rows() -> None:
    # 2017-May-B, as Microsoft serves it: no products, no "Vulnerability" at all.
    body = tracking("2017-May-B", "2017-05-09T07:00:00") | {"ProductTree": {}}
    assert parse_document("2017-May-B", json.dumps(body).encode()).fixes == set()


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
    assert product_releases(name) == ((found,) if found else ())


def test_products_without_a_processor() -> None:
    """.NET Framework's products since August 2026: one row for every processor."""
    arches = [arch for _, arch in product_releases("Windows 10 version 22H2")]
    assert arches == ["x64", "arm64", "x86"]
    assert product_releases("Windows 11 version 24H2") == (("11-24h2", "x64"), ("11-24h2", "arm64"))
    assert product_releases("Windows 10") == product_releases("Windows 11 version 21H2") == ()
    product = "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows 11 version 24H2"
    assert parsed(product, row("4.8.9366.0")) == [
        ("11-24h2", "arm64", "dotnet-4.8.1", 9366, "5143584"),
        ("11-24h2", "x64", "dotnet-4.8.1", 9366, "5143584"),
    ]


def test_every_product_name_of_2026_is_understood() -> None:
    """All the names with a fix in the twelve documents of 2026, as Microsoft wrote them."""
    names = (SLICE / "products-2026.txt").read_text("utf-8").splitlines()
    assert len(names) > 100
    for name in names:
        on = name.partition(" on ")[2] if ".NET Framework" in name else name
        assert not looks_like_release(on), name
    assert looks_like_release("Windows 11 version 26H2, all processors")
    assert looks_like_release("Windows Server 2025 (all installations)")
    assert not looks_like_release("Windows 10 Version 1809 for HoloLens")
    assert not looks_like_release("Windows Server 2022, 23H2 Edition (Server Core installation)")
    new = parse_document(
        "2026-Dec", document("Windows Server 2025 (all installations)", row("10.0.26100.34034"))
    )
    assert new.fixes == set() and new.dropped == {"a product name Sussus does not know": 1}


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
            name="2026-Jun",
        ),
    )
    assert other.fixes == set()
    assert other.dropped == {
        "another release's build": 2,
        "unreadable build": 1,
        "no build": 1,
    }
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
    assert dotnet_versions("10.0.10240.20890") == []  # Windows' own, though 10240 is in a range
    assert dotnet_versions("2.0.50727.9182 & 3.0.30729.9168") == []
    # Spellings of 2022 to 2024.
    assert dotnet_versions("10.0.04614.06") == dotnet_versions("04614.06") == [("4.8", 4614)]
    assert dotnet_versions("3.5.04057.05") == [("4.7.2", 4057)]
    assert dotnet_versions("4.8.109277.02") == [("4.8.1", 9277)]
    product = "Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2022"
    assert parsed(product, row("4.8.4813.0")) == [
        ("server-2022", "", "dotnet-4.8", 4813, "5143584")
    ]
    assert parsed(product, row("")) == [("server-2022", "", "dotnet", 0, "5143584")]
    odd = parse_document("2026-Dec", document(product, row("4.9.1234.0")))
    assert [f.kind for f in odd.fixes] == ["dotnet"]
    assert odd.dropped == {"unreadable .NET Framework version": 1}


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
