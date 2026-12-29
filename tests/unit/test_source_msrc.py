"""Microsoft's Security Update Guide: documents, rows and the sync that reads only changes.

``tests/fixtures/vulndb/msrc`` is cut from Microsoft's own documents of 2026-12-26: a few CVEs
per combination of updates, five Windows releases, the fields the adapter reads, and a few
CVEs of Microsoft's own programs."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import ProgramFix
from sussus.vulndb.source import SourceError, SyncResult
from sussus.vulndb.sources import msrc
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
from sussus.vulndb.sources.msrc_programs import (
    ADDRESS,
    ANOTHER,
    NO_BUILD,
    UNREADABLE,
    looks_like_program,
    program_builds,
    program_product,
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
    assert result.changed and db.count_windows_fixes() > 2000 and db.count_program_fixes() == 76
    assert result.records == db.count_windows_fixes() + db.count_program_fixes()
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
    programs = db.program_fixes("sql-server-2022", "exchange-se")
    assert {f.program for f in programs} == {"sql-server-2022", "exchange-se"}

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
    assert db.program_fixes("sql-server-2022", "exchange-se") == programs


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
    programs = db.count_program_fixes()
    short = listing(**{"2026_Dec": "", "Dec_2026": "", "2026_Nov": ""})
    result = MsrcSource().sync(serve(short), db, tmp_path, lambda _: None)
    assert not result.changed and "3 not in Microsoft's list any more and kept" in result.detail
    assert db.count_windows_fixes() == rows and db.sync_state("msrc").cursor == state.cursor
    assert db.count_program_fixes() == programs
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


def test_a_kept_document_is_read_when_it_is_listed_again(db: VulnDb, tmp_path: Path) -> None:
    """One that was missing while another reader took over has nothing of what is new in it."""
    MsrcSource().sync(serve(), db, tmp_path, lambda _: None)
    with db.transaction():
        db.replace_program_fixes("2026-Nov", ())
    db.set_sync_state("msrc", cursor=db.sync_state("msrc").cursor | {"reader": "1"}, records=1)
    result = MsrcSource().sync(serve(listing(**{"2026_Nov": ""})), db, tmp_path, lambda _: None)
    assert "1 not in Microsoft's list any more and kept as an older Sussus read" in result.detail
    assert db.count_program_fixes("2026-Nov") == 0 and db.count_windows_fixes("2026-Nov")
    client = serve()
    MsrcSource().sync(client, db, tmp_path, lambda _: None)
    assert [url for url, _ in client.requests] == [LIST_URL, API + "cvrf/2026-Nov"]
    assert db.count_program_fixes("2026-Nov")


def test_a_document_under_a_new_id_replaces_the_old_one(db: VulnDb, tmp_path: Path) -> None:
    MsrcSource().sync(serve(), db, tmp_path, lambda _: None)
    rows, programs = db.count_windows_fixes(), db.count_program_fixes()
    renamed = json.loads((SLICE / "2026-Nov.json").read_bytes())
    renamed["DocumentTracking"]["Identification"]["ID"]["Value"] = "2026-NOV"
    client = serve(listing().replace(b"2026-Nov", b"2026-NOV"))
    client.routes[API + "cvrf/2026-NOV"] = json.dumps(renamed).encode()
    result = MsrcSource().sync(client, db, tmp_path, lambda _: None)
    assert result.changed and "kept" not in result.detail
    assert db.count_windows_fixes() == rows and db.count_windows_fixes("2026-Nov") == 0
    assert db.count_program_fixes() == programs and db.count_program_fixes("2026-Nov") == 0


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
    assert state.cursor["reader"] == "2"
    db.set_sync_state("msrc", cursor=state.cursor | {"reader": "1"}, records=1)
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
        ("0000-Dec", ""),
        ("Dec-0000", ""),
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


# -- Microsoft's own programs ----------------------------------------------------------------


def programs(name: str) -> dict[tuple[str, str, str], list[tuple[str, str, str]]]:
    """(program, line, CVE) -> the (state, build, KB) of a recorded document."""
    found: dict[tuple[str, str, str], list[tuple[str, str, str]]] = {}
    fixes = parse_document(name, (SLICE / f"{name}.json").read_bytes()).programs
    for f in sorted(fixes, key=lambda f: f.build):
        assert f.document == name and f.month == month_of(name)
        found.setdefault((f.program, f.line, f.cve_id), []).append((f.state, f.build, f.kb))
    return found


def program_rows(product: str, *rows: dict[str, Any]) -> set[tuple[str, str, str, str, str]]:
    fixes = parse_document("2026-Dec", document(product, *rows)).programs
    return {(f.program, f.line, f.state, f.build, f.kb) for f in fixes}


def test_programs_of_december_2026() -> None:
    """SQL Server per branch, Exchange per cumulative update, and Edge's two channels, which
    Microsoft names as one product."""
    rows = programs("2026-Dec")
    cve = "CVE-2026-124234"
    assert {k[:2]: v for k, v in rows.items() if k[2] == cve} == {
        ("sql-server-2017", "GDR"): [("fixed", "14.0.2160.6", "5136063")],
        ("sql-server-2017", "CU31"): [("fixed", "14.0.3580.5", "5136062")],
        ("sql-server-2019", "GDR"): [("fixed", "15.0.2220.5", "5136061")],
        ("sql-server-2019", "CU32"): [("fixed", "15.0.4520.7", "5136060")],
        ("sql-server-2022", "GDR"): [("fixed", "16.0.1230.4", "5136059")],
        ("sql-server-2022", "CU28"): [("fixed", "16.0.4335.5", "5133578")],
        ("sql-server-2025", "GDR"): [("fixed", "17.0.1165.4", "5136058")],
        ("sql-server-2025", "CU11"): [("fixed", "17.0.5075.4", "5133577")],
    }
    # "Microsoft SQL Server 2022 for x64-based Systems (GDR) on Windows", once in 132 documents.
    assert rows["sql-server-2022", "GDR", "CVE-2026-134095"] == [
        ("fixed", "16.0.1230.4", "5136059")
    ]
    # Written 15.02.2562.058.
    assert rows["exchange-se", "RTM", "CVE-2026-118155"] == [("fixed", "15.2.2562.58", "5133455")]
    # The exploited flaw without an update: only among the affected products.
    assert rows["exchange-se", "RTM", "CVE-2026-145693"] == [("named", "", "")]
    assert ("exchange-se", "CU1", "CVE-2026-145693") not in rows
    # One product name, two builds: Extended Stable gets a fix of its own.
    assert rows["edge", "", "CVE-2026-141683"] == [
        ("fixed", "156.0.4314.140", ""),
        ("fixed", "158.0.4370.61", ""),
    ]
    # 32 and 64 bits are one row.
    assert rows["office-ltsc-2024", "", "CVE-2026-122599"] == [("fixed", "16.0.17932.21216", "")]


def test_programs_with_odd_builds_in_microsofts_documents() -> None:
    october, september, august, july = (
        programs(f"2026-{month}") for month in ("Oct", "Sep", "Aug", "Jul")
    )
    # Two bands of the SDK in one text: "9.0.319, 9.0.122".
    assert october["dotnet-runtime", "9.0", "CVE-2026-70161"] == [
        ("fixed", "9.0.122", "5130035"),
        ("fixed", "9.0.319", "5130035"),
    ]
    # "11.0.100-rc.3.26522.148", "18.12 Insiders 3" and "11.0 RC1": before the release came.
    assert october["dotnet", "11.0", "CVE-2026-111497"] == [("preview", "11.0.100", "")]
    assert october["visual-studio-2026", "18.12", "CVE-2026-111497"] == [("preview", "18.12", "")]
    assert september["dotnet-runtime", "11.0", "CVE-2026-58649"] == [("preview", "11.0", "")]
    # Visual Studio 2017 stands there under two names: 15.9.84 and "1416/1.0.0.2026202302".
    assert october["visual-studio-2017", "15.9", "CVE-2026-111497"] == [
        ("fixed", "", ""),
        ("fixed", "15.9.84", ""),
    ]
    # Named as affected and without a fix, beside lines that have one.
    assert october["visual-studio-2026", "18.13", "CVE-2026-119379"] == [("named", "", "")]
    assert july["visual-studio-2019", "16.11", "CVE-2026-47304"] == [("named", "", "")]
    assert july["visual-studio-2022", "17.14", "CVE-2026-47304"] == [("fixed", "17.14.36", "")]
    # Office had a web address until August 2026, and some rows of Edge nothing at all.
    assert august["office-ltsc-2021", "", "CVE-2026-58651"] == [("fixed", "", "")]
    assert august["powershell", "7.5", "CVE-2026-50523"] == [("fixed", "7.5.10.0", "")]
    assert july["edge", "", "CVE-2026-13918"] == [("fixed", "", "")]


def test_every_program_name_in_microsofts_documents_is_understood() -> None:
    """All names of the 132 documents that start like one of the programs (of Edge's old
    names for each Windows release only one of a kind)."""
    names = (SLICE / "programs.txt").read_text("utf-8").splitlines()
    found: dict[str, set[str]] = {}
    for name in names:
        assert not looks_like_program(name), name
        if product := program_product(name):
            assert not product_releases(name), name
            found.setdefault(product[0], set()).add(product[1])
    packages = {p for p in found if p.startswith("dotnet-package:")}
    assert len(packages) == 16 and "dotnet-package:Microsoft.AspNetCore.SignalR.Core" in packages
    assert set(found) - packages == {
        "aspnetcore",
        "dotnet",
        "dotnet-runtime",
        "edge",
        "exchange-2016",
        "exchange-2019",
        "exchange-se",
        "office-ltsc-2021",
        "office-ltsc-2024",
        "powershell",
        *(f"sql-server-{year}" for year in (2016, 2017, 2019, 2022, 2025)),
        *(f"visual-studio-{year}" for year in (2017, 2019, 2022, 2026)),
    }
    assert found["edge"] == {"", "Extended Stable"}
    assert found["sql-server-2025"] == {"GDR", *(f"CU{n}" for n in (2, 3, 4, 6, 8, 9, 10, 11))}
    assert {"SP3 GDR", "SP3 Azure Connect", "SP2 CU17", "CU"} < found["sql-server-2016"]
    assert found["exchange-se"] == {"RTM", "CU1"} and "CU23" in found["exchange-2016"]
    assert {"7.4", "7.5", "7.6", "7.7"} < found["powershell"]


@pytest.mark.parametrize(
    ("name", "found"),
    [
        ("Microsoft Edge (Chromium-based) Extended Stable", ("edge", "Extended Stable")),
        ("Microsoft SQL Server 2025 for x64-based Systems CU10", ("sql-server-2025", "CU10")),
        ("Microsoft SQL Server 2019 for x64-based Systems (CU 32)", ("sql-server-2019", "CU32")),
        ("Microsoft SQL Server 2017 for x64-based Systems (CU)", ("sql-server-2017", "CU")),
        (
            "Microsoft SQL Server 2016 Service Pack 2 for x64-based Systems (CU 15)",
            ("sql-server-2016", "SP2 CU15"),
        ),
        (
            "Microsoft Visual Studio 2019 version 16.7 (includes 16.0 \u2013 16.6)",
            ("visual-studio-2019", "16.7"),
        ),
        ("Microsoft Visual Studio 2017", ("visual-studio-2017", "")),
        ("Microsoft Exchange Server 2019 Cumulative Update 15", ("exchange-2019", "CU15")),
        ("Microsoft Exchange Server 2019", ("exchange-2019", "")),
        ("PowerShell Core 7.0", ("powershell", "7.0")),
        ("PowerShell 7.5 installed on Windows", ("powershell", "7.5")),
        (".NET 8.0 installed on Windows", ("dotnet", "8.0")),
        (".NET 8.0 runtime installed on Windows", ("dotnet-runtime", "8.0")),
        ("ASP.NET Core 10.0", ("aspnetcore", "10.0")),
        (
            "System.Formats.Cbor on .NET 8.0 runtime installed on Windows",
            ("dotnet-package:System.Formats.Cbor", "8.0"),
        ),
        # Something else, and known to be.
        (".NET 8.0 installed on Linux", None),
        ("Microsoft Edge for Android", None),
        ("Microsoft Edge (Chromium-based) Updater", None),
        ("Microsoft Office LTSC for Mac 2024", None),
        ("Visual Studio 2022 for Mac version 17.3", None),
        ("SQL Server 2019 for Linux Containers", None),
        ("SQL Server 2017 Reporting Services", None),
        ("Microsoft Exchange Server 2013 Cumulative Update 23", None),
        ("Microsoft Visual Studio Code CoPilot Chat Extension", None),
    ],
)
def test_program_names(name: str, found: tuple[str, str] | None) -> None:
    assert program_product(name) == found
    assert not looks_like_program(name)


@pytest.mark.parametrize(
    "name",
    [
        "Microsoft SQL Server 2028 for x64-based Systems (GDR)",
        "Microsoft SQL Server 2022 for ARM64-based Systems (GDR)",
        "Microsoft Visual Studio 2029 version 19.0",
        "Microsoft Office LTSC 2027 for 64-bit editions",
        "Microsoft Exchange Server Subscription Edition",
        "Microsoft Edge (Chromium-based) Long Term",
        "PowerShell 8.0",
        "PowerShell 7.6 on Windows",
        ".NET 12.0 SDK installed on Windows",
    ],
)
def test_a_program_name_sussus_does_not_know_is_kept_as_such(name: str) -> None:
    """Without it, every host with the program would be clean after Microsoft renames it."""
    assert program_product(name) is None
    family = looks_like_program(name)
    assert family in {
        "?sql-server", "?visual-studio", "?office-ltsc", "?exchange", "?edge", "?powershell",
        "?dotnet",
    }  # fmt: skip
    read = parse_document("2026-Dec", document(name, row("1.2.3.4"), row("1.2.3.5")))
    unknown = {ProgramFix("2026-Dec", "2026-12", family, name, "CVE-2026-0001", "named", "", "")}
    assert read.programs == unknown and set(read.program_cves) == {"CVE-2026-0001"}
    assert read.dropped == {"a program name Sussus does not know": 2}
    assert looks_like_program("\u200b" + name) == family
    # Also when it only stands among the affected products.
    body = json.loads(document(name))
    body["Vulnerability"][0]["ProductStatuses"] = [{"ProductID": ["1"], "Type": 3}]
    read = parse_document("2026-Dec", json.dumps(body).encode())
    assert read.programs == unknown
    assert read.dropped == {"a program name Sussus does not know": 1}


def test_what_the_documents_say_of_a_flaw_in_a_program() -> None:
    """The title tells a Chromium flaw from one of Edge's own, and NVD can lack the flaw."""
    read = parse_document("2026-Dec", (SLICE / "2026-Dec.json").read_bytes())
    assert set(read.program_cves) == {f.cve_id for f in read.programs}
    name, fix = "Microsoft Edge (Chromium-based)", row("159.0.4402.70")
    body = json.loads(document(name, fix))
    flaw = body["Vulnerability"][0]
    flaw["Title"] = {"Value": "Chromium: CVE-2026-0001  Use after\u200b free " + "x" * 400}
    flaw["RevisionHistory"] = [
        {"Date": "2026-12-20T08:00:00"},
        {"Date": "2026-12-11T08:00:00"},
        {"Date": None},
    ]
    found = parse_document("2026-Dec", json.dumps(body).encode()).program_cves["CVE-2026-0001"]
    assert (found.published, found.changed) == ("2026-12-11", "2026-12-20")
    assert len(found.title) == 300
    assert found.title.startswith("Chromium: CVE-2026-0001 Use after free xxx")
    bare = parse_document("2026-Dec", document(name, fix)).program_cves["CVE-2026-0001"]
    assert (bare.published, bare.changed, bare.title) == ("", "", "")
    # Fixed on Microsoft's side: CVE-2026-32208, a flaw in Entra ID filed under Edge.
    for answer, kept in (("No", set()), ("Yes", {"CVE-2026-0001"})):
        note = {"Title": "Customer Action Required", "Type": 6, "Value": answer}
        flaw["Notes"] = [note]
        read = parse_document("2026-Dec", json.dumps(body).encode())
        assert set(read.program_cves) == {f.cve_id for f in read.programs} == kept


def test_builds_of_programs() -> None:
    def read(program: str, line: str, text: str) -> tuple[list[str], str]:
        builds, why = program_builds(program, line, text)
        assert {state for state, _ in builds} == {"fixed"}
        return [build for _, build in builds], why

    assert read("edge", "", "159.0.4402.70") == (["159.0.4402.70"], "")
    assert read("edge", "", "v136.0.3240.64") == (["136.0.3240.64"], "")
    assert read("sql-server-2022", "CU19", "\t\n16.0.4200.1") == (["16.0.4200.1"], "")
    assert read("sql-server-2022", "CU19", "16.0.4200.1\u200b") == (["16.0.4200.1"], "")
    assert read("dotnet", "3.1", "3.1.15-servicing.21214.3") == (["3.1.15"], "")
    assert read("exchange-2016", "CU23", "15.01.2507.071") == (["15.1.2507.71"], "")
    assert read("edge", "", "159.0.4402.70/71") == (["159.0.4402.70"], "")
    # What Microsoft wrote and nobody can compare. The first number is still true.
    for text in ("96.0 1954.29", "109.0.15.18.78", "145.3800.99"):
        assert read("edge", "", text) == ([text.partition(".")[0]], UNREADABLE)
    assert read("edge", "", "") == read("edge", "", " \u200b") == ([""], NO_BUILD)
    assert read("office-ltsc-2024", "", "https://aka.ms/OfficeSecurityReleases") == ([""], ADDRESS)
    assert read("edge", "", "https://aka.ms/EdgeReleases") == ([""], UNREADABLE)
    assert read("dotnet", "9.0", "9.0.319, soon") == (["9.0.319", ""], UNREADABLE)
    # Chrome's number for Edge, and the number of another product or of an older line: every
    # Visual Studio 17.7 is above 17.6.9, and none of them would lack the fix.
    assert read("edge", "", "91.0.4472.77") == (["91"], ANOTHER)
    assert read("edge", "", "112.0.5615.49/50") == (["112"], ANOTHER)
    assert read("edge", "Extended Stable", "122.0.6261.148") == (["122"], ANOTHER)
    assert read("visual-studio-2022", "17.7", "17.6.9") == ([""], ANOTHER)
    assert read("powershell", "7.3", "7.2.14") == ([""], ANOTHER)
    assert read("exchange-2019", "CU1", "15.01.1979.006") == ([""], ANOTHER)
    assert read("sql-server-2019", "GDR", "16.0.1230.4") == ([""], ANOTHER)
    assert read("dotnet", "8.0", "9.0.23") == ([""], ANOTHER)
    # An update of the other branch would accuse or clear every server of this one.
    assert read("sql-server-2022", "GDR", "16.0.4305.5") == ([""], ANOTHER)
    assert read("sql-server-2022", "CU27", "16.0.1210.3") == ([""], ANOTHER)
    assert read("sql-server-2017", "Azure Connect", "14.0.3490.10") == (["14.0.3490.10"], "")
    assert read("sql-server-2016", "SP3 GDR", "13.0.7080.1") == ([""], ANOTHER)
    assert read("sql-server-2016", "SP3 Azure Connect", "13.0.7080.1") == (["13.0.7080.1"], "")
    assert read("sql-server-2016", "SP2 CU17", "13.0.5888.11") == (["13.0.5888.11"], "")
    assert read("office-ltsc-2024", "", "16.0.14334.21116") == ([""], ANOTHER)
    assert read("office-ltsc-2021", "", "16.0.14336.20001") == (["16.0.14336.20001"], "")
    for text in ("9.0.319; 9.0.122", "9.0.319 or 9.0.122", "9.0.319\n9.0.122"):
        assert read("dotnet", "9.0", text) == (["9.0.319", "9.0.122"], "")
    # A later line of the same program is an answer: 16.4 gets no fix of its own any more.
    assert read("visual-studio-2019", "16.4", "16.11.55") == (["16.11.55"], "")
    # A package of .NET has numbers of its own.
    assert read("dotnet-package:Microsoft.Native.Quic.MsQuic.Schannel", "8.0", "2.6.2") == (
        ["2.6.2"],
        "",
    )


def test_a_program_is_named_without_a_fix_only_when_no_row_has_one() -> None:
    name = "Microsoft SQL Server 2022 for x64-based Systems (GDR)"
    body = json.loads(document(name, row("16.0.1230.4", Description={"Value": "5136059"})))
    body["ProductTree"]["FullProductName"] += [
        {"ProductID": "2", "Value": f"{name} on Windows"},  # the same line, without the fix
        {"ProductID": "3", "Value": "Microsoft SQL Server 2025 for x64-based Systems (GDR)"},
        {"ProductID": "4", "Value": "Microsoft SQL Server 2019 for x64-based Systems (GDR)"},
    ]
    statuses = [{"ProductID": ["1", "2", "3"], "Type": 3}, {"ProductID": ["4"], "Type": 4}]
    body["Vulnerability"][0]["ProductStatuses"] = statuses
    read = parse_document("2026-Dec", json.dumps(body).encode())
    where = ("2026-Dec", "2026-12")
    assert read.programs == {
        ProgramFix(
            *where, "sql-server-2022", "GDR", "CVE-2026-0001", "fixed", "16.0.1230.4", "5136059"
        ),
        ProgramFix(*where, "sql-server-2025", "GDR", "CVE-2026-0001", "named", "", ""),
    }
    assert read.dropped == {"a product status Sussus does not know": 1}
    # An advisory without a CVE number, and a row that is no fix.
    advisory = document(name, row("16.0.1230.4"), cve="ADV260001")
    assert parse_document("2026-Dec", advisory).programs == set()
    assert program_rows(name, row("16.0.1230.4", Type=3)) == set()
    assert program_rows(name, row("16.0.1230.4", Description={"Value": "Release Notes"})) == {
        ("sql-server-2022", "GDR", "fixed", "16.0.1230.4", "")
    }


def many(count: int, fixed: str, name: str = "2026-Dec") -> bytes:
    """A document with that many flaws in Edge, and one in Windows."""
    body = json.loads(document("Windows Server 2022", row("10.0.20348.6019"), name=name))
    body["ProductTree"]["FullProductName"].append(
        {"ProductID": "2", "Value": "Microsoft Edge (Chromium-based)"}
    )
    body["Vulnerability"] += [
        {"CVE": f"CVE-2026-{n:05}", "Remediations": [row(fixed, ProductID=["2"])]}
        for n in range(1, count + 1)
    ]
    return json.dumps(body).encode()


def test_program_rows_in_another_format_do_not_hold_windows_back(
    db: VulnDb, tmp_path: Path
) -> None:
    """In 2021-05 most of Edge's rows had Chrome's number. Such a month still has the updates
    of Windows, and a row without a build is stored as one."""
    good = many(60, "159.0.4402.70")
    assert len(parse_document("2026-Dec", good).programs) == 60
    for fixed, build in (("see the release notes", ""), ("145.0.7780.12", "145")):
        read = parse_document("2026-Dec", many(60, fixed))
        assert {f.build for f in read.programs} == {build} and len(read.fixes) == 1
        assert len(read.programs) == 60 and read.vague == ["edge"]
    # A few rows, as in the first days of a month, and the months before there were builds.
    few = parse_document("2026-Dec", many(3, ""))
    assert len(few.programs) == 3 and few.unbuilt == {NO_BUILD: 3} and not few.vague
    old = parse_document("2020-Jun", many(60, "", name="2020-Jun"))
    assert len(old.programs) == 60 and old.unbuilt == {NO_BUILD: 60} and not old.vague

    MsrcSource().sync(serve(**{"2026_Dec": good}), db, tmp_path, print)
    before = db.program_fixes("edge")

    def again(rows: int, changed: str) -> SyncResult:
        body = json.loads(many(rows, "see the release notes"))
        body["DocumentTracking"]["CurrentReleaseDate"] = changed
        fix = body["Vulnerability"][0]["Remediations"][0]
        fix["FixedBuild"] = {"Value": "10.0.20348.7000"}
        served = json.dumps(body).encode()
        client = serve(listing(**{"2026_Dec": changed}), **{"2026_Dec": served})
        return MsrcSource().sync(client, db, tmp_path, print)

    # Half of the rows are gone: the old ones stay, and the document is read again next time.
    result = again(29, "2027-01-02T08:00:00Z")
    assert "2026-Dec has 29 of 60 rows about edge: the format may" in result.detail
    assert db.program_fixes("edge") == before
    assert db.sync_state("msrc").cursor["2026-Dec"] == "rows of reader 2"
    revisions = {
        f.revision for f in db.windows_fixes("server-2022", "") if f.document == "2026-Dec"
    }
    assert revisions == {7000}
    result = again(29, "2027-01-02T08:00:00Z")
    assert db.program_fixes("edge") == before and result.changed
    result = again(60, "2027-01-03T08:00:00Z")
    assert "2026-Dec has no build for most rows about edge" in result.detail
    assert {f.build for f in db.program_fixes("edge") if f.document == "2026-Dec"} == {""}
    assert db.sync_state("msrc").cursor["2026-Dec"] == "2027-01-03T08:00:00"


def test_the_lost_rows_of_one_program_do_not_hide_behind_the_others(
    db: VulnDb, tmp_path: Path
) -> None:
    def december(changed: str, edge: str) -> bytes:
        studio = "17.14.47" if edge.startswith("Microsoft") else "17.14.48"
        body = json.loads(many(60, "159.0.4402.70"))
        body["DocumentTracking"]["CurrentReleaseDate"] = changed
        products = body["ProductTree"]["FullProductName"]
        products[1]["Value"] = edge
        products.append({"ProductID": "3", "Value": "Microsoft Visual Studio 2022 version 17.14"})
        body["Vulnerability"] += [
            {"CVE": f"CVE-2026-{n:05}", "Remediations": [row(studio, ProductID=["3"])]}
            for n in range(1000, 1300)
        ]
        return json.dumps(body).encode()

    def sync(changed: str, edge: str) -> SyncResult:
        listed = listing(**{"2026_Dec": changed})
        client = serve(listed, **{"2026_Dec": december(changed, edge)})
        return MsrcSource().sync(client, db, tmp_path, lambda _: None)

    sync("2027-01-01T08:00:00Z", "Microsoft Edge (Chromium-based)")
    assert len([f for f in db.program_fixes("edge") if f.document == "2026-Dec"]) == 60
    result = sync("2027-01-02T08:00:00Z", "A browser")
    assert "2026-Dec has 0 of 60 rows about edge: the format may" in result.detail
    assert len([f for f in db.program_fixes("edge") if f.document == "2026-Dec"]) == 60
    # What the same document says of another program is used, and the flaws of both have names.
    fixes, flaws = db.program_fixes_in("2026-Dec")
    studio = {f.build for f in fixes if f.program == "visual-studio-2022"}
    assert studio == {"17.14.48"} and len(flaws) == 360
    assert not [f for f in fixes if f.program.startswith("?")]  # the old row says more
    cursor = db.sync_state("msrc").cursor
    assert cursor["2026-Dec"] == "rows of reader 2"
    # Another version of the reader can name them in another way.
    cursor |= {"reader": "1", "2026-Dec": "rows of reader 1"}
    db.set_sync_state("msrc", cursor=cursor, records=1)
    result = sync("2027-01-02T08:00:00Z", "A browser")
    assert "of 60" not in result.detail
    assert not [f for f in db.program_fixes("edge") if f.document == "2026-Dec"]


ODD_DOTNET = ".NET 10.0 LTS edition"


@pytest.mark.parametrize("runtime", [".NET 10.0 installed on Windows", ODD_DOTNET])
def test_dotnet_under_its_other_name_is_not_lost(db: VulnDb, tmp_path: Path, runtime: str) -> None:
    def sync(name: str, changed: str) -> SyncResult:
        body = json.loads(many(60, "10.0.16"))
        body["DocumentTracking"]["CurrentReleaseDate"] = changed
        body["ProductTree"]["FullProductName"][1]["Value"] = name
        served = {"2026_Dec": json.dumps(body).encode()}
        return MsrcSource().sync(
            serve(listing(**{"2026_Dec": changed}), **served), db, tmp_path, lambda _: None
        )

    def stored() -> dict[str, int]:
        return dict(Counter(fix.program for fix in db.program_fixes_in("2026-Dec")[0]))

    sync(ODD_DOTNET, "2027-01-01T08:00:00Z")
    unknown = stored()
    assert sum(unknown.values()) == 60 and all(name.startswith("?") for name in unknown)
    result = sync(".NET 10.0 runtime installed on Windows", "2027-01-02T08:00:00Z")
    assert stored() == {"dotnet-runtime": 60} and "of 60" not in result.detail
    result = sync(runtime, "2027-01-03T08:00:00Z")
    if runtime == ODD_DOTNET:
        assert stored() == {"dotnet-runtime": 60}
        assert "2026-Dec has 0 of 60 rows about dotnet: the format may" in result.detail
    else:
        assert stored() == {"dotnet": 60} and "of 60" not in result.detail


class December:
    """Nights with new copies of one document: each names programs, their flaws and a build."""

    def __init__(self, db: VulnDb, folder: Path) -> None:
        self.db, self.folder, self.day, self.id = db, folder, 0, "2026-Dec"

    def night(self, *programs: tuple[str, range, str], title: str = "A flaw") -> str:
        """What the sync says of rows that were lost, "" when none were."""
        self.day += 1
        changed = f"2027-01-{self.day:02}T08:00:00Z"
        body = json.loads(document("Windows Server 2022", row("10.0.20348.6019"), changed=changed))
        body["DocumentTracking"]["Identification"]["ID"]["Value"] = self.id
        flaws: dict[int, list[dict[str, Any]]] = {}
        for number, (name, numbers, build) in enumerate(programs, 2):
            product = {"ProductID": str(number), "Value": name}
            body["ProductTree"]["FullProductName"].append(product)
            for n in numbers:
                flaws.setdefault(n, []).append(row(build, ProductID=[str(number)]))
        for n, fixes in flaws.items():
            flaw: dict[str, Any] = {"CVE": f"CVE-2026-{n:05}", "Remediations": fixes}
            if title:
                flaw["Title"] = {"Value": title}
                flaw["RevisionHistory"] = [{"Date": "2026-12-08T08:00:00"}]
            body["Vulnerability"].append(flaw)
        client = serve(listing(**{"2026_Dec": changed}).replace(b"2026-Dec", self.id.encode()))
        client.routes[f"{API}cvrf/{self.id}"] = json.dumps(body).encode()
        detail = MsrcSource().sync(client, self.db, self.folder, lambda _: None).detail
        _, _, told = detail.partition(f", {self.id} has ")
        return told.partition(": the format may")[0]

    def rows(self) -> dict[tuple[str, str, str], int]:
        fixes = self.db.program_fixes_in(self.id)[0]
        return dict(Counter((fix.program, fix.line, fix.build) for fix in fixes))


@pytest.fixture
def december(db: VulnDb, tmp_path: Path) -> December:
    return December(db, tmp_path)


EDGE = ("Microsoft Edge (Chromium-based)", range(1, 101), "159.0.4402.70")
KEPT = "rows of reader 2"


def sql_server(year: int, name: str = "Microsoft SQL Server") -> tuple[str, range, str]:
    build = {2019: "15.0.2170.1", 2022: "16.0.1230.4"}[year]
    return f"{name} {year} for x64-based Systems (GDR)", range(200, 206), build


def test_a_program_with_few_flaws_is_not_lost_in_silence(december: December) -> None:
    """SQL Server never had 50 flaws in one document, and .NET seldom has."""
    assert december.night(EDGE, sql_server(2019), sql_server(2022)) == ""
    before = december.rows()
    assert len(before) == 3 and sum(before.values()) == 112
    renamed = [sql_server(year, "Microsoft SQL-Server") for year in (2019, 2022)]
    assert december.night(EDGE, *renamed) == "0 of 12 rows about sql-server"
    assert december.rows() == before
    # Microsoft withdraws a flaw or two, and that is no other format.
    fewer = [(name, range(200, 204), build) for name, _, build in map(sql_server, (2019, 2022))]
    assert december.night(EDGE, *fewer) == ""
    assert sum(december.rows().values()) == 108


def test_one_line_of_dotnet_can_be_lost_alone(december: December) -> None:
    def dotnet(name: str, line: str, flaws: range = range(300, 306)) -> tuple[str, range, str]:
        return f"{name.format(line)} installed on Windows", flaws, f"{line}.4"

    new, old, other = ".NET {} runtime", ".NET {}", "NET {}"
    old_lines = [dotnet(new, "8.0"), dotnet(old, "9.0", range(300, 302))]
    assert december.night(EDGE, dotnet(new, "11.0"), *old_lines) == ""
    before = december.rows()
    # ".NET 11.0" has the same flaws, and is still understood. The two flaws of 9.0 would be
    # too few by themselves, but they were lost under the same new name.
    lost = [dotnet(other, "8.0"), dotnet(other, "9.0", range(300, 302))]
    assert december.night(EDGE, dotnet(new, "11.0"), *lost) == "6 of 14 rows about dotnet"
    assert december.rows() == before


def test_a_withdrawn_line_does_not_freeze_the_others(december: December) -> None:
    """Nothing tells it from a line that is called something else, so its rows stay. But what
    the document says of the other lines is newer than what is stored."""

    def dotnet(line: str, build: str, flaws: range = range(300, 306)) -> tuple[str, range, str]:
        return f".NET {line} runtime installed on Windows", flaws, build

    assert december.night(dotnet("8.0", "8.0.32"), dotnet("11.0", "11.0.1")) == ""
    assert december.night(dotnet("8.0", "8.0.32")) == "6 of 12 rows about dotnet"
    more = range(300, 308)  # two new flaws too, whose build is corrected in the end
    for build, had in (("8.0.33", "6 of 12"), ("8.0.34", "8 of 14")):
        assert december.night(dotnet("8.0", build, more)) == f"{had} rows about dotnet"
        assert december.rows() == {
            ("dotnet-runtime", "8.0", build): 8,
            ("dotnet-runtime", "11.0", "11.0.1"): 6,
        }


def test_dotnet_s_packages_are_lost_together(december: December) -> None:
    """Each has a flaw or two, and there are nine of them in one document."""
    name = "System.Package{} on .NET 8.0 runtime installed on Windows"
    packages = [(name.format(n), range(300 + n, 301 + n), "8.0.34") for n in range(6)]
    assert december.night(EDGE, *packages) == ""
    before = december.rows()
    assert len(before) == 7
    other = [
        (f"System.Package{n} version 8.0", flaws, b) for n, (_, flaws, b) in enumerate(packages)
    ]
    assert december.night(EDGE, *other) == "0 of 6 rows about dotnet"
    assert december.rows() == before
    december.night(EDGE, *packages)
    assert december.night(EDGE, *packages[2:]) == ""  # two that were withdrawn
    assert len(december.rows()) == 5


def test_a_product_nobody_knows_yet_is_not_the_one_that_was_withdrawn(december: December) -> None:
    """SQL Server 2028 has stood beside 2019 all the time."""
    new = ("Microsoft SQL Server 2028 for x64-based Systems (GDR)", range(200, 206), "18.0.1200.1")
    assert december.night(new, sql_server(2019)) == ""
    name, _, build = sql_server(2019)
    assert december.night(new, (name, range(201, 206), build)) == ""
    unknown = ("?sql-server", new[0], "")
    assert december.rows() == {unknown: 6, ("sql-server-2019", "GDR", build): 5}


def test_names_that_nobody_understands_are_not_lost_either(december: December) -> None:
    odd = (ODD_DOTNET, range(300, 420), "10.0.16")
    assert december.night(odd) == ""
    before = december.rows()
    assert before == {("?dotnet", ODD_DOTNET, ""): 120}
    assert december.night() == "0 of 120 rows about dotnet"
    assert december.rows() == before


def test_a_kept_row_says_nothing_of_another_program(december: December) -> None:
    """Visual Studio brings .NET, so the two have the same flaws. The rows that are kept for
    .NET are no answer for a Visual Studio under a name that is not understood."""
    dotnet = (".NET 10.0 installed on Windows", range(300, 360), "10.0.16")
    studio = ("Microsoft Visual Studio 2022 LTS edition", range(300, 360), "17.14.48")
    december.night(dotnet)
    assert december.night(("NET 10", *dotnet[1:]), studio) == "0 of 60 rows about dotnet"
    assert december.rows() == {
        ("dotnet", "10.0", "10.0.16"): 60,
        ("?visual-studio", studio[0], ""): 60,
    }


def test_new_flaws_of_a_program_that_is_kept_are_used(december: December, db: VulnDb) -> None:
    december.night(EDGE)
    new = (EDGE[0], range(501, 521), "159.0.4402.80")
    assert december.night(new) == "0 of 100 rows about edge"
    assert december.rows() == {("edge", "", EDGE[2]): 100, ("edge", "", new[2]): 20}
    assert db.sync_state("msrc").cursor["2026-Dec"] == KEPT
    # And none of them is known without a name for it.
    fixes, flaws = db.program_fixes_in("2026-Dec")
    assert {fix.cve_id for fix in fixes} == {flaw.cve_id for flaw in flaws}


def test_a_flaw_or_two_under_a_name_nobody_knows_keep_their_rows(
    december: December, db: VulnDb
) -> None:
    december.night(EDGE)
    odd = ("Microsoft Edge LTS edition", range(99, 101), "159.0.4402.70")
    assert december.night((EDGE[0], range(1, 99), EDGE[2]), odd) == ""
    assert december.rows() == {("edge", "", EDGE[2]): 100}
    assert db.sync_state("msrc").cursor["2026-Dec"] == "2027-01-02T08:00:00"


def test_a_kept_flaw_does_not_lose_its_title(december: December, db: VulnDb) -> None:
    december.night(EDGE, title="Chromium: CVE-2026-00001 Use after free")
    december.night(("A browser", *EDGE[1:]), title="")
    december.night((EDGE[0], range(1, 10), EDGE[2]), title="")
    _, flaws = db.program_fixes_in("2026-Dec")
    assert {(f.title, f.published) for f in flaws} == {
        ("Chromium: CVE-2026-00001 Use after free", "2026-12-08")
    }


def test_kept_rows_go_when_the_document_gets_another_id(december: December, db: VulnDb) -> None:
    december.night(EDGE)
    assert december.night(("A browser", *EDGE[1:])) == "0 of 100 rows about edge"
    december.id = "2026-DEC"
    assert december.night((EDGE[0], range(1, 80), EDGE[2])) == ""
    assert december.rows() == {("edge", "", EDGE[2]): 79}
    assert db.program_fixes_in("2026-Dec") == ([], [])


def test_another_reader_replaces_the_names_that_the_older_one_gave(
    december: December, db: VulnDb, monkeypatch: pytest.MonkeyPatch
) -> None:
    december.night(EDGE)
    read, reader = msrc.parse_document, msrc.READER

    def renamed(document: str, body: bytes) -> msrc.Parsed:
        found = read(document, body)
        found.programs = {replace(fix, program="edge-stable") for fix in found.programs}
        return found

    monkeypatch.setattr(msrc, "parse_document", renamed)
    monkeypatch.setattr(msrc, "READER", "3")
    # The first night with it the document is broken, so all the old rows stay.
    few = (EDGE[0], range(1, 20), EDGE[2])
    assert december.night(few) == "19 rows about programs and had 100"
    assert december.rows() == {("edge", "", EDGE[2]): 100}
    assert db.sync_state("msrc").cursor["2026-Dec"] == f"rows of reader {reader}"
    assert december.night(EDGE) == ""
    assert december.rows() == {("edge-stable", "", EDGE[2]): 100}


@pytest.mark.parametrize("cve", [["CVE-2026-0001"], {"Value": "CVE-2026-0001"}, 7, None])
def test_a_flaw_without_a_readable_name_costs_itself_only(cve: Any) -> None:
    body = json.loads(document("Microsoft Edge (Chromium-based)", row("159.0.4402.70")))
    body["Vulnerability"].append({"CVE": cve, "Remediations": [row("159.0.4402.70")]})
    assert set(parse_document("2026-Dec", json.dumps(body).encode()).program_cves) == {
        "CVE-2026-0001"
    }


@pytest.mark.parametrize("digits", ["9" * 5000, "\u0661\u0660"])
def test_numbers_that_nobody_can_read_are_not_a_program_nor_a_build(digits: str) -> None:
    names = [".NET {}.0", ".NET {}.0 runtime installed on Windows", "ASP.NET Core 8.{}"]
    names += ["PowerShell 7.{}", "Microsoft Visual Studio 2022 version 17.{}"]
    names += ["System.Text.Json on .NET {}.0"]
    assert [program_product(name.format(digits)) for name in names] == [None] * len(names)
    for text in (f"159.{digits}.4402.70", f"159.0.4402.{digits}"):
        assert program_builds("edge", "", text) == ([("fixed", "159")], UNREADABLE)


def test_no_program_in_any_document_is_another_format(db: VulnDb, tmp_path: Path) -> None:
    windows = {
        d.replace("-", "_"): document("Windows Server 2022", row("10.0.20348.6019"), name=d)
        for d in DOCUMENTS
    }
    (tmp_path / "c").mkdir()
    with pytest.raises(SourceError, match="no row about a program in any document"):
        MsrcSource().sync(serve(**windows), db, tmp_path / "c", lambda _: None)
    assert db.count_windows_fixes() == 0 and not list((tmp_path / "c").iterdir())


def test_the_sync_says_which_program_rows_have_no_build(db: VulnDb, tmp_path: Path) -> None:
    MsrcSource().sync(serve(), db, tmp_path, lambda _: None)
    detail = db.sync_state("msrc").detail
    assert f"{db.count_program_fixes()} about Microsoft's programs" in detail
    assert (
        "rows about programs without a usable build: 1 with a build that cannot be read, "
        "4 with a web address in place of the build, 1 with no build" in detail
    )
    assert db.counts()["program_fix"] == db.count_program_fixes()
    assert db.newest_program_month() == db.newest_program_month("edge") == "2026-12"
    assert db.newest_program_month("dotnet") == "2026-10"
    assert db.newest_program_month("notepad") == "" and db.program_fixes("notepad") == []
    assert db.program_fixes() == []


def test_a_database_from_before_the_programs_opens(tmp_path: Path) -> None:
    path = tmp_path / "old.sqlite"
    with VulnDb(path) as db:
        db._db.execute("DROP TABLE program_fix")
        db._db.execute("UPDATE meta SET value = '5' WHERE key = 'schema_version'")
        db._db.commit()
    with VulnDb(path, read_only=True) as db:
        assert db.program_fixes("edge") == [] and db.newest_program_month() == ""
        assert "program_fix" not in db.counts() and db.has_windows
    with VulnDb(path) as db:  # `db sync` adds the table
        assert db.count_program_fixes() == 0 and db.has_programs
