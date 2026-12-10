"""SUSE and openSUSE advisory adapter (docs/ssh-suse.md).

The records in tests/fixtures/vulndb/distro are byte-exact members of OSV's SUSE and
openSUSE exports, fetched 2026-12-08; ':' in an id is '_' in the file name.
"""

from __future__ import annotations

import io
import json
import sqlite3
import zipfile
from pathlib import Path
from typing import Any

import pytest

from sussus.vulndb.db import ADVISORY_CVES, VulnDb
from sussus.vulndb.models import DistroFix
from sussus.vulndb.source import SourceError
from sussus.vulndb.sources.distro import (
    OSV_BASE,
    SUSE_PREFIXES,
    Parsed,
    SuseSource,
    parse_suse,
    suse_release,
)
from sussus.vulndb.sync import default_sources
from tests.helpers import FakeSyncClient

SAMPLES = Path(__file__).parents[1] / "fixtures" / "vulndb" / "distro"


def load(record_id: str) -> dict[str, Any]:
    path = SAMPLES / f"{record_id.replace(':', '_')}.json"
    doc: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return doc


def parsed(*ids: str) -> Parsed:
    out = Parsed("rpm")
    for record_id in ids:
        parse_suse(load(record_id), out)
    return out


def rows(out: Parsed, release: str, package: str) -> list[DistroFix]:
    return sorted(
        (f for f in out.fixes.values() if f.release == release and f.package == package),
        key=lambda f: (f.advisory, f.fixed),
    )


@pytest.mark.parametrize(
    ("ecosystem", "release"),
    [
        ("SUSE:Linux Enterprise Module for Basesystem 15 SP7", "sles:15.7/basesystem"),
        (
            "SUSE:Linux Enterprise Module for Server Applications 15 SP4",
            "sles:15.4/server-applications",
        ),
        ("SUSE:Linux Enterprise Module for Python 3 15 SP6", "sles:15.6/python3"),
        ("SUSE:Linux Enterprise Module for Package Hub 15 SP6", None),  # not mapped,
        ("SUSE:Linux Enterprise Module for Basesystem 15 SP3", None),  # not stored
        ("SUSE:Linux Enterprise Server 15 SP6-LTSS", "sles:15.6/ltss"),
        ("SUSE:Linux Enterprise Server 15 SP3-LTSS", None),
        ("SUSE:Linux Enterprise Server 15 SP4-BCL", None),
        ("SUSE:Linux Enterprise Server 12 SP5", "sles:12.5"),
        ("SUSE:Linux Enterprise Server 12 SP5-LTSS", "sles:12.5/ltss"),
        ("SUSE:Linux Enterprise Server 12 SP4", None),
        ("SUSE:Linux Enterprise Server 16.0", "sles:16.0"),
        ("SUSE:Linux Enterprise Server for SAP applications 16.0", None),
        ("SUSE:Linux Enterprise Live Patching 12 SP5", None),
        ("openSUSE:Leap 15.6", "opensuse-leap:15.6"),
        ("openSUSE:Leap 15.4", None),
        ("openSUSE:Leap 16.0", "opensuse-leap:16.0"),
        ("openSUSE:Leap 15.6 NonFree", None),
        ("openSUSE:Leap Micro 5.5", None),
        ("openSUSE:Tumbleweed", "opensuse-tumbleweed:rolling"),
    ],
)
def test_ecosystem_to_release(ecosystem: str, release: str | None) -> None:
    assert suse_release(ecosystem) == release


def test_rows_are_binaries_at_their_own_version() -> None:
    # Tumbleweed bash: the range's ``fixed`` is libreadline's 7.0-92.1, bash is 4.4-92.1.
    out = parsed("openSUSE-SU-2024:10106-1")
    rel = "opensuse-tumbleweed:rolling"
    (bash,) = rows(out, rel, "bash")
    assert (bash.fixed, bash.cve_id, bash.kind) == ("4.4-92.1", ADVISORY_CVES, "advisory")
    (readline,) = rows(out, rel, "libreadline7")
    assert readline.fixed == "7.0-92.1"
    assert out.advisory_cves["openSUSE-SU-2024:10106-1"] == sorted(load(
        "openSUSE-SU-2024:10106-1")["upstream"])  # fmt: skip


def test_one_advisory_several_sources_and_ecosystems() -> None:
    out = parsed("SUSE-SU-2026:0230-1")
    releases = {f.release for f in out.fixes.values()}
    assert releases == {"sles:15.7/basesystem", "sles:15.7/server-applications"}
    packages = {f.package for f in out.fixes.values()}
    assert {"util-linux", "libblkid1", "libmount1"} <= packages, sorted(packages)
    assert out.records == 1


def test_ltss_rows_are_their_own_release() -> None:
    out = parsed("SUSE-SU-2026:0011-1")
    releases = {f.release for f in out.fixes.values()}
    # SLES for SAP is not a release key; LTSS and Leap 15.6 are.
    assert releases == {"sles:15.6/ltss", "opensuse-leap:15.6"}


def test_security_update_without_cve_is_kept_with_an_empty_cve() -> None:
    out = parsed("SUSE-SU-2025:01582-1")
    assert out.fixes and all(f.cve_id == "" for f in out.fixes.values())
    assert "SUSE-SU-2025:01582-1" not in out.advisory_cves
    (fix, *_) = out.fixes.values()
    assert fix.url == ("https://www.suse.com/support/update/announcement/2025/suse-su-202501582-1/")


@pytest.mark.parametrize(
    "record_id",
    [
        "SUSE-RU-2023:4416-1",  # a recommended update without a CVE
        "SUSE-SU-2026:20232-1",  # withdrawn
        "SUSE-SU-2026:5633-1",  # live patching only: no stored release
    ],
)
def test_records_that_give_no_rows(record_id: str) -> None:
    out = parsed(record_id)
    assert out.fixes == {} and out.advisory_cves == {}


def test_a_record_in_both_exports_is_read_once() -> None:
    out = Parsed("rpm")
    doc = load("SUSE-SU-2026:0011-1")
    parse_suse(doc, out)
    parse_suse(json.loads(json.dumps(doc)), out)
    assert out.records == 1


@pytest.mark.parametrize(
    "doc",
    [
        None,
        [],
        {"id": "SUSE-SU-2026:1-1"},
        {"id": "SUSE-SU-2026:1-1", "affected": "x"},
        {"id": "SUSE-SU-2026:1-1", "schema_version": "2.0", "affected": []},
        {"id": "DSA-1-1", "affected": []},
        {
            "id": "SUSE-SU-2026:1-1",
            "upstream": ["CVE-2026-1"],
            "affected": [
                {
                    "package": {"ecosystem": "openSUSE:Tumbleweed", "name": "x"},
                    "ecosystem_specific": {"binaries": [{"bad name!": "1-1"}, {"ok": "1 2"}, 3]},
                }
            ],
        },
    ],
)
def test_hostile_input(doc: Any) -> None:
    out = Parsed("rpm")
    parse_suse(doc, out)
    assert out.fixes == {}


def zipped(*ids: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for record_id in ids:
            archive.writestr(f"{record_id}.json", json.dumps(load(record_id)))
    return buffer.getvalue()


def routes(suse: tuple[str, ...], opensuse: tuple[str, ...], when: str) -> dict[str, Any]:
    return {
        OSV_BASE + "SUSE/modified_id.csv": f"{when},X-1\n".encode(),
        OSV_BASE + "SUSE/all.zip": zipped(*suse),
        OSV_BASE + "openSUSE/modified_id.csv": f"{when},X-1\n".encode(),
        OSV_BASE + "openSUSE/all.zip": zipped(*opensuse),
    }


def test_sync_reads_both_exports_and_stores_cves_once(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    client = FakeSyncClient(
        routes(
            ("SUSE-SU-2026:0011-1", "SUSE-SU-2026:0230-1"),
            ("openSUSE-SU-2024:10106-1", "SUSE-SU-2026:0011-1"),
            "2026-12-08T00:00:00Z",
        )
    )
    result = SuseSource().sync(client, db, tmp_path / "c", lambda line: None)
    assert result.changed
    assert db.distro_releases("sles:") == {
        "sles:15.6/ltss",
        "sles:15.7/basesystem",
        "sles:15.7/server-applications",
    }
    assert db.distro_releases("opensuse-") == {
        "opensuse-leap:15.6",
        "opensuse-tumbleweed:rolling",
    }
    cves = set(load("openSUSE-SU-2024:10106-1")["upstream"])
    bash = db.distro_fixes("opensuse-tumbleweed:rolling", "bash")
    assert {f.cve_id for f in bash} == cves  # one row per CVE when read back
    assert {f.fixed for f in bash} == {"4.4-92.1"}
    assert all(f.url.startswith("https://www.suse.com/security/cve/CVE-") for f in bash)
    raw = sqlite3.connect(tmp_path / "v.sqlite")
    stored = raw.execute(
        "SELECT COUNT(*) FROM distro_fix WHERE release = ? AND package = 'bash'",
        ("opensuse-tumbleweed:rolling",),
    ).fetchone()
    assert stored == (1,)  # but stored once
    assert "suse" in default_sources(None)

    # Unchanged indexes: nothing is downloaded.
    client.requests.clear()
    again = SuseSource().sync(client, db, tmp_path / "c", lambda line: None)
    assert not again.changed
    assert not [u for u, _ in client.requests if u.endswith("all.zip")]


def test_a_new_sync_replaces_only_suse_rows(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    with db.transaction():
        db.replace_distro(
            "debian:", [DistroFix("debian:12", "x", "CVE-1", "DSA-1", "advisory", "1")], {}
        )
    first = routes(("SUSE-SU-2026:0230-1",), ("openSUSE-SU-2024:10106-1",), "2026-12-08T00:00:00Z")
    SuseSource().sync(FakeSyncClient(first), db, tmp_path / "c", lambda line: None)
    second = routes(("SUSE-SU-2026:0011-1",), ("SUSE-SU-2026:0011-1",), "2026-12-09T00:00:00Z")
    SuseSource().sync(FakeSyncClient(second), db, tmp_path / "c", lambda line: None)
    assert db.distro_releases("opensuse-tumbleweed:") == set()
    assert db.distro_releases("sles:") == {"sles:15.6/ltss"}
    assert db.distro_fixes("debian:12", "x")
    raw = sqlite3.connect(tmp_path / "v.sqlite")
    assert {r[0] for r in raw.execute("SELECT DISTINCT advisory FROM distro_advisory_cve")} == {
        "SUSE-SU-2026:0011-1"
    }


def test_exports_without_a_known_release_keep_the_old_data(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    good = routes(("SUSE-SU-2026:0230-1",), (), "2026-12-08T00:00:00Z")
    SuseSource().sync(FakeSyncClient(good), db, tmp_path / "c", lambda line: None)
    bad = routes(("SUSE-SU-2026:5633-1",), (), "2026-12-09T00:00:00Z")
    with pytest.raises(SourceError):
        SuseSource().sync(FakeSyncClient(bad), db, tmp_path / "c", lambda line: None)
    assert db.distro_releases("sles:") == {"sles:15.7/basesystem", "sles:15.7/server-applications"}


def test_schema_2_file_is_upgraded_and_readable(tmp_path: Path) -> None:
    path = tmp_path / "v.sqlite"
    with VulnDb(path) as db, db.transaction():
        db.replace_distro(
            "debian:", [DistroFix("debian:12", "x", "CVE-1", "DSA-1", "advisory", "1")], {}
        )
    raw = sqlite3.connect(path)
    raw.execute("DROP TABLE distro_advisory_cve")
    raw.execute("UPDATE meta SET value = '2' WHERE key = 'schema_version'")
    raw.commit()
    raw.close()
    with VulnDb(path, read_only=True) as old:
        assert not old.has_advisory_cves
        assert [f.cve_id for f in old.distro_fixes("debian:12", "x")] == ["CVE-1"]
    with VulnDb(path) as upgraded:
        assert upgraded.has_advisory_cves
        assert [f.cve_id for f in upgraded.distro_fixes("debian:12", "x")] == ["CVE-1"]
        assert "distro_advisory_cve" in upgraded.counts()


def test_suse_prefixes_cover_every_release_key() -> None:
    out = parsed("SUSE-SU-2026:0011-1", "SUSE-SU-2026:0230-1", "openSUSE-SU-2024:10106-1")
    assert all(f.release.startswith(SUSE_PREFIXES) for f in out.fixes.values())
