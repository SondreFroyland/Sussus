"""Distribution advisory adapters: Debian, Ubuntu, Alpine (docs/data-sources.md)."""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import DistroFix
from sussus.vulndb.source import Source
from sussus.vulndb.sources.distro import (
    OSV_BASE,
    UBUNTU_URL,
    AlpineSource,
    DebianSource,
    Parsed,
    UbuntuSource,
    parse_alpine,
    parse_debian,
    parse_ubuntu,
    tarball_docs,
)
from tests.helpers import FakeSyncClient

SAMPLES = Path(__file__).parents[1] / "fixtures" / "vulndb" / "distro"


def load(name: str) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads((SAMPLES / f"{name}.json").read_text(encoding="utf-8"))
    return doc


def parsed(parser: Any, *names: str, fmt: str = "dpkg") -> Parsed:
    out = Parsed(fmt)  # type: ignore[arg-type]
    for name in names:
        parser(load(name), out)
    return out


class TestDebian:
    def test_dsa_rows_carry_the_cve_and_the_advisory(self) -> None:
        out = parsed(parse_debian, "DSA-5496-1")
        fix = out.fixes[("debian:12", "firefox-esr", "CVE-2023-4863", "DSA-5496-1")]
        assert fix.kind == "advisory"
        assert fix.fixed.endswith("~deb12u1")
        assert fix.url == "https://security-tracker.debian.org/tracker/DSA-5496-1"
        assert {key[0] for key in out.fixes} >= {"debian:11", "debian:12"}

    def test_tracker_rows_keep_the_urgency(self) -> None:
        out = parsed(parse_debian, "DEBIAN-CVE-2023-4863")
        fix = out.fixes[("debian:12", "chromium", "CVE-2023-4863", "DEBIAN-CVE-2023-4863")]
        assert (fix.kind, fix.fixed, fix.urgency) == ("tracker", "117.0.5938.62-1", "unimportant")
        assert fix.url == "https://security-tracker.debian.org/tracker/CVE-2023-4863"

    def test_no_fix_is_counted_not_stored_as_a_fix(self) -> None:
        out = parsed(parse_debian, "DEBIAN-CVE-2024-6156")
        assert out.open_cves[("debian:12", "lxd")] == {"CVE-2024-6156"}
        assert ("debian:12", "lxd", "CVE-2024-6156", "DEBIAN-CVE-2024-6156") not in out.fixes
        assert out.fixes[("debian:13", "incus", "CVE-2024-6156", "DEBIAN-CVE-2024-6156")]

    def test_dsa_and_tracker_disagree_both_are_kept(self) -> None:
        out = parsed(parse_debian, "DSA-6057-1", "DEBIAN-CVE-2025-64507")
        assert out.fixes[("debian:12", "lxd", "CVE-2025-64507", "DSA-6057-1")].fixed == (
            "5.0.2-5+deb12u2"
        )
        assert out.open_cves[("debian:12", "lxd")] == {"CVE-2025-64507"}

    def test_old_release_names_are_not_read(self) -> None:
        out = parsed(parse_debian, "DLA-0016-1")  # "Debian:6.0", no CVE
        assert out.fixes == {}
        assert out.records == 1


class TestUbuntu:
    def test_usn_cve_comes_from_ubuntu_cve(self) -> None:
        out = parsed(parse_ubuntu, "USN-6369-1")
        fix = out.fixes[("ubuntu:20.04", "libwebp", "CVE-2023-4863", "USN-6369-1")]
        assert (fix.kind, fix.fixed) == ("advisory", "0.6.1-2ubuntu0.20.04.3")
        assert fix.url == "https://ubuntu.com/security/notices/USN-6369-1"

    def test_tracker_record_plain_releases_only(self) -> None:
        out = parsed(parse_ubuntu, "UBUNTU-CVE-2024-48916")
        assert out.fixes[("ubuntu:22.04", "ceph", "CVE-2024-48916", "UBUNTU-CVE-2024-48916")]
        assert all(key[0].startswith("ubuntu:") for key in out.fixes)
        assert all(fix.kind == "tracker" for fix in out.fixes.values())

    def test_livepatch_is_skipped(self) -> None:
        out = parsed(parse_ubuntu, "LSN-0065-1")
        assert (out.fixes, out.records) == ({}, 0)

    def test_pro_ecosystems_are_skipped(self) -> None:
        doc = load("USN-6369-1")
        for entry in doc["affected"]:
            entry["package"]["ecosystem"] = "Ubuntu:Pro:" + entry["package"]["ecosystem"][7:]
        out = Parsed("dpkg")
        parse_ubuntu(doc, out)
        assert out.fixes == {}


class TestAlpine:
    def test_release_key_and_fix_only(self) -> None:
        out = parsed(parse_alpine, "ALPINE-CVE-2023-4863", fmt="apk")
        assert ("alpine:3.18", "chromium", "CVE-2023-4863", "ALPINE-CVE-2023-4863") in out.fixes
        assert not out.open_cves
        assert all(
            f.url.startswith("https://security.alpinelinux.org/vuln/") for f in out.fixes.values()
        )


@pytest.mark.parametrize(
    "doc",
    [
        None,
        [],
        "x",
        {"id": "DSA-1-1", "affected": "nope"},
        {"id": "DSA-1-1", "affected": [{"package": {"name": "../x", "ecosystem": "Debian:12"}}]},
        {"id": "DSA-1-1", "schema_version": "2.0", "affected": []},
        {"id": "DSA-1-1", "withdrawn": "2026-01-01", "affected": []},
        {
            "id": "DSA-1-1",
            "upstream": ["CVE-2026-1"],
            "affected": [
                {
                    "package": {"name": "openssl", "ecosystem": "Debian:12"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1 0; rm"}]}],
                }
            ],
        },
    ],
)
def test_hostile_input(doc: Any) -> None:
    for parser in (parse_debian, parse_ubuntu, parse_alpine):
        out = Parsed("dpkg")
        parser(doc, out)
        assert out.fixes == {}


def test_one_advisory_naming_a_package_twice_keeps_the_lowest_fix() -> None:
    out = Parsed("dpkg")
    for fixed in ("1.0-3", "1.0-2", "1.0-10"):
        out.add_fix(DistroFix("debian:12", "p", "CVE-2026-1", "DSA-1-1", "advisory", fixed))
    (fix,) = out.fixes.values()
    assert fix.fixed == "1.0-2"


def zipped(*names: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(f"{name}.json", (SAMPLES / f"{name}.json").read_bytes())
    return buffer.getvalue()


def tarball(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:xz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("osv/usn/USN-9999-1.json")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        archive.addfile(link)
    return buffer.getvalue()


def test_tarball_reads_only_plain_record_members(tmp_path: Path) -> None:
    path = tmp_path / "t.tar.xz"
    usn = (SAMPLES / "USN-6369-1.json").read_bytes()
    path.write_bytes(
        tarball({"osv/usn/USN-6369-1.json": usn, "../evil.json": usn, "osv/lsn/x.json": usn})
    )
    assert [doc["id"] for doc in tarball_docs(path)] == ["USN-6369-1"]
    assert not (tmp_path / "evil.json").exists()


def index(*lines: str) -> bytes:
    return ("\n".join(lines) + "\n").encode()


def test_debian_sync_skips_an_unchanged_export(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    base = f"{OSV_BASE}Debian/"
    client = FakeSyncClient(
        {
            base + "modified_id.csv": index("2026-12-06T17:00:00.1Z,DSA-6057-1"),
            base + "all.zip": zipped("DSA-5496-1", "DSA-6057-1", "DEBIAN-CVE-2025-64507"),
        }
    )
    result = DebianSource().sync(client, db, tmp_path / "c", lambda line: None)
    assert result.changed
    assert "debian:12" in db.distro_releases("debian:")
    fixes = db.distro_fixes("debian:12", "lxd")
    assert [(f.advisory, f.fixed) for f in fixes] == [("DSA-6057-1", "5.0.2-5+deb12u2")]
    assert db.distro_open("debian:12", "lxd") == ["CVE-2025-64507"]

    client.requests.clear()
    again = DebianSource().sync(client, db, tmp_path / "c", lambda line: None)
    assert not again.changed
    assert [url for url, _ in client.requests] == [base + "modified_id.csv"]


def test_sources_replace_only_their_own_releases(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    alpine = f"{OSV_BASE}Alpine/"
    client = FakeSyncClient(
        {
            f"{OSV_BASE}Debian/modified_id.csv": index("2026-12-06T17:00:00Z,DSA-5496-1"),
            f"{OSV_BASE}Debian/all.zip": zipped("DSA-5496-1"),
            alpine + "modified_id.csv": index(
                "2026-12-05T09:30:02.771428023Z,ALPINE-CVE-2023-4863"
            ),
            alpine + "all.zip": zipped("ALPINE-CVE-2023-4863"),
            UBUNTU_URL: (
                200,
                {"Last-Modified": "Fri, 04 Dec 2026 20:01:50 GMT"},
                tarball({"osv/usn/USN-6369-1.json": (SAMPLES / "USN-6369-1.json").read_bytes()}),
            ),
        }
    )
    for source in (DebianSource(), AlpineSource(), UbuntuSource()):
        source.sync(client, db, tmp_path / source.name, lambda line: None)
    before = db.distro_fixes("debian:12", "firefox-esr")
    assert before
    assert db.distro_fixes("alpine:3.18", "chromium")
    assert db.distro_fixes("ubuntu:20.04", "libwebp")
    assert db.sync_state("ubuntu").cursor["last_modified"].startswith("Fri, 04 Dec 2026")

    # A new Alpine export without that record: Alpine's rows go, Debian's stay.
    client.routes[alpine + "modified_id.csv"] = index("2026-12-07T00:00:00Z,ALPINE-CVE-2023-4863")
    client.routes[alpine + "all.zip"] = zipped("ALPINE-CVE-2023-4863")
    AlpineSource().sync(client, db, tmp_path / "alpine", lambda line: None)
    assert db.distro_fixes("debian:12", "firefox-esr") == before


def test_a_file_that_has_not_changed_is_not_fetched_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the time of the sync moves, so the data does not become stale."""
    clock = ["2026-12-05T06:00:00+00:00"]
    monkeypatch.setattr("sussus.vulndb.db._now", lambda: clock[0])
    db = VulnDb(tmp_path / "v.sqlite")
    base = f"{OSV_BASE}Debian/"
    stamp = "Fri, 04 Dec 2026 20:01:50 GMT"
    name = "USN-6369-1.json"
    usn = f"osv/usn/{name}"
    client = FakeSyncClient(
        {
            base + "modified_id.csv": index("2026-12-06T17:00:00Z,DSA-5496-1"),
            base + "all.zip": zipped("DSA-5496-1"),
            UBUNTU_URL: (
                200,
                {"Last-Modified": stamp},
                tarball({usn: (SAMPLES / name).read_bytes()}),
            ),
        }
    )
    sources: list[Source] = [DebianSource(), UbuntuSource()]
    first = [source.sync(client, db, tmp_path / "c", lambda line: None) for source in sources]
    assert [result.changed for result in first] == [True, True]
    assert client.requests[-1] == (UBUNTU_URL, {})
    before = [db.sync_state(source.name) for source in sources]

    clock[0] = "2026-12-06T06:00:00+00:00"
    del client.routes[base + "all.zip"]
    client.routes[UBUNTU_URL] = (304, {}, b"")
    again = [source.sync(client, db, tmp_path / "c", lambda line: None) for source in sources]
    assert [result.changed for result in again] == [False, False]
    assert client.requests[-1] == (UBUNTU_URL, {"If-Modified-Since": stamp})
    for old, source in zip(before, sources, strict=True):
        new = db.sync_state(source.name)
        assert new.last_success == clock[0]
        assert (new.cursor, new.records, new.detail) == (old.cursor, old.records, old.detail)
    assert db.distro_fixes("ubuntu:20.04", "libwebp")


def test_an_export_without_known_releases_keeps_the_old_data(tmp_path: Path) -> None:
    from sussus.vulndb.source import SourceError

    db = VulnDb(tmp_path / "v.sqlite")
    base = f"{OSV_BASE}Debian/"
    client = FakeSyncClient(
        {
            base + "modified_id.csv": index("2026-12-06T17:00:00Z,DSA-6057-1"),
            base + "all.zip": zipped("DSA-6057-1"),
        }
    )
    DebianSource().sync(client, db, tmp_path / "c", lambda line: None)
    client.routes[base + "modified_id.csv"] = index("2026-12-07T00:00:00Z,DLA-0016-1")
    client.routes[base + "all.zip"] = zipped("DLA-0016-1")
    with pytest.raises(SourceError):
        DebianSource().sync(client, db, tmp_path / "c", lambda line: None)
    assert db.distro_fixes("debian:12", "lxd")


def test_schema_1_file_is_upgraded_and_readable(tmp_path: Path) -> None:
    import sqlite3

    path = tmp_path / "v.sqlite"
    VulnDb(path).close()
    raw = sqlite3.connect(path)
    raw.execute("DROP TABLE distro_fix")
    raw.execute("DROP TABLE distro_open")
    raw.execute("UPDATE meta SET value = '1' WHERE key = 'schema_version'")
    raw.commit()
    raw.close()
    with VulnDb(path, read_only=True) as old:
        assert old.distro_releases() == set()
        assert old.distro_fixes("debian:12", "openssl") == []
    with VulnDb(path) as upgraded:
        assert upgraded.has_distro
        assert upgraded.distro_releases() == set()
