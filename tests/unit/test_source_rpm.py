"""RHEL-family advisory adapters: Red Hat, Rocky Linux, AlmaLinux (docs/ssh-rpm.md).

The records in tests/fixtures/vulndb/distro are byte-exact members of OSV's
exports (README there); ':' in an id is '_' in the file name.
"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any

from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import DistroFix
from sussus.vulndb.sources.distro import (
    OSV_BASE,
    AlmaSource,
    Parsed,
    RedHatSource,
    RockySource,
    module_streams,
    parse_alma,
    parse_redhat,
    parse_rocky,
)
from sussus.vulndb.sync import default_sources
from tests.helpers import FakeSyncClient

SAMPLES = Path(__file__).parents[1] / "fixtures" / "vulndb" / "distro"


def load(record_id: str) -> dict[str, Any]:
    path = SAMPLES / f"{record_id.replace(':', '_')}.json"
    doc: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return doc


def parsed(parser: Any, *ids: str) -> Parsed:
    out = Parsed("rpm")
    for record_id in ids:
        parser(load(record_id), out)
    return out


def rows(out: Parsed, release: str, package: str) -> list[DistroFix]:
    return sorted(
        (f for f in out.fixes.values() if f.release == release and f.package == package),
        key=lambda f: (f.cve_id, f.advisory, f.fixed),
    )


class TestRedHat:
    def test_binary_rows_under_the_major_release(self) -> None:
        out = parsed(parse_redhat, "RHSA-2026:103486")
        found = rows(out, "rhel:8", "openssl-libs")
        assert [f.cve_id for f in found] == ["CVE-2026-35189", "CVE-2026-54872", "CVE-2026-75806"]
        assert {(f.kind, f.fixed, f.advisory) for f in found} == {
            ("advisory", "1:1.1.1k-19.el8_10", "RHSA-2026:103486")
        }
        assert found[0].url == "https://access.redhat.com/errata/RHSA-2026:103486"

    def test_rhel_10_keeps_the_newest_minor_release_per_cve(self) -> None:
        # dotnet-host CVE-2025-55247: 9.0.10 in 10.0 (RHSA), 10.0.0~rc in 10.1 (RHBA).
        pair = ("RHSA-2025:18153", "RHBA-2025:20993")
        for order in (pair, pair[::-1]):
            out = parsed(parse_redhat, *order)
            found = [f for f in rows(out, "rhel:10", "dotnet-host") if f.cve_id == "CVE-2025-55247"]
            assert [(f.advisory, f.fixed) for f in found] == [
                ("RHBA-2025:20993", "0:10.0.0~rc.2.25502.107-0.12.el10_1")
            ]
        # A CVE only the 10.0 advisory names keeps its 10.0 row.
        only = [f for f in rows(out, "rhel:10", "dotnet-host") if f.cve_id == "CVE-2025-55248"]
        assert [f.advisory for f in only] == ["RHSA-2025:18153"]

    def test_module_rows_carry_the_stream(self) -> None:
        out = parsed(parse_redhat, "RHSA-2026:105066")
        (first, *_) = rows(out, "rhel:8", "nodejs")
        assert first.kind == "module"
        assert first.streams == frozenset({"nodejs:22"})
        assert ".module+el8" in first.fixed

    def test_withdrawn_and_layered_products_are_skipped(self) -> None:
        out = parsed(parse_redhat, "RHBA-2020:0582")
        assert out.fixes == {} and out.records == 0


class TestRocky:
    def test_cves_in_related_only_are_read(self) -> None:
        out = parsed(parse_rocky, "RLSA-2024:10218")
        (fix,) = rows(out, "rocky:9", "perl-App-cpanminus")
        assert (fix.cve_id, fix.fixed) == ("CVE-2024-45321", "0:1.7044-14.1.el9_5")
        assert fix.url == "https://errata.rockylinux.org/RLSA-2024:10218"

    def test_cloud_sig_kernels_are_skipped(self) -> None:
        out = parsed(parse_rocky, "RXSA-2023:0334")
        assert out.fixes == {}

    def test_module_builds_of_one_stream_keep_the_lowest(self) -> None:
        out = parsed(parse_rocky, "RLSA-2026:104733")
        found = rows(out, "rocky:9", "nodejs-packaging")
        assert found and {f.streams for f in found} == {frozenset({"nodejs:26"})}
        assert {f.fixed for f in found} == {"0:2021.06-6.module+el9.7.0+40052+e32ea525"}

    def test_openssl_on_rocky_8(self) -> None:
        out = parsed(parse_rocky, "RLSA-2026:103486")
        assert {f.fixed for f in rows(out, "rocky:8", "openssl-libs")} == {"1:1.1.1k-19.el8_10"}


class TestAlma:
    def test_security_advisory_and_its_page(self) -> None:
        out = parsed(parse_alma, "ALSA-2026:103486")
        found = rows(out, "almalinux:8", "openssl-libs")
        assert len(found) == 3 and found[0].fixed == "1:1.1.1k-19.el8_10"
        assert found[0].url == "https://errata.almalinux.org/8/ALSA-2026-103486.html"

    def test_bug_fix_errata_without_a_cve_are_skipped(self) -> None:
        out = parsed(parse_alma, "ALBA-2019:0973")
        assert out.fixes == {} and out.records == 0

    def test_two_streams_in_one_advisory(self) -> None:
        out = parsed(parse_alma, "ALSA-2026:5578")
        (fix, *_) = rows(out, "almalinux:8", "hivex")
        assert fix.streams == frozenset({"virt:rhel", "virt-devel:rhel"})


def test_module_streams_from_summaries() -> None:
    assert module_streams("Red Hat Security Advisory: nodejs:22 security update") == "nodejs:22"
    assert module_streams("Moderate: virt:rhel and virt-devel:rhel security update") == (
        "virt-devel:rhel virt:rhel"
    )
    assert module_streams("Red Hat Bug Fix Advisory: idm:DL1 bug fix update") == "idm:DL1"
    assert module_streams("Important: kernel security update") == ""
    # Rocky's "go-toolset:Rocky Linux8" reads as stream "Rocky", which no installed
    # package has: its rows never match, and such a package stays "not checked".
    assert module_streams("Moderate: go-toolset:Rocky Linux8 security update") == (
        "go-toolset:Rocky"
    )


def test_a_module_record_without_a_stream_is_counted_not_stored() -> None:
    doc = load("RHSA-2026:105066")
    doc["summary"] = "Red Hat Security Advisory: Node.js security update"
    out = Parsed("rpm")
    parse_redhat(doc, out)
    assert out.fixes == {} and out.skipped_modules > 0


def zipped(*ids: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for record_id in ids:
            path = SAMPLES / f"{record_id.replace(':', '_')}.json"
            archive.writestr(f"{record_id}.json", path.read_bytes())
    return buffer.getvalue()


def test_three_sources_sync_side_by_side(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    routes: dict[str, Any] = {}
    for ecosystem, ids in (
        ("Red Hat", ("RHSA-2026:103486",)),
        ("Rocky Linux", ("RLSA-2026:103486",)),
        ("AlmaLinux", ("ALSA-2026:103486",)),
    ):
        base = f"{OSV_BASE}{ecosystem}/"
        routes[base + "modified_id.csv"] = f"2026-12-07T00:00:00Z,{ids[0]}\n".encode()
        routes[base + "all.zip"] = zipped(*ids)
    client = FakeSyncClient(routes)
    for source in (RedHatSource(), RockySource(), AlmaSource()):
        result = source.sync(client, db, tmp_path / source.name, lambda line: None)
        assert result.changed, source.name
    assert db.distro_releases("rhel:") == {"rhel:8"}
    assert db.distro_releases("rocky:") == {"rocky:8"}
    assert db.distro_releases("almalinux:") == {"almalinux:8"}
    for release in ("rhel:8", "rocky:8", "almalinux:8"):
        assert {f.fixed for f in db.distro_fixes(release, "openssl-libs")} == {"1:1.1.1k-19.el8_10"}
    assert {"redhat", "rocky", "almalinux"} <= set(default_sources(None))


def test_module_rows_survive_the_database(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    out = parsed(parse_alma, "ALSA-2026:5578")
    with db.transaction():
        db.replace_distro("almalinux:", out.fixes.values(), {})
    (fix, *_) = db.distro_fixes("almalinux:8", "hivex")
    assert fix.kind == "module" and fix.streams == frozenset({"virt:rhel", "virt-devel:rhel"})
