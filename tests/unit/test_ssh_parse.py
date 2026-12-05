"""Parsers for SSH command output. Fixtures in ``tests/fixtures/ssh`` were taken
from stock images (debian:12, ubuntu:24.04, rockylinux:9, alpine:3.20) with the
table's own commands, 2026-12-06."""

from __future__ import annotations

from pathlib import Path

import pytest

from sussus.ssh.parse import (
    Package,
    parse_apk,
    parse_dpkg,
    parse_os_release,
    parse_rpm,
    parse_uname,
)

FIXTURES = Path(__file__).parents[1] / "fixtures" / "ssh"


def fixture(name: str, part: str) -> str:
    return (FIXTURES / name / part).read_text("utf-8")


@pytest.mark.parametrize(
    ("name", "os_id", "version", "codename", "like"),
    [
        ("debian12", "debian", "12", "bookworm", ()),
        ("ubuntu2404", "ubuntu", "24.04", "noble", ("debian",)),
        ("rocky9", "rocky", "9.9", "", ("rhel", "centos", "fedora")),
        ("alpine320", "alpine", "3.20.10", "", ()),
    ],
)
def test_os_release(
    name: str, os_id: str, version: str, codename: str, like: tuple[str, ...]
) -> None:
    release = parse_os_release(fixture(name, "os-release"))
    assert release is not None
    assert (release.id, release.version_id, release.codename, release.id_like) == (
        os_id,
        version,
        codename,
        like,
    )


def test_os_release_quoting_and_garbage() -> None:
    text = '# c\nID=\'debian\'\nVERSION_ID="12"\nPRETTY_NAME="A \\"b\\" \x1b[31m"\nID=other\n'
    release = parse_os_release(text)
    assert release is not None
    assert (release.id, release.version_id) == ("debian", "12")
    assert release.pretty_name == 'A "b" [31m'  # control characters dropped
    assert parse_os_release("NAME=x\n") is None
    assert parse_os_release("ID=$(reboot)\n") is None


def test_uname() -> None:
    kernel = parse_uname("Linux 6.1.0-18-amd64 x86_64\n")
    assert kernel is not None and kernel.release == "6.1.0-18-amd64"
    assert parse_uname("Linux\n") is None
    assert parse_uname("Linux 6.1 x86_64 extra") is None


def test_dpkg_debian_uses_source_names_and_versions() -> None:
    packages = parse_dpkg(fixture("debian12", "packages"))
    assert len(packages) == 88
    by_name = {p.name: p for p in packages}
    # The binary carries an epoch its source version does not.
    assert by_name["bsdutils"] == Package(
        "bsdutils", "1:2.38.1-5+deb12u3", "", "util-linux", "2.38.1-5+deb12u3"
    )


def test_dpkg_ubuntu_arch_qualified_names() -> None:
    packages = {p.name: p for p in parse_dpkg(fixture("ubuntu2404", "packages"))}
    gcc = packages["gcc-14-base"]
    assert (gcc.arch, gcc.source) == ("amd64", "gcc-14")


def test_dpkg_skips_removed_and_malformed_lines() -> None:
    text = (
        "rc \told\t1.0\told\t1.0\n"  # config files only
        "un \tgone\t\tgone\t\n"
        "iU \thalf\t2.0\thalf\t2.0\n"  # unpacked: on disk
        "ii \tbad name\t1\tx\t1\n"
        "ii \ttoo\tfew\n"
    )
    assert [p.name for p in parse_dpkg(text)] == ["half"]


def test_rpm_rocky() -> None:
    packages = {p.name: p for p in parse_rpm(fixture("rocky9", "packages"))}
    assert len(packages) == 146  # 147 lines, one of them gpg-pubkey
    assert packages["alternatives"] == Package(
        "alternatives", "0:1.24-2.el9", "x86_64", "chkconfig", "0:1.24-2.el9"
    )
    assert "gpg-pubkey" not in packages


def test_rpm_epochs_and_odd_lines() -> None:
    text = (
        "a\t1\t2.0\t3\tnoarch\ta-2.0-3.src.rpm\nb\t(none)\t1\t1\tx\t(none)\nc\t0\t1\t1\tx\t(none)\n"
    )
    packages = {p.name: p for p in parse_rpm(text)}
    assert packages["a"].version == "1:2.0-3"
    assert "b" not in packages
    assert packages["c"].source == "c"


def test_apk_alpine() -> None:
    packages = {p.name: p for p in parse_apk(fixture("alpine320", "packages"))}
    assert len(packages) == 14
    assert all(p.version and p.arch for p in packages.values())
    # Sub-packages name their origin, which is what secdb lists.
    assert any(p.source != p.name for p in packages.values())


def test_cut_output_drops_the_unfinished_line_or_record() -> None:
    # max_output can cut a stream anywhere; a cut version would sort lower.
    dpkg = "ii \ta\t1.2.3-4\ta\t1.2.3-4\nii \tb\t1.2.3-4\tb\t1.2"
    assert [p.name for p in parse_dpkg(dpkg)] == ["a"]
    rpm = "a\t0\t1\t2\tx\ta-1-2.src.rpm\nb\t0\t1.2\t3\tx\tb-1.2-3.src.r"
    assert [p.name for p in parse_rpm(rpm)] == ["a"]
    complete = "P:x\nV:1.0-r0\nA:x86_64\no:xo\n\n"
    assert [p.name for p in parse_apk(complete)] == ["x"]
    assert [p.name for p in parse_apk(complete + "P:y\nV:1.0")] == ["x"]
    assert [p.name for p in parse_apk(complete + "P:y\nV:1.0-r0\n")] == ["x"]
    assert parse_apk("P:x\n\nV:1\n\n") == []
