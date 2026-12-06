"""The report's "Authenticated scan (SSH)" section and the JSON ``ssh_hosts``."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.report.exports import report_to_dict
from sussus.report.html import render_html
from sussus.report.model import Lang, build_report
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.ssh.parse import Kernel, OsRelease, Package
from sussus.store.db import EngagementStore

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def _store(tmp_path: Path) -> tuple[EngagementStore, str]:
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    ok = SshHostResult(
        "10.20.0.5",
        "ok",
        user="sussus-scan",
        credential="ops-key",
        identity="ssh-ed25519 SHA256:abc",
        host_key="SHA256:host",
        os=OsRelease("debian", "12", "bookworm", (), "Debian GNU/Linux 12 (bookworm)"),
        kernel=Kernel("Linux", "6.1.0-18-amd64", "x86_64"),
        package_format="dpkg",
        packages=[Package("openssl", "3.0.11-1~deb12u2", "amd64", "openssl", "3.0.11-1~deb12u2")],
        commands=[CommandRun("os-release", 0, 200), CommandRun("uname", 0, 30),
                  CommandRun("dpkg", 0, 9000)],
    )  # fmt: skip
    failed = SshHostResult("10.20.0.6", "auth_failed", user="sussus-scan", credential="ops-key")
    store.save_ssh_host(scan, ok.host, ok.record())
    store.save_ssh_host(scan, failed.host, failed.record())
    return store, scan


@pytest.mark.parametrize(
    ("lang", "heading", "failed"),
    [("en", "Authenticated scan (SSH)", "authentication failed"),
     ("nb", "Autentisert skann (SSH)", "autentisering feilet")],
)  # fmt: skip
def test_html_section(tmp_path: Path, lang: Lang, heading: str, failed: str) -> None:
    store, scan = _store(tmp_path)
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    assert heading in page and failed in page
    assert "Debian GNU/Linux 12 (bookworm)" in page and "6.1.0-18-amd64" in page
    assert "os-release, uname, dpkg" in page
    assert 'href="#ssh"' in page


def test_no_section_without_ssh(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(
        engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="x"
    )
    page = render_html(build_report(store, scan, lang="en", plugins={}, now=NOW))
    assert "Authenticated scan (SSH)" not in page


def test_json_carries_the_inventory(tmp_path: Path) -> None:
    store, scan = _store(tmp_path)
    data = report_to_dict(build_report(store, scan, lang="en", plugins={}, now=NOW))
    hosts = {h["host"]: h for h in data["ssh_hosts"]}
    assert hosts["10.20.0.5"]["packages"] == [
        ["openssl", "3.0.11-1~deb12u2", "amd64", "openssl", "3.0.11-1~deb12u2"]
    ]
    assert hosts["10.20.0.5"]["inventory_complete"] is True
    assert hosts["10.20.0.6"]["status"] == "auth_failed"
