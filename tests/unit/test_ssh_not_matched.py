"""A whole SSH login whose packages were compared with nothing is a gap of its own.

The login goes through the real ``ScanRunner`` and the matching through
``finalize_findings`` with a real (small) database; only the SSH server is a fake.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest
from markupsafe import escape

from sussus.discovery.models import Host
from sussus.engagement.ssh import SshPlatform
from sussus.findings.models import CheckRun
from sussus.plugins.engine import HostResult
from sussus.report.diff import ScanSnapshot
from sussus.report.exports import report_to_dict
from sussus.report.html import render_html
from sussus.report.i18n import t
from sussus.report.model import LANGUAGES, Lang, build_report
from sussus.service.scan import finalize_findings
from sussus.service.schedule import _login_problems
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import DistroFix
from sussus.watch.compare import compare, keep
from tests.helpers import NOW, FakeSshConnection
from tests.unit.test_runner_ssh import DEBIAN, FIXTURES, Harness
from tests.unit.test_ssh_windows import recorded

ADDRESS = "10.20.0.5"
# The host has bash 5.2.15-2 installed, so it is not missing this update.
FIX = DistroFix("debian:12", "bash", "CVE-2026-1", "DSA-1-1", "advisory", "5.2.15-1")
FEDORA = {
    "os-release": b'ID=fedora\nVERSION_ID=41\nPRETTY_NAME="Fedora Linux 41"\n',
    "uname": b"Linux 6.11.4-301.fc41.x86_64 x86_64\n",
    "rpm": (FIXTURES / "rocky9" / "packages").read_bytes(),
}
SID = DEBIAN | {"os-release": b'ID=debian\nPRETTY_NAME="Debian GNU/Linux forky/sid"\n'}


def no_database(path: Path) -> None:
    pass


def empty(path: Path) -> None:
    VulnDb(path).close()


def debian(path: Path) -> None:
    with VulnDb(path) as db, db.transaction():
        db.replace_distro("debian:", [FIX], {})


def damaged(path: Path) -> None:
    path.write_bytes(b"not a database" * 100)


async def clean(host: Host) -> HostResult:
    run = CheckRun(host=host.address, port=22, plugin_id="ssh-weak-kex", status="ran")
    return HostResult(runs=1, checks=[run])


async def scanned(
    tmp_path: Path,
    database: Callable[[Path], None],
    answers: dict[str, object] = DEBIAN,  # type: ignore[assignment]
    *,
    checks: bool = True,
    platform: SshPlatform = "posix",
) -> Harness:
    """One host, scanned, logged in to and matched, as ``sussus scan`` does it."""
    h = Harness(tmp_path, up=[ADDRESS])
    h.match = False  # finalize_findings does it here
    h.checks = clean if checks else None
    h.store.update_scan_info(h.scan_id, checks_enabled=checks)
    h.connect = lambda ip: FakeSshConnection(answers, platform=platform)
    summary = await h.run()
    assert summary.status == "completed" and h.ssh_tasks() == {ADDRESS: "done"}
    path = tmp_path / "vulndb.sqlite"
    database(path)
    result = finalize_findings(summary, h.scan_id, tmp_path / "engagement.sqlite", path)
    assert (result.error is not None) is (database is damaged)
    assert result.findings == []
    return h


def report_parts(h: Harness, lang: Lang) -> tuple[str, str, str]:
    """Of the HTML report: Coverage gaps, the host's level and its update cell."""
    page = render_html(build_report(h.store, h.scan_id, lang=lang, plugins={}, now=NOW))
    # The text on how packages are matched is there only when some were.
    (record,) = h.store.ssh_hosts(h.scan_id)
    compared = record["platform"] != "windows" and h.gaps() == []
    assert (escape(t(lang, "ssh_matching")) in page) is compared
    gaps = page.index(f"<h3>{t(lang, 'gaps_heading')}</h3>")
    level = page.index(ADDRESS, page.index('id="verdicts"'))
    row = page.index(f'<td class="mono">{ADDRESS}</td>', page.index('id="ssh"'))
    cells = page[row : page.index("</tr>", row)].split("<td")
    return (
        page[gaps : page.index(t(lang, "vulndb_heading"), gaps)],
        page[level : page.index("</tr>", level)],
        cells[6],
    )


CASES = {
    "no database": (no_database, DEBIAN, True, "no_database"),
    "no database, checks off": (no_database, DEBIAN, False, "no_database"),
    "empty database": (empty, DEBIAN, True, "no_advisory_data"),
    "distribution without a source": (debian, FEDORA, True, "no_advisory_source"),
    "version without a source": (debian, SID, True, "no_advisory_source"),
    "matching failed": (damaged, DEBIAN, True, "matching_not_run"),
}
TEXTS = {
    "no_database": (
        "ingen sårbarhetsdatabase ble brukt i denne skanningen",
        "no vulnerability database was used for this scan",
    ),
    "no_advisory_data": (
        "ingen advisory-data for denne versjonen",
        "no advisory data for this release",
    ),
    "no_advisory_source": (
        "ingen kilde til sikkerhetsvarsler for denne distribusjonen eller versjonen",
        "no advisory source for this distribution or version",
    ),
    "matching_not_run": (
        "sammenligningen med sikkerhetsvarslene ble ikke kjørt",
        "the comparison with the advisories did not run",
    ),
}


@pytest.mark.parametrize(
    ("database", "answers", "checks", "reason"), CASES.values(), ids=CASES.keys()
)
async def test_packages_compared_with_nothing(
    tmp_path: Path,
    database: Callable[[Path], None],
    answers: dict[str, object],
    checks: bool,
    reason: str,
) -> None:
    h = await scanned(tmp_path, database, answers, checks=checks)
    assert h.gaps() == [(ADDRESS, "ssh_not_matched", reason)]
    assert h.assessment() == {ADDRESS: ("somewhat_vulnerable", [("ssh_not_matched", (reason,))])}
    data = report_to_dict(build_report(h.store, h.scan_id, lang="en", plugins={}, now=NOW))
    assert data["hosts"][0]["verdict"]["suggested"] == {
        "level": "somewhat_vulnerable",
        "reasons": [{"key": "ssh_not_matched", "count": 1, "examples": [reason]}],
    }
    for lang, text in zip(LANGUAGES, TEXTS[reason], strict=True):
        gaps, level, updates = report_parts(h, lang)
        line = f"{t(lang, 'verdict_reason_ssh_not_matched')}: {text}"
        assert t(lang, "gaps_none") not in gaps
        assert f'<td class="mono">{ADDRESS}</td><td>{line}</td>' in gaps
        assert t(lang, "level_somewhat_vulnerable") in level and line in level
        assert text in updates


ARCH = b'ID=arch\nPRETTY_NAME="Arch Linux"\n'
NO_LIST = {
    "Arch": (True, {"os-release": ARCH, "uname": b"Linux 6.12.4-arch1-1 x86_64\n"}),
    "no os-release": (True, {"uname": b"Linux 4.4.302+ x86_64\n"}),
    "no command allowed": (False, {}),
}


@pytest.mark.parametrize(("quiet", "answers"), NO_LIST.values(), ids=NO_LIST.keys())
async def test_a_host_without_a_package_database_is_named_in_the_report_only(
    tmp_path: Path, quiet: bool, answers: dict[str, object]
) -> None:
    """It is the same every night. An account that may run nothing is a fault to be told."""
    h = await scanned(tmp_path, debian, answers)
    assert h.gaps() == [(ADDRESS, "ssh_incomplete", "package_list")]
    problems = _login_problems(h.store, ScanSnapshot.from_store(h.store, h.scan_id))
    assert problems == ({} if quiet else {ADDRESS: "package list not read to its end"})


@pytest.mark.parametrize("checks", [True, False], ids=["checks on", "checks off"])
async def test_packages_compared_with_the_advisories_are_no_gap(
    tmp_path: Path, checks: bool
) -> None:
    h = await scanned(tmp_path, debian, checks=checks)
    assert h.gaps() == []
    assert h.assessment() == {ADDRESS: ("likely_not_vulnerable", [])}
    for lang in LANGUAGES:
        gaps, level, updates = report_parts(h, lang)
        assert (t(lang, "gaps_none") in gaps) is checks
        assert t(lang, "gaps_ssh") not in gaps
        assert t(lang, "level_likely_not_vulnerable") in level
        assert f"0 {t(lang, 'ssh_missing')}" in updates and "flag" not in updates


@pytest.mark.parametrize(
    ("database", "reason"), [(debian, "package_list"), (no_database, "no_database")]
)
async def test_a_package_list_cut_short_stays_an_unfinished_run(
    tmp_path: Path, database: Callable[[Path], None], reason: str
) -> None:
    h = await scanned(tmp_path, database, DEBIAN | {"dpkg": (2, b"")})
    assert h.assessment() == {
        ADDRESS: ("somewhat_vulnerable", [("ssh_incomplete", ("package_list",))])
    }
    # The cell used to blame the advisory data for a list that was never read.
    for lang in LANGUAGES:
        *_, updates = report_parts(h, lang)
        assert t(lang, f"ssh_gap_{reason}") in updates


@pytest.mark.parametrize("database", [no_database, empty, debian, damaged])
async def test_a_windows_host_keeps_its_own_reason(
    tmp_path: Path, database: Callable[[Path], None]
) -> None:
    """Microsoft's data judges its updates, not a distribution's: ``matching/windows_gaps.py``."""
    h = await scanned(tmp_path, database, recorded("server2025"), platform="windows")
    # The recording is from before Sussus asked for the list of installed programs: no answer.
    untold = ("windows-update-missing", "windows-dotnet-missing", "windows-program-outdated")
    assert h.assessment() == {
        ADDRESS: (
            "somewhat_vulnerable",
            [("check_gaps", untold)],
        )
    }
    for lang in LANGUAGES:
        gaps, level, updates = report_parts(h, lang)
        assert escape(t(lang, "gaps_windows")) in gaps and "windows-update-missing" in level
        for code in ("no_database", "matching_not_run", "no_advisory_source", "no_advisory_data"):
            assert t(lang, f"ssh_gap_{code}") not in gaps + level + updates


@pytest.mark.parametrize(
    "fixed", ["5.2.15-1", "5.2.15-3"], ids=["nothing found", "an update found"]
)
async def test_sussus_watch_does_not_close_the_gap_of_the_scan(tmp_path: Path, fixed: str) -> None:
    """It compares the stored packages with a database that came later. What it finds
    counts beside the gap: only a new scan says that nothing is missing."""
    h = await scanned(tmp_path, no_database)
    with VulnDb(tmp_path / "later.sqlite") as db:
        with db.transaction():
            db.replace_distro("debian:", [replace(FIX, fixed=fixed)], {})
        comparison = compare(h.store, db, NOW, engagement_id="LAB-2026-001")
        with h.store.whole():
            keep(h.store, comparison)
    assert h.gaps() == [(ADDRESS, "ssh_not_matched", "no_database")]
    ((level, reasons),) = h.assessment().values()
    assert level == "somewhat_vulnerable"
    assert ("ssh_not_matched", ("no_database",)) in reasons
    since = ("since_scan", (NOW.date().isoformat(),))
    assert (since in reasons) is (fixed == "5.2.15-3")
