"""The command ``sussus watch`` (docs/new-cves.md section 5)."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from sussus.cli import main
from sussus.cli.main import EXIT_INCOMPLETE, app
from sussus.discovery.models import Host, Service
from sussus.findings.models import ComponentSeen
from sussus.net.sync_client import SyncClient
from sussus.service.watch import watch_folder
from sussus.store.db import EngagementStore
from sussus.vulndb.db import READERS, VulnDb
from sussus.vulndb.models import KevEntry, Metric
from sussus.vulndb.source import SyncResult
from sussus.vulndb.sync import SOURCE_ORDER
from sussus.watch.compare import Comparison, compare, keep
from tests.helpers import FakeSyncClient, engagement_dict
from tests.unit.test_matcher import V31, add, nvd

runner = CliRunner()


def prepared(tmp_path: Path, basis: str = "own_system", ended: bool = False) -> list[str]:
    """A finished scan of a Grafana, and a database with a vulnerability from later."""
    data = engagement_dict(["10.0.0.0/24"])
    now = datetime.now(UTC)
    data["engagement"] |= {
        "basis": basis,
        "window": {
            "start": (now - timedelta(days=9)).isoformat(),
            "end": (now + timedelta(days=-1 if ended else 9)).isoformat(),
        },
    }
    file = tmp_path / "home.yaml"
    file.write_text(yaml.safe_dump(data), encoding="utf-8")
    key = data["engagement"]["id"]
    store = EngagementStore(tmp_path / "engagements" / key / "engagement.sqlite")
    scan = store.create_scan(engagement_id=key, engagement_sha256="x", operator="o", engine="c")
    host = Host(address="10.0.0.5", services=(Service(port=3000, name="http"),))
    store.save_host(scan, host)
    grafana = ComponentSeen(
        host=host.address,
        port=3000,
        product="grafana:grafana",
        version="9.5.2",
        plugin_id="web-product",
        label="Grafana",
    )
    store.save_components(scan, [grafana])
    text = file.read_text("utf-8")
    store.update_scan_info(scan, vulndb=[], matching="x", ports="1-65535", engagement_yaml=text)
    store.set_scan_status(scan, "completed")
    store.close()
    with VulnDb(tmp_path / "v.sqlite") as db:
        metric = Metric("nvd", "3.1", V31, 9.8)
        add(db, "CVE-2026-1001", nvd("grafana", "grafana", end_excl="9.5.4"), metrics=(metric,))
        with db.transaction():
            db.set_sync_state("nvd", cursor={"reader": READERS["nvd"]}, records=1)
    data_dir = str(tmp_path / "engagements")
    return ["watch", str(file), "--db", str(tmp_path / "v.sqlite"), "--data-dir", data_dir]


def test_watch_tells_what_came_after_the_scan(tmp_path: Path) -> None:
    command = prepared(tmp_path)
    first = runner.invoke(app, command)
    assert first.exit_code == 0, first.output
    # A scan made without a database has nothing to compare with: a number, and only once.
    assert "was made without a database: 1 match(es) now" in first.output
    second = runner.invoke(app, command)
    assert "Nothing new since the scans." in second.output
    assert "without a database: 1 match(es) now" in second.output  # the number stays
    with VulnDb(tmp_path / "v.sqlite") as db:
        metric = Metric("nvd", "3.1", V31, 9.8)
        add(db, "CVE-2026-1002", nvd("grafana", "grafana", end_excl="9.5.4"), metrics=(metric,))
    printed = runner.invoke(app, [*command, "--json"])
    (program,) = json.loads(printed.output)["programs"]
    assert (program["step"], program["places"]) == ("serious", ["10.0.0.5:3000"])
    assert [v["cve"] for v in program["vulnerabilities"] if v["new"]] == ["CVE-2026-1002"]
    again = runner.invoke(app, command)
    assert "CVE-2026-1002" in again.output and "(new)" not in again.output

    # No scan has it, and it can be decided on all the same.
    (key,) = program["finding_ids"]
    assert key in runner.invoke(app, [*command, "--all"]).output
    decision = ["--reason", "not used", "--audit-dir", str(tmp_path / "audit")]
    decide = ["triage", "false-positive", command[1], key, *decision, *command[-2:]]
    result = runner.invoke(app, decide)
    assert result.exit_code == 0, result.output
    assert "CVE-2026-1002" not in runner.invoke(app, command).output
    assert runner.invoke(app, [*decide[:3], "f" * 20, *decide[4:]]).exit_code == 2


@pytest.mark.parametrize(
    ("basis", "ended", "refused"),
    [("agreement", True, True), ("agreement", False, False), ("own_system", True, False)],
)
def test_a_clients_data_is_not_compared_after_the_window(
    tmp_path: Path, basis: str, ended: bool, refused: bool
) -> None:
    result = runner.invoke(app, prepared(tmp_path, basis, ended))
    assert result.exit_code == (2 if refused else 0), result.output
    assert ("a client's data is not compared after that" in result.output) == refused


def test_watch_needs_a_scan_and_a_database(tmp_path: Path) -> None:
    command = prepared(tmp_path)
    (tmp_path / "v.sqlite").unlink()
    result = runner.invoke(app, command)
    assert result.exit_code == 2 and "run: sussus db sync" in result.output
    assert not (tmp_path / "v.sqlite").exists()
    result = runner.invoke(app, [*command[:-1], str(tmp_path / "elsewhere")])
    assert result.exit_code == 2 and "no scans for engagement" in result.output
    assert not (tmp_path / "elsewhere").exists()


class Feed:
    """A source that has one more exploited vulnerability at each sync."""

    attribution = "Fake notice."

    def __init__(self, name: str) -> None:
        self.name = name
        self.syncs = 0

    def sync(
        self, client: SyncClient, db: VulnDb, cache_dir: Path, progress: Callable[[str], None]
    ) -> SyncResult:
        self.syncs += 1
        cve = f"CVE-2026-20{self.syncs:02}"
        if self.name == "nvd":
            metric = Metric("nvd", "3.1", V31, 5.0)
            add(db, cve, nvd("grafana", "grafana", end_excl="9.5.4"), metrics=(metric,))
        with db.transaction():
            if self.name == "kev":
                db.replace_kev([KevEntry(cve, "2026-12-01")])
            db.set_sync_state(self.name, cursor={"reader": READERS.get(self.name, "")}, records=1)
        return SyncResult(self.name, True, 1, "")


@pytest.fixture
def feeds(monkeypatch: pytest.MonkeyPatch) -> dict[str, Feed]:
    made = {name: Feed(name) for name in SOURCE_ORDER}
    monkeypatch.setattr(main, "default_sources", lambda api_key: made)
    monkeypatch.setattr(main, "SyncClient", lambda user_agent: FakeSyncClient())
    return made


@pytest.fixture
def desktop(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    shown: list[str] = []

    def notice(title: str, body: str) -> bool:
        shown.append(body)
        return True

    monkeypatch.setattr(main, "desktop_notice", notice)
    return shown


def test_sync_then_compares_every_engagement(
    tmp_path: Path, feeds: dict[str, Feed], desktop: list[str]
) -> None:
    command = prepared(tmp_path)
    data_dir = Path(command[-1])
    (own,) = (path.name for path in data_dir.iterdir())
    client = data_dir / "client"
    client.mkdir()
    store = EngagementStore(client / "engagement.sqlite")
    store.create_scan(engagement_id="client", engagement_sha256="x", operator="o", engine="c")
    store.close()
    (data_dir / "broken").mkdir()
    (data_dir / "broken" / "engagement.sqlite").write_text("not a database" * 100)
    sync = ["db", "sync", "--watch", *command[2:]]
    runner.invoke(app, command)  # what is known already is told as a number

    (data_dir / "copy").mkdir()
    shutil.copy(data_dir / own / "engagement.sqlite", data_dir / "copy" / "engagement.sqlite")

    first = runner.invoke(app, sync)
    assert first.exit_code == EXIT_INCOMPLETE, first.output  # for the broken one
    assert f"{own}: not compared: the folder copy is not named after it" in first.output
    assert "EXPLOITED  Grafana 9.5.2" in first.output and "CVE-2026-2001, in KEV" in first.output
    assert "client: not compared: its last scan kept no copy" in first.output
    assert "broken: not compared: DatabaseError: " in first.output
    # Counts only, and one notice for all of them.
    assert desktop == [
        "1 program(s) with new vulnerabilities: 1 exploited. See: sussus notices <engagement.yaml>"
    ]
    notices = (data_dir / own / "notices.jsonl").read_text("utf-8").splitlines()
    (row,) = json.loads(notices[-1])["after_scan"]
    assert (row["step"], row["places"]) == ("exploited", ["10.0.0.5:3000"])
    assert not (client / "notices.jsonl").exists()

    # Nothing new: no notice, and none in the list.
    for feed in feeds.values():
        feed.syncs = 0
    (data_dir / "broken" / "engagement.sqlite").unlink()
    counts = runner.invoke(app, [*sync, "--quiet"])
    assert counts.exit_code == 0
    assert f"{own}: nothing new. See: sussus notices" in counts.output
    assert "10.0.0.5" not in counts.output and "Grafana" not in counts.output
    assert len(desktop) == 1
    assert len((data_dir / own / "notices.jsonl").read_text("utf-8").splitlines()) == len(notices)
    listed = runner.invoke(app, ["notices", command[1], *command[-2:]])
    today = datetime.now(UTC).date().isoformat()
    assert f"scans last compared with newer data: {today}" in listed.output
    assert "exploited: Grafana 9.5.2 10.0.0.5:3000  CVE-2026-2001, in KEV" in listed.output
    assert f"update to 9.5.4 or later; seen {today}" in listed.output


@pytest.mark.usefixtures("feeds")
def test_a_wrong_folder_is_no_silence(tmp_path: Path) -> None:
    command = prepared(tmp_path)
    (tmp_path / "empty").mkdir()
    for folder, said in (("gone", "cannot read the folder"), ("empty", "there are no scans in")):
        sync = ["db", "sync", "--watch", *command[2:-1], str(tmp_path / folder)]
        result = runner.invoke(app, sync)
        assert result.exit_code == EXIT_INCOMPLETE and said in result.output


@pytest.mark.usefixtures("feeds")
def test_a_notice_that_cannot_be_written_is_told_again(
    tmp_path: Path, desktop: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    command = prepared(tmp_path)
    runner.invoke(app, command)

    def full(path: Path, item: object) -> None:
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as broken:
        broken.setattr("sussus.schedule.notice.append", full)
        result = runner.invoke(app, ["db", "sync", "--watch", *command[2:]])
    assert result.exit_code == EXIT_INCOMPLETE and "No space left on device" in result.output
    assert len(desktop) == 1  # it is shown all the same
    assert "CVE-2026-2001, in KEV since 1 December 2026 (new)" in result.output
    assert "CVE-2026-2001, in KEV since 1 December 2026 (new)" in (
        runner.invoke(app, command).output
    )


def test_another_run_at_the_same_time(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """It told the news while this one was comparing."""
    command = prepared(tmp_path)
    runner.invoke(app, command)
    (path,) = Path(command[-1]).glob("*/engagement.sqlite")
    with VulnDb(tmp_path / "v.sqlite") as db:
        metric = Metric("nvd", "3.1", V31, 9.8)
        add(db, "CVE-2026-1002", nvd("grafana", "grafana", end_excl="9.5.4"), metrics=(metric,))
    real, runs = compare, []

    def slow(*args: Any, **more: Any) -> Comparison:
        result = real(*args, **more)
        runs.append(result)
        if len(runs) == 1:  # meanwhile, the other one
            other = EngagementStore(path)
            keep(other, real(other, args[1], args[2] - timedelta(milliseconds=1), **more))
            other.close()
        return result

    monkeypatch.setattr("sussus.service.watch.compare", slow)
    output = runner.invoke(app, command).output
    assert len(runs) == 2 and "CVE-2026-1002" in output and "(new)" not in output


def test_old_data_is_said_once_although_sussus_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = prepared(tmp_path)
    data_dir, db, now = Path(command[-1]), tmp_path / "v.sqlite", datetime.now(UTC)
    list(watch_folder(data_dir, db, now + timedelta(days=8)))
    monkeypatch.setattr("sussus.service.watch.fingerprint", lambda: "newer")
    # The comparison before the sync says nothing of it, and the one after does not repeat it.
    (before,) = watch_folder(data_dir, db, now + timedelta(days=9), code_changed_only=True)
    assert before.comparison is not None and before.comparison.stale == []
    list(watch_folder(data_dir, db, now + timedelta(days=9, minutes=1)))
    (path,) = data_dir.glob("*/notices.jsonl")
    assert path.read_text("utf-8").count("old data from nvd") == 1


def test_before_a_sync_nobody_is_told_to_sync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = prepared(tmp_path)
    data_dir, db, now = Path(command[-1]), tmp_path / "v.sqlite", datetime.now(UTC)
    list(watch_folder(data_dir, db, now))
    monkeypatch.setitem(READERS, "nvd", "of a newer Sussus")
    monkeypatch.setattr("sussus.service.watch.fingerprint", lambda: "newer")
    (before,) = watch_folder(data_dir, db, now, code_changed_only=True)
    assert before.comparison is not None and before.comparison.outdated == []
    (after,) = watch_folder(data_dir, db, now)
    assert after.comparison is not None and after.comparison.outdated == ["nvd"]


@pytest.mark.usefixtures("feeds")
def test_a_scan_from_before_schema_9_is_compared_with_the_old_data_first(
    tmp_path: Path, desktop: list[str]
) -> None:
    command = prepared(tmp_path)
    (path,) = Path(command[-1]).glob("*/engagement.sqlite")
    store = EngagementStore(path)
    (scan,) = store.scans()
    with VulnDb(tmp_path / "v.sqlite") as db:
        states = [
            {"source": s.source, "last_success": s.last_success} for s in db.all_sync_states()
        ]
    info = {k: v for k, v in store.scan_info(scan.id).items() if k != "matching"}
    store._db.execute("UPDATE scan_info SET data = ?", (json.dumps(info | {"vulndb": states}),))
    store._db.commit()
    store.close()
    before, _, after = runner.invoke(app, ["db", "sync", "--watch", *command[2:]]).output.partition(
        "[kev] syncing"
    )
    assert "Sussus reads more than before" in before and "CVE-2026-1001" in before
    assert "CVE-2026-2001, in KEV" in after
    assert len(desktop) == 1


def test_a_store_that_cannot_be_read_is_not_a_store_never_compared(tmp_path: Path) -> None:
    command = prepared(tmp_path)
    (path,) = Path(command[-1]).glob("*/engagement.sqlite")
    path.write_text("not a database" * 100)
    for words in (command, ["notices", command[1], *command[-2:]]):
        result = runner.invoke(app, words)
        assert result.exit_code == 2 and "file is not a database" in result.output
        assert "never been compared" not in result.output


@pytest.mark.usefixtures("feeds")
def test_a_changed_program_is_compared_before_the_new_data(
    tmp_path: Path, desktop: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """What a newer Sussus finds in the old data is no news: with the new data it would be."""
    command = prepared(tmp_path)
    runner.invoke(app, command)
    with VulnDb(tmp_path / "v.sqlite") as db:  # as if the old program had missed this one
        stamp = db.sync_state("nvd").last_success
        metric = Metric("nvd", "3.1", V31, 9.8)
        add(db, "CVE-2026-1002", nvd("grafana", "grafana", end_excl="9.5.4"), metrics=(metric,))
        assert db.sync_state("nvd").last_success == stamp
    now = datetime.now(UTC)
    assert not list(
        watch_folder(Path(command[-1]), tmp_path / "v.sqlite", now, code_changed_only=True)
    )
    monkeypatch.setattr("sussus.service.watch.fingerprint", lambda: "newer")
    monkeypatch.setattr("sussus.watch.compare.fingerprint", lambda: "newer")
    result = runner.invoke(app, ["db", "sync", "--watch", *command[2:]])
    before, _, after = result.output.partition("[kev] syncing")
    assert "Sussus reads more than before" in before and "CVE-2026-1002" in before
    assert "CVE-2026-2001, in KEV" in after
    assert desktop == [
        "1 program(s) with new vulnerabilities: 1 exploited. See: sussus notices <engagement.yaml>"
    ]


def test_what_stops_being_compared_is_said_once(tmp_path: Path) -> None:
    command = prepared(tmp_path)
    data_dir, db = Path(command[-1]), tmp_path / "v.sqlite"
    now = datetime.now(UTC)
    for days in (0, 91, 92):
        (one,) = watch_folder(data_dir, db, now + timedelta(days=days))
        assert one.comparison is not None
    (path,) = data_dir.glob("*/notices.jsonl")
    notices = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    told = notices[-1]
    assert [one["kind"] for one in notices].count("problem") == len(notices) and told != notices[0]
    assert "10.0.0.5 was last seen 91 days ago and is not compared any more" in told["problems"]
    assert any(problem.startswith("old data from nvd") for problem in told["problems"])


def test_a_closed_client_engagement_is_left_out_of_the_daily_run(tmp_path: Path) -> None:
    command = prepared(tmp_path, "agreement", ended=True)
    (one,) = watch_folder(Path(command[-1]), tmp_path / "v.sqlite", datetime.now(UTC))
    assert one.comparison is None and "a client's data is not compared after that" in one.skipped


def test_install_prints_the_daily_task(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    made: list[list[str]] = []

    def register(task: list[str]) -> tuple[bool, str]:
        made.append(task)
        return True, "SUCCESS"

    monkeypatch.setattr(main, "on_wsl", lambda: True)
    monkeypatch.setattr(main, "register_task", register)
    monkeypatch.setenv("WSL_DISTRO_NAME", "Debian")
    monkeypatch.chdir(tmp_path)
    install = ["watch", "--install", "06:40", "--source", "kev", "--source", "nvd"]
    result = runner.invoke(app, install)
    assert result.exit_code == 2 and "there is no folder" in result.output
    (tmp_path / "engagements").mkdir()
    result = runner.invoke(app, install)
    assert result.exit_code == 0, result.output
    assert 'schtasks.exe /Create /F /TN "Sussus\\watch"' in result.output
    assert "/SC DAILY /ST 06:40" in result.output
    assert f"--data-dir {tmp_path}/engagements --source kev --source nvd" in result.output
    assert (
        "wsl.exe -d Debian -- " in result.output
        and "db sync --watch --quiet --db /" in result.output
    )
    assert not made
    assert "SUCCESS" in runner.invoke(app, [*install, "--apply"]).output and len(made) == 1

    monkeypatch.setattr(main, "on_wsl", lambda: False)
    assert "systemd timer or cron" in runner.invoke(app, install).output
    for wrong in (["watch"], ["watch", "--install", "6"], [*install, "--source", "bogus"]):
        assert runner.invoke(app, wrong).exit_code == 2


# -- found by the second review (docs/new-cves.md section 13) -----------------------------


def one_more(tmp_path: Path) -> None:
    with VulnDb(tmp_path / "v.sqlite") as db:
        metric = Metric("nvd", "3.1", V31, 9.8)
        add(db, "CVE-2026-1002", nvd("grafana", "grafana", end_excl="9.5.4"), metrics=(metric,))


def test_a_first_look_at_a_scan_without_a_database_leaves_a_line(tmp_path: Path) -> None:
    command = prepared(tmp_path)
    (one,) = watch_folder(Path(command[-1]), tmp_path / "v.sqlite", datetime.now(UTC))
    assert one.comparison is not None and one.comparison.news == []
    (path,) = Path(command[-1]).glob("*/notices.jsonl")
    (told,) = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    assert any("made without a database" in problem for problem in told["problems"])


def test_an_engagement_that_no_longer_parses_is_a_failure_with_its_reason(tmp_path: Path) -> None:
    command = prepared(tmp_path)
    (path,) = Path(command[-1]).glob("*/engagement.sqlite")
    store = EngagementStore(path)
    scan = store.scans()[-1].id
    data = yaml.safe_load(store.scan_info(scan)["engagement_yaml"])
    data["limits"] = {"no_such_key": 1}
    store.update_scan_info(scan, engagement_yaml=yaml.safe_dump(data))
    store.close()
    (one,) = watch_folder(Path(command[-1]), tmp_path / "v.sqlite", datetime.now(UTC))
    assert one.failed and "limits.no_such_key: Extra inputs are not permitted" in one.skipped


def test_a_notice_that_cannot_be_written_is_said(tmp_path: Path) -> None:
    command = prepared(tmp_path)
    runner.invoke(app, command)
    one_more(tmp_path)
    (folder,) = Path(command[-1]).iterdir()
    (folder / "notices.jsonl").unlink(missing_ok=True)
    (folder / "notices.jsonl").mkdir()
    said = runner.invoke(app, [*command, "--json"])
    assert said.exit_code == EXIT_INCOMPLETE
    assert json.loads(said.stdout)["unwritten"]


@pytest.mark.usefixtures("feeds")
@pytest.mark.parametrize("wsl", [True, False])
def test_a_desktop_notice_that_was_not_shown_is_said(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wsl: bool
) -> None:
    command = prepared(tmp_path)
    runner.invoke(app, command)
    one_more(tmp_path)
    asked: list[str] = []

    def not_shown(title: str, body: str) -> bool:
        asked.append(body)
        return False

    monkeypatch.setattr(main, "desktop_notice", not_shown)
    monkeypatch.setattr(main, "on_wsl", lambda: wsl)
    result = runner.invoke(app, ["db", "sync", "--watch", "--quiet", *command[2:]])
    assert len(asked) == 1
    assert ("could not be shown" in result.output) is wsl  # elsewhere there is no desktop


def test_a_decision_on_what_only_watch_found_says_where_it_is(tmp_path: Path) -> None:
    command = prepared(tmp_path)
    runner.invoke(app, command)
    one_more(tmp_path)
    (program,) = json.loads(runner.invoke(app, [*command, "--json"]).stdout)["programs"]
    decide = ["triage", "accept", command[1], program["finding_ids"][0], "--reason", "not used"]
    runner.invoke(app, [*decide, "--audit-dir", str(tmp_path / "audit"), *command[-2:]])
    listed = runner.invoke(app, ["triage", "list", command[1], *command[-2:]]).output
    assert "10.0.0.5:3000 cve-version-match" in listed and "no scan" not in listed
