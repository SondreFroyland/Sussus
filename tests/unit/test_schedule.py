"""Scheduled scans (docs/scheduled-scans.md): the schedule file and its checks, the two
typed confirmations, unattended runs against servers on 127.0.0.1 only, and the
notice they leave."""

from __future__ import annotations

import contextlib
import json
import socket
import socketserver
import stat
import sys
import threading
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, time, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any

import asyncssh
import pytest
import yaml

from sussus.audit.log import verify_audit_log
from sussus.discovery.models import Host, Service
from sussus.engagement.models import load_engagement
from sussus.findings.models import CheckRun, Confidence, Evidence, Finding, Severity
from sussus.matching.windows_host import same_windows
from sussus.report.diff import ScanSnapshot, diff_scans
from sussus.report.verdict import scan_ssh_gaps
from sussus.schedule import model, notice
from sussus.schedule.model import Every, Hours, ScheduleError
from sussus.service import schedule as schedule_service
from sussus.service.scan import (
    NOT_COMPARED,
    FindingsResult,
    ssh_confirmation_lines,
    ssh_plan,
)
from sussus.service.schedule import (
    HELD_BACK,
    ScheduleSetup,
    _login_problems,
    _news,
    _not_to_the_end,
    add_schedule,
    remove_schedule,
    run_schedule,
)
from sussus.store.db import EngagementStore, ScanRecord
from sussus.vulndb.db import VulnDb
from sussus.vulndb.sync import outdated_text
from tests.helpers import LOOPBACK_LIMITS, SERVER_POLL_S, engagement_dict

ENGAGEMENT_ID = "LAB-2026-001"
IDENTITY = {"os_user": "tester", "operator": "Ola Tester"}
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP7symvUabInDtY55x4rM9PhTgYxBcBhyD5+9ejb9g1E"

# -- the model ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "days", "at"),
    [
        ("daily 02:30", (), time(2, 30)),
        ("thu,mon 23:05", ("mon", "thu"), time(23, 5)),
        ("SUN 00:00", ("sun",), time(0, 0)),
    ],
)
def test_every(text: str, days: tuple[str, ...], at: time) -> None:
    every = Every.parse(text)
    assert (every.days, every.at) == (days, at)
    assert Every.parse(str(every)) == every


@pytest.mark.parametrize("text", ["hourly", "daily 24:00", "daily 2:30", "mon,xyz 01:00", ""])
def test_every_refuses(text: str) -> None:
    with pytest.raises(ScheduleError):
        Every.parse(text)


def local(hour: int, minute: int = 0) -> datetime:
    return datetime(2026, 12, 8, hour, minute, tzinfo=UTC)


def test_hours_inside_outside_and_across_midnight() -> None:
    night = Hours.parse("22:00-06:00")
    assert night.remaining(local(23)) == timedelta(hours=7)
    assert night.remaining(local(5, 30)) == timedelta(minutes=30)
    assert night.remaining(local(6)) is None
    assert night.remaining(local(12)) is None
    day = Hours.parse("01:00-06:00")
    assert day.remaining(local(1)) == timedelta(hours=5)
    assert day.remaining(local(0, 59)) is None
    assert day.covers(Every.parse("daily 02:30"))
    assert not day.covers(Every.parse("daily 07:00"))
    with pytest.raises(ScheduleError):
        Hours.parse("03:00-03:00")


def test_expiry_is_the_earliest_limit() -> None:
    confirmed = datetime(2026, 12, 8, tzinfo=UTC)
    far = confirmed + timedelta(days=365)
    assert model.expiry(confirmed, far, None) == confirmed + timedelta(days=90)
    assert model.expiry(confirmed, confirmed + timedelta(days=10), None) == confirmed + timedelta(
        days=10
    )
    assert model.expiry(confirmed, far, confirmed + timedelta(days=3)) == confirmed + timedelta(
        days=3
    )


# -- an engagement on 127.0.0.1 ---------------------------------------------------------


@pytest.fixture
def ports() -> Iterator[tuple[socket.socket, int, int]]:
    """A listening port and a second, closed one (its number reserved)."""
    open_ = socket.socket()
    open_.bind(("127.0.0.1", 0))
    open_.listen(8)
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    yield closed, open_.getsockname()[1], closed.getsockname()[1]
    open_.close()
    closed.close()


def write_engagement(tmp_path: Path, *, recurring: bool = True, **changes: Any) -> Path:
    data = engagement_dict(["127.0.0.1"])
    data["limits"] = dict(LOOPBACK_LIMITS)
    now = datetime.now(UTC)
    data["engagement"]["window"] = {
        "start": (now - timedelta(hours=1)).isoformat(),
        "end": (now + timedelta(days=2)).isoformat(),
    }
    data["engagement"]["recurring"] = recurring
    data["engagement"].update(changes)
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def hours_around_now() -> str:
    now = datetime.now().astimezone()
    start, end = now - timedelta(hours=1), now + timedelta(hours=3)
    return f"{start:%H:%M}-{end:%H:%M}"


def setup_for(tmp_path: Path, file: Path, ports: str, **changes: Any) -> ScheduleSetup:
    now = datetime.now().astimezone()
    values: dict[str, Any] = {
        "engagement_file": file,
        "profile_id": "discovery",
        "profiles_dir": tmp_path / "profiles",
        "ports": ports,
        "engine": "connect",
        "ssh_credentials": None,
        "data_dir": tmp_path / "data",
        "audit_dir": tmp_path / "audit",
        "db": tmp_path / "vulndb.sqlite",
        "every": f"daily {now:%H:%M}",
        "hours": hours_around_now(),
        "expires": None,
        "min_severity": Severity.MEDIUM,
        "toast": True,
    }
    values.update(changes)
    return ScheduleSetup(**values)


def answers(*replies: str) -> Any:
    queue = list(replies)
    asked: list[str] = []

    def prompt(text: str) -> str:
        asked.append(text)
        return queue.pop(0)

    prompt.asked = asked  # type: ignore[attr-defined]
    return prompt


def audit_events(tmp_path: Path) -> list[dict[str, Any]]:
    log = tmp_path / "audit" / f"{ENGAGEMENT_ID}.jsonl"
    assert verify_audit_log(log).ok
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


# -- add -----------------------------------------------------------------------------


def test_add_asks_for_the_id_and_the_word_then_writes_and_audits(tmp_path: Path) -> None:
    file = write_engagement(tmp_path)
    prompt = answers(ENGAGEMENT_ID, "schedule")
    path, schedule = add_schedule(
        setup_for(tmp_path, file, "80"), "nightly", identity=IDENTITY, prompt=prompt
    )
    assert "repeated scans" in prompt.asked[0]
    assert path == tmp_path / "data" / ENGAGEMENT_ID / "schedules" / "nightly.yaml"
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert model.load(path) == schedule
    assert schedule.confirmed.operator == "Ola Tester"
    assert schedule.expires <= schedule.confirmed.at + timedelta(days=90)
    (record,) = audit_events(tmp_path)
    assert record["event"] == "schedule_confirmed"
    assert record["data"]["engagement_sha256"] == schedule.engagement_sha256


@pytest.mark.parametrize(
    ("replies", "message"),
    [
        (("WRONG", "schedule"), "engagement id did not match"),
        ((ENGAGEMENT_ID, "yes"), "was not typed"),
    ],
)
def test_add_refuses_a_wrong_answer(tmp_path: Path, replies: tuple[str, str], message: str) -> None:
    file = write_engagement(tmp_path)
    with pytest.raises(ScheduleError, match=message):
        add_schedule(
            setup_for(tmp_path, file, "80"), "n", identity=IDENTITY, prompt=answers(*replies)
        )
    assert not (tmp_path / "data").exists() and not (tmp_path / "audit").exists()


def test_client_engagement_needs_recurring(tmp_path: Path) -> None:
    file = write_engagement(tmp_path, recurring=False)
    with pytest.raises(ScheduleError, match="recurring"):
        add_schedule(setup_for(tmp_path, file, "80"), "n", identity=IDENTITY, prompt=answers())


def test_own_system_needs_no_recurring(tmp_path: Path) -> None:
    file = write_engagement(tmp_path, recurring=False, basis="own_system")
    prompt = answers(ENGAGEMENT_ID, "schedule")
    add_schedule(setup_for(tmp_path, file, "80"), "n", identity=IDENTITY, prompt=prompt)


def test_every_must_start_inside_the_hours(tmp_path: Path) -> None:
    file = write_engagement(tmp_path)
    setup = setup_for(tmp_path, file, "80", every="daily 07:00", hours="01:00-06:00")
    with pytest.raises(ScheduleError, match="outside"):
        add_schedule(setup, "n", identity=IDENTITY, prompt=answers())


@pytest.mark.parametrize("level", ["inventory", "config"])
def test_a_schedule_with_a_login_is_confirmed_with_what_the_login_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, level: str
) -> None:
    file = write_engagement(tmp_path)
    data = yaml.safe_load(file.read_text(encoding="utf-8"))
    target = {"hosts": ["127.0.0.1"], "user": "scan", "credential": "k", "host_keys": [HOST_KEY]}
    data["ssh"] = {"level": level, "targets": [target]}
    file.write_text(yaml.safe_dump(data), encoding="utf-8")
    key, credentials = tmp_path / "k.pem", tmp_path / "credentials.yaml"
    key.write_bytes(asyncssh.generate_private_key("ssh-ed25519").export_private_key())
    credentials.write_text("k:\n  key_file: k.pem\n", encoding="utf-8")
    for path in (key, credentials):
        path.chmod(0o600)
    setup = setup_for(tmp_path, file, "22", ssh_credentials=credentials, profile_id="basic")
    prompt = answers(ENGAGEMENT_ID, "schedule")
    path, schedule = add_schedule(setup, "nightly", identity=IDENTITY, prompt=prompt)
    plan = ssh_plan(load_engagement(file), schedule_service._profile(setup.profiles_dir, "basic"))
    lines = ssh_confirmation_lines(plan)
    assert any("10 more" in line for line in lines) is (level == "config")
    assert any("list of installed programs" in line for line in lines)
    assert all(line in prompt.asked[0] for line in lines)
    assert schedule.confirmed.login_list == model.LOGIN_LIST

    scans: list[object] = []
    monkeypatch.setattr(schedule_service, "_scan", lambda *a, **k: scans.append(a))
    result = run_schedule(path, identity=IDENTITY, notify=lambda *_: True)
    assert result.refused is None and len(scans) == 1
    # Confirmed before Sussus read the list of installed programs: nobody was shown those
    # commands, and this host is no Windows host as far as the engagement tells.
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["confirmed"]["login_list"] = 1
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    result = run_schedule(path, identity=IDENTITY, notify=lambda *_: True)
    assert result.refused is not None and "list of installed programs" in result.refused
    assert "sussus schedule add" in result.refused and len(scans) == 1
    assert result.notice.kind == "problem" and result.refused in " ".join(result.notice.problems)
    # The way out that the text names.
    remove_schedule(path, IDENTITY)
    again, _ = add_schedule(
        setup, "nightly", identity=IDENTITY, prompt=answers(ENGAGEMENT_ID, "schedule")
    )
    assert run_schedule(again, identity=IDENTITY, notify=lambda *_: True).refused is None
    assert len(scans) == 2


def test_password_credentials_are_not_schedulable(tmp_path: Path) -> None:
    data = engagement_dict(
        ["127.0.0.1"],
        ssh={
            "level": "inventory",
            "targets": [
                {
                    "hosts": ["127.0.0.1"],
                    "user": "scan",
                    "credential": "pw",
                    "host_keys": [HOST_KEY],
                }
            ],
        },
    )  # fmt: skip
    now = datetime.now(UTC)
    data["engagement"]["window"] = {
        "start": (now - timedelta(hours=1)).isoformat(),
        "end": (now + timedelta(days=2)).isoformat(),
    }
    data["engagement"]["recurring"] = True
    file = tmp_path / "engagement.yaml"
    file.write_text(yaml.safe_dump(data), encoding="utf-8")
    secret = tmp_path / "pw.txt"
    secret.write_text("x" * 20 + "\n", encoding="utf-8")
    creds = tmp_path / "creds.yaml"
    creds.write_text("pw:\n  password_file: pw.txt\n", encoding="utf-8")
    for item in (secret, creds):
        item.chmod(0o600)
    setup = setup_for(tmp_path, file, "22", ssh_credentials=creds, profile_id="basic")
    with pytest.raises(ScheduleError, match="key files without a passphrase only"):
        add_schedule(setup, "n", identity=IDENTITY, prompt=answers())
    missing = setup_for(tmp_path, file, "22", profile_id="basic")
    with pytest.raises(ScheduleError, match="needs --ssh-credentials"):
        add_schedule(missing, "n", identity=IDENTITY, prompt=answers())


# -- run -----------------------------------------------------------------------------


class Desktop:
    def __init__(self) -> None:
        self.shown: list[tuple[str, str]] = []

    def __call__(self, title: str, body: str) -> bool:
        self.shown.append((title, body))
        return True


def test_runs_diff_against_the_previous_run_and_notice_a_new_port(
    tmp_path: Path, ports: tuple[socket.socket, int, int]
) -> None:
    closed, first_port, second_port = ports
    file = write_engagement(tmp_path)
    path, _ = add_schedule(
        setup_for(tmp_path, file, f"{first_port},{second_port}"),
        "nightly",
        identity=IDENTITY,
        prompt=answers(ENGAGEMENT_ID, "schedule"),
    )
    desktop = Desktop()
    first = run_schedule(path, identity=IDENTITY, notify=desktop)
    assert first.refused is None, first.notice.problems
    assert first.notice.status == "completed"
    assert first.notice.previous_scan is None and first.notice.new_services == []

    # A second run within the hour is refused (and says so).
    early = run_schedule(path, identity=IDENTITY, notify=desktop)
    assert early.refused == "the last run started less than an hour ago"

    closed.listen(8)  # a port opens between the runs
    later = run_schedule(
        path,
        identity=IDENTITY,
        notify=desktop,
        now=lambda: datetime.now(UTC) + timedelta(minutes=61),
    )
    assert later.refused is None, later.notice.problems
    assert later.notice.previous_scan == first.notice.scan_id
    assert later.notice.new_services == [f"127.0.0.1 {second_port}/tcp"]
    assert later.notice.kind in ("changes", "problem") and later.written
    assert later.notice.report is not None and Path(later.notice.report).is_file()
    assert Path(later.notice.report.removesuffix(".html") + "-actions.csv").is_file()
    title, body = desktop.shown[-1]
    assert title == "Sussus: nightly" and "1 new open port(s)" in body
    assert "127.0.0.1" not in body  # counts only on the desktop

    lines = notice.read(notice.notices_path(tmp_path / "data", ENGAGEMENT_ID))
    assert lines[-1]["new_services"] == [f"127.0.0.1 {second_port}/tcp"]
    assert lines[-1]["scan_id"] == later.notice.scan_id

    events = audit_events(tmp_path)
    authorized = [r["data"] for r in events if r["event"] == "scan_authorized"]
    assert [a["confirmed_by"] for a in authorized] == ["schedule:nightly"] * 2
    assert authorized[0]["schedule_confirmed_by"] == "Ola Tester"
    assert [r["data"]["reason"] for r in events if r["event"] == "schedule_refused"] == [
        "the last run started less than an hour ago"
    ]
    store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
    try:
        assert {store.scan_info(s.id).get("schedule") for s in store.scans()} == {"nightly"}
    finally:
        store.close()


class OldServer(socketserver.ThreadingTCPServer):
    """What Windows' first OpenSSH server says, on a port of its own that can close."""

    allow_reuse_address = True
    daemon_threads = True

    class RequestHandlerClass(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            self.request.settimeout(2)
            with contextlib.suppress(OSError):
                self.request.sendall(b"SSH-2.0-OpenSSH_for_Windows_8.1\r\n")
                self.request.recv(64)

    @classmethod
    @contextlib.contextmanager
    def on(cls, port: int) -> Iterator[None]:
        with cls(("127.0.0.1", port), cls.RequestHandlerClass) as server:
            threading.Thread(
                target=server.serve_forever, args=(SERVER_POLL_S,), daemon=True
            ).start()
            yield
            server.shutdown()


OLD_SERVER = "OpenSSH server for Windows without updates (version 8.1)"


@pytest.fixture
def nightly(
    tmp_path: Path, ports: tuple[socket.socket, int, int], monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[Callable[[], tuple[list[str], Any]], int]]:
    """A run of a schedule, which gives what it told and what it stored as held back, and a
    port that is closed so far."""
    monkeypatch.setattr(model, "MIN_INTERVAL", timedelta(0))
    closed, _, port = ports
    closed.close()
    reserved = socket.socket()  # never listens: no other test process gets the number
    if sys.platform != "win32":  # there the option lets others share a port in use
        reserved.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        reserved.bind(("127.0.0.1", port))
    VulnDb(tmp_path / "vulndb.sqlite").close()
    setup = setup_for(tmp_path, write_engagement(tmp_path), str(port))
    prompt = answers(ENGAGEMENT_ID, "schedule")
    path, _ = add_schedule(setup, "nightly", identity=IDENTITY, prompt=prompt)

    def run() -> tuple[list[str], Any]:
        done = run_schedule(path, identity=IDENTITY)
        assert done.refused is None and done.notice.scan_id is not None, done.notice.problems
        store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
        info = store.scan_info(done.notice.scan_id)
        store.close()
        return [f["title"] for f in done.notice.new_findings], info[HELD_BACK]

    yield run, port
    reserved.close()


def test_a_finding_is_told_once_and_again_after_its_port_was_closed(nightly: Any) -> None:
    run, port = nightly
    assert run() == ([], [])
    with OldServer.on(port):
        assert [run(), run()] == [([OLD_SERVER], []), ([], [])]
    assert [run(), run()] == [([], []), ([], [])]
    with OldServer.on(port):
        assert run() == ([OLD_SERVER], [])


def test_a_run_stores_what_it_held_back(nightly: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    run, _ = nightly
    run()
    monkeypatch.setattr(schedule_service, "_news", lambda *_: ([], ["an id"]))
    assert run() == ([], ["an id"])


@pytest.mark.parametrize("step", ["finalize_findings", "_compare"])
def test_a_run_that_died_before_its_notice_does_not_hide_its_news(nightly: Any, step: str) -> None:
    run, port = nightly
    run()

    def dies(*_: Any) -> None:
        raise MemoryError

    with OldServer.on(port):
        for _ in range(2):
            with pytest.MonkeyPatch.context() as patch, pytest.raises(MemoryError):
                patch.setattr(schedule_service, step, dies)
                run()
        assert [run(), run()] == [([OLD_SERVER], []), ([], [])]


def test_the_notice_counts_the_runs_that_did_not_finish(nightly: Any, tmp_path: Path) -> None:
    run, port = nightly

    def dies(*_: Any) -> None:
        raise MemoryError

    def night(dead: bool = False) -> dict[str, Any]:
        if dead:
            with pytest.MonkeyPatch.context() as patch, pytest.raises(MemoryError):
                patch.setattr(schedule_service, "_compare", dies)
                run()
        else:
            run()
        return notice.read(notice.notices_path(tmp_path / "data", ENGAGEMENT_ID))[-1]

    def unfinished(item: dict[str, Any]) -> list[str]:
        return [p for p in item["problems"] if "did not finish" in p]

    # The first run dies: there is nothing to compare the next one with, and it says so.
    dead = night(dead=True)
    assert (dead["status"], dead["problems"]) == ("failed", ["the run failed: MemoryError"])
    with OldServer.on(port):
        second = night()
        assert second["previous_at"] is None and second["new_findings"] == []
        (problem,) = unfinished(second)
        assert problem.startswith("1 earlier run(s) did not finish: no run to compare with")
        third = night()
        assert unfinished(third) == [] and third["previous_scan"] == second["scan_id"]
        assert datetime.fromisoformat(third["previous_at"]) >= datetime.fromisoformat(second["at"])
        night(dead=True)
        night(dead=True)
        last = night()
    assert unfinished(last) == ["2 earlier run(s) did not finish"]
    assert last["previous_scan"] == third["scan_id"]


@pytest.mark.parametrize("made", [True, False])
def test_the_notice_says_what_a_failed_comparison_left_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, made: bool
) -> None:
    """The findings of a login's settings are made without the database."""
    file = write_engagement(tmp_path)
    path, _ = add_schedule(
        setup_for(tmp_path, file, "1"),
        "nightly",
        identity=IDENTITY,
        prompt=answers(ENGAGEMENT_ID, "schedule"),
    )

    def failed(summary: Any, scan_id: str, *paths: Path) -> FindingsResult:
        findings: list[Any] = ["one"] if made else []
        return FindingsResult(findings=findings, error="file is not a database")

    monkeypatch.setattr("sussus.service.schedule.finalize_findings", failed)
    problems = run_schedule(path, identity=IDENTITY, notify=Desktop()).notice.problems
    said = f"{NOT_COMPARED}: file is not a database"
    assert (said in problems) is made
    assert ("findings could not be computed: file is not a database" in problems) is not made


def test_the_notice_says_that_an_older_sussus_read_the_data(tmp_path: Path) -> None:
    prompt = answers(ENGAGEMENT_ID, "schedule")
    setup = setup_for(tmp_path, write_engagement(tmp_path), "1")
    path, _ = add_schedule(setup, "nightly", identity=IDENTITY, prompt=prompt)
    with VulnDb(tmp_path / "vulndb.sqlite") as db, db.transaction():
        db.set_sync_state("nvd", cursor={}, records=1)
    done = run_schedule(path, identity=IDENTITY)
    (said,) = [p for p in done.notice.problems if "older version" in p]
    assert said == outdated_text(["nvd"]) and "sussus db sync" in said


def test_a_changed_engagement_file_refuses_the_run(
    tmp_path: Path, ports: tuple[socket.socket, int, int]
) -> None:
    _, port, _ = ports
    file = write_engagement(tmp_path)
    path, _ = add_schedule(
        setup_for(tmp_path, file, str(port)),
        "n",
        identity=IDENTITY,
        prompt=answers(ENGAGEMENT_ID, "schedule"),
    )
    file.write_text(file.read_text(encoding="utf-8") + "# a comment\n", encoding="utf-8")
    desktop = Desktop()
    result = run_schedule(path, identity=IDENTITY, notify=desktop)
    assert result.refused is not None and "engagement file changed" in result.refused
    assert result.notice.scan_id is None and result.written
    assert desktop.shown and "1 problem(s)" in desktop.shown[0][1]
    events = [r["event"] for r in audit_events(tmp_path)]
    assert events == ["schedule_confirmed", "schedule_refused"]  # no scan started


def test_an_expired_or_outside_hours_run_is_refused(tmp_path: Path) -> None:
    file = write_engagement(tmp_path)
    path, schedule = add_schedule(
        setup_for(tmp_path, file, "80"),
        "n",
        identity=IDENTITY,
        prompt=answers(ENGAGEMENT_ID, "schedule"),
    )
    late = run_schedule(
        path, identity=IDENTITY, now=lambda: schedule.expires + timedelta(minutes=1)
    )
    assert late.refused is not None and "expired" in late.refused
    reason = model.refusal(
        schedule,
        now=datetime.now(UTC) + timedelta(hours=12),
        engagement_sha256=schedule.engagement_sha256,
        profile_hash=schedule.profile_sha256,
        window_state="open",
        previous_run=None,
    )
    assert reason is not None and "outside the schedule's hours" in reason
    # A new version of Sussus can change a built-in profile. `add` refuses a name that exists.
    reason = model.refusal(
        schedule,
        now=datetime.now(UTC),
        engagement_sha256=schedule.engagement_sha256,
        profile_hash="another",
        window_state="open",
        previous_run=None,
    )
    assert reason is not None and "or with a new version of Sussus" in reason
    assert reason.endswith("confirm it again: sussus schedule remove, then sussus schedule add")
    # That a login reads more now says more than that the profile has another text.
    confirmed = schedule.confirmed.model_copy(update={"login_list": 1})
    before = schedule.model_copy(update={"confirmed": confirmed})
    reason = model.refusal(
        before,
        now=datetime.now(UTC),
        engagement_sha256=schedule.engagement_sha256,
        profile_hash="another",
        window_state="open",
        previous_run=None,
        login_level="inventory",
    )
    assert reason is not None and "or with a new version of Sussus" not in reason
    assert "login" in reason


def test_remove_is_audited(tmp_path: Path) -> None:
    file = write_engagement(tmp_path)
    path, _ = add_schedule(
        setup_for(tmp_path, file, "80"),
        "n",
        identity=IDENTITY,
        prompt=answers(ENGAGEMENT_ID, "schedule"),
    )
    remove_schedule(path, {"os_user": "tester"})
    assert not path.exists()
    assert [r["event"] for r in audit_events(tmp_path)] == [
        "schedule_confirmed",
        "schedule_removed",
    ]


def test_notice_headline_and_severity_floor() -> None:
    item = notice.Notice(datetime.now(UTC), ENGAGEMENT_ID, "n")
    item.new_findings = [
        {"severity": "high", "title": "t", "where": "10.0.0.1:443", "id": "1"},
        {"severity": "medium", "title": "u", "where": "10.0.0.2:22", "id": "2"},
    ]
    assert item.headline() == "2 new finding(s) (1 high, 1 medium)"
    assert notice.at_least(Severity.UNRATED, Severity.MEDIUM)
    assert not notice.at_least(Severity.LOW, Severity.MEDIUM)


def test_a_notice_names_the_host_of_a_new_certificate_finding() -> None:
    now = datetime.now(UTC)
    finding = Finding(
        id="f", host="10.0.0.1", hostname="b.lab.test", port=443,
        plugin_id="tls-cert-hostname-mismatch", title="t", severity=Severity.MEDIUM,
        severity_source="test", confidence=Confidence.CONFIRMED, evidence=Evidence(summary="s"),
        first_seen=now, last_seen=now,
    )  # fmt: skip
    record = ScanRecord("s", ENGAGEMENT_ID, "x", "o", "nmap", "completed", now.isoformat(), None)
    old = ScanSnapshot(record, {}, [], [], [])
    comparison = diff_scans(old, ScanSnapshot(record, {}, [], [finding], []))
    item = notice.Notice(now, ENGAGEMENT_ID, "nightly")
    names = {e.finding.id: e.detail for e in comparison.entries}
    notice.changes(item, [finding], [], [], {}, Severity.LOW, names=names)
    assert [f["where"] for f in item.new_findings] == ["10.0.0.1:443 (b.lab.test)"]


def test_a_damaged_list_of_notices(tmp_path: Path) -> None:
    """A full disk or a power cut left half a line: the next notice is not lost with it."""
    path = notice.notices_path(tmp_path, "E")
    item = notice.Notice(datetime.now(UTC), "E", "n", problems=["one \u2028 æ"])
    notice.append(path, item)
    whole = path.read_bytes()
    path.write_bytes(whole + whole[: whole.index("æ".encode()) + 1])
    notice.append(path, item)
    assert [row["problems"] for row in notice.read(path)] == [["one \u2028 æ"]] * 2
    with pytest.raises(OSError, match="directory"):
        notice.read(tmp_path)


def test_engagement_page_shows_schedules_and_notices_escaped(tmp_path: Path) -> None:
    from sussus.ui.app import UiApp, UiConfig
    from sussus.ui.http import UiRequest
    from sussus.ui.security import COOKIE, Gate

    data_dir = tmp_path / "engagements"
    file = write_engagement(tmp_path)
    (data_dir / ENGAGEMENT_ID).mkdir(parents=True)
    (data_dir / ENGAGEMENT_ID / "engagement.yaml").write_bytes(file.read_bytes())
    add_schedule(
        setup_for(tmp_path, data_dir / ENGAGEMENT_ID / "engagement.yaml", "80", data_dir=data_dir),
        "nightly",
        identity=IDENTITY,
        prompt=answers(ENGAGEMENT_ID, "schedule"),
    )
    item = notice.Notice(datetime.now(UTC), ENGAGEMENT_ID, "nightly", kind="changes")
    item.new_findings = [
        {"severity": "high", "title": "<script>x</script>", "where": "10.0.0.1:443", "id": "1"}
    ]
    path = notice.notices_path(data_dir, ENGAGEMENT_ID)
    notice.append(path, item)
    # One from before docs/new-cves.md, which knew nothing of ``worse`` and ``after_scan``.
    old = {k: v for k, v in item.record().items() if k not in ("worse_findings", "after_scan")}
    with path.open("a", encoding="utf-8") as out:
        out.write(json.dumps(old) + "\n")
    item.after_scan = [
        {
            "step": "serious",
            "name": "<b>Grafana",
            "places": ["10.0.0.1:3000"],
            "more_places": 2,
            "what": "CVE-2026-1001",
            "fix": "update",
            "doubts": ["probably done by now"],
            "seen": "2026-12-01",
        }
    ]
    notice.append(path, item)
    config = UiConfig(
        data_dir=data_dir,
        audit_dir=tmp_path / "audit",
        profiles_dir=tmp_path / "profiles",
        reports_dir=tmp_path / "reports",
        vulndb_path=tmp_path / "vulndb.sqlite",
        settings_path=tmp_path / "operator.json",
        engine="connect",
        os_user="tester",
    )
    ui = UiApp(config, Gate(port=8765))
    headers = {"host": "127.0.0.1:8765", "cookie": f"{COOKIE}={ui.gate.session}"}
    response = ui.handle(UiRequest("GET", f"/engagements/{ENGAGEMENT_ID}", headers))
    page = response.body.decode("utf-8")
    assert response.status == 200, page
    assert "Schedules" in page and "nightly" in page and "Notices" in page
    assert "1 new finding(s) (1 high)" in page
    assert "<script>x</script>" not in page and "&lt;script&gt;" in page
    assert "&lt;b&gt;Grafana" in page and "<b>Grafana" not in page
    assert "probably done by now" in page and "10.0.0.1:3000 (+2)" in page

    path.unlink()
    path.mkdir()  # it cannot be read: said, and not taken for "none"
    response = ui.handle(UiRequest("GET", f"/engagements/{ENGAGEMENT_ID}", headers))
    assert response.status == 500 and "notices.jsonl" in response.body.decode("utf-8")


# -- hosts with an SSH login ----------------------------------------------------------------


def _ssh_run(
    store: EngagementStore,
    status: str,
    findings: list[Finding],
    broken: str | None = None,
    complete: bool = True,
    revision: int = 6019,
    **matching: Any,
) -> ScanSnapshot:
    scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    store.update_scan_info(scan, schedule="nightly", vulndb=[])
    store.save_host(scan, Host(address=SSH_HOST, services=(Service(port=22, name="ssh"),)))
    store.save_findings(scan, findings)
    record: dict[str, object] = {
        "host": SSH_HOST,
        "status": status,
        "platform": "windows",
        "inventory_complete": complete and not broken,
        "windows": {"build": 20348}
        | (
            {}
            if broken
            else {
                "revision": revision,
                "installation_type": "Server",
                "edition": "ServerStandard",
                "packages": [],
            }
        ),
        "commands": [
            {"id": "win-build", "exit_status": 0},
            {"id": "win-ubr", "exit_status": None if broken else 0, "error": broken},
        ]
        + [{"id": i, "exit_status": 0} for i in _LATER if not broken],
        "matching": {"updates": {"checked": status == "ok" and not broken}} | matching,
    }
    store.save_ssh_host(scan, SSH_HOST, record)
    return ScanSnapshot.from_store(store, scan)


SSH_HOST = "192.0.2.10"
_LATER = ("win-type", "win-edition", "win-packages", "win-dotnet", "win-openssh", "win-restart")


def _ssh_finding(key: str, plugin_id: str, via: str, *cves: str) -> Finding:
    return Finding(
        id=key,
        host=SSH_HOST,
        port=None,
        plugin_id=plugin_id,
        via=via,
        title=key,
        severity=Severity.HIGH,
        severity_source="x",
        cve=cves,
        confidence=Confidence.PROBABLE,
        evidence=Evidence(summary="NTLM on port 445 reports Windows 10.0.20348 (Windows x)."),
        first_seen=local(1),
        last_seen=local(1),
    )


def _told(store: EngagementStore, new: ScanSnapshot) -> list[str]:
    """What the notice of ``new`` names, after the notices of the runs before it."""
    told: list[Finding] = []
    runs = [s.id for s in store.scans("E")]
    for before, scan_id in pairwise(runs[: runs.index(new.scan.id) + 1]):
        if HELD_BACK in store.scan_info(scan_id) and scan_id != new.scan.id:
            continue
        old, now = (ScanSnapshot.from_store(store, i) for i in (before, scan_id))
        told, held = _news(store, "E", "nightly", diff_scans(old, now), now)
        store.update_scan_info(scan_id, **{HELD_BACK: held})
    item = notice.Notice(local(3), "E", "nightly")
    notice.changes(item, told, new.hosts, new.hosts, {}, Severity.LOW)
    return [f["id"] for f in item.new_findings]


def _away(store: EngagementStore) -> ScanSnapshot:
    scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    store.update_scan_info(scan, schedule="nightly", vulndb=[])
    return ScanSnapshot.from_store(store, scan)


def test_a_failed_login_makes_nothing_look_new(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    missing = _ssh_finding("missing", "windows-update-missing", "ssh:win-build", "CVE-2026-1")
    fresh = _ssh_finding("fresh", "windows-dotnet-missing", "ssh:win-packages", "CVE-2026-3")
    guess = _ssh_finding("guess", "windows-kev", "windows-version", "CVE-2026-2")
    other = _ssh_finding("other", "windows-kev", "windows-version", "CVE-2026-4")
    _ssh_run(store, "ok", [missing], answered={"CVE-2026-2": "fixed"})
    second = _ssh_run(store, "auth_failed", [guess, other])
    # Only the login that failed brings the first guess back; the other one is news.
    assert _told(store, second) == ["other"]
    # The login works again: what the last run that logged in had seen is not new.
    third = _ssh_run(store, "ok", [missing, fresh], answered={"CVE-2026-2": "fixed"})
    assert _told(store, third) == ["fresh"]
    # Without an earlier login all of it is.
    alone = EngagementStore(tmp_path / "f.sqlite")
    _ssh_run(alone, "auth_failed", [])
    assert sorted(_told(alone, _ssh_run(alone, "ok", [missing, fresh]))) == [
        "fresh",
        "missing",
    ]
    store.close()
    alone.close()


def test_a_login_that_broke_off_makes_nothing_look_new(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    missing = _ssh_finding("missing", "windows-update-missing", "ssh:win-build", "CVE-2026-1")
    guess = _ssh_finding("guess", "windows-kev", "windows-version", "CVE-2026-2")
    first = _ssh_run(store, "ok", [missing], answered={"CVE-2026-2": "fixed"})
    second = _ssh_run(store, "ok", [guess], "connection_lost")
    assert _told(store, second) == []
    assert _login_problems(store, first) == {}
    assert _login_problems(store, second) == {SSH_HOST: "win-ubr: connection_lost"}
    # Two in a row: the last whole login counts.
    _ssh_run(store, "ok", [guess], "connection_lost")
    fourth = _ssh_run(store, "ok", [missing], answered={"CVE-2026-2": "fixed"})
    assert _told(store, fourth) == []
    # A login that did not read the package list left the CVEs open.
    unsure = {"checked": True, "undecided": [{"cve": "CVE-2026-1", "why": "kind_unknown"}]}
    _ssh_run(store, "ok", [], updates=unsure)
    assert _told(store, _ssh_run(store, "ok", [missing])) == []
    # The same on a release without hotpatches, where only .NET Framework needs the list.
    dotnet = _ssh_finding("dotnet", "windows-dotnet-missing", "ssh:win-packages", "CVE-2026-3")
    _ssh_run(store, "ok", [dotnet])
    _ssh_run(store, "ok", [], complete=False)
    assert _told(store, _ssh_run(store, "ok", [dotnet])) == []
    store.close()


def test_a_login_that_read_less_makes_nothing_look_new(tmp_path: Path) -> None:
    """The finding's id names the exploited flaws, and such a login leaves one open."""
    store = EngagementStore(tmp_path / "e.sqlite")

    def run(findings: list[Finding], exploited: int, *, complete: bool = True) -> ScanSnapshot:
        named = {cve for f in findings for cve in f.cve}
        unknown = [] if complete else [c for c in ("CVE-2026-1", "CVE-2026-2") if c not in named]
        left = [{"cve": cve, "why": "kind_unknown"} for cve in unknown]
        updates = {"checked": True, "exploited": exploited, "undecided": left}
        return _ssh_run(store, "ok", findings, complete=complete, updates=updates)

    def missing(*cves: str) -> Finding:
        return _ssh_finding("+".join(cves), "windows-update-missing", "ssh:win-build", *cves)

    whole = missing("CVE-2026-1", "CVE-2026-2")
    run([whole], 2)
    second = run([missing("CVE-2026-2")], 1, complete=False)
    assert _told(store, second) == []
    _ssh_run(store, "auth_failed", [])
    fourth = run([missing("CVE-2026-1")], 1, complete=False)
    assert _told(store, fourth) == []
    fifth = run([whole], 2)
    assert _told(store, fifth) == []
    # A third flaw is exploited now.
    sixth = run([missing("CVE-2026-2", "CVE-2026-3")], 2, complete=False)
    assert _told(store, sixth) == ["CVE-2026-2+CVE-2026-3"]
    store.close()


def test_a_finding_that_came_back_is_told_when_the_logins_could_see_it(tmp_path: Path) -> None:
    """A late command broke off each time: the updates were judged all the same."""
    store = EngagementStore(tmp_path / "e.sqlite")
    missing = _ssh_finding("missing", "windows-update-missing", "ssh:win-build", "CVE-2026-1")
    updates = {"checked": True, "undecided": []}
    _ssh_run(store, "ok", [missing], complete=False, updates=updates)
    _ssh_run(store, "ok", [], complete=False, updates=updates)
    third = _ssh_run(store, "ok", [missing], complete=False, updates=updates)
    assert _told(store, third) == ["missing"]
    # Server 2016: without the version of .NET Framework they were not all judged.
    unread = {"checked": False, "reason": "not_read"}
    in_windows = {"checked": False, "reason": "in_windows", "missing_in_windows": ["CVE-2026-1"]}
    for release, told in (("windows:server-2016", []), ("windows:server-2019", ["missing"])):
        _ssh_run(store, "ok", [missing], updates=updates)
        _ssh_run(store, "ok", [], updates=updates, dotnet=unread, release=release)
        also = unread if told else in_windows
        back = _ssh_run(store, "ok", [missing], updates=updates, dotnet=also)
        assert _told(store, back) == told
    store.close()


def test_an_update_that_was_rolled_back_is_told_after_an_incomplete_login(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    missing = _ssh_finding("missing", "windows-update-missing", "ssh:win-build", "CVE-2026-1")
    unsure = {"checked": True, "undecided": [{"cve": "CVE-2026-1", "why": "kind_unknown"}]}
    for between, told in ((6019, ["missing"]), (5499, [])):
        _ssh_run(store, "ok", [missing], revision=5499)
        # The list of packages was not read; the build was.
        _ssh_run(store, "ok", [], complete=False, revision=between, updates=unsure)
        assert _told(store, _ssh_run(store, "ok", [missing], revision=5499)) == told
    # .NET Framework: another update than either of the two that could be the one running.
    dotnet = _ssh_finding("dotnet", "windows-dotnet-missing", "ssh:win-packages", "CVE-2026-3")
    has: dict[str, Any] = {
        "checked": True,
        "revision": 4700,
        "older_revision": None,
        "undecided": [],
    }
    waits = [{"cve": "CVE-2026-3", "why": "restart"}]
    for older, left, told in ((4700, waits, []), (None, [], ["dotnet"])):
        _ssh_run(store, "ok", [dotnet], dotnet=has)
        newer = {"revision": 4813, "older_revision": older, "undecided": left}
        _ssh_run(store, "ok", [], dotnet=has | newer)
        assert _told(store, _ssh_run(store, "ok", [dotnet], dotnet=has)) == told
    store.close()


def test_poorer_data_for_one_night_makes_nothing_look_new(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    missing = _ssh_finding("missing", "windows-update-missing", "ssh:win-build", "CVE-2026-1")
    updates = {"checked": True, "undecided": [], "source_month": "2026-12", "exploited": 1}
    _ssh_run(store, "ok", [missing], updates=updates)
    # Microsoft's data was a month older: the finding was not there, and had not gone.
    older = updates | {"source_month": "2026-11"}
    second = _ssh_run(store, "ok", [], updates=older)
    third = _ssh_run(store, "ok", [missing], updates=updates)
    assert _told(store, second) == _told(store, third) == []
    # Without CISA's catalogue the finding has another id, because it names no exploited CVE.
    unnamed = _ssh_finding("unnamed", "windows-update-missing", "ssh:win-build", "CVE-2026-1")
    fourth = _ssh_run(store, "ok", [unnamed], updates=updates | {"exploited": None})
    assert [e.change.value for e in diff_scans(third, fourth).entries] == ["unchanged"]
    fifth = _ssh_run(store, "ok", [missing], updates=updates)
    assert _told(store, fourth) == _told(store, fifth) == []
    # A host further behind has the finding with older data too, with fewer flaws.
    fewer = _ssh_finding("fewer", "windows-update-missing", "ssh:win-build", "CVE-2026-0")
    sixth = _ssh_run(store, "ok", [fewer], updates=older | {"exploited": 0})
    assert [e.change.value for e in diff_scans(fifth, sixth).entries] == ["unchanged"]
    again = _ssh_run(store, "ok", [missing], updates=updates)
    assert _told(store, sixth) == _told(store, again) == []
    # A flaw that CISA added in the meantime is news.
    _ssh_run(store, "ok", [unnamed], updates=updates | {"exploited": None})
    more = _ssh_finding("more", "windows-update-missing", "ssh:win-build", "CVE-2026-2")
    seventh = _ssh_run(store, "ok", [more], updates=updates)
    assert _told(store, seventh) == ["more"]
    store.close()


def test_dotnet_is_the_same_when_windows_was_updated_on_a_poorer_night(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    named = _ssh_finding("named", "windows-dotnet-missing", "ssh:win-packages", "CVE-2026-1")
    plain = named.model_copy(update={"id": "plain"})
    dotnet = {"checked": True, "undecided": [], "version": "4.8", "revision": 4700, "exploited": 1}
    _ssh_run(store, "ok", [named], dotnet=dotnet, revision=5870)
    for revision, told in ((4700, []), (4614, ["plain"])):
        # No catalogue from CISA that night.
        poorer = dotnet | {"exploited": None, "revision": revision}
        updated = _ssh_run(store, "ok", [plain], dotnet=poorer, revision=6019)
        assert _told(store, updated) == told
        named_again = _ssh_run(store, "ok", [named], dotnet=dotnet, revision=6019)
        assert _told(store, named_again) == (["named"] if told else [])
    store.close()


def test_a_login_that_missed_the_extended_updates_makes_no_news(tmp_path: Path) -> None:
    """The finding is there only because the login broke off before it saw them (esu None)."""
    ended = _ssh_finding("ended", "windows-eol", "ssh:win-build")
    for between in (0, 1):
        store = EngagementStore(tmp_path / f"{between}.sqlite")
        first = _ssh_run(store, "ok", [], eol_checked=True, esu=True)
        for _ in range(between):
            assert _told(store, _ssh_run(store, "auth_failed", [])) == []
        for _ in range(2):
            broken = _ssh_run(store, "ok", [ended], "timeout", eol_checked=True)
            assert _told(store, broken) == []
        assert [e.reason for e in diff_scans(first, broken).entries] == ["answered_before"]
        # Whole again: the host still gets them, or it does not.
        assert _told(store, _ssh_run(store, "ok", [], eol_checked=True, esu=True)) == []
        assert _told(store, _ssh_run(store, "ok", [ended], "timeout", eol_checked=True)) == []
        for told in (["ended"], []):  # once
            last = _ssh_run(store, "ok", [ended], eol_checked=True, esu=False)
            assert _told(store, last) == told
        store.close()


def _seen_from_the_network(key: str) -> Finding:
    return _ssh_finding(key, "windows-eol", "windows-version")


@pytest.mark.parametrize("nights", [1, 3])
@pytest.mark.parametrize("read", ["nothing", "part", "away"])
def test_an_end_of_support_is_told_when_the_login_works_again(
    tmp_path: Path, nights: int, read: str
) -> None:
    """Support ends on a night when the login fails. The network's finding is not told, since
    the last login said otherwise, and the login's own finding is told once it can judge."""
    store = EngagementStore(tmp_path / "e.sqlite")
    network = _seen_from_the_network("network")
    ended = _ssh_finding("ended", "windows-eol", "ssh:win-build").model_copy(
        update={"evidence": Evidence(summary="The host's registry says build 20348.6019 (x).")}
    )
    assert same_windows(ended, network)
    _ssh_run(store, "ok", [], eol_checked=True)
    for _ in range(nights):
        if read == "nothing":
            now = _ssh_run(store, "auth_failed", [network])
        elif read == "part":
            now = _ssh_run(store, "ok", [network], "timeout", eol_checked=False)
        else:
            now = _away(store)
        assert _told(store, now) == []
    for told in (["ended"], []):
        assert _told(store, _ssh_run(store, "ok", [ended], eol_checked=True)) == told
    # Another poor night, and the finding is known.
    assert _told(store, _ssh_run(store, "auth_failed", [network])) == []
    assert _told(store, _ssh_run(store, "ok", [ended], eol_checked=True)) == []
    store.close()


def test_a_guess_that_a_login_leaves_open_is_told_after_a_failed_login(tmp_path: Path) -> None:
    """The host's update was taken back: the login that worked had answered the guess, and
    the next one that works cannot."""
    store = EngagementStore(tmp_path / "e.sqlite")
    guess = _ssh_finding("guess", "windows-kev", "windows-version", "CVE-2026-2")
    _ssh_run(store, "ok", [], answered={"CVE-2026-2": "fixed"})
    assert _told(store, _ssh_run(store, "auth_failed", [guess])) == []
    updates = {"checked": True, "undecided": [{"cve": "CVE-2026-2", "why": "separate"}]}
    for told in (["guess"], []):
        assert _told(store, _ssh_run(store, "ok", [guess], updates=updates)) == told
    store.close()


NAME = "win.lab.example"


def _named_run(
    store: EngagementStore,
    leads_to: str | None,
    *findings: Finding,
    listed: bool = True,
    judged: bool = True,
) -> ScanSnapshot:
    """A scan of a network with two hosts, and of a login listed by name alone. DNS gives no
    answer (None), an address out of scope ("") or one that may be down. ``judged``: the login
    was compared with Microsoft's data."""
    scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    store.update_scan_info(scan, schedule="nightly", vulndb=[])
    if listed:
        names = {} if leads_to is None else {NAME: [leads_to] if leads_to else []}
        plan = {"targets": [{"hosts": [NAME.upper()]}]}
        store.update_scan_info(scan, ssh={"plan": plan}, resolved_names=names)
    hosts = (SSH_HOST, "192.0.2.20")
    for address in hosts:
        store.save_host(scan, Host(address=address, services=(Service(port=445, name="smb"),)))
    store.save_findings(scan, list(findings))
    if listed and leads_to in hosts:
        updates = {"checked": judged, "source_month": "2026-12"}
        answered = {"CVE-2026-2": "fixed"} if judged else {}
        matching = {"updates": updates, "answered": answered, "eol_checked": judged}
        record: dict[str, object] = {
            "host": leads_to,
            "status": "ok",
            "platform": "windows",
            "inventory_complete": True,
            "matching": matching,
        }
        store.save_ssh_host(scan, leads_to, record | {"windows": {"build": 20348}})
    return ScanSnapshot.from_store(store, scan)


@pytest.mark.parametrize("found", ["guess", "ended"])
def test_a_host_that_no_login_is_due_at_any_more_holds_nothing_back(
    tmp_path: Path, found: str
) -> None:
    """The name leads to another address (a host that is up, one that is down, one out of scope),
    or the engagement no longer lists it. What the network says of the old address is news: no
    later login there would tell it."""
    guess = _ssh_finding("guess", "windows-kev", "windows-version", "CVE-2026-2")
    seen = guess if found == "guess" else _seen_from_the_network("ended")
    for i, (moved, to) in enumerate(
        ((True, "192.0.2.20"), (True, "192.0.2.30"), (True, ""), (False, None))
    ):
        store = EngagementStore(tmp_path / f"{i}.sqlite")
        _named_run(store, SSH_HOST)
        # DNS is silent for two nights, then the login works without Microsoft's data: a later
        # one may tell.
        for leads_to in (None, None, SSH_HOST):
            assert _told(store, _named_run(store, leads_to, seen, judged=False)) == []
        for told in ([found], [], []):
            now = _named_run(store, to, seen, listed=moved)
            assert _login_problems(store, now).get(SSH_HOST) is None
            assert _told(store, now) == told
        store.close()


def _openssh(*exploited: str, cves: tuple[str, ...] = ("CVE-2026-9",)) -> Finding:
    """What matching/windows_openssh.py writes: the exploited flaws first, and named in the id."""
    text = f"Flaws, {len(exploited)} of them exploited in the wild (CISA KEV): x."
    return _ssh_finding(f"ssh {'+'.join(exploited)}", "windows-openssh-outdated", "").model_copy(
        update={
            "port": 22,
            "title": "OpenSSH server for Windows without updates (version 8.1)",
            "cve": (*exploited, *cves),
            "kev": bool(exploited),
            "description": text if exploited else "Flaws.",
        }
    )


def test_a_newly_exploited_flaw_of_the_openssh_server_is_told_once(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")

    def told(status: str, *findings: Finding) -> list[str]:
        scan = _ssh_run(store, status, list(findings))
        store.save_check_runs(
            scan.scan.id,
            [CheckRun(host=SSH_HOST, port=22, plugin_id="windows-openssh-outdated", status="ran")],
        )
        return _told(store, scan)

    told("ok", _openssh())
    # CISA adds a flaw on a night when the login fails: the release is not known, so the
    # finding names no flaw at all.
    assert told("auth_failed", _openssh(cves=())) == []
    assert told("ok", _openssh("CVE-2026-1")) == ["ssh CVE-2026-1"]
    # A night without the login, or without CISA's catalogue.
    assert told("auth_failed", _openssh(cves=())) == told("ok", _openssh("CVE-2026-1")) == []
    assert told("ok", _openssh()) == told("ok", _openssh("CVE-2026-1")) == []
    # A night when the host was away: nobody looked.
    assert _told(store, _away(store)) == told("ok", _openssh("CVE-2026-1")) == []
    # One more flaw is exploited.
    assert told("ok", _openssh("CVE-2026-1", "CVE-2026-3")) == ["ssh CVE-2026-1+CVE-2026-3"]
    # The server was updated, and an old one is back.
    assert told("ok") == []
    assert told("ok", _openssh("CVE-2026-1")) == ["ssh CVE-2026-1"]
    store.close()


def test_a_linux_login_that_broke_off_makes_nothing_look_new(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    tar, bash = (
        _ssh_finding(n, "ssh-package-update", "ssh:dpkg", f"CVE-2026-{i}").model_copy(
            update={"title": f"Security updates missing: {n} (1.0)"}
        )
        for i, n in enumerate(("tar", "bash"), 1)
    )
    paths = _ssh_finding("paths", "world-writable-system-path", "ssh:world-writable")

    def run(findings: list[Finding], broken: str = "") -> ScanSnapshot:
        scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
        store.update_scan_info(scan, schedule="nightly", vulndb=[])
        store.save_host(scan, Host(address=SSH_HOST, services=(Service(port=22, name="ssh"),)))
        store.save_findings(scan, findings)
        ids = ("os-release", "dpkg", "world-writable")
        record = {
            "host": SSH_HOST,
            "status": "ok",
            "platform": "posix",
            "package_format": "dpkg",
            "inventory_complete": broken != "dpkg",
            "commands": [
                {"id": i, "exit_status": None if i == broken else 0, "error": "timeout"}
                if i == broken
                else {"id": i, "exit_status": 0}
                for i in ids
            ],
            "config": {"world_writable": {"checked": broken != "world-writable", "reason": "x"}},
            "matching": {"release": "debian:12", "data": True},
        }
        store.save_ssh_host(scan, SSH_HOST, record)
        return ScanSnapshot.from_store(store, scan)

    everything = [tar, paths]
    run(everything)
    for broken, left in (("dpkg", [paths]), ("world-writable", [tar])):
        run(left, broken)
        assert _told(store, run(everything)) == []
        # What is really new the night after is told, and only that.
        run(left, broken)
        assert _told(store, run([*everything, bash])) == ["bash"]
        run(everything)  # bash is updated
    # Each was really gone for a night, which the login of that night could see.
    for f in everything:
        run([g for g in everything if g is not f])
        assert _told(store, run(everything)) == [f.id]
    store.close()


def test_the_login_findings_of_a_host_that_was_away_are_not_new(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    missing = _ssh_finding("missing", "windows-update-missing", "ssh:win-build", "CVE-2026-1")
    guess = _ssh_finding("guess", "windows-kev", "windows-version", "CVE-2026-2")
    _ssh_run(store, "ok", [missing, guess])
    _away(store)
    back = _ssh_run(store, "ok", [missing, guess])
    assert _told(store, back) == ["guess"]
    store.close()


def test_a_windows_command_without_an_answer_is_a_problem(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = _ssh_run(store, "ok", [])
    record = scan.ssh_hosts[SSH_HOST]
    record["windows"]["packages"] = None  # the command ended with exit status 1
    assert _login_problems(store, scan) == {SSH_HOST: "no answer from win-packages"}
    record["windows"] = None
    assert _login_problems(store, scan)[SSH_HOST].startswith("no answer from win-build")
    # Server 2016 always has a .NET Framework, and Windows' own updates fix it there.
    unread = {"checked": False, "reason": "not_read"}
    scan = _ssh_run(store, "ok", [], dotnet=unread, release="windows:server-2016")
    assert _login_problems(store, scan) == {SSH_HOST: "no answer from win-dotnet"}
    store.close()


def test_the_notice_names_the_hosts_of_the_reports_coverage_gaps(tmp_path: Path) -> None:
    """No record, a listed name that no host has, and a Linux login that did not read all."""
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    whole, partly, cut, gone = "192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"
    listed = [whole, partly, cut, gone, "db.lab.invalid"]
    plan = {"targets": [{"hosts": listed}]}
    store.update_scan_info(
        scan, ssh={"plan": plan}, resolved_names={"db.lab.invalid": []}, checks_enabled=True
    )
    store.add_tasks(scan, [(a, "ssh", "") for a in (whole, partly, cut, gone)])
    store.add_tasks(scan, [(a, "checks", "") for a in (whole, partly, cut)])
    services = (Service(port=22, name="ssh"),)
    for address in (whole, partly, cut):
        store.save_host(scan, Host(address=address, services=services))
        store.mark_task(scan, address, "checks", "", "done")
    store.save_host(scan, Host(address=gone, services=(), complete=False))
    dpkg = {"id": "dpkg", "exit_status": 0}
    broken_off: list[tuple[str, dict[str, Any]]] = [
        (whole, {}),
        (partly, {"inventory_complete": False}),
        (cut, {"commands": [dpkg | {"exit_status": None, "error": "timeout"}]}),
    ]
    for address, more in broken_off:
        record = {"host": address, "status": "ok", "platform": "posix", "commands": [dpkg]}
        store.save_ssh_host(scan, address, record | {"inventory_complete": True} | more)
    new = ScanSnapshot.from_store(store, scan)
    assert _login_problems(store, new) == {
        partly: "package list not read to its end",
        cut: "dpkg: timeout",
        gone: "no result",
        "db.lab.invalid": "not among the scanned hosts",
    }
    # The same hosts as the report's, so that a quiet night means that it names none. Only what
    # has nothing to do with the night is left out: packages that were compared with nothing.
    gaps = scan_ssh_gaps(store.ssh_hosts(scan), store.tasks(scan), new.hosts, new.info)
    assert {g.host: g.key for g in gaps}[whole] == "ssh_not_matched"
    assert {g.host for g in gaps} - {whole} == set(_login_problems(store, new))
    assert _not_to_the_end(store, new) == [gone]
    # Checks that a host stopped answering in, though its port scan was whole.
    store.mark_task(scan, cut, "checks", "", "skipped", "host stopped answering")
    # A web application of a scanned host, and one whose name led nowhere.
    lost = "http://app.lab.invalid:80"
    for name, url in ((whole, f"http://{whole}:80"), ("app.lab.invalid", lost)):
        store.add_tasks(scan, [(name, "web", url)])
        store.mark_task(scan, name, "web", url, "failed", "TimeoutError: x")
    assert _not_to_the_end(store, new) == [gone, cut, whole, lost]
    # Turned off: the operator's choice.
    store.update_scan_info(scan, checks_enabled=False)
    alone = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    store.update_scan_info(alone, checks_enabled=False)
    store.save_host(alone, Host(address=whole, services=services))
    assert _not_to_the_end(store, ScanSnapshot.from_store(store, alone)) == []
    store.close()


def test_a_failed_login_is_a_problem_worth_a_notice() -> None:
    item = notice.Notice(local(3), "E", "nightly")
    notice.housekeeping(
        item,
        now=local(3),
        expires=local(3) + timedelta(days=80),
        stale=[],
        incomplete=[],
        status="completed",
        no_login={"192.0.2.11": "host_key_mismatch", SSH_HOST: "auth_failed"},
    )
    assert item.problems == [
        "no complete SSH login on 2 host(s): 192.0.2.10 (auth failed), 192.0.2.11 (host key"
        " mismatch)"
    ]
    assert item.kind == "problem" and item.worth_telling


# -- sites by name --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("first", "asked", "told"),
    [
        ((), ("", "www.test"), "192.0.2.10:443 (www.test)"),
        # The site at the name got the same weakness.
        (("",), ("", "www.test"), "192.0.2.10:443 (www.test)"),
        (("",), ("",), None),  # nobody had asked by the name: nothing says that it is new
    ],
)
def test_a_weakness_at_a_name_is_told_once(
    tmp_path: Path, first: tuple[str, ...], asked: tuple[str, ...], told: str | None
) -> None:
    with contextlib.closing(EngagementStore(tmp_path / "s.sqlite")) as store:

        def night(sites: tuple[str, ...], names: tuple[str, ...]) -> list[str]:
            scan = store.create_scan(
                engagement_id="E", engagement_sha256="x", operator="o", engine="c"
            )
            store.update_scan_info(scan, schedule="nightly", vulndb=[])
            store.save_host(
                scan, Host(address=SSH_HOST, services=(Service(port=443, name="https"),))
            )
            one = _ssh_finding("git", "http-exposed-git", "")
            if sites:
                store.save_findings(scan, [one.model_copy(update={"port": 443, "sites": sites})])
            store.save_check_runs(
                scan,
                [
                    CheckRun(
                        host=SSH_HOST, port=443, plugin_id=one.plugin_id, status="ran", site=name
                    )
                    for name in names
                ],
            )
            runs = [s.id for s in store.scans("E")]
            if len(runs) == 1:
                return []
            old, new = (ScanSnapshot.from_store(store, i) for i in runs[-2:])
            comparison = diff_scans(old, new)
            news, held = _news(store, "E", "nightly", comparison, new)
            store.update_scan_info(scan, **{HELD_BACK: held})
            item = notice.Notice(local(3), "E", "nightly")
            places = {e.finding.id: e.detail for e in comparison.entries}
            notice.changes(item, news, [], [], {}, Severity.LOW, names=places)
            return [f["where"] for f in item.new_findings]

        now = ("www.test",) if not first else ("", "www.test")
        assert night(first, asked) == []
        assert night(now, ("", "www.test")) == ([] if told is None else [told])
        assert night(now, ("", "www.test")) == []
