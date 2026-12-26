"""Scheduled scans (docs/scheduled-scans.md): the schedule file and its checks, the two
typed confirmations, unattended runs against servers on 127.0.0.1 only, and the
notice they leave."""

from __future__ import annotations

import json
import socket
import stat
import sys
from collections.abc import Iterator
from datetime import UTC, datetime, time, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from sussus.audit.log import verify_audit_log
from sussus.discovery.models import Host, Service
from sussus.findings.models import Confidence, Evidence, Finding, Severity
from sussus.report.diff import ScanSnapshot, diff_scans
from sussus.schedule import model, notice
from sussus.schedule.model import Every, Hours, ScheduleError
from sussus.service.schedule import (
    ScheduleSetup,
    _login_problems,
    _seen_at_last_login,
    add_schedule,
    remove_schedule,
    run_schedule,
)
from sussus.store.db import EngagementStore
from tests.helpers import engagement_dict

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
    notice.append(notice.notices_path(data_dir, ENGAGEMENT_ID), item)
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
    assert "Schedules" in page and "nightly" in page and "Notices from scheduled runs" in page
    assert "1 new finding(s) (1 high)" in page
    assert "<script>x</script>" not in page and "&lt;script&gt;" in page


# -- hosts with an SSH login ----------------------------------------------------------------


def _ssh_run(
    store: EngagementStore,
    status: str,
    findings: list[Finding],
    broken: str | None = None,
    complete: bool = True,
    **matching: Any,
) -> ScanSnapshot:
    scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    store.update_scan_info(scan, schedule="nightly")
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
                "revision": 6019,
                "installation_type": "Server",
                "edition": "ServerStandard",
                "packages": [],
            }
        ),
        "commands": [{"id": "win-ubr", "error": broken}],
        "matching": {"updates": {"checked": status == "ok" and not broken}} | matching,
    }
    store.save_ssh_host(scan, SSH_HOST, record)
    return ScanSnapshot.from_store(store, scan)


SSH_HOST = "192.0.2.10"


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


def _told(store: EngagementStore, old: ScanSnapshot, new: ScanSnapshot) -> list[str]:
    item = notice.Notice(local(3), "E", "nightly")
    known = _seen_at_last_login(store, "E", "nightly", old, new)
    notice.changes(item, diff_scans(old, new), old.hosts, new.hosts, {}, Severity.LOW, known)
    return [f["id"] for f in item.new_findings]


def test_a_failed_login_makes_nothing_look_new(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    missing = _ssh_finding("missing", "windows-update-missing", "ssh:win-build", "CVE-2026-1")
    fresh = _ssh_finding("fresh", "windows-dotnet-missing", "ssh:win-packages", "CVE-2026-3")
    guess = _ssh_finding("guess", "windows-kev", "windows-version", "CVE-2026-2")
    other = _ssh_finding("other", "windows-kev", "windows-version", "CVE-2026-4")
    first = _ssh_run(store, "ok", [missing], answered={"CVE-2026-2": "fixed"})
    second = _ssh_run(store, "auth_failed", [guess, other])
    # Only the login that failed brings the first guess back; the other one is news.
    assert _told(store, first, second) == ["other"]
    # The login works again: what the last run that logged in had seen is not new.
    third = _ssh_run(store, "ok", [missing, fresh], answered={"CVE-2026-2": "fixed"})
    assert _told(store, second, third) == ["fresh"]
    # Without an earlier login all of it is.
    alone = EngagementStore(tmp_path / "f.sqlite")
    before = _ssh_run(alone, "auth_failed", [])
    assert sorted(_told(alone, before, _ssh_run(alone, "ok", [missing, fresh]))) == [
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
    assert _told(store, first, second) == []
    assert _login_problems(first) == {}
    assert _login_problems(second) == {SSH_HOST: "win-ubr: connection_lost"}
    # Two in a row: the last whole login counts.
    third = _ssh_run(store, "ok", [guess], "connection_lost")
    fourth = _ssh_run(store, "ok", [missing], answered={"CVE-2026-2": "fixed"})
    assert _told(store, third, fourth) == []
    # A login that did not read the package list left the CVEs open.
    unsure = {"checked": True, "undecided": [{"cve": "CVE-2026-1", "why": "kind_unknown"}]}
    fifth = _ssh_run(store, "ok", [], updates=unsure)
    assert _told(store, fifth, _ssh_run(store, "ok", [missing])) == []
    # The same on a release without hotpatches, where only .NET Framework needs the list.
    dotnet = _ssh_finding("dotnet", "windows-dotnet-missing", "ssh:win-packages", "CVE-2026-3")
    _ssh_run(store, "ok", [dotnet])
    seventh = _ssh_run(store, "ok", [], complete=False)
    assert _told(store, seventh, _ssh_run(store, "ok", [dotnet])) == []
    store.close()


def test_a_login_that_read_less_makes_nothing_look_new(tmp_path: Path) -> None:
    """The finding's id names the exploited flaws, and such a login leaves one open."""
    store = EngagementStore(tmp_path / "e.sqlite")

    def run(findings: list[Finding], exploited: int, *, complete: bool = True) -> ScanSnapshot:
        left = [] if complete else [{"cve": "CVE-2026-9", "why": "kind_unknown"}]
        updates = {"checked": True, "exploited": exploited, "undecided": left}
        return _ssh_run(store, "ok", findings, complete=complete, updates=updates)

    def missing(*cves: str) -> Finding:
        return _ssh_finding("+".join(cves), "windows-update-missing", "ssh:win-build", *cves)

    whole = missing("CVE-2026-1", "CVE-2026-2")
    first = run([whole], 2)
    second = run([missing("CVE-2026-2")], 1, complete=False)
    assert _told(store, first, second) == []
    third = _ssh_run(store, "auth_failed", [])
    fourth = run([missing("CVE-2026-1")], 1, complete=False)
    assert _told(store, third, fourth) == []
    fifth = run([whole], 2)
    assert _told(store, fourth, fifth) == []
    # A third flaw is exploited now.
    sixth = run([missing("CVE-2026-2", "CVE-2026-3")], 2, complete=False)
    assert _told(store, fifth, sixth) == ["CVE-2026-2+CVE-2026-3"]
    store.close()


def test_a_finding_that_came_back_is_told_when_the_logins_could_see_it(tmp_path: Path) -> None:
    """A late command broke off each time: the updates were judged all the same."""
    store = EngagementStore(tmp_path / "e.sqlite")
    missing = _ssh_finding("missing", "windows-update-missing", "ssh:win-build", "CVE-2026-1")
    updates = {"checked": True, "undecided": []}
    _ssh_run(store, "ok", [missing], complete=False, updates=updates)
    second = _ssh_run(store, "ok", [], complete=False, updates=updates)
    third = _ssh_run(store, "ok", [missing], complete=False, updates=updates)
    assert _told(store, second, third) == ["missing"]
    # Server 2016: without the version of .NET Framework they were not all judged.
    unread = {"checked": False, "reason": "not_read"}
    for release, told in (("windows:server-2016", []), ("windows:server-2019", ["missing"])):
        _ssh_run(store, "ok", [missing], updates=updates)
        gone = _ssh_run(store, "ok", [], updates=updates, dotnet=unread, release=release)
        assert _told(store, gone, _ssh_run(store, "ok", [missing], updates=updates)) == told
    store.close()


def test_the_login_findings_of_a_host_that_was_away_are_not_new(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    missing = _ssh_finding("missing", "windows-update-missing", "ssh:win-build", "CVE-2026-1")
    guess = _ssh_finding("guess", "windows-kev", "windows-version", "CVE-2026-2")
    _ssh_run(store, "ok", [missing, guess])
    away = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
    store.update_scan_info(away, schedule="nightly")
    back = _ssh_run(store, "ok", [missing, guess])
    assert _told(store, ScanSnapshot.from_store(store, away), back) == ["guess"]
    store.close()


def test_a_windows_command_without_an_answer_is_a_problem(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = _ssh_run(store, "ok", [])
    record = scan.ssh_hosts[SSH_HOST]
    record["windows"]["packages"] = None  # the command ended with exit status 1
    assert _login_problems(scan) == {SSH_HOST: "no answer from win-packages"}
    record["windows"] = None
    assert _login_problems(scan)[SSH_HOST].startswith("no answer from win-build")
    # Server 2016 always has a .NET Framework, and Windows' own updates fix it there.
    unread = {"checked": False, "reason": "not_read"}
    scan = _ssh_run(store, "ok", [], dotnet=unread, release="windows:server-2016")
    assert _login_problems(scan) == {SSH_HOST: "no answer from win-dotnet"}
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
