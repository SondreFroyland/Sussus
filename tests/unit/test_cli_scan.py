"""Live `sussus scan` through the real CLI, against a server on 127.0.0.1 only."""

from __future__ import annotations

import base64
import contextlib
import http.server
import json
import os
import stat
import sys
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
import yaml
from typer.testing import CliRunner

from sussus.audit.log import verify_audit_log
from sussus.cli.main import EXIT_INCOMPLETE, app
from sussus.discovery.models import Host
from sussus.discovery.ports import PORT_NAMES
from sussus.engagement.web import WebLevel
from sussus.report.exports import report_to_dict
from sussus.report.html import render_html
from sussus.report.model import WebReduced, build_report
from sussus.service import scan as scan_service
from sussus.service.scan import ScanSession
from sussus.store.db import EngagementStore
from sussus.vulndb.db import VulnDb
from tests.helpers import LOOPBACK_LIMITS, SERVER_POLL_S, engagement_dict, program_spec

runner = CliRunner()
ENGAGEMENT_ID = "LAB-2026-001"


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "LabHTTP/1.0"
    seen: list[str] = []  # noqa: RUF012 (shared on purpose: one server per test)
    connections = 0  # every accepted TCP connection, request or not

    def setup(self) -> None:
        _Handler.connections += 1
        super().setup()

    def do_HEAD(self) -> None:
        _Handler.seen.append(self.headers.get("User-Agent", ""))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_: object) -> None:
        pass


@pytest.fixture
def http_port() -> Iterator[int]:
    _Handler.seen = []
    _Handler.connections = 0
    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, args=(SERVER_POLL_S,), daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def engagement(tmp_path: Path, *, window_open: bool = True, default_limits: bool = False) -> Path:
    data = engagement_dict(["127.0.0.1"])
    if not default_limits:
        data["limits"] = dict(LOOPBACK_LIMITS)
    now = datetime.now(UTC)
    start = now - timedelta(hours=1) if window_open else now + timedelta(hours=1)
    data["engagement"]["window"] = {
        "start": start.isoformat(),
        "end": (start + timedelta(hours=2)).isoformat(),
    }
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def scan_args(tmp_path: Path, file: Path, *extra: str) -> list[str]:
    return [
        "scan",
        str(file),
        "--engine",
        "connect",
        "--audit-dir",
        str(tmp_path / "audit"),
        "--data-dir",
        str(tmp_path / "data"),
        *extra,
    ]


def _assert_nothing_happened(tmp_path: Path) -> None:
    """A refused scan connects to nothing and leaves no audit or scan data."""
    assert _Handler.connections == 0
    assert not (tmp_path / "audit").exists()
    assert not (tmp_path / "data").exists()


def test_refuses_without_confirmation(tmp_path: Path, http_port: int) -> None:
    result = runner.invoke(
        app, scan_args(tmp_path, engagement(tmp_path), "--ports", str(http_port))
    )
    assert result.exit_code == 2
    assert "authorisation must be confirmed" in result.output
    _assert_nothing_happened(tmp_path)


def test_refuses_wrong_confirmation(tmp_path: Path, http_port: int) -> None:
    args = scan_args(
        tmp_path, engagement(tmp_path), "--ports", str(http_port), "--confirm-authorization", "yes"
    )
    result = runner.invoke(app, args)
    assert result.exit_code == 2
    assert "does not match" in result.output
    _assert_nothing_happened(tmp_path)


def test_refuses_outside_the_time_window(tmp_path: Path, http_port: int) -> None:
    args = scan_args(
        tmp_path,
        engagement(tmp_path, window_open=False),
        "--ports",
        str(http_port),
        "--confirm-authorization",
        ENGAGEMENT_ID,
    )
    result = runner.invoke(app, args)
    assert result.exit_code == 2
    assert "time window is 'not_started'" in result.output
    _assert_nothing_happened(tmp_path)


def test_refuses_after_the_time_window(tmp_path: Path, http_port: int) -> None:
    data = engagement_dict(["127.0.0.1"])
    now = datetime.now(UTC)
    data["engagement"]["window"] = {
        "start": (now - timedelta(hours=3)).isoformat(),
        "end": (now - timedelta(hours=1)).isoformat(),
    }
    file = tmp_path / "engagement.yaml"
    file.write_text(yaml.safe_dump(data), encoding="utf-8")
    args = scan_args(tmp_path, file, "--ports", str(http_port), "--confirm-authorization")
    result = runner.invoke(app, [*args, ENGAGEMENT_ID])
    assert result.exit_code == 2
    assert "time window is 'ended'" in result.output
    _assert_nothing_happened(tmp_path)


def test_live_scan_end_to_end(tmp_path: Path, http_port: int) -> None:
    file = engagement(tmp_path, default_limits=True)
    args = scan_args(
        tmp_path,
        file,
        "--ports",
        str(http_port),
        "--skip-discovery",
        "--confirm-authorization",
        ENGAGEMENT_ID,
        "--operator",
        "Ola Tester",
    )
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert f"{http_port}/tcp" in result.output
    assert "Result     : completed: 1 address(es) probed, 1 up, 1 scanned" in result.output

    # A port outside the plain-HTTP set is never written to, so the server saw
    # no request; the port scan did connect (the positive control for the
    # refusal tests above, which see no connection at all).
    assert _Handler.seen == []
    assert _Handler.connections > 0

    log = tmp_path / "audit" / f"{ENGAGEMENT_ID}.jsonl"
    assert verify_audit_log(log).ok
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    events = [r["event"] for r in records]
    assert events[0] == "scan_authorized"
    assert records[0]["data"]["operator"] == "Ola Tester"
    assert records[0]["data"]["confirmed_by"] == "flag"
    assert {"scan_start", "tcp_connect", "host_scanned", "scan_end"} <= set(events)
    connects = [r["data"] for r in records if r["event"] == "tcp_connect"]
    assert {(c["ip"], c["port"]) for c in connects} == {("127.0.0.1", http_port)}

    store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
    scan_id = records[0]["data"]["scan_id"]
    scan = store.get_scan(scan_id)
    assert scan is not None and scan.status == "completed"
    (host,) = store.hosts(scan_id)
    assert [s.port for s in host.services] == [http_port]
    store.close()


def test_resume_refuses_a_changed_engagement_file(tmp_path: Path, http_port: int) -> None:
    file = engagement(tmp_path)
    common = ("--ports", str(http_port), "--skip-discovery", "--confirm-authorization")
    first = runner.invoke(app, scan_args(tmp_path, file, *common, ENGAGEMENT_ID))
    assert first.exit_code == 0, first.output
    scan_id = first.output.split("Scan id    : ")[1].split()[0]
    done = runner.invoke(
        app, scan_args(tmp_path, file, *common, ENGAGEMENT_ID, "--resume", scan_id)
    )
    assert done.exit_code == 2
    assert f"scan {scan_id} is completed" in done.output
    store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
    store.set_scan_status(scan_id, "interrupted")  # as a Ctrl+C would have left it
    store.close()

    file.write_text(file.read_text(encoding="utf-8") + "\n# edited\n", encoding="utf-8")
    refused = runner.invoke(
        app, scan_args(tmp_path, file, *common, ENGAGEMENT_ID, "--resume", scan_id)
    )
    assert refused.exit_code == 2
    assert "engagement file changed" in refused.output

    accepted = runner.invoke(
        app,
        scan_args(
            tmp_path, file, *common, ENGAGEMENT_ID, "--resume", scan_id, "--accept-scope-change"
        ),
    )
    assert accepted.exit_code == 0, accepted.output

    unknown = runner.invoke(
        app, scan_args(tmp_path, file, *common, ENGAGEMENT_ID, "--resume", "nope")
    )
    assert unknown.exit_code == 2
    assert EXIT_INCOMPLETE == 5

    # Hosts done before the stop used the first port list: diff relies on it.
    store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
    store.set_scan_status(scan_id, "interrupted")
    store.close()
    other_ports = ("--ports", f"{http_port},22", *common[2:])
    changed = runner.invoke(
        app,
        scan_args(
            tmp_path,
            file,
            *other_ports,
            ENGAGEMENT_ID,
            "--resume",
            scan_id,
            "--accept-scope-change",
        ),
    )
    assert changed.exit_code == 2
    assert f"started with --ports {http_port}; resume it with the same" in changed.output

    store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
    info = store.scan_info(scan_id)
    store.close()
    assert info["ports"] == str(http_port)
    assert info["scope_changed_on_resume"] != info["engagement_sha256"]
    assert info["engagement_yaml"] == file.read_bytes().decode("utf-8")  # as hashed
    assert info["checks_enabled"] is True


def test_ctrl_c_then_resume_through_the_cli(
    tmp_path: Path, http_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A real SIGINT through the CLI's handler, right after the port stage:
    the scan stops cleanly, the checks stay pending, and the resume runs only
    them. The audit log verifies against the head printed at the end."""
    import signal

    from sussus.cli import main

    shown = main._print_host

    def print_then_interrupt(host: Host) -> None:
        shown(host)
        signal.raise_signal(signal.SIGINT)

    monkeypatch.setattr(main, "_print_host", print_then_interrupt)
    file = engagement(tmp_path)
    common = ("--ports", str(http_port), "--skip-discovery", "--confirm-authorization")
    first = runner.invoke(app, scan_args(tmp_path, file, *common, ENGAGEMENT_ID))
    assert first.exit_code == EXIT_INCOMPLETE, first.output
    assert "Stopping cleanly" in first.output
    assert "Result     : interrupted" in first.output
    scan_id = first.output.split("Scan id    : ")[1].split()[0]
    assert f"--resume {scan_id}" in first.output

    store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
    pending = [(t.target, t.stage) for t in store.tasks(scan_id, "pending")]
    assert store.scan_info(scan_id)["component_sources"] == {}  # there is no database
    store.close()
    assert pending == [("127.0.0.1", "checks")]

    monkeypatch.setattr(main, "_print_host", shown)
    log = tmp_path / "audit" / f"{ENGAGEMENT_ID}.jsonl"
    before = len(log.read_text(encoding="utf-8").splitlines())
    synced = tmp_path / "vulndb.sqlite"
    with VulnDb(synced) as db, db.transaction():
        db.set_sync_state("eol", cursor={}, records=1)
        db.set_sync_state("nvd", cursor={}, records=1)  # by a Sussus that kept no reader
    again = (*common, ENGAGEMENT_ID, "--resume", scan_id, "--db", str(synced))
    resumed = runner.invoke(app, scan_args(tmp_path, file, *again))
    assert resumed.exit_code == 0, resumed.output
    assert "Result     : completed" in resumed.output
    assert "WARNING    : nvd was read by an older version of Sussus." in resumed.output

    store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
    tasks = [(t.target, t.stage, t.status) for t in store.tasks(scan_id)]
    info = store.scan_info(scan_id)
    store.close()
    # Versions were matched at the end, with the database; components while the checks
    # ran, and those of the first part had none.
    assert [s["source"] for s in info["vulndb"]] == ["eol", "nvd"]
    assert info["vulndb_outdated"] == ["nvd"]
    assert info["component_sources"] == {}
    assert sorted(tasks) == [
        ("127.0.0.1", "checks", "done"),
        ("127.0.0.1", "discovery", "done"),
        ("127.0.0.1", "ports", "done"),
    ]
    records = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
    second = [r["event"] for r in records[before:]]
    assert second[:2] == ["scan_authorized", "scan_resume"]
    assert "tcp_connect" not in second  # the port stage was not repeated
    assert "host_checked" in second

    head = resumed.output.split("Audit head : ")[1].splitlines()[0].split()
    count, last = int(head[0]), head[-1]  # "N record(s), last hash HEX"
    assert verify_audit_log(log, expect_records=count, expect_hash=last).ok
    assert not verify_audit_log(log, expect_records=count + 1, expect_hash=last).ok


def test_the_oldest_database_of_a_resumed_scan_stands(tmp_path: Path) -> None:
    """What the checks matched components against, over every part of the scan."""
    path = tmp_path / "vulndb.sqlite"
    with VulnDb(path) as db, db.transaction():
        for source in ("eol", "kev", "nvd"):
            db.set_sync_state(source, cursor={}, records=1)
    with VulnDb(path, read_only=True) as db:
        now = {s.source: s.last_success for s in db.all_sync_states()}
    (tmp_path / "broken.sqlite").write_bytes(b"not a database, but a file of some length")
    old, new = "2026-01-01T00:00:00+00:00", "2099-01-01T00:00:00+00:00"
    store = EngagementStore(tmp_path / "engagement.sqlite")

    def recorded(db: str, before: object, resume: bool) -> object:
        scan_id = store.create_scan(
            engagement_id="ACME-1", engagement_sha256="0" * 64, operator="T", engine="connect"
        )
        if before is not None:
            store.update_scan_info(scan_id, component_sources=before)
        request = SimpleNamespace(resume=scan_id if resume else None)
        session = SimpleNamespace(request=request, scan_id=scan_id, _store=store)
        ScanSession._record_component_sources(cast(ScanSession, session), tmp_path / db)
        return store.scan_info(scan_id).get("component_sources")

    assert recorded("vulndb.sqlite", None, resume=False) == now
    assert recorded("none.sqlite", None, resume=False) == {}
    assert recorded("broken.sqlite", None, resume=False) == {}
    first = {"eol": old, "kev": new}  # synced in between, restored from a backup, added
    merged = {"eol": old, "kev": now["kev"]}
    assert recorded("vulndb.sqlite", first, resume=True) == merged
    assert recorded("none.sqlite", first, resume=True) == {}
    # The first part ran before this was recorded: the diff uses ``vulndb`` as before.
    assert recorded("vulndb.sqlite", None, resume=True) is None
    store.close()


@pytest.mark.parametrize(
    ("first", "after"),
    [
        ({"component_matching": "now", "component_readers": {"nvd": "1"}}, ("now", {"nvd": "1"})),
        # An older Sussus began it, or one that kept neither: no other scan was compared so.
        ({"component_matching": "then", "component_readers": {"nvd": ""}}, ("", {"nvd": ""})),
        ({"component_matching": "then", "component_readers": {}}, ("", {"nvd": "1"})),
        ({}, ("", {})),
    ],
)
def test_a_resumed_scan_says_who_compared_what_its_checks_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, first: dict[str, Any], after: tuple[str, Any]
) -> None:
    monkeypatch.setattr(scan_service, "fingerprint", lambda: "now")
    with VulnDb(tmp_path / "v.sqlite") as db, db.transaction():
        db.set_sync_state("nvd", cursor={"reader": "1"}, records=1)
    store = EngagementStore(tmp_path / "engagement.sqlite")
    scan_id = store.create_scan(
        engagement_id="ACME-1", engagement_sha256="0" * 64, operator="T", engine="connect"
    )
    store.update_scan_info(scan_id, component_sources={"nvd": "2026-01-01"}, **first)
    request = SimpleNamespace(resume=scan_id)
    session = SimpleNamespace(request=request, scan_id=scan_id, _store=store)
    ScanSession._record_component_sources(cast(ScanSession, session), tmp_path / "v.sqlite")
    info = store.scan_info(scan_id)
    assert (info["component_matching"], info["component_readers"]) == after
    store.close()


def test_resume_refuses_another_list_of_the_checks_ports(tmp_path: Path, http_port: int) -> None:
    """``+checks`` stands for the ports of the checks: a newer Sussus can have more."""
    file = engagement(tmp_path)
    args = scan_args(
        tmp_path, file, "--ports", str(http_port), "--skip-discovery", "--confirm-authorization",
        ENGAGEMENT_ID,
    )  # fmt: skip
    first = runner.invoke(app, args)
    scan_id = first.output.split("Scan id    : ")[1].split()[0]
    path = tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite"
    for kept, code in (([http_port], 2), (None, 0)):
        store = EngagementStore(path)
        assert store.scan_info(scan_id)["check_ports"] is None  # a list has no "+checks"
        store.set_scan_status(scan_id, "interrupted")
        store.update_scan_info(scan_id, check_ports=kept)
        store.close()
        result = runner.invoke(app, [*args, "--resume", scan_id])
        assert result.exit_code == code, result.output
        assert ("started with other checks" in result.output) is (code == 2)
        store = EngagementStore(path)
        store.update_scan_info(scan_id, check_ports=None)
        store.close()


def test_resume_refuses_another_profile(tmp_path: Path, http_port: int) -> None:
    file = engagement(tmp_path)
    common = ("--ports", str(http_port), "--skip-discovery", "--confirm-authorization")
    first = runner.invoke(
        app, scan_args(tmp_path, file, *common, ENGAGEMENT_ID, "--profile", "web")
    )
    assert first.exit_code == 0, first.output
    scan_id = first.output.split("Scan id    : ")[1].split()[0]
    store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
    store.set_scan_status(scan_id, "interrupted")
    info = store.scan_info(scan_id)
    store.close()
    assert info["profile"]["id"] == "web"
    assert {c["id"] for c in info["checks"]} >= {"http-exposed-git", "tls-weak-key"}
    assert not any(c["id"].startswith("ssh-") for c in info["checks"])
    # Checks of one program whose finding is a note: a gap of theirs is no reason for a level.
    notes = {c["id"] for c in info["checks"] if c.get("note_only")}
    assert "portainer-setup-locked" in notes and "portainer-no-admin" not in notes
    assert "web-product" not in notes  # informational too, but the others depend on it

    other = runner.invoke(
        app,
        scan_args(tmp_path, file, *common, ENGAGEMENT_ID, "--resume", scan_id, "--profile", "tls"),
    )
    assert other.exit_code == 2
    assert f"scan {scan_id} started with --profile web; resume it with the same" in other.output

    log = tmp_path / "audit" / f"{ENGAGEMENT_ID}.jsonl"
    authorized = json.loads(log.read_text(encoding="utf-8").splitlines()[0])["data"]
    assert authorized["profile"] == "web"
    assert authorized["checks"] == [c["id"] for c in info["checks"]]


def _production_engagement(tmp_path: Path, port: int) -> Path:
    path = engagement(tmp_path)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["web"] = {
        "level": "full",
        "auto_targets": False,
        "targets": [
            {
                "url": f"http://127.0.0.1:{port}/",
                "environment": "production",
                "forms": {"allow": ["/comments"]},
            }
        ],
    }
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_production_needs_its_own_confirmation(tmp_path: Path, http_port: int) -> None:
    file = _production_engagement(tmp_path, http_port)
    common = ("--ports", str(http_port), "--skip-discovery", "--confirm-authorization")
    result = runner.invoke(app, scan_args(tmp_path, file, *common, ENGAGEMENT_ID))
    assert result.exit_code == 2, result.output
    assert "--confirm-production" in result.output
    _assert_nothing_happened(tmp_path)

    wrong = (*common, ENGAGEMENT_ID, "--confirm-production", "yes")
    result = runner.invoke(app, scan_args(tmp_path, file, *wrong))
    assert result.exit_code == 2, result.output
    assert "does not match" in result.output
    _assert_nothing_happened(tmp_path)


def test_production_confirmed_by_flag_is_audited(tmp_path: Path, http_port: int) -> None:
    file = _production_engagement(tmp_path, http_port)
    args = scan_args(
        tmp_path,
        file,
        "--ports",
        str(http_port),
        "--skip-discovery",
        "--confirm-authorization",
        ENGAGEMENT_ID,
        "--confirm-production",
        ENGAGEMENT_ID,
    )
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    log = tmp_path / "audit" / f"{ENGAGEMENT_ID}.jsonl"
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    authorized = records[0]["data"]
    assert records[0]["event"] == "scan_authorized"
    assert authorized["production_confirmed"] == "flag"
    assert authorized["web"]["level"] == "full"
    assert authorized["web"]["targets"][0]["environment"] == "production"


def test_dry_run_shows_the_web_plan(tmp_path: Path, http_port: int) -> None:
    file = _production_engagement(tmp_path, http_port)
    result = runner.invoke(app, scan_args(tmp_path, file, "--dry-run"))
    assert result.exit_code == 0, result.output
    assert "Web        : level full" in result.output
    assert "web application testing: level full" in result.output
    assert "PRODUCTION web target(s) get form submission" in result.output
    assert _Handler.connections == 0


@pytest.mark.parametrize(
    ("profile", "scan_level", "said"),
    [
        ("tls", "off", "the scan profile TLS/SSL (tls) turns it off"),
        ("quick", "passive", "the scan profile Quick scan (quick) lowers it to level passive"),
    ],
)
def test_the_report_says_what_the_profile_did_to_web_testing(
    tmp_path: Path, http_port: int, profile: str, scan_level: WebLevel, said: str
) -> None:
    file = _production_engagement(tmp_path, http_port)
    # No --confirm-production: nothing is submitted at the level the profile leaves.
    common = ("--ports", str(http_port), "--skip-discovery", "--confirm-authorization")
    args = scan_args(tmp_path, file, *common, ENGAGEMENT_ID, "--profile", profile)
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output

    store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
    (scan,) = store.scans(ENGAGEMENT_ID)
    crawled = [str(target["label"]) for target in store.web_targets(scan.id)]
    report = build_report(store, scan.id, lang="en", plugins={}, now=datetime.now(UTC))
    store.close()
    label = f"http://127.0.0.1:{http_port}/"
    assert crawled == ([] if scan_level == "off" else [label])
    assert report.web_reduced == WebReduced("full", scan_level, False, (label,))
    page = render_html(report)
    assert said in page
    assert f"Web applications listed in the engagement: {label}." in page


def _session_engagement(tmp_path: Path, port: int) -> Path:
    path = engagement(tmp_path)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["web"] = {
        "level": "passive",
        "auto_targets": False,
        "targets": [
            {"url": f"http://127.0.0.1:{port}/", "environment": "test", "session": "cookie"}
        ],
    }
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _session_file(tmp_path: Path, mode: int = 0o600) -> Path:
    path = tmp_path / "session.txt"
    path.write_text("sid=v4lue-never-logged; theme=dark\n", encoding="utf-8")
    path.chmod(mode)
    return path


def _session_args(tmp_path: Path, file: Path, port: int, *extra: str) -> list[str]:
    common = ("--ports", str(port), "--skip-discovery", "--confirm-authorization")
    return scan_args(tmp_path, file, *common, ENGAGEMENT_ID, *extra)


def test_a_session_target_needs_the_session_file(tmp_path: Path, http_port: int) -> None:
    file = _session_engagement(tmp_path, http_port)
    result = runner.invoke(app, _session_args(tmp_path, file, http_port))
    assert result.exit_code == 2, result.output
    assert "--web-session-file" in result.output
    _assert_nothing_happened(tmp_path)


def test_a_session_file_needs_a_session_target(tmp_path: Path, http_port: int) -> None:
    session = _session_file(tmp_path)
    extra = ("--web-session-file", str(session))
    result = runner.invoke(app, _session_args(tmp_path, engagement(tmp_path), http_port, *extra))
    assert result.exit_code == 2, result.output
    assert "no web target in this scan has 'session: cookie'" in result.output
    _assert_nothing_happened(tmp_path)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_a_session_file_others_can_read_is_refused(tmp_path: Path, http_port: int) -> None:
    file = _session_engagement(tmp_path, http_port)
    extra = ("--web-session-file", str(_session_file(tmp_path, 0o644)))
    result = runner.invoke(app, _session_args(tmp_path, file, http_port, *extra))
    assert result.exit_code == 2, result.output
    assert "chmod 600" in result.output
    assert "v4lue" not in result.output
    _assert_nothing_happened(tmp_path)


def test_the_session_is_audited_by_cookie_names_only(tmp_path: Path, http_port: int) -> None:
    file = _session_engagement(tmp_path, http_port)
    extra = ("--web-session-file", str(_session_file(tmp_path)))
    result = runner.invoke(app, _session_args(tmp_path, file, http_port, *extra))
    assert result.exit_code == 0, result.output
    log = tmp_path / "audit" / f"{ENGAGEMENT_ID}.jsonl"
    text = log.read_text(encoding="utf-8")
    assert "v4lue" not in text
    authorized = json.loads(text.splitlines()[0])["data"]
    assert authorized["session"] == {"cookie_names": ["sid", "theme"]}
    for store in (tmp_path / "data").rglob("*"):
        if store.is_file():
            assert b"v4lue" not in store.read_bytes()


KEY = "planted-s3cret-key"


class _InfluxDb(_Handler):
    """A recognised program with a key in its API, which its start page repeats."""

    def do_GET(self) -> None:
        page = b"<title>InfluxDB</title>"
        answers = {"/": page, "/api/config": b'{"open": true, "key": "%s"}' % KEY.encode()}
        body = answers.get(self.path, b"")
        self.send_response(200 if body else 404)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", f"session={KEY}; Path=/")
        self.send_header("X-Debug", "a-token")
        self.end_headers()
        self.wfile.write(body)


def _on_a_web_port(handler: type[_Handler]) -> http.server.ThreadingHTTPServer:
    """A server on a free port that the connect engine calls HTTP."""

    class Server(http.server.ThreadingHTTPServer):
        allow_reuse_address = False  # on Windows it would share the port of another test

    for port in (p for p, name in PORT_NAMES.items() if name == "http" and p > 1023):
        with contextlib.suppress(OSError):
            return Server(("127.0.0.1", port), handler)
    raise AssertionError("no free port")


def _spellings(secret: str) -> list[bytes]:
    """The text itself, and what is in every base64 text that holds it."""
    shifted = (base64.b64encode(b"x" * n + secret.encode()) for n in range(3))
    return [secret.encode(), *(text[4:-4] for text in shifted)]


@pytest.mark.parametrize("keep", [False, True])
def test_a_key_a_program_shows_is_kept_nowhere(tmp_path: Path, keep: bool) -> None:
    server = _on_a_web_port(_InfluxDb)
    threading.Thread(target=server.serve_forever, args=(SERVER_POLL_S,), daemon=True).start()
    port = server.server_address[1]
    row = program_spec(
        program="InfluxDB",
        ask="/api/config",
        weak=["all", ["json", "open", True], ["field", "key"]],
        safe=["json", "open", False],
        secret=True,
    )
    rows, records = tmp_path / "rows", tmp_path / "records"
    rows.mkdir()
    (rows / "row.yaml").write_text(yaml.safe_dump(row.model_dump(mode="json")), encoding="utf-8")
    included = ["example-no-login", "http-security-headers", "http-insecure-cookie"]
    checks = {"categories": [], "include": included}
    profile = {"id": "one", "name": "One", "checks": checks}
    (rows / "profiles").mkdir()
    (rows / "profiles" / "one.yaml").write_text(yaml.safe_dump(profile), encoding="utf-8")
    try:
        result = runner.invoke(
            app,
            scan_args(
                tmp_path,
                engagement(tmp_path),
                *("--ports", str(port), "--confirm-authorization", ENGAGEMENT_ID),
                *("--plugin-dir", str(rows), "--record-dir", str(records)),
                *("--profiles-dir", str(rows / "profiles"), "--profile", "one"),
                *(["--record-secrets"] if keep else []),
            ),
        )
    finally:
        server.shutdown()
        server.server_close()
    assert result.exit_code == 0, result.output
    assert ("also cookies and keys" in result.output) == keep

    store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
    (scan,) = store.scans()
    found = {f.plugin_id: f for f in store.findings(scan.id)}
    assert set(found) == {"web-product", *included}
    assert found["example-no-login"].evidence.excerpt.endswith("open is true\nit has the field key")
    # A missing header is shown by the names of those that are there.
    headers = found["http-security-headers"].evidence.excerpt.splitlines()
    assert {"set-cookie", "x-debug"} <= {line.lower() for line in headers}
    report = build_report(store, scan.id, lang="en", plugins={}, now=datetime.now(UTC))
    assert KEY not in render_html(report) + json.dumps(report_to_dict(report))
    transcript = records / f"web-product__127.0.0.1_{port}.json"
    events = json.loads(transcript.read_text(encoding="utf-8"))["events"]
    bodies = {e["path"]: base64.b64decode(e["response"]["body"]) for e in events}
    assert b"InfluxDB" in bodies["/"]
    assert (KEY.encode() in bodies["/api/config"]) == keep
    if os.name == "posix":
        assert stat.S_IMODE(records.stat().st_mode) == 0o700
        assert stat.S_IMODE(transcript.stat().st_mode) == 0o600
    kept = [
        path
        for path in tmp_path.rglob("*")
        if path.is_file()
        and not (keep and path.parent == records)
        and any(part in path.read_bytes() for part in _spellings(KEY))
    ]
    assert kept == []
    # The search above would have found it: the transcript that keeps it has it.
    assert any(part in transcript.read_bytes() for part in _spellings(KEY)) == keep


def test_a_recording_without_the_check_that_knows_the_keys_says_so(
    tmp_path: Path, http_port: int
) -> None:
    file = engagement(tmp_path)
    args = scan_args(tmp_path, file, "--ports", str(http_port), "--record-secrets")
    result = runner.invoke(app, args)
    assert result.exit_code == 2 and "goes with --record-dir" in result.output
    args = scan_args(
        tmp_path,
        file,
        *("--ports", str(http_port), "--confirm-authorization", ENGAGEMENT_ID),
        *("--record-dir", str(tmp_path / "records"), "--profile", "tls"),
    )
    result = runner.invoke(app, args)
    assert result.exit_code == 0 and "also keys, because web-product" in result.output
