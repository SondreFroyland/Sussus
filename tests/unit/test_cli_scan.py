"""Live `sussus scan` through the real CLI, against a server on 127.0.0.1 only."""

from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from sussus.audit.log import verify_audit_log
from sussus.cli.main import EXIT_INCOMPLETE, app
from sussus.store.db import EngagementStore
from tests.helpers import engagement_dict

runner = CliRunner()
ENGAGEMENT_ID = "LAB-2026-001"


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "LabHTTP/1.0"
    seen: list[str] = []  # noqa: RUF012 (shared on purpose: one server per test)

    def do_HEAD(self) -> None:
        _Handler.seen.append(self.headers.get("User-Agent", ""))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_: object) -> None:
        pass


@pytest.fixture
def http_port() -> Iterator[int]:
    _Handler.seen = []
    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def engagement(tmp_path: Path, *, window_open: bool = True) -> Path:
    data = engagement_dict(["127.0.0.1"])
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


def test_refuses_without_confirmation(tmp_path: Path, http_port: int) -> None:
    result = runner.invoke(
        app, scan_args(tmp_path, engagement(tmp_path), "--ports", str(http_port))
    )
    assert result.exit_code == 2
    assert "authorisation must be confirmed" in result.output
    assert _Handler.seen == []
    assert not (tmp_path / "data").exists()


def test_refuses_wrong_confirmation(tmp_path: Path, http_port: int) -> None:
    args = scan_args(
        tmp_path, engagement(tmp_path), "--ports", str(http_port), "--confirm-authorization", "yes"
    )
    result = runner.invoke(app, args)
    assert result.exit_code == 2
    assert _Handler.seen == []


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
    assert _Handler.seen == []


def test_live_scan_end_to_end(tmp_path: Path, http_port: int) -> None:
    file = engagement(tmp_path)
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

    # A port outside the plain-HTTP set is never written to, so the server saw nothing.
    assert _Handler.seen == []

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
