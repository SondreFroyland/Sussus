"""``sussus new``: the wizard writes a valid engagement and scans only after confirmation."""

from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sussus.cli.main import app
from sussus.engagement.builder import OperatorSettings
from sussus.engagement.models import load_engagement
from sussus.store.db import EngagementStore

runner = CliRunner()


class _Handler(http.server.BaseHTTPRequestHandler):
    connections = 0

    def setup(self) -> None:
        _Handler.connections += 1
        super().setup()

    def log_message(self, *_: object) -> None:
        pass


@pytest.fixture
def http_port() -> Iterator[int]:
    _Handler.connections = 0
    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture(autouse=True)
def fixed_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sussus.engagement.builder.generate_id", lambda draft, now: "LAB-TEST")


def _args(tmp_path: Path, *extra: str) -> list[str]:
    return [
        "new",
        "--engine",
        "connect",
        "--data-dir",
        str(tmp_path / "engagements"),
        "--audit-dir",
        str(tmp_path / "audit"),
        "--profiles-dir",
        str(tmp_path / "profiles"),
        "--settings",
        str(tmp_path / "operator.json"),
        "--db",
        str(tmp_path / "no-vulndb.sqlite"),
        *extra,
    ]


def _profile(tmp_path: Path, port: int) -> None:
    (tmp_path / "profiles").mkdir()
    (tmp_path / "profiles" / "one-port.yaml").write_text(
        f"id: one-port\nname: One port\nports: '{port}'\nskip_discovery: true\n"
        "checks:\n  categories: [web]\n",
        encoding="utf-8",
    )


def test_own_system_wizard_then_scan(tmp_path: Path, http_port: int) -> None:
    _profile(tmp_path, http_port)
    answers = [
        "1",  # own system
        "10.0.0.5/24",  # refused: host bits set
        "127.0.0.1",
        "",  # no exclusions
        "Ola Tester",
        "ola@example.org",
        "",  # start now, 8 hours
        "",  # normal speed
        "",  # report language: the remembered one (Norwegian by default)
        "",  # no web application testing
        "y",  # start now
        "LAB-TEST",  # confirmation
    ]
    result = runner.invoke(app, _args(tmp_path, "--profile", "one-port"), input="\n".join(answers))
    assert result.exit_code == 0, result.output
    assert "host bits set" in result.output
    assert "DRY RUN" in result.output
    assert "Result     : completed" in result.output
    assert _Handler.connections > 0

    path = tmp_path / "engagements" / "LAB-TEST" / "engagement.yaml"
    eng = load_engagement(path).engagement
    assert eng.info.basis == "own_system"
    assert [t.raw for t in eng.scope.include] == ["127.0.0.1"]

    log = tmp_path / "audit" / "LAB-TEST.jsonl"
    events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert [e["event"] for e in events][:2] == ["dry_run", "scan_authorized"]
    authorized = events[1]["data"]
    assert authorized["operator"] == "Ola Tester"
    assert authorized["confirmed_by"] == "interactive"
    assert authorized["profile"] == "one-port"

    store = EngagementStore(tmp_path / "engagements" / "LAB-TEST" / "engagement.sqlite")
    (scan,) = store.scans("LAB-TEST")
    assert scan.status == "completed"
    store.close()

    remembered = OperatorSettings.load(tmp_path / "operator.json")
    assert remembered.operator_name == "Ola Tester"
    assert remembered.profile == "one-port"


def test_wrong_confirmation_sends_nothing(tmp_path: Path, http_port: int) -> None:
    _profile(tmp_path, http_port)
    answers = ["1", "127.0.0.1", "", "Ola", "ola@example.org", "", "", "", "", "y", "nope"]
    result = runner.invoke(app, _args(tmp_path, "--profile", "one-port"), input="\n".join(answers))
    assert result.exit_code == 2
    assert "did not match" in result.output
    assert _Handler.connections == 0


def test_agreement_with_public_targets_and_no_scan(tmp_path: Path) -> None:
    answers = [
        "2",  # client engagement
        "https://www.example.com/login 93.184.215.0/30",
        "",
        "Ola Tester",
        "ola@example.org",
        "ACME AS",
        "Kari Nordmann",
        "CISO",
        "kari@acme.example",
        "SoW 14",
        "n",  # choose the window
        "2027-01-05T18:00:00+01:00",
        "2027-01-06T06:00:00+01:00",
        "1",  # gentle
        "2",  # report in English
        "",  # no web application testing
        "5",  # profile 5 (web)
        "y",  # the agreement covers public addresses
        "n",  # do not start now
    ]
    result = runner.invoke(app, _args(tmp_path), input="\n".join(answers))
    assert result.exit_code == 0, result.output
    assert "using the host www.example.com" in result.output
    assert "sussus scan" in result.output and "--profile web" in result.output
    path = tmp_path / "engagements" / "LAB-TEST" / "engagement.yaml"
    eng = load_engagement(path).engagement
    assert eng.info.basis == "agreement"
    assert eng.info.client == "ACME AS"
    assert eng.scope.allow_public
    assert eng.limits.per_host_rps == 2
    assert eng.report.language == "en"
    assert eng.info.window.state(eng.info.window.start) == "open"
    # Only the dry run is on record.
    log = tmp_path / "audit" / "LAB-TEST.jsonl"
    events = [json.loads(line)["event"] for line in log.read_text(encoding="utf-8").splitlines()]
    assert events == ["dry_run"]


def test_web_exclude_shared_and_per_target(tmp_path: Path) -> None:
    answers = [
        "1",  # own system
        "127.0.0.1",
        "",  # no exclusions
        "Ola Tester",
        "ola@example.org",
        "",  # start now, 8 hours
        "",  # normal speed
        "",  # report language
        "2",  # web: passive
        "http://127.0.0.1:8080/app/ http://127.0.0.1:8081/",
        "",  # environment: test
        "app/logout",  # refused: not a path
        "/app/logout",
        "/app/private/ /app/logout",  # for the first target
        "",  # nothing more for the second
        "3",  # profile 3
        "n",  # do not start now
    ]
    result = runner.invoke(app, _args(tmp_path), input="\n".join(answers))
    assert result.exit_code == 0, result.output
    assert "excluded path app/logout: write a path prefix that starts with /" in result.output
    path = tmp_path / "engagements" / "LAB-TEST" / "engagement.yaml"
    targets = load_engagement(path).engagement.web.targets
    assert [t.exclude for t in targets] == [("/app/logout", "/app/private/"), ("/app/logout",)]


def test_web_exclude_with_one_target_is_asked_once(tmp_path: Path) -> None:
    answers = [
        "1", "127.0.0.1", "", "Ola Tester", "ola@example.org", "", "", "",
        "2",  # web: passive
        "http://127.0.0.1:8080/",
        "",  # environment: test
        "",  # no excluded paths
        "3",  # profile 3
        "n",
    ]  # fmt: skip
    result = runner.invoke(app, _args(tmp_path), input="\n".join(answers))
    assert result.exit_code == 0, result.output
    assert "More paths never requested" not in result.output
    path = tmp_path / "engagements" / "LAB-TEST" / "engagement.yaml"
    (target,) = load_engagement(path).engagement.web.targets
    assert target.exclude == ()
