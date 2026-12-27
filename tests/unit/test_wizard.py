"""``sussus new``: the wizard writes a valid engagement and scans only after confirmation."""

from __future__ import annotations

import http.server
import json
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import ClassVar

import pytest
from typer.testing import CliRunner

from sussus.cli.main import app
from sussus.engagement.builder import OperatorSettings
from sussus.engagement.models import load_engagement
from sussus.store.db import EngagementStore
from tests.helpers import SERVER_POLL_S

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
    thread = threading.Thread(target=server.serve_forever, args=(SERVER_POLL_S,), daemon=True)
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
        "n",  # no session cookie for the first target
        "n",  # nor the second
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
        "n",  # no session cookie
        "3",  # profile 3
        "n",
    ]  # fmt: skip
    result = runner.invoke(app, _args(tmp_path), input="\n".join(answers))
    assert result.exit_code == 0, result.output
    assert "More paths never requested" not in result.output
    path = tmp_path / "engagements" / "LAB-TEST" / "engagement.yaml"
    (target,) = load_engagement(path).engagement.web.targets
    assert target.exclude == ()


# -- session cookie (docs/web-app-testing.md section 7.3) -------------------------------

SESSION_VALUE = "w1zard-never-logged"


class _CookieHandler(http.server.BaseHTTPRequestHandler):
    cookies: ClassVar[list[str | None]] = []

    def _answer(self, with_body: bool) -> None:
        type(self).cookies.append(self.headers.get("Cookie"))
        page = b"<html><head><title>t</title></head><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        if with_body:
            self.wfile.write(page)

    def do_GET(self) -> None:
        self._answer(True)

    def do_HEAD(self) -> None:
        self._answer(False)

    def log_message(self, *_: object) -> None:
        pass


class _OtherHandler(_CookieHandler):
    cookies: ClassVar[list[str | None]] = []


def _serve(handler: type[http.server.BaseHTTPRequestHandler]) -> Iterator[int]:
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, args=(SERVER_POLL_S,), daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture
def cookie_port() -> Iterator[int]:
    _CookieHandler.cookies = []
    yield from _serve(_CookieHandler)


@pytest.fixture
def other_port() -> Iterator[int]:
    _OtherHandler.cookies = []
    yield from _serve(_OtherHandler)


def _web_profile(tmp_path: Path, ports: str) -> None:
    (tmp_path / "profiles").mkdir()
    (tmp_path / "profiles" / "web-ports.yaml").write_text(
        f"id: web-ports\nname: Web ports\nports: '{ports}'\nskip_discovery: true\n"
        "checks:\n  categories: [web]\n",
        encoding="utf-8",
    )


def _session_answers(first: str, second: str, *rest: str) -> list[str]:
    return [
        "1", "127.0.0.1", "", "Ola Tester", "ola@example.org", "", "", "",
        "2",  # web: passive
        f"{first} {second}",
        "",  # environment: test
        "",  # no shared excluded paths
        "",  # nothing more for the first
        "",  # nor the second
        "y",  # session cookie for the first target
        "n",  # not for the second
        *rest,
    ]  # fmt: skip


def _private(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_session_cookie_from_the_wizard_reaches_only_its_target(
    tmp_path: Path, cookie_port: int, other_port: int
) -> None:
    _web_profile(tmp_path, f"{cookie_port},{other_port}")
    first, second = f"http://127.0.0.1:{cookie_port}/", f"http://127.0.0.1:{other_port}/"
    loose = tmp_path / "loose.txt"
    loose.write_text(f"sid={SESSION_VALUE}\n", encoding="utf-8")
    loose.chmod(0o644)
    session = _private(tmp_path / "session.txt", f"sid={SESSION_VALUE}\n")
    answers = _session_answers(
        first, second,
        "y",  # start now
        str(loose),  # refused: others can read it
        str(session),
        "LAB-TEST",  # confirmation
    )  # fmt: skip
    result = runner.invoke(app, _args(tmp_path, "--profile", "web-ports"), input="\n".join(answers))
    assert result.exit_code == 0, result.output
    assert "chmod 600" in result.output
    assert SESSION_VALUE not in result.output
    assert "Result     : completed" in result.output
    path = tmp_path / "engagements" / "LAB-TEST" / "engagement.yaml"
    targets = load_engagement(path).engagement.web.targets
    assert [t.session for t in targets] == ["cookie", "none"]
    assert f"sid={SESSION_VALUE}" in _CookieHandler.cookies  # positive control
    assert _OtherHandler.cookies and not any(_OtherHandler.cookies)  # crawled, no cookie
    log = tmp_path / "audit" / "LAB-TEST.jsonl"
    authorized = next(
        json.loads(line)
        for line in log.read_text(encoding="utf-8").splitlines()
        if json.loads(line)["event"] == "scan_authorized"
    )
    assert authorized["data"]["session"] == {"cookie_names": ["sid"]}
    for file in tmp_path.rglob("*"):
        if file.is_file() and file not in (loose, session):
            assert SESSION_VALUE.encode() not in file.read_bytes(), file


def test_session_cookie_without_a_file_starts_later(
    tmp_path: Path, cookie_port: int, other_port: int
) -> None:
    _web_profile(tmp_path, f"{cookie_port},{other_port}")
    first, second = f"http://127.0.0.1:{cookie_port}/", f"http://127.0.0.1:{other_port}/"
    answers = _session_answers(first, second, "y", "")  # start now, then no file
    result = runner.invoke(
        app, _args(tmp_path, "--profile", "web-ports"), input="\n".join(answers) + "\n"
    )
    assert result.exit_code == 0, result.output
    assert "--web-session-file <PATH>" in result.output
    assert _CookieHandler.cookies == [] and _OtherHandler.cookies == []
