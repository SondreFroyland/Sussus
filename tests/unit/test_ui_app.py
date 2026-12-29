"""The web UI application, called directly (no socket): ``UiApp.handle``.

The full start -> scan -> report flow probes a server on 127.0.0.1 only.
"""

from __future__ import annotations

import http.server
import json
import re
import sqlite3
import sys
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlencode

import pytest
import yaml

from sussus.audit.log import verify_audit_log
from sussus.discovery.models import Host
from sussus.service.scan import store_path_for
from sussus.store.db import EngagementStore
from sussus.ui.app import UiApp, UiConfig
from sussus.ui.http import UiRequest, UiResponse
from sussus.ui.jobs import _port_stage, progress
from sussus.ui.security import COOKIE, Gate
from tests.helpers import LOOPBACK_LIMITS, SERVER_POLL_S, engagement_dict
from tests.unit.test_cli_scan_ssh import PASSWORD, SshLab, ssh_lab
from tests.unit.test_engagement_ssh import host_key_line

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
__all__ = ["ssh_lab"]  # the fixture

PORT = 8765


class _Handler(http.server.BaseHTTPRequestHandler):
    connections = 0

    def setup(self) -> None:
        _Handler.connections += 1
        super().setup()

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.end_headers()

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


@pytest.fixture
def ui(tmp_path: Path) -> UiApp:
    config = UiConfig(
        data_dir=tmp_path / "engagements",
        audit_dir=tmp_path / "audit",
        profiles_dir=tmp_path / "profiles",
        reports_dir=tmp_path / "reports",
        vulndb_path=tmp_path / "vulndb" / "vulndb.sqlite",
        settings_path=tmp_path / "operator.json",
        engine="connect",
        os_user="tester",
    )
    return UiApp(config, Gate(port=PORT))


def _headers(ui: UiApp, *, signed_in: bool = True, **extra: str) -> dict[str, str]:
    headers = {"host": f"127.0.0.1:{PORT}"}
    if signed_in:
        headers["cookie"] = f"{COOKIE}={ui.gate.session}"
    headers.update({k.replace("_", "-"): v for k, v in extra.items()})
    return headers


def get(ui: UiApp, target: str, **kw: object) -> UiResponse:
    return ui.handle(UiRequest("GET", target, _headers(ui, **kw)))  # type: ignore[arg-type]


def post(
    ui: UiApp,
    target: str,
    fields: dict[str, str] | list[tuple[str, str]],
    *,
    csrf: bool = True,
    origin: str | None = None,
) -> UiResponse:
    flat = list(fields.items()) if isinstance(fields, dict) else list(fields)
    if csrf:
        flat.append(("csrf", ui.gate.csrf))
    headers = _headers(ui, content_type="application/x-www-form-urlencoded")
    headers["origin"] = origin if origin is not None else f"http://127.0.0.1:{PORT}"
    return ui.handle(UiRequest("POST", target, headers, urlencode(flat).encode()))


def body(response: UiResponse) -> str:
    return response.body.decode("utf-8")


def own_system_form(port: int | str = 8088, **extra: str) -> dict[str, str]:
    return {
        "profile": "web",
        "mode": "own_system",
        "targets": "127.0.0.1",
        "operator_name": "Ola Tester",
        "operator_contact": "ola@example.org",
        "window": "now",
        "window_hours": "2",
        "speed": "fast",
        "ports": str(port),
        "skip_discovery": "on",
    } | extra


def preview(ui: UiApp, form: dict[str, str]) -> tuple[str, str]:
    """Preview a new scan; returns the pending id and the engagement id to type."""
    response = post(ui, "/new", form)
    assert response.status == 200, body(response)
    page = body(response)
    pending = re.search(r'name="pending" value="([^"]+)"', page)
    expect = re.search(r'data-expect="([^"]+)"', page)
    assert pending and expect, page
    return pending.group(1), expect.group(1)


# -- the gate -----------------------------------------------------------------------


def test_token_is_exchanged_for_a_strict_cookie(ui: UiApp) -> None:
    response = get(ui, f"/?token={ui.gate.token}", signed_in=False)
    assert response.status == 303
    assert response.header("Location") == "/"
    cookie = response.header("Set-Cookie") or ""
    assert cookie.startswith(f"{COOKIE}={ui.gate.session}")
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie


@pytest.mark.parametrize("target", ["/", "/new", "/profiles", "/?token=wrong", "/?token="])
def test_refuses_without_the_session_cookie(ui: UiApp, target: str) -> None:
    response = get(ui, target, signed_in=False)
    assert response.status == 403
    assert ui.gate.session not in body(response)
    assert ui.gate.csrf not in body(response)


def test_refuses_a_wrong_cookie(ui: UiApp) -> None:
    request = UiRequest("GET", "/", {"host": f"127.0.0.1:{PORT}", "cookie": f"{COOKIE}=nope"})
    assert ui.handle(request).status == 403


@pytest.mark.parametrize(
    "host", ["evil.example:8765", "127.0.0.1", "127.0.0.1:1", "localhost.evil:8765", ""]
)
def test_refuses_a_foreign_host_header(ui: UiApp, host: str) -> None:
    """DNS rebinding: a page on another name that resolves to 127.0.0.1."""
    headers = _headers(ui)
    headers["host"] = host
    assert ui.handle(UiRequest("GET", "/", headers)).status == 400
    # Even with the right token.
    request = UiRequest("GET", f"/?token={ui.gate.token}", {"host": host})
    response = ui.handle(request)
    assert response.status == 400 and response.header("Set-Cookie") is None


def test_localhost_is_accepted(ui: UiApp) -> None:
    headers = _headers(ui)
    headers["host"] = f"localhost:{PORT}"
    assert ui.handle(UiRequest("GET", "/", headers)).status == 200


def test_post_needs_the_csrf_token(ui: UiApp, tmp_path: Path) -> None:
    response = post(ui, "/new", own_system_form(), csrf=False)
    assert response.status == 403
    assert not (tmp_path / "audit").exists()


def test_post_refuses_a_foreign_origin(ui: UiApp, tmp_path: Path) -> None:
    for origin in ("http://evil.example", "null", f"http://127.0.0.1:{PORT + 1}"):
        assert post(ui, "/new", own_system_form(), origin=origin).status == 403
    assert not (tmp_path / "audit").exists()


def test_other_methods_are_refused(ui: UiApp) -> None:
    response = ui.handle(UiRequest("PUT", "/", _headers(ui)))
    assert response.status == 405


def test_every_response_carries_the_security_headers(ui: UiApp) -> None:
    for response in (
        get(ui, "/"),
        get(ui, "/", signed_in=False),
        get(ui, "/nowhere"),
        get(ui, "/static/app.css"),
    ):
        csp = response.header("Content-Security-Policy") or ""
        assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
        assert "unsafe-inline" not in csp
        assert response.header("X-Frame-Options") == "DENY"
        assert response.header("X-Content-Type-Options") == "nosniff"
        assert response.header("Cache-Control") == "no-store"


def test_pages_have_no_inline_script(ui: UiApp) -> None:
    for target in ("/", "/new", "/new?profile=web", "/profiles", "/profiles/edit"):
        page = body(get(ui, target))
        assert re.findall(r"<script(?![^>]*\bsrc=)", page) == [], target
        assert not re.search(r"<[^>]+\son[a-z]+\s*=", page), target
        assert "javascript:" not in page, target


def test_static_files_only_by_name(ui: UiApp) -> None:
    assert get(ui, "/static/app.js").status == 200
    assert get(ui, "/static/../app.py").status == 404
    assert get(ui, "/static/templates/base.html.j2").status == 404


def test_unknown_ids_are_not_found(ui: UiApp) -> None:
    assert get(ui, "/engagements/..").status == 404
    assert get(ui, "/engagements/NOPE-1").status == 404
    assert get(ui, "/scans/X-1/not-a-scan").status == 404
    assert get(ui, "/reports/X-1/..%2F..%2Fetc%2Fpasswd").status == 404


# -- new scan -------------------------------------------------------------------------


def test_choose_page_lists_the_profiles(ui: UiApp) -> None:
    page = body(get(ui, "/new"))
    for profile_id in ("discovery", "quick", "basic", "full", "web", "tls", "infrastructure"):
        assert f"profile={profile_id}" in page


def test_form_errors_are_shown_and_nothing_is_written(ui: UiApp, tmp_path: Path) -> None:
    response = post(ui, "/new", own_system_form(targets="8.8.8.8", operator_name=""))
    assert response.status == 200
    page = body(response)
    assert "8.8.8.8" in page  # the form keeps what was typed
    assert "operator" in page.lower()
    assert not (tmp_path / "audit").exists()
    assert not (tmp_path / "engagements").exists()


def test_preview_sends_nothing_and_writes_a_dry_run(
    ui: UiApp, tmp_path: Path, http_port: int
) -> None:
    _, engagement_id = preview(ui, own_system_form(http_port))
    assert _Handler.connections == 0
    # The engagement file is written only when the scan starts.
    assert not (tmp_path / "engagements").exists()
    log = tmp_path / "audit" / f"{engagement_id}.jsonl"
    assert verify_audit_log(log).ok
    (record,) = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert record["event"] == "dry_run"
    assert record["data"]["via"] == "web-ui"
    assert record["data"]["profile"] == "web"


def test_start_with_a_wrong_id_is_refused(ui: UiApp, tmp_path: Path, http_port: int) -> None:
    pending, engagement_id = preview(ui, own_system_form(http_port))
    for typed in ("", engagement_id.lower(), engagement_id + "x"):
        response = post(ui, "/start", {"pending": pending, "confirm": typed})
        assert response.status == 200
        assert "confirm" in body(response).lower()
    assert ui.job is None
    assert _Handler.connections == 0
    assert not (tmp_path / "engagements").exists()


def test_start_with_an_unknown_pending_id(ui: UiApp) -> None:
    assert post(ui, "/start", {"pending": "nope", "confirm": "X"}).status == 410


def _wait_for(ui: UiApp, url: str, timeout: float = 60.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        data: dict[str, Any] = json.loads(get(ui, url).body)
        if not data["running"] and data["status"] not in ("running", "stopping"):
            return data
        if time.monotonic() > deadline:
            raise AssertionError(f"scan did not finish: {data}")
        time.sleep(0.1)


def test_start_scan_progress_and_report(ui: UiApp, tmp_path: Path, http_port: int) -> None:
    pending, engagement_id = preview(ui, own_system_form(http_port, speed="normal"))
    response = post(ui, "/start", {"pending": pending, "confirm": engagement_id})
    assert response.status == 303, body(response)
    location = response.header("Location") or ""
    match = re.fullmatch(rf"/scans/{re.escape(engagement_id)}/([0-9a-f]{{12}})", location)
    assert match, location
    scan_id = match.group(1)

    data = _wait_for(ui, f"/api/scans/{engagement_id}/{scan_id}")
    assert data["status"] == "completed"
    assert _Handler.connections > 0  # the positive control
    hosts = data["hosts"]
    assert isinstance(hosts, list) and len(hosts) == 1
    assert [s["port"] for s in hosts[0]["services"]] == [http_port]
    # The port stage counts ports (one here), with the hosts beside them.
    assert data["stages"]["ports"] == {
        "done": 1,
        "total": 1,
        "unit": "ports",
        "hosts_done": 1,
        "hosts_total": 1,
    }
    assert "1/1 ports · 1/1 hosts" in body(get(ui, location))

    # The engagement file was written with the scan, and the page shows it.
    assert (tmp_path / "engagements" / engagement_id / "engagement.yaml").is_file()
    assert engagement_id in body(get(ui, "/"))
    assert body(get(ui, location)).count(scan_id) >= 1

    log = tmp_path / "audit" / f"{engagement_id}.jsonl"
    assert verify_audit_log(log).ok
    events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    authorized = next(e for e in events if e["event"] == "scan_authorized")
    assert authorized["data"]["confirmed_by"] == "interactive"
    assert authorized["data"]["operator"] == "Ola Tester"
    connects = {(e["data"]["ip"], e["data"]["port"]) for e in events if e["event"] == "tcp_connect"}
    assert connects == {("127.0.0.1", http_port)}

    response = post(ui, f"/scans/{engagement_id}/{scan_id}/report", {"lang": "en"})
    assert response.status == 303, body(response)
    report_url = response.header("Location") or ""
    assert report_url.startswith(f"/reports/{engagement_id}/") and report_url.endswith(".html")
    report = get(ui, report_url)
    assert report.status == 200
    assert "script-src" not in (report.header("Content-Security-Policy") or "")
    assert engagement_id in body(report)
    # The served report has a way back into the UI; the file on disk stays clean.
    assert f'href="/scans/{engagement_id}/{scan_id}"' in body(report)
    report_file = tmp_path / "reports" / engagement_id / report_url.rsplit("/", 1)[1]
    assert "sussus-ui-bar" in body(report)
    assert "sussus-ui-bar" not in report_file.read_text(encoding="utf-8")
    # The scan and engagement pages list the report with its downloads.
    for page in (location, f"/engagements/{engagement_id}"):
        assert report_url in body(get(ui, page))
    json_name = report_url.rsplit("/", 1)[1].removesuffix(".html") + ".json"
    exported = get(ui, f"/reports/{engagement_id}/{json_name}")
    assert exported.status == 200
    assert "attachment" in (exported.header("Content-Disposition") or "")
    # The list of actions is a file of its own, and is never taken for a report's findings.
    actions = report_url.removesuffix(".html") + "-actions.csv"
    for page in (location, f"/engagements/{engagement_id}", report_url):
        assert body(get(ui, page)).count(f'href="{actions}"') == 1, page
    listed = get(ui, actions)
    assert listed.status == 200 and listed.header("Content-Type") == "text/csv; charset=utf-8"
    assert body(listed).removeprefix("\ufeff").startswith("engagement,client,scan_id,")

    # The operator's answers are remembered for the next form.
    assert "Ola Tester" in body(get(ui, "/new?profile=web"))


def test_report_with_unknown_name_links_back_to_the_engagement(ui: UiApp, tmp_path: Path) -> None:
    directory = tmp_path / "reports" / "X-1"
    directory.mkdir(parents=True)
    (directory / "handmade.html").write_text("<html><body><p>hi</p></body></html>")
    (directory / "nobody.html").write_text("<p>no body tag</p>")
    page = body(get(ui, "/reports/X-1/handmade.html"))
    assert 'href="/engagements/X-1"' in page
    assert "/scans/" not in page
    assert page.index("sussus-ui-bar") < page.index("<p>hi</p>")
    assert body(get(ui, "/reports/X-1/nobody.html")) == "<p>no body tag</p>"


def test_import_a_pasted_engagement(ui: UiApp, tmp_path: Path) -> None:
    raw = yaml.safe_dump(engagement_dict(["127.0.0.1"]))
    response = post(ui, "/engagements/import", {"yaml": raw})
    assert response.status == 303
    engagement_id = engagement_dict(["127.0.0.1"])["engagement"]["id"]
    assert response.header("Location") == f"/engagements/{engagement_id}"
    assert (tmp_path / "engagements" / engagement_id / "engagement.yaml").is_file()
    assert get(ui, f"/engagements/{engagement_id}").status == 200
    # Importing a different file under the same id is refused.
    changed = raw.replace("127.0.0.1", "127.0.0.2")
    page = body(post(ui, "/engagements/import", {"yaml": changed}))
    assert "127.0.0.2" not in (
        tmp_path / "engagements" / engagement_id / "engagement.yaml"
    ).read_text(encoding="utf-8")
    assert page  # the dashboard with an error


def test_import_refuses_invalid_yaml(ui: UiApp, tmp_path: Path) -> None:
    response = post(ui, "/engagements/import", {"yaml": "engagement: [unclosed"})
    assert response.status == 200
    assert not (tmp_path / "engagements").exists()


# -- profiles -----------------------------------------------------------------------------


def test_save_edit_and_delete_a_profile(ui: UiApp, tmp_path: Path) -> None:
    ssh = [c for c in ui._plugins_all() if c.meta.category == "ssh"]
    assert ssh
    fields: list[tuple[str, str]] = [
        ("id", "min-ssh"),
        ("name", "Bare SSH"),
        ("ports", "22,2222"),
        ("checks_enabled", "on"),
    ] + [("check", c.meta.id) for c in ssh]
    response = post(ui, "/profiles/save", fields)
    assert response.status == 303, body(response)
    saved = (tmp_path / "profiles" / "min-ssh.yaml").read_text(encoding="utf-8")
    assert "ssh" in saved and "22,2222" in saved
    assert "Bare SSH" in body(get(ui, "/profiles"))
    assert "profile=min-ssh" in body(get(ui, "/new"))

    # A second save under the same id without editing is refused.
    assert post(ui, "/profiles/save", fields).status == 200
    # Editing works.
    edited = [("editing", "1"), *[(k, "23" if k == "ports" else v) for k, v in fields]]
    assert post(ui, "/profiles/save", edited).status == 303
    edited_text = (tmp_path / "profiles" / "min-ssh.yaml").read_text(encoding="utf-8")
    assert "22,2222" not in edited_text and "23" in edited_text

    assert post(ui, "/profiles/min-ssh/delete", {}).status == 303
    assert not (tmp_path / "profiles" / "min-ssh.yaml").exists()


@pytest.mark.parametrize(
    "fields",
    [
        [("id", "web"), ("ports", "80"), ("checks_enabled", "on"), ("check", "x")],
        [("id", "Bad Id"), ("ports", "80")],
        [("id", "fine-id"), ("ports", "not-ports")],
        [("id", "fine-id"), ("ports", "80"), ("checks_enabled", "on")],  # nothing selected
    ],
)
def test_invalid_profiles_are_not_saved(
    ui: UiApp, tmp_path: Path, fields: list[tuple[str, str]]
) -> None:
    response = post(ui, "/profiles/save", fields)
    assert response.status == 200
    assert not list(tmp_path.glob("profiles/*.yaml"))


def test_builtin_profiles_cannot_be_deleted(ui: UiApp) -> None:
    assert post(ui, "/profiles/basic/delete", {}).status == 400


def test_pages_are_english_only(ui: UiApp) -> None:
    page = body(get(ui, "/new"))
    assert 'lang="en"' in page
    assert "/lang?" not in page
    assert get(ui, "/lang?l=nb&next=/").status == 404
    # Reports can still be written in Norwegian.
    assert '<option value="nb"' in body(get(ui, "/new?profile=quick"))


def _production_form(port: int) -> dict[str, str]:
    return own_system_form(
        port,
        web_level="full",
        web_targets=f"http://127.0.0.1:{port}/",
        web_environment="production",
        web_forms_allow="/comments",
    )


def test_production_needs_the_checkbox(ui: UiApp, tmp_path: Path, http_port: int) -> None:
    response = post(ui, "/new", _production_form(http_port))
    page = body(response)
    assert response.status == 200, page
    assert 'name="confirm_production"' in page
    assert f"http://127.0.0.1:{http_port}/" in page
    pending = re.search(r'name="pending" value="([^"]+)"', page)
    expect = re.search(r'data-expect="([^"]+)"', page)
    assert pending and expect
    response = post(ui, "/start", {"pending": pending.group(1), "confirm": expect.group(1)})
    assert response.status == 200
    assert "production" in body(response).lower()
    assert ui.job is None
    assert _Handler.connections == 0
    assert not (tmp_path / "engagements").exists()


def test_production_with_the_checkbox_starts(ui: UiApp, tmp_path: Path, http_port: int) -> None:
    pending, engagement_id = preview(ui, _production_form(http_port))
    fields = {"pending": pending, "confirm": engagement_id, "confirm_production": "on"}
    response = post(ui, "/start", fields)
    assert response.status == 303, body(response)
    scan_id = (response.header("Location") or "").rsplit("/", 1)[1]
    _wait_for(ui, f"/api/scans/{engagement_id}/{scan_id}")
    log = tmp_path / "audit" / f"{engagement_id}.jsonl"
    events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    authorized = next(e for e in events if e["event"] == "scan_authorized")
    assert authorized["data"]["production_confirmed"] == "interactive"
    assert authorized["data"]["web"]["level"] == "full"


def test_no_checkbox_without_production(ui: UiApp, http_port: int) -> None:
    form = own_system_form(http_port, web_level="passive")
    assert 'name="confirm_production"' not in body(post(ui, "/new", form))


# -- host assessment ------------------------------------------------------------------------


def _scanned_engagement(tmp_path: Path) -> tuple[str, str]:
    from datetime import UTC, datetime

    from sussus.discovery.models import Host, Service
    from sussus.findings.models import Confidence, Evidence, Finding, Severity
    from sussus.store.db import EngagementStore

    data = engagement_dict(["10.20.0.0/29"])
    eid = data["engagement"]["id"]
    directory = tmp_path / "engagements" / eid
    directory.mkdir(parents=True)
    (directory / "engagement.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    store = EngagementStore(directory / "engagement.sqlite")
    scan = store.create_scan(engagement_id=eid, engagement_sha256="x", operator="o", engine="c")
    store.save_host(scan, Host(address="10.20.0.5", services=(Service(port=445),)))
    when = datetime(2026, 12, 7, tzinfo=UTC)
    store.save_findings(
        scan,
        [
            Finding(
                id=Finding.new_id("10.20.0.5", "tcp", 445, "smb-ms17-010"),
                host="10.20.0.5",
                port=445,
                plugin_id="smb-ms17-010",
                title="MS17-010",
                severity=Severity.CRITICAL,
                severity_source="t",
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(summary="0xC0000205"),
                first_seen=when,
                last_seen=when,
            )
        ],
    )
    store.set_scan_status(scan, "completed")
    store.close()
    return eid, scan


def test_a_failed_ssh_login_shows_in_the_assessment(ui: UiApp, tmp_path: Path) -> None:
    from sussus.discovery.models import Host, Service
    from sussus.ssh.inventory import SshHostResult
    from sussus.store.db import EngagementStore

    eid, scan = _scanned_engagement(tmp_path)
    store = EngagementStore(tmp_path / "engagements" / eid / "engagement.sqlite")
    store.save_host(scan, Host(address="10.20.0.4", services=(Service(port=22),)))
    store.save_ssh_host(scan, "10.20.0.4", SshHostResult("10.20.0.4", "auth_failed").record())
    store.close()
    page = body(get(ui, f"/scans/{eid}/{scan}"))
    assert "Listed for SSH login, but Sussus did not log in: authentication failed" in page
    assert "Most likely not vulnerable</span>" not in page


def test_unfinished_checks_show_in_the_assessment(ui: UiApp, tmp_path: Path) -> None:
    from sussus.discovery.models import Host, Service
    from sussus.store.db import EngagementStore

    eid, scan = _scanned_engagement(tmp_path)
    store = EngagementStore(tmp_path / "engagements" / eid / "engagement.sqlite")
    store.save_host(scan, Host(address="10.20.0.4", services=(Service(port=80, name="http"),)))
    web = "http://10.20.0.4/"
    store.add_tasks(scan, [("10.20.0.4", "checks", ""), ("10.20.0.4", "web", web)])
    store.mark_task(scan, "10.20.0.4", "checks", "", "failed", "RuntimeError: <b>boom</b>")
    store.close()
    page = body(get(ui, f"/scans/{eid}/{scan}"))
    assert "The checks of the host did not run to the end: failed (RuntimeError)" in page
    assert f"Web applications on the host that were not tested to the end: 1 ({web})" in page
    assert "Most likely not vulnerable</span>" not in page


def test_assess_a_host_on_the_scan_page(ui: UiApp, tmp_path: Path) -> None:
    eid, scan = _scanned_engagement(tmp_path)
    page = body(get(ui, f"/scans/{eid}/{scan}"))
    assert 'id="verdicts"' in page and "Most likely vulnerable" in page
    assert "Critical or high findings, confirmed or probable: 1 (MS17-010)" in page

    target = f"/scans/{eid}/{scan}/verdict"
    refused = body(post(ui, target, {"host": "10.20.0.5", "level": "somewhat_vulnerable"}))
    assert "Give a reason" in refused
    assert "Choose one of the levels" in body(post(ui, target, {"host": "10.20.0.5", "level": "x"}))
    assert "not in this scan" in body(
        post(ui, target, {"host": "10.20.0.9", "level": "somewhat_vulnerable", "reason": "why"})
    )
    assert not (tmp_path / "audit" / f"{eid}.jsonl").exists()  # nothing refused is recorded

    done = post(
        ui, target, {"host": "10.20.0.5", "level": "somewhat_vulnerable", "reason": "<i>VLAN</i>"}
    )
    assert done.status == 303
    page = body(get(ui, f"/scans/{eid}/{scan}"))
    assert "Somewhat vulnerable" in page and "(Suggested: Most likely vulnerable)" in page
    assert "Set by tester on" in page and "&lt;i&gt;VLAN&lt;/i&gt;" in page

    assert post(ui, target, {"host": "10.20.0.5", "level": "suggested"}).status == 303
    assert "Set by tester" not in body(get(ui, f"/scans/{eid}/{scan}"))
    log = tmp_path / "audit" / f"{eid}.jsonl"
    events = [json.loads(line)["event"] for line in log.read_text(encoding="utf-8").splitlines()]
    assert events == ["host_verdict", "host_verdict_cleared"]
    assert verify_audit_log(log).ok
    assert post(ui, target, {"host": "10.20.0.5", "level": "suggested"}, csrf=False).status == 403


# -- authenticated SSH (docs/ssh-ui.md) ---------------------------------------------------


def _ssh_engagement(ui: UiApp, lab: SshLab) -> str:
    data = engagement_dict(
        ["127.0.0.1"],
        ssh={
            "level": "inventory",
            "targets": [
                {
                    "hosts": ["127.0.0.1"],
                    "port": lab.port,
                    "user": "sussus-scan",
                    "credential": "lab-pw",
                    "host_keys": [lab.host_line],
                }
            ],
        },
    )
    data["limits"] = dict(LOOPBACK_LIMITS)
    now = datetime.now(UTC)
    data["engagement"]["window"] = {
        "start": (now - timedelta(hours=1)).isoformat(),
        "end": (now + timedelta(hours=2)).isoformat(),
    }
    assert post(ui, "/engagements/import", {"yaml": yaml.safe_dump(data)}).status == 303
    return str(data["engagement"]["id"])


def _ssh_preview(ui: UiApp, engagement_id: str, lab: SshLab) -> tuple[str, str]:
    form = {"profile": "basic", "ports": str(lab.port), "skip_discovery": "on"}
    response = post(ui, f"/engagements/{engagement_id}/scan", form)
    assert response.status == 200, body(response)
    page = body(response)
    pending = re.search(r'name="pending" value="([^"]+)"', page)
    assert pending, page
    return pending.group(1), page


def _private(path: Path, text: str) -> Path:
    path.write_text(text, "utf-8")
    path.chmod(0o600)
    return path


@posix_only
def test_ssh_scan_asks_for_the_secret_on_the_page_and_never_echoes_it(
    ui: UiApp, tmp_path: Path, ssh_lab: SshLab, capsys: pytest.CaptureFixture[str]
) -> None:
    engagement_id = _ssh_engagement(ui, ssh_lab)
    pending, page = _ssh_preview(ui, engagement_id, ssh_lab)
    # The preview shows the login and asks for the file; nothing was sent.
    assert "SSH login: level INVENTORY as &#39;sussus-scan&#39; (credential lab-pw)" in page
    assert 'name="ssh_credentials"' in page and 'type="password"' not in page
    assert ssh_lab.auth == []

    start = {"pending": pending, "confirm": engagement_id}
    page = body(post(ui, "/start", start))
    assert "Give the path of the SSH credentials file" in page

    creds = _private(tmp_path / "creds.yaml", "lab-pw:\n  password: prompt\n")
    page = body(post(ui, "/start", start | {"ssh_credentials": str(creds)}))
    assert "Type the secret for SSH credential lab-pw" in page
    assert 'name="ssh_ask" value="lab-pw:password"' in page
    assert 'type="password" name="ssh_secret.lab-pw"' in page
    assert str(creds) in page  # the path is kept, the secret is not
    assert ssh_lab.auth == []

    # A wrong confirmation: the field comes back empty, nothing is sent.
    fields = start | {
        "ssh_credentials": str(creds),
        "ssh_ask": "lab-pw:password",
        "ssh_secret.lab-pw": PASSWORD,
    }
    page = body(post(ui, "/start", fields | {"confirm": "WRONG"}))
    assert PASSWORD not in page
    assert 'type="password" name="ssh_secret.lab-pw"' in page
    assert ssh_lab.auth == []

    response = post(ui, "/start", fields)
    assert response.status == 303, body(response)
    location = response.header("Location") or ""
    scan_id = location.rsplit("/", 1)[1]
    data = _wait_for(ui, f"/api/scans/{engagement_id}/{scan_id}")
    assert data["status"] == "completed", data
    assert ssh_lab.auth == ["sussus-scan"]  # the positive control: one login
    assert PASSWORD not in body(get(ui, location))

    # The secret is nowhere on disk or in the log output; the path is remembered.
    for path in tmp_path.rglob("*"):
        if path.is_file() and path.name not in ("creds.yaml",):
            assert PASSWORD.encode() not in path.read_bytes(), path
    assert PASSWORD not in capsys.readouterr().err
    settings = json.loads((tmp_path / "operator.json").read_text("utf-8"))
    assert settings["ssh_credentials_path"] == str(creds)
    _, page = _ssh_preview(ui, engagement_id, ssh_lab)
    assert f'value="{creds}"' in page


@posix_only
def test_ssh_scan_with_a_password_file_starts_at_once(
    ui: UiApp, tmp_path: Path, ssh_lab: SshLab
) -> None:
    engagement_id = _ssh_engagement(ui, ssh_lab)
    pending, _ = _ssh_preview(ui, engagement_id, ssh_lab)
    _private(tmp_path / "pw", PASSWORD + "\n")
    creds = _private(tmp_path / "creds.yaml", "lab-pw:\n  password_file: pw\n")
    fields = {"pending": pending, "confirm": engagement_id, "ssh_credentials": str(creds)}
    response = post(ui, "/start", fields)
    assert response.status == 303, body(response)
    scan_id = (response.header("Location") or "").rsplit("/", 1)[1]
    assert _wait_for(ui, f"/api/scans/{engagement_id}/{scan_id}")["status"] == "completed"
    assert ssh_lab.auth == ["sussus-scan"]


@posix_only
def test_ssh_credentials_file_errors_are_shown_without_secrets(
    ui: UiApp, tmp_path: Path, ssh_lab: SshLab
) -> None:
    engagement_id = _ssh_engagement(ui, ssh_lab)
    pending, _ = _ssh_preview(ui, engagement_id, ssh_lab)
    loose = tmp_path / "loose.yaml"
    loose.write_text("lab-pw:\n  password: prompt\n", "utf-8")
    loose.chmod(0o644)
    fields = {"pending": pending, "confirm": engagement_id}
    page = body(post(ui, "/start", fields | {"ssh_credentials": str(loose)}))
    assert "chmod 600" in page
    stale = _private(
        tmp_path / "stale.yaml", "lab-pw:\n  password: prompt\nold:\n  password: prompt\n"
    )
    page = body(post(ui, "/start", fields | {"ssh_credentials": str(stale)}))
    assert "does not use: old" in page
    # A forged ask for a name or kind the page never offers is ignored.
    creds = _private(tmp_path / "creds.yaml", "lab-pw:\n  password: prompt\n")
    forged = fields | {"ssh_credentials": str(creds), "ssh_ask": ["../x:password", "lab-pw:pin"]}
    page = body(post(ui, "/start", list(_flatten(forged))))
    assert "../x" not in page and "lab-pw:pin" not in page
    assert ssh_lab.auth == []
    assert not (tmp_path / "operator.json").exists()


def _flatten(fields: dict[str, Any]) -> Iterator[tuple[str, str]]:
    for key, value in fields.items():
        for item in value if isinstance(value, list) else [value]:
            yield key, item


def test_port_stage_counts_ports_of_started_finished_and_waiting_hosts() -> None:
    tasks = [("10.0.0.1", True), ("10.0.0.2", False), ("10.0.0.3", False), ("10.0.0.4", True)]
    counted = {"10.0.0.1": (1000, 1000), "10.0.0.2": (250, 1000), "10.0.0.4": (400, 1000)}
    stage = _port_stage({"done": 2, "total": 4}, tasks, counted)
    # .4 stopped early at 400; .3 has not started and counts as 1000 to go.
    assert stage == {
        "done": 1650,
        "total": 4000,
        "unit": "ports",
        "hosts_done": 2,
        "hosts_total": 4,
    }


def test_preview_warns_when_hosts_cannot_finish_their_port_scan(ui: UiApp) -> None:
    form = own_system_form("1-65535", targets="10.0.0.0/28", speed="gentle")
    page = body(post(ui, "/new", form))
    # 16 addresses, 4 at a time: 25 probes/s each, about 44 minutes per host.
    assert "65535 ports at 25 probes/s" in page
    assert "host timeout of 15 min" in page
    single = body(post(ui, "/new", own_system_form("1-65535", targets="10.0.0.5")))
    assert "host timeout of" not in single


def test_an_incomplete_host_is_marked_and_noted(tmp_path: Path) -> None:
    store_path = tmp_path / "engagement.sqlite"
    store = EngagementStore(store_path)
    scan_id = store.create_scan(
        engagement_id="X-1", engagement_sha256="0" * 64, operator="t", engine="nmap"
    )
    note = "TCP scan: Nmap did not finish the host within --host-timeout"
    store.save_host(scan_id, Host(address="10.0.0.5", complete=False, note=note))
    store.save_host(scan_id, Host(address="10.0.0.6"))
    store.close()
    data = progress(store_path, scan_id, None)
    assert [h["complete"] for h in data["hosts"]] == [False, True]
    (first, *_) = data["notes"]
    assert first.startswith("10.0.0.5: the port scan did not finish (TCP scan: Nmap did not")
    assert "may be missing" in first
    assert not any("10.0.0.6" in n for n in data["notes"])


# -- SSH logins in the New-scan form (docs/ssh-ui-new-scan.md) -----------------------


def _ssh_form(lab: SshLab, **extra: str) -> dict[str, str]:
    return (
        own_system_form(
            lab.port,
            profile="full",
            ssh_level="inventory",
            ssh_rows="1",
            **{
                "ssh_hosts.0": "127.0.0.1",
                "ssh_user.0": "sussus-scan",
                "ssh_credential.0": "lab-pw",
                "ssh_port.0": str(lab.port),
            },
        )
        | extra
    )


def _audit_events(tmp_path: Path, engagement_id: str) -> list[str]:
    path = tmp_path / "audit" / f"{engagement_id}.jsonl"
    if not path.exists():
        return []
    return [json.loads(line)["event"] for line in path.read_text("utf-8").splitlines()]


def test_the_form_keeps_its_login_rows_and_adds_one(ui: UiApp) -> None:
    page = body(get(ui, "/new?profile=full"))
    assert 'name="ssh_hosts.0"' in page and 'name="ssh_hosts.1"' not in page
    # Enter submits the first button, which must be Preview.
    first = re.search(r'<button type="submit" name="action" value="([a-z_]+)"', page)
    assert first and first.group(1) == "preview"
    form = own_system_form(ssh_rows="1", **{"ssh_hosts.0": "10.0.0.5", "ssh_user.0": "scan"})
    page = body(post(ui, "/new", form | {"action": "add_ssh_row"}))
    assert 'name="ssh_hosts.1"' in page
    assert 'value="10.0.0.5"' in page and 'value="scan"' in page
    page = body(post(ui, "/new", own_system_form(ssh_rows="1", action="fetch_keys")))
    assert "Give the hosts of a login first" in page


def test_a_root_login_needs_its_checkbox(ui: UiApp) -> None:
    key = host_key_line()
    fields = own_system_form(
        profile="full",
        ssh_level="inventory",
        **{"ssh_hosts.0": "127.0.0.1", "ssh_user.0": "root", "ssh_credential.0": "k",
           "ssh_keys.0": key},
    )  # fmt: skip
    page = body(post(ui, "/new", fields))
    assert "allow_root_login" in page and 'name="pending"' not in page
    page = body(post(ui, "/new", fields | {"ssh_root.0": "on"}))
    assert 'name="pending"' in page
    assert "as &#39;root&#39;" in page
    assert "SHA256:" in page  # the pin is listed with its fingerprint


def test_a_profile_without_ssh_says_that_it_will_not_log_in(ui: UiApp) -> None:
    key = host_key_line()
    fields = own_system_form(
        profile="web",
        ssh_level="inventory",
        **{"ssh_hosts.0": "127.0.0.1", "ssh_user.0": "scan", "ssh_credential.0": "k",
           "ssh_keys.0": key},
    )  # fmt: skip
    page = body(post(ui, "/new", fields))
    assert "does not log in" in page and 'name="pending"' in page


@posix_only
def test_new_scan_fetches_keys_pins_only_ticked_ones_and_logs_in_once(
    ui: UiApp, tmp_path: Path, ssh_lab: SshLab
) -> None:
    form = _ssh_form(ssh_lab)
    # Without a key the preview is refused by the model's own rule.
    page = body(post(ui, "/new", form))
    assert "host_keys or ssh.known_hosts" in page

    page = body(post(ui, "/new", form | {"action": "fetch_keys"}))
    expect = re.search(r'data-expect="([^"]+)"', page)
    assert expect, page
    engagement_id = expect.group(1)
    assert f"127.0.0.1:{ssh_lab.port}" in page
    assert '<textarea name="ssh_user.0" hidden>sussus-scan</textarea>' in page
    assert f'<textarea name="engagement_id" hidden>{engagement_id}</textarea>' in page
    assert _audit_events(tmp_path, engagement_id) == []  # the page itself sends nothing

    form = form | {"engagement_id": engagement_id}
    page = body(post(ui, "/new", form | {"action": "fetch_confirm", "confirm": "WRONG"}))
    assert "ssh_host_key" not in _audit_events(tmp_path, engagement_id)
    page = body(post(ui, "/new", form | {"action": "fetch_confirm", "confirm": engagement_id}))
    line = " ".join(ssh_lab.host_line.split()[:2])
    assert f'name="pick" value="0|{line}"' in page
    assert "checked" not in page.split('name="pick"', 1)[1].split(">", 1)[0]
    assert "Compare each fingerprint" in page
    assert ssh_lab.auth == [] and ssh_lab.commands == []
    assert _audit_events(tmp_path, engagement_id)[-2:] == ["ssh_fingerprints", "ssh_host_key"]

    # Nothing ticked: nothing pinned. Forged picks are ignored.
    page = body(post(ui, "/new", form | {"action": "use_keys"}))
    assert "0 host key(s) added" in page and line not in page
    picks = [("pick", f"0|{line}"), ("pick", f"7|{line}"), ("pick", "0|ssh-ed25519 junk")]
    page = body(post(ui, "/new", [*form.items(), ("action", "use_keys"), *picks]))
    assert "1 host key(s) added" in page and page.count(line) == 1

    keyed = form | {"ssh_keys.0": line}
    page = body(post(ui, "/new", keyed))
    pending = re.search(r'name="pending" value="([^"]+)"', page)
    assert pending, page
    fingerprint = re.search(r"SHA256:[A-Za-z0-9+/]+", page)
    assert fingerprint and fingerprint.group(0) in page
    _private(tmp_path / "pw", PASSWORD + "\n")
    creds = _private(tmp_path / "creds.yaml", "lab-pw:\n  password_file: pw\n")
    start = {"pending": pending.group(1), "confirm": engagement_id, "ssh_credentials": str(creds)}
    response = post(ui, "/start", start)
    assert response.status == 303, body(response)
    assert f"/scans/{engagement_id}/" in (response.header("Location") or "")
    scan_id = (response.header("Location") or "").rsplit("/", 1)[1]
    assert _wait_for(ui, f"/api/scans/{engagement_id}/{scan_id}")["status"] == "completed"
    assert ssh_lab.auth == ["sussus-scan"]

    written = yaml.safe_load(
        (tmp_path / "engagements" / engagement_id / "engagement.yaml").read_text("utf-8")
    )
    assert written["ssh"]["targets"] == [
        {"hosts": ["127.0.0.1"], "user": "sussus-scan", "credential": "lab-pw",
         "port": ssh_lab.port, "host_keys": [line]},
    ]  # fmt: skip
    assert verify_audit_log(tmp_path / "audit" / f"{engagement_id}.jsonl").ok


# -- the session file for 'session: cookie' web targets -----------------------------------

SESSION_VALUE = "v4lue-never-logged"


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


@pytest.fixture
def cookie_port() -> Iterator[int]:
    _CookieHandler.cookies = []
    server = http.server.HTTPServer(("127.0.0.1", 0), _CookieHandler)
    thread = threading.Thread(target=server.serve_forever, args=(SERVER_POLL_S,), daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def _session_engagement(ui: UiApp, port: int) -> str:
    target = {"url": f"http://127.0.0.1:{port}/", "environment": "test", "session": "cookie"}
    data = engagement_dict(
        ["127.0.0.1"], web={"level": "passive", "auto_targets": False, "targets": [target]}
    )
    data["limits"] = dict(LOOPBACK_LIMITS)
    now = datetime.now(UTC)
    data["engagement"]["window"] = {
        "start": (now - timedelta(hours=1)).isoformat(),
        "end": (now + timedelta(hours=2)).isoformat(),
    }
    assert post(ui, "/engagements/import", {"yaml": yaml.safe_dump(data)}).status == 303
    return str(data["engagement"]["id"])


def _session_preview(ui: UiApp, engagement_id: str, port: int) -> tuple[str, str]:
    form = {"profile": "web", "ports": str(port), "skip_discovery": "on"}
    response = post(ui, f"/engagements/{engagement_id}/scan", form)
    assert response.status == 200, body(response)
    page = body(response)
    pending = re.search(r'name="pending" value="([^"]+)"', page)
    assert pending, page
    return pending.group(1), page


def _assert_no_value(tmp_path: Path) -> None:
    for path in tmp_path.rglob("*"):
        if path.is_file() and path.name != "session.txt":
            assert SESSION_VALUE.encode() not in path.read_bytes(), path


def test_a_session_target_asks_for_the_session_file(
    ui: UiApp, tmp_path: Path, cookie_port: int
) -> None:
    engagement_id = _session_engagement(ui, cookie_port)
    pending, page = _session_preview(ui, engagement_id, cookie_port)
    assert 'name="web_session_file"' in page
    assert f"http://127.0.0.1:{cookie_port}/" in page
    response = post(ui, "/start", {"pending": pending, "confirm": engagement_id})
    assert response.status == 200
    assert "Give the path of the session file" in body(response)
    assert ui.job is None and _CookieHandler.cookies == []


def test_no_session_field_without_a_session_target(ui: UiApp, http_port: int) -> None:
    form = own_system_form(http_port, web_level="passive")
    assert 'name="web_session_file"' not in body(post(ui, "/new", form))


@posix_only
def test_a_session_file_others_can_read_is_refused(
    ui: UiApp, tmp_path: Path, cookie_port: int
) -> None:
    engagement_id = _session_engagement(ui, cookie_port)
    pending, _ = _session_preview(ui, engagement_id, cookie_port)
    session = tmp_path / "session.txt"
    session.write_text(f"sid={SESSION_VALUE}\n", "utf-8")
    session.chmod(0o644)
    fields = {"pending": pending, "confirm": engagement_id, "web_session_file": str(session)}
    response = post(ui, "/start", fields)
    page = body(response)
    assert response.status == 200 and "chmod 600" in page, page
    assert str(session) in page  # the path is kept on the page; the value never is
    assert SESSION_VALUE not in page
    assert ui.job is None and _CookieHandler.cookies == []


@posix_only
def test_the_session_cookie_reaches_the_target_and_nothing_records_it(
    ui: UiApp, tmp_path: Path, cookie_port: int
) -> None:
    engagement_id = _session_engagement(ui, cookie_port)
    pending, _ = _session_preview(ui, engagement_id, cookie_port)
    session = _private(tmp_path / "session.txt", f"sid={SESSION_VALUE}; theme=dark\n")
    fields = {"pending": pending, "confirm": engagement_id, "web_session_file": str(session)}
    response = post(ui, "/start", fields)
    assert response.status == 303, body(response)
    scan_id = (response.header("Location") or "").rsplit("/", 1)[1]
    assert _wait_for(ui, f"/api/scans/{engagement_id}/{scan_id}")["status"] == "completed"
    assert f"sid={SESSION_VALUE}; theme=dark" in _CookieHandler.cookies  # positive control
    log = tmp_path / "audit" / f"{engagement_id}.jsonl"
    events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    authorized = next(e for e in events if e["event"] == "scan_authorized")
    assert authorized["data"]["session"] == {"cookie_names": ["sid", "theme"]}
    _assert_no_value(tmp_path)

    # Resume asks for the file again: an interrupted scan's page has the field.
    path = store_path_for(tmp_path / "engagements", engagement_id)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE scans SET status = 'interrupted' WHERE id = ?", (scan_id,))
    page = body(get(ui, f"/scans/{engagement_id}/{scan_id}"))
    assert 'name="web_session_file"' in page
    response = post(ui, f"/scans/{engagement_id}/{scan_id}/resume", {"confirm": engagement_id})
    assert response.status == 200
    assert "Give the path of the session file" in body(response)


# -- session cookie targets from the New-scan form ------------------------------------


class _OtherHandler(_CookieHandler):
    cookies: ClassVar[list[str | None]] = []


@pytest.fixture
def other_port() -> Iterator[int]:
    _OtherHandler.cookies = []
    server = http.server.HTTPServer(("127.0.0.1", 0), _OtherHandler)
    thread = threading.Thread(target=server.serve_forever, args=(SERVER_POLL_S,), daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def _session_form(port: int, other: int | None = None) -> dict[str, str]:
    url = f"http://127.0.0.1:{port}/"
    targets = [url] + ([f"http://127.0.0.1:{other}/"] if other else [])
    ports = ",".join(str(p) for p in ([port] + ([other] if other else [])))
    return own_system_form(
        ports,
        web_level="passive",
        web_targets="\n".join(targets),
        web_session_targets=url,
    )


def test_new_scan_form_has_the_session_targets_field(ui: UiApp) -> None:
    page = body(get(ui, "/new?profile=web"))
    assert 'name="web_session_targets"' in page


def test_new_scan_marks_a_session_target_and_asks_for_the_file(
    ui: UiApp, tmp_path: Path, cookie_port: int
) -> None:
    response = post(ui, "/new", _session_form(cookie_port))
    page = body(response)
    pending = re.search(r'name="pending" value="([^"]+)"', page)
    expect = re.search(r'data-expect="([^"]+)"', page)
    assert pending and expect, page
    assert 'name="web_session_file"' in page
    assert f"http://127.0.0.1:{cookie_port}/" in page
    assert "session: cookie" in page  # the engagement file shown on the page
    assert page.count("logs in with a session cookie") == 1  # the summary marks one target
    fields = {"pending": pending.group(1), "confirm": expect.group(1)}
    response = post(ui, "/start", fields)
    assert response.status == 200
    assert "Give the path of the session file" in body(response)
    assert ui.job is None and _CookieHandler.cookies == []
    assert not (tmp_path / "engagements").exists()


def test_new_scan_session_target_not_among_the_web_targets_is_refused(
    ui: UiApp, cookie_port: int
) -> None:
    form = _session_form(cookie_port) | {"web_session_targets": "http://127.0.0.1:1/"}
    response = post(ui, "/new", form)
    page = body(response)
    assert response.status == 200
    assert "session cookie target http://127.0.0.1:1/ is not one of the web targets" in page
    assert 'name="pending"' not in page
    # The form keeps what was typed.
    assert ">http://127.0.0.1:1/</textarea>" in page


@posix_only
def test_new_scan_sends_the_cookie_only_to_the_marked_target(
    ui: UiApp, tmp_path: Path, cookie_port: int, other_port: int
) -> None:
    pending, engagement_id = preview(ui, _session_form(cookie_port, other_port))
    session = _private(tmp_path / "session.txt", f"sid={SESSION_VALUE}\n")
    fields = {"pending": pending, "confirm": engagement_id, "web_session_file": str(session)}
    response = post(ui, "/start", fields)
    assert response.status == 303, body(response)
    scan_id = (response.header("Location") or "").rsplit("/", 1)[1]
    assert _wait_for(ui, f"/api/scans/{engagement_id}/{scan_id}")["status"] == "completed"
    assert f"sid={SESSION_VALUE}" in _CookieHandler.cookies  # positive control
    assert _OtherHandler.cookies, "the second target was not crawled"  # positive control
    assert all(c is None for c in _OtherHandler.cookies), _OtherHandler.cookies
    written = yaml.safe_load(
        (tmp_path / "engagements" / engagement_id / "engagement.yaml").read_text("utf-8")
    )
    sessions = {t["url"]: t.get("session", "none") for t in written["web"]["targets"]}
    assert sessions == {
        f"http://127.0.0.1:{cookie_port}/": "cookie",
        f"http://127.0.0.1:{other_port}/": "none",
    }
    _assert_no_value(tmp_path)


# -- excluded paths from the New-scan form ---------------------------------------------


class _LinkHandler(http.server.BaseHTTPRequestHandler):
    paths: ClassVar[list[str]] = []

    def _answer(self, with_body: bool) -> None:
        type(self).paths.append(self.path)
        links = '<a href="/private/notes">p</a> <a href="/ok">ok</a>'
        page = f"<html><head><title>t</title></head><body>{links}</body></html>".encode()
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


@pytest.fixture
def link_port() -> Iterator[int]:
    _LinkHandler.paths = []
    server = http.server.HTTPServer(("127.0.0.1", 0), _LinkHandler)
    thread = threading.Thread(target=server.serve_forever, args=(SERVER_POLL_S,), daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def test_new_scan_exclude_is_written_shown_and_never_requested(
    ui: UiApp, tmp_path: Path, link_port: int
) -> None:
    form = own_system_form(
        link_port,
        web_level="passive",
        web_targets=f"http://127.0.0.1:{link_port}/",
        web_exclude="/private/ /logout",
    )
    response = post(ui, "/new", form)
    page = body(response)
    assert "never requests /private/ /logout" in page  # the summary
    pending = re.search(r'name="pending" value="([^"]+)"', page)
    expect = re.search(r'data-expect="([^"]+)"', page)
    assert pending and expect, page
    fields = {"pending": pending.group(1), "confirm": expect.group(1)}
    response = post(ui, "/start", fields)
    assert response.status == 303, body(response)
    engagement_id = expect.group(1)
    scan_id = (response.header("Location") or "").rsplit("/", 1)[1]
    assert _wait_for(ui, f"/api/scans/{engagement_id}/{scan_id}")["status"] == "completed"
    written = yaml.safe_load(
        (tmp_path / "engagements" / engagement_id / "engagement.yaml").read_text("utf-8")
    )
    assert written["web"]["targets"][0]["exclude"] == ["/private/", "/logout"]
    assert "/ok" in _LinkHandler.paths  # positive control: the crawl followed links
    assert not [p for p in _LinkHandler.paths if p.startswith("/private/")], _LinkHandler.paths


def test_new_scan_bad_exclude_is_refused_and_kept(ui: UiApp, http_port: int) -> None:
    form = own_system_form(
        http_port,
        web_level="passive",
        web_targets=f"http://127.0.0.1:{http_port}/",
        web_exclude="private",
    )
    page = body(post(ui, "/new", form))
    assert 'name="pending"' not in page
    assert "excluded path private: write a path prefix that starts with /" in page
    assert 'value="private"' in page


def test_new_scan_exclude_per_target_only_on_that_target(
    ui: UiApp, tmp_path: Path, link_port: int, cookie_port: int
) -> None:
    link, other = f"http://127.0.0.1:{link_port}/", f"http://127.0.0.1:{cookie_port}/"
    form = own_system_form(
        f"{link_port},{cookie_port}",
        web_level="passive",
        web_targets=f"{link}\n{other}",
        web_exclude="/logout",
        web_target_exclude=f"{link} /private/",
    )
    pending, engagement_id = preview(ui, form)
    response = post(ui, "/start", {"pending": pending, "confirm": engagement_id})
    assert response.status == 303, body(response)
    scan_id = (response.header("Location") or "").rsplit("/", 1)[1]
    assert _wait_for(ui, f"/api/scans/{engagement_id}/{scan_id}")["status"] == "completed"
    written = yaml.safe_load(
        (tmp_path / "engagements" / engagement_id / "engagement.yaml").read_text("utf-8")
    )
    excludes = {t["url"]: t.get("exclude") for t in written["web"]["targets"]}
    assert excludes == {link: ["/logout", "/private/"], other: ["/logout"]}
    assert "/ok" in _LinkHandler.paths  # positive control
    assert not [p for p in _LinkHandler.paths if p.startswith("/private/")]


def test_new_scan_exclude_for_an_unknown_target_is_refused_and_kept(
    ui: UiApp, http_port: int
) -> None:
    form = own_system_form(
        http_port,
        web_level="passive",
        web_targets=f"http://127.0.0.1:{http_port}/",
        web_target_exclude="http://127.0.0.1:1/ /private/",
    )
    page = body(post(ui, "/new", form))
    assert 'name="pending"' not in page
    assert "excluded paths for http://127.0.0.1:1/: not one of the web targets" in page
    assert ">http://127.0.0.1:1/ /private/</textarea>" in page
