"""A new check, added in its own directory, runs end to end without a core change.

One YAML and one Python plugin with Norwegian texts go into a plugin directory.
A live scan (127.0.0.1 only) finds what they look for, the report shows their
Norwegian texts in HTML, JSON and CSV, and the plugin import check accepts
them like any other plugin from outside the package. Python plugin code only
loads with --trust-plugin-code, and the audit log records each file's hash.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from sussus.cli.main import app
from sussus.store.db import EngagementStore
from tests.helpers import LOOPBACK_LIMITS, SERVER_POLL_S, engagement_dict

runner = CliRunner()
ENGAGEMENT_ID = "LAB-2026-001"
MARKER = "sussus-e2e-marker"


class _Handler(http.server.BaseHTTPRequestHandler):
    requests: list[str] = []  # noqa: RUF012 (one server per test)

    def do_GET(self) -> None:
        _Handler.requests.append(f"GET {self.path} {self.headers.get('User-Agent', '')}")
        found = self.path in ("/e2e-yaml.txt", "/e2e-python.txt")
        body = f"{MARKER} {self.path}\n".encode() if found else b"no\n"
        self.send_response(200 if found else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        pass


@pytest.fixture
def port() -> Iterator[int]:
    _Handler.requests = []
    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, args=(SERVER_POLL_S,), daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


YAML_PLUGIN = """\
meta:
  id: e2e-yaml-check
  name: End-to-end YAML check
  category: web
  severity: info
  description: A test file that only this test's web server serves is readable.
  remediation: Nothing to do; this check exists for the end-to-end test.
  references: [https://example.invalid/e2e-yaml]
  applies_to:
    ports: [{port}]
  translations:
    nb:
      name: Ende-til-ende-kontroll i YAML
      description: En testfil som bare denne testens webserver leverer, kan leses.
      remediation: Ingenting å gjøre; kontrollen finnes for ende-til-ende-testen.
probe:
  http: {{method: GET, paths: [/e2e-yaml.txt]}}
match:
  status: [200]
  body_contains: ["{marker}"]
report:
  summary: "{{request}} answered {{status}}"
  excerpt: body
  confidence: confirmed
"""

PYTHON_PLUGIN = """\
from __future__ import annotations

from sussus.plugins.api import (
    AppliesTo,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
)


class EndToEnd(Plugin):
    meta = PluginMeta(
        id="e2e-python-check",
        name="End-to-end Python check",
        category="web",
        severity=Severity.INFO,
        description="A second test file that only this test's web server serves is readable.",
        remediation="Nothing to do; this check exists for the end-to-end test.",
        references=("https://example.invalid/e2e-python",),
        applies_to=AppliesTo(ports=({port},)),
        translations={{
            "nb": LocalizedText(
                name="Ende-til-ende-kontroll i Python",
                description="En annen testfil som bare testens webserver leverer, kan leses.",
                remediation="Ingenting å gjøre; kontrollen finnes for ende-til-ende-testen.",
            )
        }},
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("GET", "/e2e-python.txt")
        if response.status != 200 or "{marker}" not in response.text:
            return []
        seen = "GET /e2e-python.txt returned the marker"
        return [Observation(summary=seen, excerpt=response.text)]


PLUGIN = EndToEnd()
"""


def _write(tmp_path: Path, port: int) -> tuple[Path, Path]:
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    (plugins / "e2e_yaml_check.yaml").write_text(
        YAML_PLUGIN.format(port=port, marker=MARKER), encoding="utf-8"
    )
    (plugins / "e2e_python_check.py").write_text(
        PYTHON_PLUGIN.format(port=port, marker=MARKER), encoding="utf-8"
    )
    data = engagement_dict(["127.0.0.1"])
    data["limits"] = dict(LOOPBACK_LIMITS)
    now = datetime.now(UTC)
    data["engagement"]["window"] = {
        "start": (now - timedelta(hours=1)).isoformat(),
        "end": (now + timedelta(hours=1)).isoformat(),
    }
    engagement = tmp_path / "engagement.yaml"
    engagement.write_text(yaml.safe_dump(data), encoding="utf-8")
    return plugins, engagement


def test_a_new_plugin_directory_runs_end_to_end(tmp_path: Path, port: int) -> None:
    plugins, engagement = _write(tmp_path, port)
    data = tmp_path / "data"
    trust = ("--plugin-dir", str(plugins), "--trust-plugin-code")
    listed = runner.invoke(app, ["plugins", "list", *trust])
    assert listed.exit_code == 0, listed.output
    assert "e2e-yaml-check" in listed.output and "e2e-python-check" in listed.output

    base = ["scan", str(engagement), "--engine", "connect", "--ports", str(port),
            "--skip-discovery", "--confirm-authorization", ENGAGEMENT_ID,
            "--audit-dir", str(tmp_path / "audit"), "--data-dir", str(data)]  # fmt: skip
    # Python plugin code runs in the scanner: without the flag nothing loads or runs.
    refused = runner.invoke(app, [*base, "--plugin-dir", str(plugins)])
    assert refused.exit_code == 2
    assert "--trust-plugin-code" in refused.output
    assert _Handler.requests == []
    assert not (tmp_path / "audit").exists()

    scan = runner.invoke(app, [*base, *trust])
    assert scan.exit_code == 0, scan.output
    scan_id = scan.output.split("Scan id    : ")[1].split()[0]
    # The checks spoke through the guarded client, with the engagement's User-Agent.
    assert {r.split()[1] for r in _Handler.requests} == {"/e2e-yaml.txt", "/e2e-python.txt"}
    assert all("security@scanner.test" in r for r in _Handler.requests)

    # The audit log names every external plugin file with the hash of what ran.
    log = tmp_path / "audit" / f"{ENGAGEMENT_ID}.jsonl"
    authorized = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
    assert authorized["event"] == "scan_authorized"
    assert sorted(authorized["data"]["external_plugins"], key=lambda e: e["file"]) == [
        {"file": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        for path in sorted(plugins.glob("e2e_*"))  # not the __pycache__ the import leaves
    ]

    store = EngagementStore(data / ENGAGEMENT_ID / "engagement.sqlite")
    findings = {f.plugin_id: f for f in store.findings(scan_id)}
    runs = {(r.plugin_id, r.status) for r in store.check_runs(scan_id)}
    store.close()
    assert {"e2e-yaml-check", "e2e-python-check"} <= findings.keys()
    assert {("e2e-yaml-check", "ran"), ("e2e-python-check", "ran")} <= runs
    for plugin_id in ("e2e-yaml-check", "e2e-python-check"):
        finding = findings[plugin_id]
        assert MARKER in finding.evidence.excerpt
        assert finding.severity_source and finding.confidence.value == "confirmed"

    out = tmp_path / "reports"
    report = runner.invoke(
        app,
        ["report", str(engagement), *trust, "--data-dir", str(data), "--out", str(out),
         "--lang", "nb"],
    )  # fmt: skip
    assert report.exit_code == 0, report.output
    stem = out / f"{ENGAGEMENT_ID}-{scan_id}-nb"
    html = stem.with_suffix(".html").read_text(encoding="utf-8")
    document = json.loads(stem.with_suffix(".json").read_text(encoding="utf-8"))
    csv_text = stem.with_suffix(".csv").read_bytes().decode("utf-8-sig")
    for name in ("Ende-til-ende-kontroll i YAML", "Ende-til-ende-kontroll i Python"):
        assert name in html
        assert name in json.dumps(document, ensure_ascii=False)
        assert name in csv_text

    # Without the plugin directory the report still renders, in English.
    english = runner.invoke(
        app,
        ["report", str(engagement), "--data-dir", str(data), "--out", str(out / "en"),
         "--lang", "nb", "--format", "html"],
    )  # fmt: skip
    assert english.exit_code == 0, english.output
    fallback = (out / "en" / f"{ENGAGEMENT_ID}-{scan_id}-nb.html").read_text(encoding="utf-8")
    assert "End-to-end YAML check" in fallback
    assert "Ende-til-ende-kontroll i YAML" not in fallback
