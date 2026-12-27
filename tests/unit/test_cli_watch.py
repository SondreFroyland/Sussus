"""The command ``sussus watch`` (docs/new-cves.md section 5)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from sussus.cli.main import app
from sussus.discovery.models import Host, Service
from sussus.findings.models import ComponentSeen
from sussus.store.db import EngagementStore
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import Metric
from tests.helpers import engagement_dict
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
    store.update_scan_info(scan, vulndb=[], matching="x", ports="1-65535")
    store.set_scan_status(scan, "completed")
    store.close()
    with VulnDb(tmp_path / "v.sqlite") as db:
        metric = Metric("nvd", "3.1", V31, 9.8)
        add(db, "CVE-2026-1001", nvd("grafana", "grafana", end_excl="9.5.4"), metrics=(metric,))
        with db.transaction():
            db.set_sync_state("nvd", cursor={}, records=1)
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
    assert "without a database" not in second.output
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
