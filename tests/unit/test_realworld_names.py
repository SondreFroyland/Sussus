"""The weekly look at the names NVD files programs under (lab/realworld/names.py), and the
sync of its job that waits for GitHub (lab/realworld/db_sync.py)."""

from __future__ import annotations

import importlib.util
import sqlite3
import subprocess
import sys
from datetime import date
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

from sussus.vulndb.db import VulnDb
from sussus.vulndb.sources.cvelist import RELEASES_URL
from sussus.vulndb.sync import default_sources, run_sync
from tests.helpers import FakeSyncClient

REPO = Path(__file__).resolve().parents[2]


def _module(name: str) -> ModuleType:
    path = REPO / "lab" / "realworld" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"realworld_{name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


def _names() -> ModuleType:
    return _module("names")


def _database(path: Path, rows: list[tuple[str, str, str, str]]) -> sqlite3.Connection:
    """The two columns of the real tables that the script reads, for each (source, vendor,
    product, published)."""
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE cve (cve_id TEXT, published TEXT)")
    db.execute("CREATE TABLE affected (cve_id TEXT, source TEXT, vendor TEXT, product TEXT)")
    for number, (source, vendor, product, published) in enumerate(rows):
        db.execute("INSERT INTO cve VALUES (?, ?)", (f"CVE-2026-{number:04}", published))
        db.execute(
            "INSERT INTO affected VALUES (?, ?, ?, ?)",
            (f"CVE-2026-{number:04}", source, vendor, product),
        )
    db.commit()
    return db


TODAY = "2026-12-26T00:00:00.000"


@pytest.mark.parametrize(
    ("vendor", "product", "months", "found"),
    [
        ("f5", "nginx_open_source", ["10", "11"], True),  # as it happened
        ("someone", "nginx_server", ["10", "11"], True),
        ("someone", "nginx_ui", ["10", "11"], False),  # another vendor's, for nginx
        ("f5", "big-ip", ["10", "11"], False),
        ("f5", "nginx_open_source", ["11"], False),  # one can be a slip
        ("f5", "nginx_open_source", ["01", "02"], False),  # not later than ours
    ],
)
def test_a_name_that_goes_on_where_ours_has_stopped_is_found(
    tmp_path: Path, vendor: str, product: str, months: list[str], found: bool
) -> None:
    module = _names()
    db = _database(
        tmp_path / "v.sqlite",
        [
            ("nvd", "f5", "nginx", "2026-02-05T00:00:00.000"),
            ("cvelistV5", "f5", "nginx", TODAY),  # another source's name says nothing of NVD's
            *(("nvd", vendor, product, f"2026-{month}-18T00:00:00.000") for month in months),
        ],
    )
    names = module.used(db)
    assert names[("f5", "nginx")] == module.Use(date(2026, 2, 5), 1)
    assert module.moved((("f5", "nginx"),), names) == ([(vendor, product)] if found else [])


def test_the_programs_sussus_knows_are_asked_about_and_a_move_fails_the_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _names()
    groups = module.groups()
    assert (("grafana", "grafana"),) in groups  # a row of its own in products.py
    assert any(("f5", "nginx_open_source") in group for group in groups)
    assert (("joomla", "joomla!"),) in groups  # as NVD's rows have it, without the escape
    path = tmp_path / "v.sqlite"
    rows = [("nvd", *group[0], TODAY) for group in groups]
    _database(path, rows).close()
    monkeypatch.setattr(sys, "argv", ["names.py", str(path)])
    assert module.main() == 0
    assert "none has moved" in capsys.readouterr().out
    rest = [row for row in rows if row[1:3] != ("grafana", "grafana")]
    for product, said in (
        ("grafana_enterprise", "| none | grafanalabs:grafana_enterprise | 2 | 2026-12-26 |"),
        # Another word: the new name is not found, but Sussus's has no CVE left.
        ("observability_stack", "| grafana:grafana | none | not found | | |"),
    ):
        moved, summary = tmp_path / f"{product}.sqlite", tmp_path / f"{product}.md"
        _database(moved, [*rest, *(("nvd", "grafanalabs", product, TODAY),) * 2]).close()
        monkeypatch.setattr(sys, "argv", ["names.py", str(moved), "--summary", str(summary)])
        assert module.main() == 1
        assert said in summary.read_text(encoding="utf-8")


def _refused(tmp_path: Path, status: int) -> str:
    """What ``sussus db sync --source cvelist`` prints when GitHub answers with ``status``."""
    said: list[str] = []
    client = FakeSyncClient({RELEASES_URL: (status, {}, b"{}")})
    with VulnDb(tmp_path / f"{status}.sqlite") as db:
        run_sync(db, client, tmp_path / "cache", default_sources(None), ["cvelist"], said.append)
    return "\n".join([*said, "error: sync failed for: cvelist (their previous data is kept)"])


@pytest.mark.parametrize(
    ("answers", "tries", "status"),
    [
        ([403, 0], 2, 0),
        ([429, 403, 0], 3, 0),
        ([403, 403, 403], 3, 3),  # three at most
        ([500], 1, 3),  # another failure waits for nothing
        ([403, 502], 2, 3),
        ([0], 1, 0),
    ],
)
def test_a_sync_waits_only_for_github_s_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answers: list[int], tries: int, status: int
) -> None:
    module = _module("db_sync")
    given = iter(answers)
    waited: list[float] = []
    asked: list[tuple[str, str]] = []

    def run(db: str, source: str) -> tuple[int, str]:
        asked.append((db, source))
        code = next(given)
        return (3, _refused(tmp_path, code)) if code else (0, "[cvelist] updated: 1 record(s).")

    monkeypatch.setattr(module, "run", run)
    assert module.sync("v.sqlite", "cvelist", waited.append) == status
    assert asked == [("v.sqlite", "cvelist")] * tries
    assert waited == [600] * (tries - 1)


def test_a_sync_is_run_as_the_program_and_its_words_are_printed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _module("db_sync")
    script = "import sys; print(*sys.argv[1:]); print('no', file=sys.stderr); sys.exit(3)"
    start = subprocess.Popen

    def popen(command: list[str], **options: Any) -> subprocess.Popen[str]:
        return start([sys.executable, "-c", script, *command], **options)

    monkeypatch.setattr(module.subprocess, "Popen", popen)
    monkeypatch.setattr(module, "WAIT", 0)
    monkeypatch.setattr(sys, "argv", ["db_sync.py", "v.sqlite", "cvelist", "eol"])
    assert module.main() == 3
    said = capsys.readouterr().out.splitlines()
    asked = [f"sussus db sync --source {source} --db v.sqlite" for source in ("cvelist", "eol")]
    assert sorted(said) == ["no", "no", *asked]


def test_the_job_leaves_time_to_wait() -> None:
    """The CVE List is the only source on GitHub's limited address, and is synced this way."""
    module = _module("db_sync")
    workflow = (REPO / ".github/workflows/realworld.yml").read_text("utf-8")
    for name, job in yaml.safe_load(workflow)["jobs"].items():
        runs = " ".join(str(step.get("run", "")) for step in job["steps"])
        matrix = str(job.get("strategy", ""))
        if "cvelist" in runs + matrix:
            assert name == "names" and "db_sync.py work/vulndb.sqlite cvelist" in runs
            assert job["timeout-minutes"] >= 25 + module.WAIT * (module.TRIES - 1) // 60
