"""The weekly comparison of program versions (lab/realworld/programs.py) covers what
web-product can read, and its verdict on a version is right. No container runs here."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

from sussus.plugins.loader import load_plugins
from sussus.plugins.programs import ProgramCheck
from sussus.recognition.products import PRODUCTS

REPO = Path(__file__).parents[2]
# Rows with a version that the weekly check does not start: no public image, an image that
# needs a licence, a database or the Docker socket, or a device.
NOT_STARTED = {
    "Atlassian Bamboo",
    "Atlassian Bitbucket",
    "Atlassian Confluence",
    "Atlassian Jira",
    "Cacti",
    "Dozzle",
    "MikroTik RouterOS",
    "UniFi Network",
}
# Programs with checks of their own that it does not start: it takes a configuration file
# before AdGuard Home says who it is, Dozzle needs the Docker socket, and Cacti has no
# image of its own.
CHECKED_ELSEWHERE = {"AdGuard Home", "Cacti", "Dozzle"}


def _programs() -> ModuleType:
    path = REPO / "lab" / "realworld" / "programs.py"
    spec = importlib.util.spec_from_file_location("realworld_programs", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


def test_every_row_with_a_version_is_compared_or_listed_as_left_out() -> None:
    module = _programs()
    started = {program.name: program for program in module.PROGRAMS.values()}
    rows = {row.name for row in PRODUCTS if row.versions}
    assert set(started) >= rows - NOT_STARTED
    assert rows >= NOT_STARTED and not set(started) & NOT_STARTED
    # The others are there for their checks.
    assert {name for name in started if started[name].limit == module.NOT_READ} == set(
        started
    ) - rows


def test_every_program_with_checks_is_started_or_listed_as_left_out() -> None:
    checks = {
        plugin.meta.id: plugin.spec.program
        for plugin in load_plugins()
        if isinstance(plugin, ProgramCheck)
    }
    started = {program.name: program for program in _programs().PROGRAMS.values()}
    assert set(checks.values()) - set(started) == CHECKED_ELSEWHERE
    for name, program in started.items():
        # A finding is expected of the program's own checks only.
        assert {checks[check] for check in program.weak} <= {name}


def test_the_workflow_starts_each_program_once() -> None:
    workflow = yaml.safe_load(
        (REPO / ".github" / "workflows" / "realworld.yml").read_text(encoding="utf-8")
    )
    jobs = workflow["jobs"]["programs"]["strategy"]["matrix"]["include"]
    started = [name for job in jobs for name in job["programs"].split()]
    assert sorted(started) == sorted(_programs().PROGRAMS)


@pytest.mark.parametrize(
    ("read", "own", "same"),
    [
        ("13.4.1", "grafana version 13.4.1", True),
        ("2.63.23", "File Browser v2.63.23/e8a388f8", True),
        ("12.4.0", "Jellyfin.Server 12.4.0.0", True),
        ("3.99.2", "sonatype-nexus-repository-3.99.2-01.jar", True),
        ("9.20.0", "9.20", True),
        ("2.596", "2.596", True),
        ("13.4", "grafana version 13.4.1", False),
        ("13.4.1", "grafana version 13.4.10", False),
        ("3.4.1", "grafana version 13.4.1", False),
        ("4.1", "grafana version 13.4.1", False),
        ("2026.11.5", "Vaultwarden 1.38.0", False),
        ("1.7.7", "", False),
        ("1.35.1", "/mailpit v1.35.1 compiled with go1.27.5", True),
        ("1.27.5", "/mailpit v1.35.1 compiled with go1.27.5", False),
        ("5.0.0", "influxd 2.10.3 (git: ec9dcde5d6)", False),
        ("5.0.0", "dev1.5", False),
    ],
)
def test_a_version_is_the_same_only_when_the_program_gives_it_whole(
    read: str, own: str, same: bool
) -> None:
    assert _programs().same_version(read, own) is same


def test_the_profile_runs_every_check_of_a_program() -> None:
    profile = yaml.safe_load(
        (REPO / "lab" / "realworld" / "profiles" / "programs.yaml").read_text(encoding="utf-8")
    )
    checks = {p.meta.id for p in load_plugins() if isinstance(p, ProgramCheck)}
    assert set(profile["checks"]["include"]) == checks | {"web-product"}


def test_a_check_that_cannot_tell_fails_also_where_another_finds_a_weakness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _programs()
    answers: list[Any] = []

    def docker(*args: str, **_: object) -> str:
        if args[0] == "inspect":
            return "true" if "Running" in args[2] else "10.0.0.2"
        return "TeamCity 2026.1.1" if args[0] == "exec" else ""

    monkeypatch.setattr(module, "docker", docker)
    monkeypatch.setattr(module, "scan", lambda *_: answers[0])
    monkeypatch.setattr(module, "WAIT", 0.05)
    monkeypatch.setattr(module, "PAUSE", 0.01)
    program = module.PROGRAMS["teamcity"]
    known = frozenset(program.weak)
    named = ("TeamCity 2026.1.1 recognised",)
    for said, right, remark in (
        (module.Said(named, known), True, ""),
        (
            module.Said(named, known, frozenset({"teamcity-guest-login"})),
            False,
            "cannot tell: teamcity-guest-login",
        ),
        (module.Said(named, frozenset()), False, "weaknesses found: none; expected: "),
        (module.Said(failed="stopped"), False, "stopped"),
    ):
        answers[:] = [said]
        ok, _, _, why = module.check(tmp_path, "teamcity", program)
        assert (ok, why.startswith(remark)) == (right, True), why


def test_a_named_program_whose_start_page_is_a_503_is_not_unsure() -> None:
    """TeamCity's first start: ``web-product`` names it and leaves a gap (HTTP 503)."""
    run = {"plugin_id": "web-product", "status": "no_result"}
    found = {"plugin_id": "web-product", "title": "TeamCity 2026.3.1 recognised"}
    weak = {"plugin_id": "teamcity-setup-open", "title": ""}
    unsure = {"plugin_id": "teamcity-guest-login", "status": "no_result"}
    module = _programs()
    said = module.read({"check_runs": [run], "findings": [found, weak]})
    assert said == module.Said((found["title"],), frozenset({"teamcity-setup-open"}))
    assert module.read({"check_runs": [run, unsure], "findings": []}).unsure == {
        "teamcity-guest-login"
    }
