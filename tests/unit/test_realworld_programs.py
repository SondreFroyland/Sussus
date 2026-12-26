"""The weekly comparison of program versions (lab/realworld/programs.py) covers what
web-product can read, and its verdict on a version is right. No container runs here."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest
import yaml

from sussus.recognition.products import PRODUCTS

REPO = Path(__file__).parents[2]
# Rows with a version that the weekly check does not start: no public image, an image that
# needs a licence, a database or the Docker socket, or a device.
NOT_STARTED = {
    "Apache Superset",
    "Atlassian Bamboo",
    "Atlassian Bitbucket",
    "Atlassian Confluence",
    "Atlassian Jira",
    "Cacti",
    "Dozzle",
    "HedgeDoc",
    "MikroTik RouterOS",
    "UniFi Network",
}


def _programs() -> ModuleType:
    path = REPO / "lab" / "realworld" / "programs.py"
    spec = importlib.util.spec_from_file_location("realworld_programs", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


def test_only_a_program_with_a_known_limit_may_go_unrecognised() -> None:
    programs = _programs().PROGRAMS
    assert {key for key, program in programs.items() if program.unnamed} == {"vault"}
    assert all(program.limit for program in programs.values() if program.unnamed)


def test_every_row_with_a_version_is_compared_or_listed_as_left_out() -> None:
    compared = {program.name for program in _programs().PROGRAMS.values()}
    rows = {row.name for row in PRODUCTS if row.versions}
    assert compared == rows - NOT_STARTED
    assert rows >= NOT_STARTED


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
