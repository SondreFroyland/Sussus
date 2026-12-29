"""The weekly check runs the report's own command for a host's updates, restarts it and scans it
again (lab/realworld/update_check.py)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parents[2]
SCRIPT = ROOT / "lab" / "realworld" / "update_check.py"
COMMAND = "apt-get update && apt-get upgrade --with-new-pkgs"
LISTING = (
    "Listing...\n"
    "linux-image-amd64/stable-security 6.1.195-1 amd64 [upgradable from: 6.1.94-1]\n"
    "tzdata/stable-updates 2026c-0 all [upgradable from: 2026a-0]\n"
)


@pytest.fixture
def check(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    spec = importlib.util.spec_from_file_location("realworld_update_check", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def report(*findings: tuple[str, str], command: str = COMMAND) -> dict[str, Any]:
    return {
        "findings": [{"plugin_id": plugin_id, "title": title} for plugin_id, title in findings],
        "action_list": {
            "actions": [
                {"key": "ssh-algorithms", "groups": [{"command": None}]},
                {"key": "packages", "groups": [{"kind": "update", "command": command}]},
            ]
        },
        "ssh_hosts": [
            {
                "status": "ok",
                "inventory_complete": True,
                "package_summary": {"command": COMMAND},
                "packages": [
                    ["linux-image-amd64", "6.1.94-1", "amd64", "linux-signed-amd64", "6.1.94+1"],
                    ["tzdata", "2026a-0", "all", "tzdata", "2026a-0"],
                    ["vim", "2:9.0.1378-2", "amd64", "vim", "2:9.0.1378-2"],
                ],
            }
        ],
    }


def test_the_command_is_the_reports_own(check: ModuleType) -> None:
    assert check.command(report()) == COMMAND
    with pytest.raises(ValueError, match="two commands"):
        check.command(report(command="apt-get upgrade"))
    # A package that could not be compared has a group of its own, without a command.
    compare = {"kind": "find", "command": None, "advice": "Compare these packages."}
    some = report()
    some["action_list"]["actions"][1]["groups"].append(compare)
    assert check.command(some) == COMMAND
    some["action_list"]["actions"][1]["groups"] = [compare]
    with pytest.raises(ValueError, match="not enough values"):
        check.command(some)


def test_the_list_asks_for_the_restart_alone(check: ModuleType) -> None:
    missing = "Security updates missing: {} (installed 1, fixed in 2)"
    kernel = ("ssh-package-update", missing.format("linux"))
    after = report(kernel)
    after["ssh_hosts"][0]["matching"] = {"kernel_source": "linux"}
    assert check.restart(after)  # the command is still there
    alone = {"kind": "update", "command": None, "advice": "Restart."}
    after["action_list"]["actions"][1]["groups"] = [alone]
    assert check.restart(after) == []
    after["action_list"]["actions"][1]["groups"] = [alone | {"kind": "find"}]
    assert check.restart(after)
    more = report(kernel, ("ssh-package-update", missing.format("vim")))
    more["ssh_hosts"][0]["matching"] = {"kernel_source": "linux"}
    assert check.restart(more) == []


def test_what_must_not_be_left(check: ModuleType) -> None:
    missing = "Security updates missing: {} (installed 1, fixed in 2)"
    reboot = ("kernel-reboot-pending", "Reboot pending: kernel 2 installed, 1 running")
    kernel = ("ssh-package-update", missing.format("linux"))  # as Sussus names the source
    vim = ("ssh-package-update", missing.format("vim"))
    assert check.left(report(vim), LISTING) == []  # apt has nothing for it
    assert check.left(report(reboot), LISTING) == [reboot[1]]
    assert check.left(report(kernel, vim), LISTING) == [f"apt still offers it: {kernel[1]}"]
    assert check.left(report(), "") == ["apt did not answer: its list has no first line"]
    unread = report()
    unread["ssh_hosts"][0]["inventory_complete"] = False
    assert check.left(unread, LISTING)


def test_the_step_fails_when_something_is_left(tmp_path: Path) -> None:
    (tmp_path / "pm.txt").write_text(LISTING, encoding="utf-8")
    for findings, status in (
        ((), 0),
        ((("kernel-reboot-pending", "Reboot pending: kernel 2 installed, 1 running"),), 1),
    ):
        path = tmp_path / "report.json"
        path.write_text(json.dumps(report(*findings)), encoding="utf-8")
        ran = subprocess.run(
            [sys.executable, SCRIPT, "after", path, tmp_path / "pm.txt"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert ran.returncode == status, ran.stderr


def test_the_workflow_uses_it() -> None:
    text = (ROOT / ".github/workflows/realworld.yml").read_text(encoding="utf-8")
    steps = yaml.safe_load(text)["jobs"]["vm"]["steps"]
    runs = [str(step.get("run")) for step in steps]
    (before,) = [n for n, run in enumerate(runs) if "update_check.py command" in run]
    (after,) = [n for n, run in enumerate(runs) if "update_check.py after" in run]
    assert after == before + 1 and "boot_id" in runs[after]
    assert "expect_finding.py work/report-2.json kernel-reboot-pending" in runs[before]
