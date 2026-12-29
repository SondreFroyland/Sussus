"""Try the report's own command for a host's updates (docs/realworld-check.md).

usage: update_check.py command REPORT.json
       update_check.py restart REPORT.json
       update_check.py after REPORT.json APT_LIST

``command`` prints the command that the report gives the host, as a reader finds it: the list of
actions and the host's package summary must say the same.

``restart`` reads the report of the scan after the command, before the restart. The list must then
ask for the restart alone, unless a finding about another package is left.

``after`` reads the report of the scan after the command and a restart, and ``apt list
--upgradable`` from then. Exit 1 when the restart is still asked for, or when a package finding is
left that apt can still update: then the command did not do what the report says it does. A
finding that apt has nothing for is the advisory data's, and is only printed.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from compare import all_updates

from sussus.matching.distro import finding_package


def groups(report: dict[str, Any]) -> list[dict[str, Any]]:
    """What the list says of the packages."""
    actions = report["action_list"]["actions"]
    return [g for action in actions if action["key"] == "packages" for g in action["groups"]]


def command(report: dict[str, Any]) -> str:
    (host,) = report["ssh_hosts"]
    # A group without a command is about packages that could not be compared.
    (said,) = {str(group["command"]) for group in groups(report) if group["command"]}
    if said != host["package_summary"]["command"]:
        raise ValueError("the report gives two commands for one host")
    return said


def restart(report: dict[str, Any]) -> list[str]:
    (host,) = report["ssh_hosts"]
    kernel = host["matching"]["kernel_source"]
    titles = [f["title"] for f in report["findings"] if f["plugin_id"] == "ssh-package-update"]
    others = [title for title in titles if finding_package(title) != kernel]
    asked = [group for group in groups(report) if group["kind"] == "update"]
    said = [group["advice"] for group in asked if group["command"] is None]
    for line in [*others, *said]:
        print(line)  # noqa: T201
    return [] if others or said else ["the list does not ask for the restart alone"]


def left(report: dict[str, Any], listing: str) -> list[str]:
    """What the command and the restart should have taken care of, and did not."""
    if not listing.startswith("Listing"):
        return ["apt did not answer: its list has no first line"]
    (host,) = report["ssh_hosts"]
    if host.get("status") != "ok" or not host.get("inventory_complete"):
        return ["the scan after the restart did not read the packages"]
    offered = all_updates("apt", listing)
    kernel = (host.get("matching") or {}).get("kernel_source") or "linux"
    names = set(offered)
    for name, _version, _arch, source, _source_version in host.get("packages") or []:
        if name in offered:
            names.add(source or name)
            if source.startswith(("linux-signed", "linux-meta")):  # as compare.py has it
                names.add(kernel)
    problems = []
    for finding in report.get("findings") or []:
        if finding["plugin_id"] == "kernel-reboot-pending":
            problems.append(finding["title"])
        elif finding["plugin_id"] == "ssh-package-update":
            if finding_package(finding["title"]) in names:
                problems.append(f"apt still offers it: {finding['title']}")
            else:
                print(f"apt has nothing for it: {finding['title']}")  # noqa: T201
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("command", "restart", "after"))
    parser.add_argument("report", type=Path)
    parser.add_argument("apt_list", type=Path, nargs="?")
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    if args.mode == "command":
        print(command(report))  # noqa: T201
        return 0
    if args.mode == "restart":
        problems = restart(report)
    else:
        problems = left(report, args.apt_list.read_text(encoding="utf-8"))
    for problem in problems:
        print(problem, file=sys.stderr)  # noqa: T201
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
