"""Compare what Sussus and Windows itself say of a Windows machine.

usage: windows_compare.py AGENT.json VULNDB.sqlite --report REPORT.json [--build BUILD]
       windows_compare.py AGENT.json VULNDB.sqlite --registry DIR --expect-missing
       windows_compare.py --settings SETTINGS.json --report REPORT.json [--expect-weak]
       windows_compare.py --write-registry-commands FILE

**What it misses.** AGENT.json is windows_agent.ps1's answer. Sussus's comes from a scan over
SSH (--report), or from the registry answers of an image in DIR (--registry), which its own
reader and rule judge here, without a login.

Two updates are compared, Windows' own and .NET Framework's, each by one question: is a
security update missing? The KB numbers are shown, not compared: the agent can offer an
earlier update that must come first, and names .NET Framework's by another number.

- ``both`` / ``neither``: they agree.
- ``matcher``: only the agent says so, and the database has a later fix for the release, or
  names the offered KB. Sussus should have reported it: the run fails.
- ``data``: only the agent says so, and the database has nothing later. Microsoft's data lags
  its updates, or the update fixes no flaw it names.
- ``only-sussus``: Sussus reports an update that the agent does not offer: the run fails.
- ``restart``: Sussus reports it, and says that the update waits for a restart.

Exit status: 0 when neither product is ``matcher`` or ``only-sussus`` and nothing kept the two
from being compared; 1 otherwise. ``--expect-missing`` also fails a machine that lacks
nothing: it is there to show that a missing update is found.

**Its settings** (level ``config``). SETTINGS.json is windows_settings.ps1's answer: what
Windows' own tools say, as an administrator. Exit status 0 when Sussus read every setting and
has the findings that this answer gives, and no other. ``--expect-weak`` also fails a machine
where nothing is weak.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sussus.net.ssh import COMMANDS, CommandOutput
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import WindowsFix

FINDINGS = {"windows": "windows-update-missing", "dotnet": "windows-dotnet-missing"}
NAMES = {"windows": "Windows", "dotnet": ".NET Framework"}
# Of an image only the updates are compared: its settings are changed for containers.
IMAGE_COMMANDS = [
    c for c in COMMANDS.values() if c.platform == "windows" and c.level == "inventory"
]
ADDRESS = "192.0.2.1"  # documentation address: an image has none

# "2026-12 Cumulative Update for Microsoft server operating system version 21H2 for x64-based
# Systems (KB5143584)", and since 2026 "2026-12 Security Update (KB5143580) (26100.34034)".
_WINDOWS_TITLE = re.compile(
    r"Cumulative Update for (?:Windows|Microsoft server operating system)\b"
    r"|^\d{4}-\d{2} (?:Security |Cumulative )?Update \(KB\d+\) \(\d+\.\d+\)$"
)
_ROLLUP = re.compile(r"Package_for_DotNetRollup(_481|)~[^~]*~[^~]*~[^~]*~10\.0\.(\d+)\.\d+")
_DOTNET = {"": "dotnet-4.8", "_481": "dotnet-4.8.1"}  # on Windows Server 2022 and 2025


def product(update: Mapping[str, Any]) -> str:
    """Which of the two an offered update belongs to; "" for anything else."""
    title = str(update["title"])
    if update.get("optional") or "Preview" in title:
        return ""  # no security fix that the next monthly update does not bring
    if ".NET Framework" in title:
        return "dotnet"
    return "windows" if _WINDOWS_TITLE.search(title) else ""


def later_fix(
    which: str, rows: Sequence[WindowsFix], info: Mapping[str, Any], kbs: set[str]
) -> bool:
    """Whether the data has a fix the machine lacks. On purpose simpler than the matcher:
    any row with a higher number than the installed one, whatever kind of update it is."""
    if any(r.kb in kbs for r in rows):
        return True
    if which == "windows":
        revision = info.get("revision") or 0
        return any(r.revision > revision for r in rows if not r.kind.startswith("dotnet"))
    # The version comes from the package's name: an update without a security fix is not in
    # the data. With two versions in the list the older one is a leftover.
    found = [m for p in info.get("packages") or () if (m := _ROLLUP.fullmatch(p))]
    kind, newest = max(((_DOTNET[m[1]], int(m[2])) for m in found), default=("", 0))
    return any(r.revision > newest for r in rows if r.kind == kind)


@dataclass(frozen=True, slots=True)
class Side:
    """What Sussus says of the machine: a host record as in a report, and its findings."""

    record: Mapping[str, Any]
    findings: Mapping[str, Mapping[str, Any]]  # plugin id -> finding


def from_report(path: Path) -> Side:
    report = json.loads(path.read_text(encoding="utf-8"))
    (host,) = report["ssh_hosts"]
    return Side(host, {f["plugin_id"]: f for f in report["findings"] if f["host"] == host["host"]})


class _Answers:
    """A session that answers from the files registry.cmd wrote."""

    platform = "windows"
    host_key = "none (an image, read without a login)"

    def __init__(self, folder: Path) -> None:
        self._folder = folder

    async def run(self, command_id: str) -> CommandOutput:
        output = (self._folder / f"{command_id}.txt").read_bytes()
        status = int((self._folder / f"{command_id}.exit").read_text(encoding="ascii"))
        return CommandOutput(status, output, truncated=False, seconds=0.0)


def from_registry(folder: Path, db: VulnDb) -> Side:
    """The same reader and rule as after a login, on the answers of an image."""
    from sussus.discovery.models import Host, Service
    from sussus.engagement.ssh import SshLimits, SshPlan, SshTarget
    from sussus.matching.windows_missing import MsrcData, windows_match
    from sussus.ssh.stage import SshStage

    target = SshTarget(hosts=(ADDRESS,), user="sussus-scan", credential="none")

    class Login:
        plan = SshPlan("inventory", (target,), None, SshLimits())

        def identity(self, credential: str) -> str:
            return "none"

        @asynccontextmanager
        async def login(self, *_: Any, **__: Any) -> AsyncIterator[_Answers]:
            yield _Answers(folder)

    host = Host(address=ADDRESS, services=(Service(port=22, name="ssh"),))
    result = asyncio.run(SshStage(Login(), frozenset()).run(host))
    match, _ = windows_match(MsrcData(db), result, datetime.now(UTC))
    record = {**result.record(), "matching": match.record()}
    return Side(record, {f.plugin_id: f.model_dump(mode="json") for f in match.findings})


def problems(agent: Mapping[str, Any], side: Side) -> list[str]:
    """What keeps the two from being compared."""
    record, found = side.record, []
    if agent.get("result") != 2 or agent.get("error"):
        found.append(
            f"Microsoft's update agent gave no answer (result {agent.get('result')}:"
            f" {agent.get('error') or 'no error text'})"
        )
    if record.get("status") != "ok":
        return [*found, f"login status {record.get('status')}: {record.get('notes')}"]
    if not record.get("inventory_complete"):
        found.append(f"incomplete inventory: {record.get('notes')}")
    windows = record.get("windows") or {}
    read = f"{windows.get('build')}.{windows.get('revision')}"
    if read != agent.get("build"):
        found.append(f"Sussus read build {read}, the machine says {agent.get('build')}")
    matching = record.get("matching") or {}
    for which, key in (("windows", "updates"), ("dotnet", "dotnet")):
        judged = matching.get(key) or {}
        if not judged.get("checked"):
            found.append(f"{NAMES[which]} was not judged: {judged.get('reason', 'no record')}")
    return found


def classify(
    which: str, agent: Mapping[str, Any], side: Side, rows: Sequence[WindowsFix]
) -> tuple[str, list[str]]:
    """The class of one product, and the agent's titles."""
    offered = [u for u in agent["updates"] if product(u) == which]
    titles = [str(u["title"]) for u in offered]
    if FINDINGS[which] in side.findings:
        if offered:
            return "both", titles
        updates = (side.record.get("matching") or {}).get("updates") or {}
        waits = which == "windows" and updates.get("waiting") is not None
        return ("restart" if waits else "only-sussus"), titles
    if not offered:
        return "neither", titles
    kbs = {str(kb) for u in offered for kb in u["kbs"]}
    windows = side.record.get("windows") or {}
    return ("matcher" if later_fix(which, rows, windows, kbs) else "data"), titles


def write_registry_commands(path: Path) -> None:
    """registry.cmd: each command of the table, its output and its exit status in files."""
    lines = ["@echo off", "cd /d %~dp0"]
    for command in IMAGE_COMMANDS:
        lines.append(f"{command.text} > {command.id}.txt 2> nul")
        lines.append(f"> {command.id}.exit echo %errorlevel%")
    path.write_bytes(("\r\n".join([*lines, "exit /b 0"]) + "\r\n").encode("ascii"))


def compare(agent: Mapping[str, Any], side: Side, db: VulnDb, label: str) -> tuple[bool, str]:
    """Whether the machine passes, and the summary."""
    release = str((side.record.get("matching") or {}).get("release") or "").split(":")[-1]
    # Microsoft names no processor for a server; the check has x64 machines only.
    rows = db.windows_fixes(release, "" if release.startswith("server-") else "x64")
    wrong = problems(agent, side)
    lines = [f"### {label}: {(side.record.get('os') or {}).get('pretty_name', '?')}", ""]
    lines += [f"- build {agent.get('build')}; the agent asked {agent.get('source')},"
              f" {agent.get('seconds')} s"]  # fmt: skip
    failed = bool(wrong)
    for which, plugin in FINDINGS.items():
        kind, titles = classify(which, agent, side, rows)
        failed |= kind in ("matcher", "only-sussus")
        finding = side.findings.get(plugin)
        mark = "**fail**, " if kind in ("matcher", "only-sussus") else ""
        lines.append(f"- {NAMES[which]}: {mark}`{kind}`")
        lines += [f"  - agent: {title}" for title in titles]
        if finding is not None:
            lines.append(f"  - Sussus: {finding['title']}. {finding['remediation']}")
    others = [str(u["title"]) for u in agent["updates"] if not product(u)]
    if others:
        lines.append(f"- also offered, not compared: {'; '.join(others)}")
    lines += [f"- **problem**: {p}" for p in wrong]
    return not failed, "\n".join([*lines, ""])


def weak_settings(admin: Mapping[str, Any]) -> dict[str, bool]:
    """The findings that Windows' own answer gives. Written out here on purpose, from
    docs/ssh-windows-config.md 2.1, without Sussus's own rule."""
    stopped = ("", "Disabled")
    return {
        "windows-smb1-on": admin["smb1_driver"] not in stopped
        and admin["smb1_on"]
        and admin["file_sharing"] != "Disabled",
        "windows-nla-off": admin["remote_desktop"] == 1
        and admin["remote_service"] != "Disabled"
        and admin["login_first"] == 0,
        # A value that is not there is None, and both must be.
        "windows-lsa-protection-off": 0 in (admin["lsa_protection"], admin["lsa_policy"])
        and not (admin["lsa_protection"] or admin["lsa_policy"]),
    }


def compare_settings(
    admin: Mapping[str, Any], side: Side, label: str, *, expect_weak: bool = False
) -> tuple[bool, str]:
    """Whether Sussus read the settings as Windows gives them, and the summary."""
    said = ", ".join(f"{k} {'-' if v in (None, '') else v}" for k, v in admin.items())
    lines, wrong = [f"### {label}: settings", "", f"- Windows says: {said}"], []
    if side.record.get("status") != "ok":
        wrong.append(f"login status {side.record.get('status')}")
    settings = (side.record.get("config") or {}).get("settings") or {}
    if not settings:
        wrong.append("Sussus read no settings")
    wrong += [f"{k} was not read: {v}" for k, v in settings.items() if v["state"] == "not_read"]
    expected = weak_settings(admin)
    for plugin, weak in expected.items():
        found = side.findings.get(plugin)
        lines.append(f"- `{plugin}`: {'weak' if weak else 'not weak'}")
        if (found is not None) is not weak:
            theirs, ours = ("weak", "does not report it") if weak else ("not weak", "reports it")
            wrong.append(f"{plugin}: Windows says {theirs}, Sussus {ours}")
        if found is not None:
            lines.append(f"  - Sussus: {found['evidence']['summary']}")
    if expect_weak:
        # The script can always switch these off. SMBv1 it can only ask for: Windows may lack
        # the files, and its driver may wait for a restart.
        must = ("windows-nla-off", "windows-lsa-protection-off")
        wrong += [f"{plugin} was not made weak" for plugin in must if not expected[plugin]]
        if not expected["windows-smb1-on"]:
            lines.append("- SMBv1 was not controlled: the machine did not get its server")
    lines += [f"- **fail**: {w}" for w in wrong]
    return not wrong, "\n".join([*lines, ""])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path, nargs="?")
    parser.add_argument("db", type=Path, nargs="?")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--expect-missing", action="store_true")
    parser.add_argument("--settings", type=Path)
    parser.add_argument("--expect-weak", action="store_true")
    parser.add_argument("--label", default="")
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--write-registry-commands", type=Path)
    args = parser.parse_args()
    if args.write_registry_commands:
        write_registry_commands(args.write_registry_commands)
        return 0
    if args.settings:
        if args.report is None:
            parser.error("--settings needs --report")
        admin = json.loads(args.settings.read_text(encoding="utf-8"))
        passed, text = compare_settings(
            admin, from_report(args.report), args.label, expect_weak=args.expect_weak
        )
    else:
        if (
            args.agent is None
            or args.db is None
            or (args.report is None) == (args.registry is None)
        ):
            parser.error("AGENT.json, VULNDB.sqlite and one of --report and --registry are needed")
        agent = json.loads(args.agent.read_text(encoding="utf-8"))
        with VulnDb(args.db, read_only=True) as db:
            side = from_report(args.report) if args.report else from_registry(args.registry, db)
            passed, text = compare(agent, side, db, args.label or args.agent.parent.name)
        if args.expect_missing and set(FINDINGS.values()) - set(side.findings):
            text += "- **problem**: an old image that lacks nothing proves nothing\n"
            passed = False
    print(text)  # noqa: T201
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as out:
            out.write(text + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
