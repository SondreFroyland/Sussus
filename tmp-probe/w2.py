"""Temporary: follow the Windows account guide on this runner, then scan it with Sussus.

The guide's own PowerShell blocks are run in order, with the example address and key replaced.
"""
import asyncio
import json
import os
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import asyncssh

from sussus.net.ssh import COMMANDS

HERE = Path.cwd()
OUT = HERE / "probe-out"
WORK = HERE / "work"
GUIDE = HERE / "docs" / "ssh-scan-account-windows.md"
PROGRAM_DATA = Path(os.environ["ProgramData"])


def say(text: str) -> None:
    print(text, flush=True)


def run(name: str, *args: str, timeout: int = 900) -> str:
    start = time.monotonic()
    # PowerShell 7's module path keeps Windows PowerShell from loading its own modules.
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    try:
        r = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout, env=env)
    except subprocess.TimeoutExpired as exc:
        say(f"## {name}: TIMEOUT after {timeout} s {exc.stdout!r}")
        return ""
    out = (r.stdout + r.stderr).strip()
    (OUT / f"{name}.txt").write_text(out, encoding="utf-8")
    say(f"## {name}: exit {r.returncode}, {time.monotonic() - start:.0f} s\n{out[-3500:]}\n")
    return out


def powershell(name: str, script: str) -> str:
    path = WORK / f"{name}.ps1"
    path.write_text(script, encoding="utf-8-sig")  # Windows PowerShell 5.1 needs the mark
    return run(name, "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(path))


def guide_scripts(public_key: str, category: str) -> tuple[str, str, str]:
    """The guide's blocks as scripts: steps 0 to 9, those again that may be repeated, and
    step 12 with its checks."""
    steps: list[tuple[int, str]] = []
    step, body = -1, None
    for line in GUIDE.read_text(encoding="utf-8").splitlines():
        if body is not None:
            if line.strip() == "```":
                steps.append((step, "\n".join(body)))
                body = None
            else:
                body.append(line)
        elif m := re.match(r"## (\d+)\.", line):
            step = int(m[1])
        elif line.strip() == "```powershell":
            body = []

    def script(chosen: list[tuple[int, str]]) -> str:
        text = "\n".join(f"Write-Host '##### step {n}'\n{b}" for n, b in chosen)
        for old, new in (
            ("$scanner    = '192.0.2.50'", "$scanner    = '127.0.0.1'"),
            ("$netProfile = 'Domain'", f"$netProfile = '{category}'"),
            ("'ssh-ed25519 AAAA... sussus-scan'", f"'{public_key}'"),
        ):
            text = text.replace(old, new)
        return text

    last = [x for x in steps if x[0] == 12]
    say(f"guide: {len(steps)} blocks, steps {[n for n, _ in steps]}")
    first = script([x for x in steps if x[0] < 10])
    assert "127.0.0.1" in first and public_key in first and f"'{category}'" in first
    return first, script([x for x in steps if x[0] in (0, 2, 6, 7, 8)]), script(last[:3])


async def record(key: Path) -> None:
    """The eight commands' whole output, as the fixture files hold it."""
    commands = {}
    start = time.monotonic()
    async with asyncssh.connect(
        "127.0.0.1", 22, username="sussus-scan", client_keys=[str(key)], known_hosts=None,
        config=None, agent_path=None,
    ) as conn:  # fmt: skip
        say(f"login {time.monotonic() - start:.1f} s, server {conn.get_extra_info('server_version')}")
        for c in COMMANDS.values():
            if c.platform == "windows":
                start = time.monotonic()
                r = await conn.run(c.text, encoding=None)
                commands[c.id] = {"exit": r.exit_status, "stdout": bytes(r.stdout or b"").decode("utf-8")}
                say(f"  {c.id}: exit {r.exit_status}, {time.monotonic() - start:.2f} s, {len(r.stdout or b'')} bytes")
    (OUT / "recording.json").write_text(json.dumps({"commands": commands}, indent=1), encoding="utf-8")


def scan(name: str, key: Path, data: str = "") -> dict:
    ident = (data or name).upper()  # a second scan of the same engagement gives a diff
    w = WORK / (data or name)
    w.mkdir(exist_ok=True)
    host = PROGRAM_DATA / "ssh" / "ssh_host_ed25519_key.pub"
    text = subprocess.run(
        [sys.executable, "lab/realworld/engagement.py", ident, "22", str(host), "--no-sudo"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    if not (w / "engagement.yaml").exists():
        (w / "engagement.yaml").write_text(text, encoding="utf-8")
    (w / "credentials.yaml").write_text(f"scan-key:\n  key_file: {key.as_posix()}\n", encoding="utf-8")
    run(f"{name}-scan", "uv", "run", "sussus", "scan", str(w / "engagement.yaml"), "--ports", "22,135,139,445", "--engine", "connect",
        "--ssh-credentials", str(w / "credentials.yaml"), "--data-dir", str(w / "data"), "--db", str(WORK / "v.sqlite"),
        "--confirm-authorization", ident)  # fmt: skip
    for fmt in ("json", "html"):
        for lang in ("en", "nb") if fmt == "html" else ("en",):
            out = OUT / f"{name}-{fmt}-{lang}"
            run(f"{name}-report-{fmt}-{lang}", "uv", "run", "sussus", "report", str(w / "engagement.yaml"), "--data-dir", str(w / "data"),
                "--format", fmt, "--lang", lang, "--out", str(out))  # fmt: skip
    (path,) = (OUT / f"{name}-json-en").glob("*.json")
    report = json.loads(path.read_text(encoding="utf-8"))
    for h in report["ssh_hosts"]:
        say(f"RESULT {name}: status={h['status']} os={(h.get('os') or {}).get('pretty_name')!r} complete={h.get('inventory_complete')} commands={[(c['id'], c['exit_status'], c['seconds']) for c in h['commands']]} notes={h['notes']} matching={h.get('matching')}")
    for r in report.get("check_runs", []):
        if r.get("plugin_id") == "windows-version":
            say(f"RESULT {name}: {r}")
    for f in report["findings"]:
        if str(f.get("check", f.get("plugin_id"))).startswith("windows-"):
            say(f"RESULT {name}: {f['title']} | {f['evidence']}")
    say(f"RESULT {name}: findings={[(f.get('check', f.get('plugin_id')), f['title'], f['confidence']) for f in report['findings']]}")
    return report


AGENT = r"""
$s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$r = $s.Search("IsInstalled=0 and Type='Software'")
"RESULT update agent offers: " + (@($r.Updates | ForEach-Object { $_.Title }) -join ' | ')
"sshd " + (Get-Item C:\Windows\System32\OpenSSH\sshd.exe).VersionInfo.FileVersion
"""
INSTALL = r"""
$session = New-Object -ComObject Microsoft.Update.Session
$r = $session.CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software'")
$want = New-Object -ComObject Microsoft.Update.UpdateColl
$r.Updates | Where-Object { $_.Title -match 'KB5143584|Cumulative Update for (Windows|Microsoft server)' } | ForEach-Object { $_.AcceptEula(); [void]$want.Add($_); $_.Title }
if ($want.Count) {
    $d = $session.CreateUpdateDownloader(); $d.Updates = $want; "download: $($d.Download().ResultCode)"
    $i = $session.CreateUpdateInstaller(); $i.Updates = $want; $x = $i.Install(); "RESULT install: $($x.ResultCode), restart $($x.RebootRequired)"
}
"sshd " + (Get-Item C:\Windows\System32\OpenSSH\sshd.exe).VersionInfo.FileVersion
Get-Service sshd | Format-List Status
"""


def main() -> None:
    OUT.mkdir(exist_ok=True)
    WORK.mkdir()
    key = WORK / "key"
    private = asyncssh.generate_private_key("ssh-ed25519")
    private.write_private_key(str(key))
    public = " ".join(private.export_public_key().decode().split()[:2]) + " sussus-scan"
    first, _, _ = guide_scripts(public, "Public")
    done = powershell("guide-0-9", first)
    say(f"RESULT guide: errors={len(re.findall('FullyQualifiedErrorId', done))}")
    db = str(WORK / "v.sqlite")
    sources = [x for s in ("msrc", "eol", "kev", "epss") for x in ("--source", s)]
    run("sync-1", "uv", "run", "sussus", "db", "sync", *sources, "--db", db)
    run("sync-2", "uv", "run", "sussus", "db", "sync", "--source", "msrc", "--db", db)
    run("status", "uv", "run", "sussus", "db", "status", "--db", db)
    asyncio.run(record(key))
    powershell("agent", AGENT)
    scan("w2a", key)
    if "windows-2022" in os.environ.get("PROBE_OS", ""):
        powershell("install", INSTALL)
        scan("w2b", key, data="w2a")
        w = WORK / "w2a"
        run("diff", "uv", "run", "sussus", "diff", str(w / "engagement.yaml"), "--data-dir", str(w / "data"))
    say(f"done {datetime.now(UTC):%H:%M}")


if __name__ == "__main__":
    main()
