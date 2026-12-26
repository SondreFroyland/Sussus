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


def scan(name: str, key: Path, extra: str = "") -> dict:
    w = WORK / name
    w.mkdir()
    host = PROGRAM_DATA / "ssh" / "ssh_host_ed25519_key.pub"
    text = subprocess.run(
        [sys.executable, "lab/realworld/engagement.py", name.upper(), "22", str(host), "--no-sudo"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    (w / "engagement.yaml").write_text(text, encoding="utf-8")
    (w / "credentials.yaml").write_text(f"scan-key:\n  key_file: {key.as_posix()}\n", encoding="utf-8")
    run(f"{name}-scan", "uv", "run", "sussus", "scan", str(w / "engagement.yaml"), "--ports", "22,135,139,445", "--engine", "connect",
        "--ssh-credentials", str(w / "credentials.yaml"), "--data-dir", str(w / "data"), "--db", str(WORK / "v.sqlite"),
        "--confirm-authorization", name.upper())  # fmt: skip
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
        if f.get("check", f.get("plugin_id")) in ("windows-version", "windows-eol"):
            say(f"RESULT {name}: {f['title']} | {f['evidence']}")
    say(f"RESULT {name}: findings={[(f.get('check', f.get('plugin_id')), f['title'], f['confidence']) for f in report['findings']]}")
    return report


PROFILE = r"""
Add-Type -TypeDefinition @'
using System; using System.Text; using System.Runtime.InteropServices;
public static class Prof { [DllImport("userenv.dll", CharSet = CharSet.Unicode)] public static extern int CreateProfile(string sid, string user, StringBuilder path, uint n); }
'@
$sid = (Get-LocalUser -Name 'sussus-scan').SID.Value
$path = New-Object Text.StringBuilder 260
"CreateProfile: 0x{0:X8} {1}" -f [Prof]::CreateProfile($sid, 'sussus-scan', $path, 260), $path
"""
LEFT = r"""
"RESULT left: user $([bool](Get-LocalUser sussus-scan -ErrorAction SilentlyContinue)), folder $(Test-Path C:\Users\sussus-scan*), in the profile list $([bool](Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' | Where-Object { $_.GetValue('ProfileImagePath') -match 'sussus' }))"
"""
RIGHTS = """
secedit.exe /export /cfg "$env:TEMP\\seen.inf" /areas USER_RIGHTS /quiet | Out-Null
Get-Content "$env:TEMP\\seen.inf" | Where-Object { $_ -match '^SeDeny' }
"""
SEED = """
# Before the guide: other members in two of the rights, which must survive it.
@('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]',
  'SeDenyInteractiveLogonRight = *S-1-5-32-546', 'SeDenyBatchLogonRight = *S-1-5-32-546,*S-1-5-7') |
    Set-Content "$env:TEMP\\seed.inf" -Encoding Unicode
secedit.exe /configure /db "$env:TEMP\\seed.sdb" /cfg "$env:TEMP\\seed.inf" /areas USER_RIGHTS /overwrite /quiet
if ((Get-Service sshd -ErrorAction SilentlyContinue).Status -eq 'Running') {
    'sshd ran already: stopped and set to manual, as Windows ships it'
    Stop-Service sshd -Force; Set-Service sshd -StartupType Manual
}
Get-NetConnectionProfile | Format-Table InterfaceAlias, NetworkCategory | Out-String
""" + RIGHTS
FIREWALL = """
$env:WSL_UTF8 = 1
wsl --set-default-version 2 2>&1 | Out-String
$has = (wsl --list --quiet) -join ' '
"distributions: $has"
if ($has -notmatch 'Debian') {
    wsl --update 2>&1 | Out-String
    wsl --set-default-version 2 2>&1 | Out-String
    wsl --version 2>&1 | Out-String
    wsl --install -d Debian --no-launch --web-download 2>&1 | Out-String
}
wsl -d Debian -u root -- uname -a
$gw = (wsl -d Debian -u root -- sh -c "ip route show default" | Out-String) -replace '(?s).*via ([0-9.]+).*', '$1'
$me = (wsl -d Debian -u root -- hostname -I | Out-String).Trim().Split(' ')[0]
"host $gw, the other machine $me"
Get-NetConnectionProfile | Format-Table InterfaceAlias, NetworkCategory | Out-String
function Try22($what) {
    $r = wsl -d Debian -u root -- timeout 6 bash -c "exec 3<>/dev/tcp/$gw/22 && head -c 30 <&3" 2>&1 | Out-String
    "RESULT firewall, $what : " + $(if ($r -match 'SSH-2.0') { 'connects' } else { 'refused or silent' })
}
$n = 'OpenSSH-Server-In-TCP'
$old = (Get-NetFirewallRule -Name $n).Profile
Try22 'as the guide left it (scanner 127.0.0.1)'
Set-NetFirewallRule -Name $n -RemoteAddress Any -Profile Any
Try22 'any sender, any network'
Set-NetFirewallRule -Name $n -RemoteAddress $me -Profile Any
Try22 'the other machine as the scanner, any network'
Set-NetFirewallRule -Name $n -RemoteAddress $me -Profile $old
Try22 "the other machine as the scanner, network $old"
Set-NetFirewallRule -Name $n -RemoteAddress '192.0.2.50' -Profile Any
Try22 'another scanner address'
Set-NetFirewallRule -Name $n -RemoteAddress '127.0.0.1' -Profile $old
"""


HOLDERS = r"""
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' | Where-Object { $_.GetValue('ProfileImagePath') -match 'sussus' } | ForEach-Object { "$($_.PSChildName) State=$($_.GetValue('State')) RefCount=$($_.GetValue('RefCount'))" }
Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -match 'sussus' } | Format-List LocalPath, Loaded, RefCount, Special, Status, LastUseTime
Get-Process -IncludeUserName | Where-Object { $_.UserName -match 'sussus' } | Format-Table Id, ProcessName, UserName, StartTime
Get-ChildItem Registry::HKEY_USERS | Select-Object -ExpandProperty Name
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Collections.Generic;
public static class Rm {
  [StructLayout(LayoutKind.Sequential)] struct U { public int id; public System.Runtime.InteropServices.ComTypes.FILETIME t; }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct P { public U u;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string app; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string svc;
    public int type; public uint status; public uint session; [MarshalAs(UnmanagedType.Bool)] public bool r; }
  [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)] static extern int RmStartSession(out uint h, int f, string k);
  [DllImport("rstrtmgr.dll")] static extern int RmEndSession(uint h);
  [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)] static extern int RmRegisterResources(uint h, uint n, string[] f, uint a, IntPtr b, uint c, IntPtr d);
  [DllImport("rstrtmgr.dll")] static extern int RmGetList(uint h, out uint need, ref uint n, [In, Out] P[] p, ref uint why);
  public static string Who(string file) { uint h; if (RmStartSession(out h, 0, Guid.NewGuid().ToString("N")) != 0) return "?";
    try { if (RmRegisterResources(h, 1, new[] { file }, 0, IntPtr.Zero, 0, IntPtr.Zero) != 0) return "?"; uint need, n = 20, why = 0; var p = new P[20];
      int e = RmGetList(h, out need, ref n, p, ref why); if (e != 0) return "error " + e; var s = new List<string>();
      for (int i = 0; i < n; i++) s.Add(p[i].u.id + " " + p[i].app + " " + p[i].svc); return string.Join("; ", s.ToArray()); } finally { RmEndSession(h); } } }
'@
Get-ChildItem 'C:\Users\sussus-scan' -Recurse -Force -File -ErrorAction SilentlyContinue | Select-Object -First 200 | ForEach-Object {
    $w = [Rm]::Who($_.FullName); if ($w) { "$($_.FullName): $w" }
}
"""
LOGGING = """
$p = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging'
New-Item "$p\\ModuleNames" -Force | Out-Null
Set-ItemProperty $p EnableModuleLogging 1 -Type DWord
Set-ItemProperty "$p\\ModuleNames" '*' '*'
"""
LOGGED = """
$e = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4103} -ErrorAction SilentlyContinue)
$hits = @($e | Where-Object { $_.Message -match '[A-Za-z0-9+/]{43}=aA1!' })
"RESULT module logging: $($e.Count) records, New-LocalUser in $(@($e | Where-Object { $_.Message -match 'New-LocalUser' }).Count), the password in $($hits.Count)"
$s = ConvertTo-SecureString 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=aA1!' -AsPlainText -Force
Start-Sleep 3
$e = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4103} -ErrorAction SilentlyContinue)
"RESULT module logging, the control: the password in $(@($e | Where-Object { $_.Message -match '[A-Za-z0-9+/]{43}=aA1!' }).Count)"
"""
OTHER = "Probe-7r!qLw-93xZ"  # a throwaway account on this throwaway machine
OTHER_ON = f"""
$pw = ConvertTo-SecureString '{OTHER}' -AsPlainText -Force
New-LocalUser -Name probe-other -Password $pw | Out-Null
Add-LocalGroupMember -SID S-1-5-32-544 -Member probe-other
"""
ALLOW = """
$config = 'C:\\ProgramData\\ssh\\sshd_config'
$text = [IO.File]::ReadAllText($config)
[IO.File]::WriteAllText($config, ([regex]'(?m)^[ \\t]*Match\\b').Replace($text, "AllowUsers sussus-scan`r`nMatch", 1))
C:\\Windows\\System32\\OpenSSH\\sshd.exe -t
"sshd -t: $LASTEXITCODE"
Restart-Service sshd
Get-Content $config | Select-String 'AllowUsers|AllowGroups|Match'
"""


async def other_login(what: str) -> None:
    try:
        async with asyncssh.connect("127.0.0.1", 22, username="probe-other", password=OTHER, known_hosts=None,
                                    config=None, agent_path=None, client_keys=None):  # fmt: skip
            say(f"RESULT an administrator's password, {what}: logged in")
    except (asyncssh.Error, OSError) as exc:
        say(f"RESULT an administrator's password, {what}: {type(exc).__name__}")


def shell(name: str, path: str | None, key: Path) -> None:
    """A scan with another default shell of the SSH server."""
    if path is None:
        powershell(f"{name}-off", "Remove-ItemProperty HKLM:\\SOFTWARE\\OpenSSH DefaultShell")
        return
    powershell(f"{name}-on", f"New-Item HKLM:\\SOFTWARE\\OpenSSH -Force | Out-Null; New-ItemProperty HKLM:\\SOFTWARE\\OpenSSH DefaultShell -Value '{path}' -Force | Format-List DefaultShell")
    scan(name, key)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    WORK.mkdir()
    key = WORK / "key"
    private = asyncssh.generate_private_key("ssh-ed25519")
    private.write_private_key(str(key))
    public = " ".join(private.export_public_key().decode().split()[:2]) + " sussus-scan"
    seeded = powershell("seed", SEED)
    category = next((c for c in ("DomainAuthenticated", "Private", "Public") if c in seeded), "Public")
    first, again, last = guide_scripts(public, category.removesuffix("Authenticated"))
    powershell("logging", LOGGING)
    done = powershell("guide-0-9", first)
    say(f"RESULT guide: {len(done)} characters, errors={len(re.findall('FullyQualifiedErrorId', done))}")
    powershell("logged", LOGGED)
    powershell("rights-after-guide", RIGHTS)
    # Switched off as step 12 does it, then the steps again.
    powershell("off", "Stop-Service sshd; Set-Service sshd -StartupType Disabled; Disable-NetFirewallRule -Name OpenSSH-Server-In-TCP")
    done = powershell("guide-again", again)
    say(f"RESULT guide again: errors={len(re.findall('FullyQualifiedErrorId', done))}")
    powershell("again-state", """
"RESULT again: blocks $(@(Select-String -Path C:\\ProgramData\\ssh\\sshd_config -Pattern 'Match User sussus-scan').Count), service $((Get-Service sshd).Status) $((Get-Service sshd).StartType), rule $((Get-NetFirewallRule -Name OpenSSH-Server-In-TCP).Enabled)"
""")  # fmt: skip
    want = powershell("truth", """
$cv = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'
"$($cv.CurrentBuildNumber).$($cv.UBR) $($cv.InstallationType) $($cv.EditionID) $($cv.ProductName)"
"profile: $(Test-Path C:\\Users\\sussus-scan)"
Get-Service sshd | Format-List Status, StartType
icacls C:\\ProgramData\\ssh
""")  # fmt: skip
    if "windows-11" not in os.environ.get("PROBE_OS", ""):
        powershell("firewall", FIREWALL)
    # The profile as it is after a restart: there, and not loaded.
    powershell("profile", PROFILE)
    powershell("holders-not-loaded", HOLDERS)
    done = powershell("guide-12-not-loaded", last)
    say(f"RESULT removal, profile not loaded: errors={len(re.findall('FullyQualifiedErrorId', done))}, warnings={done.count('WARNING')}")
    powershell("left-not-loaded", LEFT)
    # And all of it once more, now with logins.
    done = powershell("guide-0-9-again", first)
    say(f"RESULT guide after the removal: errors={len(re.findall('FullyQualifiedErrorId', done))}")
    run("sync", "uv", "run", "sussus", "db", "sync", "--source", "eol", "--db", str(WORK / "v.sqlite"))
    asyncio.run(record(key))
    report = scan("w1a", key)
    (host,) = report["ssh_hosts"]
    w = host.get("windows") or {}
    seen = f"{w.get('build')}.{w.get('revision')} {w.get('installation_type')} {w.get('edition')}"
    say(f"RESULT build: scan says {seen!r}, the machine {want.splitlines()[0] if want else ''!r}: {'EQUAL' if want.startswith(seen) else 'DIFFERENT'}")
    # Settings of somebody else, below our block and indented: they must survive the removal.
    config = PROGRAM_DATA / "ssh" / "sshd_config"
    before = config.read_text(encoding="utf-8")
    config.write_text(before + "  Match User somebody\n    PasswordAuthentication no\n", encoding="utf-8", newline="")
    powershell("no-folder", "Remove-Item -Recurse -Force 'C:\\Program Files\\sussus-setup'")
    powershell("holders", HOLDERS)
    done = powershell("guide-12", last)
    powershell("holders-after", HOLDERS)
    say(f"RESULT somebody's block kept: {'Match User somebody' in config.read_text(encoding='utf-8')}, ours gone: {'Match User sussus-scan' not in config.read_text(encoding='utf-8')}")
    say(f"RESULT removal: errors={len(re.findall('FullyQualifiedErrorId', done))}")
    powershell("rights-after-removal", RIGHTS)
    powershell("after", """
"RESULT left: user $([bool](Get-LocalUser sussus-scan -ErrorAction SilentlyContinue)), profile $(Test-Path C:\\Users\\sussus-scan*)"
Get-ChildItem C:\\ProgramData\\ssh | Select-Object -ExpandProperty Name
Get-Content C:\\ProgramData\\ssh\\sshd_config | Select-Object -Last 8
Get-Service sshd | Format-List Status
""")  # fmt: skip
    say(f"done {datetime.now(UTC):%H:%M}")


main()
