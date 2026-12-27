"""Temporary: what the scan account can read of Windows settings (phase W4), and the list of
installed programs, on a throwaway machine. Not part of Sussus."""
import asyncio
import json
import os
import re
import time

import asyncssh
from w2 import OUT, WORK, guide_scripts, powershell, say

R = r"C:\Windows\System32\reg.exe query "
SYS = r"HKLM\SYSTEM\CurrentControlSet"
POL = r"HKLM\SOFTWARE\Policies\Microsoft"
WINLOGON = r'"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"'
FW = rf"{SYS}\Services\SharedAccess\Parameters\FirewallPolicy"
PNP = rf'"{POL}\Windows NT\Printers\PointAndPrint"'
TS = rf'"{POL}\Windows NT\Terminal Services"'
UNINSTALL = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
CONFIG = r"C:\ProgramData\ssh\sshd_config"
E = " /reg:64"
# The table as the note proposes it.
TABLE = {
    "win-smb1-driver": rf"{R}{SYS}\Services\srv /v Start{E}",
    "win-smb1": rf"{R}{SYS}\Services\LanmanServer\Parameters /v SMB1{E}",
    "win-smb-service": rf"{R}{SYS}\Services\LanmanServer /v Start{E}",
    "win-rdp": rf'{R}"{SYS}\Control\Terminal Server" /v fDenyTSConnections{E}',
    "win-rdp-policy": rf"{R}{TS} /v fDenyTSConnections{E}",
    "win-rdp-service": rf"{R}{SYS}\Services\TermService /v Start{E}",
    "win-nla": rf'{R}"{SYS}\Control\Terminal Server\WinStations\RDP-Tcp" /v UserAuthentication{E}',
    "win-nla-policy": rf"{R}{TS} /v UserAuthentication{E}",
    "win-lsa-protection": rf"{R}{SYS}\Control\Lsa /v RunAsPPL{E}",
    "win-lsa-policy": rf"{R}{POL}\Windows\System /v RunAsPPL{E}",
    "win-sshd-service": rf"{R}{SYS}\Services\sshd /v ImagePath{E}",
    "win-sshd-config": rf"C:\Windows\System32\findstr.exe /n /r . {CONFIG}",
    "win-blank-passwords": rf"{R}{SYS}\Control\Lsa /v LimitBlankPasswordUse{E}",
    "win-firewall": rf"{R}{FW} /s /v EnableFirewall{E}",
    "win-firewall-policy": rf"{R}{POL}\WindowsFirewall /s /v EnableFirewall{E}",
    "win-firewall-service": rf"{R}{SYS}\Services\mpssvc /v Start{E}",
    "win-wdigest": rf"{R}{SYS}\Control\SecurityProviders\WDigest /v UseLogonCredential{E}",
    "win-installer": rf"{R}{POL}\Windows\Installer /v AlwaysInstallElevated{E}",
    "win-installer-off": rf"{R}{POL}\Windows\Installer /v DisableMSI{E}",
    "win-printer-drivers": rf"{R}{PNP} /v RestrictDriverInstallationToAdministrators{E}",
    "win-printer-install": rf"{R}{PNP} /v NoWarningNoElevationOnInstall{E}",
    "win-printer-update": rf"{R}{PNP} /v UpdatePromptSettings{E}",
    "win-printer-policy": rf"{R}{PNP} /v Restricted{E}",
    "win-spooler": rf"{R}{SYS}\Services\Spooler /v Start{E}",
    "win-printer-parent": rf'{R}"{POL}\Windows NT" /f Printers /k{E}',
    "win-firewall-profiles": rf"{R}{POL}\WindowsFirewall /f Profile /k{E}",
    "win-ntlm": rf"{R}{SYS}\Control\Lsa /v LmCompatibilityLevel{E}",
    "win-autologon": rf"{R}{WINLOGON} /v AutoAdminLogon{E}",
    "win-uac": rf"{R}HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA{E}",
    "win-uac-remote": rf"{R}HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy{E}",
}
# Alternatives and controls, read once.
EXTRA = {
    "type-config": rf"C:\Windows\System32\cmd.exe /c type {CONFIG}",
    "findstr-missing": r"C:\Windows\System32\findstr.exe /n /r . C:\ProgramData\ssh\no-such-file",
    "findstr-refused": r"C:\Windows\System32\findstr.exe /n /r . C:\ProgramData\ssh\ssh_host_ed25519_key",
    "findstr-bom": r"C:\Windows\System32\findstr.exe /n /r . C:\ProgramData\probe\bom.txt",
    "findstr-utf16": r"C:\Windows\System32\findstr.exe /n /r . C:\ProgramData\probe\utf16.txt",
    "findstr-long": r"C:\Windows\System32\findstr.exe /n /r . C:\ProgramData\probe\long.txt",
    "findstr-letters": r"C:\Windows\System32\findstr.exe /n /r . C:\ProgramData\probe\letters.txt",
    "type-refused": r"C:\Windows\System32\cmd.exe /c type C:\ProgramData\ssh\ssh_host_ed25519_key",
    "refused-key": rf"{R}HKLM\SOFTWARE\SussusProbe\Closed{E}",
    "refused-value": rf"{R}HKLM\SOFTWARE\SussusProbe\Closed /v Secret{E}",
    "refused-find": rf"{R}HKLM\SOFTWARE\SussusProbe /f Closed /k{E}",
    "refused-recursive": rf"{R}HKLM\SOFTWARE\SussusProbe /s /v Secret{E}",
    "refused-search": rf"{R}HKLM\SOFTWARE\SussusProbe\Closed /f None /k{E}",
    "search-nothing": rf"{R}HKLM\SOFTWARE\SussusProbe\Open /f None /k{E}",
    "search-absent": rf"{R}HKLM\SOFTWARE\SussusProbe\None /f None /k{E}",
    "search-value-nothing": rf"{R}HKLM\SOFTWARE\SussusProbe\Open /s /v None{E}",
    "search-value-absent": rf"{R}HKLM\SOFTWARE\SussusProbe\None /s /v None{E}",
    "absent-key": rf"{R}HKLM\SOFTWARE\SussusProbe\None /v Secret{E}",
    "absent-value": rf"{R}HKLM\SOFTWARE\SussusProbe\Open /v None{E}",
    "empty-key": rf"{R}HKLM\SOFTWARE\SussusProbe\Open\Empty{E}",
    "find-srv": rf"{R}{SYS}\Services /f srv /k /e{E}",
    "wsman-service": rf"{R}HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service{E}",
    "lsa-boot": rf"{R}{SYS}\Control\Lsa /v RunAsPPLBoot{E}",
    "lsa-auto": rf"{R}{SYS}\Control\Lsa /v IsPplAutoEnabled{E}",
    "wininit-event": "C:\\Windows\\System32\\wevtutil.exe qe System \"/q:*[System[Provider[@Name='Microsoft-Windows-Wininit'] and (EventID=12)]]\" /c:1 /f:text",
    "groups": r"C:\Windows\System32\whoami.exe /groups",
    "winlogon-shell": rf"{R}{WINLOGON} /v Shell{E}",
    "defender-policy": rf'{R}"{POL}\Windows Defender\Real-Time Protection" /v DisableRealtimeMonitoring{E}',
    "defender-state": rf'{R}"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection" /v DisableRealtimeMonitoring{E}',
    "cacls-folder": r"C:\Windows\System32\cacls.exe C:\ProgramData\ssh /S",
    "cacls-config": rf"C:\Windows\System32\cacls.exe {CONFIG} /S",
    "sshd-G": r"C:\Windows\System32\OpenSSH\sshd.exe -G",
    # Writes in the probe account's own hive only: can a user set the other half himself?
    "own-policy": r"C:\Windows\System32\reg.exe add HKCU\Software\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated /t REG_DWORD /d 1 /f",
    "programs-name": rf"{R}{UNINSTALL} /s /v DisplayName{E}",
    "programs-version": rf"{R}{UNINSTALL} /s /v DisplayVersion{E}",
    "programs-name-32": rf"{R}{UNINSTALL} /s /v DisplayName /reg:32",
    "programs-version-32": rf"{R}{UNINSTALL} /s /v DisplayVersion /reg:32",
    "programs-users": rf"{R}HKU{E}",
}
SETUP = r"""
$ErrorActionPreference = 'Continue'
New-Item -Force -ItemType Directory C:\ProgramData\probe | Out-Null
[IO.File]::WriteAllText('C:\ProgramData\probe\bom.txt', "PasswordAuthentication no`r`nPort 22`r`n", (New-Object Text.UTF8Encoding $true))
[IO.File]::WriteAllText('C:\ProgramData\probe\utf16.txt', "PasswordAuthentication no`r`nPort 22`r`n", [Text.Encoding]::Unicode)
[IO.File]::WriteAllText('C:\ProgramData\probe\long.txt', "# " + ('x' * 9000) + "`r`nPort 22`r`n")
[IO.File]::WriteAllText('C:\ProgramData\probe\letters.txt', "# " + [char]0xe6 + [char]0xf8 + [char]0xe5 + "`r`nPort 22`r`n", (New-Object Text.UTF8Encoding $false))
foreach ($k in 'Open\Empty', 'Closed') { New-Item -Force "HKLM:\SOFTWARE\SussusProbe\$k" | Out-Null }
New-ItemProperty -Force HKLM:\SOFTWARE\SussusProbe\Closed -Name Secret -Value 'x' | Out-Null
New-ItemProperty -Force HKLM:\SOFTWARE\SussusProbe\Open -Name Other -Value 'x' | Out-Null
$acl = Get-Acl HKLM:\SOFTWARE\SussusProbe\Closed
$acl.SetAccessRuleProtection($true, $false)
$acl.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule('BUILTIN\Administrators', 'FullControl', 'Allow')))
Set-Acl HKLM:\SOFTWARE\SussusProbe\Closed $acl
"##### state as an administrator sees it"
Get-NetFirewallProfile -PolicyStore ActiveStore | Format-Table Name, Enabled, DefaultInboundAction | Out-String
Get-SmbServerConfiguration | Format-List EnableSMB1Protocol, RequireSecuritySignature | Out-String
Get-MpComputerStatus | Format-List RealTimeProtectionEnabled, AntivirusEnabled, AMRunningMode, IsTamperProtected | Out-String
Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Wininit'; Id=12} -MaxEvents 1 | Format-List TimeCreated, Message | Out-String
"product type: $((Get-CimInstance Win32_OperatingSystem).ProductType)"
"##### programs"
Get-Package -ProviderName Programs, msi -ErrorAction SilentlyContinue | Select-Object Name, Version, ProviderName | ConvertTo-Json -Compress
foreach ($f in 'C:\Program Files\7-Zip\7z.exe', 'C:\Program Files\Google\Chrome\Application\chrome.exe', 'C:\Program Files\Mozilla Firefox\firefox.exe',
  'C:\Program Files\Git\bin\git.exe', 'C:\Program Files\nodejs\node.exe', 'C:\Program Files\PowerShell\7\pwsh.exe', 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe') {
  if (Test-Path $f) { "$f $((Get-Item $f).VersionInfo.ProductVersion) $((Get-Item $f).VersionInfo.FileVersion)" } }
"""
# The weak values, as an administrator or a policy would leave them.
WEAK = r"""
$ErrorActionPreference = 'Continue'
function Put($path, $name, $value, $type = 'DWord') { New-Item -Force $path -ErrorAction SilentlyContinue | Out-Null; New-ItemProperty -Force $path -Name $name -Value $value -PropertyType $type | Out-Null }
function PutIn($path, $name, $value, $type = 'DWord') { if (-not (Test-Path $path)) { New-Item -Force $path | Out-Null }; New-ItemProperty -Force $path -Name $name -Value $value -PropertyType $type | Out-Null }
$s = 'HKLM:\SYSTEM\CurrentControlSet'; $p = 'HKLM:\SOFTWARE\Policies\Microsoft'
PutIn "$s\Services\LanmanServer\Parameters" SMB1 1
PutIn "$s\Control\Terminal Server" fDenyTSConnections 0
PutIn "$s\Control\Terminal Server\WinStations\RDP-Tcp" UserAuthentication 0
PutIn "$p\Windows NT\Terminal Services" UserAuthentication 0
PutIn "$s\Control\Lsa" LmCompatibilityLevel 1
PutIn "$s\Control\SecurityProviders\WDigest" UseLogonCredential 1
PutIn "$p\Windows\Installer" AlwaysInstallElevated 1
foreach ($n in 'RestrictDriverInstallationToAdministrators', 'Restricted') { PutIn "$p\Windows NT\Printers\PointAndPrint" $n 0 }
PutIn "$p\Windows NT\Printers\PointAndPrint" NoWarningNoElevationOnInstall 1
PutIn "$p\Windows NT\Printers\PointAndPrint" UpdatePromptSettings 2
PutIn 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' EnableLUA 0
Set-NetFirewallProfile -Profile Public -Enabled False
"##### firewall after Set-NetFirewallProfile"
Get-NetFirewallProfile -PolicyStore ActiveStore | Format-Table Name, Enabled, DefaultInboundAction | Out-String
icacls.exe C:\ProgramData\ssh /grant '*S-1-5-32-545:(OI)(CI)M'
"""
POLICY = r"""
Set-NetFirewallProfile -Profile Public -Enabled True
New-Item -Force 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile' | Out-Null
New-ItemProperty -Force 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile' -Name EnableFirewall -Value 0 -PropertyType DWord | Out-Null
"##### policy StandardProfile = 0, before and after gpupdate"
Get-NetFirewallProfile -PolicyStore ActiveStore | Format-Table Name, Enabled | Out-String
gpupdate.exe /force | Out-String
Get-NetFirewallProfile -PolicyStore ActiveStore | Format-Table Name, Enabled | Out-String
New-Item -Force 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile' | Out-Null
"##### the same with an empty PublicProfile key"
Restart-Service mpssvc -Force -ErrorAction Continue
Get-NetFirewallProfile -PolicyStore ActiveStore | Format-Table Name, Enabled | Out-String
"""
# Whether Windows lets an account without a password in over SSH, by LimitBlankPasswordUse.
BLANK = r"""
$ErrorActionPreference = 'Continue'
net.exe accounts /minpwlen:0 | Out-Null
New-LocalUser -Name probe-blank -NoPassword | Out-Null
Set-LocalUser -Name probe-blank -PasswordNeverExpires $true
$c = 'C:\ProgramData\ssh\sshd_config'
$t = Get-Content $c | Where-Object { $_ -notmatch '^\s*(AllowUsers|AllowGroups|PermitEmptyPasswords|PasswordAuthentication)' }
Set-Content $c (@('PermitEmptyPasswords yes', 'PasswordAuthentication yes') + $t)
New-ItemProperty -Force HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name LimitBlankPasswordUse -Value VALUE -PropertyType DWord | Out-Null
Restart-Service sshd
(Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa).LimitBlankPasswordUse
"""


async def read(key, name: str, commands: dict[str, str]) -> dict:
    found = {}
    begun = time.monotonic()
    async with asyncssh.connect("127.0.0.1", 22, username="sussus-scan", client_keys=[str(key)],
                                known_hosts=None, config=None, agent_path=None) as conn:  # fmt: skip
        for cid, text in commands.items():
            start = time.monotonic()
            try:
                r = await asyncio.wait_for(conn.run(text, encoding=None, stdin=asyncssh.DEVNULL), 60)
            except (TimeoutError, asyncssh.Error) as exc:
                found[cid] = {"error": repr(exc)}
                say(f"RESULT {name} {cid}: {exc!r}")
                continue
            out, err = bytes(r.stdout or b""), bytes(r.stderr or b"")
            took = time.monotonic() - start
            found[cid] = {"text": text, "exit": r.exit_status, "seconds": round(took, 2), "stdout": out.decode("utf-8", "backslashreplace"),
                          "stderr": err.decode("utf-8", "backslashreplace")}  # fmt: skip
            shown = " / ".join(x.strip() for x in found[cid]["stdout"].splitlines() if x.strip())[:260]
            say(f"RESULT {name} {cid}: exit {r.exit_status}, {took:.2f} s, out {len(out)}, err {len(err)} | {shown}")
    say(f"RESULT {name}: {len(commands)} commands in {time.monotonic() - begun:.1f} s, one login")
    (OUT / f"w4-{name}.json").write_text(json.dumps(found, indent=1), encoding="utf-8")
    return found


async def blank(value: int) -> None:
    try:
        async with asyncssh.connect("127.0.0.1", 22, username="probe-blank", password="", known_hosts=None,
                                    config=None, agent_path=None, client_keys=None) as conn:  # fmt: skip
            r = await conn.run("whoami")
            say(f"RESULT blank password, LimitBlankPasswordUse={value}: logged in, {str(r.stdout).strip()}")
    except (OSError, asyncssh.Error) as exc:
        say(f"RESULT blank password, LimitBlankPasswordUse={value}: {exc!r}")


def shell(path: str) -> None:
    powershell("shell", f"New-ItemProperty -Force HKLM:\\SOFTWARE\\OpenSSH -Name DefaultShell -Value '{path}' -PropertyType String | Out-Null")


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
    powershell("setup", SETUP)
    asyncio.run(read(key, "cmd", TABLE | EXTRA))
    for name, path in (("powershell", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
                       ("pwsh", r"C:\Program Files\PowerShell\7\pwsh.exe")):  # fmt: skip
        if os.path.exists(path):
            shell(path)
            asyncio.run(read(key, name, TABLE | {k: EXTRA[k] for k in ("type-config", "refused-value", "refused-search", "search-nothing", "search-absent", "absent-key", "absent-value", "cacls-config")}))
    shell(r"C:\Windows\System32\cmd.exe")
    powershell("weak", WEAK)
    asyncio.run(read(key, "weak", TABLE | {k: EXTRA[k] for k in ("cacls-folder", "cacls-config")}))
    powershell("policy", POLICY)
    asyncio.run(read(key, "policy", {k: TABLE[k] for k in ("win-firewall", "win-firewall-policy", "win-firewall-profiles", "win-firewall-service")}))
    for value in (1, 0):
        powershell(f"blank-{value}", BLANK.replace("VALUE", str(value)))
        asyncio.run(blank(value))


main()
