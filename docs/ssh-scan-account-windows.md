# Setting up a scan account on Windows

This is a how-to for the administrator of a Windows host. The operator's part (key pair, engagement
file, credentials file) is the same as for Linux and stands in `docs/ssh-scan-account.md`; section 11
below lists what differs. The design is in `docs/ssh-windows.md`.

What Sussus does on the host: it logs in once per scan and runs fourteen `reg.exe query` commands. Eight
read the Windows version, the edition and the names of the installed updates. Four read
Windows' list of installed programs: the name and the version of each. The last two read which version SQL Server
and Office have written down, because the list does not show it. When the engagement says
`level: config`, ten more read one setting each (section 11). It changes nothing.
Two things still happen because somebody logged in: Windows creates a profile folder for the account
the first time, and the login and the commands can be written to the event logs.

**The list of programs can say something about a person**, for example that somebody has a program for
diabetics or a union's member system. On a computer that one person uses, it is personal data. Sussus
reads the list, compares it with its own table of programs, and keeps only those in the table, with their
versions, and the number of the others. No other name is stored, shown or written to a log by Sussus.
Windows answers with the names of SQL Server's instances as well, and Sussus drops them in the same way.
Programs that somebody installed for one user alone are not in the list, and are not read. Tell those who
answer for personal data in your organisation that the list is read (`docs/ssh-windows-programs.md`,
section 8). The account needs no more rights for it than the steps below give.

What you set up: Windows' own OpenSSH server, open to the scanner's address only, and an account
without administrator rights that can log in with one key and nothing else.

**For:** Windows Server 2019, 2022 and 2025, Windows 10 from version 1809, and Windows 11.
**Not for:** domain controllers, which have no local accounts, and Windows Server 2016, which has no
OpenSSH server of its own.

**Is SSH already in use on the machine?** Then stop and plan. Steps 2, 6 and 7 change settings that
everyone who logs in with SSH depends on.

Run everything in one Windows PowerShell window opened as administrator (64-bit), on the machine
itself or over Remote Desktop. The steps use each other's variables. **The order matters:** the
server must not start before the firewall is narrowed and the update is in.

## 0. The values

Replace the address, the network type and the key.

```powershell
$scanner    = '192.0.2.50'                       # the machine that runs Sussus
$netProfile = 'Domain'                           # Domain, Private or Public: see below
$publicKey  = 'ssh-ed25519 AAAA... sussus-scan'  # the operator's .pub file, one line
$work       = 'C:\Program Files\sussus-setup'    # copies of what was there before
New-Item -ItemType Directory -Path $work -Force | Out-Null
icacls.exe $work /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' /grant '*S-1-5-18:(OI)(CI)F'
(Get-CimInstance Win32_OperatingSystem).ProductType
Get-NetConnectionProfile | Format-Table InterfaceAlias, NetworkCategory
```

- `$scanner` is the address the Windows host sees. With address translation (NAT) between the two that
  is another one than the scanner's own.
- If the number is `2`, the machine is a domain controller: stop here.
- The last command shows the network's type. `DomainAuthenticated` is `Domain`; `Private` and `Public`
  are written as they are. If it is not what `$netProfile` says, set `$netProfile` again.

## 1. Add the OpenSSH server, and do not start it

```powershell
if ((Get-WindowsCapability -Online -Name 'OpenSSH.Server*').State -ne 'Installed') {
    Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
}
(Get-WindowsCapability -Online -Name 'OpenSSH.Server*').State
Get-Service sshd | Format-List Name, Status, StartType
```

This takes from half a minute to five minutes. Windows Server 2025 already has the server, switched
off. `State` must say `Installed`: the command can fail without an error message. `Status` must say
`Stopped`. If it says `Running`, SSH is in use: see the warning above.

If the machine gets its updates from WSUS, the command can fail because the feature is not there.
Your update policy must then allow optional features from Windows Update.

## 2. Narrow the firewall rule

Adding the server also adds a firewall rule that lets **every** address in on port 22. Change that
rule. A second, narrower rule does not help, because allow rules add up.

```powershell
$rule = @{ RemoteAddress = $scanner; Profile = $netProfile; Enabled = 'True' }
if (Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue) {
    Set-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' @rule
} else {
    New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH SSH Server (sshd)' `
        -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow `
        -Program '%SystemRoot%\system32\OpenSSH\sshd.exe' @rule
}
Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' | Format-List Name, Enabled, Profile, Action
Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' | Get-NetFirewallAddressFilter | Format-List RemoteAddress
Get-NetFirewallProfile -PolicyStore ActiveStore | Format-Table Name, Enabled, DefaultInboundAction, AllowLocalFirewallRules
Get-NetFirewallPortFilter -PolicyStore ActiveStore | Where-Object { $_.LocalPort -contains '22' } |
    Get-NetFirewallRule | Format-Table Name, Enabled, Direction, Action
```

- `RemoteAddress` must show the scanner's address, and the rule must be `Enabled`.
- In the first table the firewall must be `Enabled` for your network type, and `DefaultInboundAction`
  must not be `Allow`; otherwise the rule limits nothing. If `AllowLocalFirewallRules` is `False`,
  Group Policy decides, and the rule belongs there.
- The second table lists the rules that name port 22. Another inbound `Allow` rule there keeps the port
  open for those it names. A rule for all ports or for a range is not in the table, and does the same.

## 3. Install updates again

The server that step 1 adds can be an old version with known security flaws, even on a machine that
was fully updated a minute ago. Open **Settings > Windows Update** (on Server Core: `sconfig`, choice
6), check for updates, and install what it finds. Then look at the version:

```powershell
(Get-Item C:\Windows\System32\OpenSSH\sshd.exe).VersionInfo.FileVersion
```

| Windows | Version with the updates of December 2026 |
|---|---|
| Server 2019, Server 2022, Windows 10 | 9.5.5.4 |
| Server 2025, Windows 11 | 9.5.6.5 |

If the server was running while the update was installed, restart the machine first: the old version stays
until then. A later month can give a higher number. **If the number is lower than in the table, the update has not
reached the server: do not go on.** That includes Windows 10 22H2 without Extended Security Updates. Only
a machine with hotpatching can show a lower number and still have the fix; check there that the month's
hotpatch is installed.

If the machine restarts, open the window again, repeat step 0, and look at the rule from step 2 once
more.

## 4. The account

```powershell
$bytes = New-Object byte[] 32
$random = [Security.Cryptography.RandomNumberGenerator]::Create()
$random.GetBytes($bytes)
$password = New-Object Security.SecureString
foreach ($c in ([Convert]::ToBase64String($bytes) + 'aA1!').ToCharArray()) { $password.AppendChar($c) }
New-LocalUser -Name 'sussus-scan' -Password $password -PasswordNeverExpires -AccountNeverExpires `
    -UserMayNotChangePassword -Description 'Vulnerability scan over SSH, key login only'
Remove-Variable password, bytes, c
$sid = (Get-LocalUser -Name 'sussus-scan').SID.Value
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $sid
if (Get-LocalGroup -SID 'S-1-5-32-585' -ErrorAction SilentlyContinue) {
    Add-LocalGroupMember -SID 'S-1-5-32-585' -Member $sid
}
net.exe user sussus-scan /passwordreq:yes
net.exe user sussus-scan
```

- The password is random and nobody sees it. Nobody needs it: the login uses the key.
- `New-LocalUser` leaves the account with "Password required: No", which would let an administrator
  empty the password. `/passwordreq:yes` takes that away.
- The two groups are `Users` and, where it exists, `OpenSSH Users`. Windows Server 2025 refuses the
  login without the second one.
- The last command lists the account's groups. **`Administrators` must not be among them.**

## 5. Refuse every other way to log in

The account needs network logon, which SSH uses. It does not need to log in at the screen, over
Remote Desktop, as a scheduled task or as a service.

**On a domain member** where Group Policy sets any of the four rights below, add the account in that
policy instead; a local change is overwritten at the next refresh.

```powershell
$deny = 'SeDenyInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight',
        'SeDenyBatchLogonRight', 'SeDenyServiceLogonRight'
secedit.exe /export /cfg "$work\rights-before.inf" /areas USER_RIGHTS /quiet
$before = Get-Content "$work\rights-before.inf"
$lines = foreach ($right in $deny) {
    $line = $before | Where-Object { $_ -match "^$right\s*=" }
    $members = @(("$line" -replace '^[^=]*=?', '') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    "$right = " + (($members + "*$sid") -join ',')
}
if ($sid -and ($before -match '^SeNetworkLogonRight')) {
    @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]') + $lines |
        Set-Content "$work\rights-new.inf" -Encoding Unicode
    secedit.exe /configure /db "$work\rights.sdb" /cfg "$work\rights-new.inf" /areas USER_RIGHTS /overwrite /quiet
} else {
    Write-Warning 'The rights could not be read, or $sid is not set (step 4): nothing was changed.'
}
secedit.exe /export /cfg "$work\rights-after.inf" /areas USER_RIGHTS /quiet
Compare-Object $before (Get-Content "$work\rights-after.inf") | Format-Table SideIndicator, InputObject -Wrap
```

The comparison shows old lines (`<=`) and new ones (`=>`). Only the four `Deny` rights may be there,
each with the members it had before plus the new account. If it shows anything else, put it right in
`secpol.msc` under **User Rights Assignment** before you go on. A template with the new account alone
would take the four rights' other members out, so do not shorten the script.

**A hardening baseline can block the login** in two ways. Look at two lines in `rights-after.inf`:

- `SeDenyNetworkLogonRight` must not name the account or a group it is in, such as `*S-1-5-113` (all
  local accounts).
- `SeNetworkLogonRight` must name a group the account is in: `*S-1-1-0` (Everyone), `*S-1-5-11`
  (Authenticated Users) or `*S-1-5-32-545` (Users). Microsoft's own baseline for managed PCs leaves only
  administrators and Remote Desktop users.

If one of them blocks the account, the policy must make an exception for it. Do not make the account an
administrator to get round it.

## 6. Start the server once, and install the key

The server writes its configuration file and its host keys the first time it starts.

```powershell
Set-Service -Name sshd -StartupType Manual   # it can be Disabled
Start-Service sshd
$keys = 'C:\ProgramData\ssh\sussus-scan.keys'
if (Test-Path -LiteralPath $keys) { Remove-Item -LiteralPath $keys }  # with its old permissions
Set-Content -LiteralPath $keys -Encoding Ascii -Value ('restrict,from="{0}" {1}' -f $scanner, $publicKey)
icacls.exe $keys /setowner '*S-1-5-32-544'
icacls.exe $keys /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F'
icacls.exe $keys
```

- The last command must show Administrators and SYSTEM only. The server ignores a key file that
  others can change.
- `from=` accepts the key from the scanner's address only. `restrict` refuses a terminal and port
  forwarding. File copying (SFTP) still works with the key, for files that every user of the machine
  can read.

## 7. Tell the server to use that key file

```powershell
$config = 'C:\ProgramData\ssh\sshd_config'
$add = -not (Select-String -LiteralPath $config -Pattern '^\s*Match\s+User\s+sussus-scan\b' -Quiet)
if ($add) {
    Copy-Item -LiteralPath $config -Destination "$work\sshd_config.before"
    [IO.File]::AppendAllText($config, "`r`nMatch User sussus-scan`r`n" +
        "    AuthorizedKeysFile __PROGRAMDATA__/ssh/sussus-scan.keys`r`n" +
        "    PasswordAuthentication no`r`n")
}
C:\Windows\System32\OpenSSH\sshd.exe -t
if ($LASTEXITCODE -eq 0) {
    Restart-Service sshd
} elseif ($add) {
    Copy-Item -LiteralPath "$work\sshd_config.before" -Destination $config -Force
    Write-Warning 'sshd_config was not valid and has been put back.'
} else {
    Write-Warning 'sshd_config is not valid.'
}
Get-Service sshd | Format-List Status
```

**Keep the block at the end of the file.** Everything below a `Match` line belongs to it. A block at the
top would switch off the settings under it for everyone else, and on Windows Server 2025 that includes
the list of who may log in at all. `sshd -t` does not catch that.

**The server also accepts other accounts' passwords**, administrators' included, from the scanner's
address. If you added the server only for the scan, close that: put the line `AllowUsers sussus-scan` in
`sshd_config`, above the first line that begins with `Match`. Then run
`C:\Windows\System32\OpenSSH\sshd.exe -t`, which must print nothing, and `Restart-Service sshd`. Take the
line out in step 12.

## 8. Start it automatically

```powershell
Set-Service -Name sshd -StartupType Automatic
```

Some security baselines want the SSH server off. If yours does, leave this step out. Set the service to
`Manual` and start it before each scan, and afterwards stop it and set it back to `Disabled`.

## 9. Send the operator the host key

```powershell
Get-Content 'C:\ProgramData\ssh\ssh_host_ed25519_key.pub'
C:\Windows\System32\OpenSSH\ssh-keygen.exe -lf 'C:\ProgramData\ssh\ssh_host_ed25519_key.pub'
```

The first line is the key, the second its fingerprint. Send it by another way than the network being
scanned. Sussus sends nothing until the host has proved that key.

**Machines copied from one image** share the host key if the server was started before the image was
made. Make the image first.

## 10. Log in once now, and tell those who watch the logs

Ask the operator for one scan at set-up. The first command the account runs takes 6 to 20 seconds,
because Windows makes the profile folder then. After that each takes a fraction of a second, and a scan
creates nothing. The server does not unload the account's profile after a login, so Windows keeps its
registry file (`NTUSER.DAT`) open until the machine restarts. That does no harm, but the account can only
be removed after a restart (step 12).

Tell whoever watches the security logs which account, address and time to expect. Reading versions and
the list of installed programs with `reg.exe` is also something attackers do (MITRE ATT&CK calls the
latter T1518, Software Discovery), and a public set of detection rules (Sigma) that many monitoring
systems use matches what Sussus runs. This is from the text of the rules, not from a run:

| Rule | Its level | Matches |
|---|---|---|
| reads of versions and of the list of programs with `reg.exe` | low | eight of the fourteen commands: all four that read the list, and four of the first eight |
| commands that come through Windows' SSH server | medium | all of them |
| `reg.exe` queries below `CurrentControlSet\Services` | medium | with `level: config`: four of the ten |

Another public set, from Elastic, has a rule that matches every `reg.exe query`, and whose alerts are
hidden unless somebody asks for them. What Microsoft Defender for Endpoint makes of the commands was not
checked.

The alarms come for every Windows host at every scan, so with a schedule they can come every night.
Tell those who watch the alarms before the first scan.

## 11. For the operator

The engagement's entry is like one for Linux:

```yaml
ssh:
  level: inventory
  targets:
    - hosts: ["192.0.2.60"]
      user: sussus-scan
      credential: scan-key
      host_keys: ["ssh-ed25519 AAAAC3Nza...from-step-9..."]
```

- Windows and Linux hosts can be in the same engagement. `sudo` adds nothing on Windows.
- The list of programs is read at both levels, last in the login together with the versions of SQL Server and Office.
- `level: config` holds for the whole `ssh` section. On a Windows host it reads ten named settings
  before the list of programs: whether the SMBv1 server is installed and on, whether Remote Desktop is on
  and asks for the login first, and whether somebody switched the protection of Windows' login process
  (LSA) off. No password and no whole registry key is read (`docs/ssh-windows-config.md`).
- A schedule that was confirmed before Sussus could read the settings, the list of programs or the versions of
  SQL Server and Office must be confirmed again.
- Write the account's name in lower case. Windows does not tell the difference.
- The name `administrator` is refused unless the entry says `allow_root_login: true`, as for `root`.

| Shown (English report) | Likely cause | Look at |
|---|---|---|
| "SSH port not open", or "no host with this address or name among the scanned hosts" (a host that the engagement lists only through its network is then not in the report) | the firewall rule is off or names another address or network type, or the service is stopped | steps 2, 6 and 8 |
| "authentication failed" | wrong key, `from=` is another address, the key file's permissions, or `OpenSSH Users` is missing | steps 4, 6 and 7 |
| "Windows dropped the login" | the account is disabled or expired, or may not log on over the network | step 5; the event log `OpenSSH/Admin` says "unable to resolve user" |
| "logged in", with the note "win-build gave no build number" | the server's default shell is not cmd or PowerShell (Git Bash does not work) | the registry value `HKLM\SOFTWARE\OpenSSH\DefaultShell` |

## 12. Remove it afterwards

Switch the account off, take the block out of `sshd_config` and remove the account's rights:

```powershell
$work = 'C:\Program Files\sussus-setup'
New-Item -ItemType Directory -Path $work -Force | Out-Null
icacls.exe $work /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' /grant '*S-1-5-18:(OI)(CI)F'
$sid = (Get-LocalUser -Name 'sussus-scan').SID.Value
Disable-LocalUser -Name 'sussus-scan'

$config = 'C:\ProgramData\ssh\sshd_config'
Copy-Item -LiteralPath $config -Destination "$work\sshd_config.before-removal" -Force
$block = '(?im)^[ \t]*Match[ \t]+User[ \t]+sussus-scan[ \t]*\r?\n(?:(?![ \t]*Match\b)[ \t]+[^\r\n]*(?:\r?\n|\z))*'
[IO.File]::WriteAllText($config, ([IO.File]::ReadAllText($config) -replace $block, ''))
Compare-Object (Get-Content "$work\sshd_config.before-removal") (Get-Content $config) | Format-Table SideIndicator, InputObject
Remove-Item -LiteralPath 'C:\ProgramData\ssh\sussus-scan.keys'
C:\Windows\System32\OpenSSH\sshd.exe -t
if ($LASTEXITCODE -eq 0) { Restart-Service sshd } else { Write-Warning 'sshd_config is not valid: compare it with the copy.' }

$deny = 'SeDenyInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight',
        'SeDenyBatchLogonRight', 'SeDenyServiceLogonRight'
secedit.exe /export /cfg "$work\rights-now.inf" /areas USER_RIGHTS /quiet
$now = Get-Content "$work\rights-now.inf"
$lines = foreach ($right in $deny) {
    $line = $now | Where-Object { $_ -match "^$right\s*=" }
    $members = @(("$line" -replace '^[^=]*=?', '') -split ',' | ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and $_ -notin "*$sid", 'sussus-scan' })
    "$right = " + ($members -join ',')
}
if ($sid -and ($now -match '^SeNetworkLogonRight')) {
    @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]') + $lines |
        Set-Content "$work\rights-removed.inf" -Encoding Unicode
    secedit.exe /configure /db "$work\rights-removed.sdb" /cfg "$work\rights-removed.inf" /areas USER_RIGHTS /overwrite /quiet
} else {
    Write-Warning 'The rights could not be read, or the account is gone: the rights were not changed.'
}
```

The comparison must show only the block's three lines. If it shows more, somebody has written settings
below the block: put those back from the copy. Look also at lines without indentation that stood below the
block. The comparison does not show them, and from now on they belong to the `Match` line above them, on
a default installation the administrators' block. If you added `AllowUsers sussus-scan`, take that line
out and restart the service.

**Then restart the machine**, now or the next time it suits. Windows' SSH server never unloads the
account's profile after a login, and until the restart Windows refuses to delete it. The account is
switched off and has no key in the meantime. After the restart, remove the profile and the account:

```powershell
$work = 'C:\Program Files\sussus-setup'
$sid = (Get-LocalUser -Name 'sussus-scan').SID.Value
Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$sid'" | Remove-CimInstance -ErrorAction SilentlyContinue
if (Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$sid'") {
    Write-Warning 'The profile is still in use: restart the machine, then run this block again.'
} else {
    Remove-LocalUser -SID $sid
}
```

Check that nothing else is left:

```powershell
Test-Path 'C:\Users\sussus-scan*'
Test-Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid"
secedit.exe /export /cfg "$work\rights-end.inf" /areas USER_RIGHTS /quiet
Select-String -Path "$work\rights-end.inf" -Pattern $sid, 'sussus-scan'
Compare-Object (Get-Content "$work\rights-now.inf") (Get-Content "$work\rights-end.inf") | Format-Table SideIndicator, InputObject -Wrap
```

Both tests must say `False`, and the search must find nothing. The comparison may show the four `Deny`
rights only, each without the account and with all its other members.

Take back what you changed in Group Policy for the scan: the account in the four `Deny` rights, the
exception for network logon, the firewall rule and the setting for optional features. If the search still
finds the account, a policy names it.

**If the SSH server was added only for the scan**, switch it off:

```powershell
Stop-Service sshd
Set-Service -Name sshd -StartupType Disabled
Disable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP'
```

To remove it, use `Remove-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'` and restart the
machine. The firewall rule stays and must be removed by its name; `Remove-NetFirewallRule` **without a
name deletes every local rule.** Last, delete `C:\Program Files\sussus-setup`.

## 13. What was checked, and what was not

Checked on 2026-12-26 on GitHub's machines with Windows Server 2022 (20348.6019), Windows Server 2025
(26100.34034) and Windows 11 25H2 on ARM64 (26200.10251). The blocks above were cut out of this file and
run in order, with the machine itself as the scanner:

- steps 0 to 9 gave no error, and steps 0, 2, 6, 7 and 8 could be repeated after the server had been
  switched off;
- Sussus logged in with the key and the eight commands of that day (all but the list of programs)
  answered, with cmd and with Windows PowerShell as the server's shell. The build it read was the
  machine's own. Git Bash gave the note in the table;
- the first command took 14 to 17 seconds, every later one less than half a second;
- step 3 showed 8.1.0.1 on Windows Server 2022, the old server it warns of. Installing the update was
  tried on the same kind of machine earlier that day and gave 9.5.5.4;
- a disabled account gave "Windows dropped the login";
- members that the four `Deny` rights had before were still there after step 5 and after step 12, and a
  `Match` block of somebody else below ours survived step 12;
- on 2026-12-27, the month's update was installed on Windows Server 2022 while the SSH server ran:
  `sshd.exe` was still 8.1.0.1, and a restart was pending;
- another administrator could log in with a password, and could not with `AllowUsers sussus-scan`;
- with PowerShell's module logging on, the account's password was not in the log;
- the account could read both of Windows' lists of programs with nothing added: on the same three kinds
  of machine on 2026-12-27, and on ten servers (four Windows Server 2022, six 2025) on 2026-12-29. They
  held 439 to 693 names. Each of the four commands took 0.1 to 0.6 seconds, and the number in the
  answer's last line was that of the entries every time;
- on the two servers, a second machine (a virtual one on the same computer) got no connection while the
  firewall rule named another address, and got one when the rule named its own;
- after logins, Windows refused to delete the profile: the block in step 12 said so and left the account.
  With a profile that was not loaded, as after a restart, it removed the account, the folder and the entry
  in the profile list, and steps 0 to 9 could then be run again.

Not checked: whether the account sees every program that an administrator sees (`reg.exe` says nothing
about an entry it may not read; the weekly check in `docs/realworld-check.md` compares the numbers, and
has not run with this yet), a domain member, a policy that sets the four rights, WSUS, Windows Server
2019, Windows 10, Windows in other languages than English, the restart in step 12 itself, and the SSH
server's version after a restart, because GitHub's machines cannot be restarted in the middle of a job.
