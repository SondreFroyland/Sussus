# Authenticated SSH: settings on Windows hosts (design note)

Status: **partly built** (phase W4 of `docs/ssh-windows.md`). The owner asked for the build on
2026-12-29 without answering the questions in section 9. So questions 4 and 5 are built as recommended,
and what questions 1 to 3 decide is left out until there is an answer. Section 10 says what is built.

Phases W1 to W3 read which Windows a host runs and which updates it lacks. This note adds level `config`
for Windows: the same login also reads a fixed list of settings and reports the weak ones.

"Measured" means run on GitHub's Windows Server 2022, Server 2025 and Windows 11 machines as the scan
account. "In the images" means read from the registry files of Microsoft's container images (Server 2016
to 2025, Windows 10 1809 and 20H2). Facts and sources: `docs/data-sources.md`, "Windows settings".
Section 8 lists what was not checked.

## 1. Why

A fully updated host can still be open. Four examples that no update closes, and that Sussus cannot see
today:

- ordinary users can install programs with full rights, when a policy allows it both for the machine and
  for the user (`AlwaysInstallElevated`);
- ordinary users may install printer drivers. Many companies allowed it in 2021 to make printing work
  again after Microsoft's fix;
- the firewall is off;
- Windows keeps the passwords of logged-on users in readable form in memory. It is off by default, and
  attackers turn it on.

With `level: config` a Windows host gets the eight commands of level `inventory` today, and a note that
says the checks are for Linux.

## 2. What is reported

Part A is what the approved phase names (SMBv1, NLA, LSA protection, `sshd_config`). Part B is new.

| | Finding | When | Severity |
|---|---|---|---|
| A | `windows-smb1-on` | the SMBv1 server is installed and not switched off | Medium |
| A | `windows-nla-off` | Remote Desktop is on and does not ask for a login first | Medium |
| A | `windows-lsa-protection-off` | the protection of Windows' login process was switched off by hand | Low |
| A | `sshd-password-auth` | the SSH server takes passwords (the Linux check with two additions, 2.1) | Low |
| A | `sshd-empty-passwords` | the SSH server takes empty passwords | High when Windows does not stop them either, else Low |
| B | `windows-installer-elevated` | `AlwaysInstallElevated` is on for the machine: a user who has it on too becomes SYSTEM with one MSI file | Medium (2.1) |
| B | `windows-printer-drivers` | ordinary users may install printer drivers | High without a prompt, else Medium |
| B | `windows-firewall-off` | the firewall is off for a network profile, or its service is disabled | Medium |
| B | `windows-uac-off` | User Account Control is off (not on Server Core, where it never applies) | Medium |
| B | `windows-wdigest` | passwords are kept in readable form in memory | Medium |
| B | `windows-ntlmv1` | the host was set to log in to others with NTLMv1 or older | Medium |
| B | `windows-autologon` | the host logs on by itself, so a password may lie in the registry | Medium |
| B | `windows-remote-admin-token` | local administrators get full rights over the network | Low |

Terms: many Windows settings exist twice, as a local value and as a policy value that an administrator
sets for many hosts at once. SMBv1 is the oldest version of Windows' file sharing. NLA means that Remote
Desktop asks for the login before it opens a session. LSA is the process that checks logins. WDigest is
an old login method that needs the password in readable form. NTLMv1 is an old login answer that can be
broken. SYSTEM is Windows' own account with full rights. Intune is Microsoft's service for managing
clients. A guess is a finding made from the Windows version alone: that version can have the flaw, and
nothing Sussus read shows whether this host has it. PrintNightmare (CVE-2021-34527) is a flaw in the print
spooler, the service that handles printing.

Rules that hold for all of them:

- **A finding says what somebody changed, not what Microsoft ships.** Two are expected on a freshly
  installed, updated host: `windows-smb1-on` on Server 2016, where Windows does have SMBv1 on, and
  `sshd-password-auth`, because Windows' SSH server takes passwords by default. Nothing else. A test in
  the build holds this list.
- **The setting is what is configured, not what is in force.** SMBv1, LSA protection, UAC and
  `sshd_config` take effect after a restart. The text says so.
- **Confidence is `probable` for every finding here**, as for the Linux checks that read `sshd_config`:
  Sussus reads the setting, not what it does on the host.
- **A value that is absent is never a finding**, except SMBv1 (absent means on, and the driver shows
  whether it is installed) and `PasswordAuthentication` (absent means yes).
- **No finding carries a CVE in its CVE list, with one exception.** An exploited CVE lifts a finding to
  the top of the report (90 points or more), and a setting does not belong there. The text names the CVE
  instead. The exception is `windows-printer-drivers` at High. Microsoft says that such a host is
  vulnerable to CVE-2021-34527 even with the update. The finding is `probable` and gets the 94 points
  that the guess on this CVE has today. Without the exception, a host shown to have weak settings would
  fall to 72, below hosts whose settings Sussus could not read.
- **Severities are Sussus's own policy**, as for the Linux checks. What they do: Low gives 18 points in
  the report and does not change the host's assessment. Medium gives 49.5 and makes the host at least
  "somewhat vulnerable". High gives 72 and makes it "most likely vulnerable" when the finding is
  confirmed or probable. A schedule tells about new findings from Medium up, unless it was set
  otherwise.

### 2.1 Details that decide a verdict

- **SMBv1**: the key `Services\srv` exists, its `Start` is not 4, the value `SMB1` is absent or not 0,
  and the file-sharing service is not disabled. Microsoft's own tool looks only at the key and at
  `SMB1`, so it can say "enabled" where Sussus reports nothing. On Server 2019 and later the driver is
  not there, and `SMB1` alone says nothing.
- **NLA**: Remote Desktop is on (`fDenyTSConnections` 0), its service is not disabled, and
  `UserAuthentication` is 0. The policy value wins over the local one. An absent `UserAuthentication` is
  "not known": Microsoft's pages disagree on the default.
- **LSA protection** is off by default on every server, and a login cannot see whether it is really
  running (a setting in the firmware can keep it on). There are two values, the ordinary one and the
  policy. It is a finding when one of them is 0 and the other is 0 or absent. When one says 0 and the
  other says on, the host's row says "not known". Otherwise the row says "set" or "not set". On Windows
  11, "not set" can also mean that somebody deleted the value.
- **Printer drivers**: `RestrictDriverInstallationToAdministrators` is 0. High when Windows does not ask
  either: `NoWarningNoElevationOnInstall` or `UpdatePromptSettings` is there with another value than 0,
  or `Restricted` is 0 (the policy set to "Disabled"). Otherwise Medium: an absent prompt value means
  that Windows asks. No finding when the print spooler is absent or disabled.
- **Firewall**, per profile: the policy value decides when there is one, else the local one. The private
  profile is called `PrivateProfile` in the policy and `StandardProfile` in the local settings. The policy
  can also hold an older key named `StandardProfile`. Microsoft writes that it counts for the private and
  the public profile when neither has a policy key of its own. On three machines a 0 written there turned
  nothing off, also after `gpupdate` (without a control that a policy written this way works at all).
  Sussus reads values and does not see a key that lacks this one. So when neither the private nor the
  public profile has a policy value of its own, each of them is "not known" if the older key and its local
  value differ. When they agree, that value counts. Otherwise the older key is ignored, and it never
  counts for the domain profile. Values below `FirewallPolicy\Mdm` (Intune) are kept apart: when no policy
  value decides and one of them differs from the local value, the profile is "not known". When the
  firewall's service is disabled, all three profiles count as off. The finding names the profiles.
  Confidence is probable: another vendor's firewall may have taken over.
- **Installer**: Windows needs the setting for the machine and for the user. Sussus reads the machine's
  half only. Microsoft writes that any user can set the other half, but Windows refused that to an
  ordinary account ("Access is denied", measured on all three machines). So the finding is Medium, and
  the text says that only users who also have the user policy can use it. No finding when `DisableMSI`
  is 2, which turns Windows Installer off. Confidence is probable.
- **NTLMv1**: `LmCompatibilityLevel` is 0, 1 or 2, and Windows is older than Windows 11 24H2 and Server
  2025, where NTLMv1 is removed. Accepting NTLMv1 from others is Windows' default and is not reported.
- **Automatic logon**: only `AutoAdminLogon` is read. It is stored as text (`REG_SZ`, "1"), while the
  other on/off settings are numbers. **The password itself (`DefaultPassword`) is never read**, nor the
  whole key, so the text says "may be readable".
- **Empty passwords**: only when the server takes passwords at all. With `PasswordAuthentication no`, or
  in the two cases where `sshd-password-auth` is left out (next point), the setting has no effect and
  there is no finding. High only when `LimitBlankPasswordUse` is 0. With 1, the default, Windows refuses
  them over the network for the machine's own accounts, and the finding is Low. Measured on all three
  machines: an account without a password got in over SSH with 0 and was refused with 1. The value does
  not cover domain accounts, and the text says so.
- **`sshd_config`**:
  - No `sshd-password-auth` when `AuthenticationMethods` asks for a key in every list, or when
    `AllowUsers` names only accounts whose own `Match User` block says `PasswordAuthentication no`. Step 7
    of our account guide recommends the second set-up for a server used only for the scan. The Linux check
    looks at neither today.
  - For `AllowUsers` the server adds up the names from all its lines, so every line above the first
    `Match` counts. A line inside a `Match` block replaces the list for those connections, and then the
    finding is made. With an `Include` anywhere in the file more names can come from there, so a list that
    would leave the finding out gives "not checked" instead.
  - The Linux text says "from any address". The Windows text does not, because Sussus does not read the
    firewall rules.
  - `PermitRootLogin` has no meaning on Windows and gives nothing.
  - A `no` that stands below `Match Group administrators` covers administrators only. Adding a line at
    the end of Windows' own file does exactly that, and the text says so.
  - A service started with another file (`-f`) gives "not checked".
  - For every other setting the first value wins. Sussus does not read included files, so an `Include` line
    gives "not checked" for both SSH findings, unless a line above it already rules the finding out
    (`PasswordAuthentication no`, for example). The included file can hold the value that decides, or an
    `AuthenticationMethods` or `AllowUsers` line that takes the finding away (3.2). (The Linux check names
    the file and judges anyway.) Windows' own file has no `Include`.

### 2.2 Together with the network checks

`smbv1-enabled` and `rdp-no-nla` test the same two things from the network. What a server answers counts
more than a setting, and the same weakness is listed once:

| The network check | The login says the setting is weak |
|---|---|
| found it | no second finding. The first one gets the setting as evidence, so the reader sees what to change |
| ran, and the server refused (for SMBv1 also when it closes the connection without an answer) | no finding, a line in the host's row |
| gave no answer (port closed to the scanner, no Nmap, checks turned off) | `windows-smb1-on` or `windows-nla-off` |

A silent server must count as "no answer" in both checks, or it would hide the login's finding. Both
do that since 2026-12-26 (decision log, "A silent SMB server has not refused SMBv1" and "A silent RDP
server is no proof of NLA").

When the network and the login show Windows builds that cannot be one machine, the two are not combined.
Both findings stay, as for the updates (`docs/ssh-windows.md`, 6.5).

**One guess fewer.** CVE-2021-34527 (PrintNightmare) stays an open guess on updated hosts too, because
Microsoft also asks for the printer settings. The guess is made when the CVE's record names the release that
the network shows. That covers Server 2022 and older, Windows 11 up to 23H2 (which is assumed to show itself
as 22H2), and Windows 10 1507, 1607 and 1809. Later versions of Windows 10 show themselves as 1903 or 2004
(assumed for 22H2), and the record names neither (`docs/data-sources.md`, "Windows editions and channel
releases"). The login now reads the settings. On a host with the update:

- **The guess goes** when only administrators may install drivers and Windows asks first:
  `RestrictDriverInstallationToAdministrators` is 1 or absent, `NoWarningNoElevationOnInstall` and
  `UpdatePromptSettings` are 0 or absent, and `Restricted` is not 0. Absent counts as 1 for the first
  value only from the update of August 2021 on.
- **`windows-printer-drivers` takes its place** when that finding is made and all four values were read.
- **The guess also goes** when the print spooler is absent, or disabled and not found running by
  `print-spooler-running`: the flaw needs the spooler. The reason says so.
- **Otherwise the guess stays**, also when one of the four values was not read (3.2). It names the values:
  Microsoft's page for this CVE asks for the two prompt values, whatever the first value says.

## 3. Commands

### 3.1 The table (level `config`)

Twenty-seven `reg.exe query` commands and one that prints the SSH server's configuration file, after the
eight of level `inventory`. `SYSTEM` is `HKLM\SYSTEM\CurrentControlSet`, `POLICY` is
`HKLM\SOFTWARE\Policies\Microsoft`. Every query ends with `/reg:64`.

| | Id | Reads |
|---|---|---|
| A | `win-smb1-driver`, `win-smb1`, `win-smb-service` | `SYSTEM\Services\srv` `Start`; `...\LanmanServer\Parameters` `SMB1`; `...\LanmanServer` `Start` |
| A | `win-rdp`, `win-rdp-policy`, `win-rdp-service` | `fDenyTSConnections` under `SYSTEM\Control\Terminal Server` and `POLICY\Windows NT\Terminal Services`; `SYSTEM\Services\TermService` `Start` |
| A | `win-nla`, `win-nla-policy` | `UserAuthentication` under `...\WinStations\RDP-Tcp` and the same policy key |
| A | `win-lsa-protection`, `win-lsa-policy` | `RunAsPPL` under `SYSTEM\Control\Lsa` and `POLICY\Windows\System` |
| A | `win-sshd-service`, `win-blank-passwords` | `SYSTEM\Services\sshd` `ImagePath`; `SYSTEM\Control\Lsa` `LimitBlankPasswordUse` |
| A | `win-sshd-config` | `findstr.exe /n /r . C:\ProgramData\ssh\sshd_config`: the file's lines with their numbers |
| B | `win-installer`, `win-installer-off` | `POLICY\Windows\Installer` `AlwaysInstallElevated`, `DisableMSI` |
| B | `win-printer-drivers`, `-install`, `-update`, `-policy`, `win-spooler` | four values under `POLICY\Windows NT\Printers\PointAndPrint` (2.1); `SYSTEM\Services\Spooler` `Start` |
| B | `win-firewall`, `win-firewall-policy`, `win-firewall-service` | `EnableFirewall` in every profile below `SYSTEM\Services\SharedAccess\Parameters\FirewallPolicy` and `POLICY\WindowsFirewall` (`/s /v`); `SYSTEM\Services\mpssvc` `Start` |
| B | `win-uac`, `win-uac-remote` | `EnableLUA` and `LocalAccountTokenFilterPolicy` under `...\CurrentVersion\Policies\System` |
| B | `win-wdigest`, `win-ntlm` | `SYSTEM\Control\SecurityProviders\WDigest` `UseLogonCredential`; `SYSTEM\Control\Lsa` `LmCompatibilityLevel` |
| B | `win-autologon` | `...\Windows NT\CurrentVersion\Winlogon` `AutoAdminLogon` |

- **Named values only, never a whole key.** Whole keys here hold the customer's logon notice, the names
  of print servers, and in one case a password.
- **`findstr.exe` instead of `cmd.exe /c type`**: Sussus starts no shell of its own. Measured: the scan
  account can read the file, lines of 9,000 characters come whole, and the line numbers show where an
  empty line was. A file it cannot open and a file that is not there give the same answer (nothing, exit
  1), so both are "not checked". So is a file saved as UTF-16, which comes out with a zero byte after
  every letter.
- **Time**: about 1 to 1.6 s for all of them with `cmd` as the server's shell, and 5 to 9 s with Windows
  PowerShell or PowerShell 7.

### 3.2 No answer

`reg.exe` ends with 1 when a value is absent, when the key is absent and when the account may not read it.
What it prints tells them apart (measured on three machines with three shells, the last row with `cmd`
only):

| | Standard output | Error text |
|---|---|---|
| key read, value absent | an empty line | "unable to find" |
| key absent | nothing | the same text |
| key refused | nothing | another text ("Access is denied") |
| search (`/s`) without a match | a line that counts 0 matches | nothing |

A search says nothing of keys below it that it may not open. So a local firewall profile that
`win-firewall` does not list was not read: all three machines listed three. A policy search without a
match counts as "not set". The error text is in the host's language. So Sussus does not look for words: it
compares each error text with the one that an absent value gave in the same login. The text never leaves
`net/ssh.py`: it gives each different error text of a login a number, and only the number leaves it. The
comparison is made after the last command, because a key that is normally absent (`srv`) is read before
the first absent value. Today `net/ssh.py` keeps six bytes of the text, and waits for it only after a sudo
command. Both change in step 1.

- **Value absent, or key absent**: "not set". For a policy key that means "no policy". It gives no
  finding, and it is never written as "safe". For `srv` or `Spooler` it means "not installed". For
  `sshd` the server runs in another way, and which file it uses is not known: both SSH findings are "not
  checked".
- **Refused**: the setting was not read.
- **Neither can be told**, because no absent value gave a text to compare with, or because the shell
  prints text of its own before every answer: the setting was not read.
- **When one of several values was not read**, a finding is made only when every value that could cancel
  it was read: the policy value (for LSA protection both values), `SMB1`, the start type of the service,
  `DisableMSI`, and for User Account Control the installation type from level `inventory`. Otherwise the
  host's row says "not known" and names the value. A value that only decides the severity does not stop
  the finding: it gets the lower severity, and the text says why.
- The four printer values drop the guess (2.2) only when all four were read or are absent. The rule for
  the print spooler in 2.2 does not need them.

## 4. Rule text and approval

Nothing changes in section 2 of `ARCHITECTURE.md`: rule 3 covers "read-only commands from a fixed,
reviewed table", and the table grows. Two things are new and are asked for in section 9: a program other
than `reg.exe`, and what part B reads.

`level: config` in the engagement turns all of this on, for Windows as for Linux. The level holds for
the whole `ssh` section. The confirmation before a scan gets the new list. A schedule shows no list
today, and our account guide has said until now that this level adds nothing on Windows. So a schedule
that logs in at level `config` and was confirmed before W4 is refused until it is confirmed again
(question 4). From W4 `sussus schedule add` shows the same list as a scan, and the schedule file records
that. A schedule without that record counts as confirmed before W4.

## 5. What the customer's monitoring sees

A public set of detection rules (Sigma, read 2026-12-26) that many monitoring systems use. This is from
the rules' text, not from a run:

- **Medium**: a rule on `reg.exe` queries below `CurrentControlSet\Services`. Eight of the new commands
  match, and none of today's eight. Another rule matches every command that comes through Windows' SSH
  server, today's eight too.
- **High**: a rule named "Reg Add Suspicious Paths" also fires on plain reads of `Winlogon` and
  `WDigest`: one command each (question 3). Where the SSH server's default shell is PowerShell, a second
  high rule fires on the read of the SSH service's `ImagePath`, which is in part A.

The alarms come for every Windows host at every scan. The account guide names only a third rule today,
of level low, which four of the eight commands match. It gets this list, and the advice to tell those
who watch the alarms before the first scan.

## 6. Report, diff, assessment

- The host's row in the SSH table gets one line per setting that matters: weak ones flagged, "not read"
  flagged, LSA protection as "set" or "not set".
- `ssh_hosts[].config` in the JSON report holds the values as read. Of `sshd_config` it holds the
  settings that Sussus judges and the conditions of the `Match` blocks that change them, as for Linux.
- **Identity**: one finding per host and check, with three additions. `windows-firewall-off` also carries
  which profiles are off, `windows-printer-drivers` whether Windows asks, and `sshd-empty-passwords` on
  Windows whether Windows refuses them. So an accepted risk does not cover a worse state, and a scheduled
  scan tells about it, as the owner chose for missing updates. A better state is not news: a firewall
  finding that names only some of the profiles it named before, and no other, or a printer or
  empty-password finding that went from High to a lower severity, is the same finding to the diff and to a
  scheduled scan. An accepted risk must then be accepted again, because it was given for the other state.
- **Diff**:
  - A finding closes only when the newer login read the values it rests on, or saw that they are absent
    (3.2). Removing a policy is the usual repair; the text then says that the policy is gone, not that
    the host is safe. A value that was not read makes the finding "not re-tested". So does a setting
    that is "not known" although its values were read (2.1: LSA protection, the firewall).
  - `windows-smb1-on` and `smbv1-enabled` count as one finding, whichever of them a scan has, and so do
    the two for NLA. `windows-eol` works this way today. An accepted risk on one of them does not cover
    the other. When the newer scan has neither, an older network finding follows the rules it has today,
    whatever the login read, and an older login finding follows the point above. If that one closes
    because the server refused while the setting is still weak (2.2), the text says so.
  - The printer guess closes as "replaced" when `windows-printer-drivers` took its place. When a later
    scan does not read the settings, the guess comes back marked "the older scan's login had answered
    it". A scheduled scan holds it back only if that scan was to read the settings (level `config`),
    because otherwise no later login would tell. `matching/windows_gaps.py` must learn this case: today
    a login that read the whole inventory counts as having answered.
- **Assessment**: High and Medium count as they do for every finding. When the scan asked for the
  settings (level `config`), it is a coverage gap if a setting was not read (3.2), if it is "not known"
  although its values were read (2.1), or if a command broke off. The assessment names the findings that
  could not be judged. These are not gaps:
  - level `inventory`;
  - a value that is absent and therefore "not known";
  - an SSH setting that is "not checked" (2.1, 3.1 and 3.2), as on Linux;
  - a scan from before W4: its report keeps its assessment.

## 7. Building it

| Step | Content | Done when |
|---|---|---|
| 1 | Command table, parser, `ssh_hosts[].config` | recordings from three real machines parse, weak and default |
| 2 | Findings, network overlap, the printer guess, texts in both languages | a table of default values per release gives exactly the findings in section 2 |
| 3 | Report, diff rule, assessment, schedules, account guide | the old reports still open with the same assessment |
| 4 | Lab host .188 answers the new commands with weak values; the weekly check compares with what an administrator sees on GitHub's machines | both green |

Easy to miss in the existing code:

- Every finding whose source begins with `ssh:win-` is deleted before the updates are judged (`derive` in
  `matching/stored.py`, which runs after a scan and in every `sussus watch`). Settings findings must be
  left alone.
- On Windows, any command that breaks off marks the update list as incomplete (`ssh/inventory.py`). Only
  the eight commands of level `inventory` may do that. A settings command that breaks off leaves its own
  setting and the later ones unread.
- The comparison with the network checks (2.2) is made in the last step after the scan, also without a
  vulnerability database, and again when a scan is resumed. The rule for the printer guess belongs in
  `derive` and reads the stored settings: `sussus watch` makes that guess again from the stored Windows
  version and judges it there. Otherwise watch tells CVE-2021-34527 as new on hosts where the login had
  settled it.
- The Linux check for empty passwords reports High also when the server takes no passwords. It gets the
  same condition in step 2, but there keyboard-interactive logins through PAM count as passwords.
- The Linux reader of `sshd_config` loses the first line of a file that begins with a byte order mark,
  which Windows' server skips. It also keeps single quotes as part of a value, and calls every file
  `/etc/ssh/sshd_config`. Step 1 fixes all three for Windows.
- GitHub's machines have `LocalAccountTokenFilterPolicy` and `AutoAdminLogon` set to 1, so the weekly
  check must expect `windows-remote-admin-token` and `windows-autologon` there. It must also expect
  `sshd-password-auth`: it runs the guide's code blocks only, and those leave passwords on for the other
  accounts.

## 8. Left out, and not verified

**Left out**, with the reason:

- **Microsoft Defender off**: the most valuable one missing. Another antivirus product turns Defender
  off, and an ordinary account cannot see on a server which product took over. A wrong "no antivirus"
  costs trust. Worth its own measurement later.
- **A firewall that is on but lets everything in by default** (`DefaultInboundAction` 0), and **Remote
  Desktop with the oldest security layer** (`SecurityLayer` 0), where Microsoft says NLA cannot be used:
  two more commands each. Sussus says nothing about either.
- **Who can write to folders** (`C:\ProgramData\ssh`, program folders): needs one more program
  (`cacls.exe`). Tried: the scan account could run it on all three machines, and it showed a folder that
  every user could write to. A good candidate for a later phase.
- **WSUS over plain HTTP**: Low, and one server's setting would show on every host.
- **Credential Guard, BitLocker, tamper protection, WinRM's settings**: an ordinary account cannot read
  the real state.
- **SMB signing**: the network check decides it. **LLMNR, LAPS, logging**: the default everywhere, or no
  proof of a weakness.
- **Secure Boot certificates** (the 2011 ones have expired): maintenance more than a weak setting, and
  most servers would show it.

**Not verified:**

- No live run on Server 2016 or 2019, Windows 10, a domain member or a domain controller. The values
  there come from the images and Microsoft's pages. The images are changed for containers, so these are
  not used as defaults: `fDenyTSConnections`, `UserAuthentication`, `LimitBlankPasswordUse`,
  `AutoAdminLogon` (1 in every image), and the start type of the firewall, Remote Desktop and print
  services. For them the table in step 2 takes Microsoft's documented default or a value read on a real
  machine.
- Whether a policy written straight into the registry turns the firewall off, and what the older
  `StandardProfile` key does then. Step 1 tries both, with a control.
- Which of the two LSA values wins. Microsoft's text and its start-up code (read, not run) say different
  things.
- Settings that come from Intune: whether they land in the same registry places.
- With PowerShell as the server's shell: a `/s` search without a match or below a key with a refused
  subkey, and an `sshd_config` that has very long lines, a byte order mark or other letters, is UTF-16, is
  missing or cannot be opened.
- How other security products react to thirty-six short commands in one login.
- Whether the SMBv1 driver's key goes away when the feature is removed.

## 9. Questions for the owner

Unanswered questions are built as recommended, except the first three. Without an answer to 1, the two
SSH findings are left out; to 2, all of part B; to 3, `windows-autologon` and `windows-wdigest`. The
commands that only these findings use go with them. For question 1 that is also `win-sshd-service` and
`win-blank-passwords`.

1. **May Sussus also run `findstr.exe`, on one fixed file?** It prints the SSH server's settings file,
   `C:\ProgramData\ssh\sshd_config`, which every user of the host can normally read. Sussus keeps the
   settings it judges and the conditions of the `Match` blocks that change them. Those can name users,
   groups and addresses. The rest is thrown away. Recommended: yes.
2. **May Sussus read the settings in part B?** They go beyond the approved phase. Recommended: yes, all
   eight findings. Sussus reads named values only, and no passwords. Without part B, the guess on
   PrintNightmare (2.2) also stays near the top of the report for many updated hosts, all of Server 2016
   to 2022 among them.
3. **Reading automatic logon (`Winlogon`) and passwords kept in memory (`WDigest`) sets off one "high"
   alarm each in a common rule set, for every Windows host at every scan. With a schedule that can be
   every night. Read them anyway?** Recommended: yes, and warn in the account guide. Neither is on by
   default, and attackers turn the second one on, so a finding there can be the trace of a break-in. The
   alternative is to leave out `windows-autologon` and `windows-wdigest`. Where the SSH server's default
   shell is PowerShell, one high alarm is then left, from `win-sshd-service`. Without that command too,
   Sussus cannot see whether the server uses another settings file.
4. **Engagements that already say `level: config`** get the new commands at the first scan after the
   upgrade. Is it enough that the confirmation lists them and that old schedules must be confirmed
   again? Recommended: yes, because the level then means the same for Linux and Windows. It has two
   costs. The engagement file does not say which hosts are Windows, so a schedule that logs in to Linux
   hosts only is stopped too, network checks included, until it is removed and added again. And a scan
   started with `--confirm-authorization` prints the list without stopping. The alternative is a line of
   its own in the engagement file (`windows_settings: true`). Then nothing new runs until somebody adds
   the line, and a customer can say yes to the Linux settings and no to the Windows ones. But `level:
   config` would then mean two things.
5. **Severities as in section 2?** Recommended: yes. Five can be argued, compared with the rule set of
   the US Defense Department (DISA STIG):
   - `AlwaysInstallElevated` is Medium, and the STIG says High. An ordinary account was refused the
     user's half of the setting (2.1).
   - Empty SSH passwords are Low when Windows refuses them. The STIG for Server 2025 says High.
   - NTLMv1 is Medium, and the STIG says High, but it also fails Windows' own default.
   - Remote rights for local administrators are Low. The STIG says Medium, for domain members.
   - WDigest is Medium, as in the STIG. High could be argued, because an attacker with administrator
     rights gets passwords in readable form.

   LSA protection is a finding only when somebody switched it off. As a finding for "not set" it would
   mark nearly every server.

## 10. As built (2026-12-29)

**Built**: part A without `sshd_config`. That is the ten commands `win-smb1-driver` to `win-lsa-policy`
in the table in 3.1, the findings `windows-smb1-on`, `windows-nla-off` and `windows-lsa-protection-off`,
the comparison with `smbv1-enabled` and `rdp-no-nla` (2.2), and for these three everything in sections
3.2, 5 and 6.

**Not built, waiting for the owner:**

| Question | What waits |
|---|---|
| 1 | `sshd-password-auth` and `sshd-empty-passwords` on Windows, with `findstr.exe`, `win-sshd-service` and `win-blank-passwords` |
| 2 | all of part B, and the rule that settles the guess on PrintNightmare |
| 3 | `windows-autologon` and `windows-wdigest` (part of B) |

Nothing in the program names these commands. The Linux checks `sshd-*` and `world-writable-system-path`
are recorded as not run on a Windows host.

What the build settled:

- **Expected on a freshly installed, updated host**: only `windows-smb1-on` on Server 2016. Microsoft
  writes that Windows 10 leaves SMBv1 out "except in Home and Pro editions", and does not say whether that
  includes the server part. So a finding on those two would also be what Microsoft ships.
- **LSA protection**, both ways: a value of 0 beside a policy value that says on, or the other way round,
  is "not known". The report says that the two contradict each other.
- **The findings are made in the last step of a scan**, not where the updates are judged, so `sussus
  watch` leaves them alone. Their source is `ssh:settings`, without the `win-` that `derive` deletes by.
- **A network answer must cover every port the check ran on.** A refusal on one port and silence on
  another is no refusal.
- **"Not set" closes a finding** with a reason of its own, which says that it is no proof that the host
  is safe. A value that was not read, two that contradict each other, a login that reached another machine
  and a scan that ended before its findings were made each have a reason too, and close nothing. Neither
  does a network answer that may be from the second of two machines at the address.
- **A shell that prints something first**, empty lines included, leaves every absent value and key
  unread. Two empty lines before the answer to a refused key look like an absent value, and for `SMB1`
  that means on. The answer with the build number counts here too: on most hosts the first settings are
  absent, and a login that ends there has no other value to tell the shell by.
- **A setting is one finding, the network check can have one for each port.** The login's finding is the
  same as the one on 445 or 3389, else on the lowest port, but never one on a port that answered the check
  in the login's own scan. The others are findings of their own.
- **A scheduled scan** does not tell a weakness again after a night when the login read it as weak and the
  server refused the network check, nor after a night when it reached another machine than the network
  check did. One that only the server's refusal had kept out of the findings is told once, on the first
  night without that refusal.
  After a night when the login did not read the setting and the server refused, it is told again: nothing
  else shows whether it was repaired in between.

The lab host .188 has the three weak settings while it is `behind`. The driver of the SMBv1 server and
the LSA value are typed in; the rest was recorded on Server 2022 with weak values set.

The weekly check on GitHub's Windows machines compares Sussus with Windows' own tools
(`docs/realworld-check.md`, "Windows"). Those machines do not have the files of the SMBv1 server, so
`windows-smb1-on` has not been seen on a real machine that has it.
