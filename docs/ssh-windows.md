# Authenticated SSH: Windows hosts (design note)

Status: **approved by the owner on 2026-12-26**, every question in section 10 as recommended, and
with that the two rule texts in 3.5. Phases W1 and W2 (section 8) are built: Sussus logs in to
Microsoft's SSH server, runs the eight commands, and judges the end of support for the edition and
which updates are missing. W3, a synthetic lab host and a weekly check on real Windows machines, is
built too. Of W4, settings on Windows hosts, three findings are built; the rest waits for the owner's
answers (`docs/ssh-windows-config.md`, section 10).

Builds on `docs/ssh-auth-scanning.md`, which listed Windows as a non-goal. This note proposes
Windows hosts through the same SSH stage: one login per host, a fixed table of read-only commands,
pinned host keys.

"Measured" means run on 2026-12-26 on GitHub's hosted machines (Windows Server 2022 and 2025,
Windows 11 25H2 on ARM64), or read from Microsoft's Server container images. The facts and how
each was checked are in `docs/data-sources.md`, "MSRC (Windows updates)" and "Windows over SSH".
Section 9 lists what was not checked.

## 1. Why

The network shows which Windows release a host runs, not which updates it has. Every exploited CVE
that names the release therefore becomes a guess (`possible`): for Server 2022 there are 109
today, 10 as findings of their own and 99 in a summary. The report cannot say which are real.

Windows updates are cumulative. One number in the registry, the update revision, says which fixes
a host has, and a login can read it.

| A Server 2022 host that | From the network, today | With a login |
|---|---|---|
| has the newest update of December 2026 | 109 guesses | no missing update; 106 guesses are answered, three need a setting too (6.5) |
| is one month behind | the same 109 guesses | one confirmed finding: 691 CVEs, 2 of them exploited, and what to install |

**A scan that logged in to Windows gave wrong results.** Nothing stopped the `ssh` section from
naming a Windows host, and Sussus then sent its Linux commands. On GitHub's two Windows servers,
Git's Unix tools answered: Sussus stored `sshd-password-auth` from Git's own copy of
`sshd_config`, a file the Windows server never reads. The first step of phase W1 (section 8) stops
this.

## 2. What is added

- **Microsoft's SSH server is recognised before any command is sent** and gets Windows commands
  only. Another SSH server on Windows still gets the first Linux commands; then the stage stops
  (3.1).
- **Eight commands**, all `reg.exe query` on named registry values or keys (section 3).
- **One data source, `msrc`**: Microsoft's own list of which update fixes which CVE (section 4).
- **Findings** (section 6): missing Windows updates, missing .NET Framework updates, an outdated
  OpenSSH server, and end of life for the exact edition.
- **The network guesses are answered** where the login decides them (6.5).

Terms: a KB is Microsoft's number for one update. ESU is paid updates after support ends. LTSC is
the Windows client with long support. Server Core is Windows Server without a desktop. WSUS is a
customer's own update server. Ordinary updates, hotpatches and baselines are explained in 5.1.

**Releases.** The rule was tested on eight: Server 2016, 2019, 2022 and 2025, Windows 10 22H2, and
Windows 11 24H2, 25H2 and 26H2. In W2 it was also tested on Windows 10 LTSC (2016, 2019 and 2021)
and Windows 11 23H2 and 26H1, for ordinary updates. Server 2012 R2 and older get end of life only, and so do Windows Server's channel
releases (1709 to 20H2, and 23H2). For any other build the report says that the release is not known.

**Server 2016 is covered in part**: Windows updates, not .NET Framework. It has no OpenSSH server of
its own, only Microsoft's download from GitHub, and it leaves support on 2027-01-12 (ESU until
January 2030). The rule needs only two small exceptions for it (5.2, 6.2), so it is not left out. The
guide in section 7 does not cover installing and updating the GitHub download.

**Not covered**, and the report says so:

- Defender, Store apps and drivers. Office, Edge, SQL Server and programs from other vendors were left out
  here too. Since then Sussus reads Windows' list of installed programs and the versions of SQL Server and Office with
  six more commands, and judges the programs in its own table (`docs/ssh-windows-programs.md`).
- Settings that a fix needs besides the update (6.5; also CVE-2023-24932).
- Which server roles are in use: a missing update is reported whether or not the host uses the
  part it fixes.
- The Linux checks of level `config`. With `level: config` a Windows host gets ten commands of its own
  after the eight (`docs/ssh-windows-config.md`).

## 3. Login and commands

### 3.1 Recognising Windows

The SSH server sends its name before the login. Microsoft's server starts it with
`OpenSSH_for_Windows_`, and no setting removes that.

- Each entry in the command table gets a platform, `posix` or `windows`. The session refuses a
  command whose platform is not the server's.
- Another SSH server on Windows (Cygwin, MSYS2, Bitvise) lacks the prefix. The stage stops before
  level `config` and says why when `uname` answers `MSYS_NT`, `CYGWIN_NT` or `MINGW`, or when
  there is no `os-release` and `uname` fails.
- Host keys, pins and `sussus ssh fingerprints` work as for Linux.

### 3.2 The commands (level `inventory`)

Every command starts with `C:\Windows\System32\reg.exe query` and ends with `/reg:64`. `NT` is
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, `CBS` is
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing`. Paths with a space are
quoted.

| Id | Reads | Why |
|---|---|---|
| `win-build` | `NT` `/v CurrentBuildNumber` | the release: `20348` |
| `win-ubr` | `NT` `/v UBR` | the update revision: `0x1783` = 6019 |
| `win-type` | `NT` `/v InstallationType` | `Client`, `Server` or `Server Core`. Server 2025 and Windows 11 24H2 are both build 26100 and have separate updates |
| `win-edition` | `NT` `/v EditionID` | support ends on different dates for Home/Pro, Enterprise and LTSC |
| `win-packages` | `CBS\Packages` `/f Package_for_ /k` | names of the update packages: ordinary updates or hotpatches (5.1), .NET updates, processor, an update waiting for a restart |
| `win-dotnet` | `HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full` `/v Release` | which .NET Framework version is active |
| `win-openssh` | `CBS\Packages` `/f OpenSSH-Server-Package /k` | whether Windows' own SSH server is installed. On Server 2025 the package is always there, so it says nothing |
| `win-restart` | `CBS\RebootPending` | the key exists while a restart is pending |

Reasons for this exact form:

- **Named values only.** The whole `CurrentVersion` key also holds the product key. `ProductName`
  is not read: it says "Windows 10 Enterprise" on Windows 11.
- **`/reg:64`.** From a 32-bit shell the package list is not found without it.
- **Only key names and values are parsed, never `reg`'s messages**, which are translated. Text a
  shell adds before the answer is skipped. `win-restart` is read from the exit status.
- **A key that is absent and one that is refused look the same.** So the absence of `win-restart`
  is never reported as "no restart pending".

### 3.3 What a standard account can read

Measured with an unprivileged local account and a key login:

| | Result |
|---|---|
| The eight commands | allowed on all three systems. 0.02 to 0.1 s each with cmd, 0.1 to 0.4 s with PowerShell, at most 1 KB |
| `systeminfo`, `Get-HotFix`, `dism` | access denied |
| Default shell cmd, Windows PowerShell or PowerShell 7 | the same answers |
| Default shell Git Bash | every command fails with 127: reported as a coverage gap |

### 3.4 When the login fails

Windows checks the account itself, not only the key. When the account is disabled or expired, or a
policy keeps it from logging in over the network, the server drops the connection instead of
refusing the login (measured). Before W1 Sussus reported that as `connect_failed` or
`protocol_error`.

It gets its own result, `account_refused`, used only when the name says OpenSSH for Windows, the
host key was accepted, the login had begun and the connection then ended. The text says
"probably", lists the causes, and names the line to look for in the server's log ("unable to
resolve user"). It is not retried. A login that did not finish within the login timeout is
`timeout`, also when the connection ended then.

### 3.5 Rule text

Rule 3 in `ARCHITECTURE.md` stands as written: it already covers one login per listed host and
"read-only commands from a fixed, reviewed table". Two other texts change.

`docs/ssh-auth-scanning.md`, non-goals. Before W1: "Windows hosts (WinRM, SMB with credentials),
network devices ...". Proposed:

> Windows hosts by any other way than their OpenSSH server (`docs/ssh-windows.md`): no WinRM, no
> WMI, no SMB with credentials. Network devices ...

`ARCHITECTURE.md` section 5, "Authenticated SSH", gains:

> A server that identifies itself as OpenSSH for Windows gets only commands marked for Windows, and
> no other server gets those. Its default shell runs the string: `/c "<string>"` for cmd, `-c` for
> PowerShell.

## 4. Microsoft's data

Source `msrc`: the Security Update Guide's API, `https://api.msrc.microsoft.com/cvrf/v3.0/`, one
JSON document per month, no key. Each row says: this CVE, on this Windows version, is fixed by
this KB in this build.

The rules that follow from the documents (counts in `docs/data-sources.md`):

- **A fix without a build counts as installed from the first build listed since May 2021.** Before
  that month builds are often missing. Updates are cumulative, so a host at or above that build has
  every fix that has no build. A host below it gets the finding, with "and older fixes, not
  counted".
- **All 132 documents are read** (371 MB), because Microsoft adds new fixes to old ones. Later syncs
  read only those that changed: about half of it after a week, nearly all after a month.
- **Server 2025 and Windows 11 24H2** share build 26100. They are matched as two releases, by
  `InstallationType`.
- **Releases with shared revisions count as one group**: 19041 to 19045; 22621 and 22631; Windows
  11 26100, 26200 and 26300.
- **A row with another release's build is dropped and counted.** For Server 2025 since January
  2026 that is a build from 7463 to 32229.
- **A server is matched against the rows for both installation types**, because the document of
  July 2026 lacks most Server Core rows.
- **End of life is decided first** (6.4): when support ends, Microsoft stops listing the release
  instead of saying "affected".
- **Exploitation comes from CISA's catalogue only**, as today: Microsoft's own flag misses
  CVE-2025-59287.
- **No licence is stated for the data.** The operator downloads it. Sussus ships none of it,
  except a small slice in its tests, as for its other sources. Question 2.

Stored: 157,440 rows in December 2026, one per release, processor, document, CVE, kind, build and
KB, with the month and Microsoft's component name, in a new table, vulndb schema 4. `api.msrc.microsoft.com` joins
the hosts `db sync` may contact.

## 5. The rule

### 5.1 Which updates the host runs

Most hosts install the **ordinary** cumulative update each month and restart. Some Server 2022,
Server 2025 and Windows 11 machines use **hotpatches**: in some months they take the ordinary
update (the **baseline**, with a restart), and in the others a small update without a restart that
leaves the revision lower.

| Package list | The host runs |
|---|---|
| `Package_for_RollupFix` with the host's own revision | ordinary updates |
| `Package_for_HotpatchFix_<revision>` with the host's own revision | hotpatches |
| neither | not known: a CVE is decided only when both rules below agree |

The first line held on every system measured. The second is from another project's recording of a
real Server 2025 Azure Edition host; no hotpatched machine was available here (question 5).

**The baseline** is an ordinary update with no hotpatch beside it. The host's is the newest one in
Microsoft's rows that is not newer than the highest `RollupFix` below the host's revision. That
package need not be a baseline itself: the list can also name updates that were downloaded and never
installed. It also keeps old ones: Windows 11 24H2 and Server 2025 list the update they were made with
(26100.1742, a baseline) for good. So when the package is newer than everything in the rows, the
data is older than the host, its baseline is not known, and the kind of updates is "not known".

In October 2025 a second ordinary update without a hotpatch came later in the month (20348.4297 and
26100.6905, for WSUS), and hotpatched hosts got its fix as a separate update. Such an update is never
the baseline of a host that runs a hotpatch. Microsoft's article for 26100.6905 (KB5070881) says that
a host which installs it gets ordinary updates until the next baseline, and that some hosts only
downloaded it. The same is assumed for 20348.4297, whose article says nothing of it.

A hotpatch stands beside an ordinary update when more than half of that update's CVEs also name a
hotpatch; it is the one that most of them name.

### 5.2 Fixed or missing

For each CVE: does an update the host has contain the fix? The first line that fits decides.
"Undecided" means shown in the host's row with its KB, neither counted as missing nor called
fixed.

| Host | Case | Answer |
|---|---|---|
| Ordinary updates | build at or above the update with the fix | fixed |
| | below it | **missing** |
| | only a hotpatch has a row for it | fixed from the next baseline on, else undecided |
| Hotpatches | the baseline has the fix | fixed |
| | a hotpatch newer than the host's has it | **missing** |
| | a separate update has it | undecided: "check that KB5141821 is installed" |
| | the host's hotpatch or an earlier one has it | fixed |
| | only an ordinary update has it, no newer than the one beside the host's hotpatch | undecided: "not in the hotpatch" |
| | only a newer ordinary update has it | **missing** |

**A separate update** is a small one beside the month's hotpatch, for example for PowerShell
(November and December 2026) or WSUS (October 2025). Microsoft's rows do not mark it. A KB is
separate when its type is `Standalone Security Update`, or when, in every document that names it,
another ordinary update of the same release has more CVEs and the same or a higher build. On the
releases with hotpatches this finds the separate updates and no others, except one that its rows
call a hotpatch: KB5123607 of August 2026, which stands in the code by its number.

**Some rows are not about the host's revision** and are always undecided: nine CVEs that only the
separate servicing stack of Server 2016 fixes, and six for the recovery environment and the Secure
Boot list.

### 5.3 How the rule was checked

**Against Microsoft's release calendar.** 722 ordinary builds and 88 hotpatches of the eight
releases were compared with the CVEs of their release: 4.55 million answers, 729 of them
undecided. None is a false "fixed" or a false "missing". (34 more differ from the calendar and are
right; `docs/data-sources.md` explains them.) The first version of the rule had 727 undecided and two
wrong "missing", which the calendar cannot show: CVE-2026-6726, fixed by KB5123607, the separate
update that its rows call a hotpatch. Without the hotpatch rule there would be 17,704 false
"missing", and taking the lowest build of any kind gives 119 false "fixed".

The rule was adjusted on these same rows, so this shows that it fits today's data, not next
month's. The check took the kind of host and its baseline from the calendar, not from a package
list. It left out 17 hotpatches for which the calendar has no baseline, and the 15 CVEs above. It
cannot see an error in Microsoft's own rows. Two are known. May 2026's rows for Windows 10 22H2 and
Windows 11 23H2 (x64) name June's update (`docs/data-sources.md`, "Wrong build"). A host that has
May's update and nothing later is told that it has April's, with about 55 CVEs too many. And no row
names KB5034860 (20348.2277), Server 2022's hotpatch of February 2024. A host that has it and nothing
later is told that it has January's update, with 40 CVEs too many, three of them exploited. In both
cases a host with a later update is judged right.

**Against Microsoft's update agent**, the one built into Windows. On the three machines neither
finds a missing Windows or .NET update. For four older Server images (February 2025 to June 2026)
both name the same .NET update, and on three the same Windows update. On the oldest the agent
offers an earlier update first, because the newest one requires it. The agent names updates, not
CVEs, so this checks the update level only.

## 6. Findings, report, diff

### 6.1 `windows-update-missing`: one per host

A Server 2022 host one month behind misses about 700 fixes today, a year behind about 4,000, and
one action installs them all. So one finding per host:

> **Windows security updates are missing (build 20348.5870, monthly update of November 2026)**
> Windows Server 2022 Datacenter has the monthly update of November 2026. 691 CVEs are fixed in later
> updates, 2 of them exploited in the wild (CISA KEV): CVE-2026-145705, CVE-2026-105519. Run Windows
> Update until it offers nothing more, and restart. At least KB5143584 (build 20348.6019) is needed.

- **Rating** as for packages: the worst CVE's score, KEV and EPSS. Most hosts that are behind come
  at the top of the report: 9 of the 12 monthly updates of 2026 for Server 2022 fixed an exploited
  CVE. The month in the title and the number of exploited CVEs tell the hosts apart.
- **Confidence** `confirmed`; `probable` for hotpatched hosts and when the package list does not
  match the build (question 5).
- **Identity**: host, build and the exploited CVEs that are missing (question 3). 6.2 and 6.3
  follow the same rules for rating and identity, with the package or server version instead of the
  build.
- **What to install.** The KB is named as the least that is needed, not as the one to pick. An old
  host may have to take an earlier update first, and Microsoft's data lists security updates only:
  KB5143994, which repairs a start-up fault after the December hotpatches for Server 2025, is not
  in it.
- **A hotpatched host** whose hotpatch builds on a newer baseline than its own is told that baseline
  first, which needs a restart. A host on the newest baseline is told a hotpatch.
- **A host past its end date with no sign of ESU** (6.4) is told that it needs ESU or a newer
  release: Windows Update offers it nothing.
- **Waiting for a restart.** The build changes only at the restart (measured on Windows 11). When
  a newer `RollupFix` is in the list and `win-restart` is there, the finding says that an update
  waits for a restart.
- **Age of the data.** The host's row always says it, also when nothing is missing: "no missing
  update in Microsoft's data up to December 2026". It never says "not vulnerable".

### 6.2 `windows-dotnet-missing`

.NET Framework is updated separately on everything newer than Server 2016. CVE-2026-142748, listed
as exploited on 9 December 2026, is fixed only there. The finding is `confirmed`, or `probable` when
`win-dotnet` gave no answer.

- `Package_for_DotNetRollup~...~10.0.4813.1` in the package list is `4.8.4813.0` in Microsoft's
  rows. The number also shows the version: 39xx to 41xx is 4.7.2, 44xx to 48xx is 4.8, 90xx and up
  is 4.8.1.
- **The list can hold two .NET packages, and only one counts.** GitHub's Server 2022 machine has
  4.8.1 up to date and a leftover package for 4.8, which read alone gives a false finding with an
  exploited CVE. `Package_for_DotNetRollup_481` decides when it is there, else the highest
  `Package_for_DotNetRollup`. If `win-dotnet` names another version, .NET is undecided and the
  report says so.
- On Server 2016 and Windows 10 1507 and 1607 .NET 4.7.2 and older get their fixes with Windows
  itself, so 6.1 covers them: a .NET row whose KB is one of Windows' own updates counts as a row of
  that update there. .NET 4.8 is updated apart; that is not checked, and the report says so. When
  `win-dotnet` gave no answer, which of the two holds is not known, and the report says that too.
- **With two updates of the same version in the list and a pending restart**, either can be the one
  that runs. A CVE fixed only in the newer one is undecided. The report counts these CVEs and says
  how many are exploited; the JSON report lists them.
- **After the end of support** the advice is ESU or a newer release, as in 6.1.

### 6.3 `windows-openssh-outdated`

A Windows feature that is added later starts at its original version until the next update is
installed. Measured on Server 2022 with the newest update: adding the OpenSSH server gave version
8.1, while the build still said December 2026. Such a server lacks 13 fixes since October 2024.
Without two of them, anyone who reaches the port can run code without logging in (CVSS 9.8):
CVE-2026-97816 and CVE-2026-125570, from October and December 2026. This design asks customers to
turn the server on, so it has to find this.

- **The sign is a version below 9.5 in the server's name.** It needs no login, so it also covers
  Windows hosts outside the `ssh` section.
- **It has two possible causes**: Windows' own server without an update since October 2024, or an
  old build from GitHub, which Windows updates never reach. Without a login the finding is
  `possible` and gives both ways out. With a login, no package in `win-openssh` means GitHub's,
  provided `win-packages` answered. A package makes the finding `probable`. On Server 2025 the
  package says nothing, so it stays `possible`.
- **9.5 does not mean safe**: every version since October 2024 says 9.5. Without a login that read
  the updates the report says that it cannot tell. With one, the build answers for Windows' own
  server; a server that is not Windows' own, or not shown to be, stays open. On Server 2025 one that
  says exactly 9.5 is taken for Windows' own, because that one is always installed there. An old
  GitHub build of 9.5 looks the same, and nothing the login reads tells them apart. The connect
  engine stops matching a Windows server against the OpenSSH project's version ranges; with Nmap
  that does not happen today either.
- The CVEs are those Microsoft files under "OpenSSH for Windows" for the host's release, and only
  those every release the host can be has in common. None are listed for a GitHub build or an
  unknown release; the finding is then High, as for unsupported software. Up to build 14393
  (Server 2016) Windows has no server of its own, so only GitHub's is named there.

### 6.4 `windows-eol`

As today, but from the edition instead of every edition the build can be. Windows 11 24H2 ended on
2026-10-13 for Home and Pro and runs to 2027-10-12 for Enterprise. The finding replaces the
network's `windows-eol` for the host. An edition Sussus does not know is judged as today.

Where ESU is sold, a host at or above the first build Microsoft's data lists after the end date
has had ESU: the finding becomes a note until ESU ends. For Windows 10 22H2 that is 19045.6575.
This needs `msrc`, so it comes in W2.

### 6.5 The network guesses

A `windows-kev` guess, and each CVE in the summary `windows-kev-other`, is dropped when the login
answered it, either way, or when it names only a release that the login ruled out (Server 2025 and
Windows 11 24H2 share a build). It stays when:

- the rule leaves the CVE undecided, or `msrc` was never read;
- Microsoft's data has no fix for it on this release. One exception: a CVE from before May 2021
  counts as fixed when the host is at or above the first build of section 4, but not when Microsoft
  lists it under .NET Framework (CVE-2020-0646) or Defender (CVE-2017-8540), which are updated apart
  from Windows. On Server 2016 and Windows 10 1507 and 1607 .NET 4.7.2 and older are updated with
  Windows (6.2), so such a .NET CVE counts as fixed there; with .NET 4.8 it stays, not checked;
- the update is not enough. A short list in the code: CVE-2021-34527, CVE-2021-36942 and
  CVE-2022-26925 (Microsoft asks for further settings), CVE-2021-36934 (old shadow copies must be
  deleted; LTSC 2019) and CVE-2013-3900 (a setting). The text says so;
- the network and the login show builds that cannot be one machine (versions that share system files
  can: "W1 as built"). The SSH port may then lead to another machine, and the report says so.

A direct test (`smb-ms17-010`) keeps its own finding. If it disagrees with the login, the report
says so.

### 6.6 Report and diff

- The SSH table shows edition, build, kind of updates, undecided CVEs, pending restart and what is
  not covered.
- **CVE lists are cut.** A test finding with 4,000 made the HTML report 58 pages instead of 8.
  HTML gets the exploited ones and the 20 with the highest EPSS, then "and N more". A CSV cell
  gets at most 1,000, because Excel cuts longer cells. JSON keeps all. The finding stores its CVEs
  in that order, because the report does not read the database.
- **New diff rule** (WU in the code). A finding closes only when the newer scan could decide the same question:
  the commands it depends on answered, `msrc` was read and covers the release, and the baseline
  (5.1) or the .NET version (6.2) is known. Otherwise it is "not re-tested". CVEs of the
  old finding that are now undecided are listed with the closed one. When the host still has a
  finding of the same kind, the old one closes as `replaced`, not as fixed. When the newer login did
  not read everything, or its scan had older data or no catalogue from CISA, and its finding for the
  same build (or the same .NET Framework) names no other exploited CVE, the two are the same finding.
  A guess that the login answered closes with that reason.
- **Scheduled scans** report a login that failed or did not read everything as a problem; today they
  say nothing. A finding that appears only because of it is held back, and the run remembers that. The
  next run's findings are compared with the last login that could judge them, and one that was held
  back does not count as known, so one that is really new is told a night later and once.
  "Could judge" is the diff's own rules asked backwards (`shown_gone`), for Linux hosts too. A login
  that read another build than the finding's shows that the host did not have it then, whatever else
  that login left open.

## 7. The account

The guide is `docs/ssh-scan-account-windows.md`. Its main points:

1. Add the OpenSSH server (on Server 2025 it is there but off), and **do not start it yet**.
   Adding it also creates a firewall rule that is switched on for every sender. **Change that
   rule** to the scanner's address and the host's network profile; a second rule does not narrow
   it.
2. **Run Windows Update again** and check the version of `C:\Windows\System32\OpenSSH\sshd.exe`
   (6.3). The guide lists the right ones. Then start the service and set it to start
   automatically.
3. A local, unprivileged account. On Server 2025 it must be in the group `OpenSSH Users`. Deny it
   interactive, RDP, batch and service logon, and keep network logon.
4. The key in a file under `C:\ProgramData\ssh` that only administrators can change, with
   `restrict,from="<scanner>"`, chosen by a `Match User` block.
5. **Log in once from the scanner at set-up.** The first login creates the account's profile: a
   folder under `C:\Users` and registry entries (12 to 20 s). Apart from log entries that is all a
   login changes, and it should not happen during a scan (question 4). The profile stays loaded
   until the machine restarts, because the server never unloads it; removing the account has to.
6. Tell those who watch the logs. A public detection rule matches four of the commands.

The user name `administrator` gets the same guard as `root` in the engagement file
(`allow_root_login: true`). The file does not say which hosts are Windows, so this also applies to
a Linux account of that name.

## 8. Code, tests, phases

New files: `ssh/windows.py` (parser), `vulndb/sources/msrc.py`, `matching/windows_update.py` (the
rule). Easy to miss in the existing ones: the platform is part of the command table's hash
(`net/ssh.py`); a Windows inventory is complete without a package count (`ssh/inventory.py`,
`scan/runner.py`); the new checks are recorded as run (`service/scan.py`); all texts in nb and en.

| Phase | Content | Done when |
|---|---|---|
| W1 | Recognise Windows and stop the Linux commands (own pull request); login, commands, parser, end of life, account guide | recordings from Server 2016 to 2025 and Windows 11 parse; a scan of GitHub's Windows machines gives the right build |
| W2 | Source `msrc`, the rule, the other findings, report and diff | the check of 5.3 runs as a test on a small slice of the data, and once more on all of it by hand |
| W3 | Lab host and weekly check | both green |
| W4 | Level `config` for Windows (SMBv1, NLA, LSA protection, `sshd_config`) | its own note, `docs/ssh-windows-config.md`, says what is built |

**Lab.** Docker on Linux cannot run Windows. The lab gets one SYNTHETIC host (.188): an SSH server
that calls itself `OpenSSH_for_Windows_9.5`, answers the eight commands from a recording and fails
the test on anything else. It proves the path from login to report, and that no Linux command is
sent.

**Weekly check.** `realworld.yml` gets two jobs on GitHub's Windows machines, about 25 to 35
minutes each: set up the account as the guide says, scan, and compare with Microsoft's update
agent. Older images are read in containers, without SSH, so that there is always something missing
to find.

### W1 as built

- **Edition names** come from a table in `matching/windows_host.py`, not from Windows'
  `ProductName` (3.2; sources in `docs/data-sources.md`, "Windows editions and channel releases").
  An edition that is not in the table is judged as if every edition of the release were possible.
  When support has ended for some of them only, nothing is claimed: a note says so, and a diff does
  not call the older finding fixed.
- **The network's `windows-eol` is replaced only when both can be the same machine.** Versions that
  share system files count as one: over the network a Windows 10 22H2 host (19045) presumably shows 19041.
  Any other build means that the SSH port may lead to another machine: both findings stay, with a
  note.
- **The confirmation before a scan names both lists of commands**, because the engagement does not
  say which hosts are Windows.
- **An accepted risk on the network's finding does not carry over** to the login's: they are
  different findings to `sussus triage`, though a diff treats them as one.
- **The package names are stored**, so an old scan can be judged again.
- **Run on GitHub's Windows machines** (Server 2022, Server 2025, Windows 11 25H2), with the account
  guide's own blocks: build, revision and edition were the machine's own. What was checked and what was
  not is in the guide's last section.

### W2 as built

- **Files.** `vulndb/sources/msrc.py` (table `windows_fix`, schema 4 of the local database),
  `matching/windows_update.py` (the rule), `matching/windows_missing.py` (Windows, .NET, the
  guesses), `matching/windows_openssh.py`, `report/windows.py`.
- **A host record says what was judged.** `matching.updates` and `matching.dotnet` hold a result or
  a reason (`docs/report-format.md`). The report and the diff read only that.
- **The KB "at least" is the first cumulative update that has every missing fix.** A separate
  update is never the advice: the next cumulative one has it too. A hotpatched host is told the first
  hotpatch with the last fix, or the baseline before it. When that hotpatch lacks some of the
  fixes, the advice says that they may only come with the next baseline.
- **An older guess of the network can lack the release in its text.** The records of EternalBlue
  leave out Server 2016. So a guess from before May 2021 is never dropped as "another release".
- **The diff rule is called WU** (`report/diff.py`). A guess that the login answered closes as
  "the login showed the fix", "another release" or "replaced". "Replaced" needs a finding in the
  newer scan that names the CVE.
- **Without CISA's catalogue in the database** the findings say so. They do not say that none of the
  CVEs is exploited: the field "CISA KEV" says that it is not known, for every finding with CVEs.
- **OpenSSH 9.5 or higher without a login** stands under the coverage gaps: every version since
  October 2024 says it. So does an older version when the scan had no vulnerability database, because
  its finding is only made with one.
- **What was not judged counts in the host's assessment** (`matching/windows_gaps.py`). A login
  removes the network's guesses, so a host whose updates, .NET Framework or OpenSSH server could
  not be judged is never "most likely not vulnerable"; the assessment names the check.
- **An update without a build** takes the build that the same KB has in the release's other rows, when
  they agree. If none has one, the CVE is undecided. This is a guard: no row from May 2021 on lacks its
  build today, and the older ones follow section 4.
- **When `win-restart` gave no answer** and the list has two updates of .NET Framework, either can be
  the one that runs, as when a restart is pending.
- **A resumed scan is matched again.** When the database has lost a source since the first round, or
  has older data, what the first round said stands.
- **`sussus watch` judges the host again** with the data of the day ([`new-cves.md`](new-cves.md), section 4), by the same
  code (`matching/stored.py`). It goes by the build and the packages of the last login, so an update that came out
  on that day or later is listed with "Windows may have installed the update since". It never gives a desktop notice, and
  counts in the assessment as `possible`. A flaw that the scan had named is told when it enters KEV. The guesses that a
  login answered are not brought back, neither by that scan nor by a later one without a login. The updates a host
  lacks are remembered by host and check, because the finding's id changes with the exploited flaws.
- **A document that disappears from Microsoft's list** is kept, unless a new document for the same
  month has at least half of its rows. A list or a document much smaller than before is refused, and
  the older data stays.
- **Data that stops early.** When the last month for the host's release is two or more behind the
  rest and its support has not ended, the report says that later fixes are not known.

### W3 as built

- **The lab host** is `lab/sshauth/winssh/winssh.py`, a small asyncssh server, with the answers of the
  recorded Server 2022. The answers are keyed by the exact command texts of `net/ssh.py`'s table, so a
  command that is changed there gets "is not recognized" until the host is recorded again. It has two
  states, one month behind and up to date: the lab test scans both and checks that the diff closes
  the findings. Its list of installed programs is typed in (`docs/ssh-windows-programs.md`).
- **It does not end the connection on an unknown command**, as section 8 can be read. It answers like
  cmd and logs the command, and the tests compare the whole log with the table.
- **The weekly check runs the account guide itself**, not a copy of its commands.
- **The update agent is compared by question, not by KB number** (`docs/realworld-check.md`,
  "Windows"). For an image from February 2025 the agent names the update of September 2026, which must
  come before December's.
- **An image is judged without a login**, by the same reader and rule.

## 9. Not verified

- A hotpatched host. The package names come from one third-party recording. How a separate update
  appears in the list is not known, so it is always undecided, never called installed.
- Domain accounts, domain controllers, and a password instead of a key. Some domain accounts
  cannot log in with a key since Microsoft's January 2026 updates (an open issue in their OpenSSH
  project).
- A real host that lacks an update of Windows or .NET Framework. GitHub's machines had them all in
  December 2026. Microsoft's own update agent agreed on Server 2025 and Windows 11. On Server 2022 it
  offered the month's update again, because the OpenSSH server had been added after it (6.3).
- What a login answers of the network's guesses, on a real machine: the CVE sources were not synced
  there.
- The version of Windows' own OpenSSH server after the restart that its update asks for, and a
  pending restart on Server 2025.
- A real login on Windows 10, Server 2016 and Server 2019. For the two servers the registry was
  read from container images.
- Adding the OpenSSH server on a host that gets its updates from WSUS.
- `sussus watch` on a real Windows host.
- Azure Local, and Windows in other languages than English.

## 10. Questions for the owner (all answered as recommended, 2026-12-26)

1. **Way in.** All four cost the customer something:

   | | The customer must | Sussus must |
   |---|---|---|
   | (a) OpenSSH | turn on the OpenSSH server: a new open port, and Microsoft has fixed two flaws rated 9.8 in it since October | add the platform to the stage it has |
   | (b) Registry over SMB (port 445) | make a standard account with a password, and let the scanner reach port 445. That gave build, revision, type and edition on Server 2022 and 2025 (measured). The package list and .NET need two more paths in a Windows policy. On Windows 11 the service is off | get a second login path and a change to rule 3. A password instead of a key, no pinned host key, and the old login protocol NTLM, which Microsoft plans to switch off by default |
   | (c) WinRM | give the account a group. Tried with a standard account, and it did not work here | as (b) |
   | (d) WMI | give the scanner a local administrator, or rights in two places | as (b) |

   Recommended: (a). It uses a key and a pinned host key, reads everything section 5 needs, and
   most of the code exists. (b) is a real alternative for customers who will not turn on OpenSSH,
   and it needs nothing installed on Server 2016. The data source and the rule (W2) are the same
   for both, so (b) can come later without redoing them.
2. **Data source.** (a) Microsoft's API; (b) only the CVE List we already have. (b) cannot say
   which update to install, and it has no hotpatch builds: a fully updated, hotpatched Server 2025
   would get 741 false "missing". (a) has no stated licence. Microsoft's API terms allow copying
   what is "necessary to enable an intended usage scenario", and whether that is enough, also for
   a small slice in our tests, is yours to judge. Recommended: (a).
3. **One finding per host?** One per CVE would give hundreds per host. The open point is what an
   accepted risk (`sussus triage`) covers:
   - (a) host and build. An accepted risk then also hides CVEs that become exploited later, and a
     scheduled scan sends no notice for them.
   - (b) host, build and the missing exploited CVEs. One more exploited CVE opens a new finding
     and sends a notice. The price: CISA added such CVEs on 12 dates in 2026, so a host that stays
     behind must be accepted again about once a month.

   Recommended: one finding per host, with (b).
4. **The profile folder.** The first login of a new account creates it, even if every command is
   read-only. Accept that, with the guide asking for the first login at set-up? Recommended: yes.
5. **Hotpatched hosts.** (a) Use the rule now, but mark the finding `probable` until a real
   hotpatched host has been scanned; (b) report them as not checked until then. Recommended: (a).
6. **Which accounts first?** A local account works but must be made on each host. A domain account
   is made once, but a lost key then opens every host. A domain controller has only domain
   accounts. Clients hardened after Microsoft's or CIS's guide refuse both kinds until the
   customer makes an exception. Recommended: servers and ordinary clients with a local account
   first. The rest comes later: the engagement file goes on refusing names like `DOMAIN\user`, and
   the guide says that domain controllers and hardened clients are not tested.
7. **.NET Framework in W2**, not later? It costs one command, and one of its flaws is being
   exploited now. Recommended: yes.
8. **Tests on Windows** (section 8): (a) the synthetic lab host; (b) the two weekly jobs. GitHub's
   standard machines are free for public repositories, and the jobs never run on your own runner.
   Recommended: both.
