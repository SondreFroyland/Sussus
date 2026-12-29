# Authenticated SSH: installed programs on Windows hosts (design note)

Status: **proposal, nothing built**. The owner has said yes to reading the names and versions of installed
programs, and to building both phases once this note is merged. Section 11 has the questions that are left.

Phases W1 to W4 read which Windows a host runs, which updates it lacks and some of its settings. They say
nothing about the other programs on it. This note adds them: the same login reads Windows' own list of
installed programs, and Sussus compares the ones it knows with its local vulnerability data.

"Measured" means run on GitHub's Windows Server 2022, Server 2025 and Windows 11 machines. "The prototype"
is a trial version of the comparison, run on the real data of 2026-12-29. Facts and sources:
`docs/data-sources.md`, "Installed programs on Windows". Section 10 lists what was not checked.

## 1. Why

A host with every Windows update can still be broken into through an old program. CISA's catalogue of
exploited flaws (KEV) had 1870 entries on 2026-12-28:

| Where the flaw is | Entries | Added 2025 and 2026 | Used by ransomware |
|---|---|---|---|
| Windows itself | 288 | | |
| Programs from others than Microsoft that normally stand in the list of installed programs | 368 | 109 | 84 |
| Microsoft's programs besides Windows (Office, Exchange, SharePoint ...) | 101 | 29 | 32 |

So for a Windows host, more of what is exploited lies in the programs than in Windows, and Sussus is blind to
it today. (The rest is network devices, web applications, and server programs that are unpacked instead of
installed. The grouping was done by hand.)

**The work also found faults in today's network scan** (section 5.1). The worst: Sussus misses about two
thirds of PostgreSQL's known flaws without saying so. They are repaired first.

## 2. What you see

**One finding per program**, not one per flaw. Chrome 148 has about 3700 known flaws, and 3700 findings help
nobody.

| Finding | When | Confidence |
|---|---|---|
| `windows-program-outdated` | the installed version has at least one known flaw | probable, or possible (below) |
| `windows-program-eol` | the vendor no longer supports this version, by the end-of-life data Sussus already has | probable |

An example, with the numbers the prototype gave (`High`, port none):

> **WinRAR 6.22: 7 known flaws, 3 of them exploited (update to 7.23)**
>
> Windows' list of installed programs says WinRAR 6.22 (64-bit list). Among the flaws are CVE-2025-8088 and
> CVE-2025-6218, which are used in attacks. Sussus read only the list. It did not open the program and did not
> test the flaw. An entry can stay behind after a program was removed or updated some other way. Check the
> version in the program itself. If the program is gone, remove the entry.

- **Severity** is that of the worst flaw. KEV and EPSS follow the flaws, as for Linux packages.
- **The report shows the exploited flaws first, then the ten worst, then a count.** JSON has them all.
- **The advice is the lowest version of the same line without a known flaw**, for example Python 3.12.x and
  not 3.14. If the newest version of the line still has known flaws, the text says how many. If the line is no
  longer supported, it names the next line that is.
- **Several versions side by side are judged one by one.** GitHub's Server 2022 machine has five Python
  lines. The newest does not clear the older ones. The finding's id is the program and its line, so a triage
  decision still holds when a new flaw is added.
- **An old line can look good because its vendor has stopped naming it.** LibreOffice 7.6 has one known flaw
  and no support. Then "out of support" stands first, before the count.

**Why "probable".** The host itself says which version it has. That is better than a banner on the network
("possible") and weaker than Microsoft's own update number ("confirmed"). It is the same word as for the
settings of W4. With it, one program with a High flaw makes the host "most likely vulnerable" in the
assessment (question 4).

A single flaw is only "possible" when the version does not settle it. The report then gives the reason:

- NVD and the vendor disagree about this version;
- the flaw needs something Sussus cannot see: another processor, an optional part, a certain set-up;
- the flaw's existence is disputed.

The finding is "probable" when at least one of its flaws is, and its severity comes from those. If all are
"possible", so is the finding.

**What it cannot see is said once per host**, under the host and not as a finding:

> 690 programs listed, 26 compared. Not seen: programs installed for one user only, programs from the
> Store, programs that were unpacked and not installed, and libraries inside other programs.

A host without such findings never reads as "no vulnerable programs".

## 3. The commands

Four commands, for both of Windows' lists (64-bit and 32-bit programs):

```
C:\Windows\System32\reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall /s /v DisplayName /reg:64
C:\Windows\System32\reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall /s /v DisplayVersion /reg:64
```

and the same two with `/reg:32`. Measured on ten machines with 439 to 693 names, as the ordinary scan
account: 29 to 77 kB each, 0.2 to 0.6 s. (The first command of an account's very first login takes 6 to 20 s,
because Windows then builds its profile.)

- **Only names and versions leave the host.** The entries can also hold the name of the user who installed
  a program, a serial number and folders. So every command names the value it wants. One command for "all
  values" would be simpler and is not used.
- **At level `inventory`**, where Linux hosts already give their whole package list (question 1).
- **They run last in the login**, after the settings of W4. If one hangs or is cut off, the verdict on the
  Windows updates is already complete. Each has a limit of 1 MiB, about 14 times the largest answer.
- **Names and versions are joined on list and key**, never on line order: some entries have a name and no
  version, or the other way round.
- **The last line of the answer, "End of search: N match(es) found", must equal the number of lines read**,
  as it did on all ten machines. A program name with a line break in it could otherwise invent an entry.
- **`reg.exe` says nothing about entries the account may not read.** So Sussus never says that a program is
  not installed.

What is not read, and why:

| | Reason |
|---|---|
| Programs installed for one user (`HKU`) | an ordinary account cannot read other users' part, and it exists only while they are logged on |
| Store programs | the ordinary account can read a list with their names and versions (new Teams stands there), but the version can be older than the one people run. Possible later |
| `Win32_Product` (WMI) | asking for it makes Windows check every installed package, and can change them. Sussus must never do that |
| Program files on disk | the version in a file is better evidence, but needs a search of the disk |

## 4. Which programs

A table in the code, one row per program, reviewed by hand. **A program that is not in the table is
counted and never guessed.** A row says:

1. the exact forms of the name, and names that look alike and are something else (`MySQL Installer`,
   `OpenVPN Connect`, `Python Launcher`);
2. where the version stands and how to read it;
3. the program's names in NVD and in the CVE List, which often differ;
4. how to tell the vendor's lines apart (Firefox ESR, Acrobat's tracks, PostgreSQL 14 and 17);
5. whether the program updates itself (section 7), and its row in the end-of-life data;
6. where the name and version were seen. **A row is built only when they were seen in a real registry.**

Point 2 is where a simple comparison goes wrong, and silently, because the wrong number often looks newer.
All of these were seen on the machines:

| Program | The list says | It is |
|---|---|---|
| Python | 3.11.9150.0 | 3.11.9 |
| Jenkins | 2.255.4261 | 2.426.1, which stands in the name |
| OpenVPN | 2.6.801 | 2.6.8 |
| Java 8 | 8.0.3910.13 | update 391 |
| PostgreSQL | 16.16-4 | 16.16 |
| ImageMagick | 7.1.2.25 | 7.1.2-25 |
| FortiClient VPN | 7.4.3.6002 | 7.4.3 |
| AnyDesk | ad 9.8.6 | 9.8.6 |
| .NET Runtime (phase 2) | 64.0.4211 | 8.0.0, which stands in the name |

Point 6 also earned its place: of 37 programs the prototype knew by name, it missed Plex, because the real
name has "(x64)" at the end.

**Phase 1: 35 programs from others than Microsoft.** The name and version of each were seen in a real
registry, and each was tried on the real data with old and new versions.

| | |
|---|---|
| Browsers and mail | Chrome, Firefox, Firefox ESR, Thunderbird |
| Documents | Adobe Acrobat and Reader, Foxit PDF Reader, LibreOffice |
| Tools | 7-Zip, WinRAR, Notepad++, PuTTY, WinSCP, KeePass 2, VLC, Wireshark, ImageMagick 7 |
| Used by other programs | Oracle's Java 8 and JDK, Node.js, Python, Git, OpenSSL, Docker Desktop |
| Servers | MySQL, MariaDB, PostgreSQL, MongoDB, Tomcat, Jenkins |
| Remote access | TeamViewer, AnyDesk, OpenVPN, FortiClient VPN |
| Other | VirtualBox, Plex Media Server |

They account for 157 of the exploited flaws in section 1 (Chrome alone for 75).

**Waiting for one real entry:** Veeam Backup & Replication, VMware Tools, ScreenConnect, PaperCut, MOVEit,
TeamCity, FortiClient EMS, Serv-U and SolarWinds Web Help Desk. They run on servers and account for 34
exploited flaws. The prototype can compare them, but nobody has seen how they stand in the list, and they
could not be installed on GitHub's machines. A wrong guess would mean silence. They come in as soon as one
real entry is known (question 5).

**Later or not at all:** Confluence (the entry was seen, the data not tried); Citrix Workspace and Cisco
Secure Client (the data counts in other numbers than the list); Zoom (its entry leaves out the last part of
the version); Grafana and GIMP (the data was wrong or unclear too often); Eclipse Temurin and other builds of
Java (the data hardly names them).

## 5. The vulnerability data must be read better first

### 5.1 What the network scan gets wrong today

The trial also ran today's comparison for eleven server programs in 176 versions, and judged the answers by
the text of each flaw. httpd, Tomcat, PHP, OpenSSH, MariaDB and Elasticsearch come out right apart from a few
flaws. Five do not:

| Program | Today |
|---|---|
| PostgreSQL | its own records mark ordinary versions as `rpm`, and Sussus skips rows with that mark. **89 flaws are never found, without a word.** 18.3 is not told of CVE-2026-6467, although the flaw's text names every version before 18.7 |
| MySQL | the updated 8.4.13 gets 52 false hits, and none of the six flaws that Oracle names for it |
| nginx | the updated 1.30.9 and 1.31.11 get 19 and 17 false hits |
| Jenkins | the updated long-term release 2.580.3 gets 13 false hits, and users of that line are told to move to a weekly release. Six flaws are never found |
| Grafana | 61 flaws are never found, and a version with `+security-01` in it is compared with nothing |

Also, no version to update to is ever named for nginx, PHP and OpenSSH.

With the repairs tried together: PostgreSQL 14.10 goes from 53 hits to 92, MySQL 8.4.13 from 52 to the six
right ones, and nginx and Jenkins to none. These hits are "possible" today and stay so. The rest of the
network scan's comparison is not changed: several of the rules in 5.2 made it worse when tried there.

**This comes first, in a pull request of its own**, with the trial's cases as tests.

### 5.2 How an installed program is judged

For each known flaw of the program the answer is **affected**, **possibly affected**, **not affected** or
**not settled by the data**. The rules that mattered in the trial:

1. **Rows for other systems than Windows do not count.** NVD writes "Chrome, running on Android". Sussus
   stores the first half and only a mark that there is a condition. The CVE List has a `platforms` field that
   Sussus does not read. Both must be stored, so everybody's database is built again at the next `db sync`.
2. **NVD decides, and the vendor fills in.** NVD has finished only 37 % of the flaws from 2026. A vendor's
   row counts beside NVD's when it states both ends of the range, or when NVD's rows stop before the installed
   version. Taking everything from both gives false hits on updated programs; taking NVD alone loses two
   exploited flaws in PaperCut.
3. **Where the two disagree, the flaw is "possible"**, with that as the reason.
4. **A fix in the version's own line counts more than a row that ends in another line.**
5. **A row without a version is not used.** All 19 hits that the newest Firefox would get are such rows, from
   2003 to 2016.
6. **What the data does not settle is counted and never a finding.** A row without an end is one case. Firefox
   ESR 115 is the worst: 959 flaws are recorded with newer lines only, and nobody has written whether 115 has
   them. The finding's text gives the number.
7. **The installed number is cut to the parts that the vendor's releases have.** Otherwise 7.4.3.6002 counts
   as newer than 7.4.3.
8. **Test versions, versions that cannot be read, and versions far above all that the data knows are "not
   compared".** They are never "no known flaws".

### 5.3 How well it works

- **The newest version of 30 of the 35 programs gets no hit.** The other five (Foxit, KeePass, Python, MySQL,
  FortiClient VPN) have flaws for which the data names no released fix.
- **Every older version that was tried gets hits.**
- **56 flaws from 2025 and 2026 were drawn at random** from 47 programs, and the expected answers written down
  from the flaws' texts before the run. 410 of 428 answers were as expected. Of the other 18, nine were "not
  affected" in a line that is out of support. Six were wrong or too sure: three for PostgreSQL, two for
  MariaDB, one for Grafana.
- **The trial's known faults** are written down for the build: among others, flaws in 32-bit builds or on
  other processors that came out as certain.

The prototype has more rules than these and is about 1800 lines. It is not copied into Sussus. The comparison
is written anew with the eight rules above, and the trial's 707 cases become its tests. Where a case needs a
rule that is not worth its price, the answer becomes "not settled".

## 6. No answer

| What happened | What the report says |
|---|---|
| a command failed, was cut off, or its count did not fit | coverage gap: the list of programs was not read. The host is at least "somewhat vulnerable" |
| the login did not happen, or stopped early | the gap that exists today |
| no NVD data in the database | coverage gap: the programs were compared with nothing |
| NVD but no CVE List | the finding stands, and the report says that recent flaws are missing |
| a known program whose version cannot be read | counted as not compared, with the program's name |
| an unknown program | counted |

## 7. `diff`, `watch`, schedules

- **`diff`** calls a finding fixed only when both commands of that list ran to the end in the newer scan and
  the program has a higher version. A program that is gone is "no longer listed as installed". Older data
  than last time closes nothing.
- **When Sussus itself compares in a new way**, findings come and go although nothing was updated. The repairs
  in 5.1 do that. Each scan therefore stores a fingerprint of the comparison (`watch` already computes one).
  When it differs and the version is the same, `diff` says "Sussus compares in a new way" and not "fixed".
- **`sussus watch`** judges the stored programs against new data, as it does for packages today. Browsers
  update themselves within days, so a new flaw in one is only listed, unless it is exploited. The table says
  which programs that holds for.
- **Schedules.** A schedule was confirmed with a list of what the login runs. That list grows, so every
  schedule that logs in must be confirmed again, Linux ones included: the engagement file does not say
  which hosts are Windows.

## 8. What the list can reveal, and what is stored

Names of programs can say something about a person: a program for diabetics, a union's member system, a
church's accounting. On a personal computer the list is personal data, and such a name can be a special
category under GDPR article 9.

So Sussus reads the list into memory, compares it, and **stores only the programs in its own table, with
version, and the number of the rest** (question 2). No other name reaches the database, the report, the
log or the terminal. The names shown are the table's own, so text from the host is never printed. The
confirmation before a scan and the account guide say that the list is read.

The price: when the table gets a new program, older scans cannot be judged again. It takes a new scan.

**The customer's monitoring.** Reading this list is a known step in attacks (MITRE ATT&CK T1518). Of the
public rule sets that were read, Sigma has a rule at level "low" for it, and Elastic one whose alerts are
hidden by default. The commands Sussus already runs set off a "medium" rule. What Microsoft Defender for
Endpoint does was not checked. The account guide gets a line about it.

**The rules in ARCHITECTURE.md section 2 are not changed.** Rule 3 allows one login per scan and read-only
commands from a fixed, reviewed table. The four commands go into that table. `docs/ssh-windows.md` lists
"other vendors' software" as left out; that line changes.

## 9. Phases

**Phase 1**, three pull requests:

- 1a: the repairs for today's network scan (5.1), and the fingerprint for `diff` (section 7).
- 1b: what the data must hold (rule 1 in 5.2), the table and the comparison, with tests. Nothing to see yet.
- 1c: the four commands, the two findings, report, `diff`, `watch`, schedules, account guide, lab host .188.

**Phase 2, Microsoft's programs**, from Microsoft's own documents. Sussus already fetches them for Windows
and throws these rows away. Keeping them adds about 2.5 MB to a database of 1 GB. For Edge this is much
better than NVD: 52 of 73 exploited Chromium flaws against 9.

| | How good the data is | In phase 2 |
|---|---|---|
| Edge, WebView2 | a build on 98 % of the rows | yes. WebView2 is its own entry and can be far older than Edge: 131 beside 159 on GitHub's Server 2022. Microsoft names only Edge, so that finding is "possible" |
| SQL Server | KB and build on every row since June 2022 | yes. The list names the update itself ("Hotfix 4325 for SQL Server 2022"), but not which instance has it (question 3) |
| Exchange | KB and build on every row | yes, inside the host's own cumulative update. 2016 and 2019 have been out of support since 2025, and new flaws no longer name them, so the end-of-life finding matters most |
| .NET, Visual Studio, PowerShell | good | yes. PowerShell 7.7 comes as a Store package only and is probably not in the list |
| Office LTSC 2021 and 2024 | a build only since September 2026 | yes, from that month on (question 3) |
| Office 2016 and 2019 | partly, or only a web address | end of life only |
| Microsoft 365 Apps | a web address instead of a build on 92 % of the rows, and a build that would accuse updated hosts on the rest | named as "installed, not judged" (section 11) |
| SharePoint | good builds, but no registry value was found that shows the installed one | end of life; otherwise "not judged" |

**Tests.**

- Unit tests on the recordings from GitHub's machines. For each row one old version that must give hits and
  one new that must give none.
- The synthetic lab host .188 gets the four answers: an old 7-Zip in the state `behind`, a new one in
  `updated`.
- The weekly check on GitHub's Windows machines compares Sussus's list with the version in each program's
  own file, read by an administrator, and installs an old PuTTY from its vendor that must be found.

**Left out:** proposals for installing updates, a list of all programs as an inventory product, licences,
and programs on Linux beyond the packages that are read today. Also a separate page of Microsoft's that says
which build fixes a flaw in each update channel of Microsoft 365 Apps: it is made for people and not for
machines, and one wrong build was found in it.

## 10. Not verified

- **No complete run.** The commands, the list and the comparison were tried apart. Sussus itself has not read
  a list from a host.
- **The vendors' rows came through NVD's files.** The CVE List itself could not be downloaded in the trial.
  Everything in section 5 is run again on a database with it before release.
- **The cases are partly the testers' own.** Agents read the flaws' texts and rows and wrote the expected
  answers. For 82 of 309 verdicts more than one answer is accepted.
- **Machines:** GitHub's only, in English, with much developer software. Not Windows 10, not Server 2016 or
  2019, not a domain member, not a company's own packaging of a program.
- **Names in older versions** of the 35 programs can differ from those seen. A name that is not recognised is
  counted among the unknown ones. Adobe Reader 6 to 11 and Java 5 to 7 were not seen and are not in the table.
- **Office and SQL Server** were read right after installation and, for SQL Server, after one cumulative
  update on one instance. Security-only updates were not tried.
- **Microsoft Defender for Endpoint**: whether it reacts to the commands.

## 11. Questions for the owner

Unanswered questions are built as recommended, except question 3.

1. **At level `inventory`, so every engagement that logs in gets it?** Recommended: yes, because the level
   then means the same on Linux and Windows. The price is that every schedule with a login must be
   confirmed again. The alternative is level `config`, or a line of its own in the engagement file.
2. **Store only the programs Sussus knows, and a count of the rest?** Recommended: yes (section 8). The
   alternative is the whole list, as for Linux packages. Then `watch` can judge older scans when the table
   grows, and the database holds up to 700 names per host that can say something about a person.
3. **May phase 2 also read two more values?** Office's `OfficePackageVersion` and SQL Server's `PatchLevel`.
   They are versions too, but they stand outside the list, so they are more than the owner has said yes to.
   Microsoft writes that the number shown elsewhere for Office can be ahead of what is on the disk, and
   `PatchLevel` is the only one that tells several SQL Server instances apart. The ordinary account could read
   both. Recommended: yes. Without a yes, both programs are judged by the list alone, as "possible".
4. **"Probable" as in section 2?** Recommended: yes. Then one old browser makes the host "most likely
   vulnerable". With "possible" the host can at most be "somewhat vulnerable", also with an exploited flaw.
5. **Which programs do your customers use?** Name any that is missing. And if you have a machine with one of
   the nine that wait (section 4), the name and the version from Windows' list of installed programs are all
   that is needed, one line per program. Nothing else about the machine.
