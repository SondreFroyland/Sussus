# Authenticated SSH: installed programs on Windows hosts (design note)

Status: **proposal, nothing built.** You have said yes to reading the names and versions of installed programs,
and to building both phases once this note is merged (phase 1: 35 programs from other vendors, phase 2:
Microsoft's own). So the merge starts the build. Five questions are left. To answer them, read sections 1, 2,
8 and 11.

**What changes for you**

- A scan that logs in to a Windows host also says which known programs on it are old, for example "WinRAR
  6.22: 7 known flaws, 3 of them exploited". More hosts will be called "most likely vulnerable" (question 4).
- The network scan is repaired first (5.1). Its results for PostgreSQL, MySQL, nginx, Jenkins and Grafana
  change, also where nothing was updated.
- Every schedule that logs in must be confirmed again, Linux ones too (question 1).

"Measured" means run on GitHub's Windows machines. "The trial" is a prototype of the comparison, run on the
real data of 2026-12-28. Facts and sources: `docs/data-sources.md`, "Installed programs on Windows". Section 10
lists what was not checked.

Words used below:

- **NVD** is the US public database of known flaws and the versions they are in. The **CVE List** has the same
  flaws as the vendors themselves record them. **KEV** is CISA's list of flaws that are used in attacks.
  **EPSS** is the estimated chance that a flaw will soon be used.
- A **version line** is a series of versions that the vendor keeps up on its own, such as Python 3.12 or
  PostgreSQL 16. **ESR** is Firefox's slower edition for companies.
- A **hit** is a flaw that the comparison says a version has. A **false hit** is one that it does not have.
- An **entry** is what stands in Windows' list. A **record** is what stands in NVD or the CVE List.

## 1. Why

A host with every Windows update can still be broken into through an old program. KEV had 1870 flaws on
2026-12-28:

| Where the flaw is | Flaws | Added 2025 and 2026 | Used by ransomware |
|---|---|---|---|
| Windows itself | 288 | 53 | 85 |
| Programs from other vendors that normally stand in the list of installed programs | 368 | 109 | 84 |
| Microsoft's programs besides Windows (Office, Exchange, SharePoint ...) | 101 | 29 | 32 |

Sussus sees the first group and is blind to the other two. Phase 1 covers 147 of the 368. Nine more programs,
with 33, wait for one real entry (section 4). The other 188 stay unseen; Adobe Flash Player, which ended in
2020, has 35 of them. (The rest of KEV is network devices, web applications, and programs that are unpacked
instead of installed. The grouping was done by hand.)

**The work also found faults in today's network scan** (5.1). The worst: on a supported version of PostgreSQL,
Sussus misses a little under half of the known flaws without saying so, and more on older ones.

## 2. What you see

**One finding per program**, not one per flaw. Chrome 148 has about 3700 known flaws, and 3700 findings help
nobody.

| Finding | When | Confidence |
|---|---|---|
| `windows-program-outdated` | a newer release fixes at least one known flaw of the installed version | probable, or possible (below) |
| `windows-program-eol` | the end-of-life data that Sussus already has gives an end date for the version line, and it has passed | probable, or possible where the vendor sells longer support |

An example, with the trial's numbers (`High`, no port):

> **WinRAR 6.22: 7 known flaws, 3 of them exploited (update to 7.23)**
>
> Windows' list of installed programs says WinRAR 6.22 (64-bit list). Among the flaws are CVE-2025-8088 and
> CVE-2025-6218, which are used in attacks. For two more the data does not say whether 6.22 has them. Sussus
> read only the list. It did not open the program and did not test the flaws. An entry can stay behind after a
> program was removed or updated some other way. Check the version in the program itself. If the program is
> gone, remove the entry.

- **A program that is already the newest release of its line is not "outdated".** Flaws that no release fixes
  are only counted, as for Linux packages: "MySQL 8.4.13 is the newest release; 6 known flaws have no released
  fix". An exploited one still becomes a finding, "exploited, no update yet". For 20 of the 35 programs Sussus's
  end-of-life data says which release is the newest. For the rest it goes by the flaws' records. When they name
  no fixed version, the finding is only "possible" and says: look for a newer version at the vendor.
- **The report names the exploited flaws first, then the ten worst, then a count.** JSON has them all.
- **The advice is the lowest version of the same line without a known flaw**: from Tomcat 9.0.80 to 9.0.125,
  not to Tomcat 11. If even the newest version has known flaws, the text says how many are left. If the line is
  no longer supported, the advice names the next one that is.
- **Several version lines side by side are judged one by one.** GitHub's Server 2022 machine has five Python
  lines, and the newest does not clear the older ones. Two entries in one line, such as the 32-bit and the
  64-bit Python 3.14, are one finding, which names both versions and is judged by the lowest. Where the vendor
  keeps up only the newest version, as for Chrome and 7-Zip, the program is one line.
- **A triage decision holds until one more of the program's flaws is exploited**, as you chose for the missing
  Windows updates. Then it is a new finding, and a schedule sends a notice.
- **An old line can look good because its vendor has stopped naming it.** LibreOffice 7.6 has one known flaw
  and no support. Then "out of support" stands first.
- **Chrome, the ordinary Firefox, Notepad++ and Jenkins never get the end-of-life finding.** The data calls
  each of their versions "ended" when the next one comes. For 15 of the 35 programs, among them Acrobat, 7-Zip
  and WinRAR, there is no such data, and the text says that Sussus does not know whether the version is still
  supported.
- **A program that also answers on a port** (PostgreSQL, Tomcat, Jenkins ...) is found by the network scan too.
  Both findings stay, as for Linux packages, and the report links them. If the port shows a version that the
  list does not have, the login's finding is only "possible" and gives both versions.

**Confidence.** The host itself says which version it has. That is better than a banner on the network
("possible") and weaker than Microsoft's own update number ("confirmed"), so the finding is "probable"
(question 4). A flaw is only "possible" when the version does not settle it, and the report gives the reason:
NVD and the vendor disagree, the flaw is disputed, or it needs another kind of processor or a part that the
Windows installer does not have. Severity, EPSS and the mark for exploited flaws come from the probable flaws.
Without any, the whole finding is "possible". The end-of-life finding is High, as in the network scan.

**What Sussus cannot see is said once per host**, under the host and not as a finding:

> The list has 690 entries (one program can have many). Sussus knows 15 of the programs and compared them.
> Not seen: programs installed for one user only, programs from the Store, programs that were unpacked and
> not installed, and libraries inside other programs.

Programs that Sussus knows but cannot judge are named there, above all Microsoft 365 Apps, the subscription
version of Office. A host without findings never reads as "no vulnerable programs". Sussus also sees the
installed version and not the running one: an updated browser runs the old version until it is restarted.

## 3. The commands

Four commands, for both of Windows' lists (64-bit and 32-bit programs):

```
C:\Windows\System32\reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall /s /v DisplayName /reg:64
C:\Windows\System32\reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall /s /v DisplayVersion /reg:64
```

and the same two with `/reg:32`. Measured on thirteen machines with 439 to 693 names, as the ordinary scan
account: 29 to 77 kB each, 0.1 to 0.6 s. (The first command of an account's very first login takes 6 to 20 s,
because Windows then builds its profile.)

- **Only the name, the version and the key of each entry leave the host.** `reg.exe` always prints the key.
  Sussus uses it to put name and version together, and then drops it. The entries can also hold the name of
  the user who installed a program, a serial number and folders. So every command names the value it wants.
- **At level `inventory`**, where Linux hosts already give their whole package list (question 1).
- **They run last in the login**, after the settings of W4. If one hangs or is cut off, the verdict on the
  Windows updates is already complete. Each has a limit of 1 MiB, about 14 times the largest answer.
- **The number in the answer's last line must equal the number of value lines, whatever their type**, as it
  did on all the machines. A program name with a line break in it could otherwise invent an entry. Sussus reads
  only the number, because the words are in the host's language ("End of search: 251 match(es) found."). If the
  number is missing or does not fit, the list counts as not read. An answer with 0 matches has exit status 1
  and is still complete.
- **`reg.exe` says nothing about entries the account may not read.** So Sussus never says that a program is
  not installed.

**Not read:** programs installed for one user (an ordinary account cannot read other users' part), Store
programs (a list of those set up for all users can be read, but whether its versions follow updates was not
tested; possible later) and program files on the disk (that takes a search). Sussus must never ask WMI for
`Win32_Product`: that makes Windows check every installed package, and can change them.

## 4. Which programs

A table in the code, one row per program, reviewed by hand. **A program that is not in the table is counted
and never guessed.** A row says:

1. the exact forms of the name, and names that look alike and are something else (`MySQL Installer`,
   `OpenVPN Connect`, `Python Launcher`);
2. where the version stands and how to read it;
3. the program's names in NVD and in the CVE List, which often differ;
4. how to tell the version lines apart (Firefox ESR, Acrobat's tracks, PostgreSQL 14 and 17);
5. whether the program updates itself (section 7), whether that update also changes the entry, and its row in
   the end-of-life data. Jenkins' own update button replaces the program and leaves the old version in the
   list, so a finding on Jenkins is only "possible" and says why;
6. where the name and version were seen. **A row is built only when they were seen in a real registry.**

Point 2 is where a simple comparison goes wrong, and silently, because the wrong number often looks newer:

| Program | The list says | It is |
|---|---|---|
| Python | 3.11.9150.0 | 3.11.9 |
| Jenkins | 2.255.4261 | 2.426.1, which stands in the name |
| OpenVPN | 2.6.801 | 2.6.8 |
| Java 8 | 8.0.3910.13 | update 391 |

**A name that only resembles a known program is not judged, but it is told.** The table also has a loose form
for each program and for the nine that wait, such as a name that begins with "PaperCut". The report then says
that PaperCut seems to be installed and was not compared. It uses the table's word, never the host's text.

**Phase 1: 35 programs from other vendors.** The name and version of each were seen in a real registry, and
each was tried on the real data with old and new versions.

| | |
|---|---|
| Browsers and mail | Chrome, Firefox, Firefox ESR, Thunderbird |
| Documents | Adobe Acrobat and Reader, Foxit PDF Reader, LibreOffice |
| Tools | 7-Zip, WinRAR, Notepad++, PuTTY, WinSCP, KeePass 2, VLC, Wireshark, ImageMagick 7 |
| Used by other programs | Oracle's Java 8 and JDK, Node.js, Python, Git, OpenSSL, Docker Desktop |
| Servers | MySQL, MariaDB, PostgreSQL, MongoDB, Tomcat, Jenkins |
| Remote access | TeamViewer, AnyDesk, OpenVPN, FortiClient VPN |
| Other | VirtualBox, Plex Media Server |

They account for 147 of the exploited flaws in section 1, Chrome alone for 73. (27 of the 147 are in Adobe
Reader 6 to 11 and Java 5 to 7. Those were not seen, so they are only told about, as above.)

**Waiting for one real entry:** Veeam Backup & Replication, VMware Tools, ScreenConnect, PaperCut, MOVEit,
FortiClient EMS, TeamCity, Serv-U and SolarWinds Web Help Desk. They run on servers and account for 33
exploited flaws. The first six come in as soon as one real entry is known (question 5). Three need more: Serv-U
and Web Help Desk ship fixes that do not change the version, and TeamCity's entry holds a build number, which
needs a table kept by hand.

**Not in phase 1:** Confluence, Citrix Workspace, Cisco Secure Client, Zoom, Grafana, GIMP, and builds of Java
from others than Oracle. The list or the data does not give a safe answer for them yet.

## 5. The vulnerability data must be read better first

### 5.1 What the network scan gets wrong today

The trial also ran today's comparison for eleven server programs in 176 versions. The answers were judged by
the text of each flaw. For nginx, MariaDB, Grafana and Elasticsearch there were only NVD's own records to judge
by, which is weaker. httpd, Tomcat, PHP, OpenSSH, MariaDB and Elasticsearch come out right apart from a few
flaws. Five do not:

| Program | Today |
|---|---|
| PostgreSQL | It marks most of its own records as Linux packages (`rpm`), although they hold ordinary versions, and Sussus skips records with that mark. **50 flaws are never found, and 39 more only on some versions, and the report does not say so** |
| MySQL | the updated 8.4.13 gets 52 false hits, and none of the six flaws that Oracle names for it |
| nginx | the updated 1.30.9 and 1.31.11 get 19 and 17 false hits |
| Jenkins | the updated long-term release 2.580.3 gets 13 false hits, and users of that line are told to move to a weekly release. Five flaws are never found, and one only on some versions |
| Grafana | 52 flaws are never found and 9 more only on some versions. A version with `+security-01` in it is compared with nothing |

Also, no version to update to is ever named for nginx, PHP and OpenSSH, because records without an end or
without a version make every version look affected.

**The repairs:**

- PostgreSQL's own records are read as ordinary versions.
- A fix in the version's own line counts more than a vendor's record that ends in another line.
- An open range in an nginx record ends where the next line of the same record starts.
- Jenkins' long-term and weekly releases are told apart.
- The vendors' own spellings are looked up for Jenkins, Grafana and MySQL.
- Where NVD and the vendor disagree, NVD decides. This needs a change in what the database holds: when a vendor
  starts a range at `0`, Sussus must store it. Without that, 228 right hits for PostgreSQL would be lost.

With them, PostgreSQL 14.10 goes from 53 hits to 92, MySQL 8.4.13 from 52 to the six right ones, and nginx and
Jenkins to none. **What stays:** three old flaws on the newest OpenSSH and one on PHP, whose records name no
version (the report will say so), and one or two on updated Grafana 12.4, 13.0 and 13.1.

All these hits are "possible", today and afterwards. This comes first, in a pull request of its own. Some of the
rules below made the network scan worse when tried there, and stay out of it
(`tests/cases/windows_programs/README.md` lists them).

### 5.2 How an installed program is judged

For each known flaw the answer is **affected**, **possibly affected**, **not affected** or **not settled by the
data**.

1. **Flaws that concern only other systems than Windows do not count**, such as "Chrome, running on Android",
   also when only the flaw's text says so. Sussus stores neither that condition nor the CVE List's `platforms`
   today, so everybody's database is built again at the next `db sync`.
2. **NVD decides.** The vendor's own record fills in where NVD stops before the installed version, or when it
   states both ends of the range. NVD alone is not enough: it has finished only 37 % of the flaws from 2026 and
   lacks half of Firefox's. Taking everything from both gives false hits on updated programs.
3. **Where the two disagree, the flaw is "possible"**, with that as the reason.
4. **A fix in the program's own version line counts more than a record about another line.** When the vendor
   names other supported lines and not the installed one, the flaw is "possible".
5. **A record without a version is not used.** The newest Firefox would get 19 such hits, from 2003 to 2016.
6. **What the data does not settle is counted and never a finding.** Old Mozilla lines are the worst: for
   Thunderbird 115, 1351 flaws are recorded with newer lines only. The number stands in the host's row, also
   when the program has no finding: "Firefox ESR 115.47: for 959 known flaws the data does not say whether this
   version has them".
7. **The installed number is cut to the parts that the vendor's releases have.** Otherwise 7.4.3.6002 counts
   as newer than 7.4.3.
8. **Test versions, versions that cannot be read, and versions far above all that the data knows are "not
   compared"**, never "no known flaws".
9. **Chrome and Edge have a slower channel for companies, Extended Stable.** It stays on an older version and
   gets the fixes there, but the data names only the ordinary version. The updated Chrome 156.0.8078.159 got 1117
   false hits in the trial. The newest fix that the data names for Chrome 156 is 156.0.8078.79. A build above
   that comes from the other channel, and flaws recorded only for newer versions are then "not settled".
10. **Disputed flaws, and flaws that need another kind of processor or a part that the Windows installer does
    not have, are "possible"**, as section 2 says.

### 5.3 How well the prototype did

These numbers are the prototype's, which has more rules than the ones above. What is built is measured in the
same way before release.

- **The newest version that the data names gets no hit for 30 of the 35 programs.** The other five (Foxit,
  KeePass, Python, MySQL, FortiClient VPN) have flaws for which the data names no released fix. For Foxit and
  KeePass the vendors have newer versions that the data does not know.
- **An old and a middle version of each program were tried, and all get hits.**
- **56 flaws from 2025 and 2026 were drawn at random**, 43 of them in the programs of phase 1. The expected
  answers were written down first, from the flaws' texts and records; for 82 of the 428 more than one answer was
  accepted. 410 were as expected. Of the other 18, six were wrong or too sure (PostgreSQL three, MariaDB two,
  Grafana one). Three were "possible" where a firm answer was expected. Nine were "not affected" for a version
  out of support, where the data does not settle it; the prototype said "out of support" each time.

The prototype is about 1800 lines and is not copied into Sussus. The comparison is written anew with the ten
rules. The trial's 707 cases (309 verdicts, 369 readings of a name and version, 29 pieces of advice) and its
known faults are kept in `tests/cases/windows_programs/` and become tests. Where a case needs a rule that is not
worth its price, the answer becomes "not settled".

## 6. When something could not be read

| What happened | What the report says |
|---|---|
| a command failed, was cut off, or its count did not fit | coverage gap: the list of programs was not read. The host is at least "somewhat vulnerable" |
| the login did not happen, or stopped early | the gap that exists today |
| no NVD data in the database, or a database from before this change | coverage gap: the programs were compared with nothing. Run `sussus db sync` |
| the database has NVD but not the CVE List | the finding stands, and the report says that recent flaws are missing |
| the data does not settle some flaws | the number, per program. If one of them is exploited: coverage gap, as for the Windows updates |
| a known program whose version cannot be read, or a name that only resembles a known program | named under the host as "not compared" |
| an unknown program | counted |

## 7. `diff`, `watch`, schedules

- **`diff`** calls a finding fixed only when both commands of that list ran to the end in the newer scan and
  every entry of the program in that line has a higher version. A program that is gone is closed as "no longer
  found in the list": it was removed, or has a name Sussus does not know. When the version is the same and newer
  data no longer lists the flaw, that is the reason given. A version that cannot be read, older data, or a
  database without NVD is "not tested again".
- **When Sussus itself compares in a new way**, findings come and go although nothing on the host changed. The
  repairs in 5.1 do that. Each scan already stores a fingerprint of the comparison, and `diff` begins to read
  it. When it differs and the version is the same, `diff` says "Sussus compares in a new way" of findings that
  are gone, and of new ones whose flaws were all published before the older scan. A scheduled scan gives such
  new ones as a number. A flaw published later is told as new.
- **`sussus watch`** judges the stored programs against new data, as it does for packages today. Browsers update
  themselves within days, so a new flaw in one is only listed, unless it is exploited. The table says which
  programs that holds for. The notice of a scheduled scan follows the same rule.
- **Schedules.** A schedule was confirmed with a list of what the login runs. That list grows, so every
  schedule that logs in must be confirmed again, Linux ones included: the engagement file does not say which
  hosts are Windows. Today only schedules at level `config` are asked, so the check must cover every level.

## 8. What the list can reveal, and what is stored

Names of programs can say something about a person: a program for diabetics, a union's member system, a
church's accounting. On a personal computer the list is personal data, and such a name can be a special
category under GDPR article 9.

So Sussus reads the list into memory, compares it, and **stores only the programs in its own table, with
version, and the number of the rest** (question 2). No other name reaches the database, the report, the log or
the terminal. The names shown are the table's own, so text from the host is never printed. The version is stored
as the number that Sussus read out of it; when it cannot be read, only that fact is stored. The confirmation
before a scan and the account guide say that the list is read.

The price: when the table gets a new program, older scans cannot be judged again. It takes a new scan.

**The customer's monitoring.** Reading this list is a known step in attacks (MITRE ATT&CK T1518). Of the
public rule sets that were read, Sigma has a rule at level "low" for it, and Elastic one whose alerts are
hidden by default. The commands Sussus already runs set off a "medium" rule. What Microsoft Defender for
Endpoint does was not checked. The account guide gets a line about it.

**The rules in ARCHITECTURE.md section 2 are not changed.** Rule 3 allows one login per scan and read-only
commands from a fixed, reviewed table. The four commands go into that table. `docs/ssh-windows.md` lists "other
vendors' software" as left out; that line changes.

## 9. Phases

**Phase 1**, three pull requests:

- 1a: what the database must hold (rule 1 in 5.2, and ranges from `0`), the repairs for today's network scan
  (5.1), and the fingerprint for `diff`. NVD and the CVE List are read again in full at the next `db sync`, once.
- 1b: the table and the comparison, with tests. Nothing to see yet.
- 1c: the four commands, the two findings, report, `diff`, `watch`, schedules, account guide, lab host .188.

**Phase 2, Microsoft's programs**, from Microsoft's own documents. Sussus already fetches them for Windows and
throws these records away. For Edge this is much better than NVD: 52 of 73 exploited Chromium flaws against 9.

| | In phase 2 |
|---|---|
| Edge, WebView2 | yes, with rule 9: the updated Extended Stable 156.0.4314.155 is below the only build that Microsoft names for 871 flaws. WebView2 is an entry of its own and can be far older than Edge (131 beside 159 on GitHub's Server 2022). Microsoft names only Edge, so that finding is "possible" |
| SQL Server | yes, for updates since June 2022. The list names the update itself ("Hotfix 4325 for SQL Server 2022"), but not which instance has it (question 3). The name of a security-only update was never seen. So if the list has an entry about SQL Server that Sussus does not know, the server is "not judged": read as never updated, SQL Server 2022 would be accused of 327 flaws |
| Exchange | yes, as soon as one real entry has been seen (question 5). It is judged inside its own cumulative update. One that Microsoft no longer names is "too old to be judged", never "no known flaws". A flaw that Microsoft names without an update is listed as "no update yet": the newest exploited one, CVE-2026-145693, is like that |
| .NET, Visual Studio, PowerShell | yes. PowerShell 7.7 has no ordinary installer and is probably not in the list |
| Office LTSC 2021 and 2024 | yes, for flaws from September 2026 on, and only when the name says LTSC (question 3) |
| Office 2016 and 2019 | end of life only. 2016: no value with the installed build was found. 2019: Microsoft mostly gives a web address instead of a build |
| Microsoft 365 Apps, and Office 2021 and 2024 as sold in shops | "installed, not judged": Microsoft gives a web address instead of a build on 92 % of the records, and does not name the shop editions. For Office 2021 also end of life |
| SharePoint | end of life only: no registry value was found that shows the installed build |

**What phase 2 does not reach.** Of the 101 exploited flaws in section 1, 47 are in Office and 16 in SharePoint.
Most of them will only show as "out of support" or "installed, not judged". The gain is Exchange (16 of 20) and
Edge, whose flaws CISA files under Google Chrome.

**Already out of support in December 2026:** Office 2016, 2019 and LTSC 2021, Exchange 2016 and 2019, SharePoint
2016 and 2019, SQL Server 2016, .NET 8 and 9, PowerShell 7.4 and 7.5. They get the end-of-life finding. Every
machine that was tried had .NET 8, so it will be common. When Microsoft no longer names a program, the report
says that newer flaws are unknown.

**Tests.**

- Unit tests on the recordings from GitHub's machines, and the trial's cases. For each row one old version that
  must give hits, one new that must give none, and one at exactly the vendor's fixed version.
- The synthetic lab host .188 gets the four answers: an old 7-Zip in the state `behind`, a new one in
  `updated`.
- The weekly check on GitHub's Windows machines compares Sussus's list with the version in each program's own
  file, read by an administrator, and installs an old PuTTY from its vendor that must be found.

**Left out:** proposals for installing updates, a list of all programs as an inventory product, licences, and
programs on Linux beyond the packages that are read today. Also a separate page of Microsoft's that says which
build fixes a flaw in each channel of Microsoft 365 Apps: it is made for people and not for machines, and one
wrong build was found in it.

## 10. Not verified

- **No complete run.** The commands, the list and the comparison were tried apart. Sussus itself has not read
  a list from a host.
- **The rules in 5.2 alone** were not run. The prototype has more of them.
- **The vendors' records came through NVD's files.** The CVE List itself could not be downloaded in the trial.
  Everything in section 5 is run again on a database with it before release.
- **The cases are partly the testers' own.** Agents read the flaws' texts and records and wrote the expected
  answers. For 82 of the 309 verdicts in the cases more than one answer is accepted.
- **Machines:** GitHub's only, in English. The programs that were added were installed on servers. Windows 11
  was read once, on ARM64, with GitHub's own programs. Not Windows 10, not Server 2016 or 2019, not a domain
  member, not a company's own packaging of a program.
- **Names in older versions** of the 35 programs can differ from those seen.
- **Extended Stable** of Chrome and Edge was on none of the machines.
- **Microsoft programs that were never seen in a list:** Exchange, SharePoint, Office 2016, 2019, LTSC 2021 and
  the shop editions, and every SQL Server but 2022. How Exchange's entry changes with an update was read from the
  installers. Office was read right after installation and never after an update. The rule in section 4 holds here
  too: no row before one real entry is known.
- **Microsoft Defender for Endpoint**: whether it reacts to the commands.

## 11. Questions for you

If you have not answered when the note is merged, questions 1, 2 and 4 are built as recommended, question 3
counts as no, and without an answer to 5 the waiting programs stay out. You can change your mind later.

1. **May every engagement that logs in get this, without a change in the engagement file?** `inventory` is the
   lowest level of a login: what is installed. Yes (recommended): the level means the same on Linux and Windows,
   and every schedule that logs in must be confirmed once more. No: it needs level `config`, or a line of its own
   in the engagement file. Then only those who write that get it, and only their schedules are asked.
2. **Is it enough to store the programs Sussus knows, and a count of the rest?** Yes (recommended): no name that
   can say something about a person is stored (section 8). When the table gets a new program, it takes a new scan.
   No: the whole list is stored, up to 700 names per host. Then `watch` can judge older scans when the table grows.
3. **May phase 2 run two more commands?** They read version numbers outside the list, so they are more than you
   have said yes to. You can answer for each alone. Recommended: yes to both.
   - SQL Server: the value `PatchLevel`, the only one that tells which of several servers on a machine is old.
     The command must search Microsoft's whole SQL Server key, so the answer also holds each server's own name
     (instance), **which the customer chose**. Sussus uses it to keep them apart and does not store it.
   - Office LTSC 2021 and 2024: the value `OfficePackageVersion`, which Microsoft says to use. Microsoft warns
     that another of Office's version values can be ahead of what is on the disk. The number in the list may have
     the same fault, and then an old Office looks updated. For Microsoft 365 Apps this changes nothing.

   With a no, that program is judged by the list alone, as "possible". With a yes, schedules must be confirmed
   once more when phase 2 comes.
4. **Is one old program with a High flaw enough to call a host "most likely vulnerable"?** Yes (recommended): the
   finding is "probable". That stretches Sussus's own definition, where a match on a version alone is
   "possible" (ARCHITECTURE.md, section 11). For it: the host itself says the version, and exploited flaws should
   count. Against it: an entry can be left behind, some updates do not change it, and it will be common, because a
   Chrome that is a few weeks old has hundreds of flaws. A program that is already the newest release never does
   this. No: these findings are all "possible", and the host is at most "somewhat vulnerable", also with a flaw
   that is used in attacks.
5. **Which programs do your customers use?** Name any that is missing in section 4. And do you have a machine with
   Exchange, SharePoint, an older Office or SQL Server, Veeam Backup & Replication, VMware Tools, ScreenConnect,
   PaperCut, MOVEit, FortiClient EMS, TeamCity, Serv-U or Web Help Desk? Then the name and the version as they
   stand under "Programs and Features" in the Control Panel are all that is needed, and nothing else about the
   machine.
