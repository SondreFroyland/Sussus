# Authenticated SSH: installed programs on Windows hosts (design note)

Status: **both phases are built.** Phase 1 is 35 programs from other vendors: the repairs of the network scan (5.1), the
comparison (5.4), and the login, the report, `diff`, `watch` and schedules (7.1). Phase 2 is Microsoft's own programs
(9.1): SQL Server, Office LTSC, Edge, WebView2, .NET, Visual Studio and PowerShell.
You have said yes to reading the names and versions of installed programs, and on 2026-12-29 to the two extra commands
of phase 2 (question 3). Four questions in section 11 are without an answer: 1, 2 and 4 are built as recommended, and 5
decides what more can come in. Section 8 helps with questions 1 and 2, section 2 with question 4, and the table of 35
programs in section 4 with question 5. Section 1 says why this is worth doing.

**What changes for you**

- A scan that logs in to a Windows host also says which known programs on it are old, for example "WinRAR 6.22: 7
  known flaws, 3 of them exploited". More hosts will be called "most likely vulnerable" (question 4).
- The network scan is repaired first (5.1). Its results for PostgreSQL, MySQL, nginx, Jenkins and Grafana change, also
  where nothing was updated.
- Every schedule that logs in must be confirmed again, Linux ones too (question 1), and once more after phase 2.

"Measured" means run on GitHub's Windows machines. "The trial" is a prototype of the comparison, run on the real data
of 2026-12-28. Facts and sources: `docs/data-sources.md`, "Installed programs on Windows". Section 10 lists what was
not checked.

Words used below:

- **NVD** is the US public database of known flaws and the versions they are in. The **CVE List** has the same flaws
  as the vendors themselves record them. **KEV** is CISA's list of flaws that are used in attacks. **EPSS** is the
  estimated chance that a flaw will soon be used.
- A **version line** is a series of versions that the vendor keeps up on its own, such as Python 3.12 or PostgreSQL
  16. **ESR** is Firefox's slower edition for companies.
- A **hit** is a flaw that the comparison says a version has. A **false hit** is one that it does not have.
- An **entry** is what stands in Windows' list. A **record** is what stands in NVD or the CVE List.

## 1. Why

A host with every Windows update can still be broken into through an old program. KEV had 1870 flaws on 2026-12-28:

| Where the flaw is | Flaws | Added 2025 and 2026 | Used by ransomware |
|---|---|---|---|
| Windows itself | 288 | 53 | 85 |
| Programs from other vendors that normally stand in the list of installed programs | 368 | 109 | 84 |
| Microsoft's programs besides Windows (Office, Exchange, SharePoint ...) | 101 | 29 | 32 |

Sussus sees the first group and is blind to the other two. Phase 1 can judge 120 of the 368. Another 27 are in Adobe
Reader 6 to 11 and Java 5 to 7, which are only named as "not compared" (section 4). Nine more programs, with 33, wait
for one real entry. The other 188 stay unseen; Adobe Flash Player, which ended in 2020, has 35 of them. Of the 101 in
Microsoft's programs, 47 are in Office and 16 in SharePoint, and most of those will only show as "out of support" or
"installed, not judged". Phase 2 helps most with Exchange (16 of 20) and with Edge, whose flaws CISA files under
Google Chrome. (The rest of KEV is network devices, web applications, and programs that are unpacked instead of
installed. The grouping was done by hand.)

**The work also found faults in today's network scan** (5.1). The worst: on a supported version of PostgreSQL, Sussus
misses a little under half of the known flaws without saying so, and more on older ones.

## 2. What you see

**One finding per program**, not one per flaw. Chrome 148 has about 3700 known flaws, and 3700 findings help nobody.

| Finding | When | Confidence |
|---|---|---|
| `windows-program-outdated` | a newer release of the same version line fixes at least one known flaw of the installed version. When the line is out of support, a release of the next line counts too | probable, or possible (below) |
| `windows-program-no-update` | an exploited flaw of the newest release has no released fix | probable, or possible (below) |
| `windows-program-eol` | the end-of-life data that Sussus already has gives an end date for the version line, and it has passed | probable, or possible where the vendor sells longer support |

An example, with the trial's numbers (`High`, no port):

> **WinRAR 6.22: 7 known flaws, 3 of them exploited (update to 7.23)**
>
> Windows' list of installed programs says WinRAR 6.22 (64-bit list). Among the flaws are CVE-2023-38831,
> CVE-2025-8088 and CVE-2025-6218, which are used in attacks. For two more the data does not say whether 6.22 has
> them. Sussus read only the list. It did not open the program and did not test the flaws. An entry can stay behind
> after a program was removed or updated some other way. Check the version in the program itself. If the program is
> gone, remove the entry.

- **A program that is already the newest release of a supported line is not "outdated".** Flaws that no release fixes
  are only counted, as for Linux packages: "MySQL 8.4.13 is the newest release; 6 known flaws have no released fix".
  An exploited one still becomes a finding. Tomcat 8.5.100 is the last 8.5, but that line is out of support, so it is
  outdated: the next line has the fixes. For 19 of the 35 programs Sussus's end-of-life data says which release is the
  newest. For the rest, Chrome among them, it goes by the flaws' records. When they name no fixed version, the finding
  is only "possible" and says: look for a newer version at the vendor.
- **The report names the exploited flaws first, then the ten worst, then a count.** JSON has them all.
- **The advice is the lowest version of the same line without a known flaw**: from Tomcat 9.0.80 to 9.0.125, not to
  Tomcat 11. If even the newest version has known flaws, the text says how many are left. If the line is no longer
  supported, the advice names the next one that is.
- **Several version lines side by side are judged one by one.** Two entries in one line, such as the 32-bit and the
  64-bit Python 3.14, are one finding, which names both versions and is judged by the lowest. Where the vendor keeps
  up only the newest version, as for Chrome and 7-Zip, the program is one line.
- **A triage decision holds as long as the same flaws of the program are exploited**, much as you chose for the
  missing Windows updates. The finding's id holds the program, its version line and the exploited flaws, but not the
  version. One more exploited flaw makes a new finding, and a schedule sends a notice. When an update removes some of
  them it is also a new finding, but no notice is sent.
- **An old line can look good because its vendor has stopped naming it.** Then "out of support" stands first.
- **Chrome, the ordinary Firefox, Notepad++ and Jenkins never get the end-of-life finding.** The data calls each of
  their versions "ended" when the next one comes. For 15 of the 35 programs, among them Acrobat, 7-Zip and WinRAR,
  there is no such data, and the text says that Sussus does not know whether the version is still supported.
- **A program that also answers on a port** (PostgreSQL, Tomcat, Jenkins ...) is found by the network scan too. Both
  findings stay, as for Linux packages, and the report links them. If the port shows an exact version, and no entry of
  the program has it, the login's finding is only "possible" and gives both versions. A range, a single line number or
  no version says nothing against the list: Nmap often gives PostgreSQL as "14.1 - 14.5".

**Confidence.** The findings are "probable" (question 4). A flaw is only "possible" when the version does not settle
it, and the report gives the reason (rules 1 to 4 and 10 in 5.2). Severity, EPSS and the mark for exploited flaws come
from the probable flaws. Without any, the whole finding is "possible" and takes them from the possible ones. The
end-of-life finding is High, as in the network scan.

**What Sussus cannot see is said once per host**, under the host and not as a finding:

> The list has 690 entries (one program can have many). Sussus knows 15 of the programs and compared them. Not seen:
> programs installed for one user only, programs from the Store, programs that were unpacked and not installed, and
> libraries inside other programs.

Programs that Sussus knows but cannot judge are named there, above all Microsoft 365 Apps, the subscription version of
Office. A host without findings never reads as "no vulnerable programs". Sussus also sees the installed version and
not the running one: an updated browser runs the old version until it is restarted.

## 3. The commands

Four commands, for both of Windows' lists (64-bit and 32-bit programs):

```
C:\Windows\System32\reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall /s /v DisplayName /reg:64
C:\Windows\System32\reg.exe query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall /s /v DisplayVersion /reg:64
```

and the same two with `/reg:32`. Phase 2 has two more, for the versions that the list does not show (9.1). Measured on thirteen machines with 439 to 693 names, as the ordinary scan account: 29
to 77 kB each, 0.1 to 0.6 s. (The first command of an account's very first login takes 6 to 20 s, because Windows then
builds its profile.)

- **Only the name, the version and the key of each entry leave the host.** `reg.exe` always prints the key. Sussus
  uses it to put name and version together, and then drops it. The entries can also hold the name of the user who
  installed a program, a serial number and folders. So every command names the value it wants.
- **At level `inventory`**, where Linux hosts already give their whole package list (question 1).
- **They run last in the login**, after the settings of W4. If one hangs or is cut off, the verdict on the Windows
  updates is already complete. Each has a limit of 1 MiB, about 14 times the largest answer.
- **The number in the answer's last line must equal the number of value lines, whatever their type**, as it did on all
  the machines. A program name with a line break in it could otherwise invent an entry. Sussus reads only the number,
  because the words are in the host's language ("End of search: 251 match(es) found."). If the number is missing or
  does not fit, the list counts as not read. An answer with 0 matches has exit status 1 and is still complete.
- **`reg.exe` says nothing about entries the account may not read.** So Sussus never says that a program is not
  installed.

**Not read:** programs installed for one user (an ordinary account cannot read other users' part), Store programs (a
list of those set up for all users can be read, but whether its versions follow updates was not tested; possible
later) and program files on the disk (that takes a search). Sussus must never ask WMI for `Win32_Product`: that makes
Windows check every installed package, and can change them.

## 4. Which programs

A table in the code, one row per program, reviewed by hand. **A program that is not in the table is counted and never
guessed.** A row says:

1. the exact forms of the name, and names that look alike and are something else (`MySQL Installer`,
   `OpenVPN Connect`, `Python Launcher`);
2. where the version stands, how to read it, and how many parts the vendor's releases have;
3. the program's names in NVD and in the CVE List, which often differ;
4. how to tell the version lines apart (Firefox ESR, Acrobat's tracks, PostgreSQL 14 and 17);
5. whether the program updates itself (section 7), whether that update also changes the entry, and its row in the
   end-of-life data. Jenkins' own update button replaces the program and leaves the old version in the list, so a
   finding on Jenkins is only "possible" and says why;
6. the parts that the Windows installer leaves out, such as Galera in MariaDB;
7. where the name and version were seen. **A row is built only when they were seen in a real registry.**

Point 2 is where a simple comparison goes wrong, and silently, because the wrong number often looks newer:

| Program | The list says | It is |
|---|---|---|
| Python | 3.11.9150.0 | 3.11.9 |
| Jenkins | 2.255.4261 | 2.426.1, which stands in the name |
| OpenVPN | 2.6.801 | 2.6.8 |
| Java 8 | 8.0.3910.13 | update 391 |

**A name that only resembles a known program is not judged, but it is told.** The table also has a loose form for each
program and for the nine that wait, such as a name that begins with "PaperCut". The report then says that PaperCut
seems to be installed and was not compared. It uses the table's word, never the host's text. It is said only when no
entry of that program was recognised, and never for the look-alikes and parts that the row names, such as GitHub CLI
for Git or Python's test suite.

**Phase 1: 35 programs from other vendors.** The name and version of each were seen in a real registry, and each was
tried on the real data with old and new versions.

| | |
|---|---|
| Browsers and mail | Chrome, Firefox, Firefox ESR, Thunderbird |
| Documents | Adobe Acrobat and Reader, Foxit PDF Reader, LibreOffice |
| Tools | 7-Zip, WinRAR, Notepad++, PuTTY, WinSCP, KeePass 2, VLC, Wireshark, ImageMagick 7 |
| Used by other programs | Oracle's Java 8 and JDK, Node.js, Python, Git, OpenSSL, Docker Desktop |
| Servers | MySQL, MariaDB, PostgreSQL, MongoDB, Tomcat, Jenkins |
| Remote access | TeamViewer, AnyDesk, OpenVPN, FortiClient VPN |
| Other | VirtualBox, Plex Media Server |

They account for 147 of the exploited flaws in section 1, Chrome alone for 73. (27 of the 147 are in Adobe Reader 6 to
11 and Java 5 to 7. Those were not seen in a list, so they are only told about, as above.)

**Waiting for one real entry:** Veeam Backup & Replication, VMware Tools, ScreenConnect, PaperCut, MOVEit, FortiClient
EMS, TeamCity, Serv-U and SolarWinds Web Help Desk. They run on servers and account for 33 exploited flaws. The first
six come in as soon as one real entry is known (question 5). Three need more: Serv-U and Web Help Desk ship fixes that
do not change the version, and TeamCity's entry holds a build number, which needs a table kept by hand.

**Not in phase 1:** Confluence, Citrix Workspace, Cisco Secure Client, Zoom, Grafana, GIMP, and builds of Java from
others than Oracle. The list or the data does not give a safe answer for them yet.

## 5. The vulnerability data must be read better first

### 5.1 What the network scan gets wrong today

The trial also ran today's comparison for eleven server programs in 176 versions. The answers were judged by the text
of each flaw. For nginx, MariaDB, Grafana and Elasticsearch there were only NVD's own records to judge by, which is
weaker. httpd, Tomcat, PHP, OpenSSH, MariaDB and Elasticsearch come out right apart from a few flaws. Five do not:

| Program | Today |
|---|---|
| PostgreSQL | It marks most of its own records as Linux packages (`rpm`), although they hold ordinary versions, and Sussus skips records with that mark. **50 flaws are never found, and 39 more only on some versions, and the report does not say so** |
| MySQL | the updated 8.4.13 gets 52 false hits, and none of the six flaws that Oracle names for it |
| nginx | the updated 1.30.9 and 1.31.11 get 19 and 17 false hits |
| Jenkins | the updated long-term release 2.580.3 gets 13 false hits, and users of that line are told to move to a weekly release. Five flaws are never found, and one only on some versions |
| Grafana | 52 flaws are never found and 9 more only on some versions. A version with `+security-01` in it is compared with nothing |

Also, no version to update to is ever named for nginx, PHP and OpenSSH, because of records without an end or a
version.

**The repairs:**

- PostgreSQL's own records are read as ordinary versions.
- A fix in the version's own line counts more than a vendor's record that ends in another line.
- An open range in an nginx record ends where the next line of the same record starts.
- Jenkins' long-term and weekly releases are told apart, and `2.580.*` is read as the end of a range that is not
  affected.
- The vendors' own spellings are looked up for Jenkins, Grafana and MySQL. Oracle writes a range as one text
  (`8.4.0-8.4.13`), and that is read as a range, in Oracle's records only.
- Grafana's `+security-01` is read as a later build of the same version.
- The version to update to is found without the records that name no version (PHP and OpenSSH).
- Where NVD and the vendor disagree, NVD decides. This needs a change in what the database holds: when a vendor starts
  a range at `0`, Sussus must store it. Without that, 228 right hits for PostgreSQL would be lost.

With them, PostgreSQL 14.10 goes from 53 hits to 92. Of these 89 are right; the other three are wrong today too,
because NVD names lines that PostgreSQL does not. MySQL 8.4.13 goes from 52 to the six right ones, and nginx and
Jenkins to none. **What stays:** three old flaws on the newest OpenSSH and one on PHP, whose records name no version
(the report will say so), and one or two on updated Grafana 12.4, 13.0 and 13.1.

All these hits are "possible", today and afterwards. Some of the rules below made the network scan worse when tried
there, and stay out of it (`tests/cases/windows_programs/README.md` lists them).

**As built (2026-12-29, pull request 1a).** The numbers above hold. The build was also compared with the old code on all
137 names that Sussus knows, 2542 versions, and that changed four of the rules:

- **NVD decides only where it names a fix that the version has**, or names another edition alone. As written above, the
  rule lost real flaws where NVD names one tested version only (Cacti), or starts later than the version (old Redis,
  Squid and Jira). MySQL and Jenkins are the exception: their vendors name every line that is affected. A vendor's row
  still counts when it says from where to where, or when it ends in the version's own line.
- **"12.1.0 to 12.1.12" is a range for every vendor.** Atlassian writes so, and eight of thirteen recent flaws of Bamboo
  matched no version at all.
- **A range that an old record splits in two rows** ("from 2.320 to unspecified", "to 2.355") no longer covers what is
  older than its first start (Jenkins, Atlassian).
- **A weekly check** (`docs/realworld-check.md`, "Versions that match") looks for the next way of writing that Sussus does
  not know.

### 5.2 How an installed program is judged

For each known flaw the answer is **affected**, **possibly affected**, **not affected** or **not settled by the
data**.

1. **Flaws that concern only other systems than Windows do not count**, such as "Chrome, running on Android", also
   when only the flaw's text says so. Two cases are "possible" instead: NVD names another system and the vendor names
   none, or the text names another system and NVD has a range of its own for Windows. Sussus stores neither that
   condition nor the CVE List's `platforms` today, so everybody's database is built again at the next `db sync`.
2. **NVD decides, and the vendor fills in.** Where NVD's ranges do not reach the installed version, the vendor's own
   record still counts. The flaw is "affected" when the vendor's range has a real start and an end, or ends in the
   installed version's own line. It is "possible" when the range only starts at 0 and ends in another line. (NVD alone
   has finished only 37 % of the flaws from 2026. Taking everything from both gives false hits on updated programs.)
3. **When NVD calls exactly the installed version fixed and the vendor calls it affected, or the other way round, the
   flaw is "possible"**, with that as the reason.
4. **A fix in the program's own version line counts more than a record about another line.** When NVD gives the flaw
   to the installed version, but the vendor names other supported lines and not that one, the flaw is "possible".
   Firefox and Thunderbird are the exception (rule 6).
5. **A record without a version is not used.** The newest Firefox would get 19 such hits, from 2003 to 2016.
6. **What the data does not settle is counted and never a finding.** Old Mozilla lines are the worst, because Mozilla
   does not say whether they have a flaw: 1351 flaws for Thunderbird 115. For about half of them NVD writes only
   "before 162.0", which covers every older version and says nothing about line 115. So when Mozilla's record names
   only newer lines, NVD's range does not count. The number stands in the host's row, also when the program has no
   finding: "Firefox ESR 115.47: for 959 known flaws the data does not say whether this version has them".
7. **The installed number is cut to the parts that the vendor's releases have.** Otherwise 7.4.3.6002 counts as newer
   than 7.4.3.
8. **Test versions, versions that cannot be read, and versions far above all that the data knows (the first number is
   more than twice the newest known plus ten) are "not compared"**, never "no known flaws". 7-Zip's old betas are the
   exception: they have numbers of their own, and no final release followed.
9. **Chrome and Edge have a slower channel for companies, Extended Stable.** It stays on an older version for about
   eight weeks and gets the fixes there, but the data names only the ordinary version. The updated Chrome
   156.0.8078.159 got 1117 false hits in the trial. A build counts as Extended Stable only when both are true: it is
   more than one above the newest fix that the data names for its version (156.0.8078.79 for Chrome 156), and that
   version came out less than twelve weeks ago, by the end-of-life data. One above is not enough: Google often gives
   Windows two builds, such as .216 and .217, and the records name the lower. For an Extended Stable build, flaws
   recorded only for newer versions are "not settled". Every other build is compared as usual.
10. **Disputed flaws, and flaws that need another kind of processor or a part that the Windows installer does not
    have, are "possible"**.

### 5.3 How well the prototype did

These numbers are the prototype's, which has more rules than the ones above. What is built is measured in the same way
before release.

- **The newest version that the data names gets no hit for 30 of the 35 programs.** The other five (Foxit, KeePass,
  Python, MySQL, FortiClient VPN) have flaws for which the data names no released fix. For Foxit and KeePass the
  vendors have newer versions that the data does not know.
- **An old and a middle version of each program were tried, and all get hits.**
- **56 flaws from 2025 and 2026 were drawn at random**, 43 of them in the programs of phase 1. The expected answers
  were written down first. 410 of the 428 were as expected. Of the other 18, six were wrong or too sure (PostgreSQL
  three, MariaDB two, Grafana one). Three were "possible" where a firm answer was expected. Nine were "not affected"
  for a version out of support, where the data does not settle it; the prototype said "out of support" each time.

The prototype is about 1800 lines and is not copied into Sussus. The comparison is written anew with the ten rules.
The trial's cases and its known faults are kept in `tests/cases/windows_programs/`, with more that were written for
the programs of phase 1. A case becomes a test when its program is built.

### 5.4 As built

The comparison is in `matching/windows_programs.py` (the table of 35 programs), `program_flaws.py` (what the data says
of a program), `program_verdict.py` (the ten rules) and `program_advice.py` (which release to update to). 451 answers
and 300 readings are tests. As with the prototype, the newest version that the data names gets no hit for 30 of the 35
programs. Reading all flaws of all 35 and judging three versions of each takes 14 seconds. It was reviewed
adversarially (35 findings, 31 held). What differs from the rules above, or is added to them:

- **Rule 4 goes both ways.** A supported line that a vendor's record passes over, between two lines that it names, is
  "possible". An ended one is judged by the ranges around it.
- **When the vendor writes "everything before the fix", and NVD's range starts in a later line than the installed one,
  the answer is "not settled"** (OpenVPN 2.5 and CVE-2024-5594).
- **The text can say in which release a flaw came in**, where the ranges say "all of the line" (Node.js 24.17, and a
  flaw in "24.x since 24.22.0"). Older releases of that line are then "possible".
- **CISA's rows count for Acrobat, as "possible"**, when only they reach the installed track.
- **Another product under the same name does not count:** MySQL Cluster, Shell, Connectors and Installer under
  `oracle:mysql`, and a package for Ruby or Node.js that is called like the program.
- **Git for Windows is one line in the advice.** Git's own maintenance releases (2.50.2) are never made for Windows,
  so its support dates are not used, and the advice is the newest fix.
- **Python: a line that gets sources only has no advice in it.** The last installers for Windows are 3.11.9, 3.12.10 and
  3.13.17. The advice goes to a line that still gets them. The end-of-life finding still goes by the end of all support.
- **Jenkins' long-term releases before 2.346 are ended lines.** The end-of-life data has a row "2" for the weekly
  releases, and it is not about them.
- **The newest release of a supported line can have flaws that a later line has fixed** (OpenVPN 2.6.24: two that are
  fixed in 2.7.10). It is still not "outdated". The advice module can say it, for the text in the report.
- **Without the end-of-life data the advice stays in the installed line**, because nothing else says which lines are out.
- **At most 50 versions of one program are compared.** The rest is "too many", for a list that somebody filled.

## 6. When something could not be read

| What happened | What the report says |
|---|---|
| a command failed, was cut off, or its count did not fit | coverage gap: the list of programs was not read. The host is at least "somewhat vulnerable" |
| the login did not happen, or stopped early | the gap that exists today |
| no NVD data in the database, or NVD's or the CVE List's records were read by an older Sussus | coverage gap: the programs were compared with nothing. Run `sussus db sync` |
| the database has NVD but not the CVE List | the finding stands, and the report says that recent flaws are missing |
| the data does not settle some flaws | the number, per program. If one of them is exploited: coverage gap, as for the Windows updates |
| a known program whose version cannot be read, or a name that only resembles a known program | named under the host as "not compared" |
| an unknown program | counted |

## 7. `diff`, `watch`, schedules

- **`diff`** calls a finding fixed only when both commands of that list ran to the end in the newer scan and every
  entry of the program in that line has a higher version. A program that is gone is closed as "no longer found in the
  list": it was removed, or has a name Sussus does not know. When a name in the newer list still resembles it (section
  4), the finding is "not tested again". When the newer scan has another finding about the same program and line, the
  old one is "replaced", never "fixed". When the version is the same and newer data no longer lists the flaw, that is
  the reason given. A version that cannot be read, older data, or a database without NVD is "not tested again".
- **When Sussus itself compares in a new way**, findings come and go although nothing on the host changed. The repairs
  in 5.1 do that. Each scan already stores a fingerprint of the comparison, and `diff` begins to read it. When it
  differs, or the older scan has none, and the version is the same, `diff` says "Sussus compares in a new way" of
  findings that are gone, and of new ones on flaws that no source has changed since the older scan's data was fetched
  (rule V in `report/diff.py`, built with 1a for the network scan). For that, each finding stores the day a source last
  changed one of its flaws. The day of publication will not do: NVD often gives a flaw its versions weeks later. A
  scheduled scan gives such new ones as a number, except those with an exploited flaw: they are told as new, and so is a
  flaw that a source has changed since.
- **`sussus watch`** judges the stored programs against new data, as it does for packages today. Browsers update
  themselves within days, so a new flaw in one is only listed, unless it is exploited. The table says which programs
  that holds for. The notice of a scheduled scan follows the same rule. What was told is remembered per program and
  version line, not per id.
- **Schedules.** A schedule was confirmed with a list of what the login runs. That list grows, so every schedule that
  logs in must be confirmed again, Linux ones included: the engagement file does not say which hosts are Windows.
  Today only schedules at level `config` are asked, so the check must cover every level.

### 7.1 As built

Step 1c. The login reads the list with four more commands (`net/ssh.py`, `ssh/windows_programs.py`), at level
`inventory`. `matching/program_findings.py` makes the three findings, `report/installed.py` shows them. What differs from
the sections above, or is added to them:

**The report**

- **Each Windows host has a block of its own for the programs**, after the table of the hosts that were logged in to: what
  is wrong with each program and what to do, then how many had nothing, which were not compared, and what Sussus does not
  see. The table of hosts has one line with the numbers and a link.
- **Outdated programs without an exploited flaw are folded together per host** in the list of findings, by the rule that
  Linux packages have. The block names them all.
- **The findings themselves are in English in a Norwegian report**, as for the Windows updates. The block, the gaps and all
  explanations are in both languages.
- **When a release that no update of its line helps has flaws that a later line does not have, the block and the finding
  say so**, with the version. "No release fixes it" is only said when that is so. A flaw that the later line may have is
  not called gone.
- **Firefox ESR has support dates of its own**, so an old one is out of support. The ordinary Firefox has none (section 2).
- **An exploited flaw that is only possible is named in the block**, also when the program has other flaws that are sure.
- **When it is only possible that a program has its flaws, and the fix is named for another system only,** the advice
  is that fix: it is all there is to go by.
- **A program with more than 50 versions in the list is not compared** ("too many").

**`diff`** (rule WP in `report/diff.py`)

- **"Updated" needs only the list that showed the program.** When the line is gone, both lists must have been read,
  because an update can move a program from the 32-bit list to the 64-bit one.
- **A program that is gone, while another line of it is there,** is closed as "that line is no longer listed", and the
  other version is named.
- **A program that was updated within a line that is out of support** has a reason of its own: updated, and the data may
  not name every flaw of such a line. Section 7 wanted "replaced", which named a finding that covers none of the flaws.
- **A finding that is new only because of one more exploited flaw says so**, and the older one is "replaced".
- **What is left in an updated program is not named flaw by flaw.** The scan stores numbers for the flaws that are not
  exploited.

**`watch` and schedules**

- **What is told is kept per host, program and version line.** "Outdated" and "no update" share that memory, so a flaw
  that no release fixed is not told again the day a fix comes.
- **A flaw that is only possible is listed and not news**, unless it is exploited. So is one in a program whose entry can
  be stale (Jenkins), or whose port shows another version. When the program has sure flaws too, the possible ones that
  are not exploited are not listed.
- **What another scan found does not count as told.** A scan by hand has no notice, and another schedule can have a
  higher limit. This holds for every finding, not only for programs.
- **The end of support of a line is told on the day.**
- **The first scheduled run that reads the list tells what it finds as new.**
- **A program that was gone or repaired and comes back with its flaw is news again.**
- **Every schedule that logs in must be confirmed again** (`LOGIN_LIST` 2 in `schedule/model.py`), at both levels.

**Lab and weekly check**

- **.188 has a list that is typed in** (`lab/sshauth/winssh/make_answers.py`): an old 7-Zip, an old WinSCP in the 32-bit
  list only, a PostgreSQL out of support, and three made-up entries whose names must never be kept.
- **The weekly check installs nothing.** Its positive control is Python 3.11 and 3.12: GitHub's machines always have old
  ones, the last with installers for Windows. Section 9 wanted an old PuTTY from its vendor.

## 8. What the list can reveal, and what is stored

Names of programs can say something about a person: a program for diabetics, a union's member system, a church's
accounting. On a personal computer the list is personal data, and such a name can be a special category under GDPR
article 9.

So Sussus reads the list into memory, compares it, and **stores only the programs in its own table, with version, and
the number of the rest** (question 2). No other name reaches the database, the report, the log or the terminal. The
names shown are the table's own, so text from the host is never printed. The version is stored as the number that
Sussus read out of it; when it cannot be read, only that fact is stored. The confirmation before a scan and the
account guide say that the list is read.

The price: when the table gets a new program, older scans cannot be judged again. It takes a new scan.

**The customer's monitoring.** Reading this list is a known step in attacks (MITRE ATT&CK T1518). Of the public rule
sets that were read, Sigma has a rule at level "low" for it, and Elastic one whose alerts are hidden by default. The
commands Sussus already runs set off a "medium" rule. What Microsoft Defender for Endpoint does was not checked. The
account guide has a line about it.

**The rules in ARCHITECTURE.md section 2 are not changed.** Rule 3 allows one login per scan and read-only commands
from a fixed, reviewed table. The four commands are in that table, and so are the two of phase 2.

## 9. Phases

**Phase 1**, three pull requests:

- 1a: what the database must hold (rule 1 in 5.2, and ranges from `0`), the repairs for today's network scan (5.1),
  and the fingerprint for `diff`. NVD and the CVE List each store the number of their reader, as the Windows source
  does already, and are read again in full once. The database's own version number is not enough, because any
  `db sync` raises it, also when NVD failed. Until both are read again, the network scan compares as it does today,
  and the report says: run `sussus db sync`.
- 1b: the table and the comparison, with tests.
- 1c: the four commands, the three findings, report, `diff`, `watch`, schedules, account guide, lab host .188.

All three are built (5.1, 5.4 and 7.1).

**Phase 2, Microsoft's programs**, from Microsoft's own documents (the plan; 9.1 is what was built). Sussus already
fetches them for Windows and throws these records away. No row is built before one real entry has been seen (section 4). Not seen yet: Exchange,
SharePoint, Office 2016, 2019, LTSC 2021 and the shop editions, and every SQL Server but 2022 (question 5).

| | In phase 2 |
|---|---|
| Edge, WebView2 | yes, with rule 9. WebView2 is an entry of its own and can be far older than Edge (131 beside 159 on GitHub's Server 2022). Microsoft names only Edge, so that finding is "possible" |
| SQL Server | yes, for updates since June 2022. The list names the update itself ("Hotfix 4325 for SQL Server 2022"), but not which instance has it (question 3). The name of a security-only update was never seen. So if the list has an entry about SQL Server that Sussus does not know, the server is "not judged": read as never updated, SQL Server 2022 would be accused of 327 flaws |
| Exchange | yes, judged inside the host's own cumulative update. One that Microsoft no longer names is "too old to be judged", never "no known flaws". A flaw that Microsoft names without an update is listed as "no update yet": the newest exploited one, CVE-2026-145693, is like that |
| .NET, Visual Studio, PowerShell | yes. PowerShell 7.7 has no ordinary installer and is probably not in the list |
| Office LTSC 2021 and 2024 | yes, for flaws from September 2026 on, and only when the name says LTSC (question 3) |
| Office 2016 and 2019 | end of life only. 2016: no value with the installed build was found. 2019: Microsoft mostly gives a web address instead of a build |
| Microsoft 365 Apps, and Office 2021 and 2024 as sold in shops | "installed, not judged": Microsoft gives a web address instead of a build on 92 % of the records, and does not name the shop editions. For Office 2021 also end of life |
| SharePoint | end of life only: no registry value was found that shows the installed build |

**Already out of support in December 2026:** Office 2016, 2019 and LTSC 2021, Exchange 2016 and 2019, SharePoint 2016
and 2019, SQL Server 2016, .NET 8 and 9, PowerShell 7.4 and 7.5. They get the end-of-life finding. Every machine that
was tried had .NET 8, so it will be common. When Microsoft no longer names a program, the report says that newer flaws
are unknown.

**Tests.**

- Unit tests on the recordings from GitHub's machines, and the trial's cases. For each row one old version that must
  give hits, one new that must give none (for the five programs named in 5.3: only the flaws that no release fixes),
  and one at exactly the vendor's fixed version.
- The synthetic lab host .188 gets the four answers: an old 7-Zip in the state `behind`, a new one in `updated`.
- The weekly check on GitHub's Windows machines compares Sussus's list with the version in each program's own file,
  read by an administrator. Python 3.11 and 3.12, which the machines have, must be found (7.1).

**Left out:** proposals for installing updates, a list of all programs as an inventory product, licences, and programs
on Linux beyond the packages that are read today. Also Microsoft's web page with the fixed builds of Microsoft 365
Apps per channel: it is made for people, and one build on it was wrong.

### 9.1 Phase 2 as built

`vulndb/sources/msrc_programs.py` reads Microsoft's rows about its own programs, `matching/microsoft/` says what they mean
for each program, and everything after that is phase 1's. The tests are 177 answers about 84 real flaws, 199 readings, and
the recordings from GitHub's machines.

**What is judged**

| Program | How |
|---|---|
| SQL Server 2016 to 2025 | by each instance's own build. A server that gets security updates only (GDR) is compared with that branch, one with cumulative updates (CU) with the other. 2008 to 2014 get "out of support" only, and the report says that their flaws were not compared |
| Office LTSC 2021 and 2024 | by the installed build. Until September 2026 Microsoft gave no build, so on an older Office those flaws are "not settled" |
| Edge, WebView2 | Edge for certain, WebView2 as "possible". Extended Stable is recognised by its build |
| .NET 3.1 to 11 | one program per version line. The runtime, ASP.NET Core and Windows Desktop are parts of it, and a flaw counts only when a part that has it is old |
| Visual Studio 2022 and 2026 | the number of flaws is "at least": Microsoft's documents leave some out |
| PowerShell 7 | 7.7 and later have no ordinary installer, so they are probably not in the list |

**Told about, and not judged:** Microsoft 365 Apps, every other edition of Office, Exchange, SharePoint, SQL Server's
LocalDB, Reporting Services and Analysis Services, Visual Studio's Build Tools, and Visual Studio 2019 and older. The plan
above had Exchange in. It waits, as SharePoint does, for one real entry (question 5). Microsoft's rows about Exchange are
stored already.

**The two commands** are the last of the login:

```
C:\Windows\System32\reg.exe query "HKLM\SOFTWARE\Microsoft\Microsoft SQL Server" /s /v PatchLevel /reg:64
C:\Windows\System32\reg.exe query HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Inventory /s /v OfficePackageVersion /reg:64
```

- **The name of an SQL Server instance is dropped as soon as the answer is read.** What is stored is the build. How many
  instances have the same build is not told.
- **No answer is not a gap by itself:** most hosts have neither program. It is one when the list names SQL Server or Office
  LTSC, when the build cannot be read, or when the command was cut off. The report then says that the version was not read, and the host is at least
  "somewhat vulnerable".

**The comparison**

- **Microsoft's own documents decide, not NVD.** For these programs NVD has builds that do not exist and Chrome's numbers as
  Edge's, and it would accuse every updated SQL Server on the security branch of an old flaw. NVD gives the text and the score,
  and fills in where Microsoft names no build for one of Chromium's flaws or the runtime of .NET.
- **A flaw that Microsoft names without a build** is "not settled" up to the first build that surely came after it. The same
  goes for a version line that Microsoft does not name.
- **An exploited flaw that is only possible leads the finding** when none of the sure ones is exploited: "2 known flaws, and
  28 possible ones that are exploited". The finding is then "possible", unless the sure flaws alone are High or worse. Before
  this rule one harmless sure flaw hid them.
- **A flaw whose title says ASP.NET Core counts for that part only.** Microsoft files many of them under .NET as a whole.
- **WebView2 has Edge's flaws only as "possible"**, except the two that name it. Microsoft's page for companies says that
  Edge's fixes "also apply to WebView2", but not which flaws are in the parts that WebView2 lacks. To count them for certain
  is your decision: every machine with an old WebView2 would then have thousands of flaws.
- **Without Microsoft's documents in the database** the programs are "not compared", a gap: run `sussus db sync`. The first
  sync after the update of Sussus reads all of Microsoft's documents again.

**The advice**

- **It is the newest release of the line**, not the lowest without a flaw, because Microsoft's installers give no other.
  SQL Server's comes with the KB number and stays in the server's own branch. The newest is the highest number that either
  Microsoft or endoflife.date names, up to the day the line's support ended.
- **SQL Server 2016 needs Service Pack 3 first**, and then the advice says so.
- **.NET for another kind of processor is named**: "8.0.20 (x86)" when the one for x64 is newer. Each has its own installer.
- **Visual Studio 2026 can get two answers**: 18.11 is kept up for a year for those who follow the long-term channel, and the
  others must go to the newest version. The list does not show which of them a machine follows.
- **A monthly version of Visual Studio is "out of support" when the next one comes.** That finding is Low.
- **Edge 109 is the last for Windows 7, 8.1, Server 2012 and 2012 R2**, and the advice says so.

**`diff`, `watch`, schedules**

- **A finding on one of these programs is new in the first scan that knows it**, also when the program was there before. `diff`
  says that the older scan is from a Sussus that did not know the program. A schedule's notice tells it.
- **A night without Microsoft's documents** closes nothing and makes no news.
- **Every schedule that logs in must be confirmed once more** (`LOGIN_LIST` 3).

**Known limits**

- **An Edge that has updated itself runs the old version until it is restarted**, and the list shows the new one.
- **.NET 10.0:** Microsoft's documents leave out 22 fixes for Windows that its list of releases has. They are "not settled" on
  old patches. 36 more pairs of flaw and line are in neither Microsoft's documents nor NVD, and are not told of.
- **A lower patch of a .NET part beside a higher one is not told of.** Programs use the highest.
- **Extended Stable is told by the build.** 19 old builds of the ordinary Edge look like it and lose some flaws. Two builds of
  Edge 121 get one or two flaws too many. An exploited flaw, CVE-2023-5217, is "not settled" on Edge 117 before .47.
- **WebView2 that lies inside another program** ("Fixed Version") is not in the list.

**Lab and weekly check.** .188's list has an old SQL Server, Office LTSC, .NET and Edge. GitHub's machines have Edge,
WebView2, .NET, Visual Studio and PowerShell, and the weekly check compares those with their own files. They have neither SQL
Server's engine nor Office. Those two were read on other machines from GitHub on 2026-12-29, with SQL Server 2022 Express and
Office LTSC 2024 installed for it.

## 10. Not verified

- **No complete run.** The commands, the list and the comparison were tried apart. Sussus itself has not read a list
  from a host.
- **The vendors' records came through NVD's files.** The CVE List itself could not be downloaded in the trial.
  Everything in section 5 is run again on a database with it before release.
- **The cases are partly the testers' own.** Agents read the flaws' texts and records and wrote the expected answers.
  For 82 of the 309 verdicts in the cases more than one answer is accepted.
- **Machines:** GitHub's only, in English. The programs that were added were installed on servers. Windows 11 was read
  once, on ARM64, with GitHub's own programs. Not Windows 10, not Server 2016 or 2019, not a domain member, not a
  company's own packaging of a program.
- **Names in older versions** of the 35 programs can differ from those seen.
- **Extended Stable** of Chrome and Edge was on none of the machines, and no Edge that had updated itself.
- **Microsoft programs that were never seen in a list:** Exchange, SharePoint, Office 2016, 2019, LTSC 2021 and the
  shop editions, Visual Studio in other editions than Enterprise, and every SQL Server but 2022. How Exchange's entry
  changes with an update was read from the installers. Office was read right after installation and never after an update.
- **SQL Server:** what `PatchLevel` shows on a server with security updates only, on 2016 to 2019 and 2025, and after an
  instance was removed. Microsoft writes builds of 2016 in two forms (13.0 and 13.3), and Sussus reads both.
- **Edge's and WebView2's names in other languages** than English and German. WebView2 is also recognised by its key.
- **Microsoft Defender for Endpoint**: whether it reacts to the commands.

## 11. Questions for you

If you have not answered when the note is merged, questions 1, 2 and 4 are built as recommended. Question 3 is
answered. Without an answer to 5, the waiting programs stay out, and so do Exchange, SharePoint, and Office in other
editions than LTSC. You can change your mind later.

1. **May every engagement that logs in get this, without a change in the engagement file?** `inventory` is the lowest
   level of a login: what is installed. Yes (recommended): the level means the same on Linux and Windows, and every
   schedule that logs in must be confirmed once more. No: it needs a line of its own in the engagement file. Then only
   the engagements with that line get it, and only their schedules are asked. Choose this if you want each customer to
   agree first, because the list can say something about a person (section 8).
2. **Is it enough to store the programs Sussus knows, and a count of the rest?** Yes (recommended): no name that can
   say something about a person is stored (section 8). When the table gets a new program, it takes a new scan. No: the
   whole list is stored, up to 700 names per host. Then `watch` can judge older scans when the table grows.
3. **May phase 2 run two more commands?** *Answered 2026-12-29: yes, both.* They read version numbers outside the list, so they are more than you have
   said yes to. You can answer for each alone. Recommended: yes to both.
   - SQL Server: the value `PatchLevel`, the only one that tells which of several servers on a machine is old. The
     command must search Microsoft's whole SQL Server key, so the answer also holds each server's own name (instance),
     **which the customer chose**. Sussus uses it to keep them apart and does not store it.
   - Office LTSC 2021 and 2024: the value `OfficePackageVersion`, which Microsoft says to use. Microsoft warns that
     another of Office's version values can be ahead of what is on the disk. The number in the list may have the same
     fault, and then an old Office looks updated. For Microsoft 365 Apps this changes nothing.

   With a no, that program would have been judged by the list alone, as "possible".
4. **Is one old program enough to call a host "most likely vulnerable"?** Yes (recommended): the findings are
   "probable". A host then gets that mark for a program with a High flaw that a newer release fixes, and for a program
   that is out of support, also when no flaw in it is known. That stretches Sussus's own definition, where a match on
   a version alone is "possible" (ARCHITECTURE.md, section 11). For it: the host itself says the version, and
   exploited flaws should count. Against it: an entry can be left behind, some updates do not change it, and it will
   be common. A Chrome that is a few weeks old has hundreds of flaws, and every machine that was tried had .NET 8,
   which went out of support in November 2026 (phase 2). The newest release of a line that is still supported does
   this only when one of its flaws is already used in attacks. No: the findings are "possible", and the host is at
   most "somewhat vulnerable", also with a flaw that is used in attacks.
5. **Which programs do your customers use?** Look at the table of 35 in section 4 and name any that is missing. And do
   you have a machine with Exchange, SharePoint, Office 2016, 2019 or 2021, another SQL Server than 2022, Veeam Backup
   & Replication, VMware Tools, ScreenConnect, PaperCut, MOVEit or FortiClient EMS? Exchange matters most. The name
   and the version as they stand under "Programs and Features" in the Control Panel are all that is needed, and
   nothing else about the machine. (TeamCity, Serv-U and Web Help Desk need more than that, so they stay out for now.)
