# New vulnerabilities without a new scan (design note, P4)

Status: **approved by the owner on 2026-12-27** with every recommendation (section 12), and built the same day in three
parts, P4a, P4b and P4c. Three reviewers then tried to break it, and what they found was fixed on 28 December. What
differs from the note as it was approved is in section 13. This is the note that
[`web-products.md`](web-products.md) asked for before phase P4.

A scan compares what it found with the vulnerability database of that day. The next day the database knows more, but
nobody asks it again until the next scan. Sussus now does ask again: every day, on this machine, from what the last
scans stored, and it tells you when something you have turns out to be vulnerable, or when a known weakness starts to
be exploited. Nothing is sent to the targets.

*Measured* means run on 2026-12-27 in a cloud session with a real database: NVD, KEV, EPSS, end-of-life dates and
JavaScript advisories, with the data of 26 December. The CVE List could not be synced there, so its effect was measured
apart. *KEV* is CISA's list of vulnerabilities known to be exploited. *EPSS* is the estimated chance that one will be,
within 30 days. A *match* is one CVE on one program at one address.

## 1. Why

**A scan goes out of date quickly.** 34 programs were taken in the first release of the line that was newest on
27 June 2026, as if nobody had updated them since, and compared with the data of 26 December.

| New since 27 June, for 34 programs | Matches | Lines, one per program and day |
|---|---|---|
| Published since | 495, in 23 of the programs | 78 |
| of these, serious: Critical, High, exploited, or EPSS 0.1 and up | 110 | 44 |
| Added to KEV since | 15 | 12 |

A scan from June would show none of them. This is with NVD alone; with the CVE List it is more (section 5).

**The exploitation often comes later than the CVE.** CISA added 384 CVEs to KEV in the last twelve months, half of
them more than a week after they were published, and 110 of them more than 90 days after. For the 34 programs it went
faster: 12 of the 15 came within five days, the slowest after 20. A match that was "possible, Medium" in the last
report can be the most urgent thing on the network today, without a new CVE and without a change on the host.

**The work is already done.** The programs, versions and package lists are in the store. A scan of 45 addresses with
42 recognised programs is matched again from the store alone in about a second.

## 2. What you see

`sussus watch home.yaml` compares now and prints what is new. Every day the same thing happens by itself (section 5).
With made-up addresses:

```
home  data synced 2026-12-27 06:40 UTC  2 scan(s), 14 December 2026 to 24 December 2026; 9 host(s)

EXPLOITED  Drupal 10.6.0                  192.0.2.10:8080        CVE-2026-154269, in KEV since 17 December 2026 (new)
           seen 14 December 2026, 13 days ago: may have been updated since; update to 10.6.24 or later
SERIOUS    PHP 8.5.0                      192.0.2.11:80          CVE-2026-1500, CVE-2026-1501 (new)
           seen 24 December 2026; update to 8.5.9 or later
SERIOUS    openssl                        192.0.2.20             CVE-2026-1600 (new)
           seen 24 December 2026; apt-get update && apt-get install --only-upgrade libssl3 openssl
LISTED     4 less urgent or less certain, 4 of them new: --all

Not compared: 192.0.2.31 (last seen 94 days ago).
Not covered: 3 program(s) without a version (only what enters KEV), 6 web page(s) that Sussus does not recognise.
```

One line per program and host, worst first, never one line per CVE. Each line says when the version was seen, because
the program may have been updated since. What was told on an earlier day stays in the output, without "(new)", until a
newer scan or newer data closes it. All of it is still a comparison of versions, with confidence `possible`, except for
packages read over SSH, where the distribution's own advisories decide as they do in a scan.

## 3. What counts as news

**Each CVE on each thing** has one of three steps. You are told when the CVE first appears there, and again each time it
moves up a step. A second exploited CVE in the same program or package is therefore news. Nothing is told twice at the
same step, and nothing is told on the way down. A scan made without a vulnerability database had nothing to compare
with: what the first comparison finds in it is told as a number, and is in the report of that scan. The daily run leaves
that number, and how many are exploited, in the list of notices. If an earlier scan with a database saw the same
program, what came after that scan is news as usual.

| Step | When | Told by |
|---|---|---|
| **exploited** | the CVE is in KEV | desktop notice, notice list, output |
| **serious** | Critical or High, or EPSS 0.1 and up | the same |
| **listed** | everything else but Low and Info; Unrated counts here | notice list and output |

What a thing is, for each kind of data the store holds:

| From the scan | What is new |
|---|---|
| A program or service with a version (Nmap, `web-product`, the other checks) | a CVE that lists the version |
| A program without a version | only a new KEV entry for that program: "check it by hand". Always *listed* |
| Packages read over SSH | an update that fixes a CVE and is not installed, also when the package already had an open finding |
| Packages read over SSH, no update yet | a CVE in KEV that the distribution lists as open for an installed package; again when the update is out |
| The updates of a Windows host, read over SSH ([`ssh-windows.md`](ssh-windows.md)) | a flaw that an update fixes and the host lacked; again when it enters KEV. An update that came out after the login is *listed* only: Windows may have installed it by itself since, and Sussus cannot see that |
| An OpenSSH server for Windows without its updates | a flaw of that server |
| A program in Windows' list of installed programs, read over SSH ([`ssh-windows-programs.md`](ssh-windows-programs.md)) | a flaw that the installed version has, and again when it enters KEV. A program that updates itself is *listed* only, unless the flaw is exploited. So is a flaw that is only possible. When the program also has flaws that are sure, those that are only possible are counted in the finding, and `watch` names the exploited ones |
| The newest release of an installed program | only a flaw in KEV: nothing can be installed yet. When a release fixes it the line says so, without a new notice |
| The version line of an installed program | the day its security updates end |
| A Windows version | a KEV entry for that release that no login to the host has answered, one line for all the Windows machines. *Listed* only: Sussus cannot see whether this month's update is installed. A Windows 11 24H2 machine would have had 7 in six months, most of them on the day the update came out. For a release that no longer gets updates it is *exploited*, but only what entered KEV after the updates ended |
| An operating system or program with an end-of-life date | the date has passed |

Three of five new matches had no rating, and that is normal now: NVD gives many CVEs no score at all. Of 400
records from the CVE List, 389 had one.

**Accepted and false positives.** A decision from `sussus triage` holds, also for what a scan never had: the id is
printed with `--all`. One exception: a risk you accepted before it was exploited is told once when it enters KEV, since
that changes what you accepted. Accept it again after that, and it stays silent. The output says how many findings a
decision holds back. A package has one finding, whatever is wrong with it, so a false positive on a package also holds
back what is found in that package later. The three findings on what a Windows host lacks (`windows-update-missing`,
`windows-dotnet-missing`, `windows-openssh-outdated`) are different: a decision on one, also a false positive, holds
until another of its flaws is exploited, or a scan reads another build or version. That makes a new finding. It tells
the exploited flaw and what the decision had held back, and must be decided again
([`ssh-windows.md`](ssh-windows.md), question 3). The findings on the flaws of an installed program work the same way.

## 4. How false news is kept out

A tool that calls every day must be right, or it is switched off.

- **Distribution packages.** Ubuntu and Debian fix OpenSSH and Apache without changing the number the service shows.
  11 common services in Ubuntu 24.04's versions had 84 new CVEs in six months that a fully updated machine shows as
  well. So where the version shows a distribution's package, a new CVE is only *listed*, unless it is in KEV, and the
  line says that the number does not show whether the fix is in. A CVE that entered KEV more than 90 days after it was
  published is only listed there too.
- **A host with a package list.** The list decides for a service only when it has the same program in the same version,
  as a package that the distribution built itself and publishes advisories about. Everything else on the host is
  compared as on any other host: programs in containers, and packages from other repositories such as nginx.org or
  Grafana's own. When the distribution has reached its own end of life, its list no longer decides either. A scan that
  did not log in uses the list of another scan of the same host. What a list has decided is kept, and is no news later
  either: not when the list is ninety days old, and not when its source is missing. It is told when a newer list no
  longer has the program, because it comes from nginx.org now for example.
- **Machines that update themselves.** The package list is from the day of the scan. If it has `unattended-upgrades`,
  `dnf-automatic` or `yum-cron`, a new update is listed with "probably done by now", unless it is exploited.
- **Installed programs that update themselves.** Chrome, Edge, WebView2, Firefox, Thunderbird, Acrobat, TeamViewer,
  AnyDesk and Plex install updates within days (`updates_itself` in `matching/windows_programs.py`). A new flaw in one is listed with "it
  installs updates by itself", and counts in the host's mark only when it is exploited, as `possible`.
- **An installed program that may not have the flaw.** The sources can disagree about the version, or name the
  flaw for another system. Jenkins updates itself through its own web page and leaves the old version in the list, and an
  open port can show another version than the list does. Such a flaw is listed with "it is not certain that the installed
  version has it", unless it is exploited. When only the release that fixes a flaw is unknown, the flaw itself is sure, and
  is told by its rating.
- **An installed program has one finding for all its flaws**, and its id names the exploited ones. What was told is
  remembered by host, program and version line, so a new id tells nothing twice. Another version line, Tomcat 10.1 after
  9.0 for example, is another thing.
- **A Windows host that was logged in to.** The build and the list of updates from the day of the login decide
  (`matching/windows_missing.py`), as they do in a scan. Nothing in them tells whether the host installs updates by
  itself, so an update that came out on the day of the login or later is listed with "Windows may have installed the
  update since", also when the flaw is exploited. It counts in the host's mark as `possible`. A flaw that the scan
  itself had named is told as exploited the day it enters KEV, and so is an older update that the host lacked. The
  day is the patch day, the second Tuesday, of the month that the update belongs to. That is not always the month of
  the document that names the flaw: Microsoft's fix can come later than the document, and a document can name a flaw
  that an older update fixed. For an update beside the month's own, the data gives no day: when the host had that
  month's own update, and was read in that month, Sussus takes the extra one to be from after the login. A host that
  was read between the two and did not have the month's own is told of the extra one as if it had been out. What the login
  answered of the network's guesses stays answered: neither the same scan nor another one without a login brings a
  guess back. The same goes for the flaws of an OpenSSH server for Windows, which only a login can tell. When the host
  key is another one, the address can be another machine, and what the old login said of the server no longer counts. All the
  updates a host lacks are one finding, whose id names the build and the exploited flaws. What was told is remembered
  by host and check, so a new id tells nothing twice.
- **A CVE that needs another component, or another edition.** NVD says so for some matches. Those are *listed*, never
  more. OpenSSH's CVE-2026-123158 entered KEV on 9 November and affects only systems like Alpine, but it matches the
  version on every Linux machine.
- **Sussus itself changes.** A new Sussus can read more out of the same data. `db sync --watch` therefore compares with
  yesterday's data before it fetches anything, when the matching code has changed since the last comparison. What
  appears then gets a heading of its own, "Sussus reads more than before", without a desktop notice unless it is in
  KEV. It is not sorted by when the CVE was published: the 20 CVEs that got their first version ranges in one day were
  all older than the last run, half of them by more than 19 days. One exception (2026-12-29): when a newer Sussus has
  read the records of a source again in full, "yesterday's data" lacks what it reads now. Once, on the comparison
  after that, a version match, or a flaw in an installed program, gets the same heading when no source has changed what it
  says of the CVE since the last comparison. The database keeps that day since then. A program with both kinds has a
  line of each. Until `db sync` has read such a source again, the output says "TO BE READ AGAIN", and the versions are
  compared the old way.
- **A program that was updated or removed.** Every scan of the last 90 days counts, not only the newest, because a
  quick scan of a few ports says nothing about the rest. An older scan's match is dropped as soon as a newer scan
  closes it, with the rules of `diff` (`report/diff.py`): the port is closed, another version was read, the package
  was upgraded. The rule about a scan whose database lacked a source is left out, since every scan is matched with the
  data of today here. "Not re-tested" keeps the match, with its date, unless the newer scan has it in another finding:
  a guess about Windows that a check has confirmed since, or the same one on another port. A program that comes back in
  the old version is news again.
- **A CVE that is taken back.** When a CVE is rejected or its versions are corrected, the match ends: it leaves the
  output, the report and the host's mark. When a whole source is missing, after the database was made again for
  example, nothing that came from it ends: the output says that the source was there before, and what it said stands.
- **A scan that is resumed.** What it reads after its findings were computed waits until they are computed again. That
  goes for each stage by itself: when the resume has got to the checks or the login of a host, what the port scan had
  read of it before is still compared. What the scan told counts all the time.
- **Old data.** After 90 days without a scan a host is no longer compared. That is said once in the list of notices and
  every time in the output.

**What "nothing new" does not mean.** Programs Sussus does not recognise, or whose version it cannot read, are not
covered, and the output says how many there are. If a source has not been updated for seven days the output says so
first, and a notice is left once, because "nothing new" is then not known.

**A program that changes its name.** NVD had given nginx, Keycloak and MySQL new names, and Sussus found nothing new for
them under the old ones: since 27 June nginx 1.31.0 had no CVE there, and 14 under the new name. The new names were
added first, and the weekly real-world check now looks for the next such move
([`realworld-check.md`](realworld-check.md)).

## 5. Every day by itself

`sussus db sync --watch` updates the database and then compares every engagement in the data folder.
`sussus watch --install 06:40` prints the command for Windows Task Scheduler, and runs it with `--apply`, as
`sussus schedule install` does. Outside WSL it prints the command for a systemd timer or cron. The command has
`--quiet`: counts only, because the system keeps what a timer prints.

- **`db sync` stays the only command that talks to the internet**, and it still fetches whole data sets. Which sources
  are fetched is never chosen from what the scans found: fetching Alpine's data only when there is an Alpine host would
  tell the server what you run (rule 6). You can choose them yourself with `--source`.
- **Cost.** A real run one day after the first sync, with NVD, KEV, EPSS, end of life and JavaScript and a scan of 45
  addresses, took 7 seconds in all, and NVD's part was 3 MB. The CVE List publishes 4 to 8 MB a day. The distributions
  publish whole files, 308 MB in all, each fetched again when one record in it has changed. If all of them changed
  every day that is up to 9 GB a month, and two to three minutes a day; how often they do was not measured.
  Microsoft's documents are fetched one by one when their date has moved: 177 MB in one week of December. Ubuntu's
  76 MB used to be fetched every time. Now the server is asked whether the file has changed: 2 minutes and 7 seconds
  the first time, 0.9 seconds the next.
- **The CVE List is what makes it quick.** NVD had version ranges for 59 % of the CVEs from July and 14 % of those from
  December. For the 34 programs, NVD alone gave 2 matches from the last 30 days. With 400 records from the CVE List (of
  622 that mention one of the programs) there were 26 more, in 9 programs.
- **It costs nothing to miss a day.** The next run finds everything since the last one. If the runs stop altogether
  nobody can tell you, so the web UI and `sussus notices` show when the last one was.
- **Which engagement file.** The daily run finds the engagements by their stores, and reads the basis and the window
  from the copy of the engagement that the last scan stored. A store without that copy is not compared, and the output
  says so. Nor is a folder that is not named after its engagement: a copy would tell everything twice.
- **Silence is never an error.** A data folder that is missing or empty, a store that cannot be read and a notice that
  cannot be written are said, and the command ends with code 5. The news is then told again the next time. What is left
  out on purpose, a client's closed window for example, is said and is no error. An engagement whose stored copy no
  longer parses is an error, with the reason. The list of notices has at most 50 lines from a run, and says how many it
  left out.

**A scheduled scan** ([`scheduled-scans.md`](scheduled-scans.md)) uses the same rule for news: a known finding whose CVE
enters KEV is told, a package that gets a second, exploited CVE is told, and what `watch` has told is not told again,
except at a name of the host where it was not then. An installed program that updates itself is in its notice only when a
flaw is exploited.
The schedule's own `min_severity` still holds for the rest. What a run holds back, because its login told less than an
earlier one, is in no notice of the schedule until a login can judge it ([`scheduled-scans.md`](scheduled-scans.md),
section 3). `watch` does not bring back a guess that a login had answered either. It does tell what follows from the
last login itself, such as support that has ended since. A run that died before its notice has told nothing. When a run
had no database, the next one with a database compares with the last run before it that had one, so a CVE that entered
KEV in between is told. An exploited CVE that has no update yet is told by the daily comparison only, since it is no
finding of a scan. So a schedule alone is not enough: let `db sync --watch` run as well.

## 6. Where it is shown

- **Notices:** `notices.jsonl`, `sussus notices` and the engagement page in `sussus ui`, as for scheduled scans. The
  desktop notice shows counts only: "3 program(s) with new vulnerabilities: 1 exploited, 2 serious". One notice for all
  the engagements of a run.
- **The report** of a scan has a section "Found after the scan" before the findings, with the day each was found. The
  scan's own findings are not changed: the report still says what the scan saw and when. A risk that was accepted after
  it was found is there too, marked as accepted. When a newer scan has read a host, what became known after that stands
  with the newer scan, and the older report says so. A quick scan of a few ports says how many more programs on its hosts
  stand with an older scan. JSON has `since_scan` ([`report-format.md`](report-format.md)); the
  CSV file holds the scan's findings only.
- **The mark for the host** counts both, with the number and the date beside the other reasons, in the report, `sussus
  verdict` and the web UI. An accepted risk counts, as one of the scan's own does; a false positive does not. What a
  machine has probably installed by itself counts only when it is exploited, and then as `possible`, beside what the
  scan itself confirmed. An update that came out after the login to a Windows host always counts, as `possible`. What a newer scan did not see is only listed, and does not count.
- **`diff`** marks a new finding that `watch` told about before the newer scan, with the date.
- **The scan page** in the web UI has the same list as the report.

## 7. What is stored

Store schema 9, in the engagement's own database:

| Table | Content |
|---|---|
| `finding_steps` | per scan and finding: each CVE and the step it was told at, when, and why (`scan`, `decided`, `new`, `exploited`, `rated`, `update`, `end_of_life`, `reads_more`, `first`). `decided`: the scan's own, but the host's package list says more. `first`: only counted, for a scan without a database |
| `watch_findings` | a finding made after a scan, as it was the last time it held: the scan, the finding, when it was found and when it stopped holding |
| `watch_runs` | time, sources and their dates, every source there has been, fingerprint of the matching code, scans used, counts, hosts that are too old |
| `components`, three new columns | the program's name for people, its edition, and where the version was read |

The three columns are needed because matching uses them and the scan threw them away. Without them 947 matches came
back with a poorer text, and a Consul Enterprise would be compared as if its edition were unknown. Scans from before
schema 9 are compared with what they have.

## 8. The rules in ARCHITECTURE section 2

| Rule | How it is kept |
|---|---|
| 1 to 5, scope, detection, gentle, traceable | Nothing is sent to any target, so nothing is authorised, limited or written to the audit log, as for `sussus report`. The module names nothing from `sussus.net`; the architecture test holds it to that. |
| 6, local data | Matching reads two local databases. The desktop notice holds counts only. Which data is fetched never depends on a scan. |

**A client's engagement** (`basis: agreement`) is compared only while its window is open. An engagement for your
own systems is compared whether its window is open or not, because the window says when you may *contact* them.

## 9. Phases

| Phase | Content | Status |
|---|---|---|
| P4a | `sussus watch`, the steps, the rules in section 4, schema 9; scheduled scans use the same rule for news | Built: `src/sussus/watch/`, `matching/stored.py`. Tests `test_watch.py`, `test_cli_watch.py`. A real scan compared with the data of the next day gave 6 lines, and nothing new the second time |
| P4b | `db sync --watch`, `watch --install`, desktop notice, Ubuntu only when changed | Built. Run with real data in a cloud session, twice. **The Windows part, the desktop notice and Task Scheduler, has not been run**: it needs one try on the owner's machine |
| P4c | Report section, JSON, `diff` mark, web UI | Built: `report/since.py`. Tests `test_report_since.py` |

## 10. Considered and left out

- **Scan the host again when something serious turns up.** It would tell whether the version is still there. But a scan
  needs a person's confirmation or a schedule.
- **Change the old scan's findings.** Simple, but then no report can say what was known when it was written.
- **Store each comparison as a scan.** Reports and `diff` would work at once, but it would claim that hosts were looked
  at when they were not.
- **Ask a service about each program** (NVD's search, a program's release page). Quicker news, and "a new version is
  out" as well. But the question itself tells which programs you run (rule 6).
- **E-mail or a push to the phone.** The owner answered this for scheduled scans on 8 December: local only.
- **A notice before the end-of-life date.** Useful, but another kind of message. It can come later.

## 11. Not verified

- **Distribution data.** The databases of two days were not compared. Counted from the advisories' own dates, a minimal
  Ubuntu 24.04 (66 source packages) had 32 security notices on 23 days in five months, 3 of them serious. A real server
  has more packages, and a kernel.
- **The CVE List** was read one record at a time, not through `db sync`, and only for CVEs whose text mentions one of
  the 34 programs.
- **How it is on a real network.** The 34 programs are the first releases of their lines and nobody updates them, so the
  numbers in section 1 are higher than a cared-for network gives. The share of false news is not measured.
- **When a CVE got its version ranges.** The database kept the date a CVE was published, not the date a source
  added the ranges (since 2026-12-29 it has the day a source last changed the CVE). The measurement in section 1 uses the first, so real news comes later than it assumes.
- **Windows:** the desktop notice and Task Scheduler. Microsoft documents a limit of 262 characters for the path in the
  task's command; Sussus warns when the whole command is longer than 260.

## 12. The owner's answers

Given on 2026-12-27: every recommendation.

1. **What may give a desktop notice?** *Exploited* and *serious*; the rest is in the list when you look. The question
   said "41 lines in six months, and 12 for KEV", which was counted wrong. For the 34 programs that nobody updates, and
   with NVD alone, it is 52 lines on 42 days in six months, about every fourth day. *Exploited* only would be 12 lines
   on 10 days, and everything 83 lines on 60 days. With the CVE List it is more: 7 lines instead of 2 for the last 30
   days. (Counted before nginx and Keycloak had their new names.)
2. **How old may a scan be and still be compared?** 90 days, the same limit as for schedules, with the age shown on
   every line.
3. **May a client's engagement be compared after its window has closed?** No. Nothing is sent to the client, but using
   their data after the assignment is a question for the agreement.
4. **Should an accepted risk come back when it starts to be exploited?** Yes, once. False positives never.
   (The three findings on what a Windows host lacks follow another answer: section 3.)
5. **Should what is found after a scan count in the report's mark for the host?** Yes, with the date beside it.

## 13. What differs from the note as approved

Three reviewers tried to refute the note while it was being built. These points changed. None of them changes an answer
in section 12.

- The step belongs to each CVE, not to the program. Otherwise the second exploited CVE in a program would have been
  silent.
- Windows is only listed. A PC that updates itself would have given a desktop notice about once a month.
- An update on a machine that installs updates by itself is only listed, and counts in the mark only when it is
  exploited.
- An exploited CVE that the distribution has not fixed yet is told as well. The approved note was silent about it.
- The package list does not silence programs in containers or from other repositories.
- A CVE that needs another component or edition is only listed.
- A changed Sussus is handled by comparing before the sync, not by the CVE's age, which would have hidden most real
  news.
- nginx, Keycloak and MySQL got their new names in NVD.

Three reviewers then tried to break what was built, and one more checked each of their findings by running it: 45
findings, all real. These were the ones that mattered most, and each has a test now:

- Programs from their makers' own package repositories (Grafana, nginx.org) were silent on every host Sussus logs in
  to, also when they were exploited, and so was a program in a container when the host had a package of the same name.
- A quick scan without a login, the day after a full one, turned every packaged service into urgent news.
- The day Windows Server 2016 goes out of support, 12 January 2027, one server would have given a desktop notice about
  82 exploited programs. All of them had been fixed by updates years before.
- The matches of a scan made without a database left its report at the second comparison, and the host became "most
  likely not vulnerable". The same happened when NVD was missing after the database had been made again, and when a
  risk was accepted.
- A daily run with the wrong data folder said nothing and ended with code 0.
- A second `watch --install --apply` did not change the time: `schtasks` asks before it replaces a task, and nobody saw
  the question.
- The web page of an engagement failed when its list held a notice from before this change.

One rule was made simpler than it had been built: a false positive on a package holds back everything found in it
later, as answer 4 in section 12 says.

A second round of three reviewers, over everything built on this branch, had 63 findings. 19 were about this note, and
one was that `+checks` in two scans can stand for different ports, so that `diff` and `watch` called a port closed that
the newer scan never asked. Those that mattered most:

- An exploited package without an update left the report of a scan made without a database at the second comparison.
- The daily run said "nothing new" about such a scan although an exploited program was in it.
- An exploited CVE without an update was told by nobody when a scheduled scan came before the comparison.
- What a package list had decided became urgent news the day the list stopped deciding.
- A package with an old exploited CVE was announced as exploited each time it got another CVE, and the new one was not
  named.
- A schedule told about a Critical that the host's own package list had decided.
- When the scan that held the news passed 90 days, a newer scan made without a database was told all of it again.

The fixes of that round were checked by three reviewers more, who had ten findings. Four were here:

- A host that had been compared was left out as soon as a resume got to its checks or its login. With an older scan of
  the host the same news came twice; without one, and with a resume that died, it never came.
- An exploited package without an update, in a scan made before Sussus kept what was told, became news when that scan
  passed 90 days. It is told by the first comparison now, as after any other scan.
- A schedule was silent about a program that the package list had decided before, also after the program had been
  replaced by one from another repository.
- What the list had decided was not kept with a newer scan made without a login and a database.

**Not covered.** When one distribution's source has never been fetched, its packages are not compared, and the output
names the source under "Never fetched". It does not say which hosts that concerns.

**Windows, on a host with a login.** The comparison uses what the login read, however old it is, up to 90 days. It cannot
see:

- whether an update that came out after the login is installed. A desktop notice never comes of one, also when it is
  against an exploited flaw. The next scan with a login tells it, with the rating it has;
- whether the host has restarted, moved to another release or got another edition since;
- whether an installed program has been updated or removed since. Of the programs that Sussus did not know at the login
  it kept only the number, so a program that a later version of Sussus knows takes a new scan;
- whether the host gets Extended Security Updates, when support ended after the login: the end of support is told, and
  the line does not say which hosts have them.

When source `msrc` has never been fetched, neither the updates nor Microsoft's own programs are judged, and the output
names it under "Never fetched".
When it was there before and is missing now, or is older than what the scan had, the scan's own answers stand.
None of this was run against a real Windows host: the tests use Microsoft's own rows and stored logins.
