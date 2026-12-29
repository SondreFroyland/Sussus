# Report: one list of what to do (design note)

Status: **built, 2026-12-29** (section 7: as built, and what was tried). The owner has not answered
the questions in section 4 yet. The list is built as recommended there. Merged the same day (PR #69), with the lab
job and the weekly check's eight Linux machines green.

## 1. The problem

The report has one article per finding. Who gets it asks something else: what do I do, on which
machines, and what comes first?

Counted on the weekly real-world check's reports (run 52287679279: eight Linux cloud images where
only a new kernel had been installed) and on the demo report with five Windows hosts:

| Report | Hosts | Findings | Things to do |
|---|---|---|---|
| Debian 12/13, Ubuntu 22.04/24.04, Rocky 8/9, Alma 8/9 | 8 | 723 | 5 |
| Windows demo | 5 | 57 | 17 |
| Together | 13 | 780 | 22 |

- **"Highest-priority findings" in the summary does not answer it.** In six of the eight Linux
  reports its five rows are four packages and the restart they need. In the other two they are
  five packages. That is one job, and the list has no room for the next one.
- **One job is spread out.** An old Edge on five hosts is five findings in five places, and three
  of them are folded away. That it is one thing to do on five hosts is said nowhere.
- The package summary, the table of installed programs and the program table each say what to do
  about their own findings. A setting that a check found is in none of them.

## 2. Proposal

### 2.1 A section "What to do" first after the summary

In Norwegian: "Dette bør gjøres" ("Tiltak" is already the label of each finding's advice).

One row per action. Inside a row the hosts stand in **groups: those that are told the same thing and
have the same mark**. A host's mark comes from its own findings in the row, so a row never says that
five hosts are urgent when two are:

> **Update Microsoft Edge** (5 hosts)
> - Critical, exploited: to 159.0.4402.70 or later. *192.0.2.24*
> - Critical, exploited: there is no newer Edge for this Windows. It needs a later Windows.
>   *192.0.2.26*
> - Not rated: to 159.0.4402.70 or later. *192.0.2.21, 192.0.2.22, 192.0.2.23*

> **Install the package updates** (9 hosts)
> - Not rated, exploited: `apt-get update && apt-get upgrade --with-new-pkgs`, then restart. *…*
> - Not rated, exploited: `dnf upgrade --security`, then restart. *…*
> - Not rated, exploited: restart only. The update is installed, and the old kernel still runs. *…*

- Every host is a link to its most urgent finding in the group. Where a host has more than one
  place (two web applications, or Redis on two ports), each place is named and linked. A host that
  only needs a restart links to the finding about the restart.
- All hosts are listed. A group of more than ten is folded, and unfolded on paper, but never one
  with an exploited or a Critical finding.
- **"Restart only"** is a host with `kernel-reboot-pending` whose other open package findings are all
  about the kernel that runs, fixed in the one that is installed. (Sussus judges the kernel that
  runs, so its package finding stays open until the restart.)
- **"There is no newer Edge for this Windows"** is said only when the login read Windows 7, 8.1 or
  Server 2012 (R2). The same goes for WebView2 and Chrome, which also ended with 109 there.
- An apt group that needs a restart has one more line: "If apt says 'kept back', or the old kernel runs after the restart
  too, the package is on hold or the kernel's metapackage is missing."
- Above the list, how much it covers: "Actions: 22. Open findings that they take care of: 780 of
  780", and how many of the others only say what was seen, are questions, or are about packages that
  a distribution keeps up to date.
- Below it: whether the scan was stopped and how many hosts it never got to, how many findings a
  triage decision set aside, which hosts have a coverage gap, and what the scan's profile turned
  off. **A short or empty list must not read as a safe network.**

### 2.2 What is one action

| Action | Findings | One per |
|---|---|---|
| Install the package updates | `ssh-package-update`, `kernel-reboot-pending` | report |
| Follow up packages without an update | `ssh-package-no-update`, `ssh-package-upstream-fix` | report |
| Install the Windows updates | `windows-update-missing`, `windows-dotnet-missing`, `smb-ms17-010`, `http-ms15-034`, `windows-kev`, `windows-kev-other` | report |
| Update or replace a program | `windows-program-*`, `cve-version-match`, `software-eol`, a `web-product` whose version nobody could read and that has exploited flaws ("find out the version"), and `windows-openssh-outdated` for an OpenSSH that is not Windows' own (Windows' own is updated with Windows, and stands in the row above) | program |
| Replace the operating system | `os-eol`, `windows-eol` | report, with each host's release beside it |
| Tighten the SSH server's algorithms | `ssh-weak-*`, `ssh-protocol-v1` | report |
| Check that these update themselves | browsers and others that do so, when no flaw in them is exploited on any host | report |
| Everything else | the finding's own advice | check; `smbv1-enabled` and `windows-smb1-on` are one, as are `rdp-no-nla` and `windows-nla-off` (`windows_settings.subject`) |

- **Which program:** the key in the table of installed programs when it knows the name (then
  PostgreSQL in Windows' list and on port 5432 are one), else the product that the finding names,
  under one name for all that `same_product` holds for the same (nginx has two, by what read the
  port), else the host and port. Scans from before 2026-12-27 name no product.
- **Which version:** the highest that the host's findings ask for, but only among findings from the
  same source. When the port shows the version that Windows' list has, the list's advice holds, and
  the port only adds a place: for Tomcat 9.0.30 the list says 9.0.125, and the port "later than
  11.0.29". The port's own advice is used where no login read the program, or where the port shows
  another version.
- **This week's fix and the project are two groups, the fix first.** Java 17.0.9 is told "update to
  17.0.21.1", and then "move on to 21 or later". When the fix is itself on a line that is still
  supported, there is no project: PostgreSQL 14.10 is told "to 15.20", and nothing more.
- **Runtimes are installed beside each other** (.NET, Java, Python), so a newer one leaves the old and
  its flaws in place. A .NET 8.0.20 is told "install 8.0.34 until you have moved on", and then to
  move on. When the host has a newer line already, what is left is to remove the old one. The
  version line is named as soon as the host has more than one, also when the others are in order.
- **A release that still has a flaw that is used in attacks** is not the whole answer. The row says so,
  and names the later line that does not have it.
- **A host whose system gets no more updates** still has the old ones to install: EternalBlue was
  fixed in 2017. Its group says "install the updates that were published until support ended, and
  keep the host apart until it is replaced". The advice to turn off SMBv1 is kept. A Linux host out
  of support is told that its package sources may have to be changed first.

### 2.3 A distribution's packages, seen over the network

Ubuntu's OpenSSH keeps the number 9.6p1 through every security update. The version matches then
say "update OpenSSH to 10.7", for good, and that is wrong advice. The same goes for the end of life
of a program that the distribution still maintains. The list uses the rule that `sussus watch`
already has (`HostFacts` in `watch/steps.py`), for `cve-version-match` and `software-eol` alike:

- **Whose program it is:** the service itself says that it is a distribution's package. Grafana behind
  Ubuntu's nginx is not, and stays a program of its own.
- **Without a login** the host is one group under "Install the package updates": "check that the
  distribution's updates are installed; the version number does not show it".
- **With a login** the finding asks for nothing more when the host's own package has the version that
  is shown, comes from the distribution, and the distribution still publishes updates. Those are
  counted by themselves above the list, with their hosts, and each finding says why the list does
  not ask for it. Otherwise (nginx in a container, or from nginx.org) it stays a program.
- **That a package comes from the distribution** is known from its advisories, which must name the
  package. A build from EPEL looks the same by its version number alone.
- **After the distribution's own end of support** nobody keeps the package. The finding then belongs
  to "Replace the operating system", also when a decision accepts the end of support itself: the
  row says that the findings are open.

### 2.4 Findings that ask for nothing, and questions

- `windows-version`, `web-app-versions`, `web-js-libraries` and the rest of `web-product` only say
  what was seen. The code has them by name.
- **"Is this meant?"** is a short list of its own below the actions. It holds the Info findings
  about one web program ("Anyone can make an account in Gitea"), and says how to accept one
  (`sussus triage accept`). `portainer-setup-locked` is no question, and is an ordinary action.
- The other Info findings, such as a script without an integrity check, are ordinary actions.

### 2.5 The order and the marks

- There is no new score. A group has the place of its first finding in the report's own order
  (`priority.sort_key`, which also has places for findings that are not rated), and a row has the
  place of its first group. Then the number of hosts decides. Inside a row a host's fix stands
  before its project.
- A host's mark is the highest rating among its findings in the row: Critical, High, **not rated**,
  Medium, Low, Info. (Not rated is not low, `docs/priority.md`. The restart is Low, and would else
  hide that the eight Linux hosts' packages have no rating yet.) "Exploited" is added when one of
  them is in KEV.
- A program whose version nobody could read, with exploited flaws, is marked as exploited and "check
  first", and stands where an unrated finding in KEV would.
- A group where every finding is `possible` is marked "check first". It keeps its place: an
  exploited flaw that is only possible still deserves an early look.
- "Check that these update themselves" comes last. Otherwise Chrome is near the top every month.

### 2.6 What goes in

- Open findings only.
- **What `sussus watch` found after the scan** goes in beside the scan's own findings, marked with the
  day and linked to "Found after the scan". It never takes the place of one of them: a host that
  lacked October's updates at the login still lacks them when November's come out.
- Not all of it goes in. Updates that came out after the login, browsers that have probably updated
  themselves, and what an earlier scan no longer shows are only counted, with a link. Otherwise the
  list would say "update everything" the day after every Patch Tuesday. A finding with other flaws
  as well goes in with those, and an exploited flaw in a browser goes in as "check first".
- The host assessment is stricter, and counts later updates as possible. That is not changed.

### 2.7 What is new and what is done

When the report compares with an earlier scan (`--baseline`), it is said **for each host**, because the
largest rows are there every month:

> Done since 1 December: Install the package updates (7 of 8 hosts). Update PuTTY (all 3 hosts).
> No longer found: SMB server accepts SMBv1 (192.0.2.21).
> Asked for on 1 December, and not looked at this time: Redis accepts commands without
> authentication (Critical): 192.0.2.30.

- A host is **done** in an action when the earlier scan had findings there, the new one has none for
  the same action, and `diff` closed them for a reason that means fixed: the check ran again, the
  program was updated or removed, the setting was changed. The reasons that only mean that the data
  or the wording changed do not count. A test holds every reason to one of the two lists.
- **A closed port** settles only what a check found on that port. Windows' updates, the operating
  system and a program are still as they were behind a firewall that closed: "not looked at". That holds
  too when something else of the same action was put right, unless it was the same flaw in the same
  version (one server on two ports), or a login read what the host has now.
- A scan from before 27 December 2026 does not always say which program a finding is about. Such a
  finding is never "done", and is "not looked at" by its port when nobody looked.
- A host is not done either when something found after the new scan stands under the same action.
- **A host that was down is not done**, and its rows are gone from the list. They stand in a list of
  their own, so that nobody closes a ticket because a machine was switched off.
- A host is marked **new** in a row when the earlier scan looked there and had nothing for that action.
  Else it says why nobody can tell: "not in the scan of 1 December", "no login in the scan of ...", or
  "not looked at in the scan of ..." (another port range, a check that got no answer or did not
  exist). `diff` works that out by comparing the scans the other way round (`DiffEntry.looked`). A
  vulnerability that became known since is new.
- A host that got last month's updates and lacks this month's is neither. The list does not show that.
- Each action has a key that stays the same from scan to scan (`program:edge`, `packages`).

### 2.8 Other outputs

- **JSON:** `action_list`, with key, name, groups (advice, mark, hosts, places and finding ids), and the
  ids of findings made after the scan apart from the others.
- **CSV:** the findings' file gets a column `action` at the end. A second file, `…-actions.csv`, has
  one row per action, host and place, for a ticket system or a spreadsheet. It has the engagement,
  the client, the scan's id and date, the host's name and the action's key too, so that several
  customers' files can be put together and next month's rows recognised: a row's place, port and
  version line are the same whether or not the host has other rows. With an earlier scan the file
  ends with what is done and what nobody looked at. `sussus report` and the web
  UI write it, and scheduled scans too, which today write only the HTML report.
- **HTML:** each finding's article links to its action.
- Nothing changes in the database or in the finding ids, and nothing more is read from any host. A
  report of an old scan gets the list too. (`diff` was not to change either. It had to: an installed
  package whose version is the same, and an end of life that the data moved, were closed as "the
  check ran again", which the list would have called done.)

## 3. How it is built and tested

- `report/actions.py` makes the list from `ReportData`, and every output uses it.
- **New texts in both languages** for the package, Windows, operating system and program rows, and
  for five login checks that have English only (`sshd-*`, `sudo-nopasswd-all`,
  `world-writable-system-path`). Two of those have a number in their title, which cannot name a row.
  All 150 built-in checks and the 25 web checks have both languages already.
- **Every open finding is in exactly one group, is a question, or says only what was seen.** A test
  goes through every check and every other kind of finding, so a new one cannot be forgotten.
- One function gives the hosts with a coverage gap, for the section of that name and for the
  sentence below the list. Today the gaps are gathered as finished text.
- The web UI finds a report's files by name and must know the new one.
- Random reports: no finding twice, none lost, no host told a version lower than one of its findings
  from the same source asks for, the order kept. The reports in section 1 before and after, printed
  in both languages.

### A fault in today's report, found on the way

The package summary tells Debian and Ubuntu hosts to run `apt-get update && apt-get upgrade`.
`apt-get upgrade` never installs a package that is not there already (apt-get(8)), and a new kernel
is one. A host then restarts into the same exploited kernel. With `--with-new-pkgs` the new kernel
is installed, when it is not on hold and its metapackage is there. (Tried with apt 2.8.4 in a local
repository.) It is corrected in the same pull request.

The weekly check then tries the printed command on its four Debian and Ubuntu machines. It takes the
place of the line that installs the new kernel there today: run the command from the report, scan and
require `kernel-reboot-pending` as now, restart, wait for the new boot, and scan again. The check
fails when the restart is still asked for, or a package finding is left that apt can still update.

## 4. Questions for the owner

1. **Does the list take the place of "Highest-priority findings" in the summary?** Recommended:
   yes. Those five rows are the first rows of the list, and five packages on one host become one. It
   changes an answer from 2026-12-10, when that list was left as it was. The articles of the five
   highest findings still stand open below.
2. **Should the list show, for each host, what is new and what is done when the report is compared with
   an earlier scan (2.7)?** Recommended: yes. It is what the reader asks for the next month.
3. **A file of its own with one row per action and host, for a ticket system (2.8)?** Recommended:
   yes, from scheduled scans too.
4. **Should one command accept a whole action, or an action on some hosts?** Today each finding is
   accepted on its own: "root without a password" for the same account on eight hosts takes eight
   commands. Recommended: later, as its own step, because it also changes what a decision holds for.

Not proposed: boxes to tick, who does what, and deadlines. That is a ticket system's work.

## 5. Not verified

- **No real host has shown these rows:** a missing Windows update, an operating system out of support,
  a program that a distribution keeps up to date, and what `sussus watch` found. They have been
  tried on made-up reports only. (The lab has web programs and version matches over the network.)
- The printed command on Debian 11, Ubuntu 20.04, Alpine and SUSE. Debian 12 and 13 and Ubuntu 22.04
  and 24.04 have run it (section 7).

## 6. What the readers changed

**The first draft** had 24 points from two readers, some of them the same: one with the code and the
reports, one as a small company's IT person and a provider with 40 customers. The largest: one rating
and one advice per row, though the hosts of a row differ in both; "Update OpenSSH to 10.7" on every
Ubuntu host for good; a host that only needs a restart was told to install updates; a host with
EternalBlue was told that there was no update to wait for; and the rows about logins had no Norwegian
text.

**The second** had 16. One reader built the list by the rules and ran it, and one read the note as its
owner. The largest: Grafana behind Ubuntu's nginx disappeared from the list; Tomcat 9 was sent to 11
because the port and Windows' list were mixed; "done" was said only when an action was done on every
host, which package updates never are; a host without October's updates left the list when
November's came; and the weekly check's new step could not fail.

## 7. As built

- `report/actions.py` makes the list from the report's data: a subject for each finding (`_Side`),
  what each host is told (`_Builder`), groups and rows, and the comparison with an earlier scan
  (`_Earlier`). `report/actions_view.py` has the sentences around it, and `report/gaps.py` the
  hosts with a coverage gap, for that section and for the sentence below the list.
- **When `diff` gets a new reason** it must be put in `FIXED` or `_NOT_FIXED` there. A test fails until
  it is.
- **Four things are recorded with the scan that were not before**, because only the comparison with the
  vulnerability data knows them: which source packages the distribution's advisories name
  (`named_sources`), a .NET line's last release (`last_of_line`), which kinds of processor have an
  old version (`old_processors`, `last_of_line_processors`), and the later release without the flaws that an update leaves
  (`advice.then`). A report of an older scan says less there: a distribution's package is then
  "check that the distribution's updates are installed" and not left out.
- `sussus watch`'s findings that the list leaves out are counted above it.
- **The table of installed programs takes its advice from the list** (`told_of_programs`), so the report
  never says two things about one program. Where the list has nothing, because a decision set the
  finding aside or the program updates itself, the table goes by the login's record.
- **The table "Assessment per host" is a section of its own now, after the list.** It was in the summary,
  and for 400 hosts it takes 18 printed pages. The summary has how many hosts got each level. With 400
  hosts the list is on pages 3 to 5. The report's hosts stand in the order of their addresses, .9
  before .11.

**Tried on real reports:**

| Report | Findings | Actions |
|---|---|---|
| The weekly check's eight machines, as they were downloaded (2026-12-29) | 716 | 5 |
| The same four Debian and Ubuntu machines after the printed command | 16 | 3 |
| ... and after the restart | 8 | 2 |
| The lab, scanned with Nmap | 216 | 43 |

After the command the row said "Restart the host. The update is installed, and the old kernel still
runs", and after the restart it was gone. On none of the four did apt have an update left for a
package that Sussus still named.

**What readers found in the code, first round.** Three tried to break the list with reports of their own: by the
rules, as the person who gets it, and with two scans and with what `sussus watch` finds. A fourth
tried to refute them. All 41 findings held, five of them in part, and each has a test. The worst:

- A program from EPEL or nginx.org counted as the distribution's own, and an exploited Critical flaw in
  it was not in the list.
- .NET 8.0.20 with an exploited flaw was sent to .NET 10. That is installed beside it, and the program
  that needs 8.0 goes on running with the flaw. The last release of the old line fixes it.
- "Exploited: update to 2.6.24", where 2.6.24 has the exploited flaw too.
- Critical hosts that were switched off this month were gone from the list, and from the file for the
  ticket system, without a word.
- A scan that was stopped with 49 hosts left said "one action covers all open findings".
- "Done since 1 December: Redis accepts commands without authentication".
- A row in the file had other values in its columns when the host got one more server, so next month's
  row was not recognised.
- A firewall that closed port 445 made "Install the Windows updates" done.
- An exploited flaw without an update got one between the scans: the host stood both under "done" and
  as "new", with nothing changed on it.
- The mark "found after the scan" on a host where the scan itself had found three of the four.
- **The list took 75 seconds for 60,000 findings on 300 hosts, for each of the files.** Now 4, of the 8 that
  the JSON file takes and the 17 of the page. Comparing two scans of 12,000 findings took 42 seconds, before
  the list too, and takes 1 to 5, by how much has changed.

**Second round**, on the corrections alone. As the person who gets the list:

- .NET 8.0.20 was sent to .NET 10 all the same as soon as somebody had *accepted* that its support has
  ended. The program that needs 8.0 needs it just as much then.
- Python 3.12 was told "Update to 3.14.7", also when 3.14 stood beside it: the reader finds it there, and
  the flaws stay. Now the old one is what is left to remove, or it says that a new one comes beside it.
- The table of installed programs further down said "Update to 10.0.16" where the list said 8.0.34.
- A Gitea that only `wiki.example.com` shows had the host's first name beside it, `www.example.com`. What is
  there under some names only now has those names in its place, one place for each.
- **Two rows in the file for the ticket system could have the same key**: a guess that needs an update and one
  that needs a setting (every month on a Server 2016), or two versions of one program at two names. And a row
  changed its key when another version line of the program was removed.
- In a scan from before 27 December 2026, a port that shows Apache with PHP had Apache's exploited flaw under
  "Replace PHP".

As the person who compares two scans:

- **A decision about one finding hid an exploited one that nobody had looked at.** A guess about Windows was
  accepted, and the login that had shown the missing update failed: the host stood neither in the list nor under
  "not looked at".
- What the operator had accepted, or called a false positive, was "still open" as soon as the host was off.
- "Done: Replace the operating system" on a Windows whose end of life had moved in the data, on one that had
  got paid updates, and on a Fedora, Amazon Linux or Oracle Linux whose date had moved. The first two were
  explained wrongly too.
- "Done" for a kernel on Debian where nothing was installed: the image is built from a source with another name.
- SSH's algorithms were "not looked at" when the port was closed, which is what the advice says.
- "New since last time" for a finding that the older scan's database had no data for.
- A scan of many hosts went through every finding for each of them, in the comparison, the host assessment, the
  table of web programs and the coverage gaps.

**Third round**, on the corrections of the second (one reader and one who tried to refute it):

- **"Done: Install the Windows updates" with EternalBlue behind a port that a firewall had closed**, because another
  update was in place. The same for one Apache that was updated and another one whose port closed.
- A web program that only `wiki.example.com` shows stood there with its flaws, and by the bare address with its
  end of support and with what became known after the scan: two tickets for one update. Two versions at two names
  could have the same key.
- An older scan of Java 8 said "move on to 8 21", and lost a row beside a newer Java. An older scan of .NET 8 did
  not name the last release of the line.
- In a scan from before 27 December 2026 where Nmap gave PHP the version of Apache, an exploited flaw was gone from
  the comparison without a word when the host was off. What a source lists as affected names the product.
