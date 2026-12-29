# Report: one list of what to do (design note)

Status: **proposal, 2026-12-29**, corrected after two readers had tried it on real reports
(section 6). Section 4 has the questions for the owner. Nothing is built.

## 1. The problem

The report has one article per finding. Who gets it asks something else: what do I do, on which
machines, and what comes first?

Counted on the weekly real-world check's reports (run 52287679279: eight Linux cloud images where
only a new kernel had been installed) and on the demo report with five Windows hosts:

| Report | Hosts | Findings | Things to do |
|---|---|---|---|
| Debian 12/13, Ubuntu 22.04/24.04, Rocky 8/9, Alma 8/9 | 8 | 723 | 5 |
| Windows demo | 5 | 57 | 18 |
| Together | 13 | 780 | 23 |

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

One row per action. Inside a row the hosts stand in **groups: those that are told the same thing**.
Each group has its own mark, so a row never says that five hosts are urgent when two are:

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
  place (two web applications, or Redis on two ports), each place is named and linked.
- All hosts are listed. A group of more than ten is folded, and unfolded on paper, but never one
  with an exploited or a Critical finding.
- Above the list: "23 actions cover 760 of the 780 open findings. 12 say only what was seen, and
  8 are questions."
- Below it: how many findings a triage decision set aside, which hosts have a coverage gap, and
  what the scan's profile turned off. **A short or empty list must not read as a safe network.**

### 2.2 What is one action

| Action | Findings | One per |
|---|---|---|
| Install the package updates | `ssh-package-update`, `kernel-reboot-pending` | report |
| Follow up packages without an update | `ssh-package-no-update`, `ssh-package-upstream-fix` | report |
| Install the Windows updates | `windows-update-missing`, `windows-dotnet-missing`, `smb-ms17-010`, `http-ms15-034`, `windows-kev`, `windows-kev-other` | report |
| Update or replace a program | `windows-program-*`, `windows-openssh-outdated`, `cve-version-match`, `software-eol`, and a `web-product` whose version nobody could read and that has exploited flaws ("find out the version") | program |
| Replace the operating system | `os-eol`, `windows-eol` | report, with each host's release beside it |
| Tighten the SSH server's algorithms | `ssh-weak-*`, `ssh-protocol-v1` | report |
| Check that these update themselves | browsers and others that do so, when no flaw in them is exploited on any host | report |
| Everything else | the finding's own advice | check; `smbv1-enabled` and `windows-smb1-on` are one, as are `rdp-no-nla` and `windows-nla-off` (`windows_settings.subject`) |

- **Which program:** the key in the table of installed programs when it knows the name (then
  PostgreSQL in Windows' list and on port 5432 are one), else the product that the finding names,
  else the host and port. Scans from before 2026-12-27 name no product.
- **Which version:** each group has its own. On the same version line it is the highest that any of
  its findings asks for, so nobody is sent to a version that is still vulnerable.
- **This week's fix and the project are two groups.** Java 17.0.9 is told "update to 17.0.21.1",
  and then "move on to 21 or later". A host with only the second does not get the first one's mark.
- **A host whose system gets no more updates** still has the old ones to install: EternalBlue was
  fixed in 2017. Its group says "install the updates that were published until support ended, and
  keep the host apart until it is replaced". The advice to turn off SMBv1 is kept.

### 2.3 A distribution's packages, seen over the network

Ubuntu's OpenSSH keeps the number 9.6p1 through every security update. The version matches then
say "update OpenSSH to 10.7", for good, and that is wrong advice. When the service itself says that
it is a distribution's package (`eol.packaged_by`), the matches are not a program of their own:

- without a login they are one group under "Install the package updates": "check that the
  distribution's updates are installed; the version number does not show it";
- with a login that compared the packages they ask for nothing more. They are counted among those
  that only say what was seen.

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
  place of its first group. Then the number of hosts decides.
- A group shows the highest rating among its findings, and "exploited" when one of them is in KEV.
- A group where every finding is `possible` is marked "check first". It keeps its place: an
  exploited flaw that is only possible still deserves an early look (`docs/priority.md`).
- "Check that these update themselves" comes last. Otherwise Chrome is near the top every month.

### 2.6 What goes in

- Open findings only.
- What `sussus watch` found after the scan goes in by the rule that the host assessment uses
  (`counted` in `report/since.py`), marked with the day and linked to "Found after the scan". The
  updates that came out after the login, and the browsers that have probably updated themselves,
  are only counted, with a link. Otherwise the list would say "update everything" the day after
  every Patch Tuesday.

### 2.7 What is new and what is done

When the report compares with an earlier scan (`--baseline`), an action that the earlier scan did
not have is marked "new", and one line says what is done: "Done since 1 December: Update PuTTY, Turn
off SMBv1". An action is done when all its findings are closed as fixed by `diff`'s rules. A host
that was down is not. Each action has a key that stays the same from scan to scan
(`program:edge`, `packages`).

### 2.8 Other outputs

- **JSON:** `actions`, with key, name, groups (advice, mark, hosts, places and finding ids), and the
  ids of findings made after the scan apart from the others.
- **CSV:** the findings' file gets a column `action` at the end. A second file, `…-actions.csv`, has
  one row per action, host and place, for a ticket system or a spreadsheet. It has the engagement,
  the client, the scan's id and date, the host's name and the action's key too, so that several
  customers' files can be put together and next month's rows recognised.
- **HTML:** each finding's article links to its action.
- Nothing changes in the database, in the finding ids or in `diff`, and nothing more is read from
  any host. A report of an old scan gets the list too.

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
  asks for, the order kept. The reports in section 1 before and after, printed in both languages.

### A fault in today's report, found on the way

The package summary tells Debian and Ubuntu hosts to run `apt-get update && apt-get upgrade`.
`apt-get upgrade` never installs a package that is not there already (apt-get(8)), and a new kernel
is one. A host then restarts into the same exploited kernel. With `--with-new-pkgs` it works. It is
corrected in the same pull request, and the weekly check gets a step that runs the printed command
on its Debian and Ubuntu machines and scans again.

## 4. Questions for the owner

1. **Does the list take the place of "Highest-priority findings" in the summary?** Recommended:
   yes. Those five rows are the first rows of the list, and five packages on one host become one.
2. **Should the list show what is new and what is done when the report is compared with an earlier
   scan (2.7)?** Recommended: yes. It is what the reader asks for the next month.
3. **A file of its own with one row per action and host, for a ticket system (2.8)?** Recommended:
   yes.
4. **Should one command accept a whole action, or an action on some hosts?** Today each finding is
   accepted on its own: "root without a password" for the same account on eight hosts takes eight
   commands. Recommended: later, as its own step, because it also changes what a decision holds for.

Not proposed: boxes to tick, who does what, and deadlines. That is a ticket system's work.

## 5. Not verified

- The numbers for a network with web applications and network services: the reports counted here
  come from SSH logins. The lab has such hosts, and its report will be counted while building.
- How a list with several hundred hosts prints.

## 6. What the readers changed

One reader went through the code and the reports, and one read the finished list as a small
company's IT person and as a provider with 40 customers. They made 24 points about the first draft, some of them the same.
The largest: one rating and one advice per row, though the hosts of a row differ in both; "Update
OpenSSH to 10.7" on every Ubuntu host for good; a host that only needs a restart was told to install
updates; a host with EternalBlue was told that there was no update to wait for; and the rows about
logins had no Norwegian text.
