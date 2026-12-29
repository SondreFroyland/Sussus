# Scheduled scans with a notice on change (design note)

Status: **approved by the owner on 2026-12-08, built the same day** (section 10): every question in section 9 as recommended
(`agreement` needs `recurring: true`; at most 90 days; runs only while the owner is logged
on; SSH with key files without a passphrase; notices local only).

The owner wants an engagement scanned again and again without sitting at the keyboard,
each run compared with the one before (`report/diff.py`), and a notice when something new
shows up. Section 2 of ARCHITECTURE.md decides most of the shape: every run still goes
through the scope guard, the time window, the operator's confirmation and the audit log,
and no target data leaves the machine (rule 6).

## 1. What exists and what is missing

| Exists | Where |
|---|---|
| Non-interactive confirmation: `--confirm-authorization <engagement id>`, audited as `flag` | `engagement/confirm.py` |
| The time window: checked at start and before every task; at the end the scan pauses ("paused: window") and keeps its state | `scan/runner.py` |
| One writer per engagement: the audit log is opened with an exclusive lock, so a second scan of the same engagement cannot start | `audit/log.py` |
| `sussus diff` with coverage rules (new, closed, unchanged, not re-tested), triage marks | `report/diff.py` |
| HTML/JSON/CSV reports from the store | `sussus report` |

Missing: a stored, confirmed schedule; something that starts runs when nobody is there;
the rules for a run without a human; the notice.

## 2. Shape

A **schedule** is a small file next to the engagement's data,
`engagements/<id>/schedules/<name>.yaml`:

```yaml
name: nightly
engagement_file: /home/owner/sussus/engagements/home.yaml
engagement_sha256: 2116...    # the file as confirmed
profile: basic                # profile id and the profile's own hash
profile_sha256: 9a0c...
ports: null                   # or an explicit list (keeps diff's "port closed" rule exact)
ssh_credentials: null         # question 4
every: "daily 02:30"          # or "mon,thu 02:30", "weekly sun 03:00"
hours: "01:00-06:00"          # a run may only be in progress inside these local hours
expires: 2027-03-08           # never after the engagement window's end
notify: { min_severity: medium, channels: [toast, file] }
confirmed_by: { os_user: owner, operator: Owner, at: "2026-12-08T20:14:03+01:00", login_list: 2 }
```

Commands:

- `sussus schedule add <engagement.yaml> --name nightly --profile basic --every "daily
  02:30" --hours 01:00-06:00 [--expires DATE]`: shows the plan as `--dry-run` does and
  asks the operator to **type the engagement id** and then `schedule` (the second word
  says "unattended, again and again", not just "this once"). Written to the audit log as
  `schedule_confirmed` with the hashes, the cadence and the expiry. An engagement with an SSH
  login also shows what each host will be asked, as a scan does, and `confirmed_by` in the file keeps
  which list that was (`login_list`).
- `sussus schedule list | show | remove <name>` (remove is audited too).
- `sussus schedule run <name>`: what the timer calls. It refuses, writes the refusal to
  the audit log and leaves a notice (section 5) when any check fails: the schedule
  expired; the engagement file's hash differs from the confirmed one (any edit, scope or
  not, needs a new `schedule add`); the profile changed, in its file or with a new version of
  Sussus; it logs in, and the login has begun to read more since the schedule was confirmed; the
  window is not open or the hours have not started; the last run is still in progress (the audit lock). Otherwise it
  runs the scan as `sussus scan` would, with the confirmation recorded as
  `schedule:<name>` plus `confirmed_by` and the time of the confirmation.

  **When a login reads more** (2026-12-29), every schedule that logs in must be confirmed again, one for
  Linux hosts too, because the engagement file does not say which hosts are Windows. Number 1 in `login_list` stands
  for the settings that level `config` reads on Windows hosts, number 2 for the list of installed programs
  that every level reads there, and number 3 for the versions that SQL Server and Office have written down
  ([`ssh-windows-programs.md`](ssh-windows-programs.md)). The refusal says what is new, and
  that `sussus schedule remove` and then `sussus schedule add` confirm it. A schedule without an SSH login goes on
  as before.
- `sussus schedule install <name>`: prints the Windows Task Scheduler command (section
  4) for the owner to run; with `--apply` it runs it. Sussus does not edit the system's
  scheduler on its own.

## 3. Rules for a run without a human

- **Authorisation.** The human act is `schedule add`, once, bound to the engagement
  file's hash. Each run proves only that nothing changed since. A schedule never outlives
  the engagement window, and never runs longer than a fixed cap (90 days; question 2)
  without a new confirmation. For `basis: agreement` the engagement must also say
  `recurring: true` (the written agreement allows repeated testing; question 1).
- **Time.** `hours` is a second, daily window inside the engagement window. A run that
  is still going when `hours` end stops as at the window's end: state saved, host marked
  incomplete. The next run starts a new scan; it does not resume. An incomplete host is
  "not re-tested" in the diff, never "closed".
- **After an update of Sussus** the same version can match flaws that the last run did not name, although nothing is new.
  The notice gives only their number ("40 finding(s) from a new way of comparing: the versions are the same as
  before"); the report of the run lists them. One in CISA KEV is told by name like any other, now or when it is
  added. What counts is rule V in `report/diff.py`: the version was read before too, and no source has changed what
  it says of the CVE since the data of that run was fetched, with a day to spare. An old CVE that got its versions
  or its score this week is therefore told as news. The first run after `sussus db sync` has read a source again in full counts
  as such an update. The same goes for a flaw that is added to a finding on an installed program for this reason.
- **Installed programs on Windows** ([`ssh-windows-programs.md`](ssh-windows-programs.md)). A program has one
  finding for all its flaws, and the finding gets a new id when one more of them is exploited, or when an update fixes one
  that was. What was told is therefore remembered by host, program and version line: one more flaw is told, and a new id
  alone is not. A program that was gone or repaired in between and comes back with the same flaw is news. The programs that
  update themselves, the browsers among them, are in the notice only when a flaw is exploited, whatever
  `min_severity` says. The first run that reads the list tells what it finds there as new.
- **SSH logins that fail or do not read everything** are a problem in the notice ("no complete SSH
  login on N host(s)"), with the host and the reason. These are the hosts that the report names under
  Coverage gaps, also one that did not answer or was not found. A Windows host whose list of installed
  programs was not read to its end is one of them, and one where the list names SQL Server or Office and the version was not found. What was told of its programs counts the night after, so a night
  without the list, without CISA's catalogue or without the CVE List brings no old news. Two kinds are in the report only,
  because nothing went wrong that night and it would be the same every night: a host whose system or
  distribution Sussus cannot judge (no package database it knows, or no source of advisories), and a
  host that was read whole when the database had nothing to compare its packages or updates with. What
  a login that failed or read less brings back
  or hides is not news. A Windows finding that the login of the run before had answered (a guess, or
  an end of support) is held back: the notice does not name it, and its id is stored with the run
  (`held_back`). When the login works again, each of the host's SSH findings is compared with the
  last run whose login could judge that kind of finding, by the rules a diff uses to call one closed.
  A finding that a run held back does not count as known, so support that ends on a night without a
  login is told by the next run that can log in, once. This holds for Linux hosts too. The same
  holds for a host that was away, and for `windows-openssh-outdated`, whose flaws a login tells. Its
  other findings are new when it comes back, as for every check without a login. Nothing is held
  back for a host where no login was due, such as an address that its name no longer leads to
  (wherever it leads now): what the network says of it is news, told once. What is held back is in the notice in no form,
  also not as a known finding that is more urgent, and whatever `--min-severity` says. When a login can judge the
  finding again, what [`sussus watch`](new-cves.md) has told of it in the meantime is not told again, unless it is
  worse now, or at a name of the host where neither the last run nor `watch` had it. A run that died before its notice told nobody anything, so its findings do not count as told.
  A run without a database cannot know what is exploited: the next run with one tells it. For a server that the
  last login showed to be a build from GitHub, new flaws that the network names are held back as well.
  One thing the schedule does not know: a flaw that enters CISA's catalogue on a night without a login is
  told as a guess from the network, although the build of the last login can have the fix. `sussus watch`
  asks that login, and the next run that logs in answers the guess.
- **What a schedule cannot do** (refused at `schedule add`):
  - web level `full` or `intrusive` on a target marked `production` (that needs
    `--confirm-production`, a human decision per run);
  - `password: prompt` and passphrase-protected keys (nobody is there to type them);
  - plugins from `--plugin-dir` with `--trust-plugin-code`;
  - `--accept-scope-change`.
- **Overlap.** A run that finds the engagement's audit log locked does not start and
  leaves a notice. Two schedules of one engagement therefore never run at once.
- **Audit.** Every start, refusal and end is in the engagement's audit log as for a
  manual scan, plus the schedule name. The audit head (count and last hash) is written to
  the run's notice, so the owner can store it elsewhere as today.

## 4. Where it runs (Windows 11 + WSL2)

The owner's scans run in WSL (Debian) on the Windows laptop. WSL stops the distro when it
is idle, and a timer inside the distro (systemd, cron) does not run while it is stopped.
So the trigger is **Windows Task Scheduler**, which starts WSL for the run:

```
schtasks /Create /TN "Sussus\nightly" /SC DAILY /ST 02:30 ^
  /TR "wsl.exe -d Debian -- bash -lc 'cd ~/sussus && uv run --locked sussus schedule run nightly'"
```

- The task runs as the owner's user, "only when the user is logged on" by default.
  "Whether the user is logged on or not" needs the stored password or S4U, and whether
  WSL starts in that session was **not verified** (question 3).
- "Wake the computer to run this task" and "Run task as soon as possible after a
  scheduled start is missed" are set by `--apply` (via an XML task definition, since
  `schtasks` flags do not cover both). A laptop asleep on battery may still skip a run:
  the next notice says when the run it was compared with started. A skipped run alone makes no
  notice.
- Nmap: the owner's WSL scans run as root with `-sT` (decision log "First real-network
  scan"). The task runs as the user; `schedule run` uses Nmap unprivileged
  (`--unprivileged`, connect scan) unless the schedule was added as root. The diff then
  compares like with like, because every run of one schedule uses the same engine.
- Database: a scan matches against the local database as it is. A separate scheduled
  `sussus db sync` (the only command that talks to the internet) can run before it;
  a notice says when the database is older than 7 days.

Linux hosts other than WSL get a systemd timer unit from `schedule install --systemd`
(printed, not installed).

## 5. The notice

After each run `schedule run` diffs the new scan against the **previous run of the same
schedule** (same profile and ports, so coverage noise stays out), writes the HTML report,
and decides whether to notify. The previous run is the last one that got as far as its notice:
what a run found that died before that (the machine restarted, the disk was full) is still new
to the next one, whose notice says how many runs did not finish. When no run before it got that
far, there is nothing to compare with: nothing is told as new, and the notice says so. What
another schedule or a scan by hand found in between does not count as told: that notice may have
had a higher `min_severity`, or there was none. What `sussus watch` told does count, and so does what
any scan showed before the operator accepted the finding.

- **notify** on: a new finding at or above `min_severity` (triaged findings excepted);
  a finding that came back after being closed; a new host or a new open port; a run that
  failed, was refused, or left hosts incomplete (the port scan, the checks or the tests of a web
  application did not finish); a schedule that expires within 7 days;
  a database older than 7 days.
- **no notice** when nothing changed: the run is in the scan list and the audit log only.

Where the notice goes (rule 6: target data stays local):

| Channel | Content | Leaves the machine? |
|---|---|---|
| `engagements/<id>/notices.jsonl` + a banner in `sussus ui` + `sussus notices` | full: counts, titles, hosts, link to the report file | no |
| Windows toast (`powershell.exe` with the built-in `Windows.UI.Notifications` API, started from WSL by `sussus.net`) | "Sussus: nightly – 2 new (1 High). Open the report." No addresses | no (local); shows only when the owner is logged on |
| E-mail through an SMTP server the owner names | counts and the schedule name only, never hosts, titles or CVEs | yes: question 5 |

The toast and the file need no exception to rule 6. E-mail does: today only `db sync`
talks to anything outside scope. Spawning `powershell.exe` is a new process from
`sussus.net`, with a fixed command line and the text passed as an argument, not
through a shell.

## 6. Code

| Where | Change |
|---|---|
| `schedule/` (new) | model, file, cadence parser, `next_run`, the checks of section 3 |
| `service/scan.py` | run with a schedule's confirmation; the hours deadline next to the window |
| `engagement/models.py` | `info.recurring: bool = False` (question 1) |
| `report/diff.py` | `diff_since(schedule)`: previous scan of the same schedule; new hosts and ports (not in today's diff) |
| `notify/` (new) | decide, write `notices.jsonl`; `net/notify.py` for the toast (and SMTP if approved) |
| `cli/main.py` | `schedule add/list/show/remove/run/install`, `notices` |
| `ui/` | schedule list on the engagement page (read only), notice banner |
| `audit/` | record kinds `schedule_confirmed`, `schedule_removed`, `schedule_refused` |

Tests: cadence and `next_run` across DST changes (Europe/Oslo); every refusal of section
3; the hash check (an edit in a comment refuses too); a run that hits the end of `hours`;
the notice decision table; the toast command line built without a shell. Lab: a schedule
against the diff demo target .15 (`lab/report/diff-demo-state.sh`) run twice by hand, with
the state flipped in between, expecting exactly one notice.

## 7. What a run costs the targets

Nothing new: the same profile, limits and rate as a manual scan. A schedule cannot run
more often than once an hour (fixed floor), and two schedules of one engagement never
overlap (section 3).

## 8. Not verified

- WSL started by Task Scheduler without a logged-on user (S4U / stored password).
- A toast raised from WSL through `powershell.exe` while a run is started by Task
  Scheduler.
- Wake timers on the owner's laptop.

## 9. Questions for the owner (answered 2026-12-08: each as recommended)

1. **Client engagements.** Schedules for `basis: own_system` only, or also for
   `agreement` when the engagement says `recurring: true`? Recommended: both, with
   `recurring: true` required for `agreement`.
2. **How long a confirmation holds.** Until the engagement window ends, or at most 90
   days (whichever comes first) before `schedule add` must be confirmed again?
   Recommended: 90 days.
3. **When it runs.** Only while you are logged on to Windows (simplest; not yet tried
   with WSL either), or also when logged off
   (stored password or S4U, to be tested on your laptop)? Recommended: logged on only,
   in the first version.
4. **SSH in schedules.** Allow authenticated SSH in a schedule with key files without a
   passphrase (chmod 600), or leave SSH out of schedules for now? Recommended: allow it,
   since the credentials file is already a local file the operator controls.
5. **Notice channel.** Local only (Windows toast, notices file, web UI), or also e-mail
   with counts only through your own SMTP server (an amendment to rule 6)? Recommended:
   local only.

## 10. Built (2026-12-08)

As above, with these differences:

- **`schedule install`** prints the `schtasks.exe /Create /F` command (daily or weekly, the
  start time, the action `wsl.exe -d <distro> -- <sussus> schedule run <file>`) and, with
  `--apply`, runs it (`sussus.net.desktop.register_task`). It does not write an XML task
  definition: "Wake the computer to run this task" and "Run task as soon as possible after
  a scheduled start is missed" are ticked by hand in Task Scheduler; the command says so.
  `/F` replaces a task of the same name without asking, and probably clears the two ticks.
  Outside WSL it prints the `schedule run` command for a systemd timer or cron.
- **One more refusal**: a web target with `session: cookie` (a session cookie expires).
- **Profiles directory** is stored in the schedule (absolute), as the other paths: Task
  Scheduler starts runs in its own working directory.
- **The hours** end a run through `ScanSession.request_stop()` (a timer), so a run that
  overruns ends as `interrupted`: kept, resumable by hand, its unfinished hosts "not
  re-tested" in the next diff. A run within an hour of the last one is refused.
- **Notices** are kept only when there is something to say (new finding at or above
  `--min-severity`, Unrated counting as Medium; a new host or open port; a refusal; a
  failed or interrupted scan; incomplete hosts; expiry within 7 days; a stale database).
  The first run of a schedule has no previous run and reports nothing as new. Triaged
  findings never notify. Since 2026-12-27 a known finding whose CVE has entered CISA KEV,
  or a package that gets a second, exploited CVE, is told as well, whatever
  `--min-severity` says, and what `sussus watch` has told is not told again
  ([`new-cves.md`](new-cves.md), section 5). The report of each run (HTML, with the diff, and since
  2026-12-29 the list of actions as CSV) goes to `<data dir>/<engagement>/reports/`.
- **Where shown**: `sussus notices`, the engagement page of `sussus ui` (the last five,
  and the schedules, read only), and a Windows toast (`powershell.exe -EncodedCommand`
  with a fixed script; title and counts passed through `WSLENV`).

Code: `schedule/model.py` (file, cadence, hours, expiry, the run checks),
`schedule/notice.py`, `service/schedule.py` (add, remove, run), `net/desktop.py` (toast,
`schtasks.exe`; composition roots only), `cli/main.py` (`schedule add|list|show|remove|
run|install`, `notices`), `engagement.info.recurring`, the engagement page.

Tests: `tests/unit/test_schedule.py`: the model; both typed answers and their refusals;
`recurring`; credentials other than key files; two real runs against 127.0.0.1 with the
connect engine (the second, after a port opened, notices exactly that port, the desktop
text names counts only, both `scan_authorized` records say `schedule:nightly`); a changed
engagement file and a run within the hour refused and audited; expiry; removal audited;
the engagement page (escaped).

Not verified: anything on Windows: the toast, `schtasks.exe` from WSL (quoting of `/TR`
through WSL interop, its 261-character limit; Sussus warns above 260 characters), WSL started by Task Scheduler, wake timers.
The lab run of section 6 was not done.
