# Real-world check

The lab and the unit tests run Sussus against fixtures and frozen database slices. They
cannot show what changes in the distributions' own advisory data do to Sussus. The first
real-world check on 2026-12-09 is an example (decision log "Real-world check on GitHub
runners"): Rocky's records name source RPMs and carry one-digit epochs, so a Rocky host
got 71 of the 87 updates dnf listed. Nothing in the fixtures showed it.

This check therefore runs every week and by hand: workflow `realworld.yml`, Actions ->
"Real-world check" -> "Run workflow". It has four parts: the distribution images, which most
of this page is about, GitHub's Windows machines, the web programs, and the names in NVD, at the
end. By hand, the field `part` runs one of them alone.

## What it does

Each matrix job boots one distribution cloud image under QEMU/KVM on a GitHub runner. The images are pinned by URL and checksum, and they are old point releases on purpose, so that they lack many updates.

| Job | Image |
|---|---|
| `debian12` | Debian 12, 2024-07-01 |
| `debian13` | Debian 13, 2025-08-06 |
| `ubuntu2204` | Ubuntu 22.04, 2024-03-19 |
| `ubuntu2404` | Ubuntu 24.04, 2024-07-02 |
| `rocky8` | Rocky 8.9 |
| `rocky9` | Rocky 9.4 |
| `alma8` | AlmaLinux 8.9 |
| `alma9` | AlmaLinux 9.4 |

Each job then does the following:

1. **Sync.** `db sync` fetches the job's distribution source plus `kev`, `epss` and `eol`, from the real feeds.
2. **Boot and set up.** `lab/realworld/vm.sh` boots the image with cloud-init. Cloud-init sets up the scan account as `docs/ssh-scan-account.md` describes: a `restrict,from="10.0.2.2"` key, the sudo rule from `docs/ssh-sudo.md` and a pinned ed25519 host key. It also adds an admin account `ops`, used only to ask the package manager, and masks the timers that would update packages while the check runs.
3. **Scan.** Sussus scans the VM through a forwarded port (`127.0.0.1:2222`) at level `config` with `sudo: true`. The engagement comes from `lab/realworld/engagement.py`.
4. **Ask the package manager.** The `ops` account asks the VM's package manager what it would update for security:
   - `apt list --upgradable`, where a suite ending in `-security` counts;
   - `dnf updateinfo list --security`.
5. **Compare.** `lab/realworld/compare.py` compares the two answers per source package (see below) and writes a summary to the job page.
6. **Positive control.** The job installs a newer kernel without a reboot, scans again and requires a `kernel-reboot-pending` finding. On Rocky and AlmaLinux it runs `dnf upgrade kernel-core`. On Debian and Ubuntu it runs the report's own command for the host's updates, exactly as the report writes it (`lab/realworld/update_check.py command`): one line, as root, with apt's questions answered beforehand. The list of actions must then ask for the restart alone, unless a finding about another package is left (`update_check.py restart`).
7. **The restart (Debian and Ubuntu).** The job restarts the VM, waits for a new boot, and scans a third time. It fails when `kernel-reboot-pending` is still there, or when a package finding is left that apt can still update (`update_check.py after`): then the report's command does not do what the report says. A finding that apt has nothing for is the advisory data's, and is only printed.

The reports, the package manager's output and the console log are kept as artifacts for 30 days.

## Windows

Two more jobs, `windows-2022` and `windows-2025`, run on GitHub's own Windows machines
(`docs/ssh-windows.md`, section 8). There the machine itself is scanned, and Microsoft's update agent
is the answer to compare with.

1. **Sync.** `db sync` fetches `msrc`, `kev`, `epss`, `eol` and `nvd` from the real feeds. Only step 6 needs
   NVD. The CVE List is not fetched: the versions can be compared without it.
2. **Ask the update agent.** `lab/realworld/windows_agent.ps1` asks Windows Update what is missing.
   It installs nothing. This comes before the account on purpose. Windows Server 2022 adds the OpenSSH
   server at its first version, and Windows Update then offers the month's update once more.
3. **The account.** `lab/realworld/windows_account.py` runs steps 0 to 9 of
   `docs/ssh-scan-account-windows.md`: the PowerShell blocks are cut out of the guide, in its order,
   and only the three values of step 0 are filled in. An error, a failed program or one of the guide's
   own warnings fails the job. Then `windows_account_check.ps1` reads what the guide says to look at:
   the firewall rule, the groups, the four rights, the key file and the service. So the job also shows
   when the guide stops working. Two things differ from the guide. GitHub's Windows Server 2025 runs
   the SSH server already, so it is stopped first. And step 3's update is not installed, because the
   machine cannot restart in the middle of a job: on Windows Server 2022 Sussus then reports
   `windows-openssh-outdated`, which is right and is not compared.
4. **Scan.** Sussus logs in to `127.0.0.1` with that account.
5. **Compare the updates.** `lab/realworld/windows_compare.py` asks one question for Windows itself and
   one for .NET Framework: is a security update missing? The KB numbers are shown, not compared. The
   agent can name an earlier update that must come first, and names .NET Framework's by another number.
6. **Compare the installed programs** (`docs/ssh-windows-programs.md`).
   `lab/realworld/windows_programs.ps1` reads them as an administrator, without Sussus and without
   `reg.exe`: how many entries with a name each of Windows' two lists has, and the version that fourteen
   programs give themselves (7-Zip, Chrome, Firefox, Git, MongoDB, MySQL, Node.js, PostgreSQL and Python, and of
   Microsoft's own Edge, WebView2, .NET, Visual Studio and PowerShell).
   `windows_programs.py` compares. Sussus must have read both lists to the end, counted as many names,
   judged the programs, and read a version that the program's own file gives. A program that is there and
   that Sussus has no version of fails the job as well: then its name in the list has a new form. So does a
   run where fewer than eleven of the fourteen could be compared. What Sussus reports about the programs is
   shown, and only Python must be among them (below). SQL Server's engine and Office are not on GitHub's machines,
   so what the two commands for them answer on a host that has them is not controlled here.
7. **Compare the settings** (level `config`, `docs/ssh-windows-config.md`).
   `lab/realworld/windows_settings.ps1` asks Windows' own tools, as an administrator, about SMBv1,
   Remote Desktop and LSA protection. Sussus must have the findings that this answer gives and no other,
   and must have read all ten settings. Then the script makes them weak: it stops asking for the login
   before a Remote Desktop session, switches LSA protection off, and adds the SMBv1 server where Windows
   has its files. GitHub's machines do not, so the summary says that SMBv1 was not controlled. A second
   scan must find what is weak now, and the job fails unless the first two are. Which settings are weak is
   written out in the script that compares, without Sussus's own rule.
8. **Positive control for the updates.** GitHub updates its machines every week, so most weeks nothing is missing there.
   Two older Windows Server Core images per job, pinned by digest, are therefore read in containers:
   Sussus's registry commands of level `inventory` on one side, the update agent with Microsoft's offline catalogue
   (`wsusscn2.cab`, its signature checked) on the other. Both must say that both updates are missing.
   There is no login in this part: the answers go straight to Sussus's reader and rule.

| Class | Meaning | Fails the job |
|---|---|---|
| `both`, `neither` | Sussus and the agent agree. | no |
| `matcher` | Only the agent has an update, and the database has a later fix for that Windows release. | yes |
| `only-sussus` | Sussus reports an update that the agent does not offer. | yes |
| `data` | Only the agent has an update, and the database has nothing later: Microsoft's data lags its updates, or the update fixes no flaw. | no |
| `restart` | Sussus reports an update and says that it waits for a restart. | no |

A job also fails when a setting was not read or the two disagree on one, when the login or the inventory
fails, when Windows or .NET Framework was not
judged, when Sussus read another build than the machine has, and when the agent gave no answer.
The agent is asked up to three times. Previews and optional updates are not compared.

Step 6 ran for the first time on 2026-12-29, green on both machines: all nine programs that
`windows_programs.ps1` asked then were there, in the versions that Sussus had read. The positive control is what GitHub installs itself:
Python 3.11.9 and 3.12.10 have known flaws, and their lines get no more installers for Windows. Sussus must call
Python outdated.

Before the first run, the comparison of the updates was tried on what the agent and the four images said on
2026-12-26: all four gave `both` for Windows and for .NET Framework.

**First run** (2026-12-29, run 52433512883), both jobs green, before step 6 was added:

| Read | Build | Windows | .NET Framework |
|---|---|---|---|
| Windows Server 2022, the machine | 20348.6019 | `neither` | `neither` |
| Image from June 2026 | 20348.5256 | `both` | `both` |
| Image from February 2025 | 20348.3207 | `both` | `both` |
| Windows Server 2025, the machine | 26100.34034 | `neither` | `neither` |
| Image from June 2026 | 26100.32995 | `both` | `both` |
| Image from December 2025 | 26100.7462 | `both` | `both` |

- The guide's steps 0 to 9 ran without an error on both, and every value it says to look at was there.
- The scan reported `windows-openssh-outdated` on Windows Server 2022, as step 3 above explains, and
  not on Windows Server 2025.
- Both machines had every security update, so a missing update on a machine that Sussus logs in to
  has still not been seen. The images are read without a login.
- The classes `matcher`, `only-sussus`, `data` and `restart` did not occur. Unit tests cover them.

## When a Linux job fails

A source package the package manager would update for security, and that Sussus did not report, is classified without using Sussus's matcher. The classes are as follows:

| Class | Meaning | Fails the job |
|---|---|---|
| `matcher` | The database has a fix newer than the installed build, either for the binary's own name or for its source package's name. Epochs are ignored here. | yes |
| `kernel-set-aside` | A kernel source that the S2 kernel rule sets aside because another kernel runs. | no |
| `data` | No row in the database is newer than the installed build. The distribution's data lags its archive, or lacks the advisory. | no |

Two other things are only shown:

- Source packages that only Sussus reports are a warning. Examples are a mirror whose updateinfo lags the errata, or a Debian fix in a point release rather than in `-security`.
- `data` entries are listed so that a growing gap is visible.

The job also fails in these cases:

- the login does not give status `ok`;
- the inventory is incomplete;
- no advisory data matched the release;
- the positive control finds no reboot finding.

The comparison was checked against the reports of the first real-world check:

- The Rocky 9.4 report from before the fix gives 13 `matcher` entries and fails. These are exactly the source packages the fix added.
- The Rocky 9.4 report from after the fix gives 0 `matcher` entries and 3 `data` entries.
- The Alma 9.4 report gives 0 `matcher` entries and one Sussus-only warning (`zstd`).
- The Ubuntu 24.04 runner gives 0 `matcher` entries, `linux` set aside and 5 `data` entries.

## First run (2026-12-09)

| Job | Security updates (package manager) | Sussus | Both | `data` | Only Sussus |
|---|---|---|---|---|---|
| rocky8 | 92 | 86 | 86 | 6 | 0 |
| rocky9 | 87 | 84 | 84 | 3 | 0 |
| alma8 | 91 | 91 | 91 | 0 | 0 |
| alma9 | 83 | 84 | 83 | 0 | 1 (`zstd`) |
| ubuntu2204 | 106 | 109 | 100 | 5 | 9 |
| ubuntu2404 | 109 | 109 | 101 | 7 | 8 |
| debian12 | 33 | 55 | 32 | 0 | 23 |
| debian13 | 23 | 47 | 22 | 0 | 25 |

All eight jobs had 0 `matcher` entries. The `kernel-reboot-pending` control passed on every job. On Debian it needed a fix to the check first: Debian's kernel metapackage is `linux-image-cloud-amd64`, which the first filter dropped.

The `data` entries:

- Ubuntu's `-security` pocket also carries rebuilds that no USN names, such as `tzdata`, `distro-info-data`, `pollinate`, `gcc-14` and `python3-defaults`.
- Rocky 8 has 6 source packages with no newer fix in the export.

The "only Sussus" entries are listed by the package manager too, under another suite. `apt list` shows only the newest candidate's suites:

- On Debian, the fixes are from point releases, which `apt list` shows under the main suite, not `-security`.
- On Ubuntu, a security fix that a newer build in `-updates` superseded is shown under `-updates` alone. Examples are `snapd` 2.78 in `-updates` over the 2.76 fix, and `systemd` and `cloud-init`.

`compare.py` therefore counts a source package that only Sussus reports as confirmed when apt offers any of its binaries at or above the fixed version Sussus names. Checked against the first run's reports, every Sussus-only source package on Debian 12 and Ubuntu 24.04 is confirmed this way. Only Alma's `zstd` stays a warning: dnf lists advisories, not versions.

## Known data gaps (2026-12-09)

- Rocky:
  - RLSA-2023:2459 (kpartx) and RLSA-2023:6705 (procps-ng) are missing from the OSV export.
  - `libldb` is built from `samba` since 9.8, and Rocky's row names `samba`.
- Rocky 8: gmp and pixman (RLSA-2024:3214, RLSA-2024:0131) are missing from the OSV export.
  Since 2026-12-10, Sussus reports them from Red Hat's advisories as Possible
  `ssh-package-upstream-fix` findings (`docs/ssh-rhel-fallback.md`), and the summary
  marks them `[Red Hat fallback finding]`.
- Ubuntu: Canonical's tracker lists some CVEs without a fix for 24.04 (tar, popt, cups and libheif on 2026-12-09) while `-security` already has the fixed build.

## Cost and limits

- **Run time.** Each Linux job takes about 6 to 10 minutes, the eight jobs in parallel: about an hour of Actions minutes a week. The Windows jobs took 28 minutes (Server 2022) and 16 (Server 2025) in the first run. Almost all of it is the images: 3 to 4 minutes to fetch one, and 2 (Server 2025) to 9 (Server 2022) for the agent to go through the offline catalogue. Since then they also fetch NVD, which has not been timed there.
- **Not covered:**
  - RHEL itself, which needs a subscription.
  - Alpine, which has no security-only list in apk.
  - Module streams: no image enables one.
  - The owner's WSL runner: the jobs need KVM on GitHub's runners, or Windows.
  - Windows 10 and 11: GitHub has Windows 11 on ARM64 only, and Microsoft's data names the
    processor for those, so a second set of images would be needed.
  - Hotpatched Windows hosts, domain members, and Windows Server 2016 and 2019.
- **Programs.** Five more jobs of 5 to 15 minutes, estimated from the times below.
- **Scheduled runs use `main`.** GitHub runs a scheduled workflow from the default branch only, so a change to the check takes effect once it is merged.

## Programs

`web-product` reads the version of a program from its start page or from a fixed path
(`docs/web-products.md`, section 4). Programs move their versions, and the recordings in the
repository cannot show it. So five jobs (`programs`) start 57 images, the newest of each of
56 programs and an old InfluxDB, scan them, and compare the version Sussus names with the one the program
gives inside its container (`lab/realworld/programs.py`). The containers are on a Docker network
without a route out, except Pi-hole, which does not start without DNS, and Heimdall, whose page fetches a list of
programs and answers 500 without it.

The same scan runs the checks of recognised programs (`docs/web-weaknesses.md`). 36 of the
images are weak as they are started here: a Sonarr nobody has given a login, a Jellyfin nobody
has set up. The script lists the finding each must give (`weak`); no other may appear. That
shows when a new version changes its weak answer. A program that is closed as it is started must
be read as closed. "Cannot tell" from any check of any program fails the job, since an answer
has then changed. The closed
answers of the programs that are weak here are held by the recordings only.

By hand, on a machine with Docker:

```bash
uv run python lab/realworld/programs.py work grafana gitea
```

The images are removed again afterwards; `--keep-images` keeps them.

**It fails** when a program did not start, was not recognised, got a wrong version, or got none,
when the checks found another weakness than the listed one or could not tell, and when the program did not give its
own version. A known limit is marked in the script: with `limit`
no version is accepted, a wrong version never. Rows for programs that need a licence, a database, the Docker socket or a
device are listed in `tests/unit/test_realworld_programs.py`, which also holds the workflow to
starting every program once.

### First run (2026-12-26)

Run in a cloud session with the same script, not yet as a workflow.

| Result | Programs |
|---|---|
| Right version (30) | Grafana 13.4.1, Gitea 28.5.0, Metabase 0.66.3.4, Nexus 3.99.2, phpMyAdmin 5.2.3, Adminer 6.3.2, Roundcube 1.7.7, File Browser 2.63.23, Syncthing 2.2.0, Portainer 2.45.6, Jellyfin 12.4.0, Nextcloud 35.0.4, ownCloud 10.16.8, Vaultwarden 1.38.0, SonarQube 26.12.0, Traefik 3.8.3, Sonarr 4.0.20, Plex 1.43.6, Jupyter Server 2.21.3, InfluxDB 2.10.3, Node-RED 5.0.12, TeamCity 2026.3.1, Ollama 0.40.26, Tomcat 11.0.30, Jenkins 2.596, Mailpit 1.35.1, FreshRSS 1.31.1, pgAdmin 9.20, PrivateBin 2.1.1, SABnzbd 5.2.0 |
| Named, no version (2, known limit) | n8n 3.7.6, Pi-hole 6 |
| Not recognised (1, known limit) | Vault 2.2.3 |

Since 2026-12-27 RabbitMQ and Alertmanager are compared as well, and n8n must give its version. An SABnzbd that is not
set up is named without one, a known limit: the version stands on its set-up page, which Sussus no longer opens.

Three of the thirty were wrong at first, and the rows were corrected: Traefik and TeamCity had
changed their start pages, and Sonarr 4 had moved its version to `/initialize.json`. PrivateBin was
scanned by hand: its image needs IPv6, which that machine does not have. The same holds for
Heimdall's image, which joined on 2026-12-27 and has not been run by this script yet.

On 2026-12-28 the programs of P3b and P3c joined, Vault 2.2.3 is recognised, and 27 programs were run again in a cloud
session: all as listed, among them HedgeDoc 1.12.3, WordPress 7.2, Drupal 12.0.1, Joomla 6.2.2, GLPI 12.0.3, Forgejo
17.0.5, Netdata 2.13.0, Redis Insight 3.12.0 and InfluxDB 1.11.8.

The first green run with all 57 images on GitHub's runners (2026-12-28, run 52325230004): 40 right versions, 17 named
without one (known limits), none wrong, and every weakness as listed. The eight virtual machines and the job `names`
passed too.

A program took 6 to 60 seconds as a rule. TeamCity, Nexus, Metabase and SonarQube took up to 2.5 minutes, and
so did Ollama's download.

## Names in NVD

Sussus finds a program's CVEs by the vendor and product NVD files them under. In 2025 and 2026 NVD gave nginx, MySQL
and Keycloak new names. Sussus went on looking under the old ones and found nothing new, and no test could show it.

The job `names` syncs NVD and runs `lab/realworld/names.py`. For each program Sussus has a name for it compares the
newest CVE under that program's names with the newest under names like them: the same words, or the same vendor and more
words. It fails when such a name has at least two CVEs in the last year and has gone on for 120 days longer than
Sussus's own. The table names it. Then either add the name in `src/sussus/discovery/cpe.py`, after checking that its CVEs
are for the same program with the same versions, or list it under `OTHER_PROGRAMS` in the script.

Run on a real database (data of 2026-12-26): 96 programs, none has moved; with the names from before the correction it
finds all three. A move to a
name with other words shows only when NVD has taken every older CVE along: then none is left under Sussus's names,
and that fails the job as well.

### Versions that match

The same job then syncs the CVE List and endoflife.date and runs `lab/realworld/matches.py` (since 2026-12-29). Every
vendor writes its ranges in its own way, and a new way fails without a word: until that day Sussus matched none of
PostgreSQL's own records, and gave the newest MySQL 46 flaws that it has the fix for. The script looks twice.

- **The newest release of every maintained line**, about 190 of them. A match on such a release that rests on a range with
  one end only ("before 9.0") is doubtful, because whoever writes so means the last line. The newest line of a program must
  have none, an older one at most ten.
- **The CVEs of the last year that match none of the versions their own records name.** A program where that is more
  than half of at least five has records that Sussus cannot read.

First run 2026-12-29: 455,219 records from NVD and 462,193 from the CVE List, 188 releases, nothing that was not
known, and 5 minutes for the whole job. A first try had failed because one of NVD's files was away for a while. The
script then looked at the other two sources alone and found nothing, so it now demands all three.

The CVE List comes from GitHub, which limits anonymous requests per address, and its runners share theirs. When
GitHub refuses for that reason, and for no other, `lab/realworld/db_sync.py` tries again after ten minutes, three times
in all. The job's time limit leaves room for that.

What was looked at and is known stands in the script with its reason: WordPress and Dovecot 2.3 (doubtful), Exchange and
Keycloak (unread). Anything else fails the job.
