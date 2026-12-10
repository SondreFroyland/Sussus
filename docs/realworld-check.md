# Real-world check

The lab and the unit tests run Sussus against fixtures and frozen database slices. They
cannot show what changes in the distributions' own advisory data do to Sussus. The first
real-world check on 2026-12-09 is an example (decision log "Real-world check on GitHub
runners"): Rocky's records name source RPMs and carry one-digit epochs, so a Rocky host
got 71 of the 87 updates dnf listed. Nothing in the fixtures showed it.

This check therefore runs every week and by hand: workflow `realworld.yml`, Actions ->
"Real-world check" -> "Run workflow".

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
6. **Positive control.** The job installs a newer kernel without a reboot (the kernel metapackages, or `dnf upgrade kernel-core`), scans again and requires a `kernel-reboot-pending` finding.

The reports, the package manager's output and the console log are kept as artifacts for 30 days.

## When it fails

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

- **Run time.** Each job takes about 6 to 10 minutes, the eight jobs in parallel. A weekly run is about an hour of Actions minutes.
- **Not covered:**
  - RHEL itself, which needs a subscription.
  - Alpine, which has no security-only list in apk.
  - Module streams: no image enables one.
  - The owner's WSL runner: the jobs need KVM on GitHub's runners.
- **Scheduled runs use `main`.** GitHub runs a scheduled workflow from the default branch only, so a change to the check takes effect once it is merged.
