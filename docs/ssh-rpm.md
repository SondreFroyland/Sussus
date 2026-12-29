# Authenticated SSH: the RHEL family (Red Hat, Rocky, AlmaLinux) (design note)

Status: **approved by the owner on 2026-12-07**: questions 1 and 4 as recommended; on
question 2 the owner chose matching module packages by stream (section 3), on question 3
matching every kernel package (section 4).

Builds on `docs/ssh-auth-scanning.md`. Question 2 there was answered "Debian, Ubuntu and
Alpine in S2, the RHEL family right after", and S2 built the rpm comparator, the `rpm`
command and its parser. What is missing is advisory data and the matching rules for it.
Today an rpm host gets its inventory, the config checks and `os-eol`, and the report says
"no distribution advisories for this operating system". Every data fact below was read
from the exports and from stock containers on 2026-12-07
(`docs/data-sources.md`, "Checked for the RHEL family").

## 1. What is added

- Three sources in `vulndb/sources/distro.py`, from OSV's per-ecosystem exports and synced
  like `debian`:
  - `redhat`: `Red Hat/all.zip`, 31 MB;
  - `rocky`: `Rocky Linux/all.zip`, 6.5 MB;
  - `almalinux`: `AlmaLinux/all.zip`, 7.9 MB.
- Release keys:
  - `rocky:8|9|10`, `almalinux:8|9|10`;
  - `rhel:8|9|10`, from `ID`=`rhel` and the major part of `VERSION_ID`;
  - each distribution is matched only against its own data. Rocky and Alma rebuild
    packages (`.alma.1`, `.rocky.0.1` in the release), so Red Hat's versions are not
    theirs.
- `ssh-package-update`, `kernel-reboot-pending` and the report and diff rules from S2,
  working on rpm hosts.
- One new read-only command, `rpm-modules` (section 3). No schema change: the rows fit
  `distro_fix` as it is.

Not covered, and the report says so as it does today: Fedora, CentOS 7 and CentOS Stream,
Oracle Linux and Amazon Linux. OSV has no export for them, and their builds differ from
Red Hat's. They still get `os-eol`. Since 2026-12-26 their packages are a coverage gap
(`ssh_not_matched`), so such a host is at least "somewhat vulnerable".

## 2. What the data looks like, and what follows

| Fact | Rule |
|---|---|
| Red Hat's and AlmaLinux's records name **binary** RPMs (`openssl-libs`, `kernel-core`); most of Rocky's name only the **source** RPM (`bzip2`, `icu`, `kernel`; found 2026-12-09 on a booted Rocky 9.4, see section 10) | Each installed binary is matched by its own name and by its source RPM's name (a binary shares its source's epoch, version and release). Findings stay one per **source RPM** (`openssl`), as for Debian, so the S2 finding id, title and diff rules hold. |
| Rocky's export keeps only the last digit of an epoch (`bind` 2 for 32, `dhcp` 2 for 12, `qemu-kvm` 7 for 17, `libpcap` 4 for 14; Alma and Red Hat give the full epoch) | On a `rocky:` host a one-digit fixed epoch that is the last digit of a longer installed epoch is read as that epoch (an epoch never goes down). |
| Ids have a colon (`RHSA-2026:103486`) | The adapter's id pattern allows it; the advisory link is built from the id (`access.redhat.com/errata/`, `errata.rockylinux.org/`, `errata.almalinux.org/<major>/<id with '-'>.html`). |
| CVEs are in `upstream`; 26 Rocky records have them in `related` only | CVE ids are read from `upstream` and `related`. |
| Alma `ALBA`/`ALEA` are bug-fix and enhancement errata, almost never with a CVE | Records with no CVE are kept only for security advisories (`RHSA`, `RLSA`, `ALSA`), as a DSA without a CVE is today. `RHBA`/`RHEA`/`ALBA`/`ALEA` with a CVE are kept. |
| Rocky's 28 `RXSA` records are its cloud SIG's kernels, under the name `kernel` | Skipped: their versions are not the BaseOS kernel's. |
| Red Hat has one ecosystem per stream and repository | `rhel:8`/`rhel:9`: every `enterprise_linux:<major>::<repository>`. The EUS, AUS, TUS, E4S and ELS streams and the layered products (OpenShift, Satellite, JBoss ...) are skipped. A host on an EUS subscription is therefore compared with the main stream, and the report says so. |
| RHEL 10 has one ecosystem per minor release (`enterprise_linux:10.0` ... `10.3`), and 12 % of (binary, CVE) pairs have different fixed versions in different minors | `rhel:10`: per (binary, CVE), the rows of the newest minor that has any. That is the build a plain `dnf upgrade` installs, and an older minor's lower build would hide a missing fix. |
| Every affected entry has a fixed version; there is no "no fix yet" data | No-fix counts stay 0 for rpm hosts. The report says the RHEL-family data lists fixes only, as it does for Alpine. |
| Alma leaves the epoch out of most fixed versions, only where it is 0 (checked against Rocky's rows) | Nothing special: a missing epoch is 0, as in rpm. |
| Module builds (`...module+el8.10.0+...`, Alma `.module_el9...`): one record can list a binary several times for different streams, and no field names the stream | See section 3. |

## 3. Modules (question 2)

An AppStream module (nodejs:20, postgresql:15, ...) ships the same binary names in several
streams. An advisory for `nodejs:22` lists `nodejs 1:22.23.5-...module...`. Compared with an
installed `nodejs 1:20.20.2-...module...` from stream 20, that would wrongly say "update
missing".

Rule (the owner's choice, question 2): module packages are matched **within their stream**.

- The host side. A second read-only command, `rpm-modules`, lists
  `rpm -qa --qf '%{NAME}\t%{MODULARITYLABEL}\n'`. It runs only when the rpm list holds a
  module build (`.module` in a release), so most hosts never run it, and CentOS 7, whose
  rpm 4.11 refuses the whole query with "unknown tag" (checked), has no module builds. The
  inventory command stays as it is. A label reads
  `nodejs:20:8100020260415210249:9edba152`; Sussus keeps `<module>:<stream>` (`nodejs:20`).
- The advisory side. A record whose fixed versions are module builds (`.module` in the
  release) names its stream only in the summary (`nodejs:22 security update`). The adapter
  takes it from there with one strict pattern. Some name two
  (`virt:rhel and virt-devel:rhel`, `pki-core:10.6 and pki-deps:10.6`). A record that names
  one or more `<module>:<stream>` gives rows with `kind` `module` and those streams kept
  with the row; a row applies to an installed module package whose stream is among them.
  A record that names none (about 5 %: `go-toolset:Rocky Linux8`, "Advanced
  Virtualization") gives no module rows, and the sync detail counts them.
- Matching:
  - an installed module package is compared only with module rows of its own stream;
  - a package that is not a module build is compared only with rows that are not;
  - a module package whose stream is unknown (the command failed or was refused, no label,
    or no rows for that stream) is counted as "not checked", never guessed.
- `diff`: a module package that could not be checked in the newer scan is "not re-tested",
  as for an unreadable version.

## 4. Kernel

The owner's choice (question 3): every binary built from `kernel` is matched, as dnf
reports them, not only the running kernel as on Debian.

- **Installonly kernel packages** (`kernel`, `kernel-core`, `kernel-modules*`,
  `kernel-devel`, the `-rt` and `-64k` variants). Several versions are installed at once
  (`installonly_limit=3`). Each name is judged at the version that runs: the one whose
  `<version>-<release>.<arch>` equals `uname -r` (`kernel` on EL7). If none runs (a
  container, as lab .183), each name is judged at its newest installed version, and the
  finding says the kernel is not running there. Older kernels kept for fallback are not
  findings of their own.
- **The other binaries from `kernel`** (`kernel-tools`, `kernel-headers`, `python3-perf`,
  `bpftool` ...) are matched like any package.
- All of it is one finding for the source RPM `kernel`. Its text names the running kernel
  when there is one. Nothing is set aside, so S2's diff rule S4 ("kernel not matched") does
  not arise for rpm hosts.
- `kernel-reboot-pending`: a newer `kernel-core` is installed than the one running, as on
  Debian.

## 5. Finding text

As for Debian, with the RPM family's own wording:

- remediation `dnf upgrade <binaries>` (dnf is on EL8, 9 and 10; EL7 has no data);
- references to the advisory pages above;
- the attribution lines in the report's sources list:
  - Red Hat Security Data, CC BY 4.0, with a link;
  - Rocky Linux errata via OSV.dev, BSD;
  - AlmaLinux errata via OSV.dev, MIT.

## 6. Checked before writing this note

A prototype of these rules (binary match, CVEs from `upstream` and `related`, module rule,
lowest fixed version per CVE, grouping by source RPM) was run against
real images:

- `rockylinux:9`: the same 6 source packages and RLSA ids as
  `dnf updateinfo list --security` in the container.
- `almalinux:8`: the same 9 source packages and ALSA ids as dnf. This includes
  `openssl-libs 1:1.1.1k-18.el8_6`.
- `ubi9/ubi:9.4` against Red Hat's data: UBI's repositories have no updateinfo, so the
  check was against `dnf check-update`. 46 source packages were flagged, and each of the
  25 checked had an update at or above the fixed version. The current `ubi9/ubi` gave
  none, as dnf did.

Size: about 0.8 million rows from Red Hat, 0.36 million from Alma and 0.08 million from
Rocky (Ubuntu has 1.2 million). Reading each export takes about 5 seconds or less.

## 7. Code, tests, lab

| Where | Change |
|---|---|
| `vulndb/sources/distro.py` | `parse_redhat`, `parse_rocky`, `parse_alma` (shared helper); `RedHatSource`, `RockySource`, `AlmaSource` on `_OsvZipSource`; the RHEL 10 minor rule at parse time |
| `vulndb/models.py` | `DistroFix.url` for the three id forms |
| `vulndb/sync.py` | the three sources in `default_sources` |
| `net/ssh.py`, `ssh/` | command `rpm-modules` (level inventory, only when a module build is installed) and its parser |
| `matching/distro.py` | `release_key` for `rhel`, `rocky`, `almalinux`; rpm path: per-binary judging grouped by source RPM, module rule by stream, kernel rule, reboot rule, `dnf upgrade` hint; host record `module_packages` (matched, not checked) |
| `report/` | the note texts (modules not checked, fix-only data, EUS), nb and en |
| `docs/` | `ssh-auth-scanning.md` (status), `ssh-scan-account.md` (RHEL family: `/etc/ssh/sshd_config` is 0600, so `sudo: true` is the way to read it), decision log |

Tests:

- recorded records per source (`tests/fixtures/vulndb/distro/RHSA-*.json`, `RLSA-*`,
  `ALSA-*`, a module record, a two-stream record, an `RXSA`, an Alma bug-fix record without a CVE, a RHEL 10 minor pair);
- matcher tests for each rule above, with the dnf results of section 6 as a test case
  (`rockylinux:9`'s package list and the slice of rows it needs, expecting exactly dnf's six
  sources).

Lab:

- **.183** (Rocky 9.0 minimal, already there) gets findings from a frozen
  `rocky9-slice.zip`, built like the Debian slice. The test checks a named package with
  its RLSA id and that openssh-server, installed new, has none.
- **Question 4:** a new **.186** AlmaLinux 8 (pinned digest) with the `nodejs:20` module
  installed, and a slice with a `nodejs:20` and a `nodejs:22` advisory. That gives:
  - a positive control from Alma's own data (`openssl-libs` on the pinned image);
  - the stream rule, as a positive control (the `nodejs:20` advisory) and a negative one
    (no finding from `nodejs:22`);
  - an EL8 host.
- `lab_state` covers `/var/lib/rpm` already.

## 8. Not verified, and open questions for the owner

Not verified:

- a real RHEL host with a subscription (only UBI images, whose repositories have no
  updateinfo);
- an EUS host;
- a real-time or 64k kernel;
- `uname -r` on a booted Rocky or Alma machine. The `/lib/modules` name in the package
  was checked; the containers run the host's kernel.

Questions (answered 2026-12-07):

1. All three sources: **yes**.
2. Module packages: **matched by stream** (section 3), not left out.
3. Kernel: **every kernel package matched** (section 4), not only the running kernel.
4. Lab host .186 (AlmaLinux 8 with the `nodejs:20` module): **yes**. Its slice holds a
   `nodejs:20` advisory, expected as a finding, and a `nodejs:22` advisory, expected as
   none. Together they are the positive and negative control of the stream rule.

## 9. Built (2026-12-07)

As above (decision log "Authenticated SSH for the RHEL family"). Lab host .186
(`lab/sshauth/alma.Dockerfile`: AlmaLinux 8.10 by digest, `dnf module install
nodejs:20/minimal`, openssh-server and sudo, the scan rule). The lab database adds the
Rocky and Alma slices (`tests/fixtures/vulndb/distro`, now also covering .183 and .186).
In a scratch lab in a cloud session, every SSH lab test passed with .186 included:

- .183 (Rocky 9.0): release `rocky:9`, 33 of 107 source packages miss updates, each
  finding with RLSA ids; openssh-server (installed at build from the current
  repositories) has none.
- .186: release `almalinux:8`, 9 source packages, the same 9 `dnf updateinfo list
  --security` listed for the recorded host; `rpm-modules` ran, 4 module packages, all
  `nodejs:20`, none unchecked; no finding cites one of the slice's `nodejs:22`
  advisories. At level config its `sshd_config` is unreadable (0600) and `sshd -T`
  through sudo reads it; `find` runs.
- A rescan whose key no longer works leaves both hosts' findings "not re-tested".

The lab job on the owner's WSL runner (`wsl-lab`) passed at c7fbaaf: 29 passed, 4 skipped,
pytest 26 minutes.
