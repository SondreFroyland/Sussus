# Authenticated SSH: the RHEL family (Red Hat, Rocky, AlmaLinux) (design note)

Status: **draft for the owner**, 2026-12-07. Questions in section 8.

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
- No command changes. No schema change: the rows fit `distro_fix` as it is.

Not covered, and the report says so as it does today: Fedora, CentOS 7 and CentOS Stream,
Oracle Linux and Amazon Linux. OSV has no export for them, and their builds differ from
Red Hat's. They still get `os-eol`.

## 2. What the data looks like, and what follows

| Fact | Rule |
|---|---|
| The records name **binary** RPMs (`openssl-libs`, `kernel-core`) | Each installed binary is matched by its own name. Findings stay one per **source RPM** (`openssl`), as for Debian, so the S2 finding id, title and diff rules hold. |
| Ids have a colon (`RHSA-2026:103486`) | The adapter's id pattern allows it; the advisory link is built from the id (`access.redhat.com/errata/`, `errata.rockylinux.org/`, `errata.almalinux.org/<major>/<id with '-'>.html`). |
| CVEs are in `upstream`; 26 Rocky records have them in `related` only | CVE ids are read from `upstream` and `related`. |
| Alma `ALBA`/`ALEA` are bug-fix and enhancement errata, almost never with a CVE | Records with no CVE are kept only for security advisories (`RHSA`, `RLSA`, `ALSA`), as a DSA without a CVE is today. `RHBA`/`RHEA`/`ALBA`/`ALEA` with a CVE are kept. |
| Rocky's 28 `RXSA` records are its cloud SIG's kernels, under the name `kernel` | Skipped: their versions are not the BaseOS kernel's. |
| Red Hat has one ecosystem per stream and repository | `rhel:8`/`rhel:9`: every `enterprise_linux:<major>::<repository>`. The EUS, AUS, TUS, E4S and ELS streams and the layered products (OpenShift, Satellite, JBoss ...) are skipped. A host on an EUS subscription is therefore compared with the main stream, and the report says so. |
| RHEL 10 has one ecosystem per minor release (`enterprise_linux:10.0` ... `10.3`), and 12 % of (binary, CVE) pairs have different fixed versions in different minors | `rhel:10`: per (binary, CVE), the rows of the newest minor that has any. That is the build a plain `dnf upgrade` installs, and an older minor's lower build would hide a missing fix. |
| Every affected entry has a fixed version; there is no "no fix yet" data | No-fix counts stay 0 for rpm hosts. The report says the RHEL-family data lists fixes only, as it does for Alpine. |
| Alma leaves the epoch out of most fixed versions, also for packages whose epoch is not 0 (`perl-File-Temp`) | An epoch-less fixed version takes the installed package's epoch. Without that, an Alma host's epoch-1 package would never look old. |
| Module builds (`...module+el8.10.0+...`, Alma `.module_el9...`): one record can list a binary several times for different streams, and no field names the stream | See section 3. |

## 3. Modules (question 2)

An AppStream module (nodejs:20, postgresql:15, ...) ships the same binary names in several
streams. An advisory for `nodejs:22` lists `nodejs 1:22.23.5-...module...`. Compared with an
installed `nodejs 1:20.20.2-...module...` from stream 20, that would wrongly say "update
missing".

Rule for v1:

- A fixed version with `.module` in its release is never compared with a package whose
  release lacks it, and the other way round.
- **Installed module packages are not matched.** The host record and the report count
  them: "N packages from modules not checked". The release text shows which packages are
  module builds (`1.module_el8.10.0+4165+3f200bda`), so the `rpm` command stays as it is.
  `%{MODULARITYLABEL}` would name the stream, but rpm 4.11 (CentOS 7) refuses the whole
  query with "unknown tag" (checked).

The alternative is to read the stream from the advisory's summary (`nodejs:22 security
update`) and match it against the installed stream. That would need `MODULARITYLABEL`, so
a second command for EL8+. The summary text names the stream in about 95 % of module
records, but not in all (`go-toolset:Rocky Linux8`, "Advanced Virtualization"). Module
packages are AppStream add-ons (language runtimes, databases), not the base system. RHEL
10 has no modules.

## 4. Kernel

- The running kernel is the installed `kernel-core` whose `<version>-<release>.<arch>`
  equals `uname -r` (`kernel` on EL7, `kernel-rt-core` for real-time). It is matched under
  its source RPM `kernel` against the rows for its own binary name, as for Debian (one
  finding, "the running kernel").
- Other installed kernels (`installonly_limit=3` keeps several) and the other binaries
  built from `kernel` (`kernel-tools`, `kernel-headers`, `python3-perf` ...) are set aside,
  as Debian's are. In a container they would report the host's kernel against a header
  package. `dnf updateinfo` would list them too; the report notes the difference.
- `kernel-reboot-pending`: a newer `kernel-core` is installed than the one running.
- No matching package (containers, as on lab .183): "kernel not matched", as today.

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
Alma epoch rule, lowest fixed version per CVE, grouping by source RPM) was run against
real images:

- `rockylinux:9`: the same 6 source packages and RLSA ids as
  `dnf updateinfo list --security` in the container.
- `almalinux:8`: the same 9 source packages and ALSA ids as dnf. This includes
  `openssl-libs 1:1.1.1k-18.el8_6`, where the Alma epoch rule is needed.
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
| `matching/distro.py` | `release_key` for `rhel`, `rocky`, `almalinux`; rpm path: per-binary judging grouped by source RPM, module rule, epoch rule, running kernel by `kernel-core`, reboot rule, `dnf upgrade` hint; host record `module_packages` |
| `report/` | the note texts (modules not checked, fix-only data, EUS), nb and en |
| `docs/` | `ssh-auth-scanning.md` (status), `ssh-scan-account.md` (RHEL family: `/etc/ssh/sshd_config` is 0600, so `sudo: true` is the way to read it), decision log |

Tests:

- recorded records per source (`tests/fixtures/vulndb/distro/RHSA-*.json`, `RLSA-*`,
  `ALSA-*`, a module record, an `RXSA`, an epoch-less Alma record, a RHEL 10 minor pair);
- matcher tests for each rule above, with the dnf results of section 6 as a test case
  (`rockylinux:9`'s package list and the slice of rows it needs, expecting exactly dnf's six
  sources).

Lab:

- **.183** (Rocky 9.0 minimal, already there) gets findings from a frozen
  `rocky9-slice.zip`, built like the Debian slice. The test checks a named package with
  its RLSA id and that openssh-server, installed new, has none.
- **Question 4:** a new **.186** AlmaLinux 8 (pinned digest) with the `nodejs:20` module
  installed and a slice that also holds a `nodejs:22` advisory. That gives:
  - an epoch-less positive control (`openssl-libs` on the pinned image);
  - the module rule as a negative control (no nodejs finding);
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

Questions:

1. **All three sources** (Red Hat, Rocky, AlmaLinux)? Recommendation: yes. They share one
   adapter shape, and a home or small-business network is more likely to run Rocky or Alma
   than a subscribed RHEL.
2. **Module packages not matched in v1**, only counted (section 3)? The alternative reads
   the stream from summary text and adds a command. Recommendation: not matched.
3. **Kernel as for Debian** (section 4): only the running kernel, other kernel binaries set
   aside? Recommendation: yes.
4. **A new lab host .186** (AlmaLinux 8 with a module)? It adds one small image and about a
   minute to the lab job. Recommendation: yes. It is the only lab check of the Alma epoch
   rule and the module rule.
