# Authenticated SSH: SUSE and openSUSE (design note)

Status: **approved by the owner on 2026-12-08, built the same day** (section 9): every question in section 8 as recommended
(LTSS rows only for hosts that show an LTSS product; the advisory-to-CVE table; lab host
.187; SLE Micro later).

Builds on `docs/ssh-auth-scanning.md` and `docs/ssh-rpm.md`. The rpm inventory command,
the rpm comparator (`matching/pkgversion.py`) and the per-binary matching for the RHEL
family exist. A SUSE host today gets its inventory, the config checks and `os-eol`
(`sles`, `opensuse-leap`), and the report says "no distribution advisories for this
operating system". What is missing is advisory data, release keys and the matching rules.
Every data fact below was read from the OSV exports and from stock containers on
2026-12-08 (`docs/data-sources.md`, "Checked for SUSE and openSUSE").

## 1. What is added

- One source, `suse`, in `vulndb/sources/distro.py`, reading two OSV exports in one sync:
  `SUSE/all.zip` (50.8 MB, 24,948 records) and `openSUSE/all.zip` (23.4 MB, 15,824
  records). 4,104 records are in both, byte-identical; they are read once.
- Release keys from os-release:

  | Host (`ID`, `VERSION_ID`) | Release key | Ecosystems read |
  |---|---|---|
  | `sles` `15.N` | `sles:15.N` | every `SUSE:Linux Enterprise Module for <module> 15 SPN` |
  | `sles` `12.N` | `sles:12.N` | `SUSE:Linux Enterprise Server 12 SPN` (12.0: `... Server 12`) |
  | `sles` `16.N` | `sles:16.N` | `SUSE:Linux Enterprise Server 16.N` |
  | `opensuse-leap` `15.N`, `16.N` | `opensuse-leap:N.N` | `openSUSE:Leap N.N` |
  | `opensuse-tumbleweed` (`VERSION_ID` is a snapshot date) | `opensuse-tumbleweed` | `openSUSE:Tumbleweed` |

  The LTSS ecosystems (`SUSE:Linux Enterprise Server 15 SPN-LTSS`, `12 SPN-LTSS`) are
  question 1.
- `ssh-package-update`, `kernel-reboot-pending` and the S2 report and diff rules, on SUSE
  hosts.
- No new command for the base case. `os-eol` gets `opensuse-tumbleweed` = rolling, no
  end of life (it has no endoflife.date product; nothing is reported).

Not covered, and the report says so: SLE Micro / SL Micro / Leap Micro (transactional
systems; their own ecosystems exist, question 4), SLES for SAP as its own product (a SAP
host's packages come from the same modules, so `sles:15.N` covers the base system),
the Live Patching, HA, HPC and Real Time products, and SUSE Manager.

## 2. What the data looks like, and what follows

| Fact | Rule |
|---|---|
| `affected.package.name` is the **source** package (`openssl-3`); `ecosystem_specific.binaries` lists the binary RPMs of the update with their versions (`libopenssl3: 3.5.0-150700.5.56.1`) on every affected entry (163,886 of 163,886) | Each installed binary is matched by **its own name** against `binaries`, at **its own version**, as for the RHEL family. Findings stay one per source RPM (from `%{SOURCERPM}`, already read). |
| `binaries` is per (record, ecosystem), not per source package: a record that updates three source packages repeats the same five binaries under each | Rows are deduplicated per (release, binary, record). A binary never has two versions in one (record, ecosystem) (0 of 595,500). |
| A binary can have its own version: bash's `libreadline7` is `7.0-...` while bash is `4.4-...`. In 31 entries the range's `fixed` is such a subpackage's version, not the source's (Tumbleweed `bash` "fixed `7.0-92.1`") | `ranges[].fixed` is **not** used. Matching it against the source version flagged bash on a current Tumbleweed (5.3.20 < 7.0); the binary rule does not. |
| Every range is `ECOSYSTEM`, `introduced "0"`, `fixed "<version>-<release>"`; no "no fix yet" data | No-fix counts stay 0, as for Alpine and the RHEL family; the report says the data lists fixes only. |
| No epoch anywhere (neither in `fixed` nor in `binaries`); every installed package in the six stock images has epoch 0 | A missing epoch is 0, as rpm reads it. A host package with an epoch above 0 compares higher than any row: counted, and named in the sync/matching detail. |
| Ids: `SUSE-SU-2026:5633-1`, `openSUSE-SU-...`, `SUSE-RU-`/`SUSE-FU-`/`SUSE-OU-` (182, 20 and 7 non-security update kinds), `SUSE-EL-9-CLIENT-TOOLS-...`. 70 records are `withdrawn` | Withdrawn records are skipped. `-RU`/`-FU`/`-OU` records are kept only when they name a CVE (as RHBA/RHEA); a `-SU` without a CVE is kept (930 of them), like a DSA without one. |
| CVEs: `upstream` holds them, and `related` repeats them (no record has CVEs only in `related`) | CVE ids from `upstream` and `related`, as for the RHEL family. |
| Advisory links: `ADVISORY` reference `https://www.suse.com/support/update/announcement/<year>/suse-su-<yyyynnnn>-<n>/` (HTTP 200); older openSUSE-SU link to the mailing-list archive; **Tumbleweed records have an `ADVISORY` reference without a URL** (7,121 of 7,750) | The record's own advisory URL; without one, `https://www.suse.com/security/cve/<CVE>` (the records' `WEB` references use that form). |
| SLES 15 has no plain `Linux Enterprise Server 15 SPN` ecosystem: its packages are listed per module (Basesystem, Server Applications, Python 3, Desktop Applications, Development Tools, Legacy, Public Cloud, Web and Scripting, Containers, Systems Management, Package Hub ...). SLES 12 and 16 have one product ecosystem each | `sles:15.N` is the union of the SP's module ecosystems. A binary is in one module; where two modules list it, the rows are the same build. |
| Module ecosystems stop at the end of the SP's general support; later fixes appear only under `...15 SPN-LTSS` | Question 1. Measured: the stock `suse/sle15:15.6` image has 0 missing fixes against the SP6 modules (zypper agrees: "No updates found") and 27 source packages, 191 CVEs, against the SP6 modules plus SP6-LTSS. |
| Leap 15 takes most packages from SLE builds, but **not always the same ones**: matched against the SP6 module data, a Leap 15.6 host showed `rpm-ndb` missing a fix it does not miss, and 29 of 51 CVEs were lost (fixed after SP6's general support) | Leap is matched only against `openSUSE:Leap N.N`, never against SLE data. |
| Tumbleweed: one ecosystem, 7,750 records `openSUSE-SU-YYYY:1NNNN-1`, one source package each, summary "`<binary>-<version> on GA media`" | As any release; a Tumbleweed host is judged against the first snapshot build that contains the fix. |
| Licence: SUSE / openSUSE data CC BY 4.0 (osv.dev data page) | Attribution line in the report's sources list. |

## 3. Checked against zypper

The prototype (each installed binary against `binaries` of its release, CVEs from
`upstream`/`related`, lowest fixed per binary and CVE, grouped by `%{SOURCERPM}`) was run
against `zypper --xmlout list-patches --category security` (CVE ids from the patches'
issue lists) in the same container:

| Host | Packages downgraded to older update builds | Prototype | zypper |
|---|---|---|---|
| `opensuse/leap:15.6` | libopenssl3, libxml2-2, libcurl4, libsqlite3-0 | 4 sources, 51 CVEs | 18 patches, the same 51 CVEs |
| `opensuse/leap:16.0` | libopenssl3, libxml2-2, libsqlite3-0, glibc | 4 sources, 92 CVEs | 19 patches, 95 CVEs |
| `opensuse/tumbleweed` (20261206), `opensuse/leap:16.0`, `bci/bci-base:15.7`, `bci/bci-base:16.0`, `suse/sle15:15.6`, stock | none | 0 | 0 |

The three CVEs only zypper had on Leap 16.0 (CVE-2026-4046, -5450, -5928) are in Leap's
glibc patch `openSUSE-Leap-16.0-761`, but the OSV record for that update does not list
them for Leap 16.0 (they appear only in SLE LTSS, Micro and Tumbleweed records). The glibc
finding itself was there; only its CVE list was shorter. That is a data gap, not a rule
gap, and the report's wording ("listed in SUSE's advisories") holds.

Not checked: a SLES host with missing updates. The BCI repositories hold only the newest
build of each package, and the stock images are current, so SLES was checked only as a
negative (0 = 0). A registered SLES (or an older BCI image by digest) would close that.

## 4. Kernel

SUSE installs several kernels side by side (`multiversion = provides:multiversion(kernel)`,
`multiversion.kernels = latest,latest-1,running` in `/etc/zypp/zypp.conf`, read in the
Leap 16.0 image). Each flavour is its own source package (`kernel-default`,
`kernel-64kb`, `kernel-rt`), so the rows name `kernel-default`, `kernel-default-base` ...

The RHEL rule applies (`docs/ssh-rpm.md` section 4): each kernel binary is judged at the
version that runs, otherwise at its newest installed version, and the finding says the
kernel is not running there. `uname -r` maps to the package as
`<version>-<release without its last part>-<flavour>`: `kernel-default-base
6.12.0-160000.42.1.160000.2.36` installs `/usr/lib/modules/6.12.0-160000.42-default`
(Leap 16.0, read in the container). A booted host was not checked.

Live patches (`kernel-livepatch-*`, the "Live Patching" ecosystems) are not read: a host
that runs a live-patched kernel may be told its kernel misses fixes the live patch
carries. The finding says so when a `kernel-livepatch-` package is installed.

## 5. Finding text and report

As for the RHEL family, with SUSE's wording: remediation `zypper patch --category
security` (SLES, Leap) or `zypper dup` (Tumbleweed); references as in section 2; sources
line "SUSE / openSUSE security data via OSV.dev, CC BY 4.0".

## 6. Size

Rows of the five release families above (SLES 12 SP5, 15 SP4 to SP7, 16.x; Leap 15.5,
15.6, 16.0, 16.1; Tumbleweed), one per (release, binary, record) and CVE: **2.65
million** (Leap 16.0 0.50 million, Leap 15.6 0.45 million; kernel records carry
hundreds of CVEs times dozens of binaries). Without LTSS: about 2.36 million. Ubuntu has
1.2 million and the RHEL family 1.5 million together. Reading both exports takes about 4
seconds.

Proposed: store one row per (release, binary, advisory, fixed) in `distro_fix` and the
advisory's CVE ids once in a new table (`distro_advisory_cve`), which brings SUSE to
about 0.16 million rows. That is vulndb schema 3. The other sources can stay as they are.
Older releases (SLES 12 SP0-SP4, 15 SP0-SP3, Leap 15.0-15.4) are not stored; their hosts
get `os-eol` and "no advisories for this release".

## 7. Code, tests, lab

| Where | Change |
|---|---|
| `vulndb/sources/distro.py` | `parse_suse` (both zips, dedupe by id, binary rows, ecosystem to release key), `SuseSource` on `_OsvZipSource` with two URLs |
| `vulndb/db.py`, `vulndb/models.py` | schema 3: `distro_advisory_cve` (section 6); URL rule |
| `vulndb/sync.py` | `suse` in `default_sources` |
| `matching/distro.py` | `release_key` for `sles`, `opensuse-leap`, `opensuse-tumbleweed`; the binary rule for SUSE (the RHEL path, without module streams); kernel rule; `zypper` hint; live-patch note |
| `report/` | notes (fix-only data, live patches, LTSS per question 1), nb and en |
| `docs/` | `ssh-scan-account.md` (SUSE: `/etc/ssh/sshd_config` location, sudo), decision log |

Tests: recorded records (a SUSE-SU with several sources, a Tumbleweed record with a
subpackage version, a `-RU` without CVE, a withdrawn record, an LTSS record), and the
section 3 hosts as matcher cases (the downgraded Leap 15.6 and 16.0 package lists and the
slices they need, expecting exactly the prototype's sources and CVEs).

Lab (question 3): a new **.187** openSUSE Leap 15.6 (pinned digest) with two packages
downgraded to older update builds at image build time (libopenssl3, libxml2-2): positive
controls from SUSE's data, and openssh (current) as the negative. A frozen
`suse-slice.zip` as for the other sources. `lab_state` covers `/var/lib/rpm` already
(Leap 15.6 keeps the rpm database there; Leap 16 uses `/usr/lib/sysimage/rpm`, to check).

## 8. Not verified, and open questions for the owner

Not verified: a SLES host with missing updates; an LTSS-registered host (what
`/etc/products.d` holds then); a booted kernel's `uname -r`; SLE Micro hosts; a real `db
sync` through the adapter (the exports were downloaded and read with scripts only).

Questions (answered 2026-12-08: each as recommended):

1. **SLES on LTSS.** After an SP's general support, fixes appear only in the LTSS data.
   Options: (a) a `sles:15.N` host is matched against the modules and LTSS together,
   always: a host without an LTSS subscription then gets "update missing" for fixes it
   cannot install (it also gets `os-eol`); (b) LTSS rows only when the host shows an LTSS
   product, read by one new read-only command (`ls /etc/products.d`; the file name of the
   LTSS product was not verified); (c) never LTSS: hosts on LTSS are under-reported and
   the report says so. Recommended: (b), falling back to (a)'s wording in the report
   when the products cannot be read.
2. **Storage.** The advisory-to-CVE table (schema 3, section 6), or the existing layout
   with 2.65 million more rows? Recommended: the table.
3. **Lab host .187** (Leap 15.6 with two downgraded packages): yes or no? Recommended:
   yes. A SLES host cannot be built with missing updates from public repositories.
4. **SLE Micro / Leap Micro** (their os-release `ID` values were not looked up): now
   or later? Recommended: later; their ecosystems exist, but no host was looked at.

## 9. Built (2026-12-08)

As above, with three changes found while building:

- **Modules per host.** A binary can have different builds in different modules of one
  service pack: `rpm-ndb` 4.14.3-150400.59.13.1 in Basesystem, .59.19.1 in Public Cloud
  (SLES 15 SP6). Matched against the union of every module, the stock `suse/sle15:15.6`
  image showed an rpm-ndb update that zypper (no Public Cloud module) does not offer. So
  each module is its own release key (`sles:15.6/basesystem`), and a host is matched against
  the modules whose release package it has (`sle-module-<module>-release`, already in the
  rpm list: the SP6 image has basesystem, python3 and server-applications). The names come
  from SUSE's release packages (`SUSE:SLE-15-SP7:GA`, `000release-packages`, on
  build.opensuse.org): their product summaries ("Basesystem Module", "Python 3 Module")
  give the OSV module names. A host with no such package is matched against every module
  of its service pack, and the report says so. Package Hub is not mapped (its release
  package was not checked) and not stored.
- **LTSS from the rpm list.** The LTSS product is the package `sles-ltss-release`, which
  installs `/etc/products.d/SLES-LTSS.prod` (its spec in `SUSE:SLE-15-SP5:Update` on
  build.opensuse.org). It is in the rpm list, so question 1's option (b) needs no new
  command. LTSS rows are `sles:15.N/ltss` and `sles:12.5/ltss`.
- **Storage.** Rows carry `cve_id` `*` and the advisory's CVE ids are stored once in
  `distro_advisory_cve` (vulndb schema 3; a schema-2 file is upgraded when opened
  read-write and read as before when opened read-only); `distro_fixes()` returns one row
  per CVE, so the matcher is unchanged. The full exports give 154,104 rows (22.5 MB in the
  database), read in about 5 s.

Advisory links: SUSE-* ids give their announcement page
(`https://www.suse.com/support/update/announcement/<year>/suse-su-<year><number>-<n>/`, the
`ADVISORY` reference of 23,717 of 23,928 SUSE records; a five-digit number keeps its
zeros: `suse-su-202501582-1`); openSUSE-* ids, which have no page since 2024, give SUSE's
CVE page (`https://www.suse.com/security/cve/<CVE>.html`, HTTP 200).

Kernel: each flavour (`kernel-default`, `kernel-64kb` ...) is its own source; the
multiversion packages (`kernel-<flavour>[-base|-extra|-optional|-devel]`, and
`kernel-devel`, `kernel-macros`, `kernel-source`, `kernel-syms` from `kernel-source`) are
judged at the running kernel, else at their newest; a kernel finding names installed
`kernel-livepatch-*` packages. Remediation: `zypper patch --category security`, on
Tumbleweed `zypper dup`.

Tests: `tests/unit/test_source_suse.py` (records, ecosystems, sync of both exports,
schema upgrade) and `tests/unit/test_distro_match_suse.py` (the section 3 hosts against
zypper: Leap 15.6 51 = 51 CVEs, Leap 16.0 92 = 95 minus the three OSV lacks, Tumbleweed and
SLES 15 SP6 none; SLES 15 SP6 with `sles-ltss-release` 27 source packages; the modules
rule; kernels). Lab host .187 (`lab/sshauth/suse.Dockerfile`) is in the SSH lab tests S1-S4.
Run on a scratch network with the lab image and the lab's frozen data (levels config and
sudo): release `opensuse-leap:15.6`, exactly openssl-3 and libxml2 missing updates,
openssh none; `sshd_config` 0640 not readable, `find` partial (`/etc/sudoers.d` 0750),
`sshd -T` through sudo read. Not run: the full lab job, a booted SUSE kernel, a SLES host
with missing updates or LTSS, a real `db sync`.
