# Authenticated SSH: Red Hat's advisories as a fallback for Rocky and AlmaLinux (design note)

Status: **approved by the owner on 2026-12-10** with the recommended answers, and built
(`matching/distro.py` `_upstream`). One change on building, explained in section 5: the
older-stream rule (point 2.3) was dropped, because the data showed its premise was wrong.

Builds on `docs/ssh-rpm.md`. There, section 1 decided that "each distribution is matched only
against its own data", because Rocky and Alma rebuild packages and their version strings are
not Red Hat's. The weekly real-world check (`docs/realworld-check.md`) shows what that costs:
on Rocky 8 six of dnf's 92 updates and on Rocky 9 three of 87 are "data" gaps, packages
dnf lists that Rocky's OSV export does not name. This note proposes reading Red Hat's
advisories as well, for what the distribution's own data does not cover, and reporting it
as a separate, weaker finding.

Every number below was measured on 2026-12-10, from the OSV exports of that day and the
inventories of run 48420222079 (Rocky 8.9, Rocky 9.4, Alma 8.9, Alma 9.4, never upgraded).

## 1. What the data shows

- **Advisory numbers are shared.** 99.6 % of RLSA ids and 99.1 % of ALSA ids have an
  RHSA with the same `YYYY:NNNN`. A Rocky/Alma advisory is the rebuild of that RHSA.
- **The gap is advisories the rebuild export lacks.** Red Hat's export has about 11 000
  advisories since 2023 without an RLSA/ALSA twin, most for other products (OpenShift,
  Satellite, EUS streams) and so never in a Rocky/Alma host's package list.
- **The prototype.** For each installed binary: Red Hat rows of `rhel:N` (by binary or
  source name) whose advisory has no twin in the distribution's export and whose fixed
  version is newer than the installed one, leaving out packages that already have an
  `ssh-package-update` finding and the kernel.

| Host | New findings | Of these RHSA | dnf lists it too |
|---|---|---|---|
| Rocky 8 | 5 | 4: gmp, pixman, shim, sos | gmp, pixman |
| Rocky 9 | 3 | 2: cloud-init, shim | none |
| Alma 8 | 1 | 0 | none |
| Alma 9 | 1 | 1: ncurses (RHSA-2025:12876) | none |

  The other three are RHBA/RHEA rows the `redhat` adapter keeps because they name CVEs.
  They are libproxy (RHEA-2024:8852) on Rocky 8 and on Alma 8, and nss (RHBA-2024:6679)
  on Rocky 9. The nss row's fixed versions end in `el9_2`, an older minor release than
  the host's 9.4.
- **None of them has a rebuilt fix in the distribution's export.** For every hit, the
  highest version Rocky/Alma's export names for that package is below Red Hat's fix
  (gmp: none, pixman `0.38.4-2.el8` against `-3.el8_9`, shim `15.6-1` against `15.8-4`).
- **dnf agrees with two of seven RHSA hits.** dnf lists gmp and pixman (RLSA-2024:3214
  exists in Rocky's updateinfo but not in its OSV export). For the five others, the host's own
  repositories offer no advisory. Either the rebuild has not shipped (shim needs its own
  signing; sos and cloud-init are rebuilt with distribution patches), or it shipped
  without an advisory. Sussus cannot tell these apart: it reads the host and does not ask
  its repositories (commands only from `net/ssh.py`'s table).
- **What the fallback leaves out.** Rocky's real data gaps are not all recovered.
  - libldb (Rocky 9) is missed: the RHSA names `libldb` at the Samba version `4.23.5`,
    and the installed `libldb 2.x` is a different version line.
  - kpartx and procps-ng, which dnf lists, are already at or above Red Hat's fix, so they
    are not gaps of Sussus at all (see the decision log on the real-world check).

## 2. Proposal

1. **A new finding, `ssh-package-upstream-fix`**, on Rocky and Alma hosts only:
   - title: "Fixed by Red Hat, not in Rocky's advisories: gmp (installed …, Red Hat fixed
     in …)";
   - confidence **Possible**. The version compared is Red Hat's, and whether the
     distribution ships the fix is not known;
   - severity and priority from the CVEs, as for `ssh-package-update`, with the KEV and
     EPSS rules of `docs/priority.md`. A Possible finding already ranks below a Confirmed
     one of the same rating;
   - remediation: "Check whether Rocky has released the update (`dnf updateinfo info
     RHSA-…` or the errata site); if it has not, the risk stays until it does."
   - references: the RHSA and the CVEs.
2. **Only RHSA rows** (Red Hat *security* advisories). RHBA and RHEA rows are left out,
   which removes libproxy and nss above.
3. ~~**Only rows for the host's own stream.**~~ Dropped when built (section 5).
4. **Only where the distribution's own data says nothing**:
   - not when its export has an advisory twin of the RHSA;
   - not when its export names any fixed version for the package at or above Red Hat's
     (compared without `.rocky.*`/`.alma.*` and epoch). In that case the rebuild exists,
     and the normal finding covers it or the host has it;
   - not for a package that already has an `ssh-package-update` finding;
   - not for the kernel (handled by `kernel-reboot-pending` and the normal rows).
5. **Modules** follow `docs/ssh-rpm.md` section 3: a module row counts only for the
   enabled stream.
6. **No new source and no schema change.** The `redhat` rows already sit in
   `distro_fix` under `rhel:N`; a Rocky/Alma scan reads them when the `redhat` source is
   synced. If it is not, the matching record says "Red Hat fallback: not synced".
7. **Report and diff.** The report's SSH table gets a third number beside "missing" and
   "no fix": "fixed upstream". `diff` treats the new finding like `ssh-package-update`
   (rule S1-S5), plus one reason: it disappears when the distribution's own advisory
   appears (`superseded_by_distribution`).
8. **The real-world check** keeps failing only on `matcher` misses of the distribution's
   own data. The summary gets a column "upstream" so its count is watched.

## 3. Questions for the owner

1. **Report it at all, as Possible?** (Recommended.) It tells the operator about known
   fixed CVEs the distribution has not yet announced. The cost is a finding the operator
   often cannot act on except by waiting or rebuilding. The alternative is to show only the
   count in the SSH table, without findings.
2. **RHSA only?** (Recommended.) The RHBA/RHEA rows found so far were an enhancement and an
   older-stream bugfix.
3. **The older-stream rule (point 2.3)?** (Recommended.) Otherwise an `el9_2` row on a 9.4
   host becomes a false finding when the host's own build already carries the fix under
   another number.
4. **Also for RHEL hosts' "no data" cases?** No. RHEL already reads its own data. This note
   is only about the rebuilds.

## 4. Not verified

- Whether gmp, pixman, shim, sos, cloud-init and ncurses at Red Hat's fixed versions are in
  Rocky's/Alma's repositories today. The finding text avoids claiming it either way.
- How many hits a host that is kept up to date gets. The four images are 1-2 years old.
  An upgraded host should get close to none, since its packages are past most rows.

## 5. As built (2026-12-10)

- **The older-stream rule was dropped.** It assumed that a fixed version ending `el9_2`
  on a 9.4 host comes from an EUS stream. The `redhat` adapter stores only RHEL's main
  stream: `Red Hat:enterprise_linux:9::baseos`, with no minor release, while EUS
  ecosystems name one and are skipped (`_redhat_release`). An `elN_M` suffix names the
  minor release the build was made on, not a stream. RHEL 9's current shim is
  `15.8-4.el9_3` (RHSA-2024:1903), and a 9.4 host gets that build too. The rule dropped
  that real hit. The nss row it was meant for is an RHBA, and the RHSA-only rule already
  leaves it out.
- **Replayed on the real-world inventories** (run 48420222079, exports of 2026-12-10),
  with `lab/realworld/compare.py`:

| Host | Fallback findings | dnf lists them too |
|---|---|---|
| Rocky 8.9 | 4: gmp, pixman, shim, sos | gmp, pixman |
| Rocky 9.4 | 2: cloud-init, shim | none |
| Alma 8.9 | 0 | - |
| Alma 9.4 | 1: ncurses | none |

- **Report:** the SSH table's update cell gives "N fixed upstream (Red Hat)" when Red Hat's
  data was read. The matching record has `upstream_fixes`, which is null when it was not
  read.
- **Diff:** rule SU in `report/diff.py`.
- **Real-world check:** the Rocky and Alma jobs sync `redhat`. The summary gets a "Red Hat
  fallback" line, and a data gap the fallback covers is marked.
