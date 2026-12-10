# Report: one summary per host for missing package updates (design note)

Status: **draft for the owner's approval** (2026-12-10).

## 1. The problem

An authenticated SSH scan gives one `ssh-package-update` finding per source package. The
real-world check's never-upgraded cloud images (run 48420222079) got:

| Host | Findings | Of these package updates | KEV | EPSS >= 0.1 | Package updates in the top 10 |
|---|---|---|---|---|---|
| Rocky 8 | 90 | 86 | 4 | 13 | 6 |
| Rocky 9 | 85 | 84 | 4 | 9 | 9 |
| Alma 8 | 95 | 91 | 4 | 14 | 6 |
| Alma 9 | 85 | 84 | 4 | 10 | 9 |

These counts are without NVD data, so every package finding is `unrated`. With a synced
database they get ratings, and most land at Medium or High.

On a network of ten such hosts, the HTML report's findings section has about 900 articles.
Each says "install the update". The one action that fixes all of them, "upgrade the host",
is not stated anywhere. The summary tiles count each package as a finding, so one old
host outweighs a domain controller with EternalBlue in the "High" tile.

## 2. Proposal

1. **A summary block per host** at the top of the report's SSH section, and in that host's
   entry under "Hosts":
   - "127.0.0.1 (Rocky Linux 8.9): 86 packages lack security updates. 4 of them are on
     CISA's KEV list (freetype, …), 13 have an EPSS of at least 0.1, and the highest
     rating is High.";
   - one remediation: `dnf upgrade --security` (dnf), `apt-get update && apt-get
     upgrade` (apt; `--only-upgrade` per package is in each finding), or `apk upgrade`
     (apk);
   - "then reboot" if `kernel-reboot-pending` is present or a kernel package is among
     them;
   - the five packages that rank highest, linked to their findings.
2. **The findings section folds a host's package findings.** The findings that are KEV,
   have an EPSS of at least 0.1, or rank in the report's top list keep their full articles.
   The rest go into one `<details>` element per host, titled "82 more package updates on
   127.0.0.1", each still a full article with its own anchor, so links and finding ids keep
   working.
3. **Counts.** The tiles keep counting findings as today, so totals still match JSON and
   CSV. A line under the tiles adds "of these, N are missing package updates on M hosts".
   The "Top findings" list is unchanged; ranking is `docs/priority.md`'s job, and KEV
   packages belong in it.
4. **JSON and CSV** keep one row per finding. JSON gets `ssh_hosts[].package_summary`
   (counts, KEV names, the command), documented in `docs/report-format.md`.
5. **Diff** is unchanged: it compares findings, and the summary is derived from them.
6. **Thresholds are constants** (`report/html.py`): EPSS 0.1, five packages listed. They
   are not engagement settings.

## 3. Questions for the owner

1. **Fold the rest of the findings into `<details>` (2.2)?** (Recommended.) The alternative
   is to keep every article open and only add the summary. That is simpler, but the report
   stays 900 articles long.
2. **The EPSS limit of 0.1 for keeping an article open?** (Recommended.) It keeps roughly
   1 in 7 package findings open in the hosts above.
3. **`dnf upgrade --security` as the one command for the RHEL family?** (Recommended.) It
   installs exactly what the advisories name. The Debian family has no such switch without
   unattended-upgrades, so the command there is the full `apt-get upgrade`, and the summary
   says so.

## 4. Not verified

- How the folded HTML prints (`<details>` is closed on paper in Chromium). The print
  stylesheet would open it. This is to be checked in headless Chromium with a PDF.
