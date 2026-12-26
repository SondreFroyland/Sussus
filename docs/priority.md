# Priority: which finding to look at first

Every finding gets a priority from 0 to 100 (or none, when it is unrated), and
reports, `diff` and the scan summary list findings by it. The code is
`src/sussus/findings/priority.py`; this page explains the formula, shows it on
lab data and lists what it cannot do.

## The formula

```
C = CVSS base score / 10                 (no CVSS: the midpoint of the severity band)
E = EPSS probability                     (no EPSS: E = C)

in CISA KEV, confirmed:      priority = 95 + 5 * C
in CISA KEV, not confirmed:  priority = 90 + 5 * C
otherwise:                   priority = 90 * (0.5 * E + 0.5 * C)
```

"Confirmed" is the finding's confidence: a check saw the flaw (`smb-ms17-010`
found EternalBlue), or the authenticated SSH stage compared the distribution's own
fixed version with the installed package (`ssh-package-update`,
`kernel-reboot-pending`), or Microsoft's with the build and the .NET Framework update of a
Windows host (`windows-update-missing`, `windows-dotnet-missing`). A Windows host that takes
hotpatches, or whose package list does not show what it takes, gets a `probable`
`windows-update-missing`; `windows-dotnet-missing` is `probable` when the registry did not say
which version of .NET Framework runs. Network version matches (`cve-version-match`, the Windows
KEV guesses) are `possible` (or `probable`). Both use the lower band. Until 2026-12-07
every KEV finding scored `90 + 10 * C`; see "What was tuned".

The result is rounded to one decimal. Severity band midpoints, used when a
finding has a severity but no CVSS 3.1/4.0 score: Critical 9.5, High 8.0,
Medium 5.5, Low 2.0, Info 0.0.

Sort order (`sort_key`): priority, highest first; then confidence
(`confirmed`, `probable`, `possible`); then the finding id, so the order is
stable from run to run.

Unrated findings have no priority (`None`): "unrated" ("ikke vurdert") in the
HTML report, "n/a" in the scan summary, `null` in JSON and an empty cell in
CSV. They sort at a fixed position:

- not in KEV: just below a High finding with CVSS 7.0 and no EPSS (position 62.999);
- in KEV: just below a KEV finding with CVSS 7.0 in its band (position 98.499
  when confirmed, 93.499 otherwise).

## Why each part exists

- **KEV first (90 to 100).** CISA's Known Exploited Vulnerabilities list is
  evidence that the CVE is exploited in practice. Every non-KEV finding scores
  at most 90, so any KEV finding outranks any non-KEV one.
- **Inside KEV, confirmed before guessed (95 to 100, then 90 to 95).** One old
  Windows build brings a dozen remote KEV guesses at once, most of them scored
  9.8 or 10. With a single KEV band a confirmed EternalBlue (9.8) ranked below
  Zerologon and SIGRed guesses (10.0) on the same host. CVSS orders the
  findings inside each band.
- **EPSS and CVSS weigh the same (0 to 90).** EPSS estimates how likely
  exploitation activity is in the next 30 days; CVSS describes how bad it is
  when it happens. Half and half keeps a 9.8 nobody exploits (EPSS 0.005,
  about 44) below a 7.5 that is attacked everywhere (EPSS 0.89, about 74).
- **E = C when there is no EPSS.** Configuration findings (Redis without
  authentication, an exposed `.env`) have no CVE and so no EPSS. Treating the
  missing EPSS as 0 would push an open database below every CVE with a little
  EPSS. Using C keeps them on their CVSS: `priority = 90 * C`. The plugin's
  CVSS vector already says "network, no privileges, no interaction", which is
  what an exploitation-likelihood signal would say about an open service.
- **Band midpoint when there is no usable CVSS.** End-of-life findings (High
  by policy) and CVEs scored only in CVSS 2.0 or 3.0 still have a severity;
  the midpoint places them in the middle of their band instead of at 0.
- **Unrated is not low.** A CVE without a score is "we do not know", not "low
  risk". It sorts after a High without EPSS and never below Low. A KEV entry
  without a score stays in the KEV range: KEV is the stronger signal.
- **Outside KEV, confidence only breaks ties.** A `possible` match on an
  actively exploited CVE still deserves an early look (it stays above every
  non-KEV finding); multiplying by confidence would bury it below confirmed
  hardening items. Confidence is shown next to every finding so the reader can
  judge.

## Worked examples (lab data)

Values from the lab scans described under "Data used" below.

| Finding | KEV | CVSS | EPSS | Calculation | Priority |
|---|---|---|---|---|---|
| SMBv1 server is missing MS17-010 (EternalBlue), `confirmed` (a test DC, 2026-12-07) | yes | 9.8 | not used in KEV | 95 + 5 * 0.98 | 99.9 |
| Apache 2.4.49 path traversal (CVE-2021-41773), `possible` | yes | 9.8 | 0.99992 | 90 + 5 * 0.98 | 94.9 |
| nginx 1.18, HTTP/2 Rapid Reset (CVE-2023-44487), `possible` | yes | 7.5 | 0.99999 | 90 + 5 * 0.75 | 93.8 |
| Docker Engine API without authentication, `confirmed` | no | 10.0 | none | 90 * 1.00 | 90.0 |
| Redis without authentication, `confirmed` | no | 9.8 | none | 90 * 0.98 | 88.2 |
| OpenSSH 9.2p1 Debian, regreSSHion (CVE-2024-6387), `possible` | no | 8.1 | 0.99506 | 90 * (0.4975 + 0.405) | 81.2 |
| nginx 1.18 end of life, `probable` | no | none (High) | none | 90 * 0.80 | 72.0 |
| `.env` file exposed by the web server, `confirmed` | no | 7.5 | none | 90 * 0.75 | 67.5 |
| nginx 1.18 resolver flaw (CVE-2021-23017), `possible` | no | 7.7 | 0.53461 | 90 * (0.2673 + 0.385) | 58.7 |
| Apache mod_rewrite use-after-free (CVE-2026-56154), `possible` | no | 9.8 | 0.00556 | 90 * (0.0028 + 0.49) | 44.4 |
| Missing HTTP security headers, `confirmed` | no | 3.1 | none | 90 * 0.31 | 27.9 |
| Web server default page, `confirmed` | no | none (Info) | none | 90 * 0.0 | 0.0 |
| A CVE with no score yet (constructed, see below) | no | none | any | not scored | none, sorts at 62.999 |

The unrated row is constructed: the lab scan produced no unrated finding. A
CVE that NVD has not analysed and whose CNA gave no CVSS (common for new
records) would land there: below every finding scoring 63 or more and above
everything below that, whatever its EPSS. In the lab ordering below that is
between rank 54 (65.0) and rank 55 (62.8).

## Lab ordering

359 findings: 239 CVE and end-of-life findings plus 120 check findings (see
"Data used"). The lab exposes the Apache 2.4.49 host on IPv4 and IPv6, so most
CVE rows appear twice; the table keeps both, as the report does.

Top 15:

| # | Priority | Severity | Confidence | Plugin | Finding |
|---|---|---|---|---|---|
| 1 | 94.9 | critical | possible | cve-version-match | CVE-2021-42013, Apache 2.4.49 path traversal/RCE (KEV), IPv6 |
| 2 | 94.9 | critical | possible | cve-version-match | CVE-2021-41773, Apache 2.4.49 path traversal (KEV) |
| 3 | 94.9 | critical | possible | cve-version-match | CVE-2021-41773, same host, IPv6 |
| 4 | 94.9 | critical | possible | cve-version-match | CVE-2021-42013 |
| 5 | 94.5 | critical | possible | cve-version-match | CVE-2024-38475, Apache mod_rewrite (KEV) |
| 6 | 94.5 | critical | possible | cve-version-match | CVE-2024-38475, IPv6 |
| 7 | 94.0 | high | possible | cve-version-match | CVE-2026-123158, OpenSSH sshd with musl libc (KEV), Debian package |
| 8 | 93.8 | high | possible | cve-version-match | CVE-2023-44487, HTTP/2 Rapid Reset on nginx 1.18 (KEV) |
| 9 | 90.0 | critical | confirmed | docker-api-exposed | Docker Engine API without authentication |
| 10 | 88.2 | critical | confirmed | redis-no-auth | Redis without authentication |
| 11 | 88.2 | critical | confirmed | mongodb-no-auth | MongoDB without authentication |
| 12 | 88.2 | critical | confirmed | http-admin-panel | Tomcat Manager without authentication |
| 13 | 88.2 | critical | confirmed | elasticsearch-no-auth | Elasticsearch without authentication |
| 14 | 88.2 | critical | confirmed | vnc-no-auth | VNC without authentication |
| 15 | 87.5 | critical | possible | cve-version-match | CVE-2021-44790, Apache multipart buffer overflow (EPSS 0.97) |

Further down: ranks 16 to 20 are Apache and OpenSSH CVEs with EPSS 0.80 to
0.995 (87.5 to 80.0), then Memcached without authentication (77.4, rank 21),
the two end-of-life findings (72.0), and the exposed backups, `.git` and `.env`
files (67.5, from rank 29). Confirmed Medium findings sit between 61.2
(Telnet) and 37.8 (self-signed certificate); missing headers, HSTS and cookie
flags at 27.9.

Bottom 5:

| # | Priority | Severity | Confidence | Plugin | Finding |
|---|---|---|---|---|---|
| 355 | 0.0 | info | confirmed | http-default-page | Web server default page (Tomcat) |
| 356 | 0.0 | info | confirmed | http-default-page | Web server default page (Apache, IPv6) |
| 357 | 0.0 | info | probable | web-app-versions | WordPress 5.8.1 announced |
| 358 | 0.0 | info | probable | web-js-libraries | JavaScript library moment 2.24.0 |
| 359 | 0.0 | info | probable | web-app-versions | PHP 7.2.34 announced |

The inventory rows (WordPress, moment, PHP) are Info because that scan had no
vulnerability database; with one, their CVEs are separate findings with their
own score.

### Is the order sensible?

Mostly yes:

- The planted, exploited Apache 2.4.49 flaws are first. That host runs the
  upstream build (no distribution suffix), so these matches are real.
- Every unauthenticated data store or control interface (Docker API, Redis,
  MongoDB, Tomcat Manager, Elasticsearch, VNC) follows directly after the KEV
  block, above every non-KEV CVE. Memcached is rank 21: its vector scores
  C:H/I:L/A:L (8.6) rather than full impact.
- Missing headers, HSTS and cookie flags are near the bottom (27.9), below
  every confirmed Medium; only Info findings and Medium or Low CVEs with low
  EPSS (49 rows) are lower.
- Version-only matches do not drown the confirmed findings: 237 CVE rows in
  total, but only 6 non-KEV CVE rows (4 distinct CVEs: CVE-2021-44790,
  CVE-2023-25690, CVE-2024-6387, CVE-2023-38408) rank above the first
  confirmed High configuration finding (Memcached without authentication,
  77.4, rank 21), and 11 (7 distinct CVEs) above the first exposed-file
  finding (67.5, rank 29). 49 CVE rows score below the missing-headers
  findings.

Where it is debatable (kept as is, see "Known limits"):

- **Back-ported distribution packages.** The lab's Debian OpenSSH 9.2p1 (a
  deliberate back-port case) produces 41 `possible` matches. 37 of them score
  45.5 or less. Three with very high EPSS rank above confirmed Memcached or
  the exposed `.env` (CVE-2024-6387 81.2, CVE-2023-38408 80.0, an ssh-agent
  flaw; CVE-2023-48795 68.9), and a KEV CVE described as affecting musl-libc
  builds is rank 7 on a Debian (glibc) package. Debian back-ports fixes
  without changing the upstream version, so these may already be fixed. The
  matcher says so in the evidence ("looks distribution-packaged"), but the
  score cannot see it.
- **KEV beats configuration.** HTTP/2 Rapid Reset (a denial of service,
  matched on the version alone, on port 80) outranks an open Docker API,
  which is root on the host. That is the price of the KEV-first rule.
- **End of life above data exposure.** "nginx 1.18 is end-of-life" (High by
  policy, midpoint 72.0) ranks above a confirmed exposed `.env` (CVSS 7.5,
  67.5).

## What was tuned

The formula and its weights are unchanged: on the lab data the open data
stores and control interfaces land right after the KEV block, the planted
CVEs lead, and hardening items sit at the bottom. The debatable cases above
come from what the inputs can express (EPSS is per CVE, not per host;
back-porting is only a text note), not from the weights; changing weights
would move every finding to fix three.

One change, found by reading the code rather than from the lab data (the lab
scan had no unrated finding): an unrated finding that is in KEV used to sort
at 62.999 like any unrated finding, below every non-KEV finding scoring 63
or more, which broke "a KEV finding always outranks a non-KEV one". It now
sorted at 96.999, just below a KEV finding with CVSS 7.0 (since the second
change below: 98.499 when confirmed, 93.499 otherwise). Its priority is still
`None`. Test: `tests/unit/test_findings.py::TestPriority`.

Second change (2026-12-07, after the first scan of a test Windows domain
controller): the KEV range was split by confidence, `95 + 5 * C` for confirmed
findings and `90 + 5 * C` for the rest (it was `90 + 10 * C`). That scan's 15
top rows were all `possible` Windows KEV guesses (99.8 and 100.0) while the
confirmed EternalBlue was below them; check findings also had no KEV flag then
(now looked up for every finding with CVEs). The lab ordering above keeps its
order: its KEV rows are all `possible`, and only their numbers changed (99.8 to
94.9, 99.1 to 94.5, 98.1 to 94.0, 97.5 to 93.8). Test:
`tests/unit/test_findings.py::TestPriority::test_a_confirmed_kev_finding_outranks_every_kev_guess`.

## Known limits

- **No EPSS for configuration findings.** E = C means a configuration
  finding's likelihood is its CVSS, a judgement in the plugin's vector, not a
  measured probability. Two configuration findings are ordered by CVSS alone.
- **EPSS is per CVE, not per host.** A `possible` match on a back-ported
  package carries the CVE's full EPSS. Confidence does not lower it (see
  below), so a high-EPSS CVE on a patched distribution package can outrank a
  confirmed configuration finding. Read the confidence column and the
  "distribution-packaged" note before acting on a `possible` row.
- **Which CVSS score.** ARCHITECTURE.md section 13 says "v4.0 preferred, else
  v3.1". The code takes the highest base score among all stored CVSS 3.1 and
  4.0 metrics, from any source, while the severity shown comes from the
  matcher's preferred metric (most trusted source first, then v4.0 before
  v3.1). In the lab data the two differ for 7 of 237 CVE findings, and for 3
  the score's band is higher than the severity shown (for example a High from
  NVD's 7.5 scored with CISA ADP's 9.1: 41.7 instead of 34.5). Scores of
  CVSS 3.0 and 2.0 are not stored, so a CVE scored only in those versions uses
  its band midpoint (an NVD 2.0 "Critical" counts as 9.5).
- **Confidence only as a tie-breaker outside KEV.** Deliberate (a `possible`
  KEV match stays above every non-KEV finding), but it means non-KEV `possible`
  and `confirmed` findings with the same inputs score the same. Inside KEV,
  `probable` counts as a guess.
- **Unrated is a fixed position.** It sits below a High without EPSS, which
  in the lab data is above 143 Critical and High CVE rows whose low EPSS pulls
  them under 63. "After the High band" holds for findings without EPSS, not
  for all of them. The unrated finding's own EPSS is ignored.
- **Duplicates per address.** A host with IPv4 and IPv6 addresses gets one
  finding per address; the priority does not merge them.

## Data used

- CVE and end-of-life findings: `lab/work/demo/LAB-LOCAL-001/engagement.sqlite`,
  scan `ad338e458308` (Nmap engine, 2026-12-02 17:46 UTC, phase 3 lab scan with
  the synced database, 239 findings, all `cve-version-match` or
  `software-eol`).
- Check findings: the first scan in `lab/work/phase4-findings.txt` (scan
  `36072a6d9adf`, the Nmap scan of the phase 4 lab run; the SMB and RDP checks
  only run under Nmap). That file has no scores, so each finding was rebuilt
  with the CVSS vector from its plugin's metadata, plus the two
  per-observation vectors (Tomcat Manager, `probable` CORS). The phase 4
  scans had no vulnerability database, so they contain no CVE matches.
- The two scans were merged and sorted with `priority()` and `sort_key()`;
  the combined ordering is therefore synthetic across two scans of the same
  lab. The phase 4 scan database itself could not be copied out: the scanner
  container had been recreated and no longer held it.
