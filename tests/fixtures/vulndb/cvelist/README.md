# CVE List V5 fixtures

Recorded on **2026-12-02** (about 13:00–13:10 UTC) from the official CVE List repository,
<https://github.com/CVEProject/cvelistV5>. Nothing here is hand-written: every file is a real
record or manifest. Record files are byte-identical to what was served (LF line endings, no
re-serialisation). Only `deltaLog.excerpt.json` is trimmed, as described below.

Records change over time. If a parser test disagrees with the live record, compare
`cveMetadata.dateUpdated` first.

## Records

| File | Fetched from | Trimmed | Why it is here |
|---|---|---|---|
| `CVE-2021-41773.json` | <https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/41xxx/CVE-2021-41773.json> | No | Lab product (Apache HTTP Server 2.4.49). `dataVersion` 5.1. CNA version is the free-text string `Apache HTTP Server 2.4 2.4.49` (no range, no `versionType`); CNA metric is only `other` (`type: "unknown"`); carries `x_legacyV4Record`. Two ADP containers: "CVE Program Container" and "CISA ADP Vulnrichment", the latter with `cvssV3_1`, `other.type = "ssvc"` and `other.type = "kev"`. |
| `CVE-2024-3400.json` | <https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/3xxx/CVE-2024-3400.json> | No | CNA `cvssV3_1` (with `format` and `scenarios`) and structured versions: `defaultStatus`, `lessThan`, `versionType: "custom"`, `changes[]`, and single-version entries. CISA ADP container with SSVC, KEV and an `affected[]` block with `cpes` (CPE added by CISA before 2024-12-10). |
| `CVE-2024-6387.json` | <https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/6xxx/CVE-2024-6387.json> | No | Lab product (OpenSSH). `dataVersion` 5.2. First `affected` entry has no `vendor`/`product`, only `collectionURL` + `packageName`; other entries use `versionType: "rpm"`, `lessThan: "*"` and CPE 2.2 strings in `cpes`. CNA metrics: `cvssV3_1` plus `other` ("Red Hat severity rating"). Three ADP containers: CISA (SSVC only), CVE Program Container, and an untitled supplier ADP (`shortName` `siemens-SADP`, `x_adpType`) with its own `affected[]`. |
| `CVE-2021-23017.json` | <https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/23xxx/CVE-2021-23017.json> | No | Lab product (nginx). No `metrics` anywhere in the record (must come out as "unrated"), vendor `n/a`, one free-text sentence as the version. Only the CVE Program Container as ADP. |
| `CVE-2026-141596.json` | member `deltaCves/CVE-2026-141596.json` of <https://github.com/CVEProject/cvelistV5/releases/download/cve_2026-12-02_1200Z/2026-12-02_delta_CVEs_at_1200Z.zip> (same record as `cves/2026/141xxx/CVE-2026-141596.json` in the repository) | No | CNA `cvssV4_0` and `cvssV3_1` side by side, `cpeApplicability` (NVD-style `nodes[].cpeMatch[]` with `versionEndIncluding`), `packageURL` (5.2 field), semver range starting at `"0"` with `lessThanOrEqual`. No ADP container. Non-ASCII text in `credits`. |
| `CVE-2026-141992.json` | member `deltaCves/CVE-2026-141992.json` of the same delta zip | No | `state: "REJECTED"`: `cveMetadata.dateRejected`, no `datePublished`; the CNA container has only `rejectedReasons` and `providerMetadata`. |

## Sync manifests

| File | Fetched from | Trimmed |
|---|---|---|
| `delta.json` | <https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json> | No. Note that raw.githubusercontent.com answered with `Cache-Control: max-age=300`; this copy has `fetchTime` 12:44:40Z although `deltaLog.json` already had a 12:58:24Z entry. |
| `deltaLog.excerpt.json` | first 6000 bytes of <https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json> (HTTP Range request; the whole file was 24 854 745 bytes) | **Yes.** Only the first (newest) entry of the top-level array is kept and the array is closed again. The entry itself is complete; it was re-serialised with two-space indentation. |

## Not stored here

- The baseline zip (`2026-12-02_all_CVEs_at_midnight.zip.zip`, 680 914 918 bytes) and the delta
  zip (658 786 bytes, 410 records) are not in the repository. A zip fixture for the adapter test
  should be built from the records above with the same layout: outer zip with the single member
  `cves.zip`; inner members `cves/<year>/<N>xxx/CVE-<year>-<number>.json`; delta zip members
  `deltaCves/CVE-<year>-<number>.json`.

## Terms

The CVE List is used under the CVE Program Terms of Use, <https://www.cve.org/Legal/TermsOfUse>
(read 2026-12-02). They permit copying and redistribution on the condition that the copyright
designation and the licence are reproduced in the copy, so both follow here.

> Copyright © 1999-2026, The MITRE Corporation.
>
> CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge,
> royalty-free, irrevocable copyright license to reproduce, prepare derivative works of,
> publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and
> Exposures (CVE™). Any copy you make for such purposes is authorized provided that you
> reproduce MITRE's copyright designation and this license in any such copy.

The CISA ADP data inside the records is also published in
<https://github.com/cisagov/vulnrichment>, whose `LICENSE` file is CC0 1.0 Universal.

## Release listing (added with the adapter)

| File | Fetched from | Trimmed |
|---|---|---|
| `releases.sample.json` | <https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=2>, 2026-12-02 about 16:35 UTC (one unauthenticated request) | **Yes.** Of each release only `tag_name`, `name`, `published_at` and `assets` are kept, and of each asset only `name`, `size`, `digest` and `browser_download_url`; values are unchanged. Dropped release keys: `assets_url`, `author`, `body`, `created_at`, `draft`, `html_url`, `id`, `immutable`, `node_id`, `prerelease`, `tarball_url`, `target_commitish`, `updated_at`, `upload_url`, `url`, `zipball_url`. Dropped asset keys: `content_type`, `created_at`, `download_count`, `id`, `label`, `node_id`, `state`, `updated_at`, `uploader`, `url`. |

This is where the adapter's release-list field names (`tag_name`, `assets[].name`, `size`,
`digest`) were checked. The adapter builds download URLs from the tag and the asset name and
does not read `browser_download_url`; the sample shows that the two agree.

## Records added after the adapter review

Both are members of
<https://github.com/CVEProject/cvelistV5/releases/download/cve_2026-12-01_at_end_of_day/2026-12-01_delta_CVEs_at_end_of_day.zip>
(3 714 112 bytes, sha256 `e4e44ec5…dc7108`), downloaded on 2026-12-02 through the adapter's own
sync client during the review. Byte-identical to the zip members, not trimmed.

| File | Member | Why it is here |
|---|---|---|
| `CVE-2026-116225.json` | `deltaCves/CVE-2026-116225.json` | Erlang/OTP. Three `affected` entries with the same CPE; every affected range is `lessThan: "*"` and is closed only by `changes[]` (three `unaffected` points, one per release branch), with `versionType` `otp` and `git`. Without `changes[]` every fixed release would be read as affected. |
| `CVE-2026-125615.json` | `deltaCves/CVE-2026-125615.json` | Movable Type. `defaultStatus: "affected"` next to a `versions[]` that lists only the fixed releases as `unaffected`: the default is the only statement that anything is affected. No `cpes`, no `versionType`. |
