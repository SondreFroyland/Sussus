# OSV fixtures (npm ecosystem)

Recorded on **2026-12-02** from the public OSV data export bucket
(`gs://osv-vulnerabilities`, served over HTTPS by `storage.googleapis.com`).
Nothing here is hand-written. Requests were unauthenticated, with a generic User-Agent.

| File | Source URL | Trimming |
|---|---|---|
| `GHSA-gxr4-xjj5-5px2.json` | <https://storage.googleapis.com/osv-vulnerabilities/npm/GHSA-gxr4-xjj5-5px2.json> | None. Byte-exact (11 086 bytes, MD5 `d69f0571a7d8b0acb4b41c1e1ef95f32`, equal to the object's ETag; object `Last-Modified: Thu, 10 Sep 2026 04:01:42 GMT`). |
| `GHSA-m9gf-397r-hwpg.json` | <https://storage.googleapis.com/osv-vulnerabilities/npm/GHSA-m9gf-397r-hwpg.json> | None. Byte-exact (1 967 bytes, MD5 `afc163a1a09b699f98247bae6288f7a3`, equal to the object's ETag; object `Last-Modified: Thu, 10 Sep 2026 04:02:08 GMT`). |
| `modified_id.head.csv` | <https://storage.googleapis.com/osv-vulnerabilities/npm/modified_id.csv> | First 20 lines only. The full file was 8 855 066 bytes / 233 477 lines (ETag `115ee1bee5490f1406656d32b6219d8c`, `Last-Modified: Wed, 02 Dec 2026 12:49:12 GMT`). |
| `modified_id.tail.csv` | same file as above | Last 10 lines only (the oldest entries). |

## What the records show

- `GHSA-gxr4-xjj5-5px2` — jQuery XSS, aliases `CVE-2020-11022` and `BIT-drupal-2020-11022`.
  Seven `affected[]` entries, only the first of which is `ecosystem: "npm"` (the others are
  NuGet, RubyGems, Maven and Packagist). The npm entry has one `SEMVER` range
  (`introduced 1.12.0`, `fixed 3.5.0`) and **no `versions` key**; the `ECOSYSTEM` entries carry
  enumerated `versions`. One of the Packagist entries has an
  `affected[].database_specific.last_known_affected_version_range`.
- `GHSA-m9gf-397r-hwpg` — AngularJS, alias `CVE-2024-8372`. One npm `SEMVER` range with a
  pre-release `introduced` (`1.3.0-rc.4`) and a `last_affected` (`1.8.3`) instead of `fixed`.
  Two `severity[]` entries (`CVSS_V3` and `CVSS_V4`).
- Both records say `"schema_version": "1.9.0"` and were identical (as parsed JSON) to what
  `https://api.osv.dev/v1/vulns/<id>` returned at the same time.
- `modified_id.*.csv` — `<RFC 3339 timestamp>,<id>`, newest first, no header. Timestamps
  have no fractional part or up to nine fractional digits (6-, 8- and 9-digit values were
  seen in the full file). For the two records above, the timestamp in the full index was
  equal to the record's own `modified` field.

## Licence

Both records originate from the GitHub Advisory Database, which is licensed
[CC-BY 4.0](https://github.com/github/advisory-database/blob/main/LICENSE.md). Source:
<https://github.com/advisories/GHSA-gxr4-xjj5-5px2> and
<https://github.com/advisories/GHSA-m9gf-397r-hwpg>. The files are unmodified.
