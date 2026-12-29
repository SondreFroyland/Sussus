# NVD fixtures (CVE API 2.0, CPE Match Criteria API 2.0, JSON 2.0 feeds)

Recorded on **2026-12-02** (13:04–13:10 UTC) with `curl`, unauthenticated (no API key),
generic User-Agent. These are real responses, not hand-written.

The JSON bodies are byte-for-byte what the server returned (single line, UTF-8, no trailing
newline). Nothing inside them was edited. "Trimmed" below always means the *request* asked
for a small result, not that records were cut out afterwards.

| File | Request URL | Trimming |
|---|---|---|
| `cve_CVE-2021-41773.json` | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-41773` | None, full response. `vulnStatus` `Analyzed`; NVD Primary CVSS 3.1 + CVSS 2, `ssvcV203`, KEV fields (`cisaExploitAdd` ...), `affected`, 4 configurations, 59 references. |
| `cve_CVE-2024-6387_openssh_ranges.json` | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-6387` | None, full response (44 kB). `vulnStatus` `Modified`. `cpeMatch` entries for `cpe:2.3:a:openbsd:openssh:*` with `versionEndExcluding` (4.4) and `versionStartIncluding`/`versionEndIncluding` (8.6–9.8); also configurations with a top-level `"operator": "AND"` (firmware `vulnerable: true` + hardware `vulnerable: false`). It has no `versionStartExcluding` (that key is rare: 1 of 1980 `cpeMatch` entries in the page sampled that day). |
| `cve_CVE-2026-140084_deferred.json` | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-140084` | None, full response. Un-enriched 2026 CVE: `vulnStatus` `Deferred` (shown as "Not Scheduled" on the website), no `configurations`, only a CNA `cvssMetricV40` with `type` `Secondary`, CNA `affected` data with a `lessThan` range. |
| `cves_lastmod_2026-12-01_page3.json` | `https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=2026-12-01T00:00:00.000Z&lastModEndDate=2026-12-02T00:00:00.000Z&resultsPerPage=3&startIndex=0` | Requested with `resultsPerPage=3`; `totalResults` is 2062, so this is the first 3 of 2062 records (ordered by `published` ascending). |
| `cpematch_cveId_CVE-2021-41773.json` | `https://services.nvd.nist.gov/rest/json/cpematch/2.0?cveId=CVE-2021-41773` | None, full response (7 match strings). |
| `cpematch_matchCriteriaId_F45F69D6_openssh_range.json` | `https://services.nvd.nist.gov/rest/json/cpematch/2.0?matchCriteriaId=F45F69D6-7E32-4483-9EFC-63697CDDD22C` | None, full response: one range match string (OpenSSH 8.6–9.8, taken from CVE-2024-6387) with its 27 expanded `matches`. |
| `feed_running_on_a_system.json` | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.json.gz` for 2014, 2025 and 2026, fetched 2026-12-29 | Three whole records, cut out of the year feeds by a script and written on one line; no value was changed: `CVE-2014-7874` (a node that is itself an `AND`, HP-UX in it `vulnerable: true`), `CVE-2025-14174` (Chrome: one range on macOS, another on Linux and Windows) and `CVE-2026-102490` ("Docker or Linux" beside the program). |
| `feed_nvdcve-2.0-modified.meta` | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta` | Whole file. The server sends CRLF line endings; converted to LF here because `.gitattributes` forces LF. A parser must accept both. |
| `error_responses.txt` | see below | Response *headers* of six rejected requests (all bodies were empty, `Content-Length: 0`). `Set-Cookie` and `CF-RAY` lines removed, CRLF converted to LF, otherwise as received. |

## Requests behind `error_responses.txt`

All returned **HTTP 404 with an empty body**; the reason is in the `message` response header.

| Section | Request | `message` header |
|---|---|---|
| `range` | `.../cves/2.0?lastModStartDate=2026-08-01T00:00:00.000Z&lastModEndDate=2026-11-30T00:00:00.000Z&resultsPerPage=1` (121 days) | `Date range cannot exceed 120 days.` |
| `rpp` | `.../cves/2.0?cveId=CVE-2021-41773&resultsPerPage=2001` | `resultsPerPage parameter cannot exceed 2000.` |
| `noend` | `.../cves/2.0?lastModStartDate=2026-12-01T00:00:00.000Z&resultsPerPage=1` | `Both lastModStartDate and lastModEndDate are required when either is present.` |
| `offset_plain` | `.../cves/2.0?lastModStartDate=2026-12-01T01:00:00.000+01:00&lastModEndDate=2026-12-02T01:00:00.000+01:00&resultsPerPage=1` (literal `+`, not `%2B`) | `Invalid ISO 8601 date/time format, see documentation.` |
| `date_only` | `.../cves/2.0?lastModStartDate=2026-12-01&lastModEndDate=2026-12-02&resultsPerPage=1` | `Invalid ISO 8601 date/time format, see documentation.` |
| `match_rpp501` | `.../cpematch/2.0?resultsPerPage=501` | `resultsPerPage parameter cannot exceed 500.` |

(`...` = `https://services.nvd.nist.gov/rest/json`.)

## Not recorded

- No rate-limit response: the limit was never hit (requests were spaced 7 s apart), so the
  status code and headers of a throttled request are unknown.
- No request with an API key.
- No bulk feed file. On 2026-12-02 only `.meta` files, `HEAD` requests and the first 32–64 kB (HTTP Range)
  of `nvdcve-2.0-modified.json.gz` and `nvdcpematch-2.0.tar.gz` were read to learn the layout;
  nothing from them is stored here except the one `.meta` file. The three records above came
  from the year feeds later.

## Terms

NVD asks services that use the API to display: "This product uses the NVD API but is not
endorsed or certified by the NVD." (<https://nvd.nist.gov/developers/terms-of-use>; the
wording on <https://nvd.nist.gov/developers/start-here> is "uses data from the NVD API").
