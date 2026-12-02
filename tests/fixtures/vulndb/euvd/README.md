# EUVD fixtures

Recorded responses from the ENISA European Vulnerability Database (EUVD), fetched on
**2026-12-02** between 13:02 and 13:10 UTC with `curl`, no API key, no custom headers.

Source: ENISA, European Vulnerability Database, <https://euvd.enisa.europa.eu/>.
API base URL: `https://euvdservices.enisa.europa.eu`. API documentation:
<https://euvd.enisa.europa.eu/apidoc> (rendered by JavaScript from
<https://raw.githubusercontent.com/enisaeu/euvd-docs-public/main/apidoc.md>).

Reuse of ENISA material is governed by the ENISA legal notice
(<https://www.enisa.europa.eu/about-enisa/legal-notice/legal-notice>, section 1.2:
reproduction allowed when the source is acknowledged). Records also contain text that
comes from third parties (CVE descriptions, GitHub advisories, vendor and CSIRT
advisories); ENISA's notice does not cover that text. No EUVD-specific data licence was
found. The documentation repository itself forbids reuse of its contents, so none of the
documentation text is stored here.

| File | Exact URL | Trimmed? |
|---|---|---|
| `enisaid_CVE-2021-41773.json` | `https://euvdservices.enisa.europa.eu/api/enisaid?id=CVE-2021-41773` | No. Full response body, byte for byte (19 824 bytes, HTTP 200). |
| `search_page0_size2.json` | `https://euvdservices.enisa.europa.eu/api/search?size=2&page=0` | No. Full body (1 739 bytes). The request asked for two records; `total` was 434 374 at that moment. |
| `advisory_msrc_CVE-2021-41773.json` | `https://euvdservices.enisa.europa.eu/api/advisory?id=msrc_CVE-2021-41773` | No. Full body (8 218 bytes). |
| `cve-euvd-mapping_head.csv` | `https://euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping` | Yes. Header line plus the first 10 data rows. The download was streamed and cut after 2 048 bytes; the full file was 12 677 482 bytes (`Content-Length`) and was not downloaded. |
| `kev_dump_head.json` | `https://euvdservices.enisa.europa.eu/api/kev/dump` | Yes. First 8 records. The download was streamed and cut after 3 072 bytes; the closing `]` was added by hand so the file parses. Formatting of the kept records is as served. The full file was 277 885 bytes (`Content-Length`). All 8 records happen to have `sources: ["cisa_kev"]`; the documented second value `eukev_kev` does not appear in this excerpt. |
| `kev_entries_batch_EUVD-2021-28781.json` | `https://euvdservices.enisa.europa.eu/api/kevEntries/batch?ids=EUVD-2021-28781` | No. Full body (1 060 bytes). **Undocumented endpoint**: it is called by the website's own JavaScript and is not in the API documentation. Kept only to show what an EU KEV entry looks like. Do not build on it. |
| `error_400_search_bad_param.json` | `https://euvdservices.enisa.europa.eu/api/search?fromScore=abc` | No. Body of the HTTP 400 response. |
| `error_404_unknown_path.json` | `https://euvdservices.enisa.europa.eu/api/doesnotexist` | No. Body of the HTTP 404 response. |
| `error_404_enisaid_not_found.json` | `https://euvdservices.enisa.europa.eu/api/enisaid?id=EUVD-1999-0000001` | No. Body of the HTTP 404 response. |

Things the samples show that the documentation does not state:

- Dates in `/api/enisaid`, `/api/search` and `/api/advisory` are locale-formatted strings
  without a time zone (`"Oct 5, 2021, 8:40:12 AM"`). The KEV dump uses `YYYY-MM-DD`.
- `aliases` and `references` are single strings with entries separated (and terminated)
  by `\n`, not JSON arrays.
- `epss` is on a 0-100 scale (`99.99`).
- Products are free-text names and version strings; there are no CPE names.
- Old records can have `baseScore: null` and no `baseScoreVersion`/`baseScoreVector`.
