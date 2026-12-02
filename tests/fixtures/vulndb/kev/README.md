# CISA KEV fixtures

Recorded from cisa.gov on **2026-12-02** (about 13:03 UTC) with `curl` and a generic
User-Agent. Nothing here is hand-written; the two `.sample.` files are trimmed.

Licence of the data: CC0 1.0, per
<https://www.cisa.gov/sites/default/files/licenses/kev/license.txt> (fetched the same day).

| File | Source URL | Trimmed? |
|---|---|---|
| `known_exploited_vulnerabilities.sample.json` | <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json> | Yes, see below |
| `known_exploited_vulnerabilities.sample.csv` | <https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv> | Yes, see below |
| `known_exploited_vulnerabilities_schema.json` | <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json> | No, verbatim (3623 bytes, sha256 `0d5865c9...88b0e7`) |

## The originals

| | JSON | CSV |
|---|---|---|
| Size | 1 907 769 bytes (208 785 gzip) | 1 150 092 bytes |
| `Last-Modified` | Mon, 30 Nov 2026 19:44:39 GMT | Mon, 30 Nov 2026 19:44:51 GMT |
| `ETag` | `"1d1c39-66183a3f000a8"` | `"118c8c-66183a4af2640"` |
| sha256 | `c376a07b...1538f69f` | `00760947...d075c41a` |
| Entries | 1810 | 1810 rows + header |

Top-level JSON values: `catalogVersion` `2026.11.30`, `dateReleased`
`2026-11-30T19:44:39.2733Z`, `count` 1810.

## How the samples were trimmed

Both samples hold the same five entries, in the catalog's own order:

| cveID | Why it was picked |
|---|---|
| `CVE-2026-61500` | Newest `dateAdded` (2026-11-30); `forensicTriage` is `Yes`; 3-day due date |
| `CVE-2026-120705` | Three CWEs (`cwes` list of 3 / `"CWE-91, CWE-611, CWE-918"` in the CSV) |
| `CVE-2026-45321` | `knownRansomwareCampaignUse` is `Known` and `cwes` is empty (`[]` / empty CSV field) |
| `CVE-2021-42013` | Apache HTTP Server (2.4.49 and 2.4.50) |
| `CVE-2021-41773` | Apache HTTP Server 2.4.49. Its `shortDescription` contains two U+FFFD replacement characters in the source itself |

- **JSON**: the five objects were cut out of the original text, so indentation and escaping
  (`\/` for slashes, `\uXXXX` for every non-ASCII character, no trailing newline) are
  byte-for-byte what the server sent. The top-level fields are unchanged, so
  **`count` still says 1810 although the file holds 5 entries**. A test for a
  "`count` equals number of entries" check has to patch one of them.
- **CSV**: the header line plus the five original lines, unchanged (UTF-8, LF, no BOM).

The KEV entries do not carry version numbers. That `CVE-2021-41773` affects 2.4.49 was
checked against the CVE record
(<https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/41xxx/CVE-2021-41773.json>).

## Official mirror

<https://github.com/cisagov/kev-data> (branch `develop`) held byte-identical copies of all
three files on 2026-12-02: the git blob hashes of the cisa.gov downloads matched the
repository's (`bc4868e1...` JSON, `cc702a7e...` CSV, `ec422845...` schema).
