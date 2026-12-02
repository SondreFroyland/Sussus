# EPSS sample fixtures

Recorded on 2026-12-02 (UTC) for the phase 3 data-source check. Small excerpts only; the
full dataset was never downloaded. Requests used a generic `curl` User-Agent and no API key.

| File | Source URL | Fetched (UTC) | How it was trimmed |
|---|---|---|---|
| `epss_scores-2026-12-02.head20.csv` | `https://epss.empiricalsecurity.com/epss_scores-2026-12-02.csv.gz` (the target of the 302 from `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` after 13:31 UTC) | 2026-12-02 13:31 | HTTP `Range: bytes=0-8191` of the 2,920,995-byte gzip file, decompressed as a truncated stream, first 20 lines kept (comment line, header row, 18 data rows). Bytes are unmodified, LF line endings as served. |
| `epss_scores-2026-12-01.head20.csv` | `https://epss.empiricalsecurity.com/epss_scores-2026-12-01.csv.gz` (the target of the same 302 before 13:30 UTC on 2026-12-02) | 2026-12-02 13:03 | Same method; source file was 2,914,941 bytes. Kept because the API sample below carries `date` 2026-12-01. |
| `api_epss_CVE-2021-41773.json` | `https://api.first.org/data/v1/epss?cve=CVE-2021-41773` | 2026-12-02 13:04 | Not trimmed: the complete response body (203 bytes, one record, trailing LF). |

Notes for whoever writes the adapter tests:

- The real file is gzip; these samples are stored decompressed. A test that exercises
  decompression must gzip the sample itself.
- Old archive files (seen in `epss_scores-2022-02-04.csv.gz`) are multi-member gzip: the
  comment line is its own gzip member. Whether the current files are single-member was not
  verified (that needs the whole file).
- The CSV has no row for CVE-2021-41773 in these excerpts (the file is sorted by CVE ID and
  the first 18 rows are CVE-1999-0001 to CVE-1999-0018).
- The API returns `epss` and `percentile` as JSON strings with nine decimals; the CSV has at
  most five decimals with trailing zeros removed (e.g. `0.9813`).
