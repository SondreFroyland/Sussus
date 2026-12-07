# Windows fixtures

Fetched on **2026-12-07** in a cloud session. Nothing here is hand-written:

| File | Fetched from | Trimmed |
|---|---|---|
| `cvelist-CVE-*.json` | `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/<year>/<n>xxx/<id>.json` | No |
| `nvd-CVE-*.json` | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<id>` (API response, one record) | No |
| `eol-windows-server.json`, `eol-windows.json` | `https://endoflife.date/api/v1/products/windows-server` and `.../windows` | No |
| `kev.trimmed.json` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (catalog 2026.12.04; the last three entries from catalog 2026.12.07) | Only ten entries kept, `count` set to ten |

Why these records: they show the three shapes of Microsoft's applicability data that
`matching/windows.py` reads. CVE-2017-0143 and CVE-2017-0144 (MS17-010) are free text
("Windows Server 2008 SP2 and R2 SP1; ... Windows Server 2012 Gold and R2"), and NVD has
moved CVE-2017-0144 off the Windows CPEs. CVE-2019-0708 has product "Windows Server" with
the release in the version text. CVE-2020-1472 has CNA CPEs (`windows_server_2008_R2`).
CVE-2024-38063 has build ranges (6.1.7601.0 to 6.1.7601.27277) and is not in KEV, so it is
a negative control. CVE-2018-8120 (Win32k, AV:L in CISA's ADP score) is a KEV CVE that
needs local access: it goes into the `windows-kev-other` summary. CVE-2017-0147 is in KEV
but has no record here.

Added on 2026-12-07 (the owner's domain controller scan; same sources): CVE-2015-2360
(Win32k; AV:N only in CISA's ADP vector, "allows local users" in the description and AV:L
in NVD's CVSS 2.0 vector: set aside as local), CVE-2025-59287 (WSUS: set aside when no
WSUS port and no IIS service is open) and CVE-2025-33073 (SMB reflection: set aside by
`correlate` when the host requires SMB signing).
