# Records for the lab's programs

Fetched on **2026-12-26** in a cloud session. Nothing here is hand-written:

| File | Fetched from | Trimmed |
|---|---|---|
| `nvd-CVE-*.json` | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<id>` (API response, one record) | No |
| `kev.trimmed.json` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (catalog 2026.12.23) | Only the two Grafana entries kept, `count` set to two |

The lab test of `web-product` (`lab/compose.d/products.yml`) builds its database from these, so its
findings do not change with the day's data. Two CVEs match each of Grafana 9.5.2, Gitea 1.20.0,
Vaultwarden 1.28.0 and Nextcloud 26.0.1. CVE-2025-4123 (Grafana) is in KEV. CVE-2021-43798 is in KEV
too, but only for Grafana 8.0 to 8.3: a negative control.
