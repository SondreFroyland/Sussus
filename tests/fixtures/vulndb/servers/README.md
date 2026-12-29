# Server programs, as their vendors write their records

`records.json`: the rows of 152 real CVEs, 145 of them about nginx, MySQL, PostgreSQL, Jenkins and Grafana, as `db sync`
stores them (only the program's own rows; an empty field is left out, and so is the status `affected`).

`cases.json`: for some versions of each program, which of those CVEs it has (`affected`) and which it does not (`not`).
The answers were not taken from Sussus: they were read from the sentence each CVE has about its versions, by a separate
script; where the sentence says nothing, from NVD's own rows, and for Grafana, whose texts name no versions, from
Grafana's own record. They were picked from the CVEs that the comparison got wrong before 2026-12-29, and some it got right.

Seven CVEs were added by hand after a review, one for each fault it found, answered from the text of the CVE:

- CVE-2021-43941 (Jira), CVE-2024-21049 and CVE-2023-22053 (MySQL) and CVE-2025-54386 (Traefik): NVD's fix is lower than
  the one in the text and in the vendor's row.
- CVE-2024-21683 (Confluence): CISA's row goes from 7.19.0 to "7.1921", a typing error, and an exact 7.19.22 stands
  beside it. 7.19.24 has the fix.
- CVE-2021-21671 and CVE-2021-21606 (Jenkins): the text says "and earlier", and the vendor's rows have a start. NVD has
  the start of the first one too, and so it is not in 2.164.3 or 2.264.

Left out, because the records contradict each other:

- CVE-2024-21166 on MySQL 5.7: Oracle says "8.0.36 and prior", NVD from 8.0.0. Sussus reports it.
- CVE-2026-14672 and CVE-2026-16238 on some versions of PostgreSQL: NVD's rows name lines that the text calls
  unaffected. Sussus reports them.
- CVE-2026-14199 on Grafana 9.5.2: NVD lists the versions that are not affected. Sussus reports it.

## Terms

Texts and records are from the CVE List (as NVD's files repeat them) and from NVD, read on 2026-12-28. The CVE
Program's terms, <https://www.cve.org/Legal/TermsOfUse>, allow copies that carry this notice:

> Copyright © 1999-2026, The MITRE Corporation.
>
> CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge,
> royalty-free, irrevocable copyright license to reproduce, prepare derivative works of,
> publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and
> Exposures (CVE™). Any copy you make for such purposes is authorized provided that you
> reproduce MITRE's copyright designation and this license in any such copy.

This data is not endorsed or certified by the NVD.
