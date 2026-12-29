# Five server programs, as their vendors write their records

`records.json`: the rows of 145 real CVEs about nginx, MySQL, PostgreSQL, Jenkins and Grafana, as `db sync` stores them
(only the program's own rows; an empty field is left out, and so is the status `affected`).

`cases.json`: for some versions of each program, which of those CVEs it has (`affected`) and which it does not (`not`).
The answers were not taken from Sussus: they were read from the sentence each CVE has about its versions, by a separate
script; where the sentence says nothing, from NVD's own rows, and for Grafana, whose texts name no versions, from
Grafana's own record. They were picked from the CVEs that the comparison got wrong before 2026-12-29, and some it got right.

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
