# Cases for installed programs on Windows

What an entry in Windows' list is, and which flaws its version has, for the 35 programs of phase 1 and Microsoft's own
of phase 2 (`docs/ssh-windows-programs.md`). Used by `tests/unit/test_windows_programs.py`, `test_program_verdict.py` and
`test_program_advice.py`. The answers were worked out from each flaw's text and records and not taken from Sussus, and
they are not the vendors' word either: where a case and a flaw's text disagree, the text wins.

| File | What |
|---|---|
| `verdicts.json` | 451 cases: name and version from the list, a flaw, and the answers that are accepted. `hit` certain, `possible`, `undecided` = the data does not settle it, `no` |
| `database.json` | the 212 flaws in them: text, day, and the rows on these programs as `db sync` stores them (an empty field is left out, and so is the status `affected`) |
| `lines.json` | the programs' version lines from endoflife.date: name, first release, end of support, end of paid support, newest release, long-term support, and for Python the end of active support |
| `readings.json` | 300 cases: which program a name is (`program`), and which version is read from the entry (`read`). `none` with `-` = the name is not in the table. `not compared` = a known program whose version is a test version or cannot be read |
| `advice.json` | 29 cases: the version to update to, and the flaws left in it (certain, possible). They need all of the program's flaws, so they only hold on the data of 2026-12-28, and no test reads them. The 21 of phase 1 were compared by hand on 2026-12-29. Python 3.11 and 3.12 have a new answer since then: their newest releases have no installer for Windows. OpenSSL's 1.1.1w and TeamViewer's 15.64.11 have another number left (two more names of OpenSSL are read; rules for flaws on other systems) |
| `waiting.json` | 100 verdicts with their records and 69 readings for programs outside phase 1 (Grafana, GIMP, the programs that wait for a real entry, FileZilla, Adobe Reader 6 to 11, Java 6 and 7). A test holds the names: none of them may be judged |
| `microsoft.json` | Microsoft's own programs: 177 verdicts, 199 readings and the 84 flaws in them, with the rows of Microsoft's monthly documents as `db sync` stores them |

Where the verdicts of phase 1 come from:

- 209 from the trial (56 flaws were drawn at random, the others chosen because they are difficult).
- 184 from a second round on 2026-12-29, for the ten programs that had none: seven flaws of each were drawn at random,
  and the answers were written down before anybody looked at Sussus's. 163 of 187 were as built. Of the other 24, eight
  were faults that are corrected (an ended line between two affected ones, Acrobat's older classic tracks, a "32-bit
  offset" read as a kind of processor). For the rest the design's own rule was taken instead of the answer, or the case
  was left out, as below.
- 22 by hand for the known faults of the trial. They found one more: PostgreSQL 13.7 and CVE-2021-23214.
- 36 from the adversarial review of the comparison on 2026-12-29: each is a fault that it found, or an answer that a
  first correction of one spoiled.

Left out, because no rule is worth its price: LibreOffice 4.0.6.2 and CVE-2014-3693 (only the text has the range; Sussus
says no), three cases of CVE-2018-18688 (only the versions that somebody tried are named, and nobody says how it is with
others), and Thunderbird 10.0.8 (an ESR without a second number; Sussus says that it has a flaw fixed in it).
Python CVE-2025-12781 is "no" from the version after NVD's fix on, although the vendor's record goes on to 3.15.

Those in `microsoft.json` were worked out in three parts on 2026-12-29 (.NET, Visual Studio and PowerShell; Edge and
WebView2; SQL Server and Office), from Microsoft's documents and, where there is one, a second list of Microsoft's: the
releases of .NET, the release notes of Edge and Visual Studio, SQL Server's update lists. Each part was then checked by
somebody else, who changed some of the answers and wrote the rules that are built. Where the lists disagree, the rule is
followed. The readings are names from the lists of GitHub's machines, and look-alikes that were made up.

The network scan's cases for server programs are in `tests/fixtures/vulndb/servers`. **Tried on the network scan, and lost
right hits or gave false ones**: dropping records without a version or an end, leaving out records for other systems,
reading `X.*` as the end of an *affected* range, a general reader for texts in the version field, more vendor spellings
without the other rules, and "own line" on NVD's own records.

## Terms

`database.json` and `waiting.json` hold texts and records from the CVE List (as NVD's files repeat them), from NVD, and from CISA's KEV
catalogue, read on 2026-12-28. The CVE Program's terms, <https://www.cve.org/Legal/TermsOfUse>, allow
copies that carry this notice:

> Copyright © 1999-2026, The MITRE Corporation.
>
> CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge,
> royalty-free, irrevocable copyright license to reproduce, prepare derivative works of,
> publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and
> Exposures (CVE™). Any copy you make for such purposes is authorized provided that you
> reproduce MITRE's copyright designation and this license in any such copy.

This data is not endorsed or certified by the NVD.

The rows and titles in `microsoft.json` are from Microsoft's Security Update Guide, read on 2026-12-29 (its terms:
`docs/data-sources.md`, "MSRC (Windows updates)").
