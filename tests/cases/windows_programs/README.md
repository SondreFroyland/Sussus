# Cases for installed programs on Windows

Made by the trial for `docs/ssh-windows-programs.md` (2026-12-29). **Nothing uses them yet**: the build turns them
into tests. For the verdicts and the advice, agents worked out the right answers from each
flaw's text and records. They are not Sussus's own output, and they are not the vendors' word either: where a case and a
flaw's text disagree, the text wins.

93 verdicts and 64 readings are for programs outside phase 1 (Grafana, GIMP, the programs that wait for a real entry,
FileZilla, Adobe Reader 9 to 11, Java 6 and 7). They wait until the program is built. No verdict exists yet for Acrobat's
classic track, Oracle's JDK, Jenkins, LibreOffice, MongoDB, OpenSSL, PuTTY, the ordinary Thunderbird, VLC and WinSCP: the
build must add them.

| File | What |
|---|---|
| `verdicts.json` | 309 cases: name and version from the list, a flaw, and the answers that are accepted. `hit` certain, `possible`, `undecided` = the data does not settle it, `no` |
| `readings.json` | 369 cases: which program a name is (`program`), and which version is read from the entry (`read`). `none` with `-` = the name is not in the table. `not compared` = a known program whose version is a test version or cannot be read |
| `advice.json` | 29 cases: the version to update to, and the flaws left in it (certain, possible). They need all of the program's flaws, so they only hold on the data of 2026-12-28 |
| `records.json` | the records behind the 145 flaws in `verdicts.json`: `nvd` = NVD's, `cna` = the vendors' and CISA's, as NVD's files repeat them |
| `network.json` | the network scan today, for four server programs. A script judged the flaws. Per version: those that the flaw's text gives to it (`affected`), those where the text says nothing and only NVD's records do, which is weaker (`affected_by_nvd`), and those that Sussus reports today and that are wrong (`wrong_today`) or that neither settles (`unsettled_today`). The records are not here (1450 flaws), so the file can only be used with a synced database, and holds on the data of 2026-12-28 |

## Faults of the trial that the cases do not catch

Found by a second test with other flaws. Every one needs a case of its own in the build.

**Installed programs**

- **At exactly the vendor's fixed version, a hit stayed certain although NVD and the vendor disagree**: 69 hits,
  among them VirtualBox 7.0.22 and 7.1.2 for CVE-2024-21273. All cases pass with and without this fault. Where the
  text says that this very version is still affected (Wireshark 4.6.1, ScreenConnect CVE-2025-3935), the hit is right.
- **PostgreSQL**: "Versions before PostgreSQL 18 are unaffected" was not read (CVE-2026-16238 on 17.10,
  CVE-2026-14672 on 15.18). A vendor's record over several version lines ("v9.6 to v14") beat NVD's exact fix in the
  installed one (CVE-2021-23214 and CVE-2021-23222 on 13.5 and later).
- **A vendor who names other supported lines and not the installed one**: OpenVPN CVE-2025-12106 on 2.6.13,
  Wireshark CVE-2026-0960 on 4.4, four MongoDB flaws of 2026. 17 flaws in 7 programs. "Possible", with that reason. Not
  for Mozilla: there it is "not settled" (rule 6 in the note).
- **Another kind of processor**: OpenSSL flaws for ARM, PowerPC and MIPS, 7-Zip CVE-2026-48092 and ImageMagick
  flaws "on 32-bit builds" were certain on x64.
- **A part that the Windows installer does not have**: systemd and Galera in MariaDB, Mbed TLS in OpenVPN.
- **A flaw that NVD marks as disputed** was certain: PuTTY CVE-2026-4115 on 0.83.
- **Chrome's text says "on Mac" while NVD has a range for Windows**: the exploited CVE-2025-14174 was dropped
  without a word. "Possible".
- **Jenkins**: four flaws of 2022 were false hits on older weekly releases (two separate ranges read as one).
- **Grafana** (not in phase 1): security builds, and the free edition when NVD names only Enterprise.
- **Extended Stable**, the slower channel of Chrome and Edge: Chrome 156.0.8078.159 got 1117 hits.
- **Plex** was not recognised by its real name, `Plex Media Server 1.43.6.11212 (x64)`. The cases have only two other forms
  of the name.
- **Python CVE-2025-12781**: NVD calls 3.13.19 and 3.14.2 fixed, the vendor's record does not. The answer was "no" without a
  word. "Possible" (rule 3).

**Network scan**

- **PostgreSQL's `rpm` records**: 749 of the 1164 right pairs of version and flaw are missed today. Read as ordinary
  versions, 4 are. CVE-2026-14673 is then wrong on 12 versions: its record says "0 to 14.24", its text names four lines.
- **"NVD decides" needs the vendor's "0" stored as the start of a range.** `vulndb/sources/cvelist.py` stores nothing
  for it. Without it the rule loses 228 right hits for PostgreSQL and 8 for OpenSSH.
- **nginx**: `1.25.0 to *` beside `1.30.0 to 1.30.9` and `1.31.0 to 1.31.11`. Reading "the version's own line has a fix"
  is not enough for a line that the record does not name yet (1.32.0). The open range must also end where the next
  line of the same record starts.
- **Tried on the network scan, and lost right hits or gave false ones**: dropping records without a version or an end,
  leaving out records for other systems, reading `X.*` as the end of an *affected* range, a general reader for texts
  in the version field, more vendor spellings without the other rules, and "own line" on NVD's own records.

## Terms

`records.json` holds texts and records from the CVE List (as NVD's files repeat them), from NVD, and from CISA's KEV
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
