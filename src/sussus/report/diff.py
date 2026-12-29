"""Compare two scans of one engagement: new, closed, unchanged and not re-tested findings.

A finding missing from the newer scan is only *closed* when the newer scan
looked again and saw nothing. Everything else is *not re-tested*: a host that
was down, timed out or was not in the scan, a port outside the newer port list,
a check that did not run (needs Nmap under the connect engine, no answer,
plugin error, ``--no-checks``), or version matching without a vulnerability
database. Calling those "closed" would tell a customer a weakness is fixed
when nobody checked.

Coverage rules for a finding ``f`` of the older scan that the newer scan lacks,
applied in this order (the first that applies decides; reason codes in
brackets):

0. ``f`` is a web finding (``f.web_target`` is set). Only these rules apply:
   - the newer scan did not finish that web target -> not re-tested
     [``web_target_not_scanned``];
   - the check did not run on it -> not re-tested [``check_not_run``];
   - ``web-xss-dom``: the page was not loaded in the browser to the end
     again -> not re-tested [``page_not_crawled``];
   - a probe finding (``f.parameter`` set): the same path and parameter were
     not probed to the end again -> not re-tested [``parameter_not_probed``].
     For an intrusive check (``web-sqli``, ``web-command-injection``,
     ``web-ssti``, ``web-ssrf``) and for a confirmed path traversal or file
     inclusion (a file read, a remote include), "probed" means by the
     intrusive probes (``summary["intrusive"]["probed"]``), so a newer scan
     without them does not close it. "To the end" also means that the
     application answered each probe (``web/probes.py``). A query parameter is
     probed on one page per path: when ``f`` is about another page that the
     newer scan crawled too (``/index.php?page=...``), it was not probed there;
   - a remote include and ``web-ssrf`` were seen through a callback to the
     scanner, and one that does not come (a firewall, no listener) is no proof
     -> never closed [``callback_not_proof``];
   - stored cross-site scripting (``web-xss-stored`` and its indicator): besides
     the parameter, the page the text was shown on must have been crawled and
     every page fetched again after the probes, the run not cut short, and the
     confirmation answered -> else not re-tested [``check_not_run``];
   - ``web-csrf-verified``: the newer scan did not submit that form again, or the
     normal submission was not accepted -> not re-tested [``check_not_run``]. An
     id in the form's action may be longer now (``_form_answered``);
   - any other web finding: the page ``f.location`` was not crawled again
     -> not re-tested [``page_not_crawled``]. A page that answered 429, 502, 503
     or 504, and the one on which the session ended, count as not crawled, and so
     does every page with the same masked URL;
   - otherwise -> closed [``check_ran``].
1. The newer scan has no check-run data (made before schema 2)
   -> not re-tested [``no_check_data``].
2. ``f.host`` is not among the newer scan's hosts -> not re-tested
   [``host_not_scanned``]. A host that went down is indistinguishable from a
   host that was not reached.
3. The host's scan was incomplete (``Host.complete`` is False)
   -> not re-tested [``host_incomplete``].
   A ``windows-kev`` guess that a direct test (``matching/windows.py``,
   ``DIRECT_TESTS``) confirmed in the newer scan is gone because that finding took
   its place -> not re-tested [``found_directly``], the finding's title as detail.
4. ``f.port`` is set and no longer among the host's services:
   - the newer scan certainly probed that port -> closed [``port_closed``].
     It did when its port list contains the port. The numbers that "top-N" and
     "+checks" stood for are kept with the scan (``port_numbers``) and decide. Only
     when the newer scan kept none and its list has no "+checks" is it enough that
     both scans used the same port list *and* scanned the host with the same engine
     (the older scan found the port, so it was on that list). The engine is
     the one recorded per host: a resumed scan can switch engines. A port list
     names TCP ports only: a UDP port was probed when the host's record lists it
     (``Host.udp_ports``, empty for a scan without root, under WSL, with the
     connect engine or from before 2026-12-27). A finding of a per-host check (SMB)
     is about the host: when that check could not tell on another port of it, or
     reported the same there -> not re-tested [``check_not_run``];
   - otherwise -> not re-tested [``port_not_in_scan``].
5. ``f.port`` is set and the two scans disagree on whether the service speaks
   TLS -> not re-tested [``service_differs``]. The checks of the newer scan
   spoke another protocol to the port (the connect engine recognises TLS only
   on conventional HTTP and HTTPS ports), so their silence proves nothing.
P. A weakness of a recognised web program (docs/web-weaknesses.md, section 7) at the
   address or the names in ``f.sites``. A finding of the newer scan by the same
   check, on the same port and at one of those names, is the same weakness, whatever its id
   -> unchanged; but new when it lists a name that the older scan did not have it at
   [``weak_at_new_name``]: two servers of one program can share a finding, and the second
   one that opens must not go unseen. Otherwise what the newer scan saw at each of the
   names decides, and nothing else (``ScanSnapshot.programs``). It is closed only when
   every one of them says so:
   - the same check gave its safe answer [``check_ran``]; or
   - the program's login covers every path (``ProgramSeen.login_covers_all`` of the
     older scan), and the start page now answers 401 in the words with which that program
     refuses (the check is in ``login_covers_all`` of the newer record too)
     [``login_required``]: nothing names the program any more, but that is what turning
     the login on does. The 401 of a proxy says nothing about what is behind it.
   The first name that does not is why it is not re-tested:
   - ``web-product``, which looks at the names, did not run to its end or got no answer
     -> [``check_not_run``];
   - the service was not asked by that name -> [``site_not_asked``];
   - the program was not recognised there -> [``program_not_seen``]:
     another program, or a proxy that guards the pages and may leave the API open;
   - the check could not tell, or does not apply now (another version, or another
     check reports it) -> [``check_not_run``].
6. A check run for ``(f.host, f.proto, f.port, f.plugin_id)`` with status
   ``ran`` exists in the newer scan, and, when ``f.via`` is set, also one for
   ``f.via`` on the same service -> closed [``check_ran``]. A match on a version that
   ``web-product`` read needs no clean run of it: a gap there (a proxy that answers 503
   by address, an icon) does not matter once each site that showed the program before
   told a version again. Exceptions, which go to rule 7 with a detail:
   - a per-host check (SMB) that answered on another port of the host only
     records ``ran`` here; it closes the finding only if it reported nothing
     on that other port either (otherwise the weakness just moved port);
   - ``smb-ms17-010`` got no further than the SMBv1 negotiation (a reset, say) in a
     scan whose ``smbv1-enabled`` found that the host speaks SMBv1;
   - ``http-ms15-034`` met a web server that sends no ``Server`` header and gave neither
     the vulnerable nor the patched answer: it can be the same IIS, with the header hidden;
   - version matching and end-of-life (no ``via``) only looked when the newer
     scan saw a version for the service (a versioned CPE), and as much of it as
     the older one did: "2.4" where the older scan read "2.4.48" (a shorter
     banner) matches no range, and proves nothing. The version is that of the
     product the finding is about (``Finding.component``; any of the service's for
     a finding from before 2026-12-27): Nmap still names PHP when Apache hides its
     own version. Closed when another program answers on the port, but only for
     the one that did before, not for a module of it;
   - version matching and end-of-life, also of a component or of Windows, rest on
     the local database: a source they need that the newer scan's database lacked,
     or had from an earlier sync than the older scan -> not re-tested
     [``no_database``]. End of life needs ``eol``, a Windows KEV guess ``kev``, and
     both CVE findings every CVE source (``nvd``, ``cvelist``, ``osv``) the older
     scan had. The sources are those of ``scan_info["vulndb"]``, read when the scan
     ended, and for a component ``scan_info["component_sources"]``, read when it
     (and each resume of it) began;
   - version matching and end-of-life on a component (``via`` set) only looked
     when the newer scan read a version of the same product (``f.component``) on
     that service, whichever check read it (``ScanSnapshot.components``). With two
     sites of the product on the port, the check must have read both versions, and
     ``web-product`` one at each site that showed the product before. A
     program that is recognised but no longer tells its version (someone blocked
     the path it is read from) has every match "not re-tested", and so does one
     that another program replaced on the port: Sussus cannot tell that from a
     hidden one. A finding of a scan made before schema 7 has no product: then
     check ``f.via`` must have reported something on that service.
     A check hands over its component only with an observation: the infra
     checks (``couchdb-no-auth`` and the like) read the version and report
     nothing once authentication is fixed, and ``web-app-versions`` reports
     nothing once a generator tag or ``X-Powered-By`` header is hidden, so
     their silence says nothing about the version, and neither does what they read
     of another product (a hidden PHP version behind a WordPress that still shows
     its own). A via finding without a
     component (a version that could not be read this time) still closes such an
     older match; that gap is accepted. The exception is ``web-js-libraries``
     (``_SILENCE_MEANS_GONE``): when it ran and reported nothing, a start page
     that answered 200 loads no library it recognises (in the up to eight
     scripts it fetches), so a library removed from the site closes its
     matches. A start page that no longer answers 200 (a login redirect, a
     404) also counts as a clean run and closes them: accepted. A 429, 502,
     503 or 504 does not: the check got no result then (``api.NOT_SERVED``);
   - a Windows finding (``via`` is ``windows-version``: ``windows-kev`` and
     the Windows ``os-eol``, ``matching/windows.py``) has no check run of its
     own. It needs the run of ``f.via`` and of version matching
     (``cve-match``, recorded only when a vulnerability database was used) on
     the service, and ``windows-version`` must have reported a version there
     again: a Windows update that changes no build, or a database sync, closes
     a KEV finding only when it is gone from the newer match;
   - a ``windows-kev`` guess whose CVE the newer scan lists in the host's
     ``windows-kev-other`` summary was set aside, not fixed (a role the host does
     not show, a setting that blocks the exploit, a local-only description) ->
     not re-tested [``set_aside``], the summary's title as detail;
   - ``dns-zone-transfer`` and the ``tls-`` checks ask about one name, the
     first of the host's names in scope (the zone; the server name of the TLS
     handshake, by which a server picks its certificate and settings). When
     that is not the name the finding is about (a name was added to the scope or
     taken out), the newer scan did not look -> not re-tested
     [``name_not_checked``]. This also covers scans from before 2026-12-27, which
     recorded ``ran`` for zone transfers and name mismatches without any name.
     The price: a weakness fixed in the same interval as the name changed is
     "not re-tested" in that one comparison. The checks that follow a redirect or
     a script to the host's own name (``http-security-headers``,
     ``http-insecure-cookie``, ``http-cors-misconfig``, ``web-js-libraries`` and
     the matches from its component) see less without it: the same when the name
     the older scan had is no longer the one;
   - a finding is judged by every name of the host it was seen by (``Finding.sites``),
     and a path of it that was redirected to a site by name (``CheckRun.moved_to``) by
     the runs that asked there. A name nobody asked, for whatever reason -> not re-tested
     [``name_not_checked``]. The same finding there -> [``check_not_run``]: it moved. The
     version of a component must have been read by each of those names;
   - ``web-product`` and the matches of a version it read are about the sites (the
     address, or a name) where the older scan saw the program
     (``ScanSnapshot.programs``). The newer scan did not ask for one of them, because
     its name was taken out of the scope, say -> not re-tested [``site_not_asked``]:
     another server of the program can be the one it did ask. Where the address was sent
     says nothing about a program that only a name showed. What the engagement excludes
     at one name keeps nothing open that rests on other paths or was seen elsewhere, except
     a page that the start page there leads to: ``web-product`` does not tell which page
     named a program. A site that now sends everyone to a site where a version of the
     program was read told its version;
   - ``couchdb-no-auth`` about an open database, when the newer scan found the
     list of databases closed: the check asks for no name it was not given, so
     the database may still be open -> [``check_not_run``];
V. Rule 6 closes a match on a version (``cve-version-match``), but the version it rests on
   was read there again: ``Finding.matched``, or for an older finding every version of the
   product. The host is as it was, so this is no fix. Closed [``compared_anew``] when the two
   scans were not compared in the same way: Sussus itself (``scan_info["matching"]``), or how
   the sources had been read (``vulndb_readers``), is another, or the older scan kept
   neither. (For what a check read: ``component_matching`` and ``component_readers``.)
   Else closed [``data_changed``]: only the data can have changed. The same for the flaws of an
   installed program (rule WP), and [``data_changed``] always for an end of life
   (``software-eol``, ``os-eol``, ``windows-eol``) of the same version or release, for the
   update of a package that is installed in the same version (of the kernel: and runs; on
   Debian and Ubuntu only that one counts), for a
   guess about a Windows whose build the network showed again, unless a direct test answered
   it, and for missing Windows updates when the login read the same as before. But an end of
   life that a login shows not to hold, because the host gets paid updates (ESU) or has an
   edition with longer support, is closed [``login_showed_support``].
7. Otherwise -> not re-tested [``check_not_run``]; ``detail`` carries the
   newer check run's status and detail when there is one (for example
   ``not_run: needs Nmap``).

Authenticated (SSH) findings (``f.via`` starts with ``ssh:``) are decided by
these rules instead (docs/ssh-auth-scanning.md 8.3), after rule 0:

S1. The newer scan has no SSH record for ``f.host`` -> not re-tested
    [``ssh_not_run``]; the record says no login happened -> not re-tested
    [``host_key_unverified`` for a host key that did not match or was not
    known, else ``login_failed``], with the login result as detail.
SC. A level-config finding (``sshd-*``, ``world-writable-system-path``):
    its check ran in the newer scan (``ssh.checks.check_state``: the config
    record says ``checked``, and for ``sshd-*`` no file that sshd reads before the
    value was left unread) -> closed [``check_ran``]; else not re-tested
    [``config_not_checked``] with the record's reason (level config not
    run, file not readable, ``find`` missing, a command that did not finish).
    Rules S2-S5 are for the inventory findings.
SW1. A finding about a Windows setting (``ssh/windows_settings.py``) goes by what the newer
    login read of the values it rests on. Level ``config`` did not run, or the login could
    not tell what the host is -> not re-tested [``config_not_checked``]; it read a Linux
    host, or another build than the older login where the network, in either scan, showed a
    build that is not that login's -> not re-tested [``setting_other_machine``]; one of the
    values was not read -> not re-tested
    [``setting_not_read``]; they contradict each other -> not re-tested
    [``setting_unclear``]; not weak -> closed [``check_ran``]; the value is gone -> closed
    [``setting_not_set``], which is the usual repair of a policy and no proof that the host is
    safe; still weak, and the network check has no answer: the newer scan ended before its
    findings were made -> not re-tested [``setting_not_judged``]; still weak, and the older
    scan alone showed two machines at the address, so that the network's answer may be of the
    other -> not re-tested [``setting_two_machines``]; still weak, but the network check was
    answered with a no -> closed [``server_refuses``]; still weak, and the network check
    found it at the newer login's machine, which cannot be the older one's -> closed
    [``replaced``].
S2. The command the finding rests on (``f.via`` minus ``ssh:``: ``dpkg``,
    ``apk``, ``os-release``) did not run to the end with exit 0, or the
    package list is incomplete -> not re-tested [``command_failed``].
S3. Matching did not run on the host (no vulnerability database), or, for
    package and reboot findings, the database had no advisories for the
    host's release, or older ones than the older scan had -> not re-tested
    [``no_database``]. The same for an end of life without ``eol``, or with an
    older copy of it.
S4. A kernel finding (a kernel source package, or ``kernel-reboot-pending``)
    and the newer scan found no installed package for the running kernel
    -> not re-tested [``kernel_not_matched``].
SM. A package finding whose source RPM had a module package that the newer
    scan could not judge (its stream unknown: ``matching.unchecked_sources``)
    -> not re-tested [``module_not_checked``] (docs/ssh-rpm.md section 3).
SU. A Red Hat fallback finding (``ssh-package-upstream-fix``,
    docs/ssh-rhel-fallback.md): the newer scan did not look at Red Hat's
    advisories for the host (``matching.upstream_fixes`` is null: no
    ``redhat`` data) -> not re-tested [``upstream_not_checked``]; the newer
    scan has an ``ssh-package-update`` finding for the same package -> closed
    [``superseded_by_distribution``]: the rebuild's own advisory appeared.
SW. A Windows end-of-life finding from a login (``windows-eol`` with ``via``
    ``ssh:win-build``, ``matching/windows_host.py``) also rests on ``win-type``
    and ``win-edition``: one of them gave no answer -> not re-tested
    [``command_failed``]; the newer scan could not judge the end of support,
    for example because it does not know the edition (``matching.eol_checked``)
    -> not re-tested [``support_not_judged``]. So is the network's finding when
    the newer login could not judge the support and its build can be the same
    machine: the login took the finding over (``replaced_by_login``).
SN. An exploited flaw without an update (``ssh-package-no-update``) that the newer scan has
    an ``ssh-package-update`` finding of: the update came out, and is missing -> closed
    [``replaced``].
WU. ``windows-update-missing`` and ``windows-dotnet-missing``
    (``matching/windows_missing.py``): the newer scan could not judge them, for
    example without Microsoft's data (``matching.updates``, ``matching.dotnet``),
    with older data than the older scan's (``updates.source_month``), without the package list
    for a CVE where it decides, because an installed .NET Framework update waits for a
    restart, for none of the finding's CVEs, or because the login reached another machine
    than the network's and the older login's
    -> not re-tested [``updates_not_judged``] with the reason; the newer login did not read
    everything, or that scan had no catalogue from CISA or older data from Microsoft, and
    its finding for the same build (or the same .NET Framework) names no other exploited CVE
    (``matching/windows_gaps.py::says_no_more``) -> unchanged; the host still has a
    finding of the same kind -> closed [``replaced``]: another build or another set of
    exploited CVEs makes another finding, and the flaws may still be there; otherwise
    closed [``check_ran``]. In both cases ``detail`` names the CVEs of the old finding
    that the newer scan could not decide, also those of a .NET Framework that was updated
    with Windows then and is not now.
WP. A finding about an installed program (``windows-program-outdated``,
    ``windows-program-no-update``, ``windows-program-eol``; ``matching/program_findings.py``)
    goes by what the newer login's list says of the same program and version line
    (``matching/windows_gaps.py::program_now``) and by ``matching.programs``. An older scan
    has neither. The first that applies decides:
    - the login did not read the list, reached another machine than the network's and the
      older login's, or did not read one of the lists that showed the line (both lists, when
      the line is gone, and for SQL Server and Office their own command, unless the list named
      the program then and does not now) -> not re-tested [``programs_not_judged``] with the
      reason, a code of ``PROGRAM_DETAILS``. The same when the version of an entry of the
      program could not be
      read (now, but not before), or when the line is gone, no entry of the program was
      recognised and a name in the list resembles it, or it is there in a version far above
      all that the data knows;
    - the line is gone -> closed: [``line_not_listed``] when the program is there in another
      line, which stands as detail (PostgreSQL 14 for 13), else [``program_not_listed``]. No
      database is needed for that;
    - the newer scan has another finding about the flaws of the program and line -> closed
      [``replaced``]. Not for the end of life, which no other finding covers;
    - the scan did not compare the program and line: no database or no data that this Sussus
      can read, a version far above all that the data knows, no catalogue from CISA (which
      flaws are exploited decides the finding and its id) -> not re-tested
      [``programs_not_judged``]; a source that the older scan had is missing, or is an older
      copy -> not re-tested [``no_database``];
    - end of life: closed [``line_supported``] when the data now says so. An SQL Server that
      went from one branch to the other of the same version is unchanged: support for both ends
      on the same day;
    - the data does not say whether the version of now has the flaws, all of them exploited
      -> not re-tested [``programs_not_judged``]. When it is some of them, ``detail`` names
      them;
    - an entry still has the version that was judged -> closed, and no fix: rule V, or
      [``no_update_now``] when it still has flaws and only the update is gone from the data;
    - every entry has a later version -> closed [``program_updated``], the only reason that
      stands for a fix, or [``updated_out_of_support``] when the line is out of support: the
      data need not name every flaw of such a line. A flaw that no release fixes can be left in
      it: ``judged`` has their number, and not which. An older version -> not re-tested
      [``programs_not_judged``]. Of a .NET each part counts, because which one a flaw is in is
      not kept: one that is later, and none older, is an update, and one that is gone beside
      others that are the same is closed [``part_not_listed``];
    A finding of the same kind about the same program and line whose id differs, because
    other flaws of it are exploited, is new, and the older one is replaced. The reason says
    that the program had one: [``more_exploited``] with the flaws that the older one did not
    name as exploited, [``fewer_exploited``] when there are none, or [``exploited_unknown``]
    when one of the scans had no catalogue from CISA. It is the older one,
    unchanged, when the newer scan read or knew less (a list that was not read, no catalogue,
    older data) and names no version and no exploited flaw that the older one did not.
SE. ``os-eol`` of a Linux host, and the newer scan's database did not have the
    same release in endoflife.date's data (``matching.eol_checked`` is false; null in
    a scan from before that was recorded) -> not re-tested [``support_not_judged``].
S5. Otherwise -> closed [``check_ran``]: the package was upgraded or removed,
    the operating system was upgraded, or the host booted the new kernel.

What a login says of the network's Windows guesses (``windows-kev``,
``windows-kev-other``), after rule 3: every CVE of the older finding was answered by the
newer scan's login (``matching.answered``) -> closed, [``replaced``] when the fix is
missing for one of them (it is in the host's own finding), [``other_release``] when the
flaw is only in a release the host does not have, else [``login_showed_fix``]. An answer
that newer data took back ("undecided") -> not re-tested [``updates_not_judged``]. A guess
that is new because the newer scan's login failed or did not read enough
(``matching/windows_gaps.py::left_open_unread``), on a host where the older scan's
login had answered it, stays new, with the reason [``answered_before``]; so does the
network's ``windows-eol`` when the older login had judged the support. Neither when the
network or the server's host key shows another machine. A login's own ``windows-eol`` has that
reason when only the older login saw the host's Extended Security Updates (``esu_not_read``).

``windows-openssh-outdated`` follows the rules above by its own check run. A finding of
the same kind on the same port, with another version or other exploited CVEs, closes it
as [``replaced``]. One that names no other exploited CVE than the older finding of the same
version is that finding, unchanged: the flaws it names depend on what was read of Windows.

A host's Windows end-of-life finding comes from the network in one scan and from
a login in another, with different ids. When the two builds can be one machine
(``matching/windows.py::same_files``) they are one finding, unchanged.

``windows-smb1-on`` and ``smbv1-enabled`` are one weakness, read by a login in one scan and
seen by a network check in another, and so are ``windows-nla-off`` and ``rdp-no-nla``: one
finding, unchanged, unless the network showed a build that cannot be the login's machine, in
either scan. Of several ports with the network's finding one is the login's, never one that
answered the check in the login's own scan (``matching/windows_settings.py::told_by_login``);
the others are findings of their own.
When the newer scan has neither, the older one follows the rules for its own kind.

Findings present in both scans are unchanged (``previous`` holds the older
copy so that a changed severity or evidence can be shown). Findings only in
the newer scan are new, and so is one in both when it now shows at a name (or the
address) where the older scan's check got the site's own answer to its paths and saw
nothing [``weak_at_new_name``]: the id does not say at which name. One id can be in both:
that of a certificate finding does not say which name it is for. When the two scans
asked by different names, and it is a mismatch or another certificate, the newer one is
new and the older one is not re-tested [``name_not_checked``]. A new certificate finding
has its name as detail.

A match on a version that only the newer scan has is still new, but with the reason
[``compared_anew``], when neither the host nor the data explains it: the older scan read every
version of the product that the newer one read there, the two were not compared in the same way
(rule V), the older scan's database had every CVE source that the newer one had, and none of
those that were synced since has changed what it says of the CVE since then
(``Finding.changed``, with a day between: ``unchanged_since``). The day the CVE was published
says too little: NVD can name the product weeks later, and that is news like any other.
A finding about the flaws of an installed program is judged in the same way, by the newest day
of its flaws: the older scan compared the same version, with the same answers about the newest
release and the support. When CISA's catalogue was synced since, a flaw that it names only now
can be what makes it new, and then it has no such reason. A finding about one of Microsoft's own
programs is new with the reason [``program_was_unknown``] when the older scan's Sussus read the
list and did not know them yet.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta
from enum import StrEnum
from functools import lru_cache
from typing import Any, Final
from urllib.parse import urlsplit

from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    REST,
    CheckRun,
    ComponentSeen,
    Confidence,
    Finding,
    ProgramSeen,
)
from sussus.findings.priority import priority, sort_key
from sussus.matching.distro import (
    ADVISORY_SOURCES,
    NO_UPDATE_PLUGIN_ID,
    OS_EOL_PLUGIN_ID,
    PACKAGE_PLUGIN_ID,
    REBOOT_PLUGIN_ID,
    UPSTREAM_PLUGIN_ID,
    finding_package,
)
from sussus.matching.eol import PLUGIN_ID as EOL_PLUGIN_ID
from sussus.matching.eol import plain, product_key, versioned_cpes
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.matching.program_findings import EOL_PLUGIN_ID as PROGRAM_EOL_PLUGIN_ID
from sussus.matching.program_findings import NO_UPDATE_PLUGIN_ID as PROGRAM_NO_UPDATE_PLUGIN_ID
from sussus.matching.program_findings import OUTDATED_PLUGIN_ID as PROGRAM_OUTDATED_PLUGIN_ID
from sussus.matching.program_findings import PLUGIN_IDS as PROGRAM_PLUGIN_IDS
from sussus.matching.program_findings import program_of, sources_of, support_of
from sussus.matching.versions import release_numbers
from sussus.matching.windows import (
    DIRECT_TESTS,
    NO_SMBV1,
    OTHER_SERVER,
    SMBV1_CHECK,
    UNNAMED_SERVER,
    other_parts,
    same_files,
)
from sussus.matching.windows import EOL_PLUGIN_ID as WINDOWS_EOL_PLUGIN_ID
from sussus.matching.windows import KEV_OTHER_PLUGIN_ID as WINDOWS_KEV_OTHER_PLUGIN_ID
from sussus.matching.windows import KEV_PLUGIN_ID as WINDOWS_KEV_PLUGIN_ID
from sussus.matching.windows import VIA_PLUGIN_ID as WINDOWS_VIA_PLUGIN_ID
from sussus.matching.windows_gaps import (
    ProgramNow,
    esu_not_read,
    exploited_in_program,
    judged_program,
    left_open_unread,
    older_data,
    parts_judged,
    program_now,
    program_read_less,
    program_says_no_more,
    program_unjudged,
    read_another,
    same_program,
    says_no_more,
    version_change,
    versions_judged,
)
from sussus.matching.windows_host import (
    another_machine,
    can_be_build,
    finding_build,
    same_windows,
)
from sussus.matching.windows_missing import DOTNET_PLUGIN_ID, UPDATE_PLUGIN_ID
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.matching.windows_openssh import exploited_in
from sussus.matching.windows_settings import (
    network_answer,
    same_setting,
    subject,
    told_by_login,
)
from sussus.plugins.api import EXCLUDED, NOT_SERVED, plain_path
from sussus.plugins.programs import PRODUCT_CHECK, Outcome
from sussus.recognition.products import shown_by
from sussus.scan.plan import PlanError, parse_ports
from sussus.ssh.checks import CONFIG_PLUGIN_IDS, check_state
from sussus.ssh.inventory import LOGGED_IN
from sussus.ssh.windows_programs import list_of
from sussus.ssh.windows_settings import SETTINGS_PLUGIN_IDS, judge, settings_of, value_name
from sussus.store.db import EngagementStore, ScanRecord, TriageRecord, decision_on
from sussus.watch.steps import thing
from sussus.web.intrusive import COMMAND, REMOTE_INCLUDE, SQLI, SSRF, SSTI
from sussus.web.probes import INCLUSION, STORED, TRAVERSAL
from sussus.web.submit import CSRF, STORED_XSS


class Change(StrEnum):
    NEW = "new"
    CLOSED = "closed"
    UNCHANGED = "unchanged"
    NOT_RETESTED = "not_retested"


@dataclass(frozen=True, slots=True)
class DiffEntry:
    change: Change
    # The newer scan's copy for new/unchanged, the older scan's for closed/not re-tested.
    finding: Finding
    # Reason code (see the module docstring) for closed and not re-tested; for new only
    # ``answered_before``, ``weak_at_new_name``, ``compared_anew``, ``more_exploited`` and
    # ``fewer_exploited``.
    reason: str = ""
    detail: str = ""  # of the reason; for a new certificate finding the name it is for
    previous: Finding | None = None  # unchanged, or new at one more name: the older copy
    # New, and told already: ``sussus watch`` found it between the scans.
    told: datetime | None = None
    # New: whether the older scan looked and had nothing there. None: that cannot be told, or
    # ``reason`` says why the finding is no news.
    looked: bool | None = None


@dataclass(frozen=True, slots=True)
class ScanSnapshot:
    """Everything ``diff_scans`` needs about one scan, read from the store."""

    scan: ScanRecord
    info: dict[str, Any]
    hosts: list[Host]
    findings: list[Finding]
    check_runs: list[CheckRun]
    # Web targets the scan finished: label -> summary (with "checks") and the
    # masked URLs of the pages it crawled.
    web_targets: dict[str, dict[str, Any]] = field(default_factory=dict)
    web_pages: dict[str, frozenset[str]] = field(default_factory=dict)
    # The masked URLs of the pages that gave no usable answer, by label. ``web_pages`` never
    # holds one of them: /item?id=1 and /item?id=2 are both /item?id=<1>.
    web_unanswered: dict[str, frozenset[str]] = field(default_factory=dict)
    # The SSH stage's host records (with what matching did), by host address.
    ssh_hosts: dict[str, dict[str, Any]] = field(default_factory=dict)
    # The products the checks recognised, with the versions read (schema 7).
    components: list[ComponentSeen] = field(default_factory=list)
    # What each web service showed under each name, and the checks of it (schema 8).
    programs: list[ProgramSeen] = field(default_factory=list)
    # finding id -> when ``sussus watch`` found it on what an earlier scan read (schema 9).
    # Where the id changes with the data: what the finding is about (``_told_of``).
    told: dict[str, list[str]] = field(default_factory=dict)
    # ``installed``, by host and name.
    _installed: dict[str, dict[str, set[tuple[str, ...]]]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )

    # By host: most rules look among a host's own, and a large scan has thousands of each.
    _found: dict[str, list[Finding]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )
    _runs: dict[str, list[CheckRun]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )

    def found_on(self, host: str) -> Sequence[Finding]:
        if not self._found:
            for f in self.findings:
                self._found.setdefault(f.host, []).append(f)
        return self._found.get(host, ())

    def runs_on(self, host: str) -> Sequence[CheckRun]:
        if not self._runs:
            for run in self.check_runs:
                self._runs.setdefault(run.host, []).append(run)
        return self._runs.get(host, ())

    def installed(self, host: str, package: str) -> set[tuple[str, ...]]:
        """The host's packages of that name or source package, each with its version."""
        if host not in self._installed:
            by_name = self._installed[host] = {}
            for one in (self.ssh_hosts.get(host) or {}).get("packages") or ():
                for name in {one[0], one[3]}:
                    by_name.setdefault(name, set()).add(tuple(one))
        return self._installed[host].get(package, set())

    @classmethod
    def from_store(cls, store: EngagementStore, scan_id: str) -> ScanSnapshot:
        with store.snapshot():
            return cls._read(store, scan_id)

    @classmethod
    def _read(cls, store: EngagementStore, scan_id: str) -> ScanSnapshot:
        scan = store.get_scan(scan_id)
        if scan is None:
            raise KeyError(scan_id)
        findings = store.findings(scan_id)
        targets = {str(t.get("label")): t for t in store.web_targets(scan_id)}
        pages: dict[str, frozenset[str]] = {}
        unanswered: dict[str, frozenset[str]] = {}
        for label, target in targets.items():
            ended = target.get("stopped") == "session_ended"
            rows = store.web_pages(scan_id, label)
            unanswered[label] = frozenset(
                p["url"] for p in rows if not _answered(p["status"], ended)
            )
            pages[label] = frozenset(p["url"] for p in rows) - unanswered[label]
        return cls(
            scan=scan,
            info=store.scan_info(scan_id),
            hosts=store.hosts(scan_id),
            findings=findings,
            check_runs=store.check_runs(scan_id),
            web_targets=targets,
            web_pages=pages,
            web_unanswered=unanswered,
            ssh_hosts={str(r.get("host")): r for r in store.ssh_hosts(scan_id)},
            components=store.components(scan_id),
            programs=store.programs(scan_id),
            told=_told_about(store, findings),
        )


def _answered(status: int, session_ended: bool) -> bool:
    """Whether a crawled page is the application's own answer to look at."""
    if session_ended and (status == 401 or 300 <= status < 400):
        return False  # the crawl stopped on this one: a login page took its place
    return bool(status) and status not in NOT_SERVED  # 0: no answer at all


@dataclass(frozen=True, slots=True)
class DiffResult:
    old: ScanRecord
    new: ScanRecord
    entries: list[DiffEntry] = field(default_factory=list)

    def of(self, change: Change) -> list[DiffEntry]:
        return [entry for entry in self.entries if entry.change is change]


_ORDER = {Change.NEW: 0, Change.CLOSED: 1, Change.NOT_RETESTED: 2, Change.UNCHANGED: 3}

type _Runs = dict[tuple[str, str, int | None, str, str], CheckRun]  # with the site asked
type _RunKey = tuple[str, str, int | None, str]

# The detail ``CheckEngine.check_host`` (plugins/engine.py) records for a
# per-host plugin on the ports other than the one it answered on; the text is
# pinned in tests/unit/test_plugin_framework.py.
_ANSWERED_ON = re.compile(r"answered for the host on port (\d+)")
_VERSION_PLUGINS = frozenset({MATCH_PLUGIN_ID, EOL_PLUGIN_ID})
# Checks about the host and not one port (``PluginMeta.per_host``); a test holds the set to
# the built-in checks.
_PER_HOST = frozenset(
    {
        "print-spooler-running",
        "smb-ms17-010",
        "smb-signing-not-required",
        "smbv1-enabled",
        "windows-version",
    }
)
# Findings derived from the Windows version (matching/windows.py) carry this
# via and have no check run of their own.
_WINDOWS_VIA = WINDOWS_VIA_PLUGIN_ID
# Via checks whose clean run normally shows the component is gone (rule 6):
# the library inventory reports what it recognises on a start page answering
# 200 (up to eight scripts); a start page that stops answering 200 also reads
# as a clean run, accepted.
_SILENCE_MEANS_GONE = frozenset({"web-js-libraries"})
# Checks whose question is a name of the host, and only one of them (rule 6): the zone,
# or the server name of the TLS handshake. tests/unit/test_plugins_silence.py holds every
# built-in check that uses a name to one of these three sets.
_ABOUT_A_NAME = frozenset(
    {
        "dns-zone-transfer",
        "tls-cert-expired",
        "tls-cert-hostname-mismatch",
        "tls-cert-self-signed",
        "tls-legacy-protocol",
        "tls-weak-cipher",
        "tls-weak-key",
    }
)
# The ones whose finding is a certificate, which a server can choose by the name. The id
# does not say which; for a mismatch the finding is the name itself.
_NAME_MISMATCH = "tls-cert-hostname-mismatch"
_CERTIFICATE_CHECKS = frozenset(
    {_NAME_MISMATCH, "tls-cert-expired", "tls-cert-self-signed", "tls-weak-key"}
)
# Checks that ask the address, and follow a redirect or a script to the name as well.
_FOLLOWS_A_NAME = frozenset(
    {"http-cors-misconfig", "http-insecure-cookie", "http-security-headers", "web-js-libraries"}
)
# Asks the address and every name of the host, and says at which it saw what.
_BY_EVERY_NAME = frozenset({PRODUCT_CHECK})
# The sources each kind of version finding rests on (vulndb/sync.py, SOURCE_ORDER).
CVE_SOURCES = frozenset({"nvd", "cvelist", "osv"})
_END_OF_LIFE = frozenset(
    {EOL_PLUGIN_ID, OS_EOL_PLUGIN_ID, WINDOWS_EOL_PLUGIN_ID, PROGRAM_EOL_PLUGIN_ID}
)
_MASKED_VALUE = re.compile(r"<\d+>")  # a query value in a masked URL: its length
# Where a stored marker was seen: the evidence of web/probes.py and web/submit.py.
_SHOWN_ON = re.compile(r"^seen on: (POST )?(\S+)|is stored and shown on (\S+) in ")
# plugins_builtin/couchdb_no_auth.py has the same texts (pinned in test_report_diff.py).
_COUCHDB = "couchdb-no-auth"
_COUCHDB_OPEN_TITLES = (
    "CouchDB databases readable without authentication",
    "CouchDB has empty databases open to anonymous users",
)
_COUCHDB_LIST_CLOSED = "the database list is closed, so no database was asked for"


def _told_about(store: EngagementStore, findings: Iterable[Finding]) -> dict[str, list[str]]:
    told = store.watch_told()
    if any(_told_of(f) != f.id for f in findings):
        for one in store.watch_made():
            finding = Finding.model_validate(one)
            if (what := _told_of(finding)) != finding.id and finding.id in told:
                told[what] = sorted([*told.get(what, ()), *told[finding.id]])
    return told


# Not in the title when the login did not read which kind of updates the host gets.
_MONTH = re.compile(r", (?:monthly update|hotpatch) of [^,()]*(?=\)$)")


def _told_of(finding: Finding) -> str:
    """Its ``thing``, with the title where the id changes with the data: that names the build,
    the updates or the version that the host had when it was told. Of an installed program only
    the version: the number of its flaws changes with the data too."""
    if program_of(finding) is not None:
        version = finding.title.partition(":")[0]
        return f"{finding.host}/{finding.plugin_id}/{finding.component}/{version}"
    what = thing(finding)
    return what if what == finding.id else f"{what}/{_MONTH.sub('', finding.title)}"


def _told(finding: Finding, old: ScanSnapshot, new: ScanSnapshot) -> datetime | None:
    try:
        first, last = (datetime.fromisoformat(scan.scan.started_at) for scan in (old, new))
        days = {*new.told.get(finding.id, ()), *new.told.get(_told_of(finding), ())}
        told = (datetime.fromisoformat(one) for one in sorted(days))
        return next((one for one in told if first <= one < last), None)
    except (TypeError, ValueError):  # a date that is none
        return None


def diff_scans(old: ScanSnapshot, new: ScanSnapshot) -> DiffResult:
    """Compare ``old`` with ``new`` by stable finding id. Entries are sorted by
    change (new, closed, not re-tested, unchanged), then by priority."""
    old_by_id = {f.id: f for f in old.findings}
    new_by_id = {f.id: f for f in new.findings}
    now, before, earlier = _Seen.of(new), _Seen.of(old), _as_asked(old)

    entries: list[DiffEntry] = []
    continued = set(old_by_id) & set(new_by_id)
    left = _by_kind(f for fid, f in old_by_id.items() if fid not in continued)
    for fid, finding in new_by_id.items():
        kind = left.get((finding.host, subject(finding.plugin_id)), [])
        same = [f for f in kind if same_weakness(f, finding)]
        previous = old_by_id.get(fid) or next(iter(same), None)
        if previous is None:
            previous = next((f for f in kind if says_again(finding, new, f, old)), None)
        name = (finding.hostname or "") if finding.plugin_id in _CERTIFICATE_CHECKS else ""
        if previous is None:
            why, told = _returned(finding, old, new), _told(finding, old, new)
            if not why and compared_anew(finding, old, new):
                why = "compared_anew"
            if not why and _program_was_unknown(finding, old):
                why = "program_was_unknown"
            if not why:
                why, name = _under_another_id(finding, old, new) or ("", name)
            looked = None if why else _looked(finding, earlier, new, before)
            if looked:
                looked = _had_the_sources(finding, old, new)
            entries.append(DiffEntry(Change.NEW, finding, why, name, told=told, looked=looked))
            continue
        if names := about_another_name(previous, finding):
            entries.append(DiffEntry(Change.NEW, finding, detail=name))
            entries.append(
                DiffEntry(Change.NOT_RETESTED, previous, reason="name_not_checked", detail=names)
            )
            continue
        # An older finding is one with one newer finding only.
        once = {previous.id, *(f.id for f in same)}
        continued |= once
        kind[:] = [f for f in kind if f.id not in once]
        if added := new_names(finding, (previous, *same), old, new):
            detail = site_names(added)
            entries.append(DiffEntry(Change.NEW, finding, "weak_at_new_name", detail, previous))
        else:
            entries.append(DiffEntry(Change.UNCHANGED, finding, previous=previous))
    for fid, finding in old_by_id.items():
        if fid not in continued:
            entries.append(_gone(finding, old, new, now))
    entries.sort(key=lambda e: (_ORDER[e.change], sort_key(e.finding)))
    return DiffResult(old=old.scan, new=new.scan, entries=entries)


@dataclass(frozen=True, slots=True)
class _Seen:
    """A scan's hosts, check runs and findings, to look up in."""

    hosts: dict[str, Host]
    runs: _Runs
    found: set[_RunKey]
    no_check_data: bool

    @classmethod
    def of(cls, scan: ScanSnapshot) -> _Seen:
        return cls(
            {h.address: h for h in scan.hosts},
            _by_key(scan.check_runs, scan.programs),
            {(f.host, f.proto, f.port, f.plugin_id) for f in scan.findings},
            "checks_enabled" not in scan.info and not scan.check_runs,
        )


# Reasons for "not re-tested" that say that the scan did not look, or got no answer.
NOT_LOOKED: Final = frozenset(
    {
        "check_not_run",
        "command_failed",
        "config_not_checked",
        "host_incomplete",
        "host_key_unverified",
        "host_not_scanned",
        "login_failed",
        "module_not_checked",
        "name_not_checked",
        "no_check_data",
        "no_database",
        "page_not_crawled",
        "parameter_not_probed",
        "port_not_in_scan",
        "service_differs",
        "setting_not_read",
        "site_not_asked",
        "ssh_not_run",
        "support_not_judged",
        "updates_not_judged",
        "upstream_not_checked",
        "web_target_not_scanned",
    }
)
_LIST_NOT_LOOKED_AT = frozenset(
    {"no_list", "not_read", "no_database", "no_data", "old_data", "no_msrc", "no_kev", "no_eol"}
)


def _looked(f: Finding, old: ScanSnapshot, new: ScanSnapshot, before: _Seen) -> bool | None:
    """``DiffEntry.looked`` of a new finding: what the rules say with the scans the other way
    around, as if ``f`` had been found first. ``old``: from ``_as_asked``."""
    entry = _gone(f, new, old, before)
    if entry.change is Change.CLOSED or entry.detail == "older_data":
        return True
    if entry.reason in NOT_LOOKED or entry.detail in _LIST_NOT_LOOKED_AT:
        return False
    return None


def _had_the_sources(f: Finding, old: ScanSnapshot, new: ScanSnapshot) -> bool | None:
    """Whether the older scan's database could have shown a new finding that rests on a
    version. One with older data could (``_as_asked``), one without a source could not. None:
    it lacked some of the sources that name flaws, and had others."""
    had, has = _synced(old.info, f), _synced(new.info, f)
    if had is None or has is None:
        return True
    if f.plugin_id in _END_OF_LIFE:
        return "eol" in had
    if f.plugin_id not in (MATCH_PLUGIN_ID, WINDOWS_KEV_PLUGIN_ID, WINDOWS_KEV_OTHER_PLUGIN_ID):
        return True
    if had.keys().isdisjoint(CVE_SOURCES):
        return False
    if f.plugin_id != MATCH_PLUGIN_ID and "kev" not in had:
        return False
    return None if (has.keys() - had.keys()) & CVE_SOURCES else True


def _of_a_program(f: Finding) -> bool:
    """Whether a check of a recognised web program made ``f`` (``plugins/programs.py``). The
    version matches of the program have no ``sites``."""
    return f.via == PRODUCT_CHECK and bool(f.sites)


def _by_kind(findings: Iterable[Finding]) -> dict[tuple[str, str], list[Finding]]:
    """Findings by host and check, or by what two checks tell of one weakness."""
    kinds: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        kinds.setdefault((f.host, subject(f.plugin_id)), []).append(f)
    return kinds


def says_again(f: Finding, scan: ScanSnapshot, known: Finding, earlier: ScanSnapshot) -> bool:
    """Whether ``f`` of ``scan`` says nothing that ``known`` of an earlier scan did not. Their
    ids can differ: one scan read less, or one saw Windows from the network only."""
    if f.id == known.id:
        return not about_another_name(known, f)
    if same_setting(f, known):
        by_login = f.plugin_id in SETTINGS_PLUGIN_IDS
        login, network = (scan, earlier) if by_login else (earlier, scan)
        if not told_by_login(known if by_login else f, network.findings, login.check_runs):
            return False
        # One of the scans can know alone that there are two machines.
        return not any(
            another_machine(
                (g for g in seen.findings if g.host == f.host), read.ssh_hosts.get(f.host) or {}
            )
            for seen, read in ((network, login), (scan, scan), (earlier, earlier))
        )
    if f.host != known.host or f.plugin_id != known.plugin_id:
        return False
    if f.plugin_id == WINDOWS_EOL_PLUGIN_ID:
        return same_windows(f, known)  # another release is not another view of the same
    if f.plugin_id == OPENSSH_PLUGIN_ID:
        return _same_server(f, known) and exploited_in(f) <= exploited_in(known)
    record, before = (s.ssh_hosts.get(f.host) or {} for s in (scan, earlier))
    if (support := support_of(f)) is not None and support == support_of(known):
        return True
    if f.plugin_id in PROGRAM_PLUGIN_IDS:
        return program_says_no_more(f, record, known, before) and (
            program_read_less(known, record, before)
            or _missing_source(known, earlier, scan) is not None
        )
    return says_no_more(f, record, known, before)


def fewer_exploited(f: Finding, scan: ScanSnapshot, earlier: ScanSnapshot) -> bool:
    """Whether ``f`` of ``scan``, about an installed program, is the finding that ``earlier``
    made of the same program and version line, under another id only because it names fewer
    exploited flaws: an update took some of them away. No news (docs/ssh-windows-programs.md,
    section 2)."""
    return _exploited_since(f, earlier, scan) == []


def _exploited_since(f: Finding, old: ScanSnapshot, new: ScanSnapshot) -> list[str] | None:
    """The exploited flaws that ``f``, a finding about an installed program, names and the one
    of ``old`` about the same program and version line did not. None when ``old`` has no such
    finding, or one of the records does not say which are exploited."""
    if program_of(f) is None:
        return None
    known = next((g for g in old.found_on(f.host) if same_program(f, g)), None)
    if known is None:
        return None
    names = exploited_in_program(f, new.ssh_hosts.get(f.host) or {})
    named = exploited_in_program(known, old.ssh_hosts.get(f.host) or {})
    return None if names is None or named is None else sorted(names - named)


def _programs(scan: ScanSnapshot, host: str) -> dict[str, Any]:
    """What the scan wrote down of the host's installed programs (``matching.programs``)."""
    matching = (scan.ssh_hosts.get(host) or {}).get("matching") or {}
    return matching.get("programs") or {}


def _under_another_id(f: Finding, old: ScanSnapshot, new: ScanSnapshot) -> tuple[str, str] | None:
    """The reason and its detail for a new finding of a program that had one before."""
    since = _exploited_since(f, old, new)
    if since is None:
        return None
    if any(_programs(s, f.host).get("exploited") is None for s in (old, new)):
        return "exploited_unknown", ""  # a scan without CISA's catalogue
    return ("more_exploited", _named(since)) if since else ("fewer_exploited", "")


def _same_server(f: Finding, other: Finding) -> bool:
    """Whether two ``windows-openssh-outdated`` findings are of one server and version."""
    return (f.host, f.proto, f.port, f.title) == (other.host, other.proto, other.port, other.title)


def _guessed(f: Finding) -> tuple[str, ...]:
    """The CVEs of a guess made from the network's Windows version."""
    if f.plugin_id == WINDOWS_KEV_PLUGIN_ID:
        return f.cve
    if f.plugin_id == WINDOWS_KEV_OTHER_PLUGIN_ID:
        return tuple(other_parts(f.description).cves)
    return ()


def _answers(f: Finding, scan: ScanSnapshot) -> list[str]:
    """What the scan's login said of a network guess, one answer per CVE; empty when it
    left one of them open."""
    cves = _guessed(f)
    matching = (scan.ssh_hosts.get(f.host) or {}).get("matching") or {}
    answered = matching.get("answered") or {}
    return [str(answered[c]) for c in cves] if cves and all(c in answered for c in cves) else []


def held_back(f: Finding, old: ScanSnapshot, new: ScanSnapshot) -> bool:
    """Whether ``f`` of ``new`` may be there only because its login read less than the one of
    ``old``: nobody knows yet whether it is news."""
    return _returned(f, old, new) == "answered_before"


def _returned(f: Finding, old: ScanSnapshot, new: ScanSnapshot) -> str:
    """``answered_before``: only the missing login makes this network finding new."""
    before, now = old.ssh_hosts.get(f.host) or {}, new.ssh_hosts.get(f.host) or {}
    if f.via.startswith("ssh:"):
        return "answered_before" if esu_not_read(f, now, before) else ""
    if now.get("status") in HOST_KEY_RESULTS:
        return ""  # another machine may have the address
    windows = before.get("windows") or {}
    if f.plugin_id == OPENSSH_PLUGIN_ID:
        # The login showed a build from GitHub, for which Microsoft names no flaws.
        github = windows.get("openssh_packages") == [] and windows.get("packages") is not None
        unread = (now.get("windows") or {}).get("openssh_packages") is None
        known = github and unread and any(_same_server(f, g) for g in old.findings)
        return "answered_before" if known and f.cve else ""
    if not can_be_build(f, windows.get("build")):
        return ""
    matching, judged = before.get("matching") or {}, now.get("matching") or {}
    if f.plugin_id == WINDOWS_EOL_PLUGIN_ID:
        answered = matching.get("eol_checked") and not judged.get("eol_checked")
    else:
        answered = _answers(f, old) and left_open_unread(now, _guessed(f))
    return "answered_before" if answered else ""


def _program_was_unknown(f: Finding, old: ScanSnapshot) -> bool:
    """Whether the older scan is from a Sussus that read the host's list of programs and did not
    know Microsoft's own ones, so that the program can have been there."""
    lists = list_of(old.ssh_hosts.get(f.host) or {})
    known = lists is None or bool(lists.builds)
    return not known and "msrc" in sources_of(f)


def _another_way(f: Finding, old: ScanSnapshot, new: ScanSnapshot) -> bool:
    """Whether the two scans compared the version ``f`` rests on in different ways, or may
    have."""
    before, now = _way(old.info, f), _way(new.info, f)
    return not before[0] or before != now


def _way(info: dict[str, Any], f: Finding) -> tuple[str, dict[str, str]]:
    """Which Sussus compared the version ``f`` rests on ("" when the scan did not keep it),
    and by which reader each source had been read. A check's component is compared while the
    checks run: an update or a sync can come before the scan ends."""
    code, readers = info.get("matching"), info.get("vulndb_readers")
    if f.via and not f.via.startswith("ssh:"):
        code = info.get("component_matching", code)
        readers = info.get("component_readers", readers)
    return str(code or ""), dict(readers or {})


def unchanged_since(changed: str, synced: Iterable[str]) -> bool:
    """Whether data from these syncs had a record as it is now, which a source last changed on
    the day ``changed``. A day between, because what a source gives is some hours old: NVD
    makes its feeds every two hours, and after midnight the CVE List gives the day before."""
    days = [str(at)[:10] for at in synced]
    if not days:
        return True
    try:
        return date.fromisoformat(changed) < date.fromisoformat(min(days)) - timedelta(days=1)
    except ValueError:
        return False


def _versions_read(f: Finding, scan: ScanSnapshot) -> dict[tuple[str, ...], str]:
    """What ``scan`` read of the product of a version match on its service: all that the
    comparison goes by, and the version alone."""
    if f.via:
        place = (f.host, f.proto, f.port, f.component)
        return {
            (c.product, c.version, c.edition): c.version
            for c in scan.components
            if (c.host, c.proto, c.port, c.product) == place and c.version
        }
    service = _service(scan.hosts, f)
    return {
        (cpe.format(),): plain(cpe.version)
        for cpe in (() if service is None else versioned_cpes(service))
        if f.component in ("", product_key(cpe))
    }


_SECURITY_BUILD = re.compile(r"\+security-[0-9]+")


def _versions_as(old: ScanSnapshot, f: Finding, new: ScanSnapshot) -> dict[tuple[str, ...], str]:
    """What ``new`` read of the product, as the Sussus that made ``old`` would have read it.
    Until 2026-12-29, when it did not keep ``vulndb_readers``, that read Grafana's
    "11.6.1+security-01" as "11.6.1"."""
    versions = _versions_read(f, new)
    if _way(old.info, f)[1]:
        return versions
    return {
        tuple(_SECURITY_BUILD.sub("", part) for part in what): _SECURITY_BUILD.sub("", version)
        for what, version in versions.items()
    }


def _same_version(f: Finding, old: ScanSnapshot, new: ScanSnapshot) -> bool:
    """Whether ``new``, which lacks ``f``, read the version again that ``f`` rests on. With two
    versions of a product on a port (two sites, two copies of a library) that is the one the
    finding names: the other can be gone, and says nothing of this one."""
    before = _versions_read(f, old)
    named = {what for what, v in before.items() if f.matched is not None and v == f.matched.version}
    return bool(before) and (named or before.keys()) <= _versions_as(old, f, new).keys()


_FLAWS_OF_PROGRAMS = frozenset(PROGRAM_PLUGIN_IDS) - {PROGRAM_EOL_PLUGIN_ID}


def _judged_before(f: Finding, old: ScanSnapshot, new: ScanSnapshot, kev_moved: bool) -> bool:
    """Whether ``old`` compared the version of an installed program that ``f`` is about, and
    neither the end-of-life data nor CISA's catalogue explains why it had another answer."""
    record, before = (s.ssh_hosts.get(f.host) or {} for s in (new, old))
    now, was = judged_program(f, record), judged_program(f, before)
    if any(now.get(k) != was.get(k) for k in ("newest", "support")):
        return False  # a release that is out since then, or the end of the support
    if not versions_judged(f, before) or (
        versions_judged(f, record)[:1] != versions_judged(f, before)[:1]
    ):
        return False
    if not parts_judged(f, record).items() <= parts_judged(f, before).items():
        return False  # a part of .NET that was not there, or had another version
    earlier = [
        g
        for g in old.found_on(f.host)
        if g.plugin_id in _FLAWS_OF_PROGRAMS and g.component == f.component
    ]
    if not kev_moved or not (earlier or f.plugin_id == PROGRAM_NO_UPDATE_PLUGIN_ID):
        return True
    # The catalogue decides which finding of a program there is, and when it got a flaw is
    # not kept.
    names = exploited_in_program(f, record)
    return names is not None and names <= frozenset().union(
        *(exploited_in_program(g, before) or () for g in earlier)
    )


def compared_anew(f: Finding, old: ScanSnapshot, new: ScanSnapshot) -> bool:
    """Whether ``f`` of ``new``, which ``old`` lacks, is a match on a version that ``old`` read
    too, and is there because Sussus now compares in another way."""
    of_program = f.plugin_id in _FLAWS_OF_PROGRAMS
    if not (of_program or f.plugin_id == MATCH_PLUGIN_ID) or not _another_way(f, old, new):
        return False
    sources = frozenset(sources_of(f)) if of_program else CVE_SOURCES
    has, had = _synced(new.info, f), _synced(old.info, f)
    if not has or not had or not sources & has.keys() <= had.keys():
        return False
    # A sync that ended while the checks ran is only in the state at the end.
    ended = _synced(new.info) or {}
    moved = {
        s: had[s] for s in sources & has.keys() if not had[s] == has[s] == ended.get(s, has[s])
    }
    if not moved.keys().isdisjoint(new.info.get("vulndb_outdated") or ()):
        return False  # one that had not said yet when it changed the record
    if of_program:
        kev_moved = has.get("kev") != had.get("kev")
        return _judged_before(f, old, new, kev_moved) and unchanged_since(f.changed, moved.values())
    now, before = _versions_as(old, f, new), _versions_read(f, old)
    if not now or not now.keys() <= before.keys():
        return False
    if f.via:
        # At a name that the older scan looked at and that did not show the version, it is new.
        shown = {
            site
            for c in old.components
            if (c.product, c.version, c.edition) in now
            and (c.host, c.proto, c.port) == (f.host, f.proto, f.port)
            for site in c.sites or ("",)
        }
        if new_names(f, (f.model_copy(update={"sites": tuple(shown)}),), old, new):
            return False
    return unchanged_since(f.changed, moved.values())


def same_weakness(f: Finding, g: Finding) -> bool:
    """One weakness of a web program that two scans tell by different names of the host."""
    return (
        _of_a_program(f)
        and (f.host, f.proto, f.port, f.plugin_id) == (g.host, g.proto, g.port, g.plugin_id)
        and bool(set(f.sites) & set(g.sites))
    )


def new_names(
    f: Finding, earlier: Iterable[Finding], old: ScanSnapshot, new: ScanSnapshot
) -> list[str]:
    """The names of the host at which ``f`` of ``new`` is new, though ``earlier`` findings of
    ``old`` say the same. A name of any other check than those of a web program counts only when
    the older scan looked there and found nothing."""
    known = {site for g in earlier for site in g.sites or ("",)}
    added = [site for site in f.sites or ("",) if site not in known]
    if not added or _of_a_program(f):
        return added
    asked, paths = (f.host, f.port, f.via or f.plugin_id), _paths_of(f, new)
    clean = {
        r.site
        for r in old.runs_on(f.host)
        if (r.host, r.port, r.plugin_id) == asked
        and (r.status == "ran" or _asked_for(r, paths))
        and (not r.moved_to or (paths and paths.isdisjoint(r.moved_to) and REST not in r.moved_to))
    }
    return [site for site in added if site in clean]


def _gone(
    f: Finding,
    old: ScanSnapshot,
    new: ScanSnapshot,
    now: _Seen,
) -> DiffEntry:
    """Apply the coverage rules of the module docstring to a finding the newer scan lacks."""
    hosts, runs, found = now.hosts, now.runs, now.found

    def not_retested(reason: str, detail: str = "") -> DiffEntry:
        return DiffEntry(Change.NOT_RETESTED, f, reason=reason, detail=detail)

    if f.web_target:
        return _web_gone(f, new, not_retested)
    if f.via.startswith("ssh:"):
        return _ssh_gone(f, old, new, not_retested)
    if now.no_check_data:
        return not_retested("no_check_data")
    host = hosts.get(f.host)
    if host is None:
        return not_retested("host_not_scanned")
    if not host.complete:
        return not_retested("host_incomplete")
    if f.plugin_id == WINDOWS_KEV_PLUGIN_ID and f.cve:
        for g in new.found_on(f.host):
            if f.cve[0] in DIRECT_TESTS.get(g.plugin_id, ()):
                return not_retested("found_directly", g.title)
    if f.plugin_id == WINDOWS_EOL_PLUGIN_ID:
        # Rule SW: the login took the network's finding over and could not judge it.
        record = new.ssh_hosts.get(f.host) or {}
        matching, info = record.get("matching") or {}, record.get("windows") or {}
        release = str(matching.get("release") or "")
        if release and can_be_build(f, info.get("build")):
            if not matching.get("eol_checked"):
                return not_retested("support_not_judged", release)
            still = any(g.plugin_id == WINDOWS_EOL_PLUGIN_ID for g in new.found_on(f.host))
            reason = "replaced" if still else "login_showed_support"
            return DiffEntry(Change.CLOSED, f, reason=reason)
    if answers := _answers(f, new):
        if "undecided" in answers:
            return not_retested("updates_not_judged", "undecided")
        if "missing" in answers:
            named = {
                cve
                for g in new.found_on(f.host)
                if g.plugin_id in (UPDATE_PLUGIN_ID, DOTNET_PLUGIN_ID)
                for cve in g.cve
            }
            if named.isdisjoint(_guessed(f)):
                return not_retested("updates_not_judged", "undecided")
            return DiffEntry(Change.CLOSED, f, reason="replaced")
        other = set(answers) == {"other_release"}
        return DiffEntry(Change.CLOSED, f, reason="other_release" if other else "login_showed_fix")
    if f.port is not None and (f.proto, f.port) not in {(s.proto, s.port) for s in host.services}:
        if certainly_probed(f, old, new, host):
            if (elsewhere := _on_another_port(f, new)) is not None:
                return not_retested("check_not_run", elsewhere)
            return DiffEntry(Change.CLOSED, f, reason="port_closed")
        return not_retested("port_not_in_scan")
    if f.port is not None:
        before, after = _service(old.hosts, f), _service(new.hosts, f)
        # A check that spoke plain HTTP to a TLS port "ran" and saw nothing:
        # that proves nothing about what is behind the TLS.
        if before is not None and after is not None and before.tls != after.tls:
            return not_retested("service_differs", f"tls {before.tls} -> {after.tls}")
    if _of_a_program(f):
        return _program_gone(f, old, new, runs, not_retested)
    if f.plugin_id == WINDOWS_KEV_PLUGIN_ID and f.cve:
        summary = next(
            (
                g
                for g in new.found_on(f.host)
                if g.plugin_id == WINDOWS_KEV_OTHER_PLUGIN_ID and f.cve[0] in g.description
            ),
            None,
        )
        if summary is not None:
            return not_retested("set_aside", summary.title)
    if f.via == _WINDOWS_VIA:
        checked: tuple[str, ...] = (MATCH_PLUGIN_ID, f.via)
    else:
        checked = (f.plugin_id, f.via) if f.via else (f.plugin_id,)
    sites, paths = f.sites or ("",), _paths_of(f, old)
    shown_at = _sites_seen(f, old) if PRODUCT_CHECK in checked else set[str]()
    asked_again: list[tuple[str, str, CheckRun | None]] = []
    read_again = _version_read_again(f, old, new)
    for plugin_id in checked:
        prefix = "" if plugin_id == f.plugin_id else f"{plugin_id}: "
        for site in sites:
            # The database lookup of an address's service is not asked by any name.
            by = "" if plugin_id in _VERSION_PLUGINS else site
            run = runs.get((f.host, f.proto, f.port, plugin_id, by))
            if run is None and by:
                if any((r.port, r.site) == (f.port, by) for r in new.runs_on(f.host)):
                    return not_retested("check_not_run", f"{prefix}no run recorded as {by}")
                return not_retested("name_not_checked", f"{prefix}{_not_asked(by, f, new)}")
            if run is None or (plugin_id == f.via and read_again):
                asked_again.append((plugin_id, by, run))
                continue
            if plugin_id == PRODUCT_CHECK and shown_at and "" not in shown_at:
                # Its redirects are the address's, and the program was at a name.
                run = run.model_copy(update={"moved_to": {}})
            there = _follow(run, runs, paths)
            if isinstance(there, str):
                if plugin_id == PRODUCT_CHECK and run.status != "ran":  # its detail names the site
                    return not_retested("check_not_run", f"{prefix}{run.status}: {run.detail}")
                return not_retested("name_not_checked", f"{prefix}sent to {there}, not asked there")
            asked_again += [(plugin_id, by, r) for r in there]
            if elsewhere := _still_shown(f, [r for r in there if r is not run], new):
                return not_retested("check_not_run", f"{prefix}still reported at {elsewhere}")
    for plugin_id, _, run in asked_again:
        prefix = "" if plugin_id == f.plugin_id else f"{plugin_id}: "
        if run is None:
            return not_retested("check_not_run", prefix + "no run recorded")
        if run.status != "ran" and not (
            _asked_for(run, paths)
            or (run.status == "no_result" and plugin_id == f.via and read_again)
        ):
            what = f"{run.status}: {run.detail}" if run.detail else run.status
            return not_retested("check_not_run", prefix + what)
        if f.plugin_id == OPENSSH_PLUGIN_ID and (f.host, f.proto, f.port, plugin_id) in found:
            return DiffEntry(Change.CLOSED, f, reason="replaced")
        answered = _ANSWERED_ON.fullmatch(run.detail)
        if answered is not None and (f.host, f.proto, int(answered[1]), plugin_id) in found:
            return not_retested("check_not_run", f"{prefix}{run.detail}, still reported there")
        if any(
            (r.plugin_id, r.detail) == (plugin_id, NO_SMBV1) for r in new.runs_on(f.host)
        ) and any(g.plugin_id == SMBV1_CHECK for g in new.found_on(f.host)):
            return not_retested("check_not_run", f"{NO_SMBV1}, but {SMBV1_CHECK} found SMBv1")
        if run.detail == UNNAMED_SERVER:
            return not_retested("check_not_run", run.detail)
        if (
            plugin_id == _COUCHDB
            and f.title in _COUCHDB_OPEN_TITLES
            and run.detail == _COUCHDB_LIST_CLOSED
        ):
            return not_retested("check_not_run", run.detail)
    names = _other_name(f, host, old, new) if "" in sites else ""
    if names:
        return not_retested("name_not_checked", names)
    if f.plugin_id in _BY_EVERY_NAME or f.via in _BY_EVERY_NAME:
        left_out = (_sites_seen(f, old) or _sites_asked(f, old)) - _sites_asked(f, new)
        if left_out:
            return not_retested("site_not_asked", site_names(left_out))
    if (missing := _missing_source(f, old, new)) is not None:
        return not_retested("no_database", missing)
    if (f.plugin_id in _VERSION_PLUGINS or f.via == _WINDOWS_VIA) and f.via:
        # The component comes only with an observation of the via check: no
        # version of the product means none was matched this time (unless the
        # silence of the check shows the component itself is gone).
        if f.component and f.via != _WINDOWS_VIA:
            missing = _version_not_read(f, asked_again, old, new)
        else:
            read = (f.host, f.proto, f.port, f.via) in found
            missing = "" if read else f"{f.via}: no version reported"
        if missing and f.via not in _SILENCE_MEANS_GONE:
            return not_retested("check_not_run", missing)
    elif f.plugin_id in _VERSION_PLUGINS:
        service = next((s for s in host.services if (s.proto, s.port) == (f.proto, f.port)), None)
        if service is None or next(versioned_cpes(service), None) is None:
            return not_retested("check_not_run", "no version detected")
        if (less := _less_of_the_version(f, _service(old.hosts, f), service)) is not None:
            return not_retested("check_not_run", less)
    if f.plugin_id == MATCH_PLUGIN_ID and _same_version(f, old, new):
        reason = "compared_anew" if _another_way(f, old, new) else "data_changed"
        return DiffEntry(Change.CLOSED, f, reason=reason)
    if (f.plugin_id == EOL_PLUGIN_ID and _same_version(f, old, new)) or _same_build(f, new):
        return DiffEntry(Change.CLOSED, f, reason="data_changed")
    return DiffEntry(Change.CLOSED, f, reason="check_ran")


def _same_build(f: Finding, new: ScanSnapshot) -> bool:
    """Whether what rests on the Windows version that the network shows is gone, with the same
    build there: then only the data can have changed. Not for a guess that a direct test
    answered."""
    if f.via != _WINDOWS_VIA or (build := finding_build(f)) is None:
        return False
    if any(
        r.status == "ran"
        and r.detail not in (OTHER_SERVER, UNNAMED_SERVER)
        and not DIRECT_TESTS.get(r.plugin_id, frozenset()).isdisjoint(f.cve)
        for r in new.runs_on(f.host)
    ):
        return False
    return any(
        g.plugin_id == _WINDOWS_VIA and g.port == f.port and finding_build(g) == build
        for g in new.found_on(f.host)
    )


def _by_key(runs: Iterable[CheckRun], programs: Iterable[ProgramSeen] = ()) -> _Runs:
    """``programs``: the names that ``web-product`` asked by in its one run on a service."""
    out: _Runs = {(r.host, r.proto, r.port, r.plugin_id, r.site): r for r in runs}
    for seen in programs:
        run = out.get((seen.host, seen.proto, seen.port, PRODUCT_CHECK, ""))
        if run is not None and seen.site:
            by_name = run.model_copy(update={"site": seen.site, "moved_to": {}})
            out[seen.host, seen.proto, seen.port, PRODUCT_CHECK, seen.site] = by_name
    return out


def gaps_of(runs: list[CheckRun]) -> list[CheckRun]:
    """The runs without an answer, less those whose site was asked by its name instead: the
    run for that name has its own answer, or is a gap itself."""
    by_key = _by_key(runs)
    return [
        r
        for r in runs
        if r.status != "ran" and not (REST in r.moved_to and isinstance(_follow(r, by_key), list))
    ]


# "GET / ; GET /login" of most checks, "GET /, GET /health" of ``web-product``.
_REQUEST_PATH = re.compile(r"\b(?:GET|HEAD|OPTIONS) (/\S*?),?(?=\s|$)")


def sites_not_asked(
    runs: list[CheckRun], programs: Iterable[ProgramSeen] = ()
) -> list[tuple[str, int, str]]:
    """(host, port, URL) for each site that a port sent checks to and no check asked.
    ``programs``: the sites that ``web-product`` asked in its one run on a service."""
    asked = {(r.host, r.port, r.site) for r in runs}
    by_product = asked | {(p.host, p.port, p.site) for p in programs}
    return sorted(
        {
            (r.host, r.port, "/".join(url.split("/")[:3]))
            for r in runs
            for url in r.moved_to.values()
            if r.port
            and (r.host, *_place(url))
            not in (by_product if r.plugin_id == PRODUCT_CHECK else asked)
        }
    )


def _place(url: str) -> tuple[int, str]:
    """The port and the name of a ``CheckRun.moved_to`` URL."""
    name, _, port = url.split("/")[2].rpartition(":")
    return int(port), name


def _paths_of(f: Finding, old: ScanSnapshot) -> set[str]:
    """The paths a finding rests on, from the request its check wrote down ("GET / ; GET
    /login"). A version's CVE has none of its own: those of the check that saw the version."""
    source = (f.host, f.port, f.via, f.component)
    seen = [
        g.evidence.request
        for g in (f, *old.found_on(f.host))
        if g is f or (g.host, g.port, g.plugin_id, g.component) == source
    ]
    return {plain_path(path) for request in seen for path in _REQUEST_PATH.findall(request)}


def _asked_for(run: CheckRun, paths: set[str]) -> bool:
    """Whether a check asked for ``paths``, when it is a gap only because the engagement
    excludes others. An exclusion stays, so this must not keep a finding open for good."""
    held_back = run.detail.removesuffix(EXCLUDED)
    if held_back == run.detail:
        return False
    left_out = set(held_back.split(" ; "))
    if run.plugin_id == PRODUCT_CHECK:
        # At one of the names, which it did not ask then. ``site_not_asked`` tells whether
        # the program was there.
        left_out.discard("/")
    return not left_out or (bool(paths) and paths.isdisjoint(left_out))


def _follow(
    run: CheckRun, runs: _Runs, paths: Collection[str] | None = None
) -> list[CheckRun] | str:
    """The runs that answered for ``run``: itself, unless it was sent on for every path, and
    those where it was sent for one of ``paths`` (empty: for any path). Those are the runs
    for the name on the port the redirect named, and on the port that sent it. The site when
    nobody asked there, or the page of it. Without ``paths`` only the sites matter."""
    out: list[CheckRun] = []
    seen, todo = {(run.port, run.site)}, [run]
    while todo:
        here = todo.pop()
        to = here.moved_to
        if REST not in to:
            out.append(here)
        for url in sorted({to.get(p, to.get(REST, "")) for p in paths or to} - {""}):
            to_port, name = _place(url)
            if paths is not None and url.count("/") > 2:
                return url  # a page there that no check asks for
            for port in (to_port, here.port):
                there = runs.get((run.host, run.proto, port, run.plugin_id, name))
                if there is None:  # not in scope or not scanned; or more than MAX_SITES
                    return url if port == to_port else f"{name}:{port}"
                if (port, name) not in seen:
                    seen.add((port, name))
                    todo.append(there)
    return out or run.moved_to[REST]  # a loop of redirects answers nothing


def answered_at(
    f: Finding, sites: Iterable[str], scan: ScanSnapshot
) -> dict[str, set[tuple[int | None, str]]]:
    """For each of ``sites``, the ports and names whose answers the check behind ``f`` got for
    it in ``scan``: its own, and where the server sends every path of it."""
    runs = _by_key((r for r in scan.check_runs if r.plugin_id == f.via), scan.programs)
    out: dict[str, set[tuple[int | None, str]]] = {}
    for site in sites:
        out[site] = {(f.port, site)}
        run = runs.get((f.host, f.proto, f.port, f.via, site))
        if run is not None and REST in run.moved_to:
            there = _follow(run, runs)
            out[site] |= set() if isinstance(there, str) else {(r.port, r.site) for r in there}
    return out


def _places(f: Finding | ComponentSeen) -> set[tuple[int | None, str]]:
    """The port and each name that showed ``f`` ("" for the address)."""
    return {(f.port, site) for site in f.sites or ("",)}


def _version_not_read(
    f: Finding,
    asked_again: list[tuple[str, str, CheckRun | None]],
    old: ScanSnapshot,
    new: ScanSnapshot,
) -> str:
    """Why the newer scan does not know the version of the product ``f`` is about; empty when
    it read one everywhere that ``f`` was seen."""
    missing = f"{f.via}: no version of {f.component} read"
    here = [
        c for c in new.components if (c.host, c.proto, c.product) == (f.host, f.proto, f.component)
    ]

    def read(at: Callable[[ComponentSeen], bool]) -> bool:
        """Whether some check read a version each time it saw the product there."""
        by_check: dict[str, list[str]] = {}
        for c in here:
            if at(c):
                by_check.setdefault(c.plugin_id, []).append(c.version)
        return any(all(versions) for versions in by_check.values())

    if f.via in _BY_EVERY_NAME:
        ports, hidden = set[int | None](), set[str]()
        for site, places in answered_at(f, _sites_seen(f, old), new).items():
            shown = {(p, name) for p, name in places if name in _sites_seen(f, new, p)}
            told = {(p, name) for p, name in shown if name in _sites_seen(f, new, p, True)}
            if told and told == shown:
                ports |= {port for port, _ in told}
            else:  # read at one site, while another that showed the product does not any more
                hidden.add(site)
        for port in ports or {f.port}:
            if not read(lambda c, port=port: c.port == port):  # type: ignore[misc]
                return missing
        return f"{missing} ({site_names(hidden)})" if hidden and new.programs else ""
    for plugin_id, site, run in asked_again:
        if plugin_id != f.via or run is None:
            continue
        # Where the check was sent, or on the redirect itself (``X-Powered-By``).
        places = {(run.port, run.site), (f.port, site)}

        def there(c: ComponentSeen, places: Collection[tuple[int | None, str]] = places) -> bool:
            if c.plugin_id not in _BY_EVERY_NAME:
                return not _places(c).isdisjoint(places)
            by = {
                (p.port, p.site)
                for p in new.programs
                if (p.host, p.port, p.product, p.version) == (c.host, c.port, c.product, c.version)
            }
            return not by.isdisjoint(places) if by else c.port in {port for port, _ in places}

        if not read(there):
            return f"{missing} as {run.site}" if run.site else missing
    return ""


def _still_shown(f: Finding, there: list[CheckRun], new: ScanSnapshot) -> str:
    """Where a check that was sent on found what ``f`` says: it has moved, it is not gone."""

    def what(g: Finding) -> tuple[str, str, str, str]:
        # Of the paths only the first: "/" can lead to "/login" on the one site alone.
        first = _REQUEST_PATH.search(g.evidence.request)
        return g.host, g.plugin_id, g.title, first[1] if first else g.evidence.request

    for g in new.found_on(f.host) if there else ():
        if what(g) == what(f):
            by_us = PRODUCT_CHECK in (g.plugin_id, g.via)
            at = {(g.port, site) for site in _sites_seen(g, new)} if by_us else _places(g)
            for run in there:
                if (run.port, run.site) in at:
                    return f"{run.site or run.host}:{run.port}"
    return ""


def _not_asked(site: str, f: Finding, new: ScanSnapshot) -> str:
    asked = sorted({r.site for r in new.runs_on(f.host) if r.port == f.port})
    return f"{site}; checked: {', '.join(name or f.host for name in asked) or 'no name'}"


def about_another_name(before: Finding, after: Finding) -> str:
    """The two names when findings with one id are about the certificates of two names; else
    empty. A certificate that both names get is one finding (the excerpt says which
    certificate it was), except that a mismatch is about the name itself."""
    if after.plugin_id not in _CERTIFICATE_CHECKS or not before.hostname or not after.hostname:
        return ""
    if before.hostname == after.hostname:
        return ""
    same = before.evidence.excerpt == after.evidence.excerpt
    if same and after.plugin_id != _NAME_MISMATCH:
        return ""
    return f"{before.hostname}; checked: {after.hostname}"


def port_it_moved_to(f: Finding, new: ScanSnapshot) -> int | None:
    """Where the newer scan has ``f``, a finding of a per-host check that is not on its old
    port any more."""
    if f.via not in _PER_HOST and f.plugin_id not in _PER_HOST:
        return None
    # ``via``: a login's end-of-life finding is of the same check, but rests on no port
    # (rule SW).
    same = (f.plugin_id, f.cve, f.via)
    found = (g.port for g in new.found_on(f.host) if (g.plugin_id, g.cve, g.via) == same)
    return next(found, None)


def _on_another_port(f: Finding, new: ScanSnapshot) -> str | None:
    """Why a per-host finding is not gone with its port: the newer scan has it on another
    port of the host, or its check could not tell there. Else None."""
    check = f.via if f.via in _PER_HOST else f.plugin_id
    if check not in _PER_HOST:
        return None
    if (port := port_it_moved_to(f, new)) is not None:
        return f"port closed; still reported on port {port}"
    for run in new.check_runs:
        if (run.host, run.plugin_id) == (f.host, check) and run.status != "ran":
            why = f"{run.status}: {run.detail}" if run.detail else run.status
            return f"port closed; {check} on port {run.port}: {why}"
    return None


def _other_name(f: Finding, host: Host, old: ScanSnapshot, new: ScanSnapshot) -> str:
    """Which names the two scans asked about when they differ and it matters, else empty."""
    asked = _asked_name(host, new.info)
    if f.plugin_id in _ABOUT_A_NAME:
        before = f.hostname
        if before == asked:
            return ""
    elif f.plugin_id in _FOLLOWS_A_NAME or f.via in _FOLLOWS_A_NAME:
        # A match's own ``hostname`` can be one Nmap found: ask the older scan's record.
        old_host = next((h for h in old.hosts if h.address == f.host), None)
        before = None if old_host is None else _asked_name(old_host, old.info)
        if before is None or before == asked:
            return ""  # with a name now and none before, the newer scan saw more
    else:
        return ""
    return f"{before or 'no name'}; checked: {asked or 'no name'}"


def _sites_asked(f: Finding, scan: ScanSnapshot) -> set[str]:
    """The sites ``web-product`` asked the service of ``f`` for: names, and "" for the
    address. A scan from before schema 8 did not keep them: the names its checks had."""
    kept = {p.site for p in scan.programs if (p.host, p.proto, p.port) == (f.host, f.proto, f.port)}
    if kept:
        return kept
    names = (h.hostnames for h in scan.hosts if h.address == f.host)
    resolved = scan.info.get("resolved_names")
    return {"", *(name for one in names for name in one if resolved is None or name in resolved)}


def _sites_seen(
    f: Finding, scan: ScanSnapshot, port: int | None = None, versioned: bool = False
) -> set[str]:
    """The sites where the scan saw the program that ``f`` is about, or about a part of, or
    read its version, on ``port`` (that of ``f`` by default). None for a scan from before
    schema 8, which did not keep them."""
    return {
        p.site
        for p in scan.programs
        if (p.host, p.proto, p.port) == (f.host, f.proto, port or f.port)
        and p.program
        and (p.product == shown_by(f.component) != "" or f.title.startswith(f"{p.program} "))
        and (p.version or not versioned)
    }


def _version_read_again(f: Finding, old: ScanSnapshot, new: ScanSnapshot) -> bool:
    """Whether ``web-product`` read a version anew at every site where the older scan saw the
    program ``f`` is about. Then a request it got no answer to says nothing about ``f``."""
    before = _sites_seen(f, old) if f.via in _BY_EVERY_NAME else set()
    return bool(before) and before <= _sites_seen(f, new, versioned=True)


def site_names(sites: Collection[str]) -> str:
    """The names of a host that something was seen at, as text."""
    return ", ".join(site or "by address" for site in sorted(sites))


def _synced(info: dict[str, Any], f: Finding | None = None) -> dict[str, str] | None:
    """The database sources ``f`` was looked up in, and when each was synced; None when the
    scan did not record them. A check's component is looked up while the checks run. Without
    ``f``: as they were at the scan's end."""
    if f is not None and f.via and not f.via.startswith("ssh:"):
        during = info.get("component_sources")
        if isinstance(during, dict):
            return {str(source): str(at) for source, at in during.items() if at}
    states = info.get("vulndb")
    if not isinstance(states, list):
        return None
    return {
        str(s.get("source")): str(s["last_success"])
        for s in states
        if isinstance(s, dict) and s.get("last_success")
    }


def _missing_source(f: Finding, old: ScanSnapshot, new: ScanSnapshot) -> str | None:
    """A source the finding rests on that the newer scan's database lacked, or had only as
    it was before the older scan (two databases, or one restored from a backup)."""
    has = _synced(new.info, f)
    if has is None:
        return None
    had = _synced(old.info, f) or {}
    advisories: set[str] = set()
    if f.plugin_id in _END_OF_LIFE:
        needed = {"eol"}
    elif f.plugin_id in _FLAWS_OF_PROGRAMS:
        # endoflife.date says which release of a program is the newest one.
        needed = {s for s in (*sources_of(f), "kev", "eol") if s in had}
    elif f.plugin_id in (MATCH_PLUGIN_ID, WINDOWS_KEV_PLUGIN_ID, WINDOWS_KEV_OTHER_PLUGIN_ID):
        # Which source named the CVE is not stored, so every one the older scan had.
        needed = {s for s in CVE_SOURCES if s in had}
        if f.plugin_id != MATCH_PLUGIN_ID:
            needed |= {"kev"}
    elif f.plugin_id == UPSTREAM_PLUGIN_ID:
        needed, advisories = set(), {"redhat"}
    elif f.plugin_id in (PACKAGE_PLUGIN_ID, NO_UPDATE_PLUGIN_ID, REBOOT_PLUGIN_ID):
        needed, advisories = set(), {_advisory_source(f, new)}
    else:
        return None
    gone = [s for s in sorted(needed) if s not in has]
    # Rules S3 and SU tell whether the host's release had advisories at all.
    gone += [
        f"{s} from {has[s][:10]}, the older scan's from {had[s][:10]}"
        for s in sorted(needed | advisories)
        if s in has and s in had and has[s] < had[s]
    ]
    return ", ".join(gone) or None


def _advisory_source(f: Finding, new: ScanSnapshot) -> str:
    matching = (new.ssh_hosts.get(f.host) or {}).get("matching")
    release = matching.get("release") if isinstance(matching, dict) else None
    return ADVISORY_SOURCES.get(str(release or "").partition(":")[0], "")


def _less_of_the_version(f: Finding, before: Service | None, after: Service) -> str | None:
    """Why the newer scan did not read the version ``f`` rests on again, else None."""
    if before is None:
        return None
    seen: dict[str, set[str]] = {}
    for cpe in versioned_cpes(after):
        seen.setdefault(product_key(cpe), set()).add(plain(cpe.version))
    replaced = after.product not in ("", before.product)
    main = next((product_key(cpe) for cpe in versioned_cpes(before)), "")
    for cpe in versioned_cpes(before):
        product = product_key(cpe)
        if f.component not in ("", product):  # "": from before 2026-12-27, so any of them
            continue
        was, now = plain(cpe.version), seen.get(product, set())
        if now and all(_shorter(was, version) for version in now):
            return f"less of the version seen: {was} -> {', '.join(sorted(now))}"
        if not now and not (replaced and product == main):
            # Nmap names no product it saw without a version when it saw another with one.
            return f"no version of {product} seen"
    return None


def _shorter(was: str, now: str) -> bool:
    """Whether ``now`` is a shorter spelling of ``was``, and not a newer version."""
    if was.startswith(f"{now}."):
        return True
    before, after = release_numbers(was), release_numbers(now)
    if before is None or after is None or len(after) >= len(before):
        return False
    # Nmap 7.94 reads "Apache/2.4" with PHP 8.2.7 as PHP 2.4.
    return after < before[: len(after)]


def _asked_name(host: Host, info: dict[str, Any]) -> str | None:
    """The name the scan's checks used for ``host``: as recorded when they ran, and for a
    scan from before 2026-12-27 its first in scope. ``hostnames`` may also hold names Nmap
    found by itself, which no check uses."""
    recorded = info.get("checked_names")
    if isinstance(recorded, dict) and host.address in recorded:
        name = recorded[host.address]  # null: checked without a name
        return name if isinstance(name, str) else None
    resolved = info.get("resolved_names")
    if resolved is None:  # a scan from before 2026-12-26
        return next(iter(host.hostnames), None)
    return next((name for name in host.hostnames if name in resolved), None)


def _program_gone(
    f: Finding,
    old: ScanSnapshot,
    new: ScanSnapshot,
    runs: _Runs,
    not_retested: Callable[..., DiffEntry],
) -> DiffEntry:
    """Rule P: a weakness of a recognised web program at one or more names of a service."""

    def at(snapshot: ScanSnapshot, site: str) -> list[ProgramSeen]:
        place = (f.host, f.proto, f.port, site)
        return [p for p in snapshot.programs if (p.host, p.proto, p.port, p.site) == place]

    looked = runs.get((f.host, f.proto, f.port, PRODUCT_CHECK, ""))
    reason = "check_ran"
    for site in f.sites:
        where = site or "by address"
        before, now = at(old, site), at(new, site)
        said = next((p.checks[f.plugin_id] for p in now if f.plugin_id in p.checks), None)
        if said == Outcome.SAFE:
            continue
        if said is not None:
            return not_retested("check_not_run", f"{where}: {said}")
        if not now and (looked is None or looked.status != "ran"):
            why = ("no run recorded",) if looked is None else (looked.status, looked.detail)
            return not_retested("check_not_run", ": ".join(filter(None, (PRODUCT_CHECK, *why))))
        if not now:
            return not_retested("site_not_asked", where)
        covers = {check for p in before for check in p.login_covers_all}
        if f.plugin_id in covers and all(
            p.status == 401 and not p.program and f.plugin_id in p.login_covers_all for p in now
        ):
            reason = "login_required"
            continue
        program = next((p.program for p in before if f.plugin_id in p.checks), "")
        if any(p.program == program for p in now):
            return not_retested("check_not_run", f"{where}: the check was not part of the new scan")
        shows = ", ".join(p.program for p in now if p.program) or f"status {now[0].status}"
        return not_retested("program_not_seen", f"{where}: the start page now shows {shows}")
    return DiffEntry(Change.CLOSED, f, reason=reason)


def _web_gone(
    f: Finding, new: ScanSnapshot, not_retested: Callable[[str, str], DiffEntry]
) -> DiffEntry:
    summary = new.web_targets.get(f.web_target)
    if summary is None:
        return not_retested("web_target_not_scanned", "")
    checks = summary.get("checks")
    status = checks.get(f.plugin_id) if isinstance(checks, dict) else None
    if status != "ran":
        return not_retested("check_not_run", str(status or "no run recorded"))
    if f.plugin_id == "web-xss-dom":
        # Closed only when the page was loaded in the browser to the end again.
        dom = summary.get("dom")
        visited = dom.get("visited") if isinstance(dom, dict) else None
        if not isinstance(visited, list) or f.location not in visited:
            return not_retested("page_not_crawled", "not loaded in the browser")
        return DiffEntry(Change.CLOSED, f, reason="check_ran")
    if f.plugin_id == SSRF or (
        f.plugin_id == INCLUSION and f.evidence.excerpt.startswith(REMOTE_INCLUDE)
    ):
        # Seen only through a callback, and a callback that does not come (a
        # firewall, the listener's limits) is not proof: never "closed".
        return not_retested("callback_not_proof", "")
    if f.plugin_id == CSRF:
        if not _form_answered(f, summary.get("forms"), new.web_pages.get(f.web_target, ())):
            return not_retested("check_not_run", "the form was not submitted and accepted again")
        return DiffEntry(Change.CLOSED, f, reason="check_ran")
    if f.parameter:
        # A probe finding: closed only when the same path and parameter were
        # probed to the end again (a budget cut leaves some unprobed). A form
        # field (level full) is keyed "POST <action path>?<field>" and looked
        # up in the forms' own sections.
        posted = _posted_path(f)
        if posted is None:
            section = "intrusive" if _intrusive(f) else "probes"
            key = f"{urlsplit(f.location).path}?{f.parameter}"
        else:
            section = "forms_intrusive" if _intrusive(f) else "forms"
            key = f"POST {posted}?{f.parameter}"
        probes = summary.get(section)
        probed = probes.get("probed") if isinstance(probes, dict) else None
        if not isinstance(probes, dict) or not isinstance(probed, list) or key not in probed:
            return not_retested("parameter_not_probed", "")
        on = _probed_on(summary, key) if posted is None else None
        if on not in (None, f.location) and (
            f.location in new.web_pages.get(f.web_target, frozenset())
            or f.location in new.web_unanswered.get(f.web_target, frozenset())
        ):
            # A front controller: the parameter is probed on one page, and ``f`` is about
            # another. A page that is not there at all may have a longer id now: that closes.
            return not_retested("parameter_not_probed", f"probed on {on} only")
        if f.plugin_id in (STORED, STORED_XSS):
            why = _not_looked_for_again(f, key, probes, new.web_pages.get(f.web_target, ()))
            if why:
                return not_retested("check_not_run", why)
        return DiffEntry(Change.CLOSED, f, reason="check_ran")
    if f.location not in new.web_pages.get(f.web_target, frozenset()):
        return not_retested("page_not_crawled", "")
    return DiffEntry(Change.CLOSED, f, reason="check_ran")


def _not_looked_for_again(
    f: Finding, key: str, probes: dict[str, Any], pages: Collection[str]
) -> str:
    """Why the newer scan did not look for the stored text to the end, else empty."""
    if probes.get("stopped") and not probes.get("stored_looked_for"):
        return f"stopped before the pages were fetched again: {probes['stopped']}"
    if probes.get("not_refetched", 0) or "not_refetched" not in probes:
        return "not every page answered after the probes"
    # The excerpt of a confirmed finding is the page's own text: only the summary is Sussus's.
    shown = _SHOWN_ON.search(f.evidence.excerpt if f.plugin_id == STORED else f.evidence.summary)
    path = urlsplit(shown[2] or shown[3]).path if shown else ""
    unconfirmed = probes.get("stored_unconfirmed")
    if isinstance(unconfirmed, list) and f"{key} -> {path}" in unconfirmed:
        return "the confirmation got no answer"
    # Seen in the answer to a form: the form was sent again, or ``key`` was not probed.
    looked_at = probes.get("forms") if shown and shown[1] else pages
    if shown is None or path not in {urlsplit(page).path for page in looked_at or ()}:
        return "the page that showed the text was not crawled"
    return ""


def _probed_on(summary: dict[str, Any], key: str) -> str | None:
    """The page (masked) a GET parameter was probed on; None when the scan does not say."""
    probes = summary.get("probes")
    where = probes.get("probed_on") if isinstance(probes, dict) else None
    page = where.get(key) if isinstance(where, dict) else None
    return page if isinstance(page, str) else None


def _form_answered(f: Finding, forms: object, pages: Collection[str]) -> bool:
    """Whether the CSRF test got an answer for the form ``f`` is about: every form listed
    with its action was accepted. An id in the action may have grown since (?post=<2> is now
    <3>); then every form with that path and those parameter names must have been, and the
    page the form was on read, or this could be another form of a front controller."""
    listed = forms.get("forms") if isinstance(forms, dict) else None
    answered = forms.get("csrf_answered") if isinstance(forms, dict) else None
    if not isinstance(listed, list) or not isinstance(answered, list):
        return False
    action = f.evidence.request.removeprefix("POST ")
    forms_like_it = {action}
    if action not in listed:
        if f.location not in pages:
            return False
        shape = _MASKED_VALUE.sub("<>", action)
        forms_like_it = {u for u in listed if _MASKED_VALUE.sub("<>", str(u)) == shape}
    return bool(forms_like_it) and all(
        answered.count(url) >= max(1, listed.count(url)) for url in forms_like_it
    )


_MAX_NAMED = 10  # CVEs named in a detail
NOT_DECIDED = "not decided: "
HOST_KEY_RESULTS = frozenset({"host_key_mismatch", "host_key_unknown"})


def _ssh_gone(
    f: Finding,
    old: ScanSnapshot,
    new: ScanSnapshot,
    not_retested: Callable[[str, str], DiffEntry],
) -> DiffEntry:
    """Rules S1-S5, SC, SM, SU, SW, SW1, WU, WP and SE of the module docstring."""
    record = new.ssh_hosts.get(f.host)
    if record is None:
        return not_retested("ssh_not_run", "")
    status = str(record.get("status", ""))
    if status != LOGGED_IN:
        reason = "host_key_unverified" if status in HOST_KEY_RESULTS else "login_failed"
        return not_retested(reason, status)
    if f.plugin_id in CONFIG_PLUGIN_IDS:
        checked, why = check_state(record, f.plugin_id)
        if not checked:
            return not_retested("config_not_checked", why)
        return DiffEntry(Change.CLOSED, f, reason="check_ran")
    if f.plugin_id in SETTINGS_PLUGIN_IDS:
        return _setting_gone(f, old, new, record, not_retested)
    if f.plugin_id in PROGRAM_PLUGIN_IDS:
        return _installed_gone(f, old, new, record, not_retested)
    command = f.via.removeprefix("ssh:")
    windows = f.plugin_id == WINDOWS_EOL_PLUGIN_ID
    runs = [c for c in record.get("commands") or [] if isinstance(c, dict)]
    for needed in (command, "win-type", "win-edition") if windows else (command,):
        run = next((c for c in runs if c.get("id") == needed), None)
        if run is None or run.get("exit_status") != 0 or run.get("error") or run.get("truncated"):
            return not_retested("command_failed", needed)
    if command == record.get("package_format") and not record.get("inventory_complete"):
        return not_retested("command_failed", f"{command}: incomplete")
    matching = record.get("matching")
    if not isinstance(matching, dict):
        return not_retested("no_database", "")
    if (missing := _missing_source(f, old, new)) is not None:
        return not_retested("no_database", missing)
    of_packages = (PACKAGE_PLUGIN_ID, NO_UPDATE_PLUGIN_ID, REBOOT_PLUGIN_ID)
    if f.plugin_id in of_packages and not matching.get("data"):
        return not_retested("no_database", str(matching.get("release") or ""))
    if windows:
        info = record.get("windows")
        info = info if isinstance(info, dict) else {}
        for key, needed in (("installation_type", "win-type"), ("edition", "win-edition")):
            if not info.get(key):
                return not_retested("command_failed", needed)
    if (windows and not matching.get("eol_checked")) or (
        f.plugin_id == OS_EOL_PLUGIN_ID and matching.get("eol_checked") is False
    ):
        release = str(matching.get("release") or "")
        was = str(((old.ssh_hosts.get(f.host) or {}).get("matching") or {}).get("release") or "")
        if windows or was in ("", release):  # another release has taken the finding's place
            return not_retested("support_not_judged", release)
    if f.plugin_id in (UPDATE_PLUGIN_ID, DOTNET_PLUGIN_ID):
        return _windows_updates_gone(f, old, new, not_retested)
    kernel_sources = matching.get("kernel_sources") or []
    if f.plugin_id == UPSTREAM_PLUGIN_ID:
        return _upstream_gone(f, old, new, matching, not_retested)
    package = finding_package(f.title) if f.plugin_id != REBOOT_PLUGIN_ID else None
    kernel = f.plugin_id == REBOOT_PLUGIN_ID or (package is not None and package in kernel_sources)
    if kernel and not matching.get("kernel"):
        return not_retested("kernel_not_matched", "")
    if package is not None and package in (matching.get("unchecked_sources") or []):
        return not_retested("module_not_checked", package)
    if f.plugin_id == NO_UPDATE_PLUGIN_ID and any(
        g.plugin_id == PACKAGE_PLUGIN_ID
        and finding_package(g.title) == package
        and not set(f.cve).isdisjoint(g.cve)
        for g in new.found_on(f.host)
    ):
        return DiffEntry(Change.CLOSED, f, reason="replaced")
    if f.plugin_id == WINDOWS_EOL_PLUGIN_ID and matching.get("esu") is True:
        return DiffEntry(Change.CLOSED, f, reason="login_showed_support")  # paid updates
    same = _same_on_host(f, package, kernel, old, new)
    return DiffEntry(Change.CLOSED, f, reason="data_changed" if same else "check_ran")


def _same_on_host(
    f: Finding, package: str | None, kernel: bool, old: ScanSnapshot, new: ScanSnapshot
) -> bool:
    """Whether the two logins read the same of what ``f`` rests on, a package or the release
    (rule V)."""
    record, before = (s.ssh_hosts.get(f.host) or {} for s in (new, old))
    now, was = (r.get("matching") or {} for r in (record, before))
    if f.plugin_id in (OS_EOL_PLUGIN_ID, WINDOWS_EOL_PLUGIN_ID):
        editions = [(r.get("windows") or {}).get("edition") for r in (record, before)]
        releases = [m.get("release") or _release_read(r) for m, r in ((now, record), (was, before))]
        return bool(releases[0]) and releases[0] == releases[1] and editions[0] == editions[1]
    if package is None or (kernel and now.get("kernel") != was.get("kernel")):
        return False
    if kernel and record.get("package_format") == before.get("package_format") == "dpkg":
        return True  # judged by the kernel that runs, whose source has another name
    installed = new.installed(f.host, package)
    return bool(installed) and installed == old.installed(f.host, package)


def _release_read(record: Mapping[str, Any]) -> tuple[str, ...]:
    """The release of a distribution that has no advisories in the database, as ``os-release``
    has it. A minor version of these two is the same release (``matching/distro.py``)."""
    os = record.get("os") or {}
    name, version = str(os.get("id") or ""), str(os.get("version_id") or "")
    if name in ("ol", "centos"):
        version = version.partition(".")[0]
    return (name, version, str(os.get("name") or "")) if name and version else ()


def _one_build(old: Mapping[str, Any], new: Mapping[str, Any]) -> bool:
    """Whether two logins at an address read builds that can be one Windows."""
    a, b = ((r.get("windows") or {}).get("build") for r in (old, new))
    return isinstance(a, int) and isinstance(b, int) and same_files(a, b)


def _setting_gone(
    f: Finding,
    old: ScanSnapshot,
    new: ScanSnapshot,
    record: dict[str, Any],
    not_retested: Callable[[str, str], DiffEntry],
) -> DiffEntry:
    """Rule SW1 of the module docstring."""
    if record.get("platform") != "windows":
        # Without a Linux kernel it may be the same Windows host with another SSH server.
        if record.get("kernel"):
            return not_retested("setting_other_machine", "")
        why = check_state(record, CONFIG_PLUGIN_IDS[0])[1]
        return not_retested("config_not_checked", why)
    settings = settings_of(record)
    if settings is None:
        return not_retested("config_not_checked", "level config not run")
    before = old.ssh_hosts.get(f.host) or {}
    seen = new.found_on(f.host)
    two = another_machine(old.found_on(f.host), before)
    if not _one_build(before, record) and (two or another_machine(seen, record)):
        return not_retested("setting_other_machine", "")
    judged = judge(settings)[f.plugin_id]
    if judged.verdict == "not_read":
        return not_retested("setting_not_read", ", ".join(map(value_name, judged.not_read)))
    if judged.verdict == "unclear":
        return not_retested("setting_unclear", "")
    if judged.verdict == "weak":
        answer = network_answer(f.plugin_id, record, seen, new.check_runs)
        if not answer:
            return not_retested("setting_not_judged", "")
        if two:
            return not_retested("setting_two_machines", "")
        reason = "replaced" if answer == "found" else "server_refuses"
        return DiffEntry(Change.CLOSED, f, reason=reason)
    reason = "setting_not_set" if judged.verdict == "not_set" else "check_ran"
    return DiffEntry(Change.CLOSED, f, reason=reason)


def _as_asked(earlier: ScanSnapshot) -> ScanSnapshot:
    """An earlier scan, to be asked whether it could have had a finding of a later one. Another
    finding in its place proves nothing then: what it left undecided counts. That its data is
    older is no reason to doubt it either: an earlier scan's always is."""
    kept = {k: v for k, v in earlier.info.items() if k not in ("vulndb", "component_sources")}
    return replace(earlier, findings=[], info=kept)


def shown_gone(f: Finding, scan: ScanSnapshot, earlier: ScanSnapshot) -> bool:
    """Whether ``earlier``, which lacks ``f`` of ``scan``, showed that the host did not have it
    then: the coverage rules for a login's findings, asked backwards."""
    if f.plugin_id == OPENSSH_PLUGIN_ID:
        host = next((h for h in earlier.hosts if h.address == f.host), None)
        if host is None:
            return False
        if (f.proto, f.port) not in {(s.proto, s.port) for s in host.services}:  # rules 3 and 4
            return host.complete and certainly_probed(f, scan, earlier, host)
        where = (f.host, f.proto, f.port, f.plugin_id)
        ran = any(
            r.status == "ran" and (r.host, r.proto, r.port, r.plugin_id) == where
            for r in earlier.check_runs
        )
        # With other exploited flaws it may only have known less of the server.
        same = any(_same_server(f, g) for g in earlier.findings if g.plugin_id == f.plugin_id)
        return ran and not same
    record, before = (s.ssh_hosts.get(f.host) or {} for s in (scan, earlier))
    if read_another(f, record, before):
        return True
    if f.plugin_id in SETTINGS_PLUGIN_IDS:
        seen = [g for g in earlier.findings if g.host == f.host]
        if not _one_build(record, before) and another_machine(seen, before):
            return False
        settings = settings_of(before) if before.get("status") == LOGGED_IN else None
        judged = None if settings is None else judge(settings)[f.plugin_id]
        if judged is None or judged.gap:  # only the network told of it then
            return network_answer(f.plugin_id, record, seen, earlier.check_runs) == "refused"
        # Not one that was weak then too, and had no finding because the server refused.
        return judged.verdict != "weak"
    if f.plugin_id in PROGRAM_PLUGIN_IDS:
        if any(says_again(g, earlier, f, scan) for g in earlier.findings):
            return False
        return before.get("status") == LOGGED_IN and not _program_unsure(f, before, record)[0]
    if any(says_no_more(g, before, f, record) for g in earlier.findings):
        return False  # it had the finding, with less in it
    earlier = _as_asked(earlier)

    def not_retested(reason: str, detail: str = "") -> DiffEntry:
        return DiffEntry(Change.NOT_RETESTED, f, reason=reason, detail=detail)

    return _ssh_gone(f, scan, earlier, not_retested).change is Change.CLOSED


def _nothing_installed(before: Mapping[str, Any], now: Mapping[str, Any]) -> bool:
    """Whether two logins read the same Windows, its updates and its packages included."""
    windows = now.get("windows") or {}
    read = all(windows.get(key) is not None for key in ("revision", "packages"))
    return read and windows == before.get("windows")


def _windows_updates_gone(
    f: Finding,
    old: ScanSnapshot,
    new: ScanSnapshot,
    not_retested: Callable[[str, str], DiffEntry],
) -> DiffEntry:
    """Rule WU of the module docstring."""
    before, now = old.ssh_hosts.get(f.host) or {}, new.ssh_hosts[f.host]
    was, matching = before.get("matching") or {}, now["matching"]
    judged = matching.get("updates" if f.plugin_id == UPDATE_PLUGIN_ID else "dotnet") or {}
    if not judged.get("checked"):
        return not_retested("updates_not_judged", str(judged.get("reason") or "not_judged"))
    if matching.get("other_build") and not _one_build(before, now):
        return not_retested("updates_not_judged", "another_machine")
    if older_data(was, matching):
        return not_retested("updates_not_judged", "older_data")
    still = any(g.plugin_id == f.plugin_id for g in new.found_on(f.host))
    undecided = {str(u.get("cve")): u.get("why") for u in judged.get("undecided") or []}
    dotnet = matching.get("dotnet") or {}
    if f.plugin_id == UPDATE_PLUGIN_ID and not dotnet.get("checked"):
        # On Server 2016 the finding also has the flaws of .NET Framework up to 4.7.2.
        why = {"in_windows": "", "not_read": "not_read"}.get(str(dotnet.get("reason")), "apart")
        moved = (was.get("dotnet") or {}).get("missing_in_windows") or []
        undecided = (dict.fromkeys(moved, why) if why else {}) | undecided
    open_cves = [c for c in f.cve if c in undecided]
    if not still and open_cves:
        for why in ("kind_unknown", "restart", "not_read"):
            if any(undecided[c] == why for c in open_cves):
                return not_retested("updates_not_judged", why)
        if len(open_cves) == len(f.cve):
            return not_retested("updates_not_judged", "undecided")
    detail = NOT_DECIDED + _named(open_cves) if open_cves else ""
    reason = "replaced" if still else "check_ran"
    if reason == "check_ran" and _nothing_installed(before, now):
        reason = "data_changed"
    return DiffEntry(Change.CLOSED, f, reason=reason, detail=detail)


def _named(cves: Sequence[str]) -> str:
    more = len(cves) - _MAX_NAMED
    return ", ".join(cves[:_MAX_NAMED]) + (f" (+{more})" if more > 0 else "")


def _program_unsure(
    f: Finding, record: Mapping[str, Any], before: Mapping[str, Any]
) -> tuple[str, ProgramNow]:
    """Why a login cannot tell of the installed program that ``f`` of the login ``before`` is
    about, "" when it can, and what its list says."""
    matching = record.get("matching")
    other_build = isinstance(matching, dict) and matching.get("other_build")
    if other_build and not _one_build(before, record):
        return "another_machine", ProgramNow()
    now = program_now(f, record, before)
    if now.unsure or not now.here:  # a line that is gone needs no database
        return now.unsure, now
    return program_unjudged(f, record, before), now


def _installed_gone(
    f: Finding,
    old: ScanSnapshot,
    new: ScanSnapshot,
    record: dict[str, Any],
    not_retested: Callable[[str, str], DiffEntry],
) -> DiffEntry:
    """Rule WP of the module docstring."""

    def closed(reason: str, detail: str = "") -> DiffEntry:
        return DiffEntry(Change.CLOSED, f, reason=reason, detail=detail)

    before = old.ssh_hosts.get(f.host) or {}
    unsure, now = _program_unsure(f, record, before)
    if (
        now.here
        and f.plugin_id != PROGRAM_EOL_PLUGIN_ID
        and any(
            g.component == f.component and g.plugin_id in _FLAWS_OF_PROGRAMS
            for g in new.found_on(f.host)
        )
    ):
        return closed("replaced")
    if unsure:
        return not_retested("programs_not_judged", unsure)
    if not now.here:
        if now.elsewhere:
            there = dict.fromkeys(f"{one.name} {one.shown}" for one in now.elsewhere)
            return closed("line_not_listed", ", ".join(there))
        return closed("program_not_listed")
    if (missing := _missing_source(f, old, new)) is not None:
        return not_retested("no_database", missing)
    judged = judged_program(f, record)
    if f.plugin_id == PROGRAM_EOL_PLUGIN_ID:
        if judged.get("support") == "supported":
            return closed("line_supported")
        return not_retested("programs_not_judged", "not_judged")
    if judged.get("outdated") or judged.get("exploited"):  # and yet there is no finding
        return not_retested("programs_not_judged", "not_judged")
    left_open = judged.get("not_settled_exploited")
    open_cves = [cve for cve in f.cve if isinstance(left_open, list) and cve in left_open]
    if open_cves and len(open_cves) == len(f.cve):
        return not_retested("programs_not_judged", "undecided")
    detail = NOT_DECIDED + _named(open_cves) if open_cves else ""
    change = version_change(f, now, before)
    if change == "same":
        if _another_way(f, old, new):
            return closed("compared_anew", detail)
        flawed = judged.get("affected") or judged.get("possible")
        if flawed and f.plugin_id == PROGRAM_OUTDATED_PLUGIN_ID:
            return closed("no_update_now", detail)
        return closed("data_changed", detail)
    if change == "later":
        shown = ", ".join(dict.fromkeys(one.shown for one in now.here))
        ended = judged.get("support") in ("ended", "paid")
        return closed("updated_out_of_support" if ended else "program_updated", detail or shown)
    if change == "part_gone":
        shown = ", ".join(f"{one.name} {one.version}" for one in now.here)
        return closed("part_not_listed", detail or shown)
    return not_retested("programs_not_judged", "older_version" if change else "not_judged")


def _upstream_gone(
    f: Finding,
    old: ScanSnapshot,
    new: ScanSnapshot,
    matching: dict[str, Any],
    not_retested: Callable[[str, str], DiffEntry],
) -> DiffEntry:
    """Rule SU of the module docstring."""
    if not matching.get("data") or matching.get("upstream_fixes") is None:
        return not_retested("upstream_not_checked", str(matching.get("release") or ""))
    package = finding_package(f.title)
    if package is not None and package in (matching.get("unchecked_sources") or []):
        return not_retested("module_not_checked", package)
    if package is not None and any(
        g.plugin_id == PACKAGE_PLUGIN_ID and finding_package(g.title) == package
        for g in new.found_on(f.host)
    ):
        return DiffEntry(Change.CLOSED, f, reason="superseded_by_distribution")
    same = _same_on_host(f, package, False, old, new)
    return DiffEntry(Change.CLOSED, f, reason="data_changed" if same else "check_ran")


def _posted_path(f: Finding) -> str | None:
    """The action path of a finding made by submitting a form, else None."""
    request = f.evidence.request
    if not request.startswith("POST "):
        return None
    return urlsplit(request[5:].split(" ", 1)[0]).path or "/"


def _intrusive(f: Finding) -> bool:
    if f.plugin_id in (SQLI, COMMAND, SSTI, SSRF):
        return True
    return f.plugin_id in (TRAVERSAL, INCLUSION) and f.confidence == Confidence.CONFIRMED


def _service(hosts: list[Host], f: Finding) -> Service | None:
    host = next((h for h in hosts if h.address == f.host), None)
    if host is None:
        return None
    return next((s for s in host.services if (s.proto, s.port) == (f.proto, f.port)), None)


def _port_numbers(info: dict[str, Any], engine: str) -> tuple[int, ...]:
    """The ports that "top-N" stood for in a scan; none for a scan made before they were kept."""
    kept = info.get("port_numbers")
    numbers = kept.get(engine) if isinstance(kept, dict) else None
    return _numbers(numbers) if isinstance(numbers, str) else ()


@lru_cache(maxsize=8)
def _numbers(text: str) -> tuple[int, ...]:
    try:
        return parse_ports(text).ports
    except PlanError:
        return ()


def certainly_probed(f: Finding, old: ScanSnapshot, new: ScanSnapshot, new_host: Host) -> bool:
    """Whether the newer scan asked the port of ``f``, so that its silence means closed."""
    if f.proto != "tcp":  # a port list names TCP ports only
        return f.port in new_host.udp_ports
    old_raw, new_raw = old.info.get("ports"), new.info.get("ports")
    if not isinstance(old_raw, str) or not isinstance(new_raw, str):
        return False
    try:
        spec = parse_ports(new_raw)
    except PlanError:
        return False
    numbers = _port_numbers(new.info, new_host.engine)
    if f.port in spec.ports or f.port in numbers:
        return True
    if numbers or spec.checks:
        return False  # the same words can stand for another list: "+checks" follows the checks
    if old_raw.strip().lower() != new_raw.strip().lower():
        return False
    # Per host, not the scan record's engine: a resume can switch engines, and
    # the connect engine's top-N is not Nmap's list.
    old_host = next((h for h in old.hosts if h.address == f.host), None)
    return old_host is not None and old_host.engine == new_host.engine


_REASONS = {
    "no_check_data": "newer scan has no check-run data",
    "host_not_scanned": "host not in newer scan",
    "host_incomplete": "host scan incomplete",
    "port_closed": "port closed",
    "port_not_in_scan": "port not certainly probed",
    "service_differs": "service seen differently",
    "check_ran": "check ran, no finding",
    "check_not_run": "check did not run or could not tell",
    "login_required": "the start page now asks for a login",
    "site_not_asked": "web service not asked by that name",
    "program_not_seen": "program no longer seen on the start page",
    "weak_at_new_name": "seen before, but not at this name",
    "program_was_unknown": "the older scan is from a Sussus that did not know the program",
    "compared_anew": (
        "the version is the same; Sussus compares in a new way, or the data has changed"
    ),
    "data_changed": "the version is the same; the data no longer lists it",
    "web_target_not_scanned": "web target not crawled in newer scan",
    "page_not_crawled": "page not crawled in newer scan",
    "parameter_not_probed": "parameter not probed in newer scan",
    "set_aside": "set aside into the summary finding, not fixed",
    "replaced": "another finding of the host replaces it; not a sign that it is fixed",
    "login_showed_fix": "the login showed that the host has the fix",
    "login_showed_support": "the login showed that this Windows still gets security updates",
    "other_release": "the login showed another Windows release than the flaw is in",
    "answered_before": "the older scan's login had answered it; in this scan no login did",
    "updates_not_judged": "the newer scan could not judge the host's updates",
    "found_directly": "a guess; the newer scan confirmed it with a direct test",
    "programs_not_judged": "the newer scan could not judge the program",
    "program_updated": "the program was updated: a later version is in the list",
    "updated_out_of_support": (
        "the program was updated: a later version is in the list. Its version line is out of"
        " support, so the data may not name every flaw it has"
    ),
    "no_update_now": (
        "the version is the same and still has known or possible flaws; by the data no released"
        " update of the version line fixes them now"
    ),
    "exploited_unknown": (
        "the older scan had this finding too; one of the scans did not have CISA's catalogue of"
        " exploited flaws"
    ),
    "program_not_listed": (
        "no longer found in the list of installed programs: removed, or under a name that Sussus"
        " does not know"
    ),
    "part_not_listed": (
        "a part of the program that was in the list is no longer there, and the rest is unchanged"
    ),
    "line_not_listed": (
        "that version line is no longer in the list, or has a name that Sussus does not know; the"
        " program is there in another one"
    ),
    "line_supported": "the end-of-life data now says that the version line is supported",
    "more_exploited": "the older scan had this finding too; these flaws were not exploited in it",
    "fewer_exploited": "the older scan had this finding too, with more exploited flaws",
    "setting_not_set": "the setting is no longer there; Windows' own default applies",
    "server_refuses": "the setting is still weak; the server does not accept such a connection",
    "setting_not_read": "the newer scan did not read every value the finding rests on",
    "setting_unclear": "the newer scan read the values, and they contradict each other",
    "setting_not_judged": "still weak; the newer scan ended before its findings were made",
    "setting_other_machine": "the newer scan's login reached another machine",
    "setting_two_machines": "still weak; the network's answer may be another machine's",
    "name_not_checked": "another name, or none, was checked",
    "no_database": "the newer scan's database lacked the data",
    "callback_not_proof": "no callback is not proof",
}
# The details of ``programs_not_judged``: why the newer scan cannot tell of an installed program.
PROGRAM_DETAILS = {
    "no_list": "the login did not read the list of programs, or the scan is from before it did",
    "not_read": "the list was not read to the end",
    "not_compared": (
        "the list still names the program, or something like it, and it could not be compared"
    ),
    "too_high": "the version is now far above all that the data knows",
    "older_version": "an older version than before is in the list now",
    "another_machine": "the SSH port may lead to another machine",
    "no_database": "the scan had no vulnerability database, or ended before it compared them",
    "no_data": "the data from NVD has not been downloaded",
    "old_data": "an older Sussus read the data; run sussus db sync",
    "no_msrc": "the data from Microsoft about its own programs was not in the database",
    "no_kev": "CISA's catalogue of exploited flaws was not in the database",
    "no_eol": "the data does not say whether the version line is supported",
    "undecided": "the data does not say whether the version now has the flaws",
    "not_judged": "the scan does not say what the comparison showed",
}
_TITLE_CHARS = 70
# Titles, details and evidence carry attacker-influenced text (banners): a raw
# ESC or CSI byte would let a hostile service drive the operator's terminal.
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _clean(text: str) -> str:
    return _CONTROL.sub("", text)


def _where(f: Finding) -> str:
    if f.location:
        return _clean(f.location)  # a web finding: the page says more than the address
    host = _clean(f.host)
    if f.port is None:
        return host
    host = f"[{host}]" if ":" in host else host
    return f"{host}:{f.port}/{f.proto}{_clean(f.only_at)}"


def _line(entry: DiffEntry, triage: Mapping[str, TriageRecord]) -> str:
    f = entry.finding
    score = priority(f)
    rank = "  -  " if score is None else f"{score:5.1f}"
    title = _clean(f.title)
    if len(title) > _TITLE_CHARS:
        title = title[: _TITLE_CHARS - 3] + "..."
    line = f"  {rank} {f.severity.value:<8} {_where(f)}  {_clean(f.plugin_id)}  {title}"
    if entry.change is Change.NEW and entry.detail and not entry.reason:
        line += f" ({_clean(entry.detail)})"
    if entry.reason:
        reason = _REASONS.get(entry.reason, _clean(entry.reason))
        detail = _clean(entry.detail)
        if entry.reason == "programs_not_judged":
            detail = PROGRAM_DETAILS.get(detail, detail)
        line += f"\n        {reason}" + (f" ({detail})" if detail else "")
    elif entry.previous is not None and entry.previous.severity != f.severity:
        line += f"\n        severity changed: {entry.previous.severity.value} -> {f.severity.value}"
        if entry.previous.severity_source != f.severity_source:
            # e.g. a rating that depends on other ports of the host, scanned only once
            line += (
                f" (rated by {_clean(entry.previous.severity_source)} -> "
                f"{_clean(f.severity_source)})"
            )
    if entry.told is not None:
        line += f"\n        found by sussus watch on {entry.told.date().isoformat()}"
    decision = decision_on(f, triage)
    if decision is not None:
        end = "no end date" if decision.until is None else f"through {decision.until}"
        line += (
            f"\n        suppressed: {decision.state} by {_clean(decision.operator)} ({end})"
            f" - {_clean(decision.reason)}"
        )
    return line


def _scan_line(label: str, scan: ScanRecord) -> str:
    started, engine = _clean(scan.started_at), _clean(scan.engine)
    return f"{label} scan {_clean(scan.id)}  started {started}  engine {engine}"


_HEADINGS = {
    Change.NEW: "New",
    Change.CLOSED: "Closed",
    Change.NOT_RETESTED: "Not re-tested",
    Change.UNCHANGED: "Unchanged",
}


def render_diff_text(result: DiffResult, triage: Mapping[str, TriageRecord] | None = None) -> str:
    """Plain English text for the terminal; control characters are stripped.

    ``triage`` holds the decisions that hold today. A finding under one is
    marked, so a rescan does not present a weakness the owner has already
    accepted as news. The classification is untouched: the scan saw what it saw.
    """
    decisions = triage or {}
    lines = [_scan_line("Old", result.old), _scan_line("New", result.new), ""]
    lines += [f"{_HEADINGS[c] + ':':<15}{len(result.of(c))}" for c in _ORDER]
    marked = sum(1 for entry in result.entries if decision_on(entry.finding, decisions))
    if marked:
        lines += [f"{'Suppressed:':<15}{marked} (of the above, by an earlier decision)"]
    for change in _ORDER:
        entries = result.of(change)
        if entries:
            lines += ["", f"{_HEADINGS[change]} ({len(entries)})"]
            lines += [_line(entry, decisions) for entry in entries]
    return "\n".join(lines) + "\n"


def diff_to_dict(
    result: DiffResult, triage: Mapping[str, TriageRecord] | None = None
) -> dict[str, Any]:
    """JSON-native form of ``result``; ``triage`` names the decisions that hold."""
    decisions = triage or {}

    def scan(record: ScanRecord) -> dict[str, Any]:
        return {
            "id": record.id,
            "started_at": record.started_at,
            "engine": record.engine,
            "status": record.status,
        }

    return {
        "old": scan(result.old),
        "new": scan(result.new),
        "counts": {change.value: len(result.of(change)) for change in _ORDER},
        "entries": [
            {
                "change": entry.change.value,
                "finding_id": entry.finding.id,
                "host": entry.finding.host,
                "port": entry.finding.port,
                "proto": entry.finding.proto,
                "sites": list(entry.finding.sites),
                "plugin_id": entry.finding.plugin_id,
                "title": entry.finding.title,
                "severity": entry.finding.severity.value,
                "previous_severity": entry.previous.severity.value
                if entry.change is Change.UNCHANGED and entry.previous is not None
                else None,
                "reason": entry.reason,
                "detail": entry.detail,
                "told_at": None if entry.told is None else entry.told.isoformat(),
                "triage": None
                if (decision := decision_on(entry.finding, decisions)) is None
                else decision.record(),
            }
            for entry in result.entries
        ],
    }
