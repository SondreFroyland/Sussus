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
     without them does not close it;
   - any other web finding: the page ``f.location`` was not crawled again
     -> not re-tested [``page_not_crawled``];
   - otherwise -> closed [``check_ran``].
1. The newer scan has no check-run data (made before schema 2)
   -> not re-tested [``no_check_data``].
2. ``f.host`` is not among the newer scan's hosts -> not re-tested
   [``host_not_scanned``]. A host that went down is indistinguishable from a
   host that was not reached.
3. The host's scan was incomplete (``Host.complete`` is False)
   -> not re-tested [``host_incomplete``].
4. ``f.port`` is set and no longer among the host's services:
   - the newer scan certainly probed that port -> closed [``port_closed``].
     It did when its port list contains the port. The numbers that "top-N" and
     "+checks" stood for are kept with the scan (``port_numbers``) and decide. Only
     when the newer scan kept none and its list has no "+checks" is it enough that
     both scans used the same port list *and* scanned the host with the same engine
     (the older scan found the port, so it was on that list). The engine is
     the one recorded per host: a resumed scan can switch engines;
   - otherwise -> not re-tested [``port_not_in_scan``].
5. ``f.port`` is set and the two scans disagree on whether the service speaks
   TLS -> not re-tested [``service_differs``]. The checks of the newer scan
   spoke another protocol to the port (the connect engine recognises TLS only
   on conventional HTTP and HTTPS ports), so their silence proves nothing.
P. ``f.sites`` is set: a weakness of a recognised web program at the address or the names
   it lists (docs/web-weaknesses.md, section 7). A finding of the newer scan by the same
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
   ``f.via`` on the same service -> closed [``check_ran``]. Exceptions, which
   go to rule 7 with a detail:
   - a per-host check (SMB) that answered on another port of the host only
     records ``ran`` here; it closes the finding only if it reported nothing
     on that other port either (otherwise the weakness just moved port);
   - version matching and end-of-life (no ``via``) only looked when the newer
     scan saw a version for the service (a versioned CPE);
   - version matching and end-of-life on a component (``via`` set) only looked
     when the newer scan read a version of the same product (``f.component``) on
     that service, whichever check read it (``ScanSnapshot.components``). With two
     sites of the product on the port, the check must have read both versions. A
     program that is recognised but no longer tells its version (someone blocked
     the path it is read from) has every match "not re-tested", and so does one
     that another program replaced on the port: Sussus cannot tell that from a
     hidden one. A finding of a scan made before schema 7 has no product: then
     check ``f.via`` must have reported something on that service.
     A check hands over its component only with an observation: the infra
     checks (``couchdb-no-auth`` and the like) read the version and report
     nothing once authentication is fixed, and ``web-app-versions`` reports
     nothing once a generator tag or ``X-Powered-By`` header is hidden, so
     their silence says nothing about the version. A via finding without a
     component (a version that could not be read this time) still closes such an
     older match; that gap is accepted. The exception is ``web-js-libraries``
     (``_SILENCE_MEANS_GONE``): when it ran and reported nothing, a start page
     that answered 200 loads no library it recognises (in the up to eight
     scripts it fetches), so a library removed from the site closes its
     matches. A start page that no longer answers 200 (a login redirect, a
     503) also counts as a clean run and closes them: accepted;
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
    record says ``checked``) -> closed [``check_ran``]; else not re-tested
    [``config_not_checked``] with the record's reason (level config not
    run, file not readable, ``find`` missing, a command that did not finish).
    Rules S2-S5 are for the inventory findings.
S2. The command the finding rests on (``f.via`` minus ``ssh:``: ``dpkg``,
    ``apk``, ``os-release``) did not run to the end with exit 0, or the
    package list is incomplete -> not re-tested [``command_failed``].
S3. Matching did not run on the host (no vulnerability database), or, for
    package and reboot findings, the database had no advisories for the
    host's release -> not re-tested [``no_database``].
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
SE. ``os-eol`` of a Linux host, and the newer scan's database did not have the
    same release in endoflife.date's data (``matching.eol_checked`` is false; null in
    a scan from before that was recorded) -> not re-tested [``support_not_judged``].
S5. Otherwise -> closed [``check_ran``]: the package was upgraded or removed,
    the operating system was upgraded, or the host booted the new kernel.

A ``windows-kev`` guess whose flaw a direct test of the newer scan found
(``matching/windows.py::DIRECT_TESTS``) -> closed [``replaced``], after rule 3.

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

Findings present in both scans are unchanged (``previous`` holds the older
copy so that a changed severity or evidence can be shown). Findings only in
the newer scan are new.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import StrEnum
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit

from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun, ComponentSeen, Confidence, Finding, ProgramSeen
from sussus.findings.priority import priority, sort_key
from sussus.matching.distro import (
    NO_UPDATE_PLUGIN_ID,
    OS_EOL_PLUGIN_ID,
    PACKAGE_PLUGIN_ID,
    REBOOT_PLUGIN_ID,
    UPSTREAM_PLUGIN_ID,
    finding_package,
)
from sussus.matching.eol import PLUGIN_ID as EOL_PLUGIN_ID
from sussus.matching.eol import versioned_cpes
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.matching.windows import DIRECT_TESTS, other_parts, same_files
from sussus.matching.windows import EOL_PLUGIN_ID as WINDOWS_EOL_PLUGIN_ID
from sussus.matching.windows import KEV_OTHER_PLUGIN_ID as WINDOWS_KEV_OTHER_PLUGIN_ID
from sussus.matching.windows import KEV_PLUGIN_ID as WINDOWS_KEV_PLUGIN_ID
from sussus.matching.windows import VIA_PLUGIN_ID as WINDOWS_VIA_PLUGIN_ID
from sussus.matching.windows_gaps import (
    esu_not_read,
    left_open_unread,
    older_data,
    read_another,
    says_no_more,
)
from sussus.matching.windows_host import can_be_build, same_windows
from sussus.matching.windows_missing import DOTNET_PLUGIN_ID, UPDATE_PLUGIN_ID
from sussus.matching.windows_openssh import PLUGIN_ID as OPENSSH_PLUGIN_ID
from sussus.matching.windows_openssh import exploited_in
from sussus.plugins.programs import PRODUCT_CHECK, Outcome
from sussus.scan.plan import PlanError, parse_ports
from sussus.ssh.checks import CONFIG_PLUGIN_IDS, check_state
from sussus.ssh.inventory import LOGGED_IN
from sussus.store.db import EngagementStore, ScanRecord, TriageRecord, decision_on
from sussus.watch.steps import thing
from sussus.web.intrusive import COMMAND, SQLI, SSRF, SSTI
from sussus.web.probes import INCLUSION, TRAVERSAL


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
    # ``answered_before`` and ``weak_at_new_name``.
    reason: str = ""
    detail: str = ""
    previous: Finding | None = None  # unchanged, or new at one more name: the older copy
    # New, and told already: ``sussus watch`` found it between the scans.
    told: datetime | None = None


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
    # The SSH stage's host records (with what matching did), by host address.
    ssh_hosts: dict[str, dict[str, Any]] = field(default_factory=dict)
    # The products the checks recognised, with the versions read (schema 7).
    components: list[ComponentSeen] = field(default_factory=list)
    # What each web service showed under each name, and the checks of it (schema 8).
    programs: list[ProgramSeen] = field(default_factory=list)
    # finding id -> when ``sussus watch`` found it on what an earlier scan read (schema 9).
    # Where the id changes with the data: what the finding is about (``_told_of``).
    told: dict[str, list[str]] = field(default_factory=dict)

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
        return cls(
            scan=scan,
            info=store.scan_info(scan_id),
            hosts=store.hosts(scan_id),
            findings=findings,
            check_runs=store.check_runs(scan_id),
            web_targets={str(t.get("label")): t for t in store.web_targets(scan_id)},
            web_pages={
                str(t.get("label")): frozenset(
                    p["url"] for p in store.web_pages(scan_id, str(t.get("label")))
                )
                for t in store.web_targets(scan_id)
            },
            ssh_hosts={str(r.get("host")): r for r in store.ssh_hosts(scan_id)},
            components=store.components(scan_id),
            programs=store.programs(scan_id),
            told=_told_about(store, findings),
        )


@dataclass(frozen=True, slots=True)
class DiffResult:
    old: ScanRecord
    new: ScanRecord
    entries: list[DiffEntry] = field(default_factory=list)

    def of(self, change: Change) -> list[DiffEntry]:
        return [entry for entry in self.entries if entry.change is change]


_ORDER = {Change.NEW: 0, Change.CLOSED: 1, Change.NOT_RETESTED: 2, Change.UNCHANGED: 3}

type _RunKey = tuple[str, str, int | None, str]

# The detail ``CheckEngine.check_host`` (plugins/engine.py) records for a
# per-host plugin on the ports after the one it answered on; the text is
# pinned in tests/unit/test_plugin_framework.py.
_ANSWERED_ON = re.compile(r"answered for the host on port (\d+)")
_VERSION_PLUGINS = frozenset({MATCH_PLUGIN_ID, EOL_PLUGIN_ID})
# Findings derived from the Windows version (matching/windows.py) carry this
# via and have no check run of their own.
_WINDOWS_VIA = WINDOWS_VIA_PLUGIN_ID
# Via checks whose clean run normally shows the component is gone (rule 6):
# the library inventory reports what it recognises on a start page answering
# 200 (up to eight scripts); a start page that stops answering 200 also reads
# as a clean run, accepted.
_SILENCE_MEANS_GONE = frozenset({"web-js-libraries"})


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
    the updates or the version that the host had when it was told."""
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
    runs: dict[_RunKey, CheckRun] = {
        (r.host, r.proto, r.port, r.plugin_id): r for r in new.check_runs
    }
    hosts = {h.address: h for h in new.hosts}
    found: set[_RunKey] = {(f.host, f.proto, f.port, f.plugin_id) for f in new.findings}
    no_check_data = "checks_enabled" not in new.info and not new.check_runs

    entries: list[DiffEntry] = []
    continued = set(old_by_id) & set(new_by_id)
    left = _by_kind(f for fid, f in old_by_id.items() if fid not in continued)
    for fid, finding in new_by_id.items():
        kind = left.get((finding.host, finding.plugin_id), [])
        same = [f for f in kind if same_weakness(f, finding)]
        previous = old_by_id.get(fid) or next(iter(same), None)
        if previous is None:
            previous = next((f for f in kind if says_again(finding, new, f, old)), None)
        if previous is None:
            why, told = _returned(finding, old, new), _told(finding, old, new)
            entries.append(DiffEntry(Change.NEW, finding, why, told=told))
            continue
        # An older finding is one with one newer finding only.
        once = {previous.id, *(f.id for f in same)}
        continued |= once
        kind[:] = [f for f in kind if f.id not in once]
        if added := new_names(finding, (previous, *same)):
            reason, names = "weak_at_new_name", ", ".join(site or "by address" for site in added)
            entries.append(DiffEntry(Change.NEW, finding, reason, names, previous))
        else:
            entries.append(DiffEntry(Change.UNCHANGED, finding, previous=previous))
    for fid, finding in old_by_id.items():
        if fid not in continued:
            entries.append(_gone(finding, old, new, hosts, runs, found, no_check_data))
    entries.sort(key=lambda e: (_ORDER[e.change], sort_key(e.finding)))
    return DiffResult(old=old.scan, new=new.scan, entries=entries)


def _by_kind(findings: Iterable[Finding]) -> dict[tuple[str, str], list[Finding]]:
    """Findings by host and check."""
    kinds: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        kinds.setdefault((f.host, f.plugin_id), []).append(f)
    return kinds


def says_again(f: Finding, scan: ScanSnapshot, known: Finding, earlier: ScanSnapshot) -> bool:
    """Whether ``f`` of ``scan`` says nothing that ``known`` of an earlier scan did not. Their
    ids can differ: one scan read less, or one saw Windows from the network only."""
    if f.id == known.id:
        return True
    if f.host != known.host or f.plugin_id != known.plugin_id:
        return False
    if f.plugin_id == WINDOWS_EOL_PLUGIN_ID:
        return same_windows(f, known)  # another release is not another view of the same
    if f.plugin_id == OPENSSH_PLUGIN_ID:
        return _same_server(f, known) and exploited_in(f) <= exploited_in(known)
    record, before = (s.ssh_hosts.get(f.host) or {} for s in (scan, earlier))
    return says_no_more(f, record, known, before)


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


def same_weakness(f: Finding, g: Finding) -> bool:
    """One weakness of a web program that two scans tell by different names of the host."""
    return (f.host, f.proto, f.port, f.plugin_id) == (
        *(g.host, g.proto, g.port, g.plugin_id),
    ) and bool(set(f.sites) & set(g.sites))


def new_names(f: Finding, earlier: Iterable[Finding]) -> list[str]:
    """The names of the host where a program is weak now, and was not in ``earlier`` findings of
    the same weakness."""
    before = {site for g in earlier for site in g.sites}
    return [site for site in f.sites if site not in before]


def _gone(
    f: Finding,
    old: ScanSnapshot,
    new: ScanSnapshot,
    hosts: dict[str, Host],
    runs: dict[_RunKey, CheckRun],
    found: set[_RunKey],
    no_check_data: bool,
) -> DiffEntry:
    """Apply the coverage rules of the module docstring to a finding the newer scan lacks."""

    def not_retested(reason: str, detail: str = "") -> DiffEntry:
        return DiffEntry(Change.NOT_RETESTED, f, reason=reason, detail=detail)

    if f.web_target:
        return _web_gone(f, new, not_retested)
    if f.via.startswith("ssh:"):
        return _ssh_gone(f, old, new, not_retested)
    if no_check_data:
        return not_retested("no_check_data")
    host = hosts.get(f.host)
    if host is None:
        return not_retested("host_not_scanned")
    if not host.complete:
        return not_retested("host_incomplete")
    if f.plugin_id == WINDOWS_KEV_PLUGIN_ID and any(
        g.host == f.host and g.plugin_id in DIRECT_TESTS and set(f.cve) & set(g.cve)
        for g in new.findings
    ):
        return DiffEntry(Change.CLOSED, f, reason="replaced")
    if f.plugin_id == WINDOWS_EOL_PLUGIN_ID:
        # Rule SW: the login took the network's finding over and could not judge it.
        record = new.ssh_hosts.get(f.host) or {}
        matching, info = record.get("matching") or {}, record.get("windows") or {}
        release = str(matching.get("release") or "")
        if release and not matching.get("eol_checked") and can_be_build(f, info.get("build")):
            return not_retested("support_not_judged", release)
    if answers := _answers(f, new):
        if "undecided" in answers:
            return not_retested("updates_not_judged", "undecided")
        if "missing" in answers:
            named = {
                cve
                for g in new.findings
                if g.host == f.host and g.plugin_id in (UPDATE_PLUGIN_ID, DOTNET_PLUGIN_ID)
                for cve in g.cve
            }
            if named.isdisjoint(_guessed(f)):
                return not_retested("updates_not_judged", "undecided")
            return DiffEntry(Change.CLOSED, f, reason="replaced")
        other = set(answers) == {"other_release"}
        return DiffEntry(Change.CLOSED, f, reason="other_release" if other else "login_showed_fix")
    if f.port is not None and (f.proto, f.port) not in {(s.proto, s.port) for s in host.services}:
        if certainly_probed(f, old, new, host):
            return DiffEntry(Change.CLOSED, f, reason="port_closed")
        return not_retested("port_not_in_scan")
    if f.port is not None:
        before, after = _service(old.hosts, f), _service(new.hosts, f)
        # A check that spoke plain HTTP to a TLS port "ran" and saw nothing:
        # that proves nothing about what is behind the TLS.
        if before is not None and after is not None and before.tls != after.tls:
            return not_retested("service_differs", f"tls {before.tls} -> {after.tls}")
    if f.sites:
        return _program_gone(f, old, new, runs, not_retested)
    if f.plugin_id == WINDOWS_KEV_PLUGIN_ID and f.cve:
        summary = next(
            (
                g
                for g in new.findings
                if g.host == f.host
                and g.plugin_id == WINDOWS_KEV_OTHER_PLUGIN_ID
                and f.cve[0] in g.description
            ),
            None,
        )
        if summary is not None:
            return not_retested("set_aside", summary.title)
    if f.via == _WINDOWS_VIA:
        checked: tuple[str, ...] = (MATCH_PLUGIN_ID, f.via)
    else:
        checked = (f.plugin_id, f.via) if f.via else (f.plugin_id,)
    for plugin_id in checked:
        run = runs.get((f.host, f.proto, f.port, plugin_id))
        prefix = "" if plugin_id == f.plugin_id else f"{plugin_id}: "
        if run is None:
            return not_retested("check_not_run", prefix + "no run recorded")
        if run.status != "ran":
            what = f"{run.status}: {run.detail}" if run.detail else run.status
            return not_retested("check_not_run", prefix + what)
        if f.plugin_id == OPENSSH_PLUGIN_ID and (f.host, f.proto, f.port, plugin_id) in found:
            return DiffEntry(Change.CLOSED, f, reason="replaced")
        answered = _ANSWERED_ON.fullmatch(run.detail)
        if answered is not None and (f.host, f.proto, int(answered[1]), plugin_id) in found:
            return not_retested("check_not_run", f"{prefix}{run.detail}, still reported there")
    if (f.plugin_id in _VERSION_PLUGINS or f.via == _WINDOWS_VIA) and f.via:
        # The component comes only with an observation of the via check: no
        # version of the product means none was matched this time (unless the
        # silence of the check shows the component itself is gone).
        if f.component and f.via != _WINDOWS_VIA:
            place = (f.host, f.proto, f.port, f.component)
            by_check: dict[str, list[str]] = {}
            for c in new.components:
                if (c.host, c.proto, c.port, c.product) == place:
                    by_check.setdefault(c.plugin_id, []).append(c.version)
            # Two sites on the port can show the product; one may hide its version.
            read = any(all(versions) for versions in by_check.values())
            missing = f"{f.via}: no version of {f.component} read"
        else:
            read = (f.host, f.proto, f.port, f.via) in found
            missing = f"{f.via}: no version reported"
        if not read and f.via not in _SILENCE_MEANS_GONE:
            return not_retested("check_not_run", missing)
    elif f.plugin_id in _VERSION_PLUGINS:
        service = next((s for s in host.services if (s.proto, s.port) == (f.proto, f.port)), None)
        if service is None or next(versioned_cpes(service), None) is None:
            return not_retested("check_not_run", "no version detected")
    return DiffEntry(Change.CLOSED, f, reason="check_ran")


def _program_gone(
    f: Finding,
    old: ScanSnapshot,
    new: ScanSnapshot,
    runs: dict[_RunKey, CheckRun],
    not_retested: Callable[..., DiffEntry],
) -> DiffEntry:
    """Rule P: a weakness of a recognised web program at one or more names of a service."""

    def at(snapshot: ScanSnapshot, site: str) -> list[ProgramSeen]:
        place = (f.host, f.proto, f.port, site)
        return [p for p in snapshot.programs if (p.host, p.proto, p.port, p.site) == place]

    looked = runs.get((f.host, f.proto, f.port, PRODUCT_CHECK))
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
    if f.plugin_id == SSRF:
        # Seen only through a callback, and a callback that does not come (a
        # firewall, the listener's limits) is not proof: never "closed".
        return not_retested("callback_not_proof", "")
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
        if not isinstance(probed, list) or key not in probed:
            return not_retested("parameter_not_probed", "")
        return DiffEntry(Change.CLOSED, f, reason="check_ran")
    if f.location not in new.web_pages.get(f.web_target, frozenset()):
        return not_retested("page_not_crawled", "")
    return DiffEntry(Change.CLOSED, f, reason="check_ran")


_MAX_UNDECIDED = 10  # CVEs named in a detail
NOT_DECIDED = "not decided: "
HOST_KEY_RESULTS = frozenset({"host_key_mismatch", "host_key_unknown"})


def _ssh_gone(
    f: Finding,
    old: ScanSnapshot,
    new: ScanSnapshot,
    not_retested: Callable[[str, str], DiffEntry],
) -> DiffEntry:
    """Rules S1-S5, SC, SM, SU, SW, WU and SE of the module docstring."""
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
        return _upstream_gone(f, new, matching, not_retested)
    package = finding_package(f.title) if f.plugin_id != REBOOT_PLUGIN_ID else None
    kernel = f.plugin_id == REBOOT_PLUGIN_ID or (package is not None and package in kernel_sources)
    if kernel and not matching.get("kernel"):
        return not_retested("kernel_not_matched", "")
    if package is not None and package in (matching.get("unchecked_sources") or []):
        return not_retested("module_not_checked", package)
    return DiffEntry(Change.CLOSED, f, reason="check_ran")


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
    if any(says_no_more(g, before, f, record) for g in earlier.findings):
        return False  # it had the finding, with less in it
    # Another finding in its place proves nothing here: what it left undecided counts.
    earlier = replace(earlier, findings=[])

    def not_retested(reason: str, detail: str = "") -> DiffEntry:
        return DiffEntry(Change.NOT_RETESTED, f, reason=reason, detail=detail)

    return _ssh_gone(f, scan, earlier, not_retested).change is Change.CLOSED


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
    old_build, build = ((r.get("windows") or {}).get("build") for r in (before, now))
    same = isinstance(old_build, int) and isinstance(build, int) and same_files(old_build, build)
    if matching.get("other_build") and not same:
        return not_retested("updates_not_judged", "another_machine")
    if older_data(was, matching):
        return not_retested("updates_not_judged", "older_data")
    still = any(g.host == f.host and g.plugin_id == f.plugin_id for g in new.findings)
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
    detail = ""
    if open_cves:
        more = len(open_cves) - _MAX_UNDECIDED
        detail = NOT_DECIDED + ", ".join(open_cves[:_MAX_UNDECIDED])
        detail += f" (+{more})" if more > 0 else ""
    return DiffEntry(Change.CLOSED, f, reason="replaced" if still else "check_ran", detail=detail)


def _upstream_gone(
    f: Finding,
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
        g.host == f.host
        and g.plugin_id == PACKAGE_PLUGIN_ID
        and finding_package(g.title) == package
        for g in new.findings
    ):
        return DiffEntry(Change.CLOSED, f, reason="superseded_by_distribution")
    return DiffEntry(Change.CLOSED, f, reason="check_ran")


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
    old_raw, new_raw = old.info.get("ports"), new.info.get("ports")
    if not isinstance(old_raw, str) or not isinstance(new_raw, str):
        return False
    try:
        spec = parse_ports(new_raw)
    except PlanError:
        return False
    # A port list names TCP ports only: it says nothing about a UDP service.
    numbers = _port_numbers(new.info, new_host.engine)
    if f.proto == "tcp" and (f.port in spec.ports or f.port in numbers):
        return True
    if f.proto == "tcp" and (numbers or spec.checks):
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
    "web_target_not_scanned": "web target not crawled in newer scan",
    "page_not_crawled": "page not crawled in newer scan",
    "parameter_not_probed": "parameter not probed in newer scan",
    "set_aside": "set aside into the summary finding, not fixed",
    "replaced": "another finding of the host replaces it; not a sign that it is fixed",
    "login_showed_fix": "the login showed that the host has the fix",
    "other_release": "the login showed another Windows release than the flaw is in",
    "answered_before": "the older scan's login had answered it; in this scan no login did",
    "updates_not_judged": "the newer scan could not judge the host's updates",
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
    if entry.reason:
        reason = _REASONS.get(entry.reason, _clean(entry.reason))
        detail = _clean(entry.detail)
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
