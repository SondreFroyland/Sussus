"""What a Windows host that Sussus logged in to lacks (``docs/ssh-windows.md`` section 6).

* ``windows-update-missing``: Windows' own security updates, one finding per host. The
  rule is ``matching/windows_update.py``.
* ``windows-dotnet-missing``: .NET Framework, which is updated apart from Windows on
  everything newer than Server 2016.
* What the login says of the guesses made from the network (``windows-kev`` and
  ``windows-kev-other``): ``answer_guesses`` removes those it answers.

The data is Microsoft's (source ``msrc``), and it only knows updates: a host with nothing
missing is up to date with it, not "not vulnerable". What could not be judged is written
down with a reason, for the report and the diff.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Literal

from sussus.findings.models import Confidence, Evidence, Finding, Reference
from sussus.matching.distro import HostMatch, rate
from sussus.matching.windows import (
    DIRECT_TESTS,
    KEV_OTHER_PLUGIN_ID,
    KEV_PLUGIN_ID,
    RELEASES,
    Release,
    names_release,
    other_parts,
    same_files,
    with_note,
    without_answered,
)
from sussus.matching.windows_host import (
    LOGIN_VIA,
    can_be_build,
    edition_name,
    host_findings,
    host_release,
)
from sussus.matching.windows_update import (
    Answer,
    Fix,
    Installed,
    UpdateLine,
    Verdict,
    installed,
    judge,
    judge_all,
    processor,
    update_line,
)
from sussus.ssh.inventory import SshHostResult
from sussus.ssh.windows import WindowsInfo
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import CveRecord, WindowsFix
from sussus.vulndb.sources.msrc import FIRST_BUILD_MONTH, dotnet_version

UPDATE_PLUGIN_ID = "windows-update-missing"
DOTNET_PLUGIN_ID = "windows-dotnet-missing"
DOTNET_VIA = "ssh:win-packages"
OPENSSH_COMPONENT = "OpenSSH for Windows"  # Microsoft's name for it in the rows
MAX_NAMED = 20  # CVEs named in a text; the finding's own list is whole

# Releases whose .NET Framework is updated with Windows, except 4.8: not checked there.
_DOTNET_IN_WINDOWS = frozenset({"server-2016", "10-1607", "10-1507"})
# The lowest ``Release`` value of each version (docs/data-sources.md, ".NET Framework").
_DOTNET_RELEASES = ((533320, "4.8.1"), (528040, "4.8"), (461808, "4.7.2"))
_DOTNET_ROLLUP = re.compile(
    r"Package_for_DotNetRollup(_[0-9]+)?~[0-9a-f]+~[a-z0-9]+~~10\.0\.([0-9]+)\.[0-9]+",
    re.IGNORECASE,
)
# Microsoft asks for more than the update (docs/data-sources.md, "The update is not
# enough"): a guess about one of these stays, whatever the host's build. The texts say
# what Microsoft's own notes on the CVE do.
_RELAY = (
    "Follow KB5005413, which protects Active Directory Certificate Services against relayed"
    " NTLM logins."
)
NEEDS_MORE = {
    "CVE-2021-34527": (
        "two printer settings (Point and Print)",
        "Check that the values NoWarningNoElevationOnInstall and UpdatePromptSettings under"
        r" HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint are 0"
        " or not defined.",
    ),
    "CVE-2021-36942": ("the settings described in KB5005413", _RELAY),
    "CVE-2022-26925": ("the settings described in KB5005413", _RELAY),
    "CVE-2021-36934": (
        "that shadow copies made before the update are deleted",
        "Delete the shadow copies made before the update (KB5005357).",
    ),
    "CVE-2013-3900": (
        "a registry setting",
        "Set the registry value EnableCertPaddingCheck, as Microsoft's page on the CVE describes."
        " No update turns it on.",
    ),
}


def asks_for_more(f: Finding) -> bool:
    """Whether the login showed that the host has the updates for all of a guess, so that only
    what they do not do remains (``_summary_note`` joins the advice for several)."""
    rest = f.remediation
    for _, advice in NEEDS_MORE.values():
        rest = rest.replace(advice, "")
    return bool(f.remediation) and not rest.strip()


# What the login says of a guess or a direct test is the last part of its evidence: a
# scan that is matched again replaces it.
_FROM_LOGIN = " From the login: "
# Microsoft's rows name a build from this month on: an older flaw is fixed on a host
# that is at or above the first of them, unless it is updated apart from Windows.
_FIRST_DAY = "2021-05-01"
_NOT_WINDOWS = re.compile(
    r"\.net framework|defender|malware protection|security essentials|forefront", re.IGNORECASE
)
_MONTHS = (
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
)  # fmt: skip


def month_name(month: str) -> str:
    """ "2026-11" as "November 2026"."""
    return f"{_MONTHS[int(month[5:7]) - 1]} {month[:4]}"


def _months(month: str) -> int:
    return int(month[:4]) * 12 + int(month[5:7]) if month else 0


@dataclass(frozen=True, slots=True)
class DotnetFix:
    revision: int
    kb: str


@dataclass(slots=True)
class ReleaseData:
    """Microsoft's rows for one release and processor."""

    line: UpdateLine
    dotnet: dict[str, dict[str, DotnetFix]]  # .NET version -> CVE -> the last fix
    dotnet_cves: frozenset[str]  # also those whose rows name no .NET version
    openssh: tuple[str, ...]
    # The same for a host whose .NET Framework is updated with Windows: its fixes are
    # in ``line``. None on the releases where that never happens.
    dotnet_in_windows: ReleaseData | None = None
    dotnet_moved: frozenset[str] = frozenset()  # in that one: the .NET CVEs in ``line.fixes``
    first_month: dict[str, str] = field(default_factory=dict)  # CVE -> of its first document
    kb_month: dict[str, str] = field(default_factory=dict)  # an update -> the month it came in

    def came_in(self, cve: str, revision: int, kind: str) -> tuple[str, bool]:
        """The month of the first update above ``revision`` that fixes a flaw, and whether it
        is that month's own update. The document that names the flaw can be of an earlier
        month, when the fix came later, or of a later one, when the flaw became known after
        its fix. ``kind``: of the updates the host gets. An ordinary host cannot install a
        hotpatch, which Microsoft may have made earlier."""
        fix = self.line.fixes.get(cve, Fix())
        above = [one for one in fix.ordinary | fix.hotpatch | fix.separate if one[0] > revision]
        if kind == "ordinary":
            above = [one for one in above if one not in fix.hotpatch] or above
        number, kb = min(above, default=(0, ""))
        monthly = any(kb == m.kb for m in (*self.line.ordinary, *self.line.hotpatches))
        # Above a month's own update, it cannot be of an earlier month.
        month = self.kb_month.get(kb) or self.first_month.get(cve, "")
        return max(month, self.line.month_at(number)), monthly

    def dotnet_came_in(self, cve: str) -> str:
        """The same month for the update of .NET Framework that comes apart from Windows'."""
        months = [self.kb_month[fixes[cve].kb] for fixes in self.dotnet.values() if cve in fixes]
        return max(months, default=self.first_month.get(cve, ""))


class MsrcData:
    """The local copy of Microsoft's data, each release read once."""

    def __init__(self, db: VulnDb) -> None:
        self.db = db
        self.synced = bool(db.sync_state("msrc").last_success)
        self.kev_known = bool(db.sync_state("kev").last_success)
        self.month = db.newest_windows_month()
        self._read: dict[tuple[str, str], ReleaseData | None] = {}

    def release(self, key: str, arch: str) -> ReleaseData | None:
        """None when Microsoft's data does not name the release."""
        if (key, arch) not in self._read:
            self._read[(key, arch)] = self._load(key, arch)
        return self._read[(key, arch)]

    def _load(self, key: str, arch: str) -> ReleaseData | None:
        rows = self.db.windows_fixes(key, arch)
        # A row of .NET Framework alone does not mean that the release is covered.
        if all(r.kind.startswith("dotnet") for r in rows):
            return None
        dotnet: dict[str, dict[str, DotnetFix]] = {}
        for r in rows:
            if r.kind.startswith("dotnet-"):
                fixes = dotnet.setdefault(r.kind.removeprefix("dotnet-"), {})
                known = fixes.get(r.cve_id)
                if known is None or r.revision > known.revision:
                    fixes[r.cve_id] = DotnetFix(r.revision, r.kb)
        found = ReleaseData(
            line=update_line(rows),
            dotnet=dotnet,
            dotnet_cves=frozenset(r.cve_id for r in rows if r.kind.startswith("dotnet")),
            openssh=tuple(sorted({r.cve_id for r in rows if r.component == OPENSSH_COMPONENT})),
        )
        for r in rows:
            found.first_month[r.cve_id] = min(r.month, found.first_month.get(r.cve_id, r.month))
        found.kb_month.update(_months_of(rows))
        if key in _DOTNET_IN_WINDOWS:
            found.dotnet_in_windows = _with_dotnet(found, rows)
        return found


def _months_of(rows: Iterable[WindowsFix]) -> dict[str, str]:
    """The month each update came in: the one that names most flaws for it, as in
    ``windows_update``. A document names updates of other months too: of two that name as many,
    the older one was given a later month's update afterwards."""
    named: dict[tuple[str, str], set[str]] = {}
    for r in rows:
        named.setdefault((r.month, r.kb), set()).add(r.cve_id)
    most: dict[str, tuple[int, str]] = {}
    for (month, kb), cves in sorted(named.items()):
        if len(cves) >= most.get(kb, (0, ""))[0]:
            most[kb] = (len(cves), month)
    return {kb: month for kb, (_, month) in most.items()}


def _with_dotnet(data: ReleaseData, rows: Iterable[WindowsFix]) -> ReleaseData:
    """``data`` with the .NET Framework fixes that come in an update of Windows itself: the
    rows name the same KB."""
    rows = list(rows)
    builds: dict[str, int] = {}
    for r in rows:
        if r.kind == "ordinary":
            builds[r.kb] = max(r.revision, builds.get(r.kb, 0))
    fixes, older = dict(data.line.fixes), set(data.line.older)
    told: set[str] = set()
    for r in rows:
        if not r.kind.startswith("dotnet") or r.kb not in builds:
            continue
        if revision := builds[r.kb]:
            fix = fixes.get(r.cve_id, Fix())
            fixes[r.cve_id] = replace(fix, ordinary=fix.ordinary | {(revision, r.kb)})
        elif r.month < FIRST_BUILD_MONTH:
            older.add(r.cve_id)
        else:
            continue
        told.add(r.cve_id)
    line = replace(data.line, fixes=fixes, older=frozenset(older - set(fixes)))
    return replace(
        data,
        line=line,
        dotnet_cves=data.dotnet_cves - told,
        dotnet_moved=frozenset(told.intersection(fixes)),
    )


@dataclass(slots=True)
class HostUpdates:
    """The answers for one logged-in host, kept until the network's guesses are read."""

    info: WindowsInfo
    release: Release
    data: ReleaseData
    verdicts: dict[str, Verdict]
    dotnet: dict[str, Answer] = field(default_factory=dict)  # empty: .NET was not judged


def windows_match(
    data: MsrcData, result: SshHostResult, now: datetime, read: datetime | None = None
) -> tuple[HostMatch, HostUpdates | None]:
    """Everything the local database says of one logged-in Windows host. ``read`` as in
    ``host_findings``."""
    info = result.windows
    release = None if info is None else host_release(info)
    if info is None or release is None:
        match = host_findings(data.db, result, now)
        match.updates = {"checked": False, "reason": "release_unknown"}
        match.dotnet = dict(match.updates)
        return match, None
    arch = ""
    if release.family == "client":
        arch = processor(info.packages or ())
    reason, found = "", None
    if not data.synced:
        reason = "no_data"
    elif info.revision is None or (release.family == "client" and not arch):
        reason = "not_read"
    else:
        found = data.release(release.key, arch)
        reason = "" if found is not None else "release_not_covered"
    if found is None:
        match = host_findings(data.db, result, now)
        match.updates = {"checked": False, "reason": reason}
        match.dotnet = dict(match.updates)
        return match, None
    if found.dotnet_in_windows and dotnet_installed(info, release).reason == "in_windows":
        found = found.dotnet_in_windows
    match = host_findings(data.db, result, now, found.line, read)
    match.data = True
    updates = HostUpdates(info, release, found, {})
    _updates(data, result, updates, match, now)
    _dotnet(data, result, updates, match, now)
    return match, updates


# -- Windows' own updates (6.1) ------------------------------------------------------------


def _updates(
    data: MsrcData, result: SshHostResult, host: HostUpdates, match: HostMatch, now: datetime
) -> None:
    info, line = host.info, host.data.line
    assert info.revision is not None
    how = installed(line, info.revision, info.packages)
    # A new baseline is a monthly update, and can be the last thing with a month.
    month, hotpatch_month = line.month_at(how.baseline or info.revision), ""
    if how.hotpatched:
        hotpatch_month = line.hotpatch_month_at(info.revision)
    elif how.kind == "unknown" and line.hotpatches:
        month = ""  # the revision can be a hotpatch's as well as a monthly update's
    host.verdicts = judge_all(line, info.revision, how)
    missing = _ranked(data.db, (c for c, v in host.verdicts.items() if v.answer == "missing"))
    exploited = [c for c in missing if data.db.kev(c) is not None]
    undecided = _ranked(data.db, (c for c, v in host.verdicts.items() if v.answer == "undecided"))
    waiting = how.waiting if info.restart_pending else None
    newest = line.newest_month
    before = line.first is not None and info.revision < line.first
    match.updates = {
        "checked": True,
        "reason": "",
        "data_month": newest,
        "source_month": data.month,  # of all releases: tells which scan had the older data
        # Microsoft's data for this release and processor stops early, though no end of
        # support explains it: later fixes are not known.
        "data_ends": not match.support_ended and _months(data.month) - _months(newest) >= 2,
        "kind": how.kind,
        "baseline": how.baseline,
        "month": max(month, hotpatch_month),
        "missing": len(missing),
        "exploited": len(exploited) if data.kev_known else None,
        "undecided": [
            {"cve": c, "why": host.verdicts[c].why, "kbs": list(host.verdicts[c].kbs)}
            for c in undecided
        ],
        "undecided_exploited": (
            sum(data.db.kev(c) is not None for c in undecided) if data.kev_known else None
        ),
        "waiting": waiting,
        "older_not_counted": before,
    }
    if missing:
        match.findings.append(
            _update_finding(
                data,
                result,
                host,
                how,
                missing,
                exploited,
                match,
                now,
                has="hotpatch of" if hotpatch_month > month else "monthly update of",
            )
        )


def _ranked(db: VulnDb, cves: Iterable[str]) -> list[str]:
    """Exploited ones first, then by EPSS: a report shows the first of the list."""

    def rank(cve: str) -> tuple[bool, float, str]:
        epss = db.epss(cve)
        return db.kev(cve) is None, -(epss[0] if epss is not None else 0.0), cve

    return sorted(cves, key=rank)


def _named(cves: list[str]) -> str:
    more = len(cves) - MAX_NAMED
    return ", ".join(cves[:MAX_NAMED]) + (f" and {more} more" if more > 0 else "")


def _count(n: int, what: str) -> str:
    return f"{n:,} {what}{'' if n == 1 else 's'}"


def _exploited(data: MsrcData, exploited: list[str]) -> str:
    if exploited:
        return f", {len(exploited)} of them exploited in the wild (CISA KEV): {_named(exploited)}"
    if data.kev_known:
        return ", none of them in CISA's catalogue of exploited vulnerabilities"
    return ". CISA's catalogue of exploited vulnerabilities was not in the database"


type _Kind = Literal["ordinary", "hotpatch", "baseline"]


_RUN_UPDATE = "Run Windows Update until it offers nothing more, and restart."
_ESU = (
    "Support for this Windows has ended, and Windows Update offers it these updates only"
    " with Extended Security Updates (ESU). Enrol the host in ESU, or upgrade it to a"
    " supported release."
)
_UPGRADE = (
    "Support for this Windows has ended: Windows Update no longer offers it updates."
    " Upgrade it to a supported release."
)


def _needed(line: UpdateLine, host: HostUpdates, how: Installed) -> tuple[int, _Kind]:
    """The update a host needs at least: its revision and what it is. A hotpatched host
    needs the newest baseline before the hotpatches on top of it."""
    revision = host.info.revision or 0
    fixes = [line.fixes[c] for c, v in host.verdicts.items() if v.answer == "missing"]
    newest = 0
    if how.kind == "hotpatch" and how.baseline is not None:
        monthly = {m.revision for m in line.ordinary}
        newest = max((b for b in line.baselines if b in monthly and b > how.baseline), default=0)
        if newest and any(h.revision > newest for h in line.hotpatches):
            return newest, "baseline"
        hotpatches = max(f.last("hotpatch") or 0 for f in fixes)
        if not newest and hotpatches > revision:
            return hotpatches, "hotpatch"
    needed = max(newest, *(f.last("ordinary") or f.last("separate") or 0 for f in fixes))
    # The cumulative update with that revision, or the next one: a separate one is in it.
    return min((m.revision for m in line.ordinary if m.revision >= needed), default=needed), (
        "ordinary"
    )


def _update_finding(
    data: MsrcData,
    result: SshHostResult,
    host: HostUpdates,
    how: Installed,
    missing: list[str],
    exploited: list[str],
    match: HostMatch,
    now: datetime,
    *,
    has: str,
) -> Finding:
    """``has``: what the month in the host's record is the month of."""
    info, line = host.info, host.data.line
    name = edition_name(info)
    month = match.updates["month"] if match.updates else ""
    needed, kind = _needed(line, host, how)
    # For a release that gets no more updates, a row can name an update of its sibling.
    kb = "" if match.support_ended == "upgrade" else line.kb_of(needed)
    update = f"KB{kb} (build {info.build}.{needed})"
    description = (f"{name} has the {has} {month_name(month)}. " if month else f"{name}: ") + (
        f"{_count(len(missing), 'CVE')} {'is' if len(missing) == 1 else 'are'} fixed in later"
        f" updates{_exploited(data, exploited)}."
    )
    if match.updates and match.updates["older_not_counted"]:
        description += (
            " The host is older than the first build in Microsoft's data"
            f" ({info.build}.{line.first}): fixes from before that are not counted."
        )
    description += (
        " Whether the vulnerable part of Windows is in use on this host is not known."
        " Microsoft's data names security updates only."
    )
    packages = _rollups(info)
    held = {
        "ordinary": "its package list holds the cumulative update with that number",
        "hotpatch": (
            "its package list holds the hotpatch with that number, on top of the baseline"
            f" {info.build}.{how.baseline}"
        ),
        "unknown": (
            "its package list could not be read"
            if info.packages is None
            else "its package list holds the hotpatch with that number, but no baseline for it"
            " that Microsoft's data knows"
            if how.hotpatched
            else "its package list does not hold an update with that number"
        ),
    }[how.kind]
    return _finding(
        data.db,
        result,
        UPDATE_PLUGIN_ID,
        LOGIN_VIA,
        f"{info.version}/{','.join(sorted(exploited))}",
        now,
        missing,
        title=(
            f"Windows security updates are missing (build {info.version}"
            + (f", {has} {month_name(month)})" if month else ")")
        ),
        confidence=Confidence.CONFIRMED if how.kind == "ordinary" else Confidence.PROBABLE,
        evidence=Evidence(
            summary=(
                f"The host's registry says build {info.version}; {held}. Microsoft's Security"
                f" Update Guide (data up to {month_name(line.newest_month)}) names a later update"
                f" as the fix for {_count(len(missing), 'CVE')}."
            ),
            excerpt="\n".join(packages[:MAX_NAMED]),
        ),
        description=description,
        remediation=_update_advice(host, how, match, update, needed, kind),
        references=(_kb_page(kb),) if kb else (),
    )


def _update_advice(
    host: HostUpdates,
    how: Installed,
    match: HostMatch,
    update: str,
    needed: int,
    kind: _Kind,
) -> str:
    waiting = match.updates["waiting"] if match.updates else None
    parts = []
    if waiting is not None:
        parts.append(
            f"An update (build {host.info.build}.{waiting}) is installed and waits for a restart:"
            " restart the host."
        )
        if waiting >= needed:
            return parts[0]
    if match.support_ended == "upgrade":
        parts.append(_UPGRADE)
    elif match.support_ended:
        parts.append(f"{_ESU} At least {update} is needed.")
    elif kind == "baseline":
        parts.append(
            f"The host takes hotpatches on top of build {host.info.build}.{how.baseline}. Install"
            f" the newest baseline, {update}, and restart; then the hotpatches after it."
        )
    elif kind == "hotpatch":
        parts.append(
            "Run Windows Update until it offers nothing more. At least the hotpatch"
            f" {update} is needed."
        )
        if any(
            v.answer == "missing"
            and judge(host.data.line, cve, needed, how.baseline).answer != "fixed"
            for cve, v in host.verdicts.items()
        ):
            parts.append("Some of the fixes may only come with the next baseline.")
    else:
        parts.append(f"{_RUN_UPDATE} At least {update} is needed.")
    return " ".join(parts)


def _rollups(info: WindowsInfo) -> list[str]:
    return [p for p in info.packages or () if "RollupFix" in p or "HotpatchFix" in p]


def _kb_page(kb: str) -> Reference:
    return Reference(url=f"https://support.microsoft.com/help/{kb}", title=f"KB{kb}")


def _finding(
    db: VulnDb,
    result: SshHostResult,
    plugin_id: str,
    via: str,
    discriminator: str,
    now: datetime,
    cves: list[str],
    *,
    title: str,
    confidence: Confidence,
    evidence: Evidence,
    description: str,
    remediation: str,
    references: tuple[Reference, ...],
) -> Finding:
    rating = rate(db, cves)
    return Finding(
        id=Finding.new_id(result.host, "tcp", None, plugin_id, discriminator),
        host=result.host,
        port=None,
        plugin_id=plugin_id,
        via=via,
        title=title,
        severity=rating.severity,
        severity_source=rating.source,
        cvss=rating.cvss,
        cve=tuple(cves),
        kev=rating.kev,
        epss=rating.epss,
        confidence=confidence,
        evidence=evidence,
        description=description,
        remediation=remediation,
        references=references,
        first_seen=now,
        last_seen=now,
    )


# -- .NET Framework (6.2) ------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Dotnet:
    """The .NET Framework update a host runs, or why it is not known."""

    reason: str = ""
    version: str = ""
    revision: int = 0
    # An older update of the same version in the list, when a restart is pending or nothing
    # asked for one: which of the two runs is not known.
    older: int = 0


def dotnet_installed(info: WindowsInfo, release: Release, asked: bool = True) -> Dotnet:
    """The one package that counts: the list can also hold a leftover of an older version.
    ``asked``: whether ``win-restart`` was run to its end."""
    if release.key in _DOTNET_IN_WINDOWS:
        if info.dotnet_release is None:
            return Dotnet("not_read")  # these releases always have a .NET Framework 4
        apart = _DOTNET_RELEASES[1][0]  # 4.8 is updated apart from Windows here too
        return Dotnet("in_windows" if info.dotnet_release < apart else "not_on_this_release")
    if info.packages is None:
        return Dotnet("not_read")
    found: dict[bool, set[int]] = {True: set(), False: set()}
    for package in info.packages:
        if m := _DOTNET_ROLLUP.fullmatch(package):
            found[m[1] is not None].add(int(m[2]))
    revisions = sorted(found[True] or found[False])
    if not revisions:
        return Dotnet("no_package")
    revision = revisions[-1]
    version = dotnet_version(revision)
    before = [r for r in revisions[:-1] if dotnet_version(r) == version]
    older = before[-1] if (info.restart_pending or not asked) and before else 0
    if not version:
        return Dotnet("version_unknown", revision=revision)
    if info.dotnet_release is not None:
        running = next((v for least, v in _DOTNET_RELEASES if info.dotnet_release >= least), "")
        if running != version:
            return Dotnet("version_unknown", version, revision)
    return Dotnet("", version, revision, older)


def _dotnet(
    data: MsrcData, result: SshHostResult, host: HostUpdates, match: HostMatch, now: datetime
) -> None:
    info = host.info
    restart = result.command("win-restart")
    asked = restart is not None and not restart.error
    seen = dotnet_installed(info, host.release, asked)
    fixes = host.data.dotnet.get(seen.version, {})
    if not seen.reason and not fixes:
        seen = replace(seen, reason="release_not_covered")
    match.dotnet = {
        "checked": not seen.reason,
        "reason": seen.reason,
        "version": seen.version,
        "revision": seen.revision or None,
        "older_revision": seen.older or None,
        "missing": 0,
        "exploited": 0,
        "undecided": [],
        "undecided_exploited": 0,
    }
    if seen.reason == "in_windows":
        match.dotnet["missing_in_windows"] = sorted(
            cve for cve in host.data.dotnet_moved if host.verdicts[cve].answer == "missing"
        )
    if seen.reason:
        return
    for cve, fix in fixes.items():
        if seen.revision < fix.revision:
            host.dotnet[cve] = "missing"
        else:
            surely = (seen.older or seen.revision) >= fix.revision
            host.dotnet[cve] = "fixed" if surely else "undecided"
    waiting = _ranked(data.db, (c for c, answer in host.dotnet.items() if answer == "undecided"))
    missing = _ranked(data.db, (c for c, answer in host.dotnet.items() if answer == "missing"))
    exploited = [c for c in missing if data.db.kev(c) is not None]
    match.dotnet |= {
        "missing": len(missing),
        "exploited": len(exploited) if data.kev_known else None,
        "undecided": [{"cve": c, "why": "restart", "kbs": [fixes[c].kb]} for c in waiting],
        "undecided_exploited": (
            sum(data.db.kev(c) is not None for c in waiting) if data.kev_known else None
        ),
    }
    if not missing:
        return
    last = max((fixes[c] for c in missing), key=lambda f: f.revision)
    installed_text = f"{seen.version}, update {seen.revision}"
    agrees = info.dotnet_release is not None
    match.findings.append(
        _finding(
            data.db,
            result,
            DOTNET_PLUGIN_ID,
            DOTNET_VIA,
            f"{seen.version}.{seen.revision}/{','.join(sorted(exploited))}",
            now,
            missing,
            title=f".NET Framework security updates are missing ({installed_text})",
            confidence=Confidence.CONFIRMED if agrees else Confidence.PROBABLE,
            evidence=Evidence(
                summary=(
                    f"The host's package list holds .NET Framework {installed_text}"
                    + (
                        f", and its registry says that version {seen.version} is installed"
                        f" (Release {info.dotnet_release})"
                        if agrees
                        else ""
                    )
                    + (
                        f". The list also holds update {seen.older}, and"
                        + (" a restart is pending" if asked else " a restart may be pending")
                        + ": that older one may be running still"
                        if seen.older
                        else ""
                    )
                    + ". Microsoft's Security Update Guide (data up to"
                    f" {month_name(data.month)}) names a later update as the fix for"
                    f" {_count(len(missing), 'CVE')}."
                ),
                excerpt="\n".join(p for p in info.packages or () if "DotNet" in p),
            ),
            description=(
                f".NET Framework {seen.version} on {edition_name(info)} is updated apart from"
                f" Windows. {_count(len(missing), 'CVE')}"
                f" {'is' if len(missing) == 1 else 'are'} fixed in later updates"
                f"{_exploited(data, exploited)}. Whether a program on this host uses the vulnerable"
                " part is not known."
            ),
            remediation=(
                _UPGRADE
                if match.support_ended == "upgrade"
                else (_ESU if match.support_ended else _RUN_UPDATE)
                + f" At least KB{last.kb} (.NET Framework {seen.version}, update {last.revision})"
                " is needed."
            ),
            references=(_kb_page(last.kb),) if last.kb else (),
        )
    )


# -- What the login says of the guesses (6.5) ----------------------------------------------


@dataclass(frozen=True, slots=True)
class Guesses:
    changed: list[Finding]
    dropped: list[str]
    # Host -> CVE -> "fixed", "missing" (it is in the host's own finding), "other_release",
    # or "undecided" (only for an answer of an earlier round)
    answered: dict[str, dict[str, str]]


def answer(host: HostUpdates, record: CveRecord) -> str:
    """What the login says of one CVE of a network guess, "" when it does not say."""
    cve = record.cve_id
    verdict = host.verdicts.get(cve)
    dotnet = cve in host.data.dotnet_cves
    if verdict is None and not dotnet:
        if _before_the_data(host, record):
            return "" if cve in NEEDS_MORE else "fixed"
        # The settings that such a flaw also needs count on every release with the same files.
        same = siblings(host.release) if cve in NEEDS_MORE else (host.release,)
        if any(names_release(row, release) for row in record.affected for release in same):
            return ""
        # Older records name Windows releases in running text, and not always every one:
        # those of EternalBlue leave out Server 2016.
        return "other_release" if record.published >= _FIRST_DAY else ""
    # Windows adds its OpenSSH server at the original version: a later build of Windows
    # does not show that the server has the fix (matching/windows_openssh.py).
    if cve in NEEDS_MORE or (cve in host.data.openssh and verdict and verdict.answer == "fixed"):
        return ""
    answers = {verdict.answer} if verdict is not None else set()
    if dotnet:
        answers.add(host.dotnet.get(cve, "undecided"))
    if "missing" in answers:
        return "missing"
    return "fixed" if answers == {"fixed"} else ""


def siblings(release: Release) -> tuple[Release, ...]:
    """The releases of the same family that share their system files with ``release``."""
    build = build_number(release)
    return tuple(
        r for r in RELEASES if r.family == release.family and same_files(build_number(r), build)
    )


def build_number(release: Release) -> int:
    return int(release.builds[0].rpartition(".")[2])


def _before_the_data(host: HostUpdates, record: CveRecord) -> bool:
    """A flaw from before Microsoft's rows named builds, on a host that is past them all."""
    first, revision = host.data.line.first, host.info.revision
    if first is None or revision is None or revision < first:
        return False
    if record.cve_id in host.data.line.older:
        return True
    text = " ".join((record.title, *(a.raw_product for a in record.affected)))
    return "" < record.published < _FIRST_DAY and not _NOT_WINDOWS.search(text)


def answer_guesses(
    db: VulnDb,
    hosts: Mapping[str, HostUpdates],
    findings: Iterable[Finding],
    earlier: Mapping[str, Mapping[str, str]] | None = None,
    tested: Iterable[tuple[str, int, str]] = (),
) -> Guesses:
    """Remove the network's guesses that a login answered, and say so where a guess or a
    direct test stands against what the login shows. ``earlier``: the answers of an earlier
    round of the same scan. Their guesses are gone, so they are answered again here, with
    "undecided" where the data has changed so that the login no longer tells. ``tested``: host,
    build and CVE of the guesses that a direct test removed before the login was asked. Its
    answer counts in a later scan where that test cannot tell and the login fails. A flaw a
    direct test found has none."""
    findings = list(findings)
    guesses = Guesses([], [], {})
    for address, answered in (earlier or {}).items():
        if address in hosts:
            guesses.answered[address] = {
                cve: _answer(db, hosts[address], cve, was) for cve, was in answered.items()
            }
    for f in findings:
        host = hosts.get(f.host)
        if host is None:
            continue
        if f.plugin_id in DIRECT_TESTS:
            if changed := _contradicted(db, host, f):
                guesses.changed.append(changed)
            continue
        if f.plugin_id not in (KEV_PLUGIN_ID, KEV_OTHER_PLUGIN_ID):
            continue
        if not can_be_build(f, host.info.build):
            continue  # the SSH port may lead to another machine; the host's notes say so
        listed = f.cve if f.plugin_id == KEV_PLUGIN_ID else other_parts(f.description).cves
        told = {cve: _answer(db, host, cve) for cve in listed}
        answers = {cve: said for cve, said in told.items() if said != "undecided"}
        guesses.answered.setdefault(f.host, {}).update(answers)
        if f.plugin_id == KEV_OTHER_PLUGIN_ID:
            left = without_answered(f, frozenset(answers))
            if left is None:
                guesses.dropped.append(f.id)
                continue
            left = _summary_note(host, left) or left
            if left != f:
                guesses.changed.append(left)
        elif f.cve and f.cve[0] in answers:
            guesses.dropped.append(f.id)
        elif f.cve:
            note, advice = _stays(host, f.cve[0])
            fields = {"remediation": advice} if advice else {}
            if changed := _login_note(f, note, **fields):
                guesses.changed.append(changed)
    for address, build, cve in tested:
        host = hosts.get(address)
        if host is None or host.info.build is None or not same_files(build, host.info.build):
            continue
        if (said := _answer(db, host, cve)) != "undecided":
            guesses.answered.setdefault(address, {}).setdefault(cve, said)
    for f in findings:
        if f.plugin_id in DIRECT_TESTS:
            for cve in f.cve:
                guesses.answered.get(f.host, {}).pop(cve, None)
    return guesses


def _answer(db: VulnDb, host: HostUpdates, cve: str, unknown: str = "undecided") -> str:
    """``answer``, "undecided" when the login does not say, ``unknown`` without a record."""
    record = db.cve(cve)
    if record is None:
        return unknown
    record = replace(record, affected=tuple(db.affected_for_cve(cve)))
    return answer(host, record) or "undecided"


def _login_note(f: Finding, note: str, **changes: object) -> Finding | None:
    """``with_note`` for what the login says, in place of what an earlier round wrote."""
    before, mark, _ = f.evidence.summary.partition(_FROM_LOGIN)
    evidence = f.evidence.model_copy(update={"summary": before}) if mark else f.evidence
    changed = with_note(
        f.model_copy(update={"evidence": evidence}), f"{_FROM_LOGIN.strip()} {note}", **changes
    )
    return None if changed == f else changed


def _summary_note(host: HostUpdates, f: Finding) -> Finding | None:
    """Why the login left CVEs in ``windows-kev-other``, and what remains to be done when
    the host has the update for all of them."""
    notes, advice = [], []
    for cve in (left := other_parts(f.description).cves):
        verdict = host.verdicts.get(cve)
        if cve in NEEDS_MORE or (verdict is not None and verdict.answer == "undecided"):
            why, step = _stays(host, cve)
            notes.append(f"{cve}: {why}")
            advice += [step] if step and step not in advice else []
    if not notes:
        return None
    settled = all(_stays(host, cve)[1] for cve in left)
    return _login_note(f, " ".join(notes), **({"remediation": " ".join(advice)} if settled else {}))


def _stays(host: HostUpdates, cve: str) -> tuple[str, str]:
    """Why the login does not settle a guess, and other advice than the guess's own."""
    verdict = host.verdicts.get(cve)
    if cve in NEEDS_MORE:
        what, advice = NEEDS_MORE[cve]
        first, revision = host.data.line.first, host.info.revision
        # No row for the release: its first build in the data has the fix already.
        past = verdict is None and None not in (first, revision) and (revision or 0) >= (first or 0)
        told = verdict.answer if verdict is not None else "fixed" if past else ""
        have = {"fixed": "has", "missing": "lacks"}.get(told)
        update = f"the host {have} the update. " if have else ""
        more = f"{update}Microsoft asks for more than the update: {what}."
        return more, advice if have == "has" else ""
    if verdict is not None and verdict.answer == "undecided":
        kbs = " or ".join(f"KB{kb}" for kb in verdict.kbs)
        if verdict.why == "hotpatch_only":
            return (
                f"Microsoft names only a hotpatch ({kbs}) as the fix, and its data does not show"
                " whether the host's own updates have it."
            ), ""
        return (
            f"the host's build ({host.info.version}) does not tell whether the fix is installed:"
            f" look for {kbs} on the host."
        ), ""
    if verdict is not None and verdict.answer == "fixed" and cve in host.data.openssh:
        return (
            "the host's build has the fix, but Windows adds its OpenSSH server at an older version:"
            r" see the version of C:\Windows\System32\OpenSSH\sshd.exe."
        ), ""
    if host.dotnet.get(cve) == "undecided":
        return "the .NET Framework update with the fix may wait for a restart of the host.", ""
    return "Microsoft's data has no fix for it on this release that the login could check.", ""


def _contradicted(db: VulnDb, host: HostUpdates, f: Finding) -> Finding | None:
    """A flaw a check has shown, though the host's build should have the fix."""
    for cve in f.cve:
        verdict, record = host.verdicts.get(cve), db.cve(cve)
        if verdict is not None:
            has_fix = verdict.answer == "fixed"
        else:
            has_fix = record is not None and _before_the_data(host, record)
        if not has_fix:
            return None
    return _login_note(
        f,
        f"build {host.info.version}, which should have the fix. The check tested"
        " the host directly, so the finding stands: see whether the SSH port leads to another"
        " machine, or whether an update waits for a restart.",
    )
