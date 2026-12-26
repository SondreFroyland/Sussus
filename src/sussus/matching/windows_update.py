"""Which Windows fixes a host has: Microsoft's rows against the host's update revision.

The rule is that of ``docs/ssh-windows.md`` section 5, checked there against
Microsoft's release calendars. Terms: an *ordinary* update is the month's cumulative
one. A *hotpatch* is a small update without a restart, on top of an ordinary one, the
*baseline*; it leaves the revision lower than the month's ordinary update. A *separate*
update is one that stands beside the month's cumulative update and its hotpatch.

Nothing here reads a host. ``UpdateLine`` is one release as Microsoft's rows describe
it, ``judge`` answers for one CVE, and ``Installed`` is what the host's own list of
packages says it runs.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Literal

from sussus.vulndb.models import WindowsFix
from sussus.vulndb.sources.msrc import FIRST_BUILD_MONTH

# Updates of the recovery environment and of the Secure Boot list: their rows name a
# build, but the host's revision does not tell whether they are installed.
_NOT_THE_REVISION = frozenset({"5012170", "5042320", "5042322", "5046399", "5046400"})

# Installed beside the month's hotpatch, and its rows call it a hotpatch: nothing else in
# them tells (docs/data-sources.md, "Separate updates").
_SEPARATE = frozenset({"5123607"})

type Answer = Literal["fixed", "missing", "undecided"]


@dataclass(frozen=True, slots=True)
class Verdict:
    answer: Answer
    # undecided: "separate", "not_in_hotpatch", "hotpatch_only", "elsewhere", "no_build",
    # "kind_unknown"
    why: str = ""
    kbs: tuple[str, ...] = ()  # the updates to look for when undecided


_FIXED, _MISSING = Verdict("fixed"), Verdict("missing")


@dataclass(slots=True)
class Fix:
    """Every update of one release that fixes one CVE, as (revision, KB)."""

    ordinary: set[tuple[int, str]] = field(default_factory=set)
    hotpatch: set[tuple[int, str]] = field(default_factory=set)
    separate: set[tuple[int, str]] = field(default_factory=set)
    elsewhere: set[str] = field(default_factory=set)  # KBs the host's revision says nothing of
    unbuilt: set[str] = field(default_factory=set)  # KBs whose rows lack the build they should have

    def last(self, kind: Literal["ordinary", "hotpatch", "separate"]) -> int | None:
        """The revision from which the fix is in: a later row can complete an earlier fix."""
        updates: set[tuple[int, str]] = getattr(self, kind)
        return max((revision for revision, _ in updates), default=None)


@dataclass(frozen=True, slots=True)
class Monthly:
    """The month's cumulative update: the one that fixes most CVEs."""

    month: str  # "2026-12"
    revision: int
    kb: str


@dataclass(slots=True)
class UpdateLine:
    fixes: dict[str, Fix]
    older: frozenset[str]  # CVEs whose rows, from before FIRST_BUILD_MONTH, name no build
    ordinary: tuple[Monthly, ...]  # by month
    hotpatches: tuple[Monthly, ...]
    baselines: tuple[int, ...]  # ordinary updates with no hotpatch beside them, ascending
    beside: dict[int, int]  # ordinary revision -> the hotpatch beside it
    # The first revision listed since FIRST_BUILD_MONTH: a host at or above it has every
    # older fix (docs/data-sources.md, "KB-only rows").
    first: int | None

    @property
    def newest_month(self) -> str:
        return max((m.month for m in (*self.ordinary, *self.hotpatches)), default="")

    def month_at(self, revision: int) -> str:
        """The last month whose cumulative update a host at ``revision`` has, "" when before
        them all."""
        return max((m.month for m in self.ordinary if m.revision <= revision), default="")

    def hotpatch_month_at(self, revision: int) -> str:
        return max((m.month for m in self.hotpatches if m.revision <= revision), default="")

    def is_monthly(self, revision: int) -> bool:
        """Whether it is a month's main update, not one released in between."""
        return any(m.revision == revision for m in self.ordinary)

    def baselines_under(self, revision: int) -> list[int]:
        """Those a hotpatched host at ``revision`` can be on: the last month's main one, and
        updates released after it without a hotpatch, which only look like baselines."""
        found: list[int] = []
        for baseline in reversed(self.baselines):
            if baseline < revision:
                found.append(baseline)
                if self.is_monthly(baseline):
                    break
        return found

    def kb_of(self, revision: int) -> str:
        """The KB of an ordinary update or a hotpatch, the month's main one first."""
        for monthly in (*self.ordinary, *self.hotpatches):
            if monthly.revision == revision:
                return monthly.kb
        named = [
            kb
            for fix in self.fixes.values()
            for number, kb in (*fix.ordinary, *fix.hotpatch)
            if number == revision
        ]
        return _most_named(named)


type _Key = tuple[str, int, str]  # month, revision, KB


def _most_named(names: list[str]) -> str:
    return max(sorted(set(names)), key=names.count, default="")


def update_line(rows: Iterable[WindowsFix]) -> UpdateLine:
    """What the rows of one release and processor say about its updates."""
    ordinary: dict[_Key, set[str]] = {}  # an update -> its CVEs
    hotpatch: dict[_Key, set[str]] = {}
    fixes: dict[str, Fix] = {}
    standalone: set[str] = set(_SEPARATE)
    older: set[str] = set()
    rows = _with_builds([r for r in rows if not r.kind.startswith("dotnet")])
    for r in rows:
        if not r.revision:
            if r.month < FIRST_BUILD_MONTH:
                older.add(r.cve_id)
            else:
                fixes.setdefault(r.cve_id, Fix()).unbuilt.add(r.kb)
        elif r.kind == "servicing" or r.kb in _NOT_THE_REVISION:
            fixes.setdefault(r.cve_id, Fix()).elsewhere.add(r.kb)
        elif r.kind == "standalone":
            standalone.add(r.kb)
    for r in rows:
        if not r.revision or r.kind == "servicing" or r.kb in _NOT_THE_REVISION:
            continue
        table = hotpatch if r.kind == "hotpatch" and r.kb not in standalone else ordinary
        table.setdefault((r.month, r.revision, r.kb), set()).add(r.cve_id)
    separate = standalone | _separate({k: v for k, v in ordinary.items() if k[2] not in _SEPARATE})
    for table, kind in ((ordinary, "ordinary"), (hotpatch, "hotpatch")):
        for (_, revision, kb), cves in table.items():
            for cve in cves:
                updates: set[tuple[int, str]] = getattr(
                    fixes.setdefault(cve, Fix()), "separate" if kb in separate else kind
                )
                updates.add((revision, kb))
    for fix in fixes.values():  # the same update can have its build in another row
        fix.unbuilt -= {kb for _, kb in fix.ordinary | fix.hotpatch | fix.separate}
    beside, baselines = _pairs(fixes.values())
    months = [r.revision for r in rows if r.kind == "ordinary" and r.revision]
    recent = [
        r.revision
        for r in rows
        if r.kind == "ordinary"
        and r.revision
        and r.month >= FIRST_BUILD_MONTH
        and r.kb not in separate
    ]
    return UpdateLine(
        fixes=fixes,
        older=frozenset(older - {c for c, f in fixes.items() if f.ordinary or f.hotpatch}),
        ordinary=_monthly(ordinary, separate),
        hotpatches=_monthly(hotpatch, separate),
        baselines=baselines,
        beside=beside,
        first=min(recent or months, default=None),
    )


def _with_builds(rows: list[WindowsFix]) -> list[WindowsFix]:
    """A row that lacks its build gets the one that the release's other rows name for the
    same update, where they agree."""
    builds: dict[str, set[tuple[str, int]]] = {}
    for r in rows:
        if r.revision:
            builds.setdefault(r.kb, set()).add((r.kind, r.revision))
    whole = []
    for r in rows:
        if not r.revision and r.month >= FIRST_BUILD_MONTH and len(builds.get(r.kb, ())) == 1:
            ((kind, revision),) = builds[r.kb]
            r = replace(r, kind=kind, revision=revision)
        whole.append(r)
    return whole


def _separate(ordinary: dict[_Key, set[str]]) -> set[str]:
    """KBs beside another ordinary update with more CVEs and the same or a higher
    revision, in every document that names them."""
    months: dict[str, list[tuple[int, str, int]]] = {}
    for (month, revision, kb), cves in ordinary.items():
        months.setdefault(month, []).append((revision, kb, len(cves)))
    main = {
        kb
        for updates in months.values()
        for revision, kb, count in updates
        if not any(o != kb and r >= revision and n > count for r, o, n in updates)
    }
    return {kb for _, _, kb in ordinary} - main


def _pairs(fixes: Iterable[Fix]) -> tuple[dict[int, int], tuple[int, ...]]:
    """Which hotpatch stands beside each ordinary update, and the updates with none.

    A hotpatch stands beside an ordinary update when more than half of the update's
    CVEs also name a hotpatch: the one that most of them name.
    """
    together: dict[int, dict[int | None, int]] = {}
    hotpatches: set[int] = set()
    for fix in fixes:
        hotpatches.update(revision for revision, _ in fix.hotpatch)
        last = fix.last("ordinary")
        if last is not None:
            counts, beside_it = together.setdefault(last, {}), fix.last("hotpatch")
            counts[beside_it] = counts.get(beside_it, 0) + 1
    beside = {}
    for revision, counts in together.items():
        paired = {h: n for h, n in counts.items() if h is not None}
        if sum(paired.values()) * 2 > sum(counts.values()):
            beside[revision] = max(paired, key=lambda h: (paired[h], h))
    baselines = sorted(set(together) - set(beside) - hotpatches)
    return beside, tuple(baselines)


def _monthly(table: dict[_Key, set[str]], separate: set[str]) -> tuple[Monthly, ...]:
    # A later document can list an update again, and a month without an update of its own
    # would then take an old one for it. An update belongs to the month that names most
    # CVEs for it.
    home: dict[tuple[int, str], tuple[int, str]] = {}
    for (month, revision, kb), cves in sorted(table.items()):
        if len(cves) > home.get((revision, kb), (0, ""))[0]:
            home[(revision, kb)] = (len(cves), month)
    best: dict[str, tuple[int, int, str]] = {}
    for (month, revision, kb), cves in table.items():
        if kb not in separate and home[(revision, kb)][1] == month:
            best[month] = max(best.get(month, (0, 0, "")), (len(cves), revision, kb))
    return tuple(Monthly(m, revision, kb) for m, (_, revision, kb) in sorted(best.items()))


def judge(line: UpdateLine, cve: str, revision: int, baseline: int | None = None) -> Verdict:
    """Whether a host has the fix for ``cve`` (docs/ssh-windows.md 5.2).

    ``revision`` is the host's. ``baseline`` is given for a hotpatched host only.
    """
    fix = line.fixes[cve]
    verdict = _judge(line, fix, revision, baseline)
    if fix.unbuilt and verdict.answer == "fixed":
        return Verdict("undecided", "no_build", tuple(sorted(fix.unbuilt)))
    return verdict


def _judge(line: UpdateLine, fix: Fix, revision: int, baseline: int | None) -> Verdict:
    ordinary, hotpatch = fix.last("ordinary"), fix.last("hotpatch")
    separate = fix.last("separate")
    if ordinary is None and hotpatch is None and separate is None:
        if fix.unbuilt:
            return Verdict("undecided", "no_build", tuple(sorted(fix.unbuilt)))
        return Verdict("undecided", "elsewhere", tuple(sorted(fix.elsewhere)))
    if baseline is None:
        needed = ordinary if ordinary is not None else separate
        if needed is not None:
            return _FIXED if revision >= needed else _MISSING
        # Only a hotpatch has a row: the next baseline holds what the hotpatches held.
        assert hotpatch is not None
        later = min((b for b in line.baselines if b > hotpatch), default=None)
        if later is not None and revision >= later:
            return _FIXED
        return Verdict("undecided", "hotpatch_only", _kbs(fix.hotpatch))
    if any(have is not None and have <= baseline for have in (ordinary, separate)):
        return _FIXED
    if ordinary is None and hotpatch is not None and hotpatch < baseline:
        return _FIXED
    if hotpatch is not None and hotpatch > revision:
        return _MISSING
    if separate is not None:
        return Verdict("undecided", "separate", _kbs(fix.separate))
    if hotpatch is not None:
        return _FIXED
    assert ordinary is not None
    beside = max((o for o, h in line.beside.items() if h <= revision), default=0)
    if ordinary <= beside:
        return Verdict("undecided", "not_in_hotpatch", _kbs(fix.ordinary))
    return _MISSING


def _kbs(updates: set[tuple[int, str]]) -> tuple[str, ...]:
    return tuple(sorted({kb for _, kb in updates}))


# Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.6019.1.1
_ROLLUP = re.compile(
    r"Package_for_(RollupFix|HotpatchFix_[0-9]+)~[0-9a-f]+~([a-z0-9]+)~~([0-9]+)\.([0-9]+)\.[0-9.]+",
    re.IGNORECASE,
)
_ANY_PACKAGE = re.compile(r"Package_for_[^~]+~[0-9a-f]+~([a-z0-9]+)~", re.IGNORECASE)
_ARCHES = {"amd64": "x64", "arm64": "arm64", "x86": "x86"}


@dataclass(frozen=True, slots=True)
class Installed:
    """The updates a host runs, from its list of packages (docs/ssh-windows.md 5.1)."""

    kind: Literal["ordinary", "hotpatch", "unknown"]
    baseline: int | None = None  # of a hotpatched host
    waiting: int | None = None  # a newer cumulative update in the list, not running yet
    # The hotpatch the host runs is in the list. With the kind "unknown", its baseline is not
    # one that Microsoft's rows know.
    hotpatched: bool = False


def processor(packages: Iterable[str]) -> str:
    """ "x64", "arm64" or "x86", as most package names say; "" without any."""
    seen = [_ARCHES.get(m[1].lower(), "") for p in packages if (m := _ANY_PACKAGE.match(p))]
    return _most_named([arch for arch in seen if arch])


def installed(line: UpdateLine, revision: int, packages: Iterable[str] | None) -> Installed:
    rollups: set[int] = set()
    hotpatches: set[int] = set()
    for package in packages or ():
        if m := _ROLLUP.fullmatch(package):
            (rollups if m[1].lower() == "rollupfix" else hotpatches).add(int(m[4]))
    waiting = max((r for r in rollups if r > revision), default=None)
    if revision in rollups:
        return Installed("ordinary", waiting=waiting)
    if revision in hotpatches:
        # The list can also name updates that were downloaded and never installed, and older
        # baselines: Windows 11 and Server 2025 keep the update they were made with for good.
        # So the newest update below the revision leads to the baseline: one in the list, or
        # the month's main one when only a repaired version of it is there. An update that is
        # newer than everything in the rows may be a baseline that they do not have yet.
        newest = max((r for r in rollups if r < revision), default=0)
        baseline = max(
            (b for b in line.baselines if b <= newest and (b in rollups or line.is_monthly(b))),
            default=None,
        )
        if baseline is not None and newest <= max((*line.baselines, *line.beside)):
            return Installed("hotpatch", baseline, waiting, True)
        return Installed("unknown", waiting=waiting, hotpatched=True)
    return Installed("unknown", waiting=waiting)


def judge_all(line: UpdateLine, revision: int, how: Installed) -> dict[str, Verdict]:
    """Every CVE of the release. A host whose kind of updates is not known gets an
    answer only where both rules give the same."""
    if how.kind == "ordinary" or not line.hotpatches:
        return {cve: judge(line, cve, revision) for cve in line.fixes}
    if how.kind == "hotpatch" and how.baseline is not None:
        return {cve: judge(line, cve, revision, how.baseline) for cve in line.fixes}
    baselines = line.baselines_under(revision)
    answers = {}
    for cve in line.fixes:
        verdict = judge(line, cve, revision)
        if verdict.answer != "undecided" and any(
            judge(line, cve, revision, baseline).answer != verdict.answer for baseline in baselines
        ):
            fix = line.fixes[cve]
            verdict = Verdict("undecided", "kind_unknown", _kbs(fix.ordinary | fix.hotpatch))
        answers[cve] = verdict
    return answers
