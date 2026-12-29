"""A per-host assessment in three levels, suggested from the findings and coverage.

The owner asked (2026-12-07) for a mark per host: most likely vulnerable,
somewhat vulnerable, most likely not vulnerable. Sussus suggests one; the
operator may set another (store table ``host_verdicts``), and reports show
both, with who overrode it and why.

The suggestion, first rule that applies:

1. **likely_vulnerable**: an open finding rated critical or high that is
   confirmed or probable, or an open finding in CISA's KEV catalogue that is
   confirmed or probable. "Open" means not marked a false positive; an
   accepted risk is still a weakness and still counts.
2. **somewhat_vulnerable**: an open finding rated medium or higher (or unrated)
   at any confidence, which takes in a critical version match that is only
   possible (the patch level is unknown); or a coverage gap: the host's scan
   stopped early, a check reached a service but could not tell (``no_result``)
   or failed (``error``), the checks or a web application's tests did not run to
   their end or the checks were turned off (``report.verdict.scan_stage_gaps``), or
   the engagement's ``ssh`` section names the host and the login did not happen,
   the run did not finish or the packages read were compared with nothing (no
   vulnerability database, or no advisories for the distribution;
   ``ssh.inventory.ssh_gaps``), or the updates or the installed programs of a Windows
   host are not known (``matching/windows_gaps.py``).
   A host that could not be fully checked is never called "most likely not
   vulnerable".
3. **likely_not_vulnerable**: nothing above; only low and informational
   findings, or none, on a host checked to the end.

Checks that did not run because they do not apply (``not_run``: needs Nmap, needs
a name for the host in scope) are not gaps here: the report's coverage section lists
them. The same goes for a check of one web program whose finding is a note, such as
open registration, when it could not tell (``report.verdict.counted_runs``).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Literal

from sussus.discovery.models import Host
from sussus.findings.models import CheckRun, Confidence, Finding, Severity
from sussus.ssh.inventory import SshGap

type Level = Literal["likely_vulnerable", "somewhat_vulnerable", "likely_not_vulnerable"]
LEVELS: tuple[Level, ...] = ("likely_vulnerable", "somewhat_vulnerable", "likely_not_vulnerable")

_SERIOUS = frozenset({Severity.CRITICAL, Severity.HIGH})
_NOTABLE = frozenset({Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.UNRATED})
_FIRM = frozenset({Confidence.CONFIRMED, Confidence.PROBABLE})
MAX_EXAMPLES = 3


@dataclass(frozen=True, slots=True)
class Reason:
    """Why a level was suggested: a key the report and UI translate, a count, and examples."""

    key: Literal[
        "serious_firm",
        "kev_firm",
        "notable",
        "serious_possible",
        "host_incomplete",
        "check_gaps",
        "checks_incomplete",
        "checks_off",
        "web_incomplete",
        "ssh_no_login",
        "ssh_incomplete",
        "ssh_not_matched",
        # Of the findings counted, those made after the scan (report/since.py), with the
        # day of the newest comparison.
        "since_scan",
    ]
    count: int
    examples: tuple[str, ...] = ()

    def record(self) -> dict[str, object]:
        return {"key": self.key, "count": self.count, "examples": list(self.examples)}


@dataclass(frozen=True, slots=True)
class StageGap:
    """Work on a host that the scan did not do, or not to its end.

    ``reason`` is ``pending`` (the scan ended first, also when the work was never
    queued), ``"failed: <error type>"`` or ``"skipped: <why>"``; empty for
    ``checks_off``."""

    hosts: tuple[str, ...]  # addresses; a web application's name may have led to several
    key: Literal["checks_incomplete", "checks_off", "web_incomplete"]
    reason: str = ""
    web_target: str = ""  # the web application's label


@dataclass(frozen=True, slots=True)
class Assessment:
    level: Level
    reasons: tuple[Reason, ...] = field(default=())

    def record(self) -> dict[str, object]:
        return {"level": self.level, "reasons": [r.record() for r in self.reasons]}


def _examples(findings: Iterable[Finding]) -> tuple[str, ...]:
    titles = list(dict.fromkeys(f.title for f in findings))
    return tuple(titles[:MAX_EXAMPLES])


def ssh_reason(gap: SshGap) -> Reason:
    return Reason(gap.key, 1, (gap.reason,))


def _stage_reasons(gaps: list[StageGap]) -> list[Reason]:
    reasons = [
        Reason(gap.key, 1, (gap.reason,) if gap.reason else ())
        for gap in gaps
        if gap.key != "web_incomplete"
    ]
    web = tuple(gap.web_target for gap in gaps if gap.key == "web_incomplete")
    if web:
        reasons.append(Reason("web_incomplete", len(web), web[:MAX_EXAMPLES]))
    return reasons


def _firm(mine: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    serious = [f for f in mine if f.severity in _SERIOUS and f.confidence in _FIRM]
    return serious, [f for f in mine if f.kev and f.confidence in _FIRM and f not in serious]


def _uncertain(mine: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    serious = [f for f in mine if f.severity in _SERIOUS]
    return serious, [f for f in mine if f.severity in _NOTABLE and f not in serious]


def weighed(host: Host, findings: Iterable[Finding]) -> list[Finding]:
    """The findings that the reasons of :func:`assess` count."""
    mine = [f for f in findings if f.host == host.address]
    serious, exploited = _firm(mine)
    if serious or exploited:
        return serious + exploited
    serious, notable = _uncertain(mine)
    return serious + notable


def assess(
    host: Host,
    findings: Iterable[Finding],
    runs: Iterable[CheckRun],
    stages: Iterable[StageGap],
    ssh: Iterable[SshGap],
    untold: Iterable[str] = (),
) -> Assessment:
    """The suggested level for ``host``.

    ``findings`` are the scan's open findings (false positives already left
    out); only those on ``host`` are read, and the same for ``runs``,
    ``stages`` (checks and web applications not run to the end) and ``ssh``
    (the scan's SSH gaps). ``untold``: checks of ``host`` without a check run that could
    not tell."""
    mine = [f for f in findings if f.host == host.address]
    serious_firm, kev_firm = _firm(mine)
    if serious_firm or kev_firm:
        reasons = []
        if serious_firm:
            reasons.append(Reason("serious_firm", len(serious_firm), _examples(serious_firm)))
        if kev_firm:
            reasons.append(Reason("kev_firm", len(kev_firm), _examples(kev_firm)))
        return Assessment("likely_vulnerable", tuple(reasons))

    serious_possible, notable = _uncertain(mine)
    gaps = [r for r in runs if r.host == host.address and r.status in ("no_result", "error")]
    reasons = []
    if serious_possible:
        reasons.append(
            Reason("serious_possible", len(serious_possible), _examples(serious_possible))
        )
    if notable:
        reasons.append(Reason("notable", len(notable), _examples(notable)))
    if not host.complete:
        reasons.append(Reason("host_incomplete", 1, (host.note,) if host.note else ()))
    named = [f"{r.plugin_id} ({r.port})" for r in gaps] + list(untold)
    if named:
        examples = tuple(dict.fromkeys(named))[:MAX_EXAMPLES]
        reasons.append(Reason("check_gaps", len(named), examples))
    reasons += _stage_reasons([gap for gap in stages if host.address in gap.hosts])
    reasons += [ssh_reason(gap) for gap in ssh if gap.host == host.address]
    if reasons:
        return Assessment("somewhat_vulnerable", tuple(reasons))
    return Assessment("likely_not_vulnerable")
