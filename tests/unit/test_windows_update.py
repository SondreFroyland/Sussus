"""The rule of docs/ssh-windows.md section 5 on Microsoft's own rows, against Microsoft's own
release calendars (tests/fixtures/vulndb/msrc; the rule and the calendars share no data).

The same comparison over every document and all eight releases of the note was run by hand on
2026-12-26: 4,549,933 answers, none wrong, 729 undecided. So it was on 2026-12-27 for Windows
11 23H2 and 26H1 and Windows 10 LTSC (docs/data-sources.md)."""

from __future__ import annotations

import json
from collections import Counter
from functools import cache
from pathlib import Path

import pytest

from sussus.matching.windows_update import (
    Installed,
    UpdateLine,
    Verdict,
    installed,
    judge,
    judge_all,
    processor,
    update_line,
)
from sussus.vulndb.models import WindowsFix
from sussus.vulndb.sources.msrc import parse_document

SLICE = Path(__file__).parents[1] / "fixtures" / "vulndb" / "msrc"
CALENDAR = json.loads((SLICE / "calendar.json").read_text("utf-8"))
RELEASES = {"server-2022": "", "server-2025": "", "11-25h2": "x64"}


@cache
def rows() -> tuple[WindowsFix, ...]:
    return tuple(
        fix
        for path in sorted(SLICE.glob("*-*.json"))
        for fix in parse_document(path.stem, path.read_bytes()).fixes
    )


@cache
def line(release: str) -> UpdateLine:
    arch = RELEASES.get(release, "")
    return update_line([f for f in rows() if (f.release, f.arch) == (release, arch)])


def answers(release: str, revision: int, baseline: int | None = None) -> dict[str, Verdict]:
    how = Installed("ordinary") if baseline is None else Installed("hotpatch", baseline)
    return judge_all(line(release), revision, how)


@pytest.mark.parametrize("release", RELEASES)
def test_every_build_of_the_calendar_gets_the_right_answers(release: str) -> None:
    released = {(r[0], r[3]): r[1] for r in CALENDAR[release]}
    compared: Counter[str] = Counter()
    for revision, day, _, kind, *base in CALENDAR[release]:
        baseline = base[0] if kind == "hotpatch" else None
        for cve, verdict in answers(release, revision, baseline).items():
            fix = line(release).fixes[cve]
            ordinary, hotpatch = fix.last("ordinary"), fix.last("hotpatch")
            truth: bool | None = None  # not told by the calendar
            if baseline is None:
                date = released.get((ordinary or 0, "ordinary"))
                truth = None if date is None else date <= day
            elif ordinary is not None and ordinary <= baseline:
                truth = True
            elif not fix.separate and (hotpatch or 0, "hotpatch") in released:
                truth = released[(hotpatch or 0, "hotpatch")] <= day
            if (release, revision, cve) == ("server-2025", 33917, "CVE-2026-122215"):
                # KB5143439 (33919, not in the calendar) repaired that hotpatch's fix.
                assert verdict.answer == "missing"
                truth = None
            if truth is not None and verdict.answer != "undecided":
                assert verdict.answer == ("fixed" if truth else "missing"), (revision, kind, cve)
                compared[f"{kind} {verdict.answer}"] += 1
    assert min(compared[f"{k} {a}"] for k in ("ordinary", "hotpatch") for a in ("fixed", "missing"))
    assert sum(compared.values()) > 8000


def test_server_2022_one_month_behind() -> None:
    found = answers("server-2022", 5870)
    missing = {c for c, v in found.items() if v.answer == "missing"}
    assert {"CVE-2026-105519", "CVE-2026-145705"} <= missing
    updates = line("server-2022")
    assert max(updates.fixes[c].last("ordinary") or 0 for c in missing) == 6019
    assert updates.kb_of(6019) == "5143584" and updates.newest_month == "2026-12"
    assert (updates.month_at(5870), updates.month_at(6019)) == ("2026-11", "2026-12")
    assert updates.month_at(1) == ""
    newest = answers("server-2022", 6019)
    assert Counter(v.answer for v in newest.values()).keys() <= {"fixed", "undecided"}


def test_a_hotpatched_server_2025() -> None:
    updates = line("server-2025")
    found = answers("server-2025", 33922, 33650)
    count = Counter((v.answer, v.why) for v in found.values())
    assert count[("missing", "")] == 0 and count[("undecided", "separate")] > 0
    # The separate updates of November and December: the revision says nothing of them.
    assert {v.kbs for v in found.values() if v.why == "separate"} == {("5135386",), ("5141821",)}
    # By the ordinary rows alone most of what the hotpatches fixed would be "missing".
    wrong = [c for c, f in updates.fixes.items() if (f.last("ordinary") or 0) > 33922]
    assert len(wrong) > 30 and all(found[c].answer != "missing" for c in wrong)
    # One hotpatch behind.
    assert "missing" in {v.answer for v in answers("server-2025", 33222, 33158).values()}


def test_rows_that_are_not_about_the_revision() -> None:
    # Server 2016's servicing stack has its own version.
    found = answers("server-2016", 9784)
    stacks = {v.kbs for v in found.values() if v.why == "elsewhere"}
    assert stacks == {("5122874",), ("5131083",), ("5134638",)}


def fix(cve: int, revision: int, kind: str = "ordinary", kb: str = "", month: str = "2026-12"):  # type: ignore[no-untyped-def]
    return WindowsFix(
        document=month,
        month=month,
        release="server-2022",
        arch="",
        cve_id=f"CVE-2026-{cve:04}",
        kind=kind,
        revision=revision,
        kb=kb or str(5000000 + revision),
        component="",
    )


def test_a_fix_completed_later_counts_from_the_later_update() -> None:
    updates = update_line([fix(1, 100, month="2026-10"), fix(1, 300), fix(2, 300), fix(3, 300)])
    assert judge(updates, "CVE-2026-0001", 200).answer == "missing"
    assert judge(updates, "CVE-2026-0001", 300).answer == "fixed"


def test_only_a_hotpatch_has_a_row() -> None:
    updates = update_line(
        [
            fix(1, 150, "hotpatch", month="2026-11"),
            *(fix(n, 200, month="2026-11") for n in range(2, 5)),
            *(fix(n, 150, "hotpatch", month="2026-11") for n in range(2, 5)),
            *(fix(n, 300) for n in range(5, 9)),  # no hotpatch beside it: a baseline
        ]
    )
    assert updates.baselines == (300,) and updates.beside == {200: 150}
    verdict = judge(updates, "CVE-2026-0001", 200)
    assert (verdict.answer, verdict.why, verdict.kbs) == (
        "undecided",
        "hotpatch_only",
        ("5000150",),
    )
    assert judge(updates, "CVE-2026-0001", 300).answer == "fixed"


def test_an_update_between_two_months_is_no_hotpatched_hosts_baseline() -> None:
    """As in October 2025: a second update without a hotpatch beside it fixes one more flaw,
    and hotpatched hosts got that fix as a separate update."""
    october, november = "2026-10", "2026-11"
    updates = update_line(
        [
            *(fix(n, 100, month=october) for n in range(1, 6)),
            fix(5, 105, month=october),
            fix(5, 101, "standalone", month=october),
            *(fix(n, 120, month=november) for n in range(6, 9)),
            *(fix(n, 110, "hotpatch", month=november) for n in range(6, 9)),
        ]
    )
    assert updates.baselines == (100, 105) and updates.beside == {120: 110}
    late = "CVE-2026-0005"

    def judged(*rollups: int) -> tuple[int | None, str, str]:
        packages = [ROLLUP.format(r) for r in rollups] + [HOTPATCH.format(130)]
        how = installed(updates, 130, packages)
        verdict = judge_all(updates, 130, how)[late]
        return how.baseline, verdict.answer, verdict.why

    # A host that installs it gets no hotpatches until the next baseline, so on this one it
    # was downloaded only.
    for rollups in ((50, 100), (50, 100, 120), (50, 100, 105), (50, 100, 105, 120), (105,)):
        assert judged(*rollups) == (100, "undecided", "separate")
    # Which of the two the host is on is not known without the list.
    assert judge_all(updates, 130, Installed("unknown"))[late].why == "kind_unknown"
    assert judge_all(updates, 130, Installed("unknown"))["CVE-2026-0001"].answer == "fixed"


def test_a_hotpatch_from_before_the_first_baseline_in_the_rows() -> None:
    """Server 2025 in November and December 2024: its first baseline there is of January 2025."""
    own, later = [fix(1, 90, "hotpatch"), fix(1, 95)], [fix(2, 100, month="2027-01")]
    updates = update_line([*own, *later])
    assert updates.baselines == (100,) and updates.baseline_under(90) == 0
    for how in (installed(updates, 90, [HOTPATCH.format(90), ROLLUP.format(50)]), None):
        found = judge_all(updates, 90, how or Installed("unknown"))
        assert found["CVE-2026-0001"].why == "kind_unknown"  # its own hotpatch has the fix
        assert found["CVE-2026-0002"].answer == "missing"


def test_a_hotpatch_that_is_installed_beside_the_months_own() -> None:
    """KB5123607 of August 2026: its rows call it a hotpatch. KB5123273 is the same for hosts
    with ordinary updates, and the next baseline has both."""
    updates, cve = line("11-25h2"), "CVE-2026-6726"
    assert updates.hotpatch_month_at(9165) == updates.hotpatch_month_at(9106) == "2026-08"
    assert judge(updates, cve, 9106, 8875) == Verdict(
        "undecided", "separate", ("5123273", "5123607")
    )
    assert judge(updates, cve, 9911, 9711).answer == "fixed"  # in the next baseline
    assert judge(updates, cve, 9168).answer == "fixed"  # ordinary updates


ROLLUP = "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.{}.1.1"
HOTPATCH = "Package_for_HotpatchFix_{0}~31bf3856ad364e35~amd64~~26100.{0}.1.16"


@pytest.mark.parametrize(
    ("revision", "packages", "how"),
    [
        (34034, [ROLLUP.format(1742), ROLLUP.format(34034)], Installed("ordinary")),
        (
            33922,
            [HOTPATCH.format(33922), ROLLUP.format(33650)],
            Installed("hotpatch", 33650, hotpatched=True),
        ),
        # Downloaded, never installed: the rows have a hotpatch beside it.
        (
            33922,
            [HOTPATCH.format(33922), ROLLUP.format(33650), ROLLUP.format(33822)],
            Installed("hotpatch", 33650, hotpatched=True),
        ),
        # The rows do not name the newer one: a preview update, or one that repairs the
        # baseline and has it inside.
        (
            33222,
            [HOTPATCH.format(33222), ROLLUP.format(33158), ROLLUP.format(33200)],
            Installed("hotpatch", 33158, hotpatched=True),
        ),
        (
            33222,
            [HOTPATCH.format(33222), ROLLUP.format(1742), ROLLUP.format(33160)],
            Installed("hotpatch", 33158, hotpatched=True),
        ),
        # Older baselines stay in the list, and an update with a hotpatch is no baseline.
        (
            33922,
            [HOTPATCH.format(33922), *map(ROLLUP.format, (1742, 33158, 33650, 33822))],
            Installed("hotpatch", 33650, hotpatched=True),
        ),
        # Newer than the data: no baseline there is the host's.
        (
            34300,
            [HOTPATCH.format(34300), ROLLUP.format(33650), ROLLUP.format(34200)],
            Installed("unknown", hotpatched=True),
        ),
        # A newer update waits for a restart.
        (
            32995,
            [ROLLUP.format(32995), ROLLUP.format(34034)],
            Installed("ordinary", waiting=34034),
        ),
        # No baseline in the list.
        (33922, [HOTPATCH.format(33922)], Installed("unknown", hotpatched=True)),
        (34034, [ROLLUP.format(1742)], Installed("unknown")),
        (34034, None, Installed("unknown")),
    ],
)
def test_what_the_package_list_says(
    revision: int, packages: list[str] | None, how: Installed
) -> None:
    assert installed(line("server-2025"), revision, packages) == how


def test_an_unknown_kind_is_decided_only_where_both_rules_agree() -> None:
    updates = line("server-2025")
    unknown = judge_all(updates, 33922, Installed("unknown"))
    ordinary, hotpatched = answers("server-2025", 33922), answers("server-2025", 33922, 33650)
    disagree = 0
    for cve, verdict in unknown.items():
        if ordinary[cve].answer == hotpatched[cve].answer:
            assert verdict.answer == ordinary[cve].answer
        else:
            assert verdict.answer == "undecided"
            disagree += 1
    assert disagree > 30
    # A release without hotpatches has one rule: the list of packages changes nothing.
    old = line("server-2016")
    assert judge_all(old, 9000, Installed("unknown")) == judge_all(old, 9000, Installed("ordinary"))


def test_the_processor() -> None:
    assert processor([ROLLUP.format(1)]) == "x64"
    assert processor([ROLLUP.format(1).replace("amd64", "arm64")]) == "arm64"
    assert processor([]) == "" and processor(["Package_1_for_KB5"]) == ""
