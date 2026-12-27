"""The checks of recognised web programs against answers recorded from the programs.

Each file in tests/fixtures/programs/ is the transcript of ``web-product`` on one service,
with what the checks of the program asked for after it, recorded with ``sussus scan
--record-dir --record-secrets`` from a container in the state that ``expect.note`` names.
Keys and cookies were taken out by hand. ``expect.checks`` is what each check said, for each
name the service was asked by ("" by address).
"""

from __future__ import annotations

import base64
import contextlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

from sussus.plugins.api import MAX_VERSION_PATHS, NoResult, Severity
from sussus.plugins.loader import load_plugins
from sussus.plugins.programs import (
    MAX_ASKED,
    PRODUCT_CHECK,
    Judged,
    Outcome,
    ProgramCheck,
    observations,
    run_checks,
)
from sussus.plugins.replay import ReplayContext
from sussus.recognition.products import PRODUCTS

FIXTURES = Path(__file__).parents[1] / "fixtures" / "programs"
PLUGINS = {plugin.meta.id: plugin for plugin in load_plugins()}
CHECKS = [plugin for plugin in PLUGINS.values() if isinstance(plugin, ProgramCheck)]
RECORDINGS = sorted(FIXTURES.glob("*.json"))
DATA = {path: json.loads(path.read_text(encoding="utf-8")) for path in RECORDINGS}
SECRET = re.compile(rb"(?i)api_?key\W{1,8}(?!0{32})[0-9a-f]{32}")


def said() -> dict[str, set[str]]:
    """What the recordings expect of each check."""
    out: dict[str, set[str]] = {}
    for data in DATA.values():
        for checks in data["expect"]["checks"].values():
            for check, outcome in checks.items():
                out.setdefault(check, set()).add(outcome)
    return out


async def replay(data: dict[str, Any]) -> tuple[ReplayContext, list[Judged]]:
    ctx, judged = ReplayContext(data), list[Judged]()
    with contextlib.suppress(NoResult):  # what it saw before it gave up counts
        await PLUGINS[PRODUCT_CHECK].run(ctx)
    await run_checks(CHECKS, ctx.visit, ctx.for_check, judged)
    ctx.finish()
    return ctx, judged


@pytest.mark.parametrize("path", RECORDINGS, ids=lambda p: p.stem)
async def test_replay(path: Path) -> None:
    expect = DATA[path]["expect"]
    ctx, judged = await replay(DATA[path])
    programs = {
        site.name or "": [[p.name, p.version] for p in site.programs] for site in ctx.visit.sites
    }
    assert programs == expect["programs"], expect["note"]
    checks: dict[str, dict[str, str]] = {}
    for one in judged:
        checks.setdefault(one.site.name or "", {})[one.check.meta.id] = one.outcome
    assert checks == expect["checks"], [(o.check.meta.id, o.detail) for o in judged if o.detail]
    # A finding says which signs held, in the words of the row.
    for check, _, found in observations(judged):
        assert found.summary.startswith(check.spec.summary) and found.excerpt.count("\n") >= 1


def test_every_check_has_a_recording_of_the_weak_and_of_the_closed_state() -> None:
    recorded, missing = said(), []
    for check in CHECKS:
        wanted = {check.spec.access} | ({"safe"} if check.spec.safe is not None else set())
        if left := wanted - recorded.get(check.meta.id, set()):
            missing.append(f"{check.meta.id}: {sorted(left)}")
    assert missing == []


def test_the_checks_are_of_programs_that_are_recognised_and_ask_for_little() -> None:
    known = {row.name: row for row in PRODUCTS}
    asked: dict[str, set[str]] = {}
    for check in CHECKS:
        spec = check.spec
        assert spec.program in known, spec.id
        of_program = {c.meta.id for c in CHECKS if c.spec.program == spec.program}
        assert set(spec.unless) <= of_program
        versions = {version.path for version in known[spec.program].versions}
        asked.setdefault(spec.program, set()).update(set(spec.ask) - versions)
    assert {name: paths for name, paths in asked.items() if len(paths) > MAX_ASKED} == {}
    assert MAX_VERSION_PATHS == 2


def test_the_severity_follows_the_scale_of_the_design_note() -> None:
    # docs/web-weaknesses.md, section 5: Info has no score, and a set-up nobody finished is
    # not less than high.
    for check in CHECKS:
        assert (check.meta.score is None) == (check.meta.severity is Severity.INFO)
        if check.spec.access == "setup" and check.meta.severity is not Severity.INFO:
            assert check.meta.score is not None and check.meta.score >= 7.3


def test_the_recordings_hold_no_keys() -> None:
    for path, data in DATA.items():
        for event in data["events"]:
            response = event.get("response", {})
            assert not SECRET.search(base64.b64decode(response.get("body", ""))), path.name
            for name, value in response.get("headers", ()):
                if name.lower() == "set-cookie":
                    assert re.match(r"[^=]+=removed(;|$)", value), path.name


def test_outcomes_are_the_words_of_the_store() -> None:
    assert {word for words in said().values() for word in words} <= set(Outcome)
