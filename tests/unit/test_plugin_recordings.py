"""Every built-in plugin against real answers recorded in the lab.

Each file in tests/fixtures/plugins/<plugin-id>/ is a transcript recorded with
``sussus scan --record-dir`` plus an ``expect`` block added by hand. Replay
fails if the plugin sends anything other than what it sent in the lab, and
the result must match: a planted weakness is found, its hardened twin is not.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sussus.plugins.api import NoResult, NothingFound, NotRun
from sussus.plugins.loader import load_plugins
from sussus.plugins.replay import ReplayContext

FIXTURES = Path(__file__).parents[1] / "fixtures" / "plugins"
PLUGINS = {plugin.meta.id: plugin for plugin in load_plugins()}
RECORDINGS = sorted(FIXTURES.glob("*/*.json"))
DATA = {path: json.loads(path.read_text(encoding="utf-8")) for path in RECORDINGS}


def test_recordings_exist_for_every_builtin_plugin() -> None:
    recorded = {path.parent.name for path in RECORDINGS}
    assert set(PLUGINS) <= recorded, f"no lab recording for: {sorted(set(PLUGINS) - recorded)}"


def test_every_plugin_has_a_positive_and_a_negative_recording() -> None:
    by_plugin: dict[str, set[bool]] = {}
    for path in RECORDINGS:
        expect = DATA[path]["expect"]
        if "observations" in expect:
            by_plugin.setdefault(path.parent.name, set()).add(expect["observations"] > 0)
    missing = sorted(p for p, kinds in by_plugin.items() if kinds != {True, False})
    assert missing == [], f"needs both a planted weakness and a hardened twin: {missing}"


@pytest.mark.parametrize("path", RECORDINGS, ids=lambda p: f"{p.parent.name}/{p.stem}")
async def test_replay(path: Path) -> None:
    data: dict[str, Any] = DATA[path]
    plugin = PLUGINS[data["plugin"]]
    ctx = ReplayContext(data)
    assert plugin.applies(ctx.service)
    expect = data["expect"]
    if "not_run" in expect:
        with pytest.raises(NotRun) as skipped:
            await plugin.run(ctx)
        ctx.finish()
        assert not data["events"] and skipped.value.detail == expect["not_run"]
        return
    if "no_result" in expect:
        # The check reached the service but cannot tell: a coverage gap, not "not found".
        with pytest.raises(NoResult) as raised:
            await plugin.run(ctx)
        ctx.finish()
        assert raised.value.detail == expect["no_result"], expect.get("note", "")
        return
    if "leaves_open" in expect:
        # A clean run that says what its answer does not cover.
        with pytest.raises(NothingFound) as clean:
            await plugin.run(ctx)
        ctx.finish()
        assert expect["observations"] == 0 and clean.value.detail == expect["leaves_open"]
        return
    observations = await plugin.run(ctx)
    ctx.finish()
    assert len(observations) == expect["observations"], expect.get("note", "")
    if "contains" in expect:
        assert any(expect["contains"] in o.summary for o in observations)
    for observation in observations:
        assert observation.summary and observation.confidence
