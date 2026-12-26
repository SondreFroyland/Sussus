"""How ``smb-ms17-010`` reads the answer to its negotiate request, and what that does to
the EternalBlue guesses, against servers on 127.0.0.1.

The check opens with the request ``smbv1-enabled`` sends and must read the answer the
same way, so the servers and the cases are those of test_smbv1_answers.py. Here a wrong
"no SMBv1 server" costs more: a check that ran drops the ``windows-kev`` guesses for
MS17-010 (``DIRECT_TESTS`` in matching/windows.py).
"""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path

import pytest

from sussus.discovery.models import Host
from sussus.matching.windows import DIRECT_TESTS, correlate
from sussus.plugins.api import NoResult
from sussus.plugins.engine import HostResult
from sussus.plugins.replay import ReplayContext
from tests.helpers import builtin_plugins
from tests.unit.test_smbv1_answers import (
    ACCEPTS,
    REQUEST,
    SMB,
    Behaviour,
    negotiate_response,
    refusals,
    reset,
    reset_later,
    says,
    scan,
    server,
    silence,
    unreadable_answers,
)
from tests.unit.test_windows_match import kev

CHECK = builtin_plugins("smb_ms17_010.py")["smb-ms17-010"]
SYNTHETIC = Path(__file__).parents[1] / "fixtures/plugins/smb-ms17-010/10.99.0.2_445-synthetic.json"


async def run(port: int, monkeypatch: pytest.MonkeyPatch) -> tuple[HostResult, ReplayContext]:
    return await scan(port, monkeypatch, check=CHECK)


@unreadable_answers
async def test_no_readable_answer_is_a_gap(
    behave: Behaviour, detail: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with server(behave) as (port, seen):
        result, replay = await run(port, monkeypatch)
    [check_run] = result.checks
    assert (check_run.status, result.findings) == ("no_result", [])
    assert check_run.detail.startswith(detail)
    assert seen == [REQUEST]
    with pytest.raises(NoResult) as raised:
        await CHECK.run(replay)
    replay.finish()  # nothing sent after the negotiate request
    assert raised.value.detail == check_run.detail


@refusals
async def test_a_refusal_or_a_closed_connection_is_no_finding(
    behave: Behaviour, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with server(behave) as (port, seen):
        result, replay = await run(port, monkeypatch)
    [check_run] = result.checks
    assert (check_run.status, check_run.detail, result.findings) == ("ran", "", [])
    assert seen == [REQUEST]
    assert await CHECK.run(replay) == []
    replay.finish()


async def test_a_reset_inside_the_answer_is_a_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    async with server(says(ACCEPTS[:40], reset_later)) as (port, _):
        result, _ = await run(port, monkeypatch)
    detail = "the connection was reset inside the answer to an SMBv1 negotiate request"
    assert [(r.status, r.detail) for r in result.checks] == [("no_result", detail)]


def unpatched() -> Behaviour:
    """The SYNTHETIC recording of a server without MS17-010, reply by reply. It reads the
    requests without comparing them: they name the address recorded there."""
    steps = json.loads(SYNTHETIC.read_text(encoding="utf-8"))["events"][0]["steps"]
    data = [base64.b64decode(s["data"]) for s in steps if s["op"] == "read_exactly"]
    first, *rest = [prefix + body for prefix, body in zip(data[::2], data[1::2], strict=True)]

    async def behave(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(first)
        for reply in rest:
            size = int.from_bytes((await reader.readexactly(4))[1:], "big")
            await reader.readexactly(size)
            writer.write(reply)
        await writer.drain()

    return behave


async def test_an_unpatched_server_is_found(monkeypatch: pytest.MonkeyPatch) -> None:
    async with server(unpatched()) as (port, _):
        result, _ = await run(port, monkeypatch)
    [finding] = result.findings
    assert (finding.plugin_id, result.checks[0].status) == ("smb-ms17-010", "ran")


@pytest.mark.parametrize(
    ("behave", "answered"),
    [
        pytest.param(silence, False, id="silent"),
        pytest.param(says(ACCEPTS[:40], silence), False, id="silent-halfway"),
        pytest.param(says(ACCEPTS[:40], reset_later), False, id="reset-halfway"),
        pytest.param(says(b"\x83\x00\x00\x01\x81"), False, id="netbios-refusal"),
        pytest.param(says(negotiate_response(0xFFFF, words=1)), True, id="refused"),
        pytest.param(says(b""), True, id="closed"),
        pytest.param(reset, True, id="reset"),
        pytest.param(unpatched(), True, id="unpatched"),
    ],
)
async def test_the_eternalblue_guesses_go_only_when_the_server_answered(
    behave: Behaviour, answered: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with server(behave) as (port, _):
        result, _ = await run(port, monkeypatch)
    guesses = [kev(cve, "127.0.0.1") for cve in sorted(DIRECT_TESTS["smb-ms17-010"])]
    assert len(guesses) == 6
    hosts = [Host(address="127.0.0.1", services=(SMB,))]
    after = correlate([*guesses, *result.findings], result.checks, hosts)
    if answered:
        assert (after.dropped, after.changed) == ([g.id for g in guesses], [])
        return
    assert after.dropped == []
    [check_run] = result.checks
    note = f"The direct test smb-ms17-010 could not tell: {check_run.detail}."
    assert [f.id for f in after.changed] == [g.id for g in guesses]
    assert all(f.evidence.summary.endswith(note) for f in after.changed)
