"""Intrusive probes end to end: ``WebStage`` through ``GuardedHttpClient`` to ``FakeBackend``.

Shows what the intrusive phase sends: GET only, to the target only, URLs in
values only for the callback listener; and what happens without a listener.
Delays are simulated: the handler advances the stage's clock.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import httpx

from sussus.audit.log import AuditLog
from sussus.engagement.web import WebLimits, WebPlan, WebTarget
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.web.stage import WebStage
from tests.helpers import FakeBackend, fast_limiter, make_guard

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
TARGET = WebTarget(url="http://www.lab.test/app/", environment="test")
LISTENER = "http://10.20.0.99:41000/"
SLEEP = re.compile(r"^7 AND \(SELECT 1 FROM \(SELECT SLEEP\((\d+)\)\)\w+\)$")


@dataclass
class Clock:
    now: float = 0.0

    def __call__(self) -> float:
        return self.now


@dataclass
class Listener:
    expected: set[str] = field(default_factory=set)
    hits: dict[str, str] = field(default_factory=dict)
    refused: int = 0

    def url(self, marker: str, suffix: str = "") -> str:
        return f"{LISTENER}{marker}{suffix}"

    def answer(self, marker: str) -> str:
        return f"{marker}-rfi-ok"

    def expect(self, marker: str) -> None:
        self.expected.add(marker)

    async def wait_for(self, marker: str, seconds: float) -> str | None:
        return self.hits.get(marker)


def make_handler(clock: Clock, listener: Listener) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        clock.now += 0.05
        path = request.url.path
        query = dict(parse_qsl(request.url.query.decode(), keep_blank_values=True))
        page = {"content-type": "text/html; charset=utf-8"}
        if path == "/app/":
            body = (
                '<a href="/app/item?id=7">i</a><a href="/app/ping?host=localhost">p</a>'
                '<a href="/app/fetch?url=http://feeds.lab.test/a">f</a>'
            )
            return httpx.Response(200, headers=page, text=body)
        if path == "/app/item":
            if m := SLEEP.match(query["id"]):
                clock.now += int(m.group(1))
            return httpx.Response(200, headers=page, text="<p>Item 7</p>")
        if path == "/app/ping":
            m = re.search(r";echo (\w+)\$\(\(40\+2\)\)x", query["host"])
            out = f"{m.group(1)}42x" if m else ""
            return httpx.Response(200, headers=page, text=f"<pre>PING ok\n{out}</pre>")
        if path == "/app/fetch":
            url = query["url"]
            if url.startswith(LISTENER):
                marker = url[len(LISTENER) :].removesuffix(".txt")
                if marker in listener.expected:
                    listener.hits[marker] = "10.20.0.5"
            return httpx.Response(200, headers=page, text="<p>fetched</p>")
        return httpx.Response(404, text="no")

    return handler


def stage(
    tmp_path: Path, *, intrusive: bool = True, listener: bool = True, refused: int = 0
) -> tuple[WebStage, FakeBackend, AuditLog]:
    clock = Clock()
    fake = Listener(refused=refused)
    backend = FakeBackend(dns={"www.lab.test": ["10.20.0.5"]}, handler=make_handler(clock, fake))
    audit = AuditLog(tmp_path / "audit.jsonl")
    net = GuardedNet(make_guard(["10.20.0.0/24", "www.lab.test"]), fast_limiter(), backend, audit)
    plan = WebPlan(
        level="active", intrusive=intrusive, browser=False, auto_targets=False, targets=(TARGET,)
    )

    @asynccontextmanager
    async def callbacks(ip: str) -> AsyncIterator[Listener]:
        assert ip == "10.20.0.5"
        if not listener:
            raise OSError("no route to 10.20.0.5")
        yield fake

    web = WebStage(
        plan,
        WebLimits(),
        GuardedHttpClient(net, UA),
        net,
        callbacks=callbacks,
        monotonic=clock,
    )
    return web, backend, audit


def events(path: Path, event: str) -> list[dict[str, Any]]:
    records = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    return [r["data"] for r in records if r["event"] == event]


async def test_intrusive_probes_find_and_stay_in_bounds(tmp_path: Path) -> None:
    web, backend, audit = stage(tmp_path)
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()

    found = {(f.plugin_id, f.parameter, f.confidence.value) for f in outcome.findings}
    assert ("web-sqli", "id", "confirmed") in found
    assert ("web-command-injection", "host", "confirmed") in found
    assert ("web-ssrf", "url", "confirmed") in found

    assert backend.contacted_hosts == {"10.20.0.5"}
    assert {r.method for r in backend.http_requests} == {"GET"}
    for request in backend.http_requests:
        for _, value in parse_qsl(request.url.query.decode()):
            if "://" in value and not value.startswith("http://feeds.lab.test/"):
                assert value.startswith(LISTENER) or value.endswith(".example.invalid/"), value
    intrusive = outcome.summary["intrusive"]
    assert isinstance(intrusive, dict)
    assert intrusive["stopped"] == "" and intrusive["callback"] == LISTENER
    assert set(intrusive["probed"]) == {"/app/item?id", "/app/ping?host", "/app/fetch?url"}
    checks = outcome.summary["checks"]
    assert isinstance(checks, dict)
    assert {checks[c] for c in ("web-sqli", "web-ssrf", "web-ssti")} == {"ran"}
    names = {e["check"] for e in events(tmp_path / "audit.jsonl", "http_request")}
    assert {"web-probe-timing", "web-command-injection", "web-ssrf"} <= names


async def test_without_a_listener_ssrf_is_not_run(tmp_path: Path) -> None:
    web, backend, audit = stage(tmp_path, listener=False)
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()
    checks = outcome.summary["checks"]
    assert isinstance(checks, dict)
    assert checks["web-ssrf"] == "not_run: no callback listener (no route to 10.20.0.5)"
    assert any("SSRF and remote file inclusion were not tested" in n for n in outcome.notes)
    assert not any(f.plugin_id == "web-ssrf" for f in outcome.findings)
    for request in backend.http_requests:
        assert LISTENER not in request.url.query.decode()


async def test_refused_callbacks_are_reported(tmp_path: Path) -> None:
    """A connection the listener turned away may have been a genuine callback:
    the summary and the notes say so (milestone 8 review)."""
    web, _, audit = stage(tmp_path, refused=3)
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()
    intrusive = outcome.summary["intrusive"]
    assert isinstance(intrusive, dict)
    assert intrusive["callback_refused"] == 3
    assert any("refused 3 connection(s)" in n for n in outcome.notes)
    quiet, _, audit = stage(tmp_path / "quiet")
    (target,) = quiet.targets([])
    outcome = await quiet.run(target)
    audit.close()
    assert "callback_refused" not in outcome.summary["intrusive"]  # type: ignore[operator]


async def test_without_intrusive_nothing_intrusive_is_sent(tmp_path: Path) -> None:
    web, _, audit = stage(tmp_path, intrusive=False)
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()
    assert "intrusive" not in outcome.summary
    names = {e["check"] for e in events(tmp_path / "audit.jsonl", "http_request")}
    assert not names & {"web-probe-timing", "web-command-injection", "web-ssrf", "web-sqli"}
