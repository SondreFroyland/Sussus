"""Level 2 probes end to end: ``WebStage`` through ``GuardedHttpClient`` to ``FakeBackend``.

Shows what the probes send: GET only, to the target's origin only, one
parameter changed, within the active budget; an open redirect to a
``.invalid`` host is reported without that host ever being looked up.
"""

from __future__ import annotations

import html
import json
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
TARGET = WebTarget(url="http://www.lab.test/app/", environment="test", exclude=("/app/private/",))


def handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    query = dict(parse_qsl(request.url.query.decode(), keep_blank_values=True))
    page = "text/html; charset=utf-8"
    if path == "/app/":
        body = (
            '<a href="/app/search?q=shoes">s</a><a href="/app/go?next=/app/">go</a>'
            '<a href="/app/safe?q=hats">safe</a><a href="/app/private/x?y=1">private</a>'
        )
        return httpx.Response(200, headers={"content-type": page}, text=body)
    if path == "/app/search":
        return httpx.Response(200, headers={"content-type": page}, text=f"<p>{query['q']}</p>")
    if path == "/app/safe":
        text = f"<p>{html.escape(query['q'])}</p>"
        return httpx.Response(200, headers={"content-type": page}, text=text)
    if path == "/app/go":
        return httpx.Response(302, headers={"location": query["next"]})
    return httpx.Response(404, text="no")


def stage(tmp_path: Path, *, budget: int = 400) -> tuple[WebStage, FakeBackend, AuditLog]:
    backend = FakeBackend(dns={"www.lab.test": ["10.20.0.5"]}, handler=handler)
    audit = AuditLog(tmp_path / "audit.jsonl")
    net = GuardedNet(make_guard(["10.20.0.0/24", "www.lab.test"]), fast_limiter(), backend, audit)
    plan = WebPlan(
        level="active", intrusive=False, browser=False, auto_targets=False, targets=(TARGET,)
    )
    limits = WebLimits(active_requests_per_target=budget)
    return WebStage(plan, limits, GuardedHttpClient(net, UA), net), backend, audit


def events(path: Path, event: str) -> list[dict[str, Any]]:
    records = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    return [r["data"] for r in records if r["event"] == event]


async def test_level_2_probes_stay_in_the_origin_and_send_get_only(tmp_path: Path) -> None:
    web, backend, audit = stage(tmp_path)
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()

    found = {(f.plugin_id, f.parameter, f.confidence.value) for f in outcome.findings}
    assert ("web-xss-reflected", "q", "confirmed") in found
    assert ("web-open-redirect", "next", "confirmed") in found
    assert not any(f.location.startswith("http://www.lab.test/app/safe") for f in outcome.findings)

    assert backend.contacted_hosts == {"10.20.0.5"}
    assert set(backend.lookups) == {"www.lab.test"}  # never the .invalid redirect host
    assert {r.method for r in backend.http_requests} == {"GET"}
    assert {r.headers["user-agent"] for r in backend.http_requests} == {UA}
    assert not any(r.url.path.startswith("/app/private/") for r in backend.http_requests)
    probes = outcome.summary["probes"]
    assert isinstance(probes, dict)
    assert set(probes["probed"]) == {"/app/search?q", "/app/go?next", "/app/safe?q"}
    assert probes["stopped"] == ""
    checks = outcome.summary["checks"]
    assert isinstance(checks, dict) and checks["web-xss-reflected"] == "ran"
    names = {e["check"] for e in events(tmp_path / "audit.jsonl", "http_request")}
    assert {"web-crawl", "web-xss-reflected", "web-open-redirect", "web-sqli-error"} <= names


async def test_the_active_budget_is_a_hard_stop(tmp_path: Path) -> None:
    web, _, audit = stage(tmp_path, budget=3)
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()
    probe_requests = [
        e for e in events(tmp_path / "audit.jsonl", "http_request") if e["check"] != "web-crawl"
    ]
    assert len(probe_requests) == 3
    probes = outcome.summary["probes"]
    assert isinstance(probes, dict) and probes["stopped"] == "budget"
    assert any("active request budget of 3 spent" in n for n in outcome.notes)


async def test_passive_level_sends_no_probes(tmp_path: Path) -> None:
    web, backend, audit = stage(tmp_path)
    web.plan = WebPlan(
        level="passive", intrusive=False, browser=False, auto_targets=False, targets=(TARGET,)
    )
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()
    assert "probes" not in outcome.summary
    assert {e["check"] for e in events(tmp_path / "audit.jsonl", "http_request")} == {"web-crawl"}
    assert all(
        dict(r.url.params).get("q") in (None, "shoes", "hats") for r in backend.http_requests
    )


async def test_without_a_browser_the_dom_check_is_not_run(tmp_path: Path) -> None:
    web, _, audit = stage(tmp_path)
    web.plan = WebPlan(
        level="active", intrusive=False, browser=True, auto_targets=False, targets=(TARGET,)
    )
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()
    checks = outcome.summary["checks"]
    assert isinstance(checks, dict)
    assert checks["web-xss-dom"].startswith("not_run: needs browser"), checks
    assert "dom" not in outcome.summary
