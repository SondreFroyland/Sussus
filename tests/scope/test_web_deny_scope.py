"""GET links that create something or log in, through the whole web stage.

A simulated host holds what was seen on real ones (ARCHITECTURE.md, "GET links
that create something or log in"): HedgeDoc below ``/app/pad/``, a TeamCity
guest login, Jellyfin's set-up, an ActiveMQ queue, FreshRSS's last set-up step
and n8n's login. It writes down every request that would have had an effect.
Links, a redirect, robots.txt, GET and POST forms and a page's own script all
lead there; at level "full" none of them may arrive. The last test needs a
contained browser, as ``test_browser_containment.py``.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

from sussus.audit.log import AuditLog
from sussus.engagement.web import FormsConfig, WebLimits, WebPlan, WebTarget
from sussus.net.browser import BrowserInfo, BrowserUnavailableError, find_browser
from sussus.net.forms import GuardedFormSubmitter
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.web.stage import WebOutcome, WebStage
from tests.helpers import FakeBackend, fast_limiter, make_guard

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
SITE = "http://www.lab.test"
PAGE = {"content-type": "text/html; charset=utf-8"}

EFFECTS = (
    "/app/new",
    "/app/pad/new",
    "/app/guestLogin.html",
    "/app/guestAuth/x",
    "/app/Startup/User",
    "/app/api/message/orders",
    "/app/rest/login",
)
SCRIPT = "".join(f"fetch({path!r}).catch(() => {{}});" for path in (*EFFECTS, "/app/i/?step=5"))
PAGES = {
    "/app/": "".join(f'<a href="{path}">x</a>' for path in EFFECTS if "message" not in path)
    + '<a href="/app/i/?step=5">x</a><a href="/app/go">x</a><a href="/app/pad/">x</a>'
    '<a href="/app/posts/new">x</a><a href="/app/script">x</a>'
    '<form action="/app/api/message/orders"><input name="type" value="queue"></form>',
    "/app/pad/": "<title>HedgeDoc - Ideas grow better together</title>"
    '<a href="/app/pad/new">x</a><a href="/app/pad/features">x</a>'
    '<form method="post" action="/app/pad/new"><input name="text"></form>'
    '<form method="post" action="/app/pad/search"><input name="q"></form>',
    "/app/pad/features": "<title>Features - HedgeDoc</title><p>help</p>",
    "/app/posts/new": "<p>an empty form</p>",
    "/app/script": f"<p id='o'></p><script>{SCRIPT}fetch('/app/ok');</script>",
    "/app/ok": "ok",
}


@dataclass
class Host:
    effects: list[str] = field(default_factory=list)

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path in EFFECTS or "step=5" in str(request.url):
            self.effects.append(f"{request.method} {request.url.raw_path.decode()}")
        if path == "/app/go":
            return httpx.Response(302, headers={"location": "/app/new"})
        body = PAGES.get(path)
        if body is None:
            return httpx.Response(404, headers=PAGE, text="no")
        return httpx.Response(200, headers=PAGE, text=body)


async def run_stage(
    tmp_path: Path, browser: BrowserInfo | None
) -> tuple[Host, FakeBackend, WebOutcome]:
    host = Host()
    backend = FakeBackend(dns={"www.lab.test": ["10.20.0.5"]}, handler=host.handle)
    listed = WebTarget(url=SITE + "/app/", environment="test", forms=FormsConfig(allow=("/app/",)))
    section = {
        "level": "full",
        "targets": [{"url": listed.url, "environment": "test", "forms": {"allow": ["/app/"]}}],
    }
    audit = AuditLog(tmp_path / "audit.jsonl")
    guard = make_guard(["10.20.0.0/24", "www.lab.test"], web=section)
    net = GuardedNet(guard, fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    plan = WebPlan(
        level="full",
        intrusive=False,
        browser=browser is not None,
        auto_targets=False,
        targets=(listed,),
    )
    web = WebStage(
        plan,
        WebLimits(),
        http,
        net,
        browser=browser,
        user_agent=UA,
        submitter=GuardedFormSubmitter(http, net),
    )
    (target,) = web.targets([])
    outcome = await web.run(target)
    await http.aclose()
    audit.close()
    return host, backend, outcome


def audited(tmp_path: Path, event: str) -> list[dict[str, Any]]:
    lines = (tmp_path / "audit.jsonl").read_text("utf-8").splitlines()
    return [r["data"] for r in map(json.loads, lines) if r["event"] == event]


async def test_nothing_is_created_and_nobody_is_logged_in(tmp_path: Path) -> None:
    host, backend, outcome = await run_stage(tmp_path, None)
    assert host.effects == []

    sent = {(r.method, r.url.path) for r in backend.http_requests}
    assert {("GET", p) for p in PAGES if p != "/app/ok"} <= sent  # /app/posts/new too
    assert {path for method, path in sent if method == "POST"} == {"/app/pad/search"}

    # Every refused link is in the audit log and in the report's list, once.
    refused = {
        *(SITE + path for path in EFFECTS),
        f"{SITE}/app/i/?step=<1>",
    }
    skips = audited(tmp_path, "web_link_skipped")
    assert Counter((s["url"], s["reason"]) for s in skips) == {(u, "deny_list"): 1 for u in refused}
    assert outcome.summary["skip_counts"] == {"deny_list": len(refused)}
    listed = outcome.summary["skipped"]
    assert isinstance(listed, list) and {s["url"] for s in listed} == refused
    forms = outcome.summary["forms"]
    assert isinstance(forms, dict) and forms["refused"] == {"deny_list": 1}


async def test_a_page_script_cannot_do_it_either(tmp_path: Path) -> None:
    try:
        info = find_browser()
    except BrowserUnavailableError as exc:
        if os.environ.get("SUSSUS_REQUIRE_BROWSER") == "1":
            pytest.fail(f"contained browser required but unavailable: {exc}")
        pytest.skip(f"no contained browser here: {exc}")
    host, backend, outcome = await run_stage(tmp_path, info)
    assert outcome.summary["checks"]["web-xss-dom"] == "ran"  # type: ignore[index]
    assert "/app/ok" in {r.url.path for r in backend.http_requests}  # the script ran
    assert host.effects == []
    refusals = audited(tmp_path, "browser_request_refused")
    assert {r["url"].split("?")[0] for r in refusals if r["reason"] == "deny_list"} == {
        *(SITE + path for path in EFFECTS),
        f"{SITE}/app/i/",
    }
