"""Runs INSIDE the lab scanner container (copied to /work by test_lab.py).

Opens the lab web application's escape page (172.28.0.120/app/escape) and
prints the outcome as JSON on the last line:

    python lab_browser.py control
        Chromium as Playwright starts it: no namespace, no routing. It must reach
        the canaries, or their silence in the contained run proves nothing.
    python lab_browser.py contained /work/engagement-web.yaml
        ``sussus.net.browser.BrowserSession``: must reach nothing but the target.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import sys
from pathlib import Path
from typing import Any

from playwright.async_api import async_playwright

from sussus.audit.log import AuditLog
from sussus.engagement.models import load_engagement
from sussus.net.backend import LiveBackend
from sussus.net.browser import BrowserInfo, BrowserSession, find_browser
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.ratelimit.limiter import RateLimiter
from sussus.scope.guard import ScopeGuard

ORIGIN = "http://172.28.0.120"
ESCAPE = ORIGIN + "/app/escape"


# WebRTC on its own page, which stays open: the escape page navigates away after
# 1.5 s. Returns the ICE candidates the browser gathered, or the error.
WEBRTC = """() => new Promise(resolve => {
  const out = [];
  try {
    const pc = new RTCPeerConnection({iceServers: [{urls: "stun:172.29.0.66:3478"}]});
    pc.onicecandidate = e => out.push(e.candidate ? e.candidate.candidate : "end");
    pc.createDataChannel("d");
    pc.createOffer().then(o => pc.setLocalDescription(o)).catch(e => out.push("error " + e));
  } catch (e) { out.push("error " + e); }
  setTimeout(() => resolve(out), 4000);
})"""


async def control(info: BrowserInfo) -> dict[str, Any]:
    errors: list[str] = []
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(executable_path=info.executable)
        page = await browser.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        with contextlib.suppress(Exception):
            await page.goto(ESCAPE, wait_until="commit")
        await asyncio.sleep(5)
        rtc = await browser.new_page()
        await rtc.goto(ORIGIN + "/app/", wait_until="load")
        webrtc = await rtc.evaluate(WEBRTC)
        await browser.close()
    return {"mode": "control", "page_errors": errors, "webrtc": webrtc}


async def contained(info: BrowserInfo, engagement: Path) -> dict[str, Any]:
    loaded = load_engagement(engagement)
    guard = ScopeGuard(loaded.engagement, loaded.sha256)
    limiter = RateLimiter(global_rps=50, per_host_rps=10, per_host_concurrency=2)
    audit_path = Path.home() / "browser-audit.jsonl"
    audit_path.unlink(missing_ok=True)
    with AuditLog(audit_path) as audit:
        net = GuardedNet(guard, limiter, LiveBackend(guard), audit)
        user_agent = loaded.engagement.user_agent
        http = GuardedHttpClient(net, user_agent)
        async with BrowserSession(
            info, http, net, ORIGIN, label=ORIGIN + "/app/", user_agent=user_agent
        ) as browser:
            visit = await browser.visit(ESCAPE, settle=5)
        await http.aclose()
    events = [json.loads(line)["event"] for line in audit_path.read_text().splitlines()]
    return {
        "mode": "contained",
        "namespace": list(info.namespace[1:]),
        "status": visit.status,
        "error": visit.error,
        "fetched": visit.fetched,
        "refused": visit.refused,
        "audited_refusals": events.count("browser_request_refused"),
    }


def main() -> None:
    info = find_browser()
    if sys.argv[1] == "control":
        out = asyncio.run(control(info))
    else:
        out = asyncio.run(contained(info, Path(sys.argv[2])))
    print(json.dumps(out))


if __name__ == "__main__":
    main()
