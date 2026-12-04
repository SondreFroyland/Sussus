"""The operator's session cookie (``session: cookie``) through ``WebStage`` to ``FakeBackend``.

What it shows: the cookie goes with every GET and POST to the target's origin
and nowhere else, its value is never in the audit log or the outcome, the
verified CSRF check runs only with a session, and a crawl that sees the
session end (a redirect to a login page) stops with a note and probes nothing.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl

import httpx

from sussus.audit.log import AuditLog
from sussus.engagement.web import FormsConfig, WebLimits, WebPlan, WebTarget
from sussus.net.forms import GuardedFormSubmitter
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.web.stage import WebStage
from tests.helpers import FakeBackend, fast_limiter, make_guard

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
SECRET = "s3cr3t-session-value"
COOKIE = f"sid={SECRET}; theme=dark"
PAGE = {"content-type": "text/html; charset=utf-8"}

INDEX = """<a href="/app/profile">profile</a> <a href="http://10.20.0.6/elsewhere">x</a>
<form method="post" action="/app/settings">
  <input type="hidden" name="csrf_token" value="t0k"><input name="nickname" value="me">
</form>"""


@dataclass
class App:
    checks_token: bool = False
    expire_after: int | None = None  # GETs answered before the session "ends"
    gets: int = 0
    posts: list[dict[str, str]] = field(default_factory=list)

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.host != "10.20.0.5":
            return httpx.Response(200, text="other host")
        if "sid=" + SECRET not in request.headers.get("cookie", ""):
            return httpx.Response(302, headers={"location": "/app/login?next=/app/"})
        path = request.url.path
        if request.method == "POST":
            body = dict(parse_qsl(request.content.decode(), keep_blank_values=True))
            self.posts.append(body)
            if self.checks_token and body.get("csrf_token") != "t0k":
                return httpx.Response(403, headers=PAGE, text="<p>bad token</p>")
            return httpx.Response(200, headers=PAGE, text="<p>Saved</p>")
        self.gets += 1
        if self.expire_after is not None and self.gets > self.expire_after:
            return httpx.Response(302, headers={"location": "/app/sign-in"})
        if path == "/app/":
            return httpx.Response(200, headers=PAGE, text=INDEX)
        if path == "/app/profile":
            return httpx.Response(200, headers=PAGE, text="<p>Your profile</p>")
        return httpx.Response(404, text="no")


def stage(
    tmp_path: Path, app: App, *, session: str | None, level: str = "full"
) -> tuple[WebStage, FakeBackend, AuditLog]:
    backend = FakeBackend(handler=app.handle)
    audit = AuditLog(tmp_path / "audit.jsonl")
    target = WebTarget(
        url="http://10.20.0.5/app/",
        environment="test",
        session="cookie",
        forms=FormsConfig(allow=("/app/settings",)),
    )
    section = {
        "level": "full",
        "targets": [
            {
                "url": target.url,
                "environment": "test",
                "session": "cookie",
                "forms": {"allow": ["/app/settings"]},
            }
        ],
    }
    net = GuardedNet(make_guard(["10.20.0.0/24"], web=section), fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    plan = WebPlan(
        level=level,  # type: ignore[arg-type]
        intrusive=False,
        browser=False,
        auto_targets=False,
        targets=(target,),
    )
    web = WebStage(
        plan,
        WebLimits(),
        http,
        net,
        submitter=GuardedFormSubmitter(http, net) if level == "full" else None,
        session=session,
    )
    return web, backend, audit


async def test_the_session_goes_to_the_target_only_and_is_never_recorded(
    tmp_path: Path,
) -> None:
    app = App()
    web, backend, audit = stage(tmp_path, app, session=COOKIE)
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()

    assert {r.url.host for r in backend.http_requests} == {"10.20.0.5"}
    assert backend.http_requests and all(
        r.headers.get("cookie") == COOKIE for r in backend.http_requests
    )
    assert {r.method for r in backend.http_requests} == {"GET", "POST"}
    pages = {p["url"] for p in outcome.pages}
    assert "http://10.20.0.5/app/profile" in pages  # reached through the session
    # The value never leaves memory: not in the audit log, the outcome or notes.
    assert SECRET not in (tmp_path / "audit.jsonl").read_text("utf-8")
    assert SECRET not in json.dumps(
        [outcome.summary, outcome.pages, outcome.notes, repr(outcome.findings)],
        default=str,
    )


async def test_csrf_is_verified_with_a_session(tmp_path: Path) -> None:
    app = App(checks_token=False)
    web, _, audit = stage(tmp_path, app, session=COOKIE)
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()

    checks = outcome.summary["checks"]
    assert isinstance(checks, dict) and checks["web-csrf-verified"] == "ran"
    (csrf,) = [f for f in outcome.findings if f.plugin_id == "web-csrf-verified"]
    assert csrf.confidence.value == "confirmed"
    assert "csrf_token" in csrf.evidence.summary
    forged = [p for p in app.posts if "csrf_token" not in p]
    assert forged, "the forged submission left the token out"
    forms = outcome.summary["forms"]
    assert isinstance(forms, dict)
    assert forms["session"] is True and forms["csrf_tested"] == 1
    assert len(forms["submissions"]) == len(app.posts)


async def test_a_form_that_checks_its_token_gives_no_csrf_finding(tmp_path: Path) -> None:
    app = App(checks_token=True)
    web, _, audit = stage(tmp_path, app, session=COOKIE)
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()
    assert "web-csrf-verified" not in {f.plugin_id for f in outcome.findings}
    forms = outcome.summary["forms"]
    assert isinstance(forms, dict) and forms["csrf_tested"] == 1


async def test_the_crawl_stops_when_the_session_ends(tmp_path: Path) -> None:
    app = App(expire_after=1)
    web, backend, audit = stage(tmp_path, app, session=COOKIE)
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()

    assert outcome.summary["stopped"] == "session_ended"
    assert any("the session ended during the crawl" in n for n in outcome.notes)
    assert app.posts == []  # nothing probed or submitted on a dead session
    assert "forms" not in outcome.summary and "probes" not in outcome.summary
    login = [r for r in backend.http_requests if "login" in r.url.path or "sign" in r.url.path]
    assert login == []  # the login page itself is never requested


async def test_without_a_session_nothing_carries_a_cookie_and_csrf_is_not_run(
    tmp_path: Path,
) -> None:
    app = App()
    web, backend, audit = stage(tmp_path, app, session=None)
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()
    assert all("cookie" not in r.headers for r in backend.http_requests)
    checks = outcome.summary["checks"]
    assert isinstance(checks, dict)
    assert checks["web-csrf-verified"].startswith("not_run: needs a session")
