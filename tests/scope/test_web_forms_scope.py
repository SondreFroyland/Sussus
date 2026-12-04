"""Level "full" end to end: ``WebStage`` with ``GuardedFormSubmitter`` to ``FakeBackend``.

A simulated application with state: a comment form whose text is stored and
shown on another page, a feedback form that echoes its field, and forms that
must never be sent (a login with a password, a delete action, a form outside
``forms.allow``, a file upload). Shows what level 3 sends: POST only to
allowed form paths, exactly as many submissions as the report lists as data
left behind, and the findings it makes from them.
"""

from __future__ import annotations

import html
import json
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import httpx
import pytest

from sussus.audit.log import AuditLog
from sussus.engagement.web import FormsConfig, WebLimits, WebPlan, WebTarget
from sussus.net.forms import GuardedFormSubmitter
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.scope.guard import OutOfScopeError
from sussus.web.stage import WebStage
from tests.helpers import WINDOW_END, FakeBackend, fast_limiter, make_guard

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
ALLOW = ("/app/comment", "/app/feedback", "/app/login", "/app/delete", "/app/upload")
TARGET = WebTarget(url="http://10.20.0.5/app/", environment="test", forms=FormsConfig(allow=ALLOW))
PAGE = {"content-type": "text/html; charset=utf-8"}

INDEX = """<a href="/app/comments">comments</a>
<form method="post" action="/app/comment">
  <input type="hidden" name="csrf" value="tok"><input name="author">
  <textarea name="text"></textarea><button>Post</button></form>
<form method="post" action="/app/feedback"><input name="msg" value="hi"></form>
<form method="post" action="/app/login"><input name="user"><input type="password" name="pw">
</form>
<form method="post" action="/app/delete"><input name="id" value="7"></form>
<form method="post" action="/app/other"><input name="q"></form>
<form method="post" action="/app/upload" enctype="multipart/form-data"><input name="t">
<input type="file" name="f"></form>"""


@dataclass
class App:
    comments: list[str] = field(default_factory=list)
    posts: list[tuple[str, dict[str, str]]] = field(default_factory=list)

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST":
            body = dict(parse_qsl(request.content.decode(), keep_blank_values=True))
            self.posts.append((path, body))
            if path == "/app/comment":
                self.comments.append(body.get("text", ""))  # stored, shown raw
                return httpx.Response(200, headers=PAGE, text="<p>Thanks</p>")
            if path == "/app/feedback":
                return httpx.Response(200, headers=PAGE, text=f"<p>You said {body['msg']}</p>")
            return httpx.Response(200, headers=PAGE, text="<p>done</p>")
        if path == "/app/":
            return httpx.Response(200, headers=PAGE, text=INDEX)
        if path == "/app/comments":
            shown = "".join(f"<li>{c}</li>" for c in self.comments)
            return httpx.Response(200, headers=PAGE, text=f"<ul>{shown}</ul>")
        return httpx.Response(404, text="no")


def stage(
    tmp_path: Path, *, level: str = "full", budget: int = 200
) -> tuple[WebStage, App, FakeBackend, AuditLog]:
    app = App()
    backend = FakeBackend(handler=app.handle)
    audit = AuditLog(tmp_path / "audit.jsonl")
    section = {
        "level": "full",
        "targets": [{"url": TARGET.url, "environment": "test", "forms": {"allow": list(ALLOW)}}],
    }
    net = GuardedNet(make_guard(["10.20.0.0/24"], web=section), fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    plan = WebPlan(
        level=level,  # type: ignore[arg-type]
        intrusive=False,
        browser=False,
        auto_targets=False,
        targets=(TARGET,),
    )
    web = WebStage(
        plan,
        WebLimits(form_submissions_per_target=budget),
        http,
        net,
        submitter=GuardedFormSubmitter(http, net) if level == "full" else None,
    )
    return web, app, backend, audit


def events(path: Path, event: str) -> list[dict[str, Any]]:
    records = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    return [r["data"] for r in records if r["event"] == event]


async def test_level_full_submits_only_allowed_forms_and_finds_what_they_do(
    tmp_path: Path,
) -> None:
    web, app, backend, audit = stage(tmp_path)
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()

    posted = {path for path, _ in app.posts}
    assert posted == {"/app/comment", "/app/feedback"}
    assert {r.method for r in backend.http_requests} == {"GET", "POST"}
    for path, body in app.posts:
        assert "pw" not in body and "f" not in body
        if path == "/app/comment":
            assert body["csrf"] == "tok"  # page defaults kept

    found = {(f.plugin_id, f.parameter, f.confidence.value) for f in outcome.findings}
    assert ("web-xss-reflected-post", "msg", "confirmed") in found
    assert ("web-xss-stored", "text", "confirmed") in found
    stored = next(f for f in outcome.findings if f.plugin_id == "web-xss-stored")
    assert stored.location == "http://10.20.0.5/app/"  # the page the form is on
    assert stored.evidence.request.startswith("POST http://10.20.0.5/app/comment")

    forms = outcome.summary["forms"]
    assert isinstance(forms, dict)
    assert forms["refused"] == {
        "deny_list": 1,
        "not_in_forms_allow": 1,
        "not_urlencoded": 1,
        "password_field": 1,
    }
    # Every POST that reached the application is in the data-left-behind list,
    # and is audited.
    assert len(forms["submissions"]) == len(app.posts) == forms["submitted"]
    assert len(events(tmp_path / "audit.jsonl", "web_submit")) == len(app.posts)
    stored_markers = {m for s in forms["submissions"] for m in s["markers"]}
    for comment in app.comments:
        for word in comment.replace("<", " ").replace(">", " ").split():
            if word.startswith("sus") and len(word) >= 13:
                assert word[:13] in stored_markers, word
    checks = outcome.summary["checks"]
    assert isinstance(checks, dict)
    assert checks["web-xss-stored"] == "ran"
    assert checks["web-csrf-verified"].startswith("not_run: needs a session")


async def test_the_form_budget_holds(tmp_path: Path) -> None:
    web, app, _, audit = stage(tmp_path, budget=3)
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()
    assert len(app.posts) == 3
    forms = outcome.summary["forms"]
    assert isinstance(forms, dict)
    assert forms["stopped"] == "budget" and len(forms["submissions"]) == 3
    assert any("form probes stopped (budget)" in n for n in outcome.notes)


async def test_below_level_full_nothing_is_posted(tmp_path: Path) -> None:
    web, app, backend, audit = stage(tmp_path, level="active")
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()
    assert app.posts == []
    assert {r.method for r in backend.http_requests} == {"GET"}
    assert "forms" not in outcome.summary


async def test_escaped_output_gives_no_xss_finding(tmp_path: Path) -> None:
    web, app, _, audit = stage(tmp_path)
    original = app.handle

    def escaping(request: httpx.Request) -> httpx.Response:
        response = original(request)
        if request.url.path == "/app/comments":
            shown = "".join(f"<li>{html.escape(c)}</li>" for c in app.comments)
            return httpx.Response(200, headers=PAGE, text=f"<ul>{shown}</ul>")
        if request.method == "POST" and request.url.path == "/app/feedback":
            msg = dict(parse_qsl(request.content.decode()))["msg"]
            return httpx.Response(200, headers=PAGE, text=f"<p>{html.escape(msg)}</p>")
        return response

    web._http._net._backend.handler = escaping  # type: ignore[attr-defined]
    (target,) = web.targets([])
    outcome = await web.run(target)
    audit.close()
    ids = {f.plugin_id for f in outcome.findings}
    assert "web-xss-reflected-post" not in ids and "web-xss-stored" not in ids
    # Stored without markup power is still seen (the indicator).
    assert "web-xss-stored-indicator" in ids


async def test_submissions_sent_before_an_error_are_kept(tmp_path: Path) -> None:
    """Milestone 8 review: the time window closing (or any error) after form
    POSTs made ``run`` raise, and the list of data left behind was lost."""
    web, app, backend, audit = stage(tmp_path)
    guard = web._net.guard
    handle = app.handle

    def closing(request: httpx.Request) -> httpx.Response:
        response = handle(request)
        if len(app.posts) >= 2:
            guard._clock = lambda: WINDOW_END + timedelta(seconds=1)
        return response

    backend.handler = closing
    (target,) = web.targets([])
    with pytest.raises(OutOfScopeError):
        await web.run(target)
    audit.close()
    partial = web.interrupted(target)
    assert partial is not None and partial.summary["interrupted"] is True
    forms = partial.summary["forms"]
    assert isinstance(forms, dict)
    assert forms["stopped"] == "interrupted"
    assert len(forms["submissions"]) == forms["submitted"] == len(app.posts) == 2
    assert partial.pages  # the crawl is kept too
    assert web.interrupted(target) is None  # handed over once
