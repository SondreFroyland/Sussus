"""The form POST (``sussus.net.forms``) end to end to ``FakeBackend``.

``GuardedFormSubmitter`` is the only sender of POST. These tests show that it
sends exactly the form it is given, only with a submission permit that the
scope guard issues for web level ``full`` and a path under ``forms.allow``,
and that the HTTP transport refuses any other non-read request.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import httpx
import pytest

from sussus.audit.log import AuditLog
from sussus.net.forms import FormField, FormRefusedError, FormSpec, GuardedFormSubmitter
from sussus.net.guarded import GuardedNet
from sussus.net.http import ForbiddenMethodError, GuardedHttpClient
from sussus.scope.guard import OutOfScopeError, PermitError
from tests.helpers import WINDOW_END, FakeBackend, fast_limiter, make_guard

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
MARKER = "susabcdefghij"


def web(level: str = "full", allow: tuple[str, ...] = ("/app/comment",)) -> dict[str, Any]:
    target: dict[str, Any] = {"url": "http://10.20.0.5/app/", "environment": "test"}
    if allow:
        target["forms"] = {"allow": list(allow)}
    section: dict[str, Any] = {"level": level, "targets": [target]}
    return section


def comment_form(**changes: Any) -> FormSpec:
    fields = (
        FormField("csrf", "hidden", "tok123"),
        FormField("name", "text", ""),
        FormField("body", "textarea", "hello"),
        FormField("notify", "checkbox", "yes", checked=False),
        FormField("lang", "select", "en"),
        FormField("go", "submit", "Send"),
    )
    spec = FormSpec("http://10.20.0.5/app/comment?x=1", fields)
    return dataclasses.replace(spec, **changes)


def make(
    tmp_path: Path, section: dict[str, Any] | None = None
) -> tuple[GuardedFormSubmitter, GuardedHttpClient, FakeBackend, AuditLog]:
    backend = FakeBackend(handler=lambda request: httpx.Response(200, text="<p>thanks</p>"))
    audit = AuditLog(tmp_path / "audit.jsonl")
    guard = make_guard(["10.20.0.0/24"], web=web() if section is None else section)
    net = GuardedNet(guard, fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    return GuardedFormSubmitter(http, net), http, backend, audit


def records(tmp_path: Path, event: str) -> list[dict[str, Any]]:
    lines = (tmp_path / "audit.jsonl").read_text("utf-8").splitlines()
    return [r["data"] for r in map(json.loads, lines) if r["event"] == event]


async def test_sends_exactly_the_form_with_one_field_changed(tmp_path: Path) -> None:
    submitter, _, backend, audit = make(tmp_path)
    spec = comment_form()
    permit = submitter.permit(spec)
    result = await submitter.submit(permit, spec, "name", MARKER + "'\"<>", check="web-test")
    audit.close()
    assert result.status == 200
    (request,) = backend.http_requests
    assert request.method == "POST"
    assert str(request.url) == "http://10.20.0.5/app/comment?x=1"
    assert request.headers["host"] == "10.20.0.5"
    assert request.headers["content-type"] == "application/x-www-form-urlencoded"
    assert request.headers["user-agent"] == UA
    # Page defaults kept, the unchecked box and the button left out.
    assert parse_qsl(request.content.decode(), keep_blank_values=True) == [
        ("csrf", "tok123"),
        ("name", MARKER + "'\"<>"),
        ("body", "hello"),
        ("lang", "en"),
    ]
    (submit,) = records(tmp_path, "web_submit")
    assert submit["path"] == "/app/comment" and submit["field"] == "name"
    assert submit["markers"] == [MARKER]
    assert "<>" not in json.dumps(submit) and "tok123" not in json.dumps(submit)
    (sent,) = records(tmp_path, "http_request")
    assert sent["method"] == "POST" and sent["status"] == 200


async def test_omitting_a_field_and_cross_origin_headers(tmp_path: Path) -> None:
    submitter, _, backend, audit = make(tmp_path)
    spec = comment_form()
    permit = submitter.permit(spec)
    headers = {"Origin": "https://example.invalid", "Referer": "https://example.invalid/"}
    await submitter.submit(permit, spec, "body", MARKER, omit=("csrf",), headers=headers)
    audit.close()
    (request,) = backend.http_requests
    sent = parse_qsl(request.content.decode(), keep_blank_values=True)
    assert [k for k, _ in sent] == ["name", "body", "lang"]
    assert request.headers["origin"] == "https://example.invalid"
    with pytest.raises(FormRefusedError):
        await submitter.submit(permit, spec, "body", MARKER, omit=("nope",))
    with pytest.raises(FormRefusedError):
        await submitter.submit(permit, spec, "nope", MARKER)
    assert len(backend.http_requests) == 1


@pytest.mark.parametrize(
    ("section", "reason"),
    [
        (web(level="active", allow=()), "not 'full'"),
        (web(allow=("/app/other",)), "forms.allow"),
        (web(allow=("/admin/",)), "forms.allow"),
    ],
)
async def test_no_permit_without_level_full_and_a_listed_path(
    tmp_path: Path, section: dict[str, Any], reason: str
) -> None:
    submitter, _, backend, audit = make(tmp_path, section)
    with pytest.raises(PermitError, match=reason):
        submitter.permit(comment_form())
    audit.close()
    assert backend.http_requests == []


async def test_star_allows_every_form_under_the_target_only(tmp_path: Path) -> None:
    submitter, _, _, audit = make(tmp_path, web(allow=("*",)))
    submitter.permit(comment_form())
    with pytest.raises(PermitError, match=r"forms\.allow"):
        submitter.permit(comment_form(action="http://10.20.0.5/elsewhere"))
    with pytest.raises(PermitError, match=r"forms\.allow"):
        submitter.permit(comment_form(action="http://10.20.0.5:8080/app/comment"))
    audit.close()


@pytest.mark.parametrize(
    "field",
    [
        FormField("pw", "password", ""),
        FormField("upload", "file", ""),
        FormField("_method", "hidden", "DELETE"),
    ],
)
async def test_password_file_and_method_override_forms_are_never_sent(
    tmp_path: Path, field: FormField
) -> None:
    submitter, _, backend, audit = make(tmp_path)
    spec = comment_form(fields=(*comment_form().fields, field))
    with pytest.raises(FormRefusedError):
        submitter.permit(spec)
    # Even with a permit taken for the same path and names by another route.
    permit = submitter.permit(comment_form())
    with pytest.raises((FormRefusedError, PermitError)):
        await submitter.submit(permit, spec, "name", MARKER)
    audit.close()
    assert backend.http_requests == []


async def test_a_permit_fits_one_form_and_cannot_be_forged(tmp_path: Path) -> None:
    submitter, _, backend, audit = make(tmp_path, web(allow=("/app/",)))
    spec = comment_form()
    permit = submitter.permit(spec)
    other = comment_form(action="http://10.20.0.5/app/profile")
    with pytest.raises(PermitError, match="another form"):
        await submitter.submit(permit, other, "name", MARKER)
    forged = dataclasses.replace(permit, path="/app/profile", fingerprint=other.fingerprint)
    with pytest.raises(PermitError, match="not issued"):
        await submitter.submit(forged, other, "name", MARKER)
    audit.close()
    assert backend.http_requests == []


async def test_the_transport_refuses_a_post_whose_path_the_permit_does_not_name(
    tmp_path: Path,
) -> None:
    _, http, backend, audit = make(tmp_path, web(allow=("/app/",)))
    permit = http._net.guard.authorize_submission("http://10.20.0.5", "/app/comment", "f" * 16)
    with pytest.raises(PermitError, match="path does not match"):
        await http._submit_form("http://10.20.0.5/app/profile", b"a=1", permit)
    audit.close()
    assert backend.http_requests == []


async def test_the_transport_refuses_a_post_to_another_origin_than_the_permits(
    tmp_path: Path,
) -> None:
    """Milestone 8 review: the transport bound the path only; now the scheme
    and Host header too (the URL itself holds the address)."""
    _, http, backend, audit = make(tmp_path)
    permit = http._net.guard.authorize_submission("http://10.20.0.5", "/app/comment", "f" * 16)
    with pytest.raises(PermitError, match="origin does not match"):
        await http._submit_form("https://10.20.0.5/app/comment", b"a=1", permit)
    with pytest.raises(PermitError, match="origin does not match"):
        await http._submit_form("http://10.20.0.5:8080/app/comment", b"a=1", permit)
    audit.close()
    assert backend.http_requests == []


async def test_reads_still_refuse_post(tmp_path: Path) -> None:
    _, http, backend, audit = make(tmp_path)
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        with pytest.raises(ForbiddenMethodError):
            await http.request(method, "http://10.20.0.5/app/comment")
    audit.close()
    assert backend.http_requests == []


async def test_a_listed_name_that_resolves_out_of_scope_is_not_sent(tmp_path: Path) -> None:
    # The submission permit names an origin; the address permit still decides.
    backend = FakeBackend(dns={"www.lab.test": ["8.8.8.8"]})
    audit = AuditLog(tmp_path / "audit.jsonl")
    section = {
        "level": "full",
        "targets": [
            {"url": "http://www.lab.test/app/", "environment": "test",
             "forms": {"allow": ["/app/"]}},
        ],
    }  # fmt: skip
    guard = make_guard(["10.20.0.0/24", "www.lab.test"], web=section)
    net = GuardedNet(guard, fast_limiter(), backend, audit)
    submitter = GuardedFormSubmitter(GuardedHttpClient(net, UA), net)
    spec = comment_form(action="http://www.lab.test/app/comment")
    permit = submitter.permit(spec)
    with pytest.raises(OutOfScopeError, match="resolves to an address"):
        await submitter.submit(permit, spec, "name", MARKER)
    audit.close()
    assert backend.http_requests == []


def test_no_permit_outside_the_time_window() -> None:
    late = make_guard(["10.20.0.0/24"], web=web(), now=WINDOW_END)
    spec = comment_form()
    with pytest.raises(PermitError, match="time window ended"):
        late.authorize_submission(spec.origin, spec.path, spec.fingerprint)


@pytest.mark.parametrize(
    "path",
    [
        "/app/commentadmin",  # a prefix without a segment boundary
        "/app/comment/..;/admin/delete",  # Tomcat: ``..;`` is ``..``
        "/app/comment;x=1",
        "/app/comment/%2e%2e/admin",
        "/app/comment/..%2Fadmin",
        "/app/comment//x",
        "/app/comment/./x",
        "/app/comment\\..\\admin",
    ],
)
async def test_an_allowed_prefix_cannot_be_escaped(tmp_path: Path, path: str) -> None:
    """Milestone 8 review: ``forms.allow`` matched ``startswith`` on the raw
    path, so ``..;`` and a longer name slipped past the rule."""
    submitter, _, backend, audit = make(tmp_path)
    with pytest.raises(PermitError, match=r"forms\.allow|dot segments"):
        submitter.permit(comment_form(action=f"http://10.20.0.5{path}"))
    audit.close()
    assert backend.http_requests == []


async def test_below_an_allowed_path_is_allowed(tmp_path: Path) -> None:
    submitter, _, _, audit = make(tmp_path)
    submitter.permit(comment_form(action="http://10.20.0.5/app/comment/new"))
    audit.close()


async def test_a_percent_encoded_action_is_sent(tmp_path: Path) -> None:
    """Milestone 8 review: the transport compared httpx's decoded path with the
    permit's raw one, so an action with ``%C3%B8`` crashed the web target
    after the web_submit record had been written."""
    submitter, _, backend, audit = make(tmp_path, web(allow=("/app/kommentar",)))
    spec = comment_form(action="http://10.20.0.5/app/kommentar/s%C3%B8k")
    result = await submitter.submit(submitter.permit(spec), spec, "name", MARKER)
    audit.close()
    assert result.status == 200
    (request,) = backend.http_requests
    assert request.url.raw_path == b"/app/kommentar/s%C3%B8k"


@pytest.mark.parametrize(
    ("action", "fields"),
    [
        ("http://10.20.0.5/app/comment?_method=DELETE", ()),
        ("http://10.20.0.5/app/comment", (FormField(".method", "hidden", "PUT"),)),
        ("http://10.20.0.5/app/comment", (FormField(" _method", "hidden", "patch"),)),
    ],
)
async def test_the_submitter_refuses_every_spelling_of_a_method_override(
    tmp_path: Path, action: str, fields: tuple[FormField, ...]
) -> None:
    submitter, _, backend, audit = make(tmp_path)
    spec = FormSpec(action, (FormField("name", "text", ""), *fields))
    with pytest.raises(FormRefusedError, match="asks for"):
        submitter.permit(spec)
    audit.close()
    assert backend.http_requests == []
