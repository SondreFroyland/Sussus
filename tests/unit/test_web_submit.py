"""Which forms level "full" submits, and ``FormContext`` (no network: a fake submitter)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import parse_qsl

import pytest

from sussus.engagement.web import FormsConfig, WebTarget
from sussus.findings.models import Confidence
from sussus.net.forms import FormRefusedError, FormSpec, form_pairs
from sussus.net.http import HttpResult
from sussus.report import diff
from sussus.scope.guard import PermitError, SubmissionPermit
from sussus.web.checks import Seen
from sussus.web.context import WebBudgetError, WebOriginError
from sussus.web.crawl import CrawlTarget, _page
from sussus.web.model import Page
from sussus.web.postform import FormRequest
from sussus.web.probes import STORED, Prober
from sussus.web.submit import (
    CSRF,
    FOREIGN_ORIGIN,
    MAX_FORMS,
    STORED_XSS,
    FormChecks,
    FormContext,
    check_csrf,
    confirm_stored,
    form_params,
    post_forms,
)
from sussus.web.urls import WebUrl, normalize

ALLOW = ("/app/",)
EPOCH = datetime(2026, 1, 1, tzinfo=UTC)
TARGET = CrawlTarget.listed(
    WebTarget(url="http://10.0.0.5/app/", environment="test", forms=FormsConfig(allow=ALLOW))
)


def url(path: str) -> WebUrl:
    parsed = normalize(path, "http://10.0.0.5/")
    assert parsed is not None
    return parsed


def page(html: str, path: str = "/app/", depth: int = 0) -> Page:
    headers = (("content-type", "text/html; charset=utf-8"),)
    result = HttpResult(str(url(path)), "10.0.0.5", 200, headers, html.encode(), False)
    return _page(url(path), depth, result)


def form(action: str, fields: str = '<input name="q">', extra: str = "") -> str:
    return f'<form method="post" action="{action}" {extra}>{fields}</form>'


@pytest.mark.parametrize(
    ("html", "reason"),
    [
        (form("/app/login", '<input name="u"><input type="password" name="p">'), "password_field"),
        (form("/app/up", '<input name="t"><input type="file" name="f">'), "file_field"),
        (form("/app/up", extra='enctype="multipart/form-data"'), "not_urlencoded"),
        (form("/app/users/delete"), "deny_list"),
        (form("/app/x", '<input name="q"><input type="hidden" name="_method" value="DELETE">'),
         "method_override"),
        (form("/app/x", '<input name="logout">'), "deny_list"),
        # Milestone 8 review: overrides and actions the old checks missed.
        (form("/app/x?_method=DELETE"), "method_override"),
        (form("/app/x", '<input name="q"><input type="hidden" name=".method" value="PUT">'),
         "method_override"),
        (form("/app/x", '<input name="q"><input type="hidden" name=" _method" value="delete">'),
         "method_override"),
        (form("/app/x", '<input name="q"><input type="hidden" name="X-HTTP-Method-Override" '
                        'value="DELETE">'), "method_override"),
        (form("/app/x", '<input name="q"><input type="hidden" name="action" value="delete">'),
         "deny_list"),
        (form("/app/x", '<input name="q"><input type="hidden" name="op" value="drop_user">'),
         "deny_list"),
        (form("/app/..;/admin/x"), "unusual_path"),
        (form("/app/x", extra="id=f") + '<input type="password" name="pw" form="f">',
         "password_field"),
        ('<form method="post" action="/app/x"><form action="/y"><input type="file" name="f">',
         "file_field"),
        (form("/app/x;jsessionid=1"), "unusual_path"),
        (form("/other/x"), "outside_target"),
        (form("http://10.0.0.6/app/x"), "outside_target"),
    ],
)  # fmt: skip
def test_forms_that_are_never_submitted(html: str, reason: str) -> None:
    forms, refused = post_forms([page(html)], TARGET, ALLOW)
    assert forms == [] and refused == {reason: 1}


def test_forms_allow_is_a_path_prefix_list() -> None:
    html = form("/app/comment") + form("/app/admin/save") + form("/app/commentadmin")
    html += form("/app/comment/new")
    forms, refused = post_forms([page(html)], TARGET, ("/app/comment",))
    assert [f.path for f in forms] == ["/app/comment", "/app/comment/new"]
    assert refused == {"not_in_forms_allow": 2}


def test_get_forms_are_left_to_level_2_and_duplicates_are_sent_once() -> None:
    get_form = '<form method="get" action="/app/search"><input name="q"></form>'
    pages = [page(get_form + form("/app/c"), "/app/"), page(form("/app/c"), "/app/b", 1)]
    forms, refused = post_forms(pages, TARGET, ALLOW)
    assert [f.path for f in forms] == ["/app/c"] and refused == {}
    assert forms[0].page == url("/app/")  # the shallowest page it is on


def test_the_number_of_forms_is_capped() -> None:
    html = "".join(form(f"/app/f{i}") for i in range(MAX_FORMS + 3))
    forms, refused = post_forms([page(html)], TARGET, ALLOW)
    assert len(forms) == MAX_FORMS and refused == {"too_many_forms": 3}


def test_empty_free_text_fields_get_inert_fillers_of_their_kind() -> None:
    fields = (
        '<input name="name"><input type="email" name="mail"><input type="url" name="site">'
        '<input type="tel" name="phone"><input name="kept" value="x">'
        '<input type="hidden" name="csrf_token" value="t"><textarea name="body"></textarea>'
    )
    ((post,),) = [post_forms([page(form("/app/c", fields))], TARGET, ALLOW)[0]]
    values = {f.name: f.value for f in post.spec.fields}
    marker = values["name"]
    assert marker.startswith("sus") and len(marker) == 13
    assert values["mail"] == f"{marker}@example.invalid"
    assert values["site"] == f"https://{marker}.example.invalid/"
    assert values["phone"] == "0" and values["kept"] == "x" and values["body"] == marker
    # Probed: the free-text fields, never the token.
    names = [p.name for p in form_params([post])]
    assert names == ["name", "mail", "site", "phone", "kept", "body"]


@dataclass
class FakeSubmitter:
    refuse: bool = False
    fail: type[Exception] | None = None
    sent: list[tuple[str, str, dict[str, str], dict[str, str]]] = field(default_factory=list)

    def permit(self, spec: FormSpec) -> SubmissionPermit:
        if self.refuse:
            raise PermitError("form submission refused: web.level is not 'full'")
        return SubmissionPermit(spec.origin, spec.path, spec.fingerprint, EPOCH, "", b"")

    async def submit(
        self,
        permit: SubmissionPermit,
        spec: FormSpec,
        field: str,
        value: str,
        *,
        omit: Iterable[str] = (),
        headers: Mapping[str, str] | None = None,
        max_body: int = 0,
        check: str = "",
    ) -> HttpResult:
        body = dict(parse_qsl(form_pairs_text(spec, field, value, tuple(omit))))
        self.sent.append((spec.path, check, dict(headers or {}), body))
        if self.fail is not None:
            raise self.fail("timed out")
        return HttpResult(spec.action, "10.0.0.5", 201, (), b"ok", False)


def form_pairs_text(spec: FormSpec, field: str, value: str, omit: tuple[str, ...]) -> str:
    from urllib.parse import urlencode

    return urlencode(form_pairs(spec, field, value, omit))


def one_form() -> tuple[FormRequest, FormRequest]:
    fields = '<input name="text"><input type="hidden" name="csrf" value="t">'
    ((post,), _) = post_forms([page(form("/app/c", fields))], TARGET, ALLOW)
    normal = FormRequest(post, "text", "sus2222222222")
    forged = FormRequest(post, "text", "v", omit=("csrf",), cross_origin=True)
    return normal, forged


async def test_form_context_sends_and_lists_what_it_left() -> None:
    submitter = FakeSubmitter()
    ctx = FormContext(submitter, TARGET.origin, label=TARGET.label, budget=5, cookie="sid=1")
    normal, forged = one_form()
    assert (await ctx.post(normal, check="c1")).status == 201
    await ctx.post(forged, check="c2")
    (_, _, headers1, body1), (_, _, headers2, body2) = submitter.sent
    assert headers1 == {"Cookie": "sid=1"}
    assert headers2 == {
        "Cookie": "sid=1",
        "Origin": FOREIGN_ORIGIN,
        "Referer": FOREIGN_ORIGIN + "/",
    }
    assert body1 == {"text": "sus2222222222", "csrf": "t"} and body2 == {"text": "v"}
    assert ctx.requests == 2
    assert [s.record() for s in ctx.submissions] == [
        {"path": "/app/c", "field": "text", "markers": ["sus2222222222"], "check": "c1",
         "status": "201"},
        {"path": "/app/c", "field": "text", "markers": [], "check": "c2", "status": "201"},
    ]  # fmt: skip


async def test_form_context_enforces_budget_origin_and_permit() -> None:
    normal, _ = one_form()
    ctx = FormContext(FakeSubmitter(), TARGET.origin, label=TARGET.label, budget=1)
    await ctx.post(normal)
    with pytest.raises(WebBudgetError):
        await ctx.post(normal)

    other = CrawlTarget.listed(WebTarget(url="http://10.0.0.6/app/", environment="test"))
    submitter = FakeSubmitter()
    ctx = FormContext(submitter, other.origin, label=other.label, budget=5)
    with pytest.raises(WebOriginError):
        await ctx.post(normal)
    assert submitter.sent == []

    submitter = FakeSubmitter(refuse=True)
    ctx = FormContext(submitter, TARGET.origin, label=TARGET.label, budget=5)
    with pytest.raises(FormRefusedError, match=r"web\.level"):
        await ctx.post(normal)
    assert submitter.sent == [] and ctx.requests == 0 and ctx.submissions == []


async def test_a_submission_that_failed_after_sending_is_still_listed() -> None:
    normal, _ = one_form()
    submitter = FakeSubmitter(fail=TimeoutError)
    ctx = FormContext(submitter, TARGET.origin, label=TARGET.label, budget=5)
    with pytest.raises(TimeoutError):
        await ctx.post(normal, check="c")
    assert ctx.requests == 1
    assert [s.status for s in ctx.submissions] == ["error: TimeoutError"]


@dataclass
class Guestbook:
    """Stores what the form sends and shows it on /app/list, raw. ``answers`` replaces the
    answer to a request by its number; None leaves it."""

    answers: dict[int, tuple[int, dict[str, str]]] = field(default_factory=dict)
    check_token: bool = False
    entries: list[str] = field(default_factory=list)
    count: int = 0

    def _result(self, address: str, status: int, body: str) -> HttpResult:
        headers = {"content-type": "text/html"}
        if self.count in self.answers:
            status, more = self.answers[self.count]
            headers, body = headers | more, "<h1>not the application</h1>"
        self.count += 1
        return HttpResult(address, "10.0.0.5", status, tuple(headers.items()), body.encode(), False)

    def permit(self, spec: FormSpec) -> SubmissionPermit:
        return SubmissionPermit(spec.origin, spec.path, spec.fingerprint, EPOCH, "", b"")

    async def submit(
        self,
        permit: SubmissionPermit,
        spec: FormSpec,
        field: str,
        value: str,
        *,
        omit: Iterable[str] = (),
        **kwargs: object,
    ) -> HttpResult:
        if self.check_token and tuple(omit):
            return self._result(spec.action, 403, "no token")
        self.entries.append(value)
        return self._result(spec.action, 200, "<p>Thank you</p>")

    async def fetch(self, url: WebUrl, *, max_body: int = 0, check: str = "") -> HttpResult:
        return self._result(str(url), 200, f"<ul><li>{'</li><li>'.join(self.entries)}</li></ul>")


FIELDS = '<input name="text"><input type="hidden" name="csrf_token" value="t">'
KEY = "POST /app/c?text -> /app/list"


async def stored(book: Guestbook) -> FormChecks:
    pages = [page(form("/app/c", FIELDS)), page("<ul></ul>", "/app/list", 1)]
    posts, _ = post_forms(pages, TARGET, ALLOW)
    poster = FormContext(book, TARGET.origin, label=TARGET.label, budget=20)
    prober = Prober(book, TARGET, pages, transport_errors=(), budget_error=WebBudgetError)
    seen = Seen(KEY, "", "", "", Confidence.POSSIBLE)
    prober.result.seen[STORED] = [seen]
    out = FormChecks()
    await confirm_stored(prober, form_params(posts), pages, book, poster, out)
    return out


async def test_a_stored_marker_is_confirmed_or_named_as_unconfirmed() -> None:
    out = await stored(Guestbook())
    assert out.stored_confirmed == 1 and out.unconfirmed == []
    # The diff reads the page from this text (rule 0): the same page must be crawled again.
    shown = diff._SHOWN_ON.search(out.seen[STORED_XSS][0].summary)
    assert shown is not None and shown[2] == "http://10.0.0.5/app/list"
    # The submission or the page behind it got a proxy's answer: nothing was learned.
    for number in (0, 1):
        for status in (429, 503):
            out = await stored(Guestbook({number: (status, {})}))
            assert out.seen == {} and out.unconfirmed == [KEY], (number, status)
    out = await stored(Guestbook({1: (200, {"content-type": "application/json"})}))
    assert out.unconfirmed == [KEY]


async def csrf(book: Guestbook) -> FormChecks:
    posts, _ = post_forms([page(form("/app/c", FIELDS))], TARGET, ALLOW)
    poster = FormContext(book, TARGET.origin, label=TARGET.label, budget=20, cookie="sid=1")
    out = FormChecks()
    await check_csrf(posts, poster, out)
    assert out.csrf_tested == 1
    return out


async def test_a_csrf_test_counts_only_when_the_normal_submission_was_accepted() -> None:
    action = "http://10.0.0.5/app/c"
    out = await csrf(Guestbook())
    assert list(out.seen) == [CSRF] and out.csrf_answered == [action]
    out = await csrf(Guestbook(check_token=True))  # refused without the token: tested, and safe
    assert out.seen == {} and out.csrf_answered == [action]
    unusable: tuple[dict[int, tuple[int, dict[str, str]]], ...] = (
        {0: (429, {})},
        {0: (500, {})},
        {0: (403, {})},  # the token of the crawled page is spent
        {0: (302, {"location": "/login"})},  # the session is over
        {1: (429, {})},
        {1: (503, {})},
    )
    for answers in unusable:
        out = await csrf(Guestbook(answers))
        assert out.seen == {} and out.csrf_answered == [], answers


def test_a_negative_budget_is_refused() -> None:
    with pytest.raises(ValueError, match="negative"):
        FormContext(FakeSubmitter(), TARGET.origin, label="x", budget=-1)
