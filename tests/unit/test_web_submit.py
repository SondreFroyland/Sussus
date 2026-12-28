"""Which forms level "full" submits, and ``FormContext`` (no network: a fake submitter)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from urllib.parse import parse_qsl

import httpx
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
from sussus.web.probes import STORED, Prober, Stored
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
    answer to a request by its number; ``None`` drops the connection."""

    answers: dict[int, tuple[int, dict[str, str]] | None] = field(default_factory=dict)
    check_token: bool = False
    entries: list[str] = field(default_factory=list)
    count: int = 0

    def _result(self, address: str, status: int, body: str) -> HttpResult:
        headers = {"content-type": "text/html"}
        self.count += 1
        if self.count - 1 in self.answers:
            answer = self.answers[self.count - 1]
            if answer is None:
                raise httpx.ReadError("dropped")
            status, more = answer
            headers, body = headers | more, "<h1>not the application</h1>"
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


async def stored(
    book: Guestbook, shown: tuple[str, ...] = ("/app/list",), cookie: str | None = None
) -> FormChecks:
    """``shown``: the pages the marker was seen on; none: only in the answer to a POST."""
    pages = [page(form("/app/c", FIELDS)), page("<ul></ul>", "/app/list", 1)]
    posts, _ = post_forms(pages, TARGET, ALLOW)
    poster = FormContext(book, TARGET.origin, label=TARGET.label, budget=20, cookie=cookie)
    prober = Prober(book, TARGET, pages, transport_errors=(), budget_error=WebBudgetError)
    seen = Seen(KEY, "", "", "", Confidence.POSSIBLE)
    prober.result.seen[STORED] = [seen]
    prober.stored[KEY] = Stored(form_params(posts)[0], [url(path) for path in shown])
    out = FormChecks()
    await confirm_stored(prober, pages, book, poster, out)
    return out


async def test_a_stored_marker_is_confirmed_or_named_as_unconfirmed() -> None:
    out = await stored(Guestbook())
    assert out.stored_confirmed == 1 and out.unconfirmed == []
    # The diff reads the page from this text (rule 0): the same page must be crawled again.
    shown = diff._SHOWN_ON.search(out.seen[STORED_XSS][0].summary)
    assert shown is not None and shown[3] == "http://10.0.0.5/app/list"
    # The submission or the page behind it got a proxy's answer: nothing was learned.
    for number in (0, 1):
        for status in (429, 503):
            out = await stored(Guestbook({number: (status, {})}))
            assert out.seen == {} and out.unconfirmed == [KEY], (number, status)
    out = await stored(Guestbook({1: (200, {"content-type": "application/json"})}))
    assert out.unconfirmed == [KEY]


async def test_a_session_that_ended_or_a_dropped_connection_confirms_nothing() -> None:
    login = (302, {"location": "/login", "content-type": "text/html"})
    for number in (0, 1):
        for answer in (login, (401, {}), None):
            out = await stored(Guestbook({number: answer}), cookie="sid=1")
            assert out.seen == {} and out.unconfirmed == [KEY], (number, answer)
    # The proof of the last step is lost, not what the step before it saw.
    for number in (2, 3):
        out = await stored(Guestbook({number: None}))
        assert out.seen[STORED_XSS][0].confidence == Confidence.PROBABLE


@dataclass
class FrontController(Guestbook):
    """Shows the entries on one page only, and every page has the same path."""

    asked: list[str] = field(default_factory=list)

    async def fetch(self, url: WebUrl, *, max_body: int = 0, check: str = "") -> HttpResult:
        self.asked.append(url.query[0][1] if url.query else "")
        if ("page", "guestbook") in url.query:
            return await super().fetch(url)
        return self._result(str(url), 200, "<p>Write to us</p>")


async def test_a_stored_marker_is_confirmed_on_the_page_that_showed_it() -> None:
    book = FrontController()
    out = await stored(book, ("/app/list?page=contact", "/app/list?page=guestbook"))
    assert out.stored_confirmed == 1 and "page=<9>" in out.seen[STORED_XSS][0].summary
    assert out.seen[STORED_XSS][0].discriminator == KEY  # the id does not follow the page
    # One submission per step, whatever the number of pages.
    assert len(book.entries) == 2 and book.asked == ["contact", "guestbook", "guestbook"]
    # One page gave no answer, and the others show nothing: not looked for to the end.
    out = await stored(FrontController({2: (503, {})}), ("/app/list?page=a", "/app/list?page=b"))
    assert out.seen == {} and out.unconfirmed == [KEY]
    out = await stored(FrontController(), ("/app/list?page=a",))
    assert out.seen == {} and out.unconfirmed == []


async def test_a_marker_seen_only_in_the_answer_to_a_post_is_looked_for_at_its_path() -> None:
    out = await stored(Guestbook(), ())
    assert out.stored_confirmed == 1
    book = Guestbook()
    pages = [page(form("/app/c", FIELDS))]  # no page at the path
    posts, _ = post_forms(pages, TARGET, ALLOW)
    poster = FormContext(book, TARGET.origin, label=TARGET.label, budget=20)
    prober = Prober(
        book, TARGET, pages, transport_errors=(), budget_error=WebBudgetError, poster=poster
    )
    # The page after a submission lists the entries, the one before it among them.
    [param] = form_params(posts)
    first, second = prober._marker(param), prober._marker(param)
    answer = HttpResult("http://10.0.0.5/app/c", "10.0.0.5", 200, (), first.encode(), False)
    prober._look_for_stored(param.with_value(second), answer)
    [seen] = prober.result.seen[STORED]
    assert seen.discriminator == "POST /app/c?text -> /app/c"
    assert seen.request == "POST http://10.0.0.5/app/c (text)"
    assert seen.excerpt == "seen on: POST http://10.0.0.5/app/c"


async def csrf(book: Guestbook, tested: int = 1) -> FormChecks:
    posts, _ = post_forms([page(form("/app/c", FIELDS))], TARGET, ALLOW)
    poster = FormContext(book, TARGET.origin, label=TARGET.label, budget=20, cookie="sid=1")
    out = FormChecks()
    await check_csrf(posts, poster, out)
    assert out.csrf_tested == tested
    return out


async def test_a_csrf_test_counts_only_when_the_normal_submission_was_accepted() -> None:
    action = "http://10.0.0.5/app/c"
    out = await csrf(Guestbook())
    assert list(out.seen) == [CSRF] and out.csrf_answered == [action]
    out = await csrf(Guestbook(check_token=True))  # refused without the token: tested, and safe
    assert out.seen == {} and out.csrf_answered == [action]
    login = (302, {"location": "/login"})
    unusable: tuple[dict[int, tuple[int, dict[str, str]] | None], ...] = (
        {0: (429, {})},
        {0: (500, {})},
        {0: (403, {})},  # the token of the crawled page is spent
        {0: login},  # the session is over
        {0: login, 1: login},  # and stays over: two answers alike are not two accepted forms
        {1: (429, {})},
        {1: (503, {})},
    )
    for answers in unusable:
        out = await csrf(Guestbook(answers))
        assert out.seen == {} and out.csrf_answered == [], answers
    for number in (0, 1):  # a firewall that drops the foreign Origin
        out = await csrf(Guestbook({number: None}), tested=0)
        assert out.seen == {} and out.csrf_answered == []


async def test_a_refusal_that_redirects_is_a_refusal() -> None:
    """Both answers are redirects with an empty body; only the first leads to the page."""
    for saved, refused, same in (
        ("/app/list", "/app/error", False),
        ("/app/list?saved=1", "/app/list?error=csrf", False),
        ("/app/list", "/login", False),
        ("/app/list", "/app/list", True),
        ("/app/c/41", "/app/c/42", True),  # each submission has made its own entry
        ("/app/c?id=41#new", "/app/c?id=42#new", True),
    ):
        out = await csrf(
            Guestbook({0: (302, {"location": saved}), 1: (302, {"location": refused})})
        )
        assert (CSRF in out.seen) == same, (saved, refused)
        assert out.csrf_answered == ["http://10.0.0.5/app/c"]


def test_a_negative_budget_is_refused() -> None:
    with pytest.raises(ValueError, match="negative"):
        FormContext(FakeSubmitter(), TARGET.origin, label="x", budget=-1)


def test_forms_that_create_by_get_or_log_in_are_refused_as_links_are() -> None:
    html = "".join(
        form(action)
        for action in (
            "/app/new",
            "/app/rest/login",
            "/app/guestLogin.html",
            "/app/pad/new",
            "/app/posts/new",
        )
    )
    forms, refused = post_forms([page(html)], TARGET, ALLOW)
    assert [f.path for f in forms] == ["/app/pad/new", "/app/posts/new"]
    assert refused == {"deny_list": 3}
    learned = replace(TARGET, creators=frozenset({"/app/pad/"}))
    forms, refused = post_forms([page(html)], learned, ALLOW)
    assert [f.path for f in forms] == ["/app/posts/new"] and refused == {"deny_list": 4}
