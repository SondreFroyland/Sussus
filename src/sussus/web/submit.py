"""Web level ``full``: submission of allowed forms (docs/web-app-testing.md section 6).

Which forms: POST forms the crawler found inside the target, sent as
``application/x-www-form-urlencoded``, whose action path is under
``forms.allow``. Never a form with a password or file input, a ``_method``
other than POST, or an action or field name on the deny list. One form per
fingerprint (action path, method, field names).

What is sent: the form's own fields with their page defaults; free-text
fields that are empty get an inert marker (``sus...``), so a required field is
filled; one field at a time carries a probe. Every submission goes through
``FormContext.post``: the target's form budget
(``form_submissions_per_target``), a fresh submission permit, and one entry in
the "data left behind" list, which the report shows.

The checks:

* The level 2 probes (and with ``intrusive`` the intrusive ones) on each
  free-text field, through ``Prober`` with this context as its ``FormPoster``;
  reflected XSS there is ``web-xss-reflected-post``.
* ``web-xss-stored``: a marker from a form field that a later GET of a crawled
  page showed (the prober's stored indicator) is sent again as
  ``M2'"<>M3`` and then as an inert element or attribute; the page is fetched
  after each. Confirmed when an HTML parser finds the element.
* ``web-csrf-verified``, only with an operator-given session: the form is sent
  once as a browser would, then once without its token fields and with
  ``Origin``/``Referer`` of another site. Vulnerable when the second answer is
  the same as the first and not an error.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Protocol

from sussus.engagement.web import Origin
from sussus.findings.models import Confidence
from sussus.net.forms import FormField, FormRefusedError, FormSpec, method_override
from sussus.net.http import TRANSPORT_ERRORS, HttpResult
from sussus.plugins.api import NOT_SERVED, PluginMeta, Severity
from sussus.scope.guard import PermitError, SubmissionPermit, form_allowed, unusual_path
from sussus.web.checks import Seen, web_meta
from sussus.web.context import WebBudgetError, WebOriginError
from sussus.web.crawl import CrawlTarget
from sussus.web.model import Form, Page
from sussus.web.postform import FREE_TEXT, XSS_POST, FormParam, FormRequest, PostForm
from sussus.web.probes import (
    PROBE_BODY,
    STORED,
    ProbeFetcher,
    Prober,
    _is_html,
    _text,
    same_answer,
)
from sussus.web.reflect import (
    PROBE_CHARS,
    Context,
    breakable,
    confirm_probe,
    confirmed_attribute,
    confirmed_element,
    excerpt,
    new_marker,
    reflections,
)
from sussus.web.session import session_ended
from sussus.web.urls import ACTION_PARAMS, WebUrl, denied_name, deny_reason, inside

STORED_XSS = "web-xss-stored"
CSRF = "web-csrf-verified"
FOREIGN_ORIGIN = "https://example.invalid"
FORM_ENCODING = "application/x-www-form-urlencoded"
MAX_FORMS = 50  # allowed forms per target
MAX_FORM_PARAMS = 200
# Refused before sending, or sent without an answer.
NO_ANSWER: tuple[type[Exception], ...] = (ValueError, *TRANSPORT_ERRORS)
MAX_SHOWN = 5  # pages one stored marker is confirmed on
# Hidden fields that carry an anti-CSRF token (left out by the CSRF check).
TOKEN_NAME = re.compile(
    r"csrf|xsrf|token|nonce|authenticity|requestverification|__viewstate", re.IGNORECASE
)


class Submitter(Protocol):
    """``sussus.net.forms.GuardedFormSubmitter`` as the web stage sees it."""

    def permit(self, spec: FormSpec) -> SubmissionPermit: ...

    async def submit(
        self,
        permit: SubmissionPermit,
        spec: FormSpec,
        field: str,
        value: str,
        *,
        omit: Iterable[str] = (),
        headers: Mapping[str, str] | None = None,
        max_body: int = ...,
        check: str = "",
    ) -> HttpResult: ...


# -- which forms -------------------------------------------------------------------------------


def _refusal(form: Form, target: CrawlTarget, allow: Sequence[str]) -> str | None:
    action = form.action
    if action is None:
        return "no_usable_action"
    if form.enctype.split(";", 1)[0].strip() != FORM_ENCODING:
        return "not_urlencoded"
    if not inside(action, target.origin, target.base_path):
        return "outside_target"
    if unusual_path(action.path):
        return "unusual_path"
    if not form_allowed(allow, action.path):
        return "not_in_forms_allow"
    if form.has_password:
        return "password_field"
    if form.has_file:
        return "file_field"
    for name, value in [*((f.name, f.value) for f in form.fields), *action.query]:
        if method_override(name, value) is not None:
            return "method_override"
    if deny_reason(action, target.exclude, target.base_path) is not None:
        return "deny_list"
    for f in form.fields:
        if f.name and denied_name(f.name):
            return "deny_list"
        # A hidden "action=delete" makes a harmless-looking form a delete.
        if f.name.lower() in ACTION_PARAMS and denied_name(f.value):
            return "deny_list"
    return None


def _filler(kind: str, marker: str) -> str:
    """An inert value for an empty free-text field, of the kind it asks for."""
    if kind == "email":
        return f"{marker}@example.invalid"
    if kind == "url":
        return f"https://{marker}.example.invalid/"
    if kind == "tel":
        return "0"
    return marker


def _post_form(page: Page, form: Form) -> PostForm:
    assert form.action is not None
    filler = new_marker()
    fields = tuple(
        FormField(
            f.name,
            f.type,
            _filler(f.type, filler) if f.type in FREE_TEXT and not f.value else f.value,
            f.checked,
        )
        for f in form.fields
    )
    return PostForm(page.url, form.action, FormSpec(str(form.action), fields))


def post_forms(
    pages: Sequence[Page], target: CrawlTarget, allow: Sequence[str]
) -> tuple[list[PostForm], dict[str, int]]:
    """The allowed POST forms once each (by fingerprint), and why others were not."""
    found: dict[str, PostForm] = {}
    refused: dict[str, int] = {}
    for page in sorted(pages, key=lambda p: p.depth):
        for form in page.forms:
            if form.method != "post":
                continue  # GET forms are level 2 parameters
            reason = _refusal(form, target, allow)
            if reason is None and len(found) >= MAX_FORMS and form.fingerprint not in found:
                reason = "too_many_forms"
            if reason is not None:
                refused[reason] = refused.get(reason, 0) + 1
                continue
            if form.fingerprint not in found:
                found[form.fingerprint] = _post_form(page, form)
    return list(found.values()), dict(sorted(refused.items()))


def form_params(forms: Sequence[PostForm]) -> list[FormParam]:
    """Each free-text field of each form once: the fields probes are sent in."""
    params: list[FormParam] = []
    for form in forms:
        seen: set[str] = set()
        for f in form.spec.fields:
            if f.type not in FREE_TEXT or not f.name or f.name in seen:
                continue
            if TOKEN_NAME.search(f.name):
                continue
            seen.add(f.name)
            params.append(FormParam(form, f.name))
            if len(params) >= MAX_FORM_PARAMS:
                return params
    return params


# -- sending -----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Submission:
    """One entry of "data left behind": what a submission may have stored."""

    path: str
    field: str
    markers: tuple[str, ...]
    check: str
    status: str  # the HTTP status, or the error after the request went out

    def record(self) -> dict[str, object]:
        return {
            "path": self.path,
            "field": self.field,
            "markers": list(self.markers),
            "check": self.check,
            "status": self.status,
        }


_MARKER = re.compile(r"sus[a-z2-7]{10}")


class FormContext:
    """The only way web code submits a form: one target, its form budget, and
    the list of what was submitted."""

    def __init__(
        self,
        submitter: Submitter,
        origin: Origin,
        *,
        label: str,
        budget: int,
        cookie: str | None = None,
    ) -> None:
        if budget < 0:
            raise ValueError("budget must not be negative")
        self._submitter = submitter
        self.origin = origin
        self.label = label
        self.budget = budget
        self._cookie = cookie
        self.session = bool(cookie)
        self.requests = 0
        self.submissions: list[Submission] = []

    async def post(
        self, request: FormRequest, *, max_body: int = PROBE_BODY, check: str = ""
    ) -> HttpResult:
        form = request.form
        if form.action.origin != self.origin:
            raise WebOriginError("form action is outside the web target's origin")
        if self.requests >= self.budget:
            raise WebBudgetError(f"form submission budget of {self.budget} spent")
        try:
            permit = self._submitter.permit(form.spec)
        except PermitError as exc:
            raise FormRefusedError(str(exc)) from None
        headers: dict[str, str] = {}
        if self._cookie:
            headers["Cookie"] = self._cookie
        if request.cross_origin:
            headers["Origin"] = FOREIGN_ORIGIN
            headers["Referer"] = FOREIGN_ORIGIN + "/"
        values = [request.value] + [
            f.value for f in form.spec.fields if f.name not in (request.field, *request.omit)
        ]
        markers = tuple(sorted({m for v in values for m in _MARKER.findall(v)}))
        self.requests += 1
        try:
            result = await self._submitter.submit(
                permit,
                form.spec,
                request.field,
                request.value,
                omit=request.omit,
                headers=headers,
                max_body=max_body,
                check=check,
            )
        except (FormRefusedError, PermitError):
            self.requests -= 1  # refused before sending: nothing was left behind
            raise
        except Exception as exc:
            # Sent, or perhaps sent: the target may have stored it.
            self._left(form, request.field, markers, check, f"error: {type(exc).__name__}")
            raise
        self._left(form, request.field, markers, check, str(result.status))
        return result

    def _left(
        self, form: PostForm, name: str, markers: tuple[str, ...], check: str, status: str
    ) -> None:
        self.submissions.append(Submission(form.path, name, markers, check, status))


# -- the level 3 checks after the probes --------------------------------------------------------


@dataclass(slots=True)
class FormChecks:
    seen: dict[str, list[Seen]] = field(default_factory=dict)
    stored_confirmed: int = 0
    # "<parameter key> -> <page path>" of markers the confirmation got no answer about.
    unconfirmed: list[str] = field(default_factory=list)
    stored_looked_for: bool = False  # to the end, also when the budget ends the CSRF check
    csrf_tested: int = 0
    # Actions of the forms whose test gave an answer: the normal submission was accepted.
    csrf_answered: list[str] = field(default_factory=list)


async def confirm_stored(
    prober: Prober,
    pages: Sequence[Page],
    fetcher: ProbeFetcher,
    poster: FormContext,
    out: FormChecks,
) -> None:
    """``web-xss-stored`` for each form field whose marker a later page showed."""
    for seen in prober.result.seen.get(STORED, []):
        stored = prober.stored[seen.discriminator]
        param, shown_on = stored.param, seen.discriminator.partition(" -> ")[2]
        if not isinstance(param, FormParam):
            continue
        # A front controller shows several pages at one path: look where the marker was. One
        # seen only in an answer to a POST is looked for on the crawled pages of that path.
        shown = stored.pages or [p.url for p in pages if p.url.path == shown_on]
        m2, m3 = new_marker(), new_marker()
        page, text, found = await _look_again(
            param, m2 + PROBE_CHARS + m3, shown[:MAX_SHOWN], fetcher, poster, (m2, m3)
        )
        if page is None:
            out.unconfirmed.append(seen.discriminator)
            continue
        if not found:
            continue
        ctx, raw = next(((c, r) for c, r in found if confirm_probe(c, "", "")), found[0])
        m4, m5 = new_marker(), new_marker()
        probe = confirm_probe(ctx, m4, m5)
        confirmed = False
        if probe is not None:
            third = await _submit_then_get(param, probe, page, fetcher, poster)
            if third is not None:
                if ctx.kind == "text":
                    confirmed = confirmed_element(third, m4)
                else:
                    confirmed = confirmed_attribute(third, m5)
        out.stored_confirmed += confirmed
        chars = " ".join(sorted(raw)) or "none needed"
        how = (
            "an inert element or attribute sent in the form was parsed as markup there"
            if confirmed
            else "the characters to leave it came back unencoded"
        )
        out.seen.setdefault(STORED_XSS, []).append(
            Seen(
                seen.discriminator,
                param.location,
                f"The form field {param.name!r} ({param.form.action.masked}) is stored and "
                f"shown on {page.masked} in {ctx.describe()}; {how} (raw: {chars}).",
                excerpt=excerpt(text, m2),
                confidence=Confidence.CONFIRMED if confirmed else Confidence.PROBABLE,
                parameter=param.name,
                request=param.request_line,
            )
        )


async def _look_again(
    param: FormParam,
    value: str,
    shown: Sequence[WebUrl],
    fetcher: ProbeFetcher,
    poster: FormContext,
    markers: tuple[str, str],
) -> tuple[WebUrl | None, str, list[tuple[Context, set[str]]]]:
    """Submit ``value`` once and read the pages in ``shown`` until one of them shows it
    unencoded: that page, its text and the places. No page when one of them, or the form,
    gave no usable answer, and none of the others showed anything."""
    if not shown or not await _submitted(param, value, poster):
        return None, "", []
    clean: WebUrl | None = shown[0]
    for page in shown:
        text = await _page_text(page, fetcher, poster)
        if text is None:
            clean = None
            continue
        found = [(c, raw) for c, raw in reflections(text, *markers) if breakable(c, raw)]
        if found:
            return page, text, found
    return clean, "", []


async def _submit_then_get(
    param: FormParam, value: str, page: WebUrl, fetcher: ProbeFetcher, poster: FormContext
) -> str | None:
    """The page after ``value`` was submitted; None when either got no usable answer."""
    if not await _submitted(param, value, poster):
        return None
    return await _page_text(page, fetcher, poster)


async def _submitted(param: FormParam, value: str, poster: FormContext) -> bool:
    try:
        response = await poster.post(param.with_value(value), check=STORED_XSS)
    except NO_ANSWER:
        return False
    return _served(response, poster)


async def _page_text(page: WebUrl, fetcher: ProbeFetcher, poster: FormContext) -> str | None:
    try:
        response = await fetcher.fetch(page, max_body=PROBE_BODY, check=STORED_XSS)
    except NO_ANSWER:
        return None
    return _text(response) if _served(response, poster) and _is_html(response) else None


def _served(response: HttpResult, poster: FormContext) -> bool:
    """Whether the application answered, and still knew the session when there is one."""
    return response.status not in NOT_SERVED and not (poster.session and session_ended(response))


def _goes_to(response: HttpResult, marker: str) -> tuple[str, ...]:
    """Where a redirect leads: a refusal is often one as well, with the same empty body, to an
    error page. Ids differ between two accepted submissions, so parts with a digit are masked."""
    location = (response.header("location") or "")[:2048]
    path, _, query = location.partition("#")[0].partition("?")
    parts = ["#" if marker in s or any(c.isdigit() for c in s) else s for s in path.split("/")]
    names = sorted({pair.partition("=")[0] for pair in query.split("&")})
    return *parts, "?", *names


async def check_csrf(forms: Sequence[PostForm], poster: FormContext, out: FormChecks) -> None:
    """``web-csrf-verified``: the same answer without the token and from another site."""
    for form in forms:
        named = [f for f in form.spec.fields if f.name]
        if not named:
            continue
        text_fields = [f for f in named if f.type in FREE_TEXT]
        probe_field = (text_fields or named)[0]
        marker = new_marker()
        value = marker if probe_field.type in FREE_TEXT else probe_field.value
        tokens = tuple(
            sorted({f.name for f in named if f.type == "hidden" and TOKEN_NAME.search(f.name)})
        )
        tokens = tuple(t for t in tokens if t != probe_field.name)
        normal = FormRequest(form, probe_field.name, value)
        forged = FormRequest(form, probe_field.name, value, omit=tokens, cross_origin=True)
        try:
            first = await poster.post(normal, check=CSRF)
            second = await poster.post(forged, check=CSRF)
        except NO_ANSWER:
            continue  # also a firewall that drops the foreign Origin: no answer to compare
        out.csrf_tested += 1
        # A normal submission that fails, or finds the session over, tests nothing; a
        # refusal of the forged one is the answer looked for.
        if first.status >= 400 or session_ended(first):
            continue
        if second.status not in NOT_SERVED:
            out.csrf_answered.append(form.action.masked)
        if second.status >= 400 or _goes_to(first, marker) != _goes_to(second, marker):
            continue
        if not same_answer(first, second, (marker,)):
            continue
        without = f"without the token field(s) {', '.join(tokens)} and " if tokens else ""
        out.seen.setdefault(CSRF, []).append(
            Seen(
                f"POST {form.path}",
                form.page.masked,
                f"The form {form.action.masked} was accepted {without}with Origin and "
                f"Referer of another site ({FOREIGN_ORIGIN}): the answer (HTTP "
                f"{second.status}) was the same as for the normal submission.",
                excerpt=f"normal: HTTP {first.status}; cross-site: HTTP {second.status}",
                confidence=Confidence.CONFIRMED,
                request=f"POST {form.action.masked}",
            )
        )


# -- metadata -------------------------------------------------------------------------------

_XSS_CVSS = "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"

FORM_METAS: tuple[PluginMeta, ...] = (
    web_meta(
        XSS_POST,
        "Reflected cross-site scripting (XSS) in a form",
        Severity.MEDIUM,
        _XSS_CVSS,
        "CWE-79",
        "A field of a POST form is written back into the answer without the encoding its "
        "place in the page needs. Another site can submit the form for a visitor and make "
        "the page run script. Sussus sent only inert markers in the form: confirmed means an "
        "injected harmless element or attribute was parsed as markup.",
        "Encode output for its context with the template engine's auto-escaping, validate "
        "input, protect the form against cross-site submission, and send a "
        "Content-Security-Policy.",
        (
            "Reflektert cross-site scripting (XSS) i et skjema",
            "Et felt i et POST-skjema skrives tilbake i svaret uten kodingen stedet i siden "
            "krever. Et annet nettsted kan sende inn skjemaet for en besøkende og få siden til "
            "å kjøre skript. Sussus sendte bare uskadelige markører i skjemaet: bekreftet "
            "betyr at et injisert ufarlig element eller attributt ble tolket som markup.",
            "Kod utdata etter kontekst med malmotorens automatiske escaping, valider input, "
            "beskytt skjemaet mot innsending fra andre nettsteder, og send en "
            "Content-Security-Policy.",
        ),
        ("https://owasp.org/www-community/attacks/xss/",),
    ),
    web_meta(
        STORED_XSS,
        "Stored cross-site scripting (XSS)",
        Severity.HIGH,
        "AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
        "CWE-79",
        "Text submitted in a form is stored and shown on another page without the encoding "
        "its place needs, so script planted once runs for every visitor of that page. "
        "Sussus submitted inert markers and then fetched the page: confirmed means an "
        "injected harmless element was parsed as markup there. The markers stay in the "
        "application; the report lists them under data left behind.",
        "Encode stored values when they are shown, validate input when it is stored, and "
        "send a Content-Security-Policy. Remove the test entries listed in the report.",
        (
            "Lagret cross-site scripting (XSS)",
            "Tekst sendt inn i et skjema lagres og vises på en annen side uten kodingen "
            "stedet krever, så skript som legges inn én gang, kjører for alle som besøker "
            "siden. Sussus sendte inn uskadelige markører og hentet siden etterpå: bekreftet "
            "betyr at et injisert ufarlig element ble tolket som markup der. Markørene blir "
            "liggende i applikasjonen; rapporten viser dem under data lagt igjen.",
            "Kod lagrede verdier når de vises, valider input når den lagres, og send en "
            "Content-Security-Policy. Fjern testoppføringene rapporten viser.",
        ),
        ("https://owasp.org/www-community/attacks/xss/",),
    ),
    web_meta(
        CSRF,
        "Cross-site request forgery (CSRF) verified",
        Severity.MEDIUM,
        "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "CWE-352",
        "With a logged-in session, the form was accepted the same way when it came from "
        "another site: without its token field and with that site's Origin and Referer. "
        "Any page the user visits can then submit it in the user's name. Sussus submitted "
        "the form twice with the session the operator gave for a test account.",
        "Require an unpredictable per-session token in every state-changing form and check "
        "it on the server, set session cookies with SameSite=Lax or Strict, and reject "
        "requests whose Origin is another site.",
        (
            "Cross-site request forgery (CSRF) bekreftet",
            "Med en innlogget sesjon ble skjemaet godtatt på samme måte da det kom fra et "
            "annet nettsted: uten token-feltet og med det nettstedets Origin og Referer. "
            "Enhver side brukeren besøker, kan da sende det inn i brukerens navn. Sussus sendte "
            "inn skjemaet to ganger med sesjonen operatøren ga for en testkonto.",
            "Krev et uforutsigbart token per sesjon i alle skjemaer som endrer tilstand, og "
            "sjekk det på serveren, sett sesjons-cookies med SameSite=Lax eller Strict, og "
            "avvis forespørsler med Origin fra et annet nettsted.",
        ),
        ("https://owasp.org/www-community/attacks/csrf",),
    ),
)


def form_metas() -> dict[str, PluginMeta]:
    return {meta.id: meta for meta in FORM_METAS}
