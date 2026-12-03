"""POST forms as probe targets (web level ``full``, docs/web-app-testing.md section 6).

A ``FormParam`` is one free-text field of one allowed form. The level 2 and
intrusive probes take it where they take a query parameter (``Param``): its
``with_value`` gives a ``FormRequest`` instead of a URL, which the prober
hands to a ``FormPoster`` (in a scan, ``sussus.web.submit.FormContext`` over
``GuardedFormSubmitter``) instead of a GET.

Keys start with ``POST `` (``POST /app/comment?body``), so a form field never
shares a key, and with it a finding or a diff entry, with a query parameter of
the same name on the same path.
"""

from __future__ import annotations

from dataclasses import dataclass

from sussus.net.forms import FormSpec
from sussus.web.urls import WebUrl

XSS_POST = "web-xss-reflected-post"
# Field types whose value is free text: these carry probes and markers.
FREE_TEXT = frozenset({"text", "search", "textarea", "email", "url", "tel"})


@dataclass(frozen=True, slots=True)
class PostForm:
    """An allowed form: the page it is on, its action, and what is sent."""

    page: WebUrl
    action: WebUrl
    spec: FormSpec  # fields with the values Sussus sends when they are not probed

    @property
    def path(self) -> str:
        return self.action.path

    @property
    def fingerprint(self) -> str:
        return self.spec.fingerprint

    def default(self, name: str) -> str:
        return next((f.value for f in self.spec.fields if f.name == name), "")


@dataclass(frozen=True, slots=True)
class FormRequest:
    """One submission: ``field`` set to ``value``, ``omit`` left out."""

    form: PostForm
    field: str
    value: str
    omit: tuple[str, ...] = ()
    cross_origin: bool = False  # Origin and Referer of another site (the CSRF check)

    def __str__(self) -> str:
        # What was sent, for "was this marker in the request?"; never stored.
        return f"POST {self.form.action} {self.field}={self.value}"


@dataclass(frozen=True, slots=True)
class FormParam:
    form: PostForm
    name: str

    @property
    def value(self) -> str:
        return self.form.default(self.name)

    @property
    def key(self) -> str:
        return f"POST {self.form.path}?{self.name}"

    @property
    def location(self) -> str:
        """The page the form is on (crawled, so a later scan can re-test it)."""
        return self.form.page.masked

    @property
    def request_line(self) -> str:
        return f"POST {self.form.action.masked} ({self.name})"

    @property
    def original(self) -> FormRequest:
        return FormRequest(self.form, self.name, self.value)

    def with_value(self, value: str) -> FormRequest:
        return FormRequest(self.form, self.name, value)
