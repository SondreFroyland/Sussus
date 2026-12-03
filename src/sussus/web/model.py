"""What the crawler found: pages and forms, with every URL already normalised."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from sussus.net.http import HttpResult
from sussus.web.html import ParsedHtml, RawField, RawForm
from sussus.web.urls import WebUrl, normalize

HTML_TYPES = frozenset({"text/html", "application/xhtml+xml"})


@dataclass(frozen=True, slots=True)
class Form:
    page: WebUrl
    action: WebUrl | None  # None: the action is not a usable http(s) URL
    method: str
    enctype: str
    fields: tuple[RawField, ...]

    @property
    def field_names(self) -> tuple[str, ...]:
        return tuple(sorted({f.name for f in self.fields if f.name}))

    @property
    def has_password(self) -> bool:
        return any(f.type == "password" for f in self.fields)

    @property
    def has_file(self) -> bool:
        return any(f.type == "file" for f in self.fields)

    @property
    def fingerprint(self) -> str:
        """Stable id of a form: action path, method and field names (no values)."""
        action = self.action.path if self.action else ""
        text = "\n".join([action, self.method, *self.field_names])
        return hashlib.sha256(text.encode()).hexdigest()[:16]

    def record(self) -> dict[str, object]:
        """JSON-native and value-free, for the store."""
        return {
            "action": self.action.masked if self.action else None,
            "method": self.method,
            "enctype": self.enctype,
            "fields": [{"name": f.name, "type": f.type} for f in self.fields],
            "fingerprint": self.fingerprint,
        }


def resolve_forms(page: WebUrl, base: str, raw: list[RawForm]) -> tuple[Form, ...]:
    forms = []
    for item in raw:
        action = normalize(item.action, base) if item.action else page
        forms.append(Form(page, action, item.method, item.enctype, item.fields))
    return tuple(forms)


def media_type(content_type: str | None) -> str:
    return (content_type or "").split(";", 1)[0].strip().lower()


@dataclass(frozen=True, slots=True)
class Page:
    """One crawled URL. ``html`` and ``forms`` are empty for non-HTML responses."""

    url: WebUrl
    depth: int
    result: HttpResult
    text: str = ""
    html: ParsedHtml | None = None
    forms: tuple[Form, ...] = ()
    links: tuple[WebUrl, ...] = ()  # every http(s) link, normalised, any origin
    base: str = ""  # what relative links resolve against (<base href> in this origin)

    @property
    def status(self) -> int:
        return self.result.status

    @property
    def content_type(self) -> str:
        return media_type(self.result.header("content-type"))

    @property
    def is_html(self) -> bool:
        return self.html is not None

    @property
    def body_sha256(self) -> str:
        return hashlib.sha256(self.result.body).hexdigest()
