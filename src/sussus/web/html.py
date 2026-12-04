"""A bounded HTML reader on the standard library's ``HTMLParser``.

It collects what the crawler and the page checks need (links, forms, scripts,
embedded resources, meta tags) and nothing else. Hostile input is bounded:
the body is already capped by the HTTP client, and here the number of links,
forms, fields and the length of every attribute value are capped as well
(docs/web-app-testing.md section 3.4). Nothing is resolved or fetched here.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from html import unescape
from html.parser import HTMLParser

MAX_LINKS = 2000
MAX_FORMS = 200
MAX_FIELDS = 200
MAX_RESOURCES = 500
MAX_META = 100
MAX_ATTR = 2048
MAX_INLINE_SCRIPT = 64 * 1024  # characters of inline script kept per page, in total

# Elements whose attribute names a URL the crawler may follow.
_LINK_ATTRS: dict[str, tuple[str, ...]] = {
    "a": ("href",),
    "area": ("href",),
    "frame": ("src",),
    "iframe": ("src",),
}
# Elements whose attribute names a sub-resource (for mixed content and SRI).
_RESOURCE_ATTRS: dict[str, tuple[str, ...]] = {
    "script": ("src",),
    "link": ("href",),
    "img": ("src",),
    "iframe": ("src",),
    "frame": ("src",),
    "embed": ("src",),
    "object": ("data",),
    "audio": ("src",),
    "video": ("src",),
    "source": ("src",),
    "track": ("src",),
}
_FIELD_TAGS = frozenset({"input", "select", "textarea", "button"})


@dataclass(frozen=True, slots=True)
class RawField:
    tag: str  # input, select, textarea, button
    type: str  # lower case; "text" when absent, the tag name for select and textarea
    name: str
    value: str  # the default value; "" for passwords
    autocomplete: str | None
    # Checkbox and radio: whether the page checks it (a browser sends it then
    # only). Select: the option a browser would send (the first one marked
    # selected, else the first). Textarea: its text.
    checked: bool = False
    # The form="..." attribute: the field belongs to the form with that id,
    # not to the one around it (and to no form when there is none).
    owner: str | None = None


@dataclass(frozen=True, slots=True)
class RawForm:
    action: str | None  # as written; None when absent (the page itself)
    method: str  # lower case, "get" when absent
    enctype: str
    fields: tuple[RawField, ...]
    truncated: bool  # more than MAX_FIELDS fields
    id: str = ""


@dataclass(frozen=True, slots=True)
class Resource:
    tag: str
    attr: str
    url: str
    rel: str  # for <link>: the rel value, lower case
    integrity: bool  # an integrity attribute is present
    crossorigin: str | None


@dataclass(slots=True)
class ParsedHtml:
    base_href: str | None = None
    title: str = ""
    links: list[str] = field(default_factory=list)
    forms: list[RawForm] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    meta: list[dict[str, str]] = field(default_factory=list)
    inline_scripts: list[str] = field(default_factory=list)
    meta_refresh: str | None = None
    truncated: bool = False  # some cap was hit


def _attrs(raw: list[tuple[str, str | None]]) -> dict[str, str]:
    """First occurrence wins, as in browsers; values cut to ``MAX_ATTR``."""
    out: dict[str, str] = {}
    for name, value in raw:
        key = name.lower()
        if key not in out:
            out[key] = (value or "")[:MAX_ATTR]
    return out


def _refresh_url(content: str) -> str | None:
    """The URL of ``<meta http-equiv=refresh content="5; url=/x">``, if any."""
    _, sep, rest = content.partition(";")
    if not sep:
        return None
    rest = rest.strip()
    if rest[:3].lower() != "url":
        return None
    rest = rest[3:].lstrip()
    if not rest.startswith("="):
        return None
    url = rest[1:].strip().strip("'\"")
    return url or None


# Newer patch releases (3.13.18 here; RCDATA_CONTENT_ELEMENTS) read <textarea> and
# <title> as text, as a browser does. Older ones, among them 3.12.10, the last
# Windows installer of 3.12, read their content as markup: "hello <b>x</b>" in a
# textarea became "hello x". On those the reader switches to raw text itself
# and decodes character references as the newer parser does.
_RCDATA_TAGS = ("textarea", "title")
_STDLIB_RCDATA = hasattr(HTMLParser, "RCDATA_CONTENT_ELEMENTS")


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out = ParsedHtml()
        self._raw_text = False  # inside <textarea>/<title> on an older parser
        self._form: dict[str, str] | None = None
        self._fields: list[RawField] = []
        # Fields with a form="..." attribute, attached at the end by id.
        self._owned: list[RawField] = []
        self._fields_cut = False
        self._in_title = False
        self._in_script = False
        self._script: list[str] = []
        self._script_chars = 0
        # Index in self._fields of the open <select> / <textarea>, if any.
        self._select: int | None = None
        self._select_chosen = False  # an option marked selected was seen
        self._select_has_value = False  # some option gave the select its value
        self._option: list[str] | None = None  # text of an option without value=
        self._option_selected = False
        self._textarea: int | None = None
        self._textarea_text: list[str] = []

    # -- helpers ------------------------------------------------------------------

    def _cut(self) -> None:
        self.out.truncated = True

    def _link(self, url: str) -> None:
        if not url:
            return
        if len(self.out.links) >= MAX_LINKS:
            self._cut()
            return
        self.out.links.append(url)

    def _close_form(self) -> None:
        if self._form is None:
            return
        self._end_fields()
        attrs = self._form
        self._owned.extend(f for f in self._fields if f.owner is not None)
        form = RawForm(
            action=attrs.get("action") if "action" in attrs else None,
            method=(attrs.get("method") or "get").strip().lower(),
            enctype=(attrs.get("enctype") or "application/x-www-form-urlencoded").lower(),
            fields=tuple(f for f in self._fields if f.owner is None),
            truncated=self._fields_cut,
            id=attrs.get("id", ""),
        )
        self._form = None
        self._fields = []
        self._fields_cut = False
        if len(self.out.forms) >= MAX_FORMS:
            self._cut()
            return
        self.out.forms.append(form)

    def _field(self, tag: str, attrs: dict[str, str]) -> None:
        if self._form is None:
            if "form" in attrs and len(self._owned) < MAX_FIELDS:
                # Outside any form, but owned by one: its type is what counts
                # (a password field), so no select or textarea value is read.
                kind = tag if tag in ("select", "textarea") else attrs.get("type") or "text"
                self._owned.append(
                    RawField(
                        tag, kind.lower(), attrs.get("name", ""), "", None, owner=attrs["form"]
                    )
                )
            return
        if len(self._fields) >= MAX_FIELDS:
            self._fields_cut = True
            self._cut()
            return
        kind = tag if tag in ("select", "textarea") else (attrs.get("type") or "text").lower()
        if tag == "button" and "type" not in attrs:
            kind = "submit"
        value = "" if kind in ("password", "select", "textarea") else attrs.get("value", "")
        if kind in ("checkbox", "radio") and "value" not in attrs:
            value = "on"  # what a browser sends for a box without a value
        self._fields.append(
            RawField(
                tag,
                kind,
                attrs.get("name", ""),
                value,
                attrs.get("autocomplete"),
                checked=kind in ("checkbox", "radio") and "checked" in attrs,
                owner=attrs.get("form"),
            )
        )
        if tag == "select":
            self._select = len(self._fields) - 1
            self._select_chosen = self._select_has_value = False
        elif tag == "textarea":
            self._textarea = len(self._fields) - 1
            self._textarea_text = []

    def _set_value(self, index: int, value: str) -> None:
        self._fields[index] = replace(self._fields[index], value=value[:MAX_ATTR])

    def _end_option(self) -> None:
        if self._option is not None and self._select is not None:
            self._choose(" ".join("".join(self._option).split()), selected=self._option_selected)
        self._option = None

    def _choose(self, value: str, *, selected: bool) -> None:
        """An option of the open select: the first one, unless a later one is
        marked selected (the first such wins)."""
        assert self._select is not None
        if self._select_chosen or (self._select_has_value and not selected):
            return
        self._set_value(self._select, value)
        self._select_has_value = True
        self._select_chosen = selected

    def _option_start(self, attrs: dict[str, str]) -> None:
        self._end_option()
        if self._select is None or self._select_chosen:
            return
        selected = "selected" in attrs
        if "value" in attrs:
            self._choose(attrs["value"], selected=selected)
        else:
            self._option, self._option_selected = [], selected  # its text is the value

    def _end_fields(self) -> None:
        """Close an open option, select or textarea (at </form> or a new form)."""
        self._end_option()
        if self._textarea is not None:
            text = "".join(self._textarea_text)
            # A browser drops one newline right after <textarea>.
            self._set_value(self._textarea, text[1:] if text.startswith("\n") else text)
        self._select = self._textarea = None

    # -- HTMLParser callbacks -----------------------------------------------------------

    def handle_starttag(self, tag: str, raw: list[tuple[str, str | None]]) -> None:
        if not _STDLIB_RCDATA and tag in _RCDATA_TAGS:
            self.set_cdata_mode(tag)
            self._raw_text = True
        attrs = _attrs(raw)
        if tag == "base" and self.out.base_href is None and attrs.get("href"):
            self.out.base_href = attrs["href"]
        elif tag == "title":
            self._in_title = True
        elif tag == "script" and "src" not in attrs:
            self._in_script = True
            self._script = []
        elif tag == "form":
            # Forms do not nest: as in a browser (HTML parsing, "a start tag
            # whose tag name is form"), a <form> inside an open one is ignored
            # and the fields after it stay with the open form.
            if self._form is None:
                self._form = attrs
        elif tag in _FIELD_TAGS:
            self._end_option()
            self._field(tag, attrs)
        elif tag == "option":
            self._option_start(attrs)
        elif tag == "meta":
            if len(self.out.meta) < MAX_META:
                self.out.meta.append(attrs)
            else:
                self._cut()
            if attrs.get("http-equiv", "").lower() == "refresh" and self.out.meta_refresh is None:
                self.out.meta_refresh = _refresh_url(attrs.get("content", ""))
                if self.out.meta_refresh:
                    self._link(self.out.meta_refresh)
        for name in _LINK_ATTRS.get(tag, ()):
            self._link(attrs.get(name, "").strip())
        for name in _RESOURCE_ATTRS.get(tag, ()):
            url = attrs.get(name, "").strip()
            if not url:
                continue
            if len(self.out.resources) >= MAX_RESOURCES:
                self._cut()
                break
            self.out.resources.append(
                Resource(
                    tag,
                    name,
                    url,
                    attrs.get("rel", "").lower(),
                    "integrity" in attrs,
                    attrs.get("crossorigin"),
                )
            )

    def handle_startendtag(self, tag: str, raw: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, raw)
        if tag in ("title", "script"):
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag in _RCDATA_TAGS:
            self._raw_text = False
        if tag == "title":
            self._in_title = False
        elif tag == "script" and self._in_script:
            self._in_script = False
            text = "".join(self._script)
            room = MAX_INLINE_SCRIPT - self._script_chars
            if len(text) > room:
                text = text[: max(room, 0)]
                self._cut()
            if text:
                self.out.inline_scripts.append(text)
                self._script_chars += len(text)
        elif tag == "form":
            self._close_form()
        elif tag in ("option", "select"):
            self._end_option()
            if tag == "select":
                self._select = None
        elif tag == "textarea" and self._textarea is not None:
            self._end_fields()

    def handle_data(self, data: str) -> None:
        if self._raw_text:
            data = unescape(data)  # raw-text mode passes character references through
        if self._in_title and len(self.out.title) < 300:
            self.out.title = (self.out.title + data)[:300]
        elif self._in_script:
            self._script.append(data)
        elif self._option is not None and sum(map(len, self._option)) < MAX_ATTR:
            self._option.append(data)
        elif self._textarea is not None and sum(map(len, self._textarea_text)) < MAX_ATTR:
            self._textarea_text.append(data)

    def close(self) -> None:
        super().close()
        self._close_form()
        self._attach_owned()

    def _attach_owned(self) -> None:
        """Give each form="..." field to the first form with that id."""
        forms = self.out.forms
        for owned in self._owned:
            index = next((i for i, f in enumerate(forms) if f.id and f.id == owned.owner), None)
            if index is None:
                continue  # no such form: a browser submits the field with none
            form = forms[index]
            if len(form.fields) >= MAX_FIELDS:
                forms[index] = replace(form, truncated=True)
                self._cut()
                continue
            forms[index] = replace(form, fields=(*form.fields, owned))


def parse_html(text: str) -> ParsedHtml:
    """Read ``text``; never raises on malformed markup."""
    reader = _Reader()
    try:
        reader.feed(text)
        reader.close()
    except (AssertionError, ValueError):  # pragma: no cover - HTMLParser is tolerant
        reader.out.truncated = True
    reader.out.title = " ".join(reader.out.title.split())
    return reader.out


def decode_body(body: bytes, content_type: str | None) -> str:
    """Text of a response body: the declared charset if Python knows it, else
    UTF-8, with undecodable bytes replaced (never raises)."""
    charset = "utf-8"
    for part in (content_type or "").split(";")[1:]:
        key, _, value = part.strip().partition("=")
        if key.lower() == "charset" and value:
            charset = value.strip().strip("'\"")
    try:
        return body.decode(charset, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")
