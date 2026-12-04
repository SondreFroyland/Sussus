"""Markers and reflection analysis for level 2 (docs/web-app-testing.md 5.1-5.2).

A marker is ``sus`` plus 10 random base32 characters. Markers are inert: the
probes built from them hold no script, no event handler and never ``</``.

``contexts`` finds every place a marker landed in an HTML response and says
where it is (text, an attribute, a script string, ...); ``reflections`` adds
which of ``' " < >`` that followed it came back unencoded; ``breakable`` puts
the two together. ``confirmed_element`` and ``confirmed_attribute`` parse the
response with a real HTML parser to see whether a probe became markup.

The lexer is a small HTML tokenizer written for this purpose: data, tags,
quoted and unquoted attribute values, comments, raw text (script, style),
RCDATA (textarea, title) and the string and comment states of JavaScript.
It never fails: unclosed constructs run to the end of the document.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from html.parser import HTMLParser

ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
PROBE_CHARS = "'\"<>"
URL_ATTRIBUTES = frozenset({"href", "src", "action", "formaction", "data", "poster"})
RAWTEXT = frozenset({"script", "style", "xmp", "iframe", "noembed", "noframes"})
RCDATA = frozenset({"textarea", "title"})
_NAME = re.compile(r"[A-Za-z][^\s/>]*")


def new_marker() -> str:
    return "sus" + "".join(secrets.choice(ALPHABET) for _ in range(10))


@dataclass(frozen=True, slots=True)
class Context:
    """Where a marker landed. ``kind`` is one of: text, attribute, url_attribute,
    tag, script, script_string, comment, rcdata, style."""

    kind: str
    quote: str = ""  # the attribute's or the script string's quote; "" if none
    tag: str = ""
    attribute: str = ""
    at_start: bool = False  # the attribute value starts with the marker

    def describe(self) -> str:
        parts = [self.kind]
        if self.tag:
            parts.append(f"<{self.tag}>")
        if self.attribute:
            parts.append(f"{self.attribute}=")
        if self.kind in ("attribute", "url_attribute", "script_string"):
            parts.append({"'": "single-quoted", '"': "double-quoted", "`": "template"}.get(
                self.quote, "unquoted"
            ))  # fmt: skip
        return " ".join(parts)


def _script_states(text: str, start: int, end: int) -> list[tuple[int, str]]:
    """(position, state) changes inside a script body: "" code, a quote char in a
    string, "/" in a comment."""
    changes = [(start, "")]
    i, state = start, ""
    while i < end:
        c = text[i]
        if state in ("'", '"', "`"):
            if c == "\\":
                i += 2
                continue
            if c == state or (c == "\n" and state != "`"):
                state = ""
                changes.append((i + 1, state))
        elif state == "//":
            if c == "\n":
                state = ""
                changes.append((i + 1, state))
        elif state == "/*":
            if text.startswith("*/", i):
                state = ""
                i += 2
                changes.append((i, state))
                continue
        elif c in "'\"`":
            state = c
            changes.append((i, state))
        elif text.startswith("//", i) or text.startswith("/*", i):
            state = text[i : i + 2]
            changes.append((i, state))
            i += 2
            continue
        i += 1
    return changes


def _at(changes: list[tuple[int, str]], position: int) -> str:
    state = ""
    for start, value in changes:
        if start > position:
            break
        state = value
    return state


def contexts(text: str, marker: str) -> list[Context]:
    """The context of every occurrence of ``marker`` in ``text``, in order."""
    return [ctx for _, ctx in locate(text, marker)]


def locate(text: str, marker: str) -> list[tuple[int, Context]]:
    """(position, context) of every occurrence of ``marker`` in ``text``, in order."""
    positions = [m.start() for m in re.finditer(re.escape(marker), text)]
    if not positions:
        return []
    found: dict[int, Context] = {}
    n = len(text)
    i = 0

    def mark(start: int, stop: int, ctx: Context) -> None:
        for p in positions:
            if start <= p < stop and p not in found:
                found[p] = ctx

    while i < n:
        lt = text.find("<", i)
        if lt == -1:
            mark(i, n, Context("text"))
            break
        mark(i, lt, Context("text"))
        if text.startswith("<!--", lt):
            close = text.find("-->", lt + 4)
            stop = n if close == -1 else close + 3
            mark(lt, stop, Context("comment"))
            i = stop
            continue
        if text.startswith("<!", lt) or text.startswith("<?", lt):
            close = text.find(">", lt)
            stop = n if close == -1 else close + 1
            mark(lt, stop, Context("comment"))
            i = stop
            continue
        end_tag = text.startswith("</", lt)
        name = _NAME.match(text, lt + (2 if end_tag else 1))
        if name is None:  # a lone "<" is text
            mark(lt, lt + 1, Context("text"))
            i = lt + 1
            continue
        tag = name.group(0).lower()
        mark(lt, name.end(), Context("tag", tag=tag))
        i = name.end()
        # Inside the tag: attributes until ">".
        while i < n and text[i] != ">":
            c = text[i]
            if c.isspace() or c == "/":
                i += 1
                continue
            attr_start = i
            while i < n and not text[i].isspace() and text[i] not in "=>":
                i += 1
            attribute = text[attr_start:i].lower()
            mark(attr_start, i, Context("tag", tag=tag))
            while i < n and text[i].isspace():
                i += 1
            if i >= n or text[i] != "=":
                continue
            i += 1
            while i < n and text[i].isspace():
                i += 1
            kind = "url_attribute" if attribute in URL_ATTRIBUTES else "attribute"
            if i < n and text[i] in "'\"":
                quote = text[i]
                close = text.find(quote, i + 1)
                stop = n if close == -1 else close
                value_start = i + 1
                for p in positions:
                    if value_start <= p < stop and p not in found:
                        found[p] = Context(kind, quote, tag, attribute, p == value_start)
                i = stop + 1
            else:
                value_start = i
                while i < n and not text[i].isspace() and text[i] != ">":
                    i += 1
                for p in positions:
                    if value_start <= p < i and p not in found:
                        found[p] = Context(kind, "", tag, attribute, p == value_start)
        i += 1  # past ">"
        if end_tag or tag not in RAWTEXT | RCDATA:
            continue
        close_match = re.compile(rf"</{re.escape(tag)}[\s/>]", re.IGNORECASE).search(text, i)
        stop = n if close_match is None else close_match.start()
        if tag in RCDATA:
            mark(i, stop, Context("rcdata", tag=tag))
        elif tag == "script":
            changes = _script_states(text, i, stop)
            for p in positions:
                if i <= p < stop and p not in found:
                    state = _at(changes, p)
                    if state in ("'", '"', "`"):
                        found[p] = Context("script_string", state, tag)
                    elif state in ("//", "/*"):
                        found[p] = Context("comment", tag=tag)
                    else:
                        found[p] = Context("script", tag=tag)
        else:
            mark(i, stop, Context("style", tag=tag))
        i = stop
    # Every position is marked: the loop covers the text from 0 to n.
    return [(p, found.get(p, Context("text"))) for p in positions]


def reflections(text: str, first: str, last: str) -> list[tuple[Context, set[str]]]:
    """For the probe ``first'"<>last``: each place ``first`` landed, with the
    probe characters that came back raw right after it."""
    out = []
    for position, ctx in locate(text, first):
        start = position + len(first)
        end = text.find(last, start)
        between = text[start:end] if end != -1 and end - start <= 200 else ""
        if ctx.kind == "script_string":
            # In a script string a backslash escapes the quote that follows it.
            raw = {
                c for i, c in enumerate(between) if c in PROBE_CHARS and between[i - 1 : i] != "\\"
            }
        else:
            raw = {c for c in PROBE_CHARS if c in between}
        out.append((ctx, raw))
    return out


def breakable(ctx: Context, raw: set[str]) -> bool:
    """Whether the characters needed to leave this context came back raw."""
    if ctx.kind == "text":
        return "<" in raw
    if ctx.kind in ("attribute", "url_attribute"):
        return ctx.quote in raw if ctx.quote else ">" in raw
    if ctx.kind == "tag":
        return ">" in raw
    if ctx.kind == "script":
        return True  # the value is already code
    if ctx.kind == "script_string":
        return ctx.quote in raw
    if ctx.kind == "rcdata":
        return "<" in raw
    return False  # comment, style: not reported


def confirm_probe(ctx: Context, marker: str, second: str) -> str | None:
    """The step 3 value for a breakable context, or None where no element or
    attribute can show it (script, RCDATA: those stay probable)."""
    if ctx.kind == "text":
        return f"<{marker}>"
    if ctx.kind in ("attribute", "url_attribute"):
        return f"{marker}{ctx.quote} sus={second}" if ctx.quote else f"{marker} sus={second}"
    if ctx.kind == "tag":
        return f" sus={second}"
    return None


class _Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, list[tuple[str, str | None]]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if len(self.tags) < 20000:
            self.tags.append((tag, attrs))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


def _tags(text: str) -> list[tuple[str, list[tuple[str, str | None]]]]:
    parser = _Tags()
    try:
        parser.feed(text[:2_000_000])
        parser.close()
    except (AssertionError, ValueError):  # html.parser on broken markup
        pass
    return parser.tags


def confirmed_element(text: str, marker: str) -> bool:
    """The response holds ``<marker>`` as an element, as an HTML parser reads it."""
    return any(tag == marker for tag, _ in _tags(text))


def confirmed_attribute(text: str, second: str) -> bool:
    """Some element carries the attribute ``sus`` with the value ``second``."""
    return any(
        name == "sus" and (value or "").startswith(second)
        for _, attrs in _tags(text)
        for name, value in attrs
    )


def attribute_value_starts(text: str, attribute: str, value: str) -> bool:
    """Some element's ``attribute`` begins with ``value`` (the javascript: probe)."""
    return any(
        name == attribute and (found or "").strip().lower().startswith(value.lower())
        for _, attrs in _tags(text)
        for name, found in attrs
    )


def excerpt(text: str, marker: str, width: int = 60) -> str:
    at = text.find(marker)
    if at == -1:
        return ""
    start, stop = max(0, at - width // 2), min(len(text), at + len(marker) + width // 2)
    return " ".join(text[start:stop].split())
