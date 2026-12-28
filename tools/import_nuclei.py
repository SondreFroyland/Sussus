"""Turn the Nuclei templates that recognise products into Sussus's own data file.

    git clone https://github.com/projectdiscovery/nuclei-templates /some/dir
    uv run python tools/import_nuclei.py /some/dir

Writes ``src/sussus/recognition/library.jsonl`` and the licence next to it.
The file is committed, so an update is a pull request that shows every
recogniser that changed; nothing is downloaded at run time.

Only what a template says about an answer is taken. Its paths are read to
decide whether the template can be judged on a start page at all, and are then
dropped: the data file holds no path, so no scan can request one.

The rules are in docs/web-products.md, section 3. A template that breaks one
is left out and counted. What is kept is only ever made narrower: ways to match
that say too little are dropped (``tighten``), and expressions get an upper
bound (``bounded``). What is not a program is listed in ``nuclei_left_out.txt``.
"""

from __future__ import annotations

import argparse
import collections
import functools
import json
import re
import subprocess
import sys
import warnings
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sussus.plugins.yaml_plugin import safe_regex
from sussus.recognition.library import DATA_FILE, HEADER_PARTS, WHOLE_PARTS

FOLDERS = ("technologies", "exposed-panels", "iot")
# Not programs: lists of plugins and themes, and end-of-life checks that repeat
# a recogniser with a version comparison.
SKIPPED_FOLDERS = ("wordpress", "eol")
SOURCE = "https://github.com/projectdiscovery/nuclei-templates"
MIN_LITERAL = 4  # a shorter text on its own says nothing

type Node = list[Any]


class Refused(Exception):
    """The template breaks an import rule; the message is the rule."""


# --- the expression language of ``dsl`` matchers -----------------------------------------

_TOKEN = re.compile(
    r"\s*(?:(?P<text>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')|(?P<number>-?\d+)"
    r"|(?P<name>[A-Za-z_][A-Za-z0-9_]*)|(?P<op>&&|\|\||==|!=|[!(),]))"
)
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t"}


def _tokens(text: str) -> list[tuple[str, str]]:
    out, at = [], 0
    text = text.strip()
    while at < len(text):
        match = _TOKEN.match(text, at)
        if match is None or match.lastgroup is None:
            raise Refused("expression not understood")
        kind, value = match.lastgroup, match.group(match.lastgroup)
        if kind == "text":
            value = re.sub(
                r"\\(.)", lambda m: _ESCAPES.get(m.group(1), m.group(1)), value[1:-1], flags=re.S
            )
        out.append((kind, value))
        at = match.end()
    return out


@dataclass
class _Expression:
    """Recursive descent over ``||``, ``&&``, ``!``, comparisons and calls."""

    tokens: list[tuple[str, str]]
    at: int = 0

    def peek(self) -> tuple[str, str]:
        return self.tokens[self.at] if self.at < len(self.tokens) else ("end", "")

    def take(self, op: str | None = None) -> tuple[str, str]:
        token = self.peek()
        if op is not None and token != ("op", op):
            raise Refused("expression not understood")
        self.at += 1
        return token

    def parse(self) -> Node:
        node = self.either()
        if self.peek()[0] != "end":
            raise Refused("expression not understood")
        return node

    def either(self) -> Node:
        nodes = [self.both()]
        while self.peek() == ("op", "||"):
            self.take()
            nodes.append(self.both())
        return nodes[0] if len(nodes) == 1 else ["any", *nodes]

    def both(self) -> Node:
        nodes = [self.one()]
        while self.peek() == ("op", "&&"):
            self.take()
            nodes.append(self.one())
        return nodes[0] if len(nodes) == 1 else ["all", *nodes]

    def one(self) -> Node:
        if self.peek() == ("op", "!"):
            self.take()
            return _negate(self.one())
        if self.peek() == ("op", "("):
            self.take()
            node = self.either()
            self.take(")")
            return node
        left = self.value()
        if self.peek() in (("op", "=="), ("op", "!=")):
            op = self.take()[1]
            node = _compare(left, self.value())
            return node if op == "==" else ["not", node]
        if left[0] != "node":
            raise Refused("expression not understood")
        return left[1]  # type: ignore[no-any-return]

    def value(self) -> tuple[str, Any]:
        """("text", str) | ("number", int) | ("part", name, lowered) | ("icon",) | ("node", Node)"""
        kind, value = self.take()
        if kind == "text":
            return ("text", value)
        if kind == "number":
            return ("number", int(value))
        if kind != "name":
            raise Refused("expression not understood")
        if self.peek() != ("op", "("):
            return ("part", (_part(value) if value != "status_code" else value, False))
        self.take()
        arguments = []
        while self.peek() != ("op", ")"):
            arguments.append(self.value())
            if self.peek() == ("op", ","):
                self.take()
        self.take(")")
        return _call(value, arguments)


def _part(name: str | None) -> str:
    part = (name or "body").lower()
    if part in ("all_headers", "headers"):
        part = "header"
    if part in ("all", "raw"):
        part = "response"
    if part in WHOLE_PARTS:
        return part
    part = part.replace("_", "-")
    if part not in HEADER_PARTS:
        raise Refused("looks at a part of the answer that is not kept")
    return part


def _call(name: str, arguments: list[tuple[str, Any]]) -> tuple[str, Any]:
    if name in ("tolower", "to_lower") and len(arguments) == 1 and arguments[0][0] == "part":
        return ("part", (arguments[0][1][0], True))
    if name in ("tolower", "to_lower") and len(arguments) == 1 and arguments[0][0] == "text":
        return ("text", arguments[0][1].lower())
    if name == "base64_py" and arguments == [("part", ("body", False))]:
        return ("encoded", None)
    if name == "mmh3" and arguments == [("encoded", None)]:
        return ("icon", None)
    if name == "regex" and [a[0] for a in arguments] == ["text", "part"]:
        return ("node", list(_regex(arguments[1][1][0], arguments[0][1])))
    if name in ("contains", "contains_any", "contains_all") and len(arguments) > 1:
        if arguments[0][0] != "part" or any(a[0] != "text" for a in arguments[1:]):
            raise Refused("expression not understood")
        (part, lowered), words = arguments[0][1], [a[1] for a in arguments[1:]]
        nodes = [_has(part, word, lowered) for word in words]
        if len(nodes) == 1:
            return ("node", nodes[0])
        return ("node", ["all" if name == "contains_all" else "any", *nodes])
    raise Refused(f"function {name}()")


def _compare(left: tuple[str, Any], right: tuple[str, Any]) -> Node:
    if right[0] in ("part", "icon"):
        left, right = right, left
    if left[0] == "icon" and right[0] in ("text", "number"):
        return ["icon", int(right[1])]
    if left == ("part", ("status_code", False)) and right[0] == "number":
        return ["status", right[1]]
    raise Refused("comparison other than status or icon")


# --- matchers ----------------------------------------------------------------------------


def _has(part: str, word: str, any_case: bool) -> Node:
    if not word:
        raise Refused("empty text")
    return ["hasi", part, word.lower()] if any_case else ["has", part, word]


_LEADING_REPEAT = re.compile(r"(?:\(\?[a-z]+\))?\^?\(?(?:\?:)?(?:\.|\\[a-zA-Z]|\[[^\]]+\])[*+]")
# One step of a regular expression: an escape, a class or one character.
_STEP = re.compile(r"\\.|\[\^?\]?(?:\\.|[^\]\\])*\]|.", re.S)
_REPEAT = re.compile(r"[*+]|\{(\d+),\}")
# What "any number of times" becomes: for a wide class, white space, other classes.
_WIDE, _SPACE, _OTHER = 200, 20, 64
MAX_COST = _WIDE * _OTHER  # the product of the repeats in one expression


def bounded(pattern: str) -> str:
    """``pattern`` with every unbounded repeat given an upper bound, so that a page
    written to make it slow cannot. It matches less than before, never more."""
    out, at, step, cost = "", 0, "", 1
    while at < len(pattern):
        repeat = _REPEAT.match(pattern, at)
        if repeat is not None and step:
            if step == ")":
                raise Refused("regular expression repeats a group")
            wide = step == "." or step.startswith("[^") or step in (r"\S", r"\D", r"\W")
            most = _WIDE if wide else _SPACE if step == r"\s" else _OTHER
            if step == "[^>]":  # inside a tag; without "<" a run of "<" costs nothing
                out = out[: -len(step)] + "[^<>]"
            least = {"*": "0", "+": "1"}.get(repeat.group(), repeat.group(1))
            out += f"{{{least},{most}}}"
            cost *= most
            at, step = repeat.end(), ""
            continue
        match = _STEP.match(pattern, at)
        assert match is not None
        step = match.group()
        out += step
        at = match.end()
    if cost > MAX_COST:
        raise Refused("regular expression with too many repeats")
    return out


# "<title>[^<]*Name[^<]*</title>" says no more than "the title holds Name".
_IN_TITLE = re.compile(
    r"(?P<flags>\(\?[a-z]+\))?\^?<title>(?:\(?\.\*\)?|\[\^<\]\*)"
    r"(?P<name>[\w :/!-]{3,60})(?:(?:\(?\.\*\)?|\[\^<\]\*|\\s\*)(?:<\\?/title>)?)?\$?"
)


@functools.cache
def _regex(part: str, pattern: str) -> tuple[Any, ...]:
    """The condition for one regular expression."""
    title = _IN_TITLE.fullmatch(pattern) if part == "body" else None
    if title is not None:
        any_case = "i" in (title["flags"] or "")
        return tuple(_has("title", title["name"], any_case))
    if "[[:" in pattern or r"\p" in pattern:
        raise Refused("regular expression refused")  # Go only; Python reads it differently
    if _LEADING_REPEAT.match(pattern):
        raise Refused("regular expression refused")
    narrower = bounded(pattern)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            safe_regex(pattern)
            re.compile(narrower)
    except (ValueError, re.error, Warning):
        raise Refused("regular expression refused") from None
    return ("re", part, narrower)


def _negate(node: Node) -> Node:
    if any(leaf[0] == "re" for leaf in leaves(node)):
        # ``bounded`` makes an expression match less, so its opposite more.
        raise Refused("negated regular expression")
    return ["not", node]


def _matcher(matcher: dict[str, Any]) -> Node:
    kind = matcher.get("type")
    if matcher.get("encoding") or matcher.get("internal"):
        raise Refused("matcher type")
    if kind == "status":
        return ["status", *(int(s) for s in matcher["status"])]
    nodes: list[Node]
    if kind == "word":
        part = _part(matcher.get("part"))
        any_case = bool(matcher.get("case-insensitive"))
        nodes = [_has(part, str(word), any_case) for word in matcher["words"]]
    elif kind == "regex":
        part = _part(matcher.get("part"))
        nodes = [list(_regex(part, str(pattern))) for pattern in matcher["regex"]]
    elif kind == "favicon":
        nodes = [["icon", *(int(h) for h in matcher["hash"])]]
    elif kind == "dsl":
        nodes = [_Expression(_tokens(str(text))).parse() for text in matcher["dsl"]]
    else:
        raise Refused("matcher type")
    node = nodes[0]
    if len(nodes) > 1:
        node = ["all" if matcher.get("condition") == "and" else "any", *nodes]
    return _negate(node) if matcher.get("negative") else node


def flatten(node: Node) -> Node:
    """Nested all-in-all and any-in-any become one level; the rest is unchanged."""
    op = node[0]
    if op == "not":
        return ["not", flatten(node[1])]
    if op not in ("all", "any"):
        return node
    children: list[Node] = []
    for child in map(flatten, node[1:]):
        new = child[1:] if child[0] == op else [child]
        children += [c for c in new if c not in children]
    return children[0] if len(children) == 1 else [op, *children]


def leaves(node: Node, *, negated: bool = False) -> Iterator[Node]:
    """The conditions that must hold for a match (those under ``not`` left out)."""
    if node[0] == "not":
        return
    if node[0] in ("all", "any"):
        for child in node[1:]:
            yield from leaves(child)
    else:
        yield node


def for_icons(node: Node) -> Node:
    """An icon is only compared when the server answered 200, so "status 200 and
    this icon" is just the icon. Any other mix of icon and page is refused: the
    two parts would be judged on different answers."""
    if not any(leaf[0] == "icon" for leaf in leaves(node)):
        return node
    if node[0] == "any":
        return ["any", *(for_icons(child) for child in node[1:])]
    if node[0] == "all":
        rest = [child for child in node[1:] if child != ["status", 200]]
        if len(rest) == 1:
            return for_icons(rest[0])
        if all(child[0] == "icon" for child in rest):
            return ["all", *rest]
        raise Refused("icon and page in one condition")
    return node


# --- how much a condition says ------------------------------------------------------------

STRONG_TEXT = 18  # letters and digits in a text that does not name the product
_LONG_PLAIN_TEXT = 30  # a sentence, not a name
_PLAIN_TEXT = re.compile(r"[\w\s.,:&!®™©()'-]+")
_FILE = re.compile(r"\w\.(?:js|css|php|aspx?|axd|jsp|cgi|png|svg|ico|gif|jpe?g|html?)\b", re.I)


def _text(leaf: Node) -> str:
    """The literal text of a leaf; of a regular expression, what is left without its
    syntax, and the least of its alternatives."""
    if leaf[0] == "re":
        ways = re.sub(r"\(\?[a-z:]+\)?|\\[a-zA-Z]|[\\^$*+?(){}\[\]]", "", str(leaf[2])).split("|")
        return min(ways, key=weight)
    return str(leaf[2])


def weight(text: str) -> int:
    """Letters and digits; a Chinese, Japanese or Korean character counts as three."""
    return sum(3 if ord(c) > 0x2E80 else 1 for c in text if c.isalnum())


@dataclass(frozen=True)
class Names:
    """How a text can name a product, in plain letters and digits."""

    own: frozenset[str]  # each of these is enough: the whole name, a word only it has
    words: frozenset[str]  # every word of the name, the vendor's too


_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_WHOLE_TITLE = re.compile(r"<title>[^<>]+</title>", re.I)


def _holds_word(leaf: Node, words: Iterable[str]) -> bool:
    """Whether one of ``words`` starts a word of the text: "nconf" is not in "mainconf"."""
    text = _text(leaf)
    pieces = [plain(piece) for piece in re.split(r"[^A-Za-z0-9]+", _CAMEL.sub(" ", text))]
    starts = {0}
    for piece in pieces:
        starts.add(max(starts) + len(piece))
    whole = plain(text)
    return any(whole.startswith(word, start) for start in starts for word in words)


def _named_in(leaf: Node, names: Names) -> bool:
    """Whether a text names the product. The vendor's name, or a word that other
    products have too, is enough in a whole title or a long text only."""
    if _holds_word(leaf, names.own):
        return True
    text = _text(leaf)
    long = weight(text) >= STRONG_TEXT or _WHOLE_TITLE.fullmatch(text) is not None
    return long and _holds_word(leaf, names.words)


def _named_together(node: Node, names: Names) -> bool:
    """Whether the texts of an ``all`` hold every word of the name between them."""
    texts = [leaf for leaf in node[1:] if leaf[0] in ("has", "hasi", "re")]
    return len(names.words) > 1 and all(
        any(_holds_word(leaf, [word]) for leaf in texts) for word in names.words
    )


# A link to another site: that a page links to a product says nothing about the page.
_LINK = re.compile(
    r"(?:https?:)?//[^\s\"'<>]*|\bwww\.[^\s\"'<>]*"
    r"|\b(?:[\w-]+\.)+(?:com|org|net|cn|io|de|zone)/[^\s\"'<>]*",
    re.I,
)
_LINK_SYNTAX = re.compile(
    r"</?[a-z]\w*|\b(?:href|src|target|_?blank|_top|rel|noreferrer|noopener|class|style|title|alt"
    r"|name|content|align|center|display|none|text|decoration|color)\b",
    re.I,
)
_POWERED_BY = re.compile(r"\b(?:power(?:ed)?|made|generated|provided) (?:by|with)\b", re.I)
# Only where a file or folder lies: a picture of the product, or one folder with a plain name.
_PATH = re.compile(r"[\"'=(]?(?P<path>[\w.+~-]*/[\w./+~-]*|[\w+~-]+\.\w{2,4})[\"')]?")
_PICTURE = re.compile(r"\.(?:png|svg|ico|gif|jpe?g|bmp|webp)$", re.I)
_PLAIN_FOLDER = 10  # letters and digits one folder needs


def _is_elsewhere(leaf: Node) -> bool:
    """A link to the product's site, or a path that a page about the product, or a
    page of links with its picture, can hold just as well."""
    if leaf[1] not in ("body", "response"):
        return False
    text = str(leaf[2]) if leaf[0] != "re" else str(leaf[2]).replace("\\", "")
    if _LINK.search(text):
        if _POWERED_BY.search(text):
            return False
        rest = _LINK_SYNTAX.sub(" ", _LINK.sub(" ", text))
        return weight(rest) < STRONG_TEXT
    match = _PATH.fullmatch(text)
    if match is None:
        return False
    parts = [part for part in match["path"].split("/") if part]
    if _PICTURE.search(match["path"]):
        return len(parts) < 3
    return len(parts) == 1 and match["path"].endswith("/") and weight(parts[0]) < _PLAIN_FOLDER


# The start of a description, say: "content=\"Bamboo flooring". Where a page names the
# program that made it, the same words count.
_OPEN_CONTENT = re.compile(r"\s?content=[\"']?(?P<text>[^\"'<>=]+)", re.I)


def _made_by(leaf: Node) -> Node | None:
    """``leaf`` held against the page's generator tags, when it is only ``content="Name``."""
    if leaf[0] not in ("has", "hasi") or leaf[1] not in ("body", "response"):
        return None
    match = _OPEN_CONTENT.fullmatch(str(leaf[2]))
    return [leaf[0], "generator", match["text"].strip()] if match else None


# A name as another site shows it: the text of a picture, a tooltip, a link or a heading.
_MENTION = re.compile(
    r"""(?:(?:alt|title)=["']?|(?:<(?:a|b|br|div|em|h\d|i|li|p|span|strong|td))?>\s*)(?P<name>[\w\s.,:&!®™©()'-]+)"""
    r"""(?:["']|<(?:/\w*>?)?)?""",
    re.I,
)


def _is_mention(leaf: Node) -> bool:
    match = _MENTION.fullmatch(_text(leaf)) if leaf[1] in ("body", "response") else None
    return match is not None and weight(match["name"]) < _LONG_PLAIN_TEXT


# "penpotBuildDate", "UNIFI_OS_MANIFEST": from the program's own code, not a mention.
_CODE = re.compile(r"[\w.-]*(?:[a-z0-9][A-Z]|_)[\w.-]*")
_MORE_THAN_NAME = 5  # letters and digits besides the name


def _is_code(text: str, names: Names) -> bool:
    if _CODE.fullmatch(text) is None:
        return False
    inside = [len(name) for name in names.own | names.words if name in plain(text)]
    return bool(inside) and len(plain(text)) - max(inside) >= _MORE_THAN_NAME


def _is_name(leaf: Node, names: Names) -> bool:
    """A few plain words in the page, no markup and no file: perhaps only a mention."""
    text = _text(leaf)
    return (
        leaf[1] in ("body", "response")
        and weight(text) < _LONG_PLAIN_TEXT
        and not _is_code(text, names)
        and _POWERED_BY.search(text) is None
        and _PLAIN_TEXT.fullmatch(text) is not None
        and _FILE.search(text) is None
    )


def _total(leaves_: list[Node]) -> int:
    return sum(weight(_text(leaf)) for leaf in leaves_)


def _least(node: Node) -> list[Node]:
    """The texts of the way to match that says the least."""
    if node[0] == "any":
        return min((_least(child) for child in node[1:]), key=_total)
    if node[0] == "all":
        return [leaf for child in node[1:] for leaf in _least(child)]
    return [node] if node[0] in ("has", "hasi", "re") else []


def without(node: Node, wrong: list[str]) -> Node | None:
    """``node`` without the ways to match that need one of the texts in ``wrong``."""
    if node[0] in ("all", "any"):
        kept = [without(child, wrong) for child in node[1:]]
        some = [child for child in kept if child is not None]
        if not some or (node[0] == "all" and len(some) < len(kept)):
            return None
        return [node[0], *some]
    return None if node[0] in ("has", "hasi", "re") and node[2] in wrong else node


def naming(node: Node, names: Names) -> Node | None:
    """``node`` without the ways to match that do not name the product."""
    op = node[0]
    if op == "icon":
        return node
    if op == "any":
        ways = [way for way in (naming(child, names) for child in node[1:]) if way is not None]
        return ["any", *ways] if ways else None
    if op == "all":
        children = [(child, naming(child, names)) for child in node[1:]]
        if any(named == child for child, named in children) or _named_together(node, names):
            return node
        if any(named is not None for _, named in children):
            return ["all", *(child if named is None else named for child, named in children)]
        return None
    return node if op in ("has", "hasi", "re") and _named_in(node, names) else None


def tighten(node: Node, names: Names) -> Node | None:
    """Leave out every way to match that says too little, and hold a name on its
    own against the page's title only. Never makes a condition wider.

    A page that lists other services ("Grafana", "Portainer") must not be taken
    for them, and "brand.js" or "outlook" can be on any page."""
    op = node[0]
    if op == "icon":
        return node
    if op == "any":
        ways = [way for way in (tighten(child, names) for child in node[1:]) if way is not None]
        if not ways:
            return None
        return ways[0] if len(ways) == 1 else ["any", *ways]
    if op in ("has", "hasi", "re"):
        if weight(_text(node)) < MIN_LITERAL - 1 or _is_mention(node) or _is_elsewhere(node):
            return None
        made_by = _made_by(node)
        if made_by is not None:
            return made_by if _named_in(made_by, names) else None
        if not _named_in(node, names):
            strong = weight(_text(node)) >= STRONG_TEXT and not _is_name(node, names)
            return node if strong else None
        return [op, "title", node[2]] if _is_name(node, names) else node
    if op == "all":
        children = [(child, tighten(child, names)) for child in node[1:]]
        if any(tight == child for child, tight in children):
            return node  # one part is enough on its own, the others only narrow it
        least = _least(node)
        says = [leaf for leaf in least if not _is_elsewhere(leaf) and _made_by(leaf) is None]
        if _total(says) >= STRONG_TEXT and not all(_is_name(leaf, names) for leaf in says):
            return node
        if any(tight is not None for _, tight in children):
            return ["all", *(child if tight is None else tight for child, tight in children)]
    return None


_OPEN_TITLE = re.compile(r"<title>\s*(?P<text>[^<>]*[A-Za-z0-9])\s*", re.I)


def whole_words(node: Node) -> Node:
    """``<title>Erxes`` is the start of a title: hold its last word to be a whole one."""
    if node[0] in ("any", "all"):
        return [node[0], *map(whole_words, node[1:])]
    if node[0] in ("has", "hasi") and node[1] in ("body", "response"):
        match = _OPEN_TITLE.fullmatch(node[2])
        if match is not None and "&" not in match["text"]:
            return ["all", node, [node[0], "title", match["text"]]]
    return node


# --- templates ---------------------------------------------------------------------------

_NOT_A_NAME = frozenset(
    [
        "access",
        "admin",
        "administration",
        "analytics",
        "and",
        "apache",
        "api",
        "application",
        "applications",
        "business",
        "center",
        "client",
        "cloud",
        "cms",
        "community",
        "connect",
        "console",
        "control",
        "dashboard",
        "data",
        "default",
        "detect",
        "detected",
        "detection",
        "device",
        "digital",
        "document",
        "edge",
        "enterprise",
        "exposed",
        "exposure",
        "file",
        "files",
        "finder",
        "for",
        "framework",
        "gateway",
        "google",
        "home",
        "host",
        "hosting",
        "ibm",
        "installation",
        "instance",
        "integrated",
        "interface",
        "internet",
        "login",
        "mail",
        "manage",
        "management",
        "manager",
        "media",
        "microsoft",
        "mobile",
        "monitor",
        "monitoring",
        "network",
        "networks",
        "office",
        "online",
        "open",
        "oracle",
        "page",
        "panel",
        "platform",
        "portal",
        "print",
        "printer",
        "pro",
        "product",
        "project",
        "remote",
        "router",
        "secure",
        "security",
        "server",
        "service",
        "services",
        "share",
        "site",
        "software",
        "storage",
        "store",
        "studio",
        "suite",
        "support",
        "system",
        "systems",
        "task",
        "technology",
        "test",
        "the",
        "time",
        "tool",
        "tools",
        "user",
        "version",
        "video",
        "virtual",
        "web",
        "webmail",
        "website",
        "webui",
        "wiki",
    ]
)


def plain(text: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


def words_of(name: str) -> set[str]:
    found = {word.lower() for word in re.findall(r"[A-Za-z0-9.]{3,}", name)}
    return found - _NOT_A_NAME


def names_of(name: str, cpe: str, common: Collection[str] = ()) -> Names:
    """A word of the name counts on its own unless it is the vendor's or in ``common``
    (the names of several products have it: "Cisco", "firewall")."""
    vendor, _, product = cpe.partition(":")
    words = words_of(name)
    apart = {*common, vendor.lower()} if len(words) > 1 else set()
    joined = [word for word in re.findall(r"[A-Za-z0-9.-]{3,}", name) if "-" in word]
    own = {plain(word) for word in [*(words - apart), *joined, name, product]}
    return Names(
        frozenset(n for n in own if len(n) >= 3 and n not in _NOT_A_NAME),
        frozenset(n for n in map(plain, words) if len(n) >= 3),
    )


COMMON = 3  # this many products with a word in their names make it say nothing on its own


def common_words(names: Iterable[str]) -> set[str]:
    products: dict[str, set[str]] = {}
    for name in names:
        for word in words_of(name):
            products.setdefault(word, set()).add(plain(name))
    return {word for word, having in products.items() if len(having) >= COMMON}


_SUFFIX = re.compile(
    r"\s*(?:[-:|]\s*)?\b(?:(?:exposed|detect(?:ed|ion|or)?|finder|log ?in|admin(?:istration)?|web"
    r"|user|control|management|panel|page|portal|interface|console|dashboard|default|version"
    r"|service|and|install(?:ation|er)?|technology|instance|discovery|public|sign-?in|exposure"
    r"|template|extractor|information|disclosure|welcome|webadmin|setup|configuration)\b[\s:|/-]*)+$",
    re.I,
)
# What a template says about the page after the name: "X - Unauthenticated Access".
_REMARK = re.compile(
    r"\s+[-:|]\s+[^-:|]*\b(?:exposure|disclosure|detect|found|unauthenticated|not configured|api"
    r"|panel|tech|web ui|interface|ui|console|webserver|device)\b[^-:|]*$",
    re.I,
)


def display_name(info: dict[str, Any], template_id: str) -> str:
    name = " ".join(str(info.get("name") or template_id).split())
    name = re.sub(r"^(?:detect(?:s|ion of)?|exposed|default)\s+", "", name, flags=re.I)
    shorter = _SUFFIX.sub("", _REMARK.sub("", name)).strip(" -:|/")
    return (shorter if len(shorter) >= 2 else name)[:80]


def cpe_name(info: dict[str, Any]) -> str:
    """``vendor:product`` as the template gives it, or ""."""
    cpe = str((info.get("classification") or {}).get("cpe") or "")
    if cpe.startswith("cpe:2.3:"):
        parts = re.split(r"(?<!\\):", cpe)
        if len(parts) > 4 and "*" not in parts[3:5]:
            return f"{parts[3]}:{parts[4]}"
    metadata = info.get("metadata") or {}
    vendor, product = metadata.get("vendor"), metadata.get("product")
    if isinstance(vendor, str) and isinstance(product, str):
        return f"{vendor}:{product}".lower().replace(" ", "_")
    return ""


@dataclass
class LeftOut:
    """``nuclei_left_out.txt``: what is not a program."""

    exact: set[str]
    prefixes: tuple[str, ...]
    kept: set[str]
    texts: dict[str, list[str]]  # one text a template goes by
    icons: dict[int, str]  # an icon of several products: the one recogniser it proves, or ""

    @classmethod
    def read(cls) -> LeftOut:
        path = Path(__file__).with_name("nuclei_left_out.txt")
        lines = [x.strip() for x in path.read_text(encoding="utf-8").splitlines()]
        ids = [x for x in lines if x and not x.startswith("#")]
        texts: dict[str, list[str]] = {}
        icons = {}
        for line in [x for x in ids if x.startswith("icon ")]:
            number, _, proves = line.removeprefix("icon ").partition(" = ")
            icons[int(number)] = proves
            ids.remove(line)
        for line in ids:
            template, bar, text = line.partition(" | ")
            if bar:
                texts.setdefault(template, []).append(text)
        ids = [x for x in ids if " | " not in x]
        return cls(
            {x for x in ids if x[0] != "+" and not x.endswith("*")},
            tuple(x[:-1] for x in ids if x.endswith("*")),
            {x[1:] for x in ids if x[0] == "+"},
            texts,
            icons,
        )

    def __contains__(self, recogniser_id: str) -> bool:
        if recogniser_id in self.kept:
            return False
        return recogniser_id in self.exact or recogniser_id.startswith(self.prefixes)


@dataclass
class Library:
    left_out: LeftOut = field(default_factory=LeftOut.read)
    rows: list[dict[str, Any]] = field(default_factory=list)
    dropped: collections.Counter[str] = field(default_factory=collections.Counter)
    common: set[str] = field(default_factory=set)


def _request_paths(request: dict[str, Any]) -> set[str]:
    out = set()
    for raw in request.get("path") or []:
        path = re.sub(r"^\{\{(?:BaseURL|RootURL)\}\}", "", str(raw))
        out.add(path or "/")
    return out


_REQUEST_KEYS = frozenset(
    [
        "method",
        "path",
        "matchers",
        "matchers-condition",
        "extractors",
        "redirects",
        "host-redirects",
        "max-redirects",
        "stop-at-first-match",
        "max-size",
        "headers",
        "threads",
    ]
)


def _check_request(request: dict[str, Any]) -> None:
    if str(request.get("method", "GET")).upper() not in ("GET", "HEAD"):
        raise Refused("not GET or HEAD")
    if set(request) - _REQUEST_KEYS:
        raise Refused("payload, body or raw request")
    if request.get("headers"):
        raise Refused("own request headers")
    if not request.get("matchers"):
        raise Refused("no matcher")


def convert(template: dict[str, Any], library: Library) -> None:
    """Add the recognisers of one template to ``library``."""
    template_id, info = str(template["id"]), template["info"]
    if template_id in library.left_out:
        library.dropped["not a program (nuclei_left_out.txt)"] += 1
        return
    cpe = cpe_name(info)
    names = names_of(display_name(info, ""), cpe, library.common)
    try:
        requests = template.get("http") or template.get("requests") or []
        if not requests or template.get("flow") or template.get("variables"):
            raise Refused("not a plain HTTP template")
        for request in requests:
            _check_request(request)
        if sum(len(r["matchers"]) for r in requests) > 50 and len(requests) == 1:
            _named(template_id, requests[0], library)
            return
        ways = []
        for request in requests:
            nodes = [_matcher(m) for m in request["matchers"]]
            every = request.get("matchers-condition") == "and"
            node = for_icons(flatten(["all" if every else "any", *nodes]))
            on_start_page = "/" in _request_paths(request)
            if not on_start_page:
                named = naming(node, names)
                if named is None:
                    raise Refused("other path, and no text that names the product")
                node = named
            right = without(node, library.left_out.texts.get(template_id, []))
            tight = None if right is None else tighten(right, names)
            if tight is None:
                raise Refused("says too little about the page")
            ways.append(tight)
    except Refused as why:
        library.dropped[str(why)] += 1
        return
    node = flatten(whole_words(["any", *ways]))
    library.rows.append(
        {"id": template_id, "name": display_name(info, template_id), "cpe": cpe, "when": node}
    )


def _named(template_id: str, request: dict[str, Any], library: Library) -> None:
    """The big collections: every named matcher is a recogniser of its own."""
    ways: dict[str, list[Node]] = {}
    for matcher in request["matchers"]:
        name = str(matcher.get("name") or "").strip()
        recogniser_id = f"{template_id}#{name}".replace(" ", "_")
        if recogniser_id in library.left_out:
            library.dropped["in a collection: not a program (nuclei_left_out.txt)"] += 1
            continue
        try:
            if not name:
                raise Refused("matcher without a name in a collection")
            names = names_of(name, "", library.common)
            named = naming(for_icons(flatten(_matcher(matcher))), names)
            if named is not None:
                named = without(named, library.left_out.texts.get(recogniser_id, []))
            tight = None if named is None else tighten(named, names)
            if tight is None:
                raise Refused("says too little about the page")
        except Refused as why:
            library.dropped[f"in a collection: {why}"] += 1
            continue
        ways.setdefault(name, []).append(tight)
    for name, nodes in ways.items():
        library.rows.append(
            {
                "id": f"{template_id}#{name}",
                "name": name if " " in name else name.replace("-", " ").replace("_", " ").strip(),
                "cpe": "",
                "when": flatten(whole_words(["any", *nodes])),
            }
        )


def read_templates(root: Path) -> Iterator[dict[str, Any]]:
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    for folder in FOLDERS:
        for path in sorted((root / "http" / folder).rglob("*.yaml")):
            if not set(path.parts) & set(SKIPPED_FOLDERS):
                yield yaml.load(path.read_text(encoding="utf-8"), Loader=loader)  # noqa: S506


def _names(template: dict[str, Any]) -> Iterator[str]:
    yield display_name(template["info"], str(template["id"]))
    for request in template.get("http") or template.get("requests") or []:
        matchers = request.get("matchers") or []
        if len(matchers) > 50:
            yield from (re.sub("[-_]", " ", str(m.get("name") or "")) for m in matchers)


def _without_icons(node: Node, wrong: set[int]) -> Node | None:
    if node[0] in ("any", "all"):
        kept = [child for child in (_without_icons(c, wrong) for c in node[1:]) if child]
        if not kept or (node[0] == "all" and len(kept) < len(node) - 1):
            return None
        return kept[0] if len(kept) == 1 else [node[0], *kept]
    if node[0] == "icon":
        hashes = [number for number in node[1:] if number not in wrong]
        return ["icon", *hashes] if hashes else None
    return node


def share_icons(library: Library) -> None:
    """An icon that several products have proves only what they have in common:
    "Joomla" for Joomla and Joomla JLeReview, nothing for Dahua and Lorex. The list
    says so where the names do not show it."""
    having: dict[int, list[dict[str, Any]]] = {}
    for row in library.rows:
        for number in {n for leaf in leaves(row["when"]) if leaf[0] == "icon" for n in leaf[1:]}:
            having.setdefault(number, []).append(row)
    wrong: dict[str, set[int]] = {}
    for number, rows in having.items():
        keys = {row["id"]: plain(row["name"]) for row in rows}
        shortest = min(keys.values(), key=len)
        if number in library.left_out.icons:
            right = {library.left_out.icons[number]}
        elif all(shortest in key for key in keys.values()):
            right = {i for i, key in keys.items() if key == shortest}
        else:
            right = set()
        if not right:
            library.dropped["icon of several products"] += 1
        for recogniser_id in keys.keys() - right:
            wrong.setdefault(recogniser_id, set()).add(number)
    rows = []
    for row in library.rows:
        node = _without_icons(row["when"], wrong.get(row["id"], set()))
        if node is None:
            library.dropped["only an icon that others have too"] += 1
        else:
            rows.append({**row, "when": flatten(node)})
    library.rows = rows


def build(root: Path) -> Library:
    templates = list(read_templates(root))
    library = Library(common=common_words(name for t in templates for name in _names(t)))
    for template in templates:
        convert(template, library)
    share_icons(library)
    library.rows.sort(key=lambda row: str(row["id"]))
    return library


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("checkout", type=Path, help="a clone of nuclei-templates")
    parser.add_argument("--out", type=Path, default=DATA_FILE)
    options = parser.parse_args()
    root: Path = options.checkout
    commit = subprocess.run(  # noqa: S603
        ["git", "-C", str(root), "rev-parse", "HEAD"],  # noqa: S607
        capture_output=True, text=True, check=True,
    ).stdout.strip()  # fmt: skip
    library = build(root)
    head = {"source": SOURCE, "commit": commit, "licence": "MIT", "recognisers": len(library.rows)}
    lines = [json.dumps(row, ensure_ascii=False, separators=(",", ":")) for row in library.rows]
    text = "\n".join([json.dumps(head), *lines]) + "\n"
    options.out.write_text(text, encoding="utf-8", newline="\n")
    licence = (root / "LICENSE.md").read_text(encoding="utf-8")
    (options.out.parent / "LICENSE.nuclei-templates").write_text(
        licence, encoding="utf-8", newline="\n"
    )
    print(f"{len(library.rows)} recognisers, {len(text.encode()) // 1024} KiB: {options.out}")
    for reason, count in library.dropped.most_common():
        print(f"  left out, {reason}: {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
