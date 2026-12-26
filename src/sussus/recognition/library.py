"""The library of recognisers: what the start page of a product looks like.

``library.jsonl`` is made by ``tools/import_nuclei.py`` from the Nuclei
templates (MIT, ``LICENSE.nuclei-templates``) and committed. Its first line
names the source and the commit. Every other line is one recogniser: an id, a
name, a CPE ``vendor:product`` when the template has one, and the condition an
answer must meet. **It holds no path**, so nothing in it can cause a request.

A condition is a list whose first item says what it is:

- ``["all", c, ...]``, ``["any", c, ...]``, ``["not", c]``
- ``["status", 200, ...]``: the status is one of these
- ``["has", part, text]``: the part holds the text; ``hasi`` ignores case
- ``["re", part, pattern]``: the pattern is found in the part
- ``["icon", hash, ...]``: an icon of the site has one of these hashes

``part`` is ``body``, ``title`` (of the page), ``header`` (every header, one per
line), ``response`` (headers and body) or the name of one header.
"""

from __future__ import annotations

import base64
import functools
import json
import re
import struct
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Protocol

DATA_FILE: Final = Path(__file__).with_name("library.jsonl")
MAX_PAGE: Final = 128 * 1024  # characters of a page that are looked at
WHOLE_PARTS: Final = frozenset({"body", "header", "response", "title"})
HEADER_PARTS: Final = frozenset(
    {"content-type", "location", "server", "set-cookie", "www-authenticate", "x-powered-by"}
)

_TITLE = re.compile(r"<title[^>]{0,200}>([^<]{0,500})", re.I)

type Condition = Sequence[Any]


class Answer(Protocol):
    """What is needed of an HTTP answer (``sussus.plugins.api.HttpResponse`` has it)."""

    @property
    def status(self) -> int: ...

    @property
    def headers(self) -> tuple[tuple[str, str], ...]: ...

    @property
    def body(self) -> bytes: ...


@dataclass(frozen=True, slots=True)
class Recogniser:
    id: str
    name: str
    cpe: str
    when: Condition


def _header_name(name: str) -> str:
    """``x-jenkins`` as Go writes it, which is what the templates were written against."""
    return "-".join(word.capitalize() for word in name.split("-"))


class Page:
    """One answer, cut into the parts the conditions ask for."""

    def __init__(self, answer: Answer) -> None:
        self.status = answer.status
        body = answer.body[: 4 * MAX_PAGE].decode("utf-8", "replace")[:MAX_PAGE]
        header = "\n".join(f"{_header_name(k)}: {v}" for k, v in answer.headers)[:MAX_PAGE]
        title = _TITLE.search(body)
        self._parts = {
            "title": title.group(1) if title else "",
            "body": body,
            "header": header,
            "response": f"{header}\n\n{body}",
        }
        for name in HEADER_PARTS:
            self._parts[name] = "\n".join(v for k, v in answer.headers if k.lower() == name)
        self._lowered: dict[str, str] = {}

    def part(self, name: str) -> str:
        return self._parts[name]

    def lowered(self, name: str) -> str:
        if name not in self._lowered:
            self._lowered[name] = self._parts[name].lower()
        return self._lowered[name]


def holds(condition: Condition, page: Page, icons: frozenset[int]) -> bool:
    op = condition[0]
    if op == "has":
        return condition[2] in page.part(condition[1])
    if op == "hasi":
        return condition[2] in page.lowered(condition[1])
    if op == "icon":
        return not icons.isdisjoint(condition[1:])
    if op == "status":
        return page.status in condition[1:]
    if op == "all":
        return all(holds(c, page, icons) for c in condition[1:])
    if op == "any":
        return any(holds(c, page, icons) for c in condition[1:])
    if op == "not":
        return not holds(condition[1], page, icons)
    if op == "re":
        return re.search(condition[2], page.part(condition[1])) is not None
    raise ValueError(f"unknown condition {op!r}")


def _mix(k: int) -> int:
    k = k * 0xCC9E2D51 & 0xFFFFFFFF
    return (k << 15 | k >> 17) * 0x1B873593 & 0xFFFFFFFF


def icon_hash(icon: bytes) -> int:
    """MurmurHash3 (32 bit, signed) of the icon in MIME base64: the "favicon
    hash" that Shodan introduced and the templates use."""
    data = base64.encodebytes(icon)
    whole = len(data) // 4 * 4
    h = 0
    for (k,) in struct.iter_unpack("<I", data[:whole]):
        h ^= _mix(k)
        h = ((h << 13 | h >> 19) * 5 + 0xE6546B64) & 0xFFFFFFFF
    if data[whole:]:
        h ^= _mix(int.from_bytes(data[whole:], "little"))
    h ^= len(data)
    h = (h ^ h >> 16) * 0x85EBCA6B & 0xFFFFFFFF
    h = (h ^ h >> 13) * 0xC2B2AE35 & 0xFFFFFFFF
    h ^= h >> 16
    return h - (1 << 32) if h & 0x80000000 else h


@functools.cache
def load() -> tuple[Recogniser, ...]:
    with DATA_FILE.open(encoding="utf-8") as lines:
        next(lines)  # where the file comes from
        rows = [json.loads(line) for line in lines]
    return tuple(Recogniser(r["id"], r["name"], r["cpe"], r["when"]) for r in rows)


def search(
    pages: Sequence[Page], icons: frozenset[int], recognisers: Iterable[Recogniser]
) -> list[Recogniser]:
    """The recognisers that hold for one of the pages, in the order given."""
    return [r for r in recognisers if any(holds(r.when, page, icons) for page in pages)]
