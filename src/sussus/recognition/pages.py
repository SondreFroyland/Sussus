"""Which requests recognising a product may take: the start page, the redirects
it answers with, and the icon it names. The target decides what a page says, so
every address taken from one is held against the web stage's own gate."""

from __future__ import annotations

import re
from typing import Final
from urllib.parse import urljoin, urlsplit

from sussus.recognition.library import MAX_PAGE, Answer
from sussus.web.urls import request_refusal

REDIRECTS: Final = frozenset({301, 302, 303, 307, 308})
MAX_PATH: Final = 512  # what a check may request (``plugins.context.check_path``)
_PORTS = {"http": 80, "https": 443}
_LINK = re.compile(r"<link\b[^>]{1,1000}>", re.I)
# "icon" and "shortcut icon", not "apple-touch-icon" or "mask-icon": the known
# hashes are of the site's favicon.
_REL = re.compile(r"""\brel\s*=\s*["']?\s{0,5}(?:shortcut\s{1,5})?icon["'\s/>]""", re.I)
_HREF = re.compile(r"""\bhref\s*=\s*(?:"([^"]{1,500})"|'([^']{1,500})'|([^\s"'>]{1,500}))""", re.I)


def same_service_path(url: str, reference: str) -> str | None:
    """The path of ``reference`` (as the page at ``url`` wrote it) when it is on
    the same scheme, host and port and may be requested, else ``None``."""
    try:
        here, there = urlsplit(url), urlsplit(urljoin(url, reference.strip()))
        ports = [part.port or _PORTS.get(part.scheme) for part in (here, there)]
    except ValueError:
        return None
    if there.scheme not in _PORTS or there.username is not None:
        return None
    if (here.scheme, here.hostname, ports[0]) != (there.scheme, there.hostname, ports[1]):
        return None
    path = (there.path or "/") + (f"?{there.query}" if there.query else "")
    if len(path) > MAX_PATH or path.startswith("//") or not path.isascii():
        return None
    if any(c.isspace() for c in path) or request_refusal("http://page.invalid" + path):
        return None
    return path


def redirect_path(url: str, answer: Answer) -> str | None:
    """Where a redirect leads, when that is on the same service and not refused."""
    if answer.status not in REDIRECTS:
        return None
    targets = {value for name, value in answer.headers if name.lower() == "location"}
    return same_service_path(url, targets.pop()) if len(targets) == 1 else None


def icon_path(url: str, answer: Answer) -> str | None:
    """The first icon the page names on its own service."""
    page = answer.body[:MAX_PAGE].decode("utf-8", "replace")
    for tag in _LINK.findall(page)[:100]:
        href = _HREF.search(tag) if _REL.search(tag) else None
        if href is not None:
            path = same_service_path(url, next(g for g in href.groups() if g))
            if path is not None:
                return path
    return None
