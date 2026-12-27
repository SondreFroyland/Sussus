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


def path_on_service(url: str, reference: str) -> str | None:
    """The path of ``reference`` (as the page at ``url`` wrote it) when it is on
    the same scheme, host and port, else ``None``. It may be one not to ask for.

    A program behind a proxy that ends HTTPS often does not know of the HTTPS: it answers
    with ``http://`` and the name and port it was asked by. That is the same service, and
    the path is asked for where ``url`` was."""
    try:
        here, there = urlsplit(url), urlsplit(urljoin(url, reference.strip()))
        ports = [part.port or _PORTS.get(part.scheme) for part in (here, there)]
    except ValueError:
        return None
    if there.scheme not in _PORTS or there.username is not None:
        return None
    if (here.scheme, there.scheme) == ("https", "http") and there.port in (None, ports[0]):
        ports[1] = there.port or _PORTS["https"]
    elif here.scheme != there.scheme:
        return None
    if (here.hostname, ports[0]) != (there.hostname, ports[1]):
        return None
    path = (there.path or "/") + (f"?{there.query}" if there.query else "")
    if len(path) > MAX_PATH or path.startswith("//") or not all("!" <= c <= "~" for c in path):
        return None
    return path


def same_service_path(url: str, reference: str) -> str | None:
    """``path_on_service``, when it may be requested."""
    path = path_on_service(url, reference)
    return None if path is None or request_refusal("http://page.invalid" + path) else path


def redirect_target(url: str, answer: Answer) -> str | None:
    """Where a redirect leads, when that is on the same service. Not to be asked for."""
    if answer.status not in REDIRECTS:
        return None
    targets = {value for name, value in answer.headers if name.lower() == "location"}
    return path_on_service(url, targets.pop()) if len(targets) == 1 else None


def redirect_path(url: str, answer: Answer) -> str | None:
    """Where a redirect leads, when that is on the same service and not refused."""
    target = redirect_target(url, answer)
    return None if target is None else same_service_path(url, target)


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
