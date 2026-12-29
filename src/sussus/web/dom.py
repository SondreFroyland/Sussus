"""DOM-based XSS with the contained browser (docs/web-app-testing.md section 5.10).

Each crawled HTML page that has script is loaded in ``BrowserSession`` with
markers where a page's own script can pick them up: the fragment, the
referrer and ``window.name`` in one visit, and each query parameter in a
visit of its own (one parameter changed, as for the GET probes). The value
is the inert element ``<M>``.

``SINK_HOOKS`` runs before the page's scripts and wraps the sinks that build
HTML or code (``innerHTML``/``outerHTML`` setters, ``insertAdjacentHTML``,
``document.write``, ``createContextualFragment``, ``eval``, ``Function``, string
``setTimeout``/``setInterval``); each call whose argument holds a marker is
noted. After the page settles, the DOM is searched for the element ``<M>``.

Confirmed: the element exists, so the page built markup from the source.
Probable: the marker reached an HTML sink with its ``<`` intact, or a code
sink at all, but no element appeared (the markup was cleaned later, say).

A page is ``visited`` only when each of its loads ended, was read, had the requests it
asked for and got the application's answer (not a 429, 502, 503 or 504): ``sussus diff``
closes a finding on it.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from sussus.findings.models import Confidence
from sussus.plugins.api import NOT_SERVED, PluginMeta, Severity
from sussus.web.checks import Seen, web_meta
from sussus.web.crawl import CrawlTarget
from sussus.web.model import Page
from sussus.web.reflect import new_marker

DOM = "web-xss-dom"
MAX_VISITS = 40  # browser page loads per target
CODE_SINKS = frozenset({"eval", "Function", "setTimeout", "setInterval"})

SINK_HOOKS = r"""(() => {
  const MARKER = /sus[a-z2-7]{10}/g;
  const hits = [];
  Object.defineProperty(window, "__sussusSinks", {value: hits});
  const note = (sink, value) => {
    try {
      const text = String(value);
      for (const m of text.match(MARKER) || []) {
        if (hits.length < 200) hits.push({sink: sink, marker: m, element: text.includes("<" + m)});
      }
    } catch (e) {}
  };
  const setter = (proto, prop) => {
    const d = proto && Object.getOwnPropertyDescriptor(proto, prop);
    if (!d || !d.set) return;
    Object.defineProperty(proto, prop, Object.assign({}, d, {
      set(value) { note(prop, value); return d.set.call(this, value); }
    }));
  };
  setter(Element.prototype, "innerHTML");
  setter(Element.prototype, "outerHTML");
  setter(window.ShadowRoot && ShadowRoot.prototype, "innerHTML");
  const method = (owner, name, sink, all) => {
    const original = owner && owner[name];
    if (typeof original !== "function") return;
    owner[name] = function (...args) {
      note(sink, all ? args.join("") : args[name === "insertAdjacentHTML" ? 1 : 0]);
      return original.apply(this, args);
    };
  };
  method(Element.prototype, "insertAdjacentHTML", "insertAdjacentHTML", false);
  method(Document.prototype, "write", "document.write", true);
  method(Document.prototype, "writeln", "document.write", true);
  method(Range.prototype, "createContextualFragment", "createContextualFragment", false);
  for (const name of ["setTimeout", "setInterval"]) {
    const original = window[name];
    window[name] = function (handler, ...rest) {
      if (typeof handler === "string") note(name, handler);
      return original.call(this, handler, ...rest);
    };
  }
  const realEval = window.eval;
  window.eval = function (code) { note("eval", code); return realEval(code); };
  const RealFunction = window.Function;
  const Wrapped = function (...args) {
    note("Function", args.join(","));
    return RealFunction(...args);
  };
  Wrapped.prototype = RealFunction.prototype;
  window.Function = Wrapped;
})();"""


# Evaluated after the page settled. It holds no marker: Playwright may run it
# through the wrapped eval or Function, which would note every marker it named.
# The answer is one JSON string whose length is checked in the page: the page
# can replace Array and JSON methods, but not ``typeof`` or a string's length,
# so it cannot hand the scanner more than 64 KiB (milestone 8 review: a page
# returned 200 MB through a replaced ``slice``).
INSPECT = """() => {
  const text = JSON.stringify({
    sinks: (window.__sussusSinks || []).slice(0, 200),
    elements: Array.from(new Set(Array.from(document.getElementsByTagName("*"),
      e => e.localName).filter(n => /^sus[a-z2-7]{10}$/.test(n)))).slice(0, 200),
  });
  return typeof text === "string" && text.length <= 65536 ? text : "";
}"""


class Visit(Protocol):
    status: int | None
    fetched: int
    refused: dict[str, int]
    ran_on: list[int]  # the status of each document, script and script request; 0: none
    error: str
    inspected: Any


class Browser(Protocol):
    async def visit(
        self,
        url: str,
        *,
        settle: float = ...,
        page_timeout: float = ...,
        referer: str | None = ...,
        page_script: str | None = ...,
        inspect: str | None = ...,
        budget: int | None = ...,
    ) -> Visit: ...


@dataclass(slots=True)
class DomResult:
    seen: list[Seen] = field(default_factory=list)
    visited: list[str] = field(default_factory=list)  # masked page URLs tested to the end
    visits: int = 0
    requests: int = 0
    errors: int = 0
    not_loaded: int = 0  # pages with script that were not loaded to the end
    stopped: str = ""  # "", "visits", "budget"

    def summary(self) -> dict[str, object]:
        return {
            "visited": self.visited,
            "visits": self.visits,
            "requests": self.requests,
            "errors": self.errors,
            "not_loaded": self.not_loaded,
            "stopped": self.stopped,
        }


def _parsed(inspected: object) -> dict[str, Any] | None:
    """INSPECT's JSON string as a dict, or None."""
    if not isinstance(inspected, str):
        return None
    try:
        data = json.loads(inspected)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def has_script(page: Page) -> bool:
    html = page.html
    if html is None or page.status >= 400:
        return False
    return bool(html.inline_scripts) or any(r.tag == "script" for r in html.resources)


async def dom_xss(
    browser: Browser,
    pages: Sequence[Page],
    target: CrawlTarget,
    *,
    request_budget: int,
    max_visits: int = MAX_VISITS,
    settle: float = 1.0,
    session: bool = False,
) -> DomResult:
    """``session``: the requests carry a login, and a 401 means that it has ended."""
    result = DomResult()
    unfinished: set[str] = set()  # masked URLs; two pages can share one (?id=<1>)
    found: set[str] = set()
    complete = True

    async def load(url: str, sources: dict[str, str], page: Page, **kw: Any) -> bool:
        """Whether to go on; ``complete`` turns False when this load says nothing."""
        nonlocal complete
        if result.visits >= max_visits:
            result.stopped = "visits"
            return False
        if result.requests >= request_budget:
            result.stopped = "budget"
            return False
        result.visits += 1
        # What is left of the budget caps this visit too (milestone 8 review:
        # one visit could fetch a whole page budget past the target's).
        left = request_budget - result.requests
        visit = await browser.visit(url, settle=settle, inspect=INSPECT, budget=left, **kw)
        result.requests += visit.fetched
        inspected = _parsed(visit.inspected)
        if visit.refused.get("budget") or any(s in (0, *NOT_SERVED) for s in visit.ran_on):
            complete = False
        if session and visit.status == 401:
            complete = False
        if visit.error or inspected is None:
            result.errors += 1
            complete = False
            return True
        _judge(inspected, sources, page, found, result)
        return True

    for page in pages:
        if not has_script(page):
            continue
        base = str(page.url)
        complete = True
        fragment, referrer, name = new_marker(), new_marker(), new_marker()
        sources = {fragment: "fragment", referrer: "referrer", name: "window.name"}
        ok = await load(
            f"{base}#<{fragment}>",
            sources,
            page,
            referer=f"{target.origin}{target.base_path}?sus=<{referrer}>",
            page_script=f"if (window === window.top) window.name = {json.dumps(f'<{name}>')};",
        )
        if not ok:
            break
        for key in sorted({k for k, _ in page.url.query}):
            marker = new_marker()
            url = str(page.url.with_param(key, f"<{marker}>"))
            if not await load(url, {marker: f"query parameter {key}"}, page):
                break
        if result.stopped:
            break
        if complete:
            result.visited.append(page.url.masked)
        else:
            result.not_loaded += 1
            unfinished.add(page.url.masked)
    result.visited = [url for url in result.visited if url not in unfinished]
    return result


def _judge(
    inspected: dict[str, Any],
    sources: dict[str, str],
    page: Page,
    found: set[str],
    result: DomResult,
) -> None:
    listed = inspected.get("elements")
    elements = {m for m in listed if isinstance(m, str)} if isinstance(listed, list) else set()
    sinks: dict[str, list[str]] = {}
    hits = inspected.get("sinks")
    for hit in hits if isinstance(hits, list) else []:
        if not isinstance(hit, dict):
            continue
        marker, sink = hit.get("marker"), str(hit.get("sink", ""))[:40]
        if marker in sources and (hit.get("element") is True or sink in CODE_SINKS):
            sinks.setdefault(str(marker), []).append(sink)
    for marker, source in sources.items():
        key = f"{page.url.path}#{source}"
        if key in found or (marker not in elements and marker not in sinks):
            continue
        found.add(key)
        via = ", ".join(sorted(set(sinks.get(marker, [])))) or "unknown"
        if marker in elements:
            summary = (
                f"The page's own script took the {source} and built markup from it: an "
                f"inert element placed there appeared in the DOM (sink: {via})."
            )
            confidence = Confidence.CONFIRMED
        else:
            summary = (
                f"The page's own script passed the {source}, unencoded, to {via}; no "
                "element appeared in the DOM."
            )
            confidence = Confidence.PROBABLE
        result.seen.append(
            Seen(key, page.url.masked, summary, f"source: {source}; sink: {via}", confidence)
        )


DOM_META: PluginMeta = web_meta(
    DOM,
    "DOM-based cross-site scripting (XSS)",
    Severity.MEDIUM,
    "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "CWE-79",
    "The page's own JavaScript takes a value the visitor's URL, referrer or window name "
    "controls and writes it to the page as HTML or runs it as code. Sussus loaded the page "
    "in a contained headless browser with an inert marker element in each of these places: "
    "confirmed means the element appeared in the page; probable means the marker reached a "
    "dangerous sink unencoded.",
    "Write untrusted values with textContent or setAttribute instead of innerHTML or "
    "document.write, never pass them to eval, Function or string timers, and enforce "
    "Trusted Types with a Content-Security-Policy.",
    (
        "DOM-basert cross-site scripting (XSS)",
        "Sidens eget JavaScript tar en verdi som besøkerens URL, referrer eller vindusnavn "
        "styrer, og skriver den inn i siden som HTML eller kjører den som kode. Sussus lastet "
        "siden i en innesluttet hodeløs nettleser med et uskadelig markørelement på hvert av "
        "disse stedene: bekreftet betyr at elementet dukket opp i siden; sannsynlig betyr at "
        "markøren nådde en farlig sink ukodet.",
        "Skriv upålitelige verdier med textContent eller setAttribute i stedet for innerHTML "
        "eller document.write, send dem aldri til eval, Function eller tidtakere med streng, "
        "og håndhev Trusted Types med en Content-Security-Policy.",
    ),
    ("https://owasp.org/www-community/attacks/DOM_Based_XSS",),
)
