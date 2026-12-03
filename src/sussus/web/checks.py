"""Level 1 page checks: pure functions over the pages of one crawled web target.

A page check gets the pages and nothing else (no context, no network) and
returns observations. ``run_page_checks`` turns them into findings keyed by
target, check and discriminator (docs/web-app-testing.md sections 4 and 7.1).
The metadata is a ``PluginMeta``, so the report shows the same fields and
translations as for the per-service checks.

Every check reports a weakness once per target and discriminator (a form, a
policy, a script URL), with the first page it was seen on and how many pages
showed it, so a header missing on 300 pages is one finding, not 300.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime

from sussus.findings.models import CvssMetric, Evidence, Finding, Reference
from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    PluginMeta,
    Severity,
    band,
)
from sussus.plugins.cvss import base_score
from sussus.plugins_builtin.http_insecure_cookie import InsecureCookie
from sussus.web.crawl import CrawlTarget
from sussus.web.model import Form, Page
from sussus.web.urls import normalize

_APPLIES = AppliesTo(services=("http", "https"), ports=(80, 443))


@dataclass(frozen=True, slots=True)
class Seen:
    """An observation of a page check, before it becomes a finding."""

    discriminator: str
    location: str  # masked URL of the first page it was seen on
    summary: str
    excerpt: str = ""
    confidence: Confidence = Confidence.CONFIRMED
    parameter: str = ""  # probes: the query parameter
    # A CVSS 3.1 base vector (without the prefix) for this observation when it is
    # worse than the check's own (a file actually read); severity follows it.
    cvss: str = ""
    request: str = ""  # probes: method and masked URL; "" means "GET <location>"


type Analyse = Callable[[Sequence[Page]], list[Seen]]


@dataclass(frozen=True, slots=True)
class PageCheck:
    meta: PluginMeta
    analyse: Analyse


def web_meta(
    id: str,
    name: str,
    severity: Severity,
    cvss: str,
    cwe: str,
    description: str,
    remediation: str,
    nb: tuple[str, str, str],
    references: tuple[str, ...] = (),
) -> PluginMeta:
    return PluginMeta(
        id=id,
        name=name,
        category="web",
        severity=severity,
        cvss_v31=f"CVSS:3.1/{cvss}" if cvss else "",
        cwe=(cwe,),
        description=description,
        remediation=remediation,
        references=references,
        applies_to=_APPLIES,
        translations={"nb": LocalizedText(name=nb[0], description=nb[1], remediation=nb[2])},
    )


# -- helpers ----------------------------------------------------------------------------


def _html_pages(pages: Sequence[Page]) -> list[Page]:
    return [p for p in pages if p.html is not None and p.status < 400]


def _short(text: str, limit: int = 200) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


@dataclass(slots=True)
class _Once:
    """Collects one observation per discriminator and counts the pages."""

    first: dict[str, Seen] = field(default_factory=dict)
    count: dict[str, int] = field(default_factory=dict)

    def add(self, seen: Seen) -> None:
        if seen.discriminator not in self.first:
            self.first[seen.discriminator] = seen
        self.count[seen.discriminator] = self.count.get(seen.discriminator, 0) + 1

    def result(self) -> list[Seen]:
        out = []
        for key, seen in self.first.items():
            n = self.count[key]
            if n > 1:
                summary = f"{seen.summary} Seen on {n} pages; the first is shown."
                seen = Seen(
                    key, seen.location, summary, seen.excerpt, seen.confidence, seen.parameter
                )
            out.append(seen)
        return out


def _forms(pages: Sequence[Page]) -> list[tuple[Page, Form]]:
    """Each distinct form once (by fingerprint), with the first page it is on."""
    found: dict[str, tuple[Page, Form]] = {}
    for page in _html_pages(pages):
        for form in page.forms:
            found.setdefault(form.fingerprint, (page, form))
    return list(found.values())


def _form_label(form: Form) -> str:
    action = form.action.masked if form.action else "(no usable action)"
    names = ", ".join(form.field_names[:12]) or "no named fields"
    return f"{form.method.upper()} {action} (fields: {names})"


# -- CSP -------------------------------------------------------------------------------


def _csp(page: Page) -> list[str]:
    """Enforced policies: headers, and <meta http-equiv> (which cannot set frame-ancestors)."""
    policies = [v for v in page.result.header_values("content-security-policy") if v.strip()]
    if page.html is not None:
        policies += [
            m.get("content", "")
            for m in page.html.meta
            if m.get("http-equiv", "").lower() == "content-security-policy" and m.get("content")
        ]
    return policies


def _directives(policy: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.split()
        if tokens:
            out.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return out


def csp_problems(policy: str) -> list[str]:
    """Weaknesses of one Content-Security-Policy value."""
    d = _directives(policy)
    problems = []
    script = d.get("script-src", d.get("default-src"))
    if script is None:
        problems.append("no script-src or default-src")
    else:
        nonce_or_hash = any(
            t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in script
        )
        strict = "'strict-dynamic'" in script
        if "'unsafe-inline'" in script and not nonce_or_hash:
            problems.append("'unsafe-inline' in script-src")
        if "'unsafe-eval'" in script:
            problems.append("'unsafe-eval' in script-src")
        wide = sorted({t for t in script if t in ("*", "data:", "http:", "https:")})
        if wide and not strict:
            problems.append(f"{' '.join(wide)} in script-src")
    if "object-src" not in d and "'none'" not in d.get("default-src", []):
        problems.append("no object-src")
    if "base-uri" not in d:
        problems.append("no base-uri")
    return problems


def _needs_csp(page: Page) -> bool:
    html = page.html
    return html is not None and bool(
        page.forms or html.inline_scripts or any(r.tag == "script" for r in html.resources)
    )


def analyse_csp(pages: Sequence[Page]) -> list[Seen]:
    once = _Once()
    for page in _html_pages(pages):
        if not _needs_csp(page):
            continue
        policies = _csp(page)
        if not policies:
            once.add(
                Seen(
                    "missing",
                    page.url.masked,
                    "A page with forms or scripts has no Content-Security-Policy.",
                )
            )
            continue
        # Several policies are all enforced: a weakness counts only if every one has it.
        problem_sets = [set(csp_problems(p)) for p in policies]
        common = sorted(set.intersection(*problem_sets))
        if common:
            once.add(
                Seen(
                    _digest(" ".join(policies)),
                    page.url.masked,
                    "The Content-Security-Policy is weak: " + "; ".join(common) + ".",
                    excerpt=_short(" | ".join(policies), 600),
                )
            )
    return once.result()


# -- framing ---------------------------------------------------------------------------


def analyse_clickjacking(pages: Sequence[Page]) -> list[Seen]:
    once = _Once()
    for page in _html_pages(pages):
        if not page.forms:
            continue
        headers = page.result
        framing = any(
            "frame-ancestors" in _directives(v)
            for v in headers.header_values("content-security-policy")
        )
        xfo = any(
            v.strip().lower() in ("deny", "sameorigin")
            for v in headers.header_values("x-frame-options")
        )
        if not framing and not xfo:
            once.add(
                Seen(
                    "",
                    page.url.masked,
                    "A page with a form can be framed by any site: no CSP frame-ancestors "
                    "and no X-Frame-Options DENY or SAMEORIGIN.",
                )
            )
    return once.result()


# -- forms ------------------------------------------------------------------------------

_TOKEN = re.compile(
    r"csrf|xsrf|^_token$|authenticity_token|requestverificationtoken|csrfmiddlewaretoken|"
    r"nonce|anti.?forgery|^__eventvalidation$",
    re.IGNORECASE,
)


def _strict_cookies(pages: Sequence[Page]) -> bool:
    """True when the site set cookies and every one has SameSite=Lax or Strict."""
    seen = False
    for page in pages:
        for header in page.result.header_values("set-cookie"):
            cookie = InsecureCookie.parse(header)
            if cookie is None or cookie.deletes:
                continue
            seen = True
            if cookie.samesite not in ("lax", "strict"):
                return False
    return seen


def analyse_csrf(pages: Sequence[Page]) -> list[Seen]:
    if _strict_cookies(pages):
        return []
    out = []
    for page, form in _forms(pages):
        if form.method != "post":
            continue
        hidden = [f for f in form.fields if f.type == "hidden" and f.name]
        if any(_TOKEN.search(f.name) for f in hidden):
            continue
        out.append(
            Seen(
                form.fingerprint,
                page.url.masked,
                f"A POST form has no hidden field that looks like an anti-CSRF token: "
                f"{_form_label(form)}.",
                confidence=Confidence.PROBABLE,
            )
        )
    return out


def analyse_cleartext(pages: Sequence[Page]) -> list[Seen]:
    out = []
    for page, form in _forms(pages):
        if form.has_password and page.url.origin.scheme == "http":
            out.append(
                Seen(
                    form.fingerprint,
                    page.url.masked,
                    f"A password field is on a page served over plain HTTP: {_form_label(form)}.",
                )
            )
        elif (
            page.url.origin.scheme == "https"
            and form.action is not None
            and form.action.origin.scheme == "http"
        ):
            out.append(
                Seen(
                    form.fingerprint,
                    page.url.masked,
                    f"A form on an HTTPS page submits over plain HTTP: {_form_label(form)}.",
                )
            )
    return out


_GOOD_AUTOCOMPLETE = frozenset({"new-password", "current-password", "off"})


def analyse_autocomplete(pages: Sequence[Page]) -> list[Seen]:
    out = []
    for page, form in _forms(pages):
        bad = [
            f.name or "(no name)"
            for f in form.fields
            if f.type == "password"
            and (f.autocomplete or "").strip().lower() not in _GOOD_AUTOCOMPLETE
        ]
        if bad:
            out.append(
                Seen(
                    form.fingerprint,
                    page.url.masked,
                    f"Password field(s) {', '.join(bad[:5])} without autocomplete "
                    f"new-password, current-password or off: {_form_label(form)}.",
                )
            )
    return out


# -- resources -------------------------------------------------------------------------

_ACTIVE = {
    ("script", "src"),
    ("iframe", "src"),
    ("frame", "src"),
    ("object", "data"),
    ("embed", "src"),
}


def analyse_mixed_content(pages: Sequence[Page]) -> list[Seen]:
    once = _Once()
    for page in _html_pages(pages):
        if page.url.origin.scheme != "https" or page.html is None:
            continue
        for res in page.html.resources:
            active = (res.tag, res.attr) in _ACTIVE or (
                res.tag == "link" and "stylesheet" in res.rel
            )
            if not active:
                continue
            url = normalize(res.url, page.base or str(page.url))
            if url is None or url.origin.scheme != "http":
                continue
            once.add(
                Seen(
                    f"{url.origin}{url.path}",
                    page.url.masked,
                    f"An HTTPS page loads a <{res.tag}> over plain HTTP: {url.masked}.",
                )
            )
    return once.result()


def analyse_sri(pages: Sequence[Page]) -> list[Seen]:
    once = _Once()
    for page in _html_pages(pages):
        if page.html is None:
            continue
        for res in page.html.resources:
            if res.tag != "script" or res.integrity:
                continue
            url = normalize(res.url, page.base or str(page.url))
            if url is None or url.origin == page.url.origin:
                continue
            once.add(
                Seen(
                    f"{url.origin}{url.path}",
                    page.url.masked,
                    f"A script from another origin is loaded without Subresource Integrity: "
                    f"{url.origin}{url.path}.",
                )
            )
    return once.result()


# -- session ids in URLs ----------------------------------------------------------------

_SESSION_PARAMS = frozenset(
    {
        "jsessionid",
        "phpsessid",
        "sid",
        "session",
        "sessionid",
        "session_id",
        "aspsessionid",
        "sessid",
    }
)
_PATH_SESSION = re.compile(r";(jsessionid|phpsessid|sessionid|sid)=", re.IGNORECASE)


def analyse_session_in_url(pages: Sequence[Page]) -> list[Seen]:
    once = _Once()
    for page in _html_pages(pages):
        for link in (page.url, *page.links):
            if link.origin != page.url.origin:
                continue
            names = [k for k, _ in link.query if k.lower() in _SESSION_PARAMS]
            match = _PATH_SESSION.search(link.path)
            if match:
                names.append(match.group(1))
            for name in names:
                once.add(
                    Seen(
                        name.lower(),
                        page.url.masked,
                        f"A link carries a session identifier ({name}) in the URL: "
                        f"{link.masked if not match else link.origin}.",
                        confidence=Confidence.PROBABLE,
                    )
                )
    return once.result()


# -- error pages -----------------------------------------------------------------------

ERROR_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern))
    for name, pattern in (
        ("Python traceback", r"Traceback \(most recent call last\)"),
        ("Werkzeug debugger", r"Werkzeug Debugger|The debugger caught an exception"),
        ("Django debug page", r"You're seeing this error because you have <code>DEBUG = True"),
        (
            "Java stack trace",
            r"(?:java|javax|org\.apache|org\.springframework)\.[\w.$]+(?:Exception|Error)\b"
            r"[^\n]{0,200}\n\s*at [\w.$]+\(",
        ),
        ("Spring Whitelabel error page", r"Whitelabel Error Page"),
        ("ASP.NET error page", r"Server Error in '[^']{0,100}' Application|System\.\w+Exception"),
        ("PHP error", r"<b>(?:Fatal error|Parse error|Warning)</b>:\s"),
        (
            "MySQL error",
            r"You have an error in your SQL syntax|mysqli?_[a-z_]+\(\)|SQLSTATE\[\w+\]",
        ),
        ("PostgreSQL error", r"pg_query\(\)|PG::\w+Error|unterminated quoted string at or near"),
        ("SQLite error", r"SQLite3::|sqlite3\.OperationalError|SQLITE_ERROR"),
        ("Oracle error", r"\bORA-\d{5}\b"),
        (
            "SQL Server error",
            r"Microsoft OLE DB Provider for|Unclosed quotation mark after the character string",
        ),
        ("Ruby on Rails error", r"ActionController::RoutingError|ActiveRecord::\w+"),
        ("Node.js stack trace", r"\n\s+at [\w.<>]+ \((?:/|[A-Za-z]:\\)[^)]{1,200}\.js:\d+:\d+\)"),
    )
)


def analyse_errors(pages: Sequence[Page]) -> list[Seen]:
    once = _Once()
    for page in pages:
        if not page.text and page.result.body:
            text = page.result.body[:65536].decode("utf-8", "replace")
        else:
            text = page.text[:262144]
        for name, pattern in ERROR_SIGNATURES:
            if pattern.search(text):
                once.add(
                    Seen(
                        name,
                        page.url.masked,
                        f"A response shows a {name} (HTTP {page.status}).",
                        # The signature only: the page itself holds paths and values.
                        excerpt=f"signature: {name}",
                    )
                )
    return once.result()


# -- DOM sinks in inline script -------------------------------------------------------------

_SOURCE = re.compile(
    r"location\.(?:hash|search|href)|document\.(?:URL|documentURI|referrer|baseURI)|"
    r"window\.name|\b(?:e|ev|evt|event|msg|message)\.data\b|URLSearchParams"
)
_SINK = re.compile(
    r"\.(?:innerHTML|outerHTML)\s*[+]?=|insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(|"
    r"\beval\s*\(|new\s+Function\s*\(|set(?:Timeout|Interval)\s*\(\s*[^\sf(]|"
    r"\.html\s*\(|\$\s*\(\s*(?:location|document\.|window\.name|decodeURI)"
)
_STATEMENT = re.compile(r"[;\n}{]")


def analyse_dom_sinks(pages: Sequence[Page]) -> list[Seen]:
    once = _Once()
    for page in _html_pages(pages):
        if page.html is None:
            continue
        for script in page.html.inline_scripts:
            for statement in _STATEMENT.split(script):
                if len(statement) > 2000:
                    continue
                if _SOURCE.search(statement) and _SINK.search(statement):
                    snippet = _short(statement)
                    once.add(
                        Seen(
                            f"{page.url.path}#{_digest(snippet)}",
                            page.url.masked,
                            "Inline script passes a value an attacker can control "
                            "(URL, referrer, window name or message) to a sink that "
                            "creates HTML or code, in one statement.",
                            excerpt=snippet,
                            confidence=Confidence.POSSIBLE,
                        )
                    )
    return once.result()


# -- the checks ------------------------------------------------------------------------------

PAGE_CHECKS: tuple[PageCheck, ...] = (
    PageCheck(
        web_meta(
            "web-form-no-csrf-token",
            "Form without an anti-CSRF token",
            Severity.MEDIUM,
            "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
            "CWE-352",
            "A form that changes state (method POST) carries no hidden field that looks like an "
            "anti-CSRF token, and the site's cookies are not all SameSite=Lax or Strict. Another "
            "site may then be able to submit the form in a logged-in user's browser. This is a "
            "pattern match: a single-page application can send its token in a header instead.",
            "Add a per-session or per-request anti-CSRF token to every state-changing form and "
            "check it on the server, and set SameSite=Lax or Strict on session cookies.",
            (
                "Skjema uten anti-CSRF-token",
                "Et skjema som endrer tilstand (method POST) har ikke noe skjult felt som ser ut "
                "som en anti-CSRF-token, og nettstedets cookies er ikke alle SameSite=Lax eller "
                "Strict. Et annet nettsted kan da kanskje sende inn skjemaet i nettleseren til en "
                "innlogget bruker. Dette er mønstergjenkjenning: en enkeltsideapplikasjon kan "
                "sende tokenet i en header i stedet.",
                "Legg en anti-CSRF-token per sesjon eller forespørsel i alle skjemaer som endrer "
                "tilstand, og sjekk den på serveren. Sett SameSite=Lax eller Strict på "
                "sesjonscookies.",
            ),
            (
                "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
            ),
        ),
        analyse_csrf,
    ),
    PageCheck(
        web_meta(
            "web-csp-weak",
            "Missing or weak Content-Security-Policy",
            Severity.LOW,
            "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            "CWE-693",
            "Pages with forms or scripts have no Content-Security-Policy, or one that still lets "
            "injected script run (unsafe-inline without a nonce or hash, unsafe-eval, wildcard "
            "sources) or leaves out object-src or base-uri. A policy limits the damage of a "
            "cross-site scripting flaw.",
            "Send a Content-Security-Policy with script-src limited to nonces or hashes (or "
            "'self'), object-src 'none' and base-uri 'none' or 'self'.",
            (
                "Manglende eller svak Content-Security-Policy",
                "Sider med skjemaer eller skript har ingen Content-Security-Policy, eller en som "
                "fortsatt lar injisert skript kjøre (unsafe-inline uten nonce eller hash, "
                "unsafe-eval, jokertegn) eller mangler object-src eller base-uri. En policy "
                "begrenser skaden av en XSS-svakhet.",
                "Send en Content-Security-Policy der script-src er begrenset til nonce eller "
                "hash (eller 'self'), object-src 'none' og base-uri 'none' eller 'self'.",
            ),
            (
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy",
            ),
        ),
        analyse_csp,
    ),
    PageCheck(
        web_meta(
            "web-clickjacking",
            "Page with a form can be framed (clickjacking)",
            Severity.LOW,
            "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
            "CWE-1021",
            "A page with a form sends neither a CSP frame-ancestors directive nor X-Frame-Options, "
            "so any site can show it in a hidden frame and trick a user into clicking it.",
            "Send Content-Security-Policy: frame-ancestors 'self' (or 'none'), and "
            "X-Frame-Options: DENY or SAMEORIGIN for older browsers.",
            (
                "Side med skjema kan rammes inn (clickjacking)",
                "En side med et skjema sender verken CSP frame-ancestors eller X-Frame-Options, "
                "så et hvilket som helst nettsted kan vise den i en skjult ramme og lure en "
                "bruker til å klikke på den.",
                "Send Content-Security-Policy: frame-ancestors 'self' (eller 'none'), og "
                "X-Frame-Options: DENY eller SAMEORIGIN for eldre nettlesere.",
            ),
        ),
        analyse_clickjacking,
    ),
    PageCheck(
        web_meta(
            "web-form-cleartext",
            "Password or form sent over plain HTTP",
            Severity.MEDIUM,
            "AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "CWE-319",
            "A password field is on a page served over plain HTTP, or a form on an HTTPS page "
            "submits to an http: URL. Anyone on the network path can read what is sent.",
            "Serve the whole application over HTTPS, redirect HTTP to HTTPS, and let every form "
            "action use https: (or a relative URL).",
            (
                "Passord eller skjema sendes over ukryptert HTTP",
                "Et passordfelt står på en side som serveres over ukryptert HTTP, eller et "
                "skjema på en HTTPS-side sendes til en http:-adresse. Alle på nettverksveien kan "
                "lese det som sendes.",
                "Server hele applikasjonen over HTTPS, send HTTP videre til HTTPS, og la alle "
                "skjemaer sendes til https: (eller en relativ adresse).",
            ),
        ),
        analyse_cleartext,
    ),
    PageCheck(
        web_meta(
            "web-mixed-content",
            "HTTPS page loads active content over HTTP",
            Severity.LOW,
            "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
            "CWE-319",
            "An HTTPS page loads a script, stylesheet or frame over plain HTTP. A network "
            "attacker can replace it; current browsers block it, which may break the page.",
            "Load every resource over HTTPS (or from the same origin with a relative URL).",
            (
                "HTTPS-side laster aktivt innhold over HTTP",
                "En HTTPS-side laster et skript, et stilark eller en ramme over ukryptert HTTP. "
                "En angriper på nettverket kan bytte det ut; dagens nettlesere blokkerer det, "
                "noe som kan ødelegge siden.",
                "Last alle ressurser over HTTPS (eller fra samme origin med en relativ adresse).",
            ),
        ),
        analyse_mixed_content,
    ),
    PageCheck(
        web_meta(
            "web-sri-missing",
            "Script from another origin without Subresource Integrity",
            Severity.INFO,
            "",
            "CWE-353",
            "A script is loaded from another origin without an integrity attribute. If that "
            "origin (a CDN) is compromised, the script runs with this site's privileges.",
            "Add integrity (and crossorigin) attributes to scripts from other origins, or host "
            "them yourself.",
            (
                "Skript fra en annen origin uten Subresource Integrity",
                "Et skript lastes fra en annen origin uten integrity-attributt. Blir den "
                "originen (et CDN) kompromittert, kjører skriptet med dette nettstedets "
                "rettigheter.",
                "Legg integrity- (og crossorigin-) attributter på skript fra andre origins, "
                "eller server dem selv.",
            ),
        ),
        analyse_sri,
    ),
    PageCheck(
        web_meta(
            "web-session-in-url",
            "Session identifier in a URL",
            Severity.MEDIUM,
            "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N",
            "CWE-598",
            "Links carry what looks like a session identifier in the URL. URLs end up in logs, "
            "browser history and Referer headers, where the session can be taken over.",
            "Keep session identifiers in cookies only (for Java: tracking-mode COOKIE; for PHP: "
            "session.use_only_cookies and session.use_trans_sid off).",
            (
                "Sesjons-ID i en URL",
                "Lenker har det som ser ut som en sesjons-ID i URL-en. URL-er havner i logger, "
                "nettleserhistorikk og Referer-headere, der sesjonen kan overtas.",
                "Hold sesjons-ID-er bare i cookies (Java: tracking-mode COOKIE; PHP: "
                "session.use_only_cookies på og session.use_trans_sid av).",
            ),
        ),
        analyse_session_in_url,
    ),
    PageCheck(
        web_meta(
            "web-error-disclosure",
            "Error page discloses internal details",
            Severity.LOW,
            "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "CWE-209",
            "A response shows a stack trace, a debug page or a database error. These reveal "
            "frameworks, file paths and queries that help an attacker, and often point to input "
            "that is not handled.",
            "Turn off debug mode in production and show a generic error page; log the details on "
            "the server only.",
            (
                "Feilside avslører interne detaljer",
                "Et svar viser en stakksporing, en feilsøkingsside eller en databasefeil. Slikt "
                "avslører rammeverk, filstier og spørringer som hjelper en angriper, og peker "
                "ofte på input som ikke håndteres.",
                "Slå av feilsøkingsmodus i produksjon og vis en generell feilside; logg "
                "detaljene bare på serveren.",
            ),
        ),
        analyse_errors,
    ),
    PageCheck(
        web_meta(
            "web-dom-xss-sink",
            "Possible DOM-based XSS: URL value passed to an HTML or code sink",
            Severity.LOW,
            "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            "CWE-79",
            "Inline script reads a value the visitor's URL, referrer, window name or a message "
            "controls and passes it, in the same statement, to a sink that creates HTML or code "
            "(innerHTML, document.write, eval and similar). This is a pattern match, not a "
            "proof: the value may be cleaned first.",
            "Use textContent or safe DOM APIs instead of HTML sinks, never eval input, and "
            "validate values from the URL; a Content-Security-Policy with Trusted Types blocks "
            "most of these sinks.",
            (
                "Mulig DOM-basert XSS: verdi fra URL-en sendes til en HTML- eller kodesink",
                "Innebygd skript leser en verdi som besøkerens URL, referrer, vindusnavn eller en "
                "melding styrer, og sender den i samme setning til en sink som lager HTML eller "
                "kode (innerHTML, document.write, eval og lignende). Dette er mønstergjenkjenning, "
                "ikke bevis: verdien kan bli renset først.",
                "Bruk textContent eller trygge DOM-API-er i stedet for HTML-sinker, kjør aldri "
                "input gjennom eval, og valider verdier fra URL-en; en Content-Security-Policy "
                "med Trusted Types blokkerer de fleste slike sinker.",
            ),
        ),
        analyse_dom_sinks,
    ),
    PageCheck(
        web_meta(
            "web-password-autocomplete",
            "Password field without an autocomplete hint",
            Severity.INFO,
            "",
            "CWE-522",
            "A password field has no autocomplete value of new-password, current-password or "
            "off. Password managers then cannot tell a login from a sign-up form, which leads "
            "users to weaker or reused passwords.",
            'Set autocomplete="current-password" on login forms and "new-password" on '
            "sign-up and change-password forms.",
            (
                "Passordfelt uten autocomplete-hint",
                "Et passordfelt mangler autocomplete-verdien new-password, current-password "
                "eller off. Passordbehandlere kan da ikke skille innlogging fra registrering, noe "
                "som fører til svakere eller gjenbrukte passord.",
                'Sett autocomplete="current-password" på innloggingsskjemaer og '
                '"new-password" på skjemaer for registrering og bytte av passord.',
            ),
        ),
        analyse_autocomplete,
    ),
)


def page_check_metas() -> dict[str, PluginMeta]:
    return {check.meta.id: check.meta for check in PAGE_CHECKS}


@dataclass(slots=True)
class PageCheckResult:
    findings: list[Finding] = field(default_factory=list)
    runs: dict[str, str] = field(default_factory=dict)  # check id -> "ran" or "error: ..."


def to_web_finding(
    meta: PluginMeta, target: CrawlTarget, ip: str, seen: Seen, now: datetime
) -> Finding:
    origin = target.origin
    vector = f"CVSS:3.1/{seen.cvss}" if seen.cvss else meta.cvss_v31
    score = base_score(vector) if vector else None
    severity = band(score) if seen.cvss and score is not None else meta.severity
    cvss = (
        (CvssMetric(version="3.1", vector=vector, base_score=score, source=f"plugin:{meta.id}"),)
        if score is not None
        else ()
    )
    return Finding(
        # Keyed by the origin's host, not the address: a name that moves to
        # another address is still the same application.
        id=Finding.new_id(origin.host, "tcp", origin.port, meta.id, seen.discriminator),
        host=ip,
        hostname=None if origin.is_ip else origin.host,
        port=origin.port,
        proto="tcp",
        plugin_id=meta.id,
        title=meta.name,
        severity=severity,
        severity_source=f"plugin {meta.id}" + (" (CVSS 3.1)" if score is not None else ""),
        cvss=cvss,
        cwe=meta.cwe,
        confidence=seen.confidence,
        evidence=Evidence(
            summary=seen.summary[:1000],
            excerpt=seen.excerpt[:4000],
            request=(seen.request or f"GET {seen.location}")[:500],
        ),
        description=meta.description,
        remediation=meta.remediation,
        references=tuple(Reference(url=u) for u in meta.references),
        web_target=target.label,
        location=seen.location,
        parameter=seen.parameter,
        first_seen=now,
        last_seen=now,
    )


def run_page_checks(
    pages: Sequence[Page],
    target: CrawlTarget,
    now: datetime,
    checks: Sequence[PageCheck] = PAGE_CHECKS,
) -> PageCheckResult:
    """Run every page check over ``pages``. A check that raises is recorded as an
    error and does not stop the others (it is our code, but input is hostile)."""
    result = PageCheckResult()
    answered = [p for p in pages if p.status > 0]
    if not answered:
        return result
    ip = answered[0].result.ip
    for check in checks:
        try:
            seen = check.analyse(answered)
        except Exception as exc:
            result.runs[check.meta.id] = f"error: {type(exc).__name__}"[:200]
            continue
        result.runs[check.meta.id] = "ran"
        result.findings += [to_web_finding(check.meta, target, ip, s, now) for s in seen]
    return result
