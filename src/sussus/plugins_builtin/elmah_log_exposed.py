"""ELMAH error log readable by remote clients.

ELMAH (classic, System.Web) and ElmahCore (ASP.NET Core) keep every unhandled
exception of an application with the request that caused it: the message, the
user, the host, and on the detail pages the cookies (session and login
cookies), the query string, form fields and server variables. Classic ELMAH
serves its list at ``/elmah.axd`` (Elmah.MVC at ``/elmah``) and refuses remote
clients unless ``allowRemoteAccess`` is set; ElmahCore serves it at ``/elmah``
to everyone unless ``OnPermissionCheck`` says otherwise.

Requests, each a GET without a query string, not retried, redirects not
followed: ``/elmah.axd`` first. Its list page is the finding; ELMAH's own 403
page ("You are attempting to access ELMAH from a remote machine") means ELMAH
is there and refuses remote clients, which is not reported. (IIS replaces that
body with its own 403 page, so there the denial is not recognised and
``/elmah`` is asked as well; it answers 404.) Otherwise
``/elmah``, read for Elmah.MVC's list (the same ELMAH page), ElmahCore 2.x's
application shell and ElmahCore 1.x's list. Nothing else is ever sent: not
``/test`` (it writes an entry even when access is denied, with any method),
not ``detail``, ``html``, ``xml``, ``json``, ``rss``, ``digestrss``,
``download``, ``about``, ``api/*``, ``exception/*`` (the server fetches a
Microsoft page) or ``status/*``, and no link found in the page. There is no
control request: on an ELMAH site every 404 is a log entry, and the markers
are code literals of the page chrome.

Markers come only from the fixed page chrome before the first
``<table id="ErrorLog"`` (or before ``No errors found.``): ElmahCore 1.x
writes error messages into the list unescaped, so everything after the table
start is attacker-controlled. Classic: the speed bar (``SpeedList`` with a
``/digestrss`` link and "Download the entire log as CSV") and the sentence
"Errors N to M of total T" before the table, or "No errors found."; the
footer "Powered by ELMAH, version" too unless the page was cut off. The
quoting and whitespace are matched loosely, so Elmah.AspNet 2.0 alpha's Razor
page passes. ElmahCore 1.x: its exact brand link before ``<h1 id="PageTitle">``.
ElmahCore 2.x: ``window.$elmah_root = "…/elmah"``, ``<div id="app"></div>``
and ``/js/app.<8 hex>.js`` (the bundle hash gives the release). The shell is
static, so these are searched in the whole body; that is why the list rules
are tried first and the shell rule refuses a body with an error table, "No
errors found." or ElmahCore 1.x's brand: a 1.x message carrying the shell's
markers cannot pass the list off as the data-less shell (and drop the
stored-XSS warning).

Three things are read after the table start, as best effort: the detail links
in the table, the footer version (ElmahCore 1.x) and the log provider's
sentence (the last occurrence of each, which is the page's own). A 1.x message
can close the table early or add links, so the number of errors listed comes
from "Errors N to M" (M - N + 1); the counted links are only a fallback when
that sentence is missing, and the 1.x excerpt shows them with a note that
messages can forge them.

Verdict: 7.5 High whenever the list (or the ElmahCore 2.x shell, whose API
holds the same data) answers a remote client, whatever it holds. What the list
holds depends on who reached the application before this check, this scan
included: the engine runs a service's checks in id order, so on every HTTP
service ``aspnet-trace-exposed`` (``/trace.axd``) and, where it applies,
``docker-registry-open`` (``/v2/``) come first, and under the Nmap engine its -sV probes and version
scripts (``/nmaplowercheck<time>``, ``/HNAP1``, ``/evox/about``, POST ``/sdk``)
come before every check; the web stage runs after the checks. An ELMAH host
logs those 404s and 500s, and a rescan finds the earlier scan's entries. A 404
entry is not harmless either: it keeps the requester's cookies (a session and
a forms-authentication cookie sent with GET ``/favicon.ico`` were in the
entry's XML). So the verdict does not depend on the count: an empty log ("No
errors found.") is reported as High with a note that the next error will be
exposed, and a list that may hold only this scan's entries says so. (A 5.3
Medium for an empty log was dropped on 2026-12-04: a default scan could not
reach it, and a first scan would have said Medium and every rescan High.) The
empty-log recording (``172.28.0.166_8080_empty.json``) was made with the
connect engine, no ``web:`` stage and a profile that ran no other check on
port 8080; the default-scan recording
(``172.28.0.166_8080_after-other-checks.json``) shows two such entries.

Evidence: counts, the version, the log provider's name if it is one of
ELMAH's nine built-in names, and fixed literals. Never the title or heading
(application and machine name), hosts, messages, users, types, dates, error
ids, links or the server's time zone.

Side effects (decision log): the list request writes nothing (classic 200 and
403, ElmahCore 1.x and 2.x; verified on Mono and Kestrel). But on an ElmahCore
or Elmah.MVC host ``GET /elmah.axd`` is a 404 that ELMAH logs, as it logs any
404 a scanner causes; a default Elmah.MVC install that refuses remote access
logs one ThreadAbortException per ``GET /elmah`` on Mono (not on IIS and .NET
Framework 4.8); an ElmahCore host whose ``OnPermissionCheck`` refuses without an
authentication scheme logs one InvalidOperationException. ErrorMail or
ErrorTweet may forward such entries. At most two entries per host and scan,
never error content.

Not covered: applications in a virtual directory or behind a path base
(``/app/elmah.axd``, ``/app/elmah``), custom handler paths,
``elmah.mvc.route`` or ``options.Path``, and elmah.io (a cloud service).

Sources: ELMAH v1.2-sp2 (``ErrorLogPageFactory.cs``, ``ErrorLogPage.cs``,
``PoweredBy.cs``, ``SpeedBar.cs``, ``RemoteAccessError.htm``), Elmah.MVC
v2.1.2, ElmahCore tags 1.2.7 and 2.0.0-2.1.2 (``ErrorLogMiddleware.cs``,
``index.html``; the NuGet packages' DLLs for the bundle hashes), the
elmah.github.io "Securing Error Log Pages" page. Lab: ELMAH 1.2.2 and
Elmah.MVC 2.1.2 on Mono 6.8 behind nginx, ElmahCore 2.1.2 (and 1.2.7 once)
on ASP.NET Core 8, .161-.165. IIS 10 and .NET Framework 4.8 (Windows Server
2022 containers on a GitHub runner, 2026-12-04): open classic and Elmah.MVC
lists High, denied and local-only ones silent; IIS logs only managed 404s
(``.aspx``) into ELMAH, and ``GET /trace.axd`` with tracing off as a 403.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    HttpResponse,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
)

AXD = "/elmah.axd"
ROUTE = "/elmah"
MAX_BODY = 512 * 1024

# The nine providers that ship with ELMAH 1.2 (ErrorLog.Name constants). Any other
# name is the application's own (ErrorLog.Name defaults to the type name) and is
# withheld.
PROVIDERS = frozenset(
    {
        "Microsoft Access Error Log",
        "In-Memory Error Log",
        "MySQL Server Error Log",
        "Oracle Error Log",
        "PostgreSQL Error Log",
        "SQLite Error Log",
        "Microsoft SQL Server Error Log",
        "SQL Server Compact Error Log",
        "XML File-Based Error Log",
    }
)
# ElmahCore 2.x: the app bundle's hash in index.html, per release (git tags and
# the DLLs in the NuGet packages).
BUNDLES = {
    "1678c040": "2.0.0",
    "97458985": "2.0.1-2.0.4",
    "882d8998": "2.0.5",
    "2c979763": "2.0.6-2.1.2",
}

# The body comes from the target and the regexes run on the event loop, where the
# plugin timeout cannot interrupt them: every repetition is bounded, so a hostile
# body cannot make one backtrack quadratically.
_TABLE = re.compile(rb"""<table\s{1,20}id=["']?ErrorLog\b""", re.IGNORECASE)
_EMPTY = re.compile(rb"No errors found\.")
_SPEEDLIST = re.compile(rb"""id=["']?SpeedList\b""", re.IGNORECASE)
_DIGEST = re.compile(rb"""href=["'][^"'<>]{0,300}/digestrss["']""", re.IGNORECASE)
_DOWNLOAD = re.compile(rb"""title=["']Download the entire log as CSV["']""")
_STATS = re.compile(
    rb"Errors\s{1,40}([^\s<>]{1,40})\s{1,40}to\s{1,40}([^\s<>]{1,40})\s{1,40}of\s{1,40}"
    rb"total\s(?:([^()<>]{1,60}?)\s{0,40}\(page)?"
)
_FOOTER = re.compile(
    rb"Powered by\s{0,40}<a[^>]{0,300}>ELMAH</a>,\s{0,40}version\s{1,40}([0-9][0-9.]{0,30})"
)
_CORE_BRAND = re.compile(
    rb'<a class="brand" href="https://github\.com/ElmahCore/www">ELMAHCore</a>'
)
_PAGE_TITLE = re.compile(rb'<h1 id="PageTitle">')
_CORE_FOOTER = re.compile(
    rb"Powered by\s{0,40}<a[^>]{0,300}>ElmahCore</a>,\s{0,40}version\s{1,40}([0-9][0-9.]{0,30})"
)
_PROVIDER = re.compile(rb"This log is provided by the\s{1,40}([^<>]{1,100}?)\.?\s{0,40}<")
_DETAIL = re.compile(rb"""href=["']([^"'<>]{0,300}/detail\?id=[^"'<>&]{1,100})["']""")
_ROOT = re.compile(rb'window\.\$elmah_root = "([^"<>]{0,200})"')
_APP_DIV = re.compile(rb'<div id="app"></div>')
_BUNDLE = re.compile(rb"/js/app\.([0-9a-f]{8})\.js")
_DENIED_TITLE = re.compile(rb"<title>\s{0,40}Forbidden\s{0,40}</title>", re.IGNORECASE)
_DENIED_TEXT = re.compile(rb"You are attempting to access ELMAH from a remote machine")
# Group separators of N0 in any culture: , . ' U+00A0 U+202F U+2019, and spaces.
_ENTITIES = {
    "&nbsp;": " ",
    "&#160;": " ",
    "&#xa0;": " ",
    "&#8239;": " ",
    "&#x202f;": " ",
    "&#39;": "'",
    "&#x27;": "'",
    "&apos;": "'",
    "&#8217;": "'",
    "&rsquo;": "'",
}
_NUMBER = re.compile("[0-9][0-9,.' \u00a0\u202f\u2019]{0,39}")

Variant = Literal["classic", "core1", "core2"]


@dataclass(frozen=True, slots=True)
class ElmahPage:
    """What a list page (or the 2.x shell) shows, as counts and fixed literals."""

    variant: Variant
    version: str | None = None  # None: not shown (or the page was cut off)
    provider: str | None = None  # a built-in name, "other (withheld)", or None
    rows: int = 0  # distinct detail links in the table (page 1)
    first: int | None = None  # "Errors N to M of total T"
    last: int | None = None
    total: int | None = None
    empty: bool = False  # "No errors found."
    bundle: str | None = None  # 2.x app bundle hash
    path_base: bool = False  # 2.x: a path base precedes /elmah


def count(token: bytes | None) -> int | None:
    """A count printed with ``N0`` in any culture, or None if ``token`` is not one."""
    if token is None:
        return None
    try:
        text = token.decode("utf-8")
    except UnicodeDecodeError:
        # A page served in a single-byte encoding (responseEncoding="iso-8859-1"):
        # nb-NO's group separator is then the one byte 0xA0.
        text = token.decode("cp1252", "replace")
    text = text.strip()
    for entity, char in _ENTITIES.items():
        text = text.replace(entity, char)
    if not _NUMBER.fullmatch(text):
        return None
    return int(re.sub(r"[^0-9]", "", text))


def _chrome(body: bytes) -> tuple[bytes, int, bool] | None:
    """(the page before the error table, where the table starts, empty log), or None
    if there is neither the table nor "No errors found."."""
    table = _TABLE.search(body)
    empty = _EMPTY.search(body)
    if table is None and empty is None:
        return None
    if table is not None and (empty is None or table.start() < empty.start()):
        return body[: table.start()], table.start(), False
    assert empty is not None
    return body[: empty.start()], empty.start(), True


def _rows(body: bytes, start: int) -> int:
    end = body.find(b"</table>", start)
    table = body[start : end if end != -1 else len(body)]
    return len(set(_DETAIL.findall(table)))


def _last(pattern: re.Pattern[bytes], body: bytes) -> bytes | None:
    matches = pattern.findall(body)
    return matches[-1] if matches else None


def _last_at(pattern: re.Pattern[bytes], literal: bytes, body: bytes) -> bytes | None:
    """``pattern``'s group at the last occurrence of ``literal``, which starts it.
    One match instead of a findall: a body repeating the sentence (each try costs
    up to 40 x 100 x 40 steps) would otherwise hold the event loop for seconds."""
    pos = body.rfind(literal)
    found = pattern.match(body, pos) if pos != -1 else None
    return found[1] if found else None


def _provider(body: bytes) -> str | None:
    # The page's own sentence is in the footer, after every row.
    name = _last_at(_PROVIDER, b"This log is provided by the", body)
    if name is None:
        return None
    text = name.decode("utf-8", "replace").strip().rstrip(".").rstrip()
    return text if text in PROVIDERS else "other (withheld)"


def _version(raw: bytes | None) -> str | None:
    return raw.decode("ascii").rstrip(".") if raw else None


def _stats(chrome: bytes) -> tuple[int | None, int | None, int | None, bool]:
    """(N, M, T) of "Errors N to M of total T", and whether the sentence is there."""
    stats = _STATS.search(chrome)
    if stats is None:
        return None, None, None, False
    return count(stats[1]), count(stats[2]), count(stats[3]), True


def classic_list(body: bytes, truncated: bool) -> ElmahPage | None:
    """Classic ELMAH's list page (ELMAH 1.x, Elmah.MVC, Elmah.AspNet 2.0 alpha), or None."""
    cut = _chrome(body)
    if cut is None:
        return None
    chrome, start, empty = cut
    if _CORE_BRAND.search(chrome):
        return None  # ElmahCore 1.x, which borrows the same speed bar
    speed = _SPEEDLIST.search(chrome)
    if speed is None:
        return None
    end = chrome.find(b"</ul>", speed.end())
    bar = chrome[speed.end() : end if end != -1 else len(chrome)]
    if not _DIGEST.search(bar) or not _DOWNLOAD.search(bar):
        return None
    first, last, total, stated = _stats(chrome)
    if not empty and not stated:
        return None
    # The footer comes after the table; classic ELMAH encodes messages, so a row
    # cannot forge it, and the last match is the page's own.
    footer = _last(_FOOTER, body)
    if footer is None and not truncated:
        return None
    version = None if truncated else _version(footer)
    provider = None if truncated else _provider(body)
    if empty:
        return ElmahPage("classic", version, provider, total=0, empty=True)
    return ElmahPage(
        "classic",
        version,
        provider,
        rows=_rows(body, start),
        first=first,
        last=last,
        total=total,
    )


def core1_list(body: bytes, truncated: bool) -> ElmahPage | None:
    """ElmahCore 1.x's list page, or None."""
    cut = _chrome(body)
    if cut is None:
        return None
    chrome, start, empty = cut
    brand = _CORE_BRAND.search(chrome)
    title = _PAGE_TITLE.search(chrome)
    if brand is None or title is None or brand.start() > title.start():
        return None
    first, last, total, _ = _stats(chrome)
    version = None
    if not truncated and (shown := _version(_last(_CORE_FOOTER, body))):
        # The footer shows ElmahCore.dll's AssemblyVersion: 1.2.77.0 in release
        # 1.2.7 (a typo in its csproj), 1.2.3.0 in 1.2.3 and in 1.2.4.
        version = {"1.2.77.0": "1.2.7", "1.2.3.0": "1.2.3 or 1.2.4"}.get(shown, shown)
    provider = None if truncated else _provider(body)
    if empty:
        return ElmahPage("core1", version, provider, total=0, empty=True)
    return ElmahPage(
        "core1",
        version,
        provider,
        rows=_rows(body, start),
        first=first,
        last=last,
        total=total,
    )


def core2_shell(content_type: str | None, body: bytes) -> ElmahPage | None:
    """ElmahCore 2.x's application shell (index.html), or None."""
    if not (content_type or "").lower().startswith("text/html"):
        return None
    if _TABLE.search(body) or _EMPTY.search(body) or _CORE_BRAND.search(body):
        return None  # a list page: its messages may carry the shell's markers
    root = _ROOT.search(body)
    bundle = _BUNDLE.search(body)
    if root is None or bundle is None or not _APP_DIV.search(body):
        return None
    if not root[1].lower().endswith(b"/elmah"):
        return None
    hash_ = bundle[1].decode("ascii")
    return ElmahPage(
        "core2",
        version=BUNDLES.get(hash_),
        bundle=hash_,
        path_base=root[1].lower() != b"/elmah",
    )


def remote_denied(response: HttpResponse) -> bool:
    """ELMAH's own 403 page: installed, remote access refused."""
    return (
        response.status == 403
        and _DENIED_TITLE.search(response.body) is not None
        and _DENIED_TEXT.search(response.body) is not None
    )


def _html(response: HttpResponse) -> bool:
    return response.status == 200 and (response.header("content-type") or "").lower().startswith(
        "text/html"
    )


def _number(value: int | None) -> str:
    return "not shown" if value is None else str(value)


def _listed(page: ElmahPage) -> int | None:
    """Entries on the page from "Errors N to M", which is page chrome, or None.
    The detail links in the table are not used when this is known: ElmahCore 1.x
    writes messages unescaped, so one message can close the table early or add links."""
    if page.first is None or page.last is None or page.last < page.first:
        return None
    return page.last - page.first + 1


def observation(page: ElmahPage, path: str, request: str, truncated: bool) -> Observation:
    """The finding for a list page or shell, with counts and literals only."""
    if page.variant == "core2":
        version = page.version or "unknown"
        return Observation(
            summary=(
                f"GET {path} answered with ElmahCore's error log application (2.x, "
                f"release {version}) without asking who is calling. The same client can "
                "read the error list through its API, which holds the cookies, headers and "
                "server variables of the requests that failed. Sussus read only the page "
                "shell, which carries no data, and did not call the API: the number of "
                "errors is not known."
            ),
            excerpt=(
                f"status: 200\npath: {path}\nvariant: ElmahCore 2.x\n"
                f"version: {version} (app bundle {page.bundle})\n"
                f"path base before /elmah: {'yes (withheld)' if page.path_base else 'no'}\n"
                "errors: not visible without the API (not requested)"
            ),
            request=request,
            confidence=Confidence.CONFIRMED,
            redacted=False,
        )
    if page.variant == "core1":
        variant, log = "ElmahCore 1.x", "ElmahCore 1.x's error log"
    elif path == AXD:
        variant, log = "classic ELMAH", "classic ELMAH's error log"
    else:
        variant = "classic ELMAH via Elmah.MVC route"
        log = "classic ELMAH's error log (served through Elmah.MVC's route)"
    cut = " (page cut off; there may be more)" if truncated else ""
    links = ""  # ElmahCore 1.x: the detail links counted in the table
    if page.empty:
        listed = "none (the log is empty)"
        summary = (
            f"GET {path} answered with {log}. The log is empty for now, but remote "
            "clients may read it: the next error, with that request's cookies, query "
            "string, form fields and server variables, will be exposed."
        )
    else:
        n = _listed(page)
        if n is None:
            n = page.rows
            listed = f"{n} on page 1{cut}"
            if page.variant == "core1":
                listed += " (counted in the table, which error messages can forge)"
        else:
            # The stats sentence precedes the table: a cut-off body does not lower it.
            cut = " (page cut off)" if truncated else ""
            listed = f"{n} on page 1 (from the stats sentence)"
            if page.variant == "core1":
                differs = "" if page.rows == n else ", not what the stats sentence says"
                links = (
                    f"\ndetail links in the table: {page.rows}{differs} (error messages "
                    "can forge these)"
                )
        total = f" of {page.total} in all" if page.total is not None else ""
        summary = (
            f"GET {path} answered with {log}, listing {n} "
            f"error{'' if n == 1 else 's'}{total}{cut}. Each entry links to a page with "
            "that request's cookies, query string, form fields and server variables. "
            "No entry was opened. The count may include errors this scan caused (other "
            "checks' and Nmap's requests that the application logged), so the log may "
            "have been empty before the scan."
        )
    if page.variant == "core1":
        summary += (
            " ElmahCore 1.x writes error messages into this page unescaped (stored "
            "cross-site scripting): do not open it in a normal browser session."
        )
    version = page.version or ("not shown (page cut off)" if truncated else "not shown")
    if page.variant == "core1" and page.version:
        version += " (from the footer, best effort)"
    if page.empty:
        # The page has no stats sentence then, only "No errors found.".
        stats = 'page shows: "No errors found." (total 0)'
    else:
        stats = (
            f"Errors {_number(page.first)} to {_number(page.last)} of total {_number(page.total)}"
        )
    excerpt = (
        f"status: 200\npath: {path}\nvariant: {variant}\nversion: {version}\n"
        f"error log: {page.provider or 'not shown'}\n"
        f"errors listed: {listed}{links}\n"
        "messages, users, hosts and dates: withheld\n"
        f"{stats}\nlog empty: {'yes' if page.empty else 'no'}"
    )
    if not page.empty:
        excerpt += "\nerrors caused by this scan: may be included (other checks, Nmap probes)"
    return Observation(
        summary=summary,
        excerpt=excerpt,
        request=request,
        confidence=Confidence.CONFIRMED,
        redacted=True,
    )


class ElmahLogExposed(Plugin):
    meta = PluginMeta(
        id="elmah-log-exposed",
        name="ELMAH error log readable remotely",
        category="web",
        severity=Severity.HIGH,
        # The detail pages one link away hold other users' session cookies.
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe=("CWE-532", "CWE-200"),
        description=(
            "The application's ELMAH error log (classic ELMAH at /elmah.axd, Elmah.MVC or "
            "ElmahCore at /elmah) answers remote clients. Its list shows each error's "
            "message, user, host and time and the machine name; the detail pages one link "
            "away hold the failed requests' cookies (including other users' session and "
            "login cookies, enough to take over their sessions), query strings, form "
            "fields and server variables. ElmahCore 2.x serves the same data through its "
            "API (from 2.0.5 on also the request body of requests that failed). ElmahCore "
            "1.x also writes error messages into the list unescaped (stored cross-site "
            "scripting). Sussus read only the list (or the 2.x page shell) and opened no "
            "entry."
        ),
        remediation=(
            "Classic ELMAH: remove allowRemoteAccess from <elmah><security> or set it to "
            'false, and protect elmah.axd with <location path="elmah.axd"><system.web>'
            '<authorization> (allow an administrator role, deny users="*"); make sure no '
            "proxy on the same host makes remote requests local. Elmah.MVC: set "
            "elmah.mvc.requiresAuthentication to true with elmah.mvc.allowedRoles. "
            "ElmahCore: set OnPermissionCheck to require an authenticated administrator "
            "(the default lets everyone in), register authentication before UseElmah, and "
            "from 2.0.5 on consider LogRequestBody = false. ElmahCore 1.x: do not open the "
            "list in a normal browser session. Treat the cookies and sessions in the log "
            "as exposed: end those sessions and rotate any secrets the log showed."
        ),
        references=(
            "https://raw.githubusercontent.com/elmah/Elmah/v1.2-sp2/src/Elmah/"
            "ErrorLogPageFactory.cs",
            "https://raw.githubusercontent.com/elmah/elmah.github.io/master/a/"
            "securing-error-log-pages/index.html",
            "https://raw.githubusercontent.com/ElmahCore/ElmahCore/2.1.2/ElmahCore.Mvc/"
            "ErrorLogMiddleware.cs",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8080, 8443),
        ),
        translations={
            "nb": LocalizedText(
                name="ELMAH-feilloggen kan leses utenfra",
                description=(
                    "Applikasjonens ELMAH-feillogg (klassisk ELMAH på /elmah.axd, Elmah.MVC "
                    "eller ElmahCore på /elmah) svarer klienter utenfra. Listen viser "
                    "meldingen, brukeren, verten og tidspunktet for hver feil, i tillegg til "
                    "maskinnavnet; detaljsidene én lenke unna har informasjonskapslene til "
                    "forespørslene som feilet (også andre brukeres sesjons- og "
                    "påloggingskapsler, nok til å overta sesjonene deres), spørrestrenger, "
                    "skjemafelt og servervariabler. ElmahCore 2.x gir de samme dataene "
                    "gjennom API-et sitt (fra 2.0.5 også forespørselskroppen til forespørsler "
                    "som feilet). ElmahCore 1.x skriver dessuten feilmeldingene rett inn i "
                    "listen uten HTML-koding (lagret cross-site scripting). Sussus leste bare "
                    "listen (eller sideskallet i 2.x) og åpnet ingen oppføring."
                ),
                remediation=(
                    "Klassisk ELMAH: fjern allowRemoteAccess fra <elmah><security> eller "
                    'sett den til false, og beskytt elmah.axd med <location path="elmah.axd">'
                    "<system.web><authorization> (tillat en administratorrolle, nekt "
                    'users="*"); sørg for at ingen proxy på samme vert gjør eksterne '
                    "forespørsler lokale. Elmah.MVC: sett elmah.mvc.requiresAuthentication "
                    "til true med elmah.mvc.allowedRoles. ElmahCore: la OnPermissionCheck "
                    "kreve en innlogget administrator (standarden slipper alle inn), "
                    "registrer autentisering før UseElmah, og vurder LogRequestBody = false "
                    "fra 2.0.5. ElmahCore 1.x: ikke åpne listen i en vanlig nettlesersesjon. "
                    "Regn informasjonskapslene og sesjonene i loggen som lekket: avslutt "
                    "sesjonene og bytt ut hemmeligheter som sto i loggen."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        first = await ctx.http("GET", AXD, max_body=MAX_BODY)
        if _html(first) and (page := classic_list(first.body, first.truncated)):
            return [observation(page, AXD, f"GET {AXD}", first.truncated)]
        if remote_denied(first):
            return []  # ELMAH is there and refuses remote clients
        second = await ctx.http("GET", ROUTE, max_body=MAX_BODY)
        if second.status != 200:
            return []
        request = f"GET {AXD} ; GET {ROUTE}"
        found = None
        if _html(second):  # the lists first: a 1.x message can carry the shell's markers
            found = classic_list(second.body, second.truncated) or core1_list(
                second.body, second.truncated
            )
        if found is None:
            found = core2_shell(second.header("content-type"), second.body)
        if found is None:
            return []
        return [observation(found, ROUTE, request, second.truncated)]


PLUGIN = ElmahLogExposed()
