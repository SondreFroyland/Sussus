"""JavaScript libraries a web page loads, and their versions.

Reads GET / (at most ``MAX_PAGE``; a longer page is ``NoResult`` with what was found)
and the scripts it loads from the same service (at most eight, first 8 KB each). Those
may be named with the service's own absolute URL, as WordPress does; a site name that is
not in scope is another host to Sussus, and its scripts are not fetched. The check
recognises well-known libraries by their licence banner or by a version in the script
path (CDN layouts and versioned file names). Sussus never fetches scripts on other hosts
(they are outside scope) or a script path the web stage would refuse (a debug endpoint
such as ``/elmah.axd/test`` or ``/Trace.axd?clear=1``, or a path or parameter naming a
state-changing action): the page decides what it links to, not what Sussus requests.
Each library found is reported for the inventory and handed to the vulnerability
database (OSV/GitHub Advisory Database, CNA data), which produces the CVE findings.
"""

from __future__ import annotations

import re

from sussus.plugins.api import (
    AppliesTo,
    Component,
    Confidence,
    LocalizedText,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
    excluded_gap,
    own_path,
    path_refusal,
    plain_path,
    shown_path,
)

MAX_SCRIPTS = 8
MAX_PAGE = 1024 * 1024
_V = r"(\d{1,3}\.\d{1,3}\.\d{1,3}(?:-[0-9A-Za-z.]{1,20})?)"
# The tag's own src, quoted or bare as HTML minifiers write it: other attributes are
# stepped over with their values ("data-src", "onerror=\"this.src=x\""). No step passes the
# next "<script", so a page of nothing but tags is read once and not once per tag.
_SCRIPT_SRC = re.compile(
    r"""<script(?=[\s/])
    (?: [^<>"'] | <(?!script)
      | "(?:[^<"]|<(?!script)){0,2000}" | '(?:[^<']|<(?!script)){0,2000}' ){0,400}?
    (?<=[\s"'/]) src\s*=\s*
    (?: ["']([^"'<>\s]{1,300})["'] | ([^"'<>\s=`][^"'<>\s`]{0,299}) )""",
    re.I | re.X,
)

# npm package -> (banner pattern, names the package goes by in CDN paths)
LIBRARIES: dict[str, tuple[str, tuple[str, ...]]] = {
    "jquery": (r"jQuery (?:JavaScript Library )?v" + _V, ("jquery",)),
    "jquery-ui": (r"jQuery UI - v" + _V, ("jquery-ui", "jqueryui")),
    "bootstrap": (r"Bootstrap v" + _V, ("bootstrap", "twitter-bootstrap")),
    "angular": (r"AngularJS v" + _V, ("angular.js", "angularjs", "angular")),
    "vue": (r"Vue\.js v" + _V, ("vue",)),
    "moment": (r"//! version : " + _V, ("moment.js", "moment")),
    "underscore": (r"Underscore\.js " + _V, ("underscore.js", "underscore")),
    "lodash": (r"(?!)", ("lodash.js", "lodash")),  # its banner carries no version
    "handlebars": (r"handlebars v" + _V, ("handlebars.js", "handlebars")),
    "dompurify": (r"DOMPurify " + _V, ("dompurify",)),
    "knockout": (r"Knockout JavaScript library v" + _V, ("knockout",)),
}
_BANNERS = {name: re.compile(pattern) for name, (pattern, _) in LIBRARIES.items()}
_PATHS = {
    name: [
        re.compile(rf"/{re.escape(alias)}@{_V}/", re.I)  # jsDelivr, unpkg
        for alias in aliases
    ]
    + [re.compile(rf"/{re.escape(alias)}/{_V}/", re.I) for alias in aliases]  # cdnjs, Google
    + [re.compile(rf"(?:^|/){re.escape(name)}[-.]v?{_V}(?:\.slim)?(?:\.min)?\.js(?:$|\?)", re.I)]
    for name, (_, aliases) in LIBRARIES.items()
}


def from_path(path: str) -> tuple[str, str] | None:
    for name, patterns in _PATHS.items():
        for pattern in patterns:
            match = pattern.search(path)
            if match:
                return name, match.group(1)
    return None


def from_banner(text: str) -> tuple[str, str] | None:
    head = text[:8192]
    for name, pattern in _BANNERS.items():
        match = pattern.search(head)
        if match:
            return name, match.group(1)
    return None


def same_origin_path(src: str, ctx: ProbeContext) -> str | None:
    """The request path of a script on the scanned service itself, else None."""
    if src.startswith("//") or re.match(r"[a-zA-Z][a-zA-Z0-9+.-]{0,20}:", src):
        return own_path(ctx, src)  # None for another host or another scheme
    path = src.split("#", 1)[0]
    if not path.isascii() or not path:
        return None
    return path if path.startswith("/") else "/" + path.lstrip("./")


def refused(ctx: ProbeContext, path: str) -> bool:
    """Whether the web stage would refuse ``path`` (:func:`path_refusal`).

    It refuses a debug endpoint (``GET /elmah.axd/test`` writes an ELMAH entry,
    ``/Trace.axd?clear=1`` wipes the trace log, ``/actuator/heapdump`` writes a
    heap dump, Actuator's ``sessions?username=`` lists a user's sessions), a
    segment or parameter name that names a state-changing action, an action
    parameter whose value does, a path the engagement excludes, and one it
    cannot read."""
    return path_refusal(ctx, path) is not None


class WebJsLibraries(Plugin):
    meta = PluginMeta(
        id="web-js-libraries",
        name="JavaScript libraries loaded by the web page",
        category="web",
        severity=Severity.INFO,
        description=(
            "Inventory of well-known JavaScript libraries and versions the start page loads. "
            "Known vulnerabilities of these versions are reported as separate findings."
        ),
        remediation=(
            "Keep client-side libraries up to date and remove libraries the site no longer uses."
        ),
        references=(
            "https://owasp.org/www-project-top-ten/2017/A9_2017-Using_Components_with_Known_Vulnerabilities",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy"), ports=(80, 443, 8080, 8443)
        ),
        translations={
            "nb": LocalizedText(
                name="JavaScript-biblioteker som lastes av nettsiden",
                description=(
                    "Oversikt over utbredte JavaScript-biblioteker og versjoner som startsiden "
                    "laster inn. Kjente sårbarheter i disse versjonene rapporteres som egne funn."
                ),
                remediation=(
                    "Hold klientsidebibliotekene oppdatert, og fjern biblioteker nettstedet ikke "
                    "lenger bruker."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        page = await ctx.http("GET", "/", max_body=MAX_PAGE)
        if page.status != 200:
            return []
        found: dict[tuple[str, str], tuple[str, Confidence]] = {}
        read: dict[tuple[str, str], str] = {}  # the script whose banner told
        inline = from_banner(page.text)
        if inline:
            found[inline] = ("a licence banner in the page itself", Confidence.CONFIRMED)
        fetched = 0
        gap = f"GET / is longer than the {MAX_PAGE // 1048576} MB read" if page.truncated else ""
        held_back: list[str] = []  # scripts left out that might have named a library
        for src in dict.fromkeys(a or b for a, b in _SCRIPT_SRC.findall(page.text)):
            path = same_origin_path(src, ctx)
            if path is not None and not refused(ctx, path) and fetched < MAX_SCRIPTS:
                fetched += 1
                try:
                    script = await ctx.http("GET", path, max_body=8192)
                except OSError as exc:
                    # The page's own paths still name libraries; no more scripts are fetched.
                    gap = f"no answer to GET {shown_path(path)} ({type(exc).__name__})"
                    fetched = MAX_SCRIPTS
                    script = None
                banner = from_banner(script.text) if script and script.status == 200 else None
                if banner:
                    if banner not in found:
                        read[banner] = plain_path(path)
                        how = f"the licence banner of {shown_path(path)}"
                        found[banner] = (how, Confidence.CONFIRMED)
                    continue
            named = from_path(src)
            if named:
                found.setdefault(named, (f"the script path {src}", Confidence.PROBABLE))
            elif path is not None and path_refusal(ctx, path) == "excluded":
                held_back.append(path)
        observations = [
            Observation(
                summary=f"The page at / loads {name} {version} (identified by {how}).",
                excerpt=how,
                request="GET /" + (f" ; GET {read[lib]}" if lib in read else ""),
                confidence=confidence,
                discriminator=f"{name}@{version}",
                title=f"JavaScript library {name} {version}",
                component=Component("npm", name, version, how.rsplit(" ", 1)[-1]),
            )
            for lib, (how, confidence) in sorted(found.items())
            for name, version in (lib,)
        ]
        if gap := gap or excluded_gap(held_back):
            raise NoResult(gap, observations)
        return observations


PLUGIN = WebJsLibraries()
