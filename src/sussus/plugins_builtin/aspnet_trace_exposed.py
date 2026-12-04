"""ASP.NET application trace (trace.axd) readable by remote clients.

``<trace enabled="true" localOnly="false"/>`` in web.config (or a reverse proxy
on the same host, which makes every request local) lets anyone read
``/trace.axd``: the list of the application's recent requests with their
paths, times, status codes and verbs, and the physical application path. Each
row links to ``Trace.axd?id=N``, whose detail page shows that request's
cookies (session and authentication cookies), headers, form posts, session
state and server variables. ``Trace.axd?clear=1`` empties the log.

Only ``GET /trace.axd`` is sent, without a query string and without following
redirects; ``?clear=`` changes state and ``?id=`` is another user's request,
so neither is ever sent. When it answers with the trace, one control request
follows, to a path that does not exist and does not end in ``trace.axd``
(IIS and Mono serve the handler in any directory): a server that answers it
with the same page answers everything alike and is not reported. A finding
needs status 200 and two markers that are code literals (not translatable
resources) in both Microsoft's ``TraceHandler`` and Mono's: the link
``Trace.axd?clear=1`` and the class ``tracecontent``. The evidence keeps
counts only: rows listed, the "Remaining:" figure, whether a physical path is
shown. The paths in the rows are other users' requests and are not stored. A remote client denied by
``localOnly`` gets 403 "Trace Error"; on .NET Framework that page is also the
default configuration's answer and does not prove tracing is on, so it is not
reported. With tracing on and ``localOnly``, .NET Framework records the
denied request itself (one slot of ``requestLimit``), as it would any visitor's.

Sources: Microsoft reference source (.NET Framework 4.8)
``System.Web/Handlers/TraceHandler.cs``, ``Configuration/TraceSection.cs``,
``Util/Profiler.cs`` and ``System.Web.txt`` on
raw.githubusercontent.com/microsoft/referencesource (branch main); Mono
``mcs/class/System.Web/System.Web.Handlers/TraceHandler.cs`` at
mono-6.8.0.105 (read 2026-12-03; learn.microsoft.com was not reachable). Lab:
Mono 6.8 (Ubuntu 24.04) behind nginx, .145/.146. IIS itself was not run: the
markers come from Microsoft's source, not from a recording. Not covered: an
application in a virtual directory (``/app/trace.axd``); only the root is read.
"""

from __future__ import annotations

import re

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
)

PATH = "/trace.axd"
CONTROL_PATH = "/sussus-no-such-path/"
MAX_BODY = 256 * 1024
_CLEAR = re.compile(rb"trace\.axd\?clear=1", re.IGNORECASE)
_CONTENT = re.compile(rb"""class=["']?tracecontent""", re.IGNORECASE)
_ROW = re.compile(rb"trace\.axd\?id=\d+", re.IGNORECASE)
_REMAINING = re.compile(rb"Remaining:\s*(?:<[^>]{0,80}>\s*){0,4}(\d{1,6})", re.IGNORECASE)
_PHYSICAL = re.compile(rb"Physical Directory:\s*(?:<[^>]{0,80}>\s*){0,4}([^<&\s])", re.IGNORECASE)


def trace_list(body: bytes) -> dict[str, int | bool | None] | None:
    """Counts from a trace.axd list page, or None if ``body`` is not one."""
    if not _CLEAR.search(body) or not _CONTENT.search(body):
        return None
    remaining = _REMAINING.search(body)
    return {
        "rows": len(set(_ROW.findall(body))),
        "remaining": int(remaining[1]) if remaining else None,
        "physical_path": _PHYSICAL.search(body) is not None,
    }


class AspnetTraceExposed(Plugin):
    meta = PluginMeta(
        id="aspnet-trace-exposed",
        name="ASP.NET application trace readable remotely (trace.axd)",
        category="web",
        severity=Severity.HIGH,
        # The detail pages one link away hold other users' session cookies and
        # form posts.
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe=("CWE-215", "CWE-200"),
        description=(
            "ASP.NET application tracing is on and /trace.axd answers remote clients. It lists "
            "the application's recent requests and its physical path, and each entry links to "
            "a page with that request's cookies (including session and login cookies), "
            "headers, form fields (including passwords typed into forms), session state and "
            "server variables. Anyone who can reach the site can take over other users' "
            "sessions. Sussus read only the list and opened no entry."
        ),
        remediation=(
            'Switch tracing off in web.config (<trace enabled="false"/>) or at least keep '
            'localOnly="true" and make sure no proxy on the same host forwards requests to '
            'it. On production servers, <deployment retail="true"/> switches tracing off '
            "whatever the application sets. Treat the sessions and passwords the trace could "
            "show as exposed."
        ),
        references=(
            "https://raw.githubusercontent.com/microsoft/referencesource/main/System.Web/"
            "Handlers/TraceHandler.cs",
            "https://raw.githubusercontent.com/microsoft/referencesource/main/System.Web/"
            "Configuration/TraceSection.cs",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8080, 8443),
        ),
        translations={
            "nb": LocalizedText(
                name="ASP.NET-sporing kan leses utenfra (trace.axd)",
                description=(
                    "Sporing (tracing) er slått på i ASP.NET-applikasjonen, og /trace.axd svarer "
                    "klienter utenfra. Siden lister applikasjonens siste forespørsler og den "
                    "fysiske stien, og hver oppføring lenker til en side med forespørselens "
                    "informasjonskapsler (også sesjons- og påloggingskapsler), headere, "
                    "skjemafelt (også passord skrevet inn i skjemaer), sesjonsdata og "
                    "servervariabler. Alle som når nettstedet, kan overta andre brukeres "
                    "sesjoner. Sussus leste bare listen og åpnet ingen oppføring."
                ),
                remediation=(
                    'Slå av sporing i web.config (<trace enabled="false"/>), eller behold i '
                    'det minste localOnly="true" og sørg for at ingen proxy på samme vert '
                    "videresender forespørsler dit. På produksjonsservere slår <deployment "
                    'retail="true"/> av sporing uansett hva applikasjonen setter. Regn '
                    "sesjonene og passordene sporingen kunne vise som lekket."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("GET", PATH, max_body=MAX_BODY)
        found = trace_list(response.body) if response.status == 200 else None
        if found is None:
            return []
        control = await ctx.http("GET", CONTROL_PATH, max_body=MAX_BODY)
        if control.status == 200 and trace_list(control.body) is not None:
            return []  # answers everything alike
        rows = found["rows"]
        more = " (page cut off; there may be more)" if response.truncated else ""
        remaining = found["remaining"]
        return [
            Observation(
                summary=(
                    f"GET /trace.axd answered with the ASP.NET application trace, listing {rows} "
                    f"request{'' if rows == 1 else 's'}{more}. No entry was opened and the trace "
                    "was not cleared."
                ),
                excerpt=(
                    f"status: 200\nrequests listed: {rows}{more} (paths withheld)\n"
                    f"Remaining: {remaining if remaining is not None else 'not shown'}\n"
                    f"physical path shown: {'yes (withheld)' if found['physical_path'] else 'no'}"
                ),
                request=f"GET /trace.axd ; GET {CONTROL_PATH}",
                confidence=Confidence.CONFIRMED,
                redacted=True,
            )
        ]


PLUGIN = AspnetTraceExposed()
