"""The server advertises risky HTTP methods in its answer to OPTIONS.

Sends ``OPTIONS /`` only and reads the ``Allow`` header (RFC 9110 section
10.2.1) and the older ``Public`` header (RFC 2068 section 14.35). Listed PUT, DELETE,
TRACE, CONNECT or WebDAV methods (RFC 4918) are reported as *probable*: the
header is the server's claim, and authorisation may still refuse them. None
of these methods is ever sent.
"""

from __future__ import annotations

import re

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

RISKY = (
    "PUT",
    "DELETE",
    "TRACE",
    "CONNECT",
    # WebDAV, RFC 4918 section 9
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
)
# An RFC 9110 token (tchar), bounded.
_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}$")
MAX_TOKENS = 64


class RiskyMethods(Plugin):
    meta = PluginMeta(
        id="http-risky-methods",
        name="Risky HTTP methods advertised",
        category="web",
        severity=Severity.LOW,
        # A claim, not a test: high complexity (authorisation may still apply),
        # limited integrity impact (PUT/DELETE/WebDAV) or information (TRACE).
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
        cwe=("CWE-749",),
        description=(
            "The server's answer to OPTIONS lists methods beyond what a web site needs. PUT, "
            "DELETE and the WebDAV methods can let clients create, change or remove files when "
            "authorisation is missing; TRACE echoes requests back (cross-site tracing); CONNECT "
            "can turn the server into a proxy."
        ),
        remediation=(
            "Allow only the methods the application uses (normally GET, HEAD, POST and "
            "OPTIONS). Disable TRACE (Apache: TraceEnable Off) and WebDAV where it is not "
            "needed, and require authentication for any method that changes content."
        ),
        references=(
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods",
            "https://www.rfc-editor.org/rfc/rfc9110#section-10.2.1",
            "https://www.rfc-editor.org/rfc/rfc4918#section-9",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8000, 8008, 8080, 8443, 8888),
        ),
        translations={
            "nb": LocalizedText(
                name="Risikable HTTP-metoder annonsert",
                description=(
                    "Serverens svar på OPTIONS lister opp flere metoder enn et nettsted trenger. "
                    "PUT, DELETE og WebDAV-metodene kan la klienter opprette, endre eller slette "
                    "filer når autorisasjon mangler; TRACE sender forespørsler tilbake (cross-site "
                    "tracing); CONNECT kan gjøre serveren til en proxy."
                ),
                remediation=(
                    "Tillat bare metodene applikasjonen bruker (normalt GET, HEAD, POST og "
                    "OPTIONS). Slå av TRACE (Apache: TraceEnable Off) og WebDAV der det ikke "
                    "trengs, og krev autentisering for alle metoder som endrer innhold."
                ),
            )
        },
    )

    @staticmethod
    def advertised(response: HttpResponse) -> tuple[str, ...]:
        """The methods listed in Allow and Public, upper-cased, valid tokens only."""
        methods: list[str] = []
        for name in ("allow", "public"):
            for value in response.header_values(name):
                for part in value.split(",")[:MAX_TOKENS]:
                    token = part.strip().upper()
                    if _TOKEN.match(token) and token not in methods:
                        methods.append(token)
        return tuple(methods[:MAX_TOKENS])

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("OPTIONS", "/")
        if not (200 <= response.status < 300 or response.status == 405):
            return []
        methods = self.advertised(response)
        risky = [m for m in RISKY if m in methods]
        if not risky:
            return []
        dav = response.header("dav")
        if dav is not None:
            dav = "".join(c for c in dav[:80] if c.isascii() and c.isprintable())
        return [
            Observation(
                summary=(
                    f"OPTIONS / answered {response.status} and advertises {', '.join(risky)}"
                    + (" (WebDAV)" if dav is not None else "")
                    + ". Claimed by the server; the methods were not sent."
                ),
                excerpt=f"advertised: {', '.join(methods)}"
                + (f"\nDAV: {dav[:80]}" if dav is not None else ""),
                request="OPTIONS /",
                confidence=Confidence.PROBABLE,
            )
        ]


PLUGIN = RiskyMethods()
