"""The web server shows the default page of a fresh installation.

``GET /`` is compared with literal markup from the servers' own default pages:

* Apache httpd: ``<h1>It works!</h1>`` (2.4 releases) or the newer
  ``<title>It works! Apache httpd</title>`` (docs/docroot/index.html);
* Debian and Ubuntu Apache packages: ``<title>Apache2 Debian Default Page``;
* nginx: ``<title>Welcome to nginx!</title>`` and ``<h1>Welcome to nginx!</h1>``;
* Apache Tomcat: the ROOT application's "successfully installed Tomcat".

Prose that merely contains "It works!" or "Welcome to nginx!" does not match.
IIS is not recognised: no primary documentation shows the markup of its
default page (iisstart.htm) and IIS cannot run in the Linux lab.
"""

from __future__ import annotations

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

# (server, alternatives: any one tuple whose markers are all present)
DEFAULT_PAGES = (
    ("Apache httpd", (("<h1>It works!</h1>",), ("<title>It works! Apache httpd</title>",))),
    (
        "Apache httpd (Debian/Ubuntu package)",
        (
            ("<title>Apache2 Debian Default Page: It works</title>",),
            ("<title>Apache2 Ubuntu Default Page: It works</title>",),
        ),
    ),
    ("nginx", (("<title>Welcome to nginx!</title>", "<h1>Welcome to nginx!</h1>"),)),
    ("Apache Tomcat", (("successfully installed Tomcat. Congratulations!",),)),
)


class DefaultPage(Plugin):
    meta = PluginMeta(
        id="http-default-page",
        name="Web server default page",
        category="web",
        # Informational: the page itself exposes nothing. It names the server
        # software and suggests an unmaintained or forgotten installation,
        # which is worth a look, not a vulnerability.
        severity=Severity.INFO,
        description=(
            "The web server answers with the default page of a fresh installation. The server "
            "is probably unused, forgotten or not yet configured, which often means it is also "
            "not patched or hardened, and the page identifies the server software."
        ),
        remediation=(
            "Remove the server if it is not needed. Otherwise replace the default page with "
            "the intended content (or an empty page) and review the rest of its configuration."
        ),
        references=(
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server",
            "https://tomcat.apache.org/tomcat-9.0-doc/security-howto.html",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8000, 8008, 8080, 8443, 8888),
        ),
        translations={
            "nb": LocalizedText(
                name="Standardside for webserver",
                description=(
                    "Webserveren svarer med standardsiden fra en ny installasjon. Serveren er "
                    "trolig ubrukt, glemt eller ennå ikke konfigurert, noe som ofte betyr at den "
                    "heller ikke har fått sikkerhetsoppdateringer eller er herdet, og siden "
                    "avslører hvilken serverprogramvare som kjører."
                ),
                remediation=(
                    "Fjern serveren hvis den ikke trengs. Ellers bør standardsiden erstattes med "
                    "det tiltenkte innholdet (eller en tom side), og resten av konfigurasjonen "
                    "gjennomgås."
                ),
            )
        },
    )

    @staticmethod
    def default_page(response: HttpResponse) -> str | None:
        """The server whose default page this is, or None."""
        if response.status != 200:
            return None
        text = response.text
        for server, alternatives in DEFAULT_PAGES:
            if any(all(m in text for m in markers) for markers in alternatives):
                return server
        return None

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("GET", "/")
        server = self.default_page(response)
        if server is None:
            return []
        return [
            Observation(
                summary=f"GET / answered 200 with the {server} default installation page.",
                excerpt=response.text[:400],
                request="GET /",
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = DefaultPage()
