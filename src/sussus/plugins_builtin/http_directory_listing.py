"""Web server shows an auto-generated directory listing.

Requests ``/`` and five common directory names. A listing is recognised by the
literal markup the servers generate, not by the words "Index of" anywhere:

* Apache mod_autoindex: ``<title>Index of /...`` and ``<h1>Index of /...``
  (``<h1 id="indextitle">`` with an index stylesheet), plus a marker only the
  module writes: a column sort link (``?C=N;O=``) or ``Parent Directory</a>``;
* nginx autoindex: the same title and heading plus ``<a href="../">../</a>``.

A page with the "Index of /" title and heading but none of those markers is
not reported: anyone can write such a page by hand. The cost: an Apache
listing of the document root (no parent link) without fancy indexing (no sort
links) is missed; no lab recording shows that case.
IIS directory browsing is not recognised: no primary documentation shows its
markup and IIS cannot run in the Linux lab.
"""

from __future__ import annotations

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    HttpResponse,
    LocalizedText,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
)

PATHS = ("/", "/uploads/", "/files/", "/backup/", "/images/", "/static/")
HEADINGS = ("<h1>Index of /", '<h1 id="indextitle">Index of /')


class DirectoryListing(Plugin):
    meta = PluginMeta(
        id="http-directory-listing",
        name="Web server directory listing enabled",
        category="web",
        severity=Severity.MEDIUM,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        cwe=("CWE-548",),
        description=(
            "The web server generates a list of the files in a directory that has no index "
            "page. Anyone can browse the names (and fetch the content) of files that were never "
            "linked, such as backups, uploads and configuration files."
        ),
        remediation=(
            "Turn automatic directory indexes off (Apache: Options -Indexes; nginx: autoindex "
            "off; IIS: disable Directory Browsing) and put an index page or a 403 rule on "
            "directories that must stay reachable."
        ),
        references=(
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
            "https://httpd.apache.org/docs/2.4/mod/mod_autoindex.html",
            "https://nginx.org/en/docs/http/ngx_http_autoindex_module.html",
            "https://cwe.mitre.org/data/definitions/548.html",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8000, 8008, 8080, 8443, 8888),
        ),
        translations={
            "nb": LocalizedText(
                name="Katalogvisning aktivert på webserveren",
                description=(
                    "Webserveren genererer en liste over filene i en katalog som mangler "
                    "indeksside. Hvem som helst kan bla gjennom navnene på (og hente innholdet i) "
                    "filer det aldri er lenket til, som sikkerhetskopier, opplastede filer og "
                    "konfigurasjonsfiler."
                ),
                remediation=(
                    "Slå av automatisk katalogindeksering (Apache: Options -Indexes; nginx: "
                    "autoindex off; IIS: slå av Directory Browsing), og legg en indeksside eller "
                    "en 403-regel på kataloger som fortsatt må være tilgjengelige."
                ),
            )
        },
    )

    @staticmethod
    def listing_server(response: HttpResponse) -> str | None:
        """Which server generated this directory listing, or None when it is not one."""
        if response.status != 200:
            return None
        text = response.text
        if "<title>Index of /" not in text or not any(h in text for h in HEADINGS):
            return None
        if '<hr><pre><a href="../">../</a>' in text:
            return "nginx autoindex"
        if "?C=N;O=" in text or "Parent Directory</a>" in text:
            return "Apache mod_autoindex"
        return None  # the title and heading alone are not server-generated markup

    @staticmethod
    def entries(text: str) -> int:
        """Number of links in the listing, as a size hint for the evidence."""
        return max(text.count("<a href=") - 1, 0)

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        found: list[Observation] = []
        for path in PATHS:
            try:
                response = await ctx.http("GET", path)
            except OSError as exc:
                if not found:
                    raise
                # What the earlier paths showed stands.
                raise NoResult(f"no answer to GET {path} ({type(exc).__name__})", found) from exc
            server = self.listing_server(response)
            if server is None:
                continue
            found.append(
                Observation(
                    summary=(
                        f"GET {path} answered 200 with a directory listing ({server}, "
                        f"about {self.entries(response.text)} links)."
                    ),
                    excerpt=response.text[:600],
                    request=f"GET {path}",
                    confidence=Confidence.CONFIRMED,
                    discriminator=path,
                )
            )
        return found


PLUGIN = DirectoryListing()
