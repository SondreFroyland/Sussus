"""Server status and management pages reachable without authentication.

A fixed list of interfaces, each recognised by the markup the software itself
generates. "Reachable" means 200 with those markers: a 401 or 403 (a login
prompt or an address restriction) is the protection working, not a finding.

* /server-status: Apache mod_status (``<title>Apache Status</title>``);
* /server-info: Apache mod_info (``<title>Server Information</title>``);
* /nginx_status: nginx stub_status (``Active connections:`` and
  ``server accepts handled requests``);
* /manager/html: Apache Tomcat Manager (``Tomcat`` and its own link to
  ``/manager/html/list``, built by HTMLManagerServlet).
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

# (path, interface, markers that must all be present)
PANELS = (
    (
        "/server-status",
        "Apache server-status (mod_status)",
        ("<title>Apache Status</title>", "<h1>Apache Server Status for "),
    ),
    (
        "/server-info",
        "Apache server-info (mod_info)",
        ("<title>Server Information</title>", "Apache Server Information</h1>"),
    ),
    (
        "/nginx_status",
        "nginx stub_status",
        ("Active connections:", "server accepts handled requests"),
    ),
    (
        "/manager/html",
        "Apache Tomcat Manager (can deploy applications)",
        # The title is localised; the link to the application list is not.
        ("Tomcat", "/manager/html/list"),
    ),
)


MANAGER = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class AdminPanel(Plugin):
    meta = PluginMeta(
        id="http-admin-panel",
        name="Server status or management page reachable without authentication",
        category="web",
        severity=Severity.MEDIUM,
        # Most hits are status pages: client addresses, requested URLs and the
        # full server configuration, but no control. A Tomcat Manager without
        # authentication lets anyone deploy code: it carries MANAGER (9.8).
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        cwe=("CWE-306", "CWE-200"),
        description=(
            "A server status or management interface answers without asking for "
            "authentication. Status pages reveal the server's configuration, its modules, the "
            "addresses of current clients and the URLs they request (including tokens in query "
            "strings); management interfaces let anyone change the server."
        ),
        remediation=(
            "Restrict status and management interfaces to administrator addresses and require "
            "authentication (Apache: Require ip/local in the <Location> block; nginx: allow/"
            "deny around stub_status; Tomcat: keep the Manager's localhost-only RemoteAddrValve "
            "or RemoteCIDRValve and its security constraints), or remove them."
        ),
        references=(
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/05-Enumerate_Infrastructure_and_Application_Admin_Interfaces",
            "https://httpd.apache.org/docs/2.4/mod/mod_status.html",
            "https://httpd.apache.org/docs/2.4/mod/mod_info.html",
            "https://nginx.org/en/docs/http/ngx_http_stub_status_module.html",
            "https://tomcat.apache.org/tomcat-9.0-doc/manager-howto.html",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8000, 8008, 8080, 8443, 8888),
        ),
        translations={
            "nb": LocalizedText(
                name="Status- eller administrasjonsside tilgjengelig uten autentisering",
                description=(
                    "Et status- eller administrasjonsgrensesnitt på serveren svarer uten å kreve "
                    "autentisering. Statussider avslører serverens konfigurasjon, modulene den "
                    "bruker, adressene til tilkoblede klienter og URL-ene de ber om (inkludert "
                    "tokens i spørrestrenger); administrasjonsgrensesnitt lar hvem som helst endre "
                    "serveren."
                ),
                remediation=(
                    "Begrens status- og administrasjonsgrensesnitt til administratoradresser og "
                    "krev autentisering (Apache: Require ip/local i <Location>-blokken; nginx: "
                    "allow/deny rundt stub_status; Tomcat: behold Manager-applikasjonens "
                    "RemoteAddrValve eller RemoteCIDRValve som bare slipper til localhost, og "
                    "Manager-applikasjonens security constraints), eller fjern dem."
                ),
            )
        },
    )

    @staticmethod
    def is_panel(response: HttpResponse, markers: tuple[str, ...]) -> bool:
        return response.status == 200 and all(m in response.text for m in markers)

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        found: list[Observation] = []
        for path, interface, markers in PANELS:
            try:
                response = await ctx.http("GET", path)
            except OSError as exc:
                if not found:
                    raise
                # What the earlier paths showed stands.
                raise NoResult(f"no answer to GET {path} ({type(exc).__name__})", found) from exc
            if not self.is_panel(response, markers):
                continue
            found.append(
                Observation(
                    summary=(
                        f"GET {path} answered 200 with the {interface} page, without "
                        "authentication."
                    ),
                    # The markers prove what it is; the page itself lists client
                    # addresses and requested URLs, which stay out of the report.
                    excerpt=f"HTTP {response.status}; markers found: {', '.join(markers)}",
                    request=f"GET {path}",
                    confidence=Confidence.CONFIRMED,
                    discriminator=path,
                    title=f"{interface} reachable without authentication",
                    cvss_v31=MANAGER if path == "/manager/html" else "",
                )
            )
        return found


PLUGIN = AdminPanel()
