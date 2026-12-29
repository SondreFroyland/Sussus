"""A phpinfo() page is reachable.

phpinfo() output is recognised by the markup PHP itself generates
(ext/standard/info.c): ``<title>PHP x.y.z - phpinfo()</title>`` and
``<h1 class="p">PHP Version x.y.z</h1>``. The page lists environment
variables, paths, loaded modules and often secrets passed in the
environment, so the evidence keeps the PHP version, the size and a hash only.
"""

from __future__ import annotations

import re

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
    fingerprint,
)

PATHS = ("/phpinfo.php", "/info.php", "/php_info.php")
_VERSION = re.compile(r'<h1 class="p">PHP Version ([0-9][0-9A-Za-z.+~-]{0,39})</h1>')


class PhpInfo(Plugin):
    meta = PluginMeta(
        id="http-phpinfo",
        name="phpinfo() page exposed",
        category="web",
        severity=Severity.MEDIUM,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        cwe=("CWE-200",),
        description=(
            "A page that calls phpinfo() is reachable. It shows the exact PHP version and "
            "build, every loaded extension and its settings, file system paths, and the "
            "server's environment variables, which often include credentials and the addresses "
            "of internal services."
        ),
        remediation=(
            "Delete phpinfo() pages from production servers. If the information is needed, "
            "show it only to authenticated administrators."
        ),
        references=(
            "https://www.php.net/manual/en/function.phpinfo.php",
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
            "https://cwe.mitre.org/data/definitions/200.html",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8000, 8008, 8080, 8443, 8888),
        ),
        translations={
            "nb": LocalizedText(
                name="phpinfo()-side eksponert",
                description=(
                    "En side som kaller phpinfo(), er tilgjengelig. Den viser nøyaktig PHP-versjon "
                    "og bygg, alle innlastede utvidelser og innstillingene deres, filsystemstier "
                    "og serverens miljøvariabler, som ofte inneholder påloggingsinformasjon og "
                    "adressene til interne tjenester."
                ),
                remediation=(
                    "Slett phpinfo()-sider fra produksjonsservere. Hvis informasjonen trengs, vis "
                    "den bare til autentiserte administratorer."
                ),
            )
        },
    )

    @staticmethod
    def php_version(response: HttpResponse) -> str | None:
        """The PHP version when the response is phpinfo() output, else None."""
        if response.status != 200:
            return None
        text = response.text
        if "phpinfo()</title>" not in text:
            return None
        match = _VERSION.search(text)
        return match.group(1) if match else None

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
            version = self.php_version(response)
            if version is None:
                continue
            found.append(
                Observation(
                    summary=f"GET {path} answered 200 with phpinfo() output of PHP {version}.",
                    excerpt=(
                        f"PHP Version {version}; phpinfo() page, {len(response.body)} bytes read"
                        f"{' (truncated)' if response.truncated else ''}, "
                        f"sha256 {fingerprint(response.body)}; the rest is withheld."
                    ),
                    request=f"GET {path}",
                    confidence=Confidence.CONFIRMED,
                    discriminator=path,
                    redacted=True,
                )
            )
        return found


PLUGIN = PhpInfo()
