"""Web applications and frameworks that announce their version (CMS, PHP).

Reads only GET /: the generator meta tag (WordPress, Drupal, Joomla, TYPO3)
and the X-Powered-By and X-Generator headers. A version a server announces is
a claim, so the inventory entry is "probable"; the CVE and end-of-life
findings that follow from it are "possible", like every version match.
CPE names were checked against the synced NVD data (2026-12-03).
"""

from __future__ import annotations

import re

from sussus.plugins.api import (
    AppliesTo,
    Component,
    Confidence,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
)

_V = r"(\d{1,3}\.\d{1,3}(?:\.\d{1,3}){0,2})"
_META = re.compile(r"""<meta\b[^>]{0,200}?\bname\s*=\s*["']generator["'][^>]{0,200}?>""", re.I)
_CONTENT = re.compile(r"""\bcontent\s*=\s*["']([^"'<>]{1,120})["']""", re.I)

# (pattern on the generator text or header value, CPE vendor:product as NVD writes it)
PRODUCTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^WordPress " + _V + r"$"), "wordpress:wordpress"),
    (re.compile(r"^Drupal " + _V + r"\b"), "drupal:drupal"),
    (re.compile(r"^Joomla! " + _V + r"\b"), "joomla:joomla\\!"),
    (re.compile(r"^TYPO3 CMS " + _V + r"\b"), "typo3:typo3"),
    (re.compile(r"^PHP/" + _V + r"\b"), "php:php"),
)


def identify(text: str) -> tuple[str, str] | None:
    for pattern, cpe in PRODUCTS:
        match = pattern.search(text.strip())
        if match:
            return cpe, match.group(1)
    return None


class WebAppVersions(Plugin):
    meta = PluginMeta(
        id="web-app-versions",
        name="Web application or framework version announced",
        category="web",
        severity=Severity.INFO,
        description=(
            "The web server names the application or framework behind it and its version. "
            "Known vulnerabilities and end of support for that version are reported as "
            "separate findings."
        ),
        remediation=(
            "Keep the application and framework up to date, and stop announcing versions "
            "(generator meta tag, X-Powered-By) so they are not handed to attackers."
        ),
        references=(
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy"), ports=(80, 443, 8080, 8443)
        ),
        translations={
            "nb": LocalizedText(
                name="Versjon av webapplikasjon eller rammeverk oppgis",
                description=(
                    "Webserveren oppgir hvilken applikasjon eller hvilket rammeverk som ligger "
                    "bak, og versjonen. Kjente sårbarheter og opphørt støtte for denne versjonen "
                    "rapporteres som egne funn."
                ),
                remediation=(
                    "Hold applikasjonen og rammeverket oppdatert, og slutt å oppgi versjoner "
                    "(generator-metataggen, X-Powered-By), slik at angripere ikke får dem servert."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        page = await ctx.http("GET", "/", max_body=131072)
        claims: list[tuple[str, str]] = []
        for header in ("x-powered-by", "x-generator"):
            claims += [(f"the {header} header", value) for value in page.header_values(header)]
        if page.status == 200:
            for tag in _META.findall(page.text)[:3]:
                content = _CONTENT.search(tag)
                if content:
                    claims.append(("the generator meta tag", content.group(1)))
        found: dict[tuple[str, str], str] = {}
        for where, text in claims:
            hit = identify(text)
            if hit:
                found.setdefault(hit, f"{where}: {text.strip()[:120]}")
        observations = []
        for (cpe, version), how in sorted(found.items()):
            product = cpe.split(":")[1].replace("\\", "")
            observations.append(
                Observation(
                    summary=f"The server announces {product} {version} ({how}).",
                    excerpt=how,
                    request="GET /",
                    confidence=Confidence.PROBABLE,
                    discriminator=f"{cpe}@{version}",
                    title=f"{product} {version} announced",
                    component=Component("cpe", cpe, version, how.split(":", 1)[0]),
                )
            )
        return observations


PLUGIN = WebAppVersions()
