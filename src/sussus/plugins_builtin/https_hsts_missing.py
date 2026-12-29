"""HTTPS service without a useful Strict-Transport-Security header.

Reads the answer to ``GET /`` over TLS. Following RFC 6797, only the first
``Strict-Transport-Security`` header counts (section 8.1), ``max-age`` is
required and its value is delta-seconds, possibly quoted (section 6.1), and a
directive that appears twice makes the header invalid (section 6.1). Reported
when the header is missing or invalid, or when max-age is below 15768000
seconds (six months; max-age=0 tells browsers to forget the policy).
"""

from __future__ import annotations

import re

from sussus.plugins.api import (
    NOT_SERVED,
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

MIN_MAX_AGE = 15768000
_DELTA = re.compile(r'^(?:[0-9]{1,15}|"[0-9]{1,15}")$')


class HstsMissing(Plugin):
    meta = PluginMeta(
        id="https-hsts-missing",
        name="HTTPS without HTTP Strict Transport Security",
        category="web",
        severity=Severity.LOW,
        # Needs an attacker on the network path and a user who reaches the
        # site over plain HTTP first (SSL stripping).
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        cwe=("CWE-319",),
        description=(
            "The HTTPS site does not tell browsers to use HTTPS only, or tells them for too "
            "short a time. A user who types the address or follows an http:// link connects "
            "over plain HTTP first, where an attacker on the network can keep the session on "
            "HTTP (SSL stripping) and read or change it."
        ),
        remediation=(
            "Send Strict-Transport-Security: max-age=31536000 (or longer) on every HTTPS "
            "response, add includeSubDomains when every subdomain serves HTTPS, and consider "
            "HSTS preloading."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc6797",
            "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/07-Test_HTTP_Strict_Transport_Security",
            "https://cwe.mitre.org/data/definitions/319.html",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(443, 8443),
            tls=True,
        ),
        translations={
            "nb": LocalizedText(
                name="HTTPS uten HTTP Strict Transport Security",
                description=(
                    "HTTPS-nettstedet ber ikke nettlesere om å bruke bare HTTPS, eller ber om det "
                    "for kort tid. En bruker som skriver inn adressen eller følger en "
                    "http://-lenke, kobler seg først til over ukryptert HTTP, der en angriper i "
                    "nettverket kan holde sesjonen på HTTP (SSL stripping) og lese eller endre "
                    "den."
                ),
                remediation=(
                    "Send Strict-Transport-Security: max-age=31536000 (eller lenger) med alle "
                    "HTTPS-svar, legg til includeSubDomains når alle underdomener leverer HTTPS, "
                    "og vurder HSTS-preloading."
                ),
            )
        },
    )

    @staticmethod
    def max_age(value: str) -> int | None:
        """max-age of one STS header value, or None when the header is invalid."""
        seen: set[str] = set()
        age: int | None = None
        for part in value.split(";")[:20]:
            name, sep, raw = part.partition("=")
            name = name.strip().lower()
            if not name:
                continue
            if name in seen:
                return None  # RFC 6797 6.1: each directive at most once
            seen.add(name)
            if name == "max-age":
                raw = raw.strip()
                if not sep or not _DELTA.match(raw):
                    return None
                age = int(raw.strip('"'))
        return age

    @classmethod
    def problem(cls, response: HttpResponse) -> str | None:
        values = response.header_values("strict-transport-security")
        if not values:
            return "no Strict-Transport-Security header"
        age = cls.max_age(values[0])
        if age is None:
            return "an invalid Strict-Transport-Security header, which browsers ignore"
        if age == 0:
            return "max-age=0, which tells browsers to drop the HSTS policy"
        if age < MIN_MAX_AGE:
            return f"max-age={age}, below {MIN_MAX_AGE} seconds (six months)"
        return None

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("GET", "/")
        if not ctx.service.tls or not response.url.startswith("https://"):
            return []
        problem = self.problem(response)
        if problem is None or response.status in NOT_SERVED:  # a proxy's error page
            return []
        header = response.header("strict-transport-security")
        shown = "".join(c for c in (header or "")[:200] if c.isascii() and c.isprintable())
        return [
            Observation(
                summary=f"GET / over HTTPS answered {response.status} with {problem}.",
                excerpt=f"Strict-Transport-Security: {shown}" if header is not None else "",
                request="GET /",
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = HstsMissing()
