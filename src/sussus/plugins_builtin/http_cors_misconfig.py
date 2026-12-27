"""CORS policy that trusts any origin.

Sends ``GET /`` with ``Origin: https://sussus-cors-check.invalid``, an origin
that cannot exist (the .invalid top-level domain, RFC 6761 section 6.4), follows a
redirect to a page of the same service (``/login``) with the same header, and reads the
response headers defined by the Fetch standard. The worst answer is reported:

* ``Access-Control-Allow-Origin`` equal to that origin: the server reflects
  any caller (confirmed); with ``Access-Control-Allow-Credentials: true``
  any web site can read what a logged-in user sees;
* ``Access-Control-Allow-Origin: *`` together with credentials: browsers
  refuse that combination, but it shows the intent to share credentialed
  responses with everyone (a misconfiguration, reported as probable).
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
    landing,
)

ORIGIN = "https://sussus-cors-check.invalid"


LOWER = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N"


class CorsMisconfig(Plugin):
    meta = PluginMeta(
        id="http-cors-misconfig",
        name="CORS policy allows any origin",
        category="web",
        # Rated for the case that matters: a reflected origin with credentials
        # lets any site read a logged-in user's data (user interaction: the
        # victim visits the site). The other cases carry LOWER (4.3): only data
        # that needs no login is exposed, or browsers refuse the combination.
        severity=Severity.MEDIUM,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        cwe=("CWE-942",),
        description=(
            "The server's Cross-Origin Resource Sharing headers allow a web page from any "
            "origin to read its responses. When credentials are allowed too, a malicious site "
            "visited by a logged-in user can read everything that user can see in the "
            "application, including personal data and anti-CSRF tokens."
        ),
        remediation=(
            "Compare the Origin request header with a fixed allow-list of trusted origins and "
            "only then echo it in Access-Control-Allow-Origin (with Vary: Origin). Never "
            "reflect arbitrary origins, never allow 'null', and only send "
            "Access-Control-Allow-Credentials: true to origins that need it."
        ),
        references=(
            "https://fetch.spec.whatwg.org/#http-cors-protocol",
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing",
            "https://cwe.mitre.org/data/definitions/942.html",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8000, 8008, 8080, 8443, 8888),
        ),
        translations={
            "nb": LocalizedText(
                name="CORS-policy tillater alle opphav",
                description=(
                    "Serverens CORS-headere (Cross-Origin Resource Sharing) lar en nettside fra "
                    "hvilket som helst opphav lese svarene. Når påloggingsinformasjon "
                    "(credentials) også tillates, kan et ondsinnet nettsted som besøkes av en "
                    "innlogget bruker, lese alt brukeren har tilgang til i applikasjonen, "
                    "inkludert personopplysninger og anti-CSRF-tokens."
                ),
                remediation=(
                    "Sammenlign Origin-headeren i forespørselen med en fast liste over klarerte "
                    "opphav, og returner den i Access-Control-Allow-Origin bare ved treff (sammen "
                    "med Vary: Origin). Speil aldri vilkårlige opphav, tillat aldri 'null', og "
                    "send Access-Control-Allow-Credentials: true bare til opphav som trenger det."
                ),
            )
        },
    )

    @staticmethod
    def assess(response: HttpResponse) -> tuple[str, Confidence, str] | None:
        """(what is wrong, confidence, CVSS vector or "" for the plugin's), or None when
        the policy does not trust everyone."""
        origins = [v.strip() for v in response.header_values("access-control-allow-origin")]
        credentials = any(
            v.strip() == "true"  # case-sensitive in the Fetch standard
            for v in response.header_values("access-control-allow-credentials")
        )
        if ORIGIN in origins:
            if credentials:
                return (
                    "reflects the untrusted Origin in Access-Control-Allow-Origin and allows "
                    "credentials: any web site can read responses for a logged-in user",
                    Confidence.CONFIRMED,
                    "",
                )
            return (
                "reflects the untrusted Origin in Access-Control-Allow-Origin (without "
                "credentials: any web site can read responses that need no login)",
                Confidence.CONFIRMED,
                LOWER,
            )
        if "*" in origins and credentials:
            return (
                "sends Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: "
                "true; browsers refuse this combination, but the server intends to share "
                "credentialed responses with every origin",
                Confidence.PROBABLE,
                LOWER,
            )
        return None

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        answers, gap = await landing(ctx, headers={"Origin": ORIGIN})
        worst = None
        for path, response in answers:
            result = self.assess(response)
            if result is not None and (worst is None or (worst[2][2] and not result[2])):
                worst = path, response, result  # "" is the plugin's own, higher rating
        if worst is None:
            if gap:
                raise NoResult(gap)
            return []
        path, response, (what, confidence, vector) = worst
        cors = [
            f"{k}: {''.join(c for c in v[:120] if c.isascii() and c.isprintable())}"
            for k, v in response.headers
            if k.lower().startswith("access-control-")
        ]
        found = [
            Observation(
                summary=(
                    f"GET {path} with Origin: {ORIGIN} answered {response.status}; "
                    f"the server {what}."
                ),
                excerpt="\n".join(cors[:10]),
                request=" ; ".join(f"GET {p}" for p, _ in answers) + f" (Origin: {ORIGIN})",
                confidence=confidence,
                cvss_v31=vector,
            )
        ]
        if gap:
            raise NoResult(gap, found)
        return found


PLUGIN = CorsMisconfig()
