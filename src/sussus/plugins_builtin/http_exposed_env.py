"""An environment file (.env) is served from the web root.

``GET /.env`` must return 200 with a body that reads as a dotenv file: plain
text whose non-blank, non-comment lines are nearly all ``KEY=value``. HTML
(a soft-404 page or an application route) and binary data are not. The
values are secrets by design, so the evidence keeps key names, sizes and a
hash only.

A quoted value may span several lines (private keys, certificates). Those
continuation lines are skipped: they are neither counted nor shown, so key
material can never pass for a key name in the evidence. The evidence is built
from the accepted ``KEY=value`` lines only, each value cut to a bounded length.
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
    fingerprint,
    redact_pairs,
)

PATH = "/.env"
# KEY=value with an optional "export " prefix, as dotenv loaders accept it.
_LINE = re.compile(r"^(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.]{0,127})[ \t]*=[ \t]*(.*)$")
QUOTES = "\"'`"
MIN_PAIRS = 2
MIN_SHARE = 0.8
MAX_VALUE = 200  # characters of a value passed to the redaction (bounds its work)
MAX_SPAN = 200  # continuation lines one quoted value may take before it is not dotenv
MAX_SHOWN = 40


def closes(rest: str, quote: str) -> bool:
    """Whether ``rest`` (the text after an opening quote) holds the closing quote.

    In a double-quoted value a backslash escapes the quote. Linear in ``rest``.
    """
    start = 0
    while (at := rest.find(quote, start)) >= 0:
        slashes = 0
        while quote == '"' and at - slashes > start and rest[at - slashes - 1] == "\\":
            slashes += 1
        if slashes % 2 == 0:
            return True
        start = at + 1
    return False


class ExposedEnv(Plugin):
    meta = PluginMeta(
        id="http-exposed-env",
        name="Environment file (.env) exposed by the web server",
        category="web",
        severity=Severity.HIGH,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe=("CWE-538",),
        description=(
            "The web server returns the application's .env file. Such files hold the "
            "configuration an application reads at start-up, typically database passwords, API "
            "keys, signing secrets and the addresses of internal services."
        ),
        remediation=(
            "Keep .env files outside the document root, or deny every path whose last segment "
            "starts with a dot. Treat every secret in the exposed file as compromised and "
            "rotate it."
        ),
        references=(
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
            "https://cwe.mitre.org/data/definitions/538.html",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8000, 8008, 8080, 8443, 8888),
        ),
        translations={
            "nb": LocalizedText(
                name="Miljøfil (.env) eksponert av webserveren",
                description=(
                    "Webserveren returnerer applikasjonens .env-fil. Slike filer inneholder "
                    "konfigurasjonen applikasjonen leser ved oppstart, typisk databasepassord, "
                    "API-nøkler, signeringshemmeligheter og adressene til interne tjenester."
                ),
                remediation=(
                    "Hold .env-filer utenfor dokumentroten, eller avvis alle stier der siste "
                    "segment begynner med punktum. Betrakt alle hemmeligheter i den eksponerte "
                    "filen som kompromittert, og bytt dem ut."
                ),
            )
        },
    )

    @staticmethod
    def dotenv_pairs(response: HttpResponse) -> list[tuple[str, str]]:
        """(key, first line of the value) per KEY=value line when the body reads as
        a dotenv file, else an empty list."""
        if response.status != 200 or not response.body or b"\x00" in response.body:
            return []
        if "html" in (response.header("content-type") or "").lower():
            return []
        text = response.text
        if text.lstrip().startswith("<"):
            return []  # markup
        lines = text.splitlines()
        if response.truncated and lines:
            lines.pop()  # the last line may be cut in half
        pairs: list[tuple[str, str]] = []
        other = 0
        quote, span = "", 0
        for raw in lines:
            if quote:  # inside a multi-line quoted value: neither counted nor shown
                span += 1
                if span > MAX_SPAN:
                    return []
                if closes(raw, quote):
                    quote = ""
                continue
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            match = _LINE.match(line)
            if match is None:
                other += 1
                continue
            key, value = match.groups()
            # A byte that is not UTF-8 does not count for a dotenv file, so binary data
            # never passes; one line saved as Windows-1252 does not hide the others. A
            # quote it opens is followed all the same.
            if "\ufffd" in line:
                other += 1
            else:
                pairs.append((key, value))
            if value[:1] in QUOTES and not closes(value[1:], value[0]):
                quote, span = value[0], 0
        if quote and not response.truncated:
            return []  # a quote that never closes: not a dotenv file
        if len(pairs) < MIN_PAIRS or len(pairs) < MIN_SHARE * (len(pairs) + other):
            return []
        return pairs

    @classmethod
    def dotenv_keys(cls, response: HttpResponse) -> int:
        """Number of KEY=value lines when the body reads as a dotenv file, else 0."""
        return len(cls.dotenv_pairs(response))

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("GET", PATH)
        pairs = self.dotenv_pairs(response)
        if not pairs:
            return []
        # Only accepted lines, without "export", values cut short: redact_pairs
        # gets bounded input that holds nothing but KEY=value.
        accepted = "\n".join(f"{key}={value[:MAX_VALUE]}" for key, value in pairs[:MAX_SHOWN])
        return [
            Observation(
                summary=(
                    f"GET {PATH} answered 200 with a dotenv file of {len(pairs)} KEY=value "
                    f"lines ({len(response.body)} bytes); values are masked in the evidence."
                ),
                excerpt=(
                    f"{redact_pairs(accepted, max_lines=MAX_SHOWN)}\n"
                    f"(values over {MAX_VALUE} characters are counted as {MAX_VALUE}; "
                    f"sha256 {fingerprint(response.body)}, {len(response.body)} bytes)"
                ),
                request=f"GET {PATH}",
                confidence=Confidence.CONFIRMED,
                redacted=True,
            )
        ]


PLUGIN = ExposedEnv()
