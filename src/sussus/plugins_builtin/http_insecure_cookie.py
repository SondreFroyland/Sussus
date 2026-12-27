"""Cookies set without the HttpOnly, Secure or SameSite protections.

Reads the ``Set-Cookie`` headers of ``GET /``, and of the page of the same service
it redirects to (``/login``), on every answer on the way (RFC 6265 section 4.1), and
reports, per cookie: no ``HttpOnly``; no ``Secure`` when the service is TLS
(on plain HTTP the attribute cannot help); ``SameSite=None`` without
``Secure``, which browsers reject. Cookies that only delete a cookie
(an empty value, ``Max-Age`` zero or negative, or without ``Max-Age`` an
``Expires`` date before 2000) are ignored. The evidence
holds cookie names and attribute names, never values.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
    landing,
)

MAX_COOKIES = 20
# Attribute names worth showing; anything else a server sends stays out of the report.
KNOWN = frozenset(
    {
        "domain",
        "expires",
        "httponly",
        "max-age",
        "partitioned",
        "path",
        "priority",
        "samesite",
        "secure",
    }
)
_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$")  # an RFC 6265 token, bounded
_DATE_TOKEN = re.compile(r"[0-9A-Za-z:]+")  # RFC 6265 section 5.1.1 delimiters split the rest


@dataclass(frozen=True)
class Cookie:
    name: str
    attributes: frozenset[str]  # lower-case attribute names
    samesite: str  # lower-case value, "" when absent
    deletes: bool


class InsecureCookie(Plugin):
    meta = PluginMeta(
        id="http-insecure-cookie",
        name="Cookie without HttpOnly, Secure or SameSite protection",
        category="web",
        severity=Severity.LOW,
        # Exploiting it needs another flaw or position: script injection
        # (HttpOnly) or a network attacker (Secure).
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        cwe=("CWE-1004", "CWE-614", "CWE-1275"),
        description=(
            "The application sets cookies without the attributes that protect them. Without "
            "HttpOnly, script injected into a page can read the cookie; without Secure on an "
            "HTTPS site, the browser also sends it over plain HTTP where it can be intercepted; "
            "SameSite=None without Secure is rejected by current browsers."
        ),
        remediation=(
            "Set HttpOnly on every cookie that scripts do not need (always on session cookies), "
            "Secure on every cookie of an HTTPS site, and SameSite=Lax or Strict unless a "
            "cross-site use needs None, which then also requires Secure."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc6265#section-4.1",
            # SameSite is not in RFC 6265; its successor draft defines it.
            "https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22#section-4.1.2.7",
            # Browser rule: SameSite=None needs Secure.
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie",
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8000, 8008, 8080, 8443, 8888),
        ),
        translations={
            "nb": LocalizedText(
                name="Cookie uten beskyttelse med HttpOnly, Secure eller SameSite",
                description=(
                    "Applikasjonen setter cookies uten attributtene som beskytter dem. Uten "
                    "HttpOnly kan skript som injiseres i en side, lese cookien; uten Secure på et "
                    "HTTPS-nettsted sender nettleseren den også over ukryptert HTTP, der den kan "
                    "avlyttes; SameSite=None uten Secure avvises av dagens nettlesere."
                ),
                remediation=(
                    "Sett HttpOnly på alle cookies som skript ikke trenger (alltid på "
                    "sesjonscookies), Secure på alle cookies på et HTTPS-nettsted, og SameSite=Lax "
                    "eller Strict med mindre bruk på tvers av nettsteder krever None, som da også "
                    "krever Secure."
                ),
            )
        },
    )

    @staticmethod
    def parse(header: str) -> Cookie | None:
        """Name and attribute names of one Set-Cookie value; None when malformed."""
        parts = header.split(";")
        name, sep, value = parts[0].partition("=")
        name = name.strip()
        if not sep or not _NAME.match(name):
            return None
        attributes: set[str] = set()
        samesite = ""
        deletes = not value.strip().strip('"')  # logout-style: name=; Expires=<past>
        expired = False
        for part in parts[1:40]:
            key, _, val = part.partition("=")
            key = key.strip().lower()
            if not key:
                continue
            attributes.add(key)
            if key == "samesite":
                samesite = val.strip().lower()
            elif key == "max-age" and re.fullmatch(r"\s*(?:-\d{1,12}|0+)\s*", val):
                deletes = True
            elif key == "expires":
                expired = InsecureCookie.expires_before_2000(val)
        # Max-Age, when present, wins over Expires (RFC 6265 section 4.1.2.2).
        if expired and "max-age" not in attributes:
            deletes = True
        return Cookie(name, frozenset(attributes), samesite, deletes)

    @staticmethod
    def expires_before_2000(value: str) -> bool:
        """Whether an Expires date lies before the year 2000: a cookie being deleted.

        Only the year is read, as RFC 6265 section 5.1.1 finds it: the time
        (with colons), weekday, month and zone are skipped, the first one- or
        two-digit number is the day, the next 2-4 digit number the year; 70-99
        mean 19xx, 0-69 mean 20xx, and a year before 1601 makes the date invalid.
        """
        day = False
        for token in _DATE_TOKEN.findall(value[:80]):
            if not token.isdigit():
                continue  # time, weekday, month or zone
            if not day and len(token) <= 2:
                day = True
                continue
            if len(token) > 4 or len(token) < 2:
                return False
            year = int(token)
            year += 1900 if 70 <= year <= 99 else 2000 if year <= 69 else 0
            return 1601 <= year < 2000
        return False

    @staticmethod
    def problems(cookie: Cookie, tls: bool) -> list[str]:
        found = []
        if "httponly" not in cookie.attributes:
            found.append("no HttpOnly")
        if "secure" not in cookie.attributes:
            if cookie.samesite == "none":
                found.append("SameSite=None without Secure")
            elif tls:
                found.append("no Secure on HTTPS")
        return found

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        answers, gap = await landing(ctx)
        tls = ctx.service.tls
        lines: dict[str, str] = {}  # one line per cookie name, from where it was set first
        places: list[str] = []
        for path, response in answers:
            before = len(lines)
            for header in response.header_values("set-cookie")[:MAX_COOKIES]:
                cookie = self.parse(header)
                if cookie is None or cookie.deletes or cookie.name in lines:
                    continue
                issues = self.problems(cookie, tls)
                if issues:
                    flags = ", ".join(sorted(cookie.attributes & KNOWN)) or "none"
                    lines[cookie.name] = f"{cookie.name}: {'; '.join(issues)} (attributes: {flags})"
            if len(lines) > before:
                places.append(f"GET {path} answered {response.status}")
        found: list[Observation] = []
        if lines:
            found.append(
                Observation(
                    summary=(
                        f"{', '.join(places)} and set {len(lines)} cookie(s) without "
                        f"protective attributes: {', '.join(lines)[:300]}."
                    ),
                    excerpt="\n".join(lines.values()),
                    request=" ; ".join(f"GET {path}" for path, _ in answers),
                    confidence=Confidence.CONFIRMED,
                )
            )
        if gap:
            raise NoResult(gap, found)
        return found


PLUGIN = InsecureCookie()
