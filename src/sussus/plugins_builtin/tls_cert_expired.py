"""TLS check: the server's certificate has expired or is not valid yet.

One TLS handshake (``ctx.tls()``); the leaf certificate's validity period
(RFC 5280 s4.1.2.5) is compared with the current time. A certificate outside
its validity period fails validation in every client: users learn to click
through warnings, and automated clients get configured not to verify at all.
"""

from __future__ import annotations

from datetime import UTC, datetime

from cryptography import x509

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Service,
    Severity,
)

TLS_SERVICES = ("https", "https-alt", "ssl", "smtps", "imaps", "pop3s", "ldapssl")
TLS_PORTS = (443, 8443, 465, 993, 995, 636)
REQUEST = "TLS handshake, leaf certificate read"


def clean(text: str, limit: int = 200) -> str:
    """Certificate text is untrusted: printable characters only, bounded."""
    return "".join(c if c.isprintable() else "?" for c in text[:limit])


def validity_problems(cert: x509.Certificate, now: datetime) -> list[Observation]:
    before, after = cert.not_valid_before_utc, cert.not_valid_after_utc
    subject = clean(cert.subject.rfc4514_string()) or "(empty subject)"
    excerpt = f"subject {subject}; notBefore {before.isoformat()}; notAfter {after.isoformat()}"
    if after < now:
        return [
            Observation(
                summary=(
                    f"The certificate for {subject} expired on {after:%Y-%m-%d} "
                    f"({(now - after).days} days ago)."
                ),
                excerpt=excerpt,
                request=REQUEST,
                confidence=Confidence.CONFIRMED,
                discriminator="expired",
            )
        ]
    if before > now:
        return [
            Observation(
                summary=(
                    f"The certificate for {subject} is not valid until {before:%Y-%m-%d} "
                    f"({(before - now).days} days from now)."
                ),
                excerpt=excerpt,
                request=REQUEST,
                confidence=Confidence.CONFIRMED,
                discriminator="not-yet-valid",
                title="TLS certificate not yet valid",
            )
        ]
    return []


class TlsCertExpired(Plugin):
    meta = PluginMeta(
        id="tls-cert-expired",
        name="TLS certificate expired",
        category="tls",
        severity=Severity.MEDIUM,
        # Clients either refuse the service or are taught to accept invalid
        # certificates, which an on-path attacker (AC:H) can exploit only if a user
        # clicks through (UI:R): partial disclosure or tampering (C:L/I:L).
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        cwe=("CWE-324", "CWE-298"),
        description=(
            "The certificate the server presents is outside its validity period: it has "
            "expired, or it is not valid yet. Clients that validate certificates reject the "
            "connection; users and integrations that accept the error anyway can no longer "
            "tell the real server from an impostor."
        ),
        remediation=(
            "Install a currently valid certificate and automate renewal (for example with "
            "ACME) and monitoring of certificate expiry."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc5280",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ),
        applies_to=AppliesTo(services=TLS_SERVICES, ports=TLS_PORTS),
        translations={
            "nb": LocalizedText(
                name="TLS-sertifikatet er utløpt",
                description=(
                    "Sertifikatet serveren presenterer, er utenfor gyldighetsperioden: det er "
                    "utløpt eller ennå ikke gyldig. Klienter som validerer sertifikater, avviser "
                    "tilkoblingen; brukere og integrasjoner som likevel godtar feilen, kan ikke "
                    "lenger skille den ekte serveren fra en som utgir seg for å være den."
                ),
                remediation=(
                    "Installer et sertifikat som er gyldig nå, og automatiser fornyelse (for "
                    "eksempel med ACME) og overvåking av sertifikatenes utløpsdato."
                ),
            )
        },
    )

    def applies(self, service: Service) -> bool:
        # Nmap names a TLS-wrapped service after the inner protocol ("http" with
        # tunnel="ssl", so Service.tls is True); AppliesTo cannot say "any TLS service".
        if service.tls and service.proto == "tcp" and service.state == "open":
            return True
        return super().applies(service)

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        result = await ctx.tls()
        if not result.cert_der:
            return []  # anonymous suite or no certificate: nothing to check
        cert = x509.load_der_x509_certificate(result.cert_der)
        return validity_problems(cert, datetime.now(UTC))


PLUGIN = TlsCertExpired()
