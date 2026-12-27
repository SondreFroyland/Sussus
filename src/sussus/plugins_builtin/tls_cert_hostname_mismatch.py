"""TLS check: the certificate does not name the host it was reached by.

Runs only when the service was reached by a hostname listed in scope
(``ctx.hostname``), else ``NotRun``: an IP address alone says nothing about which
name the certificate should carry. Matching follows RFC 9525 s6.3 (which obsoletes
RFC 6125), fetched from rfc-editor.org on 2026-12-02:
- labels are compared case-insensitively, as A-labels;
- a wildcard is valid only as the complete left-most label, only one, and
  matches exactly one label; any other "*" makes the identifier invalid;
- a wildcard with fewer than two labels after it ("*.test") is not accepted,
  as clients guard against wildcards that cover a public suffix (s7.1).
DNS names come from subjectAltName. The one deliberate departure from RFC
9525: when the certificate has no DNS-ID, SRV-ID or URI-ID, the subject CN is
used as RFC 6125 s6.4.4 allowed. RFC 9525 s2 says "The Common Name RDN MUST
NOT be used to identify a service" (and appendix A), so its clients reject a
certificate that names the host only in its CN; that case is not reported
here (the family specification asks for the CN fallback), which errs towards
a missed finding, never a false one.
"""

from __future__ import annotations

import ipaddress

from cryptography import x509

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    NotRun,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Service,
    Severity,
)

TLS_SERVICES = ("https", "https-alt", "ssl", "smtps", "imaps", "pop3s", "ldapssl")
TLS_PORTS = (443, 8443, 465, 993, 995, 636)
MAX_SHOWN = 10


def clean(text: str, limit: int = 200) -> str:
    """Certificate text is untrusted: printable characters only, bounded."""
    return "".join(c if c.isprintable() else "?" for c in text[:limit])


def reference_name(hostname: str) -> str | None:
    """The hostname as lower-case A-labels; None for an IP literal or an invalid name."""
    try:
        ipaddress.ip_address(hostname)
        return None
    except ValueError:
        pass
    try:
        name = hostname.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    return name or None


def matches(presented: str, reference: str) -> bool:
    pattern = presented.rstrip(".").lower()
    if not pattern.isascii():
        return False  # dNSName is IA5String: a U-label here is not a valid identifier
    want, have = pattern.split("."), reference.split(".")
    if len(want) != len(have) or "" in want or "" in have:
        return False
    if "*" not in pattern:
        return want == have
    if pattern.count("*") != 1 or want[0] != "*" or len(want) < 3:
        return False
    return want[1:] == have[1:]


def presented_names(cert: x509.Certificate) -> list[str]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        san = None
    if san is not None:
        dns = san.get_values_for_type(x509.DNSName)
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        if dns or uris or san.get_values_for_type(x509.OtherName):
            return list(dns)
    cns = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return [cn.value for cn in cns if isinstance(cn.value, str)]


class TlsCertHostnameMismatch(Plugin):
    meta = PluginMeta(
        id="tls-cert-hostname-mismatch",
        name="TLS certificate does not match the hostname",
        category="tls",
        severity=Severity.MEDIUM,
        # Clients reject the name or are told to ignore it; an on-path attacker
        # (AC:H) can then impersonate the server when a user accepts (UI:R): C:L/I:L.
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        cwe=("CWE-297",),
        description=(
            "The certificate does not name the host it was reached by: none of its "
            "subjectAltName DNS names (or, without them, its Common Name) matches the "
            "hostname under RFC 9525 wildcard rules (the Common Name fallback follows the "
            "older RFC 6125). Clients that check the name reject the "
            "connection; clients configured to ignore the mismatch accept any certificate "
            "for any name, which lets an on-path attacker impersonate the server. Checked "
            "only for hostnames listed in scope."
        ),
        remediation=(
            "Issue the certificate with every name clients use in subjectAltName (a "
            "wildcard covers exactly one left-most label), or serve the right certificate "
            "for each name with SNI."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc9525",
            "https://www.rfc-editor.org/rfc/rfc6125",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ),
        applies_to=AppliesTo(services=TLS_SERVICES, ports=TLS_PORTS),
        translations={
            "nb": LocalizedText(
                name="TLS-sertifikatet samsvarer ikke med vertsnavnet",
                description=(
                    "Sertifikatet oppgir ikke navnet verten ble nådd på: ingen av DNS-navnene i "
                    "subjectAltName (eller, uten dem, Common Name) samsvarer med vertsnavnet etter "
                    "wildcard-reglene i RFC 9525 (reserveløsningen med Common Name følger den "
                    "eldre RFC 6125). Klienter som kontrollerer navnet, avviser tilkoblingen; "
                    "klienter som er konfigurert til å se bort fra avviket, godtar ethvert "
                    "sertifikat for ethvert navn, noe som lar en angriper i kommunikasjonsveien "
                    "utgi seg for å være serveren. Kontrolleres bare for vertsnavn som er oppført "
                    "i omfanget."
                ),
                remediation=(
                    "Utsted sertifikatet slik at subjectAltName inneholder alle navn klientene "
                    "bruker (et wildcard dekker nøyaktig én etikett lengst til venstre), eller "
                    "lever riktig sertifikat for hvert navn med SNI."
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
        reference = reference_name(ctx.hostname) if ctx.hostname else None
        if reference is None:
            raise NotRun("needs a host name in scope to compare with")
        result = await ctx.tls()
        if not result.cert_der:
            return []  # anonymous suite or no certificate: nothing to check
        cert = x509.load_der_x509_certificate(result.cert_der)
        names = presented_names(cert)
        if any(matches(name, reference) for name in names):
            return []
        shown = ", ".join(clean(n, 100) for n in names[:MAX_SHOWN]) or "no DNS names"
        more = f" and {len(names) - MAX_SHOWN} more" if len(names) > MAX_SHOWN else ""
        return [
            Observation(
                summary=f"The certificate does not cover {reference}: it names {shown}{more}.",
                excerpt=f"reference {reference}; presented: {shown}{more}",
                request=f"TLS handshake with SNI {reference}, leaf certificate read",
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = TlsCertHostnameMismatch()
