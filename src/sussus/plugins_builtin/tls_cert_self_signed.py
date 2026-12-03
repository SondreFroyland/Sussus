"""TLS check: the server presents a self-signed certificate.

One TLS handshake (``ctx.tls()``). RFC 5280 s3.2: "self-signed certificates
are self-issued certificates [issuer DN equals subject DN, s6.1] where the
digital signature may be verified by the public key bound into the
certificate". Both are checked here. A CA-issued leaf never satisfies
both, so it is not reported; nor is a certificate whose signature algorithm
needs another key type than its own key (an ECDSA signature on an RSA key).
When a signature of the right type cannot be checked here (DSA, an unknown
hash), the key identifiers decide: no authority key identifier, or one equal
to the subject key identifier, means no other issuer is named, and the result
is reported as probable.
"""

from __future__ import annotations

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509.oid import ObjectIdentifier, PublicKeyAlgorithmOID
from cryptography.x509.oid import SignatureAlgorithmOID as Sig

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
# The key type each signature algorithm needs. OIDs from cryptography's constants;
# md2/md4WithRSAEncryption (pkcs-1 2 and 3) and OIW sha1WithRSASignature as in
# tls_weak_key.py. A signature of
# another type cannot have been made with the certificate's own key.
SIGNATURE_FAMILIES = (
    ("rsa", {ObjectIdentifier("1.2.840.113549.1.1.2"), ObjectIdentifier("1.2.840.113549.1.1.3"),
             ObjectIdentifier("1.3.14.3.2.29"),
             Sig.RSA_WITH_MD5, Sig.RSA_WITH_SHA1, Sig.RSA_WITH_SHA224, Sig.RSA_WITH_SHA256,
             Sig.RSA_WITH_SHA384, Sig.RSA_WITH_SHA512, Sig.RSASSA_PSS,
             Sig.RSA_WITH_SHA3_224, Sig.RSA_WITH_SHA3_256, Sig.RSA_WITH_SHA3_384,
             Sig.RSA_WITH_SHA3_512}),
    ("ec", {Sig.ECDSA_WITH_SHA1, Sig.ECDSA_WITH_SHA224, Sig.ECDSA_WITH_SHA256,
            Sig.ECDSA_WITH_SHA384, Sig.ECDSA_WITH_SHA512, Sig.ECDSA_WITH_SHA3_224,
            Sig.ECDSA_WITH_SHA3_256, Sig.ECDSA_WITH_SHA3_384, Sig.ECDSA_WITH_SHA3_512}),
    ("dsa", {Sig.DSA_WITH_SHA1, Sig.DSA_WITH_SHA224, Sig.DSA_WITH_SHA256,
             Sig.DSA_WITH_SHA384, Sig.DSA_WITH_SHA512}),
    ("ed25519", {Sig.ED25519}),
    ("ed448", {Sig.ED448}),
)  # fmt: skip


def clean(text: str, limit: int = 200) -> str:
    """Certificate text is untrusted: printable characters only, bounded."""
    return "".join(c if c.isprintable() else "?" for c in text[:limit])


def signature_family(oid: ObjectIdentifier) -> str | None:
    """The key type a signature algorithm needs; None for an algorithm not listed here."""
    return next((family for family, oids in SIGNATURE_FAMILIES if oid in oids), None)


def key_family(cert: x509.Certificate, key: object) -> str | None:
    if isinstance(key, rsa.RSAPublicKey):
        return "rsa"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ec"
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "ed448"
    # By OID: touching cryptography's dsa module warns that DSA is deprecated.
    return "dsa" if cert.public_key_algorithm_oid == PublicKeyAlgorithmOID.DSA else None


def signed_by_own_key(cert: x509.Certificate) -> bool | None:
    """Whether the signature verifies with the certificate's own key; None if not checkable."""
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return None
    wanted, have = signature_family(cert.signature_algorithm_oid), key_family(cert, key)
    if wanted is None or have is None:
        return None  # a signature algorithm or key type this check does not know
    if wanted != have:
        return False  # e.g. an ECDSA signature on an RSA key: another key made it
    try:
        algorithm = cert.signature_hash_algorithm
        params = cert.signature_algorithm_parameters
        if isinstance(key, rsa.RSAPublicKey) and algorithm is not None:
            if not isinstance(params, padding.PSS | padding.PKCS1v15):
                return None
            key.verify(cert.signature, cert.tbs_certificate_bytes, params, algorithm)
        elif isinstance(key, ec.EllipticCurvePublicKey) and algorithm is not None:
            key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(algorithm))
        elif isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
            key.verify(cert.signature, cert.tbs_certificate_bytes)
        else:
            return None  # same key type, but not checkable here (DSA)
    except InvalidSignature:
        return False
    except (UnsupportedAlgorithm, ValueError, TypeError):
        return None
    return True


def names_no_other_issuer(cert: x509.Certificate) -> bool:
    try:
        aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    except x509.ExtensionNotFound:
        return True
    try:
        ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    except x509.ExtensionNotFound:
        return aki.key_identifier is None
    return aki.key_identifier in (None, ski.digest)


def self_signed(cert: x509.Certificate) -> Confidence | None:
    if cert.issuer != cert.subject:
        return None  # issued by someone else (a CA): not self-signed
    verified = signed_by_own_key(cert)
    if verified is True:
        return Confidence.CONFIRMED
    if verified is None and names_no_other_issuer(cert):
        return Confidence.PROBABLE
    return None  # same name, but signed by another key: a CA with the same name


class TlsCertSelfSigned(Plugin):
    meta = PluginMeta(
        id="tls-cert-self-signed",
        name="Self-signed TLS certificate",
        category="tls",
        severity=Severity.MEDIUM,
        # Clients cannot authenticate the server; an on-path attacker (AC:H) can
        # impersonate it when a user accepts the warning (UI:R): C:L/I:L.
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        cwe=("CWE-295",),
        description=(
            "The server's certificate is signed by its own key instead of by a certificate "
            "authority. Clients cannot verify that they talk to the real server, so they "
            "either show warnings that users learn to accept or are configured to skip "
            "verification, and an on-path attacker can then impersonate the server."
        ),
        remediation=(
            "Use a certificate issued by a public CA or by an internal CA whose root is "
            "distributed to all clients; never disable certificate validation in clients."
        ),
        references=(
            "https://www.rfc-editor.org/rfc/rfc5280",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ),
        applies_to=AppliesTo(services=TLS_SERVICES, ports=TLS_PORTS),
        translations={
            "nb": LocalizedText(
                name="Selvsignert TLS-sertifikat",
                description=(
                    "Serverens sertifikat er signert med serverens egen nøkkel i stedet for av en "
                    "sertifiseringsinstans. Klienter kan ikke verifisere at de kommuniserer med "
                    "den ekte serveren, så de viser enten advarsler som brukerne venner seg til å "
                    "godta, eller er konfigurert til å hoppe over verifiseringen, og en angriper i "
                    "kommunikasjonsveien kan da utgi seg for å være serveren."
                ),
                remediation=(
                    "Bruk et sertifikat utstedt av en offentlig CA eller av en intern CA med "
                    "rotsertifikat distribuert til alle klienter; slå aldri av "
                    "sertifikatvalidering i klienter."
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
        confidence = self_signed(cert)
        if confidence is None:
            return []
        subject = clean(cert.subject.rfc4514_string()) or "(empty subject)"
        how = (
            "its signature verifies with its own public key"
            if confidence is Confidence.CONFIRMED
            else "no other issuer key is named (the signature algorithm was not checked)"
        )
        return [
            Observation(
                summary=f"The certificate is self-signed: issuer and subject are both "
                f"{subject} and {how}.",
                excerpt=f"subject = issuer = {subject}; signature algorithm "
                f"{clean(cert.signature_algorithm_oid.dotted_string)}",
                request="TLS handshake, leaf certificate read",
                confidence=confidence,
            )
        ]


PLUGIN = TlsCertSelfSigned()
