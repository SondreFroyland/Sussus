"""TLS check: the leaf certificate has a weak key or a weak signature hash.

One TLS handshake (``ctx.tls()``). Thresholds from NIST SP 800-131A Rev. 2
(fetched 2026-12-02): RSA and DSA keys below 2048 bits and elliptic-curve
keys below 224 bits give less than 112 bits of security and are disallowed.
Signatures with MD2, MD4, MD5 or SHA-1 are reported: collisions for MD5 and
SHA-1 are practical, and RFC 9155 deprecates both for TLS 1.2 signatures.
OIDs: RFC 3279 s2.2.1 (md2/md5/sha1WithRSAEncryption), RFC 2313
(md4WithRSAEncryption = pkcs-1 3); the others via cryptography's constants.
"""

from __future__ import annotations

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
from cryptography.x509.oid import ObjectIdentifier, PublicKeyAlgorithmOID, SignatureAlgorithmOID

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
MIN_RSA_DSA_BITS = 2048
MIN_EC_BITS = 224
WEAK_SIGNATURES = {
    ObjectIdentifier("1.2.840.113549.1.1.2"): "MD2 with RSA",
    ObjectIdentifier("1.2.840.113549.1.1.3"): "MD4 with RSA",
    SignatureAlgorithmOID.RSA_WITH_MD5: "MD5 with RSA",
    SignatureAlgorithmOID.RSA_WITH_SHA1: "SHA-1 with RSA",
    ObjectIdentifier("1.3.14.3.2.29"): "SHA-1 with RSA",  # OIW sha1WithRSASignature
    SignatureAlgorithmOID.DSA_WITH_SHA1: "SHA-1 with DSA",
    SignatureAlgorithmOID.ECDSA_WITH_SHA1: "SHA-1 with ECDSA",
}


def clean(text: str, limit: int = 200) -> str:
    """Certificate text is untrusted: printable characters only, bounded."""
    return "".join(c if c.isprintable() else "?" for c in text[:limit])


def weak_key(cert: x509.Certificate) -> str | None:
    """A description of the key if it is too small, else None."""
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return None  # a key type this check does not know: not judged
    if isinstance(key, rsa.RSAPublicKey) and key.key_size < MIN_RSA_DSA_BITS:
        return f"RSA {key.key_size}-bit"
    if isinstance(key, ec.EllipticCurvePublicKey) and key.curve.key_size < MIN_EC_BITS:
        return f"EC {clean(key.curve.name, 40)} ({key.curve.key_size}-bit)"
    # Touching cryptography's dsa module warns that DSA is deprecated: only do it for DSA.
    if (
        cert.public_key_algorithm_oid == PublicKeyAlgorithmOID.DSA
        and isinstance(key, dsa.DSAPublicKey)
        and key.key_size < MIN_RSA_DSA_BITS
    ):
        return f"DSA {key.key_size}-bit"
    return None


def weak_pss_hash(cert: x509.Certificate) -> str | None:
    """RSASSA-PSS has one OID for every hash (RFC 4055 s3.1, where SHA-1 is the default)."""
    if cert.signature_algorithm_oid != SignatureAlgorithmOID.RSASSA_PSS:
        return None
    try:
        algorithm = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return None
    if isinstance(algorithm, hashes.SHA1):
        return "SHA-1 with RSASSA-PSS"
    if isinstance(algorithm, hashes.MD5):
        return "MD5 with RSASSA-PSS"
    return None


def weaknesses(cert: x509.Certificate) -> list[Observation]:
    subject = clean(cert.subject.rfc4514_string()) or "(empty subject)"
    found: list[Observation] = []
    key = weak_key(cert)
    if key is not None:
        found.append(
            Observation(
                summary=f"The certificate for {subject} has a weak public key ({key}); at "
                "least 2048 bits (RSA/DSA) or 224 bits (EC) are required.",
                excerpt=f"subject {subject}; public key {key}",
                request=REQUEST,
                confidence=Confidence.CONFIRMED,
                discriminator="key",
                title="Weak TLS certificate key",
            )
        )
    signature = WEAK_SIGNATURES.get(cert.signature_algorithm_oid) or weak_pss_hash(cert)
    if signature is not None:
        found.append(
            Observation(
                summary=f"The certificate for {subject} is signed with {signature}, a hash "
                "with practical collision attacks.",
                excerpt=f"subject {subject}; signature algorithm "
                f"{cert.signature_algorithm_oid.dotted_string} ({signature})",
                request=REQUEST,
                confidence=Confidence.CONFIRMED,
                discriminator="signature",
                title="Weak TLS certificate signature hash",
            )
        )
    return found


class TlsWeakKey(Plugin):
    meta = PluginMeta(
        id="tls-weak-key",
        name="Weak TLS certificate key or signature",
        category="tls",
        severity=Severity.MEDIUM,
        # Breaking a short key or forging a colliding certificate takes a capable
        # attacker (AC:H) who can then decrypt or impersonate (C:L/I:L).
        cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        cwe=("CWE-326", "CWE-328"),
        description=(
            "The server's leaf certificate uses a public key that is too short (RSA or DSA "
            "under 2048 bits, elliptic curve under 224 bits) or is signed with MD5, SHA-1 or "
            "an older hash. Short keys can be factored or broken by well-resourced attackers, "
            "and hash collisions allow forged certificates; modern clients reject both."
        ),
        remediation=(
            "Replace the certificate with one that has an RSA key of at least 2048 bits (or "
            "an ECDSA P-256/P-384 key) and a SHA-256 or stronger signature, and generate a "
            "new private key."
        ),
        references=(
            "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",
            "https://www.rfc-editor.org/rfc/rfc9155",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ),
        applies_to=AppliesTo(services=TLS_SERVICES, ports=TLS_PORTS),
        translations={
            "nb": LocalizedText(
                name="Svak nøkkel eller signatur i TLS-sertifikat",
                description=(
                    "Serverens sertifikat bruker en offentlig nøkkel som er for kort (RSA "
                    "eller DSA under 2048 biter, elliptisk kurve under 224 biter), eller er "
                    "signert med MD5, SHA-1 eller en eldre hashfunksjon. Korte nøkler kan "
                    "faktoriseres eller knekkes av angripere med store ressurser, og "
                    "hashkollisjoner gjør det mulig å forfalske sertifikater; moderne klienter "
                    "avviser begge deler."
                ),
                remediation=(
                    "Erstatt sertifikatet med et som har en RSA-nøkkel på minst 2048 biter (eller "
                    "en ECDSA P-256/P-384-nøkkel) og en signatur med SHA-256 eller sterkere, og "
                    "generer en ny privat nøkkel."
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
        return weaknesses(x509.load_der_x509_certificate(result.cert_der))


PLUGIN = TlsWeakKey()
