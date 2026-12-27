"""HTTP.sys range header vulnerability (MS15-034, CVE-2015-1635).

HTTP.sys, the kernel HTTP stack under IIS, WinRM (5985) and other Windows
services, mishandled a Range header whose end is the largest 64-bit value
(the length of the range overflows). Microsoft's update makes HTTP.sys refuse
such a header as invalid; the bulletin's workaround is to disable IIS kernel
caching.

The check sends what Nmap's ``http-vuln-cve2015-1635`` (categories vuln,
safe) sends: one ``GET /`` with ``Range: bytes=0-18446744073709551615``, the
largest 64-bit end offset starting at 0. A range that starts at 0 reads
nothing out of bounds; the denial-of-service variant starts later (a
non-zero first byte against a cached static file), and that is never sent.

Verdict, as in Nmap's script:

* status 416 with "Requested Range Not Satisfiable" in the body and a
  ``Server`` header naming Microsoft: vulnerable;
* "The request has an invalid header name" in the body: patched (HTTP.sys
  refuses the header);
* a server that is not Microsoft's: no finding (nginx also answers 416). It says nothing
  about HTTP.sys on another port, so the run carries ``OTHER_SERVER`` and does not drop the
  host's CVE-2015-1635 guess (``matching/windows.py``);
* no ``Server`` header, which IIS can hide: ``no_result`` for the vulnerable answer, because
  a proxy can hide nginx's header too. Any other answer is no finding and no gap (many
  applications send no such header), but the run carries ``UNNAMED_SERVER``: it does not
  drop the guess either, and ``sussus diff`` closes no finding on it;
* a Microsoft server that answers anything else: ``no_result``, since neither
  marker was seen (Nmap reports that as not vulnerable).

The check runs against HTTP services whose Nmap product is empty or names
Microsoft, and against the ports HTTP.sys commonly serves (80, 443, 5985,
47001), so Apache or nginx are not asked.
"""

from __future__ import annotations

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    HttpResponse,
    LocalizedText,
    NoResult,
    NothingFound,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Service,
    Severity,
)

RANGE = "bytes=0-18446744073709551615"
VULNERABLE = "Requested Range Not Satisfiable"
PATCHED = "The request has an invalid header name"
# matching/windows.py has the same two texts (pinned in tests/unit/test_windows_match.py).
OTHER_SERVER = "not HTTP.sys: another web server answered"
UNNAMED_SERVER = "the web server does not say what it is (no Server header)"
# "http-proxy" is Nmap's name for port 8080 when it does not know the server.
HTTP_SERVICES = ("http", "https", "http-alt", "https-alt", "http-proxy", "ssl/http", "wsman",
                 "wsmans")  # fmt: skip


def verdict(response: HttpResponse) -> str:
    """ "vulnerable", "patched", "other server", "unnamed server", "unnamed 416" (the
    vulnerable answer from one) or "unknown" (Microsoft's, but neither marker)."""
    text = response.text
    if PATCHED in text:
        return "patched"
    # A proxy can put its own header before the one from IIS.
    server = " ".join(response.header_values("server")).strip()
    refused = response.status == 416 and VULNERABLE in text
    if not server:
        return "unnamed 416" if refused else "unnamed server"
    if "microsoft" not in server.lower():
        return "other server"
    return "vulnerable" if refused else "unknown"


class HttpMs15034(Plugin):
    meta = PluginMeta(
        id="http-ms15-034",
        name="HTTP.sys remote code execution (MS15-034)",
        category="web",
        severity=Severity.CRITICAL,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cve=("CVE-2015-1635",),
        description=(
            "The Windows HTTP stack (HTTP.sys, used by IIS, WinRM and other Windows services) "
            "accepted a Range header ending at the largest 64-bit value instead of refusing it "
            "as invalid, which shows that Microsoft's update MS15-034 is missing. A crafted "
            "request can then crash the server or run code with system rights without logging "
            "in. CISA lists CVE-2015-1635 as exploited in the wild."
        ),
        remediation=(
            "Install MS15-034 (or any later cumulative update for this Windows release). If "
            "that is not possible at once, Microsoft's workaround is to disable IIS kernel "
            "caching; a release without updates should be upgraded."
        ),
        references=(
            "https://learn.microsoft.com/en-us/security-updates/securitybulletins/2015/ms15-034",
            "https://nvd.nist.gov/vuln/detail/CVE-2015-1635",
        ),
        applies_to=AppliesTo(services=HTTP_SERVICES, ports=(80, 443, 5985, 47001)),
        translations={
            "nb": LocalizedText(
                name="Fjernkjøring av kode i HTTP.sys (MS15-034)",
                description=(
                    "Windows' HTTP-stakk (HTTP.sys, som IIS, WinRM og andre Windows-tjenester "
                    "bruker) godtok en Range-header som slutter på den største 64-bits-verdien, "
                    "i stedet for å avvise den som ugyldig. Det viser at Microsofts oppdatering "
                    "MS15-034 mangler. En tilpasset forespørsel kan da krasje serveren eller "
                    "kjøre kode med systemrettigheter uten innlogging. CISA oppgir at "
                    "CVE-2015-1635 utnyttes aktivt."
                ),
                remediation=(
                    "Installer MS15-034 (eller en senere samleoppdatering for denne Windows-"
                    "utgaven). Hvis det ikke går med en gang, er Microsofts midlertidige tiltak "
                    "å slå av kjernehurtigbufferen i IIS; en utgave uten oppdateringer bør "
                    "oppgraderes."
                ),
            )
        },
    )

    def applies(self, service: Service) -> bool:
        if not self.meta.applies_to.matches(service):
            return False
        product = service.product.lower()
        return not product or "microsoft" in product

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("GET", "/", headers={"Range": RANGE}, max_body=4096)
        found = verdict(response)
        if found == "unknown":
            raise NoResult(f"Microsoft server answered {response.status} without either marker")
        if found == "unnamed 416":
            raise NoResult(
                f"the server answered 416 {VULNERABLE}, as a vulnerable HTTP.sys does, but has "
                "no Server header to tell it from nginx"
            )
        if found in ("other server", "unnamed server"):
            raise NothingFound(OTHER_SERVER if found == "other server" else UNNAMED_SERVER)
        if found != "vulnerable":
            return []
        servers = ", ".join(response.header_values("server"))
        return [
            Observation(
                summary=(
                    f"HTTP.sys answered 416 {VULNERABLE} to a Range ending at 2^64-1; a patched "
                    f"server refuses the header (server: {servers})."
                ),
                excerpt=response.text[:300],
                request=f"GET / with Range: {RANGE}",
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = HttpMs15034()
