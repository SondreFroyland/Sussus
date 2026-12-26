"""Which program answers on a web port: Grafana, a NAS, a printer.

Fetches ``/``, follows at most three redirects on the same service, and fetches
at most two icons (the one the page names, and ``/favicon.ico``; each may be
moved once): eight GET requests at most, usually three. What comes
back is compared, on this machine, with a library of about 3,500 recognisers
(``sussus/recognition``; docs/web-products.md). The library holds no path, so it
never causes a request. A path the web stage would refuse (logout, install, a
debug endpoint) is not followed.

A page can say anything, so the finding is "probable". The evidence is the ids
of the recognisers; nothing of the page is stored, nor where it redirected to (a
path can hold a token). An overloaded or restarting service, and a page that fits
more than three programs, give "no result": the program may still be there.
"""

from __future__ import annotations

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
    icon_path,
    recognise,
    redirect_path,
)

MAX_REDIRECTS = 3
MAX_BODY = 131072
MAX_PRODUCTS = 3


async def fetch_icon(ctx: ProbeContext, path: str) -> bytes | None:
    """The icon at ``path``, after at most one redirect."""
    for _ in range(2):
        answer = await ctx.http("GET", path, max_body=MAX_BODY)
        if answer.status == 200:
            return None if answer.truncated else answer.body or None
        moved = redirect_path(answer.url, answer)
        if moved is None or moved == path:
            return None
        path = moved
    return None


class WebProduct(Plugin):
    meta = PluginMeta(
        id="web-product",
        name="Web application recognised",
        category="web",
        severity=Severity.INFO,
        description=(
            "The start page or the icon of this web service is that of a known program. The "
            "report names it so that it can be looked after: kept up to date, and reachable "
            "only for those who need it."
        ),
        remediation=(
            "Check that the program is meant to run here, that it is up to date, and that only "
            "those who need it can reach it."
        ),
        references=(
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework",
            "https://github.com/projectdiscovery/nuclei-templates",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            # The usual ports of web programs too: without Nmap they have no service name.
            ports=(
                *(80, 443, 8080, 8443),
                *(
                    1880,
                    3000,
                    3001,
                    5678,
                    7878,
                    8025,
                    8081,
                    8083,
                    8086,
                    8096,
                    8111,
                    8123,
                    8161,
                    8200,
                ),
                *(8384, 8888, 8989, 9000, 11434, 15672, 32400),
            ),
        ),
        translations={
            "nb": LocalizedText(
                name="Webprogram gjenkjent",
                description=(
                    "Startsiden eller ikonet til denne webtjenesten tilhører et kjent program. "
                    "Rapporten navngir det, slik at det kan følges opp: holdes oppdatert og bare "
                    "være tilgjengelig for dem som trenger det."
                ),
                remediation=(
                    "Kontroller at programmet skal kjøre her, at det er oppdatert, og at bare de "
                    "som trenger det, har tilgang."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        pages = [await ctx.http("GET", "/", max_body=MAX_BODY)]
        asked = ["/"]
        icons: list[bytes] = []
        lost: ConnectionError | TimeoutError | None = None
        try:
            while len(asked) <= MAX_REDIRECTS:
                path = redirect_path(pages[-1].url, pages[-1])
                if path is None or path in asked:
                    break
                asked.append(path)
                pages.append(await ctx.http("GET", path, max_body=MAX_BODY))
            for name in dict.fromkeys((icon_path(pages[-1].url, pages[-1]), "/favicon.ico")):
                icon = await fetch_icon(ctx, name) if name is not None else None
                if icon is not None:
                    icons.append(icon)
        except (ConnectionError, TimeoutError) as error:
            lost = error  # the start page answered: go by what there is
        products = await recognise(pages, icons)
        if lost is not None and not products:
            raise lost  # what is missing may be what names it: "no result", not "nothing"
        if len(products) > MAX_PRODUCTS:
            raise NoResult(f"{len(products)} programs fit the start page, so none is named")
        if not products and (pages[-1].status >= 500 or pages[-1].status == 429):
            raise NoResult(f"the start page answered {pages[-1].status}")
        return [
            Observation(
                summary=f"The web service is {product.name}, going by its start page or icon.",
                excerpt="recognised by: " + ", ".join(product.by[:5]),
                request="GET /",
                confidence=Confidence.PROBABLE,
                discriminator=product.name.lower(),
                title=f"{product.name} recognised",
            )
            for product in products
        ]


PLUGIN = WebProduct()
