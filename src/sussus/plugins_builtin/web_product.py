"""Which program answers on a web port, and in which version: Grafana, a NAS, a printer.

Fetches ``/``, follows at most three redirects on the same service, and fetches
at most two icons (the one the page names, and ``/favicon.ico``; each may be
moved once): eight GET requests at most, usually three. What comes
back is compared, on this machine, with a library of about 3,500 recognisers
(``sussus/recognition``; docs/web-products.md). The library holds no path, so it
never causes a request. A path the web stage would refuse (logout, install, a
debug endpoint) is not followed.

Once a program is recognised, its version is read from those pages, or from one
or two fixed paths that its own row names (``recognition/products.py``): two more
requests for each of at most three programs. A path is never tried to see whether
a program is there. The known vulnerabilities of that version follow from the
component (``matching/matcher.py``).

A server can show a different site for each name. So a host with names listed in
scope is asked by address and then by each name, at the same address; a name that
shows the same page costs one request (or the redirects to it).

A page can say anything, so the finding is "probable". The evidence is the ids
of the recognisers, the path the version came from, its status and the version;
nothing else of an answer is stored (one that gives a version can hold an API key),
nor where the page redirected to (a path can hold a token). An overloaded or
restarting service, and a page that fits more than three programs, give "no
result": the program may still be there.
"""

from __future__ import annotations

from dataclasses import dataclass

from sussus.plugins.api import (
    MAX_VERSION_PATHS,
    AppliesTo,
    Component,
    Confidence,
    HttpResponse,
    LocalizedText,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Recognised,
    Severity,
    icon_path,
    read_version,
    recognise,
    redirect_path,
)

MAX_REDIRECTS = 3
MAX_BODY = 131072
MAX_PRODUCTS = 3
MAX_NAMES = 10


@dataclass(frozen=True, slots=True)
class Site:
    """The service as one name of the host shows it (``None``: asked by address)."""

    ctx: ProbeContext
    name: str | None

    async def get(self, path: str) -> HttpResponse:
        return await self.ctx.http("GET", path, max_body=MAX_BODY, hostname=self.name)

    async def icon(self, path: str) -> bytes | None:
        """The icon at ``path``, after at most one redirect."""
        for _ in range(2):
            answer = await self.get(path)
            if answer.status == 200:
                return None if answer.truncated else answer.body or None
            moved = redirect_path(answer.url, answer)
            if moved is None or moved == path:
                return None
            path = moved
        return None


@dataclass(frozen=True, slots=True)
class Found:
    product: Recognised
    site: str | None
    asked: str = ""  # where its version was asked for or read
    status: int = 0
    version: str = ""
    edition: str = ""
    cpe: str = ""


async def find_version(site: Site, product: Recognised, pages: list[HttpResponse]) -> Found:
    """``product`` with its version: from the pages at hand, or from the one or two
    fixed paths its row names. Nothing else of an answer is kept."""
    for version in product.versions:
        reading = None if version.path else read_version(version, pages)
        if reading is not None:
            cpe = version.cpe or product.cpe
            return Found(product, site.name, "/", pages[-1].status, *reading, cpe)
    asked, status = "", 0
    for path in list(dict.fromkeys(v.path for v in product.versions if v.path))[:MAX_VERSION_PATHS]:
        asked = path
        try:
            answer = await site.get(path)
        except (ConnectionError, TimeoutError):
            continue
        status = answer.status
        for version in product.versions:
            reading = read_version(version, [answer]) if version.path == path else None
            if reading is not None:
                cpe = version.cpe or product.cpe
                return Found(product, site.name, path, status, *reading, cpe)
    return Found(product, site.name, asked, status, cpe=product.cpe)


async def look(site: Site, seen: set[tuple[int, bytes]]) -> list[Found]:
    """The programs one site shows. A page that an earlier site showed as well is not
    looked at again: there the name makes no difference."""
    pages = [await site.get("/")]
    asked = ["/"]
    icons: list[bytes] = []
    lost: ConnectionError | TimeoutError | None = None
    try:
        while len(asked) <= MAX_REDIRECTS:
            path = redirect_path(pages[-1].url, pages[-1])
            if path is None or path in asked:
                break
            asked.append(path)
            pages.append(await site.get(path))
        shown = (pages[-1].status, pages[-1].body)
        if shown in seen:
            return []
        seen.add(shown)
        for name in dict.fromkeys((icon_path(pages[-1].url, pages[-1]), "/favicon.ico")):
            icon = await site.icon(name) if name is not None else None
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
    return [await find_version(site, product, pages) for product in products]


def observation(found: Found, discriminator: str) -> Observation:
    name = found.product.name
    host = f" (Host: {found.site})" if found.site else ""
    title = f"{name} {found.version}" if found.version else name
    summary = f"The web service{' at ' + found.site if found.site else ''} is {name}"
    excerpt = "recognised by: " + ", ".join(found.product.by[:5])
    asked = f", GET {found.asked}" if found.asked not in ("", "/") else ""
    if found.version:
        summary += f" {found.version}, going by its start page or icon and by the version it gives."
        excerpt += f"\nversion: {found.version}, from GET {found.asked} ({found.status})"
    else:
        summary += ", going by its start page or icon. This check did not read its version."
        if asked:
            excerpt += f"\nversion: not in GET {found.asked} ({found.status or 'no answer'})"
    component = None
    if found.cpe:
        component = Component(
            "cpe",
            found.cpe,
            found.version,
            (found.asked or "/") + host,
            edition=found.edition,
            display_name=name,
        )
    return Observation(
        summary=summary,
        excerpt=excerpt,
        request=f"GET /{asked}{host}",
        confidence=Confidence.PROBABLE,
        discriminator=discriminator,
        title=f"{title} recognised",
        component=component,
    )


class WebProduct(Plugin):
    meta = PluginMeta(
        id="web-product",
        name="Web application recognised",
        category="web",
        severity=Severity.INFO,
        description=(
            "The start page or the icon of this web service is that of a known program. The "
            "report names it so that it can be looked after: kept up to date, and reachable "
            "only for those who need it. Where the program tells its version, the known "
            "vulnerabilities of that version are separate findings."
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
                    "være tilgjengelig for dem som trenger det. Der programmet oppgir versjonen "
                    "sin, er de kjente sårbarhetene i den versjonen egne funn."
                ),
                remediation=(
                    "Kontroller at programmet skal kjøre her, at det er oppdatert, og at bare de "
                    "som trenger det, har tilgang."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        seen: set[tuple[int, bytes]] = set()
        programs: dict[str, dict[str, Found]] = {}  # name -> version -> where first seen
        failed: Exception | None = None
        for name in (None, *ctx.hostnames[:MAX_NAMES]):
            try:
                for found in await look(Site(ctx, name), seen):
                    programs.setdefault(found.product.name, {}).setdefault(found.version, found)
            except (ConnectionError, TimeoutError, NoResult) as error:
                failed = failed or error
        if failed is not None and not programs:
            raise failed
        out = []
        for program, versions in sorted(programs.items()):
            known = [found for version, found in versions.items() if version]
            for number, found in enumerate(known or versions.values()):
                # One program in two versions, under two names: two findings.
                apart = f"@{found.site}" if number else ""
                out.append(observation(found, program.lower() + apart))
        return out


PLUGIN = WebProduct()
