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
shows the same page, byte for byte, costs one request (or the redirects to it). A path
that the engagement excludes is not asked for by name, a fixed one neither.

A service that stops answering is left alone, before it costs the host its other
checks: no name is asked for after two failures in a row, 60 requests or 30 seconds,
and no version path after one that got no answer. What was found by then is reported,
and what got no answer, or was not looked at, is a coverage gap ("no result"). Only a
service that answers by name and not at all by address has none for the address.

A page can say anything, so the finding is "probable". The evidence is the ids
of the recognisers, the path the version came from, its status and the version;
nothing else of an answer is stored (one that gives a version can hold an API key),
nor where the page redirected to (a path can hold a token). An overloaded or
restarting service, a page that names no program and was cut off, and one that fits
more than three programs, give "no result": the program may still be there.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace

from sussus.plugins.api import (
    MAX_VERSION_PATHS,
    NOT_SERVED,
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
    ProgramAt,
    Recognised,
    Severity,
    SiteSeen,
    excluded_gap,
    http_gap,
    icon_path,
    path_refusal,
    read_version,
    recognise,
    redirect_path,
    redirect_target,
    shown_path,
)

MAX_REDIRECTS = 3
_TOKEN = re.compile(rb"[A-Za-z0-9+/=_-]{20,}")
_HOST = re.compile(r"https?://(\[[^\]]+\]|[^/:?#]+)")
MAX_PRODUCTS = 3
MAX_NAMES = 10
KNOWN_LOGIN = (
    "It comes with a default password, at least in some versions. Sussus does not try "
    "passwords. Check that the default one was changed."
)


class LeftOut(NoResult):
    """Only what the engagement excludes is missing."""

    def __init__(self, paths: Iterable[str], observations: Sequence[Observation] = ()) -> None:
        self.paths = tuple(paths)
        super().__init__(excluded_gap(self.paths), observations)

    @staticmethod
    def alone(errors: Iterable[Exception]) -> list[str]:
        """The paths left out, when nothing else went wrong at any name; none otherwise."""
        paths: list[str] = []
        for error in errors:
            if not isinstance(error, LeftOut):
                return []
            paths += error.paths
        return paths


@dataclass(frozen=True, slots=True)
class Site:
    """The service as one name of the host shows it, and what was seen of it."""

    ctx: ProbeContext
    seen: SiteSeen
    left_out: list[str] = field(default_factory=list)  # icons that the engagement excludes

    def refused(self, path: str) -> bool:
        """Whether an icon that an answer chose is not to be asked for."""
        why = path_refusal(self.ctx, path, self.seen.name)
        if why == "excluded":
            self.left_out.append(path)
        return why is not None

    def excluded(self, path: str) -> bool:
        """Whether the engagement keeps ``path`` from being asked for by this name."""
        fixed = path.partition("?")[0]
        return bool(self.seen.name) and path_refusal(self.ctx, fixed, self.seen.name) == "excluded"

    async def get(self, path: str) -> HttpResponse:
        if self.excluded(path):
            raise LeftOut([path])
        return await self.ctx.visit.ask(self.ctx, path, self.seen.name)

    async def icon(self, path: str) -> tuple[bytes, list[str]] | None:
        """The icon at ``path``, after at most one redirect, and the paths asked for."""
        asked: list[str] = []
        for _ in range(2):
            if self.excluded(path):
                self.left_out.append(path)
                return None
            answer = await self.get(path)
            asked.append(shown_path(path))
            if answer.status == 200:
                return None if answer.truncated or not answer.body else (answer.body, asked)
            moved = redirect_path(answer.url, answer)
            if moved is None or moved == path or self.refused(moved):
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
    parts: tuple[tuple[str, str, str], ...] = ()  # name, CPE name and version
    icons: tuple[str, ...] = ()  # the paths of the icons, when only they named it


def read_from(
    product: Recognised, site: str | None, path: str, answer: HttpResponse
) -> Found | None:
    """``product`` with the version that the answer from ``path`` gives. Nothing else of
    the answer is kept."""
    for version in product.versions:
        reading = None
        if version.path == path and not version.part_name:
            reading = read_version(version, [answer])
        if reading is not None:
            parts = tuple(
                (v.part_name, v.cpe, part.version)
                for v in product.versions
                if v.part_name and v.path == path and (part := read_version(v, [answer]))
            )
            cpe = version.cpe or product.cpe
            return Found(product, site, path, answer.status, *reading, cpe, parts)
    return None


async def find_version(site: Site, product: Recognised, pages: list[HttpResponse]) -> Found:
    """``product`` with its version: from the pages at hand, or from the one or two
    fixed paths its row names."""
    name, answers = site.seen.name, site.seen.answers
    own = [v for v in product.versions if not v.part_name]
    for version in own:
        reading = None if version.path else read_version(version, pages)
        if reading is not None:
            cpe = version.cpe or product.cpe
            return Found(product, name, "/", pages[-1].status, *reading, cpe)
    asked, status = "", 0
    for path in list(dict.fromkeys(v.path for v in own if v.path))[:MAX_VERSION_PATHS]:
        if any(None in seen.answers.values() for seen in site.ctx.visit.sites):
            break  # no version path is asked for after one that got no answer
        if site.excluded(path):
            continue
        asked = path
        try:
            answer = answers[path] = await site.get(path)
        except (ConnectionError, TimeoutError):
            answers[path], status = None, 0
            break
        status = answer.status
        found = read_from(product, name, path, answer)
        if found is not None:
            if status in NOT_SERVED:
                site.ctx.visit.own_statuses.append(status)
            return found
    return Found(product, name, asked, status, cpe=product.cpe)


def shape(site: SiteSeen) -> tuple[int, bytes]:
    """The start page without what a program makes anew for each visitor, and without the
    name it was asked by, which some write into every address."""
    last = site.pages[-1][1]
    asked = _HOST.match(last.url)
    body = last.body.replace(asked[1].encode(), b"") if asked else last.body
    return last.status, _TOKEN.sub(b"", body)


async def look(ctx: ProbeContext, name: str | None) -> tuple[list[Found], str]:
    """The programs one site shows, and which request got no answer ("" for none). For a page
    that an earlier site showed as well, the icon is not asked for again. The version is: two
    servers of one program share a start page."""
    site = Site(ctx, SiteSeen(name))
    site.seen.pages.append(("/", await site.get("/")))
    ctx.visit.sites.append(site.seen)
    asked = ["/"]
    icons: tuple[bytes, ...] = ()
    where: list[str] = []  # the icons that were read
    earlier: list[SiteSeen] = []
    lost: ConnectionError | TimeoutError | None = None
    try:
        while len(asked) <= MAX_REDIRECTS:
            last = site.seen.pages[-1][1]
            path = redirect_path(last.url, last)
            if path is None or path in asked or path_refusal(ctx, path, name):
                break
            asked.append(path)
            site.seen.pages.append((path, await site.get(path)))
        last = site.seen.pages[-1][1]
        for one in ctx.visit.sites[:-1]:
            shown = one.pages[-1][1]
            if one.known and (shown.status, shown.body) == (last.status, last.body):
                earlier.append(one)
        # An empty page, such as a 401 or a redirect, says nothing of which program it is.
        if earlier and last.status == 200 and last.body:
            icons = earlier[0].icons
        else:
            named = icon_path(last.url, last)
            if named is not None and site.refused(named):
                named = None
            for place in dict.fromkeys((named, "/favicon.ico")):
                if place is None or place in site.left_out:
                    continue
                icon = await site.icon(place)
                if icon is not None:
                    icons += (icon[0],)
                    where += icon[1]
    except (ConnectionError, TimeoutError) as error:
        lost = error  # the start page answered: go by what there is
    pages = [answer for _, answer in site.seen.pages]
    products = await recognise(pages, icons)
    if lost is not None and not products:
        raise lost  # what is missing may be what names it: "no result", not "nothing"
    if len(products) > MAX_PRODUCTS:
        raise NoResult(f"{len(products)} programs fit the start page, so none is named")
    if not products and (pages[-1].status >= 500 or pages[-1].status == 429):
        raise NoResult(f"the start page answered {pages[-1].status}")
    if not products and not pages[-1].end_read:
        raise NoResult("the start page was not read to its end")
    if not products and redirect_target(pages[-1].url, pages[-1]) is not None:
        # Another path of the same service, refused, asked for already or one too many.
        raise NoResult("the start page redirects to a page that this check did not read")
    if not products and site.left_out:
        raise LeftOut(site.left_out)
    names = [product.name for product in products]
    mine = shape(site.seen)
    alike = (one for one in ctx.visit.sites[:-1] if one.known and shape(one) == mine)
    site.seen.icons, site.seen.known = icons, lost is None
    site.seen.programs = tuple(ProgramAt(name) for name in names)
    site.seen.same_as = next((e for e in alike if [p.name for p in e.programs] == names), None)
    found = [await find_version(site, product, pages) for product in products]
    site.seen.programs = tuple(ProgramAt(f.product.name, f.version, f.cpe) for f in found)
    if where:
        by_page = {product.name for product in await recognise(pages, ())}
        found = [f if f.product.name in by_page else replace(f, icons=tuple(where)) for f in found]
    silent = [f"GET {path}" for path, answer in site.seen.answers.items() if answer is None]
    if lost is not None:  # not its path: a redirect can hold a token
        silent.insert(0, "a page or an icon that the start page leads to")
    return found, f"no answer to {' and '.join(silent)}" if silent else ""


def observation(found: Found, discriminator: str) -> Observation:
    name = found.product.name
    host = f" (Host: {found.site})" if found.site else ""
    title = f"{name} {found.version}" if found.version else name
    summary = f"The web service{' at ' + found.site if found.site else ''} is {name}"
    excerpt = "recognised by: " + ", ".join(found.product.by[:5])
    asked = f", GET {found.asked}" if found.asked not in ("", "/") else ""
    icons = "".join(f", GET {icon}" for icon in found.icons)
    if found.version:
        summary += f" {found.version}, going by its start page or icon and by the version it gives."
        excerpt += f"\nversion: {found.version}, from GET {found.asked} ({found.status})"
    else:
        summary += ", going by its start page or icon. This check did not read its version."
        if asked:
            excerpt += f"\nversion: not in GET {found.asked} ({found.status or 'no answer'})"
    if found.product.default_password:
        summary += " " + KNOWN_LOGIN
    component = None
    where = (found.asked or "/") + host
    if found.cpe:
        component = Component(
            "cpe", found.cpe, found.version, where, edition=found.edition, display_name=name
        )
    return Observation(
        summary=summary,
        excerpt=excerpt,
        request=f"GET /{icons}{asked}{host}",
        confidence=Confidence.PROBABLE,
        discriminator=discriminator,
        title=f"{title} recognised",
        component=component,
        parts=tuple(
            Component("cpe", cpe, version, where, display_name=part)
            for part, cpe, version in found.parts
        ),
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
                *(5050, 5540, 8001, 8088, 8384, 8888, 8989, 9000, 9091, 9093, 9696, 11434),
                *(15672, 19999, 32400),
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
        programs: dict[str, dict[str, Found]] = {}  # name -> version -> where first seen
        failed: list[tuple[str | None, Exception]] = []
        for number, name in enumerate((None, *ctx.hostnames)):
            try:
                why = ctx.visit.enough() or (
                    f"after {MAX_NAMES} names" if number > MAX_NAMES else ""
                )
                if why:
                    raise NoResult(f"not looked at: {why}")
                shown, silent = await look(ctx, name)
                for found in shown:
                    versions = programs.setdefault(found.product.name, {})
                    known = versions.setdefault(found.version, found)
                    # ``sussus diff`` must know every icon that named it, at any name.
                    icons = tuple(dict.fromkeys((*known.icons, *found.icons)))
                    versions[found.version] = replace(known, icons=icons)
                if silent:
                    raise NoResult(silent)
            except (ConnectionError, TimeoutError, NoResult) as error:
                failed.append((name, error))
        if failed and not programs:
            if left_out := LeftOut.alone(error for _, error in failed):
                raise LeftOut(left_out)
            # An exclusion must not hide that another name gave no answer.
            first = next(error for _, error in failed if not isinstance(error, LeftOut))
            statuses = [page.status for site in ctx.visit.sites for _, page in site.pages]
            if isinstance(first, NoResult) and all(s in NOT_SERVED for s in statuses):
                raise NoResult(http_gap(statuses) or first.detail)  # as every check says it
            raise first
        seen = self.observations(programs)
        # A server that shows its programs by name only often has no answer by address.
        answered = any(site.name is None for site in ctx.visit.sites)
        failed = [(name, error) for name, error in failed if name is not None or answered]
        if left_out := LeftOut.alone(error for _, error in failed):
            # ``sussus diff`` knows this text: what is never asked for keeps nothing else open.
            raise LeftOut(left_out, seen)
        said = [
            (name, error.detail if isinstance(error, NoResult) else type(error).__name__)
            for name, error in failed
        ]
        gaps = [f"asked by address: {what}" for name, what in said if name is None]
        if by_name := ", ".join(f"{name} ({what})" for name, what in said if name is not None):
            gaps.append(f"asked by name: {by_name}")
        if gaps:
            raise NoResult("; ".join(gaps), seen)
        return seen

    @staticmethod
    def observations(programs: dict[str, dict[str, Found]]) -> list[Observation]:
        out = []
        for program, versions in sorted(programs.items()):
            # One program in two versions, under two names: two findings. One more for a
            # site that hides its version, or its matches would count as gone.
            for number, found in enumerate(sorted(versions.values(), key=lambda f: not f.version)):
                apart = f"@{found.site or 'address'}" if number else ""
                out.append(observation(found, program.lower() + apart))
        return out


PLUGIN = WebProduct()
