"""Symfony's web profiler is switched on (debug mode) and reachable.

In debug mode with the profiler, every response carries ``X-Debug-Token`` (six
hex digits, the token of the profile just stored) and, when the toolbar is on,
``X-Debug-Token-Link``: the absolute URL of that profile
(``WebDebugToolbarListener``). The profiler's home, ``GET /_profiler/``,
answers ``302`` to ``/_profiler/empty/search/results?limit=10``
(``ProfilerController::homeAction`` in 4.4 and 6.4, also read in 7.4). The
Symfony documentation (profiler.rst) says: "Never enable the profiler in
production environments as it will lead to major security vulnerabilities".
Stored profiles hold every client's request and response headers, cookies,
session data and the server's environment variables (``APP_SECRET``,
``DATABASE_URL``), and ``/_profiler/phpinfo`` shows the PHP configuration.

Requests: ``GET /`` (for the headers), ``GET <prefix>/`` without following the redirect,
and, when that matches, ``GET`` of a path that does not exist (a server answering
everything with the same redirect is not a profiler). The prefix is ``/_profiler`` or
the path of ``X-Debug-Token-Link`` when it ends in ``/_profiler/<token>``. When another
server answers ``/`` itself, the headers of the application's own answer to ``GET
/_profiler/`` (a 404 carries them too) are read instead, and a prefix named there is
asked for as well. Never requested: any profile (ours included: its request panel shows
the server's environment), the search results the redirect points to (other clients'
URLs and tokens), ``/_profiler/latest``, ``phpinfo``, ``open`` (a source file viewer)
and ``/_wdt/<token>``. The token is six hex digits, so even a hash of it could be
reversed: the evidence says only that the header was present. Every request to a
debug-mode application stores a profile; the check's requests do too, as any visitor's
would.
Not covered: legacy front controllers (``app_dev.php``) and a profiler under
another prefix that no response names.

Sources: symfony/web-profiler-bundle at v4.4.47, v6.4.51 and v7.4.24
(``Controller/ProfilerController.php``, ``EventListener/WebDebugToolbarListener
.php``, ``Resources/config/routing/profiler.xml``) and symfony-docs
``profiler.rst`` on branch 7.4, from raw.githubusercontent.com (read
2026-12-03; symfony.com was not reachable). Lab: Symfony 6.4.5 from Ubuntu
24.04's packages, .142-.144.
"""

from __future__ import annotations

import re

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    HttpResponse,
    LocalizedText,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
    excluded_gap,
    path_refusal,
)

DEFAULT_PREFIX = "/_profiler"
CONTROL_PREFIX = "/sussus-no-such-path/_profiler"
CONTROL_PATH = CONTROL_PREFIX + "/"
TOKEN = re.compile(r"^[0-9a-f]{6}$")
# The path of an X-Debug-Token-Link: <prefix>/<token>, where the prefix ends in
# /_profiler and holds nothing but plain path characters.
_LINK = re.compile(
    r"^(?:https?://[^/?#]*)?(?P<prefix>(?:/[A-Za-z0-9._~-]+)*/_profiler)/[0-9a-f]{6}$"
)
# The Location of the profiler home's redirect, absolute or not.
_LOCATION = re.compile(r"^(?:https?://[^/?#]*)?(?P<path>/[^?#]*)\?(?P<query>[^#]*)$")
MEDIUM_CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"


def profiler_prefix(link: str | None) -> str | None:
    """The profiler's path prefix named by ``X-Debug-Token-Link``, if it names one."""
    if link:
        match = _LINK.match(link.strip())
        if match and ".." not in match["prefix"] and len(match["prefix"]) <= 100:
            return match["prefix"]
    return None


def debug_headers(response: HttpResponse) -> tuple[bool, str | None]:
    """Whether the response carries a profiler token, and the prefix its link names."""
    if TOKEN.match((response.header("x-debug-token") or "").strip()) is None:
        return False, None
    return True, profiler_prefix(response.header("x-debug-token-link"))


def may_ask(ctx: ProbeContext, prefix: str, held_back: list[str]) -> bool:
    """Not when the engagement excludes the path (a profiler is a debug endpoint anyway)."""
    if path_refusal(ctx, prefix + "/") != "excluded":
        return True
    held_back.append(prefix + "/")
    return False


def is_profiler_home(status: int, location: str | None, prefix: str) -> bool:
    """Whether ``GET <prefix>/`` answered as ProfilerController::homeAction does."""
    if status != 302 or not location:
        return False
    match = _LOCATION.match(location.strip())
    if match is None:
        return False
    return match["path"] == f"{prefix}/empty/search/results" and "limit=10" in match["query"].split(
        "&"
    )


class SymfonyProfilerExposed(Plugin):
    meta = PluginMeta(
        id="symfony-profiler-exposed",
        name="Symfony web profiler reachable",
        category="web",
        severity=Severity.HIGH,
        # Stored profiles: other users' cookies and sessions, the server's
        # environment (APP_SECRET, database URL). A profiler that collects but
        # whose pages were not found carries MEDIUM_CVSS (5.3).
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe=("CWE-215", "CWE-489"),
        description=(
            "The Symfony application runs in debug mode with the web profiler, and the "
            "profiler's pages answer without a login. The profiler stores every request it "
            "sees: anyone who can reach it can browse other users' requests with their "
            "cookies, session data and form input, and the server's environment variables, "
            "which usually include the application secret and database credentials. Symfony's "
            "documentation says never to enable it in production. Sussus opened no profile."
        ),
        remediation=(
            "Run the application with APP_ENV=prod and APP_DEBUG=0 in every environment that "
            "others can reach, and install the profiler as a development dependency only "
            "(composer require --dev symfony/web-profiler-bundle, routes and bundle in the dev "
            "environment only). Treat the secrets the profiler could show as exposed and "
            "change them."
        ),
        references=(
            "https://raw.githubusercontent.com/symfony/symfony-docs/7.4/profiler.rst",
            "https://github.com/symfony/web-profiler-bundle",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8000, 8080, 8443),
        ),
        translations={
            "nb": LocalizedText(
                name="Symfony web profiler er tilgjengelig",
                description=(
                    "Symfony-applikasjonen kjører i debug-modus med web profiler, og sidene til "
                    "profileren svarer uten pålogging. Profileren lagrer hver forespørsel den "
                    "ser: alle som når den, kan bla i andre brukeres forespørsler med "
                    "informasjonskapsler, sesjonsdata og skjemadata, og i serverens "
                    "miljøvariabler, som vanligvis har applikasjonshemmeligheten og "
                    "passordet til databasen. Symfonys dokumentasjon sier at den aldri skal være "
                    "på i produksjon. Sussus åpnet ingen profil."
                ),
                remediation=(
                    "Kjør applikasjonen med APP_ENV=prod og APP_DEBUG=0 i alle miljøer som "
                    "andre når, og installer profileren bare som utviklingsavhengighet "
                    "(composer require --dev symfony/web-profiler-bundle, ruter og bundle bare "
                    "i dev-miljøet). Regn hemmelighetene profileren kunne vise som lekket, og "
                    "bytt dem."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        held_back: list[str] = []
        found = await self.look(ctx, held_back)
        if held_back:
            raise NoResult(excluded_gap(held_back), found)
        return found

    async def look(self, ctx: ProbeContext, held_back: list[str]) -> list[Observation]:
        seen, asked = "/", "GET /"  # where the headers were read, and what was requested
        page = await ctx.http("GET", "/", max_body=4096)
        collecting, named = debug_headers(page)
        prefix = named if named and may_ask(ctx, named, held_back) else DEFAULT_PREFIX
        home = await ctx.http("GET", prefix + "/", max_body=4096)
        asked += f" ; GET {prefix}/"
        if not collecting:
            collecting, named = debug_headers(home)
            if collecting:
                seen = f"{prefix}/"
            if named and named != prefix and may_ask(ctx, named, held_back):
                prefix = named
                home = await ctx.http("GET", prefix + "/", max_body=4096)
                asked += f" ; GET {prefix}/"
        reachable = is_profiler_home(home.status, home.header("location"), prefix)
        if reachable:
            control = await ctx.http("GET", CONTROL_PATH, max_body=4096)
            location = control.header("location")
            # A server that answers everything alike, with a fixed redirect or
            # one built from the path it was asked for.
            if any(is_profiler_home(control.status, location, p) for p in (prefix, CONTROL_PREFIX)):
                return []
        if not reachable and not collecting:
            return []
        if not collecting:
            header_lines = f"X-Debug-Token: absent on {asked}\n"
        elif named:
            header_lines = (
                f"X-Debug-Token: present (value withheld)\nX-Debug-Token-Link: {named}/{{token}}\n"
            )
        else:
            header_lines = "X-Debug-Token: present (value withheld)\n"
        if reachable:
            return [
                Observation(
                    summary=(
                        f"GET {prefix}/ answered with the Symfony profiler's redirect to its "
                        "search results: the profiler's pages are reachable without a login"
                        + (f", and GET {seen} carried a profiler token." if collecting else ".")
                        + " No profile was opened."
                    ),
                    excerpt=(
                        f"{header_lines}GET {prefix}/ -> 302 Location: "
                        f"{prefix}/empty/search/results?limit=10"
                    ),
                    request=asked,
                    confidence=Confidence.CONFIRMED,
                    discriminator=prefix,
                )
            ]
        return [
            Observation(
                summary=(
                    f"GET {seen} carried an X-Debug-Token header: the application runs in debug "
                    "mode and the Symfony profiler stores every request. Its pages did not "
                    f"answer at {prefix}/ (they may sit under another prefix)."
                ),
                excerpt=f"{header_lines}GET {prefix}/ -> {home.status}",
                request=asked,
                confidence=Confidence.CONFIRMED,
                discriminator=prefix,
                title="Symfony profiler active (debug mode)",
                cvss_v31=MEDIUM_CVSS,
            )
        ]


PLUGIN = SymfonyProfilerExposed()
