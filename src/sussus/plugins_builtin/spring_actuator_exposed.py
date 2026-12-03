"""Spring Boot Actuator lists sensitive endpoints to anyone (Boot 2.0 and later).

``GET /actuator`` is Actuator's discovery page: a JSON document whose only key
is ``_links``, one link per endpoint exposed over HTTP, each an object with
``href`` and a boolean ``templated`` (``Link.java``; the map is built in
``WebMvcEndpointHandlerMapping`` / ``AbstractWebMvcEndpointHandlerMapping``).
It lists only exposed endpoints, so its link names say what an anonymous
client can reach without requesting any of them. Selector operations add a
templated link named ``<id>-<parameter>`` (``env-toMatch``, ``health-path``),
which is folded into its endpoint. The media type is
``application/vnd.spring-boot.actuator.v3+json`` from Boot 2.2 (``v2`` before,
``ApiVersion.java``); the lab's Boot 4.2.0 sends v3 for ``Accept: */*``.
Before 3.0 the application's own ObjectMapper writes the links and may drop
``"templated": false``, so ``templated`` is required only under plain
``application/json``. Defaults expose ``health`` (and ``info`` up to 2.4);
those two are not reported.

Only ``GET /actuator`` is sent, plus one request to a path that does not exist
(a server that answers every path with the same document is not Actuator).
No endpoint is ever requested: a GET or a HEAD of ``heapdump`` writes a heap
dump on the server (seen in the lab: HEAD answered with Content-Length
33369067), and ``env``, ``configprops``, ``threaddump``, ``httpexchanges`` or
``logfile`` would bring back secrets or other users' requests. Whether
Spring Security guards an endpoint the page lists cannot be told without
requesting it, hence "probable". Not covered: Spring Boot 1.x (endpoints at
the root, no discovery page by default), a management base path other than
``/actuator`` (``/manage``), and base path ``/``, which has no discovery page.

Sources: spring-boot-actuator and spring-boot-actuator-autoconfigure sources
jars 2.0.9, 2.2.13, 2.7.18, 3.0.13, 3.5.16 and 4.2.0 from Maven Central, and the
reference documentation sources (``endpoints.adoc``) at those tags on
raw.githubusercontent.com/spring-projects/spring-boot (read 2026-12-03;
docs.spring.io itself was not reachable). Lab: Boot 4.2.0, .140/.141.
"""

from __future__ import annotations

import json
import re

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
)

PATH = "/actuator"
# A path no application serves: a server answering it with a discovery page
# answers everything alike (a catch-all or a honeypot), and is not reported.
CONTROL_PATH = "/sussus-no-such-path/actuator"
MAX_BODY = 256 * 1024
MEDIA_TYPES = (
    "application/vnd.spring-boot.actuator.v3+json",
    "application/vnd.spring-boot.actuator.v2+json",
    "application/json",
)
# Boot's defaults: never a finding on their own.
DEFAULT_IDS = frozenset({"self", "health", "info"})
# Endpoints that hand out secrets, memory, other users' requests and sessions,
# or that change the application (shutdown, Spring Cloud's refresh/restart).
HIGH_IDS = frozenset(
    {
        "heapdump",
        "env",
        "configprops",
        "threaddump",
        "dump",
        "httpexchanges",
        "httptrace",
        "trace",
        "logfile",
        "jolokia",
        "gateway",
        "sessions",
        "shutdown",
        "refresh",
        "restart",
    }
)
MAX_LINKS = 200
_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
LOW_CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"


def discovery_links(content_type: str, body: bytes) -> dict[str, bool] | None:
    """The discovery page's links (name -> templated), or None if ``body`` is not one."""
    media = content_type.split(";", 1)[0].strip().lower()
    if media not in MEDIA_TYPES:
        return None
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or set(data) != {"_links"}:
        return None
    links = data["_links"]
    if not isinstance(links, dict) or "self" not in links or len(links) > MAX_LINKS:
        return None
    vendor = media != "application/json"
    found: dict[str, bool] = {}
    for name, link in links.items():
        if not isinstance(link, dict) or not isinstance(link.get("href"), str):
            return None
        if set(link) - {"href", "templated"}:
            return None  # HAL from Spring HATEOAS or Spring Data REST adds more
        templated = link.get("templated")
        if templated is None and not vendor:
            return None
        if templated is not None and not isinstance(templated, bool):
            return None
        found[name] = bool(templated)
    return found


def endpoint_ids(links: dict[str, bool]) -> list[str]:
    """Endpoint ids, sorted: selector links (``env-toMatch``) folded into their
    endpoint, ``self`` and names that are not plain ids left out."""
    names = {n for n in links if n != "self" and _ID.match(n)}
    selectors = {
        n for n in names if links[n] and any(n.startswith(other + "-") for other in names - {n})
    }
    return sorted(names - selectors)


def version_hint(content_type: str) -> str:
    media = content_type.split(";", 1)[0].strip().lower()
    if media == MEDIA_TYPES[0]:
        return "Spring Boot 2.2 or later"
    if media == MEDIA_TYPES[1]:
        return "Spring Boot 2.0 or 2.1"
    return "Spring Boot version not told"


class SpringActuatorExposed(Plugin):
    meta = PluginMeta(
        id="spring-boot-actuator-exposed",
        name="Spring Boot Actuator exposes sensitive endpoints",
        category="web",
        severity=Severity.HIGH,
        # env, heapdump and the like: configuration secrets, memory, other users'
        # requests. Only operational endpoints (beans, mappings, metrics) carry
        # LOW_CVSS (5.3).
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe=("CWE-215", "CWE-200"),
        description=(
            "The Spring Boot Actuator discovery page (/actuator) answers without a login and "
            "lists management endpoints that are exposed over HTTP. Depending on which are "
            "listed, anyone who can reach the application may read its configuration and "
            "environment (often with database passwords and API keys), download a heap dump "
            "with the secrets and session data held in memory, read other users' recent "
            "requests, or change log levels. Sussus read only the list and requested none of "
            "the endpoints."
        ),
        remediation=(
            "Expose only what is needed over HTTP (management.endpoints.web.exposure.include="
            "health), put the management endpoints on a separate port that only the "
            "operations network can reach (management.server.port), and require "
            "authentication for every endpoint except health with Spring Security."
        ),
        references=(
            # The reference documentation's source (docs.spring.io was not reachable
            # when this check was written).
            "https://raw.githubusercontent.com/spring-projects/spring-boot/v4.2.0/documentation/"
            "spring-boot-docs/src/docs/antora/modules/reference/pages/actuator/endpoints.adoc",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"),
            ports=(80, 443, 8080, 8081, 8443, 9090),
        ),
        translations={
            "nb": LocalizedText(
                name="Spring Boot Actuator eksponerer sensitive endepunkter",
                description=(
                    "Oversiktssiden til Spring Boot Actuator (/actuator) svarer uten pålogging "
                    "og lister administrasjonsendepunkter som er eksponert over HTTP. Avhengig "
                    "av hvilke som er listet, kan alle som når applikasjonen, lese "
                    "konfigurasjonen og miljøvariablene (ofte med databasepassord og "
                    "API-nøkler), laste ned en minnedump med hemmeligheter og sesjonsdata, "
                    "lese andre brukeres siste forespørsler eller endre loggnivåer. Sussus leste "
                    "bare listen og spurte ikke etter noen av endepunktene."
                ),
                remediation=(
                    "Eksponer bare det som trengs over HTTP (management.endpoints.web.exposure"
                    ".include=health), legg administrasjonsendepunktene på en egen port som "
                    "bare driftsnettet når (management.server.port), og krev autentisering for "
                    "alle endepunkter unntatt health med Spring Security."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("GET", PATH, max_body=MAX_BODY)
        content_type = response.header("content-type") or ""
        if response.status != 200 or response.truncated:
            return []
        links = discovery_links(content_type, response.body)
        if links is None:
            return []
        ids = endpoint_ids(links)
        exposed = [i for i in ids if i.lower() not in DEFAULT_IDS]
        if not exposed:
            return []  # Boot's defaults: health (and info)
        control = await ctx.http("GET", CONTROL_PATH, max_body=MAX_BODY)
        if control.status == 200 and (
            discovery_links(control.header("content-type") or "", control.body) is not None
        ):
            return []
        high = [i for i in exposed if i.lower() in HIGH_IDS]
        shown = ", ".join(high or exposed)
        among = "among them " if high else ""
        plural = "" if len(exposed) == 1 else "s"
        media = content_type.split(";", 1)[0].strip()[:80]
        return [
            Observation(
                summary=(
                    f"GET /actuator answered without a login and lists {len(exposed)} "
                    f"Actuator endpoint{plural} exposed over HTTP besides the defaults, "
                    f"{among}{shown}. None of them was requested."
                ),
                excerpt=(
                    f"Content-Type: {media}\n"
                    f"endpoints: {', '.join(ids)}\n"
                    f"{version_hint(content_type)}"
                ),
                request="GET /actuator",
                confidence=Confidence.PROBABLE,
                title="" if high else "Spring Boot Actuator lists internal endpoints",
                cvss_v31="" if high else LOW_CVSS,
            )
        ]


PLUGIN = SpringActuatorExposed()
