"""A Docker / OCI registry (distribution, API V2) answers without authentication.

``GET /v2/`` is the registry's version check. The specification says a
registry that implements API V2 answers it 200 and that "a properly secured
registry should return 401 when the '/v2/' endpoint is hit without
credentials", with a ``WWW-Authenticate`` challenge. Every answer under /v2/
carries ``Docker-Distribution-API-Version: registry/2.0``, which proves the
protocol. ``GET /v2/_catalog`` then lists the repositories; their names stay
out of the report (count and hash only).
Sources: distribution.github.io/distribution/spec/api/ and
distribution.github.io/distribution/about/deploying/ (read 2026-12-03).
"""

from __future__ import annotations

import json

from sussus.plugins.api import (
    AppliesTo,
    Confidence,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
    fingerprint,
)

CATALOG = "/v2/_catalog"


def repositories(body: bytes) -> list[str] | None:
    """The repository names of a catalog body, or None if it is not one."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    repos = data.get("repositories") if isinstance(data, dict) else None
    if not isinstance(repos, list) or not all(isinstance(r, str) for r in repos):
        return None
    return repos


class DockerRegistryOpen(Plugin):
    meta = PluginMeta(
        id="docker-registry-open",
        name="Container registry answers without authentication",
        category="service",
        severity=Severity.CRITICAL,
        # Without authentication the registry serves pulls and accepts pushes
        # (unless it runs read-only): images can be read and replaced.
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        cwe=("CWE-306",),
        description=(
            "A Docker/OCI registry (distribution, API V2) answers its API without asking for "
            "credentials. Anyone who can reach it can list and pull every image, including any "
            "secrets baked into them, and, unless the registry is read-only, push images that "
            "replace the ones your systems deploy."
        ),
        remediation=(
            "Require authentication (htpasswd basic auth behind TLS, or token authentication) "
            "and restrict the registry port to the hosts that build and deploy images."
        ),
        references=(
            "https://distribution.github.io/distribution/spec/api/",
            "https://distribution.github.io/distribution/about/deploying/",
        ),
        applies_to=AppliesTo(
            services=("http", "https", "http-alt", "https-alt", "ssl/http", "docker-registry"),
            ports=(443, 5000, 5001),
        ),
        translations={
            "nb": LocalizedText(
                name="Container-registry svarer uten autentisering",
                description=(
                    "Et Docker/OCI-registry (distribution, API V2) svarer på API-et sitt uten å be "
                    "om pålogging. Alle som kan nå det, kan liste og hente alle images, med de "
                    "hemmelighetene som er bygd inn i dem, og hvis registryet ikke er "
                    "skrivebeskyttet, laste opp images som erstatter dem systemene deres ruller ut."
                ),
                remediation=(
                    "Krev autentisering (htpasswd basic auth bak TLS, eller token-autentisering) "
                    "og begrens registry-porten til vertene som bygger og ruller ut images."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        base = await ctx.http("GET", "/v2/")
        api = base.header("docker-distribution-api-version") or ""
        if base.status != 200 or not api.startswith("registry/2"):
            return []  # 401: authentication is required; anything else: not a registry
        catalog = await ctx.http("GET", CATALOG)
        repos = repositories(catalog.body) if catalog.status == 200 else None
        if repos is None:
            listing = f"the catalog answered {catalog.status}"
            excerpt = f"GET /v2/: HTTP 200, Docker-Distribution-API-Version: {api[:40]}"
        else:
            more = " or more" if catalog.header("link") or catalog.truncated else ""
            listing = f"the catalog listed {len(repos)}{more} repositories"
            digest = fingerprint("\n".join(sorted(repos)).encode())
            excerpt = (
                f"GET /v2/: HTTP 200, Docker-Distribution-API-Version: {api[:40]}\n"
                f"repositories: {len(repos)}{more} (names withheld, sha256 {digest})"
            )
        return [
            Observation(
                summary=(
                    f"The registry answered GET /v2/ with 200 instead of 401 and {listing}, "
                    "without credentials."
                ),
                excerpt=excerpt,
                request=f"GET /v2/; GET {CATALOG}",
                confidence=Confidence.CONFIRMED,
                redacted=repos is not None,
            )
        ]


PLUGIN = DockerRegistryOpen()
