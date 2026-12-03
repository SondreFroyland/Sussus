"""Elasticsearch answers REST requests without authentication.

``GET /`` returns the cluster information document (cluster name, version,
the tagline "You Know, for Search") instead of 401. ``GET /_cat/indices?h=index``
then shows that index data is reachable too. Index names are not reported,
only their number and a hash.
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

TAGLINE = "You Know, for Search"
INDICES = "/_cat/indices?h=index"


def cluster_info(body: bytes) -> tuple[str, str] | None:
    """(version, cluster name) when ``body`` is Elasticsearch's root document."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or data.get("tagline") != TAGLINE:
        return None
    version = data.get("version")
    number = version.get("number") if isinstance(version, dict) else None
    name = data.get("cluster_name")
    if not isinstance(number, str) or not isinstance(name, str):
        return None
    return number[:40], name[:80]


class ElasticsearchNoAuth(Plugin):
    meta = PluginMeta(
        id="elasticsearch-no-auth",
        name="Elasticsearch accepts requests without authentication",
        category="service",
        severity=Severity.CRITICAL,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe=("CWE-306",),
        description=(
            "The Elasticsearch REST API answers without credentials: the security features are "
            "disabled. Anyone who can reach it can search, change and delete every index."
        ),
        remediation=(
            "Enable the security features (xpack.security.enabled: true) with passwords for the "
            "built-in users and TLS, and do not expose port 9200 beyond the hosts that need it."
        ),
        references=(
            "https://www.elastic.co/guide/en/elasticsearch/reference/7.17/security-minimal-setup.html",
            "https://www.elastic.co/guide/en/elasticsearch/reference/7.17/configuring-stack-security.html",
            "https://www.elastic.co/guide/en/elasticsearch/reference/7.17/cat-indices.html",
        ),
        applies_to=AppliesTo(services=("elasticsearch",), ports=(9200,)),
        translations={
            "nb": LocalizedText(
                name="Elasticsearch godtar forespørsler uten autentisering",
                description=(
                    "REST-API-et til Elasticsearch svarer uten påloggingsinformasjon: "
                    "sikkerhetsfunksjonene er slått av. Alle som kan nå det, kan søke i, endre og "
                    "slette alle indekser."
                ),
                remediation=(
                    "Slå på sikkerhetsfunksjonene (xpack.security.enabled: true) med passord for "
                    "de innebygde brukerne og TLS, og ikke eksponer port 9200 for andre enn "
                    "vertene som trenger den."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        root = await ctx.http("GET", "/")
        info = cluster_info(root.body) if root.status == 200 else None
        if info is None:
            return []  # 401 with security on, or not Elasticsearch
        version, cluster = info
        indices = await ctx.http("GET", INDICES)
        if indices.status in (401, 403):
            return []  # only an anonymous role for the root endpoint: data is protected
        printable = "".join(c for c in cluster if c.isprintable())
        if indices.status != 200:
            return [
                Observation(
                    summary=(
                        f"Elasticsearch {version} returned its cluster information without "
                        f"credentials; the index listing answered {indices.status}."
                    ),
                    excerpt=f"cluster_name: {printable}\nversion: {version}",
                    request=f"GET /; GET {INDICES}",
                    confidence=Confidence.PROBABLE,
                )
            ]
        names = sorted(line.strip() for line in indices.text.splitlines() if line.strip())
        more = " or more" if indices.truncated else ""
        digest = fingerprint("\n".join(names).encode())
        return [
            Observation(
                summary=(
                    f"Elasticsearch {version} answered without credentials and listed "
                    f"{len(names)}{more} indices; a secured cluster answers 401."
                ),
                excerpt=(
                    f"cluster_name: {printable}\nversion: {version}\n"
                    f"indices: {len(names)}{more} (names withheld, sha256 {digest})"
                ),
                request=f"GET /; GET {INDICES}",
                confidence=Confidence.CONFIRMED,
                redacted=True,
            )
        ]


PLUGIN = ElasticsearchNoAuth()
