"""The Docker Engine API is reachable without client authentication.

``GET /version`` (Engine API, SystemVersion) returns the daemon version and
API version. Whoever can call this API can start a privileged container that
mounts the host's root filesystem: it is root on the host. On 2376 the
request goes over TLS; a daemon with ``--tlsverify`` rejects the handshake
without a client certificate, so only an unprotected one answers.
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
)

FIELDS = ("Version", "ApiVersion", "MinAPIVersion", "Os", "Arch", "KernelVersion")


def version_info(body: bytes) -> dict[str, str] | None:
    """The string fields of a SystemVersion document, or None if it is not one."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    if not isinstance(data.get("ApiVersion"), str) or not isinstance(data.get("Version"), str):
        return None
    return {
        k: "".join(c for c in data[k] if c.isprintable())[:60]
        for k in FIELDS
        if isinstance(data.get(k), str)
    }


class DockerApiExposed(Plugin):
    meta = PluginMeta(
        id="docker-api-exposed",
        name="Docker Engine API exposed without authentication",
        category="service",
        severity=Severity.CRITICAL,
        # Control of the daemon is root on the host and every container (S:C).
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        cwe=("CWE-306",),
        description=(
            "The Docker daemon answers its Engine API over TCP without requiring a client "
            "certificate. Anyone who can reach it can create a container that mounts the host "
            "filesystem and so gains root on the host."
        ),
        remediation=(
            "Do not expose the daemon on TCP. If remote access is needed, use SSH or TLS with "
            "client certificate verification (--tlsverify) on port 2376, and firewall it."
        ),
        references=(
            "https://docs.docker.com/engine/daemon/remote-access/",
            "https://docs.docker.com/engine/security/protect-access/",
            "https://docs.docker.com/reference/api/engine/version/v1.45/",
        ),
        applies_to=AppliesTo(services=("docker", "docker-s"), ports=(2375, 2376)),
        translations={
            "nb": LocalizedText(
                name="Docker Engine API eksponert uten autentisering",
                description=(
                    "Docker-daemonen svarer på Engine API over TCP uten å kreve klientsertifikat. "
                    "Alle som kan nå den, kan opprette en container som monterer vertens "
                    "filsystem, og dermed få root-tilgang på verten."
                ),
                remediation=(
                    "Ikke eksponer daemonen over TCP. Hvis fjerntilgang er nødvendig, bruk SSH "
                    "eller TLS med verifisering av klientsertifikat (--tlsverify) på port 2376, og "
                    "skjerm porten med brannmur."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        response = await ctx.http("GET", "/version")
        info = version_info(response.body) if response.status == 200 else None
        if info is None:
            return []
        transport = "TLS without a client certificate" if ctx.service.tls else "plain HTTP"
        return [
            Observation(
                summary=(
                    f"The Docker Engine API answered GET /version over {transport}: Docker "
                    f"{info['Version']}, API {info['ApiVersion']}."
                ),
                excerpt="\n".join(f"{k}: {v}" for k, v in info.items()),
                request="GET /version",
                confidence=Confidence.CONFIRMED,
            )
        ]


PLUGIN = DockerApiExposed()
