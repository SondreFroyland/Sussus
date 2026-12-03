"""Kubernetes kubelet or API server serves cluster data to anonymous users.

* kubelet, 10250 (HTTPS): the kubelet's defaults are ``--anonymous-auth=true``
  and ``--authorization-mode=AlwaysAllow``; anonymous requests become
  ``system:anonymous``. Left like that, ``GET /pods`` returns a PodList, and
  every other kubelet path (``nodes/proxy``, which includes running commands
  in containers) is open too.
* kubelet read-only port, 10255 (HTTP): "no authentication/authorization" by
  design; ``GET /pods`` shows every pod spec on the node.
* API server, 6443: anonymous requests are on by default, but RBAC grants
  ``system:unauthenticated`` only non-sensitive discovery information, so
  ``/version`` is no finding. ``GET /api/v1/namespaces`` returning a
  NamespaceList means someone bound a real role to anonymous users.

A protected kubelet answers 401 (anonymous off) or 403 (Webhook authorization);
the API server answers 401 or a 403 Status. Pod and namespace names stay out
of the report (pod specs carry environment variables): count and hash only.
Sources: kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/,
.../authentication/ (anonymous requests), .../rbac/ (discovery roles),
.../command-line-tools-reference/kubelet/, and the PodList and NamespaceList
API reference pages (read 2026-12-03).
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

READ_ONLY = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
# port -> (path, list kind, what answered, CVSS of the finding)
ENDPOINTS = {
    10250: (
        "/pods",
        "PodList",
        "kubelet API",
        # AlwaysAllow covers nodes/proxy: commands in every container on the node.
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    ),
    10255: ("/pods", "PodList", "kubelet read-only port", READ_ONLY),
    6443: ("/api/v1/namespaces", "NamespaceList", "Kubernetes API server", READ_ONLY),
}


def list_names(body: bytes, kind: str) -> list[str] | None:
    """The object names of a Kubernetes list of ``kind``, or None if it is not one."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or data.get("kind") != kind:
        return None
    items = data.get("items")
    if not isinstance(items, list):
        return None
    names: list[str] = []
    for item in items:
        meta = item.get("metadata") if isinstance(item, dict) else None
        if isinstance(meta, dict):
            names.append(f"{meta.get('namespace', '')}/{meta.get('name', '')}")
    return names


class KubernetesAnonymousAccess(Plugin):
    meta = PluginMeta(
        id="kubernetes-anonymous-access",
        name="Kubernetes kubelet or API server answers anonymous requests",
        category="service",
        severity=Severity.CRITICAL,
        # The kubelet on 10250 with AlwaysAllow is the worst case (10.0); the
        # read-only port and an API server listing namespaces carry READ_ONLY.
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        cwe=("CWE-306", "CWE-862"),
        description=(
            "A Kubernetes component returns cluster objects to a request without credentials. "
            "A kubelet left at its defaults (anonymous authentication on, authorization "
            "AlwaysAllow) lets anyone list the pods on the node and run commands in their "
            "containers; the kubelet read-only port shows every pod specification, including "
            "environment variables; an API server that lists namespaces to anonymous users has "
            "a role bound to system:anonymous or system:unauthenticated."
        ),
        remediation=(
            "Kubelet: set authentication.anonymous.enabled to false and authorization.mode to "
            "Webhook, and set readOnlyPort to 0. API server: remove role bindings that name "
            "system:anonymous or system:unauthenticated (beyond the default discovery roles), "
            "or start it with --anonymous-auth=false. Restrict ports 6443, 10250 and 10255 to "
            "the control plane and nodes."
        ),
        references=(
            "https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/",
            "https://kubernetes.io/docs/reference/access-authn-authz/authentication/#anonymous-requests",
            "https://kubernetes.io/docs/reference/access-authn-authz/rbac/#discovery-roles",
            "https://kubernetes.io/docs/reference/command-line-tools-reference/kubelet/",
        ),
        applies_to=AppliesTo(ports=tuple(ENDPOINTS)),
        translations={
            "nb": LocalizedText(
                name="Kubernetes kubelet eller API-server svarer på anonyme forespørsler",
                description=(
                    "En Kubernetes-komponent returnerer klyngeobjekter på en forespørsel uten "
                    "pålogging. En kubelet med standardinnstillingene (anonym autentisering på, "
                    "autorisasjon AlwaysAllow) lar hvem som helst liste podene på noden og kjøre "
                    "kommandoer i containerne deres; kubeletens skrivebeskyttede port viser "
                    "spesifikasjonen til alle podene, med miljøvariabler; en API-server som lister "
                    "navnerom for anonyme brukere, har en rolle bundet til system:anonymous eller "
                    "system:unauthenticated."
                ),
                remediation=(
                    "Kubelet: sett authentication.anonymous.enabled til false og "
                    "authorization.mode til Webhook, og sett readOnlyPort til 0. API-server: fjern "
                    "rollebindinger som nevner system:anonymous eller system:unauthenticated "
                    "(utover standardrollene for discovery), eller start den med "
                    "--anonymous-auth=false. Begrens portene 6443, 10250 og 10255 til "
                    "kontrollplanet og nodene."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        path, kind, component, cvss = ENDPOINTS[ctx.service.port]
        response = await ctx.http("GET", path)
        names = list_names(response.body, kind) if response.status == 200 else None
        if names is None:
            return []  # 401/403: credentials or authorization required; or not Kubernetes
        digest = fingerprint("\n".join(sorted(names)).encode())
        return [
            Observation(
                summary=(
                    f"The {component} answered GET {path} without credentials with a {kind} "
                    f"of {len(names)} objects."
                ),
                excerpt=(
                    f"HTTP 200, kind: {kind}, items: {len(names)} (names withheld, sha256 {digest})"
                ),
                request=f"GET {path}",
                confidence=Confidence.CONFIRMED,
                redacted=True,
                title=f"{component} answers anonymous requests",
                cvss_v31=cvss,
            )
        ]


PLUGIN = KubernetesAnonymousAccess()
