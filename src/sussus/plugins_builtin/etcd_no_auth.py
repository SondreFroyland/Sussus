"""etcd serves its client API without a client certificate, with v3 RBAC off or v2 open.

GET requests only, never a key or a value:

1. ``GET /version``: identifies etcd. The body is a JSON object with a
   version-shaped ``etcdserver`` and an ``etcdcluster`` that is a version or
   "not_decided" (3.6 and later add ``storage``). An answer at all means no
   client certificate was required: with ``--client-cert-auth`` the TLS
   exchange fails ("certificate required" alert on the first read) and the
   engine records no result. A 421 with etcd's DNS-rebinding text
   (CVE-2018-5702) is etcd's ``--host-whitelist`` refusing the IP as Host;
   that allow-list only applies to plain-HTTP requests and does not stop gRPC
   clients (observed), so it is reported as probable and nothing more is sent.
2. ``GET /metrics`` (up to 1 MiB; the body is 150-190 KB). Three lines are
   read: ``etcd_debugging_auth_revision``, ``etcd_debugging_mvcc_keys_total``
   (a count, no names) and ``etcd_server_version{server_version=...}``, which
   must equal ``etcdserver`` when present (it sorts late and may be cut off).
   The auth store starts at revision 1, and every user or role change (adding
   the root user that ``auth enable`` requires included) commits a new one, so
   revision 1 means v3 RBAC is off. ``/metrics`` is not covered by RBAC (etcd
   documents this), so it answers the same with RBAC on, with a revision above
   1; that is no finding (users may exist without RBAC enabled: then this is a
   false negative, accepted).
3. ``GET /v3/kv/range`` (``/v3beta/kv/range`` on 3.3, ``/v3alpha/kv/range``
   below 3.3: the prefix each version mounts): the gRPC gateway registers POST
   only, so a GET answers 501 with ``{"code": 12, ...}`` (3.6, 3.7) or 405
   "Method Not Allowed" (3.1-3.5) when the gateway is mounted and 404 when it
   is not. Nothing is read. Real etcd never answers it with 2xx or 3xx, so such
   an answer means a lookalike (a catch-all page): nothing is reported. Neither
   is a ``/metrics`` that answers 200 in full without a single etcd line, unless
   the gateway answered as etcd does.
4. Only when ``etcdserver`` is below 3.6: ``GET /v2/auth/enable``. 200
   ``{"enabled": false}`` means the v2 API is on (``--enable-v2``, the 3.3
   default) without v2 authentication: the v2 store is open even when v3 RBAC
   is on. 3.6 removed the v2 API.
5. Only when ``/version`` is 404 and ``/metrics`` carries etcd metrics:
   ``GET /proxy/health``. 200 is ``etcd grpc-proxy``, which forwards the v3
   gRPC API (observed) and serves its backend's metrics; 404 is a
   ``--listen-metrics-urls`` port, no finding.

Verdicts (one observation at most): revision 1 and the gateway mounted is
confirmed; the v2 API without v2 auth is confirmed; revision 1 with the
gateway 404 (a gateway-off listener with gRPC open, or a
``--listen-client-http-urls`` listener without KV access: GET cannot tell),
metrics without the revision line or with another version, the host
allow-list, and grpc-proxy are probable; a revision above 1, a gateway answer
of 401/403 (a front proxy that asks for credentials) and anything that is not
etcd give nothing. Known rare false positive: auth enabled on etcd 3.0, which
had no auth revision, and no user or role changed since (3.1+ then starts the
revision at 1 with auth still on).

What is stored: the server, cluster and storage versions, the key count, the
auth revision and status codes. Never requested: ``/debug/vars`` (its
``cmdline`` holds the whole command line), ``/v2/keys`` (a plain GET returns
the values of top-level keys), ``/v2/members`` and ``/v2/machines`` (peer and
client URLs), anything with a websocket ``Upgrade`` header (the gateway turns
those into POST). Conclusions are never drawn from ``/health`` (it reads as
root), OPTIONS or CORS headers.

CVE matching: a finding from ``/version`` carries ``etcdserver`` as the
component ``etcd:etcd`` (NVD's CPE, e.g. CVE-2023-32082); the grpc-proxy and
host allow-list findings carry none (the version there is the backend's, or
none), nor does an etcd without a finding (``sussus diff`` keeps the older
scan's matches "not re-tested" then: rule 6 in ``report/diff.py``). Not matched: NVD's older
``redhat:etcd`` rows (CVE-2018-1098, CVE-2018-1099, CVE-2020-15114, -15115 and
-15136, all fixed by 3.3.23 and 3.4.10). The GitHub CNA's rows name the product
etcd-io/etcd with comparator text (">= 3.6.0, < 3.6.14" in CVE-2026-73499); the
matcher reads that spelling for ``etcd:etcd`` and that text as a range.

Sources (read 2026-12-04, from github.com/etcd-io/etcd release-3.5/3.6 and
github.com/etcd-io/website): server/embed/serve.go, server/embed/etcd.go,
server/embed/config.go, api/etcdserverpb/gw/rpc.pb.gw.go,
server/etcdserver/api/etcdhttp/version.go, server/auth/store.go,
server/storage/mvcc/metrics.go, docs v3.6 op-guide/authentication/rbac.md,
op-guide/security.md, op-guide/monitoring.md, upgrades/upgrade_3_6.md.
Observed on gcr.io/etcd-development/etcd v3.5.36 (with and without
--enable-v2), v3.6.17 (open, RBAC on, gateway off, metrics listener, host
allow-list, grpc-proxy), v3.7.4 (``/version`` and ``/metrics``) and the
gateway prefixes on 3.1.20, 3.2.32, 3.3.27 and 3.4.40 (3.1 and 3.2 have no
auth revision metric, so only their v2 answer can confirm).

Not covered: grpc-proxy on its default port 23790 and other ports than 2379;
grpc-proxy 3.4, which has no ``/proxy/health`` (observed 404, so it reads as a
metrics listener);
the v2 store's contents; whether a client certificate from some CA is
accepted; etcd behind a reverse proxy that filters paths.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass

from sussus.plugins.api import (
    AppliesTo,
    Component,
    Confidence,
    HttpResponse,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
)

METRICS_MAX = 1024 * 1024
GATEWAY = "/v3/kv/range"
V2_AUTH = "/v2/auth/enable"
PROXY_HEALTH = "/proxy/health"
# The DNS-rebinding guard's answer (serve.go, accessController).
HOST_REFUSED = b"etcd received your request, but the Host header was unrecognized"
CPE = "etcd:etcd"  # NVD's spelling (CVE-2018-16886, CVE-2020-15106, CVE-2023-32082)

_VERSION = re.compile(r"(\d{1,4})\.(\d{1,4})\.\d{1,6}", re.ASCII)
_CLUSTER = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,6}", re.ASCII)
# One line each: [ \t], never \s, which would read a value from the next line.
_AUTH_REVISION = re.compile(
    rb"^etcd_debugging_auth_revision[ \t]+(\S+)(?:[ \t]+-?\d+)?[ \t]*\r?$", re.M
)
_KEYS_TOTAL = re.compile(
    rb"^etcd_debugging_mvcc_keys_total[ \t]+(\S+)(?:[ \t]+-?\d+)?[ \t]*\r?$", re.M
)
_SERVER_VERSION = re.compile(rb'^etcd_server_version\{server_version="([^"\\\n]{1,40})"\}', re.M)


@dataclass(frozen=True, slots=True)
class Version:
    server: str
    cluster: str
    storage: str
    major: int
    minor: int


@dataclass(frozen=True, slots=True)
class Metrics:
    auth_revision: int | None
    keys: int | None
    server_version: str | None


def version_info(body: bytes) -> Version | None:
    """The versions in an etcd ``/version`` body, or None if it is not one."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    server, cluster = data.get("etcdserver"), data.get("etcdcluster")
    if not isinstance(server, str) or not isinstance(cluster, str):
        return None
    match = _VERSION.match(server)
    if match is None or not (cluster == "not_decided" or _CLUSTER.fullmatch(cluster)):
        return None
    storage = data.get("storage")
    storage = storage if isinstance(storage, str) and _CLUSTER.fullmatch(storage) else ""
    return Version(_clean(server), _clean(cluster), _clean(storage), int(match[1]), int(match[2]))


def gateway_path(info: Version) -> str:
    """The gateway route under the prefix this version mounts (observed 3.1-3.7)."""
    if (info.major, info.minor) < (3, 3):
        return "/v3alpha/kv/range"
    if (info.major, info.minor) == (3, 3):
        return "/v3beta/kv/range"
    return GATEWAY


def _clean(text: str) -> str:
    return "".join(c for c in text[:40] if c.isprintable())


def _count(raw: bytes) -> int | None:
    try:
        value = float(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not math.isfinite(value) or value < 0 or value != int(value):
        return None
    return int(value)


def metrics_info(body: bytes, *, truncated: bool = False) -> Metrics | None:
    """The three etcd lines of a ``/metrics`` body, or None if it has none of them."""
    if truncated:
        # The last line may be cut in the middle of its value ("12" read as "1").
        body = body[: body.rfind(b"\n") + 1]
    revision, keys = _AUTH_REVISION.search(body), _KEYS_TOTAL.search(body)
    version = _SERVER_VERSION.search(body)
    if revision is None and keys is None and version is None:
        return None
    return Metrics(
        _count(revision[1]) if revision else None,
        _count(keys[1]) if keys else None,
        _clean(version[1].decode("ascii", "replace")) if version else None,
    )


def gateway_mounted(response: HttpResponse) -> bool:
    """GET on a gateway route: 501 code 12 (3.6, 3.7) or 405 (3.1-3.5) when it is mounted."""
    if response.status == 405:
        return True
    if response.status != 501:
        return False
    try:
        data = json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    return isinstance(data, dict) and data.get("code") == 12


def v2_auth_off(response: HttpResponse) -> bool:
    """``GET /v2/auth/enable`` says the v2 API is on without v2 authentication."""
    if response.status != 200:
        return False
    try:
        data = json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    return isinstance(data, dict) and data.get("enabled") is False


def _keys(metrics: Metrics | None) -> str:
    if metrics is None or metrics.keys is None:
        return "count unknown"
    return f"the store holds {metrics.keys}"


def _seen(value: object) -> str:
    return "not seen" if value is None else str(value)


class EtcdNoAuth(Plugin):
    meta = PluginMeta(
        id="etcd-no-auth",
        name="etcd accepts clients without authentication",
        category="service",
        severity=Severity.CRITICAL,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe=("CWE-306",),
        description=(
            "The etcd client API answers without a client certificate, and keys can be read "
            "and written without credentials: either v3 role-based access control (RBAC) is "
            "off, or (etcd 3.5 and older) the v2 API is on without v2 authentication. With v3 "
            "RBAC off, anyone who can reach the port can read every key (often Kubernetes "
            "state, configuration and secrets), write and delete keys, and run maintenance "
            "operations such as defragmentation, alarms and member changes. An open v2 API "
            "lets anyone read and write the v2 store, even when v3 RBAC is on."
        ),
        remediation=(
            "Serve the client URLs only over https:// with --cert-file, --key-file, "
            "--trusted-ca-file and --client-cert-auth, and give no http:// client URL (also no "
            "--listen-client-http-urls listener). Enable v3 RBAC: create the root user with the "
            "root role, run 'etcdctl auth enable' and give applications least-privilege roles. "
            "On 3.5 and older keep --enable-v2 off. Put metrics on a private "
            "--listen-metrics-urls address, since /metrics and /health are not covered by RBAC, "
            "and keep port 2379 reachable only from the API servers and clients that need it."
        ),
        references=(
            "https://github.com/etcd-io/website/blob/main/content/en/docs/v3.6/op-guide/security.md",
            "https://github.com/etcd-io/website/blob/main/content/en/docs/v3.6/op-guide/authentication/rbac.md",
            "https://github.com/etcd-io/website/blob/main/content/en/docs/v3.6/op-guide/monitoring.md",
            "https://github.com/etcd-io/website/blob/main/content/en/docs/v3.6/upgrades/upgrade_3_6.md",
        ),
        applies_to=AppliesTo(services=("etcd-client",), ports=(2379,)),
        translations={
            "nb": LocalizedText(
                name="etcd godtar klienter uten autentisering",
                description=(
                    "Klient-API-et til etcd svarer uten klientsertifikat, og nøkler kan leses "
                    "og skrives uten påloggingsinformasjon: enten er v3-rollebasert "
                    "tilgangskontroll (RBAC) slått av, eller (etcd 3.5 og eldre) v2-API-et er "
                    "slått på uten v2-autentisering. Når v3-RBAC er av, kan alle som kan nå "
                    "porten, lese alle nøkler (ofte Kubernetes-tilstand, konfigurasjon og "
                    "hemmeligheter), skrive og slette nøkler og kjøre vedlikeholdsoperasjoner "
                    "som defragmentering, alarmer og endringer av medlemmer. Et åpent v2-API lar "
                    "alle lese og skrive i v2-lageret, også når v3-RBAC er på."
                ),
                remediation=(
                    "La klient-URL-ene bare bruke https://, med --cert-file, --key-file, "
                    "--trusted-ca-file og --client-cert-auth, og oppgi ingen http://-klient-URL "
                    "(heller ingen lytter med --listen-client-http-urls). Slå på v3-RBAC: opprett "
                    "root-brukeren med root-rollen, kjør 'etcdctl auth enable' og gi "
                    "applikasjonene roller med minst mulig tilgang. På 3.5 og eldre skal "
                    "--enable-v2 være av. Legg metrikkene på en privat --listen-metrics-urls-"
                    "adresse, siden /metrics og /health ikke er dekket av RBAC, og la port 2379 "
                    "bare være tilgjengelig for API-serverne og klientene som trenger den."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        version = await ctx.http("GET", "/version")
        if version.status == 421 and HOST_REFUSED in version.body:
            return [
                Observation(
                    summary=(
                        "etcd refused the request with 421 because the Host header (the IP "
                        "address) is not on its --host-whitelist. That allow-list applies only "
                        "to plain-HTTP requests without client certificates and does not stop "
                        "gRPC clients; whether v3 RBAC is on could not be read."
                    ),
                    excerpt="GET /version: HTTP 421 (etcd host allow-list, CVE-2018-5702 text)",
                    request="GET /version",
                    confidence=Confidence.PROBABLE,
                )
            ]
        if version.status == 404:
            return await without_version(ctx)
        info = version_info(version.body) if version.status == 200 else None
        if info is None:
            return []  # not etcd, or a front proxy asking for credentials
        metrics_response = await ctx.http("GET", "/metrics", max_body=METRICS_MAX)
        metrics = (
            metrics_info(metrics_response.body, truncated=metrics_response.truncated)
            if metrics_response.status == 200
            else None
        )
        route = gateway_path(info)
        gateway = await ctx.http("GET", route)
        mounted = gateway_mounted(gateway)
        if 200 <= gateway.status < 400:
            return []  # etcd's gateway routes are POST only: a lookalike answers every path
        if (
            metrics is None
            and metrics_response.status == 200
            and not metrics_response.truncated
            and not mounted
        ):
            return []  # a whole /metrics without an etcd line, and no etcd gateway: not etcd
        requests = ["GET /version", "GET /metrics", f"GET {route}"]
        v2: HttpResponse | None = None
        if (info.major, info.minor) < (3, 6):
            requests.append(f"GET {V2_AUTH}")
            v2 = await ctx.http("GET", V2_AUTH)
        v2_open = v2 is not None and v2_auth_off(v2)

        excerpt = [f"etcdserver: {info.server}", f"etcdcluster: {info.cluster}"]
        if info.storage:
            excerpt.append(f"storage: {info.storage}")
        if metrics is not None:
            excerpt += [
                f"etcd_debugging_auth_revision: {_seen(metrics.auth_revision)}",
                f"etcd_debugging_mvcc_keys_total: {_seen(metrics.keys)}",
                f"etcd_server_version: {_seen(metrics.server_version)}",
            ]
        else:
            excerpt.append(f"GET /metrics: HTTP {metrics_response.status}, no etcd lines")
        excerpt.append(
            f"GET {route}: HTTP {gateway.status}"
            + (" (gRPC gateway mounted, POST only)" if mounted else "")
        )
        if v2 is not None:
            excerpt.append(
                f"GET {V2_AUTH}: HTTP {v2.status}" + (' {"enabled": false}' if v2_open else "")
            )

        node = f"etcd {info.server}"
        v3, reason = _v3_state(info, metrics, metrics_response, route, gateway, mounted)
        if v3 is Confidence.CONFIRMED:
            summary = (
                f"{node} answered without a client certificate and v3 RBAC is off (auth store "
                "revision 1); its gRPC gateway is mounted, so anyone who reaches the port can "
                f"read and write every key ({_keys(metrics)})."
            )
            if v2_open:
                summary += " The v2 API is on as well, without v2 authentication."
        elif v2_open:
            summary = (
                f"{node} serves the v2 API without v2 authentication (GET {V2_AUTH}: "
                '{"enabled": false}): the v2 store can be read and written without '
                f"credentials. Separately for v3: {reason}."
            )
        elif v3 is Confidence.PROBABLE:
            summary = (
                f"{node} answered without a client certificate, but an open v3 API could not "
                f"be confirmed: {reason}."
            )
        else:
            return []  # RBAC probably on, or a front proxy asks for credentials
        return [
            Observation(
                summary=summary,
                excerpt="\n".join(excerpt),
                request="; ".join(requests),
                confidence=Confidence.CONFIRMED if v2_open else v3 or Confidence.PROBABLE,
                component=Component("cpe", CPE, info.server, "/version", display_name="etcd"),
            )
        ]


def _v3_state(
    info: Version,
    metrics: Metrics | None,
    metrics_response: HttpResponse,
    route: str,
    gateway: HttpResponse,
    mounted: bool,
) -> tuple[Confidence | None, str]:
    """How sure it is that the v3 API is open (None: not open), and why not confirmed."""
    if gateway.status in (401, 403):
        return None, f"GET {route} asked for credentials ({gateway.status})"
    if metrics is None or metrics.auth_revision is None:
        if metrics_response.status != 200:
            why = f"/metrics answered {metrics_response.status}"
        elif metrics_response.truncated:
            why = "/metrics was cut off before the auth revision"
        else:
            why = "/metrics has no auth revision line"
        return Confidence.PROBABLE, why + ", so the RBAC state is unknown"
    if metrics.server_version is not None and metrics.server_version != info.server:
        return Confidence.PROBABLE, (
            f"/metrics reports version {metrics.server_version}, not {info.server} "
            "(another server behind a proxy?)"
        )
    if metrics.auth_revision != 1:
        return None, "RBAC is probably on (auth store revision above 1)"
    if not mounted:
        return Confidence.PROBABLE, (
            f"the auth store revision is 1 (RBAC off), but GET {route} answered "
            f"{gateway.status}, so the gRPC gateway is not mounted on this listener (gRPC may "
            "still be open, or it is an HTTP-only listener without KV access)"
        )
    return Confidence.CONFIRMED, ""


async def without_version(ctx: ProbeContext) -> list[Observation]:
    """``/version`` 404: a metrics-only listener, or etcd grpc-proxy."""
    response = await ctx.http("GET", "/metrics", max_body=METRICS_MAX)
    metrics = (
        metrics_info(response.body, truncated=response.truncated)
        if response.status == 200
        else None
    )
    if metrics is None:
        return []  # not etcd
    health = await ctx.http("GET", PROXY_HEALTH)
    if health.status != 200 or b'"health"' not in health.body:
        return []  # --listen-metrics-urls: metrics and health only, no client API
    revision = metrics.auth_revision
    if revision is not None and revision != 1:
        return []  # the backend's RBAC is probably on
    rbac = "its backend's v3 RBAC is off (auth store revision 1)"
    if revision is None:
        rbac = "its backend's RBAC state is unknown"
    version = metrics.server_version or "version unknown"
    return [
        Observation(
            summary=(
                f"An etcd grpc-proxy (backend etcd {version}) answered without a client "
                f"certificate: it forwards the v3 gRPC API, and {rbac}."
            ),
            excerpt="\n".join(
                [
                    "GET /version: HTTP 404",
                    f"etcd_debugging_auth_revision: {_seen(revision)}",
                    f"etcd_debugging_mvcc_keys_total: {_seen(metrics.keys)}",
                    f"etcd_server_version: {_seen(metrics.server_version)}",
                    f"GET {PROXY_HEALTH}: HTTP 200",
                ]
            ),
            request=f"GET /version; GET /metrics; GET {PROXY_HEALTH}",
            confidence=Confidence.PROBABLE,
        )
    ]


PLUGIN = EtcdNoAuth()
