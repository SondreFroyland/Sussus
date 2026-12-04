"""etcd-no-auth: the verdicts the two lab recordings do not cover.

The lab has an open etcd 3.6.17 and the same with RBAC on. The other cases
below were observed on scratch containers (2026-12-04): 3.5.36 with
--enable-v2 (with and without v3 RBAC), 3.6.17 with --enable-grpc-gateway=false,
with --host-whitelist, with users but RBAC off, a --listen-metrics-urls port and
etcd grpc-proxy; the gateway prefixes of 3.1.20, 3.2.32, 3.3.27 (--enable-v2=false)
and 3.4.40. Their bodies are copied here; the large /metrics body is the open
twin's recording with the observed lines edited in.
"""

from __future__ import annotations

import base64
import copy
import json
import re
from pathlib import Path
from typing import Any

from sussus.plugins.api import Component, Confidence, HttpResponse
from sussus.plugins.replay import ReplayContext
from sussus.plugins_builtin.etcd_no_auth import (
    PLUGIN,
    gateway_mounted,
    metrics_info,
    v2_auth_off,
    version_info,
)

FIXTURES = Path(__file__).parents[1] / "fixtures" / "plugins" / "etcd-no-auth"
OPEN = json.loads((FIXTURES / "172.28.0.157_2379.json").read_text(encoding="utf-8"))

V32 = b'{"etcdserver":"3.2.32","etcdcluster":"3.2.0"}'
V33 = b'{"etcdserver":"3.3.27","etcdcluster":"3.3.0"}'
V35 = b'{"etcdserver":"3.5.36","etcdcluster":"3.5.0"}'
V36 = b'{"etcdserver":"3.6.17","etcdcluster":"3.6.0","storage":"3.6.0"}'
V37 = b'{"etcdserver":"3.7.4","etcdcluster":"3.7.0","storage":"3.7.0"}'
GATEWAY_36 = b'{"code":12,"message":"Method Not Allowed"}'
GATEWAY_37 = b'{"code":12, "message":"Method Not Allowed"}'
NOT_ALLOWED_35 = b"Method Not Allowed\n"
NOT_FOUND = b"404 page not found\n"
V2_OFF = b'{"enabled":false}\n'
PROXY_HEALTH = b'{"health":"true","reason":""}'
HOST_REFUSED = (
    b"\netcd received your request, but the Host header was unrecognized.\n\n"
    b"To fix this, choose one of the following options:\n"
    b"- Enable TLS, then any HTTPS request will be allowed.\n"
    b"- Add the hostname you want to use to the whitelist in settings.\n"
    b'  - e.g. etcd --host-whitelist "172.18.0.12"\n\n'
    b'This requirement has been added to help prevent "DNS Rebinding" attacks (CVE-2018-5702).\n\n'
)


def _recorded_metrics() -> bytes:
    return base64.b64decode(OPEN["events"][1]["response"]["body"])


def metrics(*, revision: int | None = 1, version: str | None = "3.6.17") -> bytes:
    """The open twin's /metrics body with the auth revision and version lines replaced."""
    body = _recorded_metrics()
    assert b"\netcd_debugging_auth_revision 1\n" in body
    assert b'\netcd_server_version{server_version="3.6.17"} 1\n' in body
    if revision is None:
        body = re.sub(rb"(?m)^etcd_debugging_auth_revision .*\n", b"", body)
    else:
        body = re.sub(
            rb"(?m)^etcd_debugging_auth_revision .*$",
            f"etcd_debugging_auth_revision {revision}".encode(),
            body,
        )
    if version is None:
        return re.sub(rb"(?m)^etcd_server_version\{.*\n", b"", body)
    return body.replace(b'server_version="3.6.17"', f'server_version="{version}"'.encode())


def event(path: str, status: int, body: bytes, *, truncated: bool = False) -> dict[str, Any]:
    return {
        "type": "http",
        "method": "GET",
        "path": path,
        "headers": {},
        "follow_redirects": False,
        "response": {
            "url": f"http://172.28.0.157:2379{path}",
            "status": status,
            "headers": [["content-type", "application/json"]],
            "body": base64.b64encode(body).decode("ascii"),
            "truncated": truncated,
            "blocked_redirect": None,
        },
    }


def transcript(*events: dict[str, Any]) -> dict[str, Any]:
    data: dict[str, Any] = copy.deepcopy(OPEN)
    data["events"] = list(events)
    del data["expect"]
    return data


async def run(data: dict[str, Any]) -> list[Any]:
    ctx = ReplayContext(data)
    observations = await PLUGIN.run(ctx)
    ctx.finish()  # exactly these requests, in this order
    return observations


def open_36(*, metrics_body: bytes | None = None, truncated: bool = False) -> dict[str, Any]:
    return transcript(
        event("/version", 200, V36),
        event(
            "/metrics",
            200,
            metrics() if metrics_body is None else metrics_body,
            truncated=truncated,
        ),
        event("/v3/kv/range", 501, GATEWAY_36),
    )


def test_parsers_refuse_lookalikes() -> None:
    assert version_info(V36) is not None
    info = version_info(V35)
    assert info is not None
    assert (info.server, info.cluster, info.storage, info.major, info.minor) == (
        "3.5.36",
        "3.5.0",
        "",
        3,
        5,
    )
    assert version_info(V37) is not None
    assert version_info(b'{"etcdserver":"3.6.17","etcdcluster":"not_decided"}') is not None
    assert version_info(b'{"etcdserver":"3.6.17"}') is None
    assert version_info(b'{"etcdserver":"latest","etcdcluster":"3.6.0"}') is None
    assert version_info(b'{"etcdserver":"3.6.17","etcdcluster":"3.6"}') is None
    assert version_info(b'{"etcdserver":3.6,"etcdcluster":"3.6.0"}') is None
    assert version_info(b'{"version":"3.6.17"}') is None
    assert version_info(b"[]") is None
    assert version_info(b"<html>3.6.17</html>") is None
    # "$" would also match before a final newline; the value reaches the excerpt.
    assert version_info(b'{"etcdserver":"3.6.17","etcdcluster":"3.6.0\\n"}') is None
    assert version_info(b'{"etcdserver":"3.6.17","etcdcluster":"3.\\u0663.0"}') is None
    newline_storage = version_info(
        b'{"etcdserver":"3.6.17","etcdcluster":"3.6.0","storage":"3.6.0\\n"}'
    )
    assert newline_storage is not None
    assert newline_storage.storage == ""

    parsed = metrics_info(_recorded_metrics())
    assert parsed is not None
    assert (parsed.auth_revision, parsed.keys, parsed.server_version) == (1, 3, "3.6.17")
    assert metrics_info(b"# HELP go_goroutines x\ngo_goroutines 12\n") is None
    assert metrics_info(b"etcd_debugging_auth_revision 1e+00\n") is not None
    assert metrics_info(b"etcd_debugging_auth_revision 1e+00\n").auth_revision == 1  # type: ignore[union-attr]
    assert metrics_info(b"etcd_debugging_auth_revision NaN\n").auth_revision is None  # type: ignore[union-attr]
    assert metrics_info(b"etcd_debugging_auth_revision -1\n").auth_revision is None  # type: ignore[union-attr]
    # A label on the gauge is not the gauge.
    assert metrics_info(b'etcd_debugging_auth_revision{x="y"} 1\n') is None
    # A line without a value does not take the next line's first word.
    assert metrics_info(b"etcd_debugging_auth_revision\n1\n") is None
    assert metrics_info(b"etcd_debugging_mvcc_keys_total \n7\n") is None
    # A cut-off last line is dropped, so "12" is never read as "1".
    cut = metrics_info(
        b"etcd_debugging_auth_revision 4\netcd_debugging_mvcc_keys_total 1", truncated=True
    )
    assert cut is not None
    assert (cut.auth_revision, cut.keys) == (4, None)

    def response(status: int, body: bytes) -> HttpResponse:
        return HttpResponse("http://x/v3/kv/range", status, (), body)

    assert gateway_mounted(response(501, GATEWAY_36))
    assert gateway_mounted(response(501, GATEWAY_37))
    assert gateway_mounted(response(405, NOT_ALLOWED_35))
    assert not gateway_mounted(response(404, NOT_FOUND))
    assert not gateway_mounted(response(501, b"Not Implemented"))
    assert not gateway_mounted(response(501, b'{"code":5,"message":"x"}'))
    assert v2_auth_off(response(200, V2_OFF))
    assert not v2_auth_off(response(200, b'{"enabled":true}'))
    assert not v2_auth_off(response(404, NOT_FOUND))
    assert not v2_auth_off(response(200, b'{"enabled":"false"}'))


async def test_open_twin_evidence_holds_counts_not_names() -> None:
    [observation] = await run(transcript(*OPEN["events"]))
    assert observation.confidence is Confidence.CONFIRMED
    assert observation.cvss_v31 == ""  # the metadata vector: critical
    assert "the store holds 3" in observation.summary
    assert "etcd_debugging_mvcc_keys_total: 3" in observation.excerpt
    assert "/lab/" not in observation.excerpt + observation.summary
    assert observation.request == "GET /version; GET /metrics; GET /v3/kv/range"


async def test_37_gateway_body_with_a_space_is_mounted() -> None:
    [observation] = await run(
        transcript(
            event("/version", 200, V37),
            event("/metrics", 200, metrics(version="3.7.4")),
            event("/v3/kv/range", 501, GATEWAY_37),
        )
    )
    assert observation.confidence is Confidence.CONFIRMED


async def test_35_with_v2_and_rbac_off_is_confirmed_for_both() -> None:
    [observation] = await run(
        transcript(
            event("/version", 200, V35),
            event("/metrics", 200, metrics(version="3.5.36")),
            event("/v3/kv/range", 405, NOT_ALLOWED_35),
            event("/v2/auth/enable", 200, V2_OFF),
        )
    )
    assert observation.confidence is Confidence.CONFIRMED
    assert "v3 RBAC is off" in observation.summary
    assert "v2 API is on as well" in observation.summary
    assert '/v2/auth/enable: HTTP 200 {"enabled": false}' in observation.excerpt


async def test_35_v2_open_is_confirmed_even_with_v3_rbac_on() -> None:
    # Observed: 3.5.36 --enable-v2 with root added and 'etcdctl auth enable' (revision 3).
    [observation] = await run(
        transcript(
            event("/version", 200, V35),
            event("/metrics", 200, metrics(revision=3, version="3.5.36")),
            event("/v3/kv/range", 405, NOT_ALLOWED_35),
            event("/v2/auth/enable", 200, V2_OFF),
        )
    )
    assert observation.confidence is Confidence.CONFIRMED
    assert "serves the v2 API without v2 authentication" in observation.summary
    assert "RBAC is probably on" in observation.summary
    # The check's text holds for this verdict too: it never says flatly that v3 RBAC is off.
    texts = [PLUGIN.meta.description, PLUGIN.meta.translations["nb"].description]
    for text in texts:
        assert "RBAC) is off." not in text and "(RBAC) er slått av." not in text
    assert "the v2 API is on without v2 authentication" in texts[0]
    assert "v2-API-et er slått på uten v2-autentisering" in texts[1]


async def test_35_without_v2_and_rbac_on_is_nothing() -> None:
    observations = await run(
        transcript(
            event("/version", 200, V35),
            event("/metrics", 200, metrics(revision=3, version="3.5.36")),
            event("/v3/kv/range", 405, NOT_ALLOWED_35),
            event("/v2/auth/enable", 404, NOT_FOUND),
        )
    )
    assert observations == []


async def test_users_without_rbac_is_a_false_negative_by_design() -> None:
    # Observed: 'etcdctl user add alice' without 'auth enable' gives revision 2.
    assert await run(open_36(metrics_body=metrics(revision=2))) == []


async def test_gateway_off_is_probable() -> None:
    # Observed: 3.6.17 --enable-grpc-gateway=false (gRPC still open on the port).
    [observation] = await run(
        transcript(
            event("/version", 200, V36),
            event("/metrics", 200, metrics()),
            event("/v3/kv/range", 404, NOT_FOUND),
        )
    )
    assert observation.confidence is Confidence.PROBABLE
    assert "gRPC gateway is not mounted" in observation.summary


async def test_33_and_32_use_the_prefix_they_mount() -> None:
    # Observed: 3.3.27 --enable-v2=false answers /v3/kv/range 404 and
    # /v3beta/kv/range 405; 3.2.32 answers /v3alpha/kv/range 405.
    [observation] = await run(
        transcript(
            event("/version", 200, V33),
            event("/metrics", 200, metrics(version="3.3.27")),
            event("/v3beta/kv/range", 405, NOT_ALLOWED_35),
            event("/v2/auth/enable", 404, NOT_FOUND),
        )
    )
    assert observation.confidence is Confidence.CONFIRMED
    assert "GET /v3beta/kv/range: HTTP 405 (gRPC gateway mounted" in observation.excerpt
    # 3.2 has no auth revision metric: only its open v2 API confirms.
    [observation] = await run(
        transcript(
            event("/version", 200, V32),
            event("/metrics", 200, metrics(revision=None, version="3.2.32")),
            event("/v3alpha/kv/range", 405, NOT_ALLOWED_35),
            event("/v2/auth/enable", 200, V2_OFF),
        )
    )
    assert observation.confidence is Confidence.CONFIRMED
    assert "Separately for v3: /metrics has no auth revision line" in observation.summary


async def test_v2_open_with_a_probable_v3_state_is_confirmed() -> None:
    # 3.5 with --enable-v2 and --enable-grpc-gateway=false.
    [observation] = await run(
        transcript(
            event("/version", 200, V35),
            event("/metrics", 200, metrics(version="3.5.36")),
            event("/v3/kv/range", 404, NOT_FOUND),
            event("/v2/auth/enable", 200, V2_OFF),
        )
    )
    assert observation.confidence is Confidence.CONFIRMED
    assert "Separately for v3: the auth store revision is 1" in observation.summary


async def test_gateway_behind_a_proxy_asking_for_credentials_is_nothing() -> None:
    for status in (401, 403):
        data = transcript(
            event("/version", 200, V36),
            event("/metrics", 200, metrics()),
            event("/v3/kv/range", status, b"Unauthorized"),
        )
        assert await run(data) == []
    # The open v2 API is still reported.
    [observation] = await run(
        transcript(
            event("/version", 200, V35),
            event("/metrics", 200, metrics(version="3.5.36")),
            event("/v3/kv/range", 401, b"Unauthorized"),
            event("/v2/auth/enable", 200, V2_OFF),
        )
    )
    assert observation.confidence is Confidence.CONFIRMED
    assert "asked for credentials (401)" in observation.summary


async def test_lookalikes_answering_every_path_are_nothing() -> None:
    # Real etcd never answers GET on a gateway route with 2xx/3xx, nor a whole
    # /metrics without an etcd line.
    html = b"<!doctype html><html><body>app</body></html>"
    for body in (V36, html):
        data = transcript(
            event("/version", 200, V36),
            event("/metrics", 200, body),
            event("/v3/kv/range", 200, body),
        )
        assert await run(data) == []
        no_lines = transcript(
            event("/version", 200, V36),
            event("/metrics", 200, body),
            event("/v3/kv/range", 404, NOT_FOUND),
        )
        assert await run(no_lines) == []
    for status in (200, 302):
        data = transcript(
            event("/version", 200, V36),
            event("/metrics", 200, metrics()),
            event("/v3/kv/range", status, b"{}"),
        )
        assert await run(data) == []
    # A 3.5 lookalike ends there too, without the v2 request.
    data = transcript(
        event("/version", 200, V35),
        event("/metrics", 200, html),
        event("/v3/kv/range", 200, html),
    )
    assert await run(data) == []


async def test_metrics_without_etcd_lines_but_an_etcd_gateway_is_probable() -> None:
    # A front proxy that serves its own /metrics in front of an etcd gateway.
    [observation] = await run(open_36(metrics_body=b"# HELP go_goroutines x\ngo_goroutines 12\n"))
    assert observation.confidence is Confidence.PROBABLE
    assert "GET /metrics: HTTP 200, no etcd lines" in observation.excerpt


async def test_metrics_closed_or_without_the_revision_is_probable() -> None:
    closed = transcript(
        event("/version", 200, V36),
        event("/metrics", 403, b"Forbidden"),
        event("/v3/kv/range", 501, GATEWAY_36),
    )
    [observation] = await run(closed)
    assert observation.confidence is Confidence.PROBABLE
    assert "/metrics answered 403" in observation.summary
    [observation] = await run(open_36(metrics_body=metrics(revision=None)))
    assert observation.confidence is Confidence.PROBABLE
    assert "no auth revision line" in observation.summary


async def test_metrics_of_another_version_is_probable() -> None:
    [observation] = await run(open_36(metrics_body=metrics(version="3.5.36")))
    assert observation.confidence is Confidence.PROBABLE
    assert "reports version 3.5.36" in observation.summary


async def test_cut_off_metrics() -> None:
    body = _recorded_metrics()
    # Cut before the auth revision line: the RBAC state is unknown.
    [observation] = await run(open_36(metrics_body=body[:200], truncated=True))
    assert observation.confidence is Confidence.PROBABLE
    assert "cut off before the auth revision" in observation.summary
    # Cut after it but before etcd_server_version (it sorts late): still confirmed.
    cut = body[: body.index(b"etcd_server_version{") - 10]
    [observation] = await run(open_36(metrics_body=cut, truncated=True))
    assert observation.confidence is Confidence.CONFIRMED
    assert "etcd_server_version: not seen" in observation.excerpt


async def test_host_allow_list_is_probable_and_keeps_no_address() -> None:
    # Observed: 3.6.17 --host-whitelist=etcd.internal.example; gRPC still answered.
    [observation] = await run(transcript(event("/version", 421, HOST_REFUSED)))
    assert observation.confidence is Confidence.PROBABLE
    assert "--host-whitelist" in observation.summary
    assert "172.18" not in observation.summary + observation.excerpt
    # A 421 without etcd's text is not etcd.
    assert await run(transcript(event("/version", 421, b"Misdirected Request"))) == []


async def test_grpc_proxy_is_probable() -> None:
    # Observed: 'etcd grpc-proxy start' in front of an open 3.6.17 (gRPC put/get worked).
    [observation] = await run(
        transcript(
            event("/version", 404, NOT_FOUND),
            event("/metrics", 200, metrics()),
            event("/proxy/health", 200, PROXY_HEALTH),
        )
    )
    assert observation.confidence is Confidence.PROBABLE
    assert "grpc-proxy" in observation.summary
    rbac_on = transcript(
        event("/version", 404, NOT_FOUND),
        event("/metrics", 200, metrics(revision=4)),
        event("/proxy/health", 200, PROXY_HEALTH),
    )
    assert await run(rbac_on) == []
    unknown = transcript(
        event("/version", 404, NOT_FOUND),
        event("/metrics", 200, metrics(revision=None, version=None)),
        event("/proxy/health", 200, PROXY_HEALTH),
    )
    [observation] = await run(unknown)
    assert observation.confidence is Confidence.PROBABLE
    assert "RBAC state is unknown" in observation.summary
    assert "backend etcd version unknown" in observation.summary


async def test_metrics_listener_is_nothing() -> None:
    # Observed: --listen-metrics-urls serves /metrics and /health, not /version.
    data = transcript(
        event("/version", 404, NOT_FOUND),
        event("/metrics", 200, metrics()),
        event("/proxy/health", 404, NOT_FOUND),
    )
    assert await run(data) == []


async def test_not_etcd_sends_nothing_more() -> None:
    assert await run(transcript(event("/version", 200, b'{"version":"1.2.3"}'))) == []
    assert await run(transcript(event("/version", 401, b"Unauthorized"))) == []
    other = transcript(
        event("/version", 404, NOT_FOUND),
        event("/metrics", 200, b"# HELP go_goroutines x\ngo_goroutines 12\n"),
    )
    assert await run(other) == []


async def test_only_a_version_answer_gives_a_component() -> None:
    [observation] = await run(transcript(*OPEN["events"]))
    assert observation.component == Component(
        "cpe", "etcd:etcd", "3.6.17", "/version", display_name="etcd"
    )
    # grpc-proxy: the metrics name the backend's version, not this listener's.
    [proxy] = await run(
        transcript(
            event("/version", 404, NOT_FOUND),
            event("/metrics", 200, metrics()),
            event("/proxy/health", 200, PROXY_HEALTH),
        )
    )
    assert proxy.component is None
    [refused] = await run(transcript(event("/version", 421, HOST_REFUSED)))
    assert refused.component is None
