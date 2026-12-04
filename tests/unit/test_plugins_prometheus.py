"""prometheus-no-auth: the verdicts the two lab recordings do not cover.

The lab has Prometheus 3.16.0 open with the admin and lifecycle flags, and the
same with basic auth. The other cases were observed on scratch containers
(2026-12-04, scanned with ``sussus scan --record-dir``): 3.16.0 ``--agent``
with both flags (lifecycle 8.2, agent note), 2.55.1 with
``--web.enable-lifecycle`` (no ``agent`` or OTLP flag keys), 2.55.1 with
``--enable-feature=agent`` and both flags (seen by the review; its query
endpoint answered "unavailable with Prometheus Agent"), 3.8.1 with the image
defaults (5.3), Thanos query v0.42.5 and VictoriaMetrics v1.157.0 on port 9090
(nothing). Their bodies are the open twin's recording with the
observed values edited in, or copied here when short. The cut-off and
refused answers are constructed.

The route-prefix discovery has its own lab recording (172.28.0.170, 3.16.0 with
``--web.route-prefix=/prom``); the parser cases below come from the verifier's
scratch runs (3.16.0 and 2.55.1 with ``--web.route-prefix`` and with
``--web.external-url`` with a path: ``Location: /prom``, ``/a/b``; nginx in
front: an absolute same-origin URL) or are constructed refusals.
"""

from __future__ import annotations

import base64
import copy
import json
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from sussus.plugins.api import Confidence, HttpResponse, Severity, band
from sussus.plugins.cvss import base_score
from sussus.plugins.replay import ReplayContext
from sussus.plugins_builtin.prometheus_no_auth import (
    ADMIN_VECTOR,
    BIG_BODY,
    BUILDINFO,
    CONFIG,
    CONFIG_PREFIX,
    FLAGS,
    LIFECYCLE_VECTOR,
    PLUGIN,
    RECEIVER_VECTOR,
    ROOT_MAX_BODY,
    TARGETS,
    _url_host,
    active_targets,
    build_info,
    loaded_config,
    route_prefix,
    server_flags,
)

FIXTURES = Path(__file__).parents[1] / "fixtures" / "plugins" / "prometheus-no-auth"
OPEN = json.loads((FIXTURES / "172.28.0.159_9090.json").read_text(encoding="utf-8"))
PREFIXED = json.loads((FIXTURES / "172.28.0.170_9090.json").read_text(encoding="utf-8"))
RECORDED = {e["path"]: base64.b64decode(e["response"]["body"]) for e in OPEN["events"]}

BUILD_2551 = (
    b'{"status":"success","data":{"version":"2.55.1","revision":'
    b'"6d7569113f1ca814f1e149f74176656540043b8d","branch":"HEAD","buildUser":'
    b'"root@194e0f5dd5e8","buildDate":"20241106-10:08:33","goVersion":"go1.23.2"}}'
)
BUILD_THANOS = (
    b'{"status":"success","data":{"version":"0.42.5","revision":'
    b'"4f05efeeadbacdc6552d68ef0850b40317109b4f","branch":"HEAD","buildUser":'
    b'"root@d3becf44eae0","buildDate":"20261027-10:36:18","goVersion":"go1.26.10"}}'
)
# Thanos's flags answer has 84 keys like these and none of Prometheus's (shortened).
FLAGS_THANOS = (
    b'{"status":"success","data":{"alert.query-url":"","deduplication.func":"penalty",'
    b'"enable-feature":"","endpoint":"","http-address":"0.0.0.0:9090",'
    b'"query.replica-label":""}}'
)
BUILD_VM = b'{"status":"success","data":{"version":"2.24.0"}}'
# 2.55.1 --enable-feature=agent --web.enable-admin-api --web.enable-lifecycle: the real
# answer shortened to the keys the check reads (it has 63); there is no "agent" key.
FLAGS_2551_AGENT = (
    b'{"status":"success","data":{"config.file":"/etc/prometheus/agent.yml",'
    b'"enable-feature":"agent","storage.agent.path":"/prometheus",'
    b'"storage.tsdb.path":"data/","web.config.file":"","web.enable-admin-api":"true",'
    b'"web.enable-lifecycle":"true","web.enable-remote-write-receiver":"false"}}'
)
UNAUTHORIZED = b"Unauthorized\n"


def flags(changes: Mapping[str, str | None]) -> bytes:
    """The open twin's flags answer with values changed (None removes the key)."""
    data = json.loads(RECORDED[FLAGS])
    for name, value in changes.items():
        if value is None:
            data["data"].pop(name, None)
        else:
            assert name in data["data"], name
            data["data"][name] = value
    return json.dumps(data, separators=(",", ":")).encode()


def event(path: str, status: int, body: bytes, *, truncated: bool = False) -> dict[str, Any]:
    return {
        "type": "http",
        "method": "GET",
        "path": path,
        "headers": {},
        "follow_redirects": False,
        "response": {
            "url": f"http://172.28.0.159:9090{path}",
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


def server(
    *,
    build: bytes | None = None,
    flags_body: bytes | None = None,
    targets: tuple[int, bytes, bool] | None = None,
    config: tuple[int, bytes, bool] | None = None,
) -> dict[str, Any]:
    """The open twin's four answers, any of them replaced."""
    t_status, t_body, t_cut = targets or (200, RECORDED[TARGETS], False)
    c_status, c_body, c_cut = config or (200, RECORDED[CONFIG], False)
    return transcript(
        event(BUILDINFO, 200, build or RECORDED[BUILDINFO]),
        event(FLAGS, 200, flags_body or RECORDED[FLAGS]),
        event(TARGETS, t_status, t_body, truncated=t_cut),
        event(CONFIG, c_status, c_body, truncated=c_cut),
    )


class _Recorder(ReplayContext):
    def __init__(self, data: dict[str, Any]) -> None:
        super().__init__(data)
        self.max_bodies: dict[str, int] = {}

    async def http(self, method: Any, path: str, **kwargs: Any) -> HttpResponse:
        self.max_bodies[path] = kwargs.get("max_body", 65536)
        return await super().http(method, path, **kwargs)


async def run(data: dict[str, Any]) -> list[Any]:
    ctx = ReplayContext(data)
    observations = await PLUGIN.run(ctx)
    ctx.finish()  # exactly these requests, in this order
    return observations


def _response(path: str, status: int, body: bytes, *, truncated: bool = False) -> HttpResponse:
    return HttpResponse(f"http://172.28.0.159:9090{path}", status, (), body, truncated)


def test_vectors_and_bands() -> None:
    assert base_score(PLUGIN.meta.cvss_v31) == 5.3
    assert PLUGIN.meta.severity is Severity.MEDIUM
    assert base_score(ADMIN_VECTOR) == 9.4
    assert band(base_score(ADMIN_VECTOR)) is Severity.CRITICAL
    assert base_score(LIFECYCLE_VECTOR) == 8.2
    assert band(base_score(LIFECYCLE_VECTOR)) is Severity.HIGH
    assert base_score(RECEIVER_VECTOR) == 6.5
    assert band(base_score(RECEIVER_VECTOR)) is Severity.MEDIUM


def test_parsers_refuse_lookalikes() -> None:
    info = build_info(RECORDED[BUILDINFO])
    assert info is not None
    assert (info.version, info.revision, info.go_version) == ("3.16.0", "e2e28adeee2c", "go1.27.3")
    assert build_info(BUILD_2551) is not None
    assert build_info(BUILD_THANOS) is not None  # refused by the flags, not here
    assert build_info(BUILD_VM) is None  # no revision, no goVersion
    assert build_info(b'{"status":"error","data":{"version":"3.16.0"}}') is None
    assert build_info(b'{"version":"3.16.0","revision":"x","goVersion":"go"}') is None
    assert build_info(UNAUTHORIZED) is None
    assert build_info(b"<html>Prometheus</html>") is None
    # A version that is empty once control and format characters are removed.
    zero_width = b'{"status":"success","data":{"version":"\\u200b\\u001b","revision":"r",'
    assert build_info(zero_width + b'"goVersion":"g"}}') is None
    escaped = b'{"status":"success","data":{"version":"3.1\\u001b[2J","revision":"r",'
    cleaned = build_info(escaped + b'"goVersion":"g"}}')
    assert cleaned is not None and cleaned.version == "3.1[2J"

    assert server_flags(RECORDED[FLAGS]) == {
        "web.enable-admin-api": "true",
        "web.enable-lifecycle": "true",
        "agent": "false",
        "web.enable-remote-write-receiver": "false",
        "web.enable-otlp-receiver": "false",
    }
    # 2.x: no "agent" key; agent mode and the receivers can come from enable-feature.
    two = server_flags(flags({"agent": None, "web.enable-otlp-receiver": None}))
    assert two is not None and two["agent"] == "false" and "web.enable-otlp-receiver" not in two
    assert server_flags(FLAGS_2551_AGENT) == {
        "web.enable-admin-api": "true",
        "web.enable-lifecycle": "true",
        "agent": "true",
        "web.enable-remote-write-receiver": "false",
    }
    features = flags(
        {"agent": None, "enable-feature": "exemplar-storage, otlp-write-receiver,agent"}
    )
    parsed = server_flags(features)
    assert parsed is not None
    assert parsed["agent"] == "true" and parsed["web.enable-otlp-receiver"] == "true"
    assert parsed["web.enable-remote-write-receiver"] == "false"
    old = server_flags(flags({"agent": None, "enable-feature": None}))
    assert old is not None and "agent" not in old
    # Only true or false is kept, never the server's text.
    odd = server_flags(flags({"web.enable-admin-api": "\x1b]0;pwn\x07", "agent": "yes"}))
    assert odd is not None and odd["web.enable-admin-api"] == "?" and odd["agent"] == "?"
    assert server_flags(FLAGS_THANOS) is None
    assert server_flags(flags({"config.file": None})) is None
    assert server_flags(flags({"storage.tsdb.path": None})) is None
    assert server_flags(b'unsupported path requested: "/api/v1/status/flags"') is None


def test_scrape_url_hosts() -> None:
    assert _url_host("http://127.0.0.1:9100/metrics") == "127.0.0.1"
    assert _url_host("https://user:pw@Node.Example:443/metrics") == "node.example"
    assert _url_host("http://[::1]:9090/metrics") == "[::1]"
    assert _url_host("http://localhost/metrics") == "localhost"
    assert _url_host("/metrics") is None
    assert _url_host("http://:9100/") is None


def test_targets_and_config_counts() -> None:
    targets = active_targets(_response(TARGETS, 200, RECORDED[TARGETS]))
    assert targets is not None
    assert (targets.active, targets.hosts, targets.pools, targets.truncated) == (3, 3, 2, False)
    config = loaded_config(_response(CONFIG, 200, RECORDED[CONFIG]))
    assert config is not None
    assert (config.jobs, config.secrets, config.truncated) == (2, 2, False)
    assert config.length == len(json.loads(RECORDED[CONFIG])["data"]["yaml"].encode())

    # Cut off at the limit: still the documented shape, counted as "N or more".
    cut = active_targets(_response(TARGETS, 200, RECORDED[TARGETS][:1500], truncated=True))
    assert cut is not None and (cut.active, cut.hosts, cut.truncated) == (2, None, True)
    body = RECORDED[CONFIG]
    half = body[: body.index(b"job_name: node") + 20]
    partial = loaded_config(_response(CONFIG, 200, half, truncated=True))
    assert partial is not None
    assert (partial.jobs, partial.secrets, partial.length, partial.truncated) == (
        2,
        1,
        len(half),
        True,
    )
    # Not the documented shape, refused, or an HTML page: not readable.
    assert active_targets(_response(TARGETS, 200, b"<html>" + b"x" * 100, truncated=True)) is None
    assert loaded_config(_response(CONFIG, 200, b'{"status":"success","data":{"yaml":')) is None
    assert active_targets(_response(TARGETS, 401, UNAUTHORIZED)) is None
    assert loaded_config(_response(CONFIG, 403, b"Forbidden")) is None
    assert active_targets(_response(TARGETS, 200, b'{"status":"success","data":{}}')) is None


async def test_lab_open_twin_keeps_no_names() -> None:
    ctx = _Recorder(copy.deepcopy(OPEN))
    observations = await PLUGIN.run(ctx)
    ctx.finish()
    assert ctx.max_bodies == {BUILDINFO: 65536, FLAGS: 65536, TARGETS: BIG_BODY, CONFIG: BIG_BODY}
    (obs,) = observations
    assert obs.confidence is Confidence.CONFIRMED and obs.redacted
    assert obs.cvss_v31 == ADMIN_VECTOR
    assert obs.discriminator == ""  # the finding id of a root server is unchanged
    assert obs.component is not None and obs.component.seen_at == BUILDINFO
    assert obs.request == f"GET {BUILDINFO}; GET {FLAGS}; GET {TARGETS}; GET {CONFIG}"
    assert "route prefix" not in obs.summary
    assert obs.component is not None
    assert (obs.component.ecosystem, obs.component.name, obs.component.version) == (
        "cpe",
        "prometheus:prometheus",
        "3.16.0",
    )
    text = obs.summary + obs.excerpt
    assert "3 active targets on 3 hosts" in obs.summary
    for secret in ("127.0.0", "localhost", "labadmin", "CANARY-PROM", "/lab/", "node", "e982f"):
        assert secret not in text, secret
    assert b"CANARY-PROM-USER-5e2d" in RECORDED[CONFIG]  # served in clear: the lab canary


async def test_agent_mode_has_no_admin_escalation() -> None:
    # 3.16.0 --agent --web.enable-admin-api --web.enable-lifecycle (scratch container):
    # the flags say "true" for both, but agent mode serves no admin API.
    (obs,) = await run(server(flags_body=flags({"agent": "true"})))
    assert obs.confidence is Confidence.CONFIRMED
    assert obs.cvss_v31 == LIFECYCLE_VECTOR
    assert "agent mode" in obs.summary
    assert "admin API is enabled" not in obs.summary
    assert "/-/quit" in obs.summary


async def test_2x_agent_mode_has_no_admin_escalation() -> None:
    # 2.55.1 --enable-feature=agent: the admin routes answer "unavailable with Prometheus
    # Agent" there too, so only the lifecycle flag counts.
    (obs,) = await run(server(build=BUILD_2551, flags_body=FLAGS_2551_AGENT))
    assert obs.cvss_v31 == LIFECYCLE_VECTOR
    assert "agent mode" in obs.summary
    assert "admin API is enabled" not in obs.summary
    assert "agent=true" in obs.excerpt


async def test_hostile_flag_values_stay_out_of_the_excerpt() -> None:
    data = server(flags_body=flags({"web.enable-admin-api": "\x1b[2J\nflags: fake"}))
    (obs,) = await run(data)
    assert "\x1b" not in obs.excerpt and "fake" not in obs.excerpt
    assert obs.excerpt.count("\n") == 3
    assert "web.enable-admin-api=?" in obs.excerpt
    assert obs.cvss_v31 == LIFECYCLE_VECTOR  # "?" is not "true"


async def test_lifecycle_only_on_2x() -> None:
    # 2.55.1 --web.enable-lifecycle: no "agent" or OTLP keys in the flags.
    data = server(
        build=BUILD_2551,
        flags_body=flags(
            {"agent": None, "web.enable-otlp-receiver": None, "web.enable-admin-api": "false"}
        ),
    )
    (obs,) = await run(data)
    assert obs.cvss_v31 == LIFECYCLE_VECTOR
    assert obs.summary.startswith("Prometheus 2.55.1 answered")
    assert "Its flags show the lifecycle API is enabled" in obs.summary
    assert "agent=false" in obs.excerpt and "otlp" not in obs.excerpt


async def test_defaults_are_the_base_vector() -> None:
    # 3.8.1 with the image defaults: admin and lifecycle off.
    data = server(
        flags_body=flags({"web.enable-admin-api": "false", "web.enable-lifecycle": "false"})
    )
    (obs,) = await run(data)
    assert obs.confidence is Confidence.CONFIRMED
    assert obs.cvss_v31 == ""
    assert "/-/quit" not in obs.summary and "admin API" not in obs.summary


async def test_receivers_raise_integrity() -> None:
    off = {"web.enable-admin-api": "false", "web.enable-lifecycle": "false"}
    both = {"web.enable-remote-write-receiver": "true", "web.enable-otlp-receiver": "true"}
    (obs,) = await run(server(flags_body=flags(off | both)))
    assert obs.cvss_v31 == RECEIVER_VECTOR
    assert "remote-write receiver is on" in obs.summary
    assert "OTLP receiver is on" in obs.summary
    assert "were not called" in obs.summary
    # With the lifecycle API: C:L/I:L/A:H (8.6); with the admin API it stays 9.4.
    lifecycle = {"web.enable-admin-api": "false", "web.enable-otlp-receiver": "true"}
    (obs,) = await run(server(flags_body=flags(lifecycle)))
    assert obs.cvss_v31 == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H"
    assert base_score(obs.cvss_v31) == 8.6
    (obs,) = await run(server(flags_body=flags({"web.enable-otlp-receiver": "true"})))
    assert obs.cvss_v31 == ADMIN_VECTOR
    # 2.x: the receiver as a feature.
    feature: dict[str, str | None] = {"agent": None, "web.enable-otlp-receiver": None}
    feature |= off | {"enable-feature": "remote-write-receiver"}
    (obs,) = await run(server(build=BUILD_2551, flags_body=flags(feature)))
    assert obs.cvss_v31 == RECEIVER_VECTOR
    assert "remote-write receiver is on" in obs.summary


async def test_one_readable_answer_is_enough() -> None:
    (obs,) = await run(server(targets=(404, b"404 page not found\n", False)))
    assert obs.confidence is Confidence.CONFIRMED
    assert "loaded configuration" in obs.summary and "scrape targets" not in obs.summary
    assert "shown as <secret>) was readable." in obs.summary
    (obs,) = await run(server(config=(403, b"Forbidden", False)))
    assert obs.confidence is Confidence.CONFIRMED
    assert "scrape targets" in obs.summary and "loaded configuration" not in obs.summary
    assert "on 3 hosts) were readable." in obs.summary
    (obs,) = await run(server())
    assert "shown as <secret>) were readable." in obs.summary  # targets and configuration


def _config_body(yaml: str) -> bytes:
    return json.dumps({"status": "success", "data": {"yaml": yaml}}, separators=(",", ":")).encode()


def test_job_count_is_linear_on_a_hostile_config_body() -> None:
    # 4 MiB of blanks without job_name: the old "-?[ \t]*" next to "[ \t]*" backtracked
    # quadratically here (hours), blocking the event loop the engine's timeout cannot stop.
    yaml = "scrape_configs:\n" + " " * (BIG_BODY - 64)
    body = _config_body(yaml)
    assert body.startswith(CONFIG_PREFIX) and len(body) < BIG_BODY
    for response in (
        _response(CONFIG, 200, body),
        _response(CONFIG, 200, body[:-3], truncated=True),
    ):
        start = time.perf_counter()
        config = loaded_config(response)
        elapsed = time.perf_counter() - start
        assert config is not None and config.jobs == 0
        assert elapsed < 1.0, elapsed
    # The same jobs are still counted, with or without a list dash.
    body = _config_body("scrape_configs:\n  - job_name: a\n  -   job_name: b\n    job_name: c\n")
    complete = loaded_config(_response(CONFIG, 200, body))
    assert complete is not None and complete.jobs == 3
    cut = loaded_config(_response(CONFIG, 200, body[:-4], truncated=True))
    assert cut is not None and cut.jobs == 3


async def test_cut_off_bodies_still_confirm() -> None:
    body = RECORDED[CONFIG]
    data = server(
        targets=(200, RECORDED[TARGETS][:1500], True),
        config=(200, body[: body.index(b"job_name: node") + 20], True),
    )
    (obs,) = await run(data)
    assert obs.confidence is Confidence.CONFIRMED
    assert "2 or more active targets" in obs.summary
    assert "2 or more scrape jobs" in obs.summary
    assert "cut off after 1500 bytes" in obs.excerpt


async def test_paths_refused_is_probable() -> None:
    data = server(targets=(401, UNAUTHORIZED, False), config=(403, b"Forbidden", False))
    (obs,) = await run(data)
    assert obs.confidence is Confidence.PROBABLE
    assert obs.cvss_v31 == ""
    assert "(401)" in obs.summary and "(403)" in obs.summary


async def test_lookalikes_and_auth_give_nothing() -> None:
    # Thanos query: buildinfo has every field, the flags have none of Prometheus's keys.
    assert (
        await run(transcript(event(BUILDINFO, 200, BUILD_THANOS), event(FLAGS, 200, FLAGS_THANOS)))
        == []
    )
    # VictoriaMetrics: buildinfo with a version only; nothing more is sent.
    assert await run(transcript(event(BUILDINFO, 200, BUILD_VM))) == []
    # Basic auth or a proxy asking for credentials.
    assert await run(transcript(event(BUILDINFO, 401, UNAUTHORIZED))) == []
    assert await run(transcript(event(BUILDINFO, 403, b"Forbidden"))) == []
    # Flags refused: not identified.
    data = transcript(event(BUILDINFO, 200, RECORDED[BUILDINFO]), event(FLAGS, 403, b"Forbidden"))
    assert await run(data) == []


NOT_FOUND = b"404 page not found\n"


def prefix_of(
    location: str | list[str],
    status: int = 302,
    *,
    tls: bool = False,
    address: str = "172.28.0.170",
    port: int = 9090,
) -> str | None:
    locations = [location] if isinstance(location, str) else location
    return route_prefix(status, locations, tls=tls, address=address, port=port)


def redirect(location: str | list[str], status: int = 302) -> dict[str, Any]:
    """GET / answered with a redirect (or any status) and these Location values."""
    locations = [location] if isinstance(location, str) else location
    data = event("/", status, b"<a>Found</a>.\n")
    data["response"]["headers"] = [["location", value] for value in locations]
    return data


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        ("/prom", "/prom"),  # Prometheus itself: "/" + strings.Trim(prefix, "/")
        ("/prom/", "/prom"),
        ("/a/b", "/a/b"),  # --web.external-url=http://host:9090/a/b/
        ("/a/b/c/d/", "/a/b/c/d"),
        ("/prometheus-1.x_y~z", "/prometheus-1.x_y~z"),
        ("/monitoring/prometheus", "/monitoring/prometheus"),
        ("/login", "/login"),  # not a deny-list word; the prefixed buildinfo then decides
        ("/api/prom", "/api/prom"),  # only /api/v1/ is Prometheus's own tree
        ("http://172.28.0.170:9090/prometheus/", "/prometheus"),  # nginx absolute_redirect
        ("HTTP://172.28.0.170:9090/prom", "/prom"),
    ],
)
def test_route_prefix_accepts(location: str, expected: str) -> None:
    for status in (301, 302, 303, 307, 308):
        assert prefix_of(location, status) == expected


def test_route_prefix_same_origin_ports_and_ipv6() -> None:
    assert prefix_of("http://10.0.0.5/prom", 302, address="10.0.0.5", port=80) == "/prom"
    assert prefix_of("http://10.0.0.5:80/prom", 302, address="10.0.0.5", port=80) == "/prom"
    assert (
        prefix_of("https://10.0.0.5/prom", 302, tls=True, address="10.0.0.5", port=443) == "/prom"
    )
    assert (
        prefix_of("https://10.0.0.5:443/prom", 302, tls=True, address="10.0.0.5", port=443)
        == "/prom"
    )
    assert prefix_of("http://10.0.0.5/prom", 302, tls=True, address="10.0.0.5", port=443) is None
    # The default port may be left out only on the default port.
    assert prefix_of("http://172.28.0.170/prom") is None
    assert prefix_of("http://[fd00:28::170]:9090/prom", address="fd00:28::170") == "/prom"
    assert prefix_of("http://[FD00:28:0::170]:9090/prom", address="fd00:28::170") == "/prom"
    assert prefix_of("http://fd00:28::170:9090/prom", address="fd00:28::170") is None
    assert prefix_of("http://[fd00:28::171]:9090/prom", address="fd00:28::170") is None
    assert prefix_of("http://172.28.0.170:9090/prom", address="fd00:28::170") is None


@pytest.mark.parametrize(
    "location",
    [
        "http://172.28.0.213:9090/prom",  # cross-origin (seen from nginx in the verification)
        "http://172.28.0.170:9091/prom",
        "https://172.28.0.170:9090/prom",
        "http://prom.example:9090/prom",
        "http://user@172.28.0.170:9090/prom",
        "http://172.28.0.170:09090/prom",
        "http://172.028.0.170:9090/prom",
        "/prom?x=1",
        "/prom#x",
        "/..",
        "/../prom",
        "/prom/..",
        "/./prom",
        "/prom/./x",
        "//evil",
        "//evil/prom",
        "/prom\\x",
        "\\\\evil\\prom",
        "/%2e%2e/prom",
        "/prom%2Fx",
        "/",
        "",
        " /prom",
        "/prom/x/y/z/w",  # five segments
        "/" + "a" * 41,
        "/" + "/".join(["a" * 40] * 3),  # over 100 characters
        "javascript:/prom",
        "/actuator",  # the debug-endpoint rule (web.urls.debug_endpoint)
        "/actuator/",
        "/debug/pprof",
        "/_profiler",
        "/app/_wdt",
        "/jolokia",
        "http://172.28.0.170:9090/debug/pprof/",
        # Only the prefix + "/" debug rule refuses these (Spring Boot 1.x endpoints as
        # the last segment); prefix + buildinfo passes it.
        "/env",
        "/env/",
        "/trace",
        "/app/env",
        # The web stage's deny list: a segment names a state-changing action.
        "/logout",
        "/logout.php",
        "/Log-Out",
        "/signout",
        "/shutdown",
        "/delete",
        "/install.php",
        "/wp-admin/install.php",
        "/admin/reset",
        "http://172.28.0.170:9090/logout/",
        # Prometheus's own route trees.
        "/-/quit",
        "/-/reload",
        "/-",
        "/api/v1/admin",
        "/API/v1",
        "/debug",
        "/debug/x",
    ],
)
def test_route_prefix_refuses(location: str) -> None:
    assert prefix_of(location) is None


def test_route_prefix_needs_one_redirect() -> None:
    assert prefix_of(["/prom"], 200) is None
    assert prefix_of(["/prom"], 304) is None
    assert prefix_of(["/prom"], 404) is None
    assert prefix_of([], 302) is None
    assert prefix_of(["/prom", "/prom"], 302) is None
    assert prefix_of(["/prom", "/other"], 302) is None


async def test_lab_prefix_twin_names_the_real_paths() -> None:
    ctx = _Recorder(copy.deepcopy(PREFIXED))
    observations = await PLUGIN.run(ctx)
    ctx.finish()
    assert ctx.max_bodies == {
        BUILDINFO: 65536,
        "/": ROOT_MAX_BODY,
        f"/prom{BUILDINFO}": 65536,
        f"/prom{FLAGS}": 65536,
        f"/prom{TARGETS}": BIG_BODY,
        f"/prom{CONFIG}": BIG_BODY,
    }
    (obs,) = observations
    assert obs.confidence is Confidence.CONFIRMED and obs.redacted
    assert obs.cvss_v31 == ""  # admin and lifecycle off: the plugin's 5.3
    assert obs.discriminator == "/prom"
    assert obs.component is not None
    assert (obs.component.version, obs.component.seen_at) == ("3.16.0", f"/prom{BUILDINFO}")
    assert obs.request == (
        f"GET {BUILDINFO}; GET /; GET /prom{BUILDINFO}; GET /prom{FLAGS}; "
        f"GET /prom{TARGETS}; GET /prom{CONFIG}"
    )
    lines = obs.excerpt.splitlines()
    assert lines[0] == f"GET {BUILDINFO}: HTTP 404; GET / -> 302 Location: /prom"
    assert lines[3].startswith(f"GET /prom{TARGETS}: HTTP 200, 3 active targets")
    assert lines[4].startswith(f"GET /prom{CONFIG}: HTTP 200")
    assert obs.summary.startswith(
        "Prometheus 3.16.0 under the route prefix /prom answered its API without credentials"
    )
    for secret in ("127.0.0", "localhost", "labadmin", "CANARY-PROM", "/lab/", "node"):
        assert secret not in obs.summary + obs.excerpt, secret


async def test_prefix_from_an_absolute_same_origin_redirect() -> None:
    data = transcript(
        event(BUILDINFO, 404, NOT_FOUND),
        redirect("http://172.28.0.159:9090/prometheus/"),
        event(f"/prometheus{BUILDINFO}", 200, BUILD_2551),
        event(f"/prometheus{FLAGS}", 200, flags({})),
        event(f"/prometheus{TARGETS}", 401, UNAUTHORIZED),
        event(f"/prometheus{CONFIG}", 403, b"Forbidden"),
    )
    (obs,) = await run(data)
    assert obs.confidence is Confidence.PROBABLE
    assert obs.discriminator == "/prometheus"
    assert "under the route prefix /prometheus" in obs.summary
    assert obs.excerpt.splitlines()[0] == (
        f"GET {BUILDINFO}: HTTP 404; GET / -> 302 Location: http://172.28.0.159:9090/prometheus/"
    )
    assert f"GET /prometheus{TARGETS}: HTTP 401" in obs.excerpt


async def test_a_prefix_must_still_identify_prometheus() -> None:
    # Not Prometheus on 9090: / redirects to a login page, whose subpath answers 404.
    data = transcript(
        event(BUILDINFO, 404, NOT_FOUND),
        redirect("/login"),
        event(f"/login{BUILDINFO}", 404, NOT_FOUND),
    )
    assert await run(data) == []  # exactly two more requests, then nothing
    # A login page that answers 200 HTML for any subpath: not buildinfo JSON.
    data = transcript(
        event(BUILDINFO, 404, NOT_FOUND),
        redirect("/login/"),
        event(f"/login{BUILDINFO}", 200, b"<html><form>login</form></html>"),
    )
    assert await run(data) == []
    # Thanos under a prefix: identified by buildinfo, refused by its flags (three more
    # requests after the root 404).
    data = transcript(
        event(BUILDINFO, 404, NOT_FOUND),
        redirect("/thanos"),
        event(f"/thanos{BUILDINFO}", 200, BUILD_THANOS),
        event(f"/thanos{FLAGS}", 200, FLAGS_THANOS),
    )
    assert await run(data) == []


@pytest.mark.parametrize(
    "root",
    [
        redirect("/actuator"),
        redirect("/debug/pprof"),
        redirect("/_profiler/"),
        redirect("/env"),
        redirect("/logout.php"),  # PATH_INFO would run it: /logout.php/api/v1/...
        redirect("/install.php", status=301),
        redirect("/-/quit"),
        redirect("/api/v1/admin"),
        redirect("http://172.28.0.213:9090/prom"),  # cross-origin
        redirect("/prom?next=/"),
        redirect(["/prom", "/prom"]),
        redirect("/prom", status=200),
        redirect([], status=200),
        redirect([], status=404),
    ],
)
async def test_no_usable_prefix_stops_after_the_root(root: dict[str, Any]) -> None:
    data = transcript(event(BUILDINFO, 404, NOT_FOUND), root)
    assert await run(data) == []  # ctx.finish(): nothing sent after GET /


@pytest.mark.parametrize("status", [301, 308])
async def test_prefixed_flags_name_the_prefixed_path(status: int) -> None:
    changes = {"web.enable-admin-api": "true", "web.enable-lifecycle": "true"}
    data = transcript(
        event(BUILDINFO, 404, NOT_FOUND),
        redirect("/prom/", status),
        event(f"/prom{BUILDINFO}", 200, RECORDED[BUILDINFO]),
        event(f"/prom{FLAGS}", 200, flags(changes)),
        event(f"/prom{TARGETS}", 200, RECORDED[TARGETS]),
        event(f"/prom{CONFIG}", 200, RECORDED[CONFIG]),
    )
    (obs,) = await run(data)
    assert obs.cvss_v31 == ADMIN_VECTOR
    assert obs.excerpt.splitlines()[0] == (
        f"GET {BUILDINFO}: HTTP 404; GET / -> {status} Location: /prom/"
    )
    assert f"This was read from /prom{FLAGS}; those endpoints were not called." in obs.summary
    assert f"read from {FLAGS};" not in obs.summary


async def test_only_a_404_looks_for_a_prefix() -> None:
    # 401, 403, 500 or a redirect at the root buildinfo: no GET /.
    for status in (401, 403, 500, 302):
        assert await run(transcript(event(BUILDINFO, status, b"x"))) == []
