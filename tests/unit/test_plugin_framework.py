"""Plugin framework: metadata, CVSS, safety check, loader, YAML engine, replay, engine."""

from __future__ import annotations

import asyncio
import json
import ssl
from collections.abc import AsyncIterator, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import pytest
from pydantic import ValidationError

from sussus.discovery.models import Host, Service
from sussus.findings.models import Confidence, Evidence, Finding, Severity
from sussus.net.session import TlsResult
from sussus.plugins.api import (
    AppliesTo,
    Component,
    HttpResponse,
    NoResult,
    NotRun,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Session,
    WebVisit,
    redact_pairs,
)
from sussus.plugins.context import _RecordingSession
from sussus.plugins.cvss import base_score
from sussus.plugins.engine import NO_ANSWER_DETAIL, SILENT_PORT_LIMIT, CheckEngine
from sussus.plugins.loader import BUILTIN_DIR, PluginError, load_dir, load_plugins
from sussus.plugins.replay import ReplayContext, ReplayMismatch, transcript
from sussus.plugins.safety import plugin_violations
from sussus.plugins.yaml_plugin import YamlPlugin, YamlSpec, safe_regex
from sussus.ratelimit.limiter import HostDegradedError
from sussus.scope.guard import OutOfScopeError, Reason, ScopeDecision

NOW = datetime(2026, 12, 5, 20, 0, tzinfo=UTC)
HTTP = Service(port=80, name="http", product="nginx", version="1.18.0")
MEDIUM = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
REDIS = Service(port=6379, name="redis")


def meta(**changes: Any) -> PluginMeta:
    base: dict[str, Any] = {
        "id": "test-plugin",
        "name": "Test plugin",
        "category": "web",
        "severity": "critical",
        "cvss_v31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "description": "A description long enough.",
        "remediation": "A remediation long enough.",
        "applies_to": {"services": ["http"]},
    }
    return PluginMeta.model_validate(base | changes)


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss_base_score(vector: str, score: float) -> None:
    # Also checked against all 156 399 NVD 3.1 vectors in a synced database:
    # tests/integration/test_vulndb_real.py::test_cvss_calculator_matches_nvd
    assert base_score(vector) == score


@pytest.mark.parametrize("vector", ["", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "9.8"])
def test_cvss_rejects_other_input(vector: str) -> None:
    with pytest.raises(ValueError):
        base_score(vector)


class TestMeta:
    def test_valid(self) -> None:
        assert meta().score == 9.8

    @pytest.mark.parametrize(
        ("changes", "message"),
        [
            ({"severity": "low"}, "does not match the CVSS vector"),
            ({"severity": "unrated"}, "unrated"),
            ({"cvss_v31": ""}, "cvss_v31 is required"),
            ({"applies_to": {}}, "at least one service or port"),
            ({"id": "Bad Id"}, "pattern"),
            ({"cwe": ["79"]}, "pattern"),
            ({"references": ["javascript:alert(1)"]}, "pattern"),
            ({"unknown_field": 1}, "Extra inputs"),
        ],
    )
    def test_invalid(self, changes: dict[str, Any], message: str) -> None:
        with pytest.raises(ValidationError, match=message):
            meta(**changes)

    def test_info_needs_no_vector(self) -> None:
        assert meta(severity="info", cvss_v31="").score is None

    def test_applies_to(self) -> None:
        selector = AppliesTo(services=("http",), ports=(8080,), tls=False)
        assert selector.matches(HTTP)
        assert selector.matches(Service(port=8080, name="unknown"))
        assert not selector.matches(Service(port=443, name="http", tls=True))
        assert not selector.matches(Service(port=53, name="domain", proto="udp"))


class TestSafety:
    @pytest.mark.parametrize(
        "source",
        [
            "import socket",
            "import os",
            "from subprocess import run",
            "import sussus.net.backend",
            "from sussus.net.guarded import GuardedNet",
            "from . import x",
            "x = __import__('socket')",
            "open('/etc/passwd')",
            "getattr(object, 'x')",
            "eval('1')",
            "().__class__.__subclasses__()",
            "import importlib",
            # an allowed import must not reach other modules through attributes
            "import sussus.plugins.api\nsussus.net.session.asyncio.open_connection('x', 1)",
            "import sussus.plugins.api\nsussus.net.backend.socket.socket()",
            "import collections.abc",
            "import cryptography",
            "from cryptography.hazmat.bindings.openssl.binding import Binding",
            "from cryptography import hazmat\nhazmat.bindings",
            "import typing\ntyping.sys.modules['socket']",
            "import dataclasses\ndataclasses.inspect.os.system('id')",
            "from sussus.plugins.api import Session as S\nS.asyncio",
            "from sussus.plugins.api import _PAIR",
            "from typing import get_type_hints",
            # private state of the probe context, and its raw backend
            "async def run(self, ctx):\n    return ctx._net._backend.resolve('x')",
            "async def run(self, ctx):\n    return ctx._http._client",
            "def f(net):\n    return net.backend.open_tcp",
            # frames hold globals and builtins
            "(x for x in ()).gi_frame.f_builtins['__import__']('socket')",
            "async def f():\n    pass\nf().cr_frame.f_globals",
            # attribute access by string
            "import string\nstring.Formatter().get_field('0._net', (1,), {})",
            "match ctx:\n    case object(_net=net):\n        pass",
            "import typing\nmatch typing:\n    case object(sys=s):\n        pass",
            # forward references that pydantic or typing would evaluate as code
            "from sussus.plugins.api import Plugin\nclass M(Plugin):\n    x: \"__import__('os')\"",
            "def f(x: list[\"__import__('os')\"]) -> None:\n    pass",
            "def f() -> \"__import__('os')\":\n    pass",
            "help()",
            # Found by the phase 6 red team; each passed the earlier check.
            "from enum import bltns\nbltns.exec('import socket')",
            "import enum\nenum.bltns.open('x', 'w')",
            "from typing import operator",
            "import typing\ntyping.operator.attrgetter('_net._backend')",
            "from json import codecs\ncodecs.open('x', 'w')",
            "import json\njson.codecs",
            "__loader__.set_data('x', b'x')",
            "__spec__.loader.get_data('x')",
            "type(lambda: 0)(__loader__.source_to_code(b'1', 'x'), {})()",
            "from dataclasses import FunctionType",
            "class M(type):\n    pass\nclass G(metaclass=M):\n    pass",
            "match f:\n    case G(g):\n        pass",
            "from sussus.plugins.api import BaseModel",
            "from sussus.plugins.api import PluginMeta\nclass X(PluginMeta):\n    a: int = 0",
            "from typing import Annotated as Literal\n"
            "def f(x: Literal['__import__(\"os\")', 0]): pass",
            "C = type('C', (), {'a': 1})",
            "class X:\n    __annotations__ = {'a': int}",
            "import re\nalias = re\nalias.enum",
        ],
    )
    def test_refused(self, source: str) -> None:
        assert plugin_violations(source, "p.py")

    def test_literal_strings_in_annotations_are_values(self) -> None:
        source = "from typing import Literal\ndef f(m: Literal['GET', 'HEAD']) -> None:\n    pass\n"
        assert plugin_violations(source, "p.py") == []

    def test_builtin_plugins_pass_the_external_check(self) -> None:
        # Built-ins load as trusted, but they are the examples plugin authors
        # copy: each must also load from a --plugin-dir.
        sources = sorted(BUILTIN_DIR.glob("*.py"))
        assert sources
        for path in sources:
            assert plugin_violations(path.read_text(encoding="utf-8"), str(path)) == [], path

    def test_allowed(self) -> None:
        source = (
            "from __future__ import annotations\nimport re, struct, hashlib\n"
            "from cryptography import x509\nfrom sussus.plugins.api import Plugin\n"
            "class P(Plugin):\n    def __init__(self):\n        super().__init__()\n"
        )
        assert plugin_violations(source, "p.py") == []


def test_builtin_plugins_load_and_are_valid() -> None:
    ids = [p.meta.id for p in load_plugins()]
    assert "redis-no-auth" in ids
    assert "http-security-headers" in ids
    assert len(ids) == len(set(ids))


def test_every_builtin_check_cites_a_source() -> None:
    # A finding's source is its rating (severity_source, enforced by the model)
    # and the references of the check that found it.
    assert [p.meta.id for p in load_plugins() if not p.meta.references] == []


class TestLoader:
    def test_unsafe_external_plugin_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "evil.py").write_text("import socket\nPLUGIN = None\n", encoding="utf-8")
        with pytest.raises(PluginError, match="import socket"):
            load_dir(tmp_path)

    def test_invalid_yaml_plugin_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "bad.yaml").write_text("meta: {id: x}\n", encoding="utf-8")
        with pytest.raises(PluginError, match=r"bad\.yaml"):
            load_dir(tmp_path)

    def test_duplicate_id_is_refused(self, tmp_path: Path) -> None:
        builtin = (
            Path(__file__).parents[2] / "src/sussus/plugins_builtin/http-security-headers.yaml"
        )
        (tmp_path / "copy.yaml").write_text(builtin.read_text(encoding="utf-8"), encoding="utf-8")
        with pytest.raises(PluginError, match="two plugins have the id"):
            load_plugins([tmp_path])

    def test_python_plugin_must_define_plugin(self, tmp_path: Path) -> None:
        (tmp_path / "empty.py").write_text("X = 1\n", encoding="utf-8")
        with pytest.raises(PluginError, match="must define PLUGIN"):
            load_dir(tmp_path, trust_code=True)

    def test_python_plugin_needs_the_operators_trust(self, tmp_path: Path) -> None:
        # Not even imported: its top-level code would already run.
        (tmp_path / "boom.py").write_text("raise SystemExit('ran')\n", encoding="utf-8")
        with pytest.raises(PluginError, match="--trust-plugin-code"):
            load_plugins([tmp_path])
        files: list[tuple[str, str]] = []
        with pytest.raises(SystemExit, match="ran"):
            load_plugins([tmp_path], trust_code=True, files=files)
        assert [f for f, _ in files] == [str(tmp_path / "boom.py")]


@pytest.mark.parametrize("pattern", ["(a+)+$", "(a|aa)*b", "(x*)*", "a(?=b)", "a" * 201])
def test_dangerous_regex_is_refused(pattern: str) -> None:
    with pytest.raises(ValueError):
        safe_regex(pattern)


def test_redact_pairs() -> None:
    text = "DB_PASSWORD=hunter2\nAPI_KEY: abc123\nfree text\nredis_version:7.0.1"
    assert redact_pairs(text) == (
        "DB_PASSWORD=<7 chars masked>\nAPI_KEY: <6 chars masked>\nredis_version:<5 chars masked>"
    )


class FakeContext:
    """Serves canned HTTP responses by path."""

    def __init__(self, service: Service, responses: Mapping[str, HttpResponse]) -> None:
        self.service = service
        self.address = "10.20.0.5"
        self.hostname: str | None = None
        self.site = ""
        self.hostnames: tuple[str, ...] = ()
        self._responses = responses
        self.requests: list[tuple[str, str]] = []
        self.visit = WebVisit()

    def for_check(self, check: str) -> FakeContext:
        return self

    def tcp(self) -> AbstractAsyncContextManager[Session]:
        raise ConnectionRefusedError

    async def http(
        self,
        method: Literal["GET", "HEAD", "OPTIONS"],
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
        max_body: int = 65536,
        enough: int | None = None,
        hostname: str | None = None,
    ) -> HttpResponse:
        self.requests.append((method, path))
        return self._responses[path]

    async def tls(self) -> TlsResult:
        raise ConnectionRefusedError

    async def nse(self, scripts: tuple[str, ...]) -> dict[str, str]:
        raise RuntimeError("no Nmap in unit tests")


def yaml_plugin(**sections: Any) -> YamlPlugin:
    spec = {
        "meta": meta(severity="info", cvss_v31="").model_dump(mode="json"),
        "probe": {"http": {"paths": ["/", "/.env"]}},
        "match": {"status": [200], "body_contains": ["DB_"]},
        "report": {"summary": "{request} gave {status}", "excerpt": "redacted"},
    }
    return YamlPlugin(YamlSpec.model_validate(spec | sections))


async def test_yaml_plugin_one_observation_per_matching_path() -> None:
    ctx = FakeContext(
        HTTP,
        {
            "/": HttpResponse("u", 200, (), b"<html>welcome</html>"),
            "/.env": HttpResponse("u", 200, (("content-type", "text/plain"),), b"DB_PASS=x\n"),
        },
    )
    (obs,) = await yaml_plugin().run(ctx)
    assert ctx.requests == [("GET", "/"), ("GET", "/.env")]
    assert obs.summary == "GET /.env gave 200"
    assert obs.discriminator == "/.env"
    assert obs.redacted
    assert "DB_PASS=<1 chars masked>" in obs.excerpt
    assert "x\n" not in obs.excerpt.split("(sha256")[0].split("masked>")[-1]


async def test_yaml_missing_headers() -> None:
    plugin = yaml_plugin(
        probe={"http": {"paths": ["/"]}},
        match={"status": [200], "missing_headers": ["x-frame-options", "x-content-type-options"]},
        report={"summary": "missing: {missing}"},
    )
    both = (("X-Frame-Options", "DENY"), ("x-content-type-options", "nosniff"))
    secure = HttpResponse("u", 200, both, b"")
    partial = HttpResponse("u", 200, (("X-Frame-Options", "DENY"),), b"")
    assert await plugin.run(FakeContext(HTTP, {"/": secure})) == []
    (obs,) = await plugin.run(FakeContext(HTTP, {"/": partial}))
    assert obs.summary == "missing: x-content-type-options"


async def test_yaml_silence_is_no_result_and_earlier_paths_stand() -> None:
    @asynccontextmanager
    async def silent() -> AsyncIterator[Any]:
        class Silent:
            async def read_exactly(self, count: int, *, wait: float | None = None) -> bytes:
                return b""

        yield Silent()

    ctx = FakeContext(HTTP, {})
    ctx.tcp = silent  # type: ignore[method-assign]
    plugin = yaml_plugin(probe={"tcp": {"read": 10}}, match={"body_contains": ["x"]})
    with pytest.raises(NoResult, match="the server sent nothing"):
        await plugin.run(ctx)

    class Drops(FakeContext):
        async def http(self, method: Any, path: str, **kwargs: Any) -> HttpResponse:
            if path != "/a":
                raise ConnectionError("ReadTimeout")
            return HttpResponse("http://10.20.0.5/a", 200, (), b"x")

    plugin = yaml_plugin(
        probe={"http": {"paths": ["/a", "/b"]}},
        match={"status": [200]},
        report={"summary": "{path}"},
    )
    with pytest.raises(NoResult, match="no answer to GET /b") as raised:
        await plugin.run(Drops(HTTP, {}))
    assert [o.summary for o in raised.value.observations] == ["/a"]


def test_what_a_server_says_cannot_steer_the_terminal() -> None:
    assert NoResult("code \x1b[2J\n\u202eok").detail == "code ?[2J??ok"


def test_yaml_spec_needs_exactly_one_probe() -> None:
    with pytest.raises(ValidationError, match="exactly one"):
        yaml_plugin(probe={})


def test_yaml_paths_are_checked() -> None:
    with pytest.raises(ValidationError, match="invalid request path"):
        yaml_plugin(probe={"http": {"paths": ["http://evil.test/"]}})


class TranscriptPlugin(Plugin):
    meta = meta(id="banner-test", severity="info", cvss_v31="", applies_to={"ports": [6379]})

    def __init__(self, payload: bytes) -> None:
        self.payload = payload

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        async with ctx.tcp() as session:
            await session.send(self.payload)
            data = await session.read_until(b"\r\n", 100)
        return [Observation(summary=data.decode())]


def recorded(sent: bytes) -> dict[str, Any]:
    import base64

    return {
        "format": 1,
        "plugin": "banner-test",
        "address": "10.20.0.30",
        "hostname": None,
        "service": REDIS.model_dump(mode="json"),
        "events": [
            {
                "type": "tcp",
                "steps": [
                    {"op": "send", "data": base64.b64encode(sent).decode()},
                    {
                        "op": "read_until",
                        "marker": base64.b64encode(b"\r\n").decode(),
                        "max": 100,
                        "data": base64.b64encode(b"+PONG\r\n").decode(),
                    },
                ],
            }
        ],
    }


async def test_replay_returns_recorded_answers() -> None:
    ctx = ReplayContext(recorded(b"PING\r\n"))
    (obs,) = await TranscriptPlugin(b"PING\r\n").run(ctx)
    ctx.finish()
    assert obs.summary == "+PONG\r\n"


async def test_replay_fails_when_the_plugin_sends_something_else() -> None:
    ctx = ReplayContext(recorded(b"PING\r\n"))
    with pytest.raises(ReplayMismatch):
        await TranscriptPlugin(b"FLUSHALL\r\n").run(ctx)


async def test_replay_fails_when_a_recorded_call_is_skipped() -> None:
    data = recorded(b"PING\r\n")
    data["events"].append({"type": "tls", "error": "ConnectionRefusedError"})
    ctx = ReplayContext(json.loads(json.dumps(data)))
    await TranscriptPlugin(b"PING\r\n").run(ctx)
    with pytest.raises(ReplayMismatch, match="skipped"):
        ctx.finish()


class Raising(Plugin):
    def __init__(self, error: BaseException, plugin_id: str = "raising") -> None:
        self.meta = meta(id=plugin_id, severity="info", cvss_v31="")
        self.error = error

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        raise self.error


class Finds(Plugin):
    meta = meta()

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        return [Observation(summary="seen", confidence=Confidence.PROBABLE, discriminator="/x")]


def engine(*plugins: Plugin) -> CheckEngine:
    return CheckEngine(
        plugins,
        lambda host, service, plugin: FakeContext(service, {}),
        nmap_available=False,
        clock=lambda: NOW,
    )


async def test_engine_builds_findings_from_metadata() -> None:
    host = Host(address="10.20.0.5", services=(HTTP, REDIS))
    result = await engine(Finds()).check_host(host)
    (finding,) = result.findings  # only the http service matches
    assert finding.port == 80
    assert finding.severity is Severity.CRITICAL
    assert finding.severity_source == "plugin test-plugin (CVSS 3.1)"
    assert finding.cvss[0].base_score == 9.8
    assert finding.confidence is Confidence.PROBABLE
    assert finding.id == finding.new_id("10.20.0.5", "tcp", 80, "test-plugin", "/x")
    assert result.runs == 1


async def test_engine_keeps_every_component_and_matches_the_ones_with_a_version() -> None:
    class Parts(Finds):
        async def run(self, ctx: ProbeContext) -> list[Observation]:
            return [
                Observation(
                    summary="seen",
                    confidence=Confidence.PROBABLE,
                    discriminator=version,
                    component=Component("cpe", "grafana:grafana", version, "/"),
                )
                for version in ("9.5.2", "")
            ]

    matched: list[str] = []

    def on_component(host: Host, service: Service, component: Component) -> list[Finding]:
        matched.append(component.version)
        return []

    checks = CheckEngine(
        [Parts()],
        lambda host, service, plugin: FakeContext(service, {}),
        nmap_available=False,
        clock=lambda: NOW,
        on_component=on_component,
    )
    result = await checks.check_host(Host(address="10.20.0.5", services=(HTTP,)))
    assert matched == ["9.5.2"]
    assert [(c.port, c.product, c.version, c.plugin_id) for c in result.components] == [
        (80, "grafana:grafana", "9.5.2", "test-plugin"),
        (80, "grafana:grafana", "", "test-plugin"),
    ]
    assert {f.component for f in result.findings} == {"grafana:grafana"}


async def test_engine_notes_failures_and_continues() -> None:
    host = Host(address="10.20.0.5", services=(HTTP,))
    result = await engine(
        Raising(ConnectionRefusedError(), "refused"), Raising(KeyError("x"), "buggy"), Finds()
    ).check_host(host)
    assert len(result.findings) == 1
    assert any("refused on 10.20.0.5:80: no result" in n for n in result.notes)
    assert any("buggy on 10.20.0.5:80: plugin error (KeyError)" in n for n in result.notes)


async def test_engine_lets_scope_denials_stop_the_host() -> None:
    decision = ScopeDecision(False, Reason.DENIED_WINDOW_ENDED, "10.20.0.5", None, 80, "tcp", None)
    host = Host(address="10.20.0.5", services=(HTTP,))
    with pytest.raises(OutOfScopeError):
        await engine(Raising(OutOfScopeError(decision)), Finds()).check_host(host)


async def test_engine_skips_plugins_that_need_nmap() -> None:
    class NeedsNmap(Finds):
        meta = meta(id="needs-nmap", requires=["nmap"])

    result = await engine(NeedsNmap()).check_host(Host(address="10.20.0.5", services=(HTTP,)))
    assert result.findings == []
    assert result.notes == ["needs-nmap on 10.20.0.5:80: not run, needs Nmap"]


async def test_an_observation_can_carry_its_own_rating() -> None:
    class Rates(Finds):
        meta = meta(id="rates", severity="medium", cvss_v31=MEDIUM)

        async def run(self, ctx: ProbeContext) -> list[Observation]:
            low = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
            return [
                Observation(summary="plain", discriminator="a"),
                Observation(summary="worse", discriminator="b", cvss_v31=meta().cvss_v31),
                Observation(summary="milder", discriminator="c", cvss_v31=low),
                Observation(summary="broken", discriminator="d", cvss_v31="CVSS:3.1/AV:X"),
            ]

    result = await engine(Rates()).check_host(Host(address="10.20.0.5", services=(HTTP,)))
    ratings = [(f.evidence.summary, f.severity, f.cvss[0].base_score) for f in result.findings]
    assert ratings == [
        ("plain", Severity.MEDIUM, 5.3),
        ("worse", Severity.CRITICAL, 9.8),
        ("milder", Severity.LOW, 3.1),
    ]
    assert result.notes == ["rates on 10.20.0.5:80: plugin error (ValueError)"]


async def test_a_per_host_check_runs_once_per_host() -> None:
    smb = (Service(port=139, name="netbios-ssn"), Service(port=445, name="microsoft-ds"))

    class PerHost(Finds):
        meta = meta(id="per-host", applies_to={"ports": [139, 445]}, per_host=True)

    result = await engine(PerHost()).check_host(Host(address="10.20.0.5", services=smb))
    assert [f.port for f in result.findings] == [139]
    assert result.runs == 1

    class FirstPortSilent(PerHost):
        async def run(self, ctx: ProbeContext) -> list[Observation]:
            if ctx.service.port == 139:
                raise ConnectionResetError
            return await super().run(ctx)

    # A port that gives no answer does not count: the next one is tried.
    retried = await engine(FirstPortSilent()).check_host(Host(address="10.20.0.5", services=smb))
    assert [f.port for f in retried.findings] == [445]
    assert retried.runs == 2


@pytest.mark.parametrize("why", [NoResult("script printed nothing"), ConnectionResetError()])
async def test_a_per_host_check_that_cannot_tell_moves_on(why: Exception) -> None:
    smb = (Service(port=139, name="netbios-ssn"), Service(port=445, name="microsoft-ds"))

    silent = {139}

    class CannotTell(Finds):
        meta = meta(id="per-host", applies_to={"ports": [139, 445]}, per_host=True)

        async def run(self, ctx: ProbeContext) -> list[Observation]:
            if ctx.service.port in silent:
                raise why
            return await super().run(ctx)

    # The answer on 445 stands for the host: 139 is no gap, as if 445 had come first.
    # Another check's gap on 139 stays.
    other = Raising(NoResult("cannot tell"), "other")
    other.meta = other.meta.model_copy(update={"applies_to": CannotTell.meta.applies_to})
    host = Host(address="10.20.0.5", services=smb)
    result = await engine(CannotTell(), other).check_host(host)
    assert [f.port for f in result.findings if f.plugin_id == "per-host"] == [445]
    assert [(r.port, r.status, r.detail) for r in result.checks if r.plugin_id == "per-host"] == [
        (139, "ran", "answered for the host on port 445"),
        (445, "ran", ""),
    ]
    assert [(r.port, r.status) for r in result.checks if r.plugin_id == "other"] == [
        (139, "no_result"),
        (445, "no_result"),
    ]
    assert result.notes == [
        "other on 10.20.0.5:139: no result (cannot tell)",
        "other on 10.20.0.5:445: no result (cannot tell)",
    ]

    # No port answers: every one is a gap.
    silent.add(445)
    result = await engine(CannotTell()).check_host(host)
    assert [(r.port, r.status) for r in result.checks] == [(139, "no_result"), (445, "no_result")]
    assert len(result.notes) == 2


async def test_a_per_host_answer_whose_finding_was_lost_settles_nothing() -> None:
    smb = (Service(port=139, name="netbios-ssn"), Service(port=445, name="microsoft-ds"))

    class Broken(Plugin):
        meta = meta(id="per-host", applies_to={"ports": [139, 445]}, per_host=True)

        async def run(self, ctx: ProbeContext) -> list[Observation]:
            if ctx.service.port == 139:
                raise NoResult("cannot tell")
            return [Observation(summary="x", cvss_v31="CVSS:3.1/AV:X")]

    result = await engine(Broken()).check_host(Host(address="10.20.0.5", services=smb))
    assert [(r.port, r.status) for r in result.checks] == [(139, "no_result"), (445, "error")]


async def test_a_plugin_error_on_an_earlier_port_stays_visible() -> None:
    smb = (Service(port=139, name="netbios-ssn"), Service(port=445, name="microsoft-ds"))

    class Buggy(Finds):
        meta = meta(id="per-host", applies_to={"ports": [139, 445]}, per_host=True)

        async def run(self, ctx: ProbeContext) -> list[Observation]:
            if ctx.service.port == 139:
                raise KeyError("x")
            return await super().run(ctx)

    result = await engine(Buggy()).check_host(Host(address="10.20.0.5", services=smb))
    assert [(r.port, r.status) for r in result.checks] == [(139, "error"), (445, "ran")]
    assert result.notes == ["per-host on 10.20.0.5:139: plugin error (KeyError)"]


async def test_a_check_with_nothing_to_ask_did_not_run() -> None:
    # Recorded, but nothing was sent: no run, no note, and no word on whether the port
    # answers. Three refused checks silence it, also with such a check between them.
    refused = [Raising(ConnectionRefusedError(), f"refused-{i}") for i in range(3)]
    named = Raising(NotRun("needs a name\x1b[2J"), "needs-name")
    result = await engine(*refused[:2], named, refused[2], Finds()).check_host(
        Host(address="10.20.0.5", services=(HTTP,))
    )
    assert [(r.plugin_id, r.status) for r in result.checks] == [
        ("refused-0", "no_result"),
        ("refused-1", "no_result"),
        ("needs-name", "not_run"),
        ("refused-2", "no_result"),
        ("test-plugin", "no_result"),
    ]
    assert result.checks[2].detail == "needs a name?[2J"
    assert result.runs == 3
    assert not any("needs-name" in note for note in result.notes)


async def test_what_a_check_found_before_it_had_to_stop_is_kept() -> None:
    class Stops(Finds):
        meta = meta(id="stops", per_host=True)

        async def run(self, ctx: ProbeContext) -> list[Observation]:
            raise NoResult("two names left", await super().run(ctx))

    again = HTTP.model_copy(update={"port": 8080})
    host = Host(address="10.20.0.5", services=(HTTP, again))
    result = await engine(Stops()).check_host(host)
    assert [f.port for f in result.findings] == [80, 8080]  # not answered: the next port too
    assert [(r.port, r.status, r.detail) for r in result.checks] == [
        (80, "no_result", "two names left"),
        (8080, "no_result", "two names left"),
    ]


async def test_no_result_does_not_count_as_a_silent_port() -> None:
    # The port answered; only OSError and timeouts count towards SILENT_PORT_LIMIT.
    plugins = [Raising(NoResult("cannot tell"), f"cannot-tell-{i}") for i in range(5)]
    result = await engine(*plugins, Finds()).check_host(Host(address="10.20.0.5", services=(HTTP,)))
    assert len(result.findings) == 1
    assert {r.status for r in result.checks if r.plugin_id.startswith("cannot")} == {"no_result"}


async def test_every_check_outcome_is_recorded_for_diff() -> None:
    class NeedsNmap(Finds):
        meta = meta(id="needs-nmap", requires=["nmap"])

    class PerHost(Finds):
        meta = meta(id="per-host", applies_to={"ports": [139, 445]}, per_host=True)

    class BadRating(Finds):
        meta = meta(id="bad-rating")

        async def run(self, ctx: ProbeContext) -> list[Observation]:
            return [Observation(summary="x", cvss_v31="CVSS:3.1/AV:X")]

    host = Host(
        address="10.20.0.5",
        services=(HTTP, Service(port=139, name="netbios-ssn"), Service(port=445)),
    )
    result = await engine(
        Finds(),
        Raising(ConnectionRefusedError(), "refused"),
        Raising(KeyError("x"), "buggy"),
        NeedsNmap(),
        PerHost(),
        BadRating(),
    ).check_host(host)
    outcomes = {(r.port, r.plugin_id): (r.status, r.detail) for r in result.checks}
    assert outcomes == {
        (80, "test-plugin"): ("ran", ""),
        (80, "refused"): ("no_result", "ConnectionRefusedError"),
        (80, "buggy"): ("error", "KeyError"),
        (80, "needs-nmap"): ("not_run", "needs Nmap"),
        (80, "bad-rating"): ("error", "ValueError"),  # a finding was lost
        (139, "per-host"): ("ran", ""),
        (445, "per-host"): ("ran", "answered for the host on port 139"),
    }


async def test_component_findings_name_the_check_that_found_the_component() -> None:
    class FindsLibrary(Finds):
        async def run(self, ctx: ProbeContext) -> list[Observation]:
            library = Component(ecosystem="npm", name="jquery", version="3.4.1", seen_at="/")
            return [Observation(summary="jquery 3.4.1", component=library)]

    def version_match(host: Host, service: Service, part: Component) -> list[Finding]:
        return [
            Finding(
                id="c1",
                host=host.address,
                port=service.port,
                plugin_id="cve-version-match",
                title=f"{part.name} {part.version}",
                severity=Severity.MEDIUM,
                severity_source="test",
                confidence=Confidence.POSSIBLE,
                evidence=Evidence(summary="version"),
                first_seen=NOW,
                last_seen=NOW,
            )
        ]

    checks = CheckEngine(
        [FindsLibrary()],
        lambda host, service, plugin: FakeContext(service, {}),
        nmap_available=False,
        clock=lambda: NOW,
        on_component=version_match,
    )
    result = await checks.check_host(Host(address="10.20.0.5", services=(HTTP,)))
    assert [(f.plugin_id, f.via) for f in result.findings] == [
        ("test-plugin", ""),
        ("cve-version-match", "test-plugin"),
    ]
    # Both name the product, so that the diff can tell this one is gone from the page.
    assert [f.component for f in result.findings] == ["npm:jquery", "npm:jquery"]


async def test_replay_raises_an_error_recorded_mid_session() -> None:
    data = recorded(b"PING\r\n")
    data["events"][0]["steps"][1] = {
        "op": "read_until",
        "marker": data["events"][0]["steps"][1]["marker"],
        "max": 100,
        "error": "ConnectionResetError",
    }
    ctx = ReplayContext(data)
    with pytest.raises(OSError, match="ConnectionResetError"):
        await TranscriptPlugin(b"PING\r\n").run(ctx)


@pytest.mark.parametrize("error", [ConnectionResetError, BrokenPipeError, TimeoutError])
async def test_replay_raises_the_error_a_check_reads_as_an_answer(error: type[OSError]) -> None:
    data = recorded(b"PING\r\n")
    data["events"] = [{"type": "tcp", "steps": [], "error": error.__name__}]
    with pytest.raises(error):
        await TranscriptPlugin(b"PING\r\n").run(ReplayContext(data))


async def test_replay_does_not_keep_a_timeout_past_the_next_read() -> None:
    wait = {"op": "read", "max": 10}
    data = recorded(b"PING\r\n")
    data["events"][0]["steps"] = [
        {**wait, "data": "", "timed_out": True},
        {**wait, "error": "ConnectionResetError"},
    ]
    async with ReplayContext(data).tcp() as session:
        assert await session.read(10) == b"" and session.timed_out
        with pytest.raises(ConnectionResetError):
            await session.read(10)
        assert not session.timed_out


async def test_a_replay_gives_the_same_verdict_on_answers_in_the_applications_place() -> None:
    def answer(status: int) -> dict[str, Any]:
        response = {"url": "http://10.20.0.30/", "status": status, "headers": [], "body": "",
                    "truncated": False, "blocked_redirect": None}  # fmt: skip
        return {"type": "http", "method": "GET", "path": "/", "headers": {},
                "follow_redirects": False, "response": response}  # fmt: skip

    data = recorded(b"") | {"events": [answer(200), answer(503)], "web_exclude": ["/admin"]}
    ctx = ReplayContext(data)
    await ctx.http("GET", "/")
    assert ctx.http_gap == ""
    await ctx.http("GET", "/")
    assert ctx.http_gap == "HTTP 503 to 1 of 2 requests"
    assert ctx.web_exclude == ("/admin",)
    kept = transcript("x", "10.20.0.30", (), REDIS, [], ("/admin",))
    assert ReplayContext(kept).web_exclude == ("/admin",)
    assert "web_exclude" not in transcript("x", "10.20.0.30", (), REDIS, [])


async def test_a_call_cut_by_the_time_limit_is_recorded_as_a_timeout() -> None:
    class Hangs:
        timed_out = False

        async def read(self, max_bytes: int = 4096, *, wait: float | None = None) -> bytes:
            await asyncio.sleep(60)
            return b""

    steps: list[dict[str, Any]] = []
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.01):
            await _RecordingSession(Hangs(), steps).read(10)  # type: ignore[arg-type]
    assert steps == [{"op": "read", "max": 10, "error": "TimeoutError"}]


async def test_a_port_that_never_answers_stops_getting_checks() -> None:
    # A TLS port that rejects every handshake must not trip the host's breaker
    # on its own: after SILENT_PORT_LIMIT silent checks the rest are not sent.
    class RejectedOn8443(Finds):
        def __init__(self, plugin_id: str) -> None:
            self.meta = meta(id=plugin_id)

        async def run(self, ctx: ProbeContext) -> list[Observation]:
            if ctx.service.port == 8443:
                raise ssl.SSLError(1, "[SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED]")
            return await super().run(ctx)

    https = Service(port=8443, name="http", tls=True)
    result = await engine(*(RejectedOn8443(f"check-{n}") for n in range(5))).check_host(
        Host(address="10.20.0.5", services=(https, HTTP))
    )
    assert result.runs == SILENT_PORT_LIMIT + 5  # three on 8443, all five on port 80
    assert [(r.port, r.plugin_id, r.status, r.detail) for r in result.checks] == [
        (8443, "check-0", "no_result", "SSLError"),
        (8443, "check-1", "no_result", "SSLError"),
        (8443, "check-2", "no_result", "SSLError"),
        (8443, "check-3", "no_result", NO_ANSWER_DETAIL),
        (8443, "check-4", "no_result", NO_ANSWER_DETAIL),
        *((80, f"check-{n}", "ran", "") for n in range(5)),
    ]
    assert len(result.findings) == 5
    assert "check-3 on 10.20.0.5:8443: no result (port did not answer)" in result.notes


async def test_an_answer_resets_the_silent_count() -> None:
    flaky = [Raising(ConnectionResetError(), f"reset-{n}") for n in range(2)]
    plugins = [*flaky, Finds(), *(Raising(ConnectionResetError(), f"late-{n}") for n in range(2))]
    result = await engine(*plugins).check_host(Host(address="10.20.0.5", services=(HTTP,)))
    assert result.runs == 5
    assert [r.detail for r in result.checks if r.status == "no_result"] == [
        "ConnectionResetError"
    ] * 4


async def test_a_host_that_stops_answering_keeps_what_was_found() -> None:
    result = await engine(Finds(), Raising(HostDegradedError("10.20.0.5"), "late")).check_host(
        Host(address="10.20.0.5", services=(HTTP, Service(port=8080, name="http")))
    )
    assert result.degraded is True
    assert [f.port for f in result.findings] == [80]
    assert [(r.port, r.plugin_id, r.status, r.detail) for r in result.checks] == [
        (80, "test-plugin", "ran", ""),
        (80, "late", "no_result", "host stopped answering"),
    ]
    assert result.notes[-1] == "10.20.0.5: stopped answering; remaining checks not run"


class _RejectedOn8443(Finds):
    def __init__(self, plugin_id: str, category: str = "web") -> None:
        self.meta = meta(id=plugin_id, category=category)

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        if ctx.service.port == 8443:
            raise ConnectionResetError
        return await super().run(ctx)


async def test_a_port_that_answers_the_probe_keeps_its_checks() -> None:
    asked: list[int] = []

    async def answers(host: Host, service: Service) -> bool:
        asked.append(service.port)
        return True

    checks = CheckEngine(
        [_RejectedOn8443(f"check-{n}") for n in range(6)],
        lambda host, service, plugin: FakeContext(service, {}),
        nmap_available=False,
        clock=lambda: NOW,
        port_answers=answers,
    )
    https = Service(port=8443, name="http", tls=True)
    result = await checks.check_host(Host(address="10.20.0.5", services=(https,)))
    assert asked == [8443]  # once, however many checks fail after it
    assert result.runs == 6
    assert {r.detail for r in result.checks} == {"ConnectionResetError"}


async def test_handshake_only_checks_are_never_skipped() -> None:
    async def silent(host: Host, service: Service) -> bool:
        return False

    plugins = [_RejectedOn8443(f"web-{n}") for n in range(3)]
    plugins += [_RejectedOn8443(f"tls-{n}", category="tls") for n in range(4)]
    checks = CheckEngine(
        plugins,
        lambda host, service, plugin: FakeContext(service, {}),
        nmap_available=False,
        clock=lambda: NOW,
        port_answers=silent,
    )
    https = Service(port=8443, name="http", tls=True)
    result = await checks.check_host(Host(address="10.20.0.5", services=(https,)))
    assert result.runs == 7
    assert NO_ANSWER_DETAIL not in {r.detail for r in result.checks}
