"""Every built-in check against a service that gives no usable answer.

"The check ran and found nothing" is a claim about the host: ``sussus diff`` closes a
finding on it, and the assessment may call the host "most likely not vulnerable". So a
check that got no answer must say ``no_result``, and one that asked nothing ``not_run``.
This holds for every check, the ones added later included: a new check that fails here must
tell silence apart from "no" (``Plugin.no_answer``, ``NoResult``), or say what it lacked
(``NotRun``). The checks of one web program run on the pages ``web-product`` fetched: they
get theirs from a recording, and the same rule is held to each of them at the end.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import AsyncIterator, Collection, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest

from sussus import plugins_builtin
from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun
from sussus.net.http import HttpResult
from sussus.plugins.api import NOT_SERVED, Observation, Plugin, ProbeContext
from sussus.plugins.context import LiveProbeContext, RecordingContext
from sussus.plugins.engine import CheckEngine, HostResult
from sussus.plugins.loader import load_plugins
from sussus.plugins.programs import PRODUCT_CHECK, Judged, ProgramCheck, run_checks
from sussus.plugins.replay import ReplayContext, transcript
from sussus.report import diff
from tests.helpers import NOW, make_guard
from tests.unit.test_program_recordings import DATA

ADDRESS = "192.0.2.10"
PLUGINS = {plugin.meta.id: plugin for plugin in load_plugins()}
PROGRAM_CHECKS = {key: p for key, p in PLUGINS.items() if isinstance(p, ProgramCheck)}
ALONE = {key: p for key, p in PLUGINS.items() if key not in PROGRAM_CHECKS}
# A server without SMBv1 closes the connection when it is offered nothing else, so for
# these two a close is the answer "no". Silence is not.
A_CLOSE_IS_NO = {"smb-ms17-010", "smbv1-enabled"}


class Session:
    """Takes everything and answers nothing, or ``answer`` once."""

    def __init__(self, error: OSError | None, *, timed_out: bool, answer: bytes = b"") -> None:
        self.error = error
        self.answer = answer
        self.timed_out = timed_out

    async def _answer(self) -> bytes:
        if self.error is not None:
            raise self.error
        answer, self.answer = self.answer, b""
        return answer

    async def send(self, data: bytes) -> None:
        pass

    async def read(self, max_bytes: int = 4096, *, wait: float | None = None) -> bytes:
        return await self._answer()

    async def read_exactly(self, count: int, *, wait: float | None = None) -> bytes:
        return await self._answer()

    async def read_until(
        self, marker: bytes, max_bytes: int = 65536, *, wait: float | None = None
    ) -> bytes:
        return await self._answer()


class Net:
    """A connection opens; ``how`` it then stays without an answer."""

    def __init__(self, how: str, answer: bytes = b"") -> None:
        self.how = how
        self.answer = answer
        self.contacts = 0  # sessions, handshakes and scripts

    @asynccontextmanager
    async def tcp_session(self, *args: Any, **kwargs: Any) -> AsyncIterator[Session]:
        self.contacts += 1
        error = ConnectionResetError() if self.how == "resets" else None
        yield Session(error, timed_out=self.how == "silent", answer=self.answer)

    guard = make_guard(["10.20.0.0/24"])

    async def script_output(self, *args: Any) -> dict[str, str]:
        self.contacts += 1
        return {}

    async def tls_handshake(self, *args: Any, **kwargs: Any) -> Any:
        self.contacts += 1
        raise TimeoutError if self.how == "silent" else ConnectionResetError


class Http:
    """Answers every request with one status, or not at all (``None``)."""

    def __init__(self, status: int | None) -> None:
        self.status = status
        self.requests = 0

    async def request(self, method: str, url: str, **kwargs: Any) -> HttpResult:
        self.requests += 1
        if self.status is None:
            raise httpx.ReadTimeout("no answer")
        headers = (("content-type", "text/html"),)
        body = b"<html><title>Error</title></html>"
        return HttpResult(url, ADDRESS, self.status, headers, body, False)


def services(plugin: Plugin) -> Iterator[Service]:
    """Every name and port the check is made for, with and without TLS."""
    applies = plugin.meta.applies_to
    ports = applies.ports or (8000,)
    named = [(ports[0], name) for name in applies.services]
    for port, name in named + [(port, "unknown") for port in applies.ports]:
        for tls in (False, True):
            service = Service(port=port, proto="tcp", state="open", name=name, tls=tls)
            if plugin.applies(service):
                yield service


async def check(
    plugin: Plugin,
    service: Service,
    net: Net,
    http: Http,
    name: str | None = "ns1.example.test",
    exclude: tuple[str, ...] = (),
) -> HostResult:
    def context(host: Host, service: Service, plugin: Plugin) -> LiveProbeContext:
        return LiveProbeContext(
            net,  # type: ignore[arg-type]
            http,  # type: ignore[arg-type]
            host.address,
            service,
            plugin.meta.id,
            hostnames=() if name is None else (name,),
            nse=net.script_output,
            web_exclude=exclude,
        )

    engine = CheckEngine([plugin], context, nmap_available=True, clock=lambda: NOW)
    return await engine.check_host(Host(address=ADDRESS, services=(service,)))


def verdict(result: HostResult) -> tuple[str, int]:
    run: CheckRun = result.checks[-1]
    return run.status, len(result.findings)


def unanswered() -> Iterator[Any]:
    for plugin in ALONE.values():
        for how in ("silent", "closes", "resets"):
            if how == "silent" or plugin.meta.id not in A_CLOSE_IS_NO:
                yield pytest.param(plugin, how, id=f"{plugin.meta.id}-{how}")


@pytest.mark.parametrize(("plugin", "how"), list(unanswered()))
async def test_no_answer_is_never_nothing_found(plugin: Plugin, how: str) -> None:
    tried = list(services(plugin))
    assert tried, "no service to try the check on"
    for service in tried:
        result = await check(plugin, service, Net(how), Http(None))
        assert verdict(result) == ("no_result", 0), service
        assert result.checks[-1].detail


@pytest.mark.parametrize("plugin", ALONE.values(), ids=lambda p: p.meta.id)
async def test_an_answer_in_the_applications_place_is_never_nothing_found(plugin: Plugin) -> None:
    service = next(services(plugin))
    http = Http(404)
    found = await check(plugin, service, Net("closes"), http)
    if not http.requests:
        pytest.skip("asks nothing over HTTP")
    assert verdict(found)[0] == "ran"  # the control: "not here" is an answer
    for status in NOT_SERVED:
        result = await check(plugin, service, Net("closes"), Http(status))
        assert verdict(result) == ("no_result", 0), status
        assert result.checks[-1].detail == f"HTTP {status} to every request"


@pytest.mark.parametrize("name", [None, "dc1", "ns1.example.test"])
@pytest.mark.parametrize("plugin", ALONE.values(), ids=lambda p: p.meta.id)
async def test_a_check_that_asked_nothing_did_not_run(plugin: Plugin, name: str | None) -> None:
    for service in services(plugin):
        for detection in ("table", "probed"):
            seen = service.model_copy(update={"detection": detection})
            net, http = Net("closes"), Http(404)
            result = await check(plugin, seen, net, http, name)
            (run,) = result.checks
            asked = net.contacts + http.requests
            assert (run.status == "not_run") == (asked == 0), (seen, run)
            assert result.runs == (1 if asked else 0)
            assert asked or run.detail


async def test_what_a_check_found_stays_when_a_later_path_is_not_answered() -> None:
    class Breaks(Http):
        async def request(self, method: str, url: str, **kwargs: Any) -> HttpResult:
            self.requests += 1
            if self.requests == 1:
                return HttpResult(url, ADDRESS, 200, (), b"ref: refs/heads/main\n", False)
            if self.status is None:
                raise httpx.ReadTimeout("no answer")
            return HttpResult(url, ADDRESS, self.status, (), b"", False)

    service = Service(port=80, proto="tcp", state="open", name="http")
    git = PLUGINS["http-exposed-git"]
    silent = await check(git, service, Net("closes"), Breaks(None))
    assert verdict(silent) == ("no_result", 1)
    assert silent.checks[-1].detail == "no answer to GET /.git/config (ConnectionError)"
    limited = await check(git, service, Net("closes"), Breaks(429))
    assert verdict(limited) == ("no_result", 1)
    assert limited.checks[-1].detail == "HTTP 429 to 1 of 2 requests"


async def test_another_service_found_by_its_answer_is_no_gap() -> None:
    # Port 6379 is asked whatever Nmap calls it. Once Nmap has recognised another service
    # there, "nothing came back" says that it is not Redis; a name from the port table,
    # or none, says nothing.
    redis = PLUGINS["redis-no-auth"]
    # The exception: Nmap calls MongoDB "http" when it goes by its answer to a browser.
    service = Service(port=27017, name="http", detection="probed")
    result = await check(PLUGINS["mongodb-no-auth"], service, Net("silent"), Http(None))
    assert verdict(result) == ("no_result", 0)
    for name, detection, status in (
        ("ssh", "probed", "ran"),
        ("redis", "probed", "no_result"),
        ("tcpwrapped", "probed", "no_result"),
        ("unknown", "probed", "no_result"),
        ("ssh", "table", "no_result"),
    ):
        service = Service(port=6379, name=name, detection=detection)
        result = await check(redis, service, Net("silent"), Http(None))
        assert verdict(result) == (status, 0), (name, detection)


@pytest.mark.parametrize(
    ("answer", "refused"),
    [
        (b"-NOAUTH Authentication required.\r\n", True),
        # The default user needs no password; it just may not run INFO.
        (b"-NOPERM this user has no permissions to run the 'info' command\r\n", False),
        (b"-DENIED Redis is running in protected mode because ...\r\n", True),
        (b"-ERR operation not permitted\r\n", True),  # before Redis 2.6
        (b"-ERR max number of clients reached\r\n", False),
        (b"-ERR unknown command 'INFO'\r\n", False),  # renamed: the data may be open
        (b"-LOADING Redis is loading the dataset in memory\r\n", False),
        (bytes.fromhex("15030100020246"), False),
        (b"", False),
    ],
)
async def test_redis_refusals_and_gaps(answer: bytes, refused: bool) -> None:
    service = Service(port=6379, proto="tcp", state="open", name="redis")
    result = await check(PLUGINS["redis-no-auth"], service, Net("closes", answer), Http(None))
    assert verdict(result) == ("ran" if refused else "no_result", 0)


def test_the_diff_knows_every_check_that_uses_the_hosts_name() -> None:
    """A finding is closed by a run that asked about the same name (report/diff.py, rule 6).
    A finding of a program's check says at which names it is (rule P): the last test here."""
    folder = Path(plugins_builtin.__file__).parent
    asks, follows, every = set(), set(), set()
    for path in folder.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        named = re.search(r'\bid="([a-z0-9-]+)"', text)
        if named is None:
            continue
        # ``ctx.tls()`` and Nmap's TLS scripts put the name in the handshake.
        if re.search(r"ctx\.(tls\(|hostname\b)", text) or named[1].startswith("tls-"):
            asks.add(named[1])
        if "ctx.hostnames" in text:
            every.add(named[1])
        if re.search(r"\b(own_path|landing)\(", text):
            follows.add(named[1])
    for path in folder.glob("*.yaml"):
        text = path.read_text(encoding="utf-8")
        if "follow_same_origin: true" in text:
            follows |= set(re.findall(r"^\s*id: ([a-z0-9-]+)", text, re.MULTILINE))
    assert {p.meta.id for p in PLUGINS.values() if p.meta.per_host} == diff._PER_HOST
    assert asks == diff._ABOUT_A_NAME
    assert follows == diff._FOLLOWS_A_NAME
    assert every == diff._BY_EVERY_NAME == {PRODUCT_CHECK}


class Recorded(Http):
    """A recorded program. What it is asked for at ``broken`` paths gets no answer (``None``),
    or ``status``: with the recorded page, or with the page of a proxy (``error``)."""

    def __init__(
        self,
        data: dict[str, Any],
        broken: Collection[str] = (),
        status: int | None = None,
        error: bool = False,
    ) -> None:
        super().__init__(status)
        self.broken, self.error = broken, error
        self.names = set(data["hostnames"])
        self.events = {(e["method"], e.get("hostname"), e["path"]): e for e in data["events"]}
        self.asked: set[str] = set()  # by the check of the program itself

    async def request(self, method: str, url: str, **kwargs: Any) -> HttpResult:
        name, path = httpx.URL(url).host, "/" + url.split("/", 3)[3]
        place = path if method == "GET" else f"{method} {path}"
        if kwargs["check"] != PRODUCT_CHECK:
            self.asked.add(place)
        event = self.events.get((method, name if name in self.names else None, path))
        if place in self.broken and (self.error or self.status is None):
            return await super().request(method, url)
        if event is None or "error" in event:
            raise httpx.ReadTimeout("no answer")
        said = event["response"]
        status = self.status if self.status and place in self.broken else said["status"]
        headers = tuple((name, value) for name, value in said["headers"])
        body = base64.b64decode(said["body"])
        return HttpResult(said["url"], ADDRESS, status, headers, body, said["truncated"])


async def on_a_program(plugin: ProgramCheck, data: dict[str, Any], http: Recorded) -> list[str]:
    """What the engine records of ``web-product`` and then of ``plugin``: the status, or
    "found". The check is not there when no program was recognised for it to look at."""

    def context(host: Host, service: Service, plugin: Plugin) -> LiveProbeContext:
        names = tuple(data["hostnames"])
        net, web = Net("silent"), http
        return LiveProbeContext(
            net,  # type: ignore[arg-type]
            web,  # type: ignore[arg-type]
            host.address,
            service,
            plugin.meta.id,
            hostnames=names,
        )

    checks = [plugin, PLUGINS[PRODUCT_CHECK]]  # the engine turns them round
    engine = CheckEngine(checks, context, nmap_available=False, clock=lambda: NOW)
    service = Service.model_validate(data["service"])
    result = await engine.check_host(Host(address=ADDRESS, services=(service,)))
    assert [r.plugin_id for r in result.checks] in (
        [PRODUCT_CHECK, plugin.meta.id],
        [PRODUCT_CHECK],
    )
    assert all(run.detail for run in result.checks if run.status != "ran")
    found = [f for f in result.findings if f.plugin_id == plugin.meta.id]
    assert all(f.sites and f.via == PRODUCT_CHECK for f in found)  # what rule P goes by
    return [
        "found" if found and run.plugin_id == plugin.meta.id else run.status
        for run in result.checks
    ]


def recording(plugin: ProgramCheck) -> tuple[str, dict[str, Any]]:
    """A state that the check called safe, or one it found weak where it never says safe;
    one for which it had to ask, if there is one."""
    key = plugin.meta.id
    wanted = plugin.spec.access if plugin.spec.safe is None else "safe"
    states = {
        path.stem: data
        for path, data in DATA.items()
        if {one.get(key) for one in data["expect"]["checks"].values()} == {wanted}
    }
    asked = (n for n, data in states.items() if key in {e.get("check") for e in data["events"]})
    name = next(asked, "") or next(iter(states))
    return name, states[name]


@pytest.mark.parametrize("plugin", PROGRAM_CHECKS.values(), ids=lambda p: p.meta.id)
async def test_the_check_of_a_program_is_never_clean_without_an_answer(
    plugin: ProgramCheck,
) -> None:
    """Without any answer, and without one from the pages the check asks for, where what it
    says rests on them. A page with every sign of a closed program is no answer either when it
    comes with a 503, unless the row says that the program itself answers so."""
    name, data = recording(plugin)
    answers = Recorded(data)
    clean = "ran" if plugin.spec.safe is not None else "found"
    assert (await on_a_program(plugin, data, answers))[1:] == [clean], name  # the control
    everything = {"/", *plugin.spec.ask}
    for broken in (everything, answers.asked) if answers.asked else (everything,):
        for status, error in ((None, True), (503, True), *((s, False) for s in NOT_SERVED)):
            first, *rest = await on_a_program(plugin, data, Recorded(data, broken, status, error))
            where = (name, broken, status, error)
            if "/" in broken:
                assert first == "no_result", where
            if status is None or error:
                assert rest in ([], ["no_result"]), where
            elif status not in plugin.spec.own_statuses:
                assert rest in ([], ["no_result"], ["found"]), where


@pytest.mark.parametrize(
    ("check", "key"),
    [
        ("influxdb-2-setup-open", "influxdb-2-set-up-2.0"),  # its version has a path of its own
        ("openbao-dev-mode", "openbao-dev"),  # the page it redirects to tells it from Vault
        ("grafana-anonymous-read", "grafana-single-sign-on"),
    ],
)
async def test_a_program_is_named_and_what_got_no_answer_is_a_gap(check: str, key: str) -> None:
    """Every request of ``web-product`` counts, and silence as much as a proxy's error page."""
    data = next(data for path, data in DATA.items() if path.stem == key)
    assert (await on_a_program(PROGRAM_CHECKS[check], data, Recorded(data)))[0] == "ran"
    events = [e for e in data["events"] if e.get("check", PRODUCT_CHECK) == PRODUCT_CHECK]
    paths = {e["path"] for e in events}
    assert {"/"} < paths
    for path in paths:
        for status in (None, *NOT_SERVED):
            broken = Recorded(data, {path}, status, error=True)
            first, *_ = await on_a_program(PROGRAM_CHECKS[check], data, broken)
            assert first == "no_result", (path, status)


async def test_only_a_vault_answers_for_itself_with_a_proxys_status() -> None:
    own = {key: p for key, p in PROGRAM_CHECKS.items() if p.spec.own_statuses}
    assert set(own) == {"openbao-not-initialised", "vault-not-initialised"}
    # Sealed, it tells its version with a 503: that request is no gap. Any other one is.
    sealed = next(data for path, data in DATA.items() if path.stem == "vault-sealed-1.13")
    check = own["vault-not-initialised"]
    assert await on_a_program(check, sealed, Recorded(sealed)) == ["ran", "ran"]
    limited = Recorded(sealed, {"/ui/"}, 429)
    assert await on_a_program(check, sealed, limited) == ["no_result", "ran"]


@pytest.mark.parametrize(
    "key", ["heimdall-open-three-names", "vault-sealed-1.13", "joomla-offline"]
)
async def test_a_program_recorded_live_replays_to_the_same_verdict(key: str) -> None:
    """Names, excluded paths, half answers and a program's own 503 go through a transcript.
    The context of a program's check has what that of ``web-product`` has."""
    data = next(data for path, data in DATA.items() if path.stem == key)
    names, exclude = tuple(data["hostnames"]), ("/nothing/",)
    service = Service.model_validate(data["service"])

    async def judge(ctx: ProbeContext) -> tuple[list[Observation], str, list[tuple[Any, ...]]]:
        seen, judged = await PLUGINS[PRODUCT_CHECK].run(ctx), list[Judged]()
        gap = getattr(ctx, "http_gap", "")  # as the engine reads it: before the other checks
        await run_checks([*PROGRAM_CHECKS.values()], ctx.visit, ctx.for_check, judged)
        one = ctx.for_check("other")
        assert one.visit is ctx.visit and one.hostnames == names
        assert getattr(one, "web_exclude", ()) == exclude
        return seen, gap, [(j.check.meta.id, j.site.name, j.outcome) for j in judged]

    http = Recorded(data)
    inner = LiveProbeContext(
        Net("silent"),  # type: ignore[arg-type]
        http,  # type: ignore[arg-type]
        ADDRESS,
        service,
        PRODUCT_CHECK,
        hostnames=names,
        web_exclude=exclude,
    )
    live = RecordingContext(inner)
    said = await judge(live)
    kept = transcript(PRODUCT_CHECK, ADDRESS, names, service, live.events, exclude)
    again = ReplayContext(json.loads(json.dumps(kept)))
    assert await judge(again) == said and said[0] and said[2]
    again.finish()
    assert (said[1] != "") == (key == "joomla-offline")
