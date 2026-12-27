"""Every built-in check against a service that gives no usable answer.

"The check ran and found nothing" is a claim about the host: ``sussus diff`` closes a
finding on it, and the assessment may call the host "most likely not vulnerable". So a
check that got no answer must say ``no_result``, and one that asked nothing ``not_run``.
This holds for every check, the ones added later included: a new check that fails here must
tell silence apart from "no" (``Plugin.no_answer``, ``NoResult``), or say what it lacked
(``NotRun``).
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest

from sussus import plugins_builtin
from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun
from sussus.net.http import HttpResult
from sussus.plugins.api import NOT_SERVED, Plugin
from sussus.plugins.context import LiveProbeContext
from sussus.plugins.engine import CheckEngine, HostResult
from sussus.plugins.loader import load_plugins
from sussus.report import diff
from tests.helpers import NOW, make_guard

ADDRESS = "192.0.2.10"
PLUGINS = {plugin.meta.id: plugin for plugin in load_plugins()}
# A server without SMBv1 closes the connection when it is offered nothing else, so for
# these two a close is the answer "no". Silence is not.
A_CLOSE_IS_NO = {"smb-ms17-010", "smbv1-enabled"}
# Fixed in a pull request of its own (#47). Take it out once that is merged.
PENDING = {"rdp-no-nla"}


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
            hostname=name,
            nse=net.script_output,
            web_exclude=exclude,
        )

    engine = CheckEngine([plugin], context, nmap_available=True, clock=lambda: NOW)
    return await engine.check_host(Host(address=ADDRESS, services=(service,)))


def verdict(result: HostResult) -> tuple[str, int]:
    run: CheckRun = result.checks[-1]
    return run.status, len(result.findings)


def unanswered() -> Iterator[Any]:
    for plugin in PLUGINS.values():
        for how in ("silent", "closes", "resets"):
            if how != "silent" and plugin.meta.id in A_CLOSE_IS_NO:
                continue
            pending = pytest.mark.xfail(reason="pull request #47")
            marks = [pending] if plugin.meta.id in PENDING else []
            yield pytest.param(plugin, how, id=f"{plugin.meta.id}-{how}", marks=marks)


@pytest.mark.parametrize(("plugin", "how"), list(unanswered()))
async def test_no_answer_is_never_nothing_found(plugin: Plugin, how: str) -> None:
    tried = list(services(plugin))
    assert tried, "no service to try the check on"
    for service in tried:
        result = await check(plugin, service, Net(how), Http(None))
        assert verdict(result) == ("no_result", 0), service
        assert result.checks[-1].detail


@pytest.mark.parametrize("plugin", PLUGINS.values(), ids=lambda p: p.meta.id)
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
@pytest.mark.parametrize("plugin", PLUGINS.values(), ids=lambda p: p.meta.id)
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
    """A finding is closed by a run that asked about the same name (report/diff.py, rule 6)."""
    folder = Path(plugins_builtin.__file__).parent
    asks, follows = set(), set()
    for path in folder.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        named = re.search(r'\bid="([a-z0-9-]+)"', text)
        if named is None:
            continue
        # ``ctx.tls()`` and Nmap's TLS scripts put the name in the handshake.
        if re.search(r"ctx\.(tls\(|hostname)", text) or named[1].startswith("tls-"):
            asks.add(named[1])
        if re.search(r"\b(own_path|landing)\(", text):
            follows.add(named[1])
    for path in folder.glob("*.yaml"):
        text = path.read_text(encoding="utf-8")
        if "follow_same_origin: true" in text:
            follows |= set(re.findall(r"^\s*id: ([a-z0-9-]+)", text, re.MULTILINE))
    assert {p.meta.id for p in PLUGINS.values() if p.meta.per_host} == diff._PER_HOST
    assert asks == diff._ABOUT_A_NAME
    assert follows == diff._FOLLOWS_A_NAME
