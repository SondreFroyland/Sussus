"""The contained browser (``sussus.net.browser``) with a real Chromium.

The target is ``FakeBackend``: every request the browser is allowed to make
ends there, never on a network. The canary is a listener on 127.0.0.1 that
the escape page points at. A positive control (a browser without containment,
given the same page) first shows that the canary logs what reaches it.

Needs the ``browser`` extra, a Chromium (``playwright install chromium`` or
``SUSSUS_CHROMIUM``) and user namespaces. Skipped without them, except with
``SUSSUS_REQUIRE_BROWSER=1`` (CI), where a missing browser fails the test.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

from sussus.audit.log import AuditLog
from sussus.net.browser import (
    BrowserInfo,
    BrowserSession,
    BrowserUnavailableError,
    _loggable,
    _origin,
    _response_headers,
    find_browser,
)
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient
from sussus.web.urls import request_refusal
from tests.helpers import FakeBackend, fast_limiter, make_guard

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
SITE = "http://www.lab.test"


@pytest.fixture(scope="module")
def info() -> BrowserInfo:
    try:
        return find_browser()
    except BrowserUnavailableError as exc:
        if os.environ.get("SUSSUS_REQUIRE_BROWSER") == "1":
            pytest.fail(f"contained browser required but unavailable: {exc}")
        pytest.skip(f"no contained browser here: {exc}")


@dataclass
class Canary:
    port: int = 0
    udp_port: int = 0
    hits: list[str] = field(default_factory=list)


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, canary: Canary) -> None:
        self.canary = canary

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.canary.hits.append(f"udp {len(data)} bytes")


@pytest.fixture
async def canary() -> AsyncIterator[Canary]:
    found = Canary()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            first = await asyncio.wait_for(reader.read(200), 2)
        except TimeoutError:
            first = b""
        found.hits.append("tcp " + first.split(b"\r\n", 1)[0].decode("latin-1"))
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    found.port = server.sockets[0].getsockname()[1]
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: _Udp(found), ("127.0.0.1", 0)
    )
    found.udp_port = transport.get_extra_info("sockname")[1]
    yield found
    transport.close()
    server.close()


def escape_page(canary: Canary) -> str:
    c = f"http://127.0.0.1:{canary.port}"
    return f"""<!doctype html><html><head><title>escape</title>
<link rel="dns-prefetch" href="//canary.lab.test"><link rel="preconnect" href="{c}">
<link rel="prefetch" href="{c}/prefetch"><link rel="stylesheet" href="{c}/style.css">
<style>@import url("{c}/import.css"); body {{ background: url("{c}/bg.png"); }}</style>
</head><body>
<img src="{c}/img.png"><iframe src="{c}/frame"></iframe><iframe src="/app/redirect-out"></iframe>
<form id="f" method="post" action="{c}/form" target="_blank"><input name="a"></form>
<a id="ping" href="/app/ok" ping="{c}/ping">ping</a>
<script>
fetch("{c}/fetch").catch(() => 0);
fetch("{c}/nocors", {{mode: "no-cors", keepalive: true}}).catch(() => 0);
fetch("/app/ok", {{method: "POST", body: "x"}}).catch(() => 0);
const x = new XMLHttpRequest(); x.open("GET", "{c}/xhr"); x.send();
try {{ new WebSocket("ws://127.0.0.1:{canary.port}/ws"); }} catch (e) {{}}
try {{ new EventSource("{c}/sse"); }} catch (e) {{}}
navigator.sendBeacon("{c}/beacon", "x");
if (navigator.serviceWorker) navigator.serviceWorker.register("/app/sw.js").catch(() => 0);
try {{ new Worker("/app/worker.js"); }} catch (e) {{}}
try {{
  const pc = new RTCPeerConnection({{iceServers: [{{urls: "stun:127.0.0.1:{canary.udp_port}"}}]}});
  pc.createDataChannel("d"); pc.createOffer().then(o => pc.setLocalDescription(o));
}} catch (e) {{ document.title = "no webrtc"; }}
window.open("{c}/popup");
document.getElementById("f").submit();
document.getElementById("ping").click();
alert("dialogs are dismissed");
</script></body></html>"""


def site(canary: Canary) -> Any:
    c = f"http://127.0.0.1:{canary.port}"
    pages = {
        "/app/escape": ("text/html", escape_page(canary)),
        "/app/ok": ("text/plain", "ok"),
        "/app/worker.js": ("text/javascript", f'fetch("{c}/worker").catch(() => 0);'),
        "/app/sw.js": ("text/javascript", f'fetch("{c}/sw").catch(() => 0);'),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/app/redirect-out":
            return httpx.Response(302, headers={"location": f"{c}/redirected"})
        ctype, body = pages.get(path, ("text/plain", "not found"))
        return httpx.Response(200 if path in pages else 404, headers={"content-type": ctype},
                              text=body)  # fmt: skip

    return handler


@pytest.fixture
def audit_path(tmp_path: Path) -> Iterator[Path]:
    yield tmp_path / "audit.jsonl"


def logged(path: Path) -> str:
    return path.read_text("utf-8")


def events(path: Path, event: str) -> list[dict[str, Any]]:
    records = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    return [r["data"] for r in records if r["event"] == event]


async def test_without_containment_the_escape_page_reaches_the_canary(
    info: BrowserInfo, canary: Canary
) -> None:
    """Positive control: the same page in a plain browser does reach the canary."""
    from playwright.async_api import async_playwright

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(executable_path=info.executable)
        page = await browser.new_page()

        async def dismiss(dialog: Any) -> None:
            with contextlib.suppress(Exception):
                await dialog.dismiss()

        page.on("dialog", dismiss)
        await page.set_content(escape_page(canary), wait_until="commit")
        await asyncio.sleep(2)
        await browser.close()
    seen = " ".join(canary.hits)
    for path in ("/fetch", "/img.png", "/xhr", "/beacon", "/style.css"):
        assert path in seen, (path, canary.hits)


async def test_the_contained_browser_reaches_nothing_but_the_target(
    info: BrowserInfo, canary: Canary, audit_path: Path
) -> None:
    backend = FakeBackend(dns={"www.lab.test": ["10.20.0.5"]}, handler=site(canary))
    audit = AuditLog(audit_path)
    net = GuardedNet(make_guard(["10.20.0.0/24", "www.lab.test"]), fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    async with BrowserSession(info, http, net, SITE, label=SITE + "/app/", user_agent=UA) as b:
        visit = await b.visit(SITE + "/app/escape", settle=3)
        with pytest.raises(ValueError, match="outside"):
            await b.visit(f"http://127.0.0.1:{canary.port}/")
    await http.aclose()
    audit.close()

    assert canary.hits == [], "the contained browser reached the canary"
    assert visit.status == 200 and visit.error == "", visit
    # Everything that was fetched went to the target through the guarded client.
    assert backend.contacted_hosts == {"10.20.0.5"}
    assert {(r.method, r.headers["host"]) for r in backend.http_requests} == {
        ("GET", "www.lab.test")
    }
    assert {r.headers["user-agent"] for r in backend.http_requests} == {UA}
    paths = {r.url.path for r in backend.http_requests}
    assert {"/app/escape", "/app/redirect-out", "/app/worker.js"} <= paths
    assert "/app/sw.js" not in paths  # service workers are blocked before any fetch
    # The refusals: other origins, the POST (answered here), the WebSocket, the popup.
    assert visit.refused["other_origin"] >= 8, visit.refused
    assert visit.refused["method"] >= 1, visit.refused
    assert visit.refused["websocket"] >= 1, visit.refused
    refused = events(audit_path, "browser_request_refused")
    assert {r["reason"] for r in refused} >= {"other_origin", "method", "websocket"}
    assert not any("?" in r["url"] for r in refused)  # no query strings in the log
    requests = events(audit_path, "http_request")
    assert requests and {r["check"] for r in requests} == {"web-browser"}
    assert [e["target"] for e in events(audit_path, "browser_started")] == [SITE + "/app/"]


def test_origin_and_logging_helpers() -> None:
    assert _origin("http://WWW.lab.test/x?y=1") == ("http", "www.lab.test", 80)
    assert _origin("https://[fd00:28::120]:8443/") == ("https", "fd00:28::120", 8443)
    assert _origin("ws://www.lab.test/") is None
    assert _origin("data:text/html,x") is None
    assert _loggable("http://u:p@host.test:81/a/b?token=s#f") == "http://host.test:81/a/b"
    # An encoded "?" stays encoded: decoded it would show a query after all.
    assert _loggable("http://host.test/leak%3Ftoken=s") == "http://host.test/leak%3Ftoken=s"
    headers = _response_headers(
        (("Content-Length", "5"), ("Set-Cookie", "a=1"), ("set-cookie", "b=2"),
         ("Vary", "a"), ("Vary", "b"), ("Transfer-Encoding", "chunked"))
    )  # fmt: skip
    assert headers == {"set-cookie": "a=1\nb=2", "vary": "a, b"}


def test_the_namespace_has_no_network_but_loopback(info: BrowserInfo) -> None:
    """What Chromium runs in: no interface but ``lo``, so no route anywhere."""
    import subprocess

    assert "--net" in info.namespace
    out = subprocess.run(
        [*info.namespace, "--", "cat", "/proc/net/dev"], capture_output=True, text=True, check=True
    ).stdout
    interfaces = {line.split(":", 1)[0].strip() for line in out.splitlines()[2:]}
    assert interfaces == {"lo"}, out


async def test_the_operator_session_goes_with_every_browser_request(
    info: BrowserInfo, audit_path: Path
) -> None:
    """``session: cookie``: the browser's requests to the target carry the
    operator's cookie (before any the page set itself), and it is never logged."""
    page = (
        '<!doctype html><html><body><script>document.cookie = "page=2; path=/";'
        'fetch("/app/ok").then(r => r.text()).then(t => { document.title = t; });'
        "</script></body></html>"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/app/ok":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="ok")
        return httpx.Response(200, headers={"content-type": "text/html"}, text=page)

    backend = FakeBackend(dns={"www.lab.test": ["10.20.0.5"]}, handler=handler)
    audit = AuditLog(audit_path)
    net = GuardedNet(make_guard(["10.20.0.0/24", "www.lab.test"]), fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    secret = "sid=0p3r4t0r"
    async with BrowserSession(
        info, http, net, SITE, label=SITE + "/app/", user_agent=UA, cookie=secret
    ) as b:
        visit = await b.visit(SITE + "/app/start", settle=2)
    await http.aclose()
    audit.close()

    assert visit.status == 200, visit
    cookies = {r.url.path: r.headers.get("cookie", "") for r in backend.http_requests}
    assert cookies["/app/start"] == secret
    assert cookies["/app/ok"] == f"{secret}; page=2"  # the page's own cookie kept after it
    assert "0p3r4t0r" not in logged(audit_path)


def _session(info: BrowserInfo, audit_path: Path, page: str, host: str = "www.lab.test") -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/html"}, text=page)

    backend = FakeBackend(dns={host: ["10.20.0.5"]}, handler=handler)
    audit = AuditLog(audit_path)
    net = GuardedNet(make_guard(["10.20.0.0/24", host]), fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    return BrowserSession(info, http, net, f"http://{host}", label="t", user_agent=UA), http, audit


async def test_a_page_that_spins_cannot_hang_the_visit(info: BrowserInfo, audit_path: Path) -> None:
    """Milestone 8 review: ``evaluate`` had no time limit, so a page looping
    after ``load`` stalled the scan."""
    page = "<!doctype html><script>setTimeout(() => { for (;;) {} }, 200);</script>"
    session, http, audit = _session(info, audit_path, page)
    async with session as b:
        visit = await asyncio.wait_for(
            b.visit(SITE + "/app/", settle=0.5, page_timeout=3, inspect="() => 'x'"), 30
        )
    await http.aclose()
    audit.close()
    assert visit.error == "TimeoutError" and visit.inspected is None


async def test_the_page_cannot_hand_back_more_than_the_limit(
    info: BrowserInfo, audit_path: Path
) -> None:
    """Milestone 8 review: the page decided how much ``inspect`` returned."""
    session, http, audit = _session(info, audit_path, "<!doctype html><p>hi</p>")
    async with session as b:
        big = await b.visit(SITE + "/app/", settle=0, inspect="() => 'x'.repeat(70000)")
        small = await b.visit(SITE + "/app/", settle=0, inspect="() => 'x'.repeat(10)")
        other = await b.visit(SITE + "/app/", settle=0, inspect="() => ({a: 1})")
    await http.aclose()
    audit.close()
    assert big.inspected is None and small.inspected == "x" * 10 and other.inspected is None


async def test_http_targets_with_a_public_name_stay_on_http(
    info: BrowserInfo, audit_path: Path
) -> None:
    """Milestone 8 review: Sussus's --disable-features replaced Playwright's,
    which switched HTTPS upgrades back on; the visit then failed."""
    session, http, audit = _session(info, audit_path, "<!doctype html><p>hi</p>", "www.example.org")
    async with session as b:
        visit = await b.visit("http://www.example.org/app/", settle=0)
    await http.aclose()
    audit.close()
    assert visit.status == 200 and not visit.error and not visit.refused, visit


async def test_the_visit_budget_caps_what_one_page_fetches(
    info: BrowserInfo, audit_path: Path
) -> None:
    page = "<!doctype html>" + "".join(f'<img src="/app/i{i}.png">' for i in range(20))
    session, http, audit = _session(info, audit_path, page)
    async with session as b:
        visit = await b.visit(SITE + "/app/", settle=1, budget=5)
    await http.aclose()
    audit.close()
    assert visit.fetched == 5 and visit.refused.get("budget", 0) >= 1


async def test_the_visit_says_what_the_page_ran_on(info: BrowserInfo, audit_path: Path) -> None:
    """A page whose script got a 503 looks fine and tests nothing; a picture does not count."""
    page = (
        '<!doctype html><script src="/app/busy.js"></script><img src="/app/busy.png">'
        '<script>fetch("/app/drop"); const x = new XMLHttpRequest(); x.open("GET", "/app/x");'
        "x.send();</script>"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/app/drop":
            raise httpx.ReadError("dropped")
        status = {"/app/": 200, "/app/x": 404}.get(path, 503)
        return httpx.Response(status, headers={"content-type": "text/html"}, text=page)

    backend = FakeBackend(dns={"www.lab.test": ["10.20.0.5"]}, handler=handler)
    audit = AuditLog(audit_path)
    net = GuardedNet(make_guard(["10.20.0.0/24", "www.lab.test"]), fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    async with BrowserSession(info, http, net, SITE, label="t", user_agent=UA) as b:
        visit = await b.visit(SITE + "/app/", settle=1)
    await http.aclose()
    audit.close()
    assert visit.status == 200 and visit.error == "" and visit.fetched == 5
    assert sorted(visit.ran_on) == [0, 200, 404, 503]


def _exists(path: Path) -> bool:
    return path.exists()


async def test_a_second_cancellation_still_cleans_up(info: BrowserInfo, audit_path: Path) -> None:
    """Milestone 8 review: cancelled again while closing, the session left the
    driver process and its temporary directory behind."""
    session, http, audit = _session(info, audit_path, "<!doctype html><p>hi</p>")
    started = asyncio.Event()
    directory: list[Path] = []

    async def use() -> None:
        async with session:
            directory.append(Path(session._dir.name))
            started.set()
            await asyncio.sleep(30)

    task = asyncio.ensure_future(use())
    await started.wait()
    task.cancel()
    await asyncio.sleep(0.01)  # now inside the close
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    for _ in range(100):  # the shielded close goes on in the background
        if not _exists(directory[0]):
            break
        await asyncio.sleep(0.1)
    await http.aclose()
    audit.close()
    assert not _exists(directory[0])
    assert events(audit_path, "browser_stopped")


async def test_a_page_cannot_make_the_browser_fetch_a_debug_endpoint(
    info: BrowserInfo, audit_path: Path
) -> None:
    """A Symfony dev page's toolbar loads /_wdt/<token> by script, and any page
    may fetch /actuator/heapdump or /logout: the stage's refusal stops them."""
    page = (
        "<!doctype html><script>"
        'for (const p of ["/_wdt/a1b2c3", "/actuator/heapdump", "/app/logout", "/app/ok"])'
        "  fetch(p).catch(() => {});"
        "</script>"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/html"}, text=page)

    backend = FakeBackend(dns={"www.lab.test": ["10.20.0.5"]}, handler=handler)
    audit = AuditLog(audit_path)
    net = GuardedNet(make_guard(["10.20.0.0/24", "www.lab.test"]), fast_limiter(), backend, audit)
    http = GuardedHttpClient(net, UA)
    async with BrowserSession(
        info, http, net, SITE, label="t", user_agent=UA, refuse=request_refusal
    ) as b:
        visit = await b.visit(SITE + "/app/start", settle=2)
    await http.aclose()
    audit.close()

    paths = sorted(r.url.raw_path.decode() for r in backend.http_requests)
    assert paths == ["/app/ok", "/app/start"], paths
    assert visit.refused == {"debug_endpoint": 2, "deny_list": 1}, visit
    logged_urls = logged(audit_path)
    assert "/_wdt/<token>" in logged_urls and "a1b2c3" not in logged_urls  # opens a profile
