"""Headless Chromium for the web stage, contained (docs/web-app-testing.md 5.10).

The browser renders pages of the target and runs their scripts; nothing it
does may reach the network on its own. Containment, outermost first:

1. **No network at all.** Chromium runs in an empty network namespace
   (``unshare --net``, in a user namespace when we are not root). Playwright
   drives it over a pipe, so it needs no network to be controlled. Where no
   such namespace can be made, the browser is not started
   (``BrowserUnavailableError``): there is no weaker fallback.
2. **Every request is ours to make.** A context-wide route handler sees each
   request of every page, frame, popup and dedicated worker (not those of a
   SharedWorker, milestone 8 review). Same origin and GET/HEAD:
   fetched through ``GuardedHttpClient`` (scope, DNS rules, rate limits,
   User-Agent, audit) without following redirects, and handed back with
   ``route.fulfill``. Another origin: aborted. Another method: answered 405
   here, never sent. Each refusal is audited.
3. **No side channels.** Service workers are blocked (their requests would
   bypass routing), WebSockets of pages and frames are closed (one opened in a
   worker is not seen), the WebRTC API is removed by an init script,
   downloads are off and dialogs are dismissed. What layer 2 and 3 miss is
   stopped by layers 1 and 4: the review's canary saw nothing from either.
4. **Flags as a last layer.** A dead proxy, every host name mapped to
   NOTFOUND, no QUIC, no background or component networking.
5. **Bounded.** Every step of a visit has a time limit, and what the page
   hands back (``inspect``) is at most 64 KiB; closing survives a second
   cancellation.

The containment spike (2026-12-03, ARCHITECTURE.md decision log) showed layers
2-4 stop every request of the escape page except WebRTC's UDP, which left
despite ``--force-webrtc-ip-handling-policy``; layer 1 stops that too.

Only this module starts Chromium. ``find_browser`` starts processes (the
namespace probe), so like ``find_nmap`` it is for the composition root.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import shlex
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, Any, Self

import httpx

from sussus.net.guarded import GuardedNet, UnresolvableHostError
from sussus.net.http import TRANSPORT_ERRORS, GuardedHttpClient
from sussus.scope.guard import OutOfScopeError
from sussus.web.urls import mask_profile_tokens

if TYPE_CHECKING:
    from playwright.async_api import Browser, BrowserContext, Page, Playwright, Route

ENV_EXECUTABLE = "SUSSUS_CHROMIUM"
PAGE_REQUEST_BUDGET = 100
MAX_BODY = 1024 * 1024
MAX_INSPECTED = 64 * 1024  # characters of an inspect result (a JSON string)
CHECK = "web-browser"

# Chromium obeys only the last --disable-features switch, and ours comes after
# Playwright's own: so ours repeats Playwright's list (chromiumSwitches.ts,
# Playwright 1.65.3), or Chromium would turn those features back on, among
# them HTTPS upgrades that make every http:// visit to a public name fail
# (milestone 8 review). tests/unit/test_browser_flags.py compares it with the
# installed Playwright.
PLAYWRIGHT_DISABLED_FEATURES = (
    "AvoidUnnecessaryBeforeUnloadCheckSync",
    "DestroyProfileOnBrowserClose",
    "HttpsUpgrades",
    "HttpsFirstBalancedModeAutoEnable",
    "LensOverlay",
    "MediaRouter",
    "PaintHolding",
    "ThirdPartyStoragePartitioning",
    "AvoidCorsURLLoaderRestartOnRedirect",
    "TcpPortRandomizationWin",
    "OptimizationHints",
    "NetworkTimeServiceQuerying",
    "AimEnabled",
    "PreconnectToSearch",
    "msForceBrowserSignIn",
    "msEdgeUpdateLaunchServicesPreferredVersion",
    "CDPScreenshotNewSurface",
    "SkipListAccountsWithoutGaiaCookies",
)
OWN_DISABLED_FEATURES = ("DnsOverHttps", "NetworkPrediction", "Prerender2", "SpeculationRules")

FLAGS = (
    # Defence in depth only: the namespace has no network to reach anyway.
    "--proxy-server=http://127.0.0.1:9",
    "--proxy-bypass-list=<-loopback>",
    "--host-resolver-rules=MAP * ~NOTFOUND",
    "--disable-quic",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-domain-reliability",
    "--disable-sync",
    "--no-pings",
    "--dns-prefetch-disable",
    "--disable-features=" + ",".join((*PLAYWRIGHT_DISABLED_FEATURES, *OWN_DISABLED_FEATURES)),
)

# Runs before any script of every frame.
NO_WEBRTC = """(() => {
  for (const name of ["RTCPeerConnection", "webkitRTCPeerConnection", "RTCDataChannel",
                      "RTCSessionDescription", "RTCIceCandidate", "RTCRtpSender",
                      "RTCRtpReceiver", "RTCRtpTransceiver"]) {
    try { delete globalThis[name]; } catch (e) {}
  }
})();"""

# Request headers of the browser that are passed on (all are CALLER_HEADERS).
FORWARDED = frozenset({"accept", "accept-language", "cookie"})
# Response headers that would be wrong once the body has been read whole.
NOT_RETURNED = frozenset({"content-length", "transfer-encoding", "connection", "keep-alive"})


# Playwright's resource types that decide what a page's script does; images do not.
RUNS_THE_PAGE = frozenset({"document", "script", "xhr", "fetch"})


class BrowserUnavailableError(RuntimeError):
    """No contained browser can be started here; the reason says why."""


@dataclass(frozen=True, slots=True)
class BrowserInfo:
    executable: str
    namespace: tuple[str, ...]  # the unshare command that runs Chromium without network


@dataclass(slots=True)
class BrowserVisit:
    url: str
    status: int | None = None
    final_url: str = ""
    fetched: int = 0
    refused: dict[str, int] = field(default_factory=dict)  # reason -> count
    # The status of each document, script and request made by a script; 0: no answer. With one
    # of them missing the page did not run as it does for a visitor.
    ran_on: list[int] = field(default_factory=list)
    error: str = ""
    inspected: Any = None  # what ``visit(inspect=...)`` returned from the page
    budget: int = PAGE_REQUEST_BUDGET  # requests this visit may fetch


def _namespace_command() -> tuple[str, ...]:
    """An ``unshare`` prefix that works here, or raise. Starts short probe processes."""
    unshare = shutil.which("unshare")
    if unshare is None:
        raise BrowserUnavailableError("'unshare' (util-linux) is not installed")
    candidates: list[tuple[str, ...]] = [(unshare, "--net", "--map-root-user")]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        candidates.append((unshare, "--net"))
    said = ""
    for prefix in candidates:
        probe = subprocess.run(  # noqa: S603 - fixed arguments, no shell
            [*prefix, "--", "true"],
            capture_output=True,
            timeout=10,
            check=False,
        )
        if probe.returncode == 0:
            return prefix
        said = said or probe.stderr.decode("utf-8", "replace").strip()[:200]
    raise BrowserUnavailableError(
        "no empty network namespace can be made for the browser (user namespaces are "
        "disabled, or blocked by seccomp or AppArmor; on Ubuntu 24.04 and later see "
        f"kernel.apparmor_restrict_unprivileged_userns): {said or 'unshare failed'}"
    )


def find_browser() -> BrowserInfo:
    """The contained browser to use, or ``BrowserUnavailableError`` with the reason."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise BrowserUnavailableError(
            "the 'browser' extra is not installed (pip install 'sussus[browser]')"
        ) from None

    def bundled() -> str:
        with sync_playwright() as pw:
            return pw.chromium.executable_path

    executable = os.environ.get(ENV_EXECUTABLE, "")
    if not executable:
        try:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                executable = bundled()
            else:  # Playwright's sync API refuses to run inside an event loop
                with ThreadPoolExecutor(max_workers=1) as pool:
                    executable = pool.submit(bundled).result()
        except Exception as exc:
            # Playwright's own driver did not start, e.g. its Node binary lacks
            # libatomic.so.1 on a fresh Debian 13 in WSL2 (seen on a runner,
            # 2026-12-04): "Connection closed while reading from the driver".
            # The scan goes on without the browser instead of failing.
            raise BrowserUnavailableError(
                f"Playwright's driver did not start ({type(exc).__name__}: {str(exc)[:200]}); "
                "run 'playwright install-deps chromium' or set " + ENV_EXECUTABLE
            ) from None
    if not Path(executable).is_file():
        raise BrowserUnavailableError(
            f"Chromium not found at {executable}: run 'playwright install chromium' "
            f"or set {ENV_EXECUTABLE}"
        )
    return BrowserInfo(executable=executable, namespace=_namespace_command())


def _origin(url: str) -> tuple[str, str, int] | None:
    try:
        parsed = httpx.URL(url)
    except (httpx.InvalidURL, ValueError):
        return None
    if parsed.scheme not in ("http", "https") or not parsed.host:
        return None
    default = 443 if parsed.scheme == "https" else 80
    return (parsed.scheme, parsed.host.lower(), parsed.port or default)


def _loggable(url: str) -> str:
    """Scheme, host and path, without credentials or query (it may hold tokens).
    The path stays percent-encoded: decoded, ``/x%3Ftoken=v`` would show a
    query after all (milestone 8 review)."""
    try:
        parsed = httpx.URL(url)
    except (httpx.InvalidURL, ValueError):
        return "(not a URL)"
    host = parsed.host
    if ":" in host:
        host = f"[{host}]"
    port = f":{parsed.port}" if parsed.port else ""
    path = parsed.raw_path.split(b"?", 1)[0].decode("ascii", "replace")
    return f"{parsed.scheme}://{host}{port}{mask_profile_tokens(path)}"[:300]


def _response_headers(headers: tuple[tuple[str, str], ...]) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, value in headers:
        key = name.lower()
        if key in NOT_RETURNED:
            continue
        # Playwright takes one value per name; repeated headers are joined as
        # HTTP allows, except Set-Cookie, whose values must stay separate lines.
        joiner = "\n" if key == "set-cookie" else ", "
        out[key] = f"{out[key]}{joiner}{value}" if key in out else value
    return out


class BrowserSession:
    """One contained browser for one origin. Use ``async with``; then ``visit``."""

    def __init__(
        self,
        info: BrowserInfo,
        http: GuardedHttpClient,
        net: GuardedNet,
        origin: str,
        *,
        label: str,
        user_agent: str,
        page_budget: int = PAGE_REQUEST_BUDGET,
        init_scripts: Sequence[str] = (),
        cookie: str | None = None,
        refuse: Callable[[str], str | None] | None = None,
    ) -> None:
        """``cookie``: the operator's session (a Cookie header value) for the
        origin, added to every request the browser makes there; never recorded.
        ``refuse`` sees the URL of every same-origin request a page makes and
        names a reason when it must not be fetched (the crawler's deny list and
        debug endpoints: a page's script may ask for /logout or /_wdt/<token>);
        such a request is aborted and audited."""
        allowed = _origin(origin)
        if allowed is None:
            raise ValueError("origin must be an http(s) URL")
        self._info = info
        self._http = http
        self._net = net
        self._origin = allowed
        self._label = label
        self._user_agent = user_agent
        self._page_budget = page_budget
        self._init_scripts = tuple(init_scripts)
        self._refuse_url = refuse
        self._cookie = cookie
        self._visit: BrowserVisit | None = None
        self._opening = False  # our own new_page() is not a popup
        self._tasks: set[asyncio.Future[Any]] = set()
        self._dir: tempfile.TemporaryDirectory[str] | None = None
        self._pw: Playwright | None = None
        self._browser: Browser | None = None
        self._context: BrowserContext | None = None

    def _wrapper(self, directory: str) -> str:
        """An executable that starts Chromium inside the empty network namespace."""
        command = shlex.join([*self._info.namespace, "--", self._info.executable])
        path = Path(directory) / "chromium"
        path.write_text(f'#!/bin/sh\nexec {command} "$@"\n', encoding="utf-8")
        path.chmod(0o700)
        return str(path)

    async def __aenter__(self) -> Self:
        from playwright.async_api import async_playwright

        self._dir = tempfile.TemporaryDirectory(prefix="sussus-browser-")
        try:
            self._pw = await async_playwright().start()
            self._browser = await self._pw.chromium.launch(
                executable_path=self._wrapper(self._dir.name),
                args=list(FLAGS),
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self._dir.name},
            )
            self._context = await self._browser.new_context(
                service_workers="block",
                accept_downloads=False,
                user_agent=self._user_agent,
                java_script_enabled=True,
            )
            await self._context.add_init_script(NO_WEBRTC)
            for script in self._init_scripts:
                await self._context.add_init_script(script)
            await self._context.route("**/*", self._route)
            await self._context.route_web_socket("**/*", self._close_websocket)
            self._context.on("page", self._on_page)
        except BaseException:
            await self._close()
            raise
        self._net.audit(
            "browser_started",
            {"target": self._label, "namespace": list(self._info.namespace[1:])},
        )
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self._close(stopped=True)

    async def _close(self, *, stopped: bool = False) -> None:
        # Its own task, shielded: a second cancellation while the browser
        # closes must not skip stopping the driver or removing the directory
        # (milestone 8 review).
        task = asyncio.ensure_future(self._close_all(stopped))
        # If we are cancelled meanwhile, nobody awaits the task: its error
        # (the audit log closed under it, say) is retrieved, not left to warn.
        task.add_done_callback(lambda t: t.cancelled() or t.exception())
        await asyncio.shield(task)

    async def _close_all(self, stopped: bool) -> None:
        browser, pw, directory = self._browser, self._pw, self._dir
        self._browser = self._context = self._pw = None
        self._dir = None
        try:
            if browser is not None:
                with contextlib.suppress(Exception):
                    await browser.close()
        finally:
            try:
                if pw is not None:
                    with contextlib.suppress(Exception):
                        await pw.stop()
            finally:
                if directory is not None:
                    directory.cleanup()
                if stopped:
                    self._net.audit("browser_stopped", {"target": self._label})

    def _spawn(self, awaitable: Any) -> None:
        """Run a clean-up call (close a popup, dismiss a dialog) in the background.
        It can fail when the page has moved on already; that is not an error."""

        async def quietly() -> None:
            with contextlib.suppress(Exception):
                await awaitable

        task = asyncio.ensure_future(quietly())
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    # -- requests -----------------------------------------------------------------

    def _refuse(self, reason: str, method: str, url: str) -> None:
        if self._visit is not None:
            self._visit.refused[reason] = self._visit.refused.get(reason, 0) + 1
        self._net.audit(
            "browser_request_refused",
            {"target": self._label, "method": method, "url": _loggable(url), "reason": reason},
        )

    async def _route(self, route: Route) -> None:
        request = route.request
        method, url = request.method.upper(), request.url
        if _origin(url) != self._origin:
            self._refuse("other_origin", method, url)
            await route.abort("blockedbyclient")
            return
        if method not in ("GET", "HEAD"):
            self._refuse("method", method, url)
            await route.fulfill(status=405, headers={"allow": "GET, HEAD"}, body="")
            return
        reason = self._refuse_url(url) if self._refuse_url is not None else None
        if reason is not None:
            self._refuse(reason, method, url)
            await route.abort("blockedbyclient")
            return
        visit = self._visit
        if visit is None or visit.fetched >= visit.budget:
            self._refuse("budget", method, url)
            await route.abort("blockedbyclient")
            return
        visit.fetched += 1
        headers = {k.lower(): v for k, v in request.headers.items() if k.lower() in FORWARDED}
        if self._cookie:
            own = headers.pop("cookie", "")
            headers["cookie"] = f"{self._cookie}; {own}" if own else self._cookie
        try:
            result = await self._http.request(
                method,
                url,
                headers=headers,
                follow_redirects=False,
                max_body=MAX_BODY,
                check=CHECK,
            )
        except (OutOfScopeError, UnresolvableHostError, ValueError, *TRANSPORT_ERRORS):  # type: ignore[misc]
            self._refuse("failed", method, url)
            if request.resource_type in RUNS_THE_PAGE:
                visit.ran_on.append(0)
            await route.abort("failed")
            return
        if request.resource_type in RUNS_THE_PAGE:
            visit.ran_on.append(result.status)
        await route.fulfill(
            status=result.status, headers=_response_headers(result.headers), body=result.body
        )

    async def _close_websocket(self, ws: Any) -> None:
        self._refuse("websocket", "GET", str(ws.url))
        await ws.close()

    def _on_page(self, page: Page) -> None:
        # Popups and new windows: their requests are routed like any other, and
        # the window itself is closed at once.
        if self._opening:
            return
        if self._visit is not None:
            self._visit.refused["popup"] = self._visit.refused.get("popup", 0) + 1
        self._net.audit("browser_popup_closed", {"target": self._label})
        self._spawn(page.close())

    # -- visiting -----------------------------------------------------------------------

    async def visit(
        self,
        url: str,
        *,
        settle: float = 1.0,
        page_timeout: float = 15.0,
        referer: str | None = None,
        page_script: str | None = None,
        inspect: str | None = None,
        budget: int | None = None,
    ) -> BrowserVisit:
        """Load one page of the origin, let its scripts run for ``settle`` seconds.

        ``page_script`` runs before the page's own scripts in this visit only
        (after the session's init scripts). ``inspect`` is a JavaScript function
        evaluated in the page after it settled; its result, a string of at most
        ``MAX_INSPECTED`` characters (anything else is dropped), is
        ``BrowserVisit.inspected``. ``budget`` lowers the session's per-page
        request budget for this visit (what the caller has left). Every step
        has a time limit: a page that spins its main thread ends the visit
        with a ``TimeoutError``.
        """
        if self._context is None:
            raise RuntimeError("use 'async with BrowserSession(...)' first")
        if _origin(url) != self._origin:
            raise ValueError("URL is outside the browser session's origin")
        limit = self._page_budget if budget is None else max(0, min(budget, self._page_budget))
        visit = self._visit = BrowserVisit(url=url, budget=limit)
        self._opening = True
        try:
            page = await self._context.new_page()
        finally:
            self._opening = False
        page.on("dialog", lambda dialog: self._spawn(dialog.dismiss()))
        try:
            if page_script is not None:
                await page.add_init_script(page_script)
            response = await page.goto(
                url, wait_until="load", timeout=page_timeout * 1000, referer=referer
            )
            visit.status = response.status if response is not None else None
            await asyncio.sleep(settle)
            visit.final_url = page.url
            if inspect is not None:
                inspected = await asyncio.wait_for(page.evaluate(inspect), page_timeout)
                if isinstance(inspected, str) and len(inspected) <= MAX_INSPECTED:
                    visit.inspected = inspected
        except Exception as exc:  # a page that breaks is a result
            visit.error = type(exc).__name__
        finally:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(page.close(), page_timeout)
            self._visit = None
        return visit
