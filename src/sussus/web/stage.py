"""The web stage of a scan: which targets, and what one target's run produces.

The runner owns tasks, stopping and the store; this module owns the web
work. ``targets`` is a pure function of the plan and the hosts found, so a
resumed scan computes the same labels and continues with the targets still
pending. A target is redone as a whole on resume (pages are not stored
until its crawl is finished).
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Sequence
from contextlib import AbstractAsyncContextManager, AsyncExitStack
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sussus.discovery.models import Host, Service
from sussus.engagement.web import Origin, WebLimits, WebPlan
from sussus.findings.models import Finding
from sussus.net.browser import BrowserInfo, BrowserSession
from sussus.net.guarded import GuardedNet
from sussus.net.http import TRANSPORT_ERRORS, GuardedHttpClient
from sussus.ratelimit.limiter import HostDegradedError
from sussus.web.checks import run_page_checks, to_web_finding
from sussus.web.context import WebBudgetError, WebContext
from sussus.web.crawl import CrawlResult, CrawlTarget, crawl
from sussus.web.dom import DOM, DOM_META, SINK_HOOKS, dom_xss
from sussus.web.intrusive import SSRF, Callback, IntrusiveProber, intrusive_metas
from sussus.web.model import Page
from sussus.web.probes import Param, Prober, collect_params, probe_metas
from sussus.web.timing import TimeBudget

# Service names that the port stage gives a web server (as the HTTP checks use).
HTTP_SERVICES = frozenset({"http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"})
MAX_SKIPS_KEPT = 200
MAX_OTHER_ORIGINS = 50

# Target address -> the callback listener for it (raises OSError without one).
type CallbackFactory = Callable[[str], AbstractAsyncContextManager[Callback]]


def is_web_service(service: Service) -> bool:
    return service.proto == "tcp" and service.state == "open" and service.name in HTTP_SERVICES


def service_origin(address: str, service: Service) -> Origin:
    https = service.tls or service.name in ("https", "https-alt", "ssl/http")
    return Origin("https" if https else "http", address, service.port)


@dataclass(slots=True)
class WebOutcome:
    summary: dict[str, object]  # JSON-native, for the store and the audit log
    pages: list[dict[str, object]]  # JSON-native rows, values masked
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def page_row(page: Page) -> dict[str, object]:
    html = page.html
    cookies = [c.split("=", 1)[0].strip() for c in page.result.header_values("set-cookie")]
    data: dict[str, object] = {
        "title": html.title if html else "",
        "links": len(page.links),
        "forms": [f.record() for f in page.forms],
        "set_cookie": [c for c in cookies if c][:20],
        "truncated": page.result.truncated or bool(html and html.truncated),
    }
    location = page.result.header("location")
    if page.status in (301, 302, 303, 307, 308) and location:
        data["redirect"] = location.split("?", 1)[0][:300]  # a query may carry a token
    return {
        "url": page.url.masked,
        "depth": page.depth,
        "status": page.status,
        "content_type": page.content_type,
        "sha256": page.body_sha256,
        "data": data,
    }


def summary_of(result: CrawlResult, requests: int) -> dict[str, object]:
    frontier = result.frontier
    others = sorted(frontier.other_origins.items(), key=lambda kv: (-kv[1], kv[0]))
    return {
        **result.target.record(),
        "pages": len(result.pages),
        "requests": requests,
        "errors": result.errors,
        "stopped": result.stopped,
        "not_fetched": result.frontier_left,
        "skip_counts": dict(sorted(frontier.skip_counts.items())),
        "skipped": [{"url": s.url, "reason": s.reason} for s in frontier.skips[:MAX_SKIPS_KEPT]],
        "other_origins": dict(others[:MAX_OTHER_ORIGINS]),
    }


class WebStage:
    def __init__(
        self,
        plan: WebPlan,
        limits: WebLimits,
        http: GuardedHttpClient,
        net: GuardedNet,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        *,
        browser: BrowserInfo | None = None,
        browser_problem: str = "",
        user_agent: str = "",
        callbacks: CallbackFactory | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        """``browser`` is the contained Chromium the composition root found, or
        None with ``browser_problem`` saying why (the DOM check is then not run).
        ``callbacks`` opens the callback listener for the intrusive probes."""
        self.plan = plan
        self._limits = limits
        self._http = http
        self._net = net
        self._clock = clock
        self._browser = browser
        self._browser_problem = browser_problem
        self._user_agent = user_agent
        self._callbacks = callbacks
        self._monotonic = monotonic

    def targets(self, hosts: Sequence[Host]) -> list[CrawlTarget]:
        """Listed targets first, then a passive crawl of each web service found
        whose origin no listed target already covers."""
        if not self.plan.enabled:
            return []
        found = [CrawlTarget.listed(t) for t in self.plan.targets]
        if not self.plan.auto_targets:
            return found
        covered = {(t.origin.host, t.origin.port) for t in found}
        labels = {t.label for t in found}
        for host in hosts:
            names = {host.address, *host.hostnames}
            for service in host.services:
                if not is_web_service(service):
                    continue
                if any((name, service.port) in covered for name in names):
                    continue
                target = CrawlTarget.found(service_origin(host.address, service), self._limits)
                if target.label not in labels:
                    labels.add(target.label)
                    found.append(target)
        return found

    async def run(self, target: CrawlTarget) -> WebOutcome:
        ctx = WebContext(
            self._http,
            self._net,
            target.origin,
            label=target.label,
            budget=self._limits.max_requests_per_target,
        )
        result = await crawl(
            ctx,
            target,
            transport_errors=TRANSPORT_ERRORS,
            on_skip=ctx.audit_skip,
            budget_error=WebBudgetError,
        )
        notes = []
        if result.stopped == "budget":
            notes.append(
                f"{target.label}: request budget of {ctx.budget} spent; "
                f"{result.frontier_left} URL(s) not fetched"
            )
        now = self._clock()
        checks = run_page_checks(result.pages, target, now)
        summary = summary_of(result, ctx.requests)
        findings = checks.findings
        if self.plan.level in ("active", "full") and not target.auto:
            findings += await self._probe(target, result, checks.runs, summary, notes, now)
            probes = summary.get("probes")
            if isinstance(probes, dict) and probes.get("stopped") == "host_degraded":
                pass  # the host stopped answering: no browser visits on top
            elif self.plan.browser:
                findings += await self._dom(target, result, checks.runs, summary, notes, now)
        summary["checks"] = checks.runs
        return WebOutcome(
            summary=summary,
            pages=[page_row(p) for p in result.pages],
            findings=findings,
            notes=notes,
        )

    async def _probe(
        self,
        target: CrawlTarget,
        crawled: CrawlResult,
        runs: dict[str, str],
        summary: dict[str, object],
        notes: list[str],
        now: datetime,
    ) -> list[Finding]:
        """Level 2: the GET probes, with the target's own active request budget."""
        answered = [p for p in crawled.pages if p.status > 0]
        if not answered:
            return []
        ctx = WebContext(
            self._http,
            self._net,
            target.origin,
            label=target.label,
            budget=self._limits.active_requests_per_target,
        )
        prober: Prober
        if self.plan.intrusive:
            prober = IntrusiveProber(
                ctx,
                target,
                answered,
                transport_errors=TRANSPORT_ERRORS,
                budget_error=WebBudgetError,
                clock=self._monotonic,
                response_timeout=self._http.response_timeout,
                time_budget=TimeBudget(self._limits.time_probe_seconds),
                stop_errors=(HostDegradedError,),
            )
        else:
            prober = Prober(
                ctx,
                target,
                answered,
                transport_errors=TRANSPORT_ERRORS,
                budget_error=WebBudgetError,
                stop_errors=(HostDegradedError,),
            )
        params = collect_params(answered, target)
        probed = await prober.run(params)
        metas = probe_metas()
        for check in metas:
            runs[check] = "ran"
        summary["probes"] = probed.summary()
        if probed.stopped == "budget":
            notes.append(
                f"{target.label}: active request budget of {ctx.budget} spent; "
                f"{probed.params - len(probed.probed)} parameter(s) not probed"
            )
        elif probed.stopped == "server_errors":
            notes.append(
                f"{target.label}: probes stopped after three server errors in a row; "
                f"{probed.params - len(probed.probed)} parameter(s) not probed"
            )
        elif probed.stopped == "host_degraded":
            notes.append(
                f"{target.label}: probes stopped: the host stopped answering; "
                f"{probed.params - len(probed.probed)} parameter(s) not probed"
            )
        ip = answered[0].result.ip
        if isinstance(prober, IntrusiveProber) and not probed.stopped:
            metas |= intrusive_metas()
            await self._intrusive(prober, params, target, ip, runs, summary, notes)
        return [
            to_web_finding(metas[check], target, ip, seen, now)
            for check, observations in probed.seen.items()
            for seen in observations
        ]

    async def _intrusive(
        self,
        prober: IntrusiveProber,
        params: Sequence[Param],
        target: CrawlTarget,
        ip: str,
        runs: dict[str, str],
        summary: dict[str, object],
        notes: list[str],
    ) -> None:
        """The intrusive probes, with a request budget of their own and the
        callback listener open while they run."""
        ctx = WebContext(
            self._http,
            self._net,
            target.origin,
            label=target.label,
            budget=self._limits.active_requests_per_target,
        )
        async with AsyncExitStack() as stack:
            callback: Callback | None = None
            problem = "no listener in this run"
            if self._callbacks is not None:
                try:
                    callback = await stack.enter_async_context(self._callbacks(ip))
                except OSError as exc:
                    problem = str(exc)[:200]
            result = await prober.run_intrusive(
                params, ctx, callback=callback, callback_problem=problem
            )
        for check in intrusive_metas():
            runs[check] = "ran"
        if callback is None:
            runs[SSRF] = f"not_run: no callback listener ({problem})"[:200]
            notes.append(
                f"{target.label}: no callback listener ({problem}); SSRF and remote "
                "file inclusion were not tested"
            )
        elif result.callback_probes and not result.callbacks:
            notes.append(
                f"{target.label}: no target called the listener back; SSRF is not "
                "detected, which a firewall on the way back can also explain"
            )
        summary["intrusive"] = result.summary()
        left = result.params - len(result.probed)
        if result.stopped:
            notes.append(
                f"{target.label}: intrusive probes stopped ({result.stopped}); "
                f"{left} parameter(s) not fully probed"
            )
        skipped = result.timing_skipped
        if skipped:
            reasons = ", ".join(f"{n} {r}" for r, n in sorted(_count(skipped.values()).items()))
            notes.append(
                f"{target.label}: timing probes skipped for {len(skipped)} parameter(s) "
                f"({reasons}); time budget {result.time_budget:g} s, spent "
                f"{result.time_spent:.0f} s"
            )

    async def _dom(
        self,
        target: CrawlTarget,
        crawled: CrawlResult,
        runs: dict[str, str],
        summary: dict[str, object],
        notes: list[str],
        now: datetime,
    ) -> list[Finding]:
        """DOM-based XSS in the contained browser; "not_run" without one."""
        if self._browser is None:
            runs[DOM] = f"not_run: needs browser ({self._browser_problem or 'not found'})"[:200]
            return []
        answered = [p for p in crawled.pages if p.status > 0]
        if not answered:
            return []
        try:
            async with BrowserSession(
                self._browser,
                self._http,
                self._net,
                str(target.origin),
                label=target.label,
                user_agent=self._user_agent,
                init_scripts=(SINK_HOOKS,),
            ) as session:
                result = await dom_xss(
                    session,
                    answered,
                    target,
                    request_budget=self._limits.active_requests_per_target,
                )
        except Exception as exc:  # Chromium that will not start is a result, not a crash
            runs[DOM] = f"error: {type(exc).__name__}"[:200]
            notes.append(f"{target.label}: the browser failed ({type(exc).__name__})")
            return []
        runs[DOM] = "ran"
        summary["dom"] = result.summary()
        if result.stopped:
            notes.append(
                f"{target.label}: DOM checks stopped ({result.stopped}) after "
                f"{result.visits} page load(s)"
            )
        ip = answered[0].result.ip
        return [to_web_finding(DOM_META, target, ip, seen, now) for seen in result.seen]


def _count(values: Iterable[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return counts
