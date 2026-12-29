"""The web stage of a scan: which targets, and what one target's run produces.

The runner owns tasks, stopping and the store; this module owns the web
work. ``targets`` is a pure function of the plan and the hosts found, so a
resumed scan computes the same labels and continues with the targets still
pending. A target is redone as a whole on resume (pages are not stored
until its crawl is finished). A target that ends early after its crawl, by
an error, a stop or the window closing, still hands the runner what it did
(``interrupted``), so form submissions already sent stay in the list of data
left behind, also across a resume (``keep_earlier_submissions``).
"""

from __future__ import annotations

import functools
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import AbstractAsyncContextManager, AsyncExitStack
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sussus.discovery.models import Host, Service
from sussus.engagement.web import Origin, WebLimits, WebPlan
from sussus.findings.models import Finding
from sussus.net.browser import BrowserInfo, BrowserSession
from sussus.net.guarded import GuardedNet
from sussus.net.http import TRANSPORT_ERRORS, GuardedHttpClient, HttpResult
from sussus.ratelimit.limiter import HostDegradedError
from sussus.web.checks import run_page_checks, to_web_finding
from sussus.web.context import WebBudgetError, WebContext
from sussus.web.crawl import CrawlResult, CrawlTarget, crawl
from sussus.web.dom import DOM, DOM_META, SINK_HOOKS, dom_xss
from sussus.web.intrusive import SSRF, Callback, IntrusiveProber, intrusive_metas
from sussus.web.model import Page
from sussus.web.postform import XSS_POST
from sussus.web.probes import AnyParam, Prober, ProbeResult, collect_params, probe_metas
from sussus.web.session import session_ended
from sussus.web.submit import (
    CSRF,
    FormChecks,
    FormContext,
    Submitter,
    check_csrf,
    confirm_stored,
    form_metas,
    form_params,
    post_forms,
)
from sussus.web.timing import TimeBudget
from sussus.web.urls import masked_location, request_refusal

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


def crawl_targets(
    plan: WebPlan,
    limits: WebLimits,
    hosts: Sequence[Host],
    listed_name: Callable[[Iterable[str]], str | None] | None = None,
) -> list[CrawlTarget]:
    """What the stage crawls: listed targets first, then a passive crawl of each web
    service found whose origin no listed target already covers. The report asks the
    same question of a stored scan (``report.verdict``).

    ``listed_name`` (``ScopeGuard.listed_name``) gives the in-scope name that a found
    service's address needs to be reached; without it the targets are only for naming."""
    if not plan.enabled:
        return []
    targets = [CrawlTarget.listed(t) for t in plan.targets]
    if not plan.auto_targets:
        return targets
    labels = {t.label for t in targets}
    for target, listed in _found_services(plan, limits, hosts, listed_name):
        if listed is None and target.label not in labels:
            labels.add(target.label)
            targets.append(target)
    return targets


def _found_services(
    plan: WebPlan,
    limits: WebLimits,
    hosts: Sequence[Host],
    listed_name: Callable[[Iterable[str]], str | None] | None = None,
) -> Iterator[tuple[CrawlTarget, str | None]]:
    """Each web service of ``hosts``, with the label of the listed target covering it."""
    covered = {(t.origin.host, t.origin.port): t.label for t in reversed(plan.targets)}
    for host in hosts:
        scope_name = listed_name(host.hostnames) if listed_name is not None else None
        for service in host.services:
            if not is_web_service(service):
                continue
            origins = [(name, service.port) for name in (host.address, *host.hostnames)]
            listed = next((covered[origin] for origin in origins if origin in covered), None)
            origin = service_origin(host.address, service)
            yield CrawlTarget.found(origin, limits, scope_name), listed


@dataclass(slots=True)
class WebOutcome:
    summary: dict[str, object]  # JSON-native, for the store and the audit log
    pages: list[dict[str, object]]  # JSON-native rows, values masked
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def keep_earlier_submissions(earlier: dict[str, object], summary: dict[str, object]) -> None:
    """A target redone on resume replaces its stored summary, but the form
    submissions of the interrupted run happened all the same: they stay in
    the list of data left behind, before the new run's."""
    old = earlier.get("forms")
    if not isinstance(old, dict) or not old.get("submissions"):
        return
    new = summary.get("forms")
    if not isinstance(new, dict):
        summary["forms"] = old
        return
    new["submissions"] = [*old["submissions"], *new.get("submissions", [])]
    new["submitted"] = int(old.get("submitted", 0)) + int(new.get("submitted", 0))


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
        data["redirect"] = masked_location(location)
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


def _session_stop(response: HttpResult) -> str:
    return "session_ended" if session_ended(response) else ""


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
        submitter: Submitter | None = None,
        session: str | None = None,
    ) -> None:
        """``browser`` is the contained Chromium the composition root found, or
        None with ``browser_problem`` saying why (the DOM check is then not run).
        ``callbacks`` opens the callback listener for the intrusive probes.
        ``submitter`` submits forms (level "full" only; None otherwise).
        ``session``: the Cookie header from ``--web-session-file``, sent to the
        targets with ``session: cookie`` only; never recorded."""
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
        self._submitter = submitter
        self._session_cookie = session
        # Per target label, the outcome as far as it got: what ``interrupted``
        # hands the runner when a target ends with an exception or a stop.
        self._live: dict[str, WebOutcome] = {}

    def targets(self, hosts: Sequence[Host]) -> list[CrawlTarget]:
        return crawl_targets(self.plan, self._limits, hosts, self._net.guard.listed_name)

    def covered_by(self, label: str, hosts: Sequence[Host]) -> str | None:
        """The listed target that covers the found service ``label``, if any."""
        found = _found_services(self.plan, self._limits, hosts)
        return next((listed for target, listed in found if target.label == label), None)

    def _session(self, target: CrawlTarget) -> str | None:
        """The operator's Cookie header for a ``session: cookie`` target."""
        return self._session_cookie if target.session == "cookie" else None

    def _context(self, target: CrawlTarget, budget: int) -> WebContext:
        return WebContext(
            self._http,
            self._net,
            target.origin,
            label=target.label,
            budget=budget,
            cookie=self._session(target),
            scope_name=target.scope_name,
        )

    async def run(self, target: CrawlTarget) -> WebOutcome:
        ctx = self._context(target, self._limits.max_requests_per_target)
        result = await crawl(
            ctx,
            target,
            transport_errors=TRANSPORT_ERRORS,
            on_skip=ctx.audit_skip,
            budget_error=WebBudgetError,
            stop_on=_session_stop if self._session(target) else None,
        )
        target = result.target  # the later parts refuse what the crawl learned to
        notes = []
        if result.stopped == "session_ended":
            notes.append(
                f"{target.label}: the session ended during the crawl (a 401 or a redirect "
                "to a login page); the crawl stopped and nothing was probed. Log in again "
                "and start a new scan"
            )
        if result.stopped == "budget":
            notes.append(
                f"{target.label}: request budget of {ctx.budget} spent; "
                f"{result.frontier_left} URL(s) not fetched"
            )
        now = self._clock()
        checks = run_page_checks(result.pages, target, now)
        summary = summary_of(result, ctx.requests)
        findings = checks.findings
        pages = [page_row(p) for p in result.pages]
        self._live[target.label] = WebOutcome(summary, pages, findings, notes)
        if (
            self.plan.level in ("active", "full")
            and not target.auto
            and result.stopped != "session_ended"
        ):
            findings += await self._probe(target, result, checks.runs, summary, notes, now)
            probes = summary.get("probes")
            if isinstance(probes, dict) and probes.get("stopped") == "host_degraded":
                pass  # the host stopped answering: no browser visits or forms on top
            else:
                if self.plan.browser:
                    findings += await self._dom(target, result, checks.runs, summary, notes, now)
                if self.plan.level == "full":
                    findings += await self._forms(target, result, checks.runs, summary, notes, now)
        summary["checks"] = checks.runs
        del self._live[target.label]
        return WebOutcome(summary=summary, pages=pages, findings=findings, notes=notes)

    def interrupted(self, target: CrawlTarget) -> WebOutcome | None:
        """The outcome of a ``run`` that raised or was cancelled after its
        crawl, as far as it got, or ``None``. Its ``forms`` summary lists
        every submission sent before the end (milestone 8 review: an error
        after POSTs lost the list of data left behind)."""
        outcome = self._live.pop(target.label, None)
        if outcome is not None:
            outcome.summary["interrupted"] = True
            outcome.notes.append(
                f"{target.label}: the web target ended early; what it did before is kept"
            )
        return outcome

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
        ctx = self._context(target, self._limits.active_requests_per_target)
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
                session=bool(self._session(target)),
            )
        else:
            prober = Prober(
                ctx,
                target,
                answered,
                transport_errors=TRANSPORT_ERRORS,
                budget_error=WebBudgetError,
                stop_errors=(HostDegradedError,),
                session=bool(self._session(target)),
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
        elif probed.unanswered:
            notes.append(_unanswered(target, "probes", probed.unanswered))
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
        params: Sequence[AnyParam],
        target: CrawlTarget,
        ip: str,
        runs: dict[str, str],
        summary: dict[str, object],
        notes: list[str],
        key: str = "intrusive",
    ) -> None:
        """The intrusive probes, with a request budget of their own and the
        callback listener open while they run. ``key``: where the summary goes
        ("forms_intrusive" for the form fields at level full)."""
        ctx = self._context(target, self._limits.active_requests_per_target)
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
        what = "intrusive probes" if key == "intrusive" else "intrusive probes of forms"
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
        summary[key] = result.summary()
        if callback is not None and callback.refused:
            # A refused connection may have been a genuine callback.
            summary[key]["callback_refused"] = callback.refused  # type: ignore[index]
            notes.append(
                f"{target.label}: the callback listener refused {callback.refused} "
                "connection(s) at its limits; an SSRF or remote inclusion may have been missed"
            )
        left = result.params - len(result.probed)
        if result.stopped:
            notes.append(
                f"{target.label}: {what} stopped ({result.stopped}); "
                f"{left} parameter(s) not fully probed"
            )
        elif result.unanswered:
            notes.append(_unanswered(target, what, result.unanswered))
        skipped = result.timing_skipped
        if skipped:
            reasons = ", ".join(f"{n} {r}" for r, n in sorted(_count(skipped.values()).items()))
            notes.append(
                f"{target.label}: timing probes skipped for {len(skipped)} parameter(s) "
                f"({reasons}); time budget {result.time_budget:g} s, spent "
                f"{result.time_spent:.0f} s"
            )

    async def _forms(
        self,
        target: CrawlTarget,
        crawled: CrawlResult,
        runs: dict[str, str],
        summary: dict[str, object],
        notes: list[str],
        now: datetime,
    ) -> list[Finding]:
        """Level "full": the allowed POST forms, with the form budget."""
        metas = form_metas()
        if self._submitter is None:
            for check in metas:
                runs[check] = "not_run: no form submitter in this run"
            return []
        answered = [p for p in crawled.pages if p.status > 0]
        forms, refused = post_forms(answered, target, target.forms_allow)
        params = form_params(forms)
        cookie = self._session(target)
        poster = FormContext(
            self._submitter,
            target.origin,
            label=target.label,
            budget=self._limits.form_submissions_per_target,
            cookie=cookie,
        )
        fetcher = self._context(target, self._limits.active_requests_per_target)
        prober: Prober
        if self.plan.intrusive:
            prober = IntrusiveProber(
                fetcher,
                target,
                answered,
                transport_errors=TRANSPORT_ERRORS,
                budget_error=WebBudgetError,
                clock=self._monotonic,
                response_timeout=self._http.response_timeout,
                time_budget=TimeBudget(self._limits.time_probe_seconds),
                stop_errors=(HostDegradedError,),
                poster=poster,
                session=bool(cookie),
            )
        else:
            prober = Prober(
                fetcher,
                target,
                answered,
                transport_errors=TRANSPORT_ERRORS,
                budget_error=WebBudgetError,
                stop_errors=(HostDegradedError,),
                poster=poster,
                session=bool(cookie),
            )
        all_metas = probe_metas() | metas
        ip = answered[0].result.ip if answered else ""
        checks = FormChecks()
        probed: ProbeResult | None = None
        finished = False
        try:
            probed = await prober.run(params)
            if isinstance(prober, IntrusiveProber) and not probed.stopped and params:
                all_metas |= intrusive_metas()
                await self._intrusive(
                    prober, params, target, ip, runs, summary, notes, key="forms_intrusive"
                )
            if not probed.stopped:
                try:
                    await confirm_stored(prober, answered, fetcher, poster, checks)
                    checks.stored_looked_for = True
                    if cookie:
                        await check_csrf(forms, poster, checks)
                except WebBudgetError:
                    probed.stopped = "budget"
                except HostDegradedError:
                    probed.stopped = "host_degraded"
            finished = True
        finally:
            # Also when the above raised or was cancelled: what was sent is listed.
            summary["forms"] = {
                **(probed.summary() if probed is not None else {}),
                "forms": [f.action.masked for f in forms],
                "refused": refused,
                "submitted": poster.requests,
                "budget": poster.budget,
                "session": bool(cookie),
                "stored_confirmed": checks.stored_confirmed,
                "stored_unconfirmed": checks.unconfirmed,
                "stored_looked_for": checks.stored_looked_for,
                "csrf_tested": checks.csrf_tested,
                "csrf_answered": checks.csrf_answered,
                "submissions": [s.record() for s in poster.submissions],
            }
            if not finished:
                summary["forms"]["stopped"] = "interrupted"  # type: ignore[index]
        for check in (XSS_POST, *metas):
            runs[check] = "ran"
        if not cookie:
            runs[CSRF] = "not_run: needs a session (session: cookie and --web-session-file)"
        if probed.stopped:
            notes.append(
                f"{target.label}: form probes stopped ({probed.stopped}) after "
                f"{poster.requests} submission(s); {len(params) - len(probed.probed)} form "
                "field(s) not probed"
            )
        elif probed.unanswered:
            notes.append(_unanswered(target, "form probes", probed.unanswered))
        if poster.submissions:
            notes.append(
                f"{target.label}: {poster.requests} form submission(s) may have left data "
                "in the application (listed under data left behind)"
            )
        seen = {**probed.seen}
        for check, observations in checks.seen.items():
            seen.setdefault(check, []).extend(observations)
        return [
            to_web_finding(all_metas[check], target, ip, s, now)
            for check, observations in seen.items()
            for s in observations
        ]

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
                cookie=self._session(target),
                refuse=functools.partial(
                    request_refusal,
                    exclude=target.exclude,
                    base=target.base_path,
                    creators=target.creators,
                ),
            ) as session:
                result = await dom_xss(
                    session,
                    answered,
                    target,
                    request_budget=self._limits.active_requests_per_target,
                    session=bool(self._session(target)),
                )
        except Exception as exc:  # Chromium that will not start is a result, not a crash
            runs[DOM] = f"error: {type(exc).__name__}"[:200]
            notes.append(f"{target.label}: the browser failed ({type(exc).__name__})")
            return []
        runs[DOM] = "ran"
        if result.visits and not result.visited:
            runs[DOM] = "no_result: no page was loaded in the browser to the end"
        summary["dom"] = result.summary()
        if result.not_loaded:
            notes.append(
                f"{target.label}: {result.not_loaded} page(s) were not loaded in the browser "
                "to the end (a time limit, the page's request budget, no answer or a 429, 502, "
                "503 or 504 for the page or a script, or the session ended); DOM-based XSS "
                "there was not ruled out"
            )
        if result.stopped:
            notes.append(
                f"{target.label}: DOM checks stopped ({result.stopped}) after "
                f"{result.visits} page load(s)"
            )
        ip = answered[0].result.ip
        return [to_web_finding(DOM_META, target, ip, seen, now) for seen in result.seen]


def _unanswered(target: CrawlTarget, what: str, count: int) -> str:
    return (
        f"{target.label}: {what} of {count} parameter(s) did not all get the application's "
        "answer (no answer, a 429, 502, 503 or 504, or the session ended); those count as "
        "not probed"
    )


def _count(values: Iterable[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return counts
