"""The web stage of a scan: which targets, and what one target's run produces.

The runner owns tasks, stopping and the store; this module owns the web
work. ``targets`` is a pure function of the plan and the hosts found, so a
resumed scan computes the same labels and continues with the targets still
pending. A target is redone as a whole on resume (pages are not stored
until its crawl is finished).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sussus.discovery.models import Host, Service
from sussus.engagement.web import Origin, WebLimits, WebPlan
from sussus.findings.models import Finding
from sussus.net.guarded import GuardedNet
from sussus.net.http import TRANSPORT_ERRORS, GuardedHttpClient
from sussus.web.checks import run_page_checks
from sussus.web.context import WebBudgetError, WebContext
from sussus.web.crawl import CrawlResult, CrawlTarget, crawl
from sussus.web.model import Page

# Service names that the port stage gives a web server (as the HTTP checks use).
HTTP_SERVICES = frozenset({"http", "https", "http-alt", "http-proxy", "https-alt", "ssl/http"})
MAX_SKIPS_KEPT = 200
MAX_OTHER_ORIGINS = 50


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
    ) -> None:
        self.plan = plan
        self._limits = limits
        self._http = http
        self._net = net
        self._clock = clock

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
        checks = run_page_checks(result.pages, target, self._clock())
        summary = summary_of(result, ctx.requests)
        summary["checks"] = checks.runs
        return WebOutcome(
            summary=summary,
            pages=[page_row(p) for p in result.pages],
            findings=checks.findings,
            notes=notes,
        )
