"""``WebContext``: the only way web code sends a request.

One context belongs to one target. It refuses any URL outside the target's
origin, and any debug endpoint, before a request is built, spends a request
budget, and sends GET through ``GuardedHttpClient`` without following
redirects (the crawler offers a ``Location`` to its frontier like any link). Scope, DNS rules, the
User-Agent, rate limits and the audit record of each request are the
client's, unchanged.
"""

from __future__ import annotations

from sussus.engagement.web import Origin
from sussus.net.guarded import GuardedNet
from sussus.net.http import GuardedHttpClient, HttpResult
from sussus.web.crawl import Skip
from sussus.web.urls import WebUrl, debug_endpoint


class WebOriginError(ValueError):
    """A URL outside the context's origin; nothing was sent."""


class WebRefusedError(ValueError):
    """A debug endpoint (``sussus.web.urls.debug_endpoint``); nothing was sent.
    The crawler and the probes never offer one: this is the last line."""


class WebBudgetError(Exception):
    """The target's request budget is spent; nothing was sent."""


class WebContext:
    def __init__(
        self,
        http: GuardedHttpClient,
        net: GuardedNet,
        origin: Origin,
        *,
        label: str,
        budget: int,
        cookie: str | None = None,
        scope_name: str | None = None,
    ) -> None:
        """``cookie``: the operator's session (a Cookie header value) for this
        origin, or None. It is sent with every request and never recorded.
        ``scope_name``: the in-scope name of an origin that is an address."""
        if budget < 0:
            raise ValueError("budget must not be negative")
        self._http = http
        self._net = net
        self.origin = origin
        self.label = label
        self.budget = budget
        self.requests = 0
        self._cookie = cookie
        self._scope_name = scope_name

    async def fetch(
        self, url: WebUrl, *, max_body: int = 512 * 1024, check: str = "web-crawl"
    ) -> HttpResult:
        if url.origin != self.origin:
            raise WebOriginError("URL is outside the web target's origin")
        if debug_endpoint(url.path):
            raise WebRefusedError("URL is a debug endpoint")
        if self.requests >= self.budget:
            raise WebBudgetError(f"request budget of {self.budget} spent")
        self.requests += 1
        headers = {"Cookie": self._cookie} if self._cookie else None
        return await self._http.request(
            "GET",
            str(url),
            headers=headers,
            follow_redirects=False,
            max_body=max_body,
            check=check,
            scope_name=self._scope_name,
        )

    def audit_skip(self, skip: Skip) -> None:
        """One audit record for a link the crawler refused to request."""
        self._net.audit(
            "web_link_skipped", {"target": self.label, "url": skip.url, "reason": skip.reason}
        )
