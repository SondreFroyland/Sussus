"""Runs INSIDE the lab scanner container (copied to /work by test_lab.py).

Exercises the guarded HTTP client against real redirects and real DNS answers
that point out of scope, and prints the outcome as JSON.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from sussus.engagement.models import load_engagement
from sussus.net.backend import LiveBackend
from sussus.net.guarded import GuardedNet, UnresolvableHostError
from sussus.net.http import GuardedHttpClient
from sussus.ratelimit.limiter import RateLimiter
from sussus.scope.guard import OutOfScopeError, ScopeGuard

NGINX = "http://172.28.0.11"


async def main() -> None:
    loaded = load_engagement(Path(sys.argv[1]))
    guard = ScopeGuard(loaded.engagement, loaded.sha256)
    limiter = RateLimiter(global_rps=50, per_host_rps=10, per_host_concurrency=2)
    client = GuardedHttpClient(
        GuardedNet(guard, limiter, LiveBackend(guard)), loaded.engagement.user_agent
    )
    out: dict[str, object] = {}
    for path in ("/out", "/out-name", "/excluded", "/out-https", "/in"):
        result = await client.get(NGINX + path)
        out[path] = {
            "status": result.status,
            "hops": [hop.ip for hop in result.hops],
            "blocked": result.blocked_redirect.reason if result.blocked_redirect else None,
        }
    for url in ("http://172.29.0.66/", "http://trap.lab.test/", "http://www.lab.test/"):
        try:
            direct = await client.get(url)
            out[url] = {"status": direct.status, "ip": direct.ip}
        except OutOfScopeError as exc:
            out[url] = {"denied": exc.decision.reason.name}
        except UnresolvableHostError:
            out[url] = {"denied": "UNRESOLVABLE"}
    await client.aclose()
    print(json.dumps(out))


if __name__ == "__main__":
    asyncio.run(main())
