"""Regression tests for the hardening of ``GuardedHttpClient``.

Each class covers one finding of the phase 1 review. Nothing here touches the
network: every request ends in ``FakeBackend``.
"""

from __future__ import annotations

import asyncio
import json
import ssl
import tracemalloc
import zlib
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from sussus.audit.log import AuditLog
from sussus.net.guarded import GuardedNet
from sussus.net.http import (
    CALLER_HEADERS,
    GuardedHttpClient,
    HttpDeadlineError,
    _clean_header_value,
)
from sussus.ratelimit.limiter import RateLimiter
from sussus.scope.guard import OutOfScopeError, PermitError, Reason, ScopeGuard
from tests.helpers import NOW, WINDOW_END, FakeBackend, load, make_guard, make_net

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
IN_SCOPE = ["10.20.0.0/24", "www.lab.test"]

type Handler = Callable[[httpx.Request], httpx.Response]


class SpyLimiter(RateLimiter):
    """A fast limiter that remembers what the client reported to the breaker."""

    def __init__(self) -> None:
        super().__init__(global_rps=1000, per_host_rps=1000, per_host_concurrency=4)
        self.outcomes: list[tuple[str, str]] = []

    def record_success(self, host: str) -> None:
        self.outcomes.append(("success", host))
        super().record_success(host)

    def record_failure(self, host: str) -> None:
        self.outcomes.append(("failure", host))
        super().record_failure(host)


class Chunks(httpx.AsyncByteStream):
    """A body that arrives from the transport undecoded, as it does from a socket."""

    def __init__(self, *chunks: bytes) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk


class Hangs(httpx.AsyncByteStream):
    """A body that sends one byte and then nothing, for ever."""

    def __init__(self) -> None:
        self.reached = asyncio.Event()

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b"x"
        self.reached.set()
        await asyncio.sleep(3600)


def redirect_to(location: str, status: int = 302) -> httpx.Response:
    return httpx.Response(status, headers={"Location": location})


def client_for(backend: FakeBackend) -> GuardedHttpClient:
    return GuardedHttpClient(make_net(make_guard(IN_SCOPE), backend), UA)


def spied(backend: FakeBackend, **kwargs: float) -> tuple[GuardedHttpClient, SpyLimiter]:
    limiter = SpyLimiter()
    net = GuardedNet(make_guard(IN_SCOPE), limiter, backend)
    return GuardedHttpClient(net, UA, **kwargs), limiter


def audited(
    backend: FakeBackend, path: Path, **kwargs: float
) -> tuple[GuardedHttpClient, AuditLog, SpyLimiter]:
    audit = AuditLog(path)
    limiter = SpyLimiter()
    net = GuardedNet(make_guard(IN_SCOPE), limiter, backend, audit)
    return GuardedHttpClient(net, UA, **kwargs), audit, limiter


def events(path: Path, event: str) -> list[dict[str, Any]]:
    """Data of every ``event`` record. Read after the log has been closed."""
    records = [json.loads(line) for line in path.read_text("utf-8").splitlines()]
    return [r["data"] for r in records if r["event"] == event]


def refused(request: httpx.Request) -> httpx.Response:
    """Fail the way the live transport does for a closed port.

    httpcore re-raises the OS error without ``from``, so the refusal is only
    reachable through the implicit exception context.
    """
    try:
        try:
            raise ConnectionRefusedError(111, "Connection refused")
        except OSError as exc:
            raise OSError("All connection attempts failed") from exc
    except OSError:
        raise httpx.ConnectError("All connection attempts failed")  # noqa: B904


def unreachable(request: httpx.Request) -> httpx.Response:
    """Fail the way the live transport does when there is no route to the host.

    Raised without ``from``, like ``refused``: the implicit context of the OS
    error is then whatever exception the caller of the client is handling.
    """
    try:
        raise OSError(113, "No route to host")
    except OSError:
        raise httpx.ConnectError("All connection attempts failed")  # noqa: B904


class TestNoCredentials:
    async def test_initial_url_with_userinfo_is_rejected_before_any_traffic(self) -> None:
        backend = FakeBackend(dns={"www.lab.test": ["10.20.0.8"]})
        client = client_for(backend)
        for url in (
            "http://admin:hunter2@10.20.0.5/y",
            "https://admin:hunter2@www.lab.test/",
            "http://:hunter2@10.20.0.5/",
            "http://admin:hunter2@10.20.0.5:bad/",  # not even a URL
            "admin:hunter2@10.20.0.5/y",  # parsed as scheme "admin"
        ):
            with pytest.raises(ValueError) as excinfo:
                await client.get(url)
            assert "hunter2" not in str(excinfo.value)
            assert "admin" not in str(excinfo.value)
            # "raise ... from None": the parser's own message must not leak either.
            assert excinfo.value.__cause__ is None
            assert excinfo.value.__suppress_context__
        assert backend.http_requests == []
        assert backend.lookups == []

    @pytest.mark.parametrize(
        ("location", "reason"),
        [
            ("http://admin:admin@10.20.0.6/manager/html", "USERINFO_IN_URL"),
            ("http://evil.test\\@10.20.0.6/", "USERINFO_IN_URL"),
            ("//tomcat:s3cret@10.20.0.6/", "USERINFO_IN_URL"),
            ("ftp://tomcat:s3cret@10.20.0.6/", "UNSUPPORTED_SCHEME"),
            ("http://tomcat:s3cret@010.020.0.6/", "INVALID_URL"),  # unparsable
            ("HTTPS://tomcat:s3cret@10.20.0.6:bad/", "INVALID_URL"),
            # No userinfo for httpx (and no host), credentials for a browser.
            ("https:\\\\tomcat:s3cret@10.20.0.6/", "INVALID_URL"),
            ("https:/\\tomcat:s3cret@10.20.0.6/", "INVALID_URL"),
            ("https:tomcat:s3cret@10.20.0.6/", "INVALID_URL"),
            ("https:/tomcat:s3cret@10.20.0.6/", "INVALID_URL"),
            ("////tomcat:s3cret@10.20.0.6/", "INVALID_URL"),
            ("ftp:tomcat:s3cret@10.20.0.6", "UNSUPPORTED_SCHEME"),
            # Not a URL for httpx, but a browser strips control characters at
            # the ends and drops tabs anywhere, and then reads credentials.
            ("\x01http://tomcat:s3cret@10.20.0.6/", "INVALID_URL"),
            ("\x08\x0e\x1bhttp://tomcat:s3cret@10.20.0.6/\x01", "INVALID_URL"),
            ("ht\ttp://tomcat:s3cret@10.20.0.6/", "INVALID_URL"),
            ("http:/\t/tomcat:s3cret@10.20.0.6/", "INVALID_URL"),
            ("\x01/\t/tomcat:s3cret@10.20.0.6/", "INVALID_URL"),
            ("\x02ftp\t://tomcat:s3cret@10.20.0.6/", "INVALID_URL"),
        ],
    )
    async def test_redirect_with_userinfo_is_blocked_and_never_logged(
        self, location: str, reason: str, tmp_path: Path
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "10.20.0.5":
                return redirect_to(location)
            return httpx.Response(401)

        backend = FakeBackend(handler=handler)
        client, audit, _ = audited(backend, tmp_path / "audit.jsonl")
        with audit:
            result = await client.get("http://10.20.0.5/")

        # The second host is in scope, but the hop carries target-chosen credentials.
        assert backend.contacted_hosts == {"10.20.0.5"}
        assert all("authorization" not in r.headers for r in backend.http_requests)
        assert result.status == 302
        assert result.blocked_redirect is not None
        assert result.blocked_redirect.reason == reason
        assert "@" not in result.blocked_redirect.location
        assert "s3cret" not in result.blocked_redirect.location

        logged = (tmp_path / "audit.jsonl").read_text("utf-8")
        assert "s3cret" not in logged
        assert "admin:admin" not in logged
        (blocked,) = events(tmp_path / "audit.jsonl", "http_redirect_blocked")
        assert blocked["reason"] == reason
        assert "@" not in blocked["location"]

    @pytest.mark.parametrize(
        "location",
        [
            "mailto:admin@lab.test",
            "sip:alice@lab.test",
            "http://8.8.8.8/users/@me?a=b@c",
            # Unparsable, but still nothing a browser would read as credentials:
            # the control characters are logged as they were sent.
            "http://8.8.8.8:bad/a\tb@c",
            "\x01/users/@me\x02",
        ],
    )
    async def test_an_at_sign_that_is_not_userinfo_is_logged_as_it_is(
        self, location: str, tmp_path: Path
    ) -> None:
        # Hiding credentials must not turn into rewriting what the target sent.
        backend = FakeBackend(handler=lambda r: redirect_to(location))
        client, audit, _ = audited(backend, tmp_path / "audit.jsonl")
        with audit:
            result = await client.get("http://10.20.0.5/")
        assert result.blocked_redirect is not None
        assert result.blocked_redirect.location == location
        (blocked,) = events(tmp_path / "audit.jsonl", "http_redirect_blocked")
        assert blocked["location"] == location

    async def test_a_requested_url_is_audited_exactly_as_it_was_requested(
        self, tmp_path: Path
    ) -> None:
        # httpx reads this Location as a path on the same host, so that is
        # what is requested, and the audit log says so without any rewriting.
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return redirect_to("/users/@me")
            return httpx.Response(200)

        backend = FakeBackend(handler=handler)
        client, audit, _ = audited(backend, tmp_path / "audit.jsonl")
        with audit:
            result = await client.get("http://10.20.0.5/")
        assert result.url == "http://10.20.0.5/users/@me"
        assert [r["url"] for r in events(tmp_path / "audit.jsonl", "http_request")] == [
            "http://10.20.0.5/",
            "http://10.20.0.5/users/@me",
        ]
        assert all("authorization" not in r.headers for r in backend.http_requests)

    async def test_transport_refuses_a_request_that_carries_credentials(self) -> None:
        backend = FakeBackend()
        guard = make_guard(IN_SCOPE)
        client = GuardedHttpClient(make_net(guard, backend), UA)
        permit = guard.authorize("10.20.0.5", 80)
        # Bypasses request(): even then httpx's own userinfo-to-Basic-auth
        # conversion must not reach the wire.
        request = client._client.build_request(
            "GET", "http://admin:admin@10.20.0.5/", extensions={"sussus_permit": permit}
        )
        with pytest.raises(PermitError, match="credentials"):
            await client._client.send(request)
        assert backend.http_requests == []


class TestStateless:
    async def test_set_cookie_is_never_replayed_on_later_requests(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers=[
                    ("Set-Cookie", "session=SECRET-OF-WWW; Path=/"),
                    ("Set-Cookie", "pref=1"),
                ],
            )

        backend = FakeBackend(
            dns={"www.lab.test": ["10.20.0.8"], "shop.lab.test": ["10.20.0.8"]}, handler=handler
        )
        guard = make_guard(["10.20.0.0/24", "www.lab.test", "shop.lab.test"])
        client = GuardedHttpClient(make_net(guard, backend), UA)

        first = await client.get("http://www.lab.test/", check="a")
        await client.get("http://www.lab.test/again", check="a")  # same vhost
        await client.get("http://shop.lab.test:8080/other", check="b")  # other vhost and port
        await client.get("http://10.20.0.8/", check="c")  # bare IP
        await client.get("https://shop.lab.test/", check="d")  # other scheme

        assert len(backend.http_requests) == 5
        assert [r.headers.get("cookie") for r in backend.http_requests] == [None] * 5
        # The response is still reported in full to the caller.
        assert first.header_values("set-cookie") == ["session=SECRET-OF-WWW; Path=/", "pref=1"]

    async def test_cookie_set_by_a_redirect_is_not_sent_to_the_next_hop(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return httpx.Response(
                    302, headers={"Location": "/admin", "Set-Cookie": "role=admin"}
                )
            return httpx.Response(200, text="admin")

        backend = FakeBackend(handler=handler)
        result = await client_for(backend).get("http://10.20.0.8/")

        assert [r.url.path for r in backend.http_requests] == ["/", "/admin"]
        assert all("cookie" not in r.headers for r in backend.http_requests)
        assert result.status == 200

    async def test_every_request_asks_for_its_connection_to_be_closed(self) -> None:
        # A kept-alive TLS connection would be reused for another vhost on the
        # same IP, with the SNI of the first one.
        backend = FakeBackend(dns={"www.lab.test": ["10.20.0.8"]})
        client = client_for(backend)
        await client.get("https://www.lab.test/")
        await client.request("HEAD", "https://10.20.0.8/")
        await client.request("OPTIONS", "http://10.20.0.8:8080/")
        assert [r.headers.get_list("connection") for r in backend.http_requests] == [["close"]] * 3


class TestLocationIsParsedByUs:
    @pytest.mark.parametrize(
        ("location", "reason"),
        [
            ("http://10.20.0.5\t/x", "INVALID_URL"),
            ("http://010.020.0.5/", "INVALID_URL"),
            ("http://[v1.fe80]/", "INVALID_URL"),
            ("http://www.lab.test:80:80/", "INVALID_URL"),
            ("https://www.lab.test:port/login", "INVALID_URL"),
            ("HTTP:////b[", "INVALID_URL"),  # httpx raises a bare ValueError here
            ("https:10.20.0.6", "INVALID_URL"),  # https URL without a host
            ("mailto:admin@lab.test", "UNSUPPORTED_SCHEME"),
            ("javascript:void(0)", "UNSUPPORTED_SCHEME"),
            ("tel:+4712345678", "UNSUPPORTED_SCHEME"),
            ("about:blank", "UNSUPPORTED_SCHEME"),
        ],
    )
    @pytest.mark.parametrize("method", ["GET", "HEAD"])
    async def test_odd_location_is_a_blocked_redirect_not_an_error(
        self, location: str, reason: str, method: str, tmp_path: Path
    ) -> None:
        backend = FakeBackend(
            dns={"www.lab.test": ["10.20.0.8"]}, handler=lambda r: redirect_to(location)
        )
        client, audit, limiter = audited(backend, tmp_path / "audit.jsonl")
        with audit:
            result = await client.request(method, "http://10.20.0.5/", check="chk")

        assert result.status == 302
        assert result.header("location") == location
        assert result.blocked_redirect is not None
        assert result.blocked_redirect.reason == reason
        assert backend.contacted_hosts == {"10.20.0.5"}
        assert len(backend.http_requests) == 1
        assert backend.lookups == []
        # The host answered: that is a success for the breaker, not a failure.
        assert limiter.outcomes == [("success", "10.20.0.5")]
        assert events(tmp_path / "audit.jsonl", "http_request") == [
            {
                "method": method,
                "url": "http://10.20.0.5/",
                "ip": "10.20.0.5",
                "port": 80,
                "status": 302,
                "check": "chk",
            }
        ]
        (blocked,) = events(tmp_path / "audit.jsonl", "http_redirect_blocked")
        assert blocked["reason"] == reason
        assert blocked["from"] == "http://10.20.0.5/"

    async def test_unparsable_location_never_degrades_the_host(self) -> None:
        backend = FakeBackend(handler=lambda r: redirect_to("http://010.020.0.5/"))
        client, limiter = spied(backend)
        for _ in range(13):  # 3 failures x 4 trips = 12 would mark the host degraded
            result = await client.get("http://10.20.0.5/")
            assert result.status == 302
        assert not limiter.is_degraded("10.20.0.5")
        assert limiter.outcomes == [("success", "10.20.0.5")] * 13
        assert len(backend.http_requests) == 13

    @pytest.mark.parametrize("method", ["GET", "OPTIONS"])
    async def test_odd_location_without_following_is_returned_and_audited(
        self, method: str, tmp_path: Path
    ) -> None:
        backend = FakeBackend(handler=lambda r: redirect_to("mailto:a@lab.test"))
        client, audit, _ = audited(backend, tmp_path / "audit.jsonl")
        with audit:
            result = await client.request(method, "http://10.20.0.5/", follow_redirects=False)
        assert result.status == 302
        assert result.header("location") == "mailto:a@lab.test"
        assert result.blocked_redirect is None
        assert len(backend.http_requests) == 1
        assert len(events(tmp_path / "audit.jsonl", "http_request")) == 1

    @pytest.mark.parametrize(
        "location",
        [
            "http://10.20.0.6\\.evil.test/",
            "http://a%20b.test/",
            "http://[fe80::1%25eth0]/",
            "http://www.lab.test./",
            "http://-lab.test/",
            "http://" + "a" * 64 + ".test/",
        ],
    )
    async def test_malformed_hostname_in_location_is_never_resolved(self, location: str) -> None:
        backend = FakeBackend(handler=lambda r: redirect_to(location))
        result = await client_for(backend).get("http://10.20.0.5/")
        assert result.blocked_redirect is not None
        assert result.blocked_redirect.reason == "INVALID_URL"
        assert backend.lookups == []
        assert len(backend.http_requests) == 1

    async def test_conflicting_location_headers_are_not_followed(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                302,
                headers=[("Location", "http://10.20.0.6/a"), ("Location", "http://10.20.0.7/b")],
            )

        backend = FakeBackend(handler=handler)
        result = await client_for(backend).get("http://10.20.0.5/")
        assert result.blocked_redirect is not None
        assert result.blocked_redirect.reason == "INVALID_URL"
        assert result.header_values("location") == ["http://10.20.0.6/a", "http://10.20.0.7/b"]
        assert backend.contacted_hosts == {"10.20.0.5"}

    async def test_same_scheme_hostless_location_stays_on_the_host(self, tmp_path: Path) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return redirect_to("http:10.20.0.6")
            return httpx.Response(200, text="ok")

        backend = FakeBackend(handler=handler)
        client, audit, _ = audited(backend, tmp_path / "audit.jsonl")
        with audit:
            result = await client.get("http://10.20.0.5/")
        assert result.status == 200
        assert [str(r.url) for r in backend.http_requests] == [
            "http://10.20.0.5/",
            "http://10.20.0.5/10.20.0.6",
        ]
        assert len(events(tmp_path / "audit.jsonl", "http_request")) == 2

    async def test_scope_blocked_redirect_is_audited(self, tmp_path: Path) -> None:
        backend = FakeBackend(handler=lambda r: redirect_to("http://8.8.8.8/x"))
        client, audit, _ = audited(backend, tmp_path / "audit.jsonl")
        with audit:
            result = await client.get("http://10.20.0.5/", check="chk")
        assert result.blocked_redirect is not None
        assert events(tmp_path / "audit.jsonl", "http_redirect_blocked") == [
            {
                "from": "http://10.20.0.5/",
                "location": "http://8.8.8.8/x",
                "reason": "DENIED_NOT_IN_SCOPE",
                "check": "chk",
            }
        ]


class TestEveryRequestIsAuditedOnce:
    async def test_success_and_followed_redirect(self, tmp_path: Path) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "10.20.0.5":
                return redirect_to("https://10.20.0.6:8443/next")
            return httpx.Response(200, text="ok")

        backend = FakeBackend(handler=handler)
        client, audit, _ = audited(backend, tmp_path / "audit.jsonl")
        with audit:
            result = await client.get("http://10.20.0.5/", check="chk")
        assert result.status == 200
        assert events(tmp_path / "audit.jsonl", "http_request") == [
            {
                "method": "GET",
                "url": "http://10.20.0.5/",
                "ip": "10.20.0.5",
                "port": 80,
                "status": 302,
                "check": "chk",
            },
            {
                "method": "GET",
                "url": "https://10.20.0.6:8443/next",
                "ip": "10.20.0.6",
                "port": 8443,
                "status": 200,
                "check": "chk",
            },
        ]

    @pytest.mark.parametrize(
        ("error", "breaker"),
        [
            (httpx.ConnectTimeout("timed out"), [("failure", "10.20.0.5")]),
            (httpx.ReadTimeout("timed out"), [("failure", "10.20.0.5")]),
            (httpx.ReadError("connection reset"), [("failure", "10.20.0.5")]),
            (httpx.ConnectError("no route to host"), [("failure", "10.20.0.5")]),
            (httpx.RemoteProtocolError("server disconnected"), [("failure", "10.20.0.5")]),
            (ConnectionResetError(104, "reset"), [("failure", "10.20.0.5")]),
            # Our own mistakes and local conditions say nothing about the host.
            (httpx.LocalProtocolError("illegal header"), []),
            (httpx.PoolTimeout("pool busy"), []),
            (httpx.DecodingError("bad encoding"), []),
            (RuntimeError("bug in a transport"), []),
        ],
    )
    async def test_failed_request_is_audited_whatever_the_error(
        self, error: Exception, breaker: list[tuple[str, str]], tmp_path: Path
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise error

        backend = FakeBackend(handler=handler)
        client, audit, limiter = audited(backend, tmp_path / "audit.jsonl")
        with audit, pytest.raises(type(error)):
            await client.get("http://10.20.0.5:8080/x", check="chk")
        assert len(backend.http_requests) == 1
        assert events(tmp_path / "audit.jsonl", "http_request") == [
            {
                "method": "GET",
                "url": "http://10.20.0.5:8080/x",
                "ip": "10.20.0.5",
                "port": 8080,
                "check": "chk",
                "error": type(error).__name__,
            }
        ]
        assert limiter.outcomes == breaker

    async def test_undecodable_body_is_returned_raw_and_audited(self, tmp_path: Path) -> None:
        # The server ignores "Accept-Encoding: identity" and sends garbage
        # labelled gzip. This used to raise DecodingError without an audit record.
        backend = FakeBackend(
            handler=lambda r: httpx.Response(
                200, headers={"Content-Encoding": "gzip"}, stream=Chunks(b"this is not gzip")
            )
        )
        client, audit, _ = audited(backend, tmp_path / "audit.jsonl")
        with audit:
            result = await client.get("http://10.20.0.5/", check="chk")
        assert result.body == b"this is not gzip"
        assert result.header("content-encoding") == "gzip"
        assert [r["status"] for r in events(tmp_path / "audit.jsonl", "http_request")] == [200]

    async def test_cancelled_request_is_audited(self, tmp_path: Path) -> None:
        body = Hangs()
        backend = FakeBackend(handler=lambda r: httpx.Response(200, stream=body))
        client, audit, limiter = audited(backend, tmp_path / "audit.jsonl")
        with audit:
            task = asyncio.create_task(client.get("http://10.20.0.5/", check="chk"))
            await asyncio.wait_for(body.reached.wait(), 5)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert len(backend.http_requests) == 1
        (record,) = events(tmp_path / "audit.jsonl", "http_request")
        assert record["error"] == "CancelledError"
        assert limiter.outcomes == []  # being stopped by the operator is not a host failure

    async def test_request_refused_by_the_transport_is_audited_too(self, tmp_path: Path) -> None:
        # Port 8080 is authorised, but the pinned request is tampered with on
        # the way down. The permit check stops it, and the attempt is on record.
        backend = FakeBackend()
        client, audit, _ = audited(backend, tmp_path / "audit.jsonl")
        original = client._build_request

        def tampered(*args: Any, **kwargs: Any) -> httpx.Request:
            request = original(*args, **kwargs)
            request.url = request.url.copy_with(host="8.8.8.8")
            return request

        client._build_request = tampered  # type: ignore[method-assign]
        with audit, pytest.raises(PermitError):
            await client.get("http://10.20.0.5:8080/")
        assert backend.http_requests == []
        (record,) = events(tmp_path / "audit.jsonl", "http_request")
        assert record["error"] == "PermitError"

    async def test_nothing_is_audited_when_nothing_was_sent(self, tmp_path: Path) -> None:
        backend = FakeBackend()
        client, audit, _ = audited(backend, tmp_path / "audit.jsonl")
        with audit:
            with pytest.raises(OutOfScopeError):
                await client.get("http://8.8.8.8/")
            with pytest.raises(ValueError, match="scheme"):
                await client.get("gopher://10.20.0.5/")
        assert backend.http_requests == []
        assert events(tmp_path / "audit.jsonl", "http_request") == []


class Slow(httpx.AsyncByteStream):
    """A body that goes on after its first chunk, until ``ends`` says how."""

    def __init__(self, first: bytes, ends: Exception | None = None) -> None:
        self._first, self._ends = first, ends
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield self._first
        if self._ends is not None:
            raise self._ends
        while True:
            await asyncio.sleep(0.01)
            yield b"."

    async def aclose(self) -> None:
        self.closed = True


class TestEnough:
    """A start page is read to 1 MB for what stands at its end, but one that never ends (a
    camera's picture) or is slow must not be lost for it."""

    @pytest.fixture(autouse=True)
    def fast(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("sussus.net.http.REST_TIMEOUT", 0.2)

    @pytest.mark.parametrize(
        "ends", [None, httpx.RemoteProtocolError("incomplete"), httpx.ReadTimeout("silent")]
    )
    async def test_what_was_read_is_kept(self, ends: Exception | None) -> None:
        body = Slow(b"<title>Example</title>", ends)
        backend = FakeBackend(handler=lambda r: httpx.Response(200, stream=body))
        client, limiter = spied(backend, total_timeout=30)
        async with asyncio.timeout(5):
            result = await client.request("GET", "http://10.20.0.5/", enough=20)
        assert result.body.startswith(b"<title>Example</title>") and result.truncated
        assert body.closed and [outcome for outcome, _ in limiter.outcomes] == ["success"]

    async def test_a_page_with_less_is_waited_for_as_before(self) -> None:
        backend = FakeBackend(handler=lambda r: httpx.Response(200, stream=Slow(b"<title>")))
        client, limiter = spied(backend, total_timeout=0.3)
        with pytest.raises(HttpDeadlineError):
            await client.request("GET", "http://10.20.0.5/", enough=10_000)
        assert [outcome for outcome, _ in limiter.outcomes] == ["failure"]

    async def test_the_total_deadline_is_never_moved_back(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("sussus.net.http.REST_TIMEOUT", 60)
        backend = FakeBackend(handler=lambda r: httpx.Response(200, stream=Slow(b"<title>")))
        client, _ = spied(backend, total_timeout=0.2)
        async with asyncio.timeout(5):
            result = await client.request("GET", "http://10.20.0.5/", enough=5)
        assert result.truncated

    async def test_a_whole_answer_is_whole(self) -> None:
        backend = FakeBackend(handler=lambda r: httpx.Response(200, stream=Chunks(b"ab", b"cd")))
        client, _ = spied(backend)
        result = await client.request("GET", "http://10.20.0.5/", enough=1)
        assert (result.body, result.truncated) == (b"abcd", False)

    async def test_being_stopped_is_no_answer(self) -> None:
        backend = FakeBackend(handler=lambda r: httpx.Response(200, stream=Slow(b"<title>")))
        client, _ = spied(backend)
        task = asyncio.create_task(client.request("GET", "http://10.20.0.5/", enough=1))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


class TestBodyCap:
    async def test_cap_bounds_memory_when_the_server_compresses_anyway(self) -> None:
        # The client asks for "identity"; a hostile server answers with gzip
        # regardless: about 32 KiB on the wire that inflates to 32 MiB.
        compressor = zlib.compressobj(9, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
        bomb = compressor.compress(bytes(32 * 1024 * 1024)) + compressor.flush()
        assert 1024 < len(bomb) < 64 * 1024
        backend = FakeBackend(
            handler=lambda r: httpx.Response(
                200, headers={"Content-Encoding": "gzip"}, stream=Chunks(bomb)
            )
        )
        client = client_for(backend)

        tracemalloc.start()
        try:
            result = await client.get("http://10.20.0.5/", max_body=1024)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert backend.http_requests[0].headers.get_list("accept-encoding") == ["identity"]
        assert result.body == bomb[:1024]  # raw bytes, never inflated
        assert result.truncated
        assert result.header("content-encoding") == "gzip"
        # Without a bound the 32 MiB inflated chunk is held (and copied) in memory.
        assert peak < 4 * 1024 * 1024, f"peak {peak / 2**20:.1f} MiB for a 1 KiB cap"

    @pytest.mark.parametrize(
        ("chunks", "cap", "length", "truncated"),
        [
            ((b"A" * 1024, b"B" * 1024, b"C" * 1024), 1024, 1024, True),  # more was pending
            ((b"A" * 1024, b"B" * 1024, b"C" * 1024, b"D" * 1024), 2048, 2048, True),
            ((b"A" * 1024,), 1024, 1024, False),  # exactly the cap, and complete
            ((b"A" * 1024, b""), 1024, 1024, False),
            ((b"A" * 512, b"B" * 512), 1024, 1024, False),
            ((b"A" * 1000, b"B" * 100), 1024, 1024, True),
            ((b"A" * 5000,), 1024, 1024, True),
            ((b"A" * 10,), 1024, 10, False),
            ((b"A",), 0, 0, True),
            ((), 0, 0, False),
        ],
    )
    async def test_truncated_flag_is_exact(
        self, chunks: tuple[bytes, ...], cap: int, length: int, truncated: bool
    ) -> None:
        backend = FakeBackend(handler=lambda r: httpx.Response(200, stream=Chunks(*chunks)))
        result = await client_for(backend).get("http://10.20.0.5/", max_body=cap)
        assert len(result.body) == length
        assert result.body == b"".join(chunks)[:cap]
        assert result.truncated is truncated

    async def test_reading_stops_at_the_cap(self) -> None:
        delivered: list[int] = []

        class Endless(httpx.AsyncByteStream):
            async def __aiter__(self) -> AsyncIterator[bytes]:
                while True:
                    delivered.append(1)
                    yield b"A" * 1024

        backend = FakeBackend(handler=lambda r: httpx.Response(200, stream=Endless()))
        result = await client_for(backend).get("http://10.20.0.5/", max_body=4096)
        assert len(result.body) == 4096
        assert result.truncated
        assert len(delivered) == 5  # the cap, plus the one chunk that proves there is more

    async def test_negative_cap_is_rejected(self) -> None:
        backend = FakeBackend()
        with pytest.raises(ValueError, match="max_body"):
            await client_for(backend).get("http://10.20.0.5/", max_body=-1)
        assert backend.http_requests == []


class TestCallerHeaders:
    @pytest.mark.parametrize(
        "name",
        [
            "user-agent",
            "USER-AGENT",
            "User-Agent",
            "host",
            "Host",
            "accept-encoding",
            "Authorization",
            "proxy-authorization",
            "X-HTTP-Method-Override",
            "X-Method-Override",
            "X-Forwarded-For",
            "Connection",
            "Content-Length",
            "Transfer-Encoding",
            "Upgrade",
            "Cookie2",
            "Cookie ",
            "Accept\r\nX-Injected",
            "",
            # The Kelvin sign lower-cases to "k": these compare equal to
            # "cookie", but cannot be written to the wire.
            "COO\N{KELVIN SIGN}IE",
            "coo\N{KELVIN SIGN}ie",
        ],
    )
    async def test_header_outside_the_allow_list_is_refused_before_any_traffic(
        self, name: str
    ) -> None:
        backend = FakeBackend(dns={"www.lab.test": ["10.20.0.8"]})
        with pytest.raises(ValueError, match="may not be set"):
            await client_for(backend).request("GET", "http://www.lab.test/", headers={name: "x"})
        assert backend.http_requests == []
        assert backend.lookups == []

    @pytest.mark.parametrize("name", sorted(CALLER_HEADERS))
    async def test_allow_listed_header_is_sent_whatever_its_case(self, name: str) -> None:
        backend = FakeBackend()
        client = client_for(backend)
        for spelling in (name, name.upper(), name.title()):
            await client.request("GET", "http://10.20.0.5/", headers={spelling: "value-1"})
        assert [r.headers.get_list(name) for r in backend.http_requests] == [["value-1"]] * 3

    def test_the_allow_list_is_the_one_the_owner_approved(self) -> None:
        assert (
            frozenset(
                {
                    "origin",
                    "accept",
                    "accept-language",
                    "range",
                    "referer",
                    "cookie",
                    "if-modified-since",
                    "if-none-match",
                    "cache-control",
                    "pragma",
                    "x-requested-with",
                }
            )
            == CALLER_HEADERS
        )

    async def test_our_own_headers_appear_exactly_once(self) -> None:
        backend = FakeBackend(dns={"www.lab.test": ["10.20.0.8"]})
        await client_for(backend).request(
            "GET",
            "http://www.lab.test:8080/",
            headers={"accept": "text/html", "COOKIE": "sid=1", "Range": "bytes=0-99"},
        )
        (request,) = backend.http_requests
        assert request.headers.get_list("host") == ["www.lab.test:8080"]
        assert request.headers.get_list("user-agent") == [UA]
        assert request.headers.get_list("accept-encoding") == ["identity"]
        assert request.headers.get_list("connection") == ["close"]
        assert request.headers.get_list("accept") == ["text/html"]  # replaces our "*/*"
        assert request.headers.get_list("cookie") == ["sid=1"]
        assert request.headers.get_list("range") == ["bytes=0-99"]
        assert len(request.headers.raw) == 7

    async def test_default_headers_without_caller_headers(self) -> None:
        backend = FakeBackend()
        await client_for(backend).get("http://10.20.0.5/")
        (request,) = backend.http_requests
        assert sorted((k.lower(), v) for k, v in request.headers.items()) == [
            ("accept", "*/*"),
            ("accept-encoding", "identity"),
            ("connection", "close"),
            ("host", "10.20.0.5"),
            ("user-agent", UA),
        ]

    async def test_same_header_in_two_spellings_is_refused(self) -> None:
        backend = FakeBackend()
        with pytest.raises(ValueError, match="more than once"):
            await client_for(backend).request(
                "GET", "http://10.20.0.5/", headers={"Accept": "a/a", "accept": "b/b"}
            )
        assert backend.http_requests == []

    @pytest.mark.parametrize(
        "value",
        [
            "sid=1\r\nX-Injected: 1",
            "sid=1\nX-Injected: 1",
            "sid=1\rX-Injected: 1",
            "sid=\x00",
            "sid=\x7f",
            "sid=\x0b",
            "sid=å",
            "sid=\u2028",
        ],
    )
    async def test_header_value_with_control_characters_is_refused(self, value: str) -> None:
        backend = FakeBackend()
        with pytest.raises(ValueError, match="forbidden characters") as excinfo:
            await client_for(backend).request("GET", "http://10.20.0.5/", headers={"Cookie": value})
        assert "X-Injected" not in str(excinfo.value)  # the value is not repeated
        assert backend.http_requests == []

    @pytest.mark.parametrize("value", [" sid=1", "sid=1 ", "sid=1\t", "\tsid=1", " ", "\t"])
    async def test_header_value_with_a_blank_at_either_end_is_refused_before_any_traffic(
        self, value: str
    ) -> None:
        # The wire encoder refuses these, but only once the connection to the
        # target is open: a handshake for a request that can never be sent.
        backend = FakeBackend(dns={"www.lab.test": ["10.20.0.8"]})
        with pytest.raises(ValueError, match="forbidden characters"):
            await client_for(backend).request(
                "GET", "http://www.lab.test/", headers={"Cookie": value}
            )
        assert backend.http_requests == []
        assert backend.lookups == []

    async def test_inner_blanks_and_an_empty_value_are_still_sent(self) -> None:
        backend = FakeBackend()
        await client_for(backend).request(
            "GET", "http://10.20.0.5/", headers={"Accept": "a/b,\tc/d ; q=1", "Pragma": ""}
        )
        (request,) = backend.http_requests
        assert request.headers["accept"] == "a/b,\tc/d ; q=1"
        assert request.headers["pragma"] == ""

    def test_no_accepted_value_is_one_the_wire_encoder_refuses(self) -> None:
        # h11 is what writes the request to the socket. Whatever it refuses
        # fails after connecting, so our own check must never be the looser one.
        h11 = pytest.importorskip("h11")
        accepted = 0
        for char in map(chr, range(0x100)):
            for value in (char, char + "a", "a" + char, "a" + char + "a", char * 2):
                if not _clean_header_value(value):
                    continue
                accepted += 1
                h11.Request(
                    method="GET",
                    target="/",
                    headers=[("Host", "10.20.0.5"), ("User-Agent", value), ("Cookie", value)],
                )
        assert _clean_header_value("")
        assert accepted > 300  # the check has not turned into "refuse everything"

    @pytest.mark.parametrize(
        "user_agent",
        [
            "",
            "Sussus\r\nX-Injected: 1",
            "Sussus\x00",
            "Sår",
            " Sussus/test",
            "Sussus/test ",
            "Sussus/test\t",
            "\tSussus/test",
            " ",
        ],
    )
    def test_user_agent_must_be_header_safe(self, user_agent: str) -> None:
        with pytest.raises(ValueError, match="User-Agent"):
            GuardedHttpClient(make_net(make_guard(IN_SCOPE), FakeBackend()), user_agent)

    @pytest.mark.parametrize(
        ("start", "location", "kept"),
        [
            ("http://10.20.0.5/", "/login", True),  # same host and port
            ("http://10.20.0.5/", "http://10.20.0.5:80/login", True),  # port written out
            ("http://10.20.0.5/", "http://10.20.0.6/", False),  # other host
            ("http://10.20.0.5/", "http://10.20.0.5:8080/", False),  # other port
            ("http://10.20.0.5/", "https://10.20.0.5/", False),  # https means port 443
            ("http://www.lab.test/", "http://10.20.0.8/", False),  # same machine, other name
            ("http://10.20.0.8/", "http://www.lab.test/", False),
            ("http://www.lab.test/", "http://WWW.LAB.TEST/x", True),
            # Same host and port, other scheme: a cookie given for https must
            # not be moved onto a clear-text connection by the target.
            ("https://10.20.0.5:8443/", "http://10.20.0.5:8443/x", False),
            ("http://10.20.0.5:8443/", "https://10.20.0.5:8443/x", False),
            ("https://www.lab.test/", "http://www.lab.test:443/x", False),
            ("https://10.20.0.5:8443/", "/x", True),
            ("https://10.20.0.5:8443/", "HTTPS://10.20.0.5:8443/x", True),
        ],
    )
    async def test_caller_headers_go_to_the_first_host_and_port_only(
        self, start: str, location: str, kept: bool
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if len(backend.http_requests) == 1:
                return redirect_to(location)
            return httpx.Response(200)

        backend = FakeBackend(dns={"www.lab.test": ["10.20.0.8"]}, handler=handler)
        result = await client_for(backend).request(
            "GET", start, headers={"Cookie": "sid=SECRET", "Referer": "http://10.20.0.5/a"}
        )
        assert result.status == 200
        first, second = backend.http_requests
        assert first.headers["cookie"] == "sid=SECRET"
        assert second.headers.get("cookie") == ("sid=SECRET" if kept else None)
        assert second.headers.get("referer") == ("http://10.20.0.5/a" if kept else None)
        # Our own headers go to every hop.
        assert second.headers.get_list("user-agent") == [UA]
        assert second.headers.get_list("accept") == ["*/*"]

    async def test_caller_headers_return_only_with_a_hop_back_to_the_first_origin(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return redirect_to("http://10.20.0.6/b")
            if request.url.path == "/b":
                return redirect_to("http://10.20.0.5/c")
            return httpx.Response(200)

        backend = FakeBackend(handler=handler)
        await client_for(backend).request("GET", "http://10.20.0.5/", headers={"Cookie": "sid=1"})
        assert [(r.url.host, r.headers.get("cookie")) for r in backend.http_requests] == [
            ("10.20.0.5", "sid=1"),
            ("10.20.0.6", None),
            ("10.20.0.5", "sid=1"),
        ]


class TestCircuitBreaker:
    async def test_refused_connections_do_not_degrade_the_host(self, tmp_path: Path) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.port is None:
                return httpx.Response(200)
            return refused(request)

        backend = FakeBackend(handler=handler)
        client, audit, limiter = audited(backend, tmp_path / "audit.jsonl")
        with audit:
            for port in range(8000, 8013):  # 3 failures x 4 trips = 12 would degrade it
                with pytest.raises(httpx.ConnectError):
                    await client.get(f"http://10.20.0.5:{port}/")
            # A closed port is an answer. The open port is still scanned.
            assert not limiter.is_degraded("10.20.0.5")
            assert (await client.get("http://10.20.0.5/")).status == 200
        assert limiter.outcomes == [("success", "10.20.0.5")] * 14
        records = events(tmp_path / "audit.jsonl", "http_request")
        assert [r.get("refused") for r in records] == [True] * 13 + [None]
        assert records[0]["error"] == "ConnectError"
        assert records[0]["port"] == 8000

    async def test_refusal_given_as_explicit_cause_is_recognised(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused") from ConnectionRefusedError(111, "refused")

        client, limiter = spied(FakeBackend(handler=handler))
        with pytest.raises(httpx.ConnectError):
            await client.get("http://10.20.0.5:8080/")
        assert limiter.outcomes == [("success", "10.20.0.5")]

    async def test_other_connect_errors_still_count(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("unreachable") from OSError(113, "No route to host")

        client, limiter = spied(FakeBackend(handler=handler))
        for _ in range(3):
            with pytest.raises(httpx.ConnectError):
                await client.get("http://10.20.0.5:8080/")
        assert limiter.outcomes == [("failure", "10.20.0.5")] * 3

    async def test_a_refusal_the_caller_is_handling_is_not_this_requests_refusal(
        self, tmp_path: Path
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return refused(request) if request.url.port == 8443 else unreachable(request)

        backend = FakeBackend(handler=handler)
        client, audit, limiter = audited(backend, tmp_path / "audit.jsonl")
        with audit, pytest.raises(httpx.ConnectError):
            try:
                await client.get("https://10.20.0.5:8443/")  # closed port
            except httpx.ConnectError:
                # A check falling back to another port while it still handles
                # the refusal. That port is not refused: there is no route.
                await client.get("http://10.20.0.5:8080/")

        assert limiter.outcomes == [("success", "10.20.0.5"), ("failure", "10.20.0.5")]
        first, second = events(tmp_path / "audit.jsonl", "http_request")
        assert first["refused"] is True
        assert second["error"] == "ConnectError"
        assert "refused" not in second

    async def test_an_unrelated_refusal_being_handled_does_not_hide_a_failure(self) -> None:
        client, limiter = spied(FakeBackend(handler=unreachable))
        try:
            raise ConnectionRefusedError(111, "what a plain TCP connect raises")
        except ConnectionRefusedError:
            for _ in range(3):
                with pytest.raises(httpx.ConnectError):
                    await client.get("http://10.20.0.5:8080/")
        assert limiter.outcomes == [("failure", "10.20.0.5")] * 3

    async def test_same_while_a_refusal_passes_through_a_finally_block(self) -> None:
        client, limiter = spied(FakeBackend(handler=unreachable))
        with pytest.raises(httpx.ConnectError):
            try:
                raise ConnectionRefusedError(111, "refused")
            finally:
                await client.get("http://10.20.0.5:8080/")
        assert limiter.outcomes == [("failure", "10.20.0.5")]

    async def test_a_real_refusal_is_still_recognised_inside_an_except_block(self) -> None:
        client, limiter = spied(FakeBackend(handler=refused))
        try:
            raise ConnectionRefusedError(111, "an earlier refusal")
        except ConnectionRefusedError:
            with pytest.raises(httpx.ConnectError):
                await client.get("http://10.20.0.5:8080/")
        try:
            await client.get("http://10.20.0.5:8081/")
        except httpx.ConnectError:
            with pytest.raises(httpx.ConnectError):
                await client.get("http://10.20.0.5:8082/")
        assert limiter.outcomes == [("success", "10.20.0.5")] * 3

    @pytest.mark.parametrize(
        "alert",
        [
            # TLS 1.3: the handshake completes, the alert comes with the first read
            # and leaves httpx unwrapped (seen against an mTLS loopback server).
            ssl.SSLError(1, "[SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] tlsv13 alert"),
            # TLS 1.2: the alert ends the handshake, and httpx wraps it.
            httpx.ConnectError("handshake"),
        ],
    )
    async def test_a_tls_alert_is_an_answer(self, alert: BaseException, tmp_path: Path) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if isinstance(alert, httpx.ConnectError):
                raise httpx.ConnectError("handshake") from ssl.SSLError(
                    1, "[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] ssl/tls alert handshake failure"
                )
            raise alert

        client, audit, limiter = audited(FakeBackend(handler=handler), tmp_path / "audit.jsonl")
        with audit:
            for _ in range(13):  # 3 failures x 4 trips = 12 would degrade it
                with pytest.raises(
                    OSError if isinstance(alert, ssl.SSLError) else httpx.ConnectError
                ):
                    await client.get("https://10.20.0.5:8501/")
        assert not limiter.is_degraded("10.20.0.5")
        assert limiter.outcomes == [("success", "10.20.0.5")] * 13
        records = events(tmp_path / "audit.jsonl", "http_request")
        assert {r.get("tls_alert") for r in records} == {True}
        assert "refused" not in records[0]

    @pytest.mark.parametrize(
        "lost",
        [
            ssl.SSLEOFError(8, "EOF occurred in violation of protocol"),
            ssl.SSLSyscallError(5, "syscall"),
        ],
    )
    async def test_a_handshake_cut_off_still_counts(self, lost: ssl.SSLError) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("handshake") from lost

        client, limiter = spied(FakeBackend(handler=handler))
        for _ in range(3):
            with pytest.raises(httpx.ConnectError):
                await client.get("https://10.20.0.5:8501/")
        assert limiter.outcomes == [("failure", "10.20.0.5")] * 3

    @pytest.mark.parametrize("expired", [httpx.ReadTimeout, httpx.ConnectTimeout])
    async def test_a_tls_read_that_times_out_still_counts(
        self, expired: type[httpx.TimeoutException]
    ) -> None:
        # The chain anyio leaves when a TLS read is cancelled by a timeout.
        def handler(request: httpx.Request) -> httpx.Response:
            try:
                try:
                    try:
                        raise ssl.SSLWantReadError(2, "The operation did not complete")
                    except ssl.SSLWantReadError:
                        raise asyncio.CancelledError from None
                except asyncio.CancelledError as exc:
                    raise TimeoutError from exc
            except TimeoutError as exc:
                raise expired("timed out") from exc

        client, limiter = spied(FakeBackend(handler=handler))
        for _ in range(3):
            with pytest.raises(httpx.TimeoutException):
                await client.get("https://10.20.0.5:8501/")
        assert limiter.outcomes == [("failure", "10.20.0.5")] * 3

    async def test_a_want_read_without_a_timeout_is_no_alert_either(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadError("read") from ssl.SSLWantReadError(2, "did not complete")

        client, limiter = spied(FakeBackend(handler=handler))
        with pytest.raises(httpx.ReadError):
            await client.get("https://10.20.0.5:8501/")
        assert limiter.outcomes == [("failure", "10.20.0.5")]

    async def test_a_tls_alert_the_caller_is_handling_is_not_this_requests_answer(self) -> None:
        client, limiter = spied(FakeBackend(handler=unreachable))
        try:
            raise ssl.SSLError(1, "an earlier alert")
        except ssl.SSLError:
            with pytest.raises(httpx.ConnectError):
                await client.get("http://10.20.0.5:8080/")
        assert limiter.outcomes == [("failure", "10.20.0.5")]

    async def test_a_message_saying_refused_is_not_enough(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectTimeout("Connection refused")

        client, limiter = spied(FakeBackend(handler=handler))
        with pytest.raises(httpx.ConnectTimeout):
            await client.get("http://10.20.0.5:8080/")
        assert limiter.outcomes == [("failure", "10.20.0.5")]


class TestPorts:
    @pytest.mark.parametrize(
        "url",
        ["http://10.20.0.5:0/zero", "https://10.20.0.5:0/", "http://www.lab.test:0/"],
    )
    async def test_port_zero_is_rejected_before_any_traffic(self, url: str) -> None:
        backend = FakeBackend(dns={"www.lab.test": ["10.20.0.8"]})
        with pytest.raises(ValueError, match="port"):
            await client_for(backend).get(url)
        assert backend.http_requests == []
        assert backend.lookups == []

    @pytest.mark.parametrize("port", ["65536", "99999", "-1"])
    async def test_port_out_of_range_is_rejected(self, port: str) -> None:
        backend = FakeBackend()
        with pytest.raises(ValueError):  # refused by httpx's parser or by our own check
            await client_for(backend).get(f"http://10.20.0.5:{port}/")
        assert backend.http_requests == []

    @pytest.mark.parametrize(
        "location", ["http://10.20.0.5:0/", "http://10.20.0.6:0/x", "http://10.20.0.6:99999/"]
    )
    async def test_redirect_to_an_invalid_port_is_blocked(self, location: str) -> None:
        backend = FakeBackend(handler=lambda r: redirect_to(location))
        result = await client_for(backend).get("http://10.20.0.5/")
        assert result.status == 302
        assert result.blocked_redirect is not None
        assert result.blocked_redirect.reason == "INVALID_URL"
        assert len(backend.http_requests) == 1

    async def test_transport_does_not_take_port_zero_for_the_default_port(self) -> None:
        backend = FakeBackend()
        guard = make_guard(IN_SCOPE)
        client = GuardedHttpClient(make_net(guard, backend), UA)
        permit = guard.authorize("10.20.0.5", 80)
        request = client._client.build_request(
            "GET", "http://10.20.0.5:0/", extensions={"sussus_permit": permit}
        )
        with pytest.raises(PermitError, match="does not match"):
            await client._client.send(request)
        assert backend.http_requests == []

    async def test_explicit_default_port_is_the_default_port(self) -> None:
        backend = FakeBackend()
        client = client_for(backend)
        assert (await client.get("http://10.20.0.5:80/")).status == 200
        assert (await client.get("https://10.20.0.5:443/")).status == 200
        assert (await client.get("http://10.20.0.5:443/")).status == 200
        assert [r.extensions["sussus_permit"].port for r in backend.http_requests] == [80, 443, 443]


class TestOneNameForLookupHostAndSni:
    @pytest.mark.parametrize(
        ("url", "ascii_name"),
        [
            # IDNA 2003 (Python's codec, the system resolver) maps "ß" to "ss":
            # another domain than the IDNA 2008 A-label httpx puts in Host.
            ("https://straße.test/", "xn--strae-oqa.test"),
            ("https://xn--strae-oqa.test/", "xn--strae-oqa.test"),
            ("https://WWW.Lab.Test/", "www.lab.test"),
            ("https://blåbær.test/", "xn--blbr-roah.test"),
        ],
    )
    async def test_the_name_resolved_is_the_name_requested(self, url: str, ascii_name: str) -> None:
        backend = FakeBackend(dns={ascii_name: ["10.20.0.9"]})
        # The name is listed in scope, in the only form the scope file takes.
        guard = make_guard(["10.20.0.0/24", ascii_name])
        result = await GuardedHttpClient(make_net(guard, backend), UA).get(url)
        (request,) = backend.http_requests
        assert backend.lookups == [ascii_name]
        assert request.headers.get_list("host") == [ascii_name]
        assert request.extensions["sni_hostname"] == ascii_name
        assert request.url.host == "10.20.0.9"
        assert result.url == f"https://{ascii_name}/"

    async def test_ip_literal_sends_no_hostname_as_sni(self) -> None:
        backend = FakeBackend()
        await client_for(backend).get("https://10.20.0.5/")
        (request,) = backend.http_requests
        assert "sni_hostname" not in request.extensions
        assert backend.lookups == []

    @pytest.mark.parametrize(
        "url", ["http:///path", "http://a%20b.test/", "http://www.lab.test./", "http://-x.test/"]
    )
    async def test_malformed_hostname_is_rejected_before_the_resolver(self, url: str) -> None:
        backend = FakeBackend()
        with pytest.raises(ValueError, match="hostname"):
            await client_for(backend).get(url)
        assert backend.lookups == []
        assert backend.http_requests == []


class TestTotalDeadline:
    async def test_slow_body_is_cut_off_audited_and_counted(self, tmp_path: Path) -> None:
        class Drip(httpx.AsyncByteStream):
            async def __aiter__(self) -> AsyncIterator[bytes]:
                while True:  # always within the read timeout, never finished
                    yield b"x"
                    await asyncio.sleep(0.01)

        backend = FakeBackend(handler=lambda r: httpx.Response(200, stream=Drip()))
        client, audit, limiter = audited(backend, tmp_path / "audit.jsonl", total_timeout=0.1)
        with audit, pytest.raises(HttpDeadlineError) as excinfo:
            await asyncio.wait_for(client.get("http://10.20.0.5/", check="chk"), 10)
        assert isinstance(excinfo.value, TimeoutError)
        assert events(tmp_path / "audit.jsonl", "http_request") == [
            {
                "method": "GET",
                "url": "http://10.20.0.5/",
                "ip": "10.20.0.5",
                "port": 80,
                "check": "chk",
                "error": "HttpDeadlineError",
            }
        ]
        assert limiter.outcomes == [("failure", "10.20.0.5")]

    async def test_deadline_releases_the_host_slot(self) -> None:
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, stream=Hangs() if calls == 1 else Chunks(b"ok"))

        backend = FakeBackend(handler=handler)
        limiter = RateLimiter(global_rps=1000, per_host_rps=1000, per_host_concurrency=1)
        net = GuardedNet(make_guard(IN_SCOPE), limiter, backend)
        client = GuardedHttpClient(net, UA, total_timeout=0.1)
        with pytest.raises(HttpDeadlineError):
            await client.get("http://10.20.0.5/")
        result = await asyncio.wait_for(client.get("http://10.20.0.5/"), 10)
        assert result.body == b"ok"

    async def test_default_deadline_is_thirty_seconds(self) -> None:
        client = client_for(FakeBackend())
        assert client._total_timeout == 30.0

    def test_deadline_must_be_positive(self) -> None:
        with pytest.raises(ValueError, match="total_timeout"):
            GuardedHttpClient(make_net(make_guard(IN_SCOPE), FakeBackend()), UA, total_timeout=0)

    async def test_callers_own_timeout_is_not_reported_as_a_host_failure(
        self, tmp_path: Path
    ) -> None:
        backend = FakeBackend(handler=lambda r: httpx.Response(200, stream=Hangs()))
        client, audit, limiter = audited(backend, tmp_path / "audit.jsonl")
        with audit, pytest.raises(TimeoutError) as excinfo:
            async with asyncio.timeout(0.1):
                await client.get("http://10.20.0.5/")
        assert not isinstance(excinfo.value, HttpDeadlineError)
        (record,) = events(tmp_path / "audit.jsonl", "http_request")
        assert record["error"] == "CancelledError"
        assert limiter.outcomes == []


class MovingClock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


class QueueingLimiter(RateLimiter):
    """Simulates the wait for a slot: time passes before each request may be sent."""

    def __init__(self, clock: MovingClock, waits: list[timedelta]) -> None:
        super().__init__(global_rps=1000, per_host_rps=1000, per_host_concurrency=4)
        self._wall = clock
        self._waits = waits

    @asynccontextmanager
    async def slot(self, host: str) -> AsyncIterator[None]:
        async with super().slot(host):
            self._wall.now += self._waits.pop(0)
            yield


def queued_client(
    backend: FakeBackend, waits: list[timedelta]
) -> tuple[GuardedHttpClient, MovingClock]:
    clock = MovingClock()
    loaded = load(IN_SCOPE)
    guard = ScopeGuard(loaded.engagement, loaded.sha256, clock=clock)
    net = GuardedNet(guard, QueueingLimiter(clock, waits), backend)
    return GuardedHttpClient(net, UA), clock


class TestPermitIsMintedInsideTheLimiterSlot:
    async def test_a_long_queue_does_not_produce_a_stale_permit(self) -> None:
        # Permits live 60 s. Waiting 10 minutes for a slot used to end in
        # "permit has expired" for a request that was still perfectly in scope.
        backend = FakeBackend(dns={"www.lab.test": ["10.20.0.8"]})
        client, clock = queued_client(backend, [timedelta(minutes=10)] * 2)
        assert (await client.get("http://10.20.0.5/")).status == 200
        assert (await client.get("https://www.lab.test/")).status == 200
        assert len(backend.http_requests) == 2
        assert clock.now == NOW + timedelta(minutes=20)
        assert backend.lookups == ["www.lab.test"]  # re-authorised by IP, no second lookup

    async def test_window_closing_while_queued_stops_the_request(self) -> None:
        backend = FakeBackend()
        client, clock = queued_client(backend, [timedelta(hours=11)])
        with pytest.raises(OutOfScopeError) as excinfo:
            await client.get("http://10.20.0.5/")
        assert clock.now > WINDOW_END
        assert excinfo.value.decision.reason is Reason.DENIED_WINDOW_ENDED
        assert backend.http_requests == []

    async def test_window_closing_before_a_redirect_hop_blocks_the_hop(self) -> None:
        backend = FakeBackend(handler=lambda r: redirect_to("http://10.20.0.6/next"))
        client, _ = queued_client(backend, [timedelta(0), timedelta(hours=11)])
        result = await client.get("http://10.20.0.5/")
        assert result.status == 302
        assert result.blocked_redirect is not None
        assert result.blocked_redirect.reason == "DENIED_WINDOW_ENDED"
        assert backend.contacted_hosts == {"10.20.0.5"}

    async def test_concurrent_requests_all_get_a_fresh_permit(self) -> None:
        # 100 requests queue behind a 1 request/second host limit: 99 virtual
        # seconds for the last one, longer than a permit lives.
        monotonic = 0.0
        clock = MovingClock()

        async def sleep(delay: float) -> None:
            nonlocal monotonic
            monotonic += delay
            clock.now = NOW + timedelta(seconds=monotonic)
            await asyncio.sleep(0)

        loaded = load(IN_SCOPE)
        guard = ScopeGuard(loaded.engagement, loaded.sha256, clock=clock)
        limiter = RateLimiter(
            global_rps=1000,
            per_host_rps=1,
            per_host_concurrency=2,
            clock=lambda: monotonic,
            sleep=sleep,
        )
        backend = FakeBackend()
        client = GuardedHttpClient(GuardedNet(guard, limiter, backend), UA)
        results = await asyncio.gather(
            *(client.get(f"http://10.20.0.5/{n}") for n in range(100)), return_exceptions=True
        )
        assert [r.status for r in results if not isinstance(r, BaseException)] == [200] * 100
        assert len(backend.http_requests) == 100
        assert monotonic > 60
