"""No traffic leaves scope: DNS answers, redirects, raw TCP and dry run."""

from __future__ import annotations

import httpx
import pytest

from sussus.net.backend import DryRunBackend, DryRunViolationError
from sussus.net.guarded import GuardedNet, UnresolvableHostError
from sussus.net.http import ForbiddenMethodError, GuardedHttpClient
from sussus.scope.guard import OutOfScopeError, PermitError, Reason
from tests.helpers import FakeBackend, fast_limiter, make_guard, make_net

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
IN_SCOPE = ["10.20.0.0/24", "fd00:20::/64", "www.lab.test"]


def client_for(backend: FakeBackend, include: list[str] = IN_SCOPE) -> GuardedHttpClient:
    return GuardedHttpClient(make_net(make_guard(include, ["10.20.0.66"]), backend), UA)


def redirect_to(location: str, status: int = 302) -> httpx.Response:
    return httpx.Response(status, headers={"Location": location})


class TestTcp:
    async def test_out_of_scope_connect_never_reaches_backend(self) -> None:
        backend = FakeBackend()
        net = make_net(make_guard(["10.20.0.0/24"]), backend)
        with pytest.raises(OutOfScopeError):
            await net.connect_tcp("10.21.0.5", 22)
        with pytest.raises(OutOfScopeError):
            await net.connect_tcp("8.8.8.8", 53)
        assert backend.tcp_connects == []

    async def test_in_scope_connect_reaches_backend_with_the_authorised_ip(self) -> None:
        backend = FakeBackend()
        net = make_net(make_guard(["10.20.0.0/24"]), backend)
        with pytest.raises(ConnectionRefusedError):
            await net.connect_tcp("::ffff:10.20.0.5", 22)
        assert backend.tcp_connects == [("10.20.0.5", 22)]

    async def test_excluded_address_is_never_connected(self) -> None:
        backend = FakeBackend()
        net = make_net(make_guard(["10.20.0.0/24"], ["10.20.0.66"]), backend)
        with pytest.raises(OutOfScopeError):
            await net.connect_tcp("10.20.0.66", 22)
        assert backend.tcp_connects == []


class TestHostnameResolution:
    async def test_hostname_pointing_out_of_scope_is_not_contacted(self) -> None:
        backend = FakeBackend(dns={"www.lab.test": ["93.184.216.34"]})
        with pytest.raises(OutOfScopeError) as excinfo:
            await client_for(backend).get("http://www.lab.test/")
        assert excinfo.value.decision.reason is Reason.DENIED_HOSTNAME_OUT_OF_SCOPE
        assert backend.http_requests == []

    async def test_mixed_answers_only_in_scope_address_is_used(self) -> None:
        backend = FakeBackend(dns={"www.lab.test": ["93.184.216.34", "10.20.0.8", "10.20.0.66"]})
        result = await client_for(backend).get("http://www.lab.test/")
        assert result.ip == "10.20.0.8"
        assert backend.contacted_hosts == {"10.20.0.8"}

    async def test_request_is_pinned_to_ip_with_original_host_header(self) -> None:
        backend = FakeBackend(dns={"www.lab.test": ["10.20.0.8"]})
        await client_for(backend).get("https://www.lab.test:8443/login")
        (request,) = backend.http_requests
        assert request.url.host == "10.20.0.8"
        assert request.url.port == 8443
        assert request.headers["host"] == "www.lab.test:8443"
        assert request.extensions["sni_hostname"] == "www.lab.test"

    async def test_unlisted_hostname_resolving_to_metadata_service(self) -> None:
        backend = FakeBackend(dns={"evil.test": ["169.254.169.254"]})
        with pytest.raises(OutOfScopeError):
            await client_for(backend).get("http://evil.test/latest/meta-data/")
        assert backend.http_requests == []

    async def test_unresolvable_hostname(self) -> None:
        backend = FakeBackend()
        with pytest.raises(UnresolvableHostError):
            await client_for(backend).get("http://www.lab.test/")
        assert backend.http_requests == []

    async def test_ipv6_literal(self) -> None:
        backend = FakeBackend()
        result = await client_for(backend).get("http://[fd00:20::5]:8080/")
        assert result.status == 200
        assert backend.contacted_hosts == {"fd00:20::5"}
        with pytest.raises(OutOfScopeError):
            await client_for(backend).get("http://[2001:db8::1]/")
        assert backend.contacted_hosts == {"fd00:20::5"}


class TestRedirects:
    @pytest.mark.parametrize(
        "location",
        [
            "http://93.184.216.34/",
            "https://evil.test/",
            "http://10.21.0.5/",
            "http://10.20.0.66/admin",  # excluded address
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/",
            "http://[::ffff:8.8.8.8]/",
            "//evil.test/path",
        ],
    )
    async def test_out_of_scope_redirect_is_not_followed(self, location: str) -> None:
        backend = FakeBackend(
            dns={"evil.test": ["93.184.216.34"]}, handler=lambda r: redirect_to(location)
        )
        result = await client_for(backend).get("http://10.20.0.5/")
        assert result.status == 302
        assert result.blocked_redirect is not None
        assert backend.contacted_hosts == {"10.20.0.5"}
        assert len(backend.http_requests) == 1

    async def test_in_scope_redirect_is_followed_and_rechecked(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "10.20.0.5":
                return redirect_to("http://10.20.0.6/next")
            return httpx.Response(200, text="landed")

        backend = FakeBackend(handler=handler)
        result = await client_for(backend).get("http://10.20.0.5/")
        assert result.status == 200
        assert [hop.ip for hop in result.hops] == ["10.20.0.5", "10.20.0.6"]
        assert result.blocked_redirect is None

    async def test_chain_is_cut_at_first_out_of_scope_hop(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "10.20.0.5":
                return redirect_to("http://10.20.0.6/")
            return redirect_to("http://8.8.8.8/")

        backend = FakeBackend(handler=handler)
        result = await client_for(backend).get("http://10.20.0.5/")
        assert result.blocked_redirect is not None
        assert result.blocked_redirect.reason == "DENIED_NOT_IN_SCOPE"
        assert backend.contacted_hosts == {"10.20.0.5", "10.20.0.6"}

    async def test_redirect_to_in_scope_name_that_resolves_out_of_scope(self) -> None:
        backend = FakeBackend(
            dns={"www.lab.test": ["203.0.113.9"]},
            handler=lambda r: redirect_to("https://www.lab.test/"),
        )
        result = await client_for(backend).get("http://10.20.0.5/")
        assert result.blocked_redirect is not None
        assert result.blocked_redirect.reason == "DENIED_HOSTNAME_OUT_OF_SCOPE"
        assert backend.contacted_hosts == {"10.20.0.5"}

    async def test_relative_redirect_stays_on_host(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return redirect_to("/login", status=301)
            return httpx.Response(200)

        backend = FakeBackend(handler=handler)
        result = await client_for(backend).get("http://10.20.0.5/")
        assert [r.url.path for r in backend.http_requests] == ["/", "/login"]
        assert result.status == 200

    async def test_redirect_loop_is_bounded(self) -> None:
        backend = FakeBackend(handler=lambda r: redirect_to("http://10.20.0.5/"))
        result = await client_for(backend).get("http://10.20.0.5/")
        assert result.blocked_redirect is not None
        assert result.blocked_redirect.reason == "TOO_MANY_REDIRECTS"
        assert len(backend.http_requests) == 6

    @pytest.mark.parametrize("location", ["ftp://10.20.0.5/", "file:///etc/passwd", "gopher://x/"])
    async def test_non_http_scheme_is_not_followed(self, location: str) -> None:
        backend = FakeBackend(handler=lambda r: redirect_to(location))
        result = await client_for(backend).get("http://10.20.0.5/")
        assert result.blocked_redirect is not None
        assert len(backend.http_requests) == 1


class TestHttpClientRules:
    @pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "TRACE", "CONNECT"])
    async def test_state_changing_methods_do_not_exist(self, method: str) -> None:
        backend = FakeBackend()
        with pytest.raises(ForbiddenMethodError):
            await client_for(backend).request(method, "http://10.20.0.5/")
        assert backend.http_requests == []

    async def test_user_agent_identifies_the_scan_and_cannot_be_overridden(self) -> None:
        backend = FakeBackend()
        client = client_for(backend)
        # Identification and routing headers are not the caller's to set, in
        # any letter case: the request is refused instead of silently fixed.
        for name in ("User-Agent", "user-agent", "Host", "host"):
            with pytest.raises(ValueError, match="may not be set"):
                await client.request("GET", "http://10.20.0.5/", headers={name: "evil.test"})
        assert backend.http_requests == []

        await client.get("http://10.20.0.5/")
        (request,) = backend.http_requests
        assert request.headers.get_list("user-agent") == [UA]
        assert request.headers.get_list("host") == ["10.20.0.5"]

    async def test_body_is_capped(self) -> None:
        backend = FakeBackend(handler=lambda r: httpx.Response(200, content=b"A" * 500_000))
        result = await client_for(backend).get("http://10.20.0.5/", max_body=1024)
        assert len(result.body) == 1024
        assert result.truncated

    async def test_transport_rejects_request_without_permit(self) -> None:
        backend = FakeBackend()
        client = client_for(backend)
        with pytest.raises(PermitError):
            await client._client.get("http://8.8.8.8/")
        assert backend.http_requests == []

    async def test_transport_rejects_permit_for_another_destination(self) -> None:
        backend = FakeBackend()
        guard = make_guard(["10.20.0.0/24"])
        client = GuardedHttpClient(make_net(guard, backend), UA)
        permit = guard.authorize("10.20.0.5", 80)
        request = client._client.build_request(
            "GET", "http://8.8.8.8/", extensions={"sussus_permit": permit}
        )
        with pytest.raises(PermitError, match="does not match"):
            await client._client.send(request)
        assert backend.http_requests == []

    async def test_unsupported_scheme(self) -> None:
        with pytest.raises(ValueError, match="scheme"):
            await client_for(FakeBackend()).get("ftp://10.20.0.5/")


class TestDryRunBackend:
    async def test_every_operation_raises(self) -> None:
        guard = make_guard(["10.20.0.0/24", "www.lab.test"])
        net = GuardedNet(guard, fast_limiter(), DryRunBackend())
        with pytest.raises(DryRunViolationError):
            await net.connect_tcp("10.20.0.5", 22)
        with pytest.raises(DryRunViolationError):
            await net.authorize_hostname("www.lab.test", 80)
        client = GuardedHttpClient(net, UA)
        with pytest.raises(DryRunViolationError):
            await client.get("http://10.20.0.5/")
