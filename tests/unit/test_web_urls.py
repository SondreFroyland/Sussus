"""URL normalisation, the origin lock and the deny list (sussus.web.urls)."""

from __future__ import annotations

import pytest

from sussus.engagement.web import Origin
from sussus.web.urls import (
    MAX_REQUEST_TARGET,
    debug_endpoint,
    deny_reason,
    inside,
    mask_profile_tokens,
    normalize,
    request_refusal,
    skipped_extension,
    words,
)

BASE = "https://app.lab.test/app/index.html"
ORIGIN = Origin("https", "app.lab.test", 443)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("HTTPS://App.Lab.Test:443/app/", "https://app.lab.test/app/"),
        ("http://app.lab.test:80", "http://app.lab.test/"),
        ("http://app.lab.test:8080/x", "http://app.lab.test:8080/x"),
        ("page?b=2&a=1#frag", "https://app.lab.test/app/page?a=1&b=2"),
        ("../x/./y/../z", "https://app.lab.test/x/z"),
        ("/a/%7euser/%41", "https://app.lab.test/a/~user/A"),
        ("/a%2fb", "https://app.lab.test/a%2Fb"),  # an escaped slash stays a byte
        ("/%2e%2e/etc", "https://app.lab.test/etc"),  # dot segments after decoding
        ("/søk", "https://app.lab.test/s%C3%B8k"),
        ("/a b", "https://app.lab.test/a%20b"),
        ("?q=a+b", "https://app.lab.test/app/index.html?q=a%20b"),
        ("http://[FD00:20::10]:8080/", "http://[fd00:20::10]:8080/"),
        ("//other.lab.test/x", "https://other.lab.test/x"),
        ("http://app.lab.test./", "http://app.lab.test/"),
    ],
)
def test_normalize(raw: str, expected: str) -> None:
    url = normalize(raw, BASE)
    assert url is not None
    assert str(url) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "javascript:alert(1)",
        "mailto:a@b.test",
        "data:text/html,x",
        "ftp://app.lab.test/",
        "https://user:pw@app.lab.test/",
        "https://app.lab.test:0/",
        "https://app.lab.test:99999/",
        "https://bücher.lab.test/",
        "https://-x-.lab.test/",
        "/a\r\nSet-Cookie: x=1",
        "/a\tb",
        "",
        "   ",
        "/" + "a" * MAX_REQUEST_TARGET,
        "/?x=%ff",  # not UTF-8
    ],
)
def test_unusable_urls_are_dropped(raw: str) -> None:
    assert normalize(raw, BASE) is None


def test_one_url_one_spelling() -> None:
    a = normalize("/app/p?x=1&y=2", BASE)
    b = normalize("HTTPS://APP.lab.test:443/app/./p?y=2&x=1#top", BASE)
    assert a == b and a is not None and hash(a) == hash(b)


def test_masked_never_shows_values() -> None:
    url = normalize("/app/p?token=s3cret&id=12345", BASE)
    assert url is not None
    assert url.masked == "https://app.lab.test/app/p?id=<5>&token=<6>"
    assert "s3cret" not in url.masked


def test_with_param_replaces_one_value() -> None:
    url = normalize("/app/p?a=1&b=2", BASE)
    assert url is not None
    assert str(url.with_param("a", "<x>")) == "https://app.lab.test/app/p?a=%3Cx%3E&b=2"
    assert str(url.with_param("c", "3")).endswith("?a=1&b=2&c=3")


@pytest.mark.parametrize(
    ("raw", "ok"),
    [
        ("https://app.lab.test/app/x", True),
        ("https://app.lab.test/app/", True),
        ("https://app.lab.test/apple", False),  # prefix of the segment only
        ("https://app.lab.test/other/", False),
        ("http://app.lab.test/app/", False),  # scheme is part of the origin
        ("https://app.lab.test:8443/app/", False),
        ("https://www.lab.test/app/", False),
    ],
)
def test_origin_lock(raw: str, ok: bool) -> None:
    url = normalize(raw)
    assert url is not None
    assert inside(url, ORIGIN, "/app/") is ok


def test_words() -> None:
    assert words("deleteUser") == ["delete", "user"]
    assert words("log-out") == ["log", "out"]
    assert words("SIGN_OFF.php") == ["sign", "off", "php"]


@pytest.mark.parametrize(
    "raw",
    [
        "/app/logout",
        "/app/Log-Out",
        "/app/sign_out.php",
        "/app/user/deleteAccount",
        "/app/delete-all",
        "/app/%64elete",  # percent-encoded "d"
        "/app/a?resetToken=1",
        "/app/a?action=delete&id=4",
        "/app/a?do=Remove",
        "/app/a?method=transfer",
        "/app/shutdown",
        "/app/cart/checkout",
    ],
)
def test_deny_list(raw: str) -> None:
    url = normalize(raw, BASE)
    assert url is not None
    assert deny_reason(url) == "deny_list"


@pytest.mark.parametrize(
    "raw",
    [
        "/app/catalog",
        "/app/sender-info",  # "sender" is not "send": whole words only
        "/app/orders-help",  # "orders" is not "order"
        "/app/a?q=delete",  # a value is only judged for action parameters
        "/app/a?action=view",
        "/app/blog/the-payment-story",
    ],
)
def test_allowed_links(raw: str) -> None:
    url = normalize(raw, BASE)
    assert url is not None
    assert deny_reason(url) is None


def test_exclude_prefixes() -> None:
    url = normalize("/app/admin/users", BASE)
    assert url is not None
    assert deny_reason(url, ("/app/admin/",)) == "excluded"
    assert deny_reason(url, ("/app/adm/",)) is None


@pytest.mark.parametrize(
    "raw", ["/app/..;/admin/users", "/app/x;y/..;/..;/admin/users", "/app/..%2Fadmin/users"]
)
def test_an_exclude_cannot_be_escaped_by_a_lenient_spelling(raw: str) -> None:
    """Milestone 8 review: a server that drops path parameters (Tomcat) or
    decodes ``%2F`` reads these as ``/admin/users``."""
    url = normalize(raw, BASE)
    assert url is not None
    assert deny_reason(url, ("/admin/",)) == "excluded"


def test_skipped_extensions() -> None:
    for path, skipped in [("/a.png", True), ("/a.PDF", True), ("/a.php", False), ("/a", False)]:
        url = normalize(path, BASE)
        assert url is not None and skipped_extension(url) is skipped


@pytest.mark.parametrize(
    "raw",
    [
        "/actuator/heapdump",
        "/app/actuator/env",
        "/manage/heapdump",
        "/actuator/health",  # nothing below /actuator/, however harmless
        "/Actuator/Env",
        "/actuator;x=1/env",  # a path parameter, as Tomcat reads it
        "/actuator/%2e%2e/actuator/env",
        "/jolokia/read/java.lang:type=Memory",
        "/env",  # Spring Boot 1.x at the root
        "/heapdump",
        "/trace",
        "/_profiler/",
        "/_profiler/latest",
        "/app/_profiler/phpinfo",
        "/_wdt/a1b2c3",
        "/Trace.axd",
        "/trace.axd?clear=1",
        "/app/trace.axd?id=0",
        "/elmah.axd",
        "/app/%5Fprofiler/open?file=x",  # an escaped underscore
    ],
)
def test_debug_endpoints_are_never_crawled(raw: str) -> None:
    url = normalize(raw, BASE)
    assert url is not None
    assert debug_endpoint(url.path)
    assert deny_reason(url) == "debug_endpoint"
    assert request_refusal(str(url)) == "debug_endpoint"


@pytest.mark.parametrize(
    "raw",
    [
        "/actuator",  # the discovery page alone lists ids, nothing else
        "/actuator/",
        "/app/environment",
        "/app/env/settings",  # only a root /env is Spring Boot 1.x
        "/docs/tracing",
        "/blog/profiler-tips",
    ],
)
def test_pages_near_debug_names_are_crawled(raw: str) -> None:
    url = normalize(raw, BASE)
    assert url is not None
    assert not debug_endpoint(url.path) and deny_reason(url) is None


def test_the_browser_refusal_judges_unusable_urls_by_their_path() -> None:
    long = "https://app.lab.test/_wdt/abc?" + "x" * (MAX_REQUEST_TARGET + 10)
    assert normalize(long) is None
    assert request_refusal(long) == "debug_endpoint"
    assert request_refusal("https://app.lab.test/app/?" + "x" * (MAX_REQUEST_TARGET + 10)) is None
    assert request_refusal("https://app.lab.test/app/logout") == "deny_list"
    assert request_refusal("https://app.lab.test/app/x", exclude=("/app/",)) == "excluded"


def test_profile_tokens_are_masked_wherever_a_url_is_kept() -> None:
    url = normalize("http://h/app/_profiler/1c3375?panel=request")
    assert url is not None
    assert url.masked == "http://h/app/_profiler/<token>?panel=<7>"
    assert mask_profile_tokens("/_WDT/abcdef") == "/_WDT/<token>"
    assert mask_profile_tokens("/_profiler/") == "/_profiler/"
    assert mask_profile_tokens("/docs/profiler/x") == "/docs/profiler/x"
