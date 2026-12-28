"""URL normalisation, the origin lock and the deny list (sussus.web.urls)."""

from __future__ import annotations

import json

import pytest

from sussus.engagement.web import Origin
from sussus.web.urls import (
    MAX_REQUEST_TARGET,
    debug_endpoint,
    deny_reason,
    inside,
    mask_profile_tokens,
    masked_location,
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


def test_new_is_judged_below_the_applications_own_path() -> None:
    url = normalize("https://app.lab.test/pad/new")
    assert url is not None
    assert deny_reason(url) is None
    assert deny_reason(url, base="/pad/") == "deny_list"
    assert request_refusal("https://app.lab.test/pad/new", base="/pad/") == "deny_list"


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
        "/app/env",  # ... below a servlet context path
        "/manage/trace",  # ... or a management.context-path
        "/env/spring.datasource.password",  # one property
        "/env.json",  # Spring MVC's suffix match
        "/heapdump.x",
        "/heapdump.js",  # a heap dump whatever the extension
        "/env.yaml",  # only static-file extensions are let through
        "/actuator/heapdump.hprof",
        "/sessions",  # Boot 2+ with base-path /
        "/auditevents",
        "/elmah",  # ELMAH.MVC
        "/trace.axd.",  # Windows drops trailing dots and spaces
        "/trace.axd%20",
        "/_wdt%20/abc",  # ... which only that rule catches
        "/_profiler%20/x",
        "/trace.axd%20/x",
        "/manage/configprops/server",  # a selector below configprops
        "/configprops/spring.datasource",
        # nginx decodes %3B before it proxies; Tomcat then drops ";x"
        "/actuator%3Bx/heapdump%3Bx",
        "/actuator%3Bx/env%3Bx",
        "/actuator%3B/threaddump%3B",
        "/heapdump%3Bx",
        "/env%3Bx/java.home",
        "/jolokia%3Bx/read/a",
        "/_profiler%3Bx/abcdef",
        "/_profiler/",
        "/_profiler/latest",
        "/app/_profiler/phpinfo",
        "/_wdt/a1b2c3",
        "/Trace.axd",
        "/trace.axd?clear=1",
        "/app/trace.axd?id=0",
        "/elmah.axd",
        "/app/%5Fprofiler/open?file=x",  # an escaped underscore
        "/debug/pprof/",  # Go's profiler index (Prometheus, Consul, etcd)
        "/debug/pprof/profile?debug=1",  # 30 seconds of CPU profiling
        "/debug/pprof/trace?debug=1",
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
        "/app/environment/settings",
        "/docs/tracing",
        "/blog/profiler-tips",
        "/api/sessions",  # only a root /sessions is Actuator's
        "/a.env",
        "/actuator.json",  # the discovery page, by suffix
        "/assets/env.js",  # a static file, not /env by suffix match
        "/static/js/env.js",
        "/docs/trace.html",
        "/env.css",
    ],
)
def test_pages_near_debug_names_are_crawled(raw: str) -> None:
    url = normalize(raw, BASE)
    assert url is not None
    assert not debug_endpoint(url.path) and deny_reason(url) is None


def test_the_browser_judges_long_urls_and_refuses_what_it_cannot_read() -> None:
    """The browser forwards a URL as the page wrote it. A long one is judged
    like any other (a DOM-XSS visit adds a marker to a long query); one that
    cannot be read at all is refused (review of the debug checks: the deny
    list and the excludes were skipped for these)."""
    long = "https://app.lab.test/_wdt/abc?" + "x" * (MAX_REQUEST_TARGET + 10)
    assert normalize(long) is None
    assert request_refusal(long) == "debug_endpoint"
    assert request_refusal("https://app.lab.test/logout?x=" + "a" * 600) == "deny_list"
    assert request_refusal("https://app.lab.test/app/q?x=" + "a" * 600) is None
    assert request_refusal("https://app.lab.test/logout?a=%ff") == "invalid"
    assert request_refusal("https://app.lab.test/admin/x?%ff", exclude=("/admin",)) == "invalid"
    assert request_refusal("https://app.lab.test/app/logout") == "deny_list"
    assert request_refusal("https://app.lab.test/app/x", exclude=("/app/",)) == "excluded"
    assert request_refusal("https://app.lab.test/app/x") is None


def test_the_browser_judges_the_path_as_written_too() -> None:
    # normalize escapes "%u" to "%25u"; IIS decodes %u0061 as "a" in the raw URL
    # the browser forwards.
    assert request_refusal("https://app.lab.test/trace.%u0061xd") == "debug_endpoint"
    # "/x" once normalised, but a server that routes by prefix sees the first segment.
    assert request_refusal("https://app.lab.test/logout/%2e%2e/x") == "deny_list"
    hidden = "https://app.lab.test/admin/%2e%2e/x"
    assert request_refusal(hidden, exclude=("/admin/",)) == "excluded"
    assert request_refusal(hidden) is None
    assert request_refusal("https://app.lab.test/%u005Fprofiler/") == "debug_endpoint"
    assert request_refusal("https://app.lab.test/%u0061pp") is None


def test_profile_tokens_are_masked_wherever_a_url_is_kept() -> None:
    url = normalize("http://h/app/_profiler/1c3375?panel=request")
    assert url is not None
    assert url.masked == "http://h/app/_profiler/<token>?panel=<7>"
    assert mask_profile_tokens("/_WDT/abcdef") == "/_WDT/<token>"
    assert mask_profile_tokens("/_profiler/") == "/_profiler/"
    assert mask_profile_tokens("/docs/profiler/x") == "/docs/profiler/x"


# Paths and what both maskers (this one and the browser's) make of them.
MASKED = [
    ("/_profiler/1c3375", "/_profiler/<token>"),
    ("/app/_wdt/abcdef", "/app/_wdt/<token>"),
    ("/_profiler%2F1c3375", "/_profiler/<token>"),  # Symfony matches the decoded path
    ("/_profiler%2f1c3375", "/_profiler/<token>"),
    ("/%5Fwdt/abcdef", "/%5Fwdt/<token>"),
    ("/_wdt;x=1/abcdef", "/_wdt/<token>/<token>"),  # a parameter may hold the token
    ("/_PROFILER/abcdef/x", "/_PROFILER/<token>/<token>"),  # all that follows
    ("/a%2Fb/c", "/a%2Fb/c"),  # nothing to mask: left as it is
    ("/_profiler/", "/_profiler/"),
    ("/docs/_profilers/x", "/docs/_profilers/x"),
    # Read as debug_endpoint reads them (review of the debug-endpoint fixes).
    ("/_profiler//abcdef", "/_profiler//<token>"),
    ("/_profiler%2F%2Fabcdef", "/_profiler//<token>"),
    ("/_wdt./abcdef", "/_wdt./<token>"),
    ("/_profiler%20/abcdef", "/_profiler%20/<token>"),
    ("/_profiler.php/abcdef", "/_profiler.php/<token>"),
    ("/_profiler%3Bx/abcdef", "/_profiler/<token>/<token>"),
    ("/_profiler/_profiler/abcdef", "/_profiler/<token>/<token>"),
    ("/_%u0070rofiler/abcdef", "/_profiler/<token>"),
    ("/_profiler%u002fabcdef", "/_profiler/<token>"),
]


@pytest.mark.parametrize(("path", "masked"), MASKED)
def test_encoded_profile_tokens_are_masked(path: str, masked: str) -> None:
    from sussus.net.browser import _loggable

    assert mask_profile_tokens(path) == masked
    assert _loggable("http://h" + path) == "http://h" + masked
    # What the crawler would keep of such a link, when it refuses it.
    url = normalize(path, BASE)
    assert url is not None
    if debug_endpoint(url.path):
        assert "1c3375" not in url.masked and "abcdef" not in url.masked


def test_a_redirect_to_a_profile_is_stored_masked() -> None:
    from sussus.net.http import HttpResult
    from sussus.web.model import Page
    from sussus.web.stage import page_row

    url = normalize("http://h/debug")
    assert url is not None
    for location in (
        "/_profiler/1c3375?panel=request",
        "http://h/_profiler%2F1c3375",
        "https://user:1c3375@h/cb",  # credentials
        "https://h/cb#access_token=1c3375",  # an OAuth implicit-grant callback
    ):
        result = HttpResult(
            "http://h/debug", "10.0.0.1", 302, (("location", location),), b"", False
        )
        row = page_row(Page(url, 1, result))
        assert "1c3375" not in json.dumps(row), row
    assert str(row["data"]["redirect"]) == "https://h/cb"  # type: ignore[index]


# Third review of the debug-endpoint rules.


@pytest.mark.parametrize("path", ["/%uD800", "/_wdt/%uDFFF", "/%uD83D", "/a%udc00b"])
def test_lone_surrogate_escapes_never_raise(path: str) -> None:
    """A redirect to "/%uD800" once failed the whole web target."""
    from sussus.net.browser import _loggable
    from sussus.net.http import HttpResult
    from sussus.web.model import Page
    from sussus.web.stage import page_row

    debug_endpoint(path)
    mask_profile_tokens(path)
    masked_location(path)
    request_refusal("http://h" + path)
    assert "<token>" in _loggable("http://h/_wdt/%uDFFF")
    url = normalize("http://h/go")
    assert url is not None
    result = HttpResult("http://h/go", "10.0.0.1", 302, (("location", path),), b"", False)
    assert page_row(Page(url, 1, result))["data"]["redirect"]  # type: ignore[index]


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("/manage/auditevents", "debug_endpoint"),  # Boot 1.x: logins with session ids
        ("/manage/auditevents.json", "debug_endpoint"),
        ("/app/auditevents", "debug_endpoint"),
        ("/app/sessions?username=alice", "debug_endpoint"),  # Actuator's sessions
        ("/sessions", "debug_endpoint"),
        ("/api/sessions", None),
    ],
)
def test_audit_events_and_sessions(raw: str, reason: str | None) -> None:
    url = normalize(raw, BASE)
    assert url is not None
    assert deny_reason(url) == reason


@pytest.mark.parametrize(
    ("path", "masked"),
    [
        ("/_profiler.php", "/_profiler.php"),  # no token anywhere
        ("/%255Fprofiler/c0ffee", "/%5Fprofiler/<token>"),  # as a lenient server reads it
        ("/app/%255Fwdt/c0ffee", "/app/%5Fwdt/<token>"),
        ("/_profiler%253Bx/c0ffee", "/_profiler/<token>/<token>"),
        ("/_wdt%252e/c0ffee", "/_wdt%2e/<token>"),
        ("/_wdt%252E%255Cc0ffee", "/_wdt/<token>"),
        ("/%u00255Fwdt/c0ffee", "/%5Fwdt/<token>"),
        # A token inside the profiler's segment, with more segments after it
        # (fourth review).
        ("/_wdt%252E%255Cc0ffee/x", "/_wdt/<token>/<token>"),
        ("/_profiler;c0ffee/x", "/_profiler/<token>/<token>"),
        ("/_profiler%253Bx%255Cc0ffee/search", "/_profiler/<token>/<token>"),
    ],
)
def test_double_encoded_profile_tokens_are_masked(path: str, masked: str) -> None:
    from sussus.net.browser import _loggable

    assert debug_endpoint(path)
    assert mask_profile_tokens(path) == masked
    assert _loggable("http://h" + path) == "http://h" + masked
    url = normalize(path, BASE)
    if url is not None and debug_endpoint(url.path):
        assert "c0ffee" not in url.masked


@pytest.mark.parametrize(
    ("location", "stored"),
    [
        # Each of these is user:pw@h to a WHATWG URL parser.
        ("http:\\\\user:pw@h/x", "http:\\\\h/x"),
        ("\\\\user:pw@h/x", "\\\\h/x"),
        ("/\\user:pw@h/x", "/\\h/x"),
        ("http:///user:pw@h/x", "http:///h/x"),
        ("https:user:pw@h/x", "https:h/x"),
        ("ht\ttp://user:pw@h/x", "http://h/x"),
        ("\x01http://user:pw@h/x", "http://h/x"),
        ("https://u:p@h/cb#access_token=t", "https://h/cb"),
        ("/profile/@me", "/profile/@me"),  # an @ in the path is no userinfo
        # Fourth review: one leading slash is a path; scheme and host stay as sent.
        ("/@alice/settings", "/@alice/settings"),
        ("login@example/x", "login@example/x"),
        ("foo://USR:P\\WD@h/", "foo://h/"),  # no backslash separator in foo:
        ("http://h/%255Fwdt/c0ffee", "http://h/%5Fwdt/<token>"),
        ("//other.example/%255Fwdt/c0ffee", "//other.example/%5Fwdt/<token>"),
        ("https://h:8443/x/%255Fprofiler/c0ffee", "https://h:8443/x/%5Fprofiler/<token>"),
    ],
)
def test_a_stored_location_keeps_no_credentials(location: str, stored: str) -> None:
    assert masked_location(location) == stored


@pytest.mark.parametrize(
    ("raw", "exclude"),
    [
        ("http://h/my%20files;jsessionid=ABC/report", "/my%20files/"),
        ("http://h/caf%C3%A9;jsessionid=1/x", "/caf%C3%A9/"),
        ("http://h/x/..;/caf%C3%A9/admin", "/caf%C3%A9/"),
        ("http://h/caf%C3%A9%2Fadmin", "/caf%C3%A9/"),
    ],
)
def test_excludes_written_with_escapes_still_match(raw: str, exclude: str) -> None:
    url = normalize(raw)
    assert url is not None
    assert deny_reason(url, (exclude,)) == "excluded"
    assert request_refusal(raw, (exclude,)) == "excluded"
    other = normalize("http://h/cafe/x")
    assert other is not None and deny_reason(other, (exclude,)) is None


@pytest.mark.parametrize(
    "exclude", ["/..;/", "/%2e%2e/", "/x/..", "/./", "/;", "/%2F", "//", "/\\"]
)
def test_an_odd_exclude_never_excludes_the_whole_target(exclude: str) -> None:
    """Read leniently each of these is "/" (fourth review)."""
    url = normalize("http://h/shop/item")
    assert url is not None and deny_reason(url, (exclude,)) is None


# GET links that create something or log in (ARCHITECTURE.md, the section of that
# name). Each path was refused or let through as the server itself matches it.


@pytest.mark.parametrize(
    "raw",
    [
        # HedgeDoc: an empty note for every GET
        "/new",
        "/new/",
        "/NEW",
        "/%6Eew",
        "/new?x=1",
        "/x/..;/new",
        "/%2Fnew",
        "/a/%2e%2e/new",
        # TeamCity: logs in as guest
        "/guestLogin.html?guest=1",
        "/guestLogin.html",
        "/teamcity/guestLogin.html?guest=1",
        "/guestAuth/",
        "/guestAuth/app/rest/builds",
        "/guestAuth/overview.html",
        "/tc/guestLogin.html?guest=1",
        "/guest-login",
        "/guestlogin",
        # Jellyfin: creates the administrator during set-up
        "/Startup/User",
        "/startup/user/",
        "/jellyfin/Startup/User",
        "/Startup/FirstUser",  # the same action's other route
        "/Startup%2FUser",
        "/startup/user/7",
        "/jellyfin/startup/firstuser",
        # ActiveMQ: takes a message off the queue
        "/api/message",
        "/api/message/orders",
        "/api/message/orders?type=queue",
        "/api/message/a/b",
        "/api/message;x=1/orders",  # Jetty drops the path parameter
        "/api/message/a%0Ab",
        "/api/message?destination=queue://orders",
        "/api/message/?destination=orders&type=queue",
        # FreshRSS: ends the set-up, done or not
        "/i/?step=5",
        "/i/?step=05",  # PHP reads these as 5 too
        "/i/?step=5.0",
        "/i/index.php?step=5",
        "/i?step=5",
        "/FreshRSS/p/i/?step=5",
        "/rss/i/index.php?step=1",
        # n8n without an owner: the owner's session
        "/rest/login",
        "/rest/login/",
        "/n8n/rest/login",
        "/rest;x=1/login",  # as Tomcat reads it
        # SABnzbd: its set-up page stores a language on Windows
        "/wizard/",
        "/sabnzbd/wizard/one",
    ],
)
def test_links_that_create_something_or_log_in(raw: str) -> None:
    url = normalize(raw, "https://app.lab.test/")
    assert url is not None
    assert deny_reason(url) == "deny_list"
    assert request_refusal("https://app.lab.test" + raw) == "deny_list"


@pytest.mark.parametrize(
    "raw",
    [
        "/posts/new",  # an empty form in most applications
        "/users/new",
        "/session/new",  # Rails' login page
        "/new/arrivals",
        "/new/shoes",
        "/news",
        "/new-features",
        "/new.html",
        "/whats-new",
        "/a?view=new",
        "/login",
        "/login.html",
        "/guest",
        "/guestbook",
        "/guests/7",
        "/guests/login-help",
        "/guest-authors",
        "/a?guest=1",
        "/startup",
        "/startup/users",
        "/Startup/Configuration",  # Jellyfin: only reads
        "/user/startup",
        "/api/messages/7",
        "/api/messages",
        "/message/7",
        "/api/v1/message",
        "/api/v1/message/7",
        "/a?destination=oslo",
        "/i/",
        "/i/?c=feed",
        "/i/?get=a",
        "/setup?step=5",
        "/survey?step=2",
        "/i/x?step=5",
        "/rest/logins",
        "/rest/users",
        "/rest/api/login",
        "/api/login",
        "/login/rest",
        "/wizards",
        "/how-to/wizard-guide",
    ],
)
def test_pages_near_those_links_are_fetched(raw: str) -> None:
    url = normalize(raw, "https://app.lab.test/")
    assert url is not None
    assert deny_reason(url) is None
    assert request_refusal("https://app.lab.test" + raw) is None


@pytest.mark.parametrize(
    ("path", "base", "creators", "refused"),
    [
        ("/app/new", "/app/", (), True),  # directly below the target
        ("/app/new", "/", (), False),
        ("/app/posts/new", "/app/", (), False),
        ("/app/..;/new", "/app/", (), True),  # above it, to a lenient server
        ("/my%20app/new", "/my%20app/", (), True),
        ("/new/", "/new/", (), False),  # the operator listed it as the target
        ("/new/new", "/new/", (), True),
        # An application the crawl saw, which creates on GET.
        ("/pad/new", "/", ("/pad/",), True),
        ("/pad/new/", "/", ("/x/", "/pad"), True),
        ("/PAD/%6Eew", "/", ("/pad/",), True),
        ("/my%20pad/new", "/", ("/my%20pad/",), True),
        ("/pad/news", "/", ("/pad/",), False),
        ("/posts/new", "/", ("/pad/",), False),  # another application beside it
        ("/pad/a/new", "/", ("/pad/",), False),
    ],
)
def test_new_is_judged_by_where_it_is(
    path: str, base: str, creators: tuple[str, ...], refused: bool
) -> None:
    url = normalize(path, "https://app.lab.test/")
    assert url is not None
    expected = "deny_list" if refused else None
    assert deny_reason(url, base=base, creators=creators) == expected
    raw = "https://app.lab.test" + path
    assert request_refusal(raw, base=base, creators=creators) == expected
