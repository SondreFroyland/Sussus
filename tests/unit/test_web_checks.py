"""Level 1 page checks (sussus.web.checks): each planted case found, each safe twin silent."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from sussus.engagement.web import Origin
from sussus.findings.models import Confidence, Severity
from sussus.net.http import HttpResult
from sussus.web.checks import (
    PAGE_CHECKS,
    analyse_autocomplete,
    analyse_cleartext,
    analyse_clickjacking,
    analyse_csp,
    analyse_csrf,
    analyse_dom_sinks,
    analyse_errors,
    analyse_mixed_content,
    analyse_session_in_url,
    analyse_sri,
    csp_problems,
    page_check_metas,
    run_page_checks,
)
from sussus.web.crawl import CrawlTarget, _page
from sussus.web.model import Page
from sussus.web.urls import normalize

NOW = datetime(2026, 12, 3, tzinfo=UTC)
SAFE_HEADERS = {
    "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'self'; "
    "frame-ancestors 'self'",
}


def page(
    url: str,
    body: str,
    headers: dict[str, str] | None = None,
    *,
    status: int = 200,
    cookies: tuple[str, ...] = (),
) -> Page:
    parsed = normalize(url)
    assert parsed is not None
    all_headers = [("content-type", "text/html; charset=utf-8")]
    all_headers += list((headers if headers is not None else SAFE_HEADERS).items())
    all_headers += [("set-cookie", c) for c in cookies]
    result = HttpResult(
        url=url,
        ip="10.20.0.5",
        status=status,
        headers=tuple(all_headers),
        body=body.encode(),
        truncated=False,
    )
    return _page(parsed, 0, result)


POST_FORM = '<form method="post" action="/comment"><textarea name="body"></textarea></form>'
TOKEN_FORM = (
    '<form method="post" action="/comment"><input type="hidden" name="csrf_token" value="x">'
    '<textarea name="body"></textarea></form>'
)


# -- CSRF ------------------------------------------------------------------------------


def test_csrf_form_without_token() -> None:
    (seen,) = analyse_csrf([page("http://a.test/", POST_FORM)])
    assert seen.confidence is Confidence.PROBABLE
    assert "POST http://a.test/comment" in seen.summary and "body" in seen.summary


@pytest.mark.parametrize(
    "body",
    [
        TOKEN_FORM,
        TOKEN_FORM.replace("csrf_token", "authenticity_token"),
        TOKEN_FORM.replace("csrf_token", "__RequestVerificationToken"),
        '<form action="/search"><input name="q"></form>',  # GET changes nothing
    ],
)
def test_csrf_safe_twins(body: str) -> None:
    assert analyse_csrf([page("http://a.test/", body)]) == []


def test_csrf_samesite_cookies_protect() -> None:
    strict = page("http://a.test/", POST_FORM, cookies=("sid=1; SameSite=Strict; HttpOnly",))
    assert analyse_csrf([strict]) == []
    mixed = page("http://a.test/", POST_FORM, cookies=("sid=1; SameSite=Lax", "pref=2"))
    assert len(analyse_csrf([mixed])) == 1


def test_one_form_on_many_pages_is_one_finding() -> None:
    pages = [page(f"http://a.test/p{i}", POST_FORM) for i in range(5)]
    assert len(analyse_csrf(pages)) == 1


# -- CSP and framing ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("policy", "problems"),
    [
        ("default-src 'self'; object-src 'none'; base-uri 'self'", []),
        ("script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'",
         ["'unsafe-inline' in script-src"]),
        ("script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'; base-uri 'none'", []),
        ("script-src 'self' 'unsafe-eval' https:; object-src 'none'; base-uri 'none'",
         ["'unsafe-eval' in script-src", "https: in script-src"]),
        ("script-src 'nonce-a' 'strict-dynamic' https:; object-src 'none'; base-uri 'none'", []),
        ("img-src *", ["no script-src or default-src", "no object-src", "no base-uri"]),
        ("default-src 'none'; base-uri 'none'", []),  # default-src 'none' covers objects
    ],
)  # fmt: skip
def test_csp_problems(policy: str, problems: list[str]) -> None:
    assert csp_problems(policy) == problems


def test_csp_missing_and_weak() -> None:
    script = "<script>var a=1;</script>"
    missing = page("http://a.test/", script, headers={})
    weak = page("http://a.test/w", script, {"content-security-policy": "img-src *"})
    good = page("http://a.test/g", script)
    plain = page("http://a.test/text", "<p>no forms, no scripts</p>", headers={})
    seen = analyse_csp([missing, weak, good, plain])
    assert sorted(s.summary.split(":")[0] for s in seen) == [
        "A page with forms or scripts has no Content-Security-Policy.",
        "The Content-Security-Policy is weak",
    ]


def test_csp_in_meta_counts() -> None:
    meta = (
        '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; '
        "object-src 'none'; base-uri 'self'\"><script>1</script>"
    )
    assert analyse_csp([page("http://a.test/", meta, headers={})]) == []


def test_clickjacking() -> None:
    assert len(analyse_clickjacking([page("http://a.test/", POST_FORM, headers={})])) == 1
    assert analyse_clickjacking([page("http://a.test/", POST_FORM)]) == []
    xfo = page("http://a.test/", POST_FORM, {"x-frame-options": "DENY"})
    assert analyse_clickjacking([xfo]) == []
    nothing = page("http://a.test/", "<p>no form</p>", headers={})
    assert analyse_clickjacking([nothing]) == []
    # frame-ancestors in a <meta> policy is ignored by browsers.
    meta = '<meta http-equiv="Content-Security-Policy" content="frame-ancestors \'none\'">'
    assert len(analyse_clickjacking([page("http://a.test/", meta + POST_FORM, headers={})])) == 1


# -- forms over HTTP, autocomplete ---------------------------------------------------------------

LOGIN = (
    '<form method="post" action="/login"><input name="u"><input type="password" name="p"></form>'
)


def test_cleartext() -> None:
    assert len(analyse_cleartext([page("http://a.test/", LOGIN)])) == 1
    assert analyse_cleartext([page("https://a.test/", LOGIN)]) == []
    to_http = LOGIN.replace('action="/login"', 'action="http://a.test/login"')
    (seen,) = analyse_cleartext([page("https://a.test/", to_http)])
    assert "submits over plain HTTP" in seen.summary


def test_autocomplete() -> None:
    assert len(analyse_autocomplete([page("https://a.test/", LOGIN)])) == 1
    hinted = LOGIN.replace('name="p"', 'name="p" autocomplete="current-password"')
    assert analyse_autocomplete([page("https://a.test/", hinted)]) == []


# -- resources ---------------------------------------------------------------------------------


def test_mixed_content() -> None:
    body = (
        '<script src="http://cdn.test/a.js"></script><img src="http://cdn.test/i.png">'
        '<link rel="stylesheet" href="http://cdn.test/s.css"><script src="/own.js"></script>'
    )
    seen = analyse_mixed_content([page("https://a.test/", body)])
    assert sorted(s.discriminator for s in seen) == [
        "http://cdn.test/a.js",
        "http://cdn.test/s.css",
    ]
    assert analyse_mixed_content([page("http://a.test/", body)]) == []  # not HTTPS


def test_sri() -> None:
    body = (
        '<script src="https://cdn.test/lib.js"></script>'
        '<script src="https://cdn.test/ok.js" integrity="sha384-x" crossorigin></script>'
        '<script src="/own.js"></script>'
    )
    (seen,) = analyse_sri([page("https://a.test/", body)])
    assert seen.discriminator == "https://cdn.test/lib.js"


# -- session ids, errors, DOM sinks ---------------------------------------------------------------


def test_session_in_url() -> None:
    body = '<a href="/cart;jsessionid=ABC123">c</a><a href="/x?PHPSESSID=f00&page=2">x</a>'
    seen = analyse_session_in_url([page("http://a.test/", body)])
    assert sorted(s.discriminator for s in seen) == ["jsessionid", "phpsessid"]
    assert all("ABC123" not in s.summary and "f00" not in s.summary for s in seen)
    assert analyse_session_in_url([page("http://a.test/", '<a href="/x?page=2">x</a>')]) == []


@pytest.mark.parametrize(
    ("body", "name"),
    [
        ('Traceback (most recent call last):\n  File "/srv/app.py"', "Python traceback"),
        ("<b>Fatal error</b>:  Uncaught Error in /var/www/x.php", "PHP error"),
        ("You have an error in your SQL syntax; check the manual", "MySQL error"),
        ("java.lang.NullPointerException: x\n\tat a.Foo.bar(Foo.java:1)", "Java stack trace"),
        ("ORA-00933: SQL command not properly ended", "Oracle error"),
    ],
)  # fmt: skip
def test_error_disclosure(body: str, name: str) -> None:
    (seen,) = analyse_errors([page("http://a.test/", body, status=500)])
    assert seen.discriminator == name
    assert seen.excerpt == f"signature: {name}"  # never the page, which holds paths


def test_errors_safe_twin() -> None:
    body = "<p>Something went wrong. Our engineers have been told.</p>"
    assert analyse_errors([page("http://a.test/", body, status=500)]) == []


@pytest.mark.parametrize(
    "script",
    [
        "document.getElementById('x').innerHTML = location.hash.slice(1);",
        "document.write(decodeURIComponent(location.search));",
        "eval(window.name)",
        "window.addEventListener('message', function(e) { out.innerHTML = e.data; });",
        "$('#x').html(new URLSearchParams(location.search).get('q'));",
    ],
)
def test_dom_sinks(script: str) -> None:
    (seen,) = analyse_dom_sinks([page("http://a.test/", f"<script>{script}</script>")])
    assert seen.confidence is Confidence.POSSIBLE


@pytest.mark.parametrize(
    "script",
    [
        "document.getElementById('x').textContent = location.hash.slice(1);",
        "var q = location.search;\nel.innerHTML = '<b>static</b>';",  # two statements
        "setTimeout(function () { go(location.hash); }, 10);",
    ],
)
def test_dom_sink_twins(script: str) -> None:
    assert analyse_dom_sinks([page("http://a.test/", f"<script>{script}</script>")]) == []


# -- findings -------------------------------------------------------------------------------------

TARGET = CrawlTarget(
    label="http://app.lab.test/",
    origin=Origin("http", "app.lab.test", 80),
    base_path="/",
    environment="test",
    max_pages=10,
    max_depth=2,
)


def test_metadata_is_complete() -> None:
    metas = page_check_metas()
    assert len(metas) == len(PAGE_CHECKS) == 10
    for meta in metas.values():
        assert meta.id.startswith("web-") and meta.category == "web"
        assert "nb" in meta.translations and meta.cwe


def test_findings_are_keyed_by_target_and_stable() -> None:
    pages = [page("http://app.lab.test/", LOGIN, headers={})]
    first = run_page_checks(pages, TARGET, NOW)
    again = run_page_checks(pages, TARGET, NOW)
    assert [f.id for f in first.findings] == [f.id for f in again.findings]
    assert set(first.runs.values()) == {"ran"} and len(first.runs) == 10
    by_check = {f.plugin_id: f for f in first.findings}
    assert set(by_check) == {
        "web-form-no-csrf-token",
        "web-csp-weak",
        "web-clickjacking",
        "web-form-cleartext",
        "web-password-autocomplete",
    }
    csrf = by_check["web-form-no-csrf-token"]
    assert (csrf.host, csrf.hostname, csrf.port) == ("10.20.0.5", "app.lab.test", 80)
    assert csrf.web_target == "http://app.lab.test/" and csrf.location == "http://app.lab.test/"
    assert csrf.severity is Severity.MEDIUM and csrf.cvss[0].base_score == 4.3
    assert by_check["web-password-autocomplete"].severity is Severity.INFO


def test_a_broken_check_does_not_hide_the_others() -> None:
    def boom(_pages: object) -> list[object]:
        raise ZeroDivisionError

    broken = PAGE_CHECKS[0].__class__(PAGE_CHECKS[0].meta, boom)  # type: ignore[arg-type]
    result = run_page_checks(
        [page("http://app.lab.test/", POST_FORM, headers={})], TARGET, NOW, (broken, PAGE_CHECKS[2])
    )
    assert result.runs == {
        "web-form-no-csrf-token": "error: ZeroDivisionError",
        "web-clickjacking": "ran",
    }
    assert [f.plugin_id for f in result.findings] == ["web-clickjacking"]


def test_no_answer_no_findings() -> None:
    assert run_page_checks([], TARGET, NOW).findings == []
