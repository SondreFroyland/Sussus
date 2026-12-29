"""Web check family (sussus/plugins_builtin): lab recordings and parsing of hostile answers.

The recordings in tests/fixtures/plugins/<plugin id>/ were made against the
web lab (lab/compose.d/web.yml) and are replayed exactly like the built-in
plugins' recordings. The parsing tests feed answers a target could send on
purpose: a target's response is untrusted input.
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

import pytest

from sussus.discovery.models import Service
from sussus.plugins.api import Confidence, HttpResponse, Plugin, WebVisit
from sussus.plugins.replay import ReplayContext
from tests.helpers import builtin_plugins

ROOT = Path(__file__).parents[2]
PLUGINS: dict[str, Any] = builtin_plugins("http_*.py", "https_*.py")
FIXTURES = ROOT / "tests" / "fixtures" / "plugins"
ALL_RECORDINGS = sorted(path for pid in PLUGINS for path in (FIXTURES / pid).glob("*.json"))
ALL_DATA = {path: json.loads(path.read_text(encoding="utf-8")) for path in ALL_RECORDINGS}
# A recording that ends in NoResult (a coverage gap) is replayed by test_plugin_recordings.py.
DATA = {path: data for path, data in ALL_DATA.items() if "no_result" not in data["expect"]}
RECORDINGS = sorted(DATA)

EXPECTED_IDS = {
    "http-directory-listing",
    "http-exposed-git",
    "http-exposed-env",
    "http-exposed-backup",
    "http-phpinfo",
    "http-admin-panel",
    "http-default-page",
    "http-risky-methods",
    "http-cors-misconfig",
    "http-insecure-cookie",
    "http-ms15-034",
    "https-hsts-missing",
}


def response(
    status: int = 200,
    body: bytes = b"",
    headers: tuple[tuple[str, str], ...] = (),
    *,
    url: str = "http://172.28.0.70/",
    truncated: bool = False,
) -> HttpResponse:
    return HttpResponse(url, status, headers, body, truncated)


class FakeContext:
    """Answers every request with one prepared response, and records what was asked."""

    def __init__(self, answer: HttpResponse, *, tls: bool = False, port: int = 80) -> None:
        self.answer = answer
        self.site = ""
        self.asked: list[tuple[str, str, dict[str, str]]] = []
        self._service = Service(port=port, proto="tcp", state="open", name="http", tls=tls)

    @property
    def address(self) -> str:
        return "172.28.0.70"

    hostname: str | None = None
    hostnames: tuple[str, ...] = ()
    visit = WebVisit()

    def for_check(self, check: str) -> FakeContext:
        return self

    @property
    def service(self) -> Service:
        return self._service

    def tcp(self) -> Any:
        raise AssertionError("web checks never open raw TCP sessions")

    async def http(
        self,
        method: Literal["GET", "HEAD", "OPTIONS"],
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
        max_body: int = 65536,
        enough: int | None = None,
        hostname: str | None = None,
    ) -> HttpResponse:
        assert method in ("GET", "HEAD", "OPTIONS")
        assert not follow_redirects
        self.asked.append((method, path, dict(headers or {})))
        return self.answer

    async def tls(self) -> Any:
        raise AssertionError("not used")

    async def nse(self, scripts: tuple[str, ...]) -> dict[str, str]:
        raise AssertionError("not used")


async def run(plugin_id: str, answer: HttpResponse, *, tls: bool = False) -> list[Any]:
    plugin: Plugin = PLUGINS[plugin_id]
    ctx = FakeContext(answer, tls=tls, port=443 if tls else 80)
    return await plugin.run(ctx)


# --- recordings -----------------------------------------------------------------


def test_family_is_complete() -> None:
    assert set(PLUGINS) == EXPECTED_IDS


def test_every_plugin_has_a_positive_and_a_negative_recording() -> None:
    kinds: dict[str, set[bool]] = {pid: set() for pid in PLUGINS}
    for path in RECORDINGS:
        kinds[path.parent.name].add(DATA[path]["expect"]["observations"] > 0)
    assert {pid for pid, k in kinds.items() if k != {True, False}} == set()


@pytest.mark.parametrize("path", RECORDINGS, ids=lambda p: f"{p.parent.name}/{p.stem}")
async def test_replay(path: Path) -> None:
    data: dict[str, Any] = DATA[path]
    plugin = PLUGINS[data["plugin"]]
    ctx = ReplayContext(data)
    assert plugin.applies(ctx.service)
    observations = await plugin.run(ctx)
    ctx.finish()
    expect = data["expect"]
    assert len(observations) == expect["observations"], expect.get("note", "")
    if "contains" in expect:
        assert any(expect["contains"] in o.summary for o in observations)
    for observation in observations:
        assert observation.summary and observation.confidence


def test_only_read_methods_and_the_fixed_origin_are_sent() -> None:
    allowed: tuple[dict[str, str], ...] = (
        {},
        {"Origin": "https://sussus-cors-check.invalid"},
        {"Range": "bytes=0-18446744073709551615"},  # http-ms15-034 only
    )
    for data in ALL_DATA.values():
        for event in data["events"]:
            assert event["type"] == "http"
            assert event["method"] in ("GET", "OPTIONS")
            assert event["follow_redirects"] is False
            assert event["headers"] in allowed
            if event["headers"].get("Range"):
                assert data["plugin"] == "http-ms15-034"


async def test_secrets_never_reach_the_evidence() -> None:
    """The lab plants dummy secrets; none of their values may appear in an observation."""
    text = []
    for data in DATA.values():
        for obs in await PLUGINS[data["plugin"]].run(ReplayContext(data)):
            text.append(f"{obs.summary}\n{obs.excerpt}")
    evidence = "\n".join(text)
    assert "DB_PASSWORD" in evidence  # the key names are kept
    for secret in ("not-a-real-token", "lab-dummy-not-a-secret", "bGFiLWR1bW15", "lab_dummy_user"):
        assert secret not in evidence


def test_applies_to_web_services_only() -> None:
    def svc(name: str, port: int, tls: bool = False) -> Service:
        return Service(port=port, proto="tcp", state="open", name=name, tls=tls)

    for pid, plugin in PLUGINS.items():
        assert not plugin.applies(svc("ssh", 22)), pid
        assert not plugin.applies(svc("redis", 6379)), pid
        if pid == "https-hsts-missing":
            assert plugin.applies(svc("http", 443, tls=True))
            assert not plugin.applies(svc("http", 80))
            assert not plugin.applies(svc("https", 443, tls=False))  # connect engine: no TLS
        else:
            assert plugin.applies(svc("http", 80)), pid
            assert plugin.applies(svc("https", 8443, tls=True)), pid


# --- directory listing ------------------------------------------------------------

LISTING = PLUGINS["http-directory-listing"]


def test_listing_markers() -> None:
    apache = b'<title>Index of /x</title>\n<h1>Index of /x</h1><a href="?C=N;O=D">Name</a>'
    nginx = b'<title>Index of /f/</title><h1>Index of /f/</h1><hr><pre><a href="../">../</a>'
    styled = b'<title>Index of /</title><h1 id="indextitle">Index of /</h1>'
    assert LISTING.listing_server(response(body=apache)) == "Apache mod_autoindex"
    assert LISTING.listing_server(response(body=nginx)) == "nginx autoindex"
    styled_apache = styled + b'<a href="?C=N;O=D">Name</a>'
    assert LISTING.listing_server(response(body=styled_apache)) == "Apache mod_autoindex"


@pytest.mark.parametrize(
    "body",
    [
        # Title and heading without any server-generated marker (review finding):
        # a hand-written page, a heading styled like Apache's, the strings repeated.
        b"<html><title>Index of /docs</title><h1>Index of /docs</h1>"
        b"<p>Our documentation index.</p></html>",
        b'<title>Index of /</title><h1 id="indextitle">Index of /</h1>',
        b"<title>Index of /</title><h1>Index of /</h1>" * 50,
        b"<p>The Index of / is our site map.</p>",
        b"<title>Index of /x</title><p>no heading</p>",
        b"<h1>Index of /x</h1>",
        b"\xff\xfe<title>Index of \xff",
        b"",
    ],
)
def test_listing_rejects_prose_and_garbage(body: bytes) -> None:
    assert LISTING.listing_server(response(body=body)) is None


def test_listing_needs_200() -> None:
    body = b"<title>Index of /</title><h1>Index of /</h1>"
    assert LISTING.listing_server(response(403, body)) is None


async def test_listing_unmarked_index_page_on_every_path_is_not_reported() -> None:
    body = b"<title>Index of /</title><h1>Index of /</h1><p>Welcome</p>"
    ctx = FakeContext(response(body=body))
    assert await LISTING.run(ctx) == []
    assert len(ctx.asked) == 6


# --- .env -------------------------------------------------------------------------

ENV = PLUGINS["http-exposed-env"]


def test_env_counts_pairs_and_ignores_comments() -> None:
    body = b"# comment\nAPP_ENV=prod\nexport DB_PASSWORD=x\n\nAPI_KEY = y\n"
    assert ENV.dotenv_keys(response(body=body)) == 3


@pytest.mark.parametrize(
    ("body", "headers"),
    [
        (b"<!DOCTYPE html><p>DB_PASSWORD=example</p>", ()),
        (b"A=1\nB=2\n", (("Content-Type", "text/html"),)),
        (b"A=1\n", ()),  # one pair is not enough
        (b"A=1\nB=2\nthis is prose\nmore prose\n", ()),
        (b"A=1\x00\nB=2\n", ()),
        (b"A=\xff\xfe\nB=2\n", ()),
        (b"", ()),
    ],
)
def test_env_rejects_non_dotenv(body: bytes, headers: tuple[tuple[str, str], ...]) -> None:
    assert ENV.dotenv_keys(response(body=body, headers=headers)) == 0


def test_env_truncated_last_line_is_not_counted() -> None:
    assert ENV.dotenv_keys(response(body=b"A=1\nB=2\nC=", truncated=True)) == 2


async def test_env_evidence_is_redacted() -> None:
    [obs] = await run("http-exposed-env", response(body=b"DB_PASSWORD=hunter2hunter2\nA=b\n"))
    assert obs.redacted and "hunter2" not in obs.excerpt and "DB_PASSWORD" in obs.excerpt


async def test_env_redaction_covers_every_dotenv_spelling() -> None:
    body = (
        b"export AWS_SECRET=exp0rtsecret\n"
        b"API_KEY = spacedsecret\n"
        b'TOKEN="quotedsecret"\n'
        b"MULTI='a b c singlesecret'\n"
    )
    [obs] = await run("http-exposed-env", response(body=body))
    assert obs.redacted
    for secret in ("exp0rtsecret", "spacedsecret", "quotedsecret", "singlesecret"):
        assert secret not in obs.excerpt + obs.summary
    assert "API_KEY" in obs.excerpt and "TOKEN" in obs.excerpt
    assert "AWS_SECRET=<" in obs.excerpt  # "export" is dropped, the key is kept


PEM_LINES = [
    "MHcCAQEEIBsyntheticSyntheticSyntheticSyntheticAAoGCCqGSM49",
    "AwEHoUQDQgAEsyntheticKEYmaterialSYNTHETICnotREALabcdefghijklmnopq==",
]


async def test_env_multiline_value_is_neither_counted_nor_shown() -> None:
    """Review finding: a padded base64 line of a quoted key looked like KEY=value."""
    keys = "".join(f"KEY_{i}=value{i}\n" for i in range(10))
    body = (
        keys + 'EC_PRIVATE_KEY="-----BEGIN EC PRIVATE KEY-----\n'
        f"{PEM_LINES[0]}\n{PEM_LINES[1]}\n"
        '-----END EC PRIVATE KEY-----"\n'
    ).encode()
    [obs] = await run("http-exposed-env", response(body=body))
    assert "11 KEY=value lines" in obs.summary
    assert "EC_PRIVATE_KEY=<" in obs.excerpt
    for fragment in ("MHcCAQ", "AwEHoUQ", "synthetic", "KEYmaterial", "END EC"):
        assert fragment not in obs.excerpt + obs.summary


@pytest.mark.parametrize("quote", ['"', "'", "`"])
def test_env_long_multiline_value_does_not_hide_the_file(quote: str) -> None:
    """Review finding: 25 continuation lines pushed the KEY= share below 80 %."""
    pem = "\n".join(f"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7{i}" for i in range(25))
    body = (
        "APP_NAME=Lab\nAPP_ENV=production\nAPP_KEY=base64:xxxx\n"
        f"JWT_PRIVATE_KEY={quote}-----BEGIN PRIVATE KEY-----\n{pem}\n"
        f"-----END PRIVATE KEY-----{quote}\nDB_PASSWORD=secret\n"
    ).encode()
    assert ENV.dotenv_keys(response(body=body)) == 5


@pytest.mark.parametrize(
    ("body", "keys"),
    [
        (b'A="one \\" still open\nB=inside\n"\nC=3\n', 2),  # escaped quote does not close
        (b'A="ends with a backslash \\\\"\nB=2\n', 2),  # escaped backslash, then the quote
        (b"A='it\\'s'\nB=2\n", 2),  # no escapes in single quotes: closed at the second '
        (b"A=\"\"\nB=''\nC=``\n", 3),  # empty quoted values
        (b'A=1\nB=x"y\nC=3\n', 3),  # a quote inside an unquoted value
    ],
)
def test_env_quote_tracking(body: bytes, keys: int) -> None:
    assert ENV.dotenv_keys(response(body=body)) == keys


@pytest.mark.parametrize(
    "body",
    [
        b'A=1\nB="\n' + b"<anything at all>\n" * 1000,  # a quote that never closes
        b'A=1\nB=2\nC="\n' + b"line\n" * 300 + b'"\n',  # a value longer than the cap
    ],
)
def test_env_unclosed_or_endless_quote_is_not_dotenv(body: bytes) -> None:
    assert ENV.dotenv_keys(response(body=body)) == 0


def test_env_quote_cut_by_the_size_cap_is_accepted() -> None:
    body = b'A=1\nB=2\nC="-----BEGIN KEY-----\nMIIabc\nMIIdef'
    assert ENV.dotenv_keys(response(body=body, truncated=True)) == 3


@pytest.mark.parametrize("plugin_id", ["http-exposed-env", "http-exposed-git"])
async def test_redaction_input_is_bounded(plugin_id: str) -> None:
    """Review finding: redact_pairs is quadratic in a line's length; a 60 000-space
    value took 12-25 s of the event loop. The plugins pass it short lines only."""
    first = b"ref: refs/heads/main\n" if plugin_id == "http-exposed-git" else b"A=1\n"
    body = first + b"B=x" + b" " * 60000 + b"y\n"
    started = time.process_time()
    observations = await run(plugin_id, response(body=body))
    assert observations
    assert time.process_time() - started < 1.0


def test_env_quote_scan_is_linear() -> None:
    body = b'A=1\nB="' + b'\\"' * 30000 + b"\n" + b'\\"' * 30000 + b'"\n'
    started = time.process_time()
    assert ENV.dotenv_keys(response(body=body)) == 2
    assert time.process_time() - started < 1.0


# --- .git ---------------------------------------------------------------------------


async def test_git_config_credentials_are_redacted() -> None:
    """Remote URLs in .git/config may carry tokens; git writes them as "key = value"."""
    config = (
        b"[core]\n\trepositoryformatversion = 0\n"
        b'[remote "origin"]\n'
        b"\turl = https://lab:FAKE-TOKEN-123@example.invalid/x.git\n"
        b"\tpushurl=https://u:FAKE-TOKEN-456@example.invalid/x.git\n"
        b'[http "https://example.invalid/"]\n\textraHeader = Authorization: Bearer FAKE-789\n'
    )
    observations = await run("http-exposed-git", response(body=config))
    assert observations  # both paths get the same answer here
    for obs in observations:
        assert obs.redacted
        for secret in ("FAKE-TOKEN-123", "FAKE-TOKEN-456", "FAKE-789", "example.invalid"):
            assert secret not in obs.excerpt + obs.summary


@pytest.mark.parametrize(
    "body",
    [
        b"<html><p>ref: refs/heads/main and [core]</p></html>",
        b"see ref: refs/heads/main",  # not at the start
        b"0123456789abcdef",  # too short for a commit id
        b"",
    ],
)
async def test_git_rejects_lookalikes(body: bytes) -> None:
    assert await run("http-exposed-git", response(body=body)) == []


# --- backups ------------------------------------------------------------------------

BACKUP = PLUGINS["http-exposed-backup"]


@pytest.mark.parametrize(
    ("kind", "body", "headers", "expected"),
    [
        ("zip", b"PK\x03\x04rest", (), True),
        ("zip", b"PK\x05\x06" + bytes(18), (), True),
        ("zip", b"<html>PK\x03\x04", (), False),
        ("gzip", b"\x1f\x8b\x08\x00rest", (), True),
        # A soft-404 page compressed by a server that ignores Accept-Encoding.
        (
            "gzip",
            b"\x1f\x8b\x08\x00rest",
            (("Content-Encoding", "gzip"), ("Content-Type", "text/html")),
            False,
        ),
        ("sql", b"-- MySQL dump 10.13\n", (), True),
        ("sql", b"--\n-- PostgreSQL database dump\n--\n", (), True),
        ("sql", b"<html>-- MySQL dump 10.13", (("Content-Type", "text/html"),), False),
        ("sql", b"SELECT 1; -- MySQL dump  later in the text" + b"x" * 700, (), False),
        ("sql", b"-- MySQL dump", (("Content-Encoding", "gzip"),), False),
        ("php", b"<?php echo 1;", (), True),
        ("php", b"<!DOCTYPE html><?php", (), False),
        ("webconfig", b'<?xml version="1.0"?>\n<configuration>', (), True),
        ("webconfig", b"<html><configuration>", (), False),
        ("unknown", b"PK\x03\x04", (), False),
    ],
)
def test_backup_signatures(
    kind: str, body: bytes, headers: tuple[tuple[str, str], ...], expected: bool
) -> None:
    assert BACKUP.signature(kind, response(body=body, headers=headers)) is expected


def test_backup_needs_200_and_a_body() -> None:
    assert not BACKUP.signature("zip", response(206, b"PK\x03\x04"))
    assert not BACKUP.signature("zip", response(200, b""))


async def test_backup_reads_little_and_shows_no_content() -> None:
    answer = response(body=b"<?php $password = 'hunter2';", headers=(("Content-Length", "9e9"),))
    plugin: Plugin = BACKUP
    ctx = FakeContext(answer)
    observations = await plugin.run(ctx)
    assert len(ctx.asked) == 14  # the fixed list, nothing more
    php = [o for o in observations if o.discriminator.endswith(".php.bak")]
    assert len(php) == 4
    assert all("hunter2" not in o.excerpt + o.summary for o in observations)
    assert all("Content-Length unknown" in o.summary for o in observations)


# --- phpinfo --------------------------------------------------------------------------

PHPINFO = PLUGINS["http-phpinfo"]


def test_phpinfo_version() -> None:
    body = b'<title>PHP 8.3.14 - phpinfo()</title>\n<h1 class="p">PHP Version 8.3.14</h1>'
    assert PHPINFO.php_version(response(body=body)) == "8.3.14"
    old = b'<title>phpinfo()</title><h1 class="p">PHP Version 5.6.40-0+deb8u1</h1>'
    assert PHPINFO.php_version(response(body=old)) == "5.6.40-0+deb8u1"


@pytest.mark.parametrize(
    "body",
    [
        b"<p>Call phpinfo() to see the PHP Version</p>",
        b'<title>phpinfo()</title><h1 class="p">PHP Version <script>x</script></h1>',
        b'<title>phpinfo()</title><h1 class="p">PHP Version ' + b"9" * 100 + b"</h1>",
    ],
)
def test_phpinfo_rejects_lookalikes(body: bytes) -> None:
    assert PHPINFO.php_version(response(body=body)) is None


# --- admin panels ----------------------------------------------------------------------


async def test_admin_panel_401_is_not_a_finding() -> None:
    body = b"<title>Apache Status</title><h1>Apache Server Status for x</h1>"
    assert await run("http-admin-panel", response(401, body)) == []


async def test_admin_panel_reports_each_path_once() -> None:
    body = (
        b"<title>Apache Status</title><h1>Apache Server Status for x</h1>"
        b"Active connections: 1 server accepts handled requests"
    )
    observations = await run("http-admin-panel", response(body=body))
    assert sorted(o.discriminator for o in observations) == ["/nginx_status", "/server-status"]
    assert all("Active connections: 1" not in o.excerpt for o in observations)


# --- default page ------------------------------------------------------------------------

DEFAULT = PLUGINS["http-default-page"]


@pytest.mark.parametrize(
    ("body", "server"),
    [
        (b"<html><body><h1>It works!</h1></body></html>", "Apache httpd"),
        (b"<title>It works! Apache httpd</title>", "Apache httpd"),
        (b"<title>Welcome to nginx!</title><h1>Welcome to nginx!</h1>", "nginx"),
        (b"<p>It works! Welcome to nginx!</p>", None),
        (b"<title>Welcome to nginx!</title>", None),
    ],
)
def test_default_page_markers(body: bytes, server: str | None) -> None:
    assert DEFAULT.default_page(response(body=body)) == server


# --- risky methods --------------------------------------------------------------------------

METHODS = PLUGINS["http-risky-methods"]


def test_allow_parsing_is_bounded_and_strict() -> None:
    hostile = (
        ("Allow", "get, put ,  , DELETE\r\nX: y, <script>, " + "A," * 500),
        ("Public", "TRACE"),
        ("Allow", "PUT"),
    )
    methods = METHODS.advertised(response(headers=hostile))
    assert methods[:2] == ("GET", "PUT")
    assert "TRACE" in methods and "<SCRIPT>" not in methods
    assert len(methods) <= 64 and len(set(methods)) == len(methods)


async def test_risky_methods_is_probable_and_ignores_safe_lists() -> None:
    [obs] = await run("http-risky-methods", response(204, headers=(("Allow", "GET, PUT"),)))
    assert obs.confidence is Confidence.PROBABLE and "PUT" in obs.summary
    assert await run("http-risky-methods", response(headers=(("Allow", "GET, HEAD"),))) == []
    assert await run("http-risky-methods", response(500, headers=(("Allow", "PUT"),))) == []


async def test_risky_methods_sends_only_options() -> None:
    ctx = FakeContext(response())
    await METHODS.run(ctx)
    assert ctx.asked == [("OPTIONS", "/", {})]


# --- CORS ---------------------------------------------------------------------------------

CORS = PLUGINS["http-cors-misconfig"]
ORIGIN = "https://sussus-cors-check.invalid"


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ((("Access-Control-Allow-Origin", ORIGIN),), Confidence.CONFIRMED),
        (
            (
                ("Access-Control-Allow-Origin", f" {ORIGIN} "),
                ("Access-Control-Allow-Credentials", "TRUE"),
            ),
            Confidence.CONFIRMED,
        ),
        (
            (("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")),
            Confidence.PROBABLE,
        ),
        ((("Access-Control-Allow-Origin", "*"),), None),
        ((("Access-Control-Allow-Origin", ORIGIN + ".evil"),), None),
        ((("Access-Control-Allow-Origin", "https://app.example"),), None),
        ((), None),
    ],
)
def test_cors_assessment(headers: tuple[tuple[str, str], ...], expected: Confidence | None) -> None:
    result = CORS.assess(response(headers=headers))
    assert (result[1] if result else None) is expected


def test_cors_credentials_value_is_case_sensitive() -> None:
    """Fetch only honours exactly "true"; "TRUE" means no credentials."""
    origin = ("Access-Control-Allow-Origin", ORIGIN)
    upper = CORS.assess(response(headers=(origin, ("Access-Control-Allow-Credentials", "TRUE"))))
    exact = CORS.assess(response(headers=(origin, ("Access-Control-Allow-Credentials", "true"))))
    assert "without credentials" in upper[0]
    assert "allows credentials" in exact[0]


async def test_cors_sends_the_fixed_origin() -> None:
    ctx = FakeContext(response())
    await CORS.run(ctx)
    assert ctx.asked == [("GET", "/", {"Origin": ORIGIN})]


# --- cookies ---------------------------------------------------------------------------------

COOKIE = PLUGINS["http-insecure-cookie"]


def test_cookie_parsing() -> None:
    cookie = COOKIE.parse("sid=abc; Path=/; HttpOnly; SameSite=None; secure")
    assert cookie.name == "sid"
    assert {"httponly", "secure", "samesite", "path"} <= cookie.attributes
    assert cookie.samesite == "none" and not cookie.deletes
    assert COOKIE.parse("sid=; Max-Age=0").deletes
    assert COOKIE.parse("sid=x; max-age=-1").deletes
    assert not COOKIE.parse("sid=x; Max-Age=3600").deletes
    assert COOKIE.parse("sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT").deletes
    assert COOKIE.parse('sid=""; Path=/').deletes


@pytest.mark.parametrize(
    ("header", "deletes"),
    [
        # Review finding: a placeholder value with a past Expires clears the cookie.
        ("sid=abc; Expires=Thu, 01 Jan 1970 00:00:00 GMT", True),
        ("sid=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/", True),
        ("sid=abc; Expires=Thu, 01-Jan-70 00:00:01 GMT", True),  # 70-99 mean 19xx
        ("sid=abc; Expires=Mon, 31 Dec 1999 23:59:59 GMT", True),
        ("sid=abc; Expires=Wed, 21 Oct 2037 07:28:00 GMT", False),
        ("sid=abc; Expires=Wed, 21-Oct-37 07:28:00 GMT", False),  # 0-69 mean 20xx
        # Max-Age wins over Expires (RFC 6265 section 4.1.2.2).
        ("sid=abc; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT", False),
        ("sid=abc; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=3600", False),
        # Invalid dates are ignored, so the cookie stays.
        ("sid=abc; Expires=Thu, 01 Jan 1500 00:00:00 GMT", False),
        ("sid=abc; Expires=garbage", False),
        ("sid=abc; Expires=", False),
        ("sid=abc; Expires=01 Jan 19700", False),
        ("sid=abc; Expires=" + "1 " * 5000, False),
    ],
)
def test_cookie_past_expires_is_a_deletion(header: str, deletes: bool) -> None:
    cookie = COOKIE.parse(header)
    assert cookie is not None and cookie.deletes is deletes


async def test_cookie_cleared_by_past_expires_is_not_reported() -> None:
    headers = (("Set-Cookie", "sid=abc; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),)
    assert await run("http-insecure-cookie", response(headers=headers), tls=True) == []


@pytest.mark.parametrize(
    "header", ["no-equals-sign", "=value", "bad name=1", "a\x00b=1", "x" * 65 + "=1"]
)
def test_cookie_parsing_rejects_malformed(header: str) -> None:
    assert COOKIE.parse(header) is None


def test_cookie_problems() -> None:
    plain = COOKIE.parse("a=1")
    assert COOKIE.problems(plain, tls=False) == ["no HttpOnly"]
    assert COOKIE.problems(plain, tls=True) == ["no HttpOnly", "no Secure on HTTPS"]
    none = COOKIE.parse("a=1; HttpOnly; SameSite=None")
    assert COOKIE.problems(none, tls=False) == ["SameSite=None without Secure"]
    good = COOKIE.parse("a=1; HttpOnly; Secure; SameSite=Lax")
    assert COOKIE.problems(good, tls=True) == []


async def test_cookie_evidence_has_names_but_no_values() -> None:
    headers = (
        ("Set-Cookie", "session=SECRETVALUE123; Path=/; secretattr123"),
        ("Set-Cookie", "gone=; Max-Age=0"),
        ("Set-Cookie", "ok=1; HttpOnly; Secure"),
    )
    [obs] = await run("http-insecure-cookie", response(headers=headers), tls=True)
    assert "session" in obs.summary and "gone" not in obs.summary and "ok" not in obs.excerpt
    assert "SECRETVALUE123" not in obs.excerpt + obs.summary
    assert "secretattr123" not in obs.excerpt


# --- HSTS ------------------------------------------------------------------------------------

HSTS = PLUGINS["https-hsts-missing"]


@pytest.mark.parametrize(
    ("value", "age"),
    [
        ("max-age=31536000; includeSubDomains", 31536000),
        ('max-age="300"', 300),
        ("  MAX-AGE = 0 ;preload", 0),
        ("includeSubDomains", None),  # max-age is required
        ("max-age=1; max-age=31536000", None),  # duplicate directive
        ("max-age=-5", None),
        ("max-age=1e9", None),
        ("max-age=" + "9" * 40, None),
        ("max-age", None),
    ],
)
def test_hsts_max_age(value: str, age: int | None) -> None:
    assert HSTS.max_age(value) == age


@pytest.mark.parametrize(
    ("headers", "problem"),
    [
        ((), "no Strict-Transport-Security"),
        ((("Strict-Transport-Security", "max-age=0"),), "max-age=0"),
        ((("Strict-Transport-Security", "max-age=86400"),), "below 15768000"),
        ((("Strict-Transport-Security", "garbage"),), "invalid"),
        # Only the first header counts (RFC 6797 section 8.1).
        (
            (
                ("Strict-Transport-Security", "max-age=10"),
                ("Strict-Transport-Security", "max-age=31536000"),
            ),
            "below",
        ),
        ((("Strict-Transport-Security", "max-age=15768000"),), None),
    ],
)
def test_hsts_problem(headers: tuple[tuple[str, str], ...], problem: str | None) -> None:
    found = HSTS.problem(response(headers=headers, url="https://172.28.0.70/"))
    assert (found is None) if problem is None else (problem in (found or ""))


async def test_hsts_needs_an_https_answer() -> None:
    assert await run("https-hsts-missing", response(url="http://172.28.0.70:443/"), tls=True) == []
    observations = await run("https-hsts-missing", response(url="https://172.28.0.70/"), tls=True)
    assert len(observations) == 1
