"""Intrusive probes (sussus.web.intrusive) against a simulated application.

``App`` has one planted weakness per path and a simulated clock: a delay the
"database" or "shell" would sleep advances the clock instead. With
``hard=True`` every weakness is fixed and nothing may be found. No socket.
"""

from __future__ import annotations

import html
import posixpath
import re
from dataclasses import dataclass, field

import httpx

from sussus.engagement.web import Origin
from sussus.findings.models import Confidence
from sussus.net.http import HttpResult
from sussus.web.crawl import CrawlTarget, _page
from sussus.web.intrusive import (
    COMMAND,
    INTRUSIVE_METAS,
    SQLI,
    SSRF,
    SSTI,
    IntrusiveProber,
    IntrusiveResult,
)
from sussus.web.model import Page
from sussus.web.probes import INCLUSION, TRAVERSAL, collect_params
from sussus.web.timing import TimeBudget
from sussus.web.urls import WebUrl, normalize

ORIGIN = Origin("http", "app.lab.test", 80)
TARGET = CrawlTarget("http://app.lab.test/app/", ORIGIN, "/app/", "test", 50, 3)
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
CALLBACK = "http://10.20.0.99:8099/"

ECHO = re.compile(r"(?:;|\||&&|\n)echo (\w+)\$\(\(40\+2\)\)x|[`(]echo (\w+)\$\(\(40\+2\)\)x")
SLEEP = re.compile(r"(?:;|\||`|\$\()sleep (\d+)")
MYSQL_SLEEP = re.compile(r"^7 AND \(SELECT 1 FROM \(SELECT SLEEP\((\d+)\)\)\w+\)$")
PG_SLEEP = re.compile(
    r"^bob' AND \(SELECT 1 FROM pg_sleep\((\d+)\)\) IS NOT NULL AND '(\w+)'='(\w+)$"
)


class Budget(Exception):
    pass


class SplitHeader(httpx.RemoteProtocolError):
    """The value came back in a header line of its own: an answer that is not HTTP."""


class Transport(Exception):
    pass


@dataclass
class FakeCallback:
    expected: set[str] = field(default_factory=set)
    hits: dict[str, str] = field(default_factory=dict)
    refused: int = 0

    def url(self, marker: str, suffix: str = "") -> str:
        return f"{CALLBACK}{marker}{suffix}"

    def answer(self, marker: str) -> str:
        return f"{marker}-rfi-ok"

    def expect(self, marker: str) -> None:
        self.expected.add(marker)

    async def wait_for(self, marker: str, seconds: float) -> str | None:
        return self.hits.get(marker)

    def called(self, url: str, source: str) -> str | None:
        """The target fetches ``url``: what the listener would serve."""
        if not url.startswith(CALLBACK):
            raise AssertionError(f"the target was pointed elsewhere: {url}")
        name = url[len(CALLBACK) :]
        marker = name.removesuffix(".txt")
        if marker not in self.expected:
            return None
        self.hits.setdefault(marker, source)
        return self.answer(marker) if name.endswith(".txt") else "ok"


type Answer = tuple[int, str]


@dataclass
class App:
    callback: FakeCallback
    hard: bool = False
    sent: list[WebUrl] = field(default_factory=list)
    delay: float = 0.0  # what the last answer slept
    picky: bool = False  # /app/item: 500 for anything but the original value
    down_after: int | None = None  # every answer is a 500 after this many requests
    one_answer: tuple[int, int | None] | None = None  # request number -> status, None: dropped
    split: str = ""  # /app/item: a value with this in it breaks the answer's headers

    def answer(self, url: WebUrl) -> Answer:
        q = dict(url.query)
        weak = not self.hard
        self.delay = 0.0
        path = url.path
        if self.one_answer is not None and len(self.sent) - 1 == self.one_answer[0]:
            if self.one_answer[1] is None:
                raise Transport
            return self.one_answer[1], "slow down"
        if self.down_after is not None and len(self.sent) > self.down_after:
            return 500, "down"
        if path == "/app/item" and self.split and self.split in q.get("id", ""):
            raise SplitHeader("illegal header line: bytearray(b'echo sus1x')")
        if path == "/app/item" and self.picky and q.get("id") != "7":
            return 500, "Internal Server Error"
        if path == "/app/":
            return 200, "<p>Lab shop</p>"
        if path == "/app/item":  # a number in a MySQL condition
            v = q.get("id", "")
            if weak and (m := MYSQL_SLEEP.match(v)):
                self.delay = float(m.group(1))
                return 200, "<p>Item 7: a hat</p>"
            if weak and v == "7 AND 1=1":
                return 200, "<p>Item 7: a hat</p>"
            if weak and v == "7 AND 1=2":
                return 200, "<p>No such item</p>"
            if weak and "'" in v:
                return 500, "You have an error in your SQL syntax"
            return (200, "<p>Item 7: a hat</p>") if v == "7" else (200, "<p>No such item</p>")
        if path == "/app/user":  # text in a PostgreSQL condition
            v = q.get("name", "")
            if weak and (m := PG_SLEEP.match(v)):
                self.delay = float(m.group(1))
                return 200, "<p>User bob, 3 orders</p>"
            if weak and (m := re.match(r"^bob' AND '(\w+)'='(\w+)$", v)):
                same = m.group(1) == m.group(2)
                return 200, "<p>User bob, 3 orders</p>" if same else "<p>No such user</p>"
            if v == "bob":
                return 200, "<p>User bob, 3 orders</p>"
            return 200, "<p>No such user</p>"
        if path == "/app/ping":  # a shell that shows its output
            v = q.get("host", "")
            out = ""
            if weak:
                for m in ECHO.finditer(v):
                    out += f"{m.group(1) or m.group(2)}42x\n"
            return 200, f"<pre>PING {html.escape(v)}\n{html.escape(out)}</pre>"
        if path == "/app/blind":  # a shell that shows nothing
            v = q.get("job", "")
            if weak and (m := SLEEP.search(v)):
                self.delay = float(m.group(1))
            return 200, "<p>Job queued</p>"
        if path == "/app/hello":  # a template
            v = q.get("name", "")
            shown = v.replace("{{7*191}}", "1337") if weak else v
            return 200, f"<p>Hello {html.escape(shown)}</p>"
        if path == "/app/fetch":  # fetches a URL and shows it
            u = q.get("url", "")
            if u.startswith(CALLBACK) and weak:
                body = self.callback.called(u, "10.20.0.5") or ""
                return 200, f"<pre>{html.escape(body)}</pre>"
            return 200, "<p>Only our own feeds are fetched.</p>"
        if path == "/app/view":  # a file under a directory, resolved with normpath
            name = q.get("file", "")
            resolved = posixpath.normpath(name) if weak else name
            if resolved == "intro.txt":
                return 200, "<p>Welcome to the lab shop. We sell shoes and hats.</p>"
            if weak and resolved.endswith("etc/passwd"):
                return 200, f"<pre>{PASSWD}</pre>"
            return 404, "<p>No such file</p>"
        if path == "/app/show":  # PHP-style include
            name = q.get("page", "")
            if name in ("home", "about"):
                return 200, f"<p>{name} page</p>"
            if weak and name.startswith(CALLBACK):
                return 200, f"<div>{self.callback.called(name, '10.20.0.5') or ''}</div>"
            if weak and name.endswith("etc/passwd"):
                return 200, f"<div>{PASSWD}</div>"
            if weak:
                return 200, f"Warning: include({html.escape(name)}.php): Failed to open stream"
            return 404, "<p>Not found</p>"
        return 404, "not found"

    def result(self, url: WebUrl) -> HttpResult:
        status, body = self.answer(url)
        headers = (("content-type", "text/html; charset=utf-8"),)
        return HttpResult(str(url), "10.20.0.5", status, headers, body.encode(), False)


@dataclass
class Clock:
    now: float = 1000.0

    def __call__(self) -> float:
        return self.now


@dataclass
class Fetcher:
    app: App
    clock: Clock
    budget: int = 2000
    sent: int = 0

    async def fetch(self, url: WebUrl, *, max_body: int = 0, check: str = "") -> HttpResult:
        if self.sent >= self.budget:
            raise Budget
        self.sent += 1
        self.app.sent.append(url)
        result = self.app.result(url)
        self.clock.now += 0.1 + self.app.delay
        return result


PATHS = (
    "/app/?",
    "/app/item?id=7",
    "/app/user?name=bob",
    "/app/ping?host=127.0.0.1",
    "/app/blind?job=a",
    "/app/hello?name=you",
    "/app/fetch?url=http://feeds.lab.test/a",
    "/app/view?file=intro.txt",
    "/app/show?page=home",
)


def crawled(app: App) -> list[Page]:
    pages = []
    for depth, raw in enumerate(PATHS):
        url = normalize("http://app.lab.test" + raw.rstrip("?"))
        assert url is not None
        pages.append(_page(url, min(depth, 1), app.result(url)))
    return pages


@dataclass
class Run:
    prober: IntrusiveProber
    result: IntrusiveResult
    app: App
    callback: FakeCallback

    def by_key(self, check: str) -> dict[str, Confidence]:
        return {s.discriminator: s.confidence for s in self.prober.result.seen.get(check, [])}


async def run(
    *,
    hard: bool = False,
    seconds: float = 120,
    callback: bool = True,
    budget: int = 2000,
    **app_options: object,
) -> Run:
    fake = FakeCallback()
    app = App(fake, hard=hard, **app_options)  # type: ignore[arg-type]
    clock = Clock()
    pages = crawled(app)
    prober = IntrusiveProber(
        Fetcher(app, clock),
        TARGET,
        pages,
        transport_errors=(Transport, SplitHeader),
        budget_error=Budget,
        clock=clock,
        response_timeout=10.0,
        time_budget=TimeBudget(seconds),
    )
    params = collect_params(pages, TARGET)
    await prober.run(params)
    result = await prober.run_intrusive(
        params,
        Fetcher(app, clock, budget=budget),
        callback=fake if callback else None,
        callback_problem="" if callback else "no route to the target",
    )
    return Run(prober, result, app, fake)


async def test_every_planted_case_is_found() -> None:
    r = await run()
    assert r.by_key(SQLI) == {
        "/app/item?id": Confidence.CONFIRMED,  # boolean (number) and a MySQL delay
        "/app/user?name": Confidence.CONFIRMED,  # boolean (text) and a PostgreSQL delay
    }
    assert r.by_key(COMMAND) == {
        "/app/ping?host": Confidence.CONFIRMED,  # echo
        "/app/blind?job": Confidence.CONFIRMED,  # sleep
    }
    assert r.by_key(SSTI) == {"/app/hello?name": Confidence.CONFIRMED}
    assert r.by_key(SSRF) == {"/app/fetch?url": Confidence.CONFIRMED}
    assert r.by_key(TRAVERSAL) == {"/app/view?file": Confidence.CONFIRMED}
    assert r.by_key(INCLUSION) == {"/app/show?page": Confidence.CONFIRMED}
    assert r.result.stopped == "" and r.result.callback == CALLBACK
    assert r.result.probed == [p.key for p in collect_params(crawled(r.app), TARGET)]
    # fetch?url, ping?host (by name), view?file, show?page; two called back.
    assert r.result.callbacks == 2 and r.result.callback_probes == 4
    # Three delays found (MySQL, PostgreSQL, sleep), each 2 + 0 + 4 s.
    assert 17 < r.result.time_spent < 19


async def test_the_safe_twin_is_silent() -> None:
    r = await run(hard=True)
    assert r.prober.result.seen == {}
    assert r.result.stopped == "" and r.result.timing_skipped == {}
    assert len(r.result.probed) == r.result.params == 8
    assert r.result.time_spent < 1


async def test_a_file_read_keeps_no_content() -> None:
    r = await run()
    [seen] = r.prober.result.seen[TRAVERSAL]
    assert "root:" not in seen.summary + seen.excerpt
    assert "signature: /etc/passwd" in seen.excerpt and "sha256: " in seen.excerpt
    assert seen.cvss  # a file read is worse than the probable finding


async def test_the_original_value_is_not_in_the_evidence() -> None:
    r = await run()
    for observations in r.prober.result.seen.values():
        for seen in observations:
            assert "127.0.0.1" not in seen.excerpt, seen  # /app/ping?host's value
            assert "bob" not in seen.excerpt, seen


async def test_no_callback_means_no_ssrf_or_remote_probe() -> None:
    r = await run(callback=False)
    assert SSRF not in r.prober.result.seen
    assert r.result.callback == "none: no route to the target"
    assert r.result.callback_probes == 0
    assert not any(CALLBACK in v for u in r.app.sent for _, v in u.query)
    # The include is still confirmed, by reading a file.
    assert r.by_key(INCLUSION) == {"/app/show?page": Confidence.CONFIRMED}


async def test_the_target_is_pointed_only_at_the_listener() -> None:
    r = await run()
    for url in r.app.sent:
        for _, value in url.query:
            if "://" in value and not value.startswith("http://feeds.lab.test/"):
                # The listener, or level 2's open-redirect probe (never fetched).
                assert value.startswith(CALLBACK) or value.endswith(".example.invalid/"), value


async def test_the_time_budget_limits_delays_and_coverage() -> None:
    r = await run(seconds=7)  # one positive template (6 s), not a second
    assert sum(1 for v in r.result.timing_skipped.values() if v == "time_budget") >= 1
    assert len(r.result.probed) < r.result.params
    assert r.result.time_spent <= 7


async def test_the_request_budget_stops_the_run() -> None:
    r = await run(budget=30)
    assert r.result.stopped == "budget"
    assert r.result.requests == 30


async def test_only_get_and_one_parameter_changed() -> None:
    r = await run()
    originals = {u.path: dict(u.query) for p in PATHS if (u := normalize("http://x" + p))}
    for url in r.app.sent:
        assert url.origin == ORIGIN
        changed = {k for k, v in url.query if originals[url.path].get(k) != v}
        assert len(changed) <= 1, url


def test_metadata_is_consistent() -> None:
    # PluginMeta checks severity against the CVSS vector when it is built.
    ids = {m.id for m in INTRUSIVE_METAS}
    assert ids == {SQLI, COMMAND, SSTI, SSRF}
    assert all(m.translations["nb"].name for m in INTRUSIVE_METAS)


async def test_server_errors_from_payloads_do_not_stop_the_run() -> None:
    # Every probe value of /app/item gets a 500; its original value still answers.
    r = await run(hard=True, picky=True)
    assert r.result.stopped == ""
    assert len(r.result.probed) == r.result.params


async def test_an_intrusive_probe_the_application_did_not_answer_is_not_probed() -> None:
    """One 429 or dropped connection among the payloads of a parameter is enough."""
    clean = await run(hard=True)
    assert clean.result.unanswered == 0
    level2 = len(clean.app.sent) - clean.result.requests
    item = "/app/item?id"
    for what in (429, None):
        first = next(
            n for n, u in enumerate(clean.app.sent) if n > level2 and u.path == "/app/item"
        )
        r = await run(hard=True, one_answer=(first, what))
        assert item not in r.result.probed
        assert r.result.unanswered == 1 and len(r.result.probed) == r.result.params - 1


async def test_a_header_the_value_broke_is_an_answer() -> None:
    """The lab's /app/go writes the value into ``Location`` with its line break, each time."""
    r = await run(hard=True, split="\n")
    assert r.result.unanswered == 0 and len(r.result.probed) == r.result.params
    # A page that answers other values like that too is one nobody could read.
    r = await run(hard=True, split="sus")
    assert "/app/item?id" not in r.result.probed and r.result.unanswered == 1


async def test_a_gap_at_level_2_is_a_gap_here_too() -> None:
    """Level 2 lost its first marker, so nobody saw that the value is reflected, no template
    probe was sent, and the older scan's template injection was "closed"."""
    clean = await run()
    hello = next(
        n
        for n, u in enumerate(clean.app.sent)
        if u.path == "/app/hello" and dict(u.query)["name"] != "you"
    )
    assert clean.by_key(SSTI) != {}
    r = await run(one_answer=(hello, 429))
    assert r.by_key(SSTI) == {} and "/app/hello?name" not in r.result.probed
    assert r.result.unanswered == 1


async def test_a_server_that_stays_down_stops_the_run() -> None:
    first = await run(hard=True)
    level2 = len(first.app.sent) - first.result.requests
    r = await run(hard=True, down_after=level2 + 5)
    assert r.result.stopped == "server_errors"
    assert r.result.requests <= 5 + 3 + 1  # three 500s, one recheck


async def test_found_shells_get_no_sql_and_found_sql_gets_no_shell() -> None:
    r = await run()

    def values(path: str) -> list[str]:
        return [v for u in r.app.sent if u.path == path for _, v in u.query]

    for path in ("/app/ping", "/app/blind"):
        assert not [v for v in values(path) if re.search(r"SLEEP\(|pg_sleep|WAITFOR", v)], path
    for path in ("/app/item", "/app/user"):
        assert not [v for v in values(path) if re.search(r"sleep \d|ping -n", v)], path


class Degraded(Exception):
    pass


async def test_a_host_given_up_on_ends_the_run_and_keeps_the_findings() -> None:
    fake = FakeCallback()
    app = App(fake)
    clock = Clock()
    pages = crawled(app)
    prober = IntrusiveProber(
        Fetcher(app, clock),
        TARGET,
        pages,
        transport_errors=(Transport,),
        budget_error=Budget,
        clock=clock,
        response_timeout=10.0,
        time_budget=TimeBudget(120),
        stop_errors=(Degraded,),
    )
    params = collect_params(pages, TARGET)
    await prober.run(params)

    class Failing(Fetcher):
        async def fetch(self, url: WebUrl, *, max_body: int = 0, check: str = "") -> HttpResult:
            if self.sent >= 40:
                raise Degraded
            return await super().fetch(url, max_body=max_body, check=check)

    result = await prober.run_intrusive(params, Failing(app, clock), callback=fake)
    assert result.stopped == "host_degraded"
    assert prober.result.seen  # level 2 and the first intrusive findings are kept
    assert len(result.probed) < result.params
