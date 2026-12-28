"""The checks of one recognised web program each (sussus/plugins/programs.py): the
conditions, what is asked for, what is stored, and that silence is never "safe"."""

from __future__ import annotations

import asyncio
import base64
import json
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any, Literal

import pytest
import yaml
from pydantic import ValidationError

from sussus.discovery.models import Host, Service
from sussus.plugins import api
from sussus.plugins.api import (
    AppliesTo,
    HttpResponse,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    ProgramAt,
    Severity,
    SiteSeen,
    WebVisit,
)
from sussus.plugins.engine import CheckEngine, HostResult
from sussus.plugins.loader import PluginError, load_dir, load_plugins
from sussus.plugins.programs import (
    Judged,
    Outcome,
    ProgramCheck,
    Versions,
    as_run,
    observations,
    run_checks,
    secret_paths,
)
from sussus.plugins.replay import without_answers
from sussus.ratelimit.limiter import HostDegradedError
from tests.helpers import NOW
from tests.helpers import program_check as check
from tests.helpers import program_spec as spec


def answer(
    body: str | bytes = "", status: int = 200, path: str = "/", **headers: str
) -> HttpResponse:
    raw = body.encode() if isinstance(body, str) else body
    pairs = tuple((k.replace("_", "-"), v) for k, v in headers.items())
    return HttpResponse(f"http://10.20.0.5:8080{path}", status, pairs, raw)


def site(*pages: tuple[str, HttpResponse], name: str | None = None, version: str = "") -> SiteSeen:
    return SiteSeen(name, list(pages), programs=(ProgramAt("Example", version),), known=True)


class Ctx:
    """Answers by "METHOD path", or "name METHOD path" when asked by name."""

    def __init__(self, answers: dict[str, HttpResponse | Exception] | None = None) -> None:
        self.answers, self.asked, self.check = answers or {}, list[str](), ""

    def for_check(self, check: str) -> Ctx:
        self.check = check
        return self

    async def http(
        self,
        method: Literal["GET", "HEAD"],
        path: str,
        *,
        max_body: int = 0,
        enough: int | None = None,
        hostname: str | None = None,
    ) -> HttpResponse:
        key = f"{hostname + ' ' if hostname else ''}{method} {path}"
        self.asked.append(f"{key} by {self.check}")
        found = self.answers.get(key, answer(status=404))
        if isinstance(found, Exception):
            raise found
        return found


async def judge(
    checks: list[ProgramCheck], *sites: SiteSeen, ctx: Ctx | None = None
) -> dict[tuple[str | None, str], Judged]:
    into: list[Judged] = []
    context = ctx or Ctx()
    visit = WebVisit(sites=list(sites))
    await run_checks(checks, visit, context.for_check, into)  # type: ignore[arg-type]
    return {(one.site.name, one.check.meta.id): one for one in into}


WEAK_SIGN = ["has", "body", "open"]


async def one(c: ProgramCheck, *sites: SiteSeen, ctx: Ctx | None = None) -> Judged:
    (result,) = (await judge([c], *sites, ctx=ctx)).values()
    return result


# -- weak, safe and neither -------------------------------------------------------------


@pytest.mark.parametrize(
    ("page", "outcome"),
    [
        ("<title>Example</title>", Outcome.OPEN),
        ("<title>Login</title>", Outcome.SAFE),
        ("<title>Maintenance</title>", Outcome.UNCLEAR),
        ("<title>Example Login</title>", Outcome.UNCLEAR),
    ],
)
async def test_only_a_sign_of_its_own_makes_a_program_safe(page: str, outcome: Outcome) -> None:
    result = await one(check(), site(("/", answer(page))))
    assert result.outcome is outcome
    if outcome is Outcome.UNCLEAR:
        which = "both" if "Example" in page else "neither"
        joined = "and" if which == "both" else "nor"  # and nothing that the page says
        said = f"{which} the open {joined} the closed sign"
        assert result.detail == f"GET / answered 200: {said}"


async def test_a_check_without_a_safe_answer_never_says_safe() -> None:
    result = await one(check(safe=None), site(("/", answer("<title>Login</title>"))))
    assert result.outcome is Outcome.UNCLEAR


async def test_the_start_page_is_where_the_redirects_end() -> None:
    pages = (
        ("/", answer(status=302, location="/login?returnUrl=%2F")),
        ("/login", answer("<title>Login - Example</title>", path="/login")),
    )
    c = check(safe=["redirect", r"^/login(\?|$)"], weak=["has", "title", "Example"])
    assert (await one(c, site(pages[0]))).outcome is Outcome.SAFE
    # The title of the login page fits as well: no guess is made.
    assert (await one(c, site(*pages))).outcome is Outcome.UNCLEAR


@pytest.mark.parametrize(
    ("location", "holds"),
    [
        ("/wizard/", True),  # a path that Sussus does not ask for
        ("http://10.20.0.5:8080/wizard/", True),
        ("http://sso.example/wizard/", False),
        ("https://10.20.0.5/wizard/", False),
        ("/other", False),
    ],
)
async def test_a_redirect_counts_on_the_same_service_only(location: str, holds: bool) -> None:
    c = check(weak=["redirect", "^/wizard/"], safe=["status", 200], access="setup")
    result = await one(c, site(("/", answer(status=303, location=location))))
    assert result.outcome is (Outcome.SETUP if holds else Outcome.UNCLEAR)


JSON = {
    "done": False,
    "count": 1,
    "deep": {"name": "x"},
    "steps": [{"step": "user", "done": True}, {"step": "core", "done": False}],
}


@pytest.mark.parametrize(
    ("condition", "holds"),
    [
        (["json", "done", False], True),
        (["json", "done", 0], False),  # 0 is not false
        (["json", "count", True], False),
        (["json", "count", 0, 1], True),
        (["json", "deep.name", "x"], True),
        (["json", "deep.none", None], False),
        (["field", "deep.name"], True),
        (["field", "deep.other"], False),
        (["list", "steps"], True),
        (["list", "deep"], False),
        (["item", "steps", ["all", ["json", "step", "user"], ["json", "done", False]]], False),
        (["item", "steps", ["all", ["json", "step", "user"], ["json", "done", True]]], True),
        (["item", "steps", ["not", ["field", "step"]]], False),
        (["item", "deep", ["json", "name", "x"]], False),
    ],
)
async def test_conditions_on_json(condition: list[Any], holds: bool) -> None:
    c = check(weak=condition, safe=["not", condition])
    result = await one(c, site(("/", answer(json.dumps(JSON)))))
    assert result.outcome is (Outcome.OPEN if holds else Outcome.SAFE)


@pytest.mark.parametrize("body", ["", "<html>", "[" * 100_000, "[1]"])
async def test_an_answer_that_is_not_the_expected_json_fits_nothing(body: str) -> None:
    lacks = ["all", ["list", "items"], ["not", ["item", "items", ["json", "a", 1]]]]
    c = check(weak=["item", "items", ["json", "a", 1]], safe=lacks)
    assert (await one(c, site(("/", answer(body))))).outcome is Outcome.UNCLEAR


async def test_half_an_answer_is_not_read_as_json() -> None:
    whole = answer('{"open": true}')
    half = HttpResponse(whole.url, 200, (), whole.body, truncated=True)
    c = check(weak=["json", "open", True], safe=["json", "open", False])
    assert (await one(c, site(("/", half)))).outcome is Outcome.UNCLEAR
    assert (await one(c, site(("/", whole)))).outcome is Outcome.OPEN


# -- what is asked for ------------------------------------------------------------------

API = {
    "ask": "/api/auth",
    "weak": ["json", "valid", True],
    "safe": ["all", ["status", 401], ["json", "valid", False]],
}


async def test_a_path_is_asked_for_once_and_shared() -> None:
    ctx = Ctx({"GET /api/auth": answer('{"valid": true, "x": 1}')})
    other = check(id="example-other", ask="/api/auth", weak=["json", "x", 1], safe=["json", "x", 2])
    results = await judge([check(**API), other], site(("/", answer("page"))), ctx=ctx)
    assert {r.outcome for r in results.values()} == {Outcome.OPEN}
    assert ctx.asked == ["GET /api/auth by example-no-login"]


@pytest.mark.parametrize(
    ("body", "end_read", "outcome"),
    [
        ("mine", True, Outcome.SAFE),
        ("mine", False, Outcome.UNCLEAR),  # the open sign may stand after what was read
        ("mine, open", False, Outcome.OPEN),
        ("mine, locked", False, Outcome.SAFE),
        ("other", False, Outcome.UNCLEAR),
    ],
)
async def test_what_a_cut_page_does_not_show_is_not_known_to_be_missing(
    body: str, end_read: bool, outcome: Outcome
) -> None:
    page = replace(answer(body), truncated=not end_read, end_read=end_read)
    row = check(
        weak=["has", "body", "open"],
        safe=[
            "any",
            ["all", ["has", "body", "mine"], ["not", ["any", ["status", 500], WEAK_SIGN]]],
            ["all", ["has", "body", "locked"], ["not", ["all", ["status", 500], WEAK_SIGN]]],
        ],
    )
    assert (await one(row, site(("/", page)))).outcome is outcome


@pytest.mark.parametrize("end_read", [True, False])
async def test_a_cut_page_is_no_reason_to_ask_for_another(end_read: bool) -> None:
    page, ctx = replace(answer("mine"), truncated=True, end_read=end_read), Ctx()
    both = ["all", ["at", "/", WEAK_SIGN], ["at", "/api/auth", ["status", 200]]]
    row = check(ask="/api/auth", weak=["at", "/", WEAK_SIGN], safe=["not", both])
    outcome = (await one(row, site(("/", page)), ctx=ctx)).outcome
    assert (outcome, ctx.asked) == (Outcome.SAFE if end_read else Outcome.UNCLEAR, [])


@pytest.mark.parametrize("end_read", [True, False])
async def test_nor_what_a_cut_json_answer_does_not_say(end_read: bool) -> None:
    page = replace(answer('{"auth": false}'), truncated=True, end_read=end_read)
    row = check(weak=["status", 500], safe=["not", ["json", "auth", False]])
    assert (await one(row, site(("/", page)))).outcome is Outcome.UNCLEAR


async def test_a_page_that_web_product_fetched_is_not_asked_for_again() -> None:
    ctx = Ctx()
    seen = site(("/", answer("page")))
    seen.answers["/api/auth"] = answer('{"valid": true}')
    assert (await one(check(**API), seen, ctx=ctx)).outcome is Outcome.OPEN
    moved = site(("/", answer(status=302, location="/a/")), ("/a/", answer("in", path="/a/")))
    c = check(ask="/a/", weak=["status", 200], safe=["status", 302])
    assert (await one(c, moved, ctx=ctx)).outcome is Outcome.OPEN
    assert ctx.asked == []


async def test_a_second_path_only_when_the_first_does_not_settle_it() -> None:
    c = check(
        ask=["/api/check", "/api/settings"],
        weak=["all", ["status", 404], ["at", "/api/settings", ["json", "token", False]]],
        safe=["status", 204],
    )
    ctx = Ctx({"GET /api/check": answer(status=204)})
    assert (await one(c, site(("/", answer("page"))), ctx=ctx)).outcome is Outcome.SAFE
    assert len(ctx.asked) == 1
    ctx = Ctx({"GET /api/settings": answer('{"token": false}')})
    assert (await one(c, site(("/", answer("page"))), ctx=ctx)).outcome is Outcome.OPEN
    assert len(ctx.asked) == 2


async def test_a_page_that_a_settled_part_is_about_is_not_asked_for() -> None:
    # The start page led to another folder, so what is said about "/list" does not matter.
    c = check(
        ask=["/list", "/app/list"],
        weak=[
            "any",
            ["all", ["not", ["redirect", "^/app/"]], ["status", 200]],
            ["all", ["redirect", "^/app/"], ["at", "/app/list", ["status", 200]]],
        ],
        safe=["at", "/app/list", ["status", 401]],
    )
    ctx = Ctx({"GET /app/list": answer("list")})
    moved = site(("/", answer(status=302, location="/app/")), ("/app/", answer("in", path="/app/")))
    assert (await one(c, moved, ctx=ctx)).outcome is Outcome.OPEN
    assert ctx.asked == ["GET /app/list by example-no-login"]


async def test_the_checks_of_a_program_ask_for_two_pages_together() -> None:
    def of(path: str, name: str) -> ProgramCheck:
        return check(id=name, ask=path, weak=["status", 200], safe=["status", 404])

    checks = [of("/a", "example-a"), of("/b", "example-b"), of("/c", "example-c")]
    ctx = Ctx({"GET /b": answer("list")})
    seen = [site(("/", answer("page")), name=name) for name in ("one.test", "two.test")]
    results = await judge(checks, *seen, ctx=ctx)
    assert [asked.split(" by ")[0] for asked in ctx.asked] == [
        "one.test GET /a",
        "one.test GET /b",
        "two.test GET /a",
        "two.test GET /b",
    ]
    last = results["two.test", "example-c"]
    assert last.outcome is Outcome.UNCLEAR
    assert last.detail == "not asked: 2 pages of the program were asked for already"


async def test_head_is_another_request_than_get() -> None:
    c = check(ask="HEAD /metrics", weak=["status", 200], safe=["status", 401])
    ctx = Ctx({"HEAD /metrics": answer()})
    result = await one(c, site(("/", answer("page"))), ctx=ctx)
    assert result.outcome is Outcome.OPEN and result.request == "GET /, HEAD /metrics"
    assert ctx.asked == ["HEAD /metrics by example-no-login"]


async def test_nothing_is_asked_for_after_a_refusal() -> None:
    seen = site(("/", answer(status=401)))
    result = await one(check(**API), seen, ctx=(ctx := Ctx()))
    assert result.outcome is Outcome.NOT_ASKED and ctx.asked == []
    assert result.detail == "not asked: / answered 401"
    # Where the start page led is not said: the target wrote it, and it can hold a token.
    moved = answer(status=302, location="/s/t0ken/?k=t0ken")
    seen = site(("/", moved), ("/s/t0ken/?k=t0ken", answer(status=401)))
    result = await one(check(**API), seen)
    assert result.detail == "not asked: the page it led to answered 401"
    # What another program on the same page refused says nothing of this one.
    seen = site(("/", answer("two programs")))
    seen.answers["/api/other"] = answer(status=401)
    ctx = Ctx({"GET /api/auth": answer('{"valid": true}')})
    assert (await one(check(**API), seen, ctx=ctx)).outcome is Outcome.OPEN
    ctx = Ctx({"GET /api/a": answer(status=403), "GET /api/auth": answer('{"valid": true}')})
    first = check(id="example-a", ask="/api/a", weak=["status", 200], safe=["status", 403])
    results = await judge([first, check(**API)], site(("/", answer("page"))), ctx=ctx)
    assert results[None, "example-no-login"].detail == "not asked: /api/a answered 403"
    # A row whose path has a login of its own asks all the same.
    ctx = Ctx({"GET /api/auth": answer('{"valid": true}')})
    result = await one(check(**API, after_refusal=True), site(("/", answer(status=401))), ctx=ctx)
    assert result.outcome is Outcome.OPEN
    # And a refusal that the row itself reads is an answer.
    c = check(ask="/api/x", weak=["status", 200], safe=["at", "/", ["status", 401]])
    assert (await one(c, site(("/", answer(status=401))))).outcome is Outcome.SAFE


async def test_no_answer_is_a_gap_and_stops_the_rest_at_that_site() -> None:
    ctx = Ctx({"GET /api/auth": ConnectionResetError()})
    later = check(id="example-z", ask="/api/z", weak=["status", 200], safe=["status", 401])
    by_name = site(("/", answer("page")), name="a.test")
    results = await judge([check(**API), later], site(("/", answer("page"))), by_name, ctx=ctx)
    assert results[None, "example-no-login"].detail == "/api/auth gave no answer"
    assert results[None, "example-z"].detail == "not asked, after a request that got no answer"
    assert ctx.asked[1:] == [
        "a.test GET /api/auth by example-no-login",
        "a.test GET /api/z by example-z",
    ]


async def test_names_whose_servers_hang_do_not_keep_another_from_being_asked() -> None:
    ctx = Ctx({"GET /api/auth": answer('{"valid": true}')})
    visit = WebVisit(sites=[site(("/", answer("page")))], failures=api.MAX_VISIT_FAILURES)
    into: list[Judged] = []
    await run_checks([check(**API)], visit, ctx.for_check, into)  # type: ignore[arg-type]
    assert [result.outcome for result in into] == [Outcome.OPEN]


@pytest.mark.parametrize(
    ("limit", "value", "said"),
    [
        ("MAX_VISIT_REQUESTS", 0, "0 requests sent"),
        ("MAX_VISIT_TIME", timedelta(0), "0 seconds spent"),
        ("MAX_VISIT_FAILURES", 0, "the service stopped answering"),
    ],
)
async def test_the_limits_of_web_product_hold_for_the_checks_too(
    monkeypatch: pytest.MonkeyPatch, limit: str, value: object, said: str
) -> None:
    monkeypatch.setattr(api, limit, value)
    result = await one(check(**API), site(("/", answer("page"))), ctx=(ctx := Ctx()))
    assert result.outcome is Outcome.UNCLEAR and result.detail == f"not asked: {said}"
    assert ctx.asked == []


# -- which checks apply -----------------------------------------------------------------


async def test_a_check_runs_only_for_its_program() -> None:
    other = SiteSeen(None, [("/", answer("<title>Example</title>"))], programs=(ProgramAt("Else"),))
    assert await judge([check()], other, SiteSeen(None, other.pages)) == {}


@pytest.mark.parametrize(
    ("versions", "version", "holds"),
    [
        ({"below": "6"}, "5.19", True),
        ({"below": "6"}, "6.0.1", False),
        ({"since": "6"}, "6", True),
        ({"since": "6"}, "6.0", True),
        ({"since": "1.27", "below": "2"}, "1.4", False),
        ({"since": "1.27"}, "1.27.0-rc.1", True),
        ({"below": "6"}, "", False),
        ({"since": "6", "unread": True}, "", True),
    ],
)
def test_versions(versions: dict[str, Any], version: str, holds: bool) -> None:
    assert Versions(**versions).hold(version) is holds


async def test_a_check_gives_way_to_one_that_says_more() -> None:
    setup = check(id="example-setup", access="setup", weak=["status", 200], safe=["status", 302])
    login = check(id="example-a-login", unless=["example-setup"])
    results = await judge([login, setup], site(("/", answer("<title>Example</title>"))))
    assert results[None, "example-setup"].outcome is Outcome.SETUP
    assert results[None, "example-a-login"].outcome is Outcome.NOT_APPLICABLE


async def test_a_broken_check_costs_only_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    broken = check(id="example-broken")
    broken.spec.weak[0] = "no-such-condition"
    results = await judge([broken, check()], site(("/", answer("<title>Example</title>"))))
    assert results[None, "example-broken"].outcome is Outcome.ERROR
    assert results[None, "example-no-login"].outcome is Outcome.OPEN


# -- the finding ------------------------------------------------------------------------


async def test_names_with_the_same_start_page_share_a_finding_and_keep_their_answers() -> None:
    page = ("/", answer("the same page"))
    first, second, third = site(page), site(page, name="a.test"), site(page, name="b.test")
    second.same_as = third.same_as = first
    weak, safe = answer('{"valid": true, "key": "s3cret"}'), answer('{"valid": false}', 401)
    ctx = Ctx({"GET /api/auth": safe, "a.test GET /api/auth": weak, "b.test GET /api/auth": weak})
    results = await judge([check(**API)], first, second, third, ctx=ctx)
    assert [r.outcome for r in results.values()] == [Outcome.SAFE, Outcome.OPEN, Outcome.OPEN]
    ((_, names, found),) = observations(results.values())
    assert names == ("a.test", "b.test")
    # It keeps its id when a.test gets a login too: the id names the first of all the names.
    assert found.discriminator == ""
    assert found.summary == (
        "Example opens without a login. Seen from where the scan ran, as a.test and as b.test."
    )
    assert found.request == "GET /, GET /api/auth (Host: a.test)"
    assert found.excerpt == "GET / answered 200\nGET /api/auth answered 200\nvalid is true"
    assert "s3cret" not in repr(found)


async def test_two_start_pages_are_two_findings() -> None:
    pages = [answer(f"<title>Example</title>{n}") for n in "ab"]
    results = await judge([check()], site(("/", pages[0])), site(("/", pages[1]), name="b.test"))
    found = observations(results.values())
    assert [(names, o.discriminator) for _, names, o in found] == [
        (("",), ""),
        (("b.test",), "b.test"),
    ]


@pytest.mark.parametrize(
    ("outcomes", "run"),
    [
        ([Outcome.SAFE, Outcome.OPEN], ("ran", "")),
        ([Outcome.NOT_APPLICABLE], ("not_applicable", "")),
        ([Outcome.NOT_APPLICABLE, Outcome.SAFE], ("ran", "")),
        ([Outcome.SAFE, Outcome.UNCLEAR], ("no_result", "a.test: why")),
        # Nobody knows whether it is open, so it is a gap ("not run" means "does not apply").
        ([Outcome.NOT_ASKED, Outcome.SAFE], ("no_result", "why")),
        ([Outcome.UNCLEAR, Outcome.ERROR], ("error", "a.test: why")),
        ([Outcome.OPEN, None], ("no_result", "not reached")),
    ],
)
def test_the_check_run_says_what_could_not_be_told(
    outcomes: list[Outcome | None], run: tuple[str, str]
) -> None:
    names = (None, "a.test")
    results = [
        None
        if outcome is None
        else Judged(check(), SiteSeen(name), ProgramAt("Example"), outcome, "why")
        for name, outcome in zip(names, outcomes, strict=False)
    ]
    assert as_run(results) == run


# -- through the engine -----------------------------------------------------------------


class Recognises(Plugin):
    """Stands in for web-product: sees Example at every site it is given."""

    meta = PluginMeta(
        id="web-product",
        name="Web application recognised",
        category="web",
        severity=Severity.INFO,
        description="A long enough text.",
        remediation="A long enough text.",
        applies_to=AppliesTo(services=("http",)),
    )

    def __init__(self, *sites: SiteSeen, error: Exception | None = None) -> None:
        self.sites, self.error = sites, error

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        ctx.visit.sites.extend(self.sites)
        if self.error is not None:
            raise self.error
        return []


async def scan(
    recognises: Plugin, checks: list[ProgramCheck], ctx: Ctx, limit: float = 60
) -> HostResult:
    ctx.visit, ctx.hostname, ctx.hostnames = WebVisit(), "a.test", ("a.test",)  # type: ignore[attr-defined]
    engine = CheckEngine(
        [*checks, recognises],
        lambda host, service, plugin: ctx,  # type: ignore[arg-type,return-value]
        nmap_available=False,
        clock=lambda: NOW,
        plugin_timeout=limit,
    )
    service = Service(port=8080, name="http")
    return await engine.check_host(Host(address="10.20.0.5", services=(service,)))


async def test_the_engine_stores_each_site_and_the_finding_names_its_own() -> None:
    by_name = site(("/", answer("page", 200)), name="a.test", version="1.2")
    nothing = SiteSeen(None, [("/", answer(status=401))])
    ctx = Ctx({"a.test GET /api/auth": answer('{"valid": true}')})
    row = check(**API, login_covers_all={"below": "2"}, own_401=["has", "body", "Example"])
    result = await scan(Recognises(nothing, by_name), [row], ctx)
    (finding,) = result.findings
    assert (finding.sites, finding.hostname) == (("a.test",), "a.test")
    assert (finding.via, finding.only_at) == ("web-product", " (a.test)")
    assert (finding.severity, finding.cvss[0].base_score) == (Severity.CRITICAL, 9.8)
    assert [p.model_dump(exclude={"host", "port", "proto"}) for p in result.programs] == [
        {
            "site": "",
            "program": "",
            "product": "",
            "version": "",
            "status": 401,
            "checks": {},
            "login_covers_all": (),
        },
        {
            "site": "a.test",
            "program": "Example",
            "product": "",
            "version": "1.2",
            "status": 200,
            "checks": {"example-no-login": "open"},
            "login_covers_all": ("example-no-login",),
        },
    ]
    assert [(r.plugin_id, r.status) for r in result.checks] == [
        ("web-product", "ran"),
        ("example-no-login", "ran"),
    ]


async def test_only_the_programs_own_401_covers_its_other_paths() -> None:
    login = {"login_covers_all": {"below": "2"}, "own_401": ["re", "www-authenticate", "^Basic$"]}
    checks = [check(**login), check(id="example-other", **API)]
    own = SiteSeen("a.test", [("/", answer("x", 401, www_authenticate="Basic"))])
    proxy = SiteSeen("b.test", [("/", answer("x", 401, www_authenticate='Basic realm="Lab"'))])
    page = SiteSeen("c.test", [("/", answer("x", 200, www_authenticate="Basic"))])
    result = await scan(Recognises(own, proxy, page), checks, Ctx())
    assert [(p.site, p.login_covers_all) for p in result.programs] == [
        ("a.test", ("example-no-login",)),
        ("b.test", ()),
        ("c.test", ()),
    ]


def test_a_login_that_covers_all_says_how_the_program_refuses() -> None:
    for half in ({"login_covers_all": {"below": "2"}}, {"own_401": ["status", 401]}):
        with pytest.raises(ValueError, match="go together"):
            check(**half)


async def test_what_web_product_saw_counts_when_it_ends_in_a_gap() -> None:
    seen = site(("/", answer("<title>Example</title>")))
    result = await scan(Recognises(seen, error=NoResult("b.test")), [check()], Ctx())
    (finding,) = result.findings
    assert (finding.sites, finding.hostname, finding.only_at) == (("",), None, "")


async def test_a_check_of_a_program_that_is_not_there_leaves_no_trace() -> None:
    result = await scan(Recognises(SiteSeen(None, [("/", answer("x"))])), [check()], Ctx())
    assert [r.plugin_id for r in result.checks] == ["web-product"] and result.findings == []


async def test_a_host_that_stops_answering_keeps_what_was_found() -> None:
    seen = site(("/", answer("<title>Example</title>")))
    later = check(id="example-z", ask="/api/z", weak=["status", 200], safe=["status", 401])
    ctx = Ctx({"GET /api/z": HostDegradedError("10.20.0.5")})
    result = await scan(Recognises(seen), [check(), later], ctx)
    assert result.degraded and [f.plugin_id for f in result.findings] == ["example-no-login"]
    assert [(r.plugin_id, r.status, r.detail) for r in result.checks[1:]] == [
        ("example-no-login", "ran", ""),
        ("example-z", "no_result", "not reached"),
    ]
    assert result.programs[0].checks == {"example-no-login": "open", "example-z": "cannot_tell"}


async def test_checks_that_take_too_long_end_in_a_gap_and_the_next_check_runs() -> None:
    class Slow(Ctx):
        async def http(self, *args: Any, **kwargs: Any) -> HttpResponse:
            await asyncio.sleep(60)
            raise AssertionError

    seen = site(("/", answer("<title>Example</title>")))
    result = await scan(Recognises(seen), [check(), check(id="example-z", **API)], Slow(), 0.05)
    assert [(r.plugin_id, r.status) for r in result.checks[1:]] == [
        ("example-no-login", "ran"),
        ("example-z", "no_result"),
    ]
    assert [f.plugin_id for f in result.findings] == ["example-no-login"]
    assert "program checks on 10.20.0.5:8080: timed out" in result.notes


async def test_a_check_for_another_version_leaves_no_run_and_covers_nothing() -> None:
    seen = site(("/", answer("<title>Example</title>")), version="2.1")
    old = check(id="example-old", versions={"below": "2"})
    covers = check(login_covers_all={"below": "2"}, own_401=["status", 401])
    result = await scan(Recognises(seen), [old, covers], Ctx())
    assert [r.plugin_id for r in result.checks] == ["web-product", "example-no-login"]
    (program,) = result.programs
    assert program.login_covers_all == ()
    assert program.checks == {"example-old": "not_applicable", "example-no-login": "open"}


# -- transcripts ------------------------------------------------------------------------


def test_a_transcript_leaves_out_answers_that_can_hold_a_secret() -> None:
    def event(path: str, body: str) -> dict[str, Any]:
        said = {"url": "u", "status": 200, "headers": [["x", "y"]], "body": body}
        rest = {"truncated": False, "blocked_redirect": "z"}
        return {"type": "http", "path": path, "response": said | rest}

    row = check(ask="/api/key", secret=True)
    seen = site(("/", answer("a")), ("/ui/?x=1", answer("b")))
    assert secret_paths(WebVisit(sites=[seen]), [row]) == frozenset({"/api/key"})
    assert secret_paths(WebVisit(sites=[seen]), [check(secret=True)]) == frozenset({"/", "/ui/"})
    assert secret_paths(WebVisit(sites=[seen]), [check()]) == frozenset()
    sonarr = SiteSeen(None, seen.pages, programs=(ProgramAt("Sonarr"),), known=True)
    keys = frozenset({"/initialize.json", "/initialize.js"})  # what its version is read from
    assert secret_paths(WebVisit(sites=[sonarr]), []) == keys
    stopped = SiteSeen("b.test", [("/", answer("c"))])  # before its programs were known
    assert secret_paths(WebVisit(sites=[seen, stopped]), [check()]) is None

    key = base64.b64encode(b"a key").decode()
    events = [event("/", "PHA+"), event("/api/key", key), event("/other", key)]
    events.append({"type": "tcp", "steps": []})
    kept = without_answers(events, {"/api/key"})
    assert kept[0] == events[0] and kept[3] == events[3] and key not in repr(kept)
    assert kept[1]["response"]["status"] == 200 and kept[1]["left_out"]
    assert key in repr(events)  # the recording itself is not changed
    assert all(e["left_out"] for e in without_answers(events, None)[:3])

    # A program that answers every path with its start page, and writes the path into it.
    pages = [event(p, base64.b64encode(f"<p>{p} a key</p>".encode()).decode()) for p in ("/", "/x")]
    kept = without_answers([*pages, event("/version", key)], {"/"})
    assert ["left_out" in e for e in kept] == [True, True, False]
    assert not any("left_out" in e for e in without_answers(pages, ()))


def test_a_transcript_keeps_no_cookie_and_no_token_of_a_redirect() -> None:
    cookie = "CSRF-Token-AB=s3cret=; Path=/; HttpOnly"
    said = {"url": "http://h/ui?t=tok3n", "status": 200, "body": "", "truncated": False}
    headers = [["Set-Cookie", cookie], ["set-cookie", "bare"], ["server", "x=1; y"]]
    event = {"type": "http", "path": "/ui?t=tok3n", "response": said | {"headers": headers}}
    (kept,) = without_answers([event], ())
    assert kept["response"]["headers"] == [
        ["Set-Cookie", "CSRF-Token-AB=; Path=/; HttpOnly"],
        ["set-cookie", "bare="],
        ["server", "x=1; y"],
    ]
    (kept,) = without_answers([event], {"/ui"})
    assert (kept["path"], kept["response"]["url"]) == ("/ui", "http://h/ui")
    assert "tok3n" not in repr(kept)


# -- the files --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"ask": ["/a", "/b", "/c", "/d"]}, "at most 3"),
        ({"ask": "/"}, "not a path to ask for"),
        ({"ask": "POST /a"}, "not a path to ask for"),
        ({"ask": "/logout"}, "does not ask for"),
        ({"ask": "/api/install"}, "does not ask for"),
        ({"weak": ["at", "/a", ["status", 200]]}, "not a path in ask"),
        ({"weak": ["has", "body"]}, "not a condition"),
        ({"weak": ["has", "cookie", "x"]}, "not a condition"),
        ({"weak": ["hasi", "body", "Example"]}, "lower case"),
        ({"weak": ["status", "200"]}, "not a condition"),
        ({"weak": ["has", "header", "X-Pi-hole:"]}, "X-Pi-Hole"),
        ({"weak": ["re", "body", "(a+)+$"]}, "backtrack"),
        ({"weak": ["item", "x", ["status", 200]]}, "not a condition for an item"),
        ({"weak": ["all"]}, "not a condition"),
        ({"weak": ["guess", "x"]}, "not a condition"),
        ({"safe": ["has", "title", "Example"]}, "the same"),
        ({"versions": {"below": "x"}}, "pattern"),
    ],
)
def test_a_row_that_cannot_work_is_refused(changes: dict[str, Any], said: str) -> None:
    with pytest.raises(ValidationError, match=said):
        spec(**changes)


def test_a_row_is_loaded_from_a_file_and_applies_to_no_service_by_itself(tmp_path: Path) -> None:
    (tmp_path / "one.yaml").write_text(yaml.safe_dump(spec().model_dump(mode="json")))
    (loaded,) = load_dir(tmp_path)
    assert isinstance(loaded, ProgramCheck) and loaded.spec == spec()
    assert not loaded.applies(Service(port=80, name="http"))
    (tmp_path / "two.yaml").write_text("program: Example\nid: x\n")
    with pytest.raises(PluginError, match=r"two\.yaml"):
        load_dir(tmp_path)


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"program": "Grafena"}, "no row in recognition/products.py"),
        ({"program": "Grafana", "unless": ["no-such-check"]}, "unknown checks: no-such-check"),
    ],
)
def test_a_row_that_would_never_run_is_refused(
    tmp_path: Path, changes: dict[str, Any], said: str
) -> None:
    row = spec(**changes).model_dump(mode="json")
    (tmp_path / "one.yaml").write_text(yaml.safe_dump(row))
    with pytest.raises(PluginError, match=said):
        load_plugins([tmp_path])


def test_only_a_row_can_be_about_a_program(tmp_path: Path) -> None:
    meta = Recognises.meta.model_dump(mode="json") | {"id": "example-x", "program": "Grafana"}
    meta["applies_to"] = {}
    probe, report = {"http": {"paths": ["/"]}}, {"summary": "Seen.", "excerpt": "none"}
    plugin = {"meta": meta, "probe": probe, "match": {"status": [200]}, "report": report}
    (tmp_path / "x.yaml").write_text(yaml.safe_dump(plugin))
    with pytest.raises(PluginError, match="can name a program"):
        load_plugins([tmp_path])
