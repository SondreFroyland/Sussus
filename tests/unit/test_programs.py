"""The checks of one recognised web program each (sussus/plugins/programs.py): the
conditions, what is asked for, what is stored, and that silence is never "safe"."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

import pytest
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
from sussus.plugins.loader import PluginError, load_dir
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
    return SiteSeen(name, list(pages), programs=(ProgramAt("Example", version),))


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
        assert result.detail.startswith(f"GET / answered 200: {which} the open")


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


async def test_the_limits_of_web_product_hold_for_the_checks_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(api, "MAX_VISIT_REQUESTS", 0)
    result = await one(check(**API), site(("/", answer("page"))), ctx=(ctx := Ctx()))
    assert result.outcome is Outcome.UNCLEAR and result.detail == "not asked: 0 requests sent"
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
    ((_, name, found),) = observations(results.values())
    assert name == found.discriminator == "a.test"
    assert found.summary == (
        "Example opens without a login. Seen from where the scan ran, as a.test and as b.test."
    )
    assert found.request == "GET /, GET /api/auth (Host: a.test)"
    assert found.excerpt == "GET / answered 200\nGET /api/auth answered 200\nvalid is true"
    assert "s3cret" not in repr(found)


async def test_two_start_pages_are_two_findings() -> None:
    pages = [answer(f"<title>Example</title>{n}") for n in "ab"]
    results = await judge([check()], site(("/", pages[0])), site(("/", pages[1]), name="b.test"))
    assert [name for _, name, _ in observations(results.values())] == ["", "b.test"]


@pytest.mark.parametrize(
    ("outcomes", "run"),
    [
        ([Outcome.SAFE, Outcome.OPEN], ("ran", "")),
        ([Outcome.NOT_APPLICABLE], ("not_applicable", "")),
        ([Outcome.NOT_APPLICABLE, Outcome.SAFE], ("ran", "")),
        ([Outcome.SAFE, Outcome.UNCLEAR], ("no_result", "a.test: why")),
        ([Outcome.NOT_ASKED, Outcome.SAFE], ("not_run", "why")),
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


async def scan(recognises: Plugin, checks: list[ProgramCheck], ctx: Ctx) -> HostResult:
    ctx.visit, ctx.hostname, ctx.hostnames = WebVisit(), "a.test", ("a.test",)  # type: ignore[attr-defined]
    engine = CheckEngine(
        [*checks, recognises],
        lambda host, service, plugin: ctx,  # type: ignore[arg-type,return-value]
        nmap_available=False,
        clock=lambda: NOW,
    )
    service = Service(port=8080, name="http")
    return await engine.check_host(Host(address="10.20.0.5", services=(service,)))


async def test_the_engine_stores_each_site_and_the_finding_names_its_own() -> None:
    by_name = site(("/", answer("page", 200)), name="a.test", version="1.2")
    nothing = SiteSeen(None, [("/", answer(status=401))])
    ctx = Ctx({"a.test GET /api/auth": answer('{"valid": true}')})
    row = check(**API, login_covers_all={"below": "2"})
    result = await scan(Recognises(nothing, by_name), [row], ctx)
    (finding,) = result.findings
    assert (finding.site, finding.hostname, finding.via) == ("a.test", "a.test", "web-product")
    assert (finding.severity, finding.cvss[0].base_score) == (Severity.CRITICAL, 9.8)
    assert [p.model_dump(exclude={"host", "port", "proto"}) for p in result.programs] == [
        {
            "site": "",
            "program": "",
            "version": "",
            "status": 401,
            "checks": {},
            "login_covers_all": (),
        },
        {
            "site": "a.test",
            "program": "Example",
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


async def test_what_web_product_saw_counts_when_it_ends_in_a_gap() -> None:
    seen = site(("/", answer("<title>Example</title>")))
    result = await scan(Recognises(seen, error=NoResult("b.test")), [check()], Ctx())
    assert [f.site for f in result.findings] == [""]
    assert result.findings[0].hostname == "a.test"  # the host's name, as for every finding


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


# -- transcripts ------------------------------------------------------------------------


def test_a_transcript_leaves_out_answers_that_can_hold_a_secret() -> None:
    def event(path: str, body: str) -> dict[str, Any]:
        said = {"url": "u", "status": 200, "headers": [["x", "y"]], "body": body}
        rest = {"truncated": False, "blocked_redirect": "z"}
        return {"type": "http", "path": path, "response": said | rest}

    row = check(ask="/api/key", secret=True)
    seen = site(("/", answer("a")), ("/ui/?x=1", answer("b")))
    assert secret_paths(WebVisit(sites=[seen]), [row]) == {"/api/key"}
    assert secret_paths(WebVisit(sites=[seen]), [check(secret=True)]) == {"/", "/ui/"}
    assert secret_paths(WebVisit(sites=[seen]), [check()]) == set()

    events = [event("/", "page"), event("/api/key", "KEY"), event("/other", "KEY")]
    events.append({"type": "tcp", "steps": []})
    kept = without_answers(events, {"/api/key"})
    assert kept[0] == events[0] and kept[3] == events[3] and "KEY" not in repr(kept)
    assert kept[1]["response"]["status"] == 200 and kept[1]["left_out"]
    assert "KEY" in repr(events)  # the recording itself is not changed


# -- the files --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"ask": ["/a", "/b", "/c"]}, "at most 2"),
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
    import yaml

    (tmp_path / "one.yaml").write_text(yaml.safe_dump(spec().model_dump(mode="json")))
    (loaded,) = load_dir(tmp_path)
    assert isinstance(loaded, ProgramCheck) and loaded.spec == spec()
    assert not loaded.applies(Service(port=80, name="http"))
    (tmp_path / "two.yaml").write_text("program: Example\nid: x\n")
    with pytest.raises(PluginError, match=r"two\.yaml"):
        load_dir(tmp_path)
