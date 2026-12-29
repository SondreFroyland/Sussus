"""Recognising web programs: the library, Sussus's own list and what may be fetched."""

from __future__ import annotations

import base64
import json
import re
import time
from collections.abc import Iterator, Mapping
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from sussus.plugins import api
from sussus.plugins.api import (
    MAX_VERSION_PATHS,
    HttpResponse,
    NoResult,
    WebVisit,
    request_refusal,
)
from sussus.plugins_builtin import web_product
from sussus.plugins_builtin.web_product import PLUGIN
from sussus.recognition import products
from sussus.recognition.library import (
    DATA_FILE,
    HEADER_PARTS,
    MAX_PAGE,
    WHOLE_PARTS,
    Condition,
    Page,
    Recogniser,
    has_words,
    holds,
    icon_hash,
    load,
)
from sussus.recognition.pages import icon_path, redirect_path, same_service_path
from sussus.recognition.products import PRODUCTS, Recognised, recognise
from sussus.recognition.version import NUMBER, Version, read

HTML = {"content-type": "text/html"}
PROGRAMS = Path(__file__).parents[1] / "fixtures" / "programs"
URL = "http://10.20.0.5:8080/app/login"


def answer(
    body: str | bytes = b"", status: int = 200, headers: Mapping[str, str] = HTML, url: str = URL
) -> HttpResponse:
    data = body.encode() if isinstance(body, str) else body
    return HttpResponse(url, status, tuple(headers.items()), data, False, None)


def conditions(condition: Condition) -> Iterator[Condition]:
    yield condition
    if condition[0] in ("all", "any", "not"):
        for child in condition[1:]:
            yield from conditions(child)


# --- the library -------------------------------------------------------------------------


def test_the_library_holds_only_conditions_the_code_knows() -> None:
    rows = load()
    assert len(rows) > 3000
    assert len({r.id for r in rows}) == len(rows)
    for row in rows:
        assert row.name.strip() == row.name != ""
        assert row.cpe == "" or re.fullmatch(r"[^:*]+:[^:*]+", row.cpe.replace(r"\:", ""))
        for condition in conditions(row.when):
            if condition[0] in ("has", "hasi", "re"):
                assert condition[1] in WHOLE_PARTS | HEADER_PARTS, row.id
                assert len(condition) == 3 and condition[2], row.id
            else:
                assert condition[0] in ("all", "any", "not", "status", "icon"), row.id
                assert len(condition) > 1, row.id
        holds(row.when, Page(answer("x")), frozenset())  # every condition can be asked


def test_the_library_names_its_source_and_holds_no_path_to_request() -> None:
    first, *rows = [json.loads(line) for line in DATA_FILE.read_text("utf-8").splitlines()]
    assert first["recognisers"] == len(rows)
    assert re.fullmatch(r"[0-9a-f]{40}", first["commit"])
    assert all(row.keys() == {"id", "name", "cpe", "when"} for row in rows)
    licence = DATA_FILE.with_name("LICENSE.nuclei-templates").read_text("utf-8")
    assert "ProjectDiscovery" in licence and "MIT License" in licence


def limited(pattern: str) -> bool:
    bare = re.sub(r"\\.|\[\^?\]?(?:\\.|[^\]\\])*\]", "c", pattern)
    return not re.search(r"[*+]|\{\d+,\}", bare)


def test_no_expression_repeats_without_a_limit() -> None:
    # An unlimited one can take seconds on a page written for it, and stops the whole scan.
    for row in load():
        for condition in conditions(row.when):
            assert condition[0] != "re" or limited(condition[2]), row.id
    for product in PRODUCTS:
        for condition in conditions(product.when) if product.when else ():
            assert condition[0] != "re" or limited(condition[2]), product.name
        for version in product.versions:
            for pattern in (version.pattern, *(p for p, _ in version.editions)):
                assert limited(pattern), (product.name, pattern)


@pytest.mark.parametrize("unit", ["<", "<a ", "<title>", "<img class=", "<meta name=", " ", "é"])
async def test_a_page_written_to_be_slow_is_not(unit: str) -> None:
    page = answer((unit * MAX_PAGE)[:MAX_PAGE])
    before = time.process_time()
    assert await recognise([page]) == []
    assert time.process_time() - before < 3  # 0.2 to 0.4 s where this was written


def test_icon_hash_is_the_known_favicon_hash() -> None:
    # MurmurHash3 x86 32 of base64.encodebytes(data), checked against the mmh3 package.
    assert icon_hash(b"") == 0
    assert icon_hash(b"sussus") == -1301196570
    assert icon_hash(bytes(range(256)) * 3) == 1836528006


def test_header_names_are_read_as_the_templates_write_them() -> None:
    page = Page(answer("", headers={"x-syncthing-version": "v1.23.4"}))
    assert holds(["has", "header", "X-Syncthing-Version: v1"], page, frozenset())


# --- which program -----------------------------------------------------------------------


def rule(name: str, *when: Any, id_: str = "") -> Recogniser:
    return Recogniser(id_ or name, name, "", list(when))


async def names(body: str, *rules: Recogniser) -> list[str]:
    return [r.name for r in await recognise([answer(body)], (), rules)]


async def test_two_names_of_one_program_are_one() -> None:
    long, short = (
        rule("Synology DiskStation", "has", "body", "x"),
        rule("synology", "has", "body", "x"),
    )
    assert await names("x", long, short) == ["Synology DiskStation"]


async def test_a_name_inside_a_longer_one_gives_way_unless_its_row_saw_it() -> None:
    gateway = rule("Prometheus Pushgateway", "has", "body", "x")
    assert await names("x", rule("prometheus", "has", "body", "x"), gateway) == [
        "Prometheus Pushgateway"
    ]
    backup = rule("InfluxDB Backup", "has", "body", "x")
    assert await names("<title>InfluxDB</title>x", backup) == ["InfluxDB", "InfluxDB Backup"]


async def test_what_the_page_says_counts_for_more_than_the_icon(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(products, "icon_hash", lambda icon: int(icon))
    shared, page = rule("Acme Widget Pro", "icon", 7), rule("Acme Widget", "has", "body", "acme")
    both = await recognise([answer("acme")], [b"7"], [shared, page])
    assert [(r.name, r.by) for r in both] == [("Acme Widget", ("Acme Widget",))]
    alone = await recognise([answer("other")], [b"7"], [shared, page])
    assert [r.name for r in alone] == ["Acme Widget Pro"]


async def test_a_page_with_a_name_of_everything_is_read_quickly() -> None:
    rules = [rule(f"program{n:04}", "has", "body", "x") for n in range(2000)]
    before = time.process_time()
    assert len(await names("x", *rules)) == 2000
    assert time.process_time() - before < 1  # merging them took 0.7 s for 1,800


# Pages that say a product's name, or something that contains it, without being it: each
# one was taken for a program in the review of 2026-12-26.
NOT_THE_PROGRAM = [
    '<title>Acme</title><meta name="description" content="Unleash the power of your data">',
    '<title>Floors</title><meta name="description" content="Bamboo flooring and decking">',
    '<title>Tours</title><meta name="description" content="Ghost tours of Edinburgh">',
    '<title>P</title><meta name="description" content="Discourse analysis">',
    '<title>Camp</title><meta name="description" content="campsite by the fjord">',
    '<title>P</title><meta name="keywords" content="php code snippet, js">',
    '<title>Welcome</title><a href="/">The Red Lion</a>',
    "<title>IT</title><p>We deliver Cisco&nbsp;Meraki and HPE Aruba</p>",
    '<title>Tools</title><a href="/checker/">Spell checker</a>',
    '<title>Careers</title><a href="/jobs/job?id=12">Nurse</a>',
    '<title>Staff</title><button aria-label="Lucy Hansen, contact">x</button>',
    '<title>Device Information</title><a href="status.php">Status</a>',
    '<title>PHOENIX CONTACT - Web-based Management</title><form id="login">',
    "<title>Cambiar Clave</title><form>",
    '<title>Savannah City Portal</title><div id="savanna-map">',
    "<title>Automatische Rolltore GmbH</title>",
    '<script>window.location.replace("/rss/")</script>',
    '<title>Dev portal</title><a href="https://about.gitlab.com">GitLab</a>',
    '<title>Links</title><a href="https://www.adminer.org">db</a>',
    '<title>Intranet</title><a href="/dokuwiki/">Wiki</a>',
    '<title>Links</title><a href="https://github.com/MISP/MISP">code</a>',
    "<title>Help</title><a href='http://www.teamviewer.com'>teamviewer</a>",
    '<title>x</title><a href="http://jboss.org">j</a>',
    '<title>Partners</title><a href="https://www.smtp2go.com/">mail</a>',
    '<title>x</title><script src="/js/mainconf.js"></script>',
    '<title>Dealer</title><img src="/img/panasonic_logo.gif">',
    '<script src="/telerik.web.ui.webresource.axd?x=1"></script>',
    '<title>Start</title><img src="https://cdn.example/png/arcane.png">',
    "<title>Photo Station</title>",
    "<title>BeyondTrust Password Safe</title>",
    "<title>Polycom - Configuration Utility</title>",
    "<title>Cogent Communications</title>",
    "<title>Echelon Fitness</title>",
    "<title>Campbell Scientific datalogger</title>",
    "<title>Web File Manager</title>Login",
    "<title>Workflow UI</title>",
    "<title>WASP</title>",
    "<title>Ranchers Association</title>",
    "<title>Sensus Metering</title>",
    "<title>Memosa</title>",
    "<title>Difyz</title>",
    "<title>Xerxes</title>",
    "<title>Privatemessages</title>",
    "<title>Learn terraform</title><pre>access_key = var.x</pre>",
]


@pytest.mark.parametrize("page", NOT_THE_PROGRAM)
async def test_a_page_that_only_says_the_name_is_not_the_program(page: str) -> None:
    assert await recognise([answer(page)]) == []


@pytest.mark.parametrize(
    ("header", "value"),
    [
        ("server", "IntelliJ IDEA 2023.1"),
        ("content-security-policy", "connect-src https://api.appcenter.intel.com"),
        ("location", "/tomcat-docs/"),
        ("x-served-by", "cache-confluence-1"),
        ("www-authenticate", 'Basic realm="enigma2"'),
        ("x", "switching protocols"),
    ],
)
async def test_a_header_that_only_says_the_name_is_not_the_program(header: str, value: str) -> None:
    assert await recognise([answer("", headers={header: value})]) == []


async def test_icons_that_several_programs_have(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(products, "icon_hash", lambda icon: int(icon))

    async def named(icon: int, page: str = "<title>Our app</title>") -> list[str]:
        return [r.name for r in await recognise([answer(page)], [str(icon).encode()])]

    assert await named(116323821) == []  # Spring Boot's
    assert await named(450899026) == []  # Jupyter's and Laravel Horizon's
    assert await named(2019488876) == []  # Dahua's, also on cameras sold as others
    joomla = '<meta name="generator" content="Joomla! - Open Source Content Management" />'
    assert await named(-1950415971, joomla) == ["Joomla"]
    fortigate = '<script>top.location="/remote/login";</script>'
    assert await named(945408572, fortigate) == await named(945408572) == ["FortiGate"]
    assert await named(1768726119) == ["Microsoft Exchange Server"]


def test_whole_words_in_titles() -> None:
    assert has_words("Erxes", "Erxes") and has_words("Erxes", "My Erxes 2")
    assert has_words("Erxes", "Xerxes ErxesErxes Erxes")  # the last one
    assert not has_words("Erxes", "XErxes") and not has_words("Ranch", "Ranchers")
    assert has_words("v2", "v2.1") and not has_words("v2", "v21")
    assert has_words("登录", "系统登录页") and has_words("Zabbix", "Zabbix监控")


def test_the_tags_that_name_the_program_behind_a_page() -> None:
    page = Page(
        answer(
            '<meta name="description" content="Drupal agency"><meta content="Joomla!" '
            "name=generator><meta property='og:site_name' content='Discourse'>"
        )
    )
    assert page.part("generator") == "Joomla!\nDiscourse"


async def test_a_page_of_links_to_other_programs_is_not_those_programs() -> None:
    cards = "".join(
        f'<a href="http://10.20.0.9/" title="{p.name}"><img alt="{p.name}" '
        f'src="/icons/{i}.png"><h2>{p.name}</h2><p>Open {p.name}</p></a>'
        for i, p in enumerate(PRODUCTS)
    )
    page = answer(f"<html><head><title>Our services</title></head><body>{cards}</body></html>")
    assert await recognise([page]) == []


async def test_an_own_row_wins_over_the_library() -> None:
    page = "<title page-title>Vaultwarden Web Vault</title>"
    bitwarden = rule("Bitwarden Web Vault", "has", "title", "Web Vault")
    assert await names(page, bitwarden) == ["Vaultwarden"]
    assert await names("<title>Bitwarden Web Vault</title>", bitwarden) == ["Bitwarden Web Vault"]


async def test_the_start_pages_of_the_other_checks_get_no_wrong_name() -> None:
    fixtures = Path(__file__).parents[1] / "fixtures" / "plugins"
    # Lab hosts, see lab/README.md.
    right = {"172.28.0.74": {"Apache Tomcat"}, "172.28.0.13": {"WordPress"}}
    right |= {f"172.28.0.{n}": {"Apache CouchDB"} for n in (150, 151, 152)}
    pages = 0
    for path in sorted(fixtures.glob("*/*.json")):
        if path.parent.name == "web-product":
            continue
        recording = json.loads(path.read_text("utf-8"))
        for event in recording["events"]:
            response = event.get("response")
            if event["type"] != "http" or event["path"] != "/" or not response:
                continue
            pages += 1
            headers = dict(response["headers"])
            page = answer(base64.b64decode(response["body"]), response["status"], headers)
            found = {r.name for r in await recognise([page])}
            assert found <= right.get(recording["address"], set()), path
    assert pages > 30


def test_every_own_row_has_one_name_and_a_cpe_that_can_be_looked_up() -> None:
    names = [p.name.lower() for p in PRODUCTS]
    assert len(set(names)) == len(names)
    for product in PRODUCTS:
        assert product.cpe == "" or re.fullmatch(r"[a-z0-9_.-]+:[a-z0-9_.-]+(\\!)?", product.cpe)


# --- what may be fetched -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("reference", "path"),
    [
        ("/ui/", "/ui/"),
        ("icon.png?v=1", "/app/icon.png?v=1"),
        ("../x.ico", "/x.ico"),
        ("//10.20.0.5:8080/a", "/a"),
        ("http://10.20.0.5:8080", "/"),
        ("http://10.20.0.5/a", None),  # another port
        ("https://10.20.0.5:8080/a", None),  # another scheme
        ("http://10.20.0.6:8080/a", None),
        ("http://user@10.20.0.5:8080/a", None),
        ("http://10.20.0.5:99999/a", None),
        ("//evil.example/a", None),
        ("http://10.20.0.5:8080//evil.example/a", None),
        ("data:image/png;base64,AAAA", None),
        ("javascript:alert(1)", None),
        ("/logout", None),
        ("/install.html", None),
        ("/actuator/heapdump", None),
        ("/elm%61h.axd", None),
        ("/x?action=delete", None),
        ("/logout/%2e%2e/x", None),  # a server that routes by prefix sees /logout/
        ("/install/%2E%2e/index.php", None),
        ("/i\x01.png", None),
        ("/i\x7f.png", None),
        ("/a b", None),
        ("/é", None),
        ("/" + "a" * 600, None),
    ],
)
def test_only_harmless_paths_of_the_same_service_are_fetched(
    reference: str, path: str | None
) -> None:
    assert same_service_path(URL, reference) == path


def test_a_redirect_with_two_targets_is_not_followed() -> None:
    twice = HttpResponse(URL, 302, (("location", "/a"), ("Location", "/b")), b"", False, None)
    assert redirect_path(URL, twice) is None
    assert redirect_path(URL, answer(status=302, headers={"location": "/a"})) == "/a"
    assert redirect_path(URL, answer(status=200, headers={"location": "/a"})) is None


@pytest.mark.parametrize(
    ("html", "path"),
    [
        ('<link rel="icon" href="/i.png">', "/i.png"),
        ("<LINK HREF=/i.ico REL='shortcut icon'>", "/i.ico"),
        ('<link rel="apple-touch-icon" href="/t.png"><link rel=icon href=/i.png>', "/i.png"),
        ('<link rel="mask-icon" href="/m.svg">', None),
        ('<link rel="icon" href="https://cdn.example/i.png"><link rel="icon" href="/i">', "/i"),
        ('<link rel="stylesheet" href="/icon.css">', None),
    ],
)
def test_the_icon_a_page_names(html: str, path: str | None) -> None:
    assert icon_path(URL, answer(html)) == path


class Ctx:
    """One site by address, and other ones by name ("name/path")."""

    address = "10.20.0.5"
    origin = "http://{}:8080"

    def __init__(self, site: dict[str, HttpResponse | Exception], *names: str) -> None:
        self.site = site
        self.hostnames = names
        self.web_exclude: tuple[str, ...] = ()
        self.asked: list[str] = []
        self.visit = WebVisit()

    async def http(
        self,
        method: str,
        path: str,
        *,
        max_body: int = 0,
        enough: int | None = None,
        hostname: str | None = None,
    ) -> HttpResponse:
        assert method == "GET" and max_body <= api.MAX_VISIT_BODY
        assert enough == api.VISIT_BODY_START
        self.asked.append((hostname or "") + path)
        found = self.site.get((hostname or "") + path, answer(status=404))
        if isinstance(found, Exception):
            raise found
        url = self.origin.format(hostname or self.address) + path
        return replace(found, url=url)


async def test_the_end_of_a_long_answer_is_kept_and_its_middle_is_not() -> None:
    whole = b"start" + b"x" * 300_000 + b"middle" + b"x" * 300_000 + b"end"
    ctx = Ctx({"/": HttpResponse(URL, 200, (), whole, False, None)})
    said = await WebVisit().ask(ctx, "/", None)  # type: ignore[arg-type]
    assert said.truncated and len(said.body) == MAX_PAGE
    assert said.body.startswith(b"start") and said.body.endswith(b"xend")
    assert b"middle" not in said.body
    short = Ctx({"/": HttpResponse(URL, 200, (), whole[:MAX_PAGE], False, None)})
    kept = await WebVisit().ask(short, "/", None)  # type: ignore[arg-type]
    assert (kept.body, kept.truncated) == (whole[:MAX_PAGE], False)
    # Whether its end was seen is another thing than whether its middle is left out.
    assert said.end_read and kept.end_read
    for size in (len(whole), 5):
        endless = Ctx({"/": HttpResponse(URL, 200, (), whole[:size], True, None)})
        cut = await WebVisit().ask(endless, "/", None)  # type: ignore[arg-type]
        assert (cut.truncated, cut.end_read) == (True, False)


def to(path: str) -> HttpResponse:
    return answer(status=302, headers={"location": path})


async def test_the_check_follows_three_redirects_and_no_more() -> None:
    ctx = Ctx({"/": to("/1"), "/1": to("/2"), "/2": to("/3"), "/3": to("/4")})
    with pytest.raises(NoResult, match="a page that this check did not read"):
        await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert ctx.asked == ["/", "/1", "/2", "/3", "/favicon.ico"]


async def test_the_check_leaves_a_redirect_loop_and_moves_an_icon_once() -> None:
    ctx = Ctx({"/": to("/a"), "/a": to("/"), "/favicon.ico": to("/i"), "/i": to("/j")})
    with pytest.raises(NoResult, match="a page that this check did not read"):
        await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert ctx.asked == ["/", "/a", "/favicon.ico", "/i"]


async def test_a_start_page_that_is_not_read_is_a_gap_unless_the_rest_names_the_program() -> None:
    """The deny list, and the paths the engagement excludes: an answer does not choose them."""
    page = answer("<title>Uptime Kuma</title>")
    for target in ("/install.php", "/app/"):
        ctx = Ctx({"/": to(target), target: page, "/favicon.ico": to("/app/i.png")})
        ctx.web_exclude = ("/app/",)
        with pytest.raises(NoResult, match="a page that this check did not read"):
            await PLUGIN.run(ctx)  # type: ignore[arg-type]
        assert ctx.asked == ["/", "/favicon.ico"]
    named = Ctx({"/": answer('<title>Uptime Kuma</title><link rel="icon" href="/app/i.png">')})
    named.web_exclude = ("/app/",)
    assert len(await PLUGIN.run(named)) == 1  # type: ignore[arg-type]
    assert named.asked == ["/", "/favicon.ico"]
    # Another service, here the one with TLS: that page is not this one's.
    for elsewhere in ("https://10.20.0.5/", "http://10.20.0.6:8080/"):
        assert await PLUGIN.run(Ctx({"/": to(elsewhere)})) == []  # type: ignore[arg-type]


async def test_the_check_goes_by_the_start_page_when_the_rest_fails() -> None:
    page = answer('<title>Uptime Kuma</title><link rel="icon" href="/i.png">')
    # A server that sends an icon byte by byte runs into the client's deadline.
    for silent in (ConnectionResetError(), TimeoutError()):
        ctx = Ctx({"/": page, "/i.png": silent})
        with pytest.raises(NoResult, match="no answer to a page or an icon") as raised:
            await PLUGIN.run(ctx)  # type: ignore[arg-type]
        (found,) = raised.value.observations  # the program is named, and the rest is a gap
        assert found.title == "Uptime Kuma recognised" and found.discriminator == "uptime kuma"
        assert ctx.asked == ["/", "/i.png"] and "i.png" not in raised.value.detail
    unknown = answer('<link rel="icon" href="/i.png">')
    for site in ({"/": ConnectionResetError()}, {"/": unknown, "/i.png": ConnectionResetError()}):
        with pytest.raises(ConnectionError):  # a coverage gap, not "nothing found"
            await PLUGIN.run(Ctx(site))  # type: ignore[arg-type]


async def test_a_start_page_that_was_cut_off_is_a_gap_unless_it_names_the_program() -> None:
    """The server stalled, or the page is longer than what is read of one."""
    for body, count in ((b"<p>" + b"x" * 200_000, 0), (b"<title>InfluxDB</title>", 1)):
        cut = HttpResponse(URL, 200, tuple(HTML.items()), body, True, None)
        if count:
            assert len(await PLUGIN.run(Ctx({"/": cut}))) == count  # type: ignore[arg-type]
        else:
            with pytest.raises(NoResult, match="not read to its end"):
                await PLUGIN.run(Ctx({"/": cut}))  # type: ignore[arg-type]
        whole = replace(cut, truncated=False)
        assert len(await PLUGIN.run(Ctx({"/": whole}))) == count  # type: ignore[arg-type]


@pytest.mark.parametrize("status", [429, 500, 503])
async def test_a_service_that_cannot_answer_is_a_gap_not_nothing_found(status: int) -> None:
    with pytest.raises(NoResult, match=str(status)):
        await PLUGIN.run(Ctx({"/": answer("wait", status)}))  # type: ignore[arg-type]
    named = Ctx({"/": answer("<title>InfluxDB</title>", status)})
    assert len(await PLUGIN.run(named)) == 1  # type: ignore[arg-type]


async def test_a_page_that_fits_many_programs_is_a_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fits(count: int) -> list[Recognised]:
        return [Recognised(f"Program {n}", "", ("x",)) for n in range(count)]

    for count in (3, 4):
        monkeypatch.setattr(web_product, "recognise", lambda *_, count=count: fits(count))
        if count == 3:
            assert len(await PLUGIN.run(Ctx({"/": answer("x")}))) == 3  # type: ignore[arg-type]
        else:
            with pytest.raises(NoResult, match="4 programs fit"):
                await PLUGIN.run(Ctx({"/": answer("x")}))  # type: ignore[arg-type]


async def test_the_finding_holds_nothing_of_the_page() -> None:
    page = answer(
        "<title>InfluxDB</title> secret-in-page",
        headers={**HTML, "set-cookie": "session=secret-cookie"},
    )
    moved = Ctx({"/": to("/app/?token=secret"), "/app/?token=secret": page})
    (found,) = await PLUGIN.run(moved)  # type: ignore[arg-type]
    assert "secret" not in repr(found)


# --- versions ----------------------------------------------------------------------------


def test_every_version_path_is_one_the_web_stage_may_request() -> None:
    paths = {p.name: {v.path for v in p.versions if v.path} for p in PRODUCTS}
    assert all(len(found) <= MAX_VERSION_PATHS for found in paths.values())
    asked = set().union(*paths.values())
    assert len(asked) > 10
    for path in asked:
        assert path.startswith("/") and request_refusal("http://10.20.0.5" + path) is None
    assert paths["Vaultwarden"] == {"/api/version"}  # /api/config has Bitwarden's version


def test_programs_whose_version_another_check_reads_have_no_version_here() -> None:
    other = {"Prometheus", "Keycloak"}
    assert not any(p.versions for p in PRODUCTS if p.name in other)


@pytest.mark.parametrize(
    ("name", "page", "version"),
    [  # rows that no running program was read for: their text is the library's
        ("Atlassian Bamboo", ">Atlassian Bamboo</a> version 9.2.1 build 90201", "9.2.1"),
        ("Atlassian Bitbucket", '<span id="product-version" title="x"> v7.21.0</span>', "7.21.0"),
        (
            "Atlassian Confluence",
            '<meta name="ajs-version-number" content="7.18.1">',
            "7.18.1",
        ),
        ("Atlassian Jira", '<input title="JiraVersion" value="8.20.10#820010-sha1:x" />', ""),
        ("Atlassian Jira", '<input title="JiraVersion" value="8.20.10" />', "8.20.10"),
        ("Cacti", "<div class='versionInfo'>Version 1.2.22 | (c) 2004", "1.2.22"),
        ("MikroTik RouterOS", "<h1>RouterOS v6.49.7</h1>", "6.49.7"),
    ],
)
def test_versions_as_the_library_writes_them(name: str, page: str, version: str) -> None:
    (row,) = [p for p in PRODUCTS if p.name == name]
    found = [r.version for v in row.versions if (r := read(v, [answer(page)]))]
    assert found == ([version] if version else [])


@pytest.mark.parametrize(
    ("tag", "reading"),
    [
        ("v0.66.3.4", ("0.66.3.4", "community")),
        ("v1.66.3.4", ("1.66.3.4", "enterprise")),
        ("v10.1", ("10.1", "")),
    ],
)
def test_the_first_number_of_metabase_is_its_edition(tag: str, reading: tuple[str, str]) -> None:
    # Without it, 0.66 counts as older than every Enterprise release NVD lists (1.43 ...).
    (row,) = [p for p in PRODUCTS if p.name == "Metabase"]
    page = answer(f'{{"version":{{"date":"2026-12-01","tag":"{tag}","hash":"abc"}}}}')
    assert read(row.versions[0], [page]) == reading


@pytest.mark.parametrize(
    ("text", "version"),
    [
        ("v=1.2.3;", "1.2.3"),
        ("v=v1.2;", "1.2"),
        ("v=1.2.3-rc1;", "1.2.3-rc1"),
        ("v=1.2.3-62960;", "1.2.3"),  # a build
        ("v=1.2.3+security-01;", "1.2.3+security-01"),  # Grafana's build with the fixes
        ("v=1.2.3+build-01;", "1.2.3"),
        ("v=1;", None),
        ("v=1.2.3.4.5.6;", None),
        ("v=1.2.x;", None),
        ("v=1234567.1;", None),
        ("v=\u0669.\u0669.\u0660;", None),  # Arabic digits: no range has them
    ],
)
def test_what_a_version_may_look_like(text: str, version: str | None) -> None:
    found = read(Version(rf"v={NUMBER}"), [answer(text)])
    assert (found and found.version) == version


GRAFANA = answer("<title>Grafana</title>")


async def test_a_version_path_is_asked_for_only_once_the_program_is_recognised() -> None:
    health = answer('{"database": "ok", "version": "9.5.2"}')
    ctx = Ctx({"/": GRAFANA, "/api/health": health})
    (found,) = await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert found.title == "Grafana 9.5.2 recognised" and found.discriminator == "grafana"
    assert found.component is not None and found.component.key == "grafana:grafana"
    assert (found.component.version, found.component.seen_at) == ("9.5.2", "/api/health")
    assert "9.5.2, from GET /api/health (200)" in found.excerpt
    assert ctx.asked == ["/", "/favicon.ico", "/api/health"]
    other = Ctx({"/": answer("<title>Something</title>"), "/api/health": health})
    assert await PLUGIN.run(other) == []  # type: ignore[arg-type]
    assert "/api/health" not in other.asked


@pytest.mark.parametrize(
    "said",
    [
        answer(status=404),
        answer('{"version": "9.5.2"}'),  # not Grafana's health answer
        ConnectionResetError(),
        TimeoutError(),
    ],
)
async def test_a_program_that_hides_its_version_is_still_named(
    said: HttpResponse | Exception,
) -> None:
    ctx = Ctx({"/": GRAFANA, "/api/health": said})
    if isinstance(said, Exception):  # it did not hide it: whether it would is not known
        with pytest.raises(NoResult, match="no answer to GET /api/health") as raised:
            await PLUGIN.run(ctx)  # type: ignore[arg-type]
        (found,) = raised.value.observations
    else:
        (found,) = await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert found.title == "Grafana recognised" and "did not read its version" in found.summary
    assert found.component is not None and found.component.version == ""


@pytest.mark.parametrize(
    ("path", "text", "version"),
    [
        (
            "/initialize.js",
            "window.Sonarr = { version: '3.0.10.1567', apiKey: 'secret-key' };",
            "3.0.10.1567",
        ),
        (
            "/initialize.json",
            '{"apiKey": "secret-key", "version": "4.0.20.3014", "instanceName": "Sonarr"}',
            "4.0.20.3014",
        ),
    ],
)
async def test_only_the_version_leaves_an_answer_with_secrets(
    path: str, text: str, version: str
) -> None:
    ctx = Ctx({"/": answer("<title>Sonarr</title>"), path: answer(text)})
    (found,) = await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert found.title == f"Sonarr {version} recognised"
    assert "secret" not in repr(found) and "apiKey" not in repr(found)


async def test_each_name_shows_its_own_program() -> None:
    page = answer("<title>nothing</title>")
    influx = answer("<title>InfluxDB</title>", headers={**HTML, "X-Influxdb-Version": "2.6.1"})
    old = answer("<title>InfluxDB</title> ", headers={**HTML, "X-Influxdb-Version": "1.8.10"})
    ctx = Ctx(
        {"/": page, "a.test/": page, "b.test/": influx, "c.test/": influx, "d.test/": old},
        *("a.test", "b.test", "c.test", "d.test"),
    )
    first, second = await PLUGIN.run(ctx)  # type: ignore[arg-type]
    # A name that shows what an earlier one showed costs one request.
    assert [a for a in ctx.asked if a.startswith(("a.", "c."))] == ["a.test/", "c.test/"]
    assert first.title == "InfluxDB 2.6.1 recognised" and first.discriminator == "influxdb"
    assert "at b.test" in first.summary and "Host: b.test" in first.request
    assert second.title == "InfluxDB 1.8.10 recognised"
    assert second.discriminator == "influxdb@d.test"


def _seen(ctx: Ctx) -> dict[str | None, tuple[tuple[str, str], ...]]:
    return {s.name: tuple((p.name, p.version) for p in s.programs) for s in ctx.visit.sites}


async def test_an_empty_page_is_not_taken_for_an_earlier_one() -> None:
    """A 401 without a body names its program in the realm, a redirect in where it leads."""

    def realm(name: str) -> HttpResponse:
        return answer(status=401, headers={"www-authenticate": f'Basic realm="{name}"'})

    pages = {"/": realm("Sonarr"), "a.test/": realm("Radarr"), "b.test/": realm("Sonarr")}
    ctx = Ctx({**pages}, "a.test", "b.test")
    await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert _seen(ctx) == {
        None: (("Sonarr", ""),),
        "a.test": (("Radarr", ""),),
        "b.test": (("Sonarr", ""),),
    }
    first, second, third = ctx.visit.sites
    assert second.same_as is None and third.same_as is first
    # A proxy's redirect elsewhere by address, and SABnzbd's own to its unfinished set-up.
    recorded = json.loads((PROGRAMS / "sabnzbd-setup.json").read_text("utf-8"))["events"]
    (icon,) = (e["response"]["body"] for e in recorded if e["path"] == "/favicon.ico")
    shows = {"a.test/": to("/wizard"), "a.test/favicon.ico": answer(base64.b64decode(icon))}
    ctx = Ctx({"/": answer(status=302), **shows}, "a.test")
    await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert [name for name, _ in _seen(ctx)["a.test"]] == ["SABnzbd"]


async def test_the_version_is_read_again_where_two_names_show_one_page() -> None:
    versions = {"": "9.5.2", "a.test": "10.4.1", "b.test": "9.5.2"}
    health = '{"database": "ok", "version": "%s"}'
    site: dict[str, HttpResponse | Exception] = {}
    for name, version in versions.items():
        site |= {f"{name}/": GRAFANA, f"{name}/api/health": answer(health % version)}
    ctx = Ctx(site, "a.test", "b.test")
    found = await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert [o.title for o in found] == ["Grafana 9.5.2 recognised", "Grafana 10.4.1 recognised"]
    assert {name: seen[0][1] for name, seen in _seen(ctx).items()} == {
        None: "9.5.2",
        "a.test": "10.4.1",
        "b.test": "9.5.2",
    }
    # The icon is asked for once, and they are one start page.
    assert [a for a in ctx.asked if "favicon" in a] == ["/favicon.ico"]
    assert [s.same_as for s in ctx.visit.sites] == [None, *[ctx.visit.sites[0]] * 2]


async def test_a_page_with_a_new_token_and_the_name_asked_is_the_same_page() -> None:
    page = '<title>Heimdall</title><a href="{}/app"><input name="_token" value="{}">'
    asked = {"": "10.20.0.5", "a.test": "a.test", "b.test": "b.test"}
    site = {f"{n}/": answer(page.format(h, 40 * h[0])) for n, h in asked.items()}
    site["c.test/"] = answer(page.format("c.test", 40 * "c") + "<p>Another one")
    ctx = Ctx({**site}, "a.test", "b.test", "c.test")
    await PLUGIN.run(ctx)  # type: ignore[arg-type]
    first = ctx.visit.sites[0]
    assert [s.same_as for s in ctx.visit.sites] == [None, first, first, None]


async def test_a_login_page_behind_a_proxy_that_ends_https() -> None:
    # Sonarr behind it does not know of the HTTPS, and answers with http://.
    login = answer("<title>Login - Sonarr</title>")
    moved = answer(status=302, headers={"location": "http://a.test/login?returnUrl=/"})
    pages = {"/": answer(status=404), "a.test/": moved, "a.test/login?returnUrl=/": login}
    ctx = Ctx({**pages}, "a.test")
    ctx.origin = "https://{}"
    await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert [p.name for p in ctx.visit.sites[1].programs] == ["Sonarr"]


@pytest.mark.parametrize(
    ("url", "reference", "path"),
    [
        ("https://a.test/", "http://a.test/login", "/login"),
        ("https://a.test:443/", "http://a.test/login", "/login"),
        ("https://a.test:8443/", "http://a.test:8443/login", "/login"),
        ("https://a.test:8443/", "http://a.test/login", None),  # port 80: another service
        ("https://a.test/", "http://a.test:8080/login", None),
        ("https://a.test/", "http://b.test/login", None),
        ("http://a.test/", "https://a.test/login", None),
        ("http://a.test:443/", "https://a.test/login", None),
    ],
)
def test_http_in_an_address_from_a_page_over_https(
    url: str, reference: str, path: str | None
) -> None:
    assert same_service_path(url, reference) == path


async def test_a_name_with_the_same_error_page_is_a_gap_too() -> None:
    down, up = answer("Service Unavailable", 503), answer("<title>InfluxDB</title>")
    ctx = Ctx({"/": down, "a.test/": down, "b.test/": up}, "a.test", "b.test")
    with pytest.raises(NoResult, match=r"a\.test \(the start page answered 503\)") as raised:
        await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert [o.title for o in raised.value.observations] == ["InfluxDB recognised"]
    assert [s.known for s in ctx.visit.sites] == [False, False, True]


async def test_a_name_that_cannot_be_asked_does_not_cost_the_others() -> None:
    site: dict[str, HttpResponse | Exception] = {
        "/": ConnectionResetError(),
        "a.test/": answer("<title>InfluxDB</title>"),
    }
    assert len(await PLUGIN.run(Ctx(site, "a.test"))) == 1  # type: ignore[arg-type]
    site["a.test/"] = answer("<title>nothing</title>")
    with pytest.raises(ConnectionError):  # a gap: the address may show a program
        await PLUGIN.run(Ctx(site, "a.test"))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("page", "why"),
    [
        (answer("error", 500), "the start page answered 500"),
        (answer("wait", 503), "the start page answered 503"),
        (to("/"), "the start page redirects to a page that this check did not read"),
        (answer('<link rel="icon" href="/i.png">'), "ConnectionResetError"),  # its icon
    ],
)
async def test_an_address_that_could_not_tell_is_a_gap_next_to_a_name(
    page: HttpResponse, why: str
) -> None:
    influx = answer("<title>InfluxDB</title>")
    site: dict[str, HttpResponse | Exception] = {
        "/": page,
        "/i.png": ConnectionResetError(),
        "a.test/": influx,
    }
    with pytest.raises(NoResult) as raised:
        await PLUGIN.run(Ctx(site, "a.test"))  # type: ignore[arg-type]
    assert raised.value.detail == f"asked by address: {why}"
    assert [o.title for o in raised.value.observations] == ["InfluxDB recognised"]
    site["b.test/"] = answer("wait", 503)
    with pytest.raises(NoResult) as raised:  # both
        await PLUGIN.run(Ctx(site, "a.test", "b.test"))  # type: ignore[arg-type]
    by_name = "asked by name: b.test (the start page answered 503)"
    assert raised.value.detail == f"asked by address: {why}; {by_name}"


async def test_text_of_a_refusal_is_not_taken_for_a_version() -> None:
    path = "/api/server/version"
    blocked = "Request blocked. Your address:\n10.20.0.77\n"
    for said in (answer(blocked), answer("10.20.0.77", 403), answer("9.9.0", 503)):
        ctx = Ctx({"/": answer("<title>SonarQube</title>"), path: said})
        (found,) = await PLUGIN.run(ctx)  # type: ignore[arg-type]
        assert path in ctx.asked and found.title == "SonarQube recognised"


async def test_a_version_path_without_an_answer_is_not_asked_for_again() -> None:
    def page(name: str) -> HttpResponse:  # a token that changes: each name is looked at
        return answer(f"<title>Sonarr</title>{name}")

    reset = ConnectionResetError()
    ctx = Ctx(
        {
            "/": page("1"),
            "a.test/": page("2"),
            "b.test/": page("3"),
            **{f"{n}/initialize.json": reset for n in ("", "a.test", "b.test")},
        },
        *("a.test", "b.test"),
    )
    with pytest.raises(NoResult) as raised:
        await PLUGIN.run(ctx)  # type: ignore[arg-type]
    (found,) = raised.value.observations
    assert raised.value.detail == "asked by address: no answer to GET /initialize.json"
    assert found.title == "Sonarr recognised"
    assert "not in GET /initialize.json (no answer)" in found.excerpt
    assert [a for a in ctx.asked if "initialize" in a] == ["/initialize.json"]
    assert "a.test/" in ctx.asked and "b.test/" in ctx.asked


async def test_a_service_that_stops_answering_keeps_what_was_found() -> None:
    names = ("a.test", "b.test", "c.test")
    down = {f"{n}/": ConnectionResetError() for n in names}
    ctx = Ctx({"/": answer("<title>Uptime Kuma</title>"), **down}, *names)
    with pytest.raises(NoResult) as raised:
        await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert [o.title for o in raised.value.observations] == ["Uptime Kuma recognised"]
    assert ctx.asked == ["/", "/favicon.ico", "a.test/", "b.test/"]
    assert raised.value.detail == (
        "asked by name: a.test (ConnectionResetError), b.test (ConnectionResetError), "
        "c.test (not looked at: the service stopped answering)"
    )


@pytest.mark.parametrize(
    ("limit", "value", "said"),
    [
        ("MAX_VISIT_REQUESTS", 2, "a.test (not looked at: 2 requests sent)"),
        ("MAX_NAMES", 1, "b.test (not looked at: after 1 names)"),
        ("MAX_VISIT_TIME", timedelta(0), None),
    ],
)
async def test_the_names_that_were_not_looked_at_are_a_gap(
    monkeypatch: pytest.MonkeyPatch, limit: str, value: object, said: str | None
) -> None:
    names = ("a.test", "b.test")
    ctx = Ctx({f"{n}/": answer(f"<title>Uptime Kuma</title>{n}") for n in ("", *names)}, *names)
    monkeypatch.setattr(web_product if limit == "MAX_NAMES" else api, limit, value)
    with pytest.raises(NoResult) as raised:
        await PLUGIN.run(ctx)  # type: ignore[arg-type]
    if said is None:
        assert ctx.asked == [] and raised.value.detail == "not looked at: 0 seconds spent"
    else:
        assert said in raised.value.detail and len(raised.value.observations) == 1


async def test_a_site_that_hides_its_version_is_reported_next_to_one_that_does_not() -> None:
    site: dict[str, HttpResponse | Exception] = {
        "/": answer("<title>Grafana</title>one"),
        "a.test/": answer("<title>Grafana</title>two"),
        "a.test/api/health": answer('{"database": "ok", "version": "11.6.0"}'),
    }
    first, second = await PLUGIN.run(Ctx(site, "a.test"))  # type: ignore[arg-type]
    assert (first.title, first.discriminator) == ("Grafana 11.6.0 recognised", "grafana")
    assert (second.title, second.discriminator) == ("Grafana recognised", "grafana@address")
    assert [o.component and o.component.version for o in (first, second)] == ["11.6.0", ""]
