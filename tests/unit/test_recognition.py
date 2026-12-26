"""Recognising web programs: the library, Sussus's own list and what may be fetched."""

from __future__ import annotations

import base64
import json
import re
import time
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest

from sussus.plugins.api import HttpResponse
from sussus.plugins_builtin.web_product import PLUGIN
from sussus.recognition.library import (
    DATA_FILE,
    HEADER_PARTS,
    MAX_PAGE,
    WHOLE_PARTS,
    Condition,
    Page,
    Recogniser,
    holds,
    icon_hash,
    load,
)
from sussus.recognition.pages import icon_path, redirect_path, same_service_path
from sussus.recognition.products import PRODUCTS, recognise

HTML = {"content-type": "text/html"}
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


def test_no_expression_in_the_library_repeats_without_a_limit() -> None:
    for row in load():
        for condition in conditions(row.when):
            if condition[0] == "re":
                bare = re.sub(r"\\.|\[\^?\]?(?:\\.|[^\]\\])*\]", "c", condition[2])
                assert not re.search(r"[*+]|\{\d+,\}", bare), row.id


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


async def test_a_page_with_many_programs_names_none() -> None:
    rules = [rule(n, "has", "body", n) for n in ("alpha", "bravo", "charlie", "delta")]
    assert await names("alpha bravo charlie", *rules) == ["alpha", "bravo", "charlie"]
    assert await names("alpha bravo charlie delta", *rules) == []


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
    right = {"172.28.0.74": {"Tomcat"}}  # lab hosts, see lab/README.md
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
        assert product.cpe == "" or re.fullmatch(r"[a-z0-9_.-]+:[a-z0-9_.-]+", product.cpe)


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
    address = "10.20.0.5"
    hostname = None

    def __init__(self, site: dict[str, HttpResponse | Exception]) -> None:
        self.site = site
        self.asked: list[str] = []

    async def http(self, method: str, path: str, *, max_body: int = 0, **_: Any) -> HttpResponse:
        assert method == "GET" and max_body <= MAX_PAGE
        self.asked.append(path)
        found = self.site.get(path, answer(status=404, url="http://10.20.0.5:8080" + path))
        if isinstance(found, Exception):
            raise found
        return HttpResponse(
            "http://10.20.0.5:8080" + path, found.status, found.headers, found.body, False, None
        )


def to(path: str) -> HttpResponse:
    return answer(status=302, headers={"location": path})


async def test_the_check_follows_three_redirects_and_no_more() -> None:
    ctx = Ctx({"/": to("/1"), "/1": to("/2"), "/2": to("/3"), "/3": to("/4")})
    assert await PLUGIN.run(ctx) == []  # type: ignore[arg-type]
    assert ctx.asked == ["/", "/1", "/2", "/3", "/favicon.ico"]


async def test_the_check_leaves_a_redirect_loop_and_moves_an_icon_once() -> None:
    ctx = Ctx({"/": to("/a"), "/a": to("/"), "/favicon.ico": to("/i"), "/i": to("/j")})
    assert await PLUGIN.run(ctx) == []  # type: ignore[arg-type]
    assert ctx.asked == ["/", "/a", "/favicon.ico", "/i"]


async def test_the_check_goes_by_the_start_page_when_the_rest_fails() -> None:
    page = answer('<title>InfluxDB</title><link rel="icon" href="/i.png">')
    ctx = Ctx({"/": page, "/i.png": ConnectionResetError()})
    (found,) = await PLUGIN.run(ctx)  # type: ignore[arg-type]
    assert found.title == "InfluxDB recognised" and found.discriminator == "influxdb"
    assert ctx.asked == ["/", "/i.png"]
    unknown = answer('<link rel="icon" href="/i.png">')
    for site in ({"/": ConnectionResetError()}, {"/": unknown, "/i.png": ConnectionResetError()}):
        with pytest.raises(ConnectionError):  # a coverage gap, not "nothing found"
            await PLUGIN.run(Ctx(site))  # type: ignore[arg-type]


async def test_the_finding_holds_nothing_of_the_page() -> None:
    page = answer(
        "<title>InfluxDB</title> secret-in-page",
        headers={**HTML, "set-cookie": "session=secret-cookie"},
    )
    (found,) = await PLUGIN.run(Ctx({"/": page}))  # type: ignore[arg-type]
    assert "secret" not in repr(found)
