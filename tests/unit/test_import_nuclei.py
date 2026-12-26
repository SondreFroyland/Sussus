"""The importer keeps what recognises a product and leaves out what only seems to."""

from __future__ import annotations

import re
from typing import Any

import pytest
from tools import import_nuclei as importer
from tools.import_nuclei import (
    LeftOut,
    Library,
    Refused,
    bounded,
    convert,
    display_name,
    naming,
    share_icons,
    tighten,
)


def template(*matchers: dict[str, Any], id_: str = "acme-panel", **request: Any) -> dict[str, Any]:
    http = {"method": "GET", "path": ["{{BaseURL}}"], "matchers": list(matchers), **request}
    return {"id": id_, "info": {"name": "Acme Widget Login Panel - Detect"}, "http": [http]}


def words(*texts: str, **more: Any) -> dict[str, Any]:
    return {"type": "word", "words": list(texts), **more}


def imported(source: dict[str, Any]) -> list[dict[str, Any]]:
    library = Library()
    convert(source, library)
    return library.rows


def test_a_template_becomes_one_recogniser() -> None:
    (row,) = imported(template(words("<title>Acme Widget</title>")))
    assert row == {
        "id": "acme-panel",
        "name": "Acme Widget",
        "cpe": "",
        "when": ["has", "body", "<title>Acme Widget</title>"],
    }
    # The start of a title: its last word must be a whole one there.
    (row,) = imported(template(words("<title>Acme Widget")))
    assert row["when"] == [
        "all",
        ["has", "body", "<title>Acme Widget"],
        ["has", "title", "Acme Widget"],
    ]


@pytest.mark.parametrize(
    "request_",
    [
        {"method": "POST"},
        {"raw": ["GET / HTTP/1.1"]},
        {"body": "a=b"},
        {"payloads": {"user": ["admin"]}},
        {"headers": {"Authorization": "Basic YWRtaW46YWRtaW4="}},
    ],
)
def test_requests_sussus_does_not_send_are_left_out(request_: dict[str, Any]) -> None:
    assert imported(template(words("<title>Acme Widget</title>"), **request_)) == []


def test_a_text_from_another_page_counts_only_when_it_names_the_product() -> None:
    other: dict[str, Any] = {"path": ["{{BaseURL}}/admin/version"]}
    assert imported(template(words("<title>Acme Widget</title>"), **other))
    assert not imported(template(words('{"status": "running since boot"}'), **other))


@pytest.mark.parametrize(
    ("condition", "kept"),
    [
        (["has", "body", "Acme Widget"], ["has", "title", "Acme Widget"]),  # a mention is not it
        (["has", "body", '<img alt="Acme Widget"'], ["has", "body", '<img alt="Acme Widget"']),
        (["has", "body", 'alt="Acme Widget"'], None),
        (["has", "body", "<h2>Acme Widget</h2>"], None),
        (["has", "body", "<title>Acme"], ["has", "body", "<title>Acme"]),
        (["has", "body", "gui.css"], None),
        (["has", "body", 'class="row justify-content-center"'], "names nothing"),
        (["has", "header", "Server: Acme"], ["has", "header", "Server: Acme"]),
        # From the program's own code, and what it says of itself.
        (["has", "body", "acmeBuildDate"], ["has", "body", "acmeBuildDate"]),
        (["has", "body", "powered by acme"], ["has", "body", "powered by acme"]),
        # The start of a description counts only where a page names what made it.
        (["has", "body", 'content="Acme Widget'], ["has", "generator", "Acme Widget"]),
        # A link to its site, its picture, one folder: on any page about it.
        (["has", "body", '<a href="https://www.acme.example/widget">'], None),
        (["has", "body", 'href="http://acme.org">acme</a>'], None),
        (
            ["has", "body", 'powered by <a href="http://acme.org'],
            ["has", "body", 'powered by <a href="http://acme.org'],
        ),
        (["has", "body", "/icons/acme.png"], None),
        (["has", "body", "/acme/"], None),
        (["has", "body", "/acme/img/logo-acme.png"], ["has", "body", "/acme/img/logo-acme.png"]),
        (["icon", 1234], ["icon", 1234]),
        (
            ["any", ["has", "body", "gui.css"], ["has", "body", "/acme/login.js"]],
            ["has", "body", "/acme/login.js"],
        ),
        (["all", ["has", "body", "gui.css"], ["has", "body", "menu.js"]], None),
    ],
)
def test_a_way_to_match_must_say_enough(condition: list[Any], kept: Any) -> None:
    names = importer.names_of("Acme Widget", "")
    if kept == "names nothing":  # enough for a template, which was written for one product
        assert tighten(condition, names) == condition
        assert naming(condition, names) is None  # not for a collection or another path
    else:
        assert tighten(condition, names) == kept


def test_a_name_starts_a_word_and_a_vendor_is_no_product() -> None:
    nconf = importer.names_of("NConf", "")
    assert naming(["has", "body", "nconf.js"], nconf)
    assert naming(["has", "body", "/js/mainconf.js"], nconf) is None
    prime = importer.names_of("Cisco Prime", "cisco:prime", {"cisco"})
    assert naming(["has", "title", "Cisco"], prime) is None
    assert naming(["has", "title", "Prime Login"], prime)
    # With the vendor's name: a whole title, a long text, or two texts that share the name.
    assert naming(["has", "body", "<title>Cisco Portal</title>"], prime)
    assert naming(["has", "body", "Cisco network management portal"], prime)
    ivanti = importer.names_of("Ivanti Sentry", "", {"ivanti", "sentry"})
    both = ["all", ["has", "title", "Ivanti"], ["has", "title", "Sentry"]]
    assert naming(both, ivanti) == both
    either = ["any", *both[1:]]
    assert naming(either, ivanti) is None
    assert naming(["any", ["icon", 1], ["has", "title", "Ivanti"]], ivanti) == ["any", ["icon", 1]]


def test_words_that_several_products_have_say_nothing_alone() -> None:
    assert importer.common_words(["Acme One", "Acme Two", "Acme Three", "Other One"]) == {"acme"}


def test_an_icon_of_several_products_proves_what_they_have_in_common() -> None:
    def row(name: str, *hashes: int) -> dict[str, Any]:
        return {"id": name, "name": name, "cpe": "", "when": ["icon", *hashes]}

    library = Library()
    library.left_out.icons.update({5: "Kept", 6: ""})
    library.rows = [
        *(row("Joomla", 1), row("Joomla JLeReview", 1, 2)),
        *(row("Dahua", 3), row("Lorex", 3, 4)),
        *(row("Kept", 5), row("Lost", 5), row("Spring Boot H2", 6)),
    ]
    share_icons(library)
    assert {r["name"]: r["when"][1:] for r in library.rows} == {
        "Joomla": [1],
        "Joomla JLeReview": [2],
        "Lorex": [4],
        "Kept": [5],
    }


def test_a_name_without_what_the_template_says_about_the_page() -> None:
    for name in ("Redash Setup Configuration", "Redash Login Panel - Detect", "Redash Log In"):
        assert display_name({"name": name}, "x") == "Redash"


@pytest.mark.parametrize(
    ("pattern", "narrower"),
    [
        (r"<a[^>]+>Acme", r"<a[^<>]{1,200}>Acme"),
        (r"v([\d.]+)", r"v([\d.]{1,64})"),
        (r"a\s*b.{3,}c", r"a\s{0,20}b.{3,200}c"),
        (r"[*+]x\+", r"[*+]x\+"),
    ],
)
def test_expressions_get_an_upper_bound(pattern: str, narrower: str) -> None:
    assert bounded(pattern) == narrower
    re.compile(narrower)


@pytest.mark.parametrize("pattern", ["(ab)+c", "a.*b.*c.*d"])
def test_expressions_that_can_be_slow_are_refused(pattern: str) -> None:
    with pytest.raises(Refused):
        bounded(pattern)


def test_a_negated_expression_is_refused_because_bounds_would_widen_it() -> None:
    negated = {"type": "regex", "regex": ["<b>acme.*x</b>"], "negative": True}
    source = template(words("<title>Acme Widget</title>"), negated)
    source["http"][0]["matchers-condition"] = "and"
    assert imported(source) == []


@pytest.mark.parametrize(
    ("text", "node"),
    [
        (
            'status_code == 200 && contains(body, "<title>Acme")',
            ["all", ["status", 200], ["has", "body", "<title>Acme"]],
        ),
        ('contains(tolower(body), "<title>acme")', ["hasi", "body", "<title>acme"]),
        ('contains_any(body, "<title>Acme", "/acme/")', None),
        ("mmh3(base64_py(body)) == '-12'", ["icon", -12]),
    ],
)
def test_the_expression_language(text: str, node: Any) -> None:
    parsed = importer.flatten(importer._Expression(importer._tokens(text)).parse())
    if node is None:
        node = ["any", ["has", "body", "<title>Acme"], ["has", "body", "/acme/"]]
    assert parsed == node


@pytest.mark.parametrize("text", ["duration > 6", 'md5(body) == "x"', "len(body) == 3"])
def test_other_expressions_are_refused(text: str) -> None:
    with pytest.raises(Refused):
        importer._Expression(importer._tokens(text)).parse()


def test_the_list_of_what_is_no_program() -> None:
    left_out = LeftOut.read()
    assert "nginx-version" in left_out
    assert "aws-anything" in left_out  # "aws-*"
    assert "tech-detect#jquery" in left_out  # "tech-detect#*"
    assert "tech-detect#gitea" not in left_out  # "+tech-detect#gitea"
    assert left_out.texts["langfuse-panel"] == ['"status":"OK"']
    assert left_out.icons[116323821] == ""  # Spring Boot's
    from sussus.recognition.library import load

    assert not [r.id for r in load() if r.id.replace(" ", "_") in left_out]
