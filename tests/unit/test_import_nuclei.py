"""The importer keeps what recognises a product and leaves out what only seems to."""

from __future__ import annotations

import re
from typing import Any

import pytest
from tools import import_nuclei as importer
from tools.import_nuclei import LeftOut, Library, Refused, bounded, convert, tighten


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
        assert tighten(condition, names, must_name=True) is None
    else:
        assert tighten(condition, names) == kept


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
    from sussus.recognition.library import load

    assert not [r.id for r in load() if r.id.replace(" ", "_") in left_out]
