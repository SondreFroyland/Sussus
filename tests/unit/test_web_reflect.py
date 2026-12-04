"""Markers and reflection-context analysis (sussus.web.reflect)."""

from __future__ import annotations

import re

import pytest

from sussus.web.reflect import (
    Context,
    attribute_value_starts,
    breakable,
    confirm_probe,
    confirmed_attribute,
    confirmed_element,
    contexts,
    excerpt,
    new_marker,
    reflections,
)

M = "susabcdefghij"


def test_markers_are_inert_and_unique() -> None:
    markers = {new_marker() for _ in range(200)}
    assert len(markers) == 200
    assert all(re.fullmatch(r"sus[a-z2-7]{10}", m) for m in markers)


@pytest.mark.parametrize(
    ("html", "expected"),
    [
        (f"<p>Hello {M}</p>", Context("text")),
        (f"{M} at the start", Context("text")),
        (f'<input value="{M}">', Context("attribute", '"', "input", "value", True)),
        (f"<input value='x{M}'>", Context("attribute", "'", "input", "value", False)),
        (f"<input value={M}>", Context("attribute", "", "input", "value", True)),
        (f'<a href="{M}">', Context("url_attribute", '"', "a", "href", True)),
        (f'<form action="/x?q={M}">', Context("url_attribute", '"', "form", "action")),
        (f"<div {M}>", Context("tag", tag="div")),
        (f"<script>var a = {M};</script>", Context("script", tag="script")),
        (f"<script>var a = '{M}';</script>", Context("script_string", "'", "script")),
        (f'<script>var a = "x\\"{M}";</script>', Context("script_string", '"', "script")),
        (f"<script>var a = `{M}`;</script>", Context("script_string", "`", "script")),
        (f"<script>// {M}\n</script>", Context("comment", tag="script")),
        (f"<script>/* {M} */</script>", Context("comment", tag="script")),
        (f"<!-- {M} -->", Context("comment")),
        (f"<textarea>{M}</textarea>", Context("rcdata", tag="textarea")),
        (f"<title>{M}</title>", Context("rcdata", tag="title")),
        (f"<style>.a{{content:'{M}'}}</style>", Context("style", tag="style")),
        # A quote in a string is closed by the same quote only.
        (f'<script>var a = "it\'s"; b = {M}</script>', Context("script", tag="script")),
        # A marker after the script closes is text again.
        (f"<script>x='</script>{M}", Context("text")),
        # "<" that starts no tag is text.
        (f"a < b {M}", Context("text")),
        # Upper case tags and attributes.
        (f'<INPUT VALUE="{M}">', Context("attribute", '"', "input", "value", True)),
    ],
)
def test_contexts(html: str, expected: Context) -> None:
    assert contexts(html, M) == [expected]


def test_every_occurrence_is_reported_in_order() -> None:
    html = f'<title>{M}</title><input value="{M}"><p>{M}</p><!-- {M}'
    assert [c.kind for c in contexts(html, M)] == ["rcdata", "attribute", "text", "comment"]


def test_no_marker_no_context() -> None:
    assert contexts("<p>nothing</p>", M) == []


@pytest.mark.parametrize(
    "html",
    [
        "<",
        "<a",
        '<a href="',
        "<script>'",
        "<!--",
        "<textarea>",
        "<a b=c d='e' f=\"g\" h>",
        "</>",
        "<<<>>>",
    ],
)
def test_broken_markup_never_fails(html: str) -> None:
    contexts(html + M, M)  # an unclosed construct runs to the end
    contexts(M + html, M)


def test_unclosed_constructs_run_to_the_end() -> None:
    assert contexts(f'<input value="{M}', M) == [Context("attribute", '"', "input", "value", True)]
    assert contexts(f"<!-- {M}", M) == [Context("comment")]
    assert contexts(f"<textarea>{M}", M) == [Context("rcdata", tag="textarea")]


def test_reflections() -> None:
    sent_back = f'<p>{M}\'&quot;<>end</p><input value="{M}&#39;&quot;&lt;&gt;end">'
    assert reflections(sent_back, M, "end") == [
        (Context("text"), {"'", "<", ">"}),
        (Context("attribute", '"', "input", "value", True), set()),
    ]
    assert reflections(f"{M} and no end", M, "end") == [(Context("text"), set())]


def test_a_marker_in_a_tag_name_is_a_tag_context() -> None:
    assert contexts(f"<{M}>", M) == [Context("tag", tag=M)]


@pytest.mark.parametrize(
    ("ctx", "raw", "expected"),
    [
        (Context("text"), {"<"}, True),
        (Context("text"), {"'", '"', ">"}, False),
        (Context("attribute", '"'), {'"'}, True),
        (Context("attribute", '"'), {"'", "<", ">"}, False),
        (Context("attribute", "'"), {"'"}, True),
        (Context("attribute", ""), {">"}, True),
        (Context("attribute", ""), set(), False),
        (Context("url_attribute", '"'), set(), False),
        (Context("tag"), {">"}, True),
        (Context("script"), set(), True),
        (Context("script_string", "'"), {"'"}, True),
        (Context("script_string", "'"), {'"'}, False),
        (Context("rcdata"), {"<"}, True),
        (Context("comment"), {"<", ">", "'", '"'}, False),
        (Context("style"), {"<", ">", "'", '"'}, False),
    ],
)
def test_breakable(ctx: Context, raw: set[str], expected: bool) -> None:
    assert breakable(ctx, raw) is expected


def test_confirmation_probes_are_inert_and_parsed() -> None:
    second = "suszzzzzzzzzz"
    text = confirm_probe(Context("text"), M, second)
    assert text == f"<{M}>"
    assert confirmed_element(f"<p>{text}</p>", M)
    assert not confirmed_element(f"<p>&lt;{M}&gt;</p>", M)

    attr = confirm_probe(Context("attribute", '"'), M, second)
    assert attr == f'{M}" sus={second}'
    assert confirmed_attribute(f'<input value="{attr}">', second)
    assert not confirmed_attribute(f'<input value="{M}&quot; sus={second}">', second)

    assert confirm_probe(Context("attribute", ""), M, second) == f"{M} sus={second}"
    assert confirm_probe(Context("tag"), M, second) == f" sus={second}"
    assert confirm_probe(Context("script"), M, second) is None
    assert confirm_probe(Context("rcdata"), M, second) is None
    for probe in (text, attr):
        assert probe is not None
        assert "</" not in probe and "script" not in probe and "on" not in probe.lower()


def test_attribute_value_starts() -> None:
    assert attribute_value_starts(f'<a href=" JavaScript:{M}">', "href", "javascript:")
    assert not attribute_value_starts(f'<a href="/x?javascript:{M}">', "href", "javascript:")


def test_excerpt() -> None:
    page = "a" * 100 + f"\n\n {M} \n" + "b" * 100
    found = excerpt(page, M, width=20)
    assert M in found and "\n" not in found and len(found) <= len(M) + 22
    assert excerpt("nothing", M) == ""
