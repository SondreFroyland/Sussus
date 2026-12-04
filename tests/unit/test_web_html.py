"""The bounded HTML reader (sussus.web.html)."""

from __future__ import annotations

import pytest

from sussus.web import html as html_module
from sussus.web.html import MAX_ATTR, MAX_FIELDS, MAX_LINKS, decode_body, parse_html

PAGE = """<!doctype html>
<html><head><title> Shop
  front </title>
<base href="/shop/">
<meta http-equiv="Refresh" content="5; URL='/next'">
<meta name="generator" content="Thing 1.2">
<link rel="Stylesheet" href="https://cdn.test/a.css" integrity="sha384-x" crossorigin>
<script src="/js/app.js"></script>
<script>var a = "<a href='/not-a-link'>";</script>
</head><body>
<a href="/a">A</a><a HREF="/b" href="/ignored">B</a><a>no href</a>
<iframe src="/frame"></iframe>
<img src="http://cdn.test/i.png">
<form action="/search" method="GET"><input name="q"><input type=submit></form>
<form method=POST action="/login">
  <input type="hidden" name="csrf" value="tok">
  <input type="PASSWORD" name="pw" value="leak" autocomplete="off">
  <select name="s"></select><textarea name="t"></textarea><button>Go</button>
<form action="/second">
</body></html>"""


def test_reads_what_the_crawler_needs() -> None:
    out = parse_html(PAGE)
    assert out.title == "Shop front"
    assert out.base_href == "/shop/"
    assert out.meta_refresh == "/next"
    assert out.links == ["/next", "/a", "/b", "/frame"]
    assert {"name": "generator", "content": "Thing 1.2"} in out.meta
    scripts = [r.url for r in out.resources if r.tag == "script"]
    assert scripts == ["/js/app.js"]
    (css,) = [r for r in out.resources if r.tag == "link"]
    assert css.rel == "stylesheet" and css.integrity and css.crossorigin == ""
    assert out.inline_scripts == ["var a = \"<a href='/not-a-link'>\";"]
    assert not out.truncated


def test_forms_and_fields() -> None:
    # <form action=/second> opens inside the unclosed login form: a browser
    # ignores it (milestone 8 review), so there are two forms.
    search, login = parse_html(PAGE).forms
    assert (search.action, search.method) == ("/search", "get")
    assert [f.name for f in search.fields] == ["q", ""]
    assert (login.action, login.method) == ("/login", "post")
    kinds = {f.name: f.type for f in login.fields}
    assert kinds == {
        "csrf": "hidden",
        "pw": "password",
        "s": "select",
        "t": "textarea",
        "": "submit",
    }
    password = next(f for f in login.fields if f.type == "password")
    assert password.value == "" and password.autocomplete == "off"  # never keep a password


FIELDS = """<form method=post action=/c>
<input type=checkbox name=a checked><input type=checkbox name=b value=x>
<input type=radio name=r value=1><input type=radio name=r value=2 checked>
<select name=s><option value=one>One<option value=two selected>Two</select>
<select name=t><option>  First  item </option><option>Second</option></select>
<select name=u><option>A<option selected>B<option selected>C</select>
<select name=v></select>
<textarea name=msg>
hello <b>x</b></textarea>
<form><select name=w><option value=k>"""


def test_field_defaults_are_what_a_browser_sends() -> None:
    (first,) = parse_html(FIELDS).forms
    got = {(f.name, f.value, f.checked) for f in first.fields}
    assert got == {
        ("a", "on", True),  # no value attribute: "on"
        ("b", "x", False),
        ("r", "1", False),
        ("r", "2", True),
        ("s", "two", False),  # the selected option
        ("t", "First item", False),  # the first option's text, spaces collapsed
        ("u", "B", False),  # the first selected one
        ("v", "", False),
        ("msg", "hello <b>x</b>", False),  # one leading newline dropped, text as text
        # After a nested <form> (ignored, as by a browser), still the first
        # form's; a select left open is closed with the page.
        ("w", "k", False),
    }


def test_fields_go_to_the_form_a_browser_gives_them() -> None:
    """Milestone 8 review: a password field moved into a form with form="..."
    or placed after a nested <form> was not seen as that form's."""
    page = (
        "<form id=f method=post action=/app/comment><input name=text></form>"
        "<input type=password name=pw form=f>"
        "<form method=post action=/app/note><form action=/x><input type=file name=up></form>"
        "<form method=post action=/app/other><input name=a form=nowhere><input name=b></form>"
    )
    comment, note, other = parse_html(page).forms
    assert {(f.name, f.type) for f in comment.fields} == {("text", "text"), ("pw", "password")}
    assert note.action == "/app/note" and [f.type for f in note.fields] == ["file"]
    # form="nowhere": the field belongs to no form at all.
    assert [f.name for f in other.fields] == ["b"]


def test_missing_action_is_none_not_empty() -> None:
    (a, b) = parse_html('<form></form><form action=""></form>').forms
    assert a.action is None and b.action == ""


def test_caps_hold_for_hostile_input() -> None:
    many = "<a href=/x>" * (MAX_LINKS + 50)
    out = parse_html(many)
    assert len(out.links) == MAX_LINKS and out.truncated

    fields = "<form>" + "<input name=a>" * (MAX_FIELDS + 5) + "</form>"
    (form,) = parse_html(fields).forms
    assert len(form.fields) == MAX_FIELDS and form.truncated

    long = parse_html(f"<a href='/{'x' * (MAX_ATTR * 2)}'>")
    assert len(long.links[0]) == MAX_ATTR


def test_inline_script_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(html_module, "MAX_INLINE_SCRIPT", 10)
    out = parse_html("<script>0123456789abc</script><script>more</script>")
    assert out.inline_scripts == ["0123456789"] and out.truncated


def test_garbage_never_raises() -> None:
    for text in [
        "<",
        "<a href=",
        "<!--",
        "<![CDATA[",
        "</form></form>",
        "\x00<a\x00>",
        "&#xffffffff;",
    ]:
        parse_html(text)


def test_decode_body() -> None:
    assert decode_body("ø".encode("latin-1"), "text/html; charset=ISO-8859-1") == "ø"
    assert decode_body("ø".encode(), "text/html") == "ø"
    assert decode_body(b"\xff", "text/html; charset=nope") == "�"
    assert decode_body(b"a", None) == "a"


def test_title_and_textarea_are_text_on_every_python() -> None:
    # Python 3.12.10 (the last Windows installer of 3.12) parsed their content as
    # markup; the reader reads it as text there too, as newer patch releases do.
    page = parse_html(
        "<title>a <b>T</b> &amp; c</title><form><textarea name=m>x <i>y</i> &lt;z"
        "</textarea><input name=n value=1></form>"
    )
    assert page.title == "a <b>T</b> & c"
    assert [(f.name, f.value) for f in page.forms[0].fields] == [("m", "x <i>y</i> <z"), ("n", "1")]
