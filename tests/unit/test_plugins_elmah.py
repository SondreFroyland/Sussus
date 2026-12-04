"""elmah-log-exposed: the classification against real bodies from the lab recordings
and hostile variants of them (forged markers, cut-off pages, culture formats)."""

from __future__ import annotations

import base64
import copy
import json
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from sussus.plugins.replay import ReplayContext, ReplayMismatch
from sussus.plugins_builtin.elmah_log_exposed import (
    BUNDLES,
    MAX_BODY,
    PLUGIN,
    classic_list,
    core1_list,
    core2_shell,
    count,
)

FIXTURES = Path(__file__).parents[1] / "fixtures" / "plugins" / "elmah-log-exposed"
CLASSIC = FIXTURES / "172.28.0.161_8080.json"  # elmah.axd: 3 planted errors, 6 scan 404s
DENIED = FIXTURES / "172.28.0.162_8080.json"  # elmah.axd 403 RemoteAccessError
MVC = FIXTURES / "172.28.0.163_8080.json"  # /elmah.axd 404, /elmah list
CORE2 = FIXTURES / "172.28.0.164_8080.json"  # /elmah.axd 404, /elmah SPA shell
EMPTY = FIXTURES / "172.28.0.166_8080_empty.json"  # elmah.axd, "No errors found."
CORE1 = FIXTURES / "172.28.0.166_8080_elmahcore1.json"  # /elmah.axd 404, /elmah 1.2.7 list
# The EMPTY image after a default scan's earlier checks: /trace.axd 500 and /v2/ 404 logged.
AFTER = FIXTURES / "172.28.0.166_8080_after-other-checks.json"
BRAND = b'<a class="brand" href="https://github.com/ElmahCore/www">ELMAHCore</a>'


def _data(path: Path) -> dict[str, Any]:
    return copy.deepcopy(json.loads(path.read_text(encoding="utf-8")))


def _body(path: Path, index: int = -1) -> bytes:
    return base64.b64decode(_data(path)["events"][index]["response"]["body"])


def _replay(path: Path, edit: Any = None) -> ReplayContext:
    data = _data(path)
    if edit is not None:
        edit(data["events"])
    return ReplayContext(data)


def _set_body(event: dict[str, Any], body: bytes) -> None:
    event["response"]["body"] = base64.b64encode(body).decode()


def _event(path: str, status: int, body: bytes = b"", ctype: str = "text/html") -> dict[str, Any]:
    headers = [["content-type", ctype]] if ctype else []
    return {
        "type": "http",
        "method": "GET",
        "path": path,
        "headers": {},
        "follow_redirects": False,
        "response": {
            "url": f"http://172.28.0.9:8080{path}",
            "status": status,
            "headers": headers,
            "body": base64.b64encode(body).decode(),
            "truncated": False,
            "blocked_redirect": None,
        },
    }


async def _run(ctx: ReplayContext) -> list[Any]:
    found = await PLUGIN.run(ctx)
    ctx.finish()
    return found


# --- classification of the real bodies -------------------------------------------------


def test_the_lab_bodies_are_classified_with_their_counts() -> None:
    page = classic_list(_body(CLASSIC), truncated=False)
    assert page is not None and page.variant == "classic"
    assert (page.rows, page.first, page.last, page.total) == (9, 1, 9, 9)
    assert page.version == "1.2.14706.955" and page.provider == "XML File-Based Error Log"
    assert core1_list(_body(CLASSIC), truncated=False) is None

    mvc = classic_list(_body(MVC), truncated=False)
    assert mvc is not None and mvc.rows >= 3 and mvc.total == mvc.rows

    empty = classic_list(_body(EMPTY), truncated=False)
    assert empty is not None and empty.empty and empty.total == 0 and empty.rows == 0

    one = core1_list(_body(CORE1), truncated=False)
    assert one is not None and one.variant == "core1" and one.version == "1.2.7"
    assert one.rows >= 3 and one.total == one.rows and one.provider == "XML File-Based Error Log"
    # ElmahCore 1.x has classic ELMAH's speed bar; its brand keeps it out of the classic rule.
    assert classic_list(_body(CORE1), truncated=False) is None

    shell = core2_shell("text/html", _body(CORE2))
    assert shell is not None and shell.bundle == "2c979763" and shell.version == "2.0.6-2.1.2"
    assert not shell.path_base
    for body in (_body(CORE2), _body(DENIED)):
        assert classic_list(body, truncated=False) is None
        assert core1_list(body, truncated=False) is None
    assert core2_shell("text/html", _body(CLASSIC)) is None


def test_counts_in_any_culture_or_not_at_all() -> None:
    # ELMAH prints them with N0 in the server's culture (Mono: nb-NO, fr-FR, ru-RU
    # U+00A0; .NET 5+ fr-FR U+202F; de-CH apostrophe; en-US comma).
    for token in ("12\u00a0345", "12\u202f345", "12'345", "12\u2019345", "12,345", "12.345"):
        assert count(token.encode()) == 12345, token
    assert count(b"12&nbsp;345") == 12345
    assert count(b"12&#160;345") == 12345
    assert count(b"7") == 7
    for junk in (b"12abc", b"-1", b"", b"x12", b"1/2", b"\xff\xfe", None):
        assert count(junk) is None, junk
    body = _body(CLASSIC).replace(b"of total 9 ", b"of total 12\xc2\xa0345 ")
    page = classic_list(body, truncated=False)
    assert page is not None and page.total == 12345  # not 12
    # A page served as ISO-8859-1 (responseEncoding="iso-8859-1", nb-NO): the
    # separator is the single byte 0xA0, not UTF-8 (review round 4, seen live).
    assert count(b"1\xa0006") == 1006
    body = _body(CLASSIC).replace(b"of total 9 ", b"of total 1\xa0006 ")
    page = classic_list(body, truncated=False)
    assert page is not None and page.total == 1006
    body = _body(CLASSIC).replace(b"of total 9 ", b"of total lots ")
    page = classic_list(body, truncated=False)
    assert page is not None and page.total is None  # "not shown"


def test_elmah_aspnet_2_alpha_markup_is_classic() -> None:
    # Razor page of Elmah.AspNet 2.0.0-alpha (ELMAH tag v2.0-alpha-1): single quotes on
    # the speed bar, line breaks in the stats sentence, another footer link.
    body = (
        b"<html><head><title>Error log for / on X (Page #1)</title></head><body>"
        b"<ul id='SpeedList' class='nav'><li><a  href='/elmah.axd/rss' title='RSS feed of "
        b"recent errors'>RSS Feed</a></li><li><a  href='/elmah.axd/digestrss' title='RSS feed"
        b" of errors within recent days'>RSS Digest</a></li><li><a  href='/elmah.axd/download'"
        b" title='Download the entire log as CSV'>Download Log</a></li></ul>"
        b"<p>Errors 1 to 2 \r\n                of total 2 \r\n                (page 1 of 1). "
        b'</p>\r\n<table id="ErrorLog" cellspacing="0"><tr><td><a href="/elmah.axd/detail?'
        b'id=a">Details</a></td></tr><tr><td><a href="/elmah.axd/detail?id=b">Details</a>'
        b'</td></tr></table><span>\n    Powered by <a href="https://elmah.github.io/">ELMAH'
        b"</a>,\n    version 2.0.15523.0.\n</span></body></html>"
    )
    page = classic_list(body, truncated=False)
    assert page is not None and (page.rows, page.total, page.version) == (2, 2, "2.0.15523.0")


# --- forged markers ----------------------------------------------------------------------


def test_markers_after_the_table_start_count_for_nothing() -> None:
    # A soft-404 or a page quoting ELMAH: all markers present, but after the table.
    chrome = _body(CLASSIC)
    start = chrome.index(b'<table id="ErrorLog"')
    forged = b'<html><table id="ErrorLog"></table>' + chrome[:start] + chrome[start + 1 :]
    assert classic_list(forged, truncated=False) is None
    assert core1_list(forged, truncated=False) is None
    # No table and no "No errors found.": nothing to anchor the chrome.
    assert classic_list(chrome[:start] + b"</body>", truncated=False) is None


def test_an_elmahcore_message_cannot_move_a_page_between_variants() -> None:
    # ElmahCore 1.x renders messages raw (verified with 1.2.7): forge the brand, the
    # stats sentence, both footers, a provider and detail links inside a row.
    one = _body(CORE1)
    table = one.index(b'<table id="ErrorLog"')
    row = one.index(b"<tr", one.index(b"</tr>", table))
    injected = (
        b"<tr><td><span>" + BRAND + b"<p>Errors 1 to 999 of total 999 (page 1 of 9)</p>"
        b'<a href="/elmah/detail?id=f1">x</a><a href="/elmah/detail?id=f2">x</a>'
        b'Powered by <a href="x">ELMAH</a>, version 9.9.9. '
        b'Powered by <a href="x">ElmahCore</a>, version 9.9.9. '
        b"This log is provided by the Evil Corp Log.<br></span></td></tr>"
    )
    forged = one[:row] + injected + one[row:]
    page = core1_list(forged, truncated=False)
    assert page is not None
    honest = core1_list(one, truncated=False)
    assert honest is not None
    assert page.total == honest.total  # from the chrome, not the row
    assert page.version == "1.2.7" and page.provider == honest.provider  # the last footer
    assert page.rows == honest.rows + 2  # rows are attacker-influenceable, and say so
    assert classic_list(forged, truncated=False) is None

    # On a classic page the brand in a row (classic encodes messages, but even raw)
    # does not make it ElmahCore.
    classic = _body(CLASSIC)
    table = classic.index(b'<table id="ErrorLog"')
    forged = classic[: table + 30] + BRAND + classic[table + 30 :]
    assert classic_list(forged, truncated=False) is not None
    assert core1_list(forged, truncated=False) is None


def test_an_empty_or_cut_off_elmahcore_1_page() -> None:
    one = _body(CORE1)
    stats = one.index(b"<p>Errors 1 to 4")
    end = one.index(b"</table>") + len(b"</table>")
    empty = core1_list(one[:stats] + b"<p>No errors found.</p>" + one[end:], truncated=False)
    assert empty is not None and empty.empty and empty.total == 0 and empty.rows == 0
    assert empty.version == "1.2.7" and empty.first is None
    cut = core1_list(one[: one.index(b"<footer")], truncated=True)
    assert cut is not None and not cut.empty and cut.version is None and cut.provider is None
    assert cut.rows == 4 and cut.total == 4


def test_hostile_bodies_cannot_stall_the_matching() -> None:
    # The regexes run on the event loop, where the plugin timeout cannot stop them:
    # a body of max_body that would make an unbounded pattern backtrack quadratically
    # (a provider line of spaces without "<", footers without ">", runs of whitespace).
    floods = [
        b"This log is provided by the " + b" " * MAX_BODY,
        b"Powered by<a" * (MAX_BODY // 12),
        b"Powered by " + b" " * MAX_BODY,
        b'href="' * (MAX_BODY // 6),
        b"Errors 1 to 2 of total " * (MAX_BODY // 23),
        b"Errors " + b" " * MAX_BODY,
        # The sentence repeated: a findall would try each one at 40 x 100 x 40 steps.
        (b"This log is provided by the" + b" " * 60) * (MAX_BODY // 87),
        (b"This log is provided by the" + b" " * 41) * (MAX_BODY // 68),
    ]
    for source in (_body(CLASSIC), _body(CORE1)):
        for flood in floods:  # after a whole page, so that every rule runs
            body = source + flood[: MAX_BODY - len(source)]
            started = time.perf_counter()
            classic_list(body, truncated=False)
            core1_list(body, truncated=False)
            assert time.perf_counter() - started < 2.0, flood[:30]


async def test_a_1x_message_cannot_pass_the_list_off_as_the_2x_shell() -> None:
    # ElmahCore 1.x renders messages raw: one request whose message carries the 2.x
    # shell's three markers (verified live with 1.2.7) must not turn the list into a
    # data-less shell and drop the stored-XSS warning.
    shell = (
        b'<script>window.$elmah_root = "/elmah";</script><div id="app"></div>'
        b'<script src="/elmah/js/app.1678c040.js"></script>'
    )
    marker = b"<span>CANARY-ELMAH-MESSAGE-3</span>"
    assert marker in _body(CORE1)
    forged = _body(CORE1).replace(marker, b"<span>CANARY-ELMAH-MESSAGE-" + shell + b"</span>", 1)
    assert core1_list(forged, truncated=False) is not None
    assert core2_shell("text/html", forged) is None  # a list page is never the shell
    [found] = await _run(_replay(CORE1, lambda events: _set_body(events[-1], forged)))
    assert "variant: ElmahCore 1.x" in found.excerpt and "unescaped" in found.summary
    assert found.redacted
    # Nor a classic list or an empty log with the markers in it.
    classic = _body(CLASSIC)
    assert core2_shell("text/html", classic.replace(b"<body>", b"<body>" + shell, 1)) is None
    assert core2_shell("text/html", shell + b"<p>No errors found.</p>") is None


def test_the_provider_is_read_from_the_last_sentence_only() -> None:
    body = _body(CLASSIC)
    page = classic_list(body, truncated=False)
    assert page is not None and page.provider == "XML File-Based Error Log"
    # A sentence of spaces after the page's own one: no provider, not a stall.
    tail = body + b"This log is provided by the" + b" " * 200
    page = classic_list(tail, truncated=False)
    assert page is not None and page.provider is None


async def test_a_repeated_provider_sentence_does_not_hold_the_event_loop() -> None:
    unit = b"This log is provided by the" + b" " * 60
    source = _body(CLASSIC)
    hostile = source + unit * ((MAX_BODY - len(source)) // len(unit))
    started = time.perf_counter()
    [found] = await _run(_replay(CLASSIC, lambda events: _set_body(events[0], hostile)))
    assert time.perf_counter() - started < 0.5
    assert "error log: not shown" in found.excerpt


def test_the_elmahcore_brand_must_precede_the_page_title() -> None:
    one = _body(CORE1)
    moved = one.replace(BRAND, b"", 1).replace(
        b'<h1 id="PageTitle">', b'<h1 id="PageTitle">' + BRAND, 1
    )
    assert core1_list(moved, truncated=False) is None
    assert core1_list(one.replace(BRAND, b'<a class="brand" href="/">ELMAHCore</a>'), False) is None


def test_the_classic_speed_bar_needs_both_links_inside_it() -> None:
    body = _body(CLASSIC)
    assert classic_list(body.replace(b"/digestrss", b"/digest"), truncated=False) is None
    assert classic_list(body.replace(b"Download the entire log", b"Get the log"), False) is None
    assert classic_list(body.replace(b'id="SpeedList"', b'id="Links"'), False) is None
    # The download title after the speed bar (in the chrome, but outside the list).
    moved = body.replace(b' title="Download the entire log as CSV"', b"").replace(
        b"</ul>", b'</ul><a title="Download the entire log as CSV">x</a>', 1
    )
    assert classic_list(moved, truncated=False) is None
    # A table without the stats sentence before it.
    assert classic_list(re.sub(rb"Errors 1 to 9 of total 9", b"", body), False) is None


def test_a_cut_off_page_is_reported_without_the_footer() -> None:
    body = _body(CLASSIC)
    cut = body[: body.index(b'<p id="Footer">')]
    assert classic_list(cut, truncated=False) is None  # a whole page needs the footer
    page = classic_list(cut, truncated=True)
    assert page is not None and page.version is None and page.provider is None
    assert page.rows == 9 and page.total == 9


def test_a_provider_not_built_into_elmah_is_withheld() -> None:
    body = _body(CLASSIC).replace(b"XML File-Based Error Log", b"Acme Billing Cluster 7 Log")
    page = classic_list(body, truncated=False)
    assert page is not None and page.provider == "other (withheld)"


def test_the_elmahcore_2_shell_rules() -> None:
    shell = _body(CORE2)
    assert core2_shell("text/html; charset=utf-8", shell) is not None
    assert core2_shell("application/json", shell) is None
    assert core2_shell(None, shell) is None
    assert core2_shell("text/html", shell.replace(b'<div id="app"></div>', b"<div></div>")) is None
    assert core2_shell("text/html", re.sub(rb"/js/app\.[0-9a-f]{8}\.js", b"/app.js", shell)) is None
    elsewhere = shell.replace(b'$elmah_root = "/elmah"', b'$elmah_root = "/elmahx"')
    assert core2_shell("text/html", elsewhere) is None
    based = core2_shell("text/html", shell.replace(b'"/elmah"', b'"/shop/ELMAH"'))
    assert based is not None and based.path_base
    unknown = core2_shell("text/html", shell.replace(b"app.2c979763", b"app.0badc0de"))
    assert unknown is not None and unknown.version is None and unknown.bundle == "0badc0de"
    assert set(BUNDLES) == {"1678c040", "97458985", "882d8998", "2c979763"}


# --- the plugin end to end ---------------------------------------------------------------

SECRETS = re.compile(
    rb"CANARY|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|detail\?id|/srv/"
    rb"|2026|Throw\.aspx|InvalidOperation|/boom",
    re.IGNORECASE,
)


@pytest.mark.parametrize("path", [CLASSIC, MVC, CORE2, EMPTY, CORE1], ids=lambda p: p.stem)
async def test_the_evidence_holds_counts_and_literals_only(path: Path) -> None:
    raw = b"".join(
        base64.b64decode(e["response"]["body"]) for e in _data(path)["events"] if "response" in e
    )
    if path != CORE2:  # the 2.x shell carries no data
        assert re.search(rb"CANARY-ELMAH", raw), "the recording should hold the lab canaries"
    [found] = await _run(_replay(path))
    text = f"{found.summary}\n{found.excerpt}\n{found.request}".encode()
    assert SECRETS.search(text) is None, text


async def test_classic_list_at_elmah_axd_stops_there() -> None:
    [found] = await _run(_replay(CLASSIC))
    assert found.request == "GET /elmah.axd" and found.redacted and found.cvss_v31 == ""
    assert "variant: classic ELMAH\n" in found.excerpt
    assert "version: 1.2.14706.955" in found.excerpt
    assert "error log: XML File-Based Error Log" in found.excerpt
    assert "Errors 1 to 9 of total 9" in found.excerpt and "log empty: no" in found.excerpt
    assert "errors listed: 9 on page 1 (" in found.excerpt
    assert "answered with classic ELMAH's error log, listing 9 errors of 9" in found.summary


async def test_elmah_mvc_list_is_found_at_the_route() -> None:
    [found] = await _run(_replay(MVC))
    assert found.request == "GET /elmah.axd ; GET /elmah"
    assert "classic ELMAH via Elmah.MVC route" in found.excerpt and found.redacted
    assert "classic ELMAH's error log (served through Elmah.MVC's route), listing" in found.summary


async def test_a_cut_off_list_says_so() -> None:
    def cut(events: list[dict[str, Any]]) -> None:
        body = _body(CLASSIC)
        _set_body(events[0], body[: body.index(b'<p id="Footer">')])
        events[0]["response"]["truncated"] = True

    [found] = await _run(_replay(CLASSIC, cut))
    # The count comes from the stats sentence before the table, so the cut does not
    # lower it; only the footer (version, provider) is lost.
    assert "listing 9 errors of 9 in all (page cut off)." in found.summary
    assert "version: not shown (page cut off)" in found.excerpt
    assert "error log: not shown" in found.excerpt


async def test_an_empty_log_is_high_like_any_open_list() -> None:
    # The verdict does not depend on what the scan (or anyone) logged first: a first
    # scan and a rescan of the same open log get the same severity.
    [found] = await _run(_replay(EMPTY))
    assert found.cvss_v31 == "" and "log empty: yes" in found.excerpt
    assert "the next error, with that request's cookies" in found.summary
    # The empty page has no stats sentence: the evidence does not make one up.
    assert 'page shows: "No errors found." (total 0)' in found.excerpt
    assert "Errors " not in found.excerpt and "of total" not in found.excerpt


async def test_an_empty_log_filled_by_the_scan_itself_is_high_and_says_so() -> None:
    # Review round 3: the engine runs a service's checks in id order, so
    # aspnet-trace-exposed and docker-registry-open come first and ELMAH logs their
    # requests. The check cannot tell those entries from the application's own: the
    # verdict is High, and the evidence says the count may include the scan's entries.
    body = _body(AFTER)
    assert b"No errors found." not in body and b"/v2/Default.aspx" in body
    [found] = await _run(_replay(AFTER))
    assert found.cvss_v31 == "" and "log empty: no" in found.excerpt
    assert "listing 2 errors of 2 in all" in found.summary
    assert "may include errors this scan caused" in found.summary
    assert "errors caused by this scan: may be included" in found.excerpt
    text = f"{found.summary}\n{found.excerpt}\n{found.request}".encode()
    assert SECRETS.search(text) is None and b"REV-HOST" not in text, text
    # The empty log itself carries no such note: nothing is listed.
    [empty] = await _run(_replay(EMPTY))
    assert "this scan caused" not in empty.summary and "caused by this scan" not in empty.excerpt


async def test_elmahcore_2_shell_carries_no_data() -> None:
    [found] = await _run(_replay(CORE2))
    assert not found.redacted and found.cvss_v31 == ""
    assert "version: 2.0.6-2.1.2 (app bundle 2c979763)" in found.excerpt
    assert "path base before /elmah: no" in found.excerpt
    assert "not known" in found.summary and "API" in found.summary


async def test_elmahcore_1_warns_about_the_unescaped_messages() -> None:
    [found] = await _run(_replay(CORE1))
    assert "unescaped" in found.summary and "normal browser" in found.summary
    assert "forge" in found.excerpt and "best effort" in found.excerpt
    assert "variant: ElmahCore 1.x" in found.excerpt


def _core1_forged(insert: bytes) -> Callable[[list[dict[str, Any]]], None]:
    """Callback for ``_replay``: ``insert`` at the start of the first 1.x message."""

    def edit(events: list[dict[str, Any]]) -> None:
        body = _body(CORE1)
        cell = b'<td class="error-col"><span>'
        at = body.index(cell) + len(cell)
        _set_body(events[-1], body[:at] + insert + body[at:])

    return edit


async def test_a_1x_message_cannot_lower_the_headline_count() -> None:
    # Review round 4, verified live with 1.2.7: one request whose message holds
    # "</table>" ends the counted table before the first Details link. The headline
    # count comes from "Errors 1 to 4", which is chrome.
    [found] = await _run(_replay(CORE1, _core1_forged(b"</table>")))
    assert "listing 4 errors of 4 in all" in found.summary, found.summary
    assert "errors listed: 4 on page 1 (from the stats sentence)" in found.excerpt
    assert "detail links in the table: 0, not what the stats sentence says" in found.excerpt


async def test_a_1x_message_cannot_raise_the_headline_count() -> None:
    links = b"".join(b'<a href="/elmah/detail?id=f%d">x</a>' % i for i in range(500))
    [found] = await _run(_replay(CORE1, _core1_forged(links)))
    assert "listing 4 errors of 4 in all" in found.summary, found.summary
    assert "detail links in the table: 504, not what" in found.excerpt


async def test_the_honest_1x_page_shows_both_counts_agreeing() -> None:
    [found] = await _run(_replay(CORE1))
    assert "listing 4 errors of 4 in all" in found.summary
    assert "detail links in the table: 4 (error messages can forge these)" in found.excerpt


async def test_without_the_stats_sentence_the_rows_are_counted_and_flagged() -> None:
    def no_stats(events: list[dict[str, Any]]) -> None:
        body = _body(CORE1)
        _set_body(events[-1], re.sub(rb"Errors 1 to 4\s+of total 4", b"", body, count=1))

    [found] = await _run(_replay(CORE1, no_stats))
    assert "listing 4 errors." in found.summary
    assert "4 on page 1 (counted in the table, which error messages can forge)" in found.excerpt


async def test_elmahs_own_403_stops_the_check() -> None:
    # The recording has only GET /elmah.axd: a second request would be a mismatch.
    assert await _run(_replay(DENIED)) == []

    def other_403(events: list[dict[str, Any]]) -> None:
        _set_body(events[0], b"<html><title>Forbidden</title>Go away</html>")
        events.append(_event("/elmah", 404))

    assert await _run(_replay(DENIED, other_403)) == []  # not ELMAH's page: /elmah is read


async def test_list_markers_in_an_error_answer_are_not_a_finding() -> None:
    def error_page(events: list[dict[str, Any]]) -> None:
        events[0]["response"]["status"] = 500
        events.append(_event("/elmah", 404))

    assert await _run(_replay(CLASSIC, error_page)) == []

    def wrong_type(events: list[dict[str, Any]]) -> None:
        events[0]["response"]["headers"] = [["content-type", "text/plain"]]
        events.append(_event("/elmah", 404))

    assert await _run(_replay(CLASSIC, wrong_type)) == []

    def shell_as_json(events: list[dict[str, Any]]) -> None:
        events[1]["response"]["headers"] = [["content-type", "application/json"]]

    assert await _run(_replay(CORE2, shell_as_json)) == []


async def test_only_the_two_lists_are_ever_requested() -> None:
    # A 404 at both: exactly GET /elmah.axd then GET /elmah, no control request, no
    # retry, no redirect followed (the replay compares follow_redirects too).
    def nothing(events: list[dict[str, Any]]) -> None:
        events[:] = [_event("/elmah.axd", 404), _event("/elmah", 404)]

    assert await _run(_replay(CORE2, nothing)) == []

    def a_third(events: list[dict[str, Any]]) -> None:
        events[:] = [_event("/elmah.axd", 404), _event("/elmah", 404), _event("/elmah/", 404)]

    with pytest.raises(ReplayMismatch):
        await _run(_replay(CORE2, a_third))


# --- branches the final review's mutation run left uncovered ------------------------------


async def test_the_elmahcore_2_shell_needs_a_200() -> None:
    # core2_shell does not look at the status: run() alone refuses an error answer
    # that carries the shell's markers (a 404 or 500 page that copies index.html).
    for status in (404, 500):

        def error(events: list[dict[str, Any]], status: int = status) -> None:
            events[1]["response"]["status"] = status

        assert await _run(_replay(CORE2, error)) == [], status


def test_a_shell_with_the_empty_log_sentence_is_not_the_shell() -> None:
    shell = _body(CORE2)
    assert core2_shell("text/html", shell + b"<p>No errors found.</p>") is None
    assert core2_shell("text/html", shell + b'<table id="ErrorLog"></table>') is None


def test_the_empty_sentence_after_the_table_is_a_message() -> None:
    # A row's message may read "No errors found."; the table came first, so the log
    # is not empty.
    body = _body(CLASSIC)
    end = body.index(b"</table>")
    forged = body[:end] + b"<tr><td>No errors found.</td></tr>" + body[end:]
    page = classic_list(forged, truncated=False)
    assert page is not None and not page.empty and page.rows == 9


async def test_a_backwards_stats_range_falls_back_to_the_rows() -> None:
    def backwards(events: list[dict[str, Any]]) -> None:
        body = _body(CLASSIC)
        assert b"Errors 1 to 9 of total 9" in body
        _set_body(events[0], body.replace(b"Errors 1 to 9 of total 9", b"Errors 5 to 3 of total 9"))

    [found] = await _run(_replay(CLASSIC, backwards))
    assert "listing 9 errors of 9 in all" in found.summary
    assert "-1" not in found.summary and "9 on page 1" in found.excerpt
