"""couchdb-no-auth: the cases the lab recordings do not cover.

The bodies come from the lab recordings (tests/fixtures/plugins/couchdb-no-auth/),
edited where a state is not planted in the lab. The 3.5.1 admin-party
``/_session`` body was observed on the hard twin after its admin was deleted
at runtime (DELETE /_node/_local/_config/admins/admin as the admin).
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

from sussus.plugins.api import Component, Confidence, Severity
from sussus.plugins.cvss import base_score
from sussus.plugins.replay import ReplayContext
from sussus.plugins_builtin.couchdb_no_auth import (
    LISTING,
    LISTING_ONLY,
    MAX_DOC_COUNT,
    OPEN_DATA,
    PARTY,
    PLUGIN,
    PROXIED,
    anonymous_admin,
    database_names,
    database_path,
    doc_count,
    welcome,
)

FIXTURES = Path(__file__).parents[1] / "fixtures" / "plugins" / "couchdb-no-auth"
SERVER = "CouchDB/3.5.1 (Erlang OTP/26)"
WELCOME = (
    b'{"couchdb":"Welcome","version":"3.5.1","git_sha":"44f6a43d8","uuid":"x",'
    b'"features":["partitioned"],"vendor":{"name":"The Apache Software Foundation"}}'
)
PARTY_3X = (
    b'{"ok":true,"userCtx":{"name":null,"roles":["_admin"]},'
    b'"info":{"authentication_handlers":["cookie","default"],"authenticated":"default"}}\n'
)
ANONYMOUS = b'{"ok":true,"userCtx":{"name":null,"roles":[]},"info":{}}'
PROXY_ADMIN = b'{"ok":true,"userCtx":{"name":"admin","roles":["_admin"]},"info":{}}'
NOT_MEMBER = b'{"error":"unauthorized","reason":"You are not authorized to access this db."}\n'


def _recording(ip: str) -> dict[str, Any]:
    path = FIXTURES / f"{ip}_5984.json"
    return copy.deepcopy(json.loads(path.read_text(encoding="utf-8")))


def _set(event: dict[str, Any], status: int, body: bytes, *, truncated: bool = False) -> None:
    response = event["response"]
    response["status"] = status
    response["body"] = base64.b64encode(body).decode()
    response["truncated"] = truncated


def _transcript(events: list[dict[str, Any]]) -> dict[str, Any]:
    return {"format": 1, "plugin": PLUGIN.meta.id, "address": "172.28.0.152", "hostname": None,
            "service": _recording("172.28.0.152")["service"], "events": events}  # fmt: skip


def _event(path: str, status: int, body: bytes, **extra: Any) -> dict[str, Any]:
    headers = {"Accept": "application/json"} if path == LISTING else {}
    response = {
        "url": f"http://172.28.0.152:5984{path}",
        "status": status,
        "headers": [["server", extra.pop("server", SERVER)]],
        "body": base64.b64encode(body).decode(),
        "truncated": extra.pop("truncated", False),
        "blocked_redirect": None,
    }
    return {"type": "http", "method": "GET", "path": path, "headers": headers,
            "follow_redirects": False, "response": response}  # fmt: skip


async def _run(data: dict[str, Any]) -> list[Any]:
    ctx = ReplayContext(data)
    observations = await PLUGIN.run(ctx)
    ctx.finish()  # the plugin made exactly the recorded requests
    return observations


def _info(name: str, count: int) -> bytes:
    return json.dumps({"db_name": name, "doc_count": count, "update_seq": "1-x"}).encode()


def test_welcome_refuses_lookalikes() -> None:
    assert welcome(WELCOME, None) == "3.5.1"
    other_vendor = WELCOME.replace(b"The Apache Software Foundation", b"Example packager")
    assert welcome(other_vendor, SERVER) == "3.5.1"  # vendor name is a config value
    assert welcome(other_vendor, "nginx") is None
    # [chttpd] server_header_versions = false sends just "CouchDB" (seen on 3.5.1).
    assert welcome(other_vendor, "CouchDB") == "3.5.1"
    assert welcome(other_vendor, "CouchDBX/1.0") is None
    sync_gateway = b'{"couchdb":"Welcome","version":"3.1","ADMIN":true,"vendor":{"name":"x"}}'
    assert welcome(sync_gateway, SERVER) is None
    assert welcome(b'{"couchdb":"Welcome","version":"1","persistent_config":true}', SERVER) is None
    couchbase = WELCOME.replace(b"The Apache Software Foundation", b"Couchbase Sync Gateway")
    assert welcome(couchbase, SERVER) is None
    cloudant = WELCOME.replace(b"The Apache Software Foundation", b"IBM Cloudant")
    assert welcome(cloudant, SERVER) is None
    assert welcome(WELCOME.replace(b'"3.5.1"', b"3"), SERVER) is None
    assert welcome(b'{"couchdb":"Hello","version":"3.5.1"}', SERVER) is None
    assert welcome(b"<html>Welcome</html>", SERVER) is None


def test_anonymous_admin_needs_the_admin_role() -> None:
    assert anonymous_admin(PARTY_3X) == PARTY
    assert anonymous_admin(ANONYMOUS) is None
    # The request carried no credentials, so a named _admin means something in
    # front (a proxy adding an admin's credentials) made every client an admin.
    assert anonymous_admin(PROXY_ADMIN) == PROXIED
    assert anonymous_admin(b'{"ok":true,"userCtx":{"name":"bob","roles":["reader"]}}') is None
    assert anonymous_admin(b'{"ok":true,"userCtx":{"roles":["_admin"]}}') is None  # no name
    assert anonymous_admin(b'{"ok":true,"userCtx":{"name":7,"roles":["_admin"]}}') is None
    assert anonymous_admin(b'{"userCtx":{"name":null,"roles":"_admin"}}') is None
    assert anonymous_admin(b"[]") is None


def test_listing_parser_keeps_complete_names_of_a_cut_off_body() -> None:
    assert database_names(b'["_users","a/b"]', truncated=False) == ["_users", "a/b"]
    assert database_names(b'["a", 1]', truncated=False) is None
    assert database_names(b'{"error":"unauthorized"}', truncated=False) is None
    assert database_names(b'["a", "b", "c', truncated=True) == ["a", "b"]
    assert database_names(b' [ "a" , "b"', truncated=True) == ["a", "b"]
    assert database_names(b'["a", 7, "b"', truncated=True) is None
    assert database_names(b'{"a": 1', truncated=True) is None


def test_cut_off_listing_with_a_deeply_nested_element_keeps_the_names_before_it() -> None:
    # A 64 KiB cut-off body (the listing's cap) whose second element nests too deep for
    # json to decode: RecursionError must not escape run(), or the readable listing is lost.
    body = (b'["db1", ' + b"[" * 70_000)[:65_536]
    assert database_names(body, truncated=True) == ["db1"]
    assert database_names(body, truncated=False) is None


def test_database_path_encodes_every_reserved_character() -> None:
    assert database_path("a$(b)+c-d_e") == "/a%24%28b%29%2Bc-d_e"
    # Never a name with "/": CouchDB keeps %2F in the name, but a proxy that
    # decodes it would forward GET /tenant/orders, document "orders" of "tenant".
    assert database_path("tenant/orders") is None
    assert database_path("x/_design/d/_view/v") is None
    assert database_path("_users") is None
    assert database_path("userdb-616c696365") is None
    assert database_path("shards/00000000-1fffffff/db.1796360939") is None  # 5986 shard
    assert database_path("Upper") is None
    assert database_path("labdb\n") is None  # the pattern must match the whole name
    assert database_path("a" * 600) is None  # longer than a check path may be


def test_doc_count_needs_the_requested_name() -> None:
    assert doc_count(_info("a/b", 3), "a/b") == 3
    assert doc_count(_info("a", 3), "a/b") is None  # a document or another database
    assert doc_count(b'{"db_name":"a","doc_count":true}', "a") is None
    assert doc_count(b'{"_id":"orders","db_name":"x"}', "orders") is None
    assert doc_count(_info("a", 0), "a") == 0
    assert doc_count(_info("a", -5), "a") is None
    assert doc_count(_info("a", MAX_DOC_COUNT - 1), "a") == MAX_DOC_COUNT - 1
    assert doc_count(_info("a", MAX_DOC_COUNT), "a") is None


async def test_recorded_open_database_is_high_and_names_are_withheld() -> None:
    [observation] = await _run(_recording("172.28.0.152"))
    assert observation.cvss_v31 == OPEN_DATA
    assert base_score(OPEN_DATA) == 7.5
    assert "listed 5 databases" in observation.summary
    assert "1 of 2 probed databases were readable" in observation.summary
    assert "(1 document)" in observation.summary
    assert observation.redacted and observation.confidence is Confidence.CONFIRMED
    for name in ("shared", "public", "labdb"):
        assert name not in observation.excerpt and name not in observation.summary
    # "shared/catalog" is open too, but a name with "/" is never requested.
    assert "/shared%2Fcatalog" not in [e["path"] for e in _recording("172.28.0.152")["events"]]


async def test_admin_party_on_3x_after_the_last_admin_was_deleted() -> None:
    data = _recording("172.28.0.151")
    _set(data["events"][1], 200, PARTY_3X)
    del data["events"][2:]  # nothing is requested after admin party
    [observation] = await _run(data)
    assert "CouchDB 3.5.1 is in admin party" in observation.summary
    assert observation.cvss_v31 == ""  # the metadata's critical vector
    assert PLUGIN.meta.severity is Severity.CRITICAL
    assert not observation.redacted  # userCtx.name is null: nothing was withheld


async def test_admin_role_for_a_named_user_without_credentials_is_critical() -> None:
    # Seen live through nginx adding the admin's Basic credentials in front of .151.
    data = _recording("172.28.0.151")
    _set(data["events"][1], 200, PROXY_ADMIN)
    del data["events"][2:]
    [observation] = await _run(data)
    assert "gives requests without credentials the server-admin role" in observation.summary
    assert observation.cvss_v31 == ""
    assert '"admin"' not in observation.excerpt and "name set (withheld)" in observation.excerpt
    assert observation.redacted  # the user name was withheld


async def test_listing_without_a_readable_database_is_medium() -> None:
    data = _recording("172.28.0.152")
    assert data["events"][4]["path"] == "/public"
    _set(data["events"][4], 401, NOT_MEMBER)  # public closed as well
    [observation] = await _run(data)
    assert observation.cvss_v31 == LISTING_ONLY
    assert base_score(LISTING_ONLY) == 5.3
    assert "none of the 2 probed databases was readable" in observation.summary


async def test_open_but_empty_database_is_not_high() -> None:
    data = _recording("172.28.0.152")
    _set(data["events"][4], 200, _info("public", 0))
    [observation] = await _run(data)
    assert observation.cvss_v31 == LISTING_ONLY
    assert "1 of 2 probed databases were open to anonymous users" in observation.summary
    assert "held no documents" in observation.summary


async def test_listing_with_nothing_to_probe_says_so() -> None:
    events = [
        _event("/", 200, WELCOME),
        _event("/_session", 200, ANONYMOUS),
        _event(LISTING, 200, b'["_users","userdb-616c696365"]'),
    ]
    [observation] = await _run(_transcript(events))
    assert observation.cvss_v31 == LISTING_ONLY
    assert "listed 2 databases without credentials" in observation.summary
    assert "no listed database was eligible for probing" in observation.summary


async def test_one_database_is_singular() -> None:
    events = [
        _event("/", 200, WELCOME),
        _event("/_session", 200, ANONYMOUS),
        _event(LISTING, 200, b'["solo"]'),
        _event("/solo", 200, _info("solo", 2)),
    ]
    [observation] = await _run(_transcript(events))
    assert "listed 1 database without" in observation.summary
    assert "1 of 1 probed database was readable anonymously (2 documents)" in observation.summary


async def test_system_only_or_empty_listing_is_nothing() -> None:
    for body in (b'["_replicator","_users"]\n', b"[]\n"):
        data = _recording("172.28.0.152")
        _set(data["events"][2], 200, body)
        del data["events"][3:]
        assert await _run(data) == []


async def test_require_valid_user_and_lookalikes_are_nothing() -> None:
    data = _recording("172.28.0.151")
    _set(data["events"][0], 401, b'{"error":"unauthorized","reason":"Authentication required."}')
    del data["events"][1:]
    assert await _run(data) == []
    data = _recording("172.28.0.151")
    body = json.loads(base64.b64decode(data["events"][0]["response"]["body"]))
    body["vendor"]["name"] = "Couchbase Sync Gateway"
    _set(data["events"][0], 200, json.dumps(body).encode())
    del data["events"][1:]
    assert await _run(data) == []


async def test_cut_off_listing_counts_n_or_more_and_probes_what_parsed() -> None:
    data = _recording("172.28.0.152")
    _set(data["events"][2], 200, b'["_replicator","_users","labdb","public","shared/catalog","t',
         truncated=True)  # fmt: skip
    [observation] = await _run(data)
    assert "listed 5 or more databases" in observation.summary
    assert observation.cvss_v31 == OPEN_DATA


async def test_at_most_twenty_names_are_probed_and_userdb_is_skipped() -> None:
    names = ["_users"] + [f"app{i:02d}" for i in range(25)] + ["userdb-616c696365"]
    events = [
        _event("/", 200, WELCOME),
        _event("/_session", 200, ANONYMOUS),
        _event(LISTING, 200, json.dumps(names).encode()),
    ]
    probed = [n for n in names if n.startswith("app")][:20]
    events += [_event(f"/{n}", 401, NOT_MEMBER) for n in probed[:-1]]
    events.append(_event(f"/{probed[-1]}", 200, _info(probed[-1], 7)))
    [observation] = await _run(_transcript(events))
    assert "listed 27 databases" in observation.summary
    assert "1 of 20 probed" in observation.summary
    assert "(7 documents)" in observation.summary


async def test_a_full_page_of_names_says_or_more() -> None:
    names = [f"db{i:03d}" for i in range(100)]
    events = [
        _event("/", 200, WELCOME),
        _event("/_session", 200, ANONYMOUS),
        _event(LISTING, 200, json.dumps(names).encode()),
    ]
    events += [_event(f"/{n}", 401, NOT_MEMBER) for n in names[:20]]
    [observation] = await _run(_transcript(events))
    assert "listed 100 or more databases" in observation.summary
    assert observation.cvss_v31 == LISTING_ONLY


async def test_names_with_a_slash_are_never_requested() -> None:
    # Behind nginx with a URI on proxy_pass, GET /a%2Fb reaches CouchDB as
    # GET /a/b: document "b" of database "a" (seen in the review lab). The replay
    # fails if the plugin requests anything not listed here.
    events = [
        _event("/", 200, WELCOME.replace(b"3.5.1", b"3.4.2"), server="nginx/1.27.5"),
        _event("/_session", 200, ANONYMOUS, server="nginx/1.27.5"),
        _event(LISTING, 200, b'["a/b","shared/catalog","plain"]', server="nginx/1.27.5"),
        _event("/plain", 401, NOT_MEMBER, server="nginx/1.27.5"),
    ]
    [observation] = await _run(_transcript(events))
    assert observation.cvss_v31 == LISTING_ONLY
    assert "listed 3 databases" in observation.summary
    assert "none of the 1 probed database was readable" in observation.summary


async def test_findings_carry_the_version_for_cve_matching() -> None:
    [party] = await _run(_recording("172.28.0.150"))
    assert party.component == Component(
        "cpe", "apache:couchdb", "2.3.1", "/", display_name="Apache CouchDB"
    )
    [listing] = await _run(_recording("172.28.0.152"))
    assert listing.component is not None and listing.component.version == "3.5.1"
    # A welcome document whose version is nothing printable gives no component.
    data = _recording("172.28.0.150")
    _set(data["events"][0], 200, WELCOME.replace(b'"3.5.1"', b'"\\u001b"'))
    [observation] = await _run(data)
    assert observation.component is None
