"""consul-anonymous-access: the cases the lab recordings do not cover.

The lab has a weak twin (no ACLs, remote script checks) and a hardened twin (ACLs,
default deny). Every other body here was observed with ``sussus scan --record-dir``
against scratch containers outside the lab, then cut down to the fields the check
reads (agent/self is 10-19 KB): hashicorp/consul 1.22.7 client agents (with and
without enable_script_checks) joined to the hardened server; 1.22.7 servers with
ACLs and default_policy allow, with default deny and the anonymous token given
builtin/global-read-only, with default deny and a DNS-style service/node read
policy, and without ACLs but with http_config.allow_write_http_from; the 1.22.7,
1.8.19 and consul 1.3.1 images in dev mode; 1.9.17 with ACLs, default deny and
anonymous key read; 1.3.1 with legacy ACLs (acl_datacenter) and default allow or
deny. The client cases with ``/v1/agent/members`` (review fixes) come from 1.22.7 client
agents with and without ACLs (default allow) and script checks, joined to a deny server
whose anonymous token has a DNS-style read policy, to a deny server whose anonymous token
has builtin/global-read-only, and to the open lab server. Cut-off bodies, hostile bodies
and lookalikes are made up.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import time
from pathlib import Path
from typing import Any

from sussus.plugins.api import Component, Confidence, Severity, band
from sussus.plugins.cvss import base_score
from sussus.plugins.replay import ReplayContext
from sussus.plugins_builtin.consul_anonymous_access import (
    AGENT_SELF,
    CATALOG,
    KV_PREFIXES,
    MEMBERS,
    PLUGIN,
    READ,
    agent_info,
    component,
    kv_names,
    server_acls,
    service_names,
)

FIXTURES = Path(__file__).parents[1] / "fixtures" / "plugins" / "consul-anonymous-access"
JSON = ("content-type", "application/json")
INDEX = [("x-consul-index", "26"), ("x-consul-knownleader", "true")]
LONG_DENIED = (
    b"Permission denied: anonymous token lacks permission 'agent:read' on \"consul-acl\". "
    b"The anonymous token is used implicitly when a request does not specify a token."
)


def _recording(ip: str) -> dict[str, Any]:
    path = FIXTURES / f"{ip}_8500.json"
    return copy.deepcopy(json.loads(path.read_text(encoding="utf-8")))


def _policy(value: str | None) -> list[tuple[str, str]]:
    return [] if value is None else [("x-consul-default-acl-policy", value)]


def _event(
    path: str, status: int, body: bytes, headers: list[tuple[str, str]], **extra: Any
) -> dict[str, Any]:
    response = {
        "url": f"http://10.231.55.20:8500{path}",
        "status": status,
        "headers": [list(h) for h in headers],
        "body": base64.b64encode(body).decode(),
        "truncated": extra.get("truncated", False),
        "blocked_redirect": None,
    }
    return {"type": "http", "method": "GET", "path": path, "headers": {},
            "follow_redirects": False, "response": response}  # fmt: skip


def _agent(
    version: str = "1.22.7",
    *,
    server: bool = True,
    debug: dict[str, Any] | None = None,
    acl: str | None = "disabled",
) -> bytes:
    stats = {"consul": {} if acl is None else {"acl": acl}}
    data = {"Config": {"Version": version, "Server": server}, "DebugConfig": debug or {},
            "Stats": stats}  # fmt: skip
    return json.dumps(data, separators=(",", ":")).encode()


def _debug(
    acls: bool,
    policy: str = "allow",
    *,
    scripts: bool = False,
    write_from: list[str] | None = None,
    server: bool = True,
) -> dict[str, Any]:
    """DebugConfig fields as 1.22.7 sends them."""
    return {
        "ACLResolverSettings": {"ACLDefaultPolicy": policy},
        "ACLsEnabled": acls,
        "AllowWriteHTTPFrom": write_from or [],
        "EnableLocalScriptChecks": scripts,
        "EnableRemoteScriptChecks": scripts,
        "ServerMode": server,
    }


def _members(*servers: str | None) -> bytes:
    """A LAN member list as 1.22.7 sends it, cut down: this client plus servers whose
    ``acls`` tag is given (None: no tag)."""
    members = [{"Name": "c-script", "Addr": "10.231.56.13", "Tags": {"role": "node"}}]
    for number, acls in enumerate(servers):
        tags = {"role": "consul"} if acls is None else {"acls": acls, "role": "consul"}
        members.append({"Name": f"consul-{number}", "Addr": f"10.231.56.{10 + number}",
                        "Tags": tags})  # fmt: skip
    return json.dumps(members).encode()


def _case(
    own: tuple[int, bytes],
    catalog: bytes,
    kv: bytes,
    *,
    policy: str | None = "allow",
    index: bool = True,
    own_extra: dict[str, Any] | None = None,
    kv_extra: dict[str, Any] | None = None,
    catalog_status: int = 200,
    kv_status: int = 200,
    members: tuple[int, bytes] | None = None,
    members_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    data = _recording("172.28.0.155")
    headers = [JSON, *_policy(policy)]
    lists = headers + (INDEX if index else [])
    data["events"] = [
        _event(AGENT_SELF, own[0], own[1], headers, **(own_extra or {})),
        _event(CATALOG, catalog_status, catalog, lists),
        _event(KV_PREFIXES, kv_status, kv, lists, **(kv_extra or {})),
    ]
    if members is not None:
        extra = members_extra or {}
        data["events"].append(_event(MEMBERS, members[0], members[1], headers, **extra))
    return data


async def _run(data: dict[str, Any]) -> list[Any]:
    ctx = ReplayContext(data)
    observations = await PLUGIN.run(ctx)
    ctx.finish()  # the plugin made exactly the requests in the transcript
    return observations


# --- the lab twins ------------------------------------------------------------------


def test_lab_weak_twin_agent_self() -> None:
    body = base64.b64decode(_recording("172.28.0.155")["events"][0]["response"]["body"])
    agent = agent_info(body)
    assert agent is not None
    assert (agent.version, agent.server, agent.acls, agent.policy) == (
        "1.22.7",
        True,
        False,
        "allow",
    )
    assert agent.remote_scripts and agent.write_from == 0


async def test_lab_weak_twin_withholds_names_and_topology() -> None:
    [observation] = await _run(_recording("172.28.0.155"))
    assert observation.confidence is Confidence.CONFIRMED and observation.redacted
    assert observation.cvss_v31 == ""  # the metadata's critical vector
    assert "2 services" in observation.summary and "2 top-level prefixes" in observation.summary
    text = observation.summary + observation.excerpt
    for secret in ("billing-db", "config/", "lab/", "consul-open", "lab1", "172.28.0.155"):
        assert secret not in text
    assert "sha256" not in text  # guessable names are not hashed either


# --- ACLs off -----------------------------------------------------------------------


CLIENT = _agent(server=False, debug=_debug(False, server=False))
SCRIPT_CLIENT = _agent(server=False, debug=_debug(False, scripts=True, server=False))
DNS = b'{"billing-db":[],"consul":[]}'  # what a DNS-style anonymous policy lets through


async def test_client_agent_with_remote_script_checks_and_filtered_cluster() -> None:
    # 1.22.7 client, no acl block, joined to a deny server (DNS-style anonymous read).
    data = _case((200, SCRIPT_CLIENT), DNS, b"[]", members=(200, _members("1")))
    [observation] = await _run(data)
    assert observation.title == "Consul client agent accepts remote script checks without ACLs"
    assert observation.confidence is Confidence.CONFIRMED
    assert observation.cvss_v31 == ""
    assert "DANGEROUS" in observation.summary and "Its servers enforce ACLs" in observation.summary
    assert "1 server, servers' ACLs: enabled" in observation.excerpt
    assert "10.231.56" not in observation.excerpt and "consul-0" not in observation.excerpt
    assert observation.request.endswith(f"GET {MEMBERS}")


async def test_client_agent_without_script_checks_is_not_reported() -> None:
    assert await _run(_case((200, CLIENT), b"{}", b"[]", members=(200, _members("1")))) == []


async def test_client_agent_with_dns_policy_on_the_servers_is_not_reported() -> None:
    # The servers' anonymous token reads services and nodes (DNS): the client shows the
    # ``consul`` service, but KV and catalog writes through it were refused (403).
    assert await _run(_case((200, CLIENT), DNS, b"[]", members=(200, _members("1")))) == []


async def test_client_agent_with_readable_kv_on_acl_servers_is_high() -> None:
    # The servers' anonymous token has builtin/global-read-only.
    data = _case((200, CLIENT), DNS, b'["config/","lab/"]', members=(200, _members("1")))
    [observation] = await _run(data)
    assert observation.cvss_v31 == READ and observation.confidence is Confidence.CONFIRMED
    assert "its servers enforce ACLs" in observation.summary
    assert "2 top-level KV prefixes were listed" in observation.summary


async def test_client_agent_script_checks_behind_allow_write_http_from_is_probable() -> None:
    debug = _debug(False, scripts=True, write_from=["10.0.0.0/8"], server=False)
    data = _case((200, _agent(server=False, debug=debug)), b"{}", b"[]", members=(403, b""))
    [observation] = await _run(data)
    assert observation.confidence is Confidence.PROBABLE
    assert "DANGEROUS" not in observation.summary and "1 network in" in observation.summary
    assert "could not be read" in observation.summary
    assert "10.0.0.0" not in observation.summary + observation.excerpt


async def test_client_agent_of_an_open_cluster_is_open() -> None:
    # A 1.22.7 client without ACLs joined to the open lab server: its serf tag says acls=0.
    data = _case((200, CLIENT), DNS, b'["config/","lab/"]', members=(200, _members("0", "0")))
    [observation] = await _run(data)
    assert "has ACLs disabled, and so do its 2 servers" in observation.summary
    assert observation.title == "" and observation.cvss_v31 == ""
    assert observation.confidence is Confidence.CONFIRMED


async def test_client_agent_with_mixed_server_tags_trusts_any_acl_server() -> None:
    assert await _run(_case((200, CLIENT), DNS, b"[]", members=(200, _members("0", "1")))) == []


async def test_client_agent_whose_servers_are_unknown_is_probable() -> None:
    # No acls tag (before 1.4), a cut-off member list, or a refusal: the servers' ACL
    # state is unknown, so a visible cluster is probable, not confirmed.
    for members, extra in (
        ((200, _members(None)), None),
        ((200, _members("0")[:30]), {"truncated": True}),
        ((403, b"Permission denied"), None),
        ((200, b"<html>"), None),
    ):
        data = _case((200, CLIENT), DNS, b"[]", members=members, members_extra=extra)
        [observation] = await _run(data)
        assert observation.confidence is Confidence.PROBABLE and observation.cvss_v31 == ""
        assert "could not be read from /v1/agent/members" in observation.summary
    data = _case((200, CLIENT), b"{}", b"[]", members=(403, b""))
    assert await _run(data) == []  # nothing visible and no script checks


async def test_server_with_allow_write_http_from() -> None:
    debug = _debug(False, scripts=True, write_from=["10.0.0.0/8"])
    [observation] = await _run(_case((200, _agent(debug=debug)), b'{"consul":[]}', b"[]"))
    assert observation.confidence is Confidence.CONFIRMED  # reads are never limited
    assert observation.cvss_v31 == READ  # writes are limited to networks not seen from here
    assert "limited to the 1 network in" in observation.summary
    assert "DANGEROUS" not in observation.summary
    assert "10.0.0.0" not in observation.excerpt


async def test_dev_agent_1_8_without_the_default_policy_header() -> None:
    # 1.8.19 -dev: no X-Consul-Default-Acl-Policy (added in 1.9.0); ACLDatacenter is
    # "dc1" although ACLs are off, so ACLsEnabled must win.
    debug = {"ACLsEnabled": False, "ACLDatacenter": "dc1", "ACLDefaultPolicy": "allow",
             "EnableRemoteScriptChecks": False, "ServerMode": True}  # fmt: skip
    data = _case((200, _agent("1.8.19", debug=debug)), b'{\n    "consul": []\n}\n', b"[]\n",
                 policy=None)  # fmt: skip
    [observation] = await _run(data)
    assert "Consul 1.8.19 (server agent) has ACLs disabled" in observation.summary
    assert "X-Consul-Default-Acl-Policy" not in observation.excerpt


async def test_1_3_dev_agent_before_acls_enabled_existed() -> None:
    debug = {"ACLDatacenter": "", "ACLDefaultPolicy": "allow", "EnableRemoteScriptChecks": False,
             "ServerMode": True}  # fmt: skip
    data = _case((200, _agent("1.3.1", debug=debug, acl=None)), b'{"consul":[]}', b"[]",
                 policy=None)  # fmt: skip
    [observation] = await _run(data)
    assert "has ACLs disabled" in observation.summary


# --- ACLs on ------------------------------------------------------------------------


async def test_acls_with_default_allow_is_critical() -> None:
    agent = _agent(debug=_debug(True, "allow"), acl="enabled")
    [observation] = await _run(_case((200, agent), b'{"consul":[]}', b"[]"))
    assert observation.title == "Consul ACLs let anonymous requests read data"
    assert observation.cvss_v31 == "" and "default_policy allow" in observation.summary
    assert "KV prefix" not in observation.summary  # nothing was listed


async def test_acl_client_with_its_own_default_allow_is_not_critical() -> None:
    # 1.22.7 client, acl.enabled with default_policy allow, joined to a deny server:
    # anonymous KV writes through it were refused (403); the policy is the client's own.
    agent = _agent(server=False, debug=_debug(True, "allow", server=False), acl="enabled")
    assert await _run(_case((200, agent), b"{}", b"[]")) == []
    assert await _run(_case((200, agent), DNS, b"[]")) == []
    [observation] = await _run(_case((200, agent), DNS, b'["config/"]'))
    assert observation.cvss_v31 == READ and observation.confidence is Confidence.CONFIRMED
    assert "default_policy allow covers only its local API" in observation.summary


async def test_acl_client_with_default_allow_and_script_checks_is_probable() -> None:
    debug = _debug(True, "allow", scripts=True, server=False)
    agent = _agent(server=False, debug=debug, acl="enabled")
    [observation] = await _run(_case((200, agent), DNS, b"[]"))
    assert observation.confidence is Confidence.PROBABLE and observation.cvss_v31 == ""
    assert (
        observation.title == "Consul client agent may accept remote script checks without a token"
    )
    assert "The servers' ACLs govern the cluster data" in observation.summary


async def test_acls_on_with_unknown_policy_and_script_checks() -> None:
    debug = {"ACLsEnabled": True, "EnableRemoteScriptChecks": True, "ServerMode": True}
    [observation] = await _run(_case((200, _agent(debug=debug, acl="enabled")), b"{}", b"[]",
                                     policy=None))  # fmt: skip
    assert observation.cvss_v31 == READ
    assert "has ACLs enabled, but without a token" in observation.summary
    assert "whether the anonymous token may register one was not tried" in observation.summary


async def test_refused_listings_are_reported_as_status_codes() -> None:
    # acl.enable_key_list_policy: the KV listing answers 403 instead of filtering.
    agent = _agent(debug=_debug(True, "deny"), acl="enabled")
    data = _case((200, agent), b"Permission denied", b"Permission denied", policy="deny",
                 catalog_status=500, kv_status=403)  # fmt: skip
    [observation] = await _run(data)
    assert observation.cvss_v31 == READ and not observation.redacted
    assert f"GET {CATALOG}: HTTP 500\n" in observation.excerpt
    assert observation.excerpt.endswith(f"GET {KV_PREFIXES}: HTTP 403")
    assert "the catalog answered 500" not in observation.summary  # not in the ACL summary


async def test_acls_deny_with_anonymous_read_is_high() -> None:
    # Default deny, anonymous token given builtin/global-read-only.
    agent = _agent(debug=_debug(True, "deny"), acl="enabled")
    data = _case((200, agent), b'{"billing-db":[],"consul":[]}', b'["config/","lab/"]',
                 policy="deny")  # fmt: skip
    [observation] = await _run(data)
    assert observation.cvss_v31 == READ
    assert band(base_score(observation.cvss_v31)) is Severity.HIGH
    assert "2 top-level KV prefixes were listed" in observation.summary


async def test_catalog_only_for_dns_is_not_reported() -> None:
    data = _case((403, LONG_DENIED), b'{"billing-db":[],"consul":[]}', b"[]", policy="deny")
    assert await _run(data) == []


async def test_1_9_short_denial_with_readable_kv() -> None:
    # 1.9.17: the 403 body is just "Permission denied"; anonymous has key read.
    data = _case((403, b"Permission denied"), b"{}", b'["config/"]', policy="deny")
    [observation] = await _run(data)
    assert observation.cvss_v31 == READ
    assert "1 top-level KV prefix was listed" in observation.summary


async def test_1_3_legacy_acls_with_default_allow() -> None:
    debug = {"ACLDatacenter": "dc1", "ACLDefaultPolicy": "allow", "EnableRemoteScriptChecks": False,
             "ServerMode": True}  # fmt: skip
    data = _case((200, _agent("1.3.1", debug=debug, acl=None)), b'{"consul":[]}', b"[]",
                 policy=None)  # fmt: skip
    [observation] = await _run(data)
    assert "Consul 1.3.1 has ACLs enabled with default_policy allow" in observation.summary


async def test_1_3_legacy_acls_deny_gates_on_the_index_header() -> None:
    # agent/self 403 without any X-Consul header; catalog and KV carry X-Consul-Index.
    data = _case((403, b"Permission denied"), b"{}", b"[]", policy=None)
    data["events"][0]["response"]["headers"] = [["content-type", "text/plain; charset=utf-8"]]
    assert await _run(data) == []


async def test_truncated_kv_listing_counts_or_more() -> None:
    body = b'["a/","b/","c/","d'
    data = _case((403, LONG_DENIED), b"{}", body, policy="deny", kv_extra={"truncated": True})
    [observation] = await _run(data)
    assert "3 or more top-level KV prefixes were listed" in observation.summary


# --- unknown and lookalikes ---------------------------------------------------------


async def test_cut_off_agent_self_is_probable() -> None:
    body = _agent(debug=_debug(False))[:40]
    data = _case((200, body), b'{"consul":[]}', b"[]", own_extra={"truncated": True})
    [observation] = await _run(data)
    assert observation.confidence is Confidence.PROBABLE and observation.cvss_v31 == READ
    assert "cut off" in observation.summary


async def test_cut_off_pretty_printed_answers() -> None:
    # Dev agents pretty-print (seen on 1.22.7, 1.8.19 and 1.3.1 -dev).
    own = b'{\n    "Config": {\n        "Datacenter": '
    kv = b'[\n    "config/",\n    "lab/",\n    "x'
    data = _case((200, own), b'{\n    "consul": []\n}', kv, own_extra={"truncated": True},
                 kv_extra={"truncated": True})  # fmt: skip
    [observation] = await _run(data)
    assert observation.confidence is Confidence.PROBABLE
    assert "2 or more top-level prefixes" in observation.excerpt
    cut = service_names(b'{\n    "billing-db": [\n        "v1"\n    ],\n    "co', truncated=True)
    assert cut is not None and cut.names == ["billing-db"]


async def test_unknown_acl_state_is_probable() -> None:
    data = _case((200, _agent(debug={"ServerMode": True}, acl="something")), b"{}", b"[]")
    [observation] = await _run(data)
    assert observation.confidence is Confidence.PROBABLE


async def test_front_proxy_denial_without_consul_headers() -> None:
    data = _case((403, b"Permission denied"), b"{}", b"[]", policy=None, index=False)
    assert await _run(data) == []


async def test_consul_header_without_agent_self_is_nothing() -> None:
    data = _case((404, b"404 page not found"), b"{}", b"[]")
    assert await _run(data) == []
    for garbage in (b"[" * 100_000 + b"]" * 100_000, b"\xff\xfe", b'{"Config":"x"}'):
        assert await _run(_case((200, garbage), b"{}", b"[]")) == []


async def test_hostile_names_do_not_crash() -> None:
    # A lone surrogate passes json.loads; nothing encodes the names any more.
    data = _case((200, _agent(debug=_debug(False))), b'{"\\ud800":[],"consul":[]}', b"[]")
    [observation] = await _run(data)
    assert "2 services" in observation.summary


async def test_hostile_cut_off_listings_stay_linear() -> None:
    # Every quote starts an unterminated string: finditer would rescan to the end from
    # each one (quadratic, minutes for 256 KiB, blocking the event loop).
    agent = _agent(debug=_debug(True, "deny"), acl="enabled")
    catalog = b'{"' + b'\\"' * 131_071
    kv = b'["' + b'\\"' * 131_071
    data = _case((200, agent), catalog, kv, policy="deny", kv_extra={"truncated": True})
    data["events"][1]["response"]["truncated"] = True
    start = time.perf_counter()
    async with asyncio.timeout(5):
        [observation] = await _run(data)
    assert time.perf_counter() - start < 2
    assert "0 or more services" in observation.excerpt


async def test_not_consul_stops_after_one_request() -> None:
    data = _recording("172.28.0.155")
    data["events"] = [_event(AGENT_SELF, 404, b"<html>not found</html>", [("server", "nginx")])]
    assert await _run(data) == []
    data["events"] = [_event(AGENT_SELF, 200, b'{"Config":{"Version":1}}', [JSON])]
    assert await _run(data) == []


# --- parsers ------------------------------------------------------------------------


def test_agent_info_acl_state_fallbacks() -> None:
    legacy = agent_info(_agent("1.6.0", debug={"ServerMode": True}, acl="legacy"))
    assert legacy is not None and legacy.acls is True
    disabled = agent_info(_agent(debug={}, acl="disabled"))
    assert disabled is not None and disabled.acls is False
    assert agent_info(b'{"Config":{"Version":"1.22.7"}}') is None  # no DebugConfig, no Stats
    assert agent_info(b"[1, 2]") is None
    odd = agent_info(_agent(debug={"ACLResolverSettings": {"ACLDefaultPolicy": "maybe"}}))
    assert odd is not None and odd.policy is None


def test_listing_parsers() -> None:
    listing = kv_names(b'["config/","lab/"]', truncated=False)
    assert listing is not None and listing.names == ["config/", "lab/"] and not listing.more
    assert kv_names(b'{"a":1}', truncated=False) is None
    assert kv_names(b"<html>", truncated=True) is None
    cut = service_names(b'{"billing-db":["v1","x\\":["],"consul":[],"web":["t', truncated=True)
    assert cut is not None and cut.names == ["billing-db", "consul", "web"] and cut.more
    assert service_names(b'{"a":"b"}', truncated=False) is None
    # A cut-off body gives the names the complete body would (escapes decoded).
    whole = service_names(b'{"a\\"b":[],"a\\u0026b":[]}', truncated=False)
    part = service_names(b'{"a\\"b":[],"a\\u0026b":[],"c', truncated=True)
    assert whole is not None and part is not None
    assert whole.names == part.names == ['a"b', "a&b"]
    assert kv_names(b'["a/",["b"]]', truncated=False) is None


def test_server_acls_reads_only_server_tags() -> None:
    assert server_acls(_members("1")) is not None
    on = server_acls(_members("1"))
    assert on is not None and (on.count, on.acls) == (1, True)
    off = server_acls(_members("0", "0"))
    assert off is not None and (off.count, off.acls) == (2, False)
    unknown = server_acls(_members(None, "0"))
    assert unknown is not None and unknown.acls is None
    none = server_acls(_members())
    assert none is not None and (none.count, none.acls) == (0, None)
    assert server_acls(b'{"Tags":{}}') is None
    assert server_acls(b'[1, {"Tags": [1]}, {"Tags": {"role": "consul", "acls": 0}}]') is not None


# --- CVE matching -------------------------------------------------------------------


def test_component_splits_off_the_build_metadata() -> None:
    assert component("1.22.7") == Component(
        "cpe", "hashicorp:consul", "1.22.7", AGENT_SELF, edition="community", display_name="Consul"
    )
    # VersionWithMetadata() (agent/config/runtime.go); Enterprise builds set "ent".
    enterprise = component("1.15.2+ent")
    assert enterprise is not None
    assert (enterprise.version, enterprise.edition, enterprise.display_name) == (
        "1.15.2",
        "enterprise",
        "Consul Enterprise",
    )
    fips = component("1.15.2+ent.fips1402")
    assert fips is not None and (fips.version, fips.edition) == ("1.15.2", "enterprise")
    other = component("1.15.2+custom")
    assert other is not None and (other.version, other.edition) == ("1.15.2", "")
    assert component("+ent") is None
    assert component("") is None


def test_plain_versions_before_1_12_1_have_no_known_edition() -> None:
    # agent/self only says "+ent" from 1.12.1 (.changelog/12961.txt, a bug fix there), so
    # an older plain version may be Enterprise: unknown edition, conditional matches.
    for version in ("1.8.3", "1.11.11", "1.12.0", "1.12", "1.12.1.0", "dev"):
        part = component(version)
        assert part is not None and (part.version, part.edition) == (version, "")
    for version in ("1.12.1", "1.12.1-rc1", "1.13.0", "2.0.0"):
        part = component(version)
        assert part is not None and part.edition == "community"
    ent = component("1.8.3+ent")
    assert ent is not None and (ent.version, ent.edition) == ("1.8.3", "enterprise")


async def test_findings_carry_the_version_for_cve_matching() -> None:
    [observation] = await _run(_recording("172.28.0.155"))
    assert observation.component == component("1.22.7")
    data = _case((200, _agent("1.15.2+ent", debug=_debug(False))), b'{"consul":[]}', b"[]")
    [observation] = await _run(data)
    assert "Consul 1.15.2+ent" in observation.summary  # the report shows what it said
    assert observation.component is not None
    assert (observation.component.version, observation.component.edition) == (
        "1.15.2",
        "enterprise",
    )
    # Without agent/self there is no version to match.
    body = _agent(debug=_debug(False))[:40]
    cut = _case((200, body), b'{"consul":[]}', b"[]", own_extra={"truncated": True})
    [observation] = await _run(cut)
    assert observation.component is None
