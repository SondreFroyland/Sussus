"""solr-no-auth: the cases the lab recordings do not cover.

The lab records an open Solr 9.11.0 (.153) and its blockUnknown-true twin (.154).
The other states are the .153 recording with the bodies edited to what throwaway
containers answered (solr 9.11.0 with blockUnknown false, with and without
core-admin-read protected; solr 10.1.0 standalone and SolrCloud; stock solr 7.7.3,
whose system information has no security block; solr 8.5.2 and 8.6.3 with the 8.x
Reference Guide's security.json and blockUnknown false, either side of the 8.6.0
release that added the security block).
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

import pytest

from sussus.plugins.api import Component, Observation
from sussus.plugins.replay import ReplayContext
from sussus.plugins_builtin.solr_no_auth import (
    ANONYMOUS_READ,
    CORES,
    NOT_REPORTED,
    PLUGIN,
    SYSTEM,
    UNKNOWN,
    core_names,
    cut_off_core_count,
    system_info,
)

FIXTURES = Path(__file__).parents[1] / "fixtures" / "plugins" / "solr-no-auth"
OPEN = FIXTURES / "172.28.0.153_8983.json"
# security as solr 9.11.0 reports it with BasicAuthPlugin and blockUnknown false.
CONFIGURED = {
    "authenticationPlugin": "org.apache.solr.security.BasicAuthPlugin",
    "authorizationPlugin": "org.apache.solr.security.RuleBasedAuthorizationPlugin",
}
# solr 9.11.0, blockUnknown false and core-admin-read bound to a role: STATUS answers so.
STATUS_401 = (
    b'<html>\n<head>\n<meta http-equiv="Content-Type" content="text/html;charset=ISO-8859-1"/>\n'
    b"<title>Error 401 Authentication failed, Response code: 401</title>\n</head>\n"
    b"<body><h2>HTTP ERROR 401 Authentication failed, Response code: 401</h2>\n</body>\n</html>\n"
)


# Stock solr:7.7.3 ("solr-precreate demo", no security.json): the top-level keys and
# lucene block as it answered, jvm and system shortened. Solr adds "security" in 8.6.0.
SOLR_7 = {
    "responseHeader": {"status": 0, "QTime": 15},
    "mode": "std",
    "solr_home": "/opt/solr/server/solr",
    "lucene": {
        "solr-spec-version": "7.7.3",
        "solr-impl-version": "7.7.3 1a0d2a901dfec93676b0fe8be425101ceb754b85 - noble - 2020-04-21",
        "lucene-spec-version": "7.7.3",
    },
    "jvm": {"version": "11.0.15 11.0.15+10"},
    "system": {"name": "Linux", "arch": "amd64"},
}
SOLR_7_CORES = (
    b'{\n  "responseHeader":{\n    "status":0,\n    "QTime":4},\n  "initFailures":{},\n'
    b'  "status":{\n    "demo":{\n      "name":"demo",\n'
    b'      "instanceDir":"/opt/solr/server/solr/mycores/demo",\n'
    b'      "config":"solrconfig.xml",\n      "schema":"managed-schema"}}}\n'
)


def _solr_8(version: str, security: dict[str, str] | None) -> dict[str, Any]:
    """solr:8.5.2 / solr:8.6.3 ("solr-precreate demo", security.json with BasicAuthPlugin,
    RuleBasedAuthorizationPlugin and blockUnknown false): top-level keys in the order they
    answered, lucene block as sent, jvm and system shortened. 8.6.3 adds "security"."""
    impl = {
        "8.5.2": "8.5.2 384dadd9141cec3f848d8c416315dc2384749814 - mdrob - 2020-05-19 13:23:17",
        "8.6.3": "8.6.3 e001c2221812a0ba9e9378855040ce72f93eced4 - jasongerlowski"
        " - 2020-10-03 18:12:03",
    }[version]
    body: dict[str, Any] = {
        "responseHeader": {"status": 0, "QTime": 16},
        "mode": "std",
        "solr_home": "/var/solr/data",
        "lucene": {
            "solr-spec-version": version,
            "solr-impl-version": impl,
            "lucene-spec-version": version,
            "lucene-impl-version": impl,
        },
        "jvm": {"version": "11.0.15 11.0.15+10"},
    }
    if security is not None:
        body["security"] = security
    body["system"] = {"name": "Linux", "arch": "amd64"}
    return body


# CoreAdmin STATUS as 8.5.2 and 8.6.3 answered it (same shape), times left out.
SOLR_8_CORES = (
    b'{\n  "responseHeader":{\n    "status":0,\n    "QTime":0},\n  "initFailures":{},\n'
    b'  "status":{\n    "demo":{\n      "name":"demo",\n'
    b'      "instanceDir":"/var/solr/data/demo",\n'
    b'      "dataDir":"/var/solr/data/demo/data/",\n'
    b'      "config":"solrconfig.xml",\n      "schema":"managed-schema"}}}\n'
)


def _recording() -> dict[str, Any]:
    return copy.deepcopy(json.loads(OPEN.read_text(encoding="utf-8")))


def _body(data: dict[str, Any], index: int) -> bytes:
    return base64.b64decode(data["events"][index]["response"]["body"])


def _set(data: dict[str, Any], index: int, body: bytes, **response: object) -> None:
    data["events"][index]["response"]["body"] = base64.b64encode(body).decode()
    data["events"][index]["response"].update(response)


def _edit_system(data: dict[str, Any], **fields: object) -> None:
    system = json.loads(_body(data, 0))
    system.update(fields)
    _set(data, 0, json.dumps(system).encode())


async def _run(data: dict[str, Any]) -> list[Observation]:
    ctx = ReplayContext(data)
    observations = await PLUGIN.run(ctx)
    ctx.finish()
    return observations


def test_requests_are_the_two_read_only_gets() -> None:
    data = _recording()
    assert [(e["method"], e["path"]) for e in data["events"]] == [("GET", SYSTEM), ("GET", CORES)]
    assert "action=STATUS" in CORES and CORES.count("action=") == 1


def test_parsers_refuse_lookalikes() -> None:
    info = system_info(_body(_recording(), 0))
    assert info is not None and (info.version, info.mode, info.authentication) == (
        "9.11.0",
        "std",
        "",
    )
    solr = {"lucene": {"solr-spec-version": "9.11.0"}, "mode": "std", "security": {}}
    assert system_info(json.dumps(solr).encode()) is not None
    assert system_info(json.dumps({**solr, "mode": "cloud"}).encode()) is None
    assert (
        system_info(json.dumps({**solr, "lucene": {"lucene-spec-version": "9"}}).encode()) is None
    )
    assert system_info(json.dumps({**solr, "responseHeader": {"status": 1}}).encode()) is None
    # status must be the integer 0 (False == 0 and 0.0 == 0 in Python).
    for status in ("false", "0.0", '"0"'):
        body = f'{{"responseHeader":{{"status":{status}}},"mode":"std",'
        body += '"lucene":{"solr-spec-version":"1"},"security":{}}'
        assert system_info(body.encode()) is None, status
    control = {**solr, "lucene": {"solr-spec-version": "\x1b"}}
    assert system_info(json.dumps(control).encode()) is None
    assert system_info(b'{"status": "ok", "version": "9.11.0"}') is None
    assert system_info(b"[]") is None
    assert system_info(b"<html>Solr Admin</html>") is None
    # No security block at all (not seen on 8.11-10.1): the state is unknown, never "none".
    nosec = {k: v for k, v in solr.items() if k != "security"}
    assert system_info(json.dumps(nosec).encode()).authentication == UNKNOWN  # type: ignore[union-attr]
    assert core_names(_body(_recording(), 1)) == ["demo"]
    assert core_names(b'{"status": {"a": 1}}') is None
    assert core_names(b'{"status": []}') is None
    assert core_names(b'{"status": "OK"}') is None
    assert cut_off_core_count(b"<html>") is None
    assert cut_off_core_count(b'{"responseHeader":{"status":0}') is None


async def test_open_solr_keeps_no_paths_or_jvm_values() -> None:
    [observation] = await _run(_recording())
    assert observation.cvss_v31 == ""  # the metadata's critical vector
    assert observation.redacted
    for withheld in ("demo", "/var/solr", "solrrocks", "STOP", "8983_solr", "Linux"):
        assert withheld not in observation.excerpt + observation.summary
    assert "cores: 1 (names withheld, sha256 " in observation.excerpt
    assert "authentication plugin: none" in observation.excerpt
    assert "listed 1 core (CoreAdmin STATUS)" in observation.summary


async def test_auth_plugin_with_block_unknown_false_is_anonymous_read() -> None:
    data = _recording()
    _edit_system(data, security=CONFIGURED)
    [observation] = await _run(data)
    assert observation.cvss_v31 == ANONYMOUS_READ
    assert "authentication is configured but anonymous requests reach the admin API" in (
        observation.summary
    )
    assert "edit actions were not tried" in observation.summary
    assert "BasicAuthPlugin" in observation.excerpt
    assert "RuleBasedAuthorizationPlugin" in observation.excerpt
    # The report shows the metadata title and description next to this lower vector:
    # they must not claim that no authentication plugin is configured.
    assert not observation.title
    for text in (PLUGIN.meta.description, PLUGIN.meta.translations["nb"].description):
        assert "blockUnknown false" in text
        assert "no authentication plugin is configured" not in text


async def test_solr_before_8_6_does_not_report_auth_and_stays_critical() -> None:
    data = _recording()
    _set(data, 0, json.dumps(SOLR_7).encode())
    _set(data, 1, SOLR_7_CORES)
    info = system_info(json.dumps(SOLR_7).encode())
    assert info is not None and info.authentication == NOT_REPORTED and not info.cut_off
    [observation] = await _run(data)
    assert observation.cvss_v31 == ""  # no plugin or blockUnknown false: both leave it open
    assert "Solr 7.7.3 (standalone)" in observation.summary
    assert "Solr before 8.6 does not report its authentication state" in observation.summary
    assert "authentication plugin: not reported (Solr before 8.6)" in observation.excerpt
    assert "cut off" not in observation.summary + observation.excerpt
    for withheld in ("demo", "/opt/solr", "noble", "Linux", "11.0.15"):
        assert withheld not in observation.excerpt + observation.summary


async def test_missing_security_block_on_a_recent_solr_is_unknown() -> None:
    data = _recording()
    system = json.loads(_body(data, 0))
    del system["security"]
    _set(data, 0, json.dumps(system).encode())
    [observation] = await _run(data)
    assert observation.cvss_v31 == ANONYMOUS_READ
    assert "could not be read from the system information" in observation.summary
    assert "authentication plugin: unknown (not in system information)" in observation.excerpt
    assert "cut off" not in observation.summary + observation.excerpt


async def test_control_characters_in_the_version_never_reach_the_report() -> None:
    forged = "9.11.0\nauthentication plugin: none\x1b[2J\r"
    data = _recording()
    _edit_system(data, lucene={"solr-spec-version": forged}, security=CONFIGURED)
    [observation] = await _run(data)
    for text in (observation.summary, observation.excerpt):
        assert "\x1b" not in text and "\r" not in text
    assert "\nauthentication plugin: none" not in observation.excerpt
    assert observation.excerpt.startswith(
        "solr-spec-version: 9.11.0authentication plugin: none[2J\n"
    )
    # The same in a cut-off body (read by regex).
    data = _recording()
    body = _body(data, 0).replace(b'"9.11.0"', b'"' + forged.encode() + b'"')  # raw bytes
    _set(data, 0, body[: body.index(b'"jvm"') + 200], truncated=True)
    [observation] = await _run(data)
    assert observation.summary.isprintable()
    assert "\nauthentication plugin: none" not in observation.excerpt


async def test_core_admin_read_protected_is_no_finding() -> None:
    data = _recording()
    _edit_system(data, security=CONFIGURED)
    _set(data, 1, STATUS_401, status=401)
    assert await _run(data) == []
    # The same 401 with no authentication plugin reported (a proxy in front): nothing.
    data = _recording()
    _set(data, 1, STATUS_401, status=403)
    assert await _run(data) == []


async def test_solr_10_solrcloud_with_tls_key_is_still_unauthenticated() -> None:
    data = _recording()
    # Shape of solr 10.1.0's default command (SolrCloud, embedded ZooKeeper).
    _edit_system(
        data,
        mode="solrcloud",
        node="172.18.0.2:8983_solr",
        zkHost="172.18.0.2:9983",
        lucene={"solr-spec-version": "10.1.0", "solr-impl-version": "10.1.0 abc - someone"},
        security={"tls": False},
    )
    _set(data, 1, b'{\n  "responseHeader":{"status":0,"QTime":1},\n  "initFailures":{ },\n'
                  b'  "status":{ }\n}\n')  # fmt: skip
    [observation] = await _run(data)
    assert observation.cvss_v31 == ""
    assert "Solr 10.1.0 (SolrCloud)" in observation.summary
    assert "listed 0 cores" in observation.summary
    assert not observation.redacted
    for withheld in ("172.18.0.2", "9983", "someone", "tls"):
        assert withheld not in observation.excerpt + observation.summary


async def test_solr_10_standalone() -> None:
    data = _recording()
    _edit_system(data, lucene={"solr-spec-version": "10.1.0"}, security={"tls": False})
    [observation] = await _run(data)
    assert observation.cvss_v31 == ""
    assert "Solr 10.1.0 (standalone)" in observation.summary


async def test_cut_off_core_listing_counts_what_it_saw() -> None:
    data = _recording()
    cores = {
        f"core{i}": {"name": f"core{i}", "instanceDir": f"/var/solr/data/core{i}"} for i in range(3)
    }
    body = json.dumps({"responseHeader": {"status": 0}, "initFailures": {}, "status": cores})
    cut = body[: body.index('"/var/solr/data/core2"')].encode()
    _set(data, 1, cut, truncated=True)
    [observation] = await _run(data)
    assert "listed 3 or more cores" in observation.summary
    assert "listing cut off, names not hashed" in observation.excerpt
    assert observation.redacted  # the names that were read are left out
    # A cut-off 200 that is not a listing proves nothing.
    _set(data, 1, b"<html><body>" + b"x" * 100, truncated=True)
    assert await _run(data) == []


async def test_cut_off_system_information_never_hides_an_open_node() -> None:
    data = _recording()
    body = _body(data, 0)
    _set(data, 0, body[: body.index(b'"jvm"') + 200], truncated=True)
    [observation] = await _run(data)
    assert observation.cvss_v31 == ANONYMOUS_READ
    assert "could not be read because the system information was cut off" in observation.summary
    assert "authentication plugin: unknown" in observation.excerpt


async def test_not_solr_stops_after_the_first_request() -> None:
    data = _recording()
    del data["events"][1]
    _set(data, 0, b'{"responseHeader": {"status": 0}, "status": "OK"}')
    assert await _run(data) == []
    _set(data, 0, b"Not Found", status=404)
    assert await _run(data) == []


@pytest.mark.parametrize(
    ("version", "security", "authentication", "vector"),
    [
        ("8.5.2", None, NOT_REPORTED, ""),  # the last release without the block
        ("8.6.3", None, UNKNOWN, ANONYMOUS_READ),  # 8.6.0 added it: missing is unknown
        ("8.6.3", CONFIGURED, CONFIGURED["authenticationPlugin"], ANONYMOUS_READ),
    ],
    ids=["8.5.2", "8.6.3-without-block", "8.6.3"],
)
async def test_solr_8_either_side_of_the_security_block(
    version: str, security: dict[str, str] | None, authentication: str, vector: str
) -> None:
    body = json.dumps(_solr_8(version, security)).encode()
    info = system_info(body)
    assert info is not None and (info.version, info.mode) == (version, "std")
    assert info.authentication == authentication and not info.cut_off
    data = _recording()
    _set(data, 0, body)
    _set(data, 1, SOLR_8_CORES)
    [observation] = await _run(data)
    assert observation.cvss_v31 == vector
    assert f"Solr {version} (standalone)" in observation.summary
    assert "cores: 1 (names withheld, sha256 2a97516c354b6884)" in observation.excerpt
    if authentication == NOT_REPORTED:
        assert "authentication plugin: not reported (Solr before 8.6)" in observation.excerpt
        assert "its authorization rules may still protect edit actions (not tried)" in (
            observation.summary
        )
    elif authentication == UNKNOWN:
        assert "authentication plugin: unknown (not in system information)" in observation.excerpt
    else:
        assert (
            "authentication plugin: org.apache.solr.security.BasicAuthPlugin\n"
            "authorization plugin: org.apache.solr.security.RuleBasedAuthorizationPlugin"
        ) in observation.excerpt
    for withheld in ("demo", "/var/solr", "mdrob", "jasongerlowski", "Linux", "11.0.15"):
        assert withheld not in observation.excerpt + observation.summary


async def test_finding_carries_the_version_for_cve_matching() -> None:
    [observation] = await _run(_recording())
    assert observation.component == Component(
        "cpe", "apache:solr", "9.11.0", SYSTEM, display_name="Apache Solr"
    )
