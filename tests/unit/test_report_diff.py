"""Scan-to-scan diff: coverage rules, ordering and output."""

from __future__ import annotations

import copy
import dataclasses
import inspect
import json
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    CheckRun,
    CheckStatus,
    ComponentSeen,
    Confidence,
    Evidence,
    Finding,
    Matched,
    ProgramSeen,
    Severity,
)
from sussus.matching.eol import PLUGIN_ID as EOL_PLUGIN_ID
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.matching.program_findings import EOL_PLUGIN_ID as PROGRAM_EOL
from sussus.matching.program_findings import NO_UPDATE_PLUGIN_ID as PROGRAM_NO_UPDATE
from sussus.matching.program_findings import OUTDATED_PLUGIN_ID as PROGRAM_OUTDATED
from sussus.matching.program_findings import ProgramsData, program_match
from sussus.matching.windows import EOL_PLUGIN_ID as WINDOWS_EOL
from sussus.matching.windows import KEV_PLUGIN_ID as WINDOWS_KEV
from sussus.matching.windows import NO_SMBV1, OTHER_SERVER, UNNAMED_SERVER
from sussus.matching.windows import VIA_PLUGIN_ID as WINDOWS_VIA
from sussus.matching.windows_gaps import same_program
from sussus.plugins_builtin import couchdb_no_auth
from sussus.report import diff
from sussus.report.diff import (
    Change,
    DiffEntry,
    ScanSnapshot,
    diff_scans,
    diff_to_dict,
    fewer_exploited,
    render_diff_text,
    says_again,
    shown_gone,
)
from sussus.report.html import _detail
from sussus.report.i18n import CATALOGUES, reason_label
from sussus.ssh.inventory import SshHostResult
from sussus.store.db import EngagementStore, ScanRecord, TriageRecord
from sussus.web.intrusive import REMOTE_INCLUDE
from sussus.web.probes import STORED
from sussus.web.submit import CSRF, STORED_XSS
from tests.installed import Entries, program_list, programs_db

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
HOST = "10.0.0.5"


def finding(
    plugin_id: str = "redis-no-auth",
    *,
    host: str = HOST,
    port: int | None = 6379,
    proto: str = "tcp",
    severity: Severity = Severity.HIGH,
    via: str = "",
    title: str = "A finding",
    epss: float | None = None,
    component: str = "",
    summary: str = "seen",
) -> Finding:
    return Finding(
        id=Finding.new_id(host, proto, port, plugin_id),
        host=host,
        port=port,
        proto=proto,
        plugin_id=plugin_id,
        title=title,
        severity=severity,
        severity_source="plugin",
        confidence=Confidence.CONFIRMED,
        evidence=Evidence(summary=summary),
        via=via,
        component=component,
        epss=epss,
        first_seen=NOW,
        last_seen=NOW,
    )


def component(product: str, version: str, port: int, by: str) -> ComponentSeen:
    return ComponentSeen(host=HOST, port=port, product=product, version=version, plugin_id=by)


def run(
    plugin_id: str = "redis-no-auth",
    status: CheckStatus = "ran",
    *,
    port: int | None = 6379,
    detail: str = "",
) -> CheckRun:
    return CheckRun(host=HOST, port=port, plugin_id=plugin_id, status=status, detail=detail)


def host(*ports: int | Service, complete: bool = True, engine: str = "nmap") -> Host:
    return Host(
        address=HOST,
        services=tuple(p if isinstance(p, Service) else Service(port=p) for p in ports),
        complete=complete,
        engine=engine,
    )


def web_service(name: str, *products: str) -> Service:
    """A web server that shows ``products`` ("vendor:product:version") as CPEs."""
    cpes = tuple(f"cpe:2.3:a:{product}:*:*:*:*:*:*:*" for product in products)
    return Service(port=80, name="http", product=name, cpe23=cpes)


def snapshot(
    scan_id: str,
    *,
    findings: list[Finding] | None = None,
    hosts: list[Host] | None = None,
    runs: list[CheckRun] | None = None,
    info: dict[str, Any] | None = None,
    engine: str = "nmap",
    ssh_hosts: dict[str, dict[str, Any]] | None = None,
) -> ScanSnapshot:
    record = ScanRecord(
        id=scan_id,
        engagement_id="eng",
        engagement_sha256="0" * 64,
        operator="tester",
        engine=engine,
        status="completed",
        started_at=f"2026-12-0{1 if scan_id == 'old' else 2}T10:00:00+00:00",
        finished_at=None,
    )
    return ScanSnapshot(
        scan=record,
        info={"checks_enabled": True, "ports": "top-1000"} if info is None else info,
        hosts=[host(6379)] if hosts is None else hosts,
        findings=findings or [],
        check_runs=runs or [],
        ssh_hosts=ssh_hosts or {},
    )


def only(entries: list[DiffEntry]) -> DiffEntry:
    assert len(entries) == 1
    return entries[0]


def gone(old: ScanSnapshot, new: ScanSnapshot) -> DiffEntry:
    return only([e for e in diff_scans(old, new).entries if e.change is not Change.NEW])


class TestCoverageRules:
    def test_check_ran_without_finding_is_closed(self) -> None:
        old = snapshot("old", findings=[finding()])
        entry = gone(old, snapshot("new", runs=[run()]))
        assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")

    def test_pre_schema_2_newer_scan_has_no_check_data(self) -> None:
        old = snapshot("old", findings=[finding()])
        entry = gone(old, snapshot("new", info={}))
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "no_check_data")

    def test_no_checks_scan_is_not_rule_1(self) -> None:
        # ``--no-checks`` sets the key: there is check data, it just says nothing ran.
        old = snapshot("old", findings=[finding()])
        entry = gone(old, snapshot("new", info={"checks_enabled": False, "ports": "top-1000"}))
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "check_not_run")
        assert entry.detail == "no run recorded"

    def test_host_missing(self) -> None:
        old = snapshot("old", findings=[finding()])
        entry = gone(old, snapshot("new", hosts=[], runs=[run()]))
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "host_not_scanned")

    def test_host_incomplete(self) -> None:
        old = snapshot("old", findings=[finding()])
        entry = gone(old, snapshot("new", hosts=[host(complete=False)], runs=[run()]))
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "host_incomplete")

    def test_port_gone_explicit_list_containing_it_is_closed(self) -> None:
        old = snapshot(
            "old", findings=[finding()], info={"checks_enabled": True, "ports": "top-1000"}
        )
        new = snapshot(
            "new",
            hosts=[host(22)],
            info={"checks_enabled": True, "ports": "22,6000-6500"},
            engine="connect",
        )
        entry = gone(old, new)
        assert (entry.change, entry.reason) == (Change.CLOSED, "port_closed")

    def test_port_gone_explicit_list_without_it(self) -> None:
        old = snapshot("old", findings=[finding()], info={"checks_enabled": True, "ports": "6379"})
        new = snapshot("new", hosts=[host(22)], info={"checks_enabled": True, "ports": "22"})
        entry = gone(old, new)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "port_not_in_scan")

    def test_port_gone_top_n_different_engine_is_not_retested(self) -> None:
        old = snapshot("old", findings=[finding()], hosts=[host(6379, engine="nmap")])
        new = snapshot("new", hosts=[host(22, engine="connect")], engine="connect")
        entry = gone(old, new)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "port_not_in_scan")

    def test_port_gone_top_n_host_engine_differs_from_scan_record(self) -> None:
        # A resume can switch to the connect engine under a record that says nmap:
        # the connect top-N is a different list, so 8443 may never have been probed.
        old = snapshot("old", findings=[finding(port=8443)], hosts=[host(8443)])
        new = snapshot("new", hosts=[host(22, engine="connect")], engine="nmap")
        entry = gone(old, new)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "port_not_in_scan")

    def test_port_gone_top_n_old_host_missing_is_not_retested(self) -> None:
        old = snapshot("old", findings=[finding()], hosts=[])
        entry = gone(old, snapshot("new", hosts=[host(22)]))
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "port_not_in_scan")

    def test_port_gone_top_n_same_spec_and_engine_is_closed(self) -> None:
        old = snapshot(
            "old", findings=[finding()], info={"checks_enabled": True, "ports": "top-1000"}
        )
        new = snapshot(
            "new", hosts=[host(22)], info={"checks_enabled": True, "ports": " TOP-1000 "}
        )
        entry = gone(old, new)
        assert (entry.change, entry.reason) == (Change.CLOSED, "port_closed")

    def test_port_gone_that_the_numbers_of_a_top_list_contain_is_closed(self) -> None:
        """A quick scan after a full one: Nmap said which ports top-1000 stood for."""
        old = snapshot(
            "old", findings=[finding()], info={"checks_enabled": True, "ports": "1-65535"}
        )
        info = {"checks_enabled": True, "ports": "top-1000", "port_numbers": {"nmap": "1,3-4,6379"}}
        entry = gone(old, snapshot("new", hosts=[host(22)], info=info))
        assert (entry.change, entry.reason) == (Change.CLOSED, "port_closed")
        for other in ({"nmap": "1,3-4"}, {"connect": "6379"}, {"nmap": "x"}, "6379", None):
            entry = gone(
                old, snapshot("new", hosts=[host(22)], info=info | {"port_numbers": other})
            )
            assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "port_not_in_scan")

    def test_the_same_words_can_stand_for_another_list(self) -> None:
        """The ports of ``+checks`` follow the checks, and Nmap's list its version."""
        for words, numbers in (
            ("top-1000+checks", None),
            ("top-1000+checks", {"nmap": "1,3-4"}),
            ("top-1000", {"nmap": "1,3-4"}),
        ):
            info = {"checks_enabled": True, "ports": words, "port_numbers": numbers}
            old = snapshot("old", findings=[finding()], info=info)
            entry = gone(old, snapshot("new", hosts=[host(22)], info=info))
            assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "port_not_in_scan")

    def test_port_gone_without_port_info_is_not_retested(self) -> None:
        old = snapshot("old", findings=[finding()], info={"checks_enabled": True})
        new = snapshot("new", hosts=[host(22)], info={"checks_enabled": True})
        entry = gone(old, new)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "port_not_in_scan")

    def test_port_gone_with_garbage_port_info_is_not_retested(self) -> None:
        old = snapshot("old", findings=[finding()], info={"checks_enabled": True, "ports": "x"})
        new = snapshot("new", hosts=[host(22)], info={"checks_enabled": True, "ports": "x"})
        entry = gone(old, new)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "port_not_in_scan")

    def test_udp_port_in_explicit_tcp_list_is_not_closed(self) -> None:
        old = snapshot("old", findings=[finding(proto="udp", port=161)], info={"ports": "top-10"})
        new = snapshot("new", hosts=[host(22)], info={"checks_enabled": True, "ports": "161"})
        entry = gone(old, new)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "port_not_in_scan")

    def test_a_udp_port_is_closed_only_when_udp_was_scanned(self) -> None:
        """The same port list with root and without: the second scan sent no UDP."""
        found = finding("nfs-exports", proto="udp", port=111)
        old = snapshot("old", findings=[found], hosts=[host(Service(port=111, proto="udp"))])
        entry = gone(old, snapshot("new", hosts=[host(22)]))
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "port_not_in_scan")
        scanned = host(22).model_copy(update={"udp_ports": (53, 111)})
        entry = gone(old, snapshot("new", hosts=[scanned]))
        assert (entry.change, entry.reason) == (Change.CLOSED, "port_closed")

    def test_tls_seen_differently_is_not_closed(self) -> None:
        # Nmap saw TLS on 443; the connect engine did not, so the web check spoke
        # plain HTTP to a TLS port and "ran" without seeing anything.
        old = snapshot(
            "old",
            findings=[finding("http-exposed-git", port=443)],
            hosts=[host(Service(port=443, name="http", tls=True))],
        )
        new = snapshot(
            "new",
            hosts=[host(Service(port=443, name="https", tls=False), engine="connect")],
            runs=[run("http-exposed-git", port=443)],
        )
        entry = gone(old, new)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "service_differs")
        assert entry.detail == "tls True -> False"

    def test_connect_rescan_with_nse_check_not_run(self) -> None:
        old = snapshot("old", findings=[finding("ssl-heartbleed", port=6379)])
        new = snapshot(
            "new",
            hosts=[host(6379, engine="connect")],
            runs=[run("ssl-heartbleed", "not_run", detail="needs Nmap")],
            engine="connect",
        )
        entry = gone(old, new)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "check_not_run")
        assert entry.detail == "not_run: needs Nmap"

    def test_check_error_without_detail(self) -> None:
        old = snapshot("old", findings=[finding()])
        entry = gone(old, snapshot("new", runs=[run(status="no_result")]))
        assert (entry.reason, entry.detail) == ("check_not_run", "no_result")

    def test_via_check_not_run(self) -> None:
        f = finding("js-library-vuln", port=6379, via="http-js-libraries")
        old = snapshot("old", findings=[f])
        runs = [run("js-library-vuln"), run("http-js-libraries", "error", detail="timeout")]
        entry = gone(old, snapshot("new", runs=runs))
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "check_not_run")
        assert entry.detail == "http-js-libraries: error: timeout"
        entry = gone(old, snapshot("new", runs=runs[:1]))
        assert entry.detail == "http-js-libraries: no run recorded"

    def test_via_check_ran_is_closed(self) -> None:
        f = finding("js-library-vuln", port=6379, via="http-js-libraries")
        runs = [run("js-library-vuln"), run("http-js-libraries")]
        entry = gone(snapshot("old", findings=[f]), snapshot("new", runs=runs))
        assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")

    @pytest.mark.parametrize(("before", "after"), [(445, 139), (139, 445)])
    def test_per_host_check_still_reporting_on_another_port_is_not_closed(
        self, before: int, after: int
    ) -> None:
        # The SMB check now answers on another port, and only records "ran" on the first.
        old = snapshot(
            "old", findings=[finding("smbv1-enabled", port=before)], hosts=[host(before)]
        )
        runs = [
            run("smbv1-enabled", port=after),
            run("smbv1-enabled", port=before, detail=f"answered for the host on port {after}"),
        ]
        moved = finding("smbv1-enabled", port=after)
        new = snapshot("new", findings=[moved], hosts=[host(139, 445)], runs=runs)
        result = diff_scans(old, new)
        assert only(result.of(Change.NEW)).finding is moved
        entry = only(result.of(Change.NOT_RETESTED))
        assert (entry.reason, entry.detail) == (
            "check_not_run",
            f"answered for the host on port {after}, still reported there",
        )
        assert result.of(Change.CLOSED) == []

    def test_per_host_check_silent_on_another_port_is_closed(self) -> None:
        old = snapshot("old", findings=[finding("smbv1-enabled", port=445)], hosts=[host(445)])
        runs = [
            run("smbv1-enabled", port=139),
            run("smbv1-enabled", port=445, detail="answered for the host on port 139"),
        ]
        entry = gone(old, snapshot("new", hosts=[host(139, 445)], runs=runs))
        assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")

    def test_same_check_on_another_port_does_not_block_a_port_specific_close(self) -> None:
        old = snapshot("old", findings=[finding("http-exposed-git", port=80)], hosts=[host(80)])
        still = finding("http-exposed-git", port=8080)
        runs = [run("http-exposed-git", port=80), run("http-exposed-git", port=8080)]
        new = snapshot("new", findings=[still], hosts=[host(80, 8080)], runs=runs)
        entry = gone(old, new)
        assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")

    def test_version_match_without_a_detected_version_is_not_retested(self) -> None:
        unversioned = "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
        for plugin_id in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID):
            old = snapshot("old", findings=[finding(plugin_id, port=443)], hosts=[host(443)])
            for service in (Service(port=443), Service(port=443, cpe23=(unversioned,))):
                new = snapshot("new", hosts=[host(service)], runs=[run(plugin_id, port=443)])
                entry = gone(old, new)
                assert (entry.change, entry.reason, entry.detail) == (
                    Change.NOT_RETESTED,
                    "check_not_run",
                    "no version detected",
                ), (plugin_id, service)

    def test_version_match_with_a_detected_version_is_closed(self) -> None:
        versioned = Service(port=443, cpe23=("cpe:2.3:a:apache:http_server:2.4.62:*:*:*:*:*:*:*",))
        for plugin_id in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID):
            old = snapshot("old", findings=[finding(plugin_id, port=443)], hosts=[host(443)])
            new = snapshot("new", hosts=[host(versioned)], runs=[run(plugin_id, port=443)])
            entry = gone(old, new)
            assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran"), plugin_id

    def test_component_match_closes_on_the_via_check_without_a_service_version(self) -> None:
        # The via check reported again (with its component): this match is gone.
        f = finding(MATCH_PLUGIN_ID, port=443, via="http-js-libraries")
        runs = [run(MATCH_PLUGIN_ID, port=443), run("http-js-libraries", port=443)]
        seen = finding("http-js-libraries", port=443)
        new = snapshot("new", findings=[seen], hosts=[host(443)], runs=runs)
        entry = gone(snapshot("old", findings=[f], hosts=[host(443)]), new)
        assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")

    def test_component_match_stays_open_when_the_via_check_reported_nothing(self) -> None:
        # CouchDB 2.3.1 after an admin was added: couchdb-no-auth still reads the
        # version but reports nothing, so its component was never matched again.
        # The unauthenticated RCE CVE-2022-24706 must not read as closed.
        for plugin_id in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID):
            f = finding(plugin_id, port=5984, via="couchdb-no-auth")
            runs = [run(plugin_id, port=5984), run("couchdb-no-auth", port=5984)]
            other = finding("couchdb-no-auth", port=6984)  # another port does not count
            new = snapshot("new", findings=[other], hosts=[host(5984, 6984)], runs=runs)
            entry = gone(snapshot("old", findings=[f], hosts=[host(5984, 6984)]), new)
            assert (entry.change, entry.reason, entry.detail) == (
                Change.NOT_RETESTED,
                "check_not_run",
                "couchdb-no-auth: no version reported",
            ), plugin_id

    def test_component_match_closes_when_the_page_drops_the_library(self) -> None:
        # web-js-libraries reports the libraries it recognises on a start page
        # answering 200: run and silent normally means the site removed
        # jQuery 1.x, so its CVEs are closed (a non-200 start page too: accepted).
        for plugin_id in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID):
            f = finding(plugin_id, port=80, via="web-js-libraries")
            runs = [run(plugin_id, port=80), run("web-js-libraries", port=80)]
            new = snapshot("new", hosts=[host(80)], runs=runs)
            entry = gone(snapshot("old", findings=[f], hosts=[host(80)]), new)
            assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran"), plugin_id

    def test_component_match_stays_open_when_the_version_claim_is_hidden(self) -> None:
        # web-app-versions silent: the generator tag or X-Powered-By header may
        # just be hidden, which does not patch the software.
        f = finding(MATCH_PLUGIN_ID, port=80, via="web-app-versions")
        runs = [run(MATCH_PLUGIN_ID, port=80), run("web-app-versions", port=80)]
        new = snapshot("new", hosts=[host(80)], runs=runs)
        entry = gone(snapshot("old", findings=[f], hosts=[host(80)]), new)
        assert (entry.change, entry.reason, entry.detail) == (
            Change.NOT_RETESTED,
            "check_not_run",
            "web-app-versions: no version reported",
        )

    def test_a_component_match_needs_the_same_product_read_again(self) -> None:
        """PHP hidden with expose_php=Off, WordPress still in the generator tag: the check
        read a version, and not PHP's."""
        php, wordpress = "php:php", "wordpress:wordpress"
        runs = [run(MATCH_PLUGIN_ID, port=80), run("web-app-versions", port=80)]
        old_match = finding(MATCH_PLUGIN_ID, port=80, via="web-app-versions")
        for seen, was, reason, detail in (
            (wordpress, php, "check_not_run", "web-app-versions: no version of php:php read"),
            (php, php, "check_ran", ""),
            (wordpress, "", "check_ran", ""),  # from before the component was stored
        ):
            f = old_match.model_copy(update={"component": was})
            claim = finding("web-app-versions", port=80).model_copy(update={"component": seen})
            new = snapshot("new", findings=[claim], hosts=[host(80)], runs=runs)
            new.components.append(component(seen, "8.3.1", 80, "web-app-versions"))
            entry = gone(snapshot("old", findings=[f], hosts=[host(80)]), new)
            assert (entry.reason, entry.detail) == (reason, detail)

    @pytest.mark.parametrize(
        ("before", "after", "reason", "detail"),
        [
            ("2.4.48", "2.4", "check_not_run", "less of the version seen: 2.4.48 -> 2.4"),
            ("2.4.48", "2", "check_not_run", "less of the version seen: 2.4.48 -> 2"),
            ("2.4.48", "2.4.62", "check_ran", ""),
            ("2.4.48", "2.4.4", "check_ran", ""),  # not a shorter spelling of 2.4.48
            ("2.4", "2.4.62", "check_ran", ""),
        ],
    )
    def test_a_shorter_version_is_no_upgrade(
        self, before: str, after: str, reason: str, detail: str
    ) -> None:
        """``ServerTokens Minor``: "Apache/2.4" is in no range NVD lists."""

        def httpd(version: str, product: str = "apache:http_server") -> Host:
            return host(web_service(product, f"{product}:{version}"))

        f = finding(MATCH_PLUGIN_ID, port=80)
        runs = [run(MATCH_PLUGIN_ID, port=80)]
        old = snapshot("old", findings=[f], hosts=[httpd(before)])
        entry = gone(old, snapshot("new", hosts=[httpd(after)], runs=runs))
        assert (entry.reason, entry.detail) == (reason, detail)
        other = snapshot("new", hosts=[httpd("2", "f5:nginx")], runs=runs)
        assert gone(old, other).reason == "check_ran"  # another product took the port

    @pytest.mark.parametrize(
        ("about", "after", "reason", "detail"),
        [
            # What Nmap 7.94 reports for "Apache", "Apache/2.4" and nothing, with
            # "X-Powered-By: PHP/8.2.7" as before.
            ("apache:http_server", "httpd php:php:8.2.7", "check_not_run", "no version of {} seen"),
            ("apache:http_server", "httpd php:php:2.4", "check_not_run", "no version of {} seen"),
            ("apache:http_server", " php:php:8.2.7", "check_not_run", "no version of {} seen"),
            ("", "httpd php:php:8.2.7", "check_not_run", "no version of apache:http_server seen"),
            ("php:php", "httpd php:php:8.2.9", "check_ran", ""),
            ("php:php", "httpd php:php:9", "check_ran", ""),
            (
                "php:php",
                "httpd php:php:2.4",  # Apache's version in PHP's place
                "check_not_run",
                "less of the version seen: 8.2.7 -> 2.4",
            ),
            # The header is gone, or PHP is: Sussus cannot tell.
            (
                "php:php",
                "httpd apache:http_server:2.4.62",
                "check_not_run",
                "no version of {} seen",
            ),
            ("php:php", "nginx f5:nginx:1.27.5", "check_not_run", "no version of {} seen"),
            ("apache:http_server", "nginx f5:nginx:1.27.5", "check_ran", ""),
        ],
    )
    def test_one_product_of_a_service_does_not_speak_for_another(
        self, about: str, after: str, reason: str, detail: str
    ) -> None:
        f = finding(MATCH_PLUGIN_ID, port=80, component=about)
        runs = [run(MATCH_PLUGIN_ID, port=80)]
        before = web_service("httpd", "apache:http_server:2.4.49", "php:php:8.2.7")
        old = snapshot("old", findings=[f], hosts=[host(before)])
        name, _, cpe = after.partition(" ")
        entry = gone(old, snapshot("new", hosts=[host(web_service(name, cpe))], runs=runs))
        assert (entry.reason, entry.detail) == (reason, detail.format(about))

    @pytest.mark.parametrize(
        ("check", "had", "has", "missing"),
        [
            (EOL_PLUGIN_ID, "eol nvd", "nvd", "eol"),
            (EOL_PLUGIN_ID, "eol nvd", "eol", ""),
            (MATCH_PLUGIN_ID, "cvelist kev nvd osv", "cvelist kev", "nvd, osv"),
            (MATCH_PLUGIN_ID, "nvd", "nvd osv", ""),
            (MATCH_PLUGIN_ID, "nvd eol", "nvd", ""),
            (MATCH_PLUGIN_ID, "?", "kev", ""),  # the older scan did not say
            (MATCH_PLUGIN_ID, "nvd", "?", ""),  # nor the newer
            (WINDOWS_KEV, "kev nvd", "nvd", "kev"),
            (WINDOWS_KEV, "kev nvd", "kev", "nvd"),
            (WINDOWS_EOL, "eol", "kev", "eol"),
        ],
    )
    def test_a_database_without_the_source_closes_nothing(
        self, check: str, had: str, has: str, missing: str
    ) -> None:
        def info(sources: str) -> dict[str, Any]:
            base: dict[str, Any] = {"checks_enabled": True, "ports": "top-1000"}
            if sources == "?":
                return base
            states = [
                {"source": s, "last_success": "2026-12-01T00:00:00+00:00", "records": 1}
                for s in sources.split()
            ]
            # A source that was never synced is listed too.
            return base | {"vulndb": [*states, {"source": "epss", "last_success": None}]}

        via = WINDOWS_VIA if check.startswith("windows") else ""
        cpe = "cpe:2.3:a:apache:http_server:2.4.62:*:*:*:*:*:*:*"
        hosts = [host(Service(port=80, name="http", cpe23=(cpe,)))]
        runs = [run(p, port=80) for p in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID, WINDOWS_VIA)]
        old = snapshot("old", findings=[finding(check, port=80, via=via)], info=info(had))
        seen = [finding(WINDOWS_VIA, port=80)]
        new = snapshot("new", findings=seen, hosts=hosts, runs=runs, info=info(has))
        [entry] = [e for e in diff_scans(old, new).entries if e.change is not Change.NEW]
        assert entry.reason == ("no_database" if missing else "check_ran")
        assert entry.detail == missing

    def test_an_older_copy_of_the_database_closes_nothing(self) -> None:
        def info(**synced: str) -> dict[str, Any]:
            states = [
                {"source": s, "last_success": f"{at}T00:00:00+00:00"} for s, at in synced.items()
            ]
            return {"checks_enabled": True, "ports": "top-1000", "vulndb": states}

        f = finding(MATCH_PLUGIN_ID, port=80)
        hosts = [host(web_service("httpd", "apache:http_server:2.4.62"))]
        runs = [run(MATCH_PLUGIN_ID, port=80)]
        old = snapshot("old", findings=[f], info=info(nvd="2026-12-01", eol="2026-12-01"))
        for new, reason, detail in (
            (
                info(nvd="2026-06-01"),
                "no_database",
                "nvd from 2026-06-01, the older scan's from 2026-12-01",
            ),
            (info(nvd="2026-12-01", eol="2026-06-01"), "check_ran", ""),  # eol is not its source
            (info(nvd="2026-12-20"), "check_ran", ""),
        ):
            entry = gone(old, snapshot("new", hosts=hosts, runs=runs, info=new))
            assert (entry.reason, entry.detail) == (reason, detail)

    def test_an_openssh_server_is_judged_by_its_own_version(self) -> None:
        """Microsoft's data only names its flaws: without it an old server is found too."""

        def scan(name: str, synced: str, *found: Finding) -> ScanSnapshot:
            source, _, day = synced.partition(" ")
            state = {"source": source, "last_success": f"{day}T00:00:00+00:00"}
            info = {"checks_enabled": True, "ports": "top-1000", "vulndb": [state]}
            return snapshot(name, findings=list(found), hosts=[host(22)], runs=runs, info=info)

        check = "windows-openssh-outdated"
        f, runs = finding(check, port=22), [run(check, port=22)]
        for before in ("msrc 2026-12-20", "nvd 2026-12-20"):
            old = scan("old", before, f)
            for after in ("msrc 2026-12-21", "msrc 2026-12-01", "nvd 2026-12-21"):
                now = scan("new", after)
                entry = gone(old, now)
                assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")
                assert shown_gone(f, old, now)

    def test_looking_back_the_age_of_the_data_says_nothing(self) -> None:
        """An earlier scan's data is always older than the scan's that asks."""

        def scan(name: str, day: str, *found: Finding) -> ScanSnapshot:
            state = {"source": "debian", "last_success": f"{day}T00:00:00+00:00"}
            info = {"checks_enabled": True, "ports": "top-1000", "vulndb": [state]}
            record = ssh_record() | {"matching": {"release": "debian:12", "data": True}}
            return snapshot(
                name, findings=list(found), hosts=[host(22)], ssh_hosts={HOST: record}, info=info
            )

        f = finding("ssh-package-update", port=None, via="ssh:dpkg")
        now, earlier = scan("new", "2026-12-20", f), scan("old", "2026-12-01")
        assert shown_gone(f, now, earlier)
        assert gone(now, earlier).reason == "no_database"  # the other way round it does

    def test_a_component_is_judged_by_the_database_its_check_had(self) -> None:
        """An interrupted scan without a database, then ``db sync`` and a resume."""
        when = "2026-12-01T00:00:00+00:00"
        base: dict[str, Any] = {"checks_enabled": True, "ports": "top-1000"}
        base["vulndb"] = [{"source": "eol", "last_success": when}]
        check, php = "web-app-versions", "php:php"
        f = finding(EOL_PLUGIN_ID, port=80, via=check, component=php)
        hosts = [host(web_service("httpd", "apache:http_server:2.4.62"))]
        runs = [run(p, port=80) for p in (EOL_PLUGIN_ID, check)]
        seen = [finding(check, port=80, component=php)]
        old = snapshot("old", findings=[f], info=base)
        for during, reason in (
            ({}, "no_database"),
            ({"eol": when}, "check_ran"),
            (None, "check_ran"),
        ):
            info = base if during is None else base | {"component_sources": during}
            new = snapshot("new", findings=seen, hosts=hosts, runs=runs, info=info)
            new.components.append(component(php, "8.3.1", 80, check))
            [entry] = [e for e in diff_scans(old, new).entries if e.change is not Change.NEW]
            assert entry.reason == reason, during

    def test_a_closed_database_list_does_not_close_an_open_couchdb_database(self) -> None:
        assert couchdb_no_auth.OPEN_TITLES == diff._COUCHDB_OPEN_TITLES
        assert couchdb_no_auth.LIST_CLOSED == diff._COUCHDB_LIST_CLOSED
        check = "couchdb-no-auth"
        closed = [run(check, port=5984, detail=couchdb_no_auth.LIST_CLOSED)]
        for title, runs, reason in (
            (couchdb_no_auth.OPEN_TITLES[0], closed, "check_not_run"),
            (couchdb_no_auth.OPEN_TITLES[1], closed, "check_not_run"),
            (couchdb_no_auth.OPEN_TITLES[0], [run(check, port=5984)], "check_ran"),
            ("CouchDB without an administrator", closed, "check_ran"),
        ):
            f = finding(check, port=5984, title=title)
            new = snapshot("new", hosts=[host(5984)], runs=runs)
            entry = gone(snapshot("old", findings=[f], hosts=[host(5984)]), new)
            assert (entry.reason, entry.detail) == (
                reason, runs[0].detail if reason == "check_not_run" else "",
            ), title  # fmt: skip

    @pytest.mark.parametrize(
        ("seen", "reason"),
        [
            ([("grafana:grafana", "10.1.0", 3000, "web-product")], "check_ran"),
            # Another check read it: the version was still matched again.
            ([("grafana:grafana", "10.1.0", 3000, "web-app-versions")], "check_ran"),
            # Recognised, but it no longer tells its version.
            ([("grafana:grafana", "", 3000, "web-product")], "check_not_run"),
            # Two sites on the port, and one of them hides its version.
            (
                [
                    ("grafana:grafana", "", 3000, "web-product"),
                    ("grafana:grafana", "11.6.0", 3000, "web-product"),
                ],
                "check_not_run",
            ),
            # Another check read what web-product could not.
            (
                [
                    ("grafana:grafana", "", 3000, "web-product"),
                    ("grafana:grafana", "10.1.0", 3000, "web-app-versions"),
                ],
                "check_ran",
            ),
            # Another program, or the program on another port.
            ([("gitea:gitea", "1.20.0", 3000, "web-product")], "check_not_run"),
            ([("grafana:grafana", "10.1.0", 3001, "web-product")], "check_not_run"),
            ([], "check_not_run"),
        ],
    )
    def test_a_program_match_closes_only_when_its_version_was_read_again(
        self, seen: list[tuple[str, str, int, str]], reason: str
    ) -> None:
        for plugin_id in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID):
            f = finding(plugin_id, port=3000, via="web-product", component="grafana:grafana")
            runs = [run(plugin_id, port=3000), run("web-product", port=3000)]
            # web-product reported something: that alone says nothing of the version.
            info = finding("web-product", port=3000)
            new = snapshot("new", findings=[info], hosts=[host(3000, 3001)], runs=runs)
            new.components.extend(component(*one) for one in seen)
            entry = gone(snapshot("old", findings=[f], hosts=[host(3000)]), new)
            assert entry.reason == reason, plugin_id
            assert (entry.change is Change.CLOSED) == (reason == "check_ran")
            if reason == "check_not_run":
                assert entry.detail == "web-product: no version of grafana:grafana read"

    def test_a_library_gone_from_the_page_still_closes_its_matches(self) -> None:
        f = finding(MATCH_PLUGIN_ID, port=80, via="web-js-libraries", component="npm:jquery")
        runs = [run(MATCH_PLUGIN_ID, port=80), run("web-js-libraries", port=80)]
        new = snapshot("new", hosts=[host(80)], runs=runs)
        entry = gone(snapshot("old", findings=[f], hosts=[host(80)]), new)
        assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")

    def test_portless_finding_matches_portless_run(self) -> None:
        old = snapshot("old", findings=[finding("icmp-timestamp", port=None)])
        entry = gone(old, snapshot("new", runs=[run("icmp-timestamp", port=None)]))
        assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")
        entry = gone(old, snapshot("new", runs=[run("icmp-timestamp", port=6379)]))
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "check_not_run")


class TestEntries:
    def test_unchanged_and_new(self) -> None:
        before = finding(severity=Severity.MEDIUM)
        after = finding(severity=Severity.CRITICAL)
        extra = finding("ftp-anonymous", port=21)
        result = diff_scans(
            snapshot("old", findings=[before]), snapshot("new", findings=[after, extra])
        )
        unchanged = only(result.of(Change.UNCHANGED))
        assert unchanged.finding is after
        assert unchanged.previous is before
        assert only(result.of(Change.NEW)).finding is extra

    def test_ordering(self) -> None:
        low_new = finding("a-new", port=1, severity=Severity.LOW)
        high_new = finding("b-new", port=2, severity=Severity.CRITICAL)
        closed = finding("c-closed", port=6379)
        retested = finding("d-retest", port=6379)
        same = finding("e-same", port=6379)
        old = snapshot("old", findings=[same, retested, closed])
        new = snapshot("new", findings=[low_new, same, high_new], runs=[run("c-closed")])
        result = diff_scans(old, new)
        assert [e.finding.plugin_id for e in result.entries] == [
            "b-new",
            "a-new",
            "c-closed",
            "d-retest",
            "e-same",
        ]
        assert [e.change for e in result.entries] == [
            Change.NEW,
            Change.NEW,
            Change.CLOSED,
            Change.NOT_RETESTED,
            Change.UNCHANGED,
        ]

    def test_from_store(self, tmp_path: Path) -> None:
        store = EngagementStore(tmp_path / "engagement.sqlite")
        try:
            ids = []
            for _ in range(2):
                scan_id = store.create_scan(
                    engagement_id="eng", engagement_sha256="0" * 64, operator="t", engine="nmap"
                )
                store.update_scan_info(scan_id, checks_enabled=True, ports="top-1000")
                store.save_host(scan_id, host(6379))
                ids.append(scan_id)
            store.save_findings(ids[0], [finding(), finding("icmp-timestamp", port=None)])
            store.save_check_runs(ids[1], [run(), run("icmp-timestamp", "not_run", port=None)])
            part = ComponentSeen(host=HOST, port=80, product="a:b", version="1", plugin_id="p")
            store.save_components(ids[1], [part])
            assert ScanSnapshot.from_store(store, ids[1]).components == [part]
            result = diff_scans(
                ScanSnapshot.from_store(store, ids[0]), ScanSnapshot.from_store(store, ids[1])
            )
        finally:
            store.close()
        assert result.old.id == ids[0]
        assert {(e.finding.plugin_id, e.change, e.reason) for e in result.entries} == {
            ("redis-no-auth", Change.CLOSED, "check_ran"),
            ("icmp-timestamp", Change.NOT_RETESTED, "check_not_run"),
        }


class TestOutput:
    def result(self) -> Any:
        hostile = finding(
            "evil", port=6379, title="Banner \x1b[2J\x1b]0;pwned\x07 \x9bok\n" + "x" * 80
        )
        before = finding(severity=Severity.MEDIUM)
        after = finding(severity=Severity.HIGH)
        gone_one = finding("ssl-heartbleed", port=6379)
        old = snapshot("old", findings=[before, gone_one])
        new = snapshot(
            "new",
            findings=[after, hostile],
            runs=[run("ssl-heartbleed", "not_run", detail="needs \x1b[31mNmap")],
        )
        return diff_scans(old, new)

    def test_render_text(self) -> None:
        text = render_diff_text(self.result())
        assert "\x1b" not in text
        assert "\x07" not in text
        assert "\x9b" not in text
        assert "Old scan old" in text
        assert "New scan new" in text
        assert "engine nmap" in text
        assert "New:           1" in text
        assert "Not re-tested: 1" in text
        assert "check did not run or could not tell (not_run: needs [31mNmap)" in text
        assert "severity changed: medium -> high\n" in text  # same source: no rating line
        title_line = next(line for line in text.splitlines() if " evil " in line)
        assert title_line.endswith("...")
        assert "Banner [2J]0;pwned ok" in title_line
        assert "10.0.0.5:6379/tcp" in text

    def test_a_rating_from_another_source_is_named(self) -> None:
        # print-spooler-running is High on a domain controller only when 88 and LDAP were
        # scanned; a later scan without those ports rates it as the check does.
        rated = finding("print-spooler-running", port=135).model_copy(
            update={"severity_source": "plugin print-spooler-running; High on a domain controller"}
        )
        plain = rated.model_copy(
            update={"severity": Severity.MEDIUM,
                    "severity_source": "plugin print-spooler-running (CVSS 3.1)"}
        )  # fmt: skip
        text = render_diff_text(
            diff_scans(snapshot("old", findings=[rated]), snapshot("new", findings=[plain]))
        )
        assert (
            "severity changed: high -> medium (rated by plugin print-spooler-running; High on "
            "a domain controller -> plugin print-spooler-running (CVSS 3.1))"
        ) in text

    def test_dict_is_json_native(self) -> None:
        data = diff_to_dict(self.result())
        assert json.loads(json.dumps(data)) == data
        assert data["counts"] == {"new": 1, "closed": 0, "not_retested": 1, "unchanged": 1}
        assert data["old"]["id"] == "old"
        by_change = {e["change"]: e for e in data["entries"]}
        assert by_change["unchanged"]["previous_severity"] == "medium"
        assert by_change["unchanged"]["severity"] == "high"
        assert by_change["new"]["previous_severity"] is None
        assert by_change["not_retested"]["reason"] == "check_not_run"
        assert set(by_change["new"]) == {
            "change",
            "finding_id",
            "host",
            "port",
            "proto",
            "sites",
            "plugin_id",
            "title",
            "severity",
            "previous_severity",
            "reason",
            "detail",
            "told_at",
            "triage",
        }


# -- web findings (rule 0) ------------------------------------------------------------------

WEB_TARGET = "https://app.lab.test/shop/"
PAGE = "https://app.lab.test/shop/login"


def web_finding(plugin_id: str = "web-form-no-csrf-token") -> Finding:
    return finding(plugin_id, port=443, title="Form without an anti-CSRF token").model_copy(
        update={"web_target": WEB_TARGET, "location": PAGE}
    )


def web_scan(
    scan_id: str,
    *,
    findings: list[Finding] | None = None,
    checks: dict[str, str] | None = None,
    pages: tuple[str, ...] = (PAGE,),
    crawled: bool = True,
) -> ScanSnapshot:
    base = snapshot(scan_id, findings=findings, hosts=[], runs=[])
    if not crawled:
        return base
    summary = {"label": WEB_TARGET, "checks": checks or {"web-form-no-csrf-token": "ran"}}
    return ScanSnapshot(
        scan=base.scan,
        info=base.info,
        hosts=base.hosts,
        findings=base.findings,
        check_runs=base.check_runs,
        web_targets={WEB_TARGET: summary},
        web_pages={WEB_TARGET: frozenset(pages)},
    )


def _web_entry(new: ScanSnapshot) -> DiffEntry:
    (entry,) = diff_scans(web_scan("old", findings=[web_finding()]), new).entries
    return entry


def test_web_finding_closes_when_page_crawled_and_check_ran() -> None:
    # The host is not among the new scan's hosts: rule 0 decides, not rule 2.
    entry = _web_entry(web_scan("new"))
    assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")


def test_web_finding_not_retested_without_the_target() -> None:
    entry = _web_entry(web_scan("new", crawled=False))
    assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "web_target_not_scanned")


def test_web_finding_not_retested_when_the_page_was_not_crawled() -> None:
    entry = _web_entry(web_scan("new", pages=("https://app.lab.test/shop/",)))
    assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "page_not_crawled")


def test_web_finding_not_retested_when_the_check_failed() -> None:
    entry = _web_entry(web_scan("new", checks={"web-form-no-csrf-token": "error: KeyError"}))
    assert (entry.change, entry.reason, entry.detail) == (
        Change.NOT_RETESTED,
        "check_not_run",
        "error: KeyError",
    )


def test_web_finding_unchanged_and_shown_by_page() -> None:
    result = diff_scans(
        web_scan("old", findings=[web_finding()]), web_scan("new", findings=[web_finding()])
    )
    assert [e.change for e in result.entries] == [Change.UNCHANGED]
    assert PAGE in render_diff_text(result)


def test_web_snapshot_from_store(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(engagement_id="E", engagement_sha256="a", operator="o", engine="x")
    page = {"url": PAGE, "depth": 1, "status": 200, "content_type": "text/html", "sha256": "x"}
    store.save_web_target(scan, WEB_TARGET, {"label": WEB_TARGET, "checks": {}}, [page])
    snap = ScanSnapshot.from_store(store, scan)
    assert snap.web_pages == {WEB_TARGET: frozenset({PAGE})}
    assert snap.web_targets[WEB_TARGET]["checks"] == {}


@pytest.mark.parametrize(
    ("status", "stopped", "crawled"),
    [
        (200, "", True),
        (404, "", True),
        (500, "", True),  # the application's own error
        (302, "", True),
        (401, "", True),  # a page that asks for a login now
        (0, "", False),
        *[(status, "", False) for status in (429, 502, 503, 504)],
        (302, "session_ended", False),
        (401, "session_ended", False),
        (200, "session_ended", True),  # crawled before the session ended
    ],
)
def test_a_page_the_application_did_not_answer_was_not_crawled(
    tmp_path: Path, status: int, stopped: str, crawled: bool
) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(engagement_id="E", engagement_sha256="a", operator="o", engine="x")
    page = {"url": PAGE, "depth": 1, "status": status, "content_type": "", "sha256": "x"}
    summary: dict[str, object] = {"label": WEB_TARGET, "checks": {}, "stopped": stopped}
    store.save_web_target(scan, WEB_TARGET, summary, [page])
    snap = ScanSnapshot.from_store(store, scan)
    assert snap.web_pages == {WEB_TARGET: frozenset({PAGE} if crawled else ())}
    assert snap.web_unanswered == {WEB_TARGET: frozenset(() if crawled else {PAGE})}
    # Another page with the same masked URL was answered: which of them had the finding?
    both = [page | {"status": 200}, page]
    store.save_web_target(scan, WEB_TARGET, summary, both)
    assert (PAGE in ScanSnapshot.from_store(store, scan).web_pages[WEB_TARGET]) == crawled


def _probe_entry(probed: list[str] | None, *, pages: tuple[str, ...] = ()) -> DiffEntry:
    probe = web_finding("web-xss-reflected").model_copy(
        update={"location": "https://app.lab.test/shop/search?q=<5>", "parameter": "q"}
    )
    new = web_scan("new", checks={"web-xss-reflected": "ran"}, pages=pages)
    if probed is not None:
        new.web_targets[WEB_TARGET]["probes"] = {"probed": probed}
    (entry,) = diff_scans(web_scan("old", findings=[probe]), new).entries
    return entry


def test_probe_finding_closes_only_when_its_parameter_was_probed_again() -> None:
    # The page itself need not be crawled again: the parameter's probes decide.
    entry = _probe_entry(["/shop/search?q"])
    assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")
    for probed in (["/shop/search?other"], [], None):
        entry = _probe_entry(probed, pages=("https://app.lab.test/shop/search?q=<5>",))
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "parameter_not_probed")


def test_a_parameter_of_a_front_controller_closes_only_on_the_page_it_was_probed_on() -> None:
    """/index.php?page=search&q= has the finding; the new scan met ?page=help&q= first."""
    base = "https://app.lab.test/shop/index.php"
    found, other = f"{base}?page=<6>&q=<1>", f"{base}?page=<4>&q=<1>"
    longer = f"{base}?page=<6>&q=<2>"
    probe = web_finding("web-xss-reflected").model_copy(
        update={"location": found, "parameter": "q"}
    )
    key = "/shop/index.php?q"
    for on, pages, unanswered, closed in (
        (found, (found, other), (), True),
        (other, (found, other), (), False),
        (other, (other,), (found,), False),  # crawled, and a 503
        (longer, (longer,), (), True),  # the page has another id now
        (None, (found, other), (), True),  # a scan from before 2026-12-27 does not say
    ):
        new = web_scan("new", checks={"web-xss-reflected": "ran"}, pages=pages)
        new = dataclasses.replace(new, web_unanswered={WEB_TARGET: frozenset(unanswered)})
        new.web_targets[WEB_TARGET]["probes"] = {"probed": [key]}
        if on is not None:
            new.web_targets[WEB_TARGET]["probes"]["probed_on"] = {key: on}
        (entry,) = diff_scans(web_scan("old", findings=[probe]), new).entries
        assert (entry.change is Change.CLOSED) == closed, (on, pages)
        assert closed or entry.reason == "parameter_not_probed"


def test_dom_finding_closes_only_when_the_page_was_loaded_in_the_browser_again() -> None:
    dom = web_finding("web-xss-dom")
    for visited, change in (([PAGE], Change.CLOSED), ([], Change.NOT_RETESTED)):
        new = web_scan("new", checks={"web-xss-dom": "ran"})
        new.web_targets[WEB_TARGET]["dom"] = {"visited": visited}
        (entry,) = diff_scans(web_scan("old", findings=[dom]), new).entries
        assert entry.change == change, entry


def _intrusive_entry(
    check: str,
    confidence: str,
    *,
    probes: list[str],
    intrusive: list[str] | None,
    excerpt: str = "signature: /etc/passwd",
) -> DiffEntry:
    found = web_finding(check).model_copy(
        update={
            "location": "https://app.lab.test/shop/item?id=<1>",
            "parameter": "id",
            "confidence": Confidence(confidence),
            "evidence": Evidence(summary="seen", excerpt=excerpt),
        }
    )
    new = web_scan("new", checks={check: "ran"})
    new.web_targets[WEB_TARGET]["probes"] = {"probed": probes}
    if intrusive is not None:
        new.web_targets[WEB_TARGET]["intrusive"] = {"probed": intrusive}
    (entry,) = diff_scans(web_scan("old", findings=[found]), new).entries
    return entry


def test_intrusive_finding_closes_only_when_probed_by_intrusive_probes_again() -> None:
    key = ["/shop/item?id"]
    for check, confidence in (
        ("web-sqli", "confirmed"),
        ("web-command-injection", "confirmed"),
        ("web-path-traversal", "confirmed"),  # a file read
        ("web-file-inclusion", "confirmed"),  # a file read
    ):
        entry = _intrusive_entry(check, confidence, probes=key, intrusive=key)
        assert entry.change == Change.CLOSED, entry
        # Level 2 alone probed it again: not enough for what only intrusive probes find.
        entry = _intrusive_entry(check, confidence, probes=key, intrusive=None)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "parameter_not_probed")
    # A probable path traversal is a level 2 finding.
    entry = _intrusive_entry("web-path-traversal", "probable", probes=key, intrusive=None)
    assert entry.change == Change.CLOSED


def test_an_ssrf_finding_is_never_closed() -> None:
    """Seen only through a callback: no callback in the new scan (a firewall,
    the listener's limits) is not proof the hole is gone."""
    key = ["/shop/item?id"]
    entry = _intrusive_entry("web-ssrf", "confirmed", probes=key, intrusive=key)
    assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "callback_not_proof")
    # A remote include is seen the same way: the listener's port was taken in the newer scan.
    remote = f"{REMOTE_INCLUDE}; call from: 10.0.0.5"
    entry = _intrusive_entry(
        "web-file-inclusion", "confirmed", probes=key, intrusive=key, excerpt=remote
    )
    assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "callback_not_proof")


def _form_entry(check: str, sections: dict[str, list[str]]) -> DiffEntry:
    """A finding made by submitting a form (level full): location is the page
    the form is on, the request names the action."""
    found = web_finding(check).model_copy(
        update={"location": "https://app.lab.test/shop/", "parameter": "text"}
    )
    found = found.model_copy(
        update={
            "evidence": found.evidence.model_copy(
                update={"request": "POST https://app.lab.test/shop/comment (text)"}
            )
        }
    )
    new = web_scan("new", checks={check: "ran"})
    for section, probed in sections.items():
        new.web_targets[WEB_TARGET][section] = {"probed": probed}
    (entry,) = diff_scans(web_scan("old", findings=[found]), new).entries
    return entry


def test_a_form_finding_closes_only_when_that_form_field_was_probed_again() -> None:
    form_key = ["POST /shop/comment?text"]
    entry = _form_entry("web-xss-reflected-post", {"forms": form_key})
    assert entry.change == Change.CLOSED, entry
    # A query parameter of the same name on the action path is another input.
    entry = _form_entry("web-xss-reflected-post", {"probes": ["/shop/comment?text"], "forms": []})
    assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "parameter_not_probed")
    # Intrusive findings of a form need the forms' intrusive section.
    entry = _form_entry("web-sqli", {"forms": form_key})
    assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "parameter_not_probed")
    entry = _form_entry("web-sqli", {"forms": form_key, "forms_intrusive": form_key})
    assert entry.change == Change.CLOSED


@pytest.mark.parametrize("check", [STORED_XSS, STORED])
def test_stored_script_is_closed_only_when_it_was_looked_for_to_the_end(check: str) -> None:
    """The form budget was spent before the confirmation, and the finding was "closed"."""
    form = check == STORED_XSS
    key = "POST /shop/comment?text" if form else "/shop/comment?text"
    shown = "https://app.lab.test/shop/list?page=<1>"
    evidence = (
        Evidence(
            summary=f"The form field 'text' (https://app.lab.test/shop/comment) is stored and "
            f"shown on {shown} in the text of an element; the characters came back.",
            excerpt="is stored and shown on /elsewhere in ",  # the page's own words
            request="POST https://app.lab.test/shop/comment",
        )
        if form
        else Evidence(summary="A marker came back.", excerpt=f"seen on: {shown}")
    )
    found = web_finding(check).model_copy(
        update={"location": f"{WEB_TARGET}comment", "parameter": "text", "evidence": evidence}
    )
    done: dict[str, Any] = {
        "probed": [key], "stopped": "", "not_refetched": 0, "stored_unconfirmed": [],
    }  # fmt: skip

    def entry(section: dict[str, Any], pages: tuple[str, ...] = (WEB_TARGET, shown)) -> DiffEntry:
        new = web_scan("new", checks={check: "ran"}, pages=pages)
        new.web_targets[WEB_TARGET]["forms" if form else "probes"] = section
        [only_one] = diff_scans(web_scan("old", findings=[found]), new).entries
        return only_one

    assert entry(done).change is Change.CLOSED
    assert entry(done, pages=(f"{WEB_TARGET}list",)).change is Change.CLOSED
    for section, pages, why in (
        (done | {"stopped": "budget"}, (shown,), "stopped before"),
        (done | {"not_refetched": 1}, (shown,), "not every page answered"),
        ({"probed": [key], "stopped": ""}, (shown,), "not every page answered"),  # older
        (done | {"stored_unconfirmed": [f"{key} -> /shop/list"]}, (shown,), "the confirmation"),
        (done, (WEB_TARGET,), "the page that showed the text"),
    ):
        got = entry(section, pages)
        assert (got.change, got.reason) == (Change.NOT_RETESTED, "check_not_run"), section
        assert got.detail.startswith(why)
    for other in ("POST /shop/comment?texts -> /shop/list", f"{key} -> /shop/comment"):
        assert entry(done | {"stored_unconfirmed": [other]}).change is Change.CLOSED, other
    # The budget ended in the CSRF check, after this one.
    ended = done | {"stopped": "budget", "stored_looked_for": True}
    assert entry(ended).change is Change.CLOSED
    assert entry(done | {"probed": []}).reason == "parameter_not_probed"


def test_text_seen_in_the_answer_to_a_form_is_closed_when_the_form_was_sent_again() -> None:
    action = "https://app.lab.test/shop/comment?post=<2>"
    evidence = Evidence(
        summary="A marker came back.",
        excerpt=f"seen on: POST {action}",
        request=f"POST {action} (t)",
    )
    found = web_finding(STORED).model_copy(update={"parameter": "t", "evidence": evidence})
    done = {
        "probed": ["POST /shop/comment?t"], "stopped": "", "not_refetched": 0,
        "stored_unconfirmed": [], "stored_looked_for": True,
    }  # fmt: skip
    for forms, closed in (
        ([action], True),
        ([action.replace("<2>", "<3>")], True),
        (["https://app.lab.test/shop/other"], False),
    ):
        new = web_scan("new", checks={STORED: "ran"})
        new.web_targets[WEB_TARGET]["forms"] = done | {"forms": forms}
        (entry,) = diff_scans(web_scan("old", findings=[found]), new).entries
        assert (entry.change is Change.CLOSED) == closed, forms


def test_a_csrf_finding_follows_an_action_whose_id_has_grown() -> None:
    def action(post: int, page: int = 7) -> str:
        return f"https://app.lab.test/shop/index.php?page=<{page}>&post=<{post}>"

    evidence = Evidence(summary="accepted", request=f"POST {action(2)}")
    found = web_finding(CSRF).model_copy(update={"evidence": evidence})
    for forms, answered, pages, closed in (
        ([action(2)], [action(2)], (), True),
        ([action(3)], [action(3)], (PAGE,), True),
        ([action(3)], [action(3)], (), False),  # the form's page was not read
        ([action(3)], [], (PAGE,), False),
        ([action(3), action(3, 9)], [action(3)], (PAGE,), False),  # which of the two is it?
        ([action(2), action(2)], [action(2)], (), False),
        ([f"{action(3)}&x=<1>"], [f"{action(3)}&x=<1>"], (PAGE,), False),
    ):
        new = web_scan("new", checks={CSRF: "ran"}, pages=pages)
        new.web_targets[WEB_TARGET]["forms"] = {"forms": forms, "csrf_answered": answered}
        (entry,) = diff_scans(web_scan("old", findings=[found]), new).entries
        assert (entry.change is Change.CLOSED) == closed, (forms, answered)


def test_a_csrf_finding_is_closed_only_when_its_form_was_submitted_again() -> None:
    action = "https://app.lab.test/shop/comment"
    found = web_finding(CSRF).model_copy(
        update={"evidence": Evidence(summary="accepted", request=f"POST {action}")}
    )
    for forms, closed in (
        ({"csrf_answered": [action], "csrf_tested": 1}, True),
        ({"csrf_answered": [f"{action}s"], "csrf_tested": 1}, False),
        ({"csrf_answered": [], "csrf_tested": 1}, False),  # a 429, or an error
        ({"csrf_tested": 1}, False),  # a scan from before 2026-12-27 does not say
        (None, False),  # the form is no longer in forms.allow
    ):
        new = web_scan("new", checks={CSRF: "ran"})
        if forms is not None:
            new.web_targets[WEB_TARGET]["forms"] = {"forms": [action], **forms}
        (entry,) = diff_scans(web_scan("old", findings=[found]), new).entries
        assert (entry.change is Change.CLOSED) == closed, forms
        assert closed or entry.reason == "check_not_run"


# -- authenticated (SSH) findings: rules S1-S5 ----------------------------------------


def ssh_record(**changes: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "host": HOST,
        "status": "ok",
        "package_format": "dpkg",
        "inventory_complete": True,
        "commands": [
            {"id": "os-release", "exit_status": 0, "error": None, "truncated": False},
            {"id": "uname", "exit_status": 0, "error": None, "truncated": False},
            {"id": "dpkg", "exit_status": 0, "error": None, "truncated": False},
        ],
        "matching": {
            "release": "debian:12",
            "data": True,
            "kernel": "linux-image-6.1.0-28-amd64 6.1.119-1",
            "kernel_source": "linux",
            "kernel_sources": ["linux"],
        },
    }
    return record | changes


def ssh_finding(plugin_id: str = "ssh-package-update", package: str = "openssl") -> Finding:
    via = "ssh:os-release" if plugin_id == "os-eol" else "ssh:dpkg"
    title = f"Security updates missing: {package} (installed 1, fixed in 2)"
    return finding(plugin_id, port=None, via=via, title=title)


def ssh_gone(old_finding: Finding, record: dict[str, Any] | None) -> DiffEntry:
    old = snapshot("old", findings=[old_finding])
    new = snapshot("new")
    if record is not None:
        new = dataclasses.replace(new, ssh_hosts={HOST: record})
    return gone(old, new)


def test_ssh_finding_closes_when_the_newer_scan_logged_in_and_matched() -> None:
    entry = ssh_gone(ssh_finding(), ssh_record())
    assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")
    # No check runs and no services needed: the SSH record is the evidence.


def test_ssh_rules() -> None:
    commands = ssh_record()["commands"]
    cases: list[tuple[Finding, dict[str, Any] | None, str]] = [
        (ssh_finding(), None, "ssh_not_run"),
        (ssh_finding(), ssh_record(status="auth_failed"), "login_failed"),
        (ssh_finding(), ssh_record(status="host_key_mismatch"), "host_key_unverified"),
        (ssh_finding(), ssh_record(status="host_key_unknown"), "host_key_unverified"),
        (ssh_finding(), ssh_record(status="ssh_port_closed"), "login_failed"),
        (
            ssh_finding(),
            ssh_record(commands=[*commands[:2], {"id": "dpkg", "exit_status": 1}]),
            "command_failed",
        ),
        (ssh_finding(), ssh_record(inventory_complete=False), "command_failed"),
        (ssh_finding("os-eol"), ssh_record(commands=commands[1:]), "command_failed"),
        (ssh_finding(), ssh_record(matching=None), "no_database"),
        (ssh_finding("os-eol"), ssh_record(matching=None), "no_database"),
        (
            ssh_finding(),
            ssh_record(matching={"release": "debian:12", "data": False}),
            "no_database",
        ),
        (
            ssh_finding(package="linux"),
            ssh_record(matching={"data": True, "kernel": "", "kernel_sources": ["linux"]}),
            "kernel_not_matched",
        ),
        (
            ssh_finding("kernel-reboot-pending"),
            ssh_record(matching={"data": True, "kernel": "", "kernel_sources": []}),
            "kernel_not_matched",
        ),
        (
            ssh_finding(package="nodejs"),
            ssh_record(matching={"data": True, "unchecked_sources": ["nodejs"]}),
            "module_not_checked",
        ),
    ]
    for old_finding, record, reason in cases:
        entry = ssh_gone(old_finding, record)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, reason), (record, reason)
    # The OS end of life closes even without advisory data for the release.
    entry = ssh_gone(ssh_finding("os-eol"), ssh_record(matching={"data": False}))
    assert entry.change is Change.CLOSED
    # A kernel finding closes once the newer scan matched the running kernel.
    assert ssh_gone(ssh_finding(package="linux"), ssh_record()).change is Change.CLOSED


def test_ssh_findings_need_advisories_as_new_as_the_older_scans() -> None:
    def info(**synced: str) -> dict[str, Any]:
        return {"vulndb": [{"source": s, "last_success": at} for s, at in synced.items()]}

    upstream = finding("ssh-package-upstream-fix", port=None, via="ssh:rpm")
    cases = [
        (ssh_finding(), info(debian="2026-06-01"), "no_database"),
        (ssh_finding("kernel-reboot-pending"), info(debian="2026-06-01"), "no_database"),
        (ssh_finding(), info(debian="2026-12-02", eol="2026-06-01"), "check_ran"),
        (ssh_finding("os-eol"), info(debian="2026-06-01", eol="2026-12-01"), "check_ran"),
        (ssh_finding("os-eol"), info(debian="2026-12-01"), "no_database"),
        (upstream, info(redhat="2026-06-01"), "no_database"),
    ]
    was = info(debian="2026-12-01", eol="2026-12-01", redhat="2026-12-01")
    for old_finding, now, reason in cases:
        commands = [*ssh_record()["commands"], {"id": "rpm", "exit_status": 0}]
        matching = ssh_record()["matching"] | {"upstream_fixes": []}
        record = ssh_record(commands=commands, matching=matching)
        new = dataclasses.replace(snapshot("new", info=now), ssh_hosts={HOST: record})
        entry = gone(snapshot("old", findings=[old_finding], info=was), new)
        assert entry.reason == reason, (old_finding.plugin_id, now)


def test_red_hat_fallback_rule_su() -> None:
    """docs/ssh-rhel-fallback.md: a fallback finding closes when Red Hat's data was
    read again, and says so when the rebuild's own advisory took over."""
    title = (
        "Fixed by Red Hat, not in Rocky Linux's advisories: gmp"
        " (installed 1:6.1.2-10.el8, Red Hat fixed in 1:6.1.2-11.el8)"
    )
    old_finding = finding("ssh-package-upstream-fix", port=None, via="ssh:rpm", title=title)
    commands = [
        {"id": "os-release", "exit_status": 0, "error": None, "truncated": False},
        {"id": "rpm", "exit_status": 0, "error": None, "truncated": False},
    ]
    matching = {"release": "rocky:8", "data": True, "kernel": "kernel-core 1", "upstream_fixes": 0}

    def entry(match: dict[str, Any], new_findings: list[Finding] | None = None) -> DiffEntry:
        record = ssh_record(package_format="rpm", commands=commands, matching=match)
        new = dataclasses.replace(snapshot("new", findings=new_findings), ssh_hosts={HOST: record})
        return gone(snapshot("old", findings=[old_finding]), new)

    assert (entry(matching).change, entry(matching).reason) == (Change.CLOSED, "check_ran")
    skipped = entry(matching | {"upstream_fixes": None})
    assert (skipped.change, skipped.reason) == (Change.NOT_RETESTED, "upstream_not_checked")
    module = entry(matching | {"unchecked_sources": ["gmp"]})
    assert module.reason == "module_not_checked"
    own = finding(
        "ssh-package-update",
        port=None,
        via="ssh:rpm",
        title="Security updates missing: gmp (installed 1:6.1.2-10.el8, fixed in 1:6.1.2-12.el8)",
    )
    taken_over = entry(matching, [own])
    assert (taken_over.change, taken_over.reason) == (
        Change.CLOSED,
        "superseded_by_distribution",
    )


def test_config_findings_rule_sc() -> None:
    """A config finding closes when its check ran, needs no database, and is
    not re-tested when the level, the file or find was not there."""
    checked = {"sshd": {"checked": True}, "world_writable": {"checked": True}}
    root = finding("sshd-permit-root-login", port=None, via="ssh:sshd-config")
    writable = finding("world-writable-system-path", port=None, via="ssh:world-writable")
    for old in (root, writable):
        entry = ssh_gone(old, ssh_record(config=checked, matching=None))
        assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")
        entry = ssh_gone(old, ssh_record(config=None))
        assert (entry.change, entry.reason, entry.detail) == (
            Change.NOT_RETESTED, "config_not_checked", "level config not run",
        )  # fmt: skip
        assert ssh_gone(old, ssh_record(status="auth_failed", config=checked)).reason == (
            "login_failed"
        )
    unreadable = {
        "sshd": {"checked": False, "reason": "/etc/ssh/sshd_config is not readable"},
        "world_writable": {"checked": True},
    }
    entry = ssh_gone(root, ssh_record(config=unreadable))
    assert (entry.reason, entry.detail) == (
        "config_not_checked", "/etc/ssh/sshd_config is not readable",
    )  # fmt: skip
    assert ssh_gone(writable, ssh_record(config=unreadable)).change is Change.CLOSED


def test_an_sshd_finding_is_not_closed_by_a_file_that_could_not_be_read() -> None:
    root = finding("sshd-permit-root-login", port=None, via="ssh:sshd-config")
    writable = finding("world-writable-system-path", port=None, via="ssh:world-writable")
    closed = "/etc/ssh/sshd_config.d/50-cloud-init.conf"
    values = {"permitrootlogin": {"value": "no", "unread_before": closed}}
    config: dict[str, Any] = {
        "sshd": {"checked": True, "values": values},
        "world_writable": {"checked": True},
    }
    entry = ssh_gone(root, ssh_record(config=config))
    assert (entry.change, entry.reason, entry.detail) == (
        Change.NOT_RETESTED, "config_not_checked",
        f"{closed} not read, and a value there comes first",
    )  # fmt: skip
    assert ssh_gone(writable, ssh_record(config=config)).change is Change.CLOSED
    # sshd -T prints what is in force, and a file read first wins over the closed one.
    effective = config | {"sudo": {"sshd": {"checked": True}}}
    assert ssh_gone(root, ssh_record(config=effective)).change is Change.CLOSED
    read = config | {"sshd": {"checked": True, "values": {"permitrootlogin": {"value": "no"}}}}
    assert ssh_gone(root, ssh_record(config=read)).change is Change.CLOSED


def test_ssh_snapshot_from_store(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "s.sqlite")
    scan_id = store.create_scan(
        engagement_id="eng", engagement_sha256="0" * 64, operator="tester", engine="nmap"
    )
    store.save_ssh_host(scan_id, HOST, ssh_record())
    assert ScanSnapshot.from_store(store, scan_id).ssh_hosts[HOST]["status"] == "ok"
    store.close()


def test_sudo_findings_rule_sc() -> None:
    """S4: sudo-nopasswd-all closes only when cvtsudoers ran; an sshd finding
    closes when either the files or sshd -T were checked."""
    sudo_ok = {"sshd": {"checked": True}, "sudoers": {"checked": True}}
    refused = {"checked": False, "reason": "sudo refused the command (no sudoers rule for it)"}
    sudo_refused = {"sshd": refused, "sudoers": refused}
    nopasswd = finding("sudo-nopasswd-all", port=None, via="ssh:sudoers")
    base = {"sshd": {"checked": True}, "world_writable": {"checked": True}}
    entry = ssh_gone(nopasswd, ssh_record(config=base | {"sudo": sudo_ok}, matching=None))
    assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")
    entry = ssh_gone(nopasswd, ssh_record(config=base | {"sudo": sudo_refused}))
    assert (entry.change, entry.reason, entry.detail) == (
        Change.NOT_RETESTED, "config_not_checked", refused["reason"],
    )  # fmt: skip
    entry = ssh_gone(nopasswd, ssh_record(config=base))
    assert (entry.reason, entry.detail) == ("config_not_checked", "ssh.sudo not set")
    # Rocky: the file is unreadable, but sshd -T ran: the sshd finding closes.
    root = finding("sshd-permit-root-login", port=None, via="ssh:sshd-effective")
    unreadable = {"sshd": {"checked": False, "reason": "not readable"}, "sudo": sudo_ok}
    assert ssh_gone(root, ssh_record(config=unreadable)).change is Change.CLOSED


class TestWindowsFindings:
    """windows-kev and windows-eol come from the version windows-version read (rule 6)."""

    def entry(self, *, runs: list[CheckRun], reported: bool) -> DiffEntry:
        old = [
            finding(WINDOWS_KEV, port=445, via=WINDOWS_VIA),
            finding(WINDOWS_EOL, port=445, via=WINDOWS_VIA),
        ]
        seen = [finding(WINDOWS_VIA, port=445)] if reported else []
        new = snapshot("new", findings=seen, hosts=[host(445)], runs=runs)
        result = diff_scans(snapshot("old", findings=old, hosts=[host(445)]), new)
        gone_ = [e for e in result.entries if e.change is not Change.NEW]
        assert len(gone_) == 2
        assert len({(e.change, e.reason, e.detail) for e in gone_}) == 1
        return gone_[0]

    def test_closed_when_the_version_was_read_and_matched_again(self) -> None:
        runs = [run(MATCH_PLUGIN_ID, port=445), run(WINDOWS_VIA, port=445)]
        entry = self.entry(runs=runs, reported=True)
        assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")

    def test_not_retested_without_a_database(self) -> None:
        entry = self.entry(runs=[run(WINDOWS_VIA, port=445)], reported=True)
        assert (entry.change, entry.reason, entry.detail) == (
            Change.NOT_RETESTED,
            "check_not_run",
            f"{MATCH_PLUGIN_ID}: no run recorded",
        )

    def test_not_retested_when_no_version_was_read(self) -> None:
        runs = [run(MATCH_PLUGIN_ID, port=445), run(WINDOWS_VIA, "no_result", port=445)]
        entry = self.entry(runs=runs, reported=False)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "check_not_run")
        runs = [run(MATCH_PLUGIN_ID, port=445), run(WINDOWS_VIA, port=445)]
        entry = self.entry(runs=runs, reported=False)
        assert entry.detail == f"{WINDOWS_VIA}: no version reported"

    @pytest.mark.parametrize("check", sorted(diff._ABOUT_A_NAME))
    @pytest.mark.parametrize(
        ("names", "resolved", "reason", "detail"),
        [
            (("a.lab.test",), ["a.lab.test"], "check_ran", ""),
            # Nmap's own name for the host is not one the checks use.
            (("ptr.lab.test", "a.lab.test"), ["a.lab.test"], "check_ran", ""),
            # A name added to the scope is used from then on.
            (
                ("b.lab.test", "a.lab.test"),
                ["a.lab.test", "b.lab.test"],
                "name_not_checked",
                "a.lab.test; checked: b.lab.test",
            ),
            # Scans from before 2026-12-27 say "ran" without a name.
            ((), [], "name_not_checked", "a.lab.test; checked: no name"),
            (("a.lab.test",), [], "name_not_checked", "a.lab.test; checked: no name"),
            (("a.lab.test",), None, "check_ran", ""),  # from before the names were stored
            ((), None, "name_not_checked", "a.lab.test; checked: no name"),
        ],
    )
    def test_a_check_about_a_name_closes_only_that_name(
        self,
        check: str,
        names: tuple[str, ...],
        resolved: list[str] | None,
        reason: str,
        detail: str,
    ) -> None:
        about = finding(check, port=443).model_copy(update={"hostname": "a.lab.test"})
        info: dict[str, Any] = {"checks_enabled": True, "ports": "top-1000"}
        if resolved is not None:
            info["resolved_names"] = {name: [HOST] for name in resolved}
        new = snapshot(
            "new",
            hosts=[host(443).model_copy(update={"hostnames": names})],
            runs=[run(check, port=443)],
            info=info,
        )
        entry = gone(snapshot("old", findings=[about], hosts=[host(443)]), new)
        assert (entry.reason, entry.detail) == (reason, detail)
        assert entry.change is (Change.CLOSED if reason == "check_ran" else Change.NOT_RETESTED)

    @pytest.mark.parametrize(
        ("recorded", "resolved", "reason", "detail"),
        [
            ({HOST: "a.lab.test"}, [], "check_ran", ""),  # asked before a resume lost the name
            ({HOST: "b.lab.test"}, ["a.lab.test"], "name_not_checked",
             "a.lab.test; checked: b.lab.test"),
            ({HOST: None}, ["a.lab.test"], "name_not_checked", "a.lab.test; checked: no name"),
            ({"10.0.0.6": "b.lab.test"}, ["a.lab.test"], "check_ran", ""),  # no record: names
        ],
    )  # fmt: skip
    def test_the_name_recorded_when_the_checks_ran_decides(
        self, recorded: dict[str, str | None], resolved: list[str], reason: str, detail: str
    ) -> None:
        about = finding("tls-weak-key", port=443).model_copy(update={"hostname": "a.lab.test"})
        info: dict[str, Any] = {
            "checks_enabled": True,
            "ports": "top-1000",
            "resolved_names": {name: [HOST] for name in resolved},
            "checked_names": recorded,
        }
        named = host(443).model_copy(update={"hostnames": ("a.lab.test",)})
        new = snapshot("new", hosts=[named], runs=[run("tls-weak-key", port=443)], info=info)
        entry = gone(snapshot("old", findings=[about], hosts=[host(443)]), new)
        assert (entry.reason, entry.detail) == (reason, detail)

    def test_a_finding_without_a_name_says_so(self) -> None:
        """The scope named the address only; now it names the host, and the server picks its
        certificate by that name."""
        info = {"checks_enabled": True, "checked_names": {HOST: "a.lab.test"}}
        runs = [run("tls-cert-expired", port=443)]
        new = snapshot("new", hosts=[host(443)], runs=runs, info=info)
        old = snapshot("old", findings=[finding("tls-cert-expired", port=443)], hosts=[host(443)])
        entry = gone(old, new)
        assert (entry.reason, entry.detail) == (
            "name_not_checked", "no name; checked: a.lab.test",
        )  # fmt: skip

    def test_a_certificate_mismatch_for_another_name_is_another_finding(self) -> None:
        def scan(which: str, name: str | None, check: str, cert: str) -> ScanSnapshot:
            seen = Evidence(summary="seen", excerpt=cert)
            f = finding(check, port=443).model_copy(update={"hostname": name, "evidence": seen})
            info = {"checks_enabled": True, "checked_names": {HOST: name}}
            runs = [run(check, port=443)]
            return snapshot(which, findings=[f], hosts=[host(443)], runs=runs, info=info)

        def changes(
            before: str | None, after: str, check: str, *certs: str
        ) -> list[tuple[Any, ...]]:
            old_cert, new_cert = certs or ("CN=x", "CN=x")
            result = diff_scans(
                scan("old", before, check, old_cert), scan("new", after, check, new_cert)
            )
            return [(e.change, e.finding.hostname, e.reason, e.detail) for e in result.entries]

        mismatch = "tls-cert-hostname-mismatch"
        another = [
            (Change.NEW, "b.lab.test", "", "b.lab.test"),
            (Change.NOT_RETESTED, "a.lab.test", "name_not_checked",
             "a.lab.test; checked: b.lab.test"),
        ]  # fmt: skip
        assert changes("a.lab.test", "b.lab.test", mismatch) == another
        same = [(Change.UNCHANGED, "b.lab.test", "", "")]
        assert changes("b.lab.test", "b.lab.test", mismatch) == same
        assert changes(None, "b.lab.test", mismatch) == same
        for check in ("tls-cert-expired", "tls-cert-self-signed", "tls-weak-key"):
            # One certificate for both names is one finding; one for each is two.
            assert changes("a.lab.test", "b.lab.test", check) == same
            assert changes("a.lab.test", "b.lab.test", check, "CN=a", "CN=b") == another
            assert changes("b.lab.test", "b.lab.test", check, "CN=a", "CN=b") == same
        assert changes("a.lab.test", "b.lab.test", "tls-weak-cipher", "RC4", "3DES") == same
        old = scan("old", "a.lab.test", mismatch, "x")
        text = render_diff_text(diff_scans(old, scan("new", "b.lab.test", mismatch, "x")))
        assert "tls-cert-hostname-mismatch  A finding (b.lab.test)\n" in text

    @pytest.mark.parametrize("check", sorted(diff._FOLLOWS_A_NAME))
    def test_a_redirect_to_a_name_that_left_the_scope_is_not_followed(self, check: str) -> None:
        def scan(which: str, name: str | None, findings: list[Finding]) -> ScanSnapshot:
            info = {"checks_enabled": True, "checked_names": {HOST: name}}
            runs = [run(check, port=80), run(MATCH_PLUGIN_ID, port=80)]
            return snapshot(which, findings=findings, hosts=[host(80)], runs=runs, info=info)

        derived = finding(MATCH_PLUGIN_ID, port=80, via=check)
        # Nmap's reverse name is not one the check asked about.
        found = [f.model_copy(update={"hostname": "ptr.isp.test"})
                 for f in (finding(check, port=80), derived)]  # fmt: skip
        for f in found:
            if f.via and f.via != "web-js-libraries":
                continue
            lost = gone(scan("old", "a.lab.test", [f]), scan("new", None, []))
            assert (lost.reason, lost.detail) == (
                "name_not_checked", "a.lab.test; checked: no name",
            )  # fmt: skip
            for name in (None, "a.lab.test"):
                assert gone(scan("old", name, [f]), scan("new", "a.lab.test", [])).reason == (
                    "check_ran"
                )

    @pytest.mark.parametrize("check", sorted(diff._PER_HOST))
    def test_a_per_host_finding_is_not_gone_with_one_port(self, check: str) -> None:
        """139 was closed; the same check could not tell on 445, or still reports there."""
        old = snapshot("old", findings=[finding(check, port=139)], hosts=[host(139, 445)])

        def new(status: CheckStatus, *findings: Finding) -> ScanSnapshot:
            runs = [run(check, status, port=445, detail="no answer")]
            info = {"checks_enabled": True, "ports": "139,445"}
            return snapshot("new", findings=list(findings), hosts=[host(445)], runs=runs, info=info)

        entry = gone(old, new("no_result"))
        assert (entry.change, entry.reason, entry.detail) == (
            Change.NOT_RETESTED, "check_not_run",
            f"port closed; {check} on port 445: no_result: no answer",
        )  # fmt: skip
        entry = gone(old, new("ran", finding(check, port=445)))
        assert (entry.reason, entry.detail) == (
            "check_not_run", "port closed; still reported on port 445",
        )  # fmt: skip
        assert gone(old, new("ran")).reason == "port_closed"

    def test_a_server_that_hides_its_name_closes_no_ms15_034(self) -> None:
        old = snapshot("old", findings=[finding("http-ms15-034", port=80)], hosts=[host(80)])
        for detail, reason in ((UNNAMED_SERVER, "check_not_run"), (OTHER_SERVER, "check_ran")):
            runs = [run("http-ms15-034", port=80, detail=detail)]
            entry = gone(old, snapshot("new", hosts=[host(80)], runs=runs))
            assert entry.reason == reason

    def test_eternalblue_is_not_closed_while_smbv1_is_still_found(self) -> None:
        old = snapshot("old", findings=[finding("smb-ms17-010", port=445)], hosts=[host(445)])
        runs = [run("smb-ms17-010", port=445, detail=NO_SMBV1), run("smbv1-enabled", port=445)]
        found = [finding("smbv1-enabled", port=445)]
        entry = gone(old, snapshot("new", findings=found, hosts=[host(445)], runs=runs))
        assert (entry.reason, entry.detail) == (
            "check_not_run", "no SMBv1 server answered, but smbv1-enabled found SMBv1",
        )  # fmt: skip
        assert gone(old, snapshot("new", hosts=[host(445)], runs=runs)).reason == "check_ran"

    @pytest.mark.parametrize("ports", [(445,), (139,)], ids=["same-port", "port-closed"])
    def test_a_guess_that_was_confirmed_is_not_closed(self, ports: tuple[int, ...]) -> None:
        guess = finding(WINDOWS_KEV, port=445, via=WINDOWS_VIA).model_copy(
            update={"cve": ("CVE-2017-0144",)}
        )
        old = snapshot("old", findings=[guess], hosts=[host(445)])
        runs = [run(MATCH_PLUGIN_ID, port=445), run(WINDOWS_VIA, port=445)]
        seen = [finding(WINDOWS_VIA, port=ports[0])]
        direct = finding("smb-ms17-010", port=ports[0], title="EternalBlue")
        info = {"checks_enabled": True, "ports": "139,445"}

        def new(*findings: Finding) -> ScanSnapshot:
            return snapshot("new", findings=list(findings), hosts=[host(*ports)], runs=runs,
                            info=info)  # fmt: skip

        entry = gone(old, new(*seen, direct))
        assert (entry.change, entry.reason, entry.detail) == (
            Change.NOT_RETESTED, "found_directly", "EternalBlue",
        )  # fmt: skip
        # The spooler guess has no direct test that names its CVE.
        assert gone(old, new(*seen)).reason != "found_directly"

    def test_a_guess_set_aside_is_not_closed(self) -> None:
        """CVE-2025-33073 on a DC that requires SMB signing: the newer scan lists it in the
        summary finding; the host was not patched (decision log, 2026-12-07)."""
        guess = finding(WINDOWS_KEV, port=445, via=WINDOWS_VIA).model_copy(
            update={"cve": ("CVE-2025-33073",)}
        )
        other = finding("windows-kev-other", port=445, via=WINDOWS_VIA, title="2 more").model_copy(
            update={"description": "... blocks the published exploit of these: CVE-2025-33073 (x)."}
        )
        runs = [run(MATCH_PLUGIN_ID, port=445), run(WINDOWS_VIA, port=445)]
        seen = [finding(WINDOWS_VIA, port=445), other]
        new = snapshot("new", findings=seen, hosts=[host(445)], runs=runs)
        result = diff_scans(snapshot("old", findings=[guess], hosts=[host(445)]), new)
        [entry] = [e for e in result.entries if e.finding.id == guess.id]
        assert (entry.change, entry.reason, entry.detail) == (
            Change.NOT_RETESTED, "set_aside", "2 more",
        )  # fmt: skip
        # Another CVE's guess that is gone is closed as before.
        other_cve = guess.model_copy(update={"cve": ("CVE-2020-1472",)})
        result = diff_scans(snapshot("old", findings=[other_cve], hosts=[host(445)]), new)
        [entry] = [e for e in result.entries if e.finding.id == guess.id]
        assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")


CHECK = "syncthing-no-password"


def seen(site: str = "", program: str = "Syncthing", **changes: Any) -> ProgramSeen:
    row = {"host": HOST, "port": 8384, "site": site, "program": program, "status": 200}
    return ProgramSeen.model_validate(row | changes)


def program_entry(
    before: ProgramSeen, *now: ProgramSeen, hosts: list[Host] | None = None
) -> DiffEntry:
    return programs_entry([before], *now, hosts=hosts)


def weak_at(*sites: str, id_from: str = "") -> Finding:
    """The finding of ``CHECK`` at the names ``sites``."""
    found = finding(CHECK, port=8384, via="web-product")
    fid = Finding.new_id(HOST, "tcp", 8384, CHECK, id_from)
    return found.model_copy(update={"id": fid, "sites": sites})


def programs_entry(
    before: list[ProgramSeen],
    *now: ProgramSeen,
    hosts: list[Host] | None = None,
    product: CheckRun | None = None,
) -> DiffEntry:
    found = weak_at(*(one.site for one in before))
    old = snapshot("old", findings=[found], hosts=[host(8384)])
    # Both checks ran on the port in either scan: for a web program that settles nothing.
    runs = [run(CHECK, port=8384), product or run("web-product", port=8384)]
    new = snapshot("new", hosts=hosts or [host(8384)], runs=runs)
    return gone(
        dataclasses.replace(old, programs=before), dataclasses.replace(new, programs=list(now))
    )


@pytest.mark.parametrize(
    ("now", "change", "reason"),
    [
        ([seen(checks={CHECK: "safe"})], Change.CLOSED, "check_ran"),
        ([seen(checks={CHECK: "cannot_tell"})], Change.NOT_RETESTED, "check_not_run"),
        ([seen(checks={CHECK: "not_asked"})], Change.NOT_RETESTED, "check_not_run"),
        ([seen(checks={CHECK: "not_applicable"})], Change.NOT_RETESTED, "check_not_run"),
        ([seen()], Change.NOT_RETESTED, "check_not_run"),  # a profile without the check
        ([seen(program="", status=401)], Change.NOT_RETESTED, "program_not_seen"),
        ([seen(program="Grafana")], Change.NOT_RETESTED, "program_not_seen"),
        # It is closed under another name only: that says nothing of this one.
        ([seen("a.test", checks={CHECK: "safe"})], Change.NOT_RETESTED, "site_not_asked"),
        ([], Change.NOT_RETESTED, "site_not_asked"),
    ],
)
def test_a_program_weakness_closes_only_by_its_own_answer_at_its_own_name(
    now: list[ProgramSeen], change: Change, reason: str
) -> None:
    entry = program_entry(seen(checks={CHECK: "open"}), *now)
    assert (entry.change, entry.reason) == (change, reason)


@pytest.mark.parametrize(
    ("status", "program", "own", "change", "reason"),
    [
        (401, "", (CHECK,), Change.CLOSED, "login_required"),
        # A proxy's 401 on the start page can leave the program's other paths open.
        (401, "", (), Change.NOT_RETESTED, "program_not_seen"),
        (401, "", ("other-no-login",), Change.NOT_RETESTED, "program_not_seen"),
        (403, "", (), Change.NOT_RETESTED, "program_not_seen"),
        (401, "Grafana", (), Change.NOT_RETESTED, "program_not_seen"),
    ],
)
def test_a_login_that_covers_every_path_closes_by_the_programs_own_401(
    status: int, program: str, own: tuple[str, ...], change: Change, reason: str
) -> None:
    before = seen(version="1.23.1", checks={CHECK: "open"}, login_covers_all=(CHECK,))
    entry = program_entry(before, seen(program=program, status=status, login_covers_all=own))
    assert (entry.change, entry.reason) == (change, reason)


@pytest.mark.parametrize(
    ("a", "b", "change", "reason", "detail"),
    [
        ("safe", "safe", Change.CLOSED, "check_ran", ""),
        ("safe", "login", Change.CLOSED, "login_required", ""),
        ("login", "safe", Change.CLOSED, "login_required", ""),
        ("safe", "cannot_tell", Change.NOT_RETESTED, "check_not_run", "b.test: cannot_tell"),
        ("cannot_tell", "safe", Change.NOT_RETESTED, "check_not_run", "a.test: cannot_tell"),
        ("safe", None, Change.NOT_RETESTED, "site_not_asked", "b.test"),
        ("safe", "gone", Change.NOT_RETESTED, "program_not_seen", "b.test: the start page now"),
    ],
)
def test_a_weakness_at_two_names_closes_when_both_say_so(
    a: str, b: str | None, change: Change, reason: str, detail: str
) -> None:
    before = [
        seen(site, checks={CHECK: "open"}, login_covers_all=(CHECK,))
        for site in ("a.test", "b.test")
    ]
    now = []
    for site, said in (("a.test", a), ("b.test", b)):
        if said == "login":
            now.append(seen(site, program="", status=401, login_covers_all=(CHECK,)))
        elif said == "gone":
            now.append(seen(site, program="", status=502))
        elif said is not None:
            now.append(seen(site, checks={CHECK: said}))
    entry = programs_entry(before, *now)
    assert (entry.change, entry.reason) == (change, reason)
    assert entry.detail.startswith(detail)


def test_a_weakness_told_by_another_name_is_the_same_one() -> None:
    # By address it now shows another page, so the finding is named after a.test.
    was, now = weak_at("", "a.test"), weak_at("a.test", id_from="a.test")
    other = weak_at("b.test", id_from="b.test")
    new = snapshot("new", findings=[now, other], hosts=[host(8384)])
    result = diff_scans(snapshot("old", findings=[was], hosts=[host(8384)]), new)
    assert [(e.change, e.finding, e.previous) for e in result.entries] == [
        (Change.NEW, other, None),
        (Change.UNCHANGED, now, was),
    ]
    assert f"{HOST}:8384/tcp (b.test)" in render_diff_text(result)


def test_a_weakness_at_one_more_name_is_new() -> None:
    # Two servers of one program show one page and share a finding. The second one opened.
    was, now = weak_at("a.test"), weak_at("a.test", "b.test")
    new = snapshot("new", findings=[now], hosts=[host(8384)])
    result = diff_scans(snapshot("old", findings=[was], hosts=[host(8384)]), new)
    (entry,) = result.entries
    assert (entry.change, entry.previous, entry.detail) == (Change.NEW, was, "b.test")
    assert "seen before, but not at this name (b.test)" in render_diff_text(result)
    # A decision about the first says nothing of the second.
    decision = TriageRecord(now.id, "accepted_risk", "a demo", None, "kari", "", ("a.test",))
    assert "suppressed" not in render_diff_text(result, {now.id: decision}).lower()
    both = decision.replace(sites=("a.test", "b.test"))
    assert "Suppressed:    1 " in render_diff_text(result, {now.id: both})
    (said,) = diff_to_dict(result, {now.id: decision})["entries"]
    assert (said["change"], said["reason"], said["triage"]) == ("new", "weak_at_new_name", None)


def test_two_findings_that_became_one_are_both_there_still() -> None:
    was = [weak_at("a.test", id_from="a.test"), weak_at("b.test", id_from="b.test")]
    now = weak_at("a.test", "b.test", id_from="a.test")
    new = snapshot("new", findings=[now], hosts=[host(8384)])
    result = diff_scans(snapshot("old", findings=was, hosts=[host(8384)]), new)
    assert [(e.change, e.finding) for e in result.entries] == [(Change.UNCHANGED, now)]


@pytest.mark.parametrize(
    ("status", "detail", "said"),
    [
        ("no_result", "TimeoutError", "web-product: no_result: TimeoutError"),
        ("not_run", "", "web-product: not_run"),
        (None, "", "web-product: no run recorded"),
    ],
)
def test_a_name_that_was_not_looked_at_says_why(status: Any, detail: str, said: str) -> None:
    before = seen(checks={CHECK: "open"})
    elsewhere = run("web-product", port=1)
    product = elsewhere if status is None else run("web-product", status, port=8384, detail=detail)
    entry = programs_entry([before], product=product)
    assert (entry.change, entry.reason, entry.detail) == (
        Change.NOT_RETESTED,
        "check_not_run",
        said,
    )


def test_every_reason_has_words() -> None:
    source = inspect.getsource(diff)
    codes = set(re.findall(r'(?:not_retested\(\s*|reason ?= ?)"(\w+)"', source))
    assert {"check_ran", "login_required", "program_not_seen", "ssh_not_run"} <= codes
    codes |= diff._REASONS.keys()
    for code in codes:
        assert reason_label("nb", code) != code != reason_label("en", code)


def test_a_closed_port_closes_a_program_weakness() -> None:
    entry = program_entry(seen(checks={CHECK: "open"}), hosts=[host(80)])
    assert (entry.change, entry.reason) == (Change.CLOSED, "port_closed")


def test_the_programs_come_from_the_store(tmp_path: Path) -> None:
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(engagement_id="E", engagement_sha256="a", operator="o", engine="x")
    store.save_programs(scan, [seen()])
    assert ScanSnapshot.from_store(store, scan).programs == [seen()]


# -- Windows end of life: the network's finding and the login's (rule SW) ----------------


def windows_record(**changes: Any) -> dict[str, Any]:
    ids = ("win-build", "win-ubr", "win-type", "win-edition")
    return ssh_record(
        platform="windows",
        windows={"build": 9600, "installation_type": "Server", "edition": "ServerStandard"},
        package_format=None,
        commands=[{"id": i, "exit_status": 0, "error": None, "truncated": False} for i in ids],
        matching={"release": "windows:server-2012-r2", "data": False, "eol_checked": True},
    ) | dict(changes)


def windows_eol(build: int = 9600, *, login: bool, release: str = "Server 2012 R2") -> Finding:
    said = (
        f"The host's registry says build {build}.1000 (type Server, edition ServerStandard);"
        if login
        else f"NTLM on port 445 reports Windows 6.3.{build} (Windows {release});"
    )
    found = finding(
        "windows-eol",
        port=None if login else 445,
        via="ssh:win-build" if login else "windows-version",
        title=f"Windows {release} is end-of-life",
        summary=f"{said} endoflife.date lists it as end-of-life since 2023-10-10.",
    )
    # The id names the release, as in matching/.
    unique = Finding.new_id(HOST, "tcp", found.port, "windows-eol", str(build))
    return found.model_copy(update={"id": unique})


@pytest.mark.parametrize("login_first", [True, False])
def test_windows_eol_from_the_network_and_from_a_login_are_one(login_first: bool) -> None:
    old, new = windows_eol(login=login_first), windows_eol(login=not login_first)
    assert old.id != new.id
    result = diff_scans(
        snapshot("old", findings=[old]),
        dataclasses.replace(snapshot("new", findings=[new]), ssh_hosts={HOST: windows_record()}),
    )
    (entry,) = result.entries
    assert (entry.change, entry.finding, entry.previous) == (Change.UNCHANGED, new, old)


def test_windows_eol_of_versions_that_share_files_is_one() -> None:
    old = windows_eol(19041, login=False, release="10 version 2004")
    new = windows_eol(19045, login=True, release="10 version 22H2 Pro")
    result = diff_scans(
        snapshot("old", findings=[old]),
        dataclasses.replace(snapshot("new", findings=[new]), ssh_hosts={HOST: windows_record()}),
    )
    assert [e.change for e in result.entries] == [Change.UNCHANGED]


def test_windows_eol_finds_its_pair_among_two() -> None:
    # The SSH port led to another machine in the old scan, so it has both findings.
    network = windows_eol(login=False)
    login = windows_eol(26100, login=True, release="11 version 24H2 Pro")
    new = windows_eol(login=True)
    for old in ([network, login], [login, network]):
        result = diff_scans(
            snapshot("old", findings=old),
            dataclasses.replace(
                snapshot("new", findings=[new]), ssh_hosts={HOST: windows_record()}
            ),
        )
        changes = {e.previous.id if e.previous else e.finding.id: e.change for e in result.entries}
        assert changes == {network.id: Change.UNCHANGED, login.id: Change.CLOSED}


def test_windows_eol_of_a_newer_version_is_new() -> None:
    old = windows_eol(19044, login=True, release="10 version 21H2 Pro")
    new = windows_eol(19045, login=True, release="10 version 22H2 Pro")
    result = diff_scans(
        snapshot("old", findings=[old]),
        dataclasses.replace(snapshot("new", findings=[new]), ssh_hosts={HOST: windows_record()}),
    )
    assert [e.change for e in result.entries] == [Change.NEW, Change.CLOSED]


def test_windows_eol_of_another_build_is_new() -> None:
    # Upgraded from 2012 R2 to 2016 between the scans; or another machine behind the port.
    old = windows_eol(login=False)
    new = windows_eol(14393, login=True, release="Server 2016")
    result = diff_scans(
        snapshot("old", findings=[old]),
        dataclasses.replace(snapshot("new", findings=[new]), ssh_hosts={HOST: windows_record()}),
    )
    assert sorted(e.change for e in result.entries if e.finding is new) == [Change.NEW]
    assert [e.change for e in result.entries if e.finding is old] == [Change.CLOSED]


def test_windows_eol_from_the_network_that_a_login_could_not_judge() -> None:
    # Windows 10 21H2 has ended for some editions only, and this login did not read the
    # edition: the network's finding is gone from the newer scan, not fixed.
    old = windows_eol(19041, login=False, release="10 version 2004")
    unjudged = {"release": "windows:10-21h2", "eol_checked": False}

    def newer(build: int, matching: dict[str, Any] | None, **new: Any) -> tuple[Change, str]:
        record = windows_record(windows={"build": build}, matching=matching)
        after = dataclasses.replace(snapshot("new", **new), ssh_hosts={HOST: record})
        entries = diff_scans(snapshot("old", findings=[old]), after).entries
        (entry,) = [e for e in entries if e.finding is old]
        return entry.change, entry.reason

    seen: dict[str, Any] = {
        "hosts": [host(445)],
        "findings": [finding(WINDOWS_VIA, port=445)],
        "runs": [run(MATCH_PLUGIN_ID, port=445), run(WINDOWS_VIA, port=445)],
    }
    assert newer(19044, unjudged, **seen) == (Change.NOT_RETESTED, "support_not_judged")
    # Port 445 closed since: still the login's to answer.
    no_port: dict[str, Any] = {"hosts": [host(22)]}
    assert newer(19044, unjudged, **no_port) == (Change.NOT_RETESTED, "support_not_judged")
    # Judged and supported (LTSC), or upgraded to another Windows: closed.
    judged = unjudged | {"eol_checked": True}
    assert newer(19044, judged, **seen) == (Change.CLOSED, "login_showed_support")
    assert newer(26100, unjudged, **seen) == (Change.CLOSED, "check_ran")
    assert newer(19044, None, **seen) == (Change.CLOSED, "check_ran")


def test_windows_eol_from_a_login_rules() -> None:
    commands = windows_record()["commands"]
    failed = {"exit_status": None, "error": "timeout"}
    cases: list[tuple[dict[str, Any] | None, str]] = [
        (None, "ssh_not_run"),
        (windows_record(status="account_refused"), "login_failed"),
        (windows_record(commands=[commands[0] | failed]), "command_failed"),
        (windows_record(commands=commands[:3]), "command_failed"),
        (windows_record(commands=[*commands[:3], commands[3] | failed]), "command_failed"),
        (windows_record(windows={"build": 9600, "edition": "X"}), "command_failed"),
        (windows_record(windows={"build": 9600, "installation_type": "Server"}), "command_failed"),
        (windows_record(windows=None), "command_failed"),
        (windows_record(matching={"eol_checked": False}), "support_not_judged"),
        (windows_record(matching={}), "support_not_judged"),
        (windows_record(matching=None), "no_database"),
    ]
    for record, reason in cases:
        entry = ssh_gone(windows_eol(login=True), record)
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, reason), record
    entry = ssh_gone(windows_eol(login=True), windows_record())
    assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")


# -- Windows updates (rule WU) and the guesses a login answered ----------------------------


def updates_record(**matching: Any) -> dict[str, Any]:
    record = windows_record()
    record["commands"].append(
        {"id": "win-packages", "exit_status": 0, "error": None, "truncated": False}
    )
    judged = {"checked": True, "reason": "", "undecided": []}
    return record | {
        "matching": record["matching"] | {"updates": judged, "dotnet": dict(judged)} | matching
    }


def updates_finding(plugin_id: str = "windows-update-missing", *cves: str) -> Finding:
    via = "ssh:win-build" if plugin_id == "windows-update-missing" else "ssh:win-packages"
    return finding(plugin_id, port=None, via=via, title=f"{plugin_id} {cves}").model_copy(
        update={"cve": cves, "id": f"{plugin_id}-{'-'.join(cves)}"}
    )


@pytest.mark.parametrize(
    ("plugin_id", "part"),
    [("windows-update-missing", "updates"), ("windows-dotnet-missing", "dotnet")],
)
def test_windows_updates_rule_wu(plugin_id: str, part: str) -> None:
    old = updates_finding(plugin_id, "CVE-2026-1001", "CVE-2026-1002")

    def entry(record: dict[str, Any] | None, *new: Finding) -> tuple[Change, str, str]:
        hosts = {} if record is None else {HOST: record}
        result = diff_scans(
            snapshot("old", findings=[old], hosts=[host()]),
            snapshot("new", findings=list(new), hosts=[host()], ssh_hosts=hosts),
        )
        (gone_,) = [e for e in result.entries if e.finding.id == old.id]
        return gone_.change, gone_.reason, gone_.detail

    assert entry(updates_record()) == (Change.CLOSED, "check_ran", "")
    for judged, detail in (
        ({"checked": False, "reason": "no_data"}, "no_data"),
        (None, "not_judged"),
    ):
        assert entry(updates_record(**{part: judged})) == (
            Change.NOT_RETESTED, "updates_not_judged", detail,
        )  # fmt: skip
    assert entry(None)[:2] == (Change.NOT_RETESTED, "ssh_not_run")
    assert entry(windows_record(status="auth_failed"))[:2] == (Change.NOT_RETESTED, "login_failed")
    # One of its CVEs is open now: closed, but the reader is told.
    unsure = {
        "checked": True,
        "undecided": [{"cve": "CVE-2026-1002", "why": "separate", "kbs": []}],
    }
    assert entry(updates_record(**{part: unsure})) == (
        Change.CLOSED, "check_ran", "not decided: CVE-2026-1002",
    )  # fmt: skip
    # All of them, or one because the kind of updates was not read: not re-tested.
    for why, cves, reason in (
        ("separate", ("CVE-2026-1001", "CVE-2026-1002"), "undecided"),
        ("kind_unknown", ("CVE-2026-1001",), "kind_unknown"),
        ("restart", ("CVE-2026-1001",), "restart"),
    ):
        judged = {"checked": True, "undecided": [{"cve": c, "why": why, "kbs": []} for c in cves]}
        assert entry(updates_record(**{part: judged})) == (
            Change.NOT_RETESTED, "updates_not_judged", reason,
        )  # fmt: skip
    # The login reached another machine than the network shows.
    assert entry(updates_record(other_build=20348)) == (
        Change.NOT_RETESTED, "updates_not_judged", "another_machine",
    )  # fmt: skip
    # Another month's finding took over: not a sign that it is fixed.
    later = updates_finding(plugin_id, "CVE-2026-1002")
    assert entry(updates_record(), later) == (Change.CLOSED, "replaced", "")


def test_a_finding_of_a_login_that_read_less_is_not_new() -> None:
    old = updates_finding("windows-update-missing", "CVE-2026-1001", "CVE-2026-1002")
    less = updates_finding("windows-update-missing", "CVE-2026-1002")

    def record(exploited: int, *, complete: bool = True, revision: int = 5870) -> dict[str, Any]:
        judged = {"checked": True, "undecided": [], "exploited": exploited}
        host_record = updates_record(updates=judged)
        host_record["windows"] = host_record["windows"] | {"revision": revision}
        return host_record | {"inventory_complete": complete}

    def changes(now: dict[str, Any], found: Finding = less) -> list[tuple[Change, str]]:
        result = diff_scans(
            snapshot("old", findings=[old], hosts=[host()], ssh_hosts={HOST: record(2)}),
            snapshot("new", findings=[found], hosts=[host()], ssh_hosts={HOST: now}),
        )
        return [(e.change, e.reason) for e in result.entries]

    news = [(Change.NEW, ""), (Change.CLOSED, "replaced")]
    assert changes(record(1, complete=False)) == [(Change.UNCHANGED, "")]
    # The login read everything, or another build.
    assert changes(record(1)) == changes(record(1, complete=False, revision=5871)) == news
    # A flaw that is newly exploited is news, whatever the login read.
    another = updates_finding("windows-update-missing", "CVE-2026-1003", "CVE-2026-1002")
    assert changes(record(1, complete=False), another) == news


@pytest.mark.parametrize(
    ("dotnet", "expected"),
    [
        ({"checked": False, "reason": "in_windows"}, (Change.CLOSED, "check_ran", "")),
        # .NET Framework 4.8 since then, which has updates of its own.
        (
            {"checked": False, "reason": "not_on_this_release"},
            (Change.CLOSED, "check_ran", "not decided: CVE-2026-1002"),
        ),
        (
            {"checked": False, "reason": "not_read"},
            (Change.NOT_RETESTED, "updates_not_judged", "not_read"),
        ),
        ({"checked": True, "undecided": []}, (Change.CLOSED, "check_ran", "")),
    ],
)
def test_dotnet_flaws_that_windows_own_update_fixed(
    dotnet: dict[str, Any], expected: tuple[Change, str, str]
) -> None:
    old = updates_finding("windows-update-missing", "CVE-2026-1001", "CVE-2026-1002")
    was = {"checked": False, "reason": "in_windows", "missing_in_windows": ["CVE-2026-1002"]}
    result = diff_scans(
        snapshot(
            "old", findings=[old], hosts=[host()], ssh_hosts={HOST: updates_record(dotnet=was)}
        ),
        snapshot(
            "new", findings=[], hosts=[host()], ssh_hosts={HOST: updates_record(dotnet=dotnet)}
        ),
    )
    entry = only(result.entries)
    assert (entry.change, entry.reason, entry.detail) == expected


def test_older_data_does_not_close_a_windows_finding() -> None:
    def judged(source: str, month: str = "") -> dict[str, Any]:
        updates = {"checked": True, "undecided": [], "data_month": month or source}
        return updates_record(updates=updates | {"source_month": source})

    old = updates_finding("windows-update-missing", "CVE-2026-1001")
    closed = (Change.CLOSED, "check_ran", "")
    for before, now, expected in (
        (judged("2026-12"), judged("2026-11"),
         (Change.NOT_RETESTED, "updates_not_judged", "older_data")),
        (judged("2026-11"), judged("2026-12"), closed),
        # Upgraded to a release whose own rows end earlier: the same data.
        (judged("2026-12"), judged("2026-12", "2026-11"), closed),
    ):  # fmt: skip
        entry = only(
            diff_scans(
                snapshot("old", findings=[old], hosts=[host()], ssh_hosts={HOST: before}),
                snapshot("new", findings=[], hosts=[host()], ssh_hosts={HOST: now}),
            ).entries
        )
        assert (entry.change, entry.reason, entry.detail) == expected


def kev_guess(cve: str = "CVE-2026-1001") -> Finding:
    said = "The SMB2 NTLM challenge on port 445 reports Windows 6.3.9600 (Windows Server 2012 R2);"
    return finding(WINDOWS_KEV, port=445, via=WINDOWS_VIA, summary=said).model_copy(
        update={"cve": (cve,), "id": f"guess-{cve}"}
    )


def kev_summary(*cves: str) -> Finding:
    text = f"They matter once an attacker has an account on the host. {', '.join(cves)}."
    return finding("windows-kev-other", port=445, via=WINDOWS_VIA).model_copy(
        update={"description": text, "id": "summary"}
    )


@pytest.mark.parametrize(
    ("old", "answered", "expected"),
    [
        (kev_guess(), {"CVE-2026-1001": "fixed"}, (Change.CLOSED, "login_showed_fix")),
        (kev_guess(), {"CVE-2026-1001": "missing"}, (Change.CLOSED, "replaced")),
        (kev_guess(), {"CVE-2026-1001": "other_release"}, (Change.CLOSED, "other_release")),
        # The login left it open: the rules for the network's findings decide.
        (kev_guess(), {"CVE-2026-1009": "fixed"}, (Change.NOT_RETESTED, "check_not_run")),
        (
            kev_summary("CVE-2026-1001", "CVE-2026-1002"),
            {"CVE-2026-1001": "fixed", "CVE-2026-1002": "other_release"},
            (Change.CLOSED, "login_showed_fix"),
        ),
        (
            kev_summary("CVE-2026-1001", "CVE-2026-1002"),
            {"CVE-2026-1001": "fixed", "CVE-2026-1002": "missing"},
            (Change.CLOSED, "replaced"),
        ),
        (
            kev_summary("CVE-2026-1001", "CVE-2026-1002"),
            {"CVE-2026-1001": "fixed"},
            (Change.NOT_RETESTED, "check_not_run"),
        ),
    ],
)
def test_guesses_that_a_login_answered(
    old: Finding, answered: dict[str, str], expected: tuple[Change, str]
) -> None:
    before = snapshot("old", findings=[old], hosts=[host(445)])
    record = updates_record(answered=answered)
    missing = [c for c, said in answered.items() if said == "missing"]
    held = [updates_finding("windows-update-missing", *missing)] if missing else []
    after = snapshot("new", findings=held, hosts=[host(445)], runs=[run("x", port=445)],
                     ssh_hosts={HOST: record})  # fmt: skip
    (entry,) = [e for e in diff_scans(before, after).entries if e.finding.id == old.id]
    assert (entry.change, entry.reason) == expected


def test_what_the_network_said_of_the_same_windows_is_no_fix() -> None:
    """The build is the one it was: the end of life has moved, or CISA took the flaw out."""
    said = "NTLM on port 445 reports Windows 10.0.{} (Windows Server 2022);"

    def scan(name: str, build: int, *found: Finding, direct: bool = False) -> ScanSnapshot:
        seen = finding(WINDOWS_VIA, port=445, summary=said.format(build))
        runs = [run(plugin_id, port=445) for plugin_id in (MATCH_PLUGIN_ID, WINDOWS_VIA)]
        if direct:
            runs.append(run("smb-ms17-010", port=445))
        return snapshot(name, findings=[seen, *found], hosts=[host(445)], runs=runs)

    def reason(old: Finding, new: ScanSnapshot) -> str:
        entries = diff_scans(scan("old", 20348, old), new).entries
        (entry,) = [e for e in entries if e.finding.id == old.id]
        assert entry.change is Change.CLOSED
        return entry.reason

    guess = kev_guess("CVE-2017-0144").model_copy(
        update={"evidence": Evidence(summary=said.format(20348))}
    )
    ended = windows_eol(20348, login=False, release="Server 2022")
    assert reason(guess, scan("new", 20348)) == reason(ended, scan("new", 20348)) == "data_changed"
    # Another build, or a direct test that answered the guess.
    assert reason(guess, scan("new", 26100)) == reason(ended, scan("new", 26100)) == "check_ran"
    assert reason(guess, scan("new", 20348, direct=True)) == "check_ran"
    other = guess.model_copy(update={"cve": ("CVE-2020-1472",), "id": "other"})
    assert reason(other, scan("new", 20348, direct=True)) == "data_changed"


def test_paid_updates_are_no_other_windows() -> None:
    """Windows 10 got ESU between two logins: nothing was replaced, and nothing in the data."""

    def scan(name: str, esu: bool | None, *found: Finding) -> ScanSnapshot:
        windows = {"build": 19045, "installation_type": "Client", "edition": "Professional"}
        matching = {"release": "windows:10-22h2", "eol_checked": True, "esu": esu}
        record = windows_record(windows=windows, matching=matching)
        return snapshot(name, findings=[*found], hosts=[host(22)], ssh_hosts={HOST: record})

    old = windows_eol(19045, login=True, release="10 version 22H2")
    for before, now, reason in (
        (False, True, "login_showed_support"),
        (None, True, "login_showed_support"),
        (False, False, "data_changed"),
    ):
        assert gone(scan("old", before, old), scan("new", now)).reason == reason


def test_a_login_that_read_the_same_windows_shows_no_update() -> None:
    old = updates_finding("windows-update-missing", "CVE-2026-1001")

    def scan(name: str, revision: int, *found: Finding, **more: Any) -> ScanSnapshot:
        record = updates_record()
        read = {"revision": revision, "packages": ["KB5000001"], "dotnet_release": 528040}
        record["windows"] = record["windows"] | read | more
        return snapshot(name, findings=[*found], hosts=[host(22)], ssh_hosts={HOST: record})

    before = scan("old", 5870, old)
    assert gone(before, scan("new", 5870)).reason == "data_changed"
    assert gone(before, scan("new", 5871)).reason == "check_ran"
    assert (
        gone(before, scan("new", 5870, packages=["KB5000001", "KB5000002"])).reason == "check_ran"
    )


@pytest.mark.parametrize("answered", [{}, {"CVE-2017-0144": "fixed"}])
def test_a_guess_that_a_direct_test_confirmed_is_not_called_gone(answered: dict[str, str]) -> None:
    guess, other = kev_guess("CVE-2017-0144"), kev_guess("CVE-2020-1472")
    before = snapshot("old", findings=[guess, other], hosts=[host(445)])
    seen = finding(WINDOWS_VIA, port=445)
    shown = finding("smb-ms17-010", port=445).model_copy(
        update={"cve": ("CVE-2017-0143", "CVE-2017-0144")}
    )
    runs = [run(i, port=445) for i in (WINDOWS_VIA, MATCH_PLUGIN_ID, "smb-ms17-010")]
    after = snapshot("new", findings=[seen, shown], hosts=[host(445)], runs=runs,
                     ssh_hosts={HOST: updates_record(answered=answered)})  # fmt: skip
    entries = {e.finding.id: (e.change, e.reason) for e in diff_scans(before, after).entries}
    assert entries[guess.id] == (Change.NOT_RETESTED, "found_directly")
    assert entries[other.id][1] != "found_directly"  # the test says nothing of another flaw
    # The same flaw on another host says nothing of this one.
    there = snapshot("new", findings=[seen, shown.model_copy(update={"host": "10.20.0.99"})],
                     hosts=[host(445)], runs=runs)  # fmt: skip
    entries = {e.finding.id: (e.change, e.reason) for e in diff_scans(before, there).entries}
    assert entries[guess.id] == (Change.CLOSED, "check_ran")


@pytest.mark.parametrize("answer", ["undecided", "missing"])
def test_an_answer_that_no_finding_carries_closes_nothing(answer: str) -> None:
    before = snapshot("old", findings=[kev_guess()], hosts=[host(445)])
    record = updates_record(answered={"CVE-2026-1001": answer})
    after = snapshot("new", findings=[], hosts=[host(445)], runs=[run("x", port=445)],
                     ssh_hosts={HOST: record})  # fmt: skip
    entry = only(diff_scans(before, after).entries)
    assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "updates_not_judged")


def unread(why: str = "") -> dict[str, Any]:
    undecided = [{"cve": "CVE-2026-1001", "why": why}] if why else []
    dotnet = {"checked": False, "reason": "not_read"}
    return updates_record(updates={"checked": True, "undecided": undecided}, dotnet=dotnet)


def test_a_guess_that_is_back_because_the_login_failed_says_so() -> None:
    answered = updates_record(answered={"CVE-2026-1001": "fixed"})
    before = snapshot("old", findings=[], hosts=[host(445)], ssh_hosts={HOST: answered})
    for record, reason in (
        (None, "answered_before"),
        (windows_record(status="timeout"), "answered_before"),
        # Logged in, but the login broke off before the updates.
        (updates_record(updates={"checked": False, "reason": "not_read"}), "answered_before"),
        # Logged in, and the package list was not read.
        (unread("kind_unknown") | {"inventory_complete": False}, "answered_before"),
        (unread() | {"inventory_complete": False}, "answered_before"),
        # It was read and does not show the kind of updates, or the data decides nothing.
        (unread("kind_unknown"), ""),
        (unread("separate") | {"inventory_complete": False}, ""),
        # Another machine may have the address.
        (windows_record(status="host_key_mismatch"), ""),
        (updates_record(answered={}), ""),  # logged in, and it is open again
    ):
        hosts = {} if record is None else {HOST: record}
        after = snapshot("new", findings=[kev_guess()], hosts=[host(445)], ssh_hosts=hosts)
        result = diff_scans(before, after)
        entry = only(result.entries)
        assert (entry.change, entry.reason) == (Change.NEW, reason)
        assert ("in this scan no login did" in render_diff_text(result)) == bool(reason)
    # The old login was on another Windows than the one the network shows now.
    answered["windows"]["build"] = 20348
    before = snapshot("old", findings=[], hosts=[host(445)], ssh_hosts={HOST: answered})
    after = snapshot("new", findings=[kev_guess()], hosts=[host(445)])
    assert only(diff_scans(before, after).entries).reason == ""


def test_an_end_of_life_that_a_login_had_answered() -> None:
    """Windows with Extended Security Updates, or an LTSC edition: only a login tells."""
    settled = windows_record()
    before = snapshot("old", findings=[], hosts=[host(445)], ssh_hosts={HOST: settled})
    for status, reason in (("auth_failed", "answered_before"), ("host_key_unknown", "")):
        after = snapshot(
            "new", findings=[windows_eol(login=False)], hosts=[host(445)],
            ssh_hosts={HOST: windows_record(status=status, matching={})},
        )  # fmt: skip
        entry = only(diff_scans(before, after).entries)
        assert (entry.change, entry.reason) == (Change.NEW, reason)


def test_an_openssh_finding_with_another_id_replaces_the_old_one() -> None:
    def openssh(key: str, *exploited: str) -> Finding:
        text = f", {len(exploited)} of them exploited in the wild (CISA KEV): {exploited}."
        update = {
            "id": key,
            "cve": (*exploited, "CVE-2026-9"),
            "description": f"Microsoft lists flaws{text}"
            if exploited
            else "Microsoft lists flaws.",
        }
        return finding("windows-openssh-outdated", port=22).model_copy(update=update)

    old, new = openssh("a", "CVE-2026-1"), openssh("b", "CVE-2026-2", "CVE-2026-1")
    ran = [run("windows-openssh-outdated", port=22)]
    before = snapshot("old", findings=[old], hosts=[host(22)])
    result = diff_scans(before, snapshot("new", findings=[new], hosts=[host(22)], runs=ran))
    (gone_,) = [e for e in result.entries if e.finding.id == "a"]
    assert (gone_.change, gone_.reason) == (Change.CLOSED, "replaced")
    entry = gone(before, snapshot("new", findings=[], hosts=[host(22)], runs=ran))
    assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")
    # The id names the exploited flaws, and a scan without a login may know none of them.
    result = diff_scans(
        before, snapshot("new", findings=[openssh("c")], hosts=[host(22)], runs=ran)
    )
    assert [(e.change, e.finding.id) for e in result.entries] == [(Change.UNCHANGED, "c")]
    # Another version is another finding.
    other = openssh("c").model_copy(update={"title": "another version"})
    result = diff_scans(before, snapshot("new", findings=[other], hosts=[host(22)], runs=ran))
    assert [(e.change, e.finding.id) for e in result.entries] == [
        (Change.NEW, "c"), (Change.CLOSED, "a"),
    ]  # fmt: skip


def test_what_shows_that_an_openssh_server_was_not_there_before() -> None:
    f = finding("windows-openssh-outdated", port=22)
    ran = [run("windows-openssh-outdated", port=22)]
    listed = {"checks_enabled": True, "ports": "22,443"}
    without = {"checks_enabled": True, "ports": "443"}
    for earlier, shown in (
        (snapshot("old", hosts=[]), False),
        (snapshot("old", hosts=[host(443)]), True),  # looked, and the port was closed
        (snapshot("old", hosts=[host(443)], info=listed), True),
        (snapshot("old", hosts=[host(443)], info=without), False),
        (snapshot("old", hosts=[host(443, engine="connect")]), False),  # another top 1000
        (snapshot("old", hosts=[host(443, complete=False)]), False),
        (snapshot("old", hosts=[host(22)]), False),  # the check did not run
        (snapshot("old", hosts=[host(22)], runs=ran), True),
    ):
        assert shown_gone(f, snapshot("new", findings=[f], hosts=[host(22)]), earlier) is shown


def test_end_of_life_of_a_linux_host_needs_data_to_close() -> None:
    old = finding("os-eol", port=None, via="ssh:os-release")
    upgraded = (Change.CLOSED, "check_ran")
    the_same = (Change.CLOSED, "data_changed")  # the end of life itself has moved
    unknown = (Change.NOT_RETESTED, "support_not_judged")
    for judged, first, again in (
        ({"eol_checked": True}, upgraded, the_same),
        ({"eol_checked": False}, unknown, unknown),
        ({}, upgraded, the_same),  # a scan from before that was recorded
    ):
        record = ssh_record() | {"matching": {"release": "debian:12", "data": True} | judged}
        now = snapshot("new", findings=[], hosts=[host(22)], ssh_hosts={HOST: record})
        for was, reason in ((None, first), ("debian:12", again), ("debian:11", upgraded)):
            before = ssh_record() | {"matching": {"release": was, "eol_checked": True}}
            hosts = {} if was is None else {HOST: before}
            then = snapshot("old", findings=[old], hosts=[host(22)], ssh_hosts=hosts)
            entry = gone(then, now)
            assert (entry.change, entry.reason) == reason


@pytest.mark.parametrize(
    ("was", "now", "reason"),
    [
        (("fedora", "41", "Fedora Linux"), ("fedora", "41", "Fedora Linux"), "data_changed"),
        (("fedora", "41", "Fedora Linux"), ("fedora", "42", "Fedora Linux"), "check_ran"),
        (
            ("ol", "7.8", "Oracle Linux Server"),
            ("ol", "7.9", "Oracle Linux Server"),
            "data_changed",
        ),
        # CentOS Linux and CentOS Stream both say 8.
        (("centos", "8", "CentOS Linux"), ("centos", "8", "CentOS Stream"), "check_ran"),
        (("amzn", "2", "Amazon Linux"), ("amzn", "2023", "Amazon Linux"), "check_ran"),
        (None, ("fedora", "41", "Fedora Linux"), "check_ran"),
    ],
)
def test_the_end_of_life_of_a_release_without_advisories(
    was: tuple[str, str, str] | None, now: tuple[str, str, str], reason: str
) -> None:
    """The database has no advisories for these, so the login's record names no release."""

    def scan(name: str, os: tuple[str, str, str] | None, *found: Finding) -> ScanSnapshot:
        read = None if os is None else dict(zip(("id", "version_id", "name"), os, strict=True))
        matching = {"release": None, "data": False, "eol_checked": True}
        record = ssh_record(os=read, matching=matching)
        return snapshot(name, findings=[*found], hosts=[host(22)], ssh_hosts={HOST: record})

    old = finding("os-eol", port=None, via="ssh:os-release")
    entry = gone(scan("old", was, old), scan("new", now))
    assert (entry.change, entry.reason) == (Change.CLOSED, reason)


def test_a_kernel_whose_source_has_another_name() -> None:
    """Debian builds the kernel's image from ``linux-signed-amd64``, and only what is for
    developers from ``linux``."""
    title = "Security updates missing: linux (installed 6.1.119-1, fixed in 6.1.123-1)"
    old = ssh_finding().model_copy(update={"title": title})

    def scan(name: str, version: str, *found: Finding, headers: bool = False) -> ScanSnapshot:
        image = "linux-image-6.1.0-28-amd64"
        packages = [[image, version, "amd64", "linux-signed-amd64", version]]
        if headers:
            packages.append(["linux-libc-dev", "6.1.123-1", "amd64", "linux", "6.1.123-1"])
        record = ssh_record(packages=packages)
        record["matching"] = record["matching"] | {"kernel": f"{image} {version}"}
        return snapshot(name, findings=[*found], hosts=[host(22)], ssh_hosts={HOST: record})

    before = scan("old", "6.1.119-1", old)
    assert gone(before, scan("new", "6.1.119-1")).reason == "data_changed"
    assert gone(before, scan("new", "6.1.123-1")).reason == "check_ran"
    # What is for developers says nothing of the kernel that runs.
    assert gone(before, scan("new", "6.1.119-1", headers=True)).reason == "data_changed"


def test_a_package_that_is_as_it_was_is_no_fix() -> None:
    """Rule V: the advisory was withdrawn. Rule SN: the update came out, and is missing."""

    def scan(name: str, *found: Finding, version: str = "1", kernel: str = "") -> ScanSnapshot:
        packages = [
            ["vim", version, "amd64", "vim", version],
            ["linux-6.1", "6", "a", "linux", "6"],
        ]
        judged = {"release": "debian:12", "data": True, "kernel_sources": ["linux"]}
        record = ssh_record() | {"packages": packages, "matching": judged | {"kernel": kernel}}
        return snapshot(name, findings=[*found], hosts=[host(22)], ssh_hosts={HOST: record})

    def package(plugin_id: str, title: str, cve: str = "CVE-2026-9") -> Finding:
        f = finding(plugin_id, port=None, via="ssh:dpkg", title=title)
        return f.model_copy(update={"cve": (cve,)})

    missing = package(
        "ssh-package-update", "Security updates missing: vim (installed 1, fixed in 2)"
    )
    assert gone(scan("old", missing), scan("new")).reason == "data_changed"
    assert gone(scan("old", missing), scan("new", version="2")).reason == "check_ran"
    waits = package("ssh-package-no-update", "Exploited, no update yet: vim (installed 1)")
    entries = diff_scans(scan("old", waits), scan("new", missing)).entries
    assert {e.finding.plugin_id: e.reason for e in entries} == {
        "ssh-package-no-update": "replaced",
        "ssh-package-update": "",
    }
    # Another flaw, after the fix of the exploited one.
    other = missing.model_copy(update={"cve": ("CVE-2026-10",)})
    later = scan("new", other, version="1.1")
    closed = [e for e in diff_scans(scan("old", waits), later).entries if e.change is Change.CLOSED]
    assert [e.reason for e in closed] == ["check_ran"]
    # The new kernel was there already: the restart is the fix.
    title = "Security updates missing: linux (installed 6, fixed in 7)"
    kernel = scan("old", package("ssh-package-update", title), kernel="linux-6.1 6")
    assert gone(kernel, scan("new", kernel="linux-6.1 6")).reason == "data_changed"
    assert gone(kernel, scan("new", kernel="linux-6.1 7")).reason == "check_ran"


def test_whether_the_older_scan_looked() -> None:
    """``DiffEntry.looked``: "new" is only news when the older scan could have found it."""
    f = finding("redis-no-auth", port=6379)
    ran = [run("redis-no-auth", port=6379)]
    listed = {"checks_enabled": True, "ports": "22,6379"}
    new = snapshot("new", findings=[f], hosts=[host(22, 6379)], runs=ran, info=listed)
    for old, looked in (
        (snapshot("old", hosts=[host(22)], info=listed), True),  # the port was closed
        (snapshot("old", hosts=[host(6379)], runs=ran, info=listed), True),
        (snapshot("old", hosts=[host(22)], info=listed | {"ports": "22"}), False),
        (snapshot("old", hosts=[host(6379)], info=listed), False),  # the checks were off
        (snapshot("old", hosts=[host(22, complete=False)], info=listed), False),
        (snapshot("old", hosts=[], info=listed), False),
    ):
        (entry,) = diff_scans(old, new).entries
        assert (entry.change, entry.looked) == (Change.NEW, looked)


def test_a_new_finding_that_the_older_database_could_not_have_shown() -> None:
    """Without endoflife.date's data, or without any list of flaws, nobody looked."""
    every = ("nvd", "cvelist", "osv", "kev", "eol")

    def scan(name: str, sources: tuple[str, ...], *found: Finding) -> ScanSnapshot:
        info = compared("one", **{s: "2026-12-01" if s in sources else "" for s in every})
        runs = [run(plugin_id, port=80) for plugin_id in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID)]
        shown = [host(web_service("nginx", "f5:nginx:1.20.0"))]
        return snapshot(name, findings=[*found], hosts=shown, runs=runs, info=info)

    flaw, ended = finding(MATCH_PLUGIN_ID, port=80), finding(EOL_PLUGIN_ID, port=80)
    for f, sources, looked in (
        (ended, every, True),
        (ended, every[:4], False),
        (flaw, every, True),
        (flaw, ("kev", "eol"), False),
        (flaw, ("nvd", "kev", "eol"), None),  # another source can be the one that names it
    ):
        (entry,) = diff_scans(scan("old", sources), scan("new", every, f)).entries
        assert (entry.change, entry.looked) == (Change.NEW, looked), (f.plugin_id, sources)


GRAFANA = "grafana:grafana"


def grafana_at(site: str, version: str = "9.5.2") -> ProgramSeen:
    return seen(site, "Grafana", port=3000, product=GRAFANA, version=version)


def nothing_at(site: str) -> ProgramSeen:
    return seen(site, "", port=3000)


@pytest.mark.parametrize(
    ("now", "info", "match"),
    [
        # What the finding of web-product itself and a match by the version end as.
        ([nothing_at("a.test"), nothing_at("b.test")], "check_ran", "check_not_run"),
        ([nothing_at("a.test")], *["site_not_asked: b.test"] * 2),
        ([nothing_at("a.test"), nothing_at("")], *["site_not_asked: b.test"] * 2),
        # Upgraded at one name; the other one hides its version, or shows no program.
        ([grafana_at("a.test", "12.0.1"), grafana_at("b.test", "")], "check_ran", "check_not_run"),
        ([grafana_at("a.test", "12.0.1"), nothing_at("b.test")], "check_ran", "check_not_run"),
        ([grafana_at("a.test", "12.0.1"), grafana_at("b.test", "12.1.0")], *["check_ran"] * 2),
        # Hidden at a name that is new: which version is there is not known either.
        (
            [
                grafana_at("a.test", "12.0.1"),
                grafana_at("b.test", "12.0.1"),
                grafana_at("c.test", ""),
            ],
            "check_ran",
            "check_not_run",
        ),
        # Made before schema 8, which keeps them: go by the names the host had.
        ([], "check_ran", "check_ran"),
    ],
)  # fmt: skip
def test_a_program_is_gone_only_when_every_name_that_showed_it_was_asked_again(
    now: list[ProgramSeen], info: str, match: str
) -> None:
    named = [Host(address=HOST, hostnames=("a.test", "b.test"), services=(Service(port=3000),))]
    program = finding("web-product", port=3000, title="Grafana 9.5.2", component=GRAFANA)
    cve = finding(MATCH_PLUGIN_ID, port=3000, via="web-product", component=GRAFANA)
    old = snapshot("old", findings=[program, cve], hosts=named)
    old = dataclasses.replace(old, programs=[grafana_at("a.test"), grafana_at("b.test")])
    runs = [run(MATCH_PLUGIN_ID, port=3000), run("web-product", port=3000)]
    new = dataclasses.replace(snapshot("new", hosts=named, runs=runs), programs=now)
    versions = {p.version for p in now if p.program} if now else {"12.0.1"}
    new.components.extend(component(GRAFANA, v, 3000, "web-product") for v in versions)
    entries = {e.finding.plugin_id: e for e in diff_scans(old, new).entries}
    for plugin_id, expected in (("web-product", info), (MATCH_PLUGIN_ID, match)):
        entry = entries[plugin_id]
        reason, _, sites = expected.partition(": ")
        assert (entry.reason, entry.change is Change.CLOSED) == (reason, reason == "check_ran")
        if sites:
            assert entry.detail == sites


@pytest.mark.parametrize(
    ("before", "now", "gap", "closed"),
    [
        # A proxy without a backend for the address, and an icon that got no answer.
        ("a.test", [nothing_at(""), grafana_at("a.test", "11.2.0")], "no_result", True),
        ("", [grafana_at("", "11.2.0")], "no_result", True),
        # Its version was not read, it was not seen, or the site was not asked.
        ("a.test", [nothing_at(""), grafana_at("a.test", "")], "no_result", False),
        ("a.test", [grafana_at("", "11.2.0"), nothing_at("a.test")], "no_result", False),
        ("a.test", [grafana_at("", "11.2.0")], "no_result", False),
        ("a.test", [grafana_at("a.test", "11.2.0")], "error", False),
        (None, [grafana_at("", "11.2.0")], "no_result", False),  # from before schema 8
    ],
)
def test_a_gap_elsewhere_does_not_keep_the_match_of_a_version_that_was_replaced(
    before: str | None, now: list[ProgramSeen], gap: CheckStatus, closed: bool
) -> None:
    named = [Host(address=HOST, hostnames=("a.test",), services=(Service(port=3000),))]
    cve = finding(MATCH_PLUGIN_ID, port=3000, via="web-product", component=GRAFANA)
    old = snapshot("old", findings=[cve], hosts=named)
    if before is not None:
        old = dataclasses.replace(old, programs=[grafana_at(before)])
    product = run("web-product", gap, port=3000, detail="HTTP 503 to 2 of 4 requests")
    runs = [run(MATCH_PLUGIN_ID, port=3000), product]
    new = dataclasses.replace(snapshot("new", hosts=named, runs=runs), programs=now)
    new.components.extend(
        component(GRAFANA, p.version, 3000, "web-product") for p in now if p.program
    )
    entry = gone(old, new)
    if closed:
        assert (entry.change, entry.reason) == (Change.CLOSED, "check_ran")
    else:
        assert (entry.change, entry.reason) == (Change.NOT_RETESTED, "check_not_run")
        assert entry.detail == f"web-product: {gap}: HTTP 503 to 2 of 4 requests"
    # Matching itself must have run all the same.
    new.check_runs[0] = run(MATCH_PLUGIN_ID, "no_result", port=3000)
    assert gone(old, new).change is Change.NOT_RETESTED


def test_a_part_of_a_program_is_at_the_sites_of_the_program() -> None:
    """Pi-hole tells the version of its core next to its own. CVE-2020-8816 is in the core."""
    core, pi_hole = "pi-hole:pi-hole", "pi-hole:web_interface"

    def at(site: str, version: str) -> ProgramSeen:
        return seen(site, "Pi-hole", port=3000, product=pi_hole, version=version)

    named = [Host(address=HOST, hostnames=("a.test", "b.test"), services=(Service(port=3000),))]
    cve = finding(MATCH_PLUGIN_ID, port=3000, via="web-product", component=core)
    old = snapshot("old", findings=[cve], hosts=named)
    old = dataclasses.replace(old, programs=[at("a.test", "4.0"), nothing_at("b.test")])
    cases: tuple[tuple[CheckStatus, str, str], ...] = (
        ("ran", "5.21", "check_ran"),
        ("no_result", "5.21", "check_ran"),  # another site, or the address, answers 503
        ("no_result", "", "check_not_run"),
        ("ran", "", "check_not_run"),
    )
    for status, version, reason in cases:
        runs = [run(MATCH_PLUGIN_ID, port=3000), run("web-product", status, port=3000)]
        new = snapshot("new", hosts=named, runs=runs)
        new.programs.append(at("a.test", version))
        new.components.append(component(core, "5.18.3", 3000, "web-product"))
        assert gone(old, new).reason == reason, (status, version)


def test_a_program_seen_before_schema_8_needs_every_name_of_the_host() -> None:
    named = Host(address=HOST, hostnames=("a.test", "b.test"), services=(Service(port=3000),))
    program = finding("web-product", port=3000, title="Grafana 9.5.2", component=GRAFANA)
    old = snapshot("old", findings=[program], hosts=[named])
    new = snapshot("new", hosts=[named], runs=[run("web-product", port=3000)])
    for sites, reason, left in (
        (["", "a.test"], "site_not_asked", "b.test"),
        (["a.test", "b.test"], "site_not_asked", "by address"),
        (["", "a.test", "b.test"], "check_ran", ""),
    ):
        entry = gone(old, dataclasses.replace(new, programs=[nothing_at(s) for s in sites]))
        assert (entry.reason, entry.detail) == (reason, left)


# -- the same version, compared in another way (rule V) ---------------------------------------

POSTGRESQL = "postgresql:postgresql"


def compared(
    code: str | None = "one", *outdated: str, nvd: str = "2026-11-30", **synced: str
) -> dict[str, Any]:
    """``scan_info`` of a scan that was matched by ``code``, with sources synced on these days.
    ``outdated``: those that an older Sussus had read. No ``code``: it made the scan too."""
    states = [
        {"source": source, "last_success": f"{at}T06:00:00+00:00", "records": 1}
        for source, at in ({"nvd": nvd, "cvelist": "2026-11-30", "eol": nvd} | synced).items()
        if at
    ]
    info = {"checks_enabled": True, "ports": "1-65535", "vulndb": states}
    info |= {"component_sources": {s["source"]: s["last_success"] for s in states}}
    if code is None:
        return info
    readers = {s: "" if s in outdated else "1" for s in ("nvd", "cvelist")}
    return info | {"matching": code, "vulndb_outdated": [*outdated], "vulndb_readers": readers}


def postgresql(version: str, *more: str) -> Host:
    cpes = tuple(f"cpe:2.3:a:{POSTGRESQL}:{v}:*:*:*:*:*:*:*" for v in (version, *more))
    return host(Service(port=5432, name="postgresql", product="PostgreSQL DB", cpe23=cpes))


def of_version(
    version: str,
    product: str = POSTGRESQL,
    port: int = 5432,
    via: str = "",
    sites: tuple[str, ...] = (),
    changed: str = "2024-11-14",
) -> Finding:
    """CVE-2024-10979 in PostgreSQL 14.10, which its own record marks as ``rpm``."""
    matched = Matched(name="PostgreSQL", version=version)
    more = {"matched": matched, "changed": changed, "sites": sites}
    f = finding(MATCH_PLUGIN_ID, port=port, via=via, component=product)
    return f.model_copy(update=more)


@pytest.mark.parametrize(
    ("before", "after", "reason"),
    [
        (compared("one"), compared("two"), "compared_anew"),
        (compared(None), compared("two"), "compared_anew"),  # from before it was kept
        (compared(None), compared(None), "compared_anew"),  # both are
        (compared("one"), compared("one"), "data_changed"),
        # The same Sussus: "sussus db sync" read the sources again in between.
        (compared("one", "nvd", "cvelist"), compared("one"), "compared_anew"),
    ],
)
def test_a_match_that_is_gone_on_the_same_version_is_no_fix(
    before: dict[str, Any], after: dict[str, Any], reason: str
) -> None:
    runs = [run(p, port=5432) for p in (MATCH_PLUGIN_ID, EOL_PLUGIN_ID)]
    f = of_version("14.10")
    eol = finding(EOL_PLUGIN_ID, port=5432, component=POSTGRESQL)
    old = snapshot("old", findings=[f, eol], hosts=[postgresql("14.10")], info=before)
    new = snapshot("new", hosts=[postgresql("14.10")], runs=runs, info=after)
    entries = {e.finding.plugin_id: e for e in diff_scans(old, new).entries}
    said = entries[MATCH_PLUGIN_ID]
    assert (said.change, said.reason, said.detail) == (Change.CLOSED, reason, "")
    assert entries[EOL_PLUGIN_ID].reason == "data_changed"  # nothing is compared
    updated = dataclasses.replace(new, hosts=[postgresql("14.23")])
    assert {e.reason for e in diff_scans(old, updated).entries} == {"check_ran"}


def test_a_library_that_is_gone_says_nothing_of_the_other_version() -> None:
    """A page with jQuery 1.12.4 and 3.4.1 lost the older one."""
    runs = [run(MATCH_PLUGIN_ID, port=80), run("web-js-libraries", port=80)]

    def page(name: str, *versions: str, found: tuple[Finding, ...] = ()) -> ScanSnapshot:
        scan = snapshot(name, findings=[*found], hosts=[host(80)], runs=runs, info=compared(name))
        seen = [component("npm:jquery", v, 80, "web-js-libraries") for v in versions]
        return dataclasses.replace(scan, components=seen)

    for version, reason in (("3.4.1", "compared_anew"), ("1.12.4", "check_ran")):
        f = of_version(version, "npm:jquery", 80, "web-js-libraries")
        entry = gone(page("old", "1.12.4", "3.4.1", found=(f,)), page("new", "3.4.1"))
        assert (entry.change, entry.reason) == (Change.CLOSED, reason)
        # A finding from before ``matched`` does not say which: every version must be there.
        f = f.model_copy(update={"matched": None})
        old = page("old", "1.12.4", "3.4.1", found=(f,))
        assert gone(old, page("new", "3.4.1")).reason == "check_ran"
        assert gone(old, page("new", "3.4.1", "1.12.4")).reason == "compared_anew"


def test_an_edition_that_was_read_later_is_another_answer() -> None:
    """CVE-2025-11374 is fixed in Consul Enterprise 1.21.6, not in the ordinary 1.21.6."""
    consul, check = "hashicorp:consul", "consul-anonymous-access"
    f = of_version("1.21.6", consul, 8500, check)
    runs = [run(MATCH_PLUGIN_ID, port=8500), run(check, port=8500)]
    read = component(consul, "1.21.6", 8500, check)
    old = snapshot("old", findings=[f], hosts=[host(8500)], info=compared("one"))
    old = dataclasses.replace(old, components=[read])
    new = snapshot("new", hosts=[host(8500)], runs=runs, info=compared("one"))
    for edition, reason in (("enterprise", "check_ran"), ("", "data_changed")):
        now = read.model_copy(update={"edition": edition})
        assert gone(old, dataclasses.replace(new, components=[now])).reason == reason


NEW_WAY = compared("two")
NEWER = compared("two", nvd="2026-12-05")
HALF_READ = compared("two", "cvelist", nvd="2026-12-05", cvelist="2026-12-05")


@pytest.mark.parametrize(
    ("f", "before", "was", "after", "anew"),
    [
        (of_version("14.10"), compared("one"), "14.10", NEW_WAY, True),
        (of_version("14.10"), compared(None), "14.10", NEW_WAY, True),
        (of_version("14.10"), compared("one", "nvd"), "14.10", compared("one"), True),
        (of_version("14.10"), compared("one"), "14.10", compared("one"), False),
        # The host has changed, or the older scan did not read the version.
        (of_version("14.10"), compared("one"), "14.9", NEW_WAY, False),
        (of_version("14.10"), compared("one"), "*", NEW_WAY, False),
        # Changed the day before the older scan's data, which can lack it, or on none known.
        (of_version("14.10", changed="2026-11-29"), compared("one"), "14.10", NEWER, False),
        (of_version("14.10", changed="2026-11-28"), compared("one"), "14.10", NEWER, True),
        (of_version("14.10", changed=""), compared("one"), "14.10", NEWER, False),
        # The same data in both, as after an update of Sussus alone.
        (of_version("14.10", changed="2026-11-30"), compared("one"), "14.10", NEW_WAY, True),
        # The older scan's data was from before the change, though the scan was not.
        (
            of_version("14.10", changed="2026-11-20"),
            compared("one", nvd="2026-11-10"),
            "14.10",
            NEW_WAY,
            False,
        ),
        # A source that was synced once, long before, and not since, has changed nothing.
        (
            of_version("14.10", changed="2026-11-20"),
            compared("one", osv="2026-10-01"),
            "14.10",
            compared("two", nvd="2026-12-05", osv="2026-10-01"),
            True,
        ),
        # The CVE List was synced, and has not been read again: when it changed is not known.
        (of_version("14.10"), compared("one"), "14.10", HALF_READ, False),
        (of_version("14.10"), compared("one", cvelist="2026-12-05"), "14.10", HALF_READ, True),
        # Its database lacked a source, or there was none.
        (of_version("14.10"), compared("one", cvelist=""), "14.10", NEW_WAY, False),
        (of_version("14.10"), compared("one") | {"vulndb": None}, "14.10", NEW_WAY, False),
        (
            of_version("14.10"),
            compared("one", osv="2026-11-30"),
            "14.10",
            NEW_WAY,
            True,
        ),  # it had more
        # An end of life goes by its date.
        (finding(EOL_PLUGIN_ID, port=5432), compared("one"), "14.10", NEW_WAY, False),
    ],
)
def test_a_new_match_on_the_same_version(
    f: Finding, before: dict[str, Any], was: str, after: dict[str, Any], anew: bool
) -> None:
    old = snapshot("old", hosts=[postgresql(was)], info=before)
    new = snapshot("new", findings=[f], hosts=[postgresql("14.10")], info=after)
    entry = only(diff_scans(old, new).entries)
    assert (entry.change, entry.reason) == (Change.NEW, "compared_anew" if anew else "")
    elsewhere = dataclasses.replace(old, hosts=[host(22)])  # the port is new
    assert only(diff_scans(elsewhere, new).entries).reason == ""


def test_an_upgrade_of_another_product_on_the_port_does_not_make_old_flaws_news() -> None:
    """Nmap named two products there. The one the finding is about is as it was."""
    php = "cpe:2.3:a:php:php:{}:*:*:*:*:*:*:*"

    def on(name: str, version: str, found: tuple[Finding, ...]) -> ScanSnapshot:
        (service,) = postgresql("14.10").services
        both = service.model_copy(update={"cpe23": (*service.cpe23, php.format(version))})
        return snapshot(name, findings=[*found], hosts=[host(both)], info=compared(name))

    entry = only(diff_scans(on("old", "8.1", ()), on("new", "8.2", (of_version("14.10"),))).entries)
    assert (entry.change, entry.reason) == (Change.NEW, "compared_anew")


BUILD = "11.6.1+security-01"


@pytest.mark.parametrize(
    ("was", "now", "code", "reasons"),
    [
        # The Sussus of 2026-12-29 reads the build, the one before did not.
        ("11.6.1", BUILD, None, ("compared_anew", "compared_anew")),
        ("11.6.1", "11.6.2+security-01", None, ("check_ran", "")),
        # Both do: the host has got the build with the fixes.
        ("11.6.1", BUILD, "one", ("check_ran", "")),
        ("11.6.1", BUILD, "two", ("check_ran", "")),
    ],
)
def test_a_security_build_that_was_not_read_before(
    was: str, now: str, code: str | None, reasons: tuple[str, str]
) -> None:
    check, grafana = "web-product", "grafana:grafana"
    runs = [run(MATCH_PLUGIN_ID, port=3000), run(check, port=3000)]

    def page(name: str, version: str, found: Finding) -> ScanSnapshot:
        info = compared(code if name == "old" else "two")
        scan = snapshot(name, findings=[found], hosts=[host(3000)], runs=runs, info=info)
        return dataclasses.replace(scan, components=[component(grafana, version, 3000, check)])

    gone_one = of_version(was, grafana, 3000, check).model_copy(update={"id": "gone"})
    old, new = page("old", was, gone_one), page("new", now, of_version(now, grafana, 3000, check))
    said = {e.change: e.reason for e in diff_scans(old, new).entries}
    assert (said[Change.CLOSED], said[Change.NEW]) == reasons


@pytest.mark.parametrize(("began", "reason"), [(None, "compared_anew"), ("one", "check_ran")])
def test_a_resumed_scan_read_its_version_as_the_sussus_that_began_it(
    began: str | None, reason: str
) -> None:
    """The one of before 2026-12-29 kept no readers, and none are kept for it on the resume."""
    check, grafana = "web-product", "grafana:grafana"
    runs = [run(MATCH_PLUGIN_ID, port=3000), run(check, port=3000)]
    readers = {} if began is None else {"nvd": "1", "cvelist": "1"}
    resumed = compared("two") | {"component_matching": "", "component_readers": readers}
    gone_one = of_version("11.6.1", grafana, 3000, check)
    old, new = (
        dataclasses.replace(
            snapshot(name, findings=found, hosts=[host(3000)], runs=runs, info=info),
            components=[component(grafana, version, 3000, check)],
        )
        for name, version, found, info in (
            ("old", "11.6.1", [gone_one], resumed),
            ("new", BUILD, [], compared("two")),
        )
    )
    assert only(diff_scans(old, new).entries).reason == reason


@pytest.mark.parametrize(
    ("then", "reason"),
    [
        ({"component_matching": "one"}, "compared_anew"),
        ({"component_matching": ""}, "compared_anew"),  # its first part did not keep it
        ({"component_readers": {"nvd": "", "cvelist": ""}}, "compared_anew"),
        ({"component_matching": "two", "component_readers": {"nvd": "1", "cvelist": "1"}}, ""),
    ],
)
def test_a_check_compared_its_component_in_the_way_of_then(
    then: dict[str, Any], reason: str
) -> None:
    """A newer Sussus resumed the older scan, or a sync read the sources again before it ended:
    its services were compared as in the newer scan, what its checks read was not."""
    check, jquery = "web-js-libraries", "npm:jquery"
    part = component(jquery, "3.4.1", 80, check)
    for f in (of_version("3.4.1", jquery, 80, check), of_version("14.10")):
        both = [host(Service(port=80, name="http"), *postgresql("14.10").services)]
        old = snapshot("old", hosts=both, info=compared("two") | then)
        new = snapshot("new", findings=[f], hosts=both, info=compared("two"))
        before, after = (dataclasses.replace(scan, components=[part]) for scan in (old, new))
        said = only(diff_scans(before, after).entries).reason
        assert said == (reason if f.via else ""), f.component


def test_a_component_that_was_compared_before_the_sources_were_read_again() -> None:
    """The newer scan's checks ran first. Its end gave the finding the day of the data that was
    read again (``exploit_data``), so what an older Sussus read does not matter."""
    check, jquery = "web-js-libraries", "npm:jquery"
    f, part = of_version("3.4.1", jquery, 80, check), component(jquery, "3.4.1", 80, check)
    old = snapshot("old", hosts=[host(80)], info=compared("one"))
    late = NEWER | {"component_readers": {"nvd": "", "cvelist": ""}}
    unread = late | {"vulndb_outdated": ["nvd"]}
    for info, reason in ((NEWER, "compared_anew"), (late, "compared_anew"), (unread, "")):
        new = snapshot("new", findings=[f], hosts=[host(80)], info=info)
        before, after = (dataclasses.replace(scan, components=[part]) for scan in (old, new))
        assert only(diff_scans(before, after).entries).reason == reason


@pytest.mark.parametrize(
    ("ended", "reason"), [("2026-11-30T06:00:00+00:00", "compared_anew"), ("2026-12-02", "")]
)
def test_a_sync_that_ended_while_the_checks_ran_brought_new_data(ended: str, reason: str) -> None:
    check, jquery = "web-js-libraries", "npm:jquery"
    f = of_version("3.4.1", jquery, 80, check, changed="2026-12-01")
    part = component(jquery, "3.4.1", 80, check)
    old = snapshot("old", hosts=[host(80)], info=compared("one"))
    info = compared("two")
    for state in info["vulndb"]:
        state["last_success"] = ended if state["source"] == "nvd" else state["last_success"]
    new = snapshot("new", findings=[f], hosts=[host(80)], info=info)
    before, after = (dataclasses.replace(scan, components=[part]) for scan in (old, new))
    assert only(diff_scans(before, after).entries).reason == reason


def test_a_second_version_on_the_port_is_news() -> None:
    """The finding names one of them, and does not say whether it holds for the other too."""
    check, jquery = "web-js-libraries", "npm:jquery"
    f = of_version("3.4.1", jquery, 80, check)

    def page(name: str, *versions: str) -> ScanSnapshot:
        found = [f] if name == "new" else []
        scan = snapshot(name, findings=found, hosts=[host(80)], info=compared(name))
        return dataclasses.replace(
            scan, components=[component(jquery, v, 80, check) for v in versions]
        )

    for before, now, reason in (
        (["3.4.1"], ["3.4.1"], "compared_anew"),
        (["3.4.1", "1.12.4"], ["3.4.1"], "compared_anew"),
        (["3.4.1"], ["3.4.1", "1.12.4"], ""),
    ):
        entry = only(diff_scans(page("old", *before), page("new", *now)).entries)
        assert entry.reason == reason, (before, now)


@pytest.mark.parametrize(
    ("asked", "reason"),
    [
        (("",), "compared_anew"),  # nobody asked by the name: nothing says it is new there
        (("", "shop.test"), ""),  # that site had another version
    ],
)
def test_a_version_that_reached_another_name_is_news(asked: tuple[str, ...], reason: str) -> None:
    check, wordpress = "web-app-versions", "wordpress:wordpress"
    f = of_version("6.4.1", wordpress, 80, check, sites=("", "shop.test"))
    at = component(wordpress, "6.4.1", 80, check)
    checked = [run(check, port=80).model_copy(update={"site": site}) for site in asked]
    old = snapshot("old", hosts=[host(80)], runs=checked, info=compared("one"))
    old = dataclasses.replace(old, components=[at])
    new = snapshot("new", findings=[f], hosts=[host(80)], info=compared("two"))
    now = at.model_copy(update={"sites": f.sites})
    new = dataclasses.replace(new, components=[now])
    assert only(diff_scans(old, new).entries).reason == reason


def test_the_two_reasons_in_words() -> None:
    added = of_version("14.10").model_copy(update={"id": "added"})
    runs = [run(MATCH_PLUGIN_ID, port=5432)]
    hosts = [postgresql("14.10")]
    old = snapshot("old", findings=[of_version("14.10")], hosts=hosts, info=compared("one"))
    for code, words in (
        ("two", "the version is the same; Sussus compares in a new way, or the data has changed"),
        ("one", "the version is the same; the data no longer lists it"),
    ):
        new = snapshot("new", findings=[added], hosts=hosts, runs=runs, info=compared(code))
        result = diff_scans(old, new)
        text = render_diff_text(result)
        assert text.count(words) == (2 if code == "two" else 1)
        said = {
            e["finding_id"]: (e["change"], e["reason"]) for e in diff_to_dict(result)["entries"]
        }
        assert said["added"] == ("new", "compared_anew" if code == "two" else "")


# -- Installed programs on Windows (rule WP), on real findings and records ----------------

ALL_SYNCED = compared("one", kev="2026-11-30")
type Login = Callable[..., ScanSnapshot]


@pytest.fixture(scope="module")
def login(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Login]:
    """A scan whose login read these lists. ``without``: sources that its database lacked."""
    known: dict[tuple[str, ...], ProgramsData] = {}

    def scan(
        name: str,
        wide: Entries,
        narrow: Entries = (),
        *,
        without: tuple[str, ...] = (),
        info: dict[str, Any] = ALL_SYNCED,
        sql: Mapping[str, str] | None = None,
        office: str = "",
    ) -> ScanSnapshot:
        if without not in known:
            path = tmp_path_factory.mktemp("programs") / "v.sqlite"
            known[without] = ProgramsData(programs_db(path, without=without), "2026-12-29")
        lists = program_list([*wide], [*narrow], sql, office)
        match = program_match(known[without], SshHostResult(HOST, "ok", programs=lists), NOW)
        assert match is not None
        record = windows_record(programs=lists.record())
        record["matching"] = record["matching"] | {"programs": match.record}
        return snapshot(
            name,
            findings=match.findings,
            hosts=[host()],
            info=info,
            ssh_hosts={HOST: copy.deepcopy(record)},
        )

    yield scan
    for data in known.values():
        data.db.close()


def changed(scan: ScanSnapshot, *path: str, **values: Any) -> ScanSnapshot:
    """The scan with other values in this part of the login's record; None takes one out."""
    record = copy.deepcopy(scan.ssh_hosts[HOST])
    part = record
    for step in path:
        part = part[step]
    part |= values
    for key in [key for key, value in values.items() if value is None]:
        del part[key]
    return dataclasses.replace(scan, ssh_hosts={HOST: record})


def judged(scan: ScanSnapshot, **values: Any) -> ScanSnapshot:
    """The scan with other values in the one program it judged, and without its findings."""
    (one,) = scan.ssh_hosts[HOST]["matching"]["programs"]["judged"]
    after = changed(scan, "matching", "programs", judged=[one | values])
    return dataclasses.replace(after, findings=[])


def list_unread(scan: ScanSnapshot, view: str) -> ScanSnapshot:
    """The scan as it is when this list was not read to the end."""
    after = changed(scan, "matching", "programs", unread={view: "truncated"})
    part = {"reason": "truncated", "entries": 0, "installed": [], "not_compared": {}}
    return changed(after, "programs", **{view: part | {"resembling": [], "unknown": 0}})


def program_gone(
    old: ScanSnapshot, new: ScanSnapshot, plugin_id: str = PROGRAM_OUTDATED
) -> tuple[Change, str, str]:
    entries = diff_scans(old, new).entries
    (entry,) = [
        e for e in entries if e.finding.plugin_id == plugin_id and e.change is not Change.NEW
    ]
    return entry.change, entry.reason, entry.detail


def unsure(code: str) -> tuple[Change, str, str]:
    return Change.NOT_RETESTED, "programs_not_judged", code


def winrar(version: str) -> tuple[str, str]:
    return f"WinRAR {version} (64-bit)", f"{version}.0"


def postgresql_in_list(version: str) -> tuple[str, str]:
    return f"PostgreSQL {version.partition('.')[0]} ", f"{version}-1"


UPDATED = (Change.CLOSED, "program_updated", "7.23")
NOT_LISTED = (Change.CLOSED, "program_not_listed", "")


@pytest.mark.parametrize(
    ("before", "wide", "narrow", "said"),
    [
        (["7.10"], [winrar("7.23")], (), UPDATED),
        # Moved to the other list, or the older of two is gone.
        (["7.10"], (), [winrar("7.23")], UPDATED),
        (["7.10", "7.23"], [winrar("7.23")], (), UPDATED),
        # Not every entry is later: one has other flaws, or the same.
        (["7.10"], [winrar("7.13"), winrar("7.23")], (), (Change.CLOSED, "replaced", "")),
        (["7.10"], [("Notepad++ (64-bit x64)", "8.9")], (), NOT_LISTED),
        (["7.10"], (), (), NOT_LISTED),
        # Still there, in a version that says nothing.
        (["7.10"], [("WinRAR 7.30 beta 1 (64-bit)", "7.30.1")], (), unsure("not_compared")),
        (["7.10"], [("WinRAR", "")], (), unsure("not_compared")),
        (["7.10"], [winrar("99.0")], (), unsure("too_high")),
        (["7.10"], [winrar("7.23")], [("WinRAR", "")], unsure("not_compared")),
    ],
)  # fmt: skip
def test_a_program_rule_wp(
    login: Login, before: list[str], wide: Entries, narrow: Entries, said: object
) -> None:
    old = login("old", [winrar(version) for version in before])
    assert program_gone(old, login("new", wide, narrow)) == said


def test_an_entry_that_could_not_be_read_before_either_decides_nothing(login: Login) -> None:
    broken = ("WinRAR", "")
    old = login("old", [winrar("7.10")], [broken])
    assert program_gone(old, login("new", [winrar("7.23")], [broken])) == UPDATED
    assert program_gone(old, login("new", [], [broken])) == unsure("not_compared")


def test_a_name_that_resembles_the_program_keeps_the_finding_open(login: Login) -> None:
    old = login("old", [winrar("7.10")])
    new = changed(login("new", []), "programs", "64", resembling=["WinRAR"])
    assert program_gone(old, new) == unsure("not_compared")
    # Not when the program itself is there.
    new = changed(login("new", [winrar("7.23")]), "programs", "64", resembling=["WinRAR"])
    assert program_gone(old, new) == UPDATED


def test_a_program_needs_the_lists_that_showed_it(login: Login) -> None:
    old = login("old", [winrar("7.10")])
    there, elsewhere = login("new", [winrar("7.23")]), login("new", [], [winrar("7.23")])
    assert program_gone(old, list_unread(there, "32")) == UPDATED
    assert program_gone(old, list_unread(elsewhere, "64")) == unsure("not_read")
    # Gone from the one list: an update can have moved it to the other.
    assert program_gone(old, list_unread(login("new", []), "32")) == unsure("not_read")
    assert program_gone(old, list_unread(login("new", []), "64")) == unsure("not_read")


@pytest.mark.parametrize("status", ["auth_failed", "host_key_unknown"])
def test_a_program_needs_a_login(login: Login, status: str) -> None:
    old, new = login("old", [winrar("7.10")]), login("new", [winrar("7.23")])
    assert program_gone(old, dataclasses.replace(new, ssh_hosts={}))[1] == "ssh_not_run"
    change, reason, _ = program_gone(old, changed(new, status=status))
    assert change is Change.NOT_RETESTED
    assert reason == ("login_failed" if status == "auth_failed" else "host_key_unverified")


def test_records_from_another_sussus_are_never_a_fix(login: Login) -> None:
    old, new = login("old", [winrar("7.10")]), login("new", [winrar("7.23")])
    before_it = changed(changed(new, programs=None), "matching", programs=None)
    assert program_gone(old, before_it) == unsure("no_list")
    lists: tuple[Any, ...] = ({}, [], "x", {"64": None}, {"64": {"installed": [["winrar"]]}})
    for broken in lists:
        assert program_gone(old, changed(new, programs=broken))[0] is Change.NOT_RETESTED, broken
    records: tuple[Any, ...] = ({}, [], "x", {"checked": True}, {"checked": True, "judged": "x"})
    for broken in records:
        said = program_gone(old, changed(new, "matching", programs=broken))
        assert said == unsure("not_judged"), broken
    assert program_gone(old, changed(new, matching=None)) == unsure("no_database")
    # A program that is no longer in Sussus' table.
    f = old.findings[0].model_copy(update={"component": "installed:other/", "id": "other"})
    assert program_gone(dataclasses.replace(old, findings=[f]), new) == unsure("not_judged")
    # The older record does not say which version it was.
    nothing: tuple[Any, ...] = ({}, None)
    for record in nothing:
        assert program_gone(changed(old, "matching", programs=record), new) == unsure("not_judged")


@pytest.mark.parametrize("reason", ["no_data", "old_data"])
def test_programs_that_were_not_compared(login: Login, reason: str) -> None:
    old, new = login("old", [winrar("7.10")]), login("new", [winrar("7.23")])
    record = {"checked": False, "reason": reason, "unread": {}}
    assert program_gone(old, changed(new, "matching", programs=record)) == unsure(reason)
    # Whether it is in the list needs no database.
    empty = changed(login("new", []), "matching", programs=record)
    assert program_gone(old, empty) == NOT_LISTED


def test_a_program_needs_the_sources_that_it_had(login: Login) -> None:
    old = login("old", [winrar("7.10")])
    updated = [winrar("7.23")]
    assert program_gone(old, login("new", updated, without=("nvd",))) == unsure("no_data")
    assert program_gone(old, login("new", updated, without=("kev",))) == unsure("no_kev")
    for info, said in (
        (compared("one", kev="2026-11-30", cvelist=""), "cvelist"),
        (compared("one", kev="2026-11-30", eol=""), "eol"),
        (compared("one"), "kev"),
        (
            compared("one", kev="2026-11-30", nvd="2026-11-20", eol="2026-11-30"),
            "nvd from 2026-11-20, the older scan's from 2026-11-30",
        ),
    ):
        new = login("new", updated, info=info)
        assert program_gone(old, new) == (Change.NOT_RETESTED, "no_database", said)


def test_the_other_line_of_a_program_is_named(login: Login) -> None:
    old = login("old", [postgresql_in_list("13.4")])
    new = login("new", [postgresql_in_list("14.25"), postgresql_in_list("15.20")])
    moved = (Change.CLOSED, "line_not_listed", "PostgreSQL 14.25, PostgreSQL 15.20")
    assert program_gone(old, new) == moved == program_gone(old, new, PROGRAM_EOL)
    # The new line is out of support too, which is news.
    added = [e.finding for e in diff_scans(old, new).entries if e.change is Change.NEW]
    assert [(f.plugin_id, f.component) for f in added] == [(PROGRAM_EOL, "installed:postgresql/14")]
    assert program_gone(old, login("new", []), PROGRAM_EOL)[1] == "program_not_listed"


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (
            ("Apache Tomcat 9.0 Tomcat9 (remove only)", "9.0.81"),
            ("Apache Tomcat 99.0 Tomcat99 (remove only)", "99.0.1"),
        ),
        (
            ("Mozilla Firefox ESR (x64 en-US)", "128.0"),
            ("Mozilla Firefox ESR (x64 en-US)", "999.0"),
        ),
    ],
)
def test_a_number_that_can_have_been_misread_is_no_other_line(
    login: Login, before: tuple[str, str], after: tuple[str, str]
) -> None:
    assert program_gone(login("old", [before]), login("new", [after])) == unsure("too_high")


def test_a_line_that_another_sussus_named_otherwise_is_not_gone(login: Login) -> None:
    old = login("old", [winrar("7.10")])
    (one,) = old.ssh_hosts[HOST]["matching"]["programs"]["judged"]
    f = old.findings[0].model_copy(update={"component": "installed:winrar/7", "id": "then"})
    old = changed(old, "matching", "programs", judged=[one | {"line": "7"}])
    old = dataclasses.replace(old, findings=[f])
    assert program_gone(old, login("new", [winrar("7.10")])) == unsure("not_judged")


def test_a_program_out_of_support(login: Login) -> None:
    old = login("old", [postgresql_in_list("14.20")])
    updated = login("new", [postgresql_in_list("14.25")])
    result = {e.finding.plugin_id: e for e in diff_scans(old, updated).entries}
    assert result[PROGRAM_EOL].change is Change.UNCHANGED
    assert result[PROGRAM_OUTDATED].reason == "updated_out_of_support"
    for support, said in (
        ("supported", (Change.CLOSED, "line_supported", "")),
        ("unknown", unsure("no_eol")),
        ("ended", unsure("not_judged")),  # and no finding: it does not say why
        (7, unsure("no_eol")),
    ):
        assert program_gone(old, judged(updated, support=support), PROGRAM_EOL) == said
    # Without the catalogue nobody knows whether an exploited flaw is left.
    blind = changed(updated, "matching", "programs", exploited=None)
    blind = dataclasses.replace(blind, info=compared("one"))
    if old.findings[0].kev:
        assert program_gone(old, blind) == unsure("no_kev")
    older = compared("one", kev="2026-11-30", eol="2026-10-01")
    new = dataclasses.replace(judged(updated, support="supported"), info=older)
    assert program_gone(old, new, PROGRAM_EOL)[:2] == (Change.NOT_RETESTED, "no_database")


def test_a_program_in_the_same_version_is_no_fix(login: Login) -> None:
    old = login("old", [winrar("7.10")])
    new = judged(login("new", [winrar("7.10")]), affected=0, exploited=0, outdated=False)
    assert program_gone(old, new) == (Change.CLOSED, "data_changed", "")
    other = dataclasses.replace(new, info=compared("two", kev="2026-11-30"))
    assert program_gone(old, other) == (Change.CLOSED, "compared_anew", "")
    # It has flaws still: only the update that the finding asked for is gone from the data.
    for left in ({"affected": 2}, {"possible": 1}):
        now = judged(new, **left)
        assert program_gone(old, now) == (Change.CLOSED, "no_update_now", "")
    # One of two entries has it still.
    both = login("new", [winrar("7.10"), winrar("7.23")])
    new = judged(both, affected=0, exploited=0, outdated=False)
    assert program_gone(old, new)[1] == "data_changed"
    # Weak by the record, and yet without a finding.
    lost = judged(login("new", [winrar("7.10")]))
    assert program_gone(old, lost) == unsure("not_judged")


def test_an_older_version_is_no_fix(login: Login) -> None:
    old = login("old", [winrar("7.12")])
    new = judged(login("new", [winrar("7.10")]), affected=0, exploited=0, outdated=False)
    assert program_gone(old, new) == unsure("older_version")


def test_flaws_that_the_data_leaves_open_are_named(login: Login) -> None:
    old, new = login("old", [winrar("7.10")]), login("new", [winrar("7.23")])
    some = judged(new, not_settled_exploited=["CVE-2025-8088"])
    assert program_gone(old, some) == (
        Change.CLOSED, "program_updated", "not decided: CVE-2025-8088",
    )  # fmt: skip
    every = judged(new, not_settled_exploited=["CVE-2026-14191", "CVE-2025-8088"])
    assert program_gone(old, every) == unsure("undecided")
    assert program_gone(old, judged(new, not_settled_exploited=7)) == UPDATED


def test_a_login_that_can_have_reached_another_machine_says_nothing(login: Login) -> None:
    old = login("old", [winrar("7.10")])
    new = changed(login("new", [winrar("7.23")]), "matching", other_build=17763)
    assert program_gone(old, new) == UPDATED  # both logins read the same build
    new = changed(new, "windows", build=20348)
    assert program_gone(old, new) == unsure("another_machine")


def test_a_finding_under_another_id_says_that_it_was_there(login: Login) -> None:
    """The id names the exploited flaws. CISA's catalogue gets one, or an update takes one."""
    exploited, less = login("old", [winrar("7.10")]), login("new", [winrar("7.13")])
    entries = {e.change: e for e in diff_scans(exploited, less).entries}
    assert entries[Change.NEW].reason == "fewer_exploited"
    assert entries[Change.CLOSED].reason == "replaced"
    assert fewer_exploited(less.findings[0], less, exploited)
    # The other way round.
    plain = dataclasses.replace(less, scan=exploited.scan)
    more = dataclasses.replace(exploited, scan=less.scan)
    entries = {e.change: e for e in diff_scans(plain, more).entries}
    said = entries[Change.NEW]
    assert (said.reason, said.detail) == ("more_exploited", "CVE-2025-8088")
    assert entries[Change.CLOSED].reason == "replaced"
    assert not fewer_exploited(more.findings[0], more, plain)
    # Without one before, and when the record does not say which are exploited.
    assert only(diff_scans(login("old", []), more).entries).reason == ""
    broken = changed(more, "matching", programs={})
    assert [e.reason for e in diff_scans(plain, broken).entries if e.change is Change.NEW] == [""]


def test_a_scan_that_knew_less_has_the_same_finding(login: Login) -> None:
    old = login("old", [winrar("7.10")])
    blind = login("new", [winrar("7.10")], without=("kev",), info=compared("one"))
    (entry,) = diff_scans(old, blind).entries
    assert entry.finding.id != old.findings[0].id
    assert (entry.change, entry.previous) == (Change.UNCHANGED, old.findings[0])
    # With all that the older one had, the flaw is no longer exploited: that is another answer.
    record = blind.ssh_hosts[HOST]["matching"]["programs"]
    knows = dataclasses.replace(
        changed(blind, "matching", programs=record | {"exploited": 0}), info=ALL_SYNCED
    )
    assert {e.change for e in diff_scans(old, knows).entries} == {Change.NEW, Change.CLOSED}
    # Another version is news, whatever the scan knew.
    other = login("new", [winrar("7.12")], without=("kev",), info=compared("one"))
    assert not says_again(other.findings[0], other, old.findings[0], old)
    # So is a flaw that is exploited now, though a source was missing.
    plain = changed(
        dataclasses.replace(blind, info=ALL_SYNCED), "matching", "programs", exploited=0
    )
    less = dataclasses.replace(old, info=compared("one", kev="2026-11-30", cvelist=""))
    assert not says_again(less.findings[0], less, plain.findings[0], plain)
    assert says_again(plain.findings[0], less, old.findings[0], old)
    # ``watch`` leaves the sources out: the login's record says it too.
    unnamed = dataclasses.replace(blind, info=blind.info | {"vulndb": None})
    assert says_again(unnamed.findings[0], unnamed, old.findings[0], old)


def test_a_program_that_only_the_other_list_shows_now(login: Login) -> None:
    """7-Zip 24.07 and 24.08 in the two lists; the 64-bit one was not read this time."""
    old = login("old", [("7-Zip 24.08 (x64)", "24.08")], [("7-Zip 24.07", "24.07")])
    new = list_unread(login("new", [], [("7-Zip 24.07", "24.07")]), "64")
    assert {e.change for e in diff_scans(old, new).entries} == {Change.UNCHANGED}
    # The list that is left has the later one, without the exploited flaw.
    old = login("old", [("7-Zip 24.09 (x64)", "24.09")], [("7-Zip 24.07", "24.07")])
    whole = login("new", [("7-Zip 24.09 (x64)", "24.09")])
    assert whole.findings[0].id != old.findings[0].id
    assert program_gone(old, list_unread(whole, "32"))[0] is Change.UNCHANGED
    assert program_gone(old, whole) == (Change.CLOSED, "replaced", "")


SQL_2022 = ("SQL Server 2022 Database Engine Services", "16.0.1000.6")
SQL_KEY = r"MSSQL16.SQLEXPRESS\Setup"
LTSC = ("Microsoft Office LTSC Professional Plus 2024 - en-us", "16.0.17932.20910")


@pytest.mark.parametrize(
    ("listed", "wide", "builds", "said"),
    [
        (True, [SQL_2022], {SQL_KEY: "16.0.4335.5"}, (
            Change.CLOSED, "program_updated", "2022 (16.0.4335.5)")),
        # Another branch, which has fixes of its own.
        (True, [SQL_2022], {SQL_KEY: "16.0.1230.4"}, (
            Change.CLOSED, "line_not_listed", "SQL Server 2022 (16.0.1230.4)")),
        # Both the list and its own key said that it was there, and neither does now.
        (True, [], {}, NOT_LISTED),
        # Only the key said so. That it does not answer can be a refusal.
        (False, [], {}, unsure("not_read")),
        (False, [], {r"MSSQL15.X\Setup": "15.0.4430.1"}, (
            Change.CLOSED, "line_not_listed", "SQL Server 2019 (15.0.4430.1)")),
        # The list has it still, and nobody knows the version.
        (True, [SQL_2022], {}, unsure("not_compared")),
        (True, [SQL_2022], {r"MSSQL15.X\Setup": "15.0.4430.1"}, unsure("not_compared")),
        (True, [SQL_2022], {SQL_KEY: "unknown"}, unsure("not_compared")),
        # What cannot be compared beside it is no reason: LocalDB, another year.
        (True, [SQL_2022], {SQL_KEY: "16.0.4335.5", r"MSSQL15E.LOCALDB\Setup": "15.0.4382.1"}, (
            Change.CLOSED, "program_updated", "2022 (16.0.4335.5)")),
    ],
)  # fmt: skip
def test_sql_server_is_followed_by_its_own_command(
    login: Login, listed: bool, wide: Entries, builds: dict[str, str], said: object
) -> None:
    old = login("old", [SQL_2022] if listed else [], sql={SQL_KEY: "16.0.4325.4"})
    assert program_gone(old, login("new", wide, sql=builds)) == said


def test_sql_servers_command_was_not_read_to_the_end(login: Login) -> None:
    part = {"reason": "truncated", "entries": 0, "installed": [], "not_compared": {}}
    for listed, wide, said in (
        ([SQL_2022], [SQL_2022], unsure("not_compared")),
        ([], [], unsure("not_read")),
        # The list had it then, and does not now.
        ([SQL_2022], [], NOT_LISTED),
    ):
        old = login("old", listed, sql={SQL_KEY: "16.0.4325.4"})
        new = login("new", wide, sql={SQL_KEY: "16.0.4335.5"})
        new = changed(new, "programs", sql=part | {"resembling": [], "unknown": 0})
        assert program_gone(old, new) == said


def test_office_is_followed_by_the_edition_and_its_own_command(login: Login) -> None:
    old = login("old", [LTSC], office="16.0.17932.21056")
    updated = login("new", [LTSC], office="16.0.17932.21236")
    assert program_gone(old, updated) == (
        Change.CLOSED, "program_updated", "2024 (16.0.17932.21236)",
    )  # fmt: skip
    # Another update channel, no answer, and removed.
    for wide, build, said in (
        ([LTSC], "16.0.20625.20254", unsure("not_compared")),
        ([LTSC], "", unsure("not_compared")),
        ([], "", NOT_LISTED),
    ):
        assert program_gone(old, login("new", wide, office=build)) == said


def test_edge_and_webview2_are_two_programs(login: Login) -> None:
    edge = ("Microsoft Edge", "159.0.4402.55")
    part = ("Microsoft Edge WebView2 Runtime", "159.0.4402.55")
    old = login("old", [edge], [part])
    result = diff_scans(old, login("new", [("Microsoft Edge", "159.0.4402.70")], [part])).entries
    assert {(e.finding.component, e.change) for e in result} == {
        ("installed:edge/", Change.CLOSED),
        ("installed:webview2/", Change.UNCHANGED),
    }
    unread = login("new", [("Microsoft Edge", "")], [("Microsoft Edge WebView2 Runtime", "")])
    said = {e.finding.component: e.detail for e in diff_scans(old, unread).entries}
    assert said == {"installed:edge/": "not_compared", "installed:webview2/": "not_compared"}


def test_microsofts_programs_need_microsofts_data(login: Login) -> None:
    before = [("Microsoft Edge", "159.0.4402.55"), winrar("7.10")]
    old = login("old", before, info=compared("one", kev="2026-11-30", msrc="2026-12-08"))
    after = [("Microsoft Edge", "159.0.4402.70"), winrar("7.23")]

    def said(**more: Any) -> dict[str, tuple[Change, str, str]]:
        entries = diff_scans(old, login("new", after, **more)).entries
        return {e.finding.component: (e.change, e.reason, e.detail) for e in entries}

    never = said(without=("msrc",), info=compared("one", kev="2026-11-30"))
    assert never == {"installed:edge/": unsure("no_msrc"), "installed:winrar/": UPDATED}
    older = said(info=compared("two", kev="2026-11-30", msrc="2026-11-10"))
    assert older["installed:edge/"][:2] == (Change.NOT_RETESTED, "no_database")
    assert older["installed:winrar/"] == UPDATED


def test_a_program_that_an_older_sussus_did_not_know(login: Login) -> None:
    """It read the list, and had none of Microsoft's own programs in its table."""
    entries = [("Microsoft Edge", "159.0.4402.55"), winrar("7.10")]
    new = login("new", entries, sql={SQL_KEY: "16.0.4325.4"})
    then = changed(login("old", []), "programs", sql=None, office=None)
    found = {e.finding.component: e.reason for e in diff_scans(then, new).entries}
    assert found == {
        "installed:edge/": "program_was_unknown",
        "installed:sql-server/2022 CU": "program_was_unknown",
        "installed:winrar/": "",
    }
    # One that knew them.
    known = {e.finding.component: e.reason for e in diff_scans(login("old", []), new).entries}
    assert set(known.values()) == {""}


NEW_FLAW = "2026-12-02"
SYNCED_LATER = compared("two", nvd="2026-12-05", kev="2026-11-30")


@pytest.mark.parametrize(
    ("was", "day", "info", "reason"),
    [
        ({}, "2026-10-01", SYNCED_LATER, "compared_anew"),
        ({}, NEW_FLAW, SYNCED_LATER, ""),
        ({}, "", SYNCED_LATER, ""),  # no source says when
        ({}, "2026-10-01", compared("one", nvd="2026-12-05", kev="2026-11-30"), ""),
        # Another version, or what else can have made it a finding.
        ({"versions": ["7.9"]}, "2026-10-01", SYNCED_LATER, ""),
        ({"newest": True}, "2026-10-01", SYNCED_LATER, ""),
        ({"support": "supported"}, "2026-10-01", SYNCED_LATER, ""),
        ({"program": "other"}, "2026-10-01", SYNCED_LATER, ""),
        # The older database had no CVE List.
        ({}, "2026-10-01", compared("two", kev="2026-11-30") | {"vulndb": None}, ""),
    ],
)
def test_a_new_finding_of_a_program_that_was_compared_before(
    login: Login, was: dict[str, Any], day: str, info: dict[str, Any], reason: str
) -> None:
    fresh = login("new", [winrar("7.10")], info=info)
    f = fresh.findings[0].model_copy(update={"changed": day})
    new = dataclasses.replace(fresh, findings=[f])
    old = judged(login("old", [winrar("7.10")]), affected=0, exploited=0, outdated=False, **was)
    entry = only(diff_scans(old, new).entries)
    assert (entry.change, entry.reason) == (Change.NEW, reason)


def test_an_exploited_flaw_since_the_older_catalogue_is_news(login: Login) -> None:
    info = compared("two", kev="2026-12-05")
    new = login("new", [winrar("7.10")], info=info)
    f = new.findings[0].model_copy(update={"changed": "2026-10-01"})
    new = dataclasses.replace(new, findings=[f])
    # The older scan had the finding, and the flaw was not known to be exploited.
    old = login("old", [winrar("7.10")], without=("kev",))
    old = changed(old, "matching", "programs", exploited=0)
    entry = next(e for e in diff_scans(old, new).entries if e.change is Change.NEW)
    assert (entry.reason, entry.detail) == ("more_exploited", "CVE-2025-8088")
    # A flaw without a fix is a finding only because it is exploited.
    clean = judged(old, affected=2, outdated=False)
    only_exploited = f.model_copy(update={"plugin_id": PROGRAM_NO_UPDATE, "id": "no-update"})
    said = only(diff_scans(clean, dataclasses.replace(new, findings=[only_exploited])).entries)
    assert (said.change, said.reason) == (Change.NEW, "")
    # With the catalogue of then it is the comparison.
    same = dataclasses.replace(
        new, findings=[only_exploited], info=compared("two", kev="2026-11-30")
    )
    assert only(diff_scans(clean, same).entries).reason == "compared_anew"


def test_a_program_without_an_update_and_one_more_exploited_flaw(login: Login) -> None:
    # Such a finding names exploited flaws only, sure or possible, and the record counts the
    # sure ones.
    new = login("new", [winrar("7.10")], info=compared("two", kev="2026-12-05"))
    f = new.findings[0].model_copy(update={"plugin_id": PROGRAM_NO_UPDATE, "changed": "2026-10-01"})
    one = f.model_copy(update={"id": "one", "cve": ("CVE-2026-0001",)})
    two = f.model_copy(update={"id": "two", "cve": ("CVE-2026-0001", "CVE-2026-0002")})

    def night(scan: ScanSnapshot, f: Finding) -> ScanSnapshot:
        return dataclasses.replace(judged(scan, affected=1, exploited=0), findings=[f])

    old = night(login("old", [winrar("7.10")]), one)
    entry = next(e for e in diff_scans(old, night(new, two)).entries if e.change is Change.NEW)
    assert (entry.reason, entry.detail) == ("more_exploited", "CVE-2026-0002")


def test_an_exploited_program_without_the_catalogue_in_one_scan(login: Login) -> None:
    known = login("old", [winrar("7.10")])
    blind = login("new", [winrar("7.10")], without=("kev",), info=compared("one"))
    later = login("later", [winrar("7.12")], without=("kev",), info=compared("one"))
    assert blind.ssh_hosts[HOST]["matching"]["programs"]["exploited"] is None
    for old, new in ((known, later), (blind, known)):
        entry = next(e for e in diff_scans(old, new).entries if e.change is Change.NEW)
        assert (entry.reason, entry.detail) == ("exploited_unknown", "")


def test_the_end_of_support_is_never_a_matter_of_how_sussus_compares(login: Login) -> None:
    new = login("new", [postgresql_in_list("14.25")], info=compared("two", kev="2026-11-30"))
    old = judged(login("old", [postgresql_in_list("14.25")]), support="supported")
    (entry,) = diff_scans(old, new).entries
    assert (entry.finding.plugin_id, entry.change, entry.reason) == (PROGRAM_EOL, Change.NEW, "")


def test_programs_that_the_older_scan_never_read_are_new(login: Login) -> None:
    new = login("new", [winrar("7.10")], info=compared("two", kev="2026-12-05"))
    read = login("old", [])
    before_it = changed(changed(read, programs=None), "matching", programs=None)
    for old in (before_it, dataclasses.replace(read, ssh_hosts={})):
        entry = only(diff_scans(old, new).entries)
        assert (entry.change, entry.reason) == (Change.NEW, "")
        assert not shown_gone(new.findings[0], new, old)


def test_whether_an_earlier_scan_would_have_shown_a_program(login: Login) -> None:
    new = login("new", [winrar("7.10")])
    (f,) = new.findings
    clean = judged(login("old", [winrar("7.10")]), affected=0, exploited=0, outdated=False)
    for earlier, showed in (
        (login("old", []), True),  # not installed then
        (login("old", [winrar("7.23")]), True),
        (clean, True),
        (list_unread(login("old", []), "32"), False),
        (login("old", [winrar("7.10")], without=("nvd",)), False),
        (changed(login("old", []), programs=None), False),
        (changed(login("old", []), programs=[]), False),
        (changed(login("old", []), status="auth_failed"), False),
        # It did not know which are exploited, or had the finding without the exploited flaw.
        (login("old", [winrar("7.10")], without=("kev",)), False),
    ):
        assert shown_gone(f, new, earlier) is showed
    # It lacked the CVE List, and had what ``new`` has with less in it.
    less = login("old", [winrar("7.10")], without=("kev",))
    less = changed(less, "matching", "programs", exploited=0)
    assert shown_gone(f, new, less)
    less = dataclasses.replace(less, info=compared("one", kev="2026-11-30", cvelist=""))
    assert not shown_gone(f, new, less)


def test_what_was_told_of_a_program_goes_by_its_version(login: Login) -> None:
    known = login("old", [winrar("7.10")]).findings[0]
    fewer = login("old", [winrar("7.10")], without=("kev",)).findings[0]
    assert known.id != fewer.id and known.title != fewer.title
    assert diff._told_of(known) == diff._told_of(fewer)
    other = login("old", [winrar("7.12")]).findings[0]
    assert other.id == known.id and diff._told_of(other) != diff._told_of(known)
    outdated, eol = login("old", [postgresql_in_list("14.20")]).findings
    assert diff._told_of(outdated) != diff._told_of(eol)


def test_the_words_of_rule_wp(login: Login) -> None:
    for code, words in diff.PROGRAM_DETAILS.items():
        assert CATALOGUES["en"][f"diff_program_{code}"] == words
        assert CATALOGUES["nb"][f"diff_program_{code}"] != words
    old = login("old", [winrar("7.10")])
    result = diff_scans(old, login("new", [winrar("99.0")]))
    text = render_diff_text(result)
    assert "the version is now far above all that the data knows" in text
    assert "too_high" not in text
    (entry,) = result.entries
    assert _detail("nb", entry) == "versjonen er nå langt over alt som dataene kjenner"
    assert diff_to_dict(result)["entries"][0]["detail"] == "too_high"
    # A code of a later Sussus is shown as it is.
    later = dataclasses.replace(entry, detail="a_new_one")
    assert _detail("en", later) == "a_new_one"


def test_a_large_scan_is_compared_host_by_host(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two scans with 12,000 findings took 42 seconds, when every closed one was held against
    all findings of the scan."""
    hosts = [host(6379).model_copy(update={"address": f"10.0.{n}.1"}) for n in range(40)]
    found = [
        finding("redis-no-auth", port=6379).model_copy(
            update={"host": h.address, "id": f"{h.address}-{n}", "title": f"T{n}"}
        )
        for h in hosts
        for n in range(5)
    ]
    runs = [run("redis-no-auth", port=6379).model_copy(update={"host": h.address}) for h in hosts]
    looked_at: list[int] = []
    of_host = ScanSnapshot.found_on

    def counted(scan: ScanSnapshot, address: str) -> Sequence[Finding]:
        some = of_host(scan, address)
        looked_at.append(len(some))
        return some

    monkeypatch.setattr(ScanSnapshot, "found_on", counted)
    old = snapshot("old", findings=found, hosts=hosts, runs=runs)
    entries = diff_scans(old, snapshot("new", hosts=hosts, runs=runs)).entries
    assert [e.reason for e in entries] == ["check_ran"] * 200
    assert looked_at and max(looked_at) <= 5
    # New ones, held against what the older scan had of installed programs.
    compared_with: list[Finding] = []

    def of_one_program(f: Finding, other: Finding) -> bool:
        compared_with.append(other)
        return same_program(f, other)

    monkeypatch.setattr("sussus.report.diff.same_program", of_one_program)
    program = {
        "plugin_id": "windows-program-outdated",
        "component": "installed:putty/0",
        "port": None,
    }
    listed = [f.model_copy(update=program | {"via": "ssh:win-programs"}) for f in found]
    later = [f.model_copy(update={"id": f"{f.id}-b"}) for f in listed]
    diff_scans(
        snapshot("old", findings=listed, hosts=hosts), snapshot("new", findings=later, hosts=hosts)
    )
    assert 0 < len(compared_with) <= 40 * 5 * 5 * 4
