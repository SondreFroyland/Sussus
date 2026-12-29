"""OSV npm adapter, JavaScript-library detection and component matching."""

from __future__ import annotations

import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sussus.discovery.models import Host, Service
from sussus.matching.matcher import component_findings
from sussus.plugins.api import Component
from sussus.plugins.replay import ReplayContext
from sussus.plugins_builtin.web_app_versions import identify
from sussus.plugins_builtin.web_js_libraries import from_banner, from_path, same_origin_path
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import Affected, CveRecord
from sussus.vulndb.sources.osv import BASE, INDEX_URL, ZIP_URL, OsvSource, parse_advisory
from tests.helpers import FakeSyncClient

SAMPLES = Path(__file__).parents[1] / "fixtures" / "vulndb" / "osv"
JQUERY = json.loads((SAMPLES / "GHSA-gxr4-xjj5-5px2.json").read_text(encoding="utf-8"))
ANGULAR = json.loads((SAMPLES / "GHSA-m9gf-397r-hwpg.json").read_text(encoding="utf-8"))
NOW = datetime(2026, 12, 3, tzinfo=UTC)
HTTP = Service(port=80, name="http")
CDNJS_ANGULAR = "https://cdnjs.cloudflare.com/ajax/libs/angular.js/1.7.8/angular.min.js"
HOST = Host(address="172.28.0.13", services=(HTTP,))


def advisory(**changes: Any) -> dict[str, Any]:
    copy: dict[str, Any] = json.loads(json.dumps(JQUERY))
    return copy | changes


class TestParse:
    def test_real_jquery_record(self) -> None:
        (record,) = parse_advisory(JQUERY)
        assert record.cve_id == "CVE-2020-11022"
        assert [(m.source, m.cvss_version, m.base_score) for m in record.metrics] == [
            ("osv:GHSA-gxr4-xjj5-5px2", "3.1", 6.9)
        ]
        # Only the npm entry: the NuGet, RubyGems, Maven and Packagist ones are skipped.
        (row,) = record.affected
        assert (row.vendor, row.product, row.start_incl, row.end_excl) == (
            "npm",
            "jquery",
            "1.12.0",
            "3.5.0",
        )
        assert record.references[0][1] == "https://github.com/advisories/GHSA-gxr4-xjj5-5px2"

    def test_real_angular_record_with_prerelease_and_last_affected(self) -> None:
        (record,) = parse_advisory(ANGULAR)
        (row,) = record.affected
        assert (row.product, row.start_incl, row.end_incl, row.end_excl) == (
            "angular",
            "1.3.0-rc.4",
            "1.8.3",
            "",
        )

    @pytest.mark.parametrize(
        "changes",
        [
            {"withdrawn": "2026-01-01T00:00:00Z"},
            {"aliases": ["BIT-drupal-2020-11022"]},  # no CVE: not stored (documented limit)
            {"schema_version": "2.0.0"},
            {"id": "MAL-2026-1"},
            {"affected": [{"package": {"ecosystem": "NuGet", "name": "jQuery"}}]},
        ],
    )
    def test_unusable_records(self, changes: dict[str, Any]) -> None:
        assert parse_advisory(advisory(**changes)) == []

    def test_open_range_versions_only_and_several_cves(self) -> None:
        doc = advisory(
            aliases=["CVE-2026-0001", "CVE-2026-0002"],
            affected=[
                {
                    "package": {"ecosystem": "npm", "name": "widget"},
                    "versions": ["0.1.2"],
                    "ranges": [
                        {"type": "SEMVER", "events": [{"introduced": "2.0.0"}]},
                        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.0"}]},
                    ],
                }
            ],
        )
        records = parse_advisory(doc)
        assert [r.cve_id for r in records] == ["CVE-2026-0001", "CVE-2026-0002"]
        rows = [(a.version, a.start_incl, a.end_excl) for a in records[0].affected]
        assert rows == [("0.1.2", "", ""), ("", "2.0.0", "")]

    @pytest.mark.parametrize("doc", [None, [], "x", {"id": 5}, {"affected": "nope"}])
    def test_hostile_input(self, doc: Any) -> None:
        assert parse_advisory(doc) == []


def export_zip(*docs: dict[str, Any]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for doc in docs:
            archive.writestr(f"{doc['id']}.json", json.dumps(doc))
        archive.writestr("MAL-2026-1.json", "{}")
        archive.writestr("GHSA-xxxx-xxxx-xxxx.json", "not json")
    return buffer.getvalue()


def index(*lines: str) -> bytes:
    return "\n".join(lines).encode() + b"\n"


def sync(db: VulnDb, client: FakeSyncClient, tmp_path: Path) -> None:
    OsvSource().sync(client, db, tmp_path / "cache", lambda line: None)


def test_full_then_incremental_sync(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    client = FakeSyncClient(
        {
            INDEX_URL: index(
                "2026-12-02T12:45:07.528220083Z,MAL-2026-20962",
                "2026-09-10T04:02:08Z,GHSA-m9gf-397r-hwpg",
                "2026-09-10T04:01:42Z,GHSA-gxr4-xjj5-5px2",
            ),
            ZIP_URL: export_zip(JQUERY, ANGULAR),
        }
    )
    sync(db, client, tmp_path)
    assert db.sync_state("osv").records == 2
    assert {cve for cve, _ in db.affected_for("npm", "jquery")} == {"CVE-2020-11022"}
    assert db.sync_state("osv").cursor == {"modified": "2026-12-02T12:45:07.528220083Z"}

    # The jQuery advisory is withdrawn later: the incremental sync removes its rows.
    withdrawn = advisory(withdrawn="2026-12-03T00:00:00Z")
    client.routes[INDEX_URL] = index(
        "2026-12-03T00:00:00.5Z,GHSA-gxr4-xjj5-5px2",
        "2026-09-10T04:02:08Z,GHSA-m9gf-397r-hwpg",
    )
    record_url = f"{BASE}GHSA-gxr4-xjj5-5px2.json"
    client.routes[record_url] = json.dumps(withdrawn).encode()
    client.requests.clear()
    sync(db, client, tmp_path)
    assert db.affected_for("npm", "jquery") == []
    assert db.sync_state("osv").records == 1
    assert ZIP_URL not in [url for url, _ in client.requests]  # no second big download


def test_the_day_of_a_change_is_that_of_the_index(tmp_path: Path) -> None:
    """An older Sussus stored the advisory, and not that it had changed: nothing newer than its
    cursor is there to be fetched again."""
    db = VulnDb(tmp_path / "v.sqlite")
    changes = index(
        "2026-11-22T12:45:07.528220083Z,GHSA-gxr4-xjj5-5px2",
        "2026-09-10T04:02:08Z,GHSA-m9gf-397r-hwpg",
        "2026-08-01T00:00:00Z,GHSA-gxr4-xjj5-5px2",  # an advisory in the list twice
    )
    client = FakeSyncClient({INDEX_URL: changes, ZIP_URL: export_zip(JQUERY, ANGULAR)})
    sync(db, client, tmp_path)
    later = "2026-12-01T00:00:00Z"
    with db.transaction():
        db._db.execute("UPDATE cve SET modified = '2021-07-01T00:00:00Z'")
        db._db.execute("UPDATE cve SET modified = ? WHERE cve_id = 'CVE-2024-8372'", (later,))
    client.requests.clear()
    sync(db, client, tmp_path)
    assert [url for url, _ in client.requests] == [INDEX_URL]
    jquery, angular = db.cve("CVE-2020-11022"), db.cve("CVE-2024-8372")
    assert jquery is not None and jquery.modified[:10] == "2026-11-22"
    assert angular is not None and angular.modified == later  # another source, and later


def component(name: str, version: str) -> Component:
    return Component("npm", name, version, "/js/lib.min.js")


def test_component_findings(tmp_path: Path) -> None:
    db = VulnDb(tmp_path / "v.sqlite")
    with db.transaction():
        db.upsert_cves("osv", parse_advisory(JQUERY) + parse_advisory(ANGULAR))
    (finding,) = component_findings(db, HOST, HTTP, component("jquery", "3.4.1"), NOW)
    assert finding.cve == ("CVE-2020-11022",)
    assert finding.confidence.value == "possible"
    assert finding.port == 80
    assert "jquery (JavaScript library) 3.4.1" in finding.evidence.summary
    assert finding.severity_source == "osv:GHSA-gxr4-xjj5-5px2 CVSS 3.1"
    assert component_findings(db, HOST, HTTP, component("jquery", "3.5.0"), NOW) == []
    assert component_findings(db, HOST, HTTP, component("jquery", "1.11.3"), NOW) == []
    assert len(component_findings(db, HOST, HTTP, component("angular", "1.8.3"), NOW)) == 1
    assert component_findings(db, HOST, HTTP, component("angular", "1.8.4"), NOW) == []


def script_ctx() -> ReplayContext:
    service = {"port": 8080, "proto": "tcp", "state": "open", "name": "http", "tls": False}
    return ReplayContext(
        {
            "format": 1,
            "plugin": "web-js-libraries",
            "address": "192.0.2.5",
            "hostname": "www.example.test",
            "service": service,
            "events": [],
        }
    )


class TestDetection:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("/*! jQuery v3.4.1 | (c) JS Foundation */", ("jquery", "3.4.1")),
            ("/*!\n * jQuery JavaScript Library v1.12.4\n", ("jquery", "1.12.4")),
            ("/*! jQuery UI - v1.12.1 - 2016-09-14", ("jquery-ui", "1.12.1")),
            ("/**\n * @license AngularJS v1.7.8\n", ("angular", "1.7.8")),
            ("/*!\n * Bootstrap v4.3.1 (https://getbootstrap.com/)", ("bootstrap", "4.3.1")),
            ("//! moment.js\n//! version : 2.24.0\n", ("moment", "2.24.0")),
            ("Index of jQuery tutorials", None),
        ],
    )
    def test_banner(self, text: str, expected: tuple[str, str] | None) -> None:
        assert from_banner(text) == expected

    @pytest.mark.parametrize(
        ("src", "expected"),
        [
            ("https://code.jquery.com/jquery-3.4.1.min.js", ("jquery", "3.4.1")),
            ("/static/jquery-1.12.4.slim.min.js?v=2", ("jquery", "1.12.4")),
            (CDNJS_ANGULAR, ("angular", "1.7.8")),
            ("https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js", ("lodash", "4.17.15")),
            ("/js/jquery.min.js", None),
            ("/js/myjquery-3.4.1.js", None),
        ],
    )
    def test_path(self, src: str, expected: tuple[str, str] | None) -> None:
        assert from_path(src) == expected

    @pytest.mark.parametrize(
        ("src", "expected"),
        [
            ("/js/a.js", "/js/a.js"),
            ("js/a.js", "/js/a.js"),
            ("//cdn.example/a.js", None),
            # The service's own absolute URLs, as WordPress writes them.
            ("http://192.0.2.5:8080/wp/jquery.min.js?ver=1.12.4", "/wp/jquery.min.js?ver=1.12.4"),
            ("//www.example.test:8080/a.js", "/a.js"),
            ("http://WWW.example.test:8080/a.js", "/a.js"),
            ("http://www.example.test/a.js", None),  # port 80 is another service
            ("https://www.example.test:8080/a.js", None),
            ("http://user@192.0.2.5:8080/a.js", None),
            ("http://192.0.2.5:8080//a.js", None),
            ("http://[::1/a.js", None),
            ("https://cdn.example/a.js", None),
            ("javascript:alert(1)", None),
            ("/js/å.js", None),
        ],
    )
    def test_same_origin(self, src: str, expected: str | None) -> None:
        assert same_origin_path(src, script_ctx()) == expected


class TestAppVersions:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("WordPress 5.8.1", ("wordpress:wordpress", "5.8.1")),
            ("Drupal 9.5.11 (https://www.drupal.org)", ("drupal:drupal", "9.5.11")),
            ("Drupal 7 (https://www.drupal.org)", None),  # no minor version: not compared
            ("Joomla! 3.9.27 - Open Source Content Management", (r"joomla:joomla\!", "3.9.27")),
            ("PHP/7.2.34", ("php:php", "7.2.34")),
            ("Express", None),
            ("My WordPress 5.8.1 blog", None),
        ],
    )
    def test_identify(self, text: str, expected: tuple[str, str] | None) -> None:
        assert identify(text) == expected

    def test_cpe_component_matches_nvd_style_rows(self, tmp_path: Path) -> None:
        db = VulnDb(tmp_path / "v.sqlite")
        row = Affected(
            "nvd", "php", "php", cpe="cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", end_excl="7.4.0"
        )
        with db.transaction():
            db.upsert_cves("nvd", [CveRecord("CVE-2026-1111", affected=(row,))])
        (found,) = component_findings(
            db, HOST, HTTP, Component("cpe", "php:php", "7.2.34", "x"), NOW
        )
        assert found.cve == ("CVE-2026-1111",)
        assert "php 7.2.34" in found.evidence.summary
        assert (
            component_findings(db, HOST, HTTP, Component("cpe", "php:php", "8.3.0", "x"), NOW) == []
        )
