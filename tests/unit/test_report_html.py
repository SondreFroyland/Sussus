"""HTML report: escaping of hostile scan data, self-containment, nb/en text."""

from __future__ import annotations

import re
import string
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from jinja2 import StrictUndefined
from markupsafe import escape

from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    CheckRun,
    Confidence,
    CvssMetric,
    Evidence,
    Finding,
    Reference,
    Severity,
)
from sussus.findings.priority import sort_key
from sussus.plugins.api import LocalizedText, PluginMeta
from sussus.plugins_builtin.web_product import PLUGIN as WEB_PRODUCT
from sussus.report import html
from sussus.report.diff import Change, DiffEntry, DiffResult
from sussus.report.html import render_html, safe_href
from sussus.report.i18n import (
    CATALOGUES,
    format_count,
    format_datetime,
    format_number,
    format_percent,
)
from sussus.report.model import LANGUAGES, Lang, ReportData, build_report, with_product
from sussus.store.db import EngagementStore
from sussus.vulndb.sources.kev import KevSource
from sussus.vulndb.sources.nvd import NvdSource
from sussus.vulndb.sources.osv import OsvSource
from sussus.vulndb.sync import SOURCE_ORDER, default_sources

NOW = datetime(2026, 12, 3, 13, 5, tzinfo=UTC)
TEMPLATES = Path(html.__file__).parent / "templates"

SCRIPT = "<script>alert(1)</script>"
ATTR_BREAK = '" onmouseover="alert(1)'
PRE_BREAK = "</pre><img src=x onerror=alert(1)>"

ENGAGEMENT = """\
engagement:
  id: LAB-2026-001
  client: "Acme <script>alert(1)</script> AS"
  authorized_by:
    name: Kari Nordmann
    role: CISO
    contact: kari@acme.example
  agreement_ref: "SoW LAB-2026-001"
  operator_contact: security@example.org
  window:
    start: "2026-12-03T08:00:00+01:00"
    end: "2026-12-03T20:00:00+01:00"
scope:
  include:
    - 10.20.0.0/24
  exclude:
    - 10.20.0.1
limits:
  global_rps: 20
  per_host_rps: 2.5
"""

HOSTILE_URLS = (
    "javascript:alert(1)",
    "JAVASCRIPT:alert(2)",
    " javascript:alert(3)",
    "java\tscript:alert(4)",
    "data:text/html,<script>alert(5)</script>",
    "//evil.example/x",
    'https://x.example/" onmouseover="alert(6)',
)

REDIS = PluginMeta.model_validate(
    {
        "id": "redis-no-auth",
        "name": "Redis without authentication",
        "category": "service",
        "severity": "info",
        "description": "The Redis server answers commands without authentication.",
        "remediation": "Require a password (requirepass) or ACLs, and bind to trusted networks.",
        "applies_to": {"services": ["redis"]},
        "translations": {
            "nb": LocalizedText(
                name="Redis uten autentisering",
                description="Redis-tjeneren svarer på kommandoer uten autentisering.",
                remediation="Krev passord (requirepass) eller ACL-er og bind til klarerte nett.",
            )
        },
    }
)


def _finding(
    *,
    host: str = "10.20.0.5",
    port: int | None = 6379,
    plugin_id: str = "redis-no-auth",
    title: str = "Redis without authentication",
    severity: Severity = Severity.INFO,
    discriminator: str = "",
    **extra: object,
) -> Finding:
    fields: dict[str, object] = {
        "id": Finding.new_id(host, "tcp", port, plugin_id, discriminator),
        "host": host,
        "port": port,
        "plugin_id": plugin_id,
        "title": title,
        "severity": severity,
        "severity_source": "plugin",
        "confidence": Confidence.CONFIRMED,
        "evidence": Evidence(summary="INFO answered without AUTH"),
        "first_seen": NOW - timedelta(days=2),
        "last_seen": NOW,
    }
    fields.update(extra)
    return Finding.model_validate(fields)


def _hostile_findings() -> list[Finding]:
    return [
        _finding(
            title=f"Redis {SCRIPT}",
            hostname=f"redis{ATTR_BREAK}.example",
            evidence=Evidence(
                summary=f"summary {SCRIPT}",
                excerpt=f"{PRE_BREAK}\n# Server\nredis_version:7.0.0",
                request=f"INFO {ATTR_BREAK}",
                redacted=True,
            ),
            references=(
                *(Reference(url=url) for url in HOSTILE_URLS),
                Reference(url='https://ok.example/a"onmouseover="alert(7)'),
                Reference(url="https://redis.io/docs/latest/operate/oss_and_stack/management/"),
            ),
        ),
        _finding(
            port=80,
            plugin_id="cve-version-match",
            title="Apache HTTP Server path traversal",
            severity=Severity.CRITICAL,
            discriminator="CVE-2021-41773",
            severity_source="nvd",
            cvss=(
                CvssMetric(
                    version="3.1",
                    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    base_score=9.8,
                    source="nvd",
                ),
            ),
            cve=("CVE-2021-41773",),
            cwe=("CWE-22",),
            kev=True,
            epss=0.9443,
            confidence=Confidence.POSSIBLE,
            description="A flaw was found in a change made to path normalization.",
        ),
        _finding(
            port=22,
            plugin_id="cve-version-match",
            title="OpenSSH something",
            severity=Severity.UNRATED,
            discriminator="CVE-2099-0001",
            severity_source="none",
            confidence=Confidence.POSSIBLE,
        ),
    ]


def _store(
    tmp_path: Path,
    findings: list[Finding] | None = None,
    *,
    with_info: bool = True,
) -> tuple[EngagementStore, str]:
    store = EngagementStore(tmp_path / "eng" / "engagement.sqlite")
    scan_id = store.create_scan(
        engagement_id="LAB-2026-001", engagement_sha256="ab" * 32, operator="ola", engine="nmap"
    )
    if not with_info:
        return store, scan_id
    store.update_scan_info(
        scan_id,
        engagement_yaml=ENGAGEMENT,
        engagement_sha256="ab" * 32,
        ports="top-1000",
        sussus_version="0.4.0",
        checks_enabled=True,
        checks=[{"id": "redis-no-auth", "name": "Redis without authentication"}],
        engine=f"Nmap 7.95 {SCRIPT}",
        notes=[f"note {SCRIPT}"],
        vulndb=[
            {"source": "kev", "last_success": "2026-12-01T10:00:00+00:00", "records": 1450},
            {"source": "nvd", "last_success": None, "records": 0},
        ],
        vulndb_stale=["nvd (never synced)"],
    )
    store.save_host(
        scan_id,
        Host(
            address="10.20.0.5",
            hostnames=(f"web{ATTR_BREAK}.example",),
            services=(
                Service(
                    port=80,
                    name="http",
                    product=f"Apache {SCRIPT}",
                    version="2.4.49",
                    banner=PRE_BREAK,
                    cpe23=(f"cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:{SCRIPT}",),
                ),
                Service(port=6379, name="redis"),
            ),
            complete=False,
            note=f"host timeout {SCRIPT}",
        ),
    )
    store.save_findings(scan_id, findings if findings is not None else _hostile_findings())
    store.save_check_runs(
        scan_id,
        [
            CheckRun(host="10.20.0.5", port=6379, plugin_id="redis-no-auth", status="ran"),
            CheckRun(
                host="10.20.0.5",
                port=445,
                plugin_id="smb-signing",
                status="not_run",
                detail=f"needs Nmap {SCRIPT}",
            ),
        ],
    )
    store.add_tasks(scan_id, [("10.20.0.5", "checks", "smb-signing")])
    store.mark_task(scan_id, "10.20.0.5", "checks", "smb-signing", "failed", f"boom {SCRIPT}")
    store.set_scan_status(scan_id, "completed")
    return store, scan_id


def _report(
    tmp_path: Path, lang: Lang, *, diff: DiffResult | None = None, with_info: bool = True
) -> ReportData:
    store, scan_id = _store(tmp_path, with_info=with_info)
    try:
        return build_report(
            store, scan_id, lang=lang, plugins={REDIS.id: REDIS}, now=NOW, diff=diff
        )
    finally:
        store.close()


def _attributes(document: str, name: str) -> list[tuple[str, str]]:
    """(tag, value) of every ``name="..."`` attribute in ``document``."""
    found = []
    for tag in re.finditer(r"<([a-zA-Z][a-zA-Z0-9]*)\b([^>]*)>", document):
        for value in re.findall(rf'\b{name}\s*=\s*"([^"]*)"', tag.group(2), re.IGNORECASE):
            found.append((tag.group(1).lower(), value))
    return found


# --- catalogue ---------------------------------------------------------------


def test_catalogues_have_identical_keys() -> None:
    assert set(CATALOGUES["nb"]) == set(CATALOGUES["en"])
    assert set(CATALOGUES) == set(LANGUAGES)


def test_catalogue_entries_take_the_same_parameters_in_every_language() -> None:
    def fields(text: str) -> set[str]:
        return {name for _, name, _, _ in string.Formatter().parse(text) if name is not None}

    for key, english in CATALOGUES["en"].items():
        assert fields(CATALOGUES["nb"][key]) == fields(english), key
        # Plain text only: the writer escapes everything.
        assert "<" not in english and "<" not in CATALOGUES["nb"][key], key


def test_dates_and_numbers_follow_the_language() -> None:
    when = "2026-12-03T15:05:00+01:00"
    assert format_datetime("nb", when) == "3. desember 2026 kl. 14:05 UTC"
    assert format_datetime("en", when) == "3 December 2026, 14:05 UTC"
    assert format_datetime("en", "not a date") == "not a date"
    assert format_datetime("nb", None) == "ikke registrert"
    assert format_number("nb", 93.46) == "93,5"
    assert format_number("en", 93.46) == "93.5"
    assert format_percent("nb", 0.9443) == "94,4 %"
    assert format_count("nb", 289311) == "289\u00a0311"
    assert format_count("en", 289311) == "289,311"
    assert format_percent("en", 0.0004) == "0.04%"


# --- safety ------------------------------------------------------------------


def test_environment_escapes_everything_and_fails_on_missing_values() -> None:
    assert html._ENV.autoescape is True
    assert html._ENV.undefined is StrictUndefined


def test_templates_never_mark_a_value_safe() -> None:
    sources = [path.read_text(encoding="utf-8") for path in TEMPLATES.rglob("*.j2")]
    assert sources
    for text in sources:
        source = re.sub(r"\{#.*?#\}", "", text, flags=re.DOTALL)  # comments may name them
        assert "{{" in source
        assert not re.search(r"\|\s*safe\b", source)
        assert "Markup" not in source
        assert not re.search(r"autoescape\s+false", source)


@pytest.mark.parametrize(
    ("url", "linked"),
    [
        ("https://nvd.nist.gov/vuln/detail/CVE-2021-41773", True),
        ("http://example.org/a?b=c#d", True),
        *((url, False) for url in HOSTILE_URLS),
        ("https://", False),
        ("ftp://example.org/x", False),
        ("https://x.example/\x00", False),
    ],
)
def test_only_http_urls_with_a_host_become_links(url: str, linked: bool) -> None:
    assert (safe_href(url) == url) if linked else (safe_href(url) is None)


@pytest.mark.parametrize("lang", LANGUAGES)
def test_hostile_scan_data_is_escaped(tmp_path: Path, lang: Lang) -> None:
    document = render_html(_report(tmp_path, lang))
    lowered = document.lower()
    assert "<script" not in lowered
    assert "<img" not in lowered
    assert "</pre><" not in lowered
    assert ATTR_BREAK not in document
    assert '"onmouseover=' not in document
    # The hostile text is still there for the reader, as text.
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in document
    assert "&lt;/pre&gt;&lt;img src=x onerror=alert(1)&gt;" in document
    for tag, href in _attributes(document, "href"):
        assert href.startswith(("#", "http://", "https://")), (tag, href)
        assert "javascript" not in href.lower()
    links = [href for tag, href in _attributes(document, "href") if not href.startswith("#")]
    assert links == [
        "https://ok.example/a&#34;onmouseover=&#34;alert(7)",
        "https://redis.io/docs/latest/operate/oss_and_stack/management/",
    ]
    assert document.count('rel="noreferrer noopener"') == len(links)
    # Hostile URLs are still shown, as plain text.
    assert "javascript:alert(1)" in document
    assert "//evil.example/x" in document


@pytest.mark.parametrize("lang", LANGUAGES)
def test_report_is_self_contained_with_a_restrictive_csp(tmp_path: Path, lang: Lang) -> None:
    document = render_html(_report(tmp_path, lang))
    head = document.split("<style>", 1)[0]
    assert (
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">"
    ) in head
    assert '<meta name="referrer" content="no-referrer">' in head
    for attribute in ("src", "href", "action", "srcset", "data", "xmlns"):
        for tag, value in _attributes(document, attribute):
            if tag == "a" and attribute == "href":
                continue
            assert not value.lower().startswith(("http:", "https:", "//")), (tag, value)
    assert "@import" not in document
    assert "url(" not in document
    assert "<link" not in document.lower()
    assert "<iframe" not in document.lower()
    assert "<form" not in document.lower()


# --- content -----------------------------------------------------------------


def test_norwegian_report(tmp_path: Path) -> None:
    document = render_html(_report(tmp_path, "nb"))
    assert '<html lang="nb">' in document
    for heading in (
        "Sammendrag",
        "Omfang og metode",
        "Funn etter prioritet",
        "Verter og tjenester",
        "Vedlegg: rådata",
        "Kritisk",
        "Ikke vurdert",
        "Bekreftet",
        "Mulig",
    ):
        assert heading in document, heading
    # The plugin's own translation is used, and its English title is not repeated.
    assert "Redis uten autentisering" in document
    # A CVE version match carries the localised kind next to the stored English title.
    assert "Kjent sårbarhet (versjonstreff)" in document
    assert "Apache HTTP Server path traversal" in document
    assert "94,4 %" in document  # EPSS with a decimal comma
    assert "Endringer siden forrige skanning" not in document


def test_a_recognised_program_is_named_in_every_language(tmp_path: Path) -> None:
    grafana = _finding(plugin_id="web-product", title="Grafana recognised", port=3000)
    gitea = _finding(plugin_id="web-product", title="Gitea recognised", port=3001)
    store, scan_id = _store(tmp_path)
    try:
        store.save_findings(scan_id, [grafana])
        scan = store.get_scan(scan_id)
        assert scan is not None
        diff = DiffResult(
            old=scan, new=scan, entries=[DiffEntry(Change.CLOSED, gitea, reason="port_closed")]
        )
        names: dict[Lang, str] = {"nb": "Webprogram gjenkjent", "en": "Web application recognised"}
        for lang, name in names.items():
            report = build_report(
                store,
                scan_id,
                lang=lang,
                plugins={WEB_PRODUCT.meta.id: WEB_PRODUCT.meta},
                now=NOW,
                diff=diff,
            )
            document = render_html(report)
            assert f"{name}: Grafana" in document
            assert f"{name}: Gitea" in document  # closed since the baseline
    finally:
        store.close()
    assert with_product(_finding(), "Redis uten autentisering") == "Redis uten autentisering"
    assert with_product(grafana, grafana.title) == grafana.title  # the check is not known


def test_english_report_and_section_order(tmp_path: Path) -> None:
    document = render_html(_report(tmp_path, "en"))
    order = [
        document.index('id="summary"'),
        document.index('id="scope"'),
        document.index('id="findings"'),
        document.index('id="hosts"'),
        document.index('id="appendix"'),
    ]
    assert order == sorted(order)
    assert "Known vulnerability (version match)" in document
    assert "Out of date when the scan ran: nvd (never synced)." in document
    assert "older version of Sussus" not in document
    assert "The scan of this host is incomplete." in document
    # Unrated is listed right after High in the counts.
    tiles = re.findall(r'<div class="tile sev-(\w+)">', document)
    assert tiles == ["critical", "high", "unrated", "medium", "low", "info"]
    # The KEV finding comes first, and the coverage gap is shown.
    findings = re.findall(r'<article class="finding sev-(\w+)"', document)
    assert findings[0] == "critical"
    assert "needs Nmap" in document
    assert "CVE Usage: MITRE hereby grants" in document
    hosts = document.split('id="hosts"', 1)[1].split('id="appendix"', 1)[0]
    redis = Finding.new_id("10.20.0.5", "tcp", 6379, "redis-no-auth", "")
    assert f'<a href="#f-{redis}">{redis}</a>' in hosts
    assert "1,450" in document  # record count with the English separator


@pytest.mark.parametrize("lang", LANGUAGES)
def test_changes_section_only_when_a_diff_is_given(tmp_path: Path, lang: Lang) -> None:
    store, scan_id = _store(tmp_path)
    scan = store.get_scan(scan_id)
    assert scan is not None
    store.close()
    new, closed, untested, same = (
        _finding(port=port, title=f"finding {port} {SCRIPT}") for port in (1, 2, 3, 4)
    )
    diff = DiffResult(
        old=scan,
        new=scan,
        entries=[
            DiffEntry(Change.NEW, new, reason="compared_anew"),
            DiffEntry(Change.CLOSED, closed, reason="port_closed"),
            DiffEntry(Change.CLOSED, closed, reason="data_changed"),
            DiffEntry(
                Change.NOT_RETESTED, untested, reason="check_not_run", detail="not_run: needs Nmap"
            ),
            DiffEntry(Change.NOT_RETESTED, untested, reason="some_new_code"),
            DiffEntry(
                Change.UNCHANGED,
                same,
                previous=same.model_copy(update={"severity": Severity.HIGH}),
            ),
        ],
    )
    without = render_html(_report(tmp_path / "a", lang))
    with_diff = render_html(_report(tmp_path / "b", lang, diff=diff))
    assert 'id="changes"' not in without
    assert 'id="changes"' in with_diff
    section = with_diff.split('id="changes"', 1)[1].split('id="appendix"', 1)[0]
    if lang == "nb":
        assert "Porten er ikke lenger åpen" in section
        assert "Sussus sammenligner på en ny måte" in section
        assert "sårbarhetsdataene fører den ikke opp lenger" in section
        assert "Ikke testet på nytt" in section
        assert "tidligere Høy" in section
    else:
        assert "The port is no longer open" in section
        assert "Sussus compares in a new way" in section
        assert "the vulnerability data no longer lists it" in section
        assert "Not re-tested" in section
        assert "previously High" in section
    assert "some_new_code" in section  # an unknown reason code is shown as it is
    assert "not_run: needs Nmap" in section
    assert "<script" not in section


@pytest.mark.parametrize("lang", LANGUAGES)
def test_empty_pre_schema_2_scan_renders(tmp_path: Path, lang: Lang) -> None:
    report = _report(tmp_path, lang, with_info=False)
    assert report.info == {}
    assert report.engagement is None
    document = render_html(report)
    assert "LAB-2026-001" in document
    not_recorded = "ikke registrert" if lang == "nb" else "not recorded"
    assert not_recorded in document
    assert 'id="findings"' in document


@pytest.mark.parametrize(
    ("lang", "says"),
    [
        ("nb", "Lest av en eldre versjon av Sussus da skanningen ble kjørt: nvd, cvelist."),
        ("en", "Read by an older version of Sussus when the scan ran: nvd, cvelist."),
    ],
)
def test_sources_that_an_older_sussus_read(tmp_path: Path, lang: Lang, says: str) -> None:
    store, scan_id = _store(tmp_path, findings=[])
    store.update_scan_info(scan_id, vulndb_outdated=["nvd", "cvelist"])
    document = render_html(build_report(store, scan_id, lang=lang, plugins={}, now=NOW))
    store.close()
    assert says in document and "nvd (never synced)" in document  # beside what is out of date


@pytest.mark.parametrize("lang", LANGUAGES)
def test_no_findings_no_checks_no_database(tmp_path: Path, lang: Lang) -> None:
    store, scan_id = _store(tmp_path, findings=[])
    store.update_scan_info(scan_id, checks_enabled=False, checks=[], vulndb=None, vulndb_stale=[])
    report = build_report(store, scan_id, lang=lang, plugins={}, now=NOW)
    store.close()
    document = render_html(report)
    if lang == "nb":
        assert "Det ble ikke registrert funn" in document
        assert "Kontrollene var slått av" in document
        assert "Det ble ikke brukt noen sårbarhetsdatabase" in document
    else:
        assert "No findings were recorded" in document
        assert "Checks were turned off" in document
        assert "No vulnerability database was used" in document
    assert "CVE Usage" not in document
    # The method claims only what the scan recorded: no checks, no version matching.
    for claim in (
        "non-intrusive checks",
        "compared software versions",
        "ikke-inngripende kontroller",
        "sammenlignet programvareversjoner",
        "version matching",
        "versjonssammenligning",
        "Titles and descriptions of known vulnerabilities",
        "Titler og beskrivelser av kjente sårbarheter",
    ):
        assert claim not in document
    method = "The scan discovered hosts" if lang == "en" else "Skanningen fant verter"
    assert method in document
    assert "Data sources and licences" not in document
    assert "Datakilder og lisenser" not in document


@pytest.mark.parametrize("lang", LANGUAGES)
def test_method_names_checks_and_matching_when_they_ran(tmp_path: Path, lang: Lang) -> None:
    document = render_html(_report(tmp_path, lang))
    if lang == "en":
        assert "It ran non-intrusive checks" in document
        assert "It compared software versions" in document
        assert "are shown in English" in document
    else:
        assert "Den kjørte ikke-inngripende kontroller" in document
        assert "Den sammenlignet programvareversjoner" in document
        assert "vises på engelsk" in document


def _notices(document: str) -> str:
    return document.split('<div class="notice" lang="en">', 1)[1].split("</div>", 1)[0]


@pytest.mark.parametrize("lang", LANGUAGES)
def test_every_source_used_gets_its_own_notice(tmp_path: Path, lang: Lang) -> None:
    store, scan_id = _store(tmp_path)
    store.update_scan_info(
        scan_id,
        vulndb=[
            {"source": name, "last_success": "2026-12-01T10:00:00+00:00", "records": 1}
            for name in (*SOURCE_ORDER, f"unknown {SCRIPT}")
        ],
    )
    report = build_report(store, scan_id, lang=lang, plugins={REDIS.id: REDIS}, now=NOW)
    store.close()
    notices = _notices(render_html(report))
    for source in default_sources(None).values():
        assert f"<p>{escape(source.attribution)}</p>" in notices
    assert "This product uses the NVD API but is not endorsed or certified by the NVD." in notices
    assert "licensed CC BY 4.0" in notices  # OSV / GitHub Advisory Database
    assert "provided as is" in notices  # the full CVE List notice, not a shortened one
    assert notices.count("<p>") == len(SOURCE_ORDER)  # the unknown source has no notice
    assert "unknown" not in notices


@pytest.mark.parametrize("lang", LANGUAGES)
def test_exploited_is_not_known_without_the_catalogue(tmp_path: Path, lang: Lang) -> None:
    plain = _finding(plugin_id="no-cve", title="No CVE", cve=(), kev=False)
    named = _finding(plugin_id="with-cve", title="A CVE", cve=("CVE-2026-1001",), kev=False)
    store, scan_id = _store(tmp_path, [plain, named])
    unknown = escape(CATALOGUES[lang]["kev_unknown"])
    tile = '<div class="tile kev"><div class="n">{}</div>'
    for sources, shown, count in (
        ([{"source": "kev", "last_success": "2026-12-01T00:00:00+00:00", "records": 3}], 0, "0"),
        ([{"source": "kev", "last_success": None, "records": 0}], 1, "\u2013"),
        (None, 1, "\u2013"),
    ):
        store.update_scan_info(scan_id, vulndb=sources)
        report = build_report(store, scan_id, lang=lang, plugins={}, now=NOW)
        # Only the finding that names a CVE and is not in the catalogue.
        page = render_html(report)
        assert page.count(f"<dd>{unknown}</dd>") == shown and tile.format(count) in page
    store.delete_findings(scan_id, [named.id])
    report = build_report(store, scan_id, lang=lang, plugins={}, now=NOW)
    assert tile.format(0) in render_html(report)  # no finding names a CVE
    store.close()


def test_notices_follow_the_sources_listed(tmp_path: Path) -> None:
    # The fixture lists kev (synced) and nvd (never synced, no records), and a
    # finding names a CVE (so the CVE List notice).
    notices = _notices(render_html(_report(tmp_path, "en")))
    assert KevSource.attribution in notices
    assert NvdSource.attribution not in notices  # never synced: its data was not used
    assert "CVE Usage: MITRE hereby grants" in notices
    assert OsvSource.attribution not in notices
    assert "EPSS scores" not in notices
    assert "endoflife.date" not in notices


@pytest.mark.parametrize(
    ("value", "en", "nb"),
    [(0.04, "0.04", "0,04"), (0.25, "0.25", "0,25"), (2.75, "2.75", "2,75"), (7, "7", "7")],
)
def test_limits_are_shown_exactly_as_configured(
    tmp_path: Path, value: float, en: str, nb: str
) -> None:
    store, scan_id = _store(tmp_path)
    store.update_scan_info(
        scan_id, engagement_yaml=ENGAGEMENT.replace("per_host_rps: 2.5", f"per_host_rps: {value}")
    )
    expected: tuple[tuple[Lang, str], ...] = (("en", en), ("nb", nb))
    for lang, shown in expected:
        report = build_report(store, scan_id, lang=lang, plugins={}, now=NOW)
        label = CATALOGUES[lang]["limit_per_host_rps"]
        assert f"<tr><th>{label}</th><td>{shown}</td></tr>" in render_html(report)
    store.close()


def test_unrated_ordering_matches_the_priority_explanation() -> None:
    def scored(
        severity: Severity, score: float | None, epss: float | None, *, kev: bool = False
    ) -> Finding:
        cvss = (
            ()
            if score is None
            else (CvssMetric(version="3.1", vector="", base_score=score, source="nvd"),)
        )
        return _finding(
            plugin_id=f"{severity.value}-{score}-{epss}-{kev}",
            severity=severity,
            cvss=cvss,
            epss=epss,
            kev=kev,
        )

    high = scored(Severity.HIGH, 7.0, None)
    unrated = scored(Severity.UNRATED, None, None)
    medium = scored(Severity.MEDIUM, 6.9, None)
    low = scored(Severity.LOW, 3.9, 1.0)
    info = scored(Severity.INFO, None, None)
    critical_low_epss = scored(Severity.CRITICAL, 9.8, 0.001)
    # "just below a High with CVSS 7.0 and no EPSS ... before every Low and Info finding
    # and before every Medium finding without an EPSS value"
    assert sorted([info, low, medium, unrated, high], key=sort_key) == [
        high,
        unrated,
        low,  # 62.55: EPSS 1.0 lifts it above the Medium, still below unrated (62.999)
        medium,  # 62.1
        info,
    ]
    # Not "directly after the High findings": a Critical with a low EPSS comes later.
    assert sorted([critical_low_epss, unrated], key=sort_key) == [unrated, critical_low_epss]
    # "within its group": any KEV finding comes before an unrated one outside KEV, and an
    # unrated KEV finding holds the same place among the KEV findings.
    kev_low = scored(Severity.LOW, 3.9, None, kev=True)
    kev_high = scored(Severity.HIGH, 7.0, None, kev=True)
    kev_unrated = scored(Severity.UNRATED, None, None, kev=True)
    assert sorted([unrated, kev_low], key=sort_key) == [kev_low, unrated]
    assert sorted([kev_low, kev_unrated, kev_high, high], key=sort_key) == [
        kev_high,
        kev_unrated,
        kev_low,
        high,
    ]
    for catalogue in CATALOGUES.values():
        assert "directly after the High" not in catalogue["priority_text_3"]
        assert "rett etter funnene" not in catalogue["priority_text_3"]
    assert "CVSS 7.0 and no EPSS" in CATALOGUES["en"]["priority_text_3"]
    assert "CVSS 7,0 og uten EPSS" in CATALOGUES["nb"]["priority_text_3"]


# -- web applications -------------------------------------------------------------------------

WEB_LABEL = "https://app.lab.test/shop/"


def _web_store(tmp_path: Path) -> tuple[EngagementStore, str]:
    from sussus.web.checks import page_check_metas

    store, scan_id = _store(tmp_path, findings=[])
    meta = page_check_metas()["web-form-no-csrf-token"]
    finding = Finding(
        id=Finding.new_id("app.lab.test", "tcp", 443, meta.id, "fp1"),
        host="10.20.0.5",
        hostname="app.lab.test",
        port=443,
        plugin_id=meta.id,
        title=meta.name,
        severity=meta.severity,
        severity_source="plugin",
        confidence=Confidence.PROBABLE,
        evidence=Evidence(summary=f"A POST form {SCRIPT}"),
        web_target=WEB_LABEL,
        location=f"{WEB_LABEL}comment?id=<2>",
        first_seen=NOW,
        last_seen=NOW,
    )
    store.save_findings(scan_id, [finding])
    summary = {
        "label": WEB_LABEL,
        "environment": "production",
        "auto": False,
        "pages": 12,
        "requests": 14,
        "errors": 1,
        "stopped": "budget",
        "not_fetched": 3,
        "skip_counts": {"deny_list": 2, "other_origin": 5, "mystery": 1},
        "skipped": [
            {"url": f"{WEB_LABEL}logout", "reason": "deny_list"},
            {"url": f"{WEB_LABEL}x{SCRIPT}", "reason": "deny_list"},
            {"url": f"{WEB_LABEL}deep", "reason": "too_deep"},
        ],
        "other_origins": {f"cdn{ATTR_BREAK}.test": 5},
        "checks": {"web-form-no-csrf-token": "ran", "web-csp-weak": "error: KeyError"},
    }
    store.save_web_target(scan_id, WEB_LABEL, summary, [])
    return store, scan_id


@pytest.mark.parametrize("lang", LANGUAGES)
def test_web_section(tmp_path: Path, lang: Lang) -> None:
    store, scan_id = _web_store(tmp_path)
    try:
        report = build_report(store, scan_id, lang=lang, plugins={}, now=NOW)
    finally:
        store.close()
    document = render_html(report)
    assert SCRIPT not in document and ATTR_BREAK not in document  # escaped
    web = document.split('id="web"', 1)[1].split('id="appendix"', 1)[0]
    assert 'href="#web"' in document
    assert f"{WEB_LABEL}comment?id=&lt;2&gt;" in web
    assert f"{WEB_LABEL}logout" in web and f"{WEB_LABEL}deep" not in web
    assert "web-csp-weak" in web and "mystery" not in web  # unknown reason codes not counted
    nb = lang == "nb"
    assert ("produksjon" if nb else "production") in web
    assert ("Skjema uten anti-CSRF-token" if nb else "Form without an anti-CSRF token") in document
    assert ("budsjettet" if nb else "request budget") in web
    # A web finding is listed under its application, not under the host.
    hosts = document.split('id="hosts"', 1)[1].split('id="web"', 1)[0]
    assert "anti-CSRF" not in hosts


def test_no_web_section_without_web_targets(tmp_path: Path) -> None:
    document = render_html(_report(tmp_path, "en"))
    assert 'id="web"' not in document and 'href="#web"' not in document
    assert 'id="left-behind"' not in document


@pytest.mark.parametrize("lang", LANGUAGES)
def test_data_left_behind_section(tmp_path: Path, lang: Lang) -> None:
    store, scan_id = _store(tmp_path, findings=[])
    summary = {
        "label": WEB_LABEL,
        "origin": "https://app.lab.test",
        "environment": "test",
        "pages": 3,
        "requests": 9,
        "stopped": "",
        "forms": {
            "submitted": 2,
            "budget": 50,
            "session": True,
            "stopped": "budget",
            "refused": {"password_field": 1, "not_in_forms_allow": 2, "made_up": 1},
            "submissions": [
                {
                    "path": "/shop/comment",
                    "field": "text",
                    "markers": ["susabcdefghij"],
                    "check": "web-xss-stored",
                    "status": "200",
                },
                {
                    "path": f"/shop/x{SCRIPT}",
                    "field": f"f{ATTR_BREAK}",
                    "markers": ["susklmnopqrst", 7],
                    "check": "web-xss-reflected-post",
                    "status": "ConnectTimeout",
                },
            ],
        },
    }
    store.save_web_target(scan_id, WEB_LABEL, summary, [])
    try:
        report = build_report(store, scan_id, lang=lang, plugins={}, now=NOW)
    finally:
        store.close()
    document = render_html(report)
    assert SCRIPT not in document and ATTR_BREAK not in document  # escaped
    assert 'href="#left-behind"' in document
    left = document.split('id="left-behind"', 1)[1].split("</section>", 1)[0]
    assert "https://app.lab.test/shop/comment" in left
    assert "susabcdefghij" in left and "susklmnopqrst" in left
    assert "2 / 50" in left
    nb = lang == "nb"
    assert ("har et passordfelt" if nb else "has a password field") in left
    assert ("ikke listet i forms.allow" if nb else "not listed in forms.allow") in left
    assert ("skjemabudsjettet" if nb else "form budget") in left
    assert ("Ja" if nb else "Yes") in left
    assert "made_up" in left  # an unknown reason code is shown as it is


def test_no_left_behind_section_below_level_full(tmp_path: Path) -> None:
    store, scan_id = _web_store(tmp_path)
    try:
        document = render_html(build_report(store, scan_id, lang="en", plugins={}, now=NOW))
    finally:
        store.close()
    assert 'id="web"' in document and 'id="left-behind"' not in document


def _home_network_scan(tmp_path: Path, lang: Lang) -> str:
    """The first real-network scan (2026-12-05): no findings, every check run answered,
    one host timed out, and the UDP ports of a silent host came back open|filtered."""
    store = EngagementStore(tmp_path / "eng" / "engagement.sqlite")
    scan_id = store.create_scan(
        engagement_id="LAB-2026-001", engagement_sha256="ab" * 32, operator="ola", engine="nmap"
    )
    store.update_scan_info(scan_id, engagement_yaml=ENGAGEMENT, engagement_sha256="ab" * 32)
    store.save_host(scan_id, Host(address="10.20.0.7", services=(Service(port=22, name="ssh"),)))
    store.save_host(
        scan_id,
        Host(
            address="10.20.0.9",
            services=(Service(port=53, proto="udp", state="open|filtered", name="domain"),),
            complete=False,
            note="TCP scan: gave up after the host timeout of 900 s; no ports reported",
        ),
    )
    store.save_check_runs(
        scan_id, [CheckRun(host="10.20.0.7", port=22, plugin_id="ssh-weak-mac", status="ran")]
    )
    store.set_scan_status(scan_id, "completed")
    try:
        return render_html(build_report(store, scan_id, lang=lang, plugins={}, now=NOW))
    finally:
        store.close()


@pytest.mark.parametrize("lang", LANGUAGES)
def test_an_incomplete_host_is_a_coverage_gap(tmp_path: Path, lang: Lang) -> None:
    document = _home_network_scan(tmp_path, lang)
    start = document.index(CATALOGUES[lang]["gaps_heading"])
    gaps = document[start : document.index(CATALOGUES[lang]["vulndb_heading"], start)]
    assert CATALOGUES[lang]["gaps_none"] not in gaps
    assert "10.20.0.9" in gaps and "host timeout of 900 s" in gaps
    assert "10.20.0.7" not in gaps


@pytest.mark.parametrize("lang", LANGUAGES)
def test_an_open_filtered_port_is_not_shown_as_a_running_service(
    tmp_path: Path, lang: Lang
) -> None:
    document = _home_network_scan(tmp_path, lang)
    hosts = document[document.index('id="hosts"') :]
    row = re.search(r"<tr><td class=\"mono\">53/udp</td>.*?</tr>", hosts)
    assert row is not None
    assert CATALOGUES[lang]["service_open_filtered"] in row.group(0)
    ssh = re.search(r"<tr><td class=\"mono\">22/tcp</td>.*?</tr>", hosts)
    assert ssh is not None and CATALOGUES[lang]["service_open_filtered"] not in ssh.group(0)
