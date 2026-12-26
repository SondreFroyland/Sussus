"""Coverage gaps when the scan profile turned off or lowered the web testing."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import asyncssh
import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun
from sussus.report.exports import report_to_dict
from sussus.report.html import render_html
from sussus.report.i18n import t
from sussus.report.model import Lang, build_report
from sussus.scan.profiles import BUILTIN_PROFILES, ScanProfile
from sussus.service.scan import web_plan
from sussus.store.db import EngagementStore
from tests.helpers import load

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
ADDRESS = "10.20.0.5"
APP, SHOP = "https://app.lab.test/", "http://10.20.0.5:8080/shop/"
HOST_KEY = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
PROFILES = {p.id: p for p in BUILTIN_PROFILES} | {
    "active-only": ScanProfile(id="active-only", name="Active only", web="active"),
    "gentle": ScanProfile(id="gentle", name="Gentle", web_intrusive=False),
    "gentle-active": ScanProfile(
        id="gentle-active", name="Gentle active", web="active", web_intrusive=False
    ),
}


def _web(level: str, *, intrusive: bool = False, listed: bool = True) -> dict[str, Any]:
    targets = [
        {"url": APP, "environment": "test", "forms": {"allow": ["/comments"]}},
        {"url": SHOP, "environment": "staging"},
    ]
    return {"level": level, "intrusive": intrusive, "targets": targets if listed else []}


def _store(
    tmp_path: Path, profile: str, web: dict[str, Any] | None, ssh: dict[str, Any] | None = None
) -> tuple[EngagementStore, str]:
    """A finished scan with ``profile``, stored as ``service.scan`` stores it: every
    check answered, and every listed web application the plan allows was crawled."""
    loaded = load(["10.20.0.0/24", "app.lab.test"], web=web, ssh=ssh)
    plan = web_plan(loaded, PROFILES[profile])
    store = EngagementStore(tmp_path / "e.sqlite")
    scan = store.create_scan(
        engagement_id="E", engagement_sha256=loaded.sha256, operator="o", engine="x"
    )
    store.update_scan_info(
        scan,
        engagement_yaml=loaded.raw.decode("utf-8"),
        engagement_sha256=loaded.sha256,
        profile=PROFILES[profile].record(),
        web=plan.record(),
    )
    service = Service(port=443, name="https", tls=True)
    store.save_host(scan, Host(address=ADDRESS, services=(service,)))
    run = CheckRun(host=ADDRESS, port=443, plugin_id="tls-weak-cipher", status="ran")
    store.save_check_runs(scan, [run])
    for target in plan.targets:
        summary = {"label": target.label, "environment": target.environment, "pages": 3}
        store.save_web_target(scan, target.label, summary, [])
    store.set_scan_status(scan, "completed")
    return store, scan


def _part(text: str, start: str, end: str) -> str:
    return text.split(start, 1)[1].split(end, 1)[0]


def _coverage(store: EngagementStore, scan: str, lang: Lang) -> list[str]:
    """The paragraphs of the coverage section."""
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    # The assessment is decided without the coverage gap: the operator chose the
    # profile (owner's decision, as for SSH).
    row = _part(_part(page, 'id="verdicts"', t(lang, "top_heading")), ADDRESS, "</tr>")
    assert t(lang, "level_likely_not_vulnerable") in row
    assert t(lang, "verdict_reason_none") in row
    gaps = _part(page, f"<h3>{t(lang, 'gaps_heading')}</h3>", t(lang, "vulndb_heading"))
    return [part.split("</p>", 1)[0] for part in gaps.split("<p>")[1:]]


OFF = {
    "en": "The engagement asks for web application testing (level full), but the scan profile "
    "TLS/SSL (tls) turns it off, so Sussus did not crawl any web application. Weaknesses in "
    "the pages, parameters and forms of web applications may have been missed.",
    "nb": "Oppdraget ber om testing av webapplikasjoner (nivå full), men skannmalen TLS/SSL "
    "(tls) slår det av, så Sussus crawlet ingen webapplikasjoner. Svakheter i sidene, "
    "parameterne og skjemaene til webapplikasjoner kan ha blitt oversett.",
}
TARGETS = {
    "en": f"Web applications listed in the engagement: {APP}, {SHOP}.",
    "nb": f"Webapplikasjoner som er oppført i oppdraget: {APP}, {SHOP}.",
}
TO_PASSIVE = {
    "en": "The engagement asks for web application testing at level full, but the scan profile "
    "Quick scan (quick) lowers it to level passive. At that level Sussus only reads pages: it "
    "sends no test values in parameters and submits no forms. Weaknesses that only show when an "
    "application gets test values, such as cross-site scripting (XSS), may have been missed.",
    "nb": "Oppdraget ber om testing av webapplikasjoner på nivå full, men skannmalen Rask skann "
    "(quick) senker det til nivå passive. På det nivået leser Sussus bare sider: ingen "
    "testverdier sendes i parametere, og ingen skjemaer sendes inn. Svakheter som bare synes når "
    "en applikasjon får testverdier, for eksempel cross-site scripting (XSS), kan ha blitt "
    "oversett.",
}
# Level active fills in GET forms (web/probes.py); only POST forms are left out.
TO_ACTIVE = {
    "en": "The engagement asks for web application testing at level full, but the scan profile "
    "Gentle active (gentle-active) lowers it to level active. At that level Sussus sends test "
    "values in URL parameters and in the fields of GET forms, but submits no POST forms. "
    "Weaknesses that only show when a POST form is submitted may have been missed.",
    "nb": "Oppdraget ber om testing av webapplikasjoner på nivå full, men skannmalen Gentle "
    "active (gentle-active) senker det til nivå active. På det nivået sender Sussus testverdier i "
    "URL-parametere og i feltene til GET-skjemaer, men sender ikke inn POST-skjemaer. Svakheter "
    "som bare synes når et POST-skjema sendes inn, kan ha blitt oversett.",
}
NO_INTRUSIVE = {
    "en": "The engagement allows intrusive web probes, but they did not run with the scan "
    "profile {profile}. Weaknesses that only those probes can confirm, such as command injection "
    "and server-side request forgery (SSRF), may have been missed.",
    "nb": "Oppdraget tillater inngripende webprober, men de ble ikke kjørt med skannmalen "
    "{profile}. Svakheter som bare disse probene kan bekrefte, for eksempel kommandoinjeksjon og "
    "forfalskede forespørsler fra serveren (SSRF), kan ha blitt oversett.",
}


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_html_says_that_the_profile_turned_web_testing_off(tmp_path: Path, lang: Lang) -> None:
    # The intrusive probes are not named apart: nothing at all was tested.
    store, scan = _store(tmp_path, "tls", _web("full", intrusive=True))
    assert store.web_targets(scan) == []
    assert _coverage(store, scan, lang) == [OFF[lang], TARGETS[lang]]


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_html_says_so_also_when_the_engagement_lists_no_application(
    tmp_path: Path, lang: Lang
) -> None:
    store, scan = _store(tmp_path, "tls", _web("passive", listed=False))
    off = OFF[lang].replace("level full", "level passive").replace("nivå full", "nivå passive")
    assert _coverage(store, scan, lang) == [off]


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_html_says_that_the_profile_lowered_the_level(tmp_path: Path, lang: Lang) -> None:
    store, scan = _store(tmp_path, "quick", _web("full"))
    assert _coverage(store, scan, lang) == [TO_PASSIVE[lang], TARGETS[lang]]


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_html_says_what_a_custom_profile_took_away(tmp_path: Path, lang: Lang) -> None:
    store, scan = _store(tmp_path, "gentle-active", _web("full", intrusive=True))
    no_intrusive = NO_INTRUSIVE[lang].format(profile="Gentle active (gentle-active)")
    assert _coverage(store, scan, lang) == [TO_ACTIVE[lang], no_intrusive, TARGETS[lang]]


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_html_says_that_only_the_intrusive_probes_were_off(tmp_path: Path, lang: Lang) -> None:
    store, scan = _store(tmp_path, "gentle", _web("active", intrusive=True))
    no_intrusive = NO_INTRUSIVE[lang].format(profile="Gentle (gentle)")
    assert _coverage(store, scan, lang) == [no_intrusive, TARGETS[lang]]


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_html_says_it_when_the_profile_took_away_web_testing_and_ssh(
    tmp_path: Path, lang: Lang
) -> None:
    login = {"hosts": [ADDRESS], "user": "sussus-scan", "credential": "k", "host_keys": [HOST_KEY]}
    ssh = {"level": "config", "targets": [login]}
    store, scan = _store(tmp_path, "tls", _web("full"), ssh)
    report = build_report(store, scan, lang=lang, plugins={}, now=NOW)
    assert report.ssh_not_run is not None
    profile = "TLS/SSL (tls)"
    assert _coverage(store, scan, lang) == [
        OFF[lang],
        TARGETS[lang],
        t(lang, "gaps_ssh_off", level="config", profile=profile),
        t(lang, "gaps_ssh_off_hosts", hosts=ADDRESS),
    ]


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_html_says_it_beside_a_check_that_gave_no_answer(tmp_path: Path, lang: Lang) -> None:
    store, scan = _store(tmp_path, "tls", _web("full"))
    run = CheckRun(host=ADDRESS, port=8443, plugin_id="tls-old", status="no_result", detail="mute")
    store.save_check_runs(scan, [run])
    page = render_html(build_report(store, scan, lang=lang, plugins={}, now=NOW))
    gaps = _part(page, f"<h3>{t(lang, 'gaps_heading')}</h3>", t(lang, "vulndb_heading"))
    assert "tls-old" in gaps and "mute" in gaps
    assert f"<p>{OFF[lang]}</p>" in gaps and f"<p>{TARGETS[lang]}</p>" in gaps


@pytest.mark.parametrize("lang", ["en", "nb"])
@pytest.mark.parametrize(
    ("profile", "web"),
    [
        ("basic", _web("full", intrusive=True)),
        ("quick", _web("passive")),
        ("gentle", _web("full")),
        ("tls", None),
        ("tls", _web("off")),
    ],
    ids=["web on", "passive is not lowered", "no probes to turn off", "no web section", "web off"],
)
def test_html_is_silent_when_nothing_was_taken_away(
    tmp_path: Path, lang: Lang, profile: str, web: dict[str, Any] | None
) -> None:
    store, scan = _store(tmp_path, profile, web)
    assert _coverage(store, scan, lang) == [t(lang, "gaps_none")]


def _reduced(store: EngagementStore, scan: str) -> Any:
    data = report_to_dict(build_report(store, scan, lang="en", plugins={}, now=NOW))
    return data["scan"]["web_reduced"]


@pytest.mark.parametrize(
    ("profile", "expected"),
    [
        ("discovery", ("level_off_in_profile", "off", True)),
        ("tls", ("level_off_in_profile", "off", True)),
        ("infrastructure", ("level_off_in_profile", "off", True)),
        ("inventory", ("level_off_in_profile", "off", True)),
        ("quick", ("level_lowered_in_profile", "passive", True)),
        ("active-only", ("level_lowered_in_profile", "active", False)),
        ("gentle-active", ("level_lowered_in_profile", "active", True)),
        ("gentle", ("intrusive_off_in_profile", "full", True)),
        ("basic", None),
        ("full", None),
        ("web", None),
    ],
)
def test_json_carries_the_reason_for_each_profile(
    tmp_path: Path, profile: str, expected: tuple[str, str, bool] | None
) -> None:
    reduced = _reduced(*_store(tmp_path, profile, _web("full", intrusive=True)))
    if expected is None:
        assert reduced is None
    else:
        reason, scan_level, intrusive_off = expected
        assert reduced == {
            "reason": reason,
            "level": "full",
            "scan_level": scan_level,
            "intrusive_off": intrusive_off,
            "targets": [APP, SHOP],
        }


@pytest.mark.parametrize("missing", ["profile", "engagement_yaml", "web"])
def test_nothing_is_claimed_when_the_scan_did_not_store_it(tmp_path: Path, missing: str) -> None:
    store, scan = _store(tmp_path, "tls", _web("full"))
    assert _reduced(store, scan) is not None
    copy = store.scan_info(scan)["engagement_yaml"].encode("utf-8")
    store.update_scan_info(scan, **{missing: None})
    # An engagement file given to ``sussus report`` does not replace the stored copy here.
    for given in (None, copy):
        report = build_report(store, scan, lang="en", plugins={}, now=NOW, engagement_file=given)
        assert report.web_reduced is None


def test_nothing_is_claimed_for_a_level_the_report_does_not_know(tmp_path: Path) -> None:
    store, scan = _store(tmp_path, "tls", _web("full"))
    store.update_scan_info(scan, web={"level": "gentle", "intrusive": False})
    assert _reduced(store, scan) is None
