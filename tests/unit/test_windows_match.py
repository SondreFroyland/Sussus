"""Windows releases from an NTLM version, matched against real Microsoft, NVD, KEV and
endoflife.date records (tests/fixtures/vulndb/windows, fetched 2026-12-07)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    CheckRun,
    CheckStatus,
    Confidence,
    CvssMetric,
    Evidence,
    Finding,
    Severity,
)
from sussus.findings.priority import priority
from sussus.matching.windows import (
    KEV_OTHER_PLUGIN_ID,
    KEV_PLUGIN_ID,
    NO_SMBV1,
    OTHER_SERVER,
    UNNAMED_SERVER,
    build_of,
    correlate,
    releases_for,
    remote,
    windows_findings,
)
from sussus.plugins.api import Component
from sussus.plugins.engine import _answered_on
from sussus.plugins_builtin.http_ms15_034 import OTHER_SERVER as CHECK_OTHER_SERVER
from sussus.plugins_builtin.http_ms15_034 import UNNAMED_SERVER as CHECK_UNNAMED_SERVER
from sussus.plugins_builtin.smb_ms17_010 import NO_SMBV1 as CHECK_NO_SMBV1
from sussus.vulndb.db import VulnDb
from sussus.vulndb.models import Metric
from sussus.vulndb.sources.cvelist import parse_record
from sussus.vulndb.sources.eol import parse_dump
from sussus.vulndb.sources.kev import parse_catalog
from sussus.vulndb.sources.nvd import parse_cve

FIXTURES = Path(__file__).parents[1] / "fixtures" / "vulndb" / "windows"
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
SMB = Service(port=445, name="microsoft-ds")


def _load(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return data


@pytest.fixture(scope="module")
def db(tmp_path_factory: pytest.TempPathFactory) -> Iterator[VulnDb]:
    path = tmp_path_factory.mktemp("vulndb") / "v.sqlite"
    with VulnDb(path) as database:
        with database.transaction():
            cves = sorted(FIXTURES.glob("cvelist-*.json"))
            database.upsert_cves("cvelist", [r for p in cves if (r := parse_record(_load(p.name)))])
            nvd = [parse_cve(_load(p.name)["vulnerabilities"][0]) for p in FIXTURES.glob("nvd-*")]
            database.upsert_cves("nvd", [r for r in nvd if r is not None])
            kev, _, _ = parse_catalog((FIXTURES / "kev.trimmed.json").read_bytes())
            database.replace_kev(kev)
            products = [
                _load("eol-windows-server.json")["result"],
                _load("eol-windows.json")["result"],
            ]
            dump = {"schema_version": "1.2.0", "total": 2, "result": products}
            parsed, _, _, _ = parse_dump(json.dumps(dump).encode())
            database.replace_eol(parsed)
        yield database


def host(*services: Service) -> Host:
    return Host(address="192.0.2.10", services=(SMB, *services))


NMAP_445 = "Microsoft Windows Server 2008 R2 - 2012 microsoft-ds"  # a test DC, 2026-12-07
DC = host(
    Service(port=88, name="kerberos-sec", product="Microsoft Windows Kerberos"),
    Service(port=445, name="microsoft-ds", product=NMAP_445),
)
WORKSTATION = host(Service(port=3389, name="ms-wbt-server", os_hint="Windows 7"))


def windows(version: str) -> Component:
    return Component(ecosystem="windows", name="microsoft:windows", version=version,
                     seen_at="the SMB2 NTLM challenge", display_name="Windows")  # fmt: skip


def kev_cves(
    db: VulnDb, target: Host, version: str, scanned: frozenset[int] | None = None
) -> set[str]:
    found = windows_findings(db, target, SMB, windows(version), NOW, scanned)
    return {f.cve[0] for f in found if f.plugin_id == KEV_PLUGIN_ID}


@pytest.mark.parametrize(
    ("version", "build"),
    [("6.1.7601", "6.1.7601"), ("6.1.7601.27277", "6.1.7601"), ("10.0.17763", "10.0.17763"),
     ("6.1", None), ("publication", None), ("", None), ("6.1.7601.1.2", None)],
)  # fmt: skip
def test_build_of(version: str, build: str | None) -> None:
    assert build_of(version) == build


def test_hints_narrow_a_shared_build() -> None:
    assert [r.key for r in releases_for("6.1.7601", DC)] == ["server-2008-r2"]
    assert [r.key for r in releases_for("6.1.7601", WORKSTATION)] == ["7"]
    assert [r.key for r in releases_for("6.1.7601", host())] == ["server-2008-r2", "7"]
    assert releases_for("6.1.0", DC) == []  # Samba's NTLM version


def test_server_2008_r2_domain_controller(db: VulnDb) -> None:
    # Free text (0143, 0144), "Windows Server" + version text (0708), CNA CPE (1472).
    # CVE-2025-33073 stays a guess here; correlate decides it by SMB signing.
    assert kev_cves(db, DC, "6.1.7601") == {
        "CVE-2017-0143", "CVE-2017-0144", "CVE-2019-0708", "CVE-2020-1472", "CVE-2025-33073",
    }  # fmt: skip


def test_server_2012_r2_and_2012(db: VulnDb) -> None:
    # BlueKeep stops at 2008 R2. WSUS (CVE-2025-59287, 2012 and later) stays a guess while
    # the port list is unknown (test_wsus_flaw_needs_its_ports_scanned_or_iis).
    expected = {
        "CVE-2017-0143", "CVE-2017-0144", "CVE-2020-1472", "CVE-2025-33073", "CVE-2025-59287",
    }  # fmt: skip
    assert kev_cves(db, DC, "6.3.9600") == expected
    assert kev_cves(db, DC, "6.2.9200") == expected


def test_windows_7_is_not_a_domain_controller(db: VulnDb) -> None:
    assert kev_cves(db, WORKSTATION, "6.1.7601") == {
        "CVE-2017-0143", "CVE-2017-0144", "CVE-2019-0708",
    }  # fmt: skip


def test_newer_releases_get_only_what_names_them(db: VulnDb) -> None:
    # 10.0.17763: Server 2019 or Windows 10 1809. Only ZeroLogon names Server 2019;
    # MS17-010 names Windows 10 up to 1607, not 1809.
    assert kev_cves(db, host(), "10.0.17763") == {
        "CVE-2020-1472", "CVE-2025-33073", "CVE-2025-59287",
    }  # fmt: skip
    assert kev_cves(db, host(), "10.0.26100") == {"CVE-2025-33073", "CVE-2025-59287"}


def test_kev_finding_is_possible_and_says_why(db: VulnDb) -> None:
    found = windows_findings(db, DC, SMB, windows("6.1.7601"), NOW)
    [zerologon] = [f for f in found if f.cve == ("CVE-2020-1472",)]
    assert zerologon.confidence is Confidence.POSSIBLE and zerologon.kev
    assert zerologon.severity is Severity.CRITICAL
    assert "reports Windows 6.1.7601 (Windows Server 2008 R2 SP1)" in zerologon.evidence.summary
    assert "patch level" in zerologon.evidence.summary
    assert zerologon.port == 445


def test_end_of_life(db: VulnDb) -> None:
    [eol] = [
        f
        for f in windows_findings(db, DC, SMB, windows("6.3.9600"), NOW)
        if f.plugin_id == "windows-eol"
    ]
    assert eol.severity is Severity.HIGH and eol.confidence is Confidence.CONFIRMED
    assert "end-of-life since 2023-10-10" in eol.evidence.summary
    assert "Extended Security Updates ended 2026-10-13" in eol.description
    # Both candidates past their end: one finding, probable (which one is unknown).
    [both] = [
        f
        for f in windows_findings(db, host(), SMB, windows("6.1.7601"), NOW)
        if f.plugin_id == "windows-eol"
    ]
    assert both.confidence is Confidence.PROBABLE
    # Server 2019 is supported, Windows 10 1809 (W) is not: no claim.
    assert not [
        f
        for f in windows_findings(db, host(), SMB, windows("10.0.17763"), NOW)
        if f.plugin_id == "windows-eol"
    ]


def test_unknown_builds_give_nothing(db: VulnDb) -> None:
    for version in ("6.1.0", "6.9.9999", "not a version"):
        assert windows_findings(db, DC, SMB, windows(version), NOW) == []


def test_local_kev_cves_are_one_info_finding(db: VulnDb) -> None:
    # CVE-2018-8120 (Win32k, AV:L) names Server 2008 R2 and Windows 7 but needs an account.
    # CVE-2015-2360 (Win32k) is AV:N only in CISA's ADP vector; its description says
    # "allows local users" and NVD's own vector is AV:L.
    found = windows_findings(db, DC, SMB, windows("6.1.7601"), NOW)
    [other] = [f for f in found if f.plugin_id == KEV_OTHER_PLUGIN_ID]
    assert other.severity is Severity.INFO and other.port == 445
    assert other.title.startswith("2 more exploited")
    assert "CVE-2018-8120, CVE-2015-2360" in other.description or (
        "CVE-2015-2360, CVE-2018-8120" in other.description
    )
    assert not [f for f in found if f.plugin_id == KEV_PLUGIN_ID and set(f.cve) & {
        "CVE-2018-8120", "CVE-2015-2360"}]  # fmt: skip
    assert "These need a service" not in other.description
    # Windows 7 alone: no Win32k flaw is named as remote either.
    assert not {"CVE-2018-8120", "CVE-2015-2360"} & kev_cves(db, WORKSTATION, "6.1.7601")


WSUS_SCANNED = frozenset({88, 445, 80, 443, 8530, 8531, 5985})


def test_wsus_flaw_needs_its_ports_scanned_or_iis(db: VulnDb) -> None:
    """The test DC (2026-12-07): CVE-2025-59287 (WSUS) on a host with no WSUS port."""
    found = windows_findings(db, DC, SMB, windows("6.3.9600"), NOW, WSUS_SCANNED)
    [other] = [f for f in found if f.plugin_id == KEV_OTHER_PLUGIN_ID]
    assert other.title.startswith("2 more exploited")  # 59287 and the Win32k 2015-2360
    assert (
        "These need a service this host did not show: CVE-2025-59287 (needs the WSUS server "
        "role: its ports (80, 443, 8530, 8531) were scanned and none is open, nor is any IIS "
        "service)."
    ) in other.description
    assert "a service this host did not show" in other.evidence.summary
    for service in (
        Service(port=8530, name="http", product="Microsoft IIS httpd"),
        Service(port=443, name="https"),
        Service(port=9530, name="http", product="Microsoft IIS httpd 8.5"),  # moved ports
    ):
        target = host(*DC.services[1:], service)
        assert "CVE-2025-59287" in kev_cves(db, target, "6.3.9600", WSUS_SCANNED)
    # Not WSUS: an HTTPAPI port (WinRM) is not IIS.
    winrm = Service(port=5985, name="http", product="Microsoft HTTPAPI httpd 2.0")
    target = host(*DC.services[1:], winrm)
    assert "CVE-2025-59287" not in kev_cves(db, target, "6.3.9600", WSUS_SCANNED)


@pytest.mark.parametrize(
    ("scanned", "complete", "said"),
    [
        (None, True, "(80, 443, 8530, 8531) was in the scan's port list"),  # top-1000
        (frozenset({80, 443, 445}), True, "(8530, 8531) was in the scan's port list"),
        (WSUS_SCANNED, False, "the host's scan did not finish"),
    ],
)  # fmt: skip
def test_wsus_flaw_stays_when_its_ports_were_not_all_scanned(
    db: VulnDb, scanned: frozenset[int] | None, complete: bool, said: str
) -> None:
    """8530/8531 are in neither Nmap's top 1000 nor the connect engine's list."""
    target = DC.model_copy(update={"complete": complete})
    found = windows_findings(db, target, SMB, windows("6.3.9600"), NOW, scanned)
    [guess] = [f for f in found if f.cve == ("CVE-2025-59287",)]
    assert guess.plugin_id == KEV_PLUGIN_ID
    assert said in guess.evidence.summary and "the WSUS server role" in guess.evidence.summary


def metric(vector: str, version: str = "3.1", source: str = "nvd") -> Metric:
    return Metric(source=source, cvss_version=version, vector=vector, base_score=8.0)


@pytest.mark.parametrize(
    ("metrics", "expected"),
    [
        ((metric("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),), True),
        ((metric("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"),), False),  # a user opens it
        ((metric("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),), False),
        ((metric("CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),), False),
        # Zerologon: Microsoft AV:L, NVD AV:N. Either source saying remote is enough.
        (
            (
                metric("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", source="microsoft"),
                metric("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            ),
            True,
        ),
        ((metric("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "4.0"),), True),
        ((metric("AV:N/AC:L/Au:N/C:C/I:C/A:C", "2.0"),), True),  # 2.0 has no UI metric
        ((metric("AV:L/AC:L/Au:N/C:C/I:C/A:C", "2.0"),), False),
        # A 3.x vector decides over a 2.0 one.
        (
            (
                metric("AV:N/AC:M/Au:N/C:C/I:C/A:C", "2.0"),
                metric("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H"),
            ),
            False,
        ),
        ((), True),  # no vector: shown, not hidden
    ],
)
def test_remote(metrics: tuple[Metric, ...], expected: bool) -> None:
    assert remote(metrics) is expected


@pytest.mark.parametrize(
    ("build", "key"),
    [("10.0.18362", "10-1903"), ("10.0.18363", "10-1909"), ("10.0.17134", "10-1803"),
     ("10.0.10586", "10-1511"), ("10.0.28000", "11-26h1")],
)  # fmt: skip
def test_every_windows_10_and_11_release_is_known(build: str, key: str) -> None:
    assert [r.key for r in releases_for(build, host())] == [key]


# -- correlate: direct tests over version guesses ----------------------------------------


def kev(cve: str, host: str = "192.0.2.10") -> Finding:
    return Finding(
        id=Finding.new_id(host, "tcp", 445, KEV_PLUGIN_ID, cve),
        host=host,
        port=445,
        plugin_id=KEV_PLUGIN_ID,
        title=cve,
        severity=Severity.CRITICAL,
        severity_source="t",
        confidence=Confidence.POSSIBLE,
        kev=True,
        cve=(cve,),
        evidence=Evidence(summary="Windows 6.1.7601."),
        first_seen=NOW,
        last_seen=NOW,
    )


def check_run(plugin_id: str, status: CheckStatus, port: int = 445, detail: str = "") -> CheckRun:
    return CheckRun(host="192.0.2.10", port=port, plugin_id=plugin_id, status=status, detail=detail)


def plain(plugin_id: str, port: int) -> Finding:
    return kev("CVE-0000-0000").model_copy(
        update={"id": plugin_id, "plugin_id": plugin_id, "port": port, "cve": (), "kev": False}
    )


RDP = Service(port=3389, name="ms-wbt-server")


def test_a_direct_test_that_ran_replaces_the_guess() -> None:
    guesses = [
        kev("CVE-2017-0144"),
        kev("CVE-2017-0148"),
        kev("CVE-2015-1635"),
        kev("CVE-2020-1472"),
    ]
    runs = [check_run("smb-ms17-010", "ran"), check_run("http-ms15-034", "no_result", 80, "x")]
    result = correlate(guesses, runs, [host()])
    assert set(result.dropped) == {guesses[0].id, guesses[1].id}
    [ms15] = result.changed
    assert ms15.id == guesses[2].id
    assert ms15.evidence.summary.endswith("The direct test http-ms15-034 could not tell: x.")
    # Run again on what was saved: nothing changes a second time.
    again = correlate([ms15, guesses[3]], runs[1:], [host()])
    assert again.changed == [] and again.dropped == []


def test_ms17_guess_stays_when_the_check_could_not_run() -> None:
    runs = [check_run("smb-ms17-010", "no_result", detail="anonymous SMB session refused")]
    [kept] = correlate([kev("CVE-2017-0144")], runs, [host()]).changed
    assert "anonymous SMB session refused" in kept.evidence.summary
    assert kept.confidence is Confidence.POSSIBLE


@pytest.mark.parametrize(
    ("runs", "note"),
    [
        ([("error", "ValueError")], "The direct test http-ms15-034 failed: ValueError."),
        ([("not_run", "needs Nmap")], "The direct test http-ms15-034 did not run: needs Nmap."),
        # The port that answered says more than the one that failed.
        ([("error", "ValueError"), ("no_result", "404")],
         "The direct test http-ms15-034 could not tell: 404."),
        ([("no_result", "")], "The direct test http-ms15-034 could not tell: no detail."),
    ],
)  # fmt: skip
def test_a_guess_says_why_its_direct_test_gave_no_answer(
    runs: list[tuple[CheckStatus, str]], note: str
) -> None:
    """The test DC (2026-12-07): the MS15-034 guess stood with no word on its test."""
    gaps = [check_run("http-ms15-034", status, 5985 + i, d) for i, (status, d) in enumerate(runs)]
    [kept] = correlate([kev("CVE-2015-1635")], gaps, [host()]).changed
    assert kept.evidence.summary.endswith(note)
    # A run that answered on another port still decides.
    ran = [*gaps, check_run("http-ms15-034", "ran", 80)]
    assert correlate([kev("CVE-2015-1635")], ran, [host()]).dropped


def test_another_web_server_on_the_host_does_not_answer_the_ms15_034_guess() -> None:
    """A clean run against Kestrel or nginx says nothing about HTTP.sys on the same host."""
    assert OTHER_SERVER == CHECK_OTHER_SERVER and UNNAMED_SERVER == CHECK_UNNAMED_SERVER
    other = check_run("http-ms15-034", "ran", 5000, OTHER_SERVER)
    winrm = check_run("http-ms15-034", "no_result", 5985, "404")
    [kept] = correlate([kev("CVE-2015-1635")], [other, winrm], [host()]).changed
    assert kept.evidence.summary.endswith("The direct test http-ms15-034 could not tell: 404.")
    for detail in (OTHER_SERVER, UNNAMED_SERVER):
        alone = check_run("http-ms15-034", "ran", 5000, detail)
        assert correlate([kev("CVE-2015-1635")], [alone], [host()]).dropped == []
    patched = check_run("http-ms15-034", "ran", 80)
    assert correlate([kev("CVE-2015-1635")], [other, winrm, patched], [host()]).dropped


def test_no_smbv1_answer_does_not_drop_the_ms17_guess_where_smbv1_was_found() -> None:
    """The connection was reset in one check and SMBv1 accepted in the other."""
    assert NO_SMBV1 == CHECK_NO_SMBV1
    guess = kev("CVE-2017-0144")
    unasked = [check_run("smb-ms17-010", "ran", detail=NO_SMBV1)]
    assert correlate([guess], unasked, [host()]).dropped == [guess.id]
    smbv1 = plain("smbv1-enabled", 445)
    result = correlate([guess, smbv1], unasked, [host()])
    assert result.dropped == []
    [kept] = result.changed
    assert kept.evidence.summary.endswith("got no SMBv1 answer, but smbv1-enabled found SMBv1.")
    assert correlate([kept, smbv1], unasked, [host()]).changed == []  # said once
    # The other port of the host points to that same run.
    settled = check_run("smb-ms17-010", "ran", 139, _answered_on(445))
    assert correlate([guess, smbv1], [settled, *unasked], [host()]).dropped == []
    # A patched server that was asked still drops it.
    patched = [settled, check_run("smb-ms17-010", "ran")]
    assert correlate([guess, smbv1], patched, [host()]).dropped == [guess.id]


def test_bluekeep_follows_nla() -> None:
    guess = kev("CVE-2019-0708")
    without_nla = correlate([guess, plain("rdp-no-nla", 3389)], [], [host(RDP)])
    [probable] = without_nla.changed
    assert probable.confidence is Confidence.PROBABLE
    assert "without NLA" in probable.evidence.summary

    with_nla = correlate([guess], [check_run("rdp-no-nla", "ran", 3389)], [host(RDP)])
    [noted] = with_nla.changed
    assert noted.confidence is Confidence.POSSIBLE and "requires NLA" in noted.evidence.summary

    [closed] = correlate([guess], [], [host()]).changed
    assert "No RDP port was open" in closed.evidence.summary
    # RDP open and no record of the check at all: nothing to add.
    assert correlate([guess], [], [host(RDP)]).changed == []


@pytest.mark.parametrize(
    ("status", "detail", "why"),
    [
        ("no_result", "the RDP server closed the connection or did not answer",
         "could not tell: the RDP server closed the connection or did not answer"),
        ("error", "ValueError", "failed: ValueError"),
        ("not_run", "needs Nmap", "did not run: needs Nmap"),
    ],
)  # fmt: skip
def test_bluekeep_does_not_claim_nla_the_check_did_not_see(
    status: CheckStatus, detail: str, why: str
) -> None:
    guess = kev("CVE-2019-0708")
    gap = check_run("rdp-no-nla", status, 3389, detail)
    # A second RDP port that does require NLA does not answer for the first.
    other = Service(port=3390, name="ms-wbt-server")
    for runs in ([gap], [check_run("rdp-no-nla", "ran", 3390), gap]):
        [open_guess] = correlate([guess], runs, [host(RDP, other)]).changed
        assert open_guess.evidence.summary.endswith(
            f"Whether RDP requires NLA is unknown (rdp-no-nla {why})."
        )
        assert "RDP requires NLA (" not in open_guess.evidence.summary
        assert open_guess.confidence is Confidence.POSSIBLE
        # Correlated again on what was saved: no second note.
        assert correlate([open_guess], runs, [host(RDP, other)]).changed == []
    # A port found to accept connections without NLA still decides.
    found = correlate([guess, plain("rdp-no-nla", 3390)], [gap], [host(RDP, other)])
    assert found.changed[0].confidence is Confidence.PROBABLE


async def test_a_silent_rdp_port_is_a_gap_from_the_check_to_the_report(
    db: VulnDb, tmp_path: Path
) -> None:
    """The check's own answers, through the engine, the store and the report: a server that
    closes the connection is no proof of NLA, one that asks for CredSSP is."""
    from sussus.plugins.engine import CheckEngine
    from sussus.plugins.replay import ReplayContext
    from sussus.report.html import render_html
    from sussus.report.i18n import t
    from sussus.report.model import build_report
    from sussus.scan.runner import ScanSummary
    from sussus.service.scan import finalize_findings
    from sussus.store.db import EngagementStore
    from tests.helpers import builtin_plugins

    recordings = FIXTURES.parents[1] / "plugins" / "rdp-no-nla"
    silent, nla = (
        ReplayContext.load(recordings / name)
        for name in ("127.0.0.11_3389-silent.json", "172.28.0.104_3389-x224.json")
    )
    contexts = {ctx.address: ctx for ctx in (silent, nla)}
    engine = CheckEngine(
        list(builtin_plugins("rdp_*.py").values()),
        lambda host, service, plugin: contexts[host.address],
        nmap_available=True,
        clock=lambda: NOW,
    )
    store_path = tmp_path / "engagement.sqlite"
    store = EngagementStore(store_path)
    scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="nmap")
    hosts = [Host(address=a, services=(SMB, ctx.service)) for a, ctx in contexts.items()]
    guess = kev("CVE-2019-0708")
    for target in hosts:
        store.save_host(scan, target)
        checked = await engine.check_host(target)
        assert checked.findings == []
        store.save_check_runs(scan, checked.checks)
        name = Finding.new_id(target.address, "tcp", 445, KEV_PLUGIN_ID, guess.title)
        store.save_findings(scan, [guess.model_copy(update={"id": name, "host": target.address})])
    summary = ScanSummary(scan_id=scan, status="completed", engine="nmap", hosts=hosts)
    store.close()
    result = finalize_findings(summary, scan, store_path, db.path)
    assert result.error is None
    notes = {f.host: f.evidence.summary for f in result.findings if f.cve == guess.cve}

    reason = "the RDP server closed the connection or did not answer"
    unknown = f"Whether RDP requires NLA is unknown (rdp-no-nla could not tell: {reason})."
    assert notes[silent.address].endswith(unknown)
    assert "RDP requires NLA (rdp-no-nla ran and found it enforced)" in notes[nla.address]

    store = EngagementStore(store_path)
    runs = {r.host: r for r in store.check_runs(scan) if r.plugin_id == "rdp-no-nla"}
    page = render_html(build_report(store, scan, lang="en", plugins={}, now=NOW))
    store.close()
    assert (runs[silent.address].status, runs[silent.address].detail) == ("no_result", reason)
    assert runs[nla.address].status == "ran"
    start = page.index(f"<h3>{t('en', 'gaps_heading')}</h3>")
    gaps = page[start : page.index(t("en", "vulndb_heading"), start)]
    assert "rdp-no-nla" in gaps and reason in gaps
    assert f"{silent.address}:3389" in gaps and nla.address not in gaps


# -- the Print Spooler -------------------------------------------------------------------

EPMAP = Service(port=135, name="msrpc")
KERBEROS = Service(port=88, name="kerberos-sec")
LDAP = Service(port=389, name="ldap")


def spooler_guess() -> Finding:
    return kev("CVE-2021-34527").model_copy(
        update={
            "title": "CVE-2021-34527: Windows Print Spooler Remote Code Execution Vulnerability"
        }
    )


def spooler_finding() -> Finding:
    cvss = CvssMetric(
        version="3.1", vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", base_score=5.4,
        source="plugin",
    )  # fmt: skip
    return plain("print-spooler-running", 135).model_copy(
        update={"severity": Severity.MEDIUM, "confidence": Confidence.CONFIRMED, "cvss": (cvss,)}
    )


def test_spooler_guesses_say_whether_the_spooler_runs() -> None:
    guess = spooler_guess()
    [running] = correlate([guess, spooler_finding()], [], [host(EPMAP)]).changed
    assert running.confidence is Confidence.POSSIBLE  # the patch level is still unknown
    assert "The Print Spooler is running" in running.evidence.summary

    ran = [check_run("print-spooler-running", "ran", 135)]
    [stopped] = correlate([guess], ran, [host(EPMAP)]).changed
    assert "looks stopped" in stopped.evidence.summary
    assert stopped.id == guess.id and stopped.severity is guess.severity

    gap = [check_run("print-spooler-running", "no_result", 135, "fault 0x00000005")]
    [unknown] = correlate([guess], gap, [host(EPMAP)]).changed
    assert "unknown (print-spooler-running could not tell: fault 0x00000005)" in (
        unknown.evidence.summary
    )

    assert correlate([guess], [], [host()]).changed == []  # 135 not scanned: nothing to say
    assert correlate([kev("CVE-2020-1472")], ran, [host(EPMAP)]).changed == []


def test_spooler_is_high_on_a_domain_controller() -> None:
    finding = spooler_finding()
    [raised] = correlate([finding], [], [host(EPMAP, KERBEROS, LDAP)]).changed
    assert raised.severity is Severity.HIGH and raised.confidence is Confidence.CONFIRMED
    assert "domain controller" in raised.evidence.summary
    assert raised.severity_source == "plugin print-spooler-running; High on a domain controller"
    # The check's CVSS (5.4) would rank it as Medium: priority reads the score.
    assert raised.cvss == () and finding.cvss
    original, now = priority(finding), priority(raised)
    assert original is not None and now is not None and now > original
    # Saved and correlated again (a resumed scan): no second note, nothing changes.
    assert correlate([raised], [], [host(EPMAP, KERBEROS, LDAP)]).changed == []

    for services in ((EPMAP,), (EPMAP, KERBEROS), (EPMAP, LDAP)):
        assert correlate([finding], [], [host(*services)]).changed == []
    global_catalog = Service(port=3268, name="globalcatLDAP")
    assert correlate([finding], [], [host(EPMAP, KERBEROS, global_catalog)]).changed
    kerberos_iv = Service(port=750, name="kerberos")  # not Active Directory's Kerberos
    assert correlate([finding], [], [host(EPMAP, kerberos_iv, LDAP)]).changed == []

    dc = host(EPMAP, KERBEROS, LDAP)
    # Only the spooler finding is rated; other findings on a DC keep their severity.
    changed = correlate([finding, plain("smbv1-enabled", 445)], [], [dc]).changed
    assert [f.plugin_id for f in changed] == ["print-spooler-running"]
    # TCP only: Kerberos seen over UDP alone is not enough.
    udp_kerberos = Service(port=88, proto="udp", name="kerberos-sec")
    assert correlate([finding], [], [host(EPMAP, udp_kerberos, LDAP)]).changed == []
    # By port or by name.
    assert correlate(
        [finding], [], [host(EPMAP, KERBEROS, Service(port=10389, name="ldap"))]
    ).changed
    assert correlate([finding], [], [host(EPMAP, KERBEROS, Service(port=389, name="x"))]).changed
    # Another host's services do not count.
    other = Host(address="192.0.2.99", services=(KERBEROS, LDAP))
    assert correlate([finding], [], [host(EPMAP), other]).changed == []


def test_a_confirmed_check_finding_gets_kev_and_ranks_above_the_guesses(
    db: VulnDb, tmp_path: Path
) -> None:
    """The test DC (2026-12-07): EternalBlue was confirmed, yet a dozen KEV guesses
    ranked above it, because a check's finding carried no KEV flag or EPSS."""
    from sussus.findings.priority import sort_key
    from sussus.matching.matcher import exploit_data
    from sussus.scan.runner import ScanSummary
    from sussus.service.scan import finalize_findings
    from sussus.store.db import EngagementStore

    target = host(*DC.services[1:], Service(port=389, name="ldap"))
    guesses = windows_findings(db, target, SMB, windows("6.3.9600"), NOW)
    eternalblue = plain("smb-ms17-010", 445).model_copy(
        update={
            "cve": tuple(f"CVE-2017-{n:04d}" for n in range(143, 149)),
            "severity": Severity.CRITICAL,
            "cvss": (
                CvssMetric(
                    version="3.1",
                    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    base_score=9.8,
                    source="plugin",
                ),
            ),
            "confidence": Confidence.CONFIRMED,
        }
    )
    # Constructed EPSS scores (the fixtures carry none); removed again below.
    with db.transaction():
        db.replace_epss([("CVE-2017-0143", 0.94, 0.99), ("CVE-2017-0144", 0.97, 0.99)])
    try:
        [marked] = exploit_data(db, [eternalblue, plain("ftp-anonymous", 21)])
        assert marked.kev and marked.epss == 0.97
        assert exploit_data(db, [marked]) == []  # nothing left to change

        store_path = tmp_path / "engagement.sqlite"
        store = EngagementStore(store_path)
        scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
        store.save_host(scan, target)
        store.save_findings(scan, [eternalblue, *guesses])
        store.save_check_runs(scan, [check_run("smb-ms17-010", "ran")])
        store.close()
        summary = ScanSummary(scan_id=scan, status="completed", engine="c", hosts=[target])
        result = finalize_findings(summary, scan, store_path, db.path)
    finally:
        with db.transaction():
            db.replace_epss([])
    assert result.error is None
    ranked = sorted(result.findings, key=sort_key)
    assert ranked[0].plugin_id == "smb-ms17-010"
    assert ranked[0].kev and ranked[0].epss == 0.97
    assert priority(ranked[0]) == 99.9
    zerologon = next(f for f in ranked if f.cve == ("CVE-2020-1472",))
    assert zerologon.confidence is Confidence.POSSIBLE and priority(zerologon) == 95.0
    # The direct test answered the EternalBlue guesses.
    assert not {"CVE-2017-0143", "CVE-2017-0144"} & {c for f in ranked[1:] for c in f.cve}


def test_smb_reflection_flaw_follows_smb_signing(db: VulnDb) -> None:
    """CVE-2025-33073: a domain account and coercion are enough, unless the host requires
    SMB signing (domain controllers do by default). The test DC, 2026-12-07."""
    found = windows_findings(db, DC, SMB, windows("6.3.9600"), NOW)
    [guess] = [f for f in found if f.cve == ("CVE-2025-33073",)]
    [summary] = [f for f in found if f.plugin_id == KEV_OTHER_PLUGIN_ID]

    required = [check_run("smb-signing-not-required", "ran")]
    result = correlate(found, required, [DC])
    assert guess.id in result.dropped
    [moved] = [f for f in result.changed if f.plugin_id == KEV_OTHER_PLUGIN_ID]
    assert moved.id == summary.id and moved.title.startswith("2 more exploited")
    assert moved.description.endswith(
        " A setting of this host blocks the published exploit of these: CVE-2025-33073 (the "
        "published exploit relays the host's own login back to it over SMB, and the host "
        "requires SMB signing (smb-signing-not-required ran and found it required))."
    )
    assert "did not show" not in moved.description
    assert moved.evidence.summary.startswith("The SMB2 NTLM challenge reports Windows 6.3.9600")
    assert "; 2 CVEs in CISA's KEV catalogue" in moved.evidence.summary
    # Saved and run again: nothing more to do.
    rest = [moved if f.id == moved.id else f for f in found if f.id not in result.dropped]
    again = correlate(rest, required, [DC])
    assert guess.id not in again.dropped
    assert not [f for f in again.changed if f.plugin_id == KEV_OTHER_PLUGIN_ID]

    # Signing not required: the guess stays, and says why it matters.
    weak = plain("smb-signing-not-required", 445)
    [kept] = [f for f in correlate([*found, weak], required, [DC]).changed if f.id == guess.id]
    assert "does not require SMB signing" in kept.evidence.summary
    # Not known (the check needs Nmap): stays, with that said.
    unknown = [check_run("smb-signing-not-required", "not_run", detail="needs Nmap")]
    [kept] = [f for f in correlate(found, unknown, [DC]).changed if f.id == guess.id]
    assert "is unknown (smb-signing-not-required" in kept.evidence.summary
    assert not [f for f in correlate(found, unknown, [DC]).changed if f.id == summary.id]


def test_smb_reflection_flaw_makes_a_summary_when_there_is_none() -> None:
    guess = kev("CVE-2025-33073").model_copy(
        update={
            "via": "windows-version",
            "evidence": Evidence(
                summary="The SMB2 NTLM challenge reports Windows 10.0.26100 (Windows Server "
                "2025); nvd list Windows Server 2025 as affected, and CISA lists it."
            ),
        }
    )
    result = correlate([guess], [check_run("smb-signing-not-required", "ran")], [host()])
    assert result.dropped == [guess.id]
    [made] = result.changed
    assert made.plugin_id == KEV_OTHER_PLUGIN_ID and made.port == 445
    assert made.title == "1 more exploited vulnerabilities list this Windows release"
    assert "list Windows Server 2025 as affected" in made.description
    assert made.evidence.summary.startswith(
        "The SMB2 NTLM challenge reports Windows 10.0.26100 (Windows Server 2025); 1 CVEs"
    )
    assert made.severity is Severity.INFO
    assert made.via == guess.via == "windows-version"  # diff needs it to close the summary


def test_a_long_summary_keeps_every_cve() -> None:
    """Server 2008 R2 lists about 110 local KEV CVEs: the description is the summary's
    only list of them and is never cut, and adding one counts one more."""
    from sussus.matching.windows import _other_finding, _set_aside

    many = [f"CVE-2016-{n:04d}" for n in range(1000, 1130)]
    place: tuple[str, str | None, Literal["tcp"], int] = ("192.0.2.10", None, "tcp", 445)
    labels = "Windows Server 2008 R2 SP1 or Windows 7 SP1"
    prefix = f"The SMB2 NTLM challenge reports Windows 6.1.7601 ({labels})"
    summary = _other_finding(place, many, [("CVE-2025-59287", "why")], [], prefix, labels, NOW)
    assert all(c in summary.description for c in many) and len(summary.description) > 2000
    assert summary.title.startswith("131 more")
    guess = kev("CVE-2025-33073").model_copy(update={"evidence": Evidence(summary=prefix)})
    moved = _set_aside(summary, guess, "signing")
    assert moved.title.startswith("132 more") and "; 132 CVEs" in moved.evidence.summary
    assert moved.description.endswith(" A setting of this host blocks the published exploit "
                                      "of these: CVE-2025-33073 (signing).")  # fmt: skip
    again = _set_aside(moved, kev("CVE-2017-0101"), "signing")
    assert again.title.startswith("133 more") and again.description.endswith(
        "CVE-2025-33073 (signing); CVE-2017-0101 (signing)."
    )


def test_the_owners_rerun_sets_aside_all_three(db: VulnDb) -> None:
    """The test DC rerun (2026-12-07): --ports 135,445,5985,80,443,8530,8531 found 135,
    445 and WinRM on 5985; smb-signing-not-required ran and found signing required."""
    target = Host(
        address="192.0.2.10",
        services=(
            Service(port=135, name="msrpc", product="Microsoft Windows RPC"),
            Service(port=445, name="microsoft-ds", product=NMAP_445),
            Service(port=5985, name="http", product="Microsoft HTTPAPI httpd 2.0"),
        ),
    )
    scanned = frozenset({135, 445, 5985, 80, 443, 8530, 8531})
    found = windows_findings(db, target, SMB, windows("6.3.9600"), NOW, scanned)
    result = correlate(found, [check_run("smb-signing-not-required", "ran")], [target])
    changed = {f.id: f for f in result.changed}
    final = [changed.get(f.id, f) for f in found if f.id not in result.dropped]
    guesses = {f.cve[0] for f in final if f.plugin_id == KEV_PLUGIN_ID}
    [other] = [f for f in final if f.plugin_id == KEV_OTHER_PLUGIN_ID]
    assert other.title.startswith("3 more exploited")
    for cve in ("CVE-2025-59287", "CVE-2025-33073", "CVE-2015-2360"):
        assert cve not in guesses and cve in other.description
