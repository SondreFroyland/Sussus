"""Checks and web applications a scan did not finish: a gap in the assessment and the report.

The scans run through the real ``ScanRunner``; only the engine, the checks and the web
stage's work are fakes.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from sussus.audit.log import AuditError
from sussus.cli.main import app
from sussus.discovery.base import PortProgress, ScanTarget
from sussus.discovery.models import Host, Service
from sussus.engagement.web import WebConfig, WebPlan
from sussus.findings.models import CheckRun
from sussus.matching.matcher import PLUGIN_ID as MATCH_PLUGIN_ID
from sussus.plugins.engine import HostResult
from sussus.ratelimit.limiter import HostDegradedError
from sussus.report.exports import report_to_dict
from sussus.report.html import render_html
from sussus.report.i18n import t
from sussus.report.model import LANGUAGES, Lang, build_report
from sussus.report.verdict import host_verdicts, scan_stage_gaps
from sussus.scan.plan import PortSpec
from sussus.scope.addresses import normalize_ip
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.store.db import EngagementStore, TaskRecord, VerdictRecord
from tests.helpers import MATCHED, NOW, WINDOW_END, engagement_dict
from tests.unit import test_runner_web as web_stage
from tests.unit.test_runner import FakeScanner, Harness

A, B = "10.20.0.2", "10.20.0.3"
EID = "LAB-2026-001"
type Level = tuple[str, list[tuple[str, tuple[str, ...]]]]  # and its reasons
type Assessment = dict[str, Level]
CLEAN: Level = ("likely_not_vulnerable", [])


def assessment(store: EngagementStore, scan_id: str) -> Assessment:
    return {
        v.host.address: (v.level, [(r.key, r.examples) for r in v.suggested.reasons])
        for v in host_verdicts(store, scan_id, NOW.date())
    }


def unfinished(reason: str) -> Level:
    return ("somewhat_vulnerable", [("checks_incomplete", (reason,))])


def matched(store: EngagementStore, scan_id: str) -> None:
    """What ``finalize_findings`` stores after any scan when there is a database, stopped or
    not: a run per service. Alone it reads as "every check ran"."""
    store.save_check_runs(
        scan_id,
        [
            CheckRun(host=h.address, port=s.port, plugin_id=MATCH_PLUGIN_ID, status="ran")
            for h in store.hosts(scan_id)
            for s in h.services
        ],
    )


def coverage_gaps(store: EngagementStore, scan_id: str, lang: Lang) -> str:
    """The Coverage gaps part of the HTML report."""
    page = render_html(build_report(store, scan_id, lang=lang, plugins={}, now=NOW))
    start = page.index(f"<h3>{t(lang, 'gaps_heading')}</h3>")
    return page[start : page.index(t(lang, "vulndb_heading"), start)]


async def clean(host: Host) -> HostResult:
    """Every check ran and found nothing."""
    run = CheckRun(host=host.address, port=22, plugin_id="ssh-weak-kex", status="ran")
    return HostResult(runs=1, checks=[run])


class Scan(Harness):
    """A scan of two hosts, stored where the CLI looks for it."""

    def __init__(self, tmp_path: Path, **kw: Any) -> None:
        super().__init__(tmp_path / EID, [A, B], up=[A, B], **kw)
        # As service.scan does before the scan starts.
        self.store.update_scan_info(self.scan_id, checks_enabled=True)

    def assessment(self) -> Assessment:
        return assessment(self.store, self.scan_id)

    async def stopped_during(self, address: str) -> None:
        """The operator stops the scan while ``address`` is being checked."""
        started, other_done, never = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def checks(host: Host) -> HostResult:
            if host.address == address:
                started.set()
                await never.wait()
            other_done.set()  # the runner saves the result before anyone else runs
            return await clean(host)

        run = asyncio.create_task(self.run(checks=checks))
        await started.wait()
        await other_done.wait()
        self.stop.set()
        assert (await run).status == "interrupted"


async def test_a_scan_stopped_during_the_checks_and_resumed(tmp_path: Path) -> None:
    h = Scan(tmp_path)
    await h.stopped_during(B)
    assert h.assessment() == {A: CLEAN, B: unfinished("pending")}

    h.stop = asyncio.Event()
    assert (await h.run(resume=True, checks=clean)).status == "completed"
    assert h.assessment() == {A: CLEAN, B: CLEAN}


async def test_a_window_that_ends_before_the_checks(tmp_path: Path) -> None:
    h = Scan(tmp_path)

    async def checks(host: Host) -> HostResult:
        h.now = WINDOW_END + timedelta(minutes=1)
        h.guard.authorize(normalize_ip(host.address), None)
        raise AssertionError("not refused")

    assert (await h.run(checks=checks)).status == "paused"
    assert h.assessment() == {A: unfinished("pending"), B: unfinished("pending")}


async def test_a_scan_that_dies_before_the_checks(tmp_path: Path) -> None:
    class Dies(FakeScanner):
        async def scan_host(
            self, target: ScanTarget, ports: PortSpec, progress: PortProgress | None = None
        ) -> Host:
            if str(target.address) == B:
                # A is scanned, and saved before anyone else runs.
                await self.finished.setdefault(A, asyncio.Event()).wait()
                raise AuditError("disk full")
            return await super().scan_host(target, ports, progress)

    h = Scan(tmp_path)
    h.scanner = Dies([A, B])
    with pytest.raises(AuditError):
        await h.run(checks=clean)
    # As after a SIGKILL: still "running", and the checks were never queued.
    scan = h.store.get_scan(h.scan_id)
    assert scan is not None and scan.status == "running"
    assert "checks" not in {task.stage for task in h.store.tasks(h.scan_id)}
    assert h.assessment() == {A: unfinished("pending")}

    # The same scan without checks had none to finish.
    h.store.update_scan_info(h.scan_id, checks_enabled=False)
    assert h.assessment() == {A: ("somewhat_vulnerable", [("checks_off", ())])}


async def test_a_scan_that_dies_during_the_checks(tmp_path: Path) -> None:
    h = Scan(tmp_path)
    first_done = asyncio.Event()

    async def checks(host: Host) -> HostResult:
        if host.address == A:
            first_done.set()
            return await clean(host)
        await first_done.wait()
        raise AuditError("disk full")

    with pytest.raises(AuditError):
        await h.run(checks=checks)
    assert h.assessment() == {A: CLEAN, B: unfinished("pending")}


async def _failed(h: Scan, host: Host) -> HostResult:
    raise RuntimeError("quotes the target: <script>\x1b[31m")


async def _out_of_scope(h: Scan, host: Host) -> HostResult:
    h.guard.authorize(normalize_ip("10.20.0.99"), None)
    raise AssertionError("not refused")


async def _gave_up(h: Scan, host: Host) -> HostResult:
    raise HostDegradedError(host.address)


async def _partly(h: Scan, host: Host) -> HostResult:
    result = await clean(host)
    result.degraded = True
    return result


@pytest.mark.parametrize(
    ("ends", "reason", "en", "nb"),
    [
        (_failed, "failed: RuntimeError", "failed (RuntimeError)", "feilet (RuntimeError)"),
        (
            _out_of_scope,
            "skipped: denied: not listed in scope.include",
            "skipped (denied: not listed in scope.include)",
            "hoppet over (denied: not listed in scope.include)",
        ),
        (
            _gave_up,
            "skipped: host stopped answering",
            "skipped (host stopped answering)",
            "hoppet over (host stopped answering)",
        ),
        (
            _partly,
            "skipped: host stopped answering after 1 check(s), 0 finding(s)",
            "skipped (host stopped answering after 1 check(s), 0 finding(s))",
            "hoppet over (host stopped answering after 1 check(s), 0 finding(s))",
        ),
    ],
)
async def test_checks_that_failed_or_were_skipped(
    tmp_path: Path,
    ends: Callable[[Scan, Host], Awaitable[HostResult]],
    reason: str,
    en: str,
    nb: str,
) -> None:
    texts: list[tuple[Lang, str]] = [("en", en), ("nb", nb)]
    h = Scan(tmp_path)

    async def checks(host: Host) -> HostResult:
        return await (ends(h, host) if host.address == B else clean(host))

    # The scan itself completes: its status says nothing about the host.
    assert (await h.run(checks=checks)).status == "completed"
    assert h.assessment() == {A: CLEAN, B: unfinished(reason)}
    matched(h.store, h.scan_id)
    for lang, text in texts:
        gaps = coverage_gaps(h.store, h.scan_id, lang)
        assert t(lang, "gaps_checks") in gaps and t(lang, "gaps_none") not in gaps
        assert f'<td class="mono">{B}</td><td>{text}</td>' in gaps
        assert A not in gaps


@pytest.mark.parametrize("lang", LANGUAGES)
async def test_a_completed_scan_has_no_gap(tmp_path: Path, lang: Lang) -> None:
    h = Scan(tmp_path)
    assert (await h.run(checks=clean)).status == "completed"
    matched(h.store, h.scan_id)
    assert h.assessment() == {A: CLEAN, B: CLEAN}
    gaps = coverage_gaps(h.store, h.scan_id, lang)
    assert t(lang, "gaps_none") in gaps and "<table>" not in gaps


async def test_a_host_without_services_has_nothing_to_check(tmp_path: Path) -> None:
    h = Scan(tmp_path)
    await h.stopped_during(B)
    h.store.save_host(h.scan_id, Host(address="10.20.0.4"))
    assert h.assessment()["10.20.0.4"] == CLEAN


@pytest.mark.parametrize("database", [True, False])
@pytest.mark.parametrize(
    ("lang", "row", "basis"),
    [
        (
            "en",
            "no result recorded",
            "The checks of the host did not run to the end: no result recorded",
        ),
        (
            "nb",
            "ikke noe resultat registrert",
            "Sjekkene av verten ble ikke kjørt ferdig: ikke noe resultat registrert",
        ),
    ],
)
async def test_the_html_report_of_a_stopped_scan(
    tmp_path: Path, lang: Lang, row: str, basis: str, database: bool
) -> None:
    h = Scan(tmp_path)
    await h.stopped_during(B)
    if database:
        matched(h.store, h.scan_id)
    else:  # nothing at all is recorded for a scan stopped in its first host
        h.store._db.execute("DELETE FROM check_runs")
    gaps = coverage_gaps(h.store, h.scan_id, lang)
    assert t(lang, "gaps_checks") in gaps
    assert f'<td class="mono">{B}</td><td>{row}</td>' in gaps
    assert t(lang, "gaps_none") not in gaps and t(lang, "gaps_no_data") not in gaps
    page = render_html(build_report(h.store, h.scan_id, lang=lang, plugins={}, now=NOW))
    verdicts = page[page.index('id="verdicts"') : page.index(t(lang, "top_heading"))]
    host = verdicts[verdicts.index(B) :].split("</tr>")[0]
    assert basis in host and t(lang, "level_somewhat_vulnerable") in host


async def test_report_and_cli_agree_and_the_operators_level_holds(tmp_path: Path) -> None:
    h = Scan(tmp_path)
    await h.stopped_during(B)
    h.store.set_verdict(
        VerdictRecord(h.scan_id, B, "likely_not_vulnerable", "checked by hand", "kari", "t")
    )
    file = tmp_path / "engagement.yaml"
    file.write_text(yaml.safe_dump(engagement_dict([A, B])), encoding="utf-8")
    listed = ["verdict", "list", str(file), "--data-dir", str(tmp_path)]
    result = CliRunner().invoke(app, [*listed, "--json"])
    assert result.exit_code == 0, result.output
    from_cli = {
        row.pop("host"): {k: row[k] for k in ("level", "suggested", "override")}
        for row in json.loads(result.output)["hosts"]
    }
    report = build_report(h.store, h.scan_id, lang="en", plugins={}, now=NOW)
    in_report = {host["address"]: host["verdict"] for host in report_to_dict(report)["hosts"]}
    assert in_report == from_cli
    assert in_report[A]["suggested"] == {"level": "likely_not_vulnerable", "reasons": []}
    assert in_report[B]["level"] == "likely_not_vulnerable"
    assert in_report[B]["suggested"] == {
        "level": "somewhat_vulnerable",
        "reasons": [{"key": "checks_incomplete", "count": 1, "examples": ["pending"]}],
    }
    text = CliRunner().invoke(app, listed).output
    assert "checks_incomplete x1: pending" in text and "checked by hand" in text


# -- checks turned off ---------------------------------------------------------------------


@pytest.mark.parametrize("lang", LANGUAGES)
async def test_checks_turned_off(tmp_path: Path, lang: Lang) -> None:
    h = Scan(tmp_path)
    h.store.update_scan_info(h.scan_id, checks_enabled=False, checks=[])
    assert (await h.run()).status == "completed"
    h.store.save_host(h.scan_id, Host(address="10.20.0.4"))  # up, no open port
    # A was read over SSH, as with the profile "inventory": something looked at it.
    commands = [CommandRun("os-release", 0, 200), CommandRun("dpkg", 0, 9000)]
    ssh = SshHostResult(A, "ok", package_format="dpkg", commands=commands)
    h.store.save_ssh_host(h.scan_id, A, ssh.record() | {"matching": MATCHED})
    off: Level = ("somewhat_vulnerable", [("checks_off", ())])
    assert h.assessment() == {A: CLEAN, B: off, "10.20.0.4": CLEAN}

    # A login that failed looked at nothing.
    h.store.save_ssh_host(h.scan_id, A, SshHostResult(A, "auth_failed").record())
    assert [key for key, _ in h.assessment()[A][1]] == ["checks_off", "ssh_no_login"]

    for database in (False, True):
        if database:
            matched(h.store, h.scan_id)
        gaps = coverage_gaps(h.store, h.scan_id, lang)
        assert t(lang, "gaps_checks_off") in gaps
        assert t(lang, "gaps_none") not in gaps and t(lang, "gaps_no_data") not in gaps


async def test_a_stopped_scan_resumed_without_checks_still_lacks_them(tmp_path: Path) -> None:
    h = Scan(tmp_path)
    await h.stopped_during(B)
    h.stop = asyncio.Event()
    h.store.update_scan_info(h.scan_id, checks_enabled=False)
    await h.run(resume=True)
    # The queue says what happened to each host, whatever the last run was told.
    assert h.assessment() == {A: CLEAN, B: unfinished("pending")}


# -- web applications ----------------------------------------------------------------------

LISTED, FOUND = web_stage.LISTED, f"http://{A}/"


class WebScan(web_stage.Harness):
    def __init__(
        self,
        tmp_path: Path,
        web: dict[str, Any] = web_stage.PASSIVE,
        up: str = A,
        names: Sequence[str] = ("www.lab.test",),
    ) -> None:
        super().__init__(tmp_path, web, [up], names)
        self.store.update_scan_info(
            self.scan_id, checks_enabled=True, web=self.loaded.engagement.web.plan().record()
        )
        # The host's own checks are done: only the web stage matters here.
        self.store.add_tasks(self.scan_id, [(up, "checks", "")])
        self.store.mark_task(self.scan_id, up, "checks", "", "done")
        self.stage = web_stage.BlockingStage(self.web, "none")
        self.web = self.stage

    def assessment(self) -> Assessment:
        return assessment(self.store, self.scan_id)


def web_gap(*labels: str) -> Level:
    return ("somewhat_vulnerable", [("web_incomplete", labels)])


async def test_a_scan_stopped_during_the_web_stage(tmp_path: Path) -> None:
    h = WebScan(tmp_path)
    h.stage.block = FOUND
    run = asyncio.create_task(h.run())
    await h.stage.started.wait()
    h.stop.set()
    assert (await run).status == "interrupted"
    assert h.assessment() == {A: web_gap(FOUND)}

    h.stop = asyncio.Event()
    h.stage.release.set()
    assert (await h.run(resume=True)).status == "completed"
    assert h.assessment() == {A: CLEAN}


@pytest.mark.parametrize(
    ("lang", "status", "basis"),
    [
        (
            "en",
            "failed (RuntimeError)",
            f"Web applications on the host that were not tested to the end: 1 ({FOUND})",
        ),
        (
            "nb",
            "feilet (RuntimeError)",
            f"Webapplikasjoner på verten som ikke ble testet ferdig: 1 ({FOUND})",
        ),
    ],
)
async def test_web_applications_that_failed(
    tmp_path: Path, lang: Lang, status: str, basis: str
) -> None:
    h = WebScan(tmp_path)
    h.stage.fail = {LISTED, FOUND}
    assert (await h.run()).status == "completed"
    assert h.assessment() == {A: web_gap(FOUND)}
    matched(h.store, h.scan_id)
    gaps = coverage_gaps(h.store, h.scan_id, lang)
    assert t(lang, "gaps_web") in gaps and t(lang, "gaps_none") not in gaps
    # The listed one is on a host this scan did not find: named here, assessed nowhere.
    for label in (LISTED, FOUND):
        assert f'<td class="mono">{label}</td><td>{status}</td>' in gaps
    page = render_html(build_report(h.store, h.scan_id, lang=lang, plugins={}, now=NOW))
    assert basis in page


async def test_a_web_application_under_the_hosts_other_name(tmp_path: Path) -> None:
    """Two names lead to one host; the first one is listed."""
    web, names = web_stage.PASSIVE | {"auto_targets": False}, ["www.lab.test", "z.lab.test"]
    h = WebScan(tmp_path, web, up="10.20.0.5", names=names)
    h.stage.fail = {LISTED}
    assert (await h.run()).status == "completed"
    [host] = h.store.hosts(h.scan_id)
    assert host.address == "10.20.0.5" and host.hostnames == ("z.lab.test", "www.lab.test")
    assert h.assessment() == {"10.20.0.5": web_gap(LISTED)}
    # A scan from before a host kept every name has only the last one: ``resolved_names``
    # still links the application to it.
    h.store.save_host(h.scan_id, host.model_copy(update={"hostnames": ("z.lab.test",)}))
    assert h.assessment() == {"10.20.0.5": web_gap(LISTED)}


async def test_a_scan_that_dies_before_the_web_stage(tmp_path: Path) -> None:
    h = WebScan(tmp_path)

    def targets(hosts: Any) -> Any:
        raise AuditError("disk full")

    h.stage.targets = targets  # type: ignore[method-assign]
    with pytest.raises(AuditError):
        await h.run()
    assert "web" not in {task.stage for task in h.store.tasks(h.scan_id)}
    assert h.assessment() == {A: web_gap(FOUND)}
    gaps = coverage_gaps(h.store, h.scan_id, "en")
    assert LISTED in gaps and FOUND in gaps


async def test_the_profile_or_the_engagement_turned_web_off(tmp_path: Path) -> None:
    h = WebScan(tmp_path, {"level": "off"})
    h.store.set_scan_status(h.scan_id, "interrupted")
    h.store.save_host(h.scan_id, Host(address=A, services=(Service(port=80, name="http"),)))
    assert h.assessment() == {A: CLEAN}


async def test_a_listed_web_application_counts_for_the_host_its_name_led_to() -> None:
    www = Host(
        address="10.20.0.5",
        hostnames=("www.lab.test",),
        services=(Service(port=80, name="http"), Service(port=8080, name="http")),
    )
    info = {"checks_enabled": True, "web": WebConfig(**web_stage.PASSIVE).plan().record()}
    done = [
        TaskRecord("10.20.0.5", "checks", "", "done", ""),
        TaskRecord("10.20.0.5", "web", "http://10.20.0.5:8080/", "done", ""),
    ]
    # Port 80 belongs to the listed target, so there is no other gap for it.
    [gap] = scan_stage_gaps(done, [www], info, [], completed=False)
    assert (gap.hosts, gap.key, gap.web_target) == (("10.20.0.5",), "web_incomplete", LISTED)
    # A completed scan queued everything it was to do: the queue is the answer, also
    # for a scan by a version that recognised fewer services as web servers.
    assert scan_stage_gaps(done, [www], info, [], completed=True) == []


def test_a_scan_made_before_scan_info_counts_its_queue_only() -> None:
    host = Host(address=A, services=(Service(port=22),))
    assert scan_stage_gaps([], [host], {}, [], completed=False) == []
    [gap] = scan_stage_gaps(
        [TaskRecord(A, "checks", "", "failed", "OSError: x")], [host], {}, [], completed=True
    )
    assert (gap.hosts, gap.key, gap.reason) == ((A,), "checks_incomplete", "failed: OSError")


def test_a_web_plan_survives_the_store() -> None:
    config = WebConfig(
        level="full",
        intrusive=True,
        targets=[
            {"url": LISTED, "environment": "test", "forms": {"allow": ["/shop/"]}},
            {"url": "https://[fd00::1]:8443/", "environment": "production"},
        ],
    )
    for plan in (config.plan(), config.plan("passive"), config.plan("off")):
        stored = json.loads(json.dumps(plan.record()))
        assert WebPlan.load(stored).record() == plan.record()
