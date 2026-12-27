"""The runner's web stage: targets, tasks, stop and resume."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from sussus.audit.log import AuditLog, verify_audit_log
from sussus.discovery.base import PortProgress, ScanTarget
from sussus.discovery.models import Host, Service
from sussus.engagement.models import parse_engagement
from sussus.net.http import GuardedHttpClient
from sussus.scan.plan import PortSpec, build_plan, parse_ports
from sussus.scan.runner import STAGE_WEB, ScanRunner, ScanSummary
from sussus.scope.guard import ScopeGuard
from sussus.store.db import EngagementStore
from sussus.web.crawl import CrawlTarget
from sussus.web.stage import WebOutcome, WebStage
from tests.helpers import NOW, FakeBackend, engagement_dict, make_net
from tests.unit.test_runner import FakeScanner

UA = "Sussus/test (authorized security scan; engagement LAB-2026-001; contact a@b.test)"
LISTED = "http://www.lab.test/shop/"


class WebScanner(FakeScanner):
    """Every host runs a web server on port 80 besides SSH."""

    async def scan_host(
        self, target: ScanTarget, ports: PortSpec, progress: PortProgress | None = None
    ) -> Host:
        host = await super().scan_host(target, ports, progress)
        web = Service(port=80, name="http", product="nginx")
        return host.model_copy(update={"services": (*host.services, web)})


def site(request: httpx.Request) -> httpx.Response:
    pages = {
        "/shop/": '<a href="/shop/item">item</a><a href="/shop/logout">bye</a>',
        "/": '<a href="/about">about</a>',
    }
    body = pages.get(request.url.raw_path.decode())
    if body is None:
        return httpx.Response(404, text="no")
    return httpx.Response(200, headers={"content-type": "text/html"}, text=body)


class Harness:
    def __init__(
        self,
        tmp_path: Path,
        web: dict[str, Any],
        up: Sequence[str],
        names: Sequence[str] = ("www.lab.test",),
    ) -> None:
        data = engagement_dict(["10.20.0.0/29", *names], ())
        data["web"] = web
        self.loaded = parse_engagement(yaml.safe_dump(data).encode(), Path("e.yaml"))
        self.guard = ScopeGuard(self.loaded.engagement, self.loaded.sha256, clock=lambda: NOW)
        self.backend = FakeBackend(dns={n: ["10.20.0.5"] for n in names}, handler=site)
        self.net = make_net(self.guard, self.backend)
        self.scanner = WebScanner(up)
        self.store = EngagementStore(tmp_path / "engagement.sqlite")
        self.audit_path = tmp_path / "audit.jsonl"
        self.stop = asyncio.Event()
        self.ports = parse_ports("22,80")
        self.scan_id = self.store.create_scan(
            engagement_id="LAB-2026-001",
            engagement_sha256=self.loaded.sha256,
            operator="test",
            engine="fake",
        )
        eng = self.loaded.engagement
        self.web = WebStage(
            eng.web.plan(), eng.web.limits, GuardedHttpClient(self.net, UA), self.net
        )

    async def run(self, *, resume: bool = False) -> ScanSummary:
        plan = build_plan(self.guard, self.loaded.sha256, self.ports, now_state="open")
        with AuditLog(self.audit_path) as audit:
            return await ScanRunner(
                scan_id=self.scan_id,
                guard=self.guard,
                net=self.net,
                scanner=self.scanner,
                store=self.store,
                audit=audit,
                plan=plan,
                ports=self.ports,
                stop=self.stop,
                clock=lambda: NOW,
                web=self.web,
            ).run(resume=resume)

    def records(self, event: str) -> list[dict[str, Any]]:
        lines = self.audit_path.read_text(encoding="utf-8").splitlines()
        return [r["data"] for r in map(json.loads, lines) if r["event"] == event]


PASSIVE = {"level": "passive", "targets": [{"url": LISTED, "environment": "test"}]}


async def test_listed_and_found_targets_are_crawled(tmp_path: Path) -> None:
    h = Harness(tmp_path, PASSIVE, up=["10.20.0.2"])
    summary = await h.run()
    assert summary.status == "completed"
    web_tasks = [t for t in h.store.tasks(h.scan_id) if t.stage == STAGE_WEB]
    assert sorted((t.target, t.key, t.status) for t in web_tasks) == [
        ("10.20.0.2", "http://10.20.0.2/", "done"),
        ("www.lab.test", LISTED, "done"),
    ]
    targets = {t["label"]: t for t in h.store.web_targets(h.scan_id)}
    assert targets[LISTED]["pages"] == 2 and not targets[LISTED]["auto"]
    assert targets[LISTED]["skip_counts"] == {"deny_list": 1}
    assert targets["http://10.20.0.2/"]["auto"]
    pages = [p["url"] for p in h.store.web_pages(h.scan_id, LISTED)]
    assert pages == ["http://www.lab.test/shop/", "http://www.lab.test/shop/item"]
    # Nothing outside the scope, and the logout link was never requested.
    assert h.backend.contacted_hosts == {"10.20.0.2", "10.20.0.5"}
    assert not any("logout" in str(r.url) for r in h.backend.http_requests)
    done = h.records("web_target_done")
    assert sorted(d["label"] for d in done) == ["http://10.20.0.2/", LISTED]
    assert all("skipped" not in d for d in done)  # the long list stays in the store
    # (Skip records go to the network layer's audit log: tests/scope/test_web_crawl_scope.py.)
    assert verify_audit_log(h.audit_path).ok


@pytest.mark.parametrize(
    "names", [["www.lab.test", "db.lab.test"], ["db.lab.test", "www.lab.test"]]
)
async def test_a_target_listed_by_any_name_of_the_host_covers_its_service(
    tmp_path: Path, names: list[str]
) -> None:
    h = Harness(tmp_path, PASSIVE, up=["10.20.0.5"], names=names)
    assert (await h.run()).status == "completed"
    assert [t["label"] for t in h.store.web_targets(h.scan_id)] == [LISTED]
    assert {r.headers["host"] for r in h.backend.http_requests} == {"www.lab.test"}


async def test_auto_targets_can_be_switched_off(tmp_path: Path) -> None:
    h = Harness(tmp_path, PASSIVE | {"auto_targets": False}, up=["10.20.0.2"])
    await h.run()
    assert [t["label"] for t in h.store.web_targets(h.scan_id)] == [LISTED]


async def test_web_off_adds_no_tasks(tmp_path: Path) -> None:
    h = Harness(tmp_path, {"level": "off"}, up=["10.20.0.2"])
    summary = await h.run()
    assert summary.status == "completed"
    assert not [t for t in h.store.tasks(h.scan_id) if t.stage == STAGE_WEB]
    assert h.backend.http_requests == []


class BlockingStage(WebStage):
    def __init__(self, inner: WebStage, block: str) -> None:
        super().__init__(inner.plan, inner._limits, inner._http, inner._net)
        self.block = block
        self.release = asyncio.Event()
        self.started = asyncio.Event()
        self.runs: list[str] = []
        self.fail: set[str] = set()
        # Per label, what interrupted() hands over (a run that sent forms).
        self.partial: dict[str, WebOutcome] = {}
        self.forms: dict[str, dict[str, object]] = {}

    async def run(self, target: CrawlTarget) -> WebOutcome:
        self.runs.append(target.label)
        if target.label in self.fail:
            raise RuntimeError("broken")
        if target.label == self.block:
            self.started.set()
            await self.release.wait()
        summary: dict[str, object] = {"label": target.label}
        if target.label in self.forms:
            summary["forms"] = self.forms[target.label]
        return WebOutcome(summary=summary, pages=[])

    def interrupted(self, target: CrawlTarget) -> WebOutcome | None:
        return self.partial.pop(target.label, None)


async def test_stop_during_the_web_stage_and_resume(tmp_path: Path) -> None:
    h = Harness(tmp_path, PASSIVE, up=["10.20.0.2"])
    stage = BlockingStage(h.web, LISTED)
    h.web = stage
    run = asyncio.create_task(h.run())
    await stage.started.wait()
    h.stop.set()
    summary = await run
    assert summary.status == "interrupted" and summary.pending == 1
    assert [t["label"] for t in h.store.web_targets(h.scan_id)] == ["http://10.20.0.2/"]

    h.stop = asyncio.Event()
    stage.release.set()
    resumed = await h.run(resume=True)
    assert resumed.status == "completed"
    assert stage.runs.count("http://10.20.0.2/") == 1  # a finished target is not redone
    assert stage.runs.count(LISTED) == 2


async def test_a_failing_target_does_not_stop_the_scan(tmp_path: Path) -> None:
    h = Harness(tmp_path, PASSIVE, up=["10.20.0.2"])
    stage = BlockingStage(h.web, "none")
    stage.fail.add(LISTED)
    h.web = stage
    summary = await h.run()
    assert summary.status == "completed"
    status = {t.key: t.status for t in h.store.tasks(h.scan_id) if t.stage == STAGE_WEB}
    assert status == {LISTED: "failed", "http://10.20.0.2/": "done"}
    assert any("failed (RuntimeError)" in n for n in summary.notes)


def _sent(*paths: str) -> dict[str, object]:
    rows = [
        {"path": p, "field": "text", "markers": [], "check": "", "status": "200"} for p in paths
    ]
    return {"submitted": len(rows), "submissions": rows}


def _partial(label: str, *paths: str) -> WebOutcome:
    forms = {**_sent(*paths), "stopped": "interrupted"}
    return WebOutcome(summary={"label": label, "forms": forms, "interrupted": True}, pages=[])


async def test_a_failing_target_keeps_the_forms_it_submitted(tmp_path: Path) -> None:
    """Milestone 8 review: the data left behind must survive an error."""
    h = Harness(tmp_path, PASSIVE, up=["10.20.0.2"])
    stage = BlockingStage(h.web, "none")
    stage.fail.add(LISTED)
    stage.partial[LISTED] = _partial(LISTED, "/shop/comment")
    h.web = stage
    await h.run()
    status = {t.key: t.status for t in h.store.tasks(h.scan_id) if t.stage == STAGE_WEB}
    assert status[LISTED] == "failed"
    stored = {s["label"]: s for s in h.store.web_targets(h.scan_id)}
    assert stored[LISTED]["forms"]["submissions"][0]["path"] == "/shop/comment"
    assert stored[LISTED]["interrupted"] is True


async def test_a_stopped_target_keeps_its_forms_across_resume(tmp_path: Path) -> None:
    h = Harness(tmp_path, PASSIVE, up=["10.20.0.2"])
    stage = BlockingStage(h.web, LISTED)
    stage.partial[LISTED] = _partial(LISTED, "/shop/comment", "/shop/comment")
    h.web = stage
    run = asyncio.create_task(h.run())
    await stage.started.wait()
    h.stop.set()
    await run
    stored = {s["label"]: s for s in h.store.web_targets(h.scan_id)}
    assert stored[LISTED]["forms"]["submitted"] == 2

    # Redone on resume: the new run's submissions come after the earlier ones.
    h.stop = asyncio.Event()
    stage.release.set()
    stage.forms[LISTED] = _sent("/shop/feedback")
    assert (await h.run(resume=True)).status == "completed"
    stored = {s["label"]: s for s in h.store.web_targets(h.scan_id)}
    forms = stored[LISTED]["forms"]
    assert [s["path"] for s in forms["submissions"]] == [
        "/shop/comment",
        "/shop/comment",
        "/shop/feedback",
    ]
    assert forms["submitted"] == 3


# -- a resume after DNS has changed -----------------------------------------------------

FOUND = "http://10.20.0.5/"


async def _stopped_at(h: Harness, label: str) -> None:
    stage, web = BlockingStage(h.web, label), h.web
    h.web = stage
    run = asyncio.create_task(h.run())
    await stage.started.wait()
    h.stop.set()
    assert (await run).status == "interrupted"
    h.stop, h.web = asyncio.Event(), web


def _web_tasks(h: Harness) -> dict[str, tuple[str, str]]:
    return {t.key: (t.status, t.detail) for t in h.store.tasks(h.scan_id) if t.stage == STAGE_WEB}


async def test_a_found_service_is_closed_when_the_resume_learns_its_listed_name(
    tmp_path: Path,
) -> None:
    # The name did not resolve at first, so the service was queued by its address too.
    h = Harness(tmp_path, PASSIVE, up=["10.20.0.5"])
    dns, h.backend.dns = h.backend.dns, {}
    await _stopped_at(h, FOUND)
    assert _web_tasks(h)[FOUND][0] == "pending"

    h.backend.dns = dns
    summary = await h.run(resume=True)
    assert summary.status == "completed" and summary.pending == 0
    # Done, not skipped: the listed target's own task says how the service was tested.
    assert _web_tasks(h)[FOUND] == ("done", f"covered by the listed target {LISTED}")
    assert {r.headers["host"] for r in h.backend.http_requests} <= {"www.lab.test"}


async def test_a_web_target_whose_name_does_not_resolve_on_the_resume_is_closed(
    tmp_path: Path,
) -> None:
    h = Harness(tmp_path, PASSIVE, up=["10.20.0.5"])
    await _stopped_at(h, LISTED)
    h.backend.dns = {}
    assert (await h.run(resume=True)).status == "completed"
    assert _web_tasks(h) == {LISTED: ("skipped", "does not resolve")}
    assert h.backend.http_requests == []


async def test_a_listed_name_that_moved_no_longer_covers_the_old_address(tmp_path: Path) -> None:
    h = Harness(tmp_path, PASSIVE, up=["10.20.0.5", "10.20.0.6"])
    await _stopped_at(h, LISTED)
    h.backend.dns = {"www.lab.test": ["10.20.0.6"]}
    assert (await h.run(resume=True)).status == "completed"
    tasks = _web_tasks(h)
    # The service at the old address is one found by its address now. The one at the new
    # address was queued before the name came to it.
    assert {label: status for label, (status, _) in tasks.items()} == {
        LISTED: "done", FOUND: "done", "http://10.20.0.6/": "done",
    }  # fmt: skip


async def test_a_queued_service_the_scan_no_longer_has_is_closed(tmp_path: Path) -> None:
    h = Harness(tmp_path, PASSIVE, up=["10.20.0.2"])
    gone = "http://10.20.0.2:8080/"
    h.store.add_tasks(h.scan_id, [("10.20.0.2", STAGE_WEB, gone)])
    summary = await h.run()
    assert summary.status == "completed"
    assert _web_tasks(h)[gone] == ("skipped", "no longer a web target of this scan")
    assert f"web target {gone}: no longer a web target of this scan; skipped" in summary.notes
