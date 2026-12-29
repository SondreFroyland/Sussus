"""The per-host assessment: the suggested level, the operator's level, and ``sussus verdict``."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from sussus.audit.log import verify_audit_log
from sussus.cli.main import app
from sussus.discovery.models import Host, Service
from sussus.findings.models import CheckRun, CheckStatus, Confidence, Evidence, Finding, Severity
from sussus.findings.verdict import assess
from sussus.matching.windows_gaps import openssh_untold, windows_gaps
from sussus.report.exports import report_to_dict
from sussus.report.html import render_html
from sussus.report.i18n import t
from sussus.report.model import Lang, build_report
from sussus.report.verdict import assess_hosts, host_verdicts
from sussus.ssh.inventory import NOT_LOGGED_IN, CommandRun, SshGap, SshHostResult, ssh_gaps
from sussus.store.db import EngagementStore, TriageRecord, VerdictRecord
from tests.helpers import MATCHED, engagement_dict

runner = CliRunner()
WHEN = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
ADDRESS = "10.20.0.5"
HOST = Host(address=ADDRESS, services=(Service(port=445, name="microsoft-ds"),))


def finding(
    plugin_id: str = "smb-ms17-010",
    severity: Severity = Severity.CRITICAL,
    confidence: Confidence = Confidence.CONFIRMED,
    *,
    kev: bool = False,
    host: str = ADDRESS,
    title: str = "",
) -> Finding:
    return Finding(
        id=Finding.new_id(host, "tcp", 445, plugin_id),
        host=host,
        port=445,
        plugin_id=plugin_id,
        title=title or plugin_id,
        severity=severity,
        severity_source="test",
        confidence=confidence,
        kev=kev,
        evidence=Evidence(summary="seen"),
        first_seen=WHEN,
        last_seen=WHEN,
    )


def run(status: CheckStatus, plugin_id: str = "smb-ms17-010", host: str = ADDRESS) -> CheckRun:
    return CheckRun(host=host, port=445, plugin_id=plugin_id, status=status)


class TestSuggestion:
    def test_confirmed_critical_is_likely_vulnerable(self) -> None:
        result = assess(HOST, [finding()], [], [], [])
        assert result.level == "likely_vulnerable"
        assert [r.key for r in result.reasons] == ["serious_firm"]
        assert result.reasons[0].examples == ("smb-ms17-010",)

    def test_probable_kev_of_any_severity_is_likely_vulnerable(self) -> None:
        f = finding("cve-match", Severity.MEDIUM, Confidence.PROBABLE, kev=True)
        assert assess(HOST, [f], [], [], []).level == "likely_vulnerable"
        assert [r.key for r in assess(HOST, [f], [], [], []).reasons] == ["kev_firm"]

    @pytest.mark.parametrize(
        "f",
        [
            # A Windows KEV CVE by version only: the patch level is unknown.
            finding("windows-kev", Severity.CRITICAL, Confidence.POSSIBLE, kev=True),
            finding("smb-signing-not-required", Severity.MEDIUM),
            finding("cve-match", Severity.UNRATED, Confidence.POSSIBLE),
        ],
    )
    def test_possible_or_medium_is_somewhat_vulnerable(self, f: Finding) -> None:
        assert assess(HOST, [f], [], [], []).level == "somewhat_vulnerable"

    def test_low_and_info_on_a_fully_checked_host_is_likely_not_vulnerable(self) -> None:
        found = [
            finding("windows-version", Severity.INFO),
            finding("http-headers", Severity.LOW),
        ]
        runs = [run("ran"), run("not_run", "rdp-no-nla")]
        result = assess(HOST, found, runs, [], [])
        assert result.level == "likely_not_vulnerable" and result.reasons == ()

    @pytest.mark.parametrize("status", ["no_result", "error"])
    def test_a_check_that_could_not_tell_is_a_gap(self, status: CheckStatus) -> None:
        result = assess(HOST, [], [run(status)], [], [])
        assert result.level == "somewhat_vulnerable"
        assert [(r.key, r.examples) for r in result.reasons] == [
            ("check_gaps", ("smb-ms17-010 (445)",))
        ]

    def test_an_incomplete_host_is_a_gap(self) -> None:
        host = Host(address=ADDRESS, complete=False, note="host timeout")
        result = assess(host, [], [], [], [])
        assert result.level == "somewhat_vulnerable"
        assert result.reasons[0].key == "host_incomplete"
        assert result.reasons[0].examples == ("host timeout",)

    @pytest.mark.parametrize(
        ("updates", "dotnet", "gaps"),
        [
            ({}, {}, ()),
            ({"checked": False, "reason": "no_data"}, {}, ("windows-update-missing",)),
            ({"undecided": [{"why": "separate"}]}, {}, ()),
            ({"undecided": [{"why": "separate"}], "undecided_exploited": 1}, {},
             ("windows-update-missing",)),
            ({"undecided": [{"why": "kind_unknown"}]}, {}, ("windows-update-missing",)),
            ({"data_ends": True}, {}, ("windows-update-missing",)),
            ({}, {"checked": False, "reason": "version_unknown"}, ("windows-dotnet-missing",)),
            ({}, {"checked": False, "reason": "in_windows"}, ()),
            ({}, {"undecided": [{"why": "restart"}]}, ("windows-dotnet-missing",)),
        ],
    )  # fmt: skip
    def test_what_a_windows_login_could_not_tell_is_a_gap(
        self, updates: dict[str, Any], dotnet: dict[str, Any], gaps: tuple[str, ...]
    ) -> None:
        judged = {"checked": True, "undecided": []}
        record = {
            "host": ADDRESS, "platform": "windows", "status": "ok",
            "matching": {"updates": judged | updates, "dotnet": judged | dotnet},
        }  # fmt: skip
        assert windows_gaps(HOST, record, []) == gaps
        (verdict,) = assess_hosts([HOST], [], [], [], [], {}, {}, [record])
        level = "somewhat_vulnerable" if gaps else "likely_not_vulnerable"
        assert verdict.level == level
        assert [(r.key, r.examples) for r in verdict.suggested.reasons] == (
            [("check_gaps", gaps)] if gaps else []
        )
        # Another host's login, and a login on Linux, say nothing here.
        for other in ({"host": "10.20.0.6"}, {"platform": "posix"}):
            assert windows_gaps(HOST, None if "host" in other else record | other, []) == ()

    @pytest.mark.parametrize(
        ("version", "packages", "checked", "gap"),
        [
            ("for_Windows_9.5", ["OpenSSH-Server"], True, None),
            ("for_Windows_9.5", ["OpenSSH-Server"], False, "no_login"),
            ("for_Windows_9.5", [], True, "not_windows_own"),
            ("for_Windows_9.5", None, True, "not_windows_own"),
            # Windows' own server has never said this: the OpenSSH project's.
            ("for_Windows_9.8", ["OpenSSH-Server"], True, "not_windows_own"),
            ("for_Windows_8.1", [], True, "not_matched"),
            ("9.6p1", [], True, None),
        ],
    )
    def test_an_openssh_server_whose_updates_are_not_known(
        self, version: str, packages: list[str] | None, checked: bool, gap: str | None
    ) -> None:
        server = Service(port=22, name="ssh", product="OpenSSH", version=version)
        host = Host(address=ADDRESS, services=(server,))
        judged = {"checked": checked, "undecided": []}
        record = {
            "host": ADDRESS, "platform": "windows", "status": "ok",
            "windows": {"openssh_packages": packages},
            "matching": {"updates": judged, "dotnet": judged},
        }  # fmt: skip
        assert openssh_untold(host, record, []) == ({22: gap} if gap else {})
        alone = openssh_untold(host, None, [])
        without = {"for_Windows_9": "no_login", "for_Windows_8": "not_matched"}.get(version[:13])
        assert alone == ({22: without} if without else {})
        assert ("windows-openssh-outdated (22)" in windows_gaps(host, record, [])) == bool(gap)

    def test_an_old_openssh_server_is_a_gap_only_without_its_finding(self) -> None:
        services = tuple(
            Service(port=p, name="ssh", product="OpenSSH", version="for_Windows_8.1")
            for p in (22, 445)
        )
        host = Host(address=ADDRESS, services=services)
        found = finding("windows-openssh-outdated", Severity.HIGH)  # on port 445
        assert openssh_untold(host, None, [found]) == {22: "not_matched"}
        assert openssh_untold(host, None, [finding(), finding(host="10.20.0.6")]) == {
            22: "not_matched",
            445: "not_matched",
        }
        # Marked a false positive: the operator's answer, so no open question.
        one = Host(address=ADDRESS, services=services[1:])
        said = TriageRecord(found.id, "false_positive", "not that server", None, "o", "2026-12-04")
        (verdict,) = assess_hosts([one], [found], [], [], [], {found.id: said}, {})
        assert verdict.level == "likely_not_vulnerable"
        (verdict,) = assess_hosts([one], [], [], [], [], {}, {})
        assert verdict.level == "somewhat_vulnerable"

    def test_only_the_hosts_own_findings_and_runs_count(self) -> None:
        other = "10.20.0.6"
        assert assess(HOST, [finding(host=other)], [run("error", host=other)], [], []).level == (
            "likely_not_vulnerable"
        )

    @pytest.mark.parametrize(
        "gap",
        [
            SshGap(ADDRESS, "ssh_no_login", "auth_failed"),
            SshGap(ADDRESS, "ssh_incomplete", "dpkg: timeout"),
            SshGap(ADDRESS, "ssh_not_matched", "no_database"),
        ],
    )
    def test_an_ssh_gap_is_never_likely_not_vulnerable(self, gap: SshGap) -> None:
        result = assess(HOST, [finding("http-headers", Severity.LOW)], [run("ran")], [], [gap])
        assert result.level == "somewhat_vulnerable"
        assert [r.record() for r in result.reasons] == [
            {"key": gap.key, "count": 1, "examples": [gap.reason]}
        ]
        # It never lowers a level, and another host's gap says nothing about this one.
        assert assess(HOST, [finding()], [], [], [gap]).level == "likely_vulnerable"
        other = SshGap("10.20.0.6", gap.key, gap.reason)
        assert assess(HOST, [], [], [], [other]).level == "likely_not_vulnerable"

    def test_the_operators_level_holds_over_an_ssh_gap(self) -> None:
        override = VerdictRecord(
            "scan", ADDRESS, "likely_not_vulnerable", "checked by hand", "kari", WHEN.isoformat()
        )
        gap = SshGap(ADDRESS, "ssh_no_login", "auth_failed")
        [row] = assess_hosts([HOST], [], [], [], [gap], {}, {ADDRESS: override})
        assert row.level == "likely_not_vulnerable"
        assert row.suggested.level == "somewhat_vulnerable"

    def test_false_positives_do_not_count_but_accepted_risks_do(self) -> None:
        f = finding()

        def level(state: str) -> str:
            triage = {
                f.id: TriageRecord(f.id, state, "why", None, "kari", WHEN.isoformat())  # type: ignore[arg-type]
            }
            [row] = assess_hosts([HOST], [f], [], [], [], triage, {})
            return row.level

        assert level("false_positive") == "likely_not_vulnerable"
        assert level("accepted_risk") == "likely_vulnerable"

    def test_the_operators_level_holds_and_the_suggestion_is_kept(self) -> None:
        override = VerdictRecord(
            "scan", ADDRESS, "likely_not_vulnerable", "patched by hand", "kari", WHEN.isoformat()
        )
        [row] = assess_hosts([HOST], [finding()], [], [], [], {}, {ADDRESS: override})
        assert row.level == "likely_not_vulnerable"
        assert row.suggested.level == "likely_vulnerable"
        record = row.record()
        assert record["override"] == {
            "level": "likely_not_vulnerable",
            "reason": "patched by hand",
            "operator": "kari",
            "decided_at": WHEN.isoformat(),
        }
        json.dumps(record)  # JSON-native


def test_a_gap_of_a_check_that_only_notes_something_is_no_reason(tmp_path: Path) -> None:
    """Whether anyone can sign up in Gitea is a note: not knowing it is no more than that."""
    checks = [{"id": "gitea-registration-open", "note_only": True}, {"id": "gitea-no-user"}]
    levels = {}
    for gap in ("gitea-registration-open", "gitea-no-user"):
        store = EngagementStore(tmp_path / f"{gap}.sqlite")
        scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
        store.update_scan_info(scan, checks=checks, checks_enabled=False)
        store.save_host(scan, HOST.model_copy(update={"services": ()}))
        store.save_check_runs(scan, [run("no_result", gap)])
        store.set_scan_status(scan, "completed")
        (row,) = host_verdicts(store, scan, WHEN.date())
        report = build_report(store, scan, lang="en", plugins={}, now=WHEN)
        assert [v.level for v in report.verdicts] == [row.level]
        assert gap in render_html(report)  # the coverage gaps name it either way
        levels[gap] = row.level
        store.close()
    assert levels == {
        "gitea-registration-open": "likely_not_vulnerable",
        "gitea-no-user": "somewhat_vulnerable",
    }


def ssh_record(status: str = "ok", *commands: CommandRun, **extra: object) -> dict[str, Any]:
    result = SshHostResult(ADDRESS, status, package_format="dpkg", commands=list(commands))
    return result.record() | {"matching": MATCHED} | extra


OS_RELEASE, DPKG = CommandRun("os-release", 0, 200), CommandRun("dpkg", 0, 9000)


class TestSshGaps:
    # A status a later version adds counts too: anything but "ok" is no login.
    @pytest.mark.parametrize("status", [*sorted(NOT_LOGGED_IN), "not_known_yet"])
    def test_every_result_but_ok_is_a_missing_login(self, status: str) -> None:
        assert ssh_gaps([ssh_record(status)], [ADDRESS]) == [
            SshGap(ADDRESS, "ssh_no_login", status)
        ]

    @pytest.mark.parametrize(
        ("record", "reason"),
        [
            (ssh_record("ok", OS_RELEASE, CommandRun("dpkg", error="timeout")), "dpkg: timeout"),
            (
                ssh_record("ok", OS_RELEASE, DPKG, CommandRun("sshd-config", error="timeout")),
                "sshd-config: timeout",
            ),
            (ssh_record("ok", OS_RELEASE), "package_list"),  # unknown OS: no package command
            (
                ssh_record("ok", OS_RELEASE, CommandRun("dpkg", 0, 9, truncated=True)),
                "package_list",
            ),
            (ssh_record("ok", OS_RELEASE, CommandRun("dpkg", 2)), "package_list"),
        ],
    )
    def test_a_run_that_ended_early(self, record: dict[str, Any], reason: str) -> None:
        assert ssh_gaps([record], [ADDRESS]) == [SshGap(ADDRESS, "ssh_incomplete", reason)]

    def test_a_finished_run_is_no_gap(self) -> None:
        assert ssh_gaps([ssh_record("ok", OS_RELEASE, DPKG)], [ADDRESS]) == []
        # The run was done; the SSH section says that sshd_config was not checked.
        unreadable = ssh_record(
            "ok",
            OS_RELEASE,
            DPKG,
            CommandRun("sshd-config", 1),
            config={"sshd": {"checked": False, "reason": "not readable as the scan account"}},
        )
        assert ssh_gaps([unreadable], [ADDRESS]) == []

    @pytest.mark.parametrize(
        ("matching", "reason"),
        [
            # A record from before the matching existed, or of a scan that was killed.
            (None, "matching_not_run"),
            (MATCHED | {"data": False}, "no_advisory_data"),
            (MATCHED | {"data": False, "release": None}, "no_advisory_source"),
            ({"release": "debian:12"}, "no_advisory_data"),  # only ``data: true`` counts
        ],
    )
    def test_packages_compared_with_nothing(
        self, matching: dict[str, object] | None, reason: str
    ) -> None:
        record = ssh_record("ok", OS_RELEASE, DPKG, matching=matching)
        assert ssh_gaps([record], [ADDRESS]) == [SshGap(ADDRESS, "ssh_not_matched", reason)]
        # Without a database only a host matched in an earlier run of the scan has a result.
        without = "no_database" if matching is None else reason
        assert ssh_gaps([record], [ADDRESS], no_database=True) == [
            SshGap(ADDRESS, "ssh_not_matched", without)
        ]
        # A login that did not happen, or did not finish, says so itself.
        failed = ssh_record("auth_failed", matching=matching)
        cut = ssh_record("ok", OS_RELEASE, matching=matching)
        assert [g.key for r in (failed, cut) for g in ssh_gaps([r], [ADDRESS])] == [
            "ssh_no_login",
            "ssh_incomplete",
        ]

    def test_a_queued_host_without_a_record(self) -> None:
        assert ssh_gaps([ssh_record("ok", OS_RELEASE, DPKG)], ["10.20.0.6", ADDRESS]) == [
            SshGap("10.20.0.6", "ssh_incomplete", "no_result")
        ]


class TestStore:
    def test_round_trip_and_damaged_rows(self, tmp_path: Path) -> None:
        store = EngagementStore(tmp_path / "s.sqlite")
        scan = store.create_scan(engagement_id="E", engagement_sha256="x", operator="o", engine="c")
        record = VerdictRecord(scan, ADDRESS, "somewhat_vulnerable", "why", "kari", "t")
        store.set_verdict(record)
        assert store.verdicts(scan) == {ADDRESS: record}
        with pytest.raises(ValueError, match="unknown level"):
            store.set_verdict(VerdictRecord(scan, ADDRESS, "fine", "why", "k", "t"))  # type: ignore[arg-type]
        store._db.execute("UPDATE host_verdicts SET level = 'fine'")
        assert store.verdicts(scan) == {}  # a damaged row is never a decision
        assert store.clear_verdict(scan, ADDRESS)
        assert not store.clear_verdict(scan, ADDRESS)
        store.close()


def _setup(tmp_path: Path) -> tuple[Path, Path, Path, str]:
    engagement = tmp_path / "engagement.yaml"
    engagement.write_text(yaml.safe_dump(engagement_dict(["10.20.0.0/29"])), encoding="utf-8")
    data, audit = tmp_path / "data", tmp_path / "audit"
    store = EngagementStore(data / "LAB-2026-001" / "engagement.sqlite")
    scan = store.create_scan(
        engagement_id="LAB-2026-001", engagement_sha256="x", operator="o", engine="connect"
    )
    store.save_host(scan, HOST)
    store.save_findings(scan, [finding(title="MS17-010")])
    store.set_scan_status(scan, "completed")
    store.close()
    return engagement, data, audit, scan


def test_cli_set_list_and_clear(tmp_path: Path) -> None:
    engagement, data, audit, _scan = _setup(tmp_path)
    tail = ["--data-dir", str(data)]
    listed = runner.invoke(app, ["verdict", "list", str(engagement), "--json", *tail])
    assert listed.exit_code == 0, listed.output
    [row] = json.loads(listed.output)["hosts"]
    assert row["host"] == ADDRESS and row["level"] == "likely_vulnerable"
    assert row["override"] is None

    set_ = runner.invoke(
        app,
        ["verdict", "set", str(engagement), ADDRESS, "somewhat", "--reason", "only reachable "
         "from the management VLAN", "--operator", "kari", *tail, "--audit-dir", str(audit)],
    )  # fmt: skip
    assert set_.exit_code == 0, set_.output
    assert "somewhat vulnerable" in set_.output

    text = runner.invoke(app, ["verdict", "list", str(engagement), *tail])
    assert "somewhat vulnerable" in text.output
    assert "suggested: most likely vulnerable" in text.output
    assert "management VLAN" in text.output and "kari" in text.output

    cleared = runner.invoke(
        app, ["verdict", "clear", str(engagement), ADDRESS, *tail, "--audit-dir", str(audit)]
    )
    assert cleared.exit_code == 0, cleared.output
    again = runner.invoke(app, ["verdict", "list", str(engagement), "--json", *tail])
    assert json.loads(again.output)["hosts"][0]["override"] is None

    log = audit / "LAB-2026-001.jsonl"
    events = [json.loads(line)["event"] for line in log.read_text(encoding="utf-8").splitlines()]
    assert events == ["host_verdict", "host_verdict_cleared"]
    assert verify_audit_log(log).ok


def test_cli_lists_a_failed_ssh_login(tmp_path: Path) -> None:
    engagement, data, _audit, scan = _setup(tmp_path)
    store = EngagementStore(data / "LAB-2026-001" / "engagement.sqlite")
    store.save_host(scan, Host(address="10.20.0.4", services=(Service(port=22, name="ssh"),)))
    store.save_ssh_host(scan, "10.20.0.4", SshHostResult("10.20.0.4", "auth_failed").record())
    store.close()
    tail = [str(engagement), "--data-dir", str(data)]
    listed = runner.invoke(app, ["verdict", "list", "--json", *tail])
    rows = {row["host"]: row for row in json.loads(listed.output)["hosts"]}
    assert rows["10.20.0.4"]["suggested"] == {
        "level": "somewhat_vulnerable",
        "reasons": [{"key": "ssh_no_login", "count": 1, "examples": ["auth_failed"]}],
    }
    text = runner.invoke(app, ["verdict", "list", *tail])
    assert "ssh_no_login x1: auth_failed" in text.output


def test_cli_refusals(tmp_path: Path) -> None:
    engagement, data, audit, _scan = _setup(tmp_path)
    tail = ["--data-dir", str(data), "--audit-dir", str(audit)]
    why = ["--reason", "good reason"]
    for args, message in (
        (["set", str(engagement), ADDRESS, "fine", *why], "LEVEL must be one of"),
        (["set", str(engagement), ADDRESS, "likely", "--reason", "x"], "--reason"),
        (["set", str(engagement), "10.20.0.7", "likely", *why], "has no host"),
        (["set", str(engagement), ADDRESS, "likely", *why, "--scan", "nope"], "no scan"),
        (["clear", str(engagement), ADDRESS], "no level was set"),
    ):
        result = runner.invoke(app, ["verdict", *args, *tail])
        assert result.exit_code != 0, args
        assert message in result.output, (args, result.output)
    assert not (audit / "LAB-2026-001.jsonl").exists()


@pytest.mark.parametrize("lang", ["nb", "en"])
def test_report_shows_the_suggestion_and_the_override(tmp_path: Path, lang: Lang) -> None:
    _engagement, data, _audit, scan = _setup(tmp_path)
    store = EngagementStore(data / "LAB-2026-001" / "engagement.sqlite")
    try:
        store.set_verdict(
            VerdictRecord(
                scan, ADDRESS, "somewhat_vulnerable", "<b>VLAN</b>", "kari", "2026-12-07T13"
            )
        )
        report = build_report(store, scan, lang=lang, plugins={}, now=WHEN)
    finally:
        store.close()
    [host] = report_to_dict(report)["hosts"]
    assert host["verdict"]["level"] == "somewhat_vulnerable"
    assert host["verdict"]["suggested"]["level"] == "likely_vulnerable"
    assert host["verdict"]["override"]["operator"] == "kari"
    html = render_html(report)
    assert t(lang, "verdict_heading") in html
    assert t(lang, "level_somewhat_vulnerable") in html
    assert "kari" in html and "MS17-010" in html
    assert "<b>VLAN</b>" not in html and "&lt;b&gt;VLAN&lt;/b&gt;" in html  # escaped
