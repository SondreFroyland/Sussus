"""The report's list of what to do (docs/report-action-list.md)."""

from __future__ import annotations

import csv
import dataclasses
import io
import json
import random
import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pytest

from sussus.discovery.models import Host, Service
from sussus.findings.models import (
    CheckRun,
    Confidence,
    Evidence,
    Finding,
    Matched,
    ProgramSeen,
    Severity,
)
from sussus.matching.windows_missing import NEEDS_MORE
from sussus.plugins.loader import load_plugins
from sussus.report.actions import (
    FIXED,
    ONLY_SEEN,
    Action,
    ActionList,
    Group,
    Past,
    actions_record,
    build_actions,
    finding_ids,
    told_of_programs,
)
from sussus.report.diff import Change, ScanSnapshot, diff_scans
from sussus.report.exports import ACTIONS_CSV_HEADER, report_to_dict, to_actions_csv, to_csv
from sussus.report.html import render_html
from sussus.report.i18n import CATALOGUES
from sussus.report.model import Lang, ReportData, build_report
from sussus.report.since import SinceScan
from sussus.ssh.checks import CONFIG_PLUGIN_IDS
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.ssh.parse import Kernel, OsRelease, Package
from sussus.ssh.windows_settings import SETTINGS_PLUGIN_IDS
from sussus.store.db import EngagementStore, TriageRecord, TriageState
from sussus.watch import steps
from sussus.watch.compare import Found, Told
from sussus.watch.steps import Doubt, Item, Step
from sussus.web.checks import page_check_metas
from sussus.web.dom import DOM_META
from sussus.web.intrusive import intrusive_metas
from sussus.web.probes import probe_metas
from sussus.web.submit import form_metas
from tests.installed import program_list

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
ONE, TWO, THREE = "10.20.0.9", "10.20.0.11", "10.20.0.12"
PLUGINS = {p.meta.id: p.meta for p in load_plugins()}
WEB = (
    page_check_metas() | probe_metas() | intrusive_metas() | form_metas() | {DOM_META.id: DOM_META}
)

PACKAGE = "ssh-package-update"
REBOOT = "kernel-reboot-pending"
MATCH = "cve-version-match"
EOL = "software-eol"
OUTDATED = "windows-program-outdated"
NO_UPDATE = "windows-program-no-update"
PROGRAM_EOL = "windows-program-eol"


def found(plugin_id: str, host: str = ONE, **values: Any) -> Finding:
    port = values.pop("port", None)
    title = values.pop("title", plugin_id)
    values.setdefault("severity", Severity.MEDIUM)
    values.setdefault("confidence", Confidence.CONFIRMED)
    told_apart = f"{title}{values.get('component')}{values.get('web_target')}{values.get('cve')}"
    return Finding(
        id=Finding.new_id(host, values.get("proto", "tcp"), port, plugin_id, told_apart),
        host=host,
        port=port,
        plugin_id=plugin_id,
        title=title,
        severity_source="plugin",
        evidence=Evidence(summary="seen"),
        first_seen=NOW,
        last_seen=NOW,
        **values,
    )


def package(name: str, host: str = ONE, fixed: str = "2", **values: Any) -> Finding:
    title = f"Security updates missing: {name} (installed 1, fixed in {fixed})"
    return found(PACKAGE, host, title=title, via="ssh:dpkg", **values)


def reboot(host: str = ONE, installed: str = "3", **values: Any) -> Finding:
    title = f"Reboot pending: kernel {installed} installed, 1 running"
    values.setdefault("severity", Severity.LOW)
    return found(REBOOT, host, title=title, via="ssh:dpkg", **values)


def version_match(
    component: str, name: str, version: str, clean: str = "", host: str = ONE, **values: Any
) -> Finding:
    values.setdefault("confidence", Confidence.PROBABLE)
    return found(
        MATCH,
        host,
        title=f"CVE-2026-1 in {name} {version}",
        component=component,
        matched=Matched(name=name, version=version, clean_version=clean),
        **values,
    )


def program(
    plugin_id: str, component: str, title: str, remediation: str = "", host: str = ONE, **v: Any
) -> Finding:
    return found(
        plugin_id,
        host,
        title=title,
        remediation=remediation,
        component=f"installed:{component}",
        via="ssh:windows",
        **v,
    )


def linux(
    host: str = ONE,
    packages: Sequence[Package] = (),
    *,
    fmt: str = "dpkg",
    release: str = "ubuntu:24.04",
    data: bool = True,
    named_sources: Sequence[str] | None = ("openssh", "linux"),
    **matching: Any,
) -> dict[str, Any]:
    login = SshHostResult(
        host,
        "ok",
        os=OsRelease("ubuntu", "24.04", "noble", (), "Ubuntu 24.04.4 LTS"),
        kernel=Kernel("Linux", "6.8.0-1-generic", "x86_64"),
        package_format=fmt,  # type: ignore[arg-type]
        packages=list(packages),
        commands=[CommandRun("os-release", 0, 200), CommandRun(fmt, 0, 9000)],
    )
    told = {"release": release, "data": data, "kernel_source": "linux", **matching}
    if named_sources is not None:  # a record from before 2026-12-29 has none
        told["named_sources"] = list(named_sources)
    return login.record() | {"matching": told}


def windows(
    host: str = ONE,
    judged: Iterable[Mapping[str, Any]] = (),
    *,
    build: int = 20348,
    updates: bool = True,
) -> dict[str, Any]:
    return {
        "host": host,
        "port": 22,
        "status": "ok",
        "platform": "windows",
        "windows": {"build": build},
        "matching": {
            "release": "windows:server-2022",
            "data": True,
            "updates": {"checked": updates},
            "programs": {"checked": True, "judged": list(judged)},
        },
    }


class Lab:
    """Scans of a made-up network, and their reports."""

    def __init__(self, tmp_path: Path) -> None:
        self.store = EngagementStore(tmp_path / "e.sqlite")

    def scan(
        self,
        findings: Iterable[Finding],
        ssh: Iterable[dict[str, Any]] = (),
        hosts: Iterable[Host] = (),
        runs: Sequence[CheckRun] = (),
        **info: Any,
    ) -> str:
        scan = self.store.create_scan(
            engagement_id="E", engagement_sha256="a" * 64, operator="o", engine="nmap"
        )
        items, records = list(findings), list(ssh)
        given = {host.address: host for host in hosts}
        for address in {f.host for f in items} | {str(r["host"]) for r in records} | set(given):
            self.store.save_host(scan, given.get(address, Host(address=address)))
        for record in records:
            self.store.save_ssh_host(scan, str(record["host"]), record)
        self.store.save_findings(scan, items)
        if runs:
            self.store.save_check_runs(scan, list(runs))
        if info:
            self.store.update_scan_info(scan, **info)
        self.store.set_scan_status(scan, "completed")
        return scan

    def report(self, scan: str, lang: Lang = "en", old: str | None = None) -> ReportData:
        compared = None
        if old is not None:
            before = ScanSnapshot.from_store(self.store, old)
            compared = diff_scans(before, ScanSnapshot.from_store(self.store, scan))
        return build_report(self.store, scan, lang=lang, plugins=PLUGINS, now=NOW, diff=compared)

    def actions(
        self,
        findings: Iterable[Finding],
        ssh: Iterable[dict[str, Any]] = (),
        hosts: Iterable[Host] = (),
        lang: Lang = "en",
    ) -> ActionList:
        return build_actions(self.report(self.scan(findings, ssh, hosts), lang))


@pytest.fixture
def lab(tmp_path: Path) -> Iterable[Lab]:
    made = Lab(tmp_path)
    yield made
    made.store.close()


def rows(actions: ActionList) -> dict[str, list[tuple[str, str]]]:
    """What each action tells which host: key -> (host, advice)."""
    return {
        a.key: [(row.host, group.advice) for group in a.groups for row in group.hosts]
        for a in actions.actions
    }


def only(actions: ActionList) -> tuple[Action, Group]:
    """The one action, with its one group."""
    (action,) = actions.actions
    (group,) = action.groups
    return action, group


def handled(actions: ActionList) -> list[str]:
    """Every finding id that has a place, as often as it has one."""
    return [
        *(i for action in actions.actions for i in finding_ids(action)),
        *(i for q in actions.questions for place in q.places for i in place.finding_ids),
        *(item.finding.id for item in (*actions.seen, *actions.kept)),
    ]


# -- every finding has one place --------------------------------------------------------------

OTHERS = (
    package("openssl"),
    reboot(),
    found("ssh-package-no-update", title="Exploited, no update yet: vim (installed 1)"),
    found(
        "ssh-package-upstream-fix",
        title="Fixed by Red Hat, not in Rocky Linux's advisories: gmp (installed 1, Red Hat"
        " fixed in 2)",
    ),
    found("os-eol", title="Ubuntu 18.04 is end-of-life"),
    found("windows-eol", title="Windows Server 2012 R2 is end-of-life"),
    found("windows-kev", port=445, title="CVE-2020-1472 may apply"),
    found("windows-kev-other", port=445),
    found("windows-update-missing", remediation="Install KB5078766 or a later one."),
    found("windows-dotnet-missing", remediation="Install KB5078999."),
    found("windows-openssh-outdated", port=22),
    version_match("f5:nginx", "nginx", "1.20.0", "1.29.3", port=80),
    found(EOL, port=80, component="php:php", title="PHP 7.4 is end-of-life"),
    program(OUTDATED, "putty", "PuTTY 0.70: 9 known flaws (update to 0.83)"),
    program(NO_UPDATE, "7-zip", "7-Zip 20.0: 1 known flaw, no update yet"),
    program(PROGRAM_EOL, "java/8", "Java 8 is out of support"),
    *(found(plugin_id) for plugin_id in (*CONFIG_PLUGIN_IDS, *SETTINGS_PLUGIN_IDS)),
)


@pytest.mark.parametrize("severity", [Severity.HIGH, Severity.INFO])
@pytest.mark.parametrize("lang", ["en", "nb"])
def test_every_check_has_one_place_and_a_name(lab: Lab, lang: Lang, severity: Severity) -> None:
    checks = [
        found(meta.id, port=8000 + n, severity=severity, remediation=meta.remediation)
        for n, meta in enumerate((PLUGINS | WEB).values())
    ]
    findings = [*checks, *(f for f in OTHERS if f.plugin_id not in PLUGINS)]
    actions = lab.actions(findings, lang=lang)
    assert sorted(handled(actions)) == sorted(f.id for f in findings)

    named = [action.name for action in actions.actions]
    assert len(set(named)) == len(named), "two rows with one name"
    for action in actions.actions:
        assert action.name and action.name not in PLUGINS and "{" not in action.name
        assert all(group.advice for group in action.groups), action.key
    # No check has English text in a Norwegian report, whatever its row.
    english = {meta.remediation for meta in (PLUGINS | WEB).values() if meta.remediation}
    if lang == "nb":
        said = {group.advice for action in actions.actions for group in action.groups}
        assert not said & english


def test_the_rows_that_ask_for_nothing_are_known_by_name(lab: Lab) -> None:
    findings = [found(plugin_id, port=80, severity=Severity.INFO) for plugin_id in ONLY_SEEN]
    actions = lab.actions(findings)
    assert not actions.actions and not actions.questions
    assert {item.finding.plugin_id for item in actions.seen} == ONLY_SEEN
    assert PLUGINS.keys() >= ONLY_SEEN, "a check was renamed"
    # The others that say what was seen are about a program, and are asked about or fixed.
    page = render_html(lab.report(lab.scan(findings)))
    assert "No open finding asks for anything to be done." in page
    assert "does not mean that the network is safe" in page


def test_an_open_door_can_be_meant_but_not_an_unfinished_set_up(lab: Lab) -> None:
    asks = next(k for k, m in PLUGINS.items() if m.program and k != "portainer-setup-locked")
    question, locked = (
        found(asks, port=3000, severity=Severity.INFO),
        found("portainer-setup-locked", port=9443, severity=Severity.INFO),
    )
    weak = found(asks, TWO, port=3000, severity=Severity.HIGH)
    actions = lab.actions([question, locked, weak])
    (one,) = actions.questions
    assert [p.finding_ids for p in one.places] == [(question.id,)]
    assert rows(actions).keys() == {"check:portainer-setup-locked", f"check:{asks}"}
    page = render_html(lab.report(lab.scan([question])))
    assert "Is this meant?" in page and question.id in page
    assert "sussus triage accept engagement.yaml FINDING_ID" in page


# -- packages of a distribution ---------------------------------------------------------------


def test_one_command_for_all_the_packages_of_a_host(lab: Lab) -> None:
    findings = [package(f"p{n}", host) for host in (ONE, TWO) for n in range(30)]
    records = [linux(ONE), linux(TWO, fmt="rpm", release="rocky:9")]
    (action,) = lab.actions(findings, records).actions
    assert action.name == "Install the package updates"
    told = {group.hosts[0].host: group for group in action.groups}
    assert told[ONE].command == "apt-get update && apt-get upgrade --with-new-pkgs"
    assert told[TWO].command == "dnf upgrade --security"
    assert not told[ONE].notes and not told[TWO].notes and "restart" not in told[ONE].advice
    assert len(told[ONE].hosts[0].finding_ids) == 30


def test_a_new_kernel_takes_a_restart(lab: Lab) -> None:
    _, group = only(lab.actions([package("vim"), package("linux")], [linux()]))
    assert "restart the host afterwards" in group.advice
    assert "kept back" in " ".join(group.notes)  # apt's own words, when the kernel is on hold
    rpm = [linux(fmt="rpm", release="rocky:9", kernel_source="linux")]
    assert not only(lab.actions([package("linux")], rpm))[1].notes


@pytest.mark.parametrize(
    ("others", "restart_only"),
    [
        ([], True),
        ([package("linux", fixed="3")], True),  # judged by the kernel that runs
        ([package("linux", fixed="4")], False),  # what is installed is too old as well
        ([package("linux", fixed="3"), package("vim")], False),
    ],
)
def test_restart_only(lab: Lab, others: list[Finding], restart_only: bool) -> None:
    pending = reboot(kev=False)
    _, group = only(lab.actions([pending, *others], [linux()]))
    assert bool(group.command) is not restart_only
    assert "restart" in group.advice.lower()
    if restart_only:  # the restart is Low, but the packages have no rating yet
        assert group.hosts[0].places[0].finding_ids[0] == pending.id


def test_a_restart_with_the_epoch_of_an_rpm(lab: Lab) -> None:
    record = linux(fmt="rpm", release="rocky:9", kernel_source="kernel")
    findings = [package("kernel", fixed="5.14.0-611.el9"), reboot(installed="0:5.14.0-611.el9")]
    _, group = only(lab.actions(findings, [record]))
    assert group.advice.startswith("Restart the host.")


def test_a_linux_out_of_support_has_the_command_and_the_project(lab: Lab) -> None:
    ended = found("os-eol", title="Ubuntu 18.04 is end-of-life", severity=Severity.HIGH)
    actions = lab.actions([package("vim"), ended], [linux()])
    told = {a.key: a.groups[0] for a in actions.actions}
    assert "its package sources may have to be changed first" in " ".join(told["packages"].notes)
    assert told["os"].kind == "move" and told["os"].hosts[0].about == "Ubuntu 18.04"


def test_packages_without_an_update_are_named(lab: Lab) -> None:
    none = [
        found("ssh-package-no-update", title=f"Exploited, no update yet: {n} (installed 1)")
        for n in ("vim", "curl", "xz-utils", "bzip2", "tar")
    ]
    _, group = only(lab.actions(none, [linux()]))
    assert group.kind == "follow" and group.hosts[0].about.endswith("and 2 more")


OPENSSH = Service(
    port=22, name="ssh", product="OpenSSH", version="9.6p1 Ubuntu 3ubuntu13", extra_info="Ubuntu"
)


def server_package(version: str) -> Package:
    return Package("openssh-server", version, "amd64", "openssh", version)


def openssh(**values: Any) -> Finding:
    return version_match(
        "openbsd:openssh", "OpenSSH", "9.6p1", "10.7", port=22, severity=Severity.HIGH, **values
    )


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        (None, "packages"),
        (linux(data=False), "packages"),
        (linux(packages=[server_package("1:9.6p1-3ubuntu13")]), ""),
        # In a container: the package is another version.
        (
            linux(packages=[server_package("1:9.2p1-3ubuntu1")]),
            "program:openbsd:openssh",
        ),
        # The stream of the package's module is not known.
        (
            linux(
                packages=[server_package("1:9.6p1-3ubuntu13")],
                unchecked_sources=["openssh", "openssh-server"],
            ),
            "program:openbsd:openssh",
        ),
        # From another repository (EPEL): the distribution's advisories do not name it.
        (
            linux(packages=[server_package("1:9.6p1-3ubuntu13")], named_sources=["linux"]),
            "program:openbsd:openssh",
        ),
        # An older record does not say. Of rpm the release does not tell EPEL from the rest.
        (linux(packages=[server_package("1:9.6p1-3ubuntu13")], named_sources=None), ""),
        (
            linux(packages=[server_package("9.6p1-3.el9")], named_sources=None, fmt="rpm"),
            "packages",
        ),
    ],
)
def test_a_distributions_package_is_never_told_to_get_a_new_number(
    lab: Lab, record: dict[str, Any] | None, expected: str
) -> None:
    host = Host(address=ONE, services=(OPENSSH,))
    actions = lab.actions([openssh()], [record] if record else [], [host])
    if not expected:
        assert not actions.actions and not actions.seen and len(actions.kept) == 1
        return
    action, group = only(actions)
    assert action.key == expected
    if expected == "packages":
        assert not group.command
        assert group.advice.startswith("Check that the distribution's updates are installed.")


def test_a_host_with_many_packages_and_matches(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    """300 hosts with 1,500 packages each took 75 seconds, when every match read them all."""
    read: list[str] = []
    stem = steps._stem

    def counted(name: str) -> str:
        read.append(name)
        return stem(name)

    monkeypatch.setattr(steps, "_stem", counted)
    packages = [
        server_package("1:9.6p1-3ubuntu13"),
        *(Package(f"p{n}", "1", "amd64", f"p{n}", "1") for n in range(200)),
    ]
    matches = [openssh(cve=(f"CVE-2026-{n}",)) for n in range(40)]
    host = Host(address=ONE, services=(OPENSSH,))
    actions = lab.actions(matches, [linux(packages=packages)], [host])
    assert len(actions.kept) == 40 and len(read) == 2 * len(packages)


def test_an_older_login_does_not_say_whose_package_a_match_is_about(lab: Lab) -> None:
    """The match has a sentence of its own, and lends the missing updates no urgency."""
    host = Host(address=ONE, services=(OPENSSH,))
    record = linux(packages=[server_package("9.6p1-3.el9")], named_sources=None, fmt="rpm")
    curl = package("curl", severity=Severity.LOW)
    (action,) = lab.actions([openssh(kev=True), curl], [record], [host]).actions
    assert [(g.severity, g.exploited, bool(g.command)) for g in action.groups] == [
        (Severity.HIGH, True, False),
        (Severity.LOW, False, True),
    ]
    assert action.groups[0].advice.startswith("Check that the distribution's updates are")


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_a_package_that_is_kept_up_to_date_is_told_of(lab: Lab, lang: Lang) -> None:
    """The summary counts it as exploited: the list and its article say why it is not there."""
    record = linux(packages=[server_package("1:9.6p1-3ubuntu13")])
    host = Host(address=ONE, services=(OPENSSH,))
    match = openssh(kev=True)
    report = lab.report(lab.scan([match], [record], [host]), lang)
    page = re.sub(r"\s+", " ", render_html(report))
    article = page.partition(f'id="f-{match.id}"')[2].partition("</article>")[0]
    if lang == "en":
        assert f"packages that the distribution keeps up to date: 1 ({ONE})." in page
        assert "Not in the list of actions: this program is a package of" in article
    else:
        assert f"pakker som distribusjonen holder oppdatert: 1 ({ONE})." in page
        assert "Ikke med i tiltakslisten: dette programmet er en pakke fra" in article
    record = report_to_dict(report)["action_list"]
    assert record["kept_by_distribution_finding_ids"] == [match.id]


OS_EOL = found("os-eol", title="Ubuntu 24.04 is end-of-life")


@pytest.mark.parametrize("data", [True, False])
def test_after_the_end_of_support_nobody_keeps_the_package(lab: Lab, data: bool) -> None:
    """Nor does it help to look for the updates when the release has no advisories at all."""
    record = linux(packages=[server_package("1:9.6p1-3ubuntu13")], data=data)
    host = Host(address=ONE, services=(OPENSSH,))
    action, group = only(lab.actions([openssh(), OS_EOL], [record], [host]))
    assert action.key == "os" and len(finding_ids(action)) == 2
    assert group.hosts[0].about == "Ubuntu 24.04" and not group.notes


def test_an_end_of_support_that_a_decision_accepts(lab: Lab) -> None:
    """The findings about the host's own packages are open. They name the release, not PHP."""
    host = Host(address=ONE, services=(OPENSSH,))
    php = found(EOL, port=22, component="openbsd:openssh", title="OpenSSH 9.6p1 is end-of-life")
    record = linux(packages=[server_package("1:9.6p1-3ubuntu13")], data=False)
    scan = lab.scan([openssh(), php, OS_EOL], [record], [host])
    lab.store.set_triage(
        TriageRecord(OS_EOL.id, "accepted_risk", "replaced in March", None, "o", NOW.isoformat())
    )
    action, group = only(build_actions(lab.report(scan)))
    assert action.key == "os" and group.hosts[0].about == "Ubuntu 24.04"
    assert "A decision accepts that the support has ended." in group.notes[0]


def test_an_alpine_kernel_takes_a_restart(lab: Lab) -> None:
    """Sussus does not see which of Alpine's kernels runs, and has no finding for the restart."""
    record = linux(fmt="apk", release="alpine:3.20", kernel_source="")
    _, group = only(lab.actions([package("linux-lts"), package("openssl")], [record]))
    assert group.command == "apk upgrade" and "restart the host" in group.advice
    _, group = only(lab.actions([package("linux-pam")], [record]))
    assert "restart" not in group.advice


def test_a_version_that_could_not_be_compared_is_no_missing_update(lab: Lab) -> None:
    title = "Security update status unknown: {} (version not comparable)"
    unknown = [found(PACKAGE, title=title.format(name), via="ssh:dpkg") for name in ("foo", "bar")]
    report = lab.report(lab.scan(unknown, [linux()]))
    _, group = only(build_actions(report))
    assert (group.kind, group.command) == ("find", "")
    assert group.advice.startswith("Compare these packages with the distribution's advisories.")
    assert set(group.hosts[0].about.split(", ")) == {"foo", "bar"}
    page = render_html(report)
    assert "lack security updates" not in page and "apt-get" not in page
    (action,) = lab.actions([*unknown, package("vim")], [linux()]).actions
    assert sorted((g.kind, g.command[:7]) for g in action.groups) == [
        ("find", ""),
        ("update", "apt-get"),
    ]


# -- Windows ----------------------------------------------------------------------------------

LACKS = found("windows-update-missing", remediation="Install KB5078766, or a later one.")
WAITS = found("windows-update-missing", remediation="An update waits for a restart: do that.")
DOTNET = found("windows-dotnet-missing", remediation="Install KB5078999, or a later one.")
GUESS = found("windows-kev", port=445, confidence=Confidence.POSSIBLE, kev=True)
ETERNAL = found("smb-ms17-010", port=445, severity=Severity.CRITICAL, kev=True)
WINDOWS_EOL = found("windows-eol", title="Windows Server 2012 R2 is end-of-life")


@pytest.mark.parametrize(
    ("findings", "record", "advice"),
    [
        ([LACKS, DOTNET, ETERNAL], windows(), "at least KB5078766 and KB5078999, and restart."),
        ([WAITS], windows(), "Restart the host: an update is installed and waits for it."),
        ([WAITS, DOTNET], windows(), "at least KB5078999"),
        ([WAITS, ETERNAL], windows(), "Install the current Windows updates, and restart."),
        ([GUESS], None, "It cannot be seen from the network."),
        ([GUESS], windows(updates=False), "It cannot be seen from the network."),
        ([GUESS], windows(), "Sussus could not tell whether the host has the update"),
        ([ETERNAL], None, "Install the current Windows updates, and restart."),
        ([ETERNAL, WINDOWS_EOL], None, "Support for this Windows has ended."),
    ],
)
def test_windows_updates(
    lab: Lab, findings: list[Finding], record: dict[str, Any] | None, advice: str
) -> None:
    actions = lab.actions(findings, [record] if record else [])
    (action,) = [a for a in actions.actions if a.key == "windows-updates"]
    (group,) = action.groups
    assert advice in group.advice
    assert group.check_first is (findings == [GUESS])
    assert len(group.hosts[0].places) == 1 and group.hosts[0].places[0].label == ONE


def test_a_flaw_that_takes_more_than_the_update(lab: Lab) -> None:
    """PrintNightmare on a host that has its update, and lacks another one."""
    _, advice = NEEDS_MORE["CVE-2021-34527"]
    more = GUESS.model_copy(update={"id": "b" * 20, "remediation": advice})
    (action,) = lab.actions([LACKS, more], [windows()]).actions
    assert {g.advice for g in action.groups} == {
        "Install the current Windows updates, at least KB5078766, and restart.",
        "The updates alone do not settle this: the finding says what else to look at.",
    }
    _, group = only(lab.actions([more], [windows()]))
    assert group.advice.startswith("The updates alone do not settle this")
    # The summary of the guesses has the advice for each of its flaws, one after the other.
    _, relay = NEEDS_MORE["CVE-2021-36942"]
    both = more.model_copy(update={"remediation": f"{advice} {relay}"})
    _, group = only(lab.actions([both], [windows()]))
    assert group.advice.startswith("The updates alone do not settle this")
    some = more.model_copy(update={"remediation": f"{advice} Install the updates."})
    _, group = only(lab.actions([some], [windows()]))
    assert "could not tell whether the host has the update" in group.advice


def test_a_guess_that_needs_a_setting_has_a_line_of_its_own_in_the_file(lab: Lab) -> None:
    """The columns that tell the lines apart from one file to the next."""
    _, advice = NEEDS_MORE["CVE-2021-34527"]
    more = GUESS.model_copy(update={"id": "b" * 20, "remediation": advice})
    for others in ([LACKS], [GUESS], [LACKS, WINDOWS_EOL]):
        report = lab.report(lab.scan([more, *others], [windows()]))
        lines = list(csv.DictReader(io.StringIO(to_actions_csv(report))))
        columns = ("action", "host", "place", "line", "kind")
        assert len({tuple(line[c] for c in columns) for line in lines}) == len(lines) > 1


def test_a_windows_out_of_support_that_waits_for_a_restart(lab: Lab) -> None:
    waits = WAITS.model_copy(
        update={"remediation": f"{WAITS.remediation} Support for this Windows has ended."}
    )
    actions = lab.actions([waits, WINDOWS_EOL], [windows()])
    (group,) = next(a.groups for a in actions.actions if a.key == "windows-updates")
    assert group.advice.startswith("Restart the host: an update is installed and waits for it. S")
    assert "Support for this Windows has ended." in group.advice


def test_the_openssh_that_windows_updates_and_the_one_that_it_does_not(lab: Lab) -> None:
    said = "Install the current Windows updates, and restart the host."
    replaced = "A server from the port (github.com/PowerShell/Win32-OpenSSH) is not updated."
    own = found("windows-openssh-outdated", ONE, port=22, remediation=said)
    other = found("windows-openssh-outdated", TWO, port=22, remediation=replaced)
    either = found(
        "windows-openssh-outdated",
        THREE,
        port=22,
        remediation=f"{said} {replaced}",
        confidence=Confidence.POSSIBLE,
    )
    told = rows(lab.actions([own, other, either], [windows(ONE), windows(TWO)]))
    assert [host for host, _ in told["windows-updates"]] == [ONE]
    assert dict(told["program:openssh-windows"])[TWO].startswith("Install the newest release from")
    assert "10.20.0.12" in dict(told["program:openssh-windows"])


def test_one_setting_that_the_network_and_the_login_showed(lab: Lab) -> None:
    network = found("smbv1-enabled", port=445, remediation="Turn it off somehow.")
    login = found(
        "windows-smb1-on",
        title="SMBv1 server is turned on",
        via="ssh:windows",
        remediation="Set-SmbServerConfiguration",
    )
    elsewhere = found("smbv1-enabled", TWO, port=445, remediation="Turn it off somehow.")
    (action,) = lab.actions([network, login, elsewhere]).actions
    # The network's name: the server on the other host can be a NAS.
    assert (action.key, action.name) == ("check:windows-smb1-on", "SMB server accepts SMBv1")
    told = {row.host: group.advice for group in action.groups for row in group.hosts}
    assert told[TWO] != told[ONE] and "Set-SmbServerConfiguration" not in told[TWO]
    assert len(told) == 2 and sum(len(g.hosts) for g in action.groups) == 2
    for findings, names in (
        ([elsewhere], {"en": "SMB server accepts SMBv1", "nb": "SMB-server godtar SMBv1"}),
        (
            [login],
            {"en": "SMBv1 server is turned on", "nb": "Windows' fildeling har SMBv1 slått på"},
        ),
    ):
        scan = lab.scan(findings)
        for lang in ("en", "nb"):
            assert only(build_actions(lab.report(scan, lang)))[0].name == names[lang]


# -- programs ---------------------------------------------------------------------------------


def judged(program_id: str, line: str, version: str, **values: Any) -> dict[str, Any]:
    return {"program": program_id, "line": line, "versions": [version], **values}


def test_the_list_decides_when_the_port_shows_the_same_program(lab: Lab) -> None:
    listed = program(OUTDATED, "tomcat/9.0", "Apache Tomcat 9.0.30: 40 flaws (update to 9.0.125)")
    port = version_match("apache:tomcat", "Apache Tomcat", "9.0.30", "> 11.0.29", port=8080)
    ports = {"8080": {"version": "9.0.30", "listed": True}}
    record = windows(judged=[judged("tomcat", "9.0", "9.0.30", ports=ports)])
    action, group = only(lab.actions([listed, port], [record]))
    assert (action.key, action.name) == ("program:tomcat", "Update Apache Tomcat")
    assert group.advice == "Update to 9.0.125 or later."
    assert [p.label for p in group.hosts[0].places] == [ONE, f"{ONE}:8080"]


def test_a_port_with_another_version_has_its_own_advice(lab: Lab) -> None:
    listed = program(OUTDATED, "tomcat/9.0", "Apache Tomcat 9.0.30: 40 flaws (update to 9.0.125)")
    port = version_match("apache:tomcat", "Apache Tomcat", "10.1.1", "10.1.60", port=8080)
    ports = {"8080": {"version": "10.1.1", "listed": False}}
    record = windows(judged=[judged("tomcat", "9.0", "9.0.30", ports=ports)])
    (action,) = lab.actions([listed, port], [record]).actions
    # One host in two groups: which of its servers is told what.
    assert {(g.advice, g.hosts[0].places[0].label, g.hosts[0].about) for g in action.groups} == {
        ("Update to 9.0.125 or later.", ONE, "9.0"),
        ("Update to 10.1.60 or later.", f"{ONE}:8080", ""),
    }


JAVA_FIX = program(OUTDATED, "java/17", "Java (JDK) 17.0.9: 30 flaws (update to 17.0.21.1)")
JAVA_EOL = program(
    PROGRAM_EOL,
    "java/17",
    "Java 17 is out of support",
    "Upgrade to Java (JDK) 21 or later, or remove the program.",
    severity=Severity.HIGH,
)


def test_this_weeks_fix_and_then_the_project(lab: Lab) -> None:
    (action,) = lab.actions([JAVA_FIX, JAVA_EOL], [windows()]).actions
    assert [(g.kind, g.advice) for g in action.groups] == [
        ("update", "Update to 17.0.21.1 or later."),
        (
            "move",
            "Ordinary support for the installed version has ended: move on to 21 or later, or"
            " remove the program.",
        ),
    ]
    assert action.name == "Update Java (JDK)"


def test_an_old_runtime_beside_a_new_one_is_what_is_left_to_remove(lab: Lab) -> None:
    """Else the reader finds the new one on the host, and takes the row as done."""
    lines = [
        judged("java", "17", "17.0.9", support="paid"),
        judged("java", "21", "21.0.13.1", support="supported"),
        judged("java", "24", "24.0.1", support="ended"),
        judged("java", "8", "8.0.1", support="supported"),
    ]
    (action,) = lab.actions([JAVA_FIX, JAVA_EOL], [windows(judged=lines)]).actions
    fix, move = action.groups
    assert fix.advice == "Update to 17.0.21.1 or later."
    assert move.kind == "move" and move.advice == (
        "Remove this version when nothing needs it any more: its ordinary support has ended, and"
        " version 21 is installed too."
    )
    assert [(g.hosts[0].about, g.hosts[0].line) for g in action.groups] == [("17", "17")] * 2

    def told(*lines: dict[str, Any], of: Finding = JAVA_EOL) -> str:
        _, group = only(lab.actions([of], [windows(judged=lines)]))
        return group.advice

    # The newest of them, whatever the order; and an older one is nothing to stay on.
    old, *newer, older = lines
    newest = judged("java", "25", "25.0.9", support="supported")
    assert "and version 25 is installed" in told(old, newest, *newer)
    assert "and version 25 is installed" in told(old, *newer, newest)
    assert "move on to 21" in told(old, older)
    # What Windows' list shows of a server does not say that the old one is unused.
    database = program(
        PROGRAM_EOL,
        "postgresql/14",
        "PostgreSQL 14 is out of support",
        "Upgrade to PostgreSQL 15 or later, or remove the program.",
    )
    servers = [
        judged("postgresql", "14", "14.25", support="ended"),
        judged("postgresql", "17", "17.11", support="supported"),
    ]
    assert "move on to 15" in told(*servers, of=database)
    # Java 8 is a program of its own in the table, and Java all the same.
    eight = program(
        PROGRAM_EOL,
        "java-8/8",
        "Java 8 Update 202 is out of support",
        "Upgrade to Java 21 or later, or remove the program.",
    )
    assert "and version 25 is installed" in told(judged("java-8", "8", "8.0.202"), newest, of=eight)
    assert "move on to 21" in told(judged("java-8", "8", "8.0.202"), of=eight)
    # A scan from before 2026-12-30 has the program's former name: 21 is no release of line 8.
    former = eight.model_copy(
        update={"remediation": "Upgrade to Java 8 21 or later, or remove the program."}
    )
    flaws = program(OUTDATED, "java-8/8", "Java 8 8 Update 202: 9 flaws (update to 8 Update 513)")
    there = [windows(judged=[judged("java-8", "8", "8.0.202")])]
    (action,) = lab.actions([flaws, former], there).actions
    update, further = (group.advice for group in action.groups)
    assert update == "Update to 8 Update 513 or later."
    assert "move on to 21 or later" in further


def test_a_runtime_whose_flaws_only_a_later_line_fixes(lab: Lab) -> None:
    """Python 3.12 still has support, but its last installer for Windows came out before the
    fixes: 3.14 is installed beside it, and changes nothing for what runs on 3.12."""
    fix = program(OUTDATED, "python/3.12", "Python 3.12.10: 21 known flaws (update to 3.14.7)")

    def told(*others: dict[str, Any], of: Finding = fix) -> str:
        lines = [judged("python", "3.12", "3.12.10", support="supported"), *others]
        _, group = only(lab.actions([of], [windows(judged=lines)]))
        assert group.kind == "update"
        return group.advice

    beside = (
        "Update to 3.14.7 or later. Then remove the old version: a new one is installed beside it."
    )
    assert told() == beside
    # A newer line that has the flaws too is no reason to remove the old one.
    assert told(judged("python", "3.13", "3.13.5", support="supported")) == beside
    assert told(judged("python", "3.14", "3.14.7", support="supported")) == (
        "Remove this version when nothing needs it any more: its flaws are fixed only in later"
        " version lines, and version 3.14 is installed too."
    )
    # The fix is on the line itself.
    own = program(OUTDATED, "python/3.12", "Python 3.12.10: 21 known flaws (update to 3.12.13)")
    newer = judged("python", "3.14", "3.14.7", support="supported")
    assert told(newer, of=own) == "Update to 3.12.13 or later."


DOTNET_FIX = program(
    OUTDATED, "dotnet/8.0", ".NET 8.0.20: 14 known flaws (update to 10.0.16)", kev=True
)
DOTNET_EOL = program(
    PROGRAM_EOL,
    "dotnet/8.0",
    ".NET 8.0.20 is out of support",
    "Upgrade to .NET 10 or later, or remove the program. A program made for .NET 8.0 may have to"
    " be changed first. Until then, install 8.0.34, the last release of that line.",
    severity=Severity.HIGH,
)


def test_a_net_that_a_program_needs_gets_the_last_release_of_its_line(lab: Lab) -> None:
    """The next line is installed beside it, and leaves the flaws where they are."""
    one = judged("dotnet", "8.0", "8.0.20", last_of_line="8.0.34")
    (action,) = lab.actions([DOTNET_FIX, DOTNET_EOL], [windows(judged=[one])]).actions
    install = "Install 8.0.34 until you have moved on: it is the last release of that version line."
    assert [(g.kind, g.exploited) for g in action.groups] == [("update", True), ("move", False)]
    assert action.groups[0].advice == install and "move on to 10 or" in action.groups[1].advice
    _, group = only(lab.actions([DOTNET_EOL], [windows(judged=[one])]))
    assert group.kind == "move" and group.advice.endswith(install)
    some = one | {"last_of_line_exploited": 1}
    (action,) = lab.actions([DOTNET_FIX, DOTNET_EOL], [windows(judged=[some])]).actions
    assert "That release can still have flaws that are used in attacks" in action.groups[0].advice

    # The last release is there already.
    last = judged("dotnet", "8.0", "8.0.34", last_of_line="")
    _, group = only(lab.actions([DOTNET_FIX, DOTNET_EOL], [windows(judged=[last])]))
    assert group.advice.startswith("Update to 10.0.16 or later. Then remove the old version")
    new = judged("dotnet", "10.0", "10.0.16", support="supported")
    _, group = only(lab.actions([DOTNET_FIX, DOTNET_EOL], [windows(judged=[last, new])]))
    assert group.kind == "move" and "version 10.0 is installed too" in group.advice
    assert group.hosts[0].about == "8.0"

    # A login's record from before 2026-12-30 does not say: the finding's advice does.
    older = judged("dotnet", "8.0", "8.0.20")
    (action,) = lab.actions([DOTNET_FIX, DOTNET_EOL], [windows(judged=[older, new])]).actions
    assert [(g.kind, g.exploited) for g in action.groups] == [("update", True), ("move", False)]
    can = "That release can still have flaws that are used in attacks"
    assert action.groups[0].advice.startswith(install) and can in action.groups[0].advice


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_an_accepted_end_of_support_does_not_change_the_fix(lab: Lab, lang: Lang) -> None:
    """The program that needs .NET 8 needs it as much when somebody has accepted that."""
    one = judged("dotnet", "8.0", "8.0.20", last_of_line="8.0.34", support="ended")
    new = judged("dotnet", "10.0", "10.0.16", support="supported")
    for lines in ([one], [one, new]):
        scan = lab.scan([DOTNET_FIX, DOTNET_EOL], [windows(judged=lines)])
        lab.store.set_triage(
            TriageRecord(DOTNET_EOL.id, "accepted_risk", "needs it", None, "o", NOW.isoformat())
        )
        _, group = only(build_actions(lab.report(scan, lang)))
        assert group.kind == "update" and "8.0.34" in group.advice
        assert "10.0" not in group.advice


def test_the_table_of_programs_says_what_the_list_says(lab: Lab) -> None:
    """They stood in one report, and one of them said 10.0.16."""
    net = judged("dotnet", "8.0", "8.0.20", last_of_line="8.0.34", support="ended", outdated=True)
    net |= {"name": ".NET", "affected": 14, "advice": {"version": "10.0.16"}}
    chrome = judged("chrome", "", "109.0.5414.120", name="Google Chrome", outdated=True)
    chrome |= {"affected": 9, "advice": {"version": "159.0.8154.112"}}
    seven = judged("7-zip", "", "20.0", name="7-Zip", outdated=True, affected=1)
    seven |= {"advice": {"version": "26.02"}}
    six = net | judged("dotnet", "6.0", "6.0.20", last_of_line="6.0.36")
    also = [
        program(plugin_id, "dotnet/6.0", title)
        for plugin_id, title in (
            (OUTDATED, ".NET 6.0.20: 30 known flaws (update to 10.0.16)"),
            (PROGRAM_EOL, ".NET 6.0.20 is out of support"),
        )
    ]
    port = version_match("mozilla:firefox", "Firefox", "100.0", "162.0.1", port=80)
    accepted = program(OUTDATED, "7-zip", "7-Zip 20.0: 1 known flaw (update to 26.02)")
    findings = [DOTNET_FIX, DOTNET_EOL, program(OUTDATED, "chrome", CHROME), accepted, port]
    findings += also
    record = windows(judged=[net, six, chrome, seven], build=9600)
    record["programs"] = program_list([("Google Chrome", "109.0.5414.120")]).record()
    scan = lab.scan(findings, [record])
    for f in (accepted, *also):
        lab.store.set_triage(
            TriageRecord(f.id, "accepted_risk", "so be it", None, "o", NOW.isoformat())
        )
    report = lab.report(scan)
    told = told_of_programs(build_actions(report))
    assert {place[1:] for place in told} == {("dotnet", "8.0"), ("chrome", "")}
    (_, under) = render_html(report).split(f'id="installed-{ONE}"')
    under = under.partition("</table>")[0]
    assert "Install 8.0.34 until you have moved on" in under and "10.0.16" not in under
    assert "Version 109 is the last one for this Windows" in under and "159.0" not in under
    # Nothing in the list: they were accepted.
    assert "Update to 26.02." in under and "Install 6.0.36 until you have moved on" in under


def test_a_version_line_that_is_gone_changes_no_other_row(lab: Lab) -> None:
    ended = [
        program(
            PROGRAM_EOL,
            f"dotnet/{line}",
            f".NET {line}.1 is out of support",
            "Upgrade to .NET 10 or later, or remove the program.",
        )
        for line in ("6.0", "8.0")
    ]
    lines = [judged("dotnet", line, f"{line}.1", support="ended") for line in ("6.0", "8.0")]

    def told(n: int) -> list[tuple[str, str]]:
        report = lab.report(lab.scan(ended[n:], [windows(judged=lines[n:])]))
        table = csv.DictReader(io.StringIO(to_actions_csv(report)))
        return sorted((line["line"], line["kind"]) for line in table)

    assert told(0) == [("6.0", "move"), ("8.0", "move")] and told(1) == [("8.0", "move")]


def test_the_kind_of_processor_that_is_old_is_named(lab: Lab) -> None:
    fix = program(OUTDATED, "dotnet/10.0", ".NET 10.0.4 (x86): 14 flaws (update to 10.0.16)")
    one = judged("dotnet", "10.0", "10.0.4", old_processors=["x86"])
    _, group = only(lab.actions([fix], [windows(judged=[one])]))
    assert group.hosts[0].about == "x86"
    # Told of the last release of its line, the kinds that are older than that one.
    one = judged("dotnet", "8.0", "8.0.20", last_of_line="8.0.34", old_processors=["x64", "x86"])
    one |= {"last_of_line_processors": ["x86"]}
    (action,) = lab.actions([DOTNET_FIX, DOTNET_EOL], [windows(judged=[one])]).actions
    assert [(g.kind, g.hosts[0].about) for g in action.groups] == [
        ("update", "x86"),
        ("move", "x64 + x86"),
    ]


@pytest.mark.parametrize(
    ("one", "said"),
    [
        ({"advice": {"version": "2.6.24", "left": 0, "exploited": 0}}, ""),
        ({"advice": {"version": "2.6.24", "left": 3, "exploited": 0}}, "has known flaws too"),
        (
            {"exploited": 2, "advice": {"version": "2.6.24", "left": 1, "exploited": 1}},
            "flaws that are used in attacks: limit who",
        ),
        (
            {
                "exploited": 2,
                "advice": {
                    "version": "2.6.24",
                    "left": 1,
                    "exploited": 1,
                    "then": {"version": "2.7.10", "without": 1, "exploited": 1},
                },
            },
            "2.7.10 does not have them: move on to it.",
        ),
        # The later release has one of the two that are left.
        (
            {
                "exploited": 2,
                "advice": {
                    "version": "2.6.24",
                    "left": 2,
                    "exploited": 0,
                    "then": {"version": "2.7.10", "without": 1, "exploited": 1},
                },
            },
            "flaws that are used in attacks: limit who",
        ),
        # The advice of a finding made after the scan is another one.
        ({"advice": {"version": "2.6.23", "left": 3, "exploited": 0}}, ""),
    ],
)
def test_flaws_that_the_update_leaves(lab: Lab, one: dict[str, Any], said: str) -> None:
    fix = program(OUTDATED, "openvpn/2.6", "OpenVPN 2.6.8: 2 known flaws (update to 2.6.24)")
    record = windows(judged=[judged("openvpn", "2.6", "2.6.8", **one)])
    _, group = only(lab.actions([fix], [record]))
    told = group.advice.removeprefix("Update to 2.6.24 or later.")
    assert told != group.advice and (said in told if said else not told)


def test_a_fix_on_a_supported_line_leaves_no_project(lab: Lab) -> None:
    fix = program(OUTDATED, "postgresql/14", "PostgreSQL 14.10: 9 flaws (update to 15.20)")
    ended = program(
        PROGRAM_EOL,
        "postgresql/14",
        "PostgreSQL 14 is out of support",
        "Upgrade to PostgreSQL 15 or later, or remove the program.",
    )
    _, group = only(lab.actions([fix, ended], [windows()]))
    assert group.advice == "Update to 15.20 or later."
    assert len(group.hosts[0].finding_ids) == 2


def test_two_versions_of_one_program_say_which_is_which(lab: Lab) -> None:
    findings = [
        program(OUTDATED, "sql-server/2019 GDR", "SQL Server 2019: 9 (update to 15.0.2220.5)"),
        program(OUTDATED, "sql-server/2022 CU", "SQL Server 2022: 9 (update to 16.0.4335.5)"),
    ]
    (action,) = lab.actions(findings, [windows()]).actions
    assert {(g.advice, g.hosts[0].about) for g in action.groups} == {
        ("Update to 15.0.2220.5 or later.", "2019 GDR"),
        ("Update to 16.0.4335.5 or later.", "2022 CU"),
    }


@pytest.mark.parametrize(
    ("one", "advice"),
    [
        ({"exploited": 2, "advice": {"version": "26.01", "exploited": 2}}, "26.01"),
        ({"exploited": 2, "later": {"version": "27.00", "exploited": 2}}, "27.00"),
        ({"exploited": 2, "advice": {"version": "26.01", "exploited": 0}}, "No release fixes it"),
        ({}, "No release fixes it"),
        (
            {
                "exploited": 3,
                "advice": {"version": "26.01", "exploited": 1},
                "later": {"version": "27.00", "exploited": 2},
            },
            "Install 27.00: it does not have 2 of the 3 flaws that are used in attacks. No release",
        ),
    ],
)
def test_flaws_without_a_release_that_fixes_them(
    lab: Lab, one: dict[str, Any], advice: str
) -> None:
    none = program(NO_UPDATE, "7-zip", "7-Zip 20.0: 3 known flaws, no update yet")
    record = windows(judged=[judged("7-zip", "", "20.0", **one)])
    action, group = only(lab.actions([none], [record]))
    assert advice.lower() in group.advice.lower()
    assert action.name == "Follow up 7-Zip" and group.kind == "follow"


CHROME = "Google Chrome 150.0: 9 known flaws (update to 159.0.8154.112)"


def test_what_updates_itself_is_last_until_a_flaw_is_exploited(lab: Lab) -> None:
    quiet = [
        program(OUTDATED, "chrome", CHROME, host=host, severity=Severity.CRITICAL)
        for host in (ONE, TWO)
    ]
    firefox = program(OUTDATED, "firefox", "Mozilla Firefox 160: 2 flaws (update to 162.0.1)")
    low = found("ssh-weak-mac", port=22, severity=Severity.LOW)
    actions = lab.actions([*quiet, firefox, low], [windows(ONE), windows(TWO)])
    assert [a.key for a in actions.actions] == ["ssh-algorithms", "self-updating"]
    abouts = {row.host: row.about for g in actions.actions[1].groups for row in g.hosts}
    assert abouts[ONE] == "Google Chrome 159.0.8154.112, Mozilla Firefox 162.0.1"

    used = program(OUTDATED, "chrome", CHROME, host=THREE, kev=True)
    actions = lab.actions([*quiet, used, firefox], [windows(ONE), windows(TWO), windows(THREE)])
    assert [a.key for a in actions.actions] == ["program:chrome", "self-updating"]
    assert set(actions.actions[0].hosts) == {ONE, TWO, THREE}


def test_a_browser_that_is_out_of_support_does_not_update_itself(lab: Lab) -> None:
    ended = program(
        PROGRAM_EOL,
        "firefox/128",
        "Mozilla Firefox ESR 128 is out of support",
        "Upgrade to Mozilla Firefox ESR 140 or later, or remove the program.",
    )
    action, group = only(lab.actions([ended], [windows()]))
    assert action.key == "program:firefox" and group.kind == "move"


@pytest.mark.parametrize("key", ["chrome", "edge", "webview2"])
def test_the_last_browser_for_an_old_windows(lab: Lab, key: str) -> None:
    old = program(OUTDATED, key, f"{key} 109.0: 4000 known flaws (update to 159.0)")
    action, group = only(lab.actions([old], [windows(build=9600)]))
    assert action.key == f"program:{key}" and group.kind == "move"
    assert "Version 109 is the last one for this Windows" in group.advice
    # Below it there is an update to install this week.
    for version, kind in (("109.0.1518.140", "move"), ("100.0.1185.29", "update")):
        record = windows(judged=[judged(key, "", version)], build=9600)
        action, group = only(lab.actions([old], [record]))
        assert group.kind == kind and action.name.startswith("Rep" if kind == "move" else "Upd")
        assert group.advice.startswith("Update to version 109") is (kind == "update")


def test_a_port_never_picks_one_of_two_programs_with_its_name(lab: Lab) -> None:
    listed = program(OUTDATED, "java-8", "Java 8 update 100: 9 flaws (update to 8u491)")
    port = version_match("oracle:jdk", "Java", "17.0.1", "17.0.21", host=TWO, port=8080)
    assert len(lab.actions([listed, port], [windows()]).actions) == 2


def test_nginx_has_two_names_and_one_row(lab: Lab) -> None:
    findings = [
        version_match("f5:nginx", "nginx", "1.20.0", "1.29.3", port=80),
        version_match("igor_sysoev:nginx", "nginx", "1.20.0", "1.29.3", port=80, host=TWO),
        version_match("nginx:nginx", "nginx", "1.20.1", "1.29.3", port=80, host=THREE),
    ]
    action, group = only(lab.actions(findings))
    assert action.key == "program:f5:nginx" and len(group.hosts) == 3


def test_the_same_program_on_a_port_and_in_windows_list_is_one_row(lab: Lab) -> None:
    listed = program(OUTDATED, "postgresql/16", "PostgreSQL 16.1: 9 flaws (update to 16.14)")
    port = version_match("postgresql:postgresql", "PostgreSQL", "16.1", "16.14", TWO, port=5432)
    action, group = only(lab.actions([listed, port], [windows()]))
    assert action.key == "program:postgresql" and len(group.hosts) == 2


def end_of_life(label: str, cycle: str, newest: str, **values: Any) -> Finding:
    return found(
        EOL,
        title=f"{label} {cycle} is end-of-life",
        remediation=f"Upgrade {label} to a supported release cycle, for example {newest}.",
        severity=Severity.HIGH,
        **values,
    )


@pytest.mark.parametrize(
    ("clean", "advices"),
    [
        # The fix is on another line than the one that ended: which are supported is not known.
        (
            "8.1.34",
            [
                "Update to 8.1.34 or later, on a version line that still gets security updates."
                " For example 8.5."
            ],
        ),
        # The last release of the line, and then the project.
        (
            "7.4.33",
            [
                "Update to 7.4.33 or later.",
                "Move to a release that still gets security updates. For example 8.5.",
            ],
        ),
        # No release of the line fixes them.
        ("> 7.4.33", ["Move to a release that still gets security updates. For example 8.5."]),
        ("", ["Move to a release that still gets security updates. For example 8.5."]),
    ],
)
def test_a_program_on_a_port_past_its_end(lab: Lab, clean: str, advices: list[str]) -> None:
    php = version_match("php:php", "PHP", "7.4.3", clean, port=80)
    ended = end_of_life("PHP", "7.4", "8.5", port=80, component="php:php")
    (action,) = lab.actions([php, ended]).actions
    assert [g.advice for g in action.groups] == advices


def test_flaws_that_no_source_names_a_fix_for(lab: Lab) -> None:
    some = version_match("f5:nginx", "nginx", "1.20.0", "1.29.3", port=80)
    unnamed = version_match("f5:nginx", "nginx", "1.20.0", "", port=80, cve=("CVE-2026-2",))
    _, group = only(lab.actions([some, unnamed]))
    assert group.advice == (
        "Update to 1.29.3 or later. For some of the flaws no fixed version is named."
    )
    _, group = only(lab.actions([unnamed]))
    assert group.advice == "No fixed release is named."


@pytest.mark.parametrize("first", ["2.4", "> 2.4"])
def test_later_than_a_version_asks_for_more_than_the_version(lab: Lab, first: str) -> None:
    findings = [
        version_match(
            "a:b", "B", "1.0", clean, port=80, cve=(clean,), epss=0.9 if clean == first else 0.1
        )
        for clean in ("2.4", "> 2.4", "1.9")
    ]
    _, group = only(lab.actions(findings))
    assert "later than 2.4" in group.advice


def test_a_version_that_nobody_read(lab: Lab) -> None:
    seen = found(
        "web-product",
        port=8443,
        title="Fortinet FortiGate recognised",
        severity=Severity.INFO,
        component="fortinet:fortios",
        exploited_versions=("CVE-2024-21762",),
    )
    calm = found("sshd-password-auth", severity=Severity.MEDIUM)
    actions = lab.actions([seen, calm])
    action, group = actions.actions[0], actions.actions[0].groups[0]
    assert action.name == "Find out the version of Fortinet FortiGate"
    assert (group.severity, group.exploited, group.check_first) == (Severity.UNRATED, True, True)


def test_a_scan_that_names_no_product_goes_by_the_place(lab: Lab) -> None:
    old = found(MATCH, port=80, title="CVE-2021-1 in nginx 1.18")
    action, group = only(lab.actions([old]))
    assert action.key == f"program:{ONE}:80"
    assert action.name == f"Update the service on {ONE}:80"
    assert group.advice == "See the advice under the finding."


def test_an_older_scan_of_a_port_that_shows_two_products(lab: Lab) -> None:
    """Apache with PHP: a finding of that time has no product of its own."""
    both = Service(
        port=80,
        product="Apache httpd",
        cpe23=(
            "cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*",
            "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        ),
    )
    flaw = found(MATCH, port=80, title="CVE-2021-41773 in Apache httpd 2.4.49", kev=True)
    ended = end_of_life("PHP", "7.4", "8.5", port=80)
    host = Host(address=ONE, services=(both,))

    def says(f: Finding, version: str) -> Finding:
        summary = f"Version detection reports Apache httpd {version}, as far as it goes."
        return f.model_copy(update={"evidence": Evidence(summary=summary)})

    # The evidence names the version that was compared.
    findings = [says(flaw, "2.4.49"), says(ended, "7.4.3")]
    names = {a.key: a.name for a in lab.actions(findings, hosts=[host]).actions}
    assert names == {
        "program:php:php": "Replace PHP with a version that is supported",
        "program:apache:http_server": "Update Apache httpd",  # what the port is named after
    }
    (action,) = lab.actions([says(flaw, "7.4.3")], hosts=[host]).actions
    assert action.name == "Update php"
    # Nmap's line for "Server: Apache/2.4.49" with "X-Powered-By: PHP/7.4.3" gives PHP the version
    # of Apache. What the source lists as affected names the product.
    same = [cpe.replace("7.4.3", "2.4.49") for cpe in both.cpe23]
    twin = Host(address=ONE, services=(both.model_copy(update={"cpe23": tuple(same)}),))
    lists = "2.4.49; NVD lists cpe:2.3:a:apache:http_server:2.4.49 as affected"
    (action,) = lab.actions([says(flaw, lists)], hosts=[twin]).actions
    assert (action.key, action.name) == ("program:apache:http_server", "Update Apache httpd")
    # When it names neither, the flaw stands by its place.
    told = {a.name: a.groups[0] for a in lab.actions([flaw, ended], hosts=[host]).actions}
    service = told[f"Update the service on {ONE}:80"]
    assert (service.advice, service.exploited) == ("See the advice under the finding.", True)
    # The end of support names its own product.
    (php,) = (group for name, group in told.items() if name.startswith("Replace PHP"))
    assert php.kind == "move" and not php.exploited


# -- the SSH server ---------------------------------------------------------------------------


def test_the_weak_algorithms_are_one_action(lab: Lab) -> None:
    findings = [
        found("ssh-weak-cipher", port=22),
        found("ssh-weak-kex", port=22),
        found("ssh-weak-mac", port=22, severity=Severity.LOW),
        found("ssh-weak-mac", port=2222, severity=Severity.LOW),
    ]
    (action,) = lab.actions(findings).actions
    assert [(g.advice, g.hosts[0].places[0].label) for g in action.groups] == [
        (
            "Turn off the weak ciphers, the weak key exchange methods and the weak message"
            " authentication codes (MAC). The findings say what to keep.",
            f"{ONE}:22",
        ),
        (
            "Turn off the weak message authentication codes (MAC). The findings say what to keep.",
            f"{ONE}:2222",
        ),
    ]


# -- order and marks --------------------------------------------------------------------------


def test_a_host_is_marked_by_its_own_findings(lab: Lab) -> None:
    """Urgent on one host of three: the others stand in a group of their own."""
    findings = [
        program(OUTDATED, "putty", "PuTTY 0.70: 9 flaws (update to 0.83)", host=TWO, kev=True),
        program(OUTDATED, "putty", "PuTTY 0.80: 1 flaw (update to 0.83)", host=THREE, epss=0.9),
        program(OUTDATED, "putty", "PuTTY 0.81: 1 flaw (update to 0.83)", host=ONE),
    ]
    (action,) = lab.actions(findings, [windows(ONE), windows(TWO), windows(THREE)]).actions
    assert [(g.exploited, [r.host for r in g.hosts]) for g in action.groups] == [
        (True, [TWO]),
        (False, [ONE, THREE]),  # by address, and 9 is before 12
    ]


def test_unrated_is_not_low(lab: Lab) -> None:
    findings = [reboot(), package("vim", severity=Severity.UNRATED)]
    _, group = only(lab.actions(findings, [linux()]))
    assert group.severity is Severity.UNRATED


def test_a_place_is_named_when_there_is_more_than_one(lab: Lab) -> None:
    redis = [found("redis-no-auth", port=port) for port in (6379, 6380)]
    _, group = only(lab.actions(redis))
    assert [p.label for p in group.hosts[0].places] == [f"{ONE}:6379", f"{ONE}:6380"]
    _, group = only(lab.actions(redis[:1]))
    assert [(p.label, p.full) for p in group.hosts[0].places] == [(ONE, f"{ONE}:6379")]
    assert group.hosts[0].places[0].port == 6379
    # In two groups too: the ports are told different things.
    servers = [
        version_match("f5:nginx", "nginx", version, clean, port=port)
        for port, version, clean in ((80, "1.20.0", "1.29.4"), (8080, "1.24.0", "1.29.3"))
    ]
    (action,) = lab.actions(servers).actions
    assert [g.hosts[0].places[0].label for g in action.groups] == [f"{ONE}:80", f"{ONE}:8080"]
    urls = ("http://a.test/", "http://b.test/app")
    pages = [found("web-csp-missing", port=80, web_target=url) for url in urls]
    _, group = only(lab.actions(pages))
    assert sorted(p.label for p in group.hosts[0].places) == list(urls)


def test_what_is_there_under_a_name_only_has_the_name(lab: Lab) -> None:
    """The host's first name leads to another site, which does not have it."""

    def places(findings: list[Finding], *seen: ProgramSeen) -> list[tuple[str, str]]:
        scan = lab.scan(findings, hosts=[Host(address=ONE, hostnames=("www.a.test",))])
        lab.store.save_programs(scan, seen)
        table = csv.DictReader(io.StringIO(to_actions_csv(lab.report(scan))))
        return [(line["hostname"], line["place"]) for line in table]

    def weak(name: str) -> Finding:
        return found("web-csp-missing", port=80, title=name, hostname=name, sites=(name,))

    # A site that gets the weakness too is a place of its own, and changes no other row.
    wiki = ("wiki.a.test", f"{ONE}:80 (wiki.a.test)")
    assert places([weak("wiki.a.test")]) == [wiki]
    both = places([weak("wiki.a.test"), weak("git.a.test")])
    assert {place for _, place in both} == {wiki[1], f"{ONE}:80 (git.a.test)"}

    # What rests on ``web-product`` has no names of its own: the programs that it saw do.
    def gitea(version: str, port: int = 80) -> Finding:
        match = version_match("gitea:gitea", "Gitea", version, "1.24.6", port=port)
        return match.model_copy(update={"via": "web-product", "hostname": "www.a.test"})

    def at(site: str, version: str, port: int = 80) -> ProgramSeen:
        return ProgramSeen(
            host=ONE,
            port=port,
            site=site,
            program="Gitea",
            product="gitea:gitea",
            version=version,
            status=200,
        )

    old, older = at("wiki.a.test", "1.20.0"), at("git.a.test", "1.19.0")
    assert places([gitea("1.20.0")], old, older) == [wiki]
    assert {place for _, place in places([gitea("1.20.0"), gitea("1.19.0")], old, older)} == {
        wiki[1],
        f"{ONE}:80 (git.a.test)",
    }
    # By its address too, or on another port: nothing to tell apart.
    plain = [("www.a.test", f"{ONE}:80")]
    assert places([gitea("1.20.0")], old, at("", "1.20.0")) == plain
    assert places([gitea("1.20.0")], at("wiki.a.test", "1.20.0", 8080)) == plain

    # Its end of support, whose evidence has the version, and what became known after the scan
    # stand at the same place.
    def ended(version: str) -> Finding:
        about = {"via": "web-product", "component": "gitea:gitea"}
        saw = f"{ONE}:80 reports Gitea {version}; endoflife.date lists it as end-of-life."
        f = end_of_life("Gitea", version[:4], "1.25", port=80)
        return f.model_copy(update=about | {"evidence": Evidence(summary=saw)})

    assert places([gitea("1.20.0"), ended("1.20.0")], old, older) == [wiki]
    assert places([ended("1.20.0")], old, older) == [wiki]
    git = f"{ONE}:80 (git.a.test)"
    four = [ended("1.19.0"), gitea("1.20.0"), gitea("1.19.0"), ended("1.20.0")]
    assert sorted(place for _, place in places(four, old, older)) == [git, wiki[1]]
    # The end of support of the one server is not said of the other.
    two = places([gitea("1.20.0"), ended("1.19.0")], old, older)
    assert sorted(two) == [("git.a.test", git), wiki]
    scan = lab.scan([gitea("1.20.0")], hosts=[Host(address=ONE, hostnames=("www.a.test",))])
    lab.store.save_programs(scan, [old, older])
    flaw = gitea("1.19.0").model_copy(update={"cve": ("CVE-2026-0",), "kev": True})
    since = with_later(lab.report(scan), later(flaw, None), later(gitea("1.20.0"), None))
    rows = list(csv.DictReader(io.StringIO(to_actions_csv(since))))
    assert [row["place"] for row in rows] == [git, wiki[1]]


def test_what_a_login_read_stands_for_the_whole_host(lab: Lab) -> None:
    advice = PLUGINS["smbv1-enabled"].remediation
    network = found("smbv1-enabled", port=445, remediation=advice)
    login = found("windows-smb1-on", port=22, via="ssh:windows", remediation=advice)
    _, group = only(lab.actions([network, login]))
    assert sorted((p.label, p.port) for p in group.hosts[0].places) == [
        (ONE, None),
        (f"{ONE}:445", 445),
    ]


def test_random_reports(lab: Lab) -> None:
    rng = random.Random(20261229)
    kinds = [*PLUGINS, *(f.plugin_id for f in OTHERS)]
    for _ in range(25):
        findings = {}
        for _ in range(rng.randrange(1, 60)):
            host, port = rng.choice((ONE, TWO, THREE)), rng.choice((None, 22, 80, 443))
            values: dict[str, Any] = {
                "severity": rng.choice(list(Severity)),
                "confidence": rng.choice(list(Confidence)),
                "kev": rng.random() < 0.2,
            }
            version = f"{rng.randrange(3)}.{rng.randrange(20)}"
            match rng.randrange(6):
                case 0:
                    f = version_match("f5:nginx", "nginx", "0.1", version, host, port=80, **values)
                case 1:
                    title = f"PuTTY 0.1: 2 flaws (update to {version})"
                    f = program(OUTDATED, "putty", title, host=host, **values)
                case 2:
                    f = package(rng.choice(("vim", "linux", "curl")), host, version, **values)
                case 3:
                    name = rng.choice(("a.test", "b.test"))
                    values |= {"title": name, "hostname": name, "sites": (name,)}
                    f = found(rng.choice(kinds), host, port=port or 80, **values)
                case 4:
                    _, more = rng.choice(list(NEEDS_MORE.values()))
                    plugin_id = rng.choice(("windows-kev", "windows-kev-other"))
                    f = found(plugin_id, TWO, port=445, remediation=more, **values)
                case _:
                    f = found(rng.choice(kinds), host, port=port, **values)
            findings[f.id] = f
        older = linux(THREE, fmt="rpm", release="rhel:9", named_sources=None)
        records = [linux(ONE), windows(TWO), older]
        report = lab.report(lab.scan(findings.values(), records[: rng.randrange(4)]))
        actions = build_actions(report)
        assert sorted(handled(actions)) == sorted(findings)
        aside = (
            len(actions.seen) + len(actions.kept) + sum(len(q.places) for q in actions.questions)
        )
        assert actions.covered + aside == len(findings)
        for action in actions.actions:
            assert [g.kind == "move" for g in action.groups] == sorted(
                g.kind == "move" for g in action.groups
            )
            for group in action.groups:
                for row in group.hosts:
                    own = [findings[i] for i in row.finding_ids]
                    assert group.exploited is any(f.kev for f in own) or "web-product" in str(own)
                    if group.advice.startswith("Update to "):
                        _asks_for_enough(group.advice, own)
        assert build_actions(report) == actions, "not the same twice"
        # What tells the rows of the file apart (docs/report-format.md).
        table = list(csv.DictReader(io.StringIO(to_actions_csv(report))))
        columns = ("action", "host", "place", "line", "kind")
        assert len({tuple(line[c] for c in columns) for line in table}) == len(table)


def _asks_for_enough(advice: str, findings: list[Finding]) -> None:
    def numbers(text: str) -> tuple[int, ...]:
        return tuple(map(int, re.findall(r"[0-9]+", text)))

    told = re.match(r"Update to ([0-9.]+)", advice)
    assert told is not None
    for f in findings:
        asked = f.matched.clean_version if f.matched else f.title.partition("update to ")[2]
        assert numbers(asked) <= numbers(told[1])


# -- compared with an earlier scan ------------------------------------------------------------

# Why a finding is gone without anything put right: the data, the wording, or what Sussus did.
_NOT_FIXED = """
    answered_before callback_not_proof check_not_run command_failed compared_anew
    config_not_checked data_changed exploited_unknown fewer_exploited found_directly
    host_incomplete host_key_unverified host_not_scanned kernel_not_matched line_supported
    login_failed login_showed_support module_not_checked more_exploited name_not_checked
    no_check_data no_database no_update_now other_release page_not_crawled parameter_not_probed
    port_not_in_scan program_not_seen program_was_unknown programs_not_judged replaced
    server_refuses service_differs set_aside setting_not_judged setting_not_read
    setting_other_machine setting_two_machines setting_unclear site_not_asked ssh_not_run
    superseded_by_distribution support_not_judged updates_not_judged upstream_not_checked
    weak_at_new_name web_target_not_scanned
"""
NOT_FIXED = frozenset(_NOT_FIXED.split())


def test_every_reason_of_diff_is_judged() -> None:
    """A new one belongs in one of the two lists: "done" is said for those in ``FIXED``."""
    known = {key.removeprefix("reason_") for key in CATALOGUES["en"] if key.startswith("reason_")}
    assert known == FIXED | NOT_FIXED and not FIXED & NOT_FIXED


def test_what_is_done_and_what_is_new(lab: Lab) -> None:
    earlier = [
        *(
            program(OUTDATED, "putty", "PuTTY 0.70: 9 flaws (update to 0.83)", host=h)
            for h in (ONE, TWO)
        ),
        found("sshd-password-auth", ONE, via="ssh:sshd"),
    ]
    now = [
        program(OUTDATED, "putty", "PuTTY 0.70: 9 flaws (update to 0.83)", host=TWO),
        program(OUTDATED, "7-zip", "7-Zip 20.0: 9 flaws (update to 26.01)", host=TWO),
        found("redis-no-auth", THREE, port=6379),
    ]
    old = lab.scan(earlier, [windows(ONE), windows(TWO)])
    new = lab.scan(now, [windows(ONE), windows(TWO)], [Host(address=ONE)])
    report = lab.report(new, old=old)
    assert report.diff is not None
    closed = {e.finding.host: e.reason for e in report.diff.entries if e.change.value == "closed"}
    actions = build_actions(report)
    states = {
        (a.key, row.host): row.state for a in actions.actions for g in a.groups for row in g.hosts
    }
    assert states == {
        ("program:putty", TWO): "",
        ("program:7-zip", TWO): "not_looked_at",  # these logins have no list
        ("check:redis-no-auth", THREE): "not_in_scan",
    }
    done = {d.key: (d.hosts, d.of) for d in actions.done}
    assert set(done) == {
        key
        for key, host in (("program:putty", ONE), ("check:sshd-password-auth", ONE))
        if closed.get(host) in FIXED
    }


def test_the_first_login_is_not_news(lab: Lab) -> None:
    setting = found("sshd-password-auth", via="ssh:sshd")
    old = lab.scan([], (), [Host(address=ONE)])
    new = lab.scan([setting], [linux()], [Host(address=ONE)])
    _, group = only(build_actions(lab.report(new, old=old)))
    assert group.hosts[0].state == "no_login"
    old = lab.scan([], [linux()], [Host(address=ONE)])  # at a lower level
    _, group = only(build_actions(lab.report(new, old=old)))
    assert group.hosts[0].state == "not_looked_at"
    old = lab.scan([], [linux() | {"config": {"sshd": {"checked": True}}}], [Host(address=ONE)])
    _, group = only(build_actions(lab.report(new, old=old)))
    assert group.hosts[0].state == "new"


LOOKED: dict[str, Any] = {"checks_enabled": True, "ports": "1-10000"}


def seen_on(*ports: int, host: str = ONE, **service: Any) -> Host:
    some = {"name": "x", "state": "open"} | service
    return Host(address=host, services=tuple(Service(port=p, **some) for p in ports))


def states(actions: ActionList) -> dict[str, str]:
    return {a.key: r.state for a in actions.actions for g in a.groups for r in g.hosts}


def test_new_is_only_what_the_earlier_scan_looked_for(lab: Lab) -> None:
    redis = found("redis-no-auth", port=6379)
    runs = [CheckRun(host=ONE, port=6379, plugin_id="redis-no-auth", status="ran", detail="")]
    new = lab.scan([redis], (), [seen_on(6379)], runs, **LOOKED)
    silent = [runs[0].model_copy(update={"status": "no_result"})]
    for old, state in (
        (lab.scan([], (), [seen_on(6379)], runs, **LOOKED), "new"),
        (lab.scan([], (), [seen_on(22)], (), **LOOKED), "new"),  # the port was closed
        (lab.scan([], (), [seen_on(22)], (), **LOOKED | {"ports": "22"}), "not_looked_at"),
        (lab.scan([], (), [seen_on(6379)], (), **LOOKED), "not_looked_at"),
        (lab.scan([], (), [seen_on(6379)], silent, **LOOKED), "not_looked_at"),
        (lab.scan([], (), [seen_on(22, host=TWO)], (), **LOOKED), "not_in_scan"),
    ):
        report = lab.report(new, old=old)
        assert states(build_actions(report)) == {"check:redis-no-auth": state}
        said = {
            "new": '<span class="flag">new</span>',
            "not_looked_at": "not looked at in the scan of",
            "not_in_scan": "not in the scan of",
        }
        assert said[state] in render_html(report)


def test_what_the_comparison_calls_no_news_is_not_new(lab: Lab) -> None:
    """The login failed this time, so that a version match that was the distribution's matter
    is asked about. And a finding of a way of comparing that the earlier scan did not have."""
    hosts = [Host(address=ONE, services=(OPENSSH,))]
    old = lab.scan([openssh()], [linux(packages=[server_package("1:9.6p1-3ubuntu13")])], hosts)
    new = lab.scan([openssh()], [linux() | {"status": "login_failed"}], hosts)
    report = lab.report(new, old=old)
    assert states(build_actions(report)) == {"packages": ""}
    postgres = version_match("postgresql:postgresql", "PostgreSQL", "14.10", "14.14", port=5432)
    there = [seen_on(5432)]
    old, new = lab.scan([], (), there, **LOOKED), lab.scan([postgres], (), there, **LOOKED)
    report = lab.report(new, old=old)
    assert report.diff is not None
    for reason, looked, state in (("", True, "new"), ("compared_anew", None, ""), ("", None, "")):
        entry = dataclasses.replace(report.diff.entries[0], reason=reason, looked=looked)
        diff = dataclasses.replace(report.diff, entries=[entry])
        actions = build_actions(dataclasses.replace(report, diff=diff))
        assert states(actions) == {"program:postgresql": state}


def test_an_update_that_came_out_is_the_same_matter(lab: Lab) -> None:
    """The exploited flaw had no update, and now it has: that is not done, and not new."""
    exploited: dict[str, Any] = {"kev": True, "cve": ("CVE-2026-9",), "via": "ssh:dpkg"}
    title = "Exploited, no update yet: vim (installed 1)"
    waits = found("ssh-package-no-update", title=title, **exploited)
    missing = package("vim", kev=True, cve=("CVE-2026-9",))
    records = [linux(packages=[Package("vim", "1", "amd64", "vim", "1")])]
    actions = build_actions(
        lab.report(lab.scan([missing], records), old=lab.scan([waits], records))
    )
    assert (states(actions), actions.done, actions.not_retested) == ({"packages": ""}, (), ())
    both = lab.scan([missing, package("openssl")], records)
    assert states(build_actions(lab.report(both, old=lab.scan([waits], records)))) == {
        "packages": ""
    }
    other = missing.model_copy(update={"cve": ("CVE-2026-10",)})
    actions = build_actions(lab.report(lab.scan([other], records), old=lab.scan([waits], records)))
    assert states(actions) == {"packages": "new"}


def test_a_closed_port_says_nothing_of_the_host_behind_it(lab: Lab) -> None:
    """A firewall closed 445 and 80: the updates are still missing, and so is nginx's."""
    before = [
        found("smb-ms17-010", port=445, kev=True, severity=Severity.CRITICAL),
        found("windows-eol", port=445, title="Windows Server 2012 R2 is end-of-life"),
        found("redis-no-auth", port=6379),
        version_match("f5:nginx", "nginx", "1.20.0", "1.29.3", port=80),
    ]
    old = lab.scan(before, (), [seen_on(80, 445, 3389, 6379)], **LOOKED)
    report = lab.report(lab.scan([], (), [seen_on(3389)], **LOOKED), old=old)
    assert report.diff is not None
    closed = {e.finding.plugin_id for e in report.diff.entries if e.reason == "port_closed"}
    assert closed >= {"windows-eol", "cve-version-match", "redis-no-auth"}
    actions = build_actions(report)
    assert [one.key for one in actions.done] == ["check:redis-no-auth"]
    left = {one.key for one in actions.not_retested}
    assert left == {"windows-updates", "os", "program:f5:nginx"}


def test_a_flaw_behind_a_closed_port_is_not_done_with_another(lab: Lab) -> None:
    """One server was updated, and a firewall closed the port of the other."""

    def apache(version: str, port: int, cve: str = "CVE-2021-41773", **values: Any) -> Finding:
        name = "Apache httpd"
        return version_match(
            "apache:http_server", name, version, "2.4.66", port=port, cve=(cve,), **values
        )

    def shown(**ports: str) -> list[Host]:
        cpe = "cpe:2.3:a:apache:http_server:{}:*:*:*:*:*:*:*"
        services = [
            Service(port=int(p[1:]), product="Apache httpd", version=v, cpe23=(cpe.format(v),))
            for p, v in ports.items()
        ]
        return [Host(address=ONE, services=tuple(services))]

    def compared(before: list[Finding], there: list[Host]) -> tuple[list[str], list[str]]:
        run = CheckRun(host=ONE, port=80, plugin_id=MATCH, status="ran", detail="")
        old = lab.scan(before, (), there, **LOOKED)
        new = lab.scan([], (), shown(p80="2.4.66"), [run], **LOOKED)
        report = lab.report(new, old=old)
        assert report.diff is not None
        assert {e.reason for e in report.diff.entries} == {"check_ran", "port_closed"}
        actions = build_actions(report)
        return [one.key for one in actions.done], [one.key for one in actions.not_retested]

    server = ["program:apache:http_server"]
    two = shown(p80="2.4.50", p8080="2.4.49")
    older = apache("2.4.49", 8080, kev=True)
    assert compared([apache("2.4.50", 80), older], two) == ([], server)
    another = apache("2.4.49", 8080, "CVE-2021-42013", kev=True)
    same = shown(p80="2.4.49", p8080="2.4.49")
    assert compared([apache("2.4.49", 80), another], same) == ([], server)
    # One server on two ports was updated, and the one port closed.
    assert compared([apache("2.4.49", 80), apache("2.4.49", 8080)], same) == (server, [])

    # EternalBlue behind the firewall, and another update that is there.
    before = [
        found("smb-ms17-010", port=445, cve=("CVE-2017-0143",), kev=True),
        found("http-ms15-034", port=80, cve=("CVE-2015-1635",), kev=True),
    ]
    run = CheckRun(host=ONE, port=80, plugin_id="http-ms15-034", status="ran", detail="")
    old = lab.scan(before, (), [seen_on(80, 445)], **LOOKED)

    def windows_updates(*login: dict[str, Any]) -> tuple[tuple[Past, ...], tuple[Past, ...]]:
        now = lab.scan([], login, [seen_on(80)], [run], **LOOKED)
        actions = build_actions(lab.report(now, old=old))
        return actions.done, actions.not_retested

    for login in ((), (windows(updates=False),)):
        done, (unseen,) = windows_updates(*login)
        assert (done, unseen.key, unseen.exploited) == ((), "windows-updates", True)
    # A login read which updates the host has: none is missing.
    (one,), left = windows_updates(windows())
    assert (one.key, left) == ("windows-updates", ())


def test_a_linux_that_was_replaced_took_its_servers_along(lab: Lab) -> None:
    """Apache came with Ubuntu 20.04, and its port is closed: the login shows another Ubuntu."""
    ended = found("os-eol", title="Ubuntu 20.04 is end-of-life", via="ssh:os-release")
    apache = version_match("apache:http_server", "Apache httpd", "2.4.41", "2.4.66", port=8080)
    httpd = Package("apache2-bin", "2.4.41-4ubuntu3", "amd64", "apache2", "2.4.41-4ubuntu3")
    service = Service(port=8080, product="Apache httpd", version="2.4.41", os_hint="Ubuntu")
    there = [Host(address=ONE, services=(service,))]
    login = linux(packages=[httpd], release="ubuntu:20.04", named_sources=["apache2"])
    old = lab.scan([ended, apache], [login], there, **LOOKED)
    assert {a.key for a in build_actions(lab.report(old)).actions} == {"os"}
    report = lab.report(lab.scan([], [linux()], [seen_on(22)], **LOOKED), old=old)
    assert report.diff is not None
    entries = [
        dataclasses.replace(e, change=Change.CLOSED, reason="login_showed_fix")
        if e.finding.via
        else e
        for e in report.diff.entries
    ]
    assert {e.reason for e in entries} == {"login_showed_fix", "port_closed"}
    report = dataclasses.replace(report, diff=dataclasses.replace(report.diff, entries=entries))
    actions = build_actions(report)
    assert ([one.key for one in actions.done], actions.not_retested) == (["os"], ())


def test_a_login_read_the_program_behind_a_closed_port(lab: Lab) -> None:
    """PostgreSQL was updated, says Windows' list, and its port does not answer any more."""
    on_port = version_match("postgresql:postgresql", "PostgreSQL", "16.1", "16.11", port=5432)
    listed = program(OUTDATED, "postgresql/16", "PostgreSQL 16.1: 9 flaws (update to 16.11)")

    def compared(port: dict[str, Any]) -> tuple[list[str], list[str]]:
        line = judged("postgresql", "16", "16.1", support="supported", ports={"5432": port})
        old = lab.scan([on_port, listed], [windows(judged=[line])], [seen_on(5432)], **LOOKED)
        report = lab.report(lab.scan([], [windows()], [seen_on(22)], **LOOKED), old=old)
        assert report.diff is not None
        entries = [
            dataclasses.replace(e, change=Change.CLOSED, reason="program_updated")
            if e.finding.via
            else e
            for e in report.diff.entries
        ]
        assert {e.reason for e in entries} == {"program_updated", "port_closed"}
        report = dataclasses.replace(report, diff=dataclasses.replace(report.diff, entries=entries))
        actions = build_actions(report)
        return [one.key for one in actions.done], [one.key for one in actions.not_retested]

    assert compared({"version": "16.1", "listed": True}) == (["program:postgresql"], [])
    # Another one answered there, in a container.
    assert compared({"version": "16.1", "listed": False}) == ([], ["program:postgresql"])


def test_a_scan_that_did_not_name_the_program(lab: Lab) -> None:
    """Before 2026-12-27 a version match did not keep its product: the service shows it."""

    def tomcat(version: str, clean: str, cve: str, **values: Any) -> Finding:
        f = version_match("apache:tomcat", "Tomcat", version, clean, port=8080, cve=(cve,))
        return f.model_copy(update={"title": cve, **values})

    def shown(version: str, **values: Any) -> list[Host]:
        cpe = f"cpe:2.3:a:apache:tomcat:{version}:*:*:*:*:*:*:*"
        return [seen_on(8080, product="Apache Tomcat", version=version, cpe23=(cpe,), **values)]

    unnamed = {"component": "", "matched": None}
    old = lab.scan([tomcat("9.0.30", "9.0.80", "CVE-2024-9", **unnamed)], (), shown("9.0.30"))
    now = lab.scan([tomcat("9.0.80", "9.0.99", "CVE-2025-7")], (), shown("9.0.80"))
    actions = build_actions(lab.report(now, old=old))
    assert (states(actions), actions.done) == ({"program:tomcat": ""}, ())
    assert only(build_actions(lab.report(old)))[0].name == "Update Apache Tomcat"
    nginx = version_match("", "nginx", "1.20.0", "1.29.3", port=80).model_copy(update=unnamed)
    cpe = ("cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*",)
    there = seen_on(80, product="nginx", version="1.20.0", cpe23=cpe)
    assert only(lab.actions([nginx], (), [there]))[0].name == "Update nginx"
    # A check behind the web server read it: only the newer scan can tell which program it was.
    grafana = tomcat("9.0.30", "9.0.80", "CVE-2024-9", component="grafana:grafana", via="x")
    old = lab.scan([grafana.model_copy(update={"component": ""})], (), shown("9.0.30"))
    now = lab.scan([grafana], (), shown("9.0.30"))
    assert states(build_actions(lab.report(now, old=old))) == {"program:grafana:grafana": ""}
    # Nobody looked for it this time: that is said, by its place.
    actions = build_actions(lab.report(lab.scan([], (), shown("9.0.30")), old=old))
    (unseen,) = actions.not_retested
    assert (actions.done, unseen.key) == ((), f"program:{ONE}:8080")


def test_how_many_hosts_had_it(lab: Lab) -> None:
    """Where a decision holds for all that is left, nobody is looked for."""
    both = [found("redis-no-auth", host, port=6379) for host in (ONE, TWO)]
    there = [seen_on(6379), seen_on(6379, host=TWO)]
    runs = [
        CheckRun(host=h, port=6379, plugin_id="redis-no-auth", status="ran", detail="")
        for h in (ONE, TWO)
    ]
    old = lab.scan(both, (), there, runs, **LOOKED)
    new = lab.scan(both[1:], (), there, runs, **LOOKED)
    (done,) = build_actions(lab.report(new, old=old)).done
    assert (done.hosts, done.of) == ((ONE,), 2)
    lab.store.set_triage(
        TriageRecord(both[1].id, "accepted_risk", "meant", None, "o", NOW.isoformat())
    )
    (done,) = build_actions(lab.report(new, old=old)).done
    assert (done.hosts, done.of) == ((ONE,), 1)


def test_the_order_of_what_is_done_and_what_nobody_looked_at(lab: Lab) -> None:
    services = [Service(port=p, name="x", state="open") for p in (445, 2375, 6379)]
    hosts = [Host(address=h, services=tuple(services)) for h in (ONE, TWO, THREE)]
    before = [
        found("smbv1-enabled", ONE, port=445),
        found("redis-no-auth", ONE, port=6379),
        found("redis-no-auth", TWO, port=6379),
        found("docker-api-exposed", TWO, port=2375, severity=Severity.CRITICAL),
        version_match("f5:nginx", "nginx", "1.20.0", "1.29.3", host=TWO, port=445, kev=True),
        found("redis-no-auth", THREE, port=6379),
    ]
    old = lab.scan(before, (), hosts)
    report = lab.report(lab.scan([], (), hosts[2:]), old=old)
    assert report.diff is not None
    backwards = dataclasses.replace(report.diff, entries=report.diff.entries[::-1])
    gone = build_actions(dataclasses.replace(report, diff=backwards)).not_retested
    assert [one.key for one in gone] == [
        "program:f5:nginx",
        "check:docker-api-exposed",
        "check:redis-no-auth",
        "check:windows-smb1-on",
    ]
    assert gone[2].hosts == (ONE, TWO, THREE)  # nor was the check run on the one that was there
    report = lab.report(lab.scan([], (), hosts), old=old)
    assert report.diff is not None
    entries = [
        dataclasses.replace(e, change=Change.CLOSED, reason="check_ran")
        for e in report.diff.entries
    ]
    diff = dataclasses.replace(report.diff, entries=entries)
    closed = build_actions(dataclasses.replace(report, diff=diff)).done
    assert [(one.key, len(one.hosts)) for one in closed] == [
        ("program:f5:nginx", 1),
        ("check:redis-no-auth", 3),
        ("check:docker-api-exposed", 1),
        ("check:windows-smb1-on", 1),
    ]


def test_a_host_is_done_when_nothing_is_left(lab: Lab) -> None:
    """Port 6379 is closed. Then: another port has it now, or the other port was not asked."""
    ports = {n: Service(port=n, name="redis", state="open") for n in (6379, 6380)}

    def redis(*numbers: int, known: tuple[int, ...]) -> tuple[str, str]:
        hosts = [
            [Host(address=ONE, services=tuple(ports[n] for n in on))] for on in (known, numbers)
        ]
        first = lab.scan([found("redis-no-auth", port=n) for n in known], (), hosts[0])
        return first, lab.scan([found("redis-no-auth", port=n) for n in numbers], (), hosts[1])

    def closed(old: str, new: str, **reasons: str) -> tuple[str, ...]:
        report = lab.report(new, old=old)
        assert report.diff is not None
        entries = []
        for e in report.diff.entries:
            reason = reasons.get(f"p{e.finding.port}")
            change = Change.CLOSED if reason else e.change
            entries.append(dataclasses.replace(e, change=change, reason=reason or e.reason))
        diff = dataclasses.replace(report.diff, entries=entries)
        return tuple(d.key for d in build_actions(dataclasses.replace(report, diff=diff)).done)

    assert closed(*redis(known=(6379,)), p6379="port_closed") == ("check:redis-no-auth",)
    assert closed(*redis(6380, known=(6379,)), p6379="port_closed") == ()
    both = redis(known=(6379, 6380))
    assert closed(*both, p6379="port_closed", p6380="port_closed")
    assert closed(*both, p6379="port_closed") == ()


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_done_is_said_for_each_host(lab: Lab, lang: Lang) -> None:
    service = Service(port=6379, name="redis", state="open")
    hosts = [Host(address=h, services=(service,)) for h in (ONE, TWO, THREE)]
    old = lab.scan([found("redis-no-auth", h, port=6379) for h in (ONE, TWO)], (), hosts)
    new = lab.scan([found("redis-no-auth", TWO, port=6379)], (), hosts)
    report = lab.report(new, lang, old=old)
    assert report.diff is not None
    compared = report.diff

    def with_reason(reason: str) -> ReportData:
        """``diff`` decides whether it was put right: here with this answer."""
        entries = [
            dataclasses.replace(e, change=Change.CLOSED, reason=reason)
            if e.finding.host == ONE
            else e
            for e in compared.entries
        ]
        return dataclasses.replace(report, diff=dataclasses.replace(compared, entries=entries))

    (done,) = build_actions(with_reason("check_ran")).done
    assert (done.key, done.hosts, done.of) == ("check:redis-no-auth", (ONE,), 2)
    page = render_html(with_reason("check_ran"))
    assert (f"1 of 2 hosts ({ONE})" if lang == "en" else f"1 av 2 verter ({ONE})") in page
    # Its name is what was wrong, which nobody has "done".
    assert ("No longer found, since" if lang == "en" else "Ikke funnet lenger, siden") in page
    assert ("Done since" if lang == "en" else "Gjort siden") not in page
    # What the data now sees in another way is not done.
    for reason in ("data_changed", "replaced", ""):
        assert not build_actions(with_reason(reason)).done


# -- what ``sussus watch`` found afterwards ----------------------------------------------------


def later(
    finding: Finding, *doubts: Doubt | None, sure: Any = None, step: Step = Step.SERIOUS
) -> Found:
    when = datetime(2026, 12, 28, 3, 0, tzinfo=UTC)
    told = tuple(
        Told(Item(f"CVE-2026-{n}", step, doubt), "", when, when, True, None)
        for n, doubt in enumerate(doubts)
    )
    return Found(finding, "scan", when, told, sure)


def with_later(report: ReportData, *found_later: Found) -> ReportData:
    when = datetime(2026, 12, 28, 3, 0, tzinfo=UTC)
    return dataclasses.replace(report, since=SinceScan(when, found_later))


def test_what_is_in_the_list_again_is_not_done(lab: Lab) -> None:
    """PuTTY was updated, and a flaw in the new version became known after the scan."""
    putty = program(OUTDATED, "putty", "PuTTY 0.70: 9 flaws (update to 0.83)")
    report = lab.report(lab.scan([], [windows()]), old=lab.scan([putty], [windows()]))
    assert report.diff is not None
    entries = [
        dataclasses.replace(e, change=Change.CLOSED, reason="program_updated")
        for e in report.diff.entries
    ]
    report = dataclasses.replace(report, diff=dataclasses.replace(report.diff, entries=entries))
    assert [one.key for one in build_actions(report).done] == ["program:putty"]
    after = program(OUTDATED, "putty", "PuTTY 0.83: 1 flaw (update to 0.84)")
    actions = build_actions(with_later(report, later(after, None)))
    assert (states(actions), actions.done) == ({"program:putty": ""}, ())
    # One that is only told of takes nothing away.
    only_told = build_actions(with_later(report, later(after, Doubt.NOT_SEEN)))
    assert [one.key for one in only_told.done] == ["program:putty"]


def test_a_later_finding_that_was_accepted_is_counted(lab: Lab) -> None:
    after = later(program(OUTDATED, "putty", "PuTTY 0.70: 9 flaws (update to 0.83)"), None)
    report = lab.report(lab.scan([], [windows()]))
    decision = TriageRecord(after.finding.id, "accepted_risk", "meant", None, "o", NOW.isoformat())
    since = SinceScan(NOW, (), ((after, decision),))
    page = render_html(dataclasses.replace(report, since=since))
    assert "that a decision set aside, and that are not in the list: 1." in page


def test_what_became_known_goes_in_beside_the_scan(lab: Lab) -> None:
    before = program(OUTDATED, "putty", "PuTTY 0.70: 9 flaws (update to 0.83)")
    after = program(OUTDATED, "putty", "PuTTY 0.70: 10 flaws (update to 0.84)", kev=True)
    report = lab.report(lab.scan([before], [windows()]))
    actions = build_actions(with_later(report, later(after, None)))
    _, group = only(actions)
    assert group.exploited and group.advice == "Update to 0.84 or later."
    (place,) = group.hosts[0].places
    assert (place.finding_ids, place.later_ids) == ((before.id,), (after.id,))
    assert place.found == date(2026, 12, 28)
    assert (actions.later, actions.later_only, actions.covered) == (1, 0, 1)
    page = render_html(with_later(report, later(after, None)))
    # The reason for the mark is there, and not in the scan's own article.
    assert 'href="#since">1 of 2 findings found after the scan, 28 December 2026</a>' in page
    clean = with_later(lab.report(lab.scan([], [windows()])), later(after, None))
    assert "Actions: 1. All of them come from what became known after the scan." in render_html(
        clean
    )


def test_what_became_known_stands_by_how_urgent_it_is(lab: Lab) -> None:
    before = version_match("f5:nginx", "nginx", "1.20.0", "1.29.3", port=80)
    after = version_match("f5:nginx", "nginx", "1.20.0", "1.29.3", port=443, kev=True)
    report = with_later(lab.report(lab.scan([before])), later(after, None))
    _, group = only(build_actions(report))
    assert [p.port for p in group.hosts[0].places] == [443, 80]

    before, after = (
        found("ssh-package-no-update", title=f"Exploited, no update yet: {name} (installed 1)")
        for name in ("curl", "vim")
    )
    urgent = after.model_copy(update={"kev": True})
    report = with_later(lab.report(lab.scan([before], [linux()])), later(urgent, None))
    _, group = only(build_actions(report))
    assert group.hosts[0].about == "vim, curl"


def test_patch_tuesday_does_not_fill_the_list(lab: Lab) -> None:
    october = found("windows-update-missing", remediation="Install KB5000001, or a later one.")
    november = found("windows-update-missing", title="n", remediation="Install KB5000002.")
    chrome = program(OUTDATED, "chrome", CHROME, host=TWO)
    report = lab.report(lab.scan([october], [windows(ONE), windows(TWO)]))
    passed = with_later(
        report,
        later(november, Doubt.LATER_UPDATE),
        later(chrome, Doubt.SELF_UPDATING),
        later(chrome, Doubt.NOT_SEEN),
    )
    actions = build_actions(passed)
    _, group = only(actions)
    assert "KB5000001" in group.advice and actions.later_only == 3
    assert "Found after the scan" in render_html(passed)

    exploited = later(chrome, Doubt.SELF_UPDATING, step=Step.EXPLOITED)
    told = build_actions(with_later(report, exploited))
    (action,) = [a for a in told.actions if a.key != "windows-updates"]
    assert action.groups[0].check_first
    # With other flaws as well, those decide the mark.
    both = later(
        november.model_copy(update={"kev": True, "severity": Severity.CRITICAL}),
        Doubt.LATER_UPDATE,
        None,
        sure=(Severity.HIGH, False),
    )
    _, group = only(build_actions(with_later(report, both)))
    assert (group.severity, group.exploited) == (Severity.HIGH, False)
    assert "KB5000001" in group.advice and "KB5000002" not in group.advice


# -- the outputs ------------------------------------------------------------------------------


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_the_report_links_both_ways(lab: Lab, lang: Lang) -> None:
    findings = [
        package("vim", kev=True),
        found("redis-no-auth", TWO, port=6379, severity=Severity.HIGH, remediation="x"),
    ]
    report = lab.report(lab.scan(findings, [linux()]), lang)
    page = render_html(report)
    ids = set(re.findall(r'id="([^"]+)"', page))
    links = set(re.findall(r'href="#([^"]+)"', page))
    assert links <= ids
    for n, action in enumerate(build_actions(report).actions, 1):
        assert f"a-{n}" in ids
        for finding_id in finding_ids(action):
            article = page.partition(f'id="f-{finding_id}"')[2].partition("</article>")[0]
            assert f'href="#a-{n}"' in article
    assert ("What to do" if lang == "en" else "Dette bør gjøres") in page
    assert ("care of: 2 of 2." if lang == "en" else "tar seg av: 2 av 2.") in page


@pytest.mark.parametrize(
    ("severity", "folded"), [(Severity.HIGH, True), (Severity.CRITICAL, False)]
)
def test_a_large_group_is_folded_unless_it_is_urgent(
    lab: Lab, severity: Severity, folded: bool
) -> None:
    findings = [
        found("redis-no-auth", f"10.20.0.{n}", port=6379, severity=severity) for n in range(1, 12)
    ]
    page = render_html(lab.report(lab.scan(findings)))
    assert ("Show the 11 hosts" in page) is folded
    assert "10.20.0.11" in page


def test_a_short_list_says_what_it_does_not_know(lab: Lab) -> None:
    hosts = [Host(address=ONE), Host(address=TWO, complete=False, note="host timeout")]
    scan = lab.scan([found("redis-no-auth", port=6379)], (), hosts)
    accepted = found("sshd-password-auth", ONE)
    lab.store.save_findings(scan, [accepted])
    lab.store.set_triage(
        TriageRecord(accepted.id, "accepted_risk", "meant", None, "o", NOW.isoformat())
    )
    page = re.sub(r"<[^>]+>", " ", render_html(lab.report(scan)))
    assert f"could not judge all it read: {TWO}." in page
    assert "Findings that a decision set aside, and that are not in the list: 1." in page
    record = report_to_dict(lab.report(scan))["action_list"]
    assert record["gap_hosts"] == [TWO] and record["not_scanned"] == []


@pytest.mark.parametrize("lang", ["en", "nb"])
def test_the_list_stands_before_the_table_with_a_row_per_host(lab: Lab, lang: Lang) -> None:
    """Printed, that table takes 18 pages for 400 hosts."""
    weak = found("redis-no-auth", TWO, port=6379, severity=Severity.CRITICAL)
    hosts = [Host(address=h) for h in (THREE, TWO, ONE)]
    report = lab.report(lab.scan([weak], (), hosts), lang)
    page = re.sub(r"\s+", " ", render_html(report))
    places = [page.index(f'<section id="{part}"') for part in ("summary", "actions", "verdicts")]
    assert places == sorted(places)
    table = page.partition('<section id="verdicts"')[2].partition("</section>")[0]
    assert re.findall(r"10\.20\.0\.\d+", table) == [ONE, TWO, THREE]
    counted = {
        "en": "Most likely vulnerable: 1, Somewhat vulnerable: 0, Most likely not vulnerable: 2.",
        "nb": "Mest sannsynlig sårbar: 1, Lite sårbar: 0, Mest sannsynlig ikke sårbar: 2.",
    }
    assert counted[lang] in page[places[0] : places[1]]


def test_a_scan_that_was_stopped_says_so_first(lab: Lab) -> None:
    scan = lab.scan([found("redis-no-auth", port=6379)])
    lab.store.add_tasks(scan, [(ONE, "ports", ""), (TWO, "ports", ""), (THREE, "discovery", "")])
    lab.store.mark_task(scan, ONE, "ports", "", "done")
    lab.store.set_scan_status(scan, "interrupted")
    report = lab.report(scan)
    section = render_html(report).partition('<section id="actions"')[2].partition("</section>")[0]
    section = re.sub(r"\s+", " ", section)
    assert "The scan did not complete (status: interrupted)." in section
    assert "that the list says nothing of: 2." in section and "Coverage gaps" in section
    assert report_to_dict(report)["action_list"]["not_scanned"] == [TWO, THREE]


def test_what_nobody_looked_at_is_still_open(lab: Lab) -> None:
    """Two Critical hosts were switched off this month: nobody put anything right there."""
    service = Service(port=6379, name="redis", state="open")
    hosts = [Host(address=h, services=(service,)) for h in (ONE, TWO, THREE)]
    before = [
        found("redis-no-auth", h, port=6379, severity=Severity.CRITICAL) for h in (ONE, TWO, THREE)
    ]
    old = lab.scan(before, (), hosts)
    new = lab.scan(before[:1], (), hosts[:1])
    report = lab.report(new, old=old)
    actions = build_actions(report)
    assert not actions.done
    (unseen,) = actions.not_retested
    assert (unseen.key, unseen.hosts, unseen.of) == ("check:redis-no-auth", (TWO, THREE), 3)
    page = re.sub(r"\s+", " ", render_html(report))
    assert "and not looked at this time:" in page
    assert f"(Critical): {TWO}, {THREE}" in page
    table = list(csv.DictReader(io.StringIO(to_actions_csv(report))))
    assert {(r["host"], r["state"], r["severity"]) for r in table} == {
        (ONE, "", "critical"),
        (TWO, "not_retested", "critical"),
        (THREE, "not_retested", "critical"),
    }
    assert {r["finding_ids"] for r in table} == {f.id for f in before}
    record = report_to_dict(report)["action_list"]["not_retested"]
    assert [one["baseline_finding_ids"] for one in record] == [[before[1].id, before[2].id]]


@pytest.mark.parametrize("decision", ["accepted_risk", "false_positive"])
def test_a_decision_hides_no_other_finding_that_nobody_looked_at(
    lab: Lab, decision: TriageState
) -> None:
    """One guess about Windows is decided on. The exploited flaw that the login showed is not,
    and this month the login failed."""
    guess = found("windows-kev", port=445, cve=("CVE-2025-33073",))
    missing = found("windows-update-missing", via="ssh:win-build", port=None, kev=True)
    old = lab.scan([guess, missing], [windows()], [seen_on(445)], **LOOKED)
    failed = windows() | {"status": "auth_failed"}
    new = lab.scan([guess], [failed], [seen_on(445)], **LOOKED)
    lab.store.set_triage(TriageRecord(guess.id, decision, "known", None, "o", NOW.isoformat()))
    actions = build_actions(lab.report(new, old=old))
    assert not actions.actions and not actions.done
    (unseen,) = actions.not_retested
    assert (unseen.key, unseen.hosts, unseen.of) == ("windows-updates", (ONE,), 1)
    assert unseen.finding_ids == {ONE: (missing.id,)} and unseen.exploited


def test_a_guess_that_was_set_aside_was_looked_at(lab: Lab) -> None:
    """The host requires signing now, so the guess went into the summary, which is accepted."""
    guess = found("windows-kev", port=445, cve=("CVE-2025-33073",))
    summary = found("windows-kev-other", port=445, description="Set aside: CVE-2025-33073.")
    ran = [
        CheckRun(host=ONE, port=445, plugin_id=i, status="ran")
        for i in ("windows-version", "cve-match")
    ]
    old = lab.scan([guess], (), [seen_on(445)], ran, **LOOKED)
    new = lab.scan([summary], (), [seen_on(445)], ran, **LOOKED)
    lab.store.set_triage(
        TriageRecord(summary.id, "accepted_risk", "known", None, "o", NOW.isoformat())
    )
    report = lab.report(new, old=old)
    assert report.diff is not None
    assert [e.reason for e in report.diff.entries if e.finding.id == guess.id] == ["set_aside"]
    actions = build_actions(report)
    assert not actions.not_retested and not actions.done


@pytest.mark.parametrize("decision", ["accepted_risk", "false_positive"])
def test_what_is_decided_on_is_not_asked_for_again(lab: Lab, decision: TriageState) -> None:
    """The host is off this month, and the operator had accepted what it has."""
    before = [found("redis-no-auth", h, port=6379) for h in (ONE, TWO, THREE)]
    old = lab.scan(before, (), [Host(address=h) for h in (ONE, TWO, THREE)])
    new = lab.scan(before[:1], (), [Host(address=ONE)])
    lab.store.set_triage(TriageRecord(before[1].id, decision, "meant", None, "o", NOW.isoformat()))
    (unseen,) = build_actions(lab.report(new, old=old)).not_retested
    assert (unseen.hosts, unseen.of) == ((THREE,), 2)


def test_a_closed_ssh_port_has_no_weak_algorithms_left(lab: Lab) -> None:
    weak = found("ssh-weak-mac", port=22)
    old = lab.scan([weak], (), [seen_on(22, 80)], **LOOKED)
    actions = build_actions(lab.report(lab.scan([], (), [seen_on(80)], **LOOKED), old=old))
    assert [one.key for one in actions.done] == ["ssh-algorithms"] and not actions.not_retested


def test_the_files(lab: Lab) -> None:
    hostile = found("redis-no-auth", port=6379, hostname="=cmd()", remediation="=1+1\r\n@x")
    findings = [hostile, package("linux", TWO, kev=True), found("windows-version", THREE)]
    report = lab.report(lab.scan(findings, [linux(TWO)]))
    actions = build_actions(report)
    data = json.loads(json.dumps(report_to_dict(report)["action_list"]))
    gaps: dict[str, Any] = {"gap_hosts": [], "not_scanned": []}
    assert data == json.loads(json.dumps(actions_record(actions))) | gaps
    assert [a["key"] for a in data["actions"]] == [a.key for a in actions.actions]
    assert data["only_seen_finding_ids"] == [findings[2].id]

    by_finding = {r["finding_id"]: r for r in csv.DictReader(io.StringIO(to_csv(report)))}
    assert by_finding[hostile.id]["action"] == "check:redis-no-auth"
    assert by_finding[findings[2].id]["action"] == ""
    table = list(csv.DictReader(io.StringIO(to_actions_csv(report))))
    assert tuple(table[0]) == ACTIONS_CSV_HEADER
    assert [r["action"] for r in table] == ["packages", "check:redis-no-auth"]
    assert table[0]["command"].startswith("apt-get update")
    # The advice stands alone: the command follows the words that announce it.
    assert f"restart the host afterwards: {table[0]['command']} If apt says" in table[0]["advice"]
    assert (table[0]["place"], table[1]["place"]) == (TWO, f"{ONE}:6379")
    assert table[1]["hostname"] == "'=cmd()"
    assert (table[1]["host"], table[1]["port"], table[1]["finding_ids"]) == (
        ONE,
        "6379",
        hostile.id,
    )
