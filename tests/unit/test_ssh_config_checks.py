"""Level config: records and findings from recorded command output.

The fixtures under ``tests/fixtures/ssh/<name>/`` were recorded on
2026-12-06 by running the table's exact commands as the scan account in the
lab images (.180-.183) and in a stock ``ubuntu:24.04`` with openssh-server
1:9.6p1-3ubuntu13.20 (``tests/fixtures/ssh/README.md``).
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.findings.models import Confidence, Finding, Severity
from sussus.ssh.checks import (
    EMPTY_PASSWORDS_PLUGIN_ID,
    PASSWORD_AUTH_PLUGIN_ID,
    ROOT_LOGIN_PLUGIN_ID,
    WORLD_WRITABLE_PLUGIN_ID,
    check_state,
    config_findings,
)
from sussus.ssh.config import sshd_record, world_writable_record
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.ssh.parse import MAX_PATHS, parse_find0
from sussus.ssh.sshd_config import includes_stock_dropins

FIXTURES = Path(__file__).parents[1] / "fixtures" / "ssh"
NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def recorded(name: str) -> SshHostResult:
    """A logged-in host whose config commands gave the recorded output, run as the stage does."""
    folder = FIXTURES / name

    def run(command: str) -> tuple[CommandRun, bytes]:
        data = (folder / command).read_bytes()
        status = int((folder / f"{command}.exit").read_text().strip())
        return CommandRun(command, status, len(data)), data

    main_run, main = run("sshd-config")
    dropins_run, dropins = None, b""
    if main_run.succeeded and includes_stock_dropins(main.decode()):
        dropins_run, dropins = run("sshd-config-d")
    ww_run, ww = run("world-writable")
    result = SshHostResult(f"10.0.0.{len(name)}", "ok")
    result.config = {
        "sshd": sshd_record(main_run, main, dropins_run, dropins),
        "world_writable": world_writable_record(ww_run, ww),
    }
    return result


def by_plugin(result: SshHostResult) -> dict[str, Finding]:
    return {f.plugin_id: f for f in config_findings(result, NOW)}


def test_lab180_every_planted_case() -> None:
    found = by_plugin(recorded("lab180"))
    assert set(found) == {
        ROOT_LOGIN_PLUGIN_ID, PASSWORD_AUTH_PLUGIN_ID, EMPTY_PASSWORDS_PLUGIN_ID,
        WORLD_WRITABLE_PLUGIN_ID,
    }  # fmt: skip
    root = found[ROOT_LOGIN_PLUGIN_ID]
    assert root.confidence == Confidence.PROBABLE and root.port is None
    assert root.via == "ssh:sshd-config"
    summaries = {f.plugin_id: f.evidence.summary for f in config_findings(recorded("lab180"), NOW)}
    assert summaries[ROOT_LOGIN_PLUGIN_ID].startswith(
        "/etc/ssh/sshd_config line 15: PermitRootLogin yes"
    )
    assert "PasswordAuthentication is yes" in summaries[EMPTY_PASSWORDS_PLUGIN_ID]
    writable = found[WORLD_WRITABLE_PLUGIN_ID]
    assert writable.title == "World-writable system paths (2)"
    assert "/etc/lab-drop" in writable.evidence.summary
    assert "/usr/local/bin/lab-report-tool" in writable.evidence.summary
    assert writable.confidence == Confidence.CONFIRMED and writable.severity == Severity.HIGH


def test_lab181_hardened_twin_is_silent() -> None:
    result = recorded("lab181")
    assert config_findings(result, NOW) == []
    sshd = result.config["sshd"]  # type: ignore[index]
    # The password Match block narrows password login: recorded, not a finding.
    (narrow,) = sshd["narrowed"]["passwordauthentication"]
    assert narrow["match"] == "User sussus-scan Address 172.28.0.250"
    assert sshd["values"]["passwordauthentication"]["value"] == "no"


def test_lab182_alpine_reads_its_file() -> None:
    result = recorded("lab182")
    assert result.config["sshd"]["checked"]  # type: ignore[index]
    assert result.config["sshd"]["unread_includes"] == []  # type: ignore[index]
    assert set(by_plugin(result)) == set()  # weak.conf is planted on .180 only


def test_lab183_rocky_is_not_checked() -> None:
    result = recorded("lab183")
    assert config_findings(result, NOW) == []
    sshd = result.config["sshd"]  # type: ignore[index]
    assert sshd == {
        "checked": False,
        "reason": "/etc/ssh/sshd_config is not readable as the scan account (exit status 1)",
    }
    assert result.config["world_writable"] == {  # type: ignore[index]
        "checked": False,
        "reason": "find is not installed (exit status 127)",
    }
    record = result.record()
    assert check_state(record, ROOT_LOGIN_PLUGIN_ID) == (False, sshd["reason"])


def test_stock_ubuntu_allows_passwords_by_default() -> None:
    result = recorded("ubuntu2404")
    found = config_findings(result, NOW)
    assert [f.plugin_id for f in found] == [PASSWORD_AUTH_PLUGIN_ID]
    assert "OpenSSH's default is yes" in found[0].evidence.summary
    writable = result.config["world_writable"]  # type: ignore[index]
    assert writable["checked"] and writable["count"] == 0
    assert writable["partial"].startswith("find reported errors (exit status 1)")


@pytest.mark.parametrize(
    ("run", "checked", "text"),
    [
        (CommandRun("world-writable", error="timeout"), False, "find did not finish (timeout)"),
        (CommandRun("world-writable", 2, 0), False, "find failed (exit status 2)"),
        (CommandRun("world-writable", None, 300, truncated=True), True,
         "the list was cut at 300 bytes"),
    ],
)  # fmt: skip
def test_world_writable_record_states(run: CommandRun, checked: bool, text: str) -> None:
    record = world_writable_record(run, b"/etc/a\0/usr/b\0/usr/cu")
    assert record["checked"] is checked
    assert text in (record["reason"] or record.get("partial", ""))
    if checked:
        assert record["paths"] == ["/etc/a", "/usr/b"]  # the cut tail is dropped


def test_parse_find0() -> None:
    raw = b"/etc/x\n/usr/bin/fake\0/var/tmp\0/usr/a\x1bb\0/etc/x\n/usr/bin/fake\0/usr/tail"
    # One entry with a newline in its name stays one entry; paths outside the
    # start points are not find's; duplicates and the unterminated tail go.
    assert parse_find0(raw) == ["/etc/x?/usr/bin/fake", "/usr/a?b"]


def test_dropins_failure_leaves_their_include_unread() -> None:
    main = b"Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"
    record = sshd_record(
        CommandRun("sshd-config", 0, len(main)), main, CommandRun("sshd-config-d", error="timeout")
    )
    assert record["checked"] and record["unread_includes"] == ["/etc/ssh/sshd_config.d/*.conf"]
    assert record["notes"] == [
        "/etc/ssh/sshd_config.d not read: the command did not finish (timeout)"
    ]
    result = SshHostResult("10.0.0.9", "ok", config={"sshd": record})
    root = by_plugin(result)[ROOT_LOGIN_PLUGIN_ID]
    assert "Not read (a value there may come first)" in root.evidence.summary


def test_check_state() -> None:
    assert check_state({"config": None}, ROOT_LOGIN_PLUGIN_ID) == (False, "level config not run")
    record = recorded("lab180").record()
    assert check_state(record, ROOT_LOGIN_PLUGIN_ID) == (True, "")
    assert check_state(record, WORLD_WRITABLE_PLUGIN_ID) == (True, "")


def test_not_logged_in_has_no_findings() -> None:
    result = recorded("lab180")
    result.status = "auth_failed"
    assert config_findings(result, NOW) == []


def test_a_cut_list_gives_a_lower_bound() -> None:
    # An Ubuntu 24.04 GitHub runner (2026-12-09): 4265 paths before max_output cut find's list.
    run = CommandRun("world-writable", None, 300, truncated=True)
    record = world_writable_record(run, b"/usr/share\0/usr/share/x\0/usr/sha")
    assert record["count"] == 2 and record["count_at_least"] is True
    result = SshHostResult("10.0.0.9", "ok")
    result.config = {"world_writable": record}
    (finding,) = config_findings(result, NOW)
    assert finding.title == "World-writable system paths (at least 2)"
    assert "listed at least 2 world-writable" in finding.evidence.summary
    whole = world_writable_record(CommandRun("world-writable", 0, 20), b"/usr/share\0")
    assert whole["count_at_least"] is False


def test_the_path_cap_gives_a_lower_bound() -> None:
    output = b"".join(b"/usr/p%d\0" % i for i in range(MAX_PATHS + 5))
    record = world_writable_record(CommandRun("world-writable", 0, len(output)), output)
    assert record["count"] == MAX_PATHS and record["count_at_least"] is True
    assert record["partial"] == f"only the first {MAX_PATHS} paths were read"
