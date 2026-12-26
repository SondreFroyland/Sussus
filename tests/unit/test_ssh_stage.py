"""The SSH stage over GuardedSsh and FakeBackend: what runs, what is recorded."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import asyncssh
import pytest

from sussus.discovery.models import Host, Service
from sussus.net.guarded import GuardedNet
from sussus.net.ssh import GuardedSsh, SshAuth, SshFailure
from sussus.ssh.checks import CONFIG_PLUGIN_IDS, check_state, config_findings
from sussus.ssh.inventory import SshHostResult
from sussus.ssh.stage import SshStage
from tests.helpers import NOW, FakeBackend, FakeSshConnection, fast_limiter, make_guard

FIXTURES = Path(__file__).parents[1] / "fixtures" / "ssh"
HOST_KEY = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
AUTH = SshAuth("ops", "key", "ssh-ed25519 SHA256:test")


def fixture(name: str, part: str) -> bytes:
    return (FIXTURES / name / part).read_bytes()


def entry(*hosts: str, **extra: Any) -> dict[str, Any]:
    return {
        "hosts": list(hosts),
        "user": "scan",
        "credential": "ops",
        "host_keys": [HOST_KEY],
        **extra,
    }


def stage_for(
    *entries: dict[str, Any],
    outputs: dict[str, Any] | None = None,
    include: tuple[str, ...] = (),
    level: str = "inventory",
    sudo: bool = False,
) -> tuple[SshStage, FakeBackend, list[FakeSshConnection]]:
    section = {"level": level, "targets": list(entries), "sudo": sudo}
    guard = make_guard(["10.20.0.0/24", *include], ssh=section)
    backend = FakeBackend()
    conns: list[FakeSshConnection] = []

    def connect(*_: Any) -> FakeSshConnection:
        conn = FakeSshConnection(outputs or {})
        conns.append(conn)
        return conn

    backend.ssh_handler = connect
    net = GuardedNet(guard, fast_limiter(), backend)
    login = GuardedSsh(net, guard.engagement.ssh.plan(), {"ops": AUTH})
    return SshStage(login, guard.engagement.scope.include_hostnames), backend, conns


def host(address: str = "10.20.0.5", *names: str, port: int = 22) -> Host:
    return Host(address=address, hostnames=names, services=(Service(port=port, name="ssh"),))


def distro(name: str) -> dict[str, Any]:
    fmt = {"debian12": "dpkg", "ubuntu2404": "dpkg", "rocky9": "rpm", "alpine320": "apk"}[name]
    return {
        "os-release": fixture(name, "os-release"),
        "uname": b"Linux 6.1.0-18-amd64 x86_64\n",
        fmt: fixture(name, "packages"),
    }


@pytest.mark.parametrize(
    ("name", "fmt", "count"),
    [("debian12", "dpkg", 88), ("ubuntu2404", "dpkg", 92), ("rocky9", "rpm", 146),
     ("alpine320", "apk", 14)],
)  # fmt: skip
async def test_inventory_runs_one_package_command(name: str, fmt: str, count: int) -> None:
    stage, backend, conns = stage_for(entry("10.20.0.5"), outputs=distro(name))
    result = await stage.run(host())
    assert result.status == "ok" and result.host_key == "SHA256:fake"
    assert result.identity == AUTH.label
    assert conns[0].ran == ["os-release", "uname", fmt]  # never probes the others
    assert result.package_format == fmt and len(result.packages) == count
    assert result.inventory_complete and result.notes == []
    assert result.kernel is not None and result.kernel.release == "6.1.0-18-amd64"
    assert backend.ssh_logins == [("10.20.0.5", 22, "scan", "ops")]


async def test_module_streams_are_read_only_when_a_module_build_is_installed() -> None:
    # tests/fixtures/ssh/alma8-nodejs20: AlmaLinux 8.10 with the nodejs:20 module.
    outputs = {
        "os-release": fixture("alma8-nodejs20", "os-release"),
        "uname": b"Linux 4.18.0-553.el8_10.x86_64 x86_64\n",
        "rpm": fixture("alma8-nodejs20", "packages"),
        "rpm-modules": fixture("alma8-nodejs20", "rpm-modules"),
    }
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs)
    result = await stage.run(host())
    assert conns[0].ran == ["os-release", "uname", "rpm", "rpm-modules"]
    assert result.modules_known and result.notes == []
    assert result.modules == dict.fromkeys(
        ("nodejs", "nodejs-docs", "nodejs-full-i18n", "npm"), "nodejs:20"
    )
    assert SshHostResult.load(result.record()).modules == result.modules


async def test_a_failed_module_query_is_noted_not_guessed() -> None:
    outputs = {
        "os-release": fixture("alma8-nodejs20", "os-release"),
        "uname": b"Linux 4.18.0 x86_64\n",
        "rpm": fixture("alma8-nodejs20", "packages"),
        "rpm-modules": (1, b"error: incorrect format: unknown tag\n"),
    }
    stage, _, _ = stage_for(entry("10.20.0.5"), outputs=outputs)
    result = await stage.run(host())
    assert result.inventory_complete and not result.modules_known and result.modules == {}
    assert result.notes == ["module streams not read: module packages not matched"]


async def test_record_round_trip() -> None:
    stage, _, _ = stage_for(entry("10.20.0.5"), outputs=distro("debian12"))
    result = await stage.run(host())
    record = result.record()
    assert SshHostResult.load(record).record() == record
    assert record["inventory_complete"] is True


async def test_usr_lib_os_release_fallback_and_unknown_os() -> None:
    outputs = {"os-release": (1, b""), "usr-os-release": b"ID=haiku\n", "uname": b"x y z\n"}
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs)
    result = await stage.run(host())
    assert conns[0].ran == ["os-release", "usr-os-release", "uname"]
    assert result.os is not None and result.os.id == "haiku"
    assert result.package_format is None and not result.inventory_complete
    assert "no known package database" in result.notes[0]


async def test_id_like_picks_the_database() -> None:
    outputs = {"os-release": b"ID=linuxmint\nID_LIKE='ubuntu debian'\n", "uname": b"a b c\n"}
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs)
    await stage.run(host())
    assert conns[0].ran[-1] == "dpkg"


async def test_closed_ssh_port_means_no_login() -> None:
    stage, backend, _ = stage_for(entry("10.20.0.5"))
    result = await stage.run(host(port=2222))
    assert result.status == "ssh_port_closed"
    assert backend.ssh_logins == []


async def test_failed_login_is_final_for_the_scan() -> None:
    stage, backend, _ = stage_for(entry("10.20.0.5"))

    def deny(*_: Any) -> None:
        raise SshFailure("auth_failed")

    backend.ssh_handler = deny
    assert (await stage.run(host())).status == "auth_failed"
    # The guard issues one login permit per host per scan: no second attempt.
    assert (await stage.run(host())).status == "refused"
    assert len(backend.ssh_logins) == 1


async def test_host_key_mismatch_records_the_offered_key() -> None:
    stage, backend, _ = stage_for(entry("10.20.0.5"))

    def mismatch(*_: Any) -> None:
        raise SshFailure("host_key_mismatch", "SHA256:offered")

    backend.ssh_handler = mismatch
    result = await stage.run(host())
    assert (result.status, result.host_key) == ("host_key_mismatch", "SHA256:offered")


async def test_host_named_by_two_entries_gets_no_login() -> None:
    stage, backend, _ = stage_for(
        entry("10.20.0.5"),
        entry("db1.lab.test", credential="ops"),
        include=("db1.lab.test",),
    )
    result = await stage.run(host("10.20.0.5", "db1.lab.test"))
    assert result.status == "ambiguous_target" and "2 ssh target entries" in result.notes[0]
    assert backend.ssh_logins == []
    # Only one listed name and no address entry: the name's entry is used.
    assert stage.wants(host("10.20.0.6", "db1.lab.test"))
    assert not stage.wants(host("10.20.0.6", "other.lab.test"))


async def test_failed_or_cut_package_list_is_incomplete() -> None:
    outputs = {**distro("debian12"), "dpkg": (2, b"ii \ta\t1\ta\t1\n")}
    stage, _, _ = stage_for(entry("10.20.0.5"), outputs=outputs)
    result = await stage.run(host())
    assert not result.inventory_complete and "exit status 2" in result.notes[0]

    outputs = {**distro("debian12"), "dpkg": SshFailure("timeout", "dpkg")}
    stage, _, _ = stage_for(entry("10.20.0.5"), outputs=outputs)
    result = await stage.run(host())
    assert result.status == "ok" and not result.inventory_complete
    dpkg = result.command("dpkg")
    assert dpkg is not None and dpkg.error == "timeout"
    assert "remaining commands skipped" in result.notes[0]


def recorded_config(name: str) -> dict[str, Any]:
    """The config commands' recorded output (tests/fixtures/ssh/README.md)."""
    outputs: dict[str, Any] = {}
    for command in ("sshd-config", "sshd-config-d", "world-writable"):
        status = int((FIXTURES / name / f"{command}.exit").read_text().strip())
        outputs[command] = (status, fixture(name, command))
    return outputs


async def test_level_config_runs_the_config_commands_in_table_order() -> None:
    outputs = distro("debian12") | recorded_config("lab180")
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs, level="config")
    result = await stage.run(host())
    # The main file includes the stock drop-in directory, so its command runs.
    assert conns[0].ran == [
        "os-release", "uname", "dpkg", "sshd-config", "sshd-config-d", "world-writable",
    ]  # fmt: skip
    assert result.config is not None
    assert result.config["sshd"]["values"]["permitrootlogin"]["value"] == "yes"
    assert result.config["world_writable"]["paths"] == [
        "/etc/lab-drop", "/usr/local/bin/lab-report-tool",
    ]  # fmt: skip
    assert all(c.seconds is not None for c in result.commands)
    assert SshHostResult.load(result.record()).config == result.config


async def test_no_dropin_command_without_the_include() -> None:
    outputs = distro("alpine320") | recorded_config("lab182")
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs, level="config")
    await stage.run(host())
    assert conns[0].ran == ["os-release", "uname", "apk", "sshd-config", "world-writable"]


async def test_unreadable_sshd_config_runs_no_dropin_command() -> None:
    outputs = distro("rocky9") | recorded_config("lab183")
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs, level="config")
    result = await stage.run(host())
    assert conns[0].ran == ["os-release", "uname", "rpm", "sshd-config", "world-writable"]
    assert result.config is not None and not result.config["sshd"]["checked"]
    assert not result.config["world_writable"]["checked"]


GIT_SSHD_CONFIG = b"PasswordAuthentication yes\nSubsystem sftp /usr/lib/ssh/sftp-server\n"


@pytest.mark.parametrize(
    "uname",
    [
        b"MSYS_NT-10.0-26100 3.6.4-b9f03e96.x86_64 x86_64\n",
        b"MINGW64_NT-10.0-20348 3.6.4-b9f03e96.x86_64 x86_64\n",
        b"CYGWIN_NT-10.0-20348 3.6.5-1.x86_64 x86_64\n",
        b"hello from autorun\r\nMSYS_NT-10.0-26100 3.6.4-b9f03e96.x86_64 x86_64\n",
    ],
)
@pytest.mark.parametrize("os_release", [None, b"ID=cygwin\nPRETTY_NAME=Cygwin\n"])
async def test_windows_behind_another_ssh_server_gets_no_more_commands(
    uname: bytes, os_release: bytes | None
) -> None:
    # Git's or Cygwin's tools answer; /etc/ssh/sshd_config is then their own copy.
    outputs: dict[str, Any] = {"uname": uname, "sshd-config": GIT_SSHD_CONFIG}
    if os_release is not None:
        outputs["os-release"] = os_release
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs, level="config", sudo=True)
    result = await stage.run(host())
    assert conns[0].ran[-1] == "uname" and conns[0].closed
    assert result.status == "ok" and not result.inventory_complete
    (note,) = result.notes
    assert note.startswith("a Windows host (uname: ") and "_NT-10.0-2" in note
    # The version is that of the Unix tools, not of a kernel.
    assert result.kernel is None and config_findings(result, NOW) == []
    for plugin_id in CONFIG_PLUGIN_IDS:  # what a diff says about an older finding
        assert check_state(result.record(), plugin_id) == (False, note)


async def test_no_answer_to_the_first_commands_ends_the_run() -> None:
    # cmd.exe knows neither cat nor uname; the message may come with exit status 0.
    for answer in ((1, b""), (0, b"'uname' is not recognized as a command\r\n")):
        stage, _, conns = stage_for(entry("10.20.0.5"), outputs={"uname": answer}, level="config")
        result = await stage.run(host())
        assert conns[0].ran == ["os-release", "usr-os-release", "uname"]
        (note,) = result.notes
        assert note.startswith("neither os-release nor uname")
        assert check_state(result.record(), CONFIG_PLUGIN_IDS[0]) == (False, note)


async def test_a_line_printed_by_the_shell_does_not_hide_the_uname_answer() -> None:
    # RHEL 6 has no os-release; bash prints what .bashrc echoes before the answer.
    outputs = recorded_config("lab180") | {
        "uname": b"Authorized users only\nLinux 2.6.32-754.el6.x86_64 x86_64\n"
    }
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs, level="config")
    result = await stage.run(host())
    assert conns[0].ran[-1] == "world-writable"
    assert result.kernel is not None and result.kernel.release == "2.6.32-754.el6.x86_64"


async def test_a_command_that_times_out_before_the_config_commands_is_the_reason() -> None:
    outputs = distro("debian12") | {"uname": SshFailure("timeout", "uname")}
    stage, _, _ = stage_for(entry("10.20.0.5"), outputs=outputs, level="config")
    result = await stage.run(host())
    assert check_state(result.record(), "sshd-password-auth") == (
        False, "command uname: timeout; remaining commands skipped"
    )  # fmt: skip


async def test_a_unix_without_os_release_still_gets_the_config_commands() -> None:
    outputs = {"uname": b"FreeBSD 14.3-RELEASE amd64\n"} | recorded_config("lab182")
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs, level="config")
    result = await stage.run(host())
    assert conns[0].ran[-2:] == ["sshd-config", "world-writable"]
    assert result.config is not None and result.config["sshd"]["checked"]


async def test_level_inventory_runs_no_config_command() -> None:
    outputs = distro("debian12") | recorded_config("lab180")
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs)
    result = await stage.run(host())
    assert conns[0].ran == ["os-release", "uname", "dpkg"] and result.config is None


async def test_a_timeout_in_find_keeps_the_sshd_result() -> None:
    outputs = distro("debian12") | recorded_config("lab180")
    outputs["world-writable"] = SshFailure("timeout", "world-writable")
    stage, _, _ = stage_for(entry("10.20.0.5"), outputs=outputs, level="config")
    result = await stage.run(host())
    assert result.config is not None and result.config["sshd"]["checked"]
    assert result.config["world_writable"] == {
        "checked": False,
        "reason": "command world-writable did not finish (timeout)",
    }
    assert "command world-writable: timeout; remaining commands skipped" in result.notes


def recorded_sudo(name: str) -> dict[str, Any]:
    outputs: dict[str, Any] = {}
    for command in ("sshd-effective", "sudoers"):
        status = int((FIXTURES / name / f"{command}.exit").read_text().strip())
        refused = (FIXTURES / name / f"{command}.stderr").exists()
        outputs[command] = (status, fixture(name, command), refused)
    return outputs


async def test_sudo_runs_its_two_commands_last() -> None:
    outputs = distro("debian12") | recorded_config("lab180") | recorded_sudo("lab180")
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs, level="config", sudo=True)
    result = await stage.run(host())
    assert conns[0].ran[-3:] == ["world-writable", "sshd-effective", "sudoers"]
    assert result.config is not None
    sudo = result.config["sudo"]
    assert sudo["sshd"]["values"]["permitrootlogin"] == "yes"
    assert sudo["sudoers"]["grants"][0]["users"] == ["deploy"]
    assert SshHostResult.load(result.record()).config == result.config


async def test_without_the_switch_no_sudo_command_runs() -> None:
    outputs = distro("debian12") | recorded_config("lab180") | recorded_sudo("lab180")
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs, level="config")
    result = await stage.run(host())
    assert "sshd-effective" not in conns[0].ran and "sudoers" not in conns[0].ran
    assert result.config is not None and "sudo" not in result.config


async def test_a_refusal_is_recorded_once_and_both_are_tried() -> None:
    outputs = distro("alpine320") | recorded_config("lab182") | recorded_sudo("lab182")
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs, level="config", sudo=True)
    result = await stage.run(host())
    assert conns[0].ran.count("sshd-effective") == 1 and conns[0].ran.count("sudoers") == 1
    assert result.config is not None
    assert result.config["sudo"]["sshd"]["reason"].startswith("sudo refused")
    assert result.command("sudoers").sudo_refused  # type: ignore[union-attr]
    assert result.record()["commands"][-1]["sudo_refused"] is True
    assert result.config["sshd"]["checked"]  # the file reading stays


async def test_a_timeout_in_sshd_t_marks_both_sudo_parts() -> None:
    outputs = distro("debian12") | recorded_config("lab180")
    outputs["sshd-effective"] = SshFailure("timeout", "sshd-effective")
    stage, _, conns = stage_for(entry("10.20.0.5"), outputs=outputs, level="config", sudo=True)
    result = await stage.run(host())
    assert result.config is not None
    assert result.config["world_writable"]["checked"]
    reason = "command sshd-effective did not finish (timeout)"
    assert result.config["sudo"] == {
        "sshd": {"checked": False, "reason": reason},
        "sudoers": {"checked": False, "reason": reason},
    }
    assert "sudoers" not in conns[0].ran
