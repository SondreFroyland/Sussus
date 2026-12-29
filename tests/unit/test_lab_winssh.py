"""The lab's SYNTHETIC Windows login target (lab/sshauth/winssh, .188): its answers are a
real host's recording, it takes the scan key only, and it logs what it is asked."""

from __future__ import annotations

import importlib.util
import json
import sys
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

import asyncssh
import pytest

from sussus.discovery.models import Host, Service
from sussus.matching.program_findings import ProgramsData, program_match
from sussus.net.backend import LiveBackend
from sussus.net.guarded import GuardedNet
from sussus.net.ssh import COMMANDS, GuardedSsh, SshAuth
from sussus.ssh.inventory import SshHostResult
from sussus.ssh.stage import SshStage
from sussus.ssh.windows_programs import PROGRAM_COMMANDS
from sussus.ssh.windows_settings import CHECKS, judge, settings_of
from tests.helpers import fast_limiter, make_guard
from tests.installed import programs_db

ROOT = Path(__file__).parents[2]
SSHAUTH = ROOT / "lab" / "sshauth"
WINSSH = SSHAUTH / "winssh"
KEYS = SSHAUTH / "keys"
WINDOWS = [c for c in COMMANDS.values() if c.platform == "windows"]


def _module(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"lab_{name}", WINSSH / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


winssh = _module("winssh")
make = _module("make_answers")


def test_committed_answers_are_the_recording() -> None:
    committed = json.loads((WINSSH / "answers.json").read_text(encoding="utf-8"))
    assert committed == make.build() and make.ANSWERS == WINSSH / "answers.json"
    states = winssh.load(WINSSH / "answers.json")
    for state in states.values():
        assert list(state) == [c.text for c in WINDOWS]
    differ = [c.id for c in WINDOWS if states["behind"][c.text] != states["updated"][c.text]]
    assert differ == [
        "win-ubr", "win-packages",
        "win-smb1-driver", "win-smb1", "win-nla", "win-nla-policy", "win-lsa-protection",
        *PROGRAM_COMMANDS,
    ]  # fmt: skip


@pytest.fixture
def home(tmp_path: Path) -> Path:
    (tmp_path / "answers.json").write_bytes((WINSSH / "answers.json").read_bytes())
    (tmp_path / "state").write_text("behind\n", encoding="ascii")
    (tmp_path / "commands.log").touch()
    return tmp_path


@pytest.fixture
async def port(home: Path) -> AsyncIterator[int]:
    server = await winssh.serve(
        home / "answers.json",
        KEYS / "host_188_ed25519",
        KEYS / "scan_ed25519.pub",
        home / "commands.log",
        "127.0.0.1",
        0,
    )
    async with server:
        yield server.get_port()


@pytest.fixture(autouse=True)
def _no_agent(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    yield


async def scan(port: int, key: asyncssh.SSHKey, level: str = "inventory") -> dict[str, Any]:
    pin = " ".join((KEYS / "host_188_ed25519.pub").read_text("ascii").split()[:2])
    target = {
        "hosts": ["127.0.0.1"], "port": port, "user": "sussus-scan", "credential": "lab",
        "host_keys": [pin],
    }  # fmt: skip
    section = {"level": level, "sudo": level == "config", "targets": [target]}
    guard = make_guard(["127.0.0.1"], ssh=section)
    net = GuardedNet(guard, fast_limiter(), LiveBackend(guard))
    auth = SshAuth("lab", "key", "ssh-ed25519 test", key=key)
    login = GuardedSsh(net, guard.engagement.ssh.plan(), {"lab": auth})
    stage = SshStage(login, guard.engagement.scope.include_hostnames)
    host = Host(address="127.0.0.1", services=(Service(port=port, name="ssh"),))
    return dict((await stage.run(host)).record())


def commands(home: Path) -> list[list[str]]:
    return [x.split("\t", 3) for x in (home / "commands.log").read_text("utf-8").splitlines()]


@pytest.mark.parametrize("level", ["inventory", "config"])
async def test_a_scan_logs_in_once_and_reads_the_state(
    home: Path, port: int, level: str, capsys: pytest.CaptureFixture[str]
) -> None:
    key = asyncssh.read_private_key(KEYS / "scan_ed25519")
    record = await scan(port, key, level)
    assert (record["status"], record["platform"]) == ("ok", "windows")
    assert record["inventory_complete"] is True
    assert (record["windows"]["build"], record["windows"]["revision"]) == (20348, 5870)
    # The table's Windows commands of the level and nothing else: no sudo, no find.
    asked = [c for c in WINDOWS if level == "config" or c.level == "inventory"]
    assert [c[1:] for c in commands(home)] == [["sussus-scan", "tty=no", c.text] for c in asked]
    settings = settings_of(record)
    if level == "config":
        assert settings is not None
        assert {k: v.verdict for k, v in judge(settings).items()} == dict.fromkeys(CHECKS, "weak")
    else:
        assert settings is None
    lines = capsys.readouterr().out.splitlines()
    assert sum(line.startswith("Connection from 127.0.0.1 port ") for line in lines) == 1
    (accepted,) = [line for line in lines if not line.startswith("Connection from ")]
    assert accepted.startswith("Accepted publickey for sussus-scan from 127.0.0.1 port ")

    (home / "state").write_text("updated\n", encoding="ascii")
    record = await scan(port, key, level)
    assert record["windows"]["revision"] == 6019
    if level == "config":
        settings = settings_of(record)
        assert settings is not None
        # The error texts came over the wire: an absent key is told from a refused one.
        assert settings["win-smb1-driver"] == {"state": "absent", "missing": "key"}
        assert {k: (v.verdict, v.why) for k, v in judge(settings).items()} == {
            "windows-smb1-on": ("not_weak", "not_installed"),
            "windows-nla-off": ("not_weak", "nla_on"),
            "windows-lsa-protection-off": ("not_set", ""),
        }


async def test_the_programs_of_each_state_and_nothing_of_the_others(
    home: Path, port: int, tmp_path: Path
) -> None:
    """What the lab test expects of .188's list, here without the lab: an old 7-Zip and an old
    WinSCP (32-bit list only), a PostgreSQL out of support, and no word from the host."""
    key = asyncssh.read_private_key(KEYS / "scan_ed25519")
    now = datetime(2026, 12, 29, tzinfo=UTC)
    found, told = {}, {}
    with programs_db(tmp_path / "v.sqlite") as db:
        data = ProgramsData(db, now.date().isoformat())
        for state in winssh.STATES:
            (home / "state").write_text(state, encoding="ascii")
            record = await scan(port, key)
            match = program_match(data, SshHostResult.load(record), now)
            assert match is not None and match.record["checked"] and not match.record["unread"]
            assert match.record["not_compared"] == {
                "SQL Server LocalDB": "no_builds",
                "VLC media player": "not_read",
            }
            assert match.record["resembling"] == ["PaperCut"]
            assert [record["programs"][v]["entries"] for v in ("64", "32")] == [8, 2]
            assert [record["programs"][v]["reason"] for v in ("sql", "office")] == ["", ""]
            assert record["programs"]["64"]["unknown"] == 1
            found[state] = {(f.plugin_id, f.component): f for f in match.findings}
            told[state] = json.dumps(
                [record, match.record, [f.model_dump(mode="json") for f in match.findings]]
            )
    assert found["updated"] == {}
    behind = {key: (f.title, f.kev) for key, f in found["behind"].items()}
    assert behind == {
        ("windows-program-outdated", "installed:7-zip/"): (
            "7-Zip 22.01: 2 known flaws, 1 of them exploited (update to 26.01)", True,
        ),
        ("windows-program-eol", "installed:postgresql/14"): (
            "PostgreSQL 14.25 is out of support", False,
        ),
        ("windows-program-outdated", "installed:winscp/"): (
            "WinSCP 6.1.1: 2 known flaws (update to 6.3.3)", False,
        ),
        ("windows-program-outdated", "installed:sql-server/2022 CU"): (
            "SQL Server 2022 (16.0.4250.1): 2 known flaws (update to 16.0.4335.5 (KB5133578))",
            False,
        ),
        ("windows-program-outdated", "installed:office-ltsc/2024"): (
            "Microsoft Office LTSC 2024 (16.0.17932.21056): 1 known flaw, which is exploited"
            " (update to 16.0.17932.21140)", True,
        ),
        ("windows-program-outdated", "installed:dotnet/10.0"): (
            ".NET 10.0.0: 15 known flaws, 1 of them exploited (update to 10.0.16)", True,
        ),
        ("windows-program-outdated", "installed:edge/"): (
            "Microsoft Edge 159.0.4402.55: 1 known flaw (update to 159.0.4402.70)", False,
        ),
    }  # fmt: skip
    # The marker stands in each made-up entry, also in its key, and in none of what is kept.
    sent = json.dumps(winssh.load(WINSSH / "answers.json"))
    for word in (make.MADE_UP, "Blood Sugar", "<script", "\\u001b", "Edge Update"):
        assert word in sent
        assert not [state for state, text in told.items() if word in text], word


async def test_another_key_is_refused(
    home: Path, port: int, capsys: pytest.CaptureFixture[str]
) -> None:
    record = await scan(port, asyncssh.generate_private_key("ssh-ed25519"))
    assert record["status"] == "auth_failed"
    assert commands(home) == []
    lines = capsys.readouterr().out.splitlines()
    assert [line.split(" from ")[0] for line in lines] == [
        "Connection", "Failed publickey for sussus-scan",
    ]  # fmt: skip


def connect(port: int, key: Any) -> Any:
    return asyncssh.connect(
        "127.0.0.1", port, username="sussus-scan", client_keys=[key],
        known_hosts=None, agent_path=None, config=None,
    )  # fmt: skip


async def test_the_right_key_with_a_wrong_signature_is_a_failed_attempt(
    port: int, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (pair,) = asyncssh.load_keypairs(asyncssh.read_private_key(KEYS / "scan_ed25519"))
    sign = pair.sign
    monkeypatch.setattr(pair, "sign", lambda data: sign(data + b"x"))
    with pytest.raises(asyncssh.PermissionDenied):
        async with connect(port, pair):
            pass
    lines = capsys.readouterr().out.splitlines()
    assert [line.split(" from ")[0] for line in lines] == [
        "Connection", "Failed publickey for sussus-scan",
    ]  # fmt: skip


async def test_another_request_is_logged_and_refused(home: Path, port: int) -> None:
    async with connect(port, asyncssh.read_private_key(KEYS / "scan_ed25519")) as connection:
        assert connection.get_extra_info("server_version") == "SSH-2.0-OpenSSH_for_Windows_9.5"
        result = await connection.run("cat /etc/os-release\n#x")
        assert result.exit_status == 1 and not result.stdout
        assert "'cat' is not recognized" in str(result.stderr)
        assert (await connection.run(None, term_type="xterm")).exit_status == 1
        assert (await connection.run("ver", request_pty="force")).exit_status == 1
        with pytest.raises(asyncssh.Error):
            await connection.start_sftp_client()
        with pytest.raises(asyncssh.Error):
            await connection.run("", subsystem="netconf")
        with pytest.raises(asyncssh.Error):
            await connection.open_connection("127.0.0.1", 3389)
        with pytest.raises(asyncssh.ChannelListenError):
            await connection.start_server(lambda *_: None, "127.0.0.1", 8080)
        with pytest.raises(asyncssh.Error):
            await connection.open_unix_connection("/run/x")
        # The connection still answers what the table asks.
        assert (await connection.run(COMMANDS["win-build"].text)).exit_status == 0
    assert [c[2:] for c in commands(home)] == [
        ["tty=no", "cat /etc/os-release\\n#x"],
        ["tty=yes", "<shell>"],
        ["tty=yes", "ver"],  # a terminal without a name
        ["tty=no", "<subsystem sftp>"],
        ["tty=no", "<subsystem netconf>"],
        ["tty=no", "<forward to 127.0.0.1 3389>"],
        ["tty=no", "<forward from 127.0.0.1 8080>"],
        ["tty=no", "<forward to /run/x>"],
        ["tty=no", COMMANDS["win-build"].text],
    ]
