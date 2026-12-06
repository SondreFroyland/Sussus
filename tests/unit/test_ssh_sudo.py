"""``ssh.sudo`` (docs/ssh-sudo.md): sshd -T and cvtsudoers records, and who may
run anything as root without a password, checked against sudo's own answers
(tests/fixtures/ssh/README.md, "ssh.sudo")."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sussus.findings.models import Confidence, Severity
from sussus.ssh.checks import (
    ROOT_LOGIN_PLUGIN_ID,
    SUDO_NOPASSWD_PLUGIN_ID,
    check_state,
    config_findings,
)
from sussus.ssh.inventory import CommandRun, SshHostResult
from sussus.ssh.sudo import (
    REFUSED,
    Grant,
    nopasswd_all,
    parse_sshd_t,
    sshd_effective_record,
    sudoers_record,
)
from tests.unit.test_ssh_config_checks import recorded

FIXTURES = Path(__file__).parents[1] / "fixtures" / "ssh"
NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
GROUPS = {"alice": {"wheel2"}, "lee": {"nopw"}}


def verdict(grants: list[Grant], user: str) -> str:
    """What Sussus says of one user: yes (a certain grant), probable, or no."""
    found = "no"
    for grant in grants:
        names = set(grant.users)
        if (
            user in names
            or any(f"%{g}" in names for g in GROUPS.get(user, ()))
            or ("ALL" in names and user not in grant.excluded)
        ):
            if grant.certain:
                return "yes"
            found = "probable"
    return found


def truth_cases() -> list[tuple[str, str, str]]:
    cases = []
    for path in sorted((FIXTURES / "sudoers").glob("*.truth")):
        for line in path.read_text().splitlines():
            user, answer = line.split()
            cases.append((path.stem, user, answer))
    return cases


# Where Sussus says "probable" though sudo said no in the container, and why
# that is the right answer for a scanner that cannot see it.
PROBABLE_BUT_NO = {
    # the rule is "ALL, !kim web1 = ...": every user but kim, on host web1 only;
    # the container is not web1, and Sussus does not read the host's name
    **{(f"{img}-1", u): "host" for img in ("debian-old", "alpine-old", "rocky-old")
       for u in ("dave", "erin", "henry", "ivan", "mallory")},
    ("debian-old-8", "r1"): "host",  # r1 web1=(ALL) NOPASSWD: ALL
    # Defaults:root !authenticate is printed like Defaults>root !authenticate
    **{(f"{img}-6", "r1"): "binding" for img in ("debian-old", "alpine-old", "rocky-old")},
}  # fmt: skip


@pytest.mark.parametrize(("case", "user", "answer"), truth_cases())
def test_agrees_with_sudo(case: str, user: str, answer: str) -> None:
    doc = json.loads((FIXTURES / "sudoers" / f"{case}.json").read_text())
    grants, _ = nopasswd_all(doc)
    said = verdict(grants, user)
    if answer == "yes":
        assert said in ("yes", "probable")
    elif (case, user) in PROBABLE_BUT_NO:
        assert said == "probable"
    else:
        assert said == "no"


def test_truth_table_is_all_there() -> None:
    # 26 recordings, 3 sudo versions: losing a fixture must not pass silently.
    assert len(truth_cases()) == 88


@pytest.mark.parametrize(
    ("case", "user", "certain", "why"),
    [
        ("debian-old-1", "alice", True, "NOPASSWD tag"),  # through User_Alias and Cmnd_Alias
        ("debian-old-1", "bob", True, "NOPASSWD tag"),  # ALL, !/usr/bin/passwd is still all
        ("debian-old-1", "frank", True, "NOPASSWD tag"),  # no runas list: root
        ("debian-old-1", "%nopw", True, "Defaults:%nopw !authenticate"),  # lee's group
        ("debian-old-1", "carol", False, "Defaults:carol !authenticate"),
        ("debian-old-3", "r1", False, "Defaults>root !authenticate"),
        ("debian-old-5", "g1", True, "Defaults !authenticate"),
        ("debian-old-8", "alice", False,
         "Defaults:%wheel2 !authenticate (if a user of the rule is in group wheel2)"),
    ],
)  # fmt: skip
def test_why_and_certainty(case: str, user: str, certain: bool, why: str) -> None:
    doc = json.loads((FIXTURES / "sudoers" / f"{case}.json").read_text())
    grants, _ = nopasswd_all(doc)
    (grant,) = [g for g in grants if user in g.users]
    assert (grant.certain, grant.why) == (certain, why)


def test_parse_sshd_t() -> None:
    values = parse_sshd_t((FIXTURES / "lab180" / "sshd-effective").read_text())
    assert values == {
        "permitrootlogin": "yes", "passwordauthentication": "yes", "permitemptypasswords": "yes",
    }  # fmt: skip


@pytest.mark.parametrize(
    ("run", "reason"),
    [
        (CommandRun("sudoers", 1, 0, sudo_refused=True), REFUSED),
        (CommandRun("sudoers", 127, 0), "sudo is not installed (exit status 127)"),
        (CommandRun("sudoers", error="timeout"), "cvtsudoers did not finish (timeout)"),
        (CommandRun("sudoers", None, 9, truncated=True),
         "the output of cvtsudoers was cut at 9 bytes"),
        (CommandRun("sudoers", 1, 0), "cvtsudoers failed (exit status 1)"),
        (CommandRun("sudoers", 0, 5), "cvtsudoers printed no JSON"),
    ],
)  # fmt: skip
def test_sudoers_record_states(run: CommandRun, reason: str) -> None:
    assert sudoers_record(run, b"nope{") == {"checked": False, "reason": reason}


def test_sshd_effective_needs_every_keyword() -> None:
    record = sshd_effective_record(CommandRun("sshd-effective", 0, 20), b"port 22\n")
    assert not record["checked"]
    assert record["reason"].startswith("sshd -T printed no value for permitrootlogin")


def with_sudo(name: str) -> SshHostResult:
    """A recorded lab host with the sudo commands' recorded output added."""
    result = recorded(name)
    folder = FIXTURES / name
    sudo = {}
    for command, part, build in (
        ("sshd-effective", "sshd", sshd_effective_record),
        ("sudoers", "sudoers", sudoers_record),
    ):
        data = (folder / command).read_bytes()
        status = int((folder / f"{command}.exit").read_text())
        stderr = folder / f"{command}.stderr"
        refused = stderr.exists() and stderr.read_bytes().startswith(b"sudo: ")
        sudo[part] = build(CommandRun(command, status, len(data), sudo_refused=refused), data)
    assert result.config is not None
    result.config["sudo"] = sudo
    return result


def test_lab180_sudo_confirms_and_finds_the_planted_rule() -> None:
    found = {f.plugin_id: f for f in config_findings(with_sudo("lab180"), NOW)}
    root = found[ROOT_LOGIN_PLUGIN_ID]
    assert root.confidence == Confidence.CONFIRMED and root.via == "ssh:sshd-effective"
    assert root.evidence.summary == (
        "sshd -T as root (through sudo): permitrootlogin yes. Set at /etc/ssh/sshd_config line 15."
    )
    sudo = found[SUDO_NOPASSWD_PLUGIN_ID]
    assert (sudo.severity, sudo.confidence, sudo.via) == (
        Severity.MEDIUM, Confidence.CONFIRMED, "ssh:sudoers",
    )  # fmt: skip
    assert sudo.title == "sudo gives root without a password (1)"
    assert "deploy (as ALL; NOPASSWD tag)" in sudo.evidence.summary


def test_lab181_stays_silent() -> None:
    result = with_sudo("lab181")
    assert config_findings(result, NOW) == []
    assert check_state(result.record(), SUDO_NOPASSWD_PLUGIN_ID) == (True, "")


def test_lab182_refused_keeps_the_file_reading() -> None:
    result = with_sudo("lab182")
    assert result.config["sudo"]["sshd"] == {"checked": False, "reason": REFUSED}  # type: ignore[index]
    # The files were read as the scan account all the same (S3), and are clean.
    assert result.config["sshd"]["checked"]  # type: ignore[index]
    assert config_findings(result, NOW) == []
    assert check_state(result.record(), ROOT_LOGIN_PLUGIN_ID) == (True, "")
    assert check_state(result.record(), SUDO_NOPASSWD_PLUGIN_ID) == (False, REFUSED)


def test_lab183_sshd_t_reads_what_the_scan_account_cannot() -> None:
    result = with_sudo("lab183")
    record = result.record()
    assert not result.config["sshd"]["checked"]  # type: ignore[index]
    # Rocky's 0600 sshd_config: checked now, through sshd -T.
    assert check_state(record, ROOT_LOGIN_PLUGIN_ID) == (True, "")
    assert config_findings(result, NOW) == []


def test_no_sudo_part_means_not_set() -> None:
    assert check_state(recorded("lab180").record(), SUDO_NOPASSWD_PLUGIN_ID) == (
        False, "ssh.sudo not set",
    )  # fmt: skip
