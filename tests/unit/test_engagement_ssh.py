"""The engagement's ``ssh`` section (docs/ssh-auth-scanning.md section 2)."""

from __future__ import annotations

import base64
import hashlib
from collections import Counter
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from sussus.engagement.models import EngagementError
from sussus.engagement.ssh import fingerprint, parse_host_key
from sussus.net.ssh import COMMANDS
from sussus.scope.addresses import normalize_ip
from tests.helpers import load


def host_key_line(comment: str = "root@host") -> str:
    key = ed25519.Ed25519PrivateKey.generate().public_key()
    raw = key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    return f"{raw.decode()} {comment}"


KEY = host_key_line()


def target(**extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "hosts": ["10.20.0.10"],
        "user": "sussus-scan",
        "credential": "ops-key",
        "host_keys": [KEY],
    }
    entry.update(extra)
    return entry


def ssh(*targets: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"level": "inventory", "targets": list(targets), **extra}


def test_default_is_off_and_older_files_still_load() -> None:
    eng = load(["10.20.0.0/24"]).engagement
    assert eng.ssh.level == "off"
    assert not eng.ssh.plan().enabled


def test_a_valid_section_plans_and_records_no_secret() -> None:
    eng = load(
        ["10.20.0.0/24", "db1.lab.test"], ssh=ssh(target(hosts=["10.20.0.10", "db1.lab.test"]))
    ).engagement
    plan = eng.ssh.plan()
    assert plan.level == "inventory"
    record = plan.record()
    assert record["targets"][0]["credential"] == "ops-key"  # type: ignore[index]
    # The pin is recorded by fingerprint; the comment never travels.
    assert "root@host" not in str(record)
    assert plan.target_for(normalize_ip("10.20.0.10")) is not None
    assert plan.target_for(normalize_ip("10.20.0.11")) is None
    assert plan.target_for(normalize_ip("10.20.0.99"), "db1.lab.test") is not None


def test_profile_cap_lowers_the_level() -> None:
    eng = load(["10.20.0.0/24"], ssh=ssh(target(), level="config")).engagement
    assert eng.ssh.plan("inventory").level == "inventory"
    assert eng.ssh.plan("off").targets == ()


@pytest.mark.parametrize(
    ("section", "message"),
    [
        ({"level": "inventory", "targets": []}, "at least one entry"),
        (ssh(target(host_keys=[])), "host_keys or ssh.known_hosts"),
        (ssh(target(user="root")), "allow_root_login"),
        (ssh(target(user="administrator")), "allow_root_login"),  # Windows' built-in one
        (ssh(target(user="Bad User")), "user"),
        (ssh(target(credential="../x")), "credential"),
        (
            ssh(target(host_keys=["SHA256:Q0n1y8u3l0pM1yq7Zr9gT3fXbqB0r0b0x9s1HkM2c8E"])),
            "public-key line",
        ),
        (ssh(target(), target(hosts=["10.20.0.8/29"])), "overlap"),
        (ssh(target(hosts=["10.30.0.1"])), "not inside scope.include"),
        (ssh(target(hosts=["10.20.0.0/23"])), "not inside scope.include"),
        (ssh(target(hosts=["10.20.0.99"])), "scope.exclude"),
        (ssh(target(hosts=["other.lab.test"])), "not listed in scope.include"),
        (ssh(target(), sudo=True), "sudo"),
        (ssh(target(password="hunter2")), "password"),
    ],
)
def test_refusals(section: dict[str, Any], message: str) -> None:
    with pytest.raises(EngagementError, match=message):
        load(["10.20.0.0/24"], ["10.20.0.99"], ssh=section)


@pytest.mark.parametrize("user", ["root", "administrator"])
def test_root_with_the_flag_is_allowed(user: str) -> None:
    eng = load(["10.20.0.0/24"], ssh=ssh(target(user=user, allow_root_login=True))).engagement
    assert eng.ssh.targets[0].user == user


def test_known_hosts_replaces_pins() -> None:
    eng = load(
        ["10.20.0.0/24"], ssh=ssh(target(host_keys=[]), known_hosts="lab_known_hosts")
    ).engagement
    assert eng.ssh.known_hosts == "lab_known_hosts"


def test_host_key_parsing() -> None:
    key = parse_host_key(KEY)
    blob = base64.b64decode(KEY.split()[1])
    assert key.type == "ssh-ed25519"
    assert key.line == " ".join(KEY.split()[:2])
    expected = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    assert key.fingerprint == fingerprint(blob) == f"SHA256:{expected}"
    with pytest.raises(ValueError, match="does not hold"):
        parse_host_key("ssh-rsa " + KEY.split()[1])
    with pytest.raises(ValueError, match="base64"):
        parse_host_key("ssh-ed25519 not*base64")
    with pytest.raises(ValueError, match="not one Sussus pins"):
        parse_host_key("ssh-ed25519-cert-v01@openssh.com AAAA")


def test_sudo_needs_level_config_and_follows_the_profile_cap() -> None:
    with pytest.raises(EngagementError, match=r"ssh\.sudo needs ssh\.level 'config'"):
        load(["10.20.0.0/24"], ssh=ssh(target(), sudo=True))
    eng = load(["10.20.0.0/24"], ssh=ssh(target(), level="config", sudo=True)).engagement
    plan = eng.ssh.plan()
    assert plan.sudo and plan.record()["sudo"] is True
    assert "with sudo" in plan.describe()
    # A profile that lowers the level switches sudo off with it.
    assert not eng.ssh.plan("inventory").sudo
    # Without sudo the record is as before S4, so an older scan still resumes.
    plain = load(["10.20.0.0/24"], ssh=ssh(target(), level="config")).engagement.ssh.plan()
    assert "sudo" not in plain.record()


def test_confirmation_names_the_sudo_commands() -> None:
    from sussus.service.scan import ssh_confirmation_lines

    eng = load(["10.20.0.0/24"], ssh=ssh(target(), level="config", sudo=True)).engagement
    *_, linux, windows, kept, settings = ssh_confirmation_lines(eng.ssh.plan())
    assert linux.endswith(
        "sshd_config, world-writable system paths; sudo -n: sshd -T, "
        "cvtsudoers -f json /etc/sudoers (read-only; listed in the report)"
    )
    plain = load(["10.20.0.0/24"], ssh=ssh(target(), level="config")).engagement
    assert "sudo" not in "".join(ssh_confirmation_lines(plain.ssh.plan()))
    # The engagement does not say which hosts are Windows: their commands are named too.
    levels = Counter(c.level for c in COMMANDS.values() if c.platform == "windows")
    assert levels == {"inventory": 14, "config": 10}
    assert "Windows host" in windows and "reg.exe query, fourteen times" in windows
    assert "the names and versions in Windows' list of installed programs" in windows
    assert "the versions that SQL Server and Office have written down" in windows
    assert "the programs it knows" in kept and "not their names" in kept
    assert "names of SQL Server's instances" in kept
    assert "at this level 10 more" in settings and "Remote Desktop" in settings
    lower = load(["10.20.0.0/24"], ssh=ssh(target())).engagement.ssh.plan()
    assert ssh_confirmation_lines(lower)[-2:] == [windows, kept]
