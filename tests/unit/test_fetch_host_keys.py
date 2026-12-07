"""``fetch_host_keys``: the host keys for login rows that have no pins yet
(docs/ssh-ui-new-scan.md), against an asyncssh server on 127.0.0.1."""

from __future__ import annotations

import json
from pathlib import Path

import asyncssh
import pytest

from sussus.engagement.models import load_engagement
from sussus.service.scan import KeyRequest, ScanRefused, fetch_host_keys
from tests.unit.test_cli_scan import ENGAGEMENT_ID, engagement
from tests.unit.test_cli_scan_ssh import SshLab, ssh_lab

__all__ = ["ssh_lab"]  # the fixture

IDENTITY = {"os_user": "tester", "operator": "Ola"}


def events(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()]


def test_only_in_scope_single_hosts_are_asked(tmp_path: Path, ssh_lab: SshLab) -> None:
    # No ssh section: the rows of a form are not pinned yet. The scope decides.
    loaded = load_engagement(engagement(tmp_path))
    audit = tmp_path / "audit.jsonl"
    rows = fetch_host_keys(
        loaded,
        [
            KeyRequest(("127.0.0.1",), ssh_lab.port),
            KeyRequest(("10.99.0.1", "127.0.0.0/30", "not-listed.lab", "x y"), ssh_lab.port),
        ],
        identity=IDENTITY,
        audit_path=audit,
        confirmation=ENGAGEMENT_ID,
        prompt=None,
        via="web-ui",
    )
    fingerprint = asyncssh.import_public_key(ssh_lab.host_line).get_fingerprint("sha256")
    offered, outside, network, name, bad = rows
    assert (offered.key_line, offered.fingerprint, offered.pinned) == (
        ssh_lab.host_line,
        fingerprint,
        False,
    )
    assert outside.problem and not outside.key_line
    assert "network" in network.problem
    assert name.problem and bad.problem
    assert ssh_lab.auth == [] and ssh_lab.commands == []
    log = events(audit)
    names = [e["event"] for e in log]
    assert names[0] == "ssh_fingerprints" and names.count("ssh_host_key") == 1, names
    assert not any("login" in str(n) for n in names), names
    first = log[0]["data"]
    assert isinstance(first, dict)
    assert first["via"] == "web-ui"
    assert f"127.0.0.1:{ssh_lab.port}" in first["hosts"]  # type: ignore[operator]


def test_nothing_is_sent_without_confirmation_or_outside_the_window(
    tmp_path: Path, ssh_lab: SshLab
) -> None:
    request = [KeyRequest(("127.0.0.1",), ssh_lab.port)]
    loaded = load_engagement(engagement(tmp_path))
    with pytest.raises(ScanRefused):
        fetch_host_keys(
            loaded, request, identity=IDENTITY, audit_path=tmp_path / "a.jsonl",
            confirmation="WRONG-ID", prompt=None,
        )  # fmt: skip
    (tmp_path / "closed").mkdir()
    closed = load_engagement(engagement(tmp_path / "closed", window_open=False))
    with pytest.raises(ScanRefused, match="window"):
        fetch_host_keys(
            closed, request, identity=IDENTITY, audit_path=tmp_path / "b.jsonl",
            confirmation=ENGAGEMENT_ID, prompt=None,
        )  # fmt: skip
    with pytest.raises(ScanRefused):
        fetch_host_keys(
            loaded, [], identity=IDENTITY, audit_path=tmp_path / "c.jsonl",
            confirmation=ENGAGEMENT_ID, prompt=None,
        )  # fmt: skip
    assert not (tmp_path / "b.jsonl").exists() and not (tmp_path / "c.jsonl").exists()
