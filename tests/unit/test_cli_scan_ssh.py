"""`sussus scan` with an ssh section, through the real CLI, against an asyncssh
server on 127.0.0.1 (its own thread and event loop)."""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import asyncssh
import pytest
import yaml
from typer.testing import CliRunner

from sussus.audit.log import verify_audit_log
from sussus.cli.main import app
from sussus.net.ssh import COMMANDS
from sussus.report.html import render_html
from sussus.report.model import SshNotRun, build_report
from sussus.store.db import EngagementStore
from tests.unit.test_cli_scan import ENGAGEMENT_ID, engagement, scan_args

runner = CliRunner()
FIXTURES = Path(__file__).parents[1] / "fixtures" / "ssh"
PASSWORD = "lab-only-cli-Pa55word"
OUTPUTS = {
    COMMANDS["os-release"].text: (FIXTURES / "debian12" / "os-release").read_bytes(),
    COMMANDS["uname"].text: b"Linux 6.1.0-18-amd64 x86_64\n",
    COMMANDS["dpkg"].text: (FIXTURES / "debian12" / "packages").read_bytes(),
}


@dataclass
class SshLab:
    port: int
    host_line: str
    commands: list[str] = field(default_factory=list)
    auth: list[str] = field(default_factory=list)


@pytest.fixture
def ssh_lab() -> Iterator[SshLab]:
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    lab = SshLab(0, host_key.export_public_key().decode().strip())
    loop = asyncio.new_event_loop()
    ready = threading.Event()

    class Server(asyncssh.SSHServer):
        def begin_auth(self, username: str) -> bool:
            return True

        def password_auth_supported(self) -> bool:
            return True

        def validate_password(self, username: str, password: str) -> bool:
            lab.auth.append(username)
            return password == PASSWORD

    async def handle(process: asyncssh.SSHServerProcess[bytes]) -> None:
        lab.commands.append(str(process.command))
        process.stdout.write(OUTPUTS.get(str(process.command), b""))
        process.exit(0 if str(process.command) in OUTPUTS else 127)

    async def start() -> asyncssh.SSHAcceptor:
        server = await asyncssh.create_server(
            Server, "127.0.0.1", 0, server_host_keys=[host_key], process_factory=handle,
            encoding=None,
        )  # fmt: skip
        lab.port = server.sockets[0].getsockname()[1]
        return server

    holder: dict[str, Any] = {}

    def serve() -> None:
        asyncio.set_event_loop(loop)
        holder["server"] = loop.run_until_complete(start())
        ready.set()
        loop.run_forever()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    ready.wait(10)
    try:
        yield lab
    finally:
        holder["server"].close()
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)


def ssh_engagement(tmp_path: Path, lab: SshLab, **ssh: Any) -> Path:
    path = engagement(tmp_path)
    data = yaml.safe_load(path.read_text("utf-8"))
    data["ssh"] = {
        "level": "inventory",
        "targets": [
            {
                "hosts": ["127.0.0.1"],
                "port": lab.port,
                "user": "sussus-scan",
                "credential": "lab-pw",
                "host_keys": [lab.host_line],
            }
        ],
        **ssh,
    }
    path.write_text(yaml.safe_dump(data), "utf-8")
    return path


def credentials(tmp_path: Path, text: str | None = None) -> Path:
    (tmp_path / "pw").write_text(PASSWORD + "\n", "utf-8")
    (tmp_path / "pw").chmod(0o600)
    path = tmp_path / "creds.yaml"
    path.write_text(text or "lab-pw:\n  password_file: pw\n", "utf-8")
    path.chmod(0o600)
    return path


def args(tmp_path: Path, file: Path, lab: SshLab, *extra: str) -> list[str]:
    common = ("--ports", str(lab.port), "--skip-discovery", "--confirm-authorization")
    return scan_args(tmp_path, file, *common, ENGAGEMENT_ID, *extra)


def test_inventory_end_to_end_records_no_secret(tmp_path: Path, ssh_lab: SshLab) -> None:
    file = ssh_engagement(tmp_path, ssh_lab)
    creds = credentials(tmp_path)
    result = runner.invoke(app, args(tmp_path, file, ssh_lab, "--ssh-credentials", str(creds)))
    assert result.exit_code == 0, result.output
    assert "SSH login: level INVENTORY as 'sussus-scan' (credential lab-pw)" in result.output
    # Exactly the table's commands, one login.
    assert ssh_lab.commands == [
        COMMANDS["os-release"].text,
        COMMANDS["uname"].text,
        COMMANDS["dpkg"].text,
    ]
    assert ssh_lab.auth == ["sussus-scan"]

    log = tmp_path / "audit" / f"{ENGAGEMENT_ID}.jsonl"
    assert verify_audit_log(log).ok
    text = log.read_text("utf-8")
    records = [json.loads(line) for line in text.splitlines()]
    authorized = records[0]["data"]
    assert authorized["ssh"]["plan"]["level"] == "inventory"
    assert authorized["ssh"]["identities"] == {"lab-pw": "password"}
    assert authorized["ssh"]["known_hosts_sha256"] is None
    logins = [r["data"] for r in records if r["event"] == "ssh_login"]
    assert [(r["result"], r["user"]) for r in logins] == [("ok", "sussus-scan")]

    store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
    scan_id = authorized["scan_id"]
    (host,) = store.ssh_hosts(scan_id)
    assert host["status"] == "ok" and len(host["packages"]) == 88
    assert store.scan_info(scan_id)["ssh"]["plan"]["targets"][0]["credential"] == "lab-pw"
    store.close()
    # The password is nowhere: not in the audit log, the store or the output.
    assert PASSWORD not in text and PASSWORD not in result.output
    for path in (tmp_path / "data").rglob("*"):
        if path.is_file():
            assert PASSWORD.encode() not in path.read_bytes()


def test_ssh_section_needs_credentials(tmp_path: Path, ssh_lab: SshLab) -> None:
    file = ssh_engagement(tmp_path, ssh_lab)
    result = runner.invoke(app, args(tmp_path, file, ssh_lab))
    assert result.exit_code == 2, result.output
    assert "needs --ssh-credentials" in result.output
    assert not (tmp_path / "audit").exists() and ssh_lab.auth == []


def test_credentials_without_a_login_are_refused(tmp_path: Path, ssh_lab: SshLab) -> None:
    file = ssh_engagement(tmp_path, ssh_lab)
    extra = ("--ssh-credentials", str(credentials(tmp_path)), "--profile", "quick")
    result = runner.invoke(app, args(tmp_path, file, ssh_lab, *extra))
    assert result.exit_code == 2, result.output
    assert "logs in nowhere" in result.output


def test_a_profile_without_ssh_logs_in_nowhere_and_the_report_says_so(
    tmp_path: Path, ssh_lab: SshLab
) -> None:
    file = ssh_engagement(tmp_path, ssh_lab)
    result = runner.invoke(app, args(tmp_path, file, ssh_lab, "--profile", "discovery"))
    assert result.exit_code == 0, result.output
    assert ssh_lab.auth == [] and ssh_lab.commands == []

    store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
    (scan,) = store.scans(ENGAGEMENT_ID)
    assert store.ssh_hosts(scan.id) == []
    report = build_report(store, scan.id, lang="en", plugins={}, now=datetime.now(UTC))
    store.close()
    assert report.ssh_not_run == SshNotRun("inventory", ("127.0.0.1",))
    page = render_html(report)
    assert "the scan profile Host discovery (discovery) turns SSH login off" in page
    assert "listed for SSH login: 127.0.0.1." in page


def test_stale_credentials_file_is_refused(tmp_path: Path, ssh_lab: SshLab) -> None:
    file = ssh_engagement(tmp_path, ssh_lab)
    creds = credentials(tmp_path, "lab-pw:\n  password_file: pw\nold:\n  password_file: pw\n")
    result = runner.invoke(app, args(tmp_path, file, ssh_lab, "--ssh-credentials", str(creds)))
    assert result.exit_code == 2, result.output
    assert "does not use: old" in result.output
    assert PASSWORD not in result.output


def test_known_hosts_file_is_hashed_and_used(tmp_path: Path, ssh_lab: SshLab) -> None:
    (tmp_path / "known_hosts").write_text(
        f"[127.0.0.1]:{ssh_lab.port} {ssh_lab.host_line}\n", "utf-8"
    )
    file = ssh_engagement(tmp_path, ssh_lab, known_hosts="known_hosts")
    data = yaml.safe_load(file.read_text("utf-8"))
    data["ssh"]["targets"][0]["host_keys"] = []
    file.write_text(yaml.safe_dump(data), "utf-8")
    creds = credentials(tmp_path)
    result = runner.invoke(app, args(tmp_path, file, ssh_lab, "--ssh-credentials", str(creds)))
    assert result.exit_code == 0, result.output
    log = tmp_path / "audit" / f"{ENGAGEMENT_ID}.jsonl"
    authorized = json.loads(log.read_text("utf-8").splitlines()[0])["data"]
    assert len(authorized["ssh"]["known_hosts_sha256"]) == 64
    assert len(ssh_lab.commands) == 3

    # A missing known_hosts file stops the scan before anything is sent.
    (tmp_path / "known_hosts").unlink()
    result = runner.invoke(app, args(tmp_path, file, ssh_lab, "--ssh-credentials", str(creds)))
    assert result.exit_code == 2 and "ssh.known_hosts" in result.output


def test_fingerprints_exchange_keys_and_send_no_credential(tmp_path: Path, ssh_lab: SshLab) -> None:
    file = ssh_engagement(tmp_path, ssh_lab)
    fingerprint = asyncssh.import_public_key(ssh_lab.host_line).get_fingerprint("sha256")
    audit_dir = str(tmp_path / "audit")
    cmd = ["ssh", "fingerprints", str(file), "--audit-dir", audit_dir]
    refused = runner.invoke(app, cmd)  # no confirmation, no terminal: nothing sent
    assert refused.exit_code == 2, refused.output
    result = runner.invoke(app, [*cmd, "--confirm-authorization", ENGAGEMENT_ID])
    assert result.exit_code == 0, result.output
    assert f"127.0.0.1:{ssh_lab.port}  {ssh_lab.host_line}  {fingerprint}  (pinned)" in (
        result.output
    )
    assert ssh_lab.auth == [] and ssh_lab.commands == []
    log = tmp_path / "audit" / f"{ENGAGEMENT_ID}.jsonl"
    events = [json.loads(line) for line in log.read_text("utf-8").splitlines()]
    assert [e["event"] for e in events] == ["ssh_fingerprints", "ssh_host_key"]
    assert events[1]["data"]["fingerprint"] == fingerprint

    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
    data = yaml.safe_load(file.read_text("utf-8"))
    data["ssh"]["targets"][0]["host_keys"] = [other]
    file.write_text(yaml.safe_dump(data), "utf-8")
    result = runner.invoke(app, [*cmd, "--confirm-authorization", ENGAGEMENT_ID])
    assert "(not pinned)" in result.output


def test_dry_run_shows_the_ssh_plan_and_logs_in_nowhere(tmp_path: Path, ssh_lab: SshLab) -> None:
    file = ssh_engagement(tmp_path, ssh_lab)
    result = runner.invoke(app, [*scan_args(tmp_path, file, "--dry-run")])
    assert result.exit_code == 0, result.output
    assert "SSH login: level INVENTORY as 'sussus-scan' (credential lab-pw)" in result.output
    log = tmp_path / "audit" / f"{ENGAGEMENT_ID}.jsonl"
    record = json.loads(log.read_text("utf-8").splitlines()[0])["data"]
    assert record["ssh"]["level"] == "inventory"
    assert ssh_lab.auth == []


def test_scan_matches_the_inventory_against_distribution_advisories(
    tmp_path: Path, ssh_lab: SshLab
) -> None:
    from sussus.vulndb.db import VulnDb
    from sussus.vulndb.sources.distro import OSV_BASE, DebianSource
    from tests.helpers import FakeSyncClient

    slice_zip = Path(__file__).parents[1] / "fixtures" / "vulndb" / "distro" / "debian12-slice.zip"
    db_path = tmp_path / "vulndb.sqlite"
    client = FakeSyncClient(
        {
            OSV_BASE + "Debian/modified_id.csv": b"2026-12-06T17:00:00Z,X-1\n",
            OSV_BASE + "Debian/all.zip": slice_zip.read_bytes(),
        }
    )
    with VulnDb(db_path) as db:
        DebianSource().sync(client, db, tmp_path / "cache", lambda line: None)
    file = ssh_engagement(tmp_path, ssh_lab)
    creds = credentials(tmp_path)
    extra = ("--ssh-credentials", str(creds), "--db", str(db_path))
    result = runner.invoke(app, args(tmp_path, file, ssh_lab, *extra))
    assert result.exit_code == 0, result.output

    store = EngagementStore(tmp_path / "data" / ENGAGEMENT_ID / "engagement.sqlite")
    (scan,) = store.scans(ENGAGEMENT_ID)
    findings = [f for f in store.findings(scan.id) if f.plugin_id == "ssh-package-update"]
    assert sorted(f.title.split(": ", 1)[1].split(" (", 1)[0] for f in findings) == [
        "libzstd",
        "pam",
        "zlib",
    ]
    assert all(f.host == "127.0.0.1" and f.port is None for f in findings)
    (host,) = store.ssh_hosts(scan.id)
    assert host["matching"]["release"] == "debian:12"
    assert host["matching"]["packages_missing_updates"] == 3
    # The fixture's uname is a kernel with no installed image package (a container).
    assert host["matching"]["notes"] == [
        "kernel not matched: no installed package for the running kernel 6.1.0-18-amd64"
    ]
    store.close()
