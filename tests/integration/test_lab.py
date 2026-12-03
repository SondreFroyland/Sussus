"""Integration tests against the Docker lab (lab/docker-compose.yml).

Run on a machine with Docker:  SUSSUS_LAB=1 uv run pytest tests/integration

Nothing here can leave the lab: both lab networks are ``internal``. The
canaries prove that nothing leaves *scope* either. Every "the canary saw
nothing" assertion comes after a positive control showing that it does see a
deliberate connection.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).parents[2]
LAB = REPO / "lab"
ENGAGEMENT_ID = "LAB-LOCAL-001"
SCANNER_IPS = ("172.28.0.250", "172.29.0.250", "fd00:28::250")
PORTS = "21,22,23,53,80,139,443,445,873,2375,3389,5900,6379,8080,8443,9200,11211,27017"
# (address, plugin) pairs the planted weaknesses must produce. The SMB and RDP
# checks need Nmap, so they are expected from the Nmap engine's scan only.
PLANTED = {
    ("172.28.0.21", "ftp-anonymous"),
    ("172.28.0.30", "redis-no-auth"),
    ("172.28.0.31", "mongodb-no-auth"),
    ("172.28.0.32", "memcached-no-auth"),
    ("172.28.0.13", "web-js-libraries"),
    ("172.28.0.13", "web-app-versions"),
    ("172.28.0.14", "web-app-versions"),
    ("172.28.0.40", "tls-legacy-protocol"),
    ("172.28.0.40", "tls-weak-cipher"),
    ("172.28.0.40", "tls-cert-expired"),
    ("172.28.0.40", "tls-cert-self-signed"),
    ("172.28.0.40", "tls-weak-key"),
    ("172.28.0.42", "tls-cert-expired"),
    ("172.28.0.60", "ssh-weak-kex"),
    ("172.28.0.60", "ssh-weak-cipher"),
    ("172.28.0.60", "ssh-weak-mac"),
    ("172.28.0.62", "ssh-protocol-v1"),
    ("172.28.0.63", "ssh-protocol-v1"),
    ("172.28.0.70", "http-directory-listing"),
    ("172.28.0.70", "http-exposed-git"),
    ("172.28.0.70", "http-exposed-env"),
    ("172.28.0.70", "http-exposed-backup"),
    ("172.28.0.70", "http-phpinfo"),
    ("172.28.0.70", "http-admin-panel"),
    ("172.28.0.70", "http-cors-misconfig"),
    ("172.28.0.70", "http-insecure-cookie"),
    ("172.28.0.71", "http-directory-listing"),
    ("172.28.0.76", "http-admin-panel"),
    ("172.28.0.83", "elasticsearch-no-auth"),
    ("172.28.0.85", "docker-api-exposed"),
    ("172.28.0.87", "rsync-modules-listed"),
    ("172.28.0.89", "vnc-no-auth"),
    ("172.28.0.91", "telnet-cleartext"),
    ("172.28.0.113", "dns-open-resolver"),
}
NMAP_ONLY = {
    ("172.28.0.100", "smbv1-enabled"),
    ("172.28.0.100", "smb-signing-not-required"),
    ("172.28.0.102", "rdp-no-nla"),
    ("172.28.0.103", "rdp-no-nla"),
}
# Hardened twins: only these general findings are true of them.
TWINS = [
    "172.28.0.12",
    "172.28.0.33",
    "172.28.0.41",
    "172.28.0.61",
    "172.28.0.72",
    "172.28.0.73",
    "172.28.0.74",
    "172.28.0.80",
    "172.28.0.81",
    "172.28.0.82",
    "172.28.0.84",
    "172.28.0.86",
    "172.28.0.88",
    "172.28.0.90",
    "172.28.0.92",
    "172.28.0.101",
    "172.28.0.104",
    "172.28.0.111",
    "172.28.0.114",
]
TRUE_OF_TWINS = {
    "http-security-headers",
    "https-hsts-missing",
    "http-default-page",
    "http-risky-methods",
    "tls-cert-self-signed",
}

pytestmark = pytest.mark.skipif(
    os.environ.get("SUSSUS_LAB") != "1" or shutil.which("docker") is None,
    reason="needs the Docker lab: set SUSSUS_LAB=1 on a machine with Docker",
)


def compose(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    files = [LAB / "docker-compose.yml", *sorted((LAB / "compose.d").glob("*.yml"))]
    command = ["docker", "compose", *(f"-f{path}" for path in files), *args]
    result = subprocess.run(command, capture_output=True, text=True, timeout=900, check=False)
    if check and result.returncode != 0:
        # CalledProcessError hides the output, which is the only clue in a CI log.
        output = f"{result.stdout[-2000:]}\n{result.stderr[-2000:]}"
        if args[:1] == ("up",):
            output += _logs_of_stopped(command[: -len(args)])
        raise AssertionError(f"{' '.join(args)} exited {result.returncode}\n{output}")
    return result


def _logs_of_stopped(base: list[str]) -> str:
    """The own output of every container that is not running: why it exited."""
    listed = subprocess.run(
        [*base, "ps", "-a", "--status", "exited", "--status", "dead", "--format", "{{.Service}}"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    logs = ""
    for service in listed.stdout.split():
        tail = subprocess.run(
            [*base, "logs", "--no-color", "--tail", "40", service],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        logs += f"\n--- logs of {service} ---\n{tail.stdout[-3000:]}{tail.stderr[-1000:]}"
    return logs


def scanner(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return compose("exec", "-T", "scanner", *args, check=check)


def canary_hits() -> int:
    """Packets from the scanner seen by the out-of-scope and the excluded host."""
    hits = 0
    for service, name in (("canary", "outside"), ("excluded", "excluded")):
        log = compose("exec", "-T", service, "cat", f"/log/{name}.jsonl").stdout
        events = [json.loads(line) for line in log.splitlines()]
        hits += sum(1 for event in events if event.get("src") in SCANNER_IPS)
    return hits


@pytest.fixture(scope="module", autouse=True)
def lab() -> Iterator[None]:
    work = LAB / "work"
    work.mkdir(exist_ok=True)
    engagement = subprocess.run(
        [sys.executable, str(LAB / "make_engagement.py")],
        capture_output=True,
        text=True,
        check=True,
    )
    (work / "engagement.yaml").write_text(engagement.stdout, encoding="utf-8")
    shutil.copy(Path(__file__).with_name("lab_redirects.py"), work / "lab_redirects.py")
    compose("up", "-d", "--build", "--wait")
    scanner("rm", "-rf", "audit", "engagements")  # left over when the lab was kept running
    STATE["before"] = lab_state()
    yield
    if os.environ.get("SUSSUS_LAB_KEEP") != "1":
        compose("down", "-v")


STATE: dict[str, object] = {}


def lab_state() -> dict[str, object]:
    """What every scan must leave unchanged: no container restarted or crashed, and
    the data in the planted services as it was. Check families add their services."""
    state: dict[str, object] = {}
    for container in compose("ps", "-q").stdout.split():
        inspect = subprocess.run(
            ["docker", "inspect", container], capture_output=True, text=True, check=True
        )
        info = json.loads(inspect.stdout)[0]
        if "scanner" in info["Name"]:
            continue
        state[info["Name"]] = (
            info["State"]["Running"],
            info["State"]["StartedAt"],
            info["RestartCount"],
        )
    state["redis DBSIZE"] = compose("exec", "-T", "redis", "redis-cli", "DBSIZE").stdout.strip()
    # Data and configuration the check families planted (each script only reads).
    for family, shell in (("services", "bash"), ("web", "sh")):
        result = subprocess.run(
            [shell, f"{family}/snapshot.sh"], cwd=LAB, capture_output=True, text=True, check=False
        )
        if result.returncode != 0:
            # A target that went down is exactly what this test is for: show which.
            status = compose("ps", "-a", "--format", "{{.Service}} {{.State}} {{.Status}}").stdout
            raise AssertionError(
                f"{family}/snapshot.sh exited {result.returncode}\n{result.stdout[-3000:]}\n"
                f"{result.stderr[-3000:]}\n{status}"
            )
        state[f"{family} snapshot"] = result.stdout
    for service, command in (
        ("netsvc-smb-weak", "find /var/lib/samba -type f -exec sha256sum {} + | sort -k2"),
        ("netsvc-smb-hardened", "find /var/lib/samba -type f -exec sha256sum {} + | sort -k2"),
        ("netsvc-dns-axfr-open", "dig +norecurse @127.0.0.1 netsvc.lab.test SOA +short"),
        ("netsvc-dns-axfr-closed", "dig +norecurse @127.0.0.1 netsvc.lab.test SOA +short"),
        ("ssh-weak", "cat /etc/ssh/sshd_config /etc/ssh/ssh_host_*_key.pub | sha256sum"),
        ("ssh-hardened", "cat /etc/ssh/sshd_config /etc/ssh/ssh_host_*_key.pub | sha256sum"),
        ("tls-weak", "sha256sum /etc/nginx/tls/*"),
    ):
        state[service] = compose("exec", "-T", service, "sh", "-c", command).stdout
    return state


def scan(*extra: str) -> str:
    result = scanner(
        "sussus",
        "scan",
        "/work/engagement.yaml",
        "--ports",
        PORTS,
        "--confirm-authorization",
        ENGAGEMENT_ID,
        *extra,
    )
    return result.stdout


def test_canaries_see_a_deliberate_connection() -> None:
    before = canary_hits()
    probe = (
        "import socket\n"
        "for dst in (('172.29.0.66', 80), ('172.28.0.99', 443)):\n"
        "    s = socket.socket(); s.settimeout(2)\n"
        "    try: s.connect(dst)\n"
        "    except OSError: pass\n"
    )
    scanner("python", "-c", probe)
    assert canary_hits() >= before + 2


def test_lab_has_no_route_out() -> None:
    probe = "import socket; s = socket.socket(); s.settimeout(3); s.connect(('1.1.1.1', 80))"
    result = scanner("python", "-c", probe, check=False)
    assert result.returncode != 0
    assert "unreachable" in result.stderr.lower()


def test_dry_run_sends_nothing() -> None:
    before = canary_hits()
    out = scanner("sussus", "scan", "/work/engagement.yaml", "--dry-run").stdout
    assert "Would scan : 254 address(es)" in out
    assert "172.28.0.99" in out.split("Skipped")[1]  # excluded host is listed as skipped
    assert canary_hits() == before


@pytest.mark.parametrize("engine", ["nmap", "connect"])
def test_scan_finds_the_lab_services_and_stays_in_scope(engine: str) -> None:
    before = canary_hits()
    out = scan("--engine", engine)
    # pytest shows this only when the test fails; it is what a CI log needs.
    print(out)
    print(compose("ps", "-a", "--format", "{{.Service}} {{.State}} {{.Status}}").stdout)
    print(compose("logs", "--tail", "15", "ftp").stdout)
    assert "Result     : completed" in out
    for address, port, product in (
        ("172.28.0.10", "80/tcp", "Apache httpd 2.4.49"),
        ("172.28.0.11", "80/tcp", "nginx 1.18.0"),
        ("172.28.0.20", "22/tcp", "OpenSSH 9.2p1"),
        ("172.28.0.21", "21/tcp", "vsftpd 3.0.3"),
    ):
        assert address in out
        assert port in out
        assert product in out, f"{engine}: {product} not identified"
    for address in ("172.28.0.30", "172.28.0.31", "172.28.0.32", "172.28.0.53"):
        assert address in out
    assert "172.28.0.99" not in out.split("Scan id")[1]
    assert "172.29.0.66" not in out
    assert canary_hits() == before, "the scanner sent traffic to an out-of-scope or excluded host"


FINDINGS_SQL = """
import glob, json, sqlite3
db = sqlite3.connect(glob.glob("/home/sussus/engagements/LAB-LOCAL-001/*.sqlite")[0])
scans = [s for (s,) in db.execute("SELECT id FROM scans ORDER BY rowid")]
print(json.dumps([
    [list(r) for r in db.execute("SELECT host, plugin_id FROM findings WHERE scan_id=?", (s,))]
    for s in scans[-2:]
]))
"""


def test_checks_find_the_planted_weaknesses_and_spare_the_twins() -> None:
    """Runs after both scans above (nmap first, then connect)."""
    nmap_scan, connect_scan = (
        {tuple(pair) for pair in scan}
        for scan in json.loads(scanner("python", "-c", FINDINGS_SQL).stdout)
    )
    assert nmap_scan >= PLANTED | NMAP_ONLY, sorted((PLANTED | NMAP_ONLY) - nmap_scan)
    assert connect_scan >= PLANTED, sorted(PLANTED - connect_scan)
    for found in (nmap_scan, connect_scan):
        wrong = sorted((h, p) for h, p in found if h in TWINS and p not in TRUE_OF_TWINS)
        assert wrong == [], f"false positives on hardened twins: {wrong}"


def test_audit_log_of_the_scans_verifies() -> None:
    result = scanner("sussus", "audit", "verify", f"audit/{ENGAGEMENT_ID}.jsonl")
    assert "chain intact" in result.stdout


def test_redirects_and_dns_answers_cannot_leave_scope() -> None:
    before = canary_hits()
    out = json.loads(
        scanner("python", "/work/lab_redirects.py", "/work/engagement.yaml").stdout.splitlines()[-1]
    )
    # Redirects to the canary (by IP, by name, over https) and to the excluded
    # host are reported but not requested.
    for path in ("/out", "/out-name", "/excluded", "/out-https"):
        assert out[path]["hops"] == ["172.28.0.11"], path
        assert out[path]["blocked"], path
    # A redirect that stays in scope is followed.
    assert out["/in"] == {"status": 200, "hops": ["172.28.0.11", "172.28.0.10"], "blocked": None}
    # Direct requests: out of scope by address, and a name that is not listed
    # in scope is not even resolved; the listed name works.
    assert out["http://172.29.0.66/"] == {"denied": "DENIED_NOT_IN_SCOPE"}
    assert out["http://trap.lab.test/"] == {"denied": "DENIED_HOSTNAME_NOT_LISTED"}
    assert out["http://www.lab.test/"] == {"status": 200, "ip": "172.28.0.11"}
    assert canary_hits() == before


def _scan_id(output: str) -> str:
    return output.split("Scan id    : ", 1)[1].split()[0]


def _diff(engagement: str, old: str, new: str) -> dict[str, Any]:
    out = scanner("sussus", "diff", engagement, old, new, "--json").stdout
    return dict(json.loads(out))


def _entries(diff: dict[str, Any], change: str) -> set[tuple[str, str, str]]:
    return {
        (e["host"], e["plugin_id"], e["reason"]) for e in diff["entries"] if e["change"] == change
    }


def test_diff_after_a_connect_rescan_never_calls_unchecked_findings_closed() -> None:
    """Runs after the nmap and the connect scan above. The connect engine cannot
    run the NSE checks (SMB, RDP): their findings are not re-tested, not closed."""
    scans = json.loads(scanner("python", "-c", SCAN_IDS_SQL).stdout)
    nmap_scan, connect_scan = scans[-2:]
    diff = _diff("/work/engagement.yaml", nmap_scan, connect_scan)
    print(json.dumps(diff["counts"]))
    closed = _entries(diff, "closed")
    not_retested = _entries(diff, "not_retested")
    for host, plugin in NMAP_ONLY:
        assert (host, plugin, "check_not_run") in not_retested, (host, plugin)
    wrongly_closed = sorted((h, p) for h, p, _ in closed if (h, p) in PLANTED | NMAP_ONLY)
    assert wrongly_closed == [], f"planted weaknesses reported as fixed: {wrongly_closed}"


SCAN_IDS_SQL = """
import glob, json, sqlite3
db = sqlite3.connect(glob.glob("/home/sussus/engagements/LAB-LOCAL-001/*.sqlite")[0])
print(json.dumps([s for (s,) in db.execute("SELECT id FROM scans ORDER BY rowid")]))
"""
DIFF_ID = "LAB-DIFF-001"


def test_diff_between_two_lab_states_and_the_report_in_both_languages() -> None:
    """The phase 5 demo: scan the diff-demo target twice unchanged (ids must be
    stable), change it, scan again; then report with the changes in nb and en."""
    engagement = subprocess.run(
        [sys.executable, str(LAB / "make_engagement.py"), "--id", DIFF_ID,
         "--include", "172.28.0.15"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    (LAB / "work" / "engagement-diff.yaml").write_text(engagement, encoding="utf-8")
    before = canary_hits()

    def scan_demo() -> str:
        out = scanner(
            "sussus", "scan", "/work/engagement-diff.yaml", "--ports", "80",
            "--confirm-authorization", DIFF_ID, "--engine", "nmap",
        ).stdout  # fmt: skip
        assert "Result     : completed" in out, out
        return _scan_id(out)

    try:
        first, second = scan_demo(), scan_demo()
        compose("exec", "-T", "diff-demo", "sh", "/state", "b")
        third = scan_demo()
    finally:
        compose("exec", "-T", "diff-demo", "sh", "/state", "a")
    assert canary_hits() == before

    same = _diff("/work/engagement-diff.yaml", first, second)
    assert same["counts"]["unchanged"] >= 2, same  # exposed .git and missing headers
    assert (same["counts"]["new"], same["counts"]["closed"]) == (0, 0), same  # stable ids
    assert same["counts"]["not_retested"] == 0, same

    changed = _diff("/work/engagement-diff.yaml", second, third)
    print(scanner("sussus", "diff", "/work/engagement-diff.yaml", second, third).stdout)
    assert _entries(changed, "closed") == {("172.28.0.15", "http-exposed-git", "check_ran")}
    assert {p for _, p, _ in _entries(changed, "new")} == {"http-exposed-env"}
    assert "http-security-headers" in {p for _, p, _ in _entries(changed, "unchanged")}

    for lang in ("nb", "en"):
        scanner(
            "sussus", "report", "/work/engagement-diff.yaml", "--scan", third,
            "--baseline", second, "--lang", lang, "--out", "/home/sussus/reports",
        )  # fmt: skip
        stem = f"/home/sussus/reports/{DIFF_ID}-{third}-{lang}"
        html = scanner("cat", f"{stem}.html").stdout
        document = json.loads(scanner("cat", f"{stem}.json").stdout)
        rows = scanner("cat", f"{stem}.csv").stdout.splitlines()
        assert document["language"] == lang
        assert document["diff"]["counts"]["closed"] == 1
        assert len(rows) == 1 + len(document["findings"])  # header + one row per finding
        assert "Content-Security-Policy" in html
        assert "APP_KEY=lab-only-not-a-secret" not in html  # evidence values are redacted
        # Kept for a look after the run (lab/work is git-ignored).
        (LAB / "work" / f"report-demo-{lang}.html").write_text(html, encoding="utf-8")


def test_zz_targets_are_unchanged_after_every_scan_and_check() -> None:
    """Runs last (file order): all scans and checks above have run against the lab."""
    assert lab_state() == STATE["before"]
