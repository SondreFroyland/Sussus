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

import pytest

REPO = Path(__file__).parents[2]
LAB = REPO / "lab"
ENGAGEMENT_ID = "LAB-LOCAL-001"
SCANNER_IPS = ("172.28.0.250", "172.29.0.250", "fd00:28::250")
PORTS = "21,22,53,80,443,6379,11211,27017"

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
        raise AssertionError(f"{' '.join(args)} exited {result.returncode}\n{output}")
    return result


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


def test_zz_targets_are_unchanged_after_every_scan_and_check() -> None:
    """Runs last (file order): all scans and checks above have run against the lab."""
    assert lab_state() == STATE["before"]
