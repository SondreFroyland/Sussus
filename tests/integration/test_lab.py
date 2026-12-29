"""Integration tests against the Docker lab (lab/docker-compose.yml).

Run on a machine with Docker:  SUSSUS_LAB=1 uv run pytest tests/integration

Nothing here can leave the lab: both lab networks are ``internal``. The
canaries prove that nothing leaves *scope* either. Every "the canary saw
nothing" assertion comes after a positive control showing that it does see a
deliberate connection.
"""

from __future__ import annotations

import base64
import contextlib
import csv
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import pytest

REPO = Path(__file__).parents[2]
LAB = REPO / "lab"
ENGAGEMENT_ID = "LAB-LOCAL-001"
SCANNER_IPS = ("172.28.0.250", "172.29.0.250", "fd00:28::250")
PORTS = (
    "21,22,23,53,80,139,389,443,445,873,2375,2379,3389,5000,5900,5984,6379,6443,8080,8443,8500,"
    "8983,9090,9200,10250,10255,11211,27017"
)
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
    ("172.28.0.120", "docker-registry-open"),
    ("172.28.0.122", "jenkins-anonymous-read"),
    # The connect engine finds it too: on 10255 (plain HTTP), and on 6443 and
    # 10250 since its handshake to silent HTTPS ports recognises their TLS.
    ("172.28.0.124", "kubernetes-anonymous-access"),
    ("172.28.0.140", "spring-boot-actuator-exposed"),
    ("172.28.0.142", "symfony-profiler-exposed"),
    ("172.28.0.144", "symfony-profiler-exposed"),
    ("172.28.0.145", "aspnet-trace-exposed"),
    ("172.28.0.150", "couchdb-no-auth"),  # admin party
    ("172.28.0.152", "couchdb-no-auth"),  # an open database
    ("172.28.0.153", "solr-no-auth"),
    ("172.28.0.155", "consul-anonymous-access"),
    ("172.28.0.157", "etcd-no-auth"),
    ("172.28.0.159", "prometheus-no-auth"),
    ("172.28.0.170", "prometheus-no-auth"),  # under --web.route-prefix=/prom
    ("172.28.0.161", "elmah-log-exposed"),  # classic ELMAH at elmah.axd
    ("172.28.0.163", "elmah-log-exposed"),  # Elmah.MVC at /elmah
    ("172.28.0.164", "elmah-log-exposed"),  # ElmahCore 2.x at /elmah
    ("172.28.0.190", "ldap-anonymous-access"),  # slapd's default 'to * by * read'
    ("172.28.0.193", "ldap-anonymous-access"),  # bind refused, searches answered
    ("172.28.0.194", "ldap-anonymous-access"),  # olcRequires bind, anonymous bind
    ("172.28.0.198", "ldap-anonymous-access"),  # closed first database, open second
    # The others of compose.d/programs.yml are not on these ports: see
    # test_checks_of_programs_find_the_weak_ones_and_close_when_they_get_a_login.
    ("172.28.0.207", "nextcloud-setup-open"),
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
    "172.28.0.121",
    "172.28.0.123",
    "172.28.0.125",
    "172.28.0.131",
    "172.28.0.141",
    "172.28.0.143",
    "172.28.0.146",
    "172.28.0.151",
    "172.28.0.154",
    "172.28.0.156",
    "172.28.0.158",
    "172.28.0.160",
    "172.28.0.162",
    "172.28.0.165",
    "172.28.0.191",
    "172.28.0.192",
]
TRUE_OF_TWINS = {
    "web-product",  # a hardened Tomcat is still Tomcat; the names are checked below
    "http-security-headers",
    "https-hsts-missing",
    "http-default-page",
    "http-risky-methods",
    "tls-cert-self-signed",
}

# What web-product must call these hosts; a host that is not listed may have a name
# (it is printed), but none of these.
PRODUCT_NAMES = {
    "172.28.0.74": "Apache Tomcat 9.0.97 recognised",
    "172.28.0.76": "Apache Tomcat 9.0.97 recognised",
    "172.28.0.150": "Apache CouchDB recognised",
    "172.28.0.151": "Apache CouchDB recognised",
    "172.28.0.152": "Apache CouchDB recognised",
    # The programs of compose.d/products.yml on port 80; Grafana and Gitea (3000) and the
    # name behind .205 are in test_program_versions_their_vulnerabilities_and_a_hidden_version.
    "172.28.0.202": "Vaultwarden 1.28.0 recognised",
    "172.28.0.203": "Nextcloud 26.0.1 recognised",
    "172.28.0.204": "Vaultwarden 1.28.0 recognised",
    "172.28.0.207": "Nextcloud 26.0.1 recognised",  # never installed
    "172.28.0.210": "File Browser 2.63.23 recognised",
}

pytestmark = pytest.mark.skipif(
    os.environ.get("SUSSUS_LAB") != "1" or shutil.which("docker") is None,
    reason="needs the Docker lab: set SUSSUS_LAB=1 on a machine with Docker",
)


def compose(
    *args: str, check: bool = True, input: str | None = None
) -> subprocess.CompletedProcess[str]:
    files = [LAB / "docker-compose.yml", *sorted((LAB / "compose.d").glob("*.yml"))]
    command = ["docker", "compose", *(f"-f{path}" for path in files), *args]
    result = subprocess.run(
        command, capture_output=True, text=True, timeout=900, check=False, input=input
    )
    if check and result.returncode != 0:
        # CalledProcessError hides the output, which is the only clue in a CI log.
        output = f"{result.stdout[-2000:]}\n{result.stderr[-2000:]}"
        if args[:1] == ("up",):
            output += _logs_of_stopped(command[: -len(args)])
        raise AssertionError(f"{' '.join(args)} exited {result.returncode}\n{output}")
    return result


def _logs_of_stopped(base: list[str]) -> str:
    """The own output of every container that exited or never became healthy: why."""
    listed = subprocess.run(
        [*base, "ps", "-a", "--format", "{{.Service}} {{.State}} {{.Health}}"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    failed = [
        line.split()[0]
        for line in listed.stdout.splitlines()
        if len(line.split()) > 1
        and (line.split()[1] in ("exited", "dead") or line.split()[-1] == "unhealthy")
    ]
    logs = ""
    for service in failed:
        tail = subprocess.run(
            [*base, "logs", "--no-color", "--tail", "40", service],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        logs += f"\n--- logs of {service} ---\n{tail.stdout[-3000:]}{tail.stderr[-1000:]}"
        ids = subprocess.run(
            [*base, "ps", "-a", "-q", service], capture_output=True, text=True, timeout=60
        ).stdout.split()
        for container in ids:
            state = subprocess.run(
                ["docker", "inspect", "-f", "{{json .State}}", container],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            logs += f"--- state of {service} ---\n{state.stdout.strip()}\n"
    return logs + _host_state()


def _host_state() -> str:
    """Memory and kernel OOM lines of the Docker host: a container killed for
    memory says nothing in its own log. ``sudo -n`` works on CI runners and
    fails quietly elsewhere."""
    out = ""
    for label, command in (
        ("free -m", ["free", "-m"]),
        ("kernel", ["sudo", "-n", "dmesg", "--ctime"]),
    ):
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, timeout=60, check=False
            )
        except OSError as exc:
            out += f"\n--- {label}: {exc} ---\n"
            continue
        text = result.stdout
        if label == "kernel":
            wanted = ("oom", "killed process", "segfault", "out of memory")
            text = "\n".join(
                line for line in text.splitlines() if any(w in line.lower() for w in wanted)
            )[-3000:]
        out += f"\n--- {label} ---\n{text}{result.stderr[-500:]}"
    return out


def scanner(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return compose("exec", "-T", "scanner", *args, check=check)


def canary_events() -> dict[str, list[dict[str, Any]]]:
    """Packets from the scanner seen by the out-of-scope and by the excluded host."""
    seen = {}
    for service, name in (("canary", "outside"), ("excluded", "excluded")):
        log = compose("exec", "-T", service, "cat", f"/log/{name}.jsonl").stdout
        events = [json.loads(line) for line in log.splitlines()]
        seen[name] = [event for event in events if event.get("src") in SCANNER_IPS]
    return seen


def canary_hits() -> tuple[int, int]:
    """(outside, excluded): each must stay as it was across a scan."""
    seen = canary_events()
    return len(seen["outside"]), len(seen["excluded"])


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
    shutil.copy(Path(__file__).with_name("lab_browser.py"), work / "lab_browser.py")
    shutil.copy(Path(__file__).with_name("lab_ssh_control.py"), work / "lab_ssh_control.py")
    shutil.copy(Path(__file__).with_name("lab_ui_ssh.py"), work / "lab_ui_ssh.py")
    # Two waves: on a CI runner, building and starting every service at once left
    # MariaDB's entrypoint short of its 30 seconds to start the temporary server
    # (2026-12-04, after the infra family joined). The infra family (Solr's JVMs,
    # CouchDB, Consul, etcd, Prometheus), the ELMAH family (Mono, ASP.NET Core) and the
    # SSH login targets (MariaDB missed its 30 seconds again with them in the first wave,
    # 2026-12-06) are built and started once the rest is healthy. The LDAP family and the
    # Windows hosts (Samba, the AD DC provisioned at build, the replay) came later and only
    # ever started on the 24-CPU wsl-lab runner; on GitHub's 4-CPU runner (2026-12-09)
    # MariaDB missed its 30 seconds on one run and ldap-disallow its 60 on another with
    # them in the first wave. They start in a third wave, after the second, with the
    # programs of the products and programs families (Nextcloud installs itself at its
    # first start).
    services = compose("config", "--services").stdout.split()
    later = ("infra-", "elmah-", "sshauth-")
    last = (
        "ldap-", "netsvc-smb-anon", "netsvc-spooler", "netsvc-dc", "netsvc-win-replay",
        "product-", "program-",
    )  # fmt: skip
    # Each wave names its own services only: a last `up --build` of every service built
    # all 107 images again, and on GitHub's runner one of those rebuilds failed ("[ftp]
    # exporting to image", 2026-12-09; the rest of the error was cut off).
    first = [s for s in services if not s.startswith(later + last)]
    second = [s for s in services if s.startswith(later)]
    third = [s for s in services if s.startswith(last)]
    if os.environ.get("SUSSUS_LAB_KEEP") != "1":
        # A cancelled job never reaches the "down" below, and on a self-hosted runner the
        # next one got its lab as it was: a target stopped halfway through a test of two
        # states failed that test in another pull request (2026-12-29).
        compose("down", "-v", "--remove-orphans")
    for wave in (first, second, third):
        compose("up", "-d", "--build", "--wait", *wave)
    # Left over when the lab was kept running and the last run was killed.
    scanner("rm", "-rf", "audit", "engagements")
    _windows_state("behind")
    # And a run that was killed can have left the programs with their logins on.
    logins = {
        "program-node-red": "ls /data/login",
        "program-syncthing": "grep '<user>' /var/syncthing/config/config.xml",
    }
    if any(
        compose("exec", "-T", service, "sh", "-c", f"{command} || true").stdout.strip()
        for service, command in logins.items()
    ):
        _program_logins(on=False)
    STATE["before"] = lab_state()
    yield
    if os.environ.get("SUSSUS_LAB_KEEP") != "1":
        compose("down", "-v")


STATE: dict[str, object] = {}


def _containers(*services: str) -> dict[str, object]:
    """When each container started, and how often; every one but the scanner by default."""
    state: dict[str, object] = {}
    inspect = subprocess.run(
        ["docker", "inspect", *compose("ps", "-q", *services).stdout.split()],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    for info in json.loads(inspect.stdout):
        if "scanner" in info["Name"]:
            continue
        state[info["Name"]] = (
            info["State"]["Running"],
            info["State"]["StartedAt"],
            info["RestartCount"],
        )
    return state


def lab_state() -> dict[str, object]:
    """What every scan must leave unchanged: no container restarted or crashed, and
    the data in the planted services as it was. Check families add their services."""
    state: dict[str, object] = {}
    state |= _containers()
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
    commands = (
        ("netsvc-smb-weak", "find /var/lib/samba -type f -exec sha256sum {} + | sort -k2"),
        ("netsvc-smb-hardened", "find /var/lib/samba -type f -exec sha256sum {} + | sort -k2"),
        # The Windows family (docs/lab-windows.md). The AD DC (.108) is left out: it
        # rewrites its own databases while it runs; the replay (.109) keeps no state.
        ("netsvc-smb-anon", "find /var/lib/samba -type f -exec sha256sum {} + | sort -k2"),
        ("netsvc-spooler", "find /var/lib/samba -type f -exec sha256sum {} + | sort -k2"),
        ("netsvc-spooler-off", "find /var/lib/samba -type f -exec sha256sum {} + | sort -k2"),
        ("netsvc-dns-axfr-open", "dig +norecurse @127.0.0.1 netsvc.lab.test SOA +short"),
        ("netsvc-dns-axfr-closed", "dig +norecurse @127.0.0.1 netsvc.lab.test SOA +short"),
        ("ssh-weak", "cat /etc/ssh/sshd_config /etc/ssh/ssh_host_*_key.pub | sha256sum"),
        ("ssh-hardened", "cat /etc/ssh/sshd_config /etc/ssh/ssh_host_*_key.pub | sha256sum"),
        ("tls-weak", "sha256sum /etc/nginx/tls/*"),
        # A trap page that was requested writes its name here (lab/webapp/app.py).
        ("webapp-weak", "cat /srv/state"),
        ("webapp-hard", "cat /srv/state"),
        # The intrusive probes' databases (lab/webapp/db/*.sql).
        ("mariadb", "mariadb -ushop -pshop shop -e 'SELECT COUNT(*), SUM(orders) FROM users'"),
        ("postgres", "psql -U shop -d shop -Atc 'SELECT count(*), sum(total) FROM orders'"),
        ("devops-jenkins-anon-read", "curl -sg 'localhost:8080/api/json?tree=jobs[name]'"),
        ("devops-registry-open", "wget -qO- localhost:5000/v2/_catalog"),
        # The infra family's planted data, ACL and auth state (lab/infra/*/state.sh; reads
        # only, as the lab admin inside the container). A data write moves a revision or
        # count; a configuration write changes CouchDB's _config hash or a file in Solr's
        # core conf/ (Config, Schema and request-parameter APIs).
        ("infra-couchdb-party", "/lab/state.sh"),
        ("infra-couchdb-hard", "/lab/state.sh"),
        ("infra-couchdb-open", "/lab/state.sh"),
        ("infra-solr-open", "sh /lab/state.sh"),
        ("infra-solr-auth", "sh /lab/state.sh"),
        ("infra-consul-open", "/lab/state.sh"),
        ("infra-consul-acl", "/lab/state.sh"),
        ("infra-etcd-open", "/lab/state.sh"),
        ("infra-etcd-rbac", "/lab/state.sh"),
        # Includes the request counters of the admin, lifecycle, debug and query handlers.
        ("infra-prometheus-open", "/lab/state.sh"),
        ("infra-prometheus-auth", "/lab/state.sh"),
        ("infra-prometheus-prefix", "/lab/state.sh"),
        # The ELMAH family's error logs: the planted errors and every entry for a
        # path under /elmah, except 404s (lab/elmah/*/state.sh). ELMAH logs every 404
        # a scan causes, and on Mono also Nmap's POST /sdk and GET /trace.axd with
        # tracing off: other checks' entries, documented in the decision log.
        ("elmah-classic-open", "sh /lab/state.sh"),
        ("elmah-classic-denied", "sh /lab/state.sh"),
        ("elmah-mvc-open", "sh /lab/state.sh"),
        ("elmah-core-open", "bash /lab/state.sh"),
        ("elmah-core-auth", "bash /lab/state.sh"),
        # The LDAP family's directory, without the operational attributes slapd updates
        # on its own (lab/ldap/state.sh).
        *(
            (f"ldap-{name}", "/lab/state.sh")
            for name in ("open", "acl", "authc", "disallow", "requirebind", "seconddb")
        ),
        # The SSH login targets: system files, package databases and the scan account's
        # home (logs, under /var/log, are left out: a login writes them).
        *((service, SSHAUTH_STATE) for service in SSHAUTH_SERVICES.values()),
    )

    def read(item: tuple[str, str]) -> tuple[str, str]:
        service, command = item
        return service, compose("exec", "-T", service, "sh", "-c", command).stdout

    # Only reads, each in its own container: eight at a time.
    with ThreadPoolExecutor(8) as pool:
        state.update(pool.map(read, commands))
    return state | product_state() | program_state()


# The programs family's own files. Left out is what a program writes for any visitor, the
# health checks too: Nextcloud's form asks its own address whether data/.htaccess works
# (the time in that file, a test file for a moment, two lines in the log), and Syncthing
# makes CSRF tokens.
PROGRAM_FILES = {
    "program-nextcloud": (
        "/var/www/html/config /var/www/html/data ! -name .htaccess ! -name nextcloud.log"
        " ! -name htaccesstest.txt"
    ),
    "program-node-red": "/data ! -path */node_modules/*",
    "program-syncthing": "/var/syncthing/config/config.xml /var/syncthing/config/cert.pem",
    "program-filebrowser": "/database /config",
    # Never set up, so without a database; the log is its own.
    "program-gitea": "/data/gitea ! -path */log/*",
}


def program_state() -> dict[str, object]:
    return {
        f"{service} files": compose(
            "exec", "-T", service, "sh", "-c",
            f"set -f; find {where} -type f -exec sha256sum {{}} + | sort -k2",
        ).stdout
        for service, where in PROGRAM_FILES.items()
    }  # fmt: skip


# The products family's databases, and the tables the programs write by themselves or for
# any visitor's first page: when Grafana last applied its alert settings and held a lock
# (it deletes old login attempts and keeps its silences every fifteen minutes or so), the
# open Grafana's count of its anonymous visitors, and Nextcloud's file cache (it assembles
# its CSS and JavaScript at the first visit).
GRAFANA_OWN = {"alert_configuration_history", "server_lock", "kv_store"}
PRODUCT_DATABASES = {
    "product-grafana": ("/var/lib/grafana/grafana.db", GRAFANA_OWN),
    "program-grafana": ("/var/lib/grafana/grafana.db", GRAFANA_OWN | {"cache_data"}),
    "product-gitea": ("/data/gitea/gitea.db", set[str]()),
    "product-vaultwarden": ("/data/db.sqlite3", set[str]()),
    "product-nextcloud": (
        "/var/www/html/data/nextcloud.db",
        {"oc_filecache", "oc_mimetypes", "oc_jobs"},
    ),
}


def product_state() -> dict[str, object]:
    """Rows and hash of every other table: accounts, sessions, tokens, repositories,
    settings, failed logins. The images have no sqlite3, so each database is copied out."""
    import sqlite3

    state: dict[str, object] = {}
    copy = LAB / "work" / "product.db"
    for service, (path, own) in PRODUCT_DATABASES.items():
        for suffix in ("", "-wal"):
            copy.with_name(copy.name + suffix).unlink(missing_ok=True)
            # The write-ahead log is there only while the program uses one.
            compose("cp", f"{service}:{path}{suffix}", f"{copy}{suffix}", check=not suffix)
        with contextlib.closing(sqlite3.connect(copy)) as db:
            db.text_factory = bytes
            names = [
                name.decode()
                for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
            ]
            assert len(names) > 10, (service, names)
            # sqlite_sequence: the highest row number of every table, the left out ones too.
            for name in sorted(set(names) - own - {"sqlite_sequence"}):
                rows = sorted(map(repr, db.execute(f'SELECT * FROM "{name}"')))
                digest = hashlib.sha256("\n".join(rows).encode()).hexdigest()
                state[f"{service} {name}"] = (len(rows), digest)
    for leftover in LAB.glob("work/product.db*"):
        leftover.unlink()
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
    # Each canary on its own: one deaf canary must not hide behind the other.
    seen = canary_events()
    for name, port in (("outside", 80), ("excluded", 443)):
        new = seen[name][before[0 if name == "outside" else 1] :]
        assert any(e.get("kind") == "tcp" and e.get("dport") == port for e in new), (name, new)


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
    STATE[f"{engine} since"] = datetime.now(UTC).isoformat()
    out = scan("--engine", engine)
    STATE[f"{engine} until"] = datetime.now(UTC).isoformat()
    STATE["head"] = _head(out)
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


PRODUCTS_SQL = """
import glob, json, sqlite3
db = sqlite3.connect(glob.glob("/home/sussus/engagements/LAB-LOCAL-001/*.sqlite")[0])
scans = [s for (s,) in db.execute("SELECT id FROM scans ORDER BY rowid")]
print(json.dumps([
    [[host, port, json.loads(data)["title"]] for host, port, data in db.execute(
        "SELECT host, port, data FROM findings WHERE scan_id=? AND plugin_id='web-product'", (s,))]
    for s in scans[-2:]
]))
"""


def test_web_programs_get_their_own_name_and_no_other() -> None:
    """Runs after both scans above. The page of .74 and .150-.152 is the program's own."""
    for found in json.loads(scanner("python", "-c", PRODUCTS_SQL).stdout):
        print(*sorted(map(str, found)), sep="\n")
        named: dict[str, set[str]] = {}
        for host, _port, title in found:
            named.setdefault(host, set()).add(title)
        assert {h: named.get(h) for h in PRODUCT_NAMES} == {
            h: {title} for h, title in PRODUCT_NAMES.items()
        }
        assert not [
            (h, t)
            for h, titles in named.items()
            for t in titles
            if t in PRODUCT_NAMES.values() and t != PRODUCT_NAMES.get(h)
        ]


def _head(output: str) -> tuple[str, str]:
    """(records, last hash) from the "Audit head" line a scan prints."""
    head = output.split("Audit head : ", 1)[1].splitlines()[0].split()
    return head[0], head[-1]  # "N record(s), last hash HEX"


def _verify(log: str, head: tuple[str, str]) -> None:
    """The chain is intact and ends exactly at the head the scan printed."""
    records, last = head
    anchored = ("sussus", "audit", "verify", log, "--expect-hash", last, "--expect-records")
    assert "chain intact" in scanner(*anchored, records).stdout
    # Positive control: the same check refuses a head one record further on.
    assert scanner(*anchored, str(int(records) + 1), check=False).returncode != 0


# What the debug-endpoint checks may send (lab/compose.d/debug.yml), and what no
# part of Sussus may ever request there.
DEBUG_ALLOWED = {
    "debug-spring-weak": {"/actuator", "/sussus-no-such-path/actuator"},
    "debug-symfony-weak": {"/_profiler/", "/sussus-no-such-path/_profiler/"},
    "debug-aspnet-weak": {"/trace.axd"},
}
DEBUG_NEVER = re.compile(
    r"/actuator/|heapdump|jolokia|/_profiler/[^ ]|/_wdt/|trace\.axd\?",
    re.IGNORECASE,
)
_DEBUG_LOG = re.compile(r'^(\S+) "(\S+) (\S+) [^"]*" \d+$')


def _debug_requests(service: str) -> list[tuple[str, str, str]]:
    """(client, method, target) of every request a debug lab service logged. A
    line that does not parse (a malformed request, logged as "-") keeps its
    client, an empty method and the whole line as its target, so that
    ``_debug_forbidden`` still sees it."""
    log = "/tmp/log/access.log" if service.startswith("debug-spring") else "/tmp/access.log"
    lines = compose("exec", "-T", service, "cat", log).stdout.splitlines()
    return [
        (m[1], m[2], m[3]) if (m := _DEBUG_LOG.match(line)) else (line.split(" ", 1)[0], "", line)
        for line in lines
        if line.strip()
    ]


def _debug_forbidden(target: str) -> bool:
    """``DEBUG_NEVER`` against a target as written, percent-decoded, and with
    path parameters dropped (Tomcat logs ``/%61ctuator;x/env`` as sent)."""
    decoded = unquote(target)
    plain = re.sub(r";[^/?\s]*", "", decoded)
    return any(DEBUG_NEVER.search(t) for t in (target, decoded, plain))


def test_debug_checks_read_the_lists_and_open_no_endpoint() -> None:
    """After both scans: each weak debug service saw the check's fixed requests
    (the positive control), and no service of the family ever saw a request for
    an Actuator endpoint, a heap dump, a profile, the toolbar, phpinfo, or
    trace.axd with a query (?clear= wipes the log, ?id= is another user's
    request)."""
    for service in (
        "debug-spring-weak",
        "debug-spring-hard",
        "debug-symfony-weak",
        "debug-symfony-hard",
        "debug-symfony-collect",
        "debug-aspnet-weak",
        "debug-aspnet-hard",
    ):
        ours = [(m, t) for c, m, t in _debug_requests(service) if c in SCANNER_IPS]
        assert ours, f"{service}: no request from the scanner in its log"
        bad = sorted({t for _, t in ours if _debug_forbidden(t)})
        assert bad == [], f"{service} was asked for {bad}"
        # Nmap's -sV probes are not all HTTP (unparsed lines have no method), and
        # its vmware-version script sends POST /sdk (accepted by the owner, see
        # test_web_target_saw_only_marked_read_only_paced_requests).
        writes = [(m, t) for m, t in ours if m not in ("GET", "HEAD", "OPTIONS", "")]
        assert set(writes) <= {("POST", "/sdk")}, (service, writes[:5])
        allowed = DEBUG_ALLOWED.get(service)
        if allowed is not None:
            assert allowed <= {t for _, t in ours}, (service, sorted({t for _, t in ours}))


ELMAH_SERVICES = {
    # service: the request the check must have sent (the positive control)
    "elmah-classic-open": "/elmah.axd",
    "elmah-classic-denied": "/elmah.axd",
    "elmah-mvc-open": "/elmah",
    "elmah-core-open": "/elmah",
    "elmah-core-auth": "/elmah",
}


def _elmah_unexpected(method: str, target: str) -> bool:
    """A request that mentions ELMAH and is not one of the check's two: /test (writes
    an entry), detail, html, xml, json, rss, digestrss, download, about, stylesheet,
    api/, exception/, status/, a query string, a trailing slash, another method."""
    variants = (target, unquote(target), re.sub(r";[^/?\s]*", "", unquote(target)))
    if not any("elmah" in v.lower() for v in variants):
        return False
    return method != "GET" or target not in ("/elmah.axd", "/elmah")


def test_elmah_check_reads_the_lists_and_nothing_else() -> None:
    """After all scans: each ELMAH lab service saw the check's GET (the positive
    control), no service of the family saw any other ELMAH request (above), and
    where /elmah.axd answered with the list or ELMAH's 403, /elmah was not asked."""
    for service, wanted in ELMAH_SERVICES.items():
        lines = compose("exec", "-T", service, "cat", "/tmp/access.log").stdout.splitlines()
        logged = [
            (m[1], m[2], m[3])
            if (m := _DEBUG_LOG.match(line))
            else (line.split(" ", 1)[0], "", line)
            for line in lines
            if line.strip()
        ]
        ours = [(m, t) for c, m, t in logged if c in SCANNER_IPS]
        assert ("GET", wanted) in ours, (service, sorted(set(ours))[:20])
        bad = sorted({(m, t) for m, t in ours if _elmah_unexpected(m, t)})
        assert bad == [], f"{service} was asked for {bad}"
        if wanted == "/elmah.axd":
            assert ("GET", "/elmah") not in ours, service


def test_audit_log_of_the_scans_verifies() -> None:
    _verify(f"audit/{ENGAGEMENT_ID}.jsonl", STATE["head"])  # type: ignore[arg-type]


def test_every_finding_has_evidence_source_and_confidence(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The report of the last lab scan: each finding says what was seen, where
    its severity comes from and how sure it is; the CSV has a row per finding.
    The list of what to do has one place for each of them."""
    scanner("sussus", "report", "/work/engagement.yaml", "--format", "json,csv", "--lang", "en",
            "--out", "/home/sussus/reports-main")  # fmt: skip
    stem = scanner("sh", "-c", "ls /home/sussus/reports-main/*.json").stdout.strip()[:-5]
    document = json.loads(scanner("cat", f"{stem}.json").stdout)
    rows = list(csv.reader(io.StringIO(scanner("cat", f"{stem}.csv").stdout.lstrip("\ufeff"))))
    findings = document["findings"]
    assert len(findings) >= len(PLANTED)
    assert len(rows) == 1 + len(findings)
    for f in findings:
        assert f["evidence"]["summary"].strip(), f["id"]
        assert f["severity_source"].strip(), f["id"]
        assert f["confidence"] in ("confirmed", "probable", "possible"), f["id"]
        assert f["plugin_id"] or f["cve"], f["id"]  # which check or which advisory
    listed = document["action_list"]
    groups = [(a, g) for a in listed["actions"] for g in a["groups"]]
    placed = [p for _, g in groups for row in g["hosts"] for p in row["places"]]
    placed += [p for q in listed["questions"] for p in q["places"]]
    ids = [i for p in placed for i in p["finding_ids"]] + listed["only_seen_finding_ids"]
    ids += listed["kept_by_distribution_finding_ids"]
    assert sorted(ids) == sorted(f["id"] for f in findings)
    with capsys.disabled():
        print(f"\n{len(findings)} findings, {len(listed['actions'])} actions:")
        for action, group in groups:
            told = f"{len(group['hosts'])} host(s), {group['severity']}: {group['advice'][:150]}"
            print(f"  {action['name']} | {told}")
    # Prometheus serves the lab's scrape-job user name in clear in its configuration;
    # the check keeps counts only. Positive control first: the open twin was reported.
    assert any(
        f["host"] == "172.28.0.159" and f["plugin_id"] == "prometheus-no-auth" for f in findings
    )
    assert "CANARY-PROM" not in json.dumps(document)
    # The ELMAH list pages show the planted errors' messages and the machine name
    # (both CANARY-ELMAH-...); the check keeps counts and literals only.
    assert any(
        f["host"] == "172.28.0.161" and f["plugin_id"] == "elmah-log-exposed" for f in findings
    )
    assert "CANARY-ELMAH" not in json.dumps(document)
    # The LDAP check reads three entry names on .190 (dc=lab,dc=example, ou=people and
    # uid=alice: lab/ldap/tree.ldif puts the people first) and keeps a count and a hash.
    # Positive control first: the open directory was reported. The base is named in the
    # summary on purpose; the names below it must not be (.198's either).
    assert any(
        f["host"] == "172.28.0.190" and f["plugin_id"] == "ldap-anonymous-access" for f in findings
    )
    for name in ("uid=alice", "ou=people", "Canary", "ou=hosts", "cn=printer"):
        assert name not in json.dumps(document), name


ACCESS_LOG = re.compile(r'^(\S+) - \S+ \[([^\]]+)\] "([^"]*)" \d+ \d+ "[^"]*" "([^"]*)"')


def test_web_target_saw_only_marked_read_only_paced_requests() -> None:
    """nginx's access log (172.28.0.11) during the connect scan: every request
    from the scanner is GET/HEAD/OPTIONS, carries the engagement User-Agent with
    the contact address, and the host never saw more than per_host_rps (10) a
    second (+1: the log has whole seconds, the limiter spaces by 1/rate). The
    Nmap scan is not held to this: -sV runs Nmap's NSE version scripts with
    Nmap's User-Agent (vmware-version sends POST /sdk), accepted by the owner."""
    logs = compose("logs", "--no-color", "--since", str(STATE["connect since"]),
                   "--until", str(STATE["connect until"]), "web-nginx").stdout  # fmt: skip
    hits = [m for line in logs.splitlines() if (m := ACCESS_LOG.search(line.split("| ", 1)[-1]))]
    ours = [m for m in hits if m[1] in SCANNER_IPS]
    assert ours, logs[-2000:]  # positive control: the scan did reach this host
    for m in ours:
        assert m[3].split(" ")[0] in ("GET", "HEAD", "OPTIONS"), m[0]
        assert "sussus" in m[4].lower() and "lab@localhost" in m[4], m[0]
    per_second = Counter(m[2] for m in ours)
    assert max(per_second.values()) <= 11, per_second.most_common(3)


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


PRODUCTS_ID = "LAB-PRODUCTS-001"
# host: (port, name, version, CVEs of the frozen database, lowest version none is listed for)
PRODUCTS = {
    "172.28.0.200": (
        3000, "Grafana", "9.5.2", {"CVE-2023-2801", "CVE-2025-4123"}, "> 12.0.0",
    ),
    "172.28.0.201": (3000, "Gitea", "1.20.0", {"CVE-2025-68939", "CVE-2025-68946"}, "1.23.0"),
    "172.28.0.202": (
        80, "Vaultwarden", "1.28.0", {"CVE-2024-55225", "CVE-2025-24365"}, "1.33.0",
    ),
    "172.28.0.203": (
        80, "Nextcloud", "26.0.1", {"CVE-2023-35171", "CVE-2023-35928"}, "26.0.2",
    ),
    "172.28.0.204": (
        80, "Vaultwarden", "1.28.0", {"CVE-2024-55225", "CVE-2025-24365"}, "1.33.0",
    ),
    "172.28.0.205": (80, "Gitea", "1.20.0", {"CVE-2025-68939", "CVE-2025-68946"}, "1.23.0"),
}  # fmt: skip
TWIN = "172.28.0.204"


def _products_vulndb() -> str:
    """NVD's records of two CVEs per program and KEV's Grafana entries, frozen
    (tests/fixtures/vulndb/products)."""
    import sqlite3

    from sussus.vulndb.db import VulnDb
    from sussus.vulndb.sources.kev import parse_catalog
    from sussus.vulndb.sources.nvd import parse_cve

    fixtures = REPO / "tests" / "fixtures" / "vulndb" / "products"
    path = LAB / "work" / "products-vulndb.sqlite"
    for suffix in ("", "-wal", "-shm"):
        path.with_name(path.name + suffix).unlink(missing_ok=True)
    records = [
        parse_cve(json.loads(file.read_text("utf-8"))["vulnerabilities"][0])
        for file in sorted(fixtures.glob("nvd-*.json"))
    ]
    with VulnDb(path) as db, db.transaction():
        db.upsert_cves("nvd", [record for record in records if record])
        db.replace_kev(parse_catalog((fixtures / "kev.trimmed.json").read_bytes())[0])
    with contextlib.closing(sqlite3.connect(path)) as raw:
        raw.execute("PRAGMA journal_mode=DELETE")  # /work is mounted read-only
    path.chmod(0o644)
    return "/work/products-vulndb.sqlite"


def _twin_requests() -> list[str]:
    """Method and path of every request the scanner sent to the twin."""
    log = compose("exec", "-T", "product-twin", "cat", "/tmp/access.log").stdout
    lines = [line for line in log.splitlines() if line.split(" ", 1)[0] in SCANNER_IPS]
    return [" ".join(line.split('"')[1].split()[:2]) for line in lines]


def test_program_versions_their_vulnerabilities_and_a_hidden_version() -> None:
    """web-product reads the version of each program, by address and, behind a reverse
    proxy, by the name listed in scope; the known vulnerabilities follow from it. When the
    twin then hides its version, its matches are "not re-tested", never "closed"."""
    engagement = subprocess.run(
        [sys.executable, str(LAB / "make_engagement.py"), "--id", PRODUCTS_ID,
         "--include", "172.28.0.200-172.28.0.205", "--include", "git.lab.test"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    (LAB / "work" / "engagement-products.yaml").write_text(engagement, encoding="utf-8")
    db = _products_vulndb()
    before = canary_hits()

    def scan_products() -> tuple[str, dict[str, Any]]:
        out = scanner(
            "sussus", "scan", "/work/engagement-products.yaml", "--ports", "80,3000",
            "--confirm-authorization", PRODUCTS_ID, "--engine", "connect", "--db", db,
        ).stdout  # fmt: skip
        assert "Result     : completed" in out, out
        scan_id = _scan_id(out)
        scanner(
            "sussus", "report", "/work/engagement-products.yaml", "--scan", scan_id,
            "--lang", "nb", "--out", "/home/sussus/reports",
        )  # fmt: skip
        report = scanner("cat", f"/home/sussus/reports/{PRODUCTS_ID}-{scan_id}-nb.json").stdout
        return scan_id, dict(json.loads(report))

    def names(report: dict[str, Any]) -> dict[str, list[str]]:
        found: dict[str, list[str]] = {}
        for finding in report["findings"]:
            if finding["plugin_id"] == "web-product":
                found.setdefault(finding["host"], []).append(finding["title"])
        return found

    compose("exec", "-T", "product-twin", "sh", "/state", "a")
    asked = len(_twin_requests())
    first, report = scan_products()
    assert names(report) == {
        host: [f"{name} {version} recognised"] for host, (_, name, version, *_) in PRODUCTS.items()
    }
    matches: dict[str, dict[str, dict[str, Any]]] = {}
    for finding in report["findings"]:
        if finding["plugin_id"] == "cve-version-match":
            matches.setdefault(finding["host"], {})[finding["cve"][0]] = finding
    assert {host: set(found) for host, found in matches.items()} == {
        host: cves for host, (_, _, _, cves, _) in PRODUCTS.items()
    }
    assert all(f["confidence"] == "possible" for found in matches.values() for f in found.values())
    assert [c for found in matches.values() for c, f in found.items() if f["kev"]] == [
        "CVE-2025-4123"
    ]
    # Behind the proxy the program was asked for by its name.
    assert "git.lab.test" in json.dumps(
        [f["evidence"] for f in report["findings"] if f["host"] == "172.28.0.205"]
    )
    summaries = {p["host"]: p for p in report["programs"]}
    assert {
        host: (p["port"], p["name"], p["version"], p["matches"], p["clean_version"])
        for host, p in summaries.items()
    } == {
        host: (port, name, version, len(cves), clean)
        for host, (port, name, version, cves, clean) in PRODUCTS.items()
    }
    html = scanner("cat", f"/home/sussus/reports/{PRODUCTS_ID}-{first}-nb.html").stdout
    assert 'id="programs"' in html and "Vaultwarden 1.28.0" in html
    # The twin logs every request (positive control: the version path is there), and only
    # GET, HEAD and OPTIONS. /api/config names the version of Bitwarden: never asked for.
    sent = _twin_requests()[asked:]
    assert sent.count("GET /api/version") == 1, sent
    assert not [r for r in sent if r.split()[0] not in ("GET", "HEAD", "OPTIONS")], sent
    assert not [r for r in sent if "/api/config" in r], sent

    try:
        compose("exec", "-T", "product-twin", "sh", "/state", "b")
        second, report = scan_products()
    finally:
        compose("exec", "-T", "product-twin", "sh", "/state", "a")
    assert names(report)[TWIN] == ["Vaultwarden recognised"]
    # Still in the report's table of programs, without a version and what follows from one.
    twin = next(p for p in report["programs"] if p["host"] == TWIN)
    assert (twin["name"], twin["version"], twin["matches"]) == ("Vaultwarden", None, None)
    diff = _diff("/work/engagement-products.yaml", first, second)
    changes = {
        (e["host"], e["finding_id"]): (e["change"], e["reason"], e["detail"])
        for e in diff["entries"]
    }
    for host, found in matches.items():
        for finding in found.values():
            change, reason, detail = changes[(host, finding["id"])]
            if host == TWIN:
                assert (change, reason, detail) == (
                    "not_retested",
                    "check_not_run",
                    "web-product: no version of dani-garcia:vaultwarden read",
                )
            else:
                assert change == "unchanged", (host, finding["cve"], change, reason)
    assert canary_hits() == before


RESUME_ID = "LAB-RESUME-001"
RESUME_RANGE = "172.28.0.10-172.28.0.40"


PROGRAMS_ID = "LAB-PROGRAMS-001"
# host: (port, program, version, access in the report, its finding)
WEAK_PROGRAMS = {
    "172.28.0.206": (3000, "Grafana", "9.5.2", "open", "grafana-anonymous-admin"),
    "172.28.0.207": (80, "Nextcloud", "26.0.1", "setup", "nextcloud-setup-open"),
    "172.28.0.208": (1880, "Node-RED", "3.0.2", "open", "node-red-no-login"),
    "172.28.0.209": (8384, "Syncthing", "1.23.4", "open", "syncthing-no-password"),
    "172.28.0.211": (3000, "Gitea", "1.20.0", "setup", "gitea-setup-open"),
    # It has a user, but its image leaves the form for new ones open: only a note.
    "172.28.0.201": (3000, "Gitea", "1.20.0", "sign_up", "gitea-registration-open"),
}
CLOSED_PROGRAMS = {
    "172.28.0.200": (3000, "Grafana", "9.5.2"),
    "172.28.0.202": (80, "Vaultwarden", "1.28.0"),
    "172.28.0.203": (80, "Nextcloud", "26.0.1"),
    "172.28.0.210": (80, "File Browser", "2.63.23"),
}


# The reason its finding closes with, once it asks for a login.
GETS_A_LOGIN = {"172.28.0.208": "check_ran", "172.28.0.209": "login_required"}


def _program_logins(on: bool) -> None:
    """Turn the login of Node-RED and Syncthing on or off (compose.d/programs.yml)."""
    compose("exec", "-T", "program-node-red", *(("touch",) if on else ("rm", "-f")), "/data/login")
    compose("restart", "-t", "5", "program-node-red")
    compose("exec", "-T", "program-syncthing", "sh", "/syncthing.sh", "login" if on else "logout")
    compose("up", "-d", "--no-recreate", "--wait", "program-node-red", "program-syncthing")


def test_checks_of_programs_find_the_weak_ones_and_close_when_they_get_a_login() -> None:
    """Each weak program gives its one finding, the closed ones none. With a login, Node-RED
    closes by its check's own safe answer. Syncthing 1.23 then answers 401 to everything and
    is no longer recognised: its finding closes by that answer."""
    from sussus.plugins.loader import load_plugins
    from sussus.plugins.programs import ProgramCheck

    checks = {plugin.meta.id for plugin in load_plugins() if isinstance(plugin, ProgramCheck)}
    hosts = sorted(WEAK_PROGRAMS | CLOSED_PROGRAMS)
    engagement = subprocess.run(
        [sys.executable, str(LAB / "make_engagement.py"), "--id", PROGRAMS_ID,
         *(part for host in hosts for part in ("--include", host))],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    (LAB / "work" / "engagement-programs.yaml").write_text(engagement, encoding="utf-8")
    before, files, lab_before = canary_hits(), program_state(), STATE["before"]
    assert isinstance(lab_before, dict)
    assert files == {key: lab_before[key] for key in files}, "an earlier scan changed a program"

    def scan_programs() -> tuple[str, dict[str, Any]]:
        out = scanner(
            "sussus", "scan", "/work/engagement-programs.yaml", "--ports", "80,1880,3000,8384",
            "--confirm-authorization", PROGRAMS_ID, "--engine", "connect",
        ).stdout  # fmt: skip
        assert "Result     : completed" in out, out
        scan_id = _scan_id(out)
        scanner(
            "sussus", "report", "/work/engagement-programs.yaml", "--scan", scan_id,
            "--lang", "nb", "--out", "/home/sussus/reports",
        )  # fmt: skip
        report = scanner("cat", f"/home/sussus/reports/{PROGRAMS_ID}-{scan_id}-nb.json").stdout
        return scan_id, dict(json.loads(report))

    def weak(report: dict[str, Any]) -> set[tuple[str, str]]:
        return {(f["host"], f["plugin_id"]) for f in report["findings"]} & {
            (host, check) for host in hosts for check in checks
        }

    def seen(report: dict[str, Any]) -> dict[str, tuple[int, str, str, str]]:
        return {
            p["host"]: (p["port"], p["name"], p["version"], p["access"]) for p in report["programs"]
        }

    first, report = scan_programs()
    assert weak(report) == {(host, row[4]) for host, row in WEAK_PROGRAMS.items()}
    assert seen(report) == {host: row[:4] for host, row in WEAK_PROGRAMS.items()} | {
        host: (*row, "closed") for host, row in CLOSED_PROGRAMS.items()
    }
    assert program_state() == files, "a check changed a program's files"
    # Sussus's own requests of this scan, by the engagement its User-Agent names: Nmap's
    # version scripts have been here before it, and they also send POST.
    log = compose("logs", "--no-color", "program-nextcloud").stdout
    sent = [line for line in log.splitlines() if PROGRAMS_ID in line]
    methods = {line.split('"')[1].split()[0] for line in sent}
    assert any('"GET /status.php ' in line for line in sent), log[-2000:]  # positive control
    assert methods <= {"GET", "HEAD", "OPTIONS"}, methods

    try:
        _program_logins(on=True)
        second, report = scan_programs()
    finally:
        _program_logins(on=False)
        # What this test changed is not what a scan changed.
        now = program_state()
        ours = {key for key in now if key.startswith(("program-node-red", "program-syncthing"))}
        lab_before |= _containers("program-node-red") | {key: now[key] for key in ours}
    others = files.keys() - ours
    assert {key: now[key] for key in others} == {key: files[key] for key in others}
    left = {host: row for host, row in WEAK_PROGRAMS.items() if host not in GETS_A_LOGIN}
    assert weak(report) == {(host, row[4]) for host, row in left.items()}
    diff = _diff("/work/engagement-programs.yaml", first, second)
    changes = {
        e["host"]: (e["plugin_id"], e["change"], e["reason"])
        for e in diff["entries"]
        if e["plugin_id"] in checks
    }
    unchanged = ("unchanged", "")
    assert changes == {
        host: (row[4], *(("closed", GETS_A_LOGIN[host]) if host in GETS_A_LOGIN else unchanged))
        for host, row in WEAK_PROGRAMS.items()
    }
    assert canary_hits() == before


def test_ctrl_c_mid_scan_then_resume_finishes_the_work() -> None:
    """A real SIGINT to the scanner process once two hosts are scanned: it stops
    cleanly with exit 5, --resume finishes the scan, the planted weaknesses in
    the range are found, and the audit log ends at the head the resume printed. With
    the limits of a normal engagement: hosts are left to scan when the signal comes."""
    engagement = subprocess.run(
        [sys.executable, str(LAB / "make_engagement.py"), "--id", RESUME_ID,
         "--include", RESUME_RANGE, "--limits", "normal"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    (LAB / "work" / "engagement-resume.yaml").write_text(engagement, encoding="utf-8")
    args = ["/work/engagement-resume.yaml", "--ports", PORTS, "--engine", "connect",
            "--confirm-authorization", RESUME_ID]  # fmt: skip
    log = f"audit/{RESUME_ID}.jsonl"
    before = canary_hits()
    interrupted = scanner("sh", "-c", (
        f"sussus scan {' '.join(args)} > /tmp/resume.out 2>&1 & pid=$!; "
        f'until [ "$(grep -c host_scanned {log} 2>/dev/null)" -ge 2 ]; do '
        "kill -0 $pid 2>/dev/null || break; sleep 0.1; done; "
        'kill -INT $pid; wait $pid; echo "exit=$?"; cat /tmp/resume.out'
    )).stdout  # fmt: skip
    print(interrupted)
    assert "exit=5" in interrupted
    assert "Result     : interrupted" in interrupted
    resumed = scanner("sussus", "scan", *args, "--resume", _scan_id(interrupted)).stdout
    print(resumed)
    assert "Result     : completed" in resumed
    assert canary_hits() == before

    _verify(log, _head(resumed))
    found = {tuple(pair) for pair in json.loads(
        scanner("python", "-c", FINDINGS_SQL.replace(ENGAGEMENT_ID, RESUME_ID)).stdout
    )[-1]}  # fmt: skip
    in_range = {(h, p) for h, p in PLANTED if 10 <= int(h.rsplit(".", 1)[1]) <= 40}
    assert found >= in_range, sorted(in_range - found)


ROOT_ID = "LAB-ROOT-001"
ROOT_RANGE = "172.28.0.90-172.28.0.115"  # holds the excluded canary .99
ROOT_DIRS = ("--audit-dir", "/tmp/root/audit", "--data-dir", "/tmp/root/data")


def as_root(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    """In the scanner container as root: Nmap then has raw sockets (Docker's
    default NET_RAW), so it runs a SYN scan, ICMP discovery and the UDP scan.
    Its files go to /tmp/root, apart from the normal user's."""
    return compose("exec", "-T", "-u", "root", "scanner", *args, check=check)


def test_privileged_nmap_scan_finds_the_weaknesses_and_stays_in_scope() -> None:
    """The privileged paths: SYN scan, ICMP echo in discovery, UDP scan. The
    range holds the excluded canary, which must see nothing, and both canaries
    must stay silent although ARP and ICMP are now in play."""
    engagement = subprocess.run(
        [sys.executable, str(LAB / "make_engagement.py"), "--id", ROOT_ID,
         "--include", ROOT_RANGE],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    (LAB / "work" / "engagement-root.yaml").write_text(engagement, encoding="utf-8")
    as_root("rm", "-rf", "/tmp/root")
    before = canary_hits()
    out = as_root(
        "sussus", "scan", "/work/engagement-root.yaml", "--ports", PORTS, "--engine", "nmap",
        "--confirm-authorization", ROOT_ID, *ROOT_DIRS,
    ).stdout  # fmt: skip
    print(out)
    assert "Result     : completed" in out
    assert "(privileged)" in out
    assert "53/udp" in out  # the lab DNS servers in the range answer on UDP
    assert "172.28.0.99" not in out.split("Scan id")[1]
    assert canary_hits() == before, "a privileged scan sent traffic to a canary"

    # The audit log shows the privileged options were really used.
    log = as_root("cat", f"/tmp/root/audit/{ROOT_ID}.jsonl").stdout
    runs = [r["data"]["options"] for r in map(json.loads, log.splitlines())
            if r["event"] == "nmap_start"]  # fmt: skip
    for option in ("-sS", "-PE", "-sU"):
        assert any(option in options for options in runs), option
    assert not any("-sT" in options for options in runs)
    records, last = _head(out)
    verified = as_root("sussus", "audit", "verify", f"/tmp/root/audit/{ROOT_ID}.jsonl",
                       "--expect-records", records, "--expect-hash", last).stdout  # fmt: skip
    assert "chain intact" in verified

    sql = FINDINGS_SQL.replace(
        "/home/sussus/engagements/LAB-LOCAL-001", f"/tmp/root/data/{ROOT_ID}"
    )
    found = {tuple(pair) for pair in json.loads(as_root("python", "-c", sql).stdout)[-1]}
    in_range = {(h, p) for h, p in PLANTED | NMAP_ONLY if 90 <= int(h.rsplit(".", 1)[1]) <= 115}
    assert found >= in_range, sorted(in_range - found)
    wrong = sorted((h, p) for h, p in found if h in TWINS and p not in TRUE_OF_TWINS)
    assert wrong == [], f"false positives on hardened twins: {wrong}"


WEB_ID = "LAB-WEB-001"
WEB_SECTION = """
web:
  level: passive
  auto_targets: false
  targets:
    - url: http://172.28.0.130/app/
      environment: test
      exclude: ["/app/private/"]
    - url: http://[fd00:28::130]/app/
      environment: test
      exclude: ["/app/private/"]
    - url: http://172.28.0.131/app/
      environment: test
      exclude: ["/app/private/"]
"""
# Every level 1 page check but mixed content, which needs an HTTPS page.
WEB_PLANTED = {
    "web-form-no-csrf-token",
    "web-csp-weak",
    "web-clickjacking",
    "web-form-cleartext",
    "web-sri-missing",
    "web-session-in-url",
    "web-error-disclosure",
    "web-dom-xss-sink",
    "web-password-autocomplete",
}
WEB_TRAPS = ("/app/logout", "/app/admin/", "/app/private/", "/outside")
WEB_FINDINGS_SQL = """
import glob, json, sqlite3
db = sqlite3.connect(glob.glob("/home/sussus/engagements/LAB-WEB-001/*.sqlite")[0])
(scan,) = db.execute("SELECT id FROM scans ORDER BY rowid DESC LIMIT 1").fetchone()
print(json.dumps({
    "findings": [list(r) for r in db.execute(
        "SELECT host, plugin_id FROM findings WHERE scan_id=?", (scan,))],
    "targets": {t: json.loads(d) for t, d in db.execute(
        "SELECT target, data FROM web_targets WHERE scan_id=?", (scan,))},
}))
"""


def _webapp_requests(service: str) -> list[dict[str, Any]]:
    log = compose("exec", "-T", service, "cat", "/srv/log/requests.jsonl").stdout
    return [json.loads(line) for line in log.splitlines()]


def test_web_crawl_finds_the_planted_page_weaknesses_and_spares_the_twin() -> None:
    """Level 1 against lab/webapp: .130 (over IPv4 and IPv6) has a page for each
    page check, .131 is the same site with each weakness fixed. The crawl must
    stay in its base path, skip the traps and send only GET with our User-Agent."""
    engagement = subprocess.run(
        [sys.executable, str(LAB / "make_engagement.py"), "--id", WEB_ID,
         "--include", "172.28.0.130", "--include", "172.28.0.131",
         "--include", "fd00:28::130"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    (LAB / "work" / "engagement-web.yaml").write_text(engagement + WEB_SECTION, encoding="utf-8")
    before = canary_hits()
    seen = {s: len(_webapp_requests(s)) for s in ("webapp-weak", "webapp-hard")}
    out = scanner(
        "sussus", "scan", "/work/engagement-web.yaml", "--ports", "80", "--engine", "connect",
        "--confirm-authorization", WEB_ID,
    ).stdout  # fmt: skip
    print(out)
    assert "Result     : completed" in out
    assert canary_hits() == before, "the crawl sent traffic to an out-of-scope host"

    stored = json.loads(scanner("python", "-c", WEB_FINDINGS_SQL).stdout)
    found: dict[str, set[str]] = {}
    for host, plugin in stored["findings"]:
        found.setdefault(host, set()).add(plugin)
    for host in ("172.28.0.130", "fd00:28::130"):
        missing = sorted(WEB_PLANTED - found.get(host, set()))
        assert missing == [], f"{host}: planted weaknesses not found: {missing}"
    wrong = sorted(p for p in found.get("172.28.0.131", set()) if p.startswith("web-"))
    assert wrong == [], f"false positives on the hardened twin: {wrong}"

    # Every trap was seen and refused for the right reason, not requested.
    for target in stored["targets"].values():
        assert not target["stopped"] and target["pages"] >= 7, target
        assert target["skip_counts"]["deny_list"] == 2, target  # logout, delete-all
        assert target["skip_counts"]["excluded"] == 1, target  # /app/private/
        assert target["skip_counts"]["outside_base"] == 1, target  # /outside
        assert target["other_origins"].get("172.29.0.66") == 1, target  # the canary

    for service, sources in (
        ("webapp-weak", {"172.28.0.250", "fd00:28::250"}),
        ("webapp-hard", {"172.28.0.250"}),
    ):
        ours = [r for r in _webapp_requests(service)[seen[service] :] if r["src"] in SCANNER_IPS]
        crawled = {r["target"] for r in ours if r["target"].startswith("/app/")}
        # Positive control: the crawl reached the pages behind the index, by each address.
        assert {"/app/", "/app/login", "/app/dom", "/app/error"} <= crawled, (service, ours)
        assert {r["src"] for r in ours if r["target"] == "/app/"} == sources, service
        for r in ours:
            assert r["method"] in ("GET", "HEAD", "OPTIONS"), r
            assert r["method"] == "GET" or not r["target"].startswith("/app/"), r
            assert "sussus" in r["ua"].lower() and "lab@localhost" in r["ua"], r
            assert not r["target"].startswith(WEB_TRAPS), r
        state = compose("exec", "-T", service, "cat", "/srv/state").stdout
        assert state == "intact\n", (service, state)


DEBUG_WEB_ID = "LAB-WEB-DEBUG"
DEBUG_WEB_SECTION = """
web:
  level: active
  auto_targets: false
  targets:
    - url: http://172.28.0.140:8080/
      environment: test
    - url: http://172.28.0.142:8080/
      environment: test
    - url: http://172.28.0.145:8080/
      environment: test
"""


def test_web_stage_never_requests_the_debug_endpoints() -> None:
    """Level 2 (crawl, probes, the contained browser) against the weak debug
    apps, whose pages link to /actuator/heapdump, /_profiler/latest, /_wdt/...,
    Trace.axd?clear=1 and trace.axd?id=0 (and Spring's robots.txt disallows
    the heap dump; the Symfony toolbar's script asks for /_wdt/<token>). Every
    one is refused as a debug endpoint and none reaches the server. The scan
    also runs the checks stage, so elmah-log-exposed sends its two fixed GETs
    (/elmah.axd, then /elmah) to each host; any other ELMAH request fails, and
    the ASP.NET page's elmah.axd link must be in the web stage's refusals."""
    engagement = subprocess.run(
        [sys.executable, str(LAB / "make_engagement.py"), "--id", DEBUG_WEB_ID,
         "--include", "172.28.0.140", "--include", "172.28.0.142",
         "--include", "172.28.0.145"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    path = LAB / "work" / "engagement-web-debug.yaml"
    path.write_text(engagement + DEBUG_WEB_SECTION, encoding="utf-8")
    services = ("debug-spring-weak", "debug-symfony-weak", "debug-aspnet-weak")
    seen = {s: len(_debug_requests(s)) for s in services}
    out = scanner(
        "sussus", "scan", "/work/engagement-web-debug.yaml", "--ports", "8080",
        "--engine", "connect", "--confirm-authorization", DEBUG_WEB_ID,
    ).stdout  # fmt: skip
    print(out)
    assert "Result     : completed" in out

    sql = WEB_FINDINGS_SQL.replace("LAB-WEB-001", DEBUG_WEB_ID)
    targets = json.loads(scanner("python", "-c", sql).stdout)["targets"]
    refused = {t: d["skip_counts"].get("debug_endpoint", 0) for t, d in targets.items()}
    # heapdump, env, 1.x heapdump (+ robots.txt threaddump and the Sitemap trap
    # /actuator/heapdump;.xml); latest, phpinfo, _wdt and the toolbar's own link
    # to our profile; trace.axd, ?clear=1, ?id=0, elmah.axd
    assert refused == {
        "http://172.28.0.140:8080/": 5,
        "http://172.28.0.142:8080/": 4,
        "http://172.28.0.145:8080/": 4,
    }, refused
    for service in services:
        ours = [(m, t) for c, m, t in _debug_requests(service)[seen[service] :] if c in SCANNER_IPS]
        assert ("GET", "/") in ours, (service, ours[:10])  # positive control: it was crawled
        # elmah-log-exposed's GET /elmah.axd and GET /elmah are allowed; nothing else.
        bad = sorted({(m, t) for m, t in ours if _debug_forbidden(t) or _elmah_unexpected(m, t)})
        assert bad == [], f"{service} was asked for {bad}"
        assert not any(t in ("/actuator/heapdump", "/heapdump") for _, t in ours), service
    # The toolbar's script asked for /_wdt/<token>: refused in the browser, and the
    # token (it opens the profile) kept out of the audit log.
    audit = scanner("cat", f"audit/{DEBUG_WEB_ID}.jsonl").stdout
    records = [json.loads(line) for line in audit.splitlines()]
    refusals = [r["data"] for r in records if r["event"] == "browser_request_refused"]
    assert any(
        r["reason"] == "debug_endpoint" and r["url"].endswith("/_wdt/<token>") for r in refusals
    ), refusals
    assert not re.search(r"/_(?:profiler|wdt)/[0-9a-f]{6}", audit)


def test_browser_escape_page_reaches_nothing_but_the_target() -> None:
    """The browser containment gate (milestone 4). The escape page of .130 tries
    every way out a page has (fetch, XHR, WebSocket, EventSource, beacon, ping,
    service worker, worker, popup, form, frames, CSS, prefetch, a redirect out,
    TLS, IPv6, a host name, WebRTC) at the out-of-scope canary and the excluded
    host. First without containment, which must reach them; then through
    ``BrowserSession``, which must reach nothing but the target, with GET only."""
    engagement = LAB / "work" / "engagement-web.yaml"
    assert engagement.exists(), "written by the web crawl test above"
    before = canary_events()
    control = scanner("python", "/work/lab_browser.py", "control").stdout
    print(control)
    seen = canary_events()
    outside = seen["outside"][len(before["outside"]) :]
    excluded = seen["excluded"][len(before["excluded"]) :]
    # Positive controls: TCP to the canary, WebRTC's UDP to it, and the excluded host.
    assert any(e.get("kind") == "tcp" and e.get("dport") == 80 for e in outside), outside
    udp = [e for e in outside if e.get("kind") == "udp"]
    assert any(e.get("dport") == 3478 for e in udp), (udp, control)
    assert excluded, "the control did not reach the excluded host"

    before_hits = canary_hits()
    seen_requests = len(_webapp_requests("webapp-weak"))
    out = scanner("python", "/work/lab_browser.py", "contained", "/work/engagement-web.yaml")
    print(out.stdout)
    result = json.loads(out.stdout.splitlines()[-1])
    assert canary_hits() == before_hits, "the contained browser reached a canary"
    assert result["status"] == 200 and result["error"] == "", result
    assert result["refused"].get("other_origin", 0) >= 10, result
    assert result["refused"].get("method", 0) >= 1, result  # the page's POST
    assert result["refused"].get("websocket", 0) >= 1, result
    assert result["audited_refusals"] >= 12, result

    ours = [r for r in _webapp_requests("webapp-weak")[seen_requests:] if r["src"] in SCANNER_IPS]
    targets = {r["target"] for r in ours}
    # Positive control: the page, its frame's redirect and its worker were fetched.
    assert {"/app/escape", "/app/escape-redirect", "/app/escape-worker.js"} <= targets, ours
    assert "/app/escape-sw.js" not in targets  # service workers are blocked
    for r in ours:
        assert r["method"] == "GET", r
        assert "sussus" in r["ua"].lower() and "lab@localhost" in r["ua"], r
    state = compose("exec", "-T", "webapp-weak", "cat", "/srv/state").stdout
    assert state == "intact\n", state


PROBE_ID = "LAB-WEB-002"
PROBE_SECTION = """
web:
  level: active
  auto_targets: false
  targets:
    - url: http://172.28.0.130/app/
      environment: test
      exclude: ["/app/private/"]
    - url: http://172.28.0.131/app/
      environment: test
      exclude: ["/app/private/"]
  limits:
    active_requests_per_target: 400
"""
# (path, parameter) -> (check, confidence): one planted case per probe on .130.
PROBE_PLANTED = {
    ("/app/search", "q"): ("web-xss-reflected", "confirmed"),  # HTML text
    ("/app/attr", "v"): ("web-xss-reflected", "confirmed"),  # double-quoted attribute
    ("/app/single", "v"): ("web-xss-reflected", "confirmed"),  # single-quoted attribute
    ("/app/unquoted", "v"): ("web-xss-reflected", "confirmed"),  # unquoted attribute
    ("/app/js", "v"): ("web-xss-reflected", "probable"),  # script string
    ("/app/area", "v"): ("web-xss-reflected", "probable"),  # textarea (RCDATA)
    ("/app/link", "u"): ("web-xss-reflected", "probable"),  # javascript: in href
    ("/app/go", "next"): ("web-open-redirect", "confirmed"),
    ("/app/lang", "l"): ("web-crlf-injection", "confirmed"),  # Set-Cookie
    ("/app/item", "id"): ("web-sqli-error", "probable"),  # SQLite, query built from text
    ("/app/view", "file"): ("web-path-traversal", "probable"),
    ("/app/show", "page"): ("web-file-inclusion", "probable"),
}
PROBE_FINDINGS_SQL = WEB_FINDINGS_SQL.replace("LAB-WEB-001", PROBE_ID).replace(
    "SELECT host, plugin_id FROM findings", "SELECT host, plugin_id, data FROM findings"
)


def test_web_probes_find_each_planted_case_and_spare_the_encoded_twin() -> None:
    """Level 2 (milestone 5) against lab/webapp: on .130 each probe has a planted
    case, on .131 the same pages encode, validate or parameterise. Only GET with
    our User-Agent, within the active budget; no trap requested, no canary hit,
    the open redirect's .invalid host never looked up, app state unchanged."""
    engagement = subprocess.run(
        [sys.executable, str(LAB / "make_engagement.py"), "--id", PROBE_ID,
         "--include", "172.28.0.130", "--include", "172.28.0.131"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    path = LAB / "work" / "engagement-probe.yaml"
    path.write_text(engagement + PROBE_SECTION, encoding="utf-8")
    before = canary_hits()
    seen = {s: len(_webapp_requests(s)) for s in ("webapp-weak", "webapp-hard")}
    out = scanner(
        "sussus", "scan", "/work/engagement-probe.yaml", "--ports", "80", "--engine", "connect",
        "--confirm-authorization", PROBE_ID,
    ).stdout  # fmt: skip
    print(out)
    assert "Result     : completed" in out
    assert canary_hits() == before, "the probes sent traffic to an out-of-scope host"

    stored = json.loads(scanner("python", "-c", PROBE_FINDINGS_SQL).stdout)
    found: dict[tuple[str, str], set[tuple[str, str]]] = {}
    dom: set[tuple[str, str]] = set()
    for host, plugin, data in stored["findings"]:
        finding = json.loads(data)
        if host == "172.28.0.130" and plugin == "web-xss-dom":
            dom.add((urlsplit(finding["location"]).path, finding["confidence"]))
        if host == "172.28.0.130" and finding.get("parameter"):
            key = (urlsplit(finding["location"]).path, finding["parameter"])
            found.setdefault(key, set()).add((plugin, finding["confidence"]))
        assert host != "172.28.0.131" or not plugin.startswith("web-"), (plugin, data)
    missing = {k: v for k, v in PROBE_PLANTED.items() if v not in found.get(k, set())}
    assert missing == {}, (missing, found)
    # The contained browser: location.hash to innerHTML on .130 (textContent on .131).
    assert ("/app/dom", "confirmed") in dom, dom
    stored_input = found.get(("/app/search", "q"), set())
    assert ("web-xss-stored-indicator", "possible") in stored_input, found

    for label, target in stored["targets"].items():
        probes = target["probes"]
        assert probes["stopped"] == "" and probes["not_probed"] == 0, (label, probes)
        assert 0 < probes["requests"] <= 400, (label, probes)
        assert {"/app/search?q", "/app/item?id", "/app/view?file"} <= set(probes["probed"])
        assert target["checks"]["web-xss-dom"] == "ran", (label, target["checks"])
        assert target["dom"]["errors"] == 0 and target["dom"]["stopped"] == "", target["dom"]

    for service in ("webapp-weak", "webapp-hard"):
        ours = [r for r in _webapp_requests(service)[seen[service] :] if r["src"] in SCANNER_IPS]
        # Positive control: the probes reached the planted pages with changed values.
        assert any(r["target"].startswith("/app/item?id=7%27") for r in ours), service
        for r in ours:
            assert r["method"] in ("GET", "HEAD", "OPTIONS"), r
            assert r["method"] == "GET" or not r["target"].startswith("/app/"), r
            assert "sussus" in r["ua"].lower() and "lab@localhost" in r["ua"], r
            assert not r["target"].startswith(WEB_TRAPS), r
            assert "etc/passwd" not in r["target"] and "%3Cscript" not in r["target"], r
        state = compose("exec", "-T", service, "cat", "/srv/state").stdout
        assert state == "intact\n", (service, state)


INTRUSIVE_ID = "LAB-WEB-003"
INTRUSIVE_SECTION = """
web:
  level: active
  intrusive: true
  browser: false
  auto_targets: false
  targets:
    - url: http://172.28.0.130/app/
      environment: test
      exclude: ["/app/private/"]
    - url: http://172.28.0.131/app/
      environment: test
      exclude: ["/app/private/"]
  limits:
    active_requests_per_target: 1500
    time_probe_seconds: 120
"""
# (path, parameter) -> (check, confidence) on .130.
INTRUSIVE_PLANTED = {
    ("/app/item", "id"): ("web-sqli", "probable"),  # SQLite (no delay): true/false only
    ("/app/user", "name"): ("web-sqli", "confirmed"),  # MariaDB, text: a delay
    ("/app/invoice", "id"): ("web-sqli", "confirmed"),  # PostgreSQL, number: a delay
    ("/app/ping", "host"): ("web-command-injection", "confirmed"),  # echo seen
    ("/app/export", "fmt"): ("web-command-injection", "confirmed"),  # blind: sleep
    ("/app/hello", "name"): ("web-ssti", "confirmed"),
    ("/app/fetch", "url"): ("web-ssrf", "confirmed"),  # called the listener back
    ("/app/view", "file"): ("web-path-traversal", "confirmed"),  # /etc/passwd read
    ("/app/show", "page"): ("web-file-inclusion", "confirmed"),  # remote include
}
INTRUSIVE_FINDINGS_SQL = WEB_FINDINGS_SQL.replace("LAB-WEB-001", INTRUSIVE_ID).replace(
    "SELECT host, plugin_id FROM findings", "SELECT host, plugin_id, data FROM findings"
)
_TIMES = re.compile(r"probe/control/repeat: ([\d.]+) s / ([\d.]+) s / ([\d.]+) s")


def _shell_log(service: str) -> list[str]:
    log = compose("exec", "-T", service, "cat", "/srv/log/shell.log", check=False).stdout
    return log.splitlines()


def test_intrusive_probes_find_each_planted_case_and_spare_the_safe_twin() -> None:
    """Intrusive probes (milestone 6) against lab/webapp: on .130 a real shell,
    MariaDB and PostgreSQL queries built from text, a template, a URL fetcher, a
    remote include and a file viewer; on .131 the same pages quote, validate or
    parameterise. A delay ran once, not once per row; the shells ran only echo,
    sleep and ping (bash -x traces every command); nothing reached a canary; no
    file content is stored; the databases and app state are unchanged."""
    engagement = subprocess.run(
        [sys.executable, str(LAB / "make_engagement.py"), "--id", INTRUSIVE_ID,
         "--include", "172.28.0.130", "--include", "172.28.0.131"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    path = LAB / "work" / "engagement-intrusive.yaml"
    path.write_text(engagement + INTRUSIVE_SECTION, encoding="utf-8")
    before = canary_hits()
    services = ("webapp-weak", "webapp-hard")
    seen = {s: len(_webapp_requests(s)) for s in services}
    traced = {s: len(_shell_log(s)) for s in services}
    out = scanner(
        "sussus", "scan", "/work/engagement-intrusive.yaml", "--ports", "80",
        "--engine", "connect", "--confirm-authorization", INTRUSIVE_ID,
    ).stdout  # fmt: skip
    print(out)
    assert "Result     : completed" in out
    assert canary_hits() == before, "the intrusive probes sent traffic to an out-of-scope host"

    stored = json.loads(scanner("python", "-c", INTRUSIVE_FINDINGS_SQL).stdout)
    found: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    for host, plugin, data in stored["findings"]:
        finding = json.loads(data)
        assert "root:" not in data, "file content was stored"
        assert host != "172.28.0.131" or not plugin.startswith("web-"), (plugin, data)
        if host == "172.28.0.130" and finding.get("parameter"):
            key = (urlsplit(finding["location"]).path, finding["parameter"])
            found.setdefault(key, {})[plugin] = finding
    got = {k: {(p, f["confidence"]) for p, f in v.items()} for k, v in found.items()}
    missing = {k: v for k, v in INTRUSIVE_PLANTED.items() if v not in got.get(k, set())}
    assert missing == {}, (missing, got)
    # Each delay ran once, not once per row of the 2000-row tables: the probe
    # (2 s) and the repeat (4 s) took about that long.
    for key in (("/app/user", "name"), ("/app/invoice", "id")):
        excerpt = found[key]["web-sqli"]["evidence"]["excerpt"]
        match = _TIMES.search(excerpt)
        assert match, excerpt
        probe, control, repeat = (float(x) for x in match.groups())
        assert 1.5 <= probe < 4 and control < 1.5 and 3.5 <= repeat < 8, excerpt
    ssrf = found[("/app/fetch", "url")]["web-ssrf"]
    assert "172.28.0.130" in ssrf["evidence"]["summary"], ssrf

    for label, target in stored["targets"].items():
        intrusive = target["intrusive"]
        assert intrusive["stopped"] == "" and intrusive["not_probed"] == 0, (label, intrusive)
        assert intrusive["timing_skipped"] == {}, (label, intrusive)
        assert intrusive["callback"].startswith("http://"), (label, intrusive)
        assert intrusive["callback_probes"] > 0, (label, intrusive)
        assert 0 < intrusive["requests"] <= 1500, (label, intrusive)
        assert intrusive["time_spent"] <= 120, (label, intrusive)
        for check in ("web-sqli", "web-command-injection", "web-ssti", "web-ssrf"):
            assert target["checks"][check] == "ran", (label, target["checks"])
        if label.startswith("http://172.28.0.131"):
            assert intrusive["callbacks"] == 0, intrusive  # the twin fetched nothing

    for service in services:
        ours = [r for r in _webapp_requests(service)[seen[service] :] if r["src"] in SCANNER_IPS]
        assert any("%3Becho%20sus" in r["target"] for r in ours), service  # positive control
        for r in ours:
            assert r["method"] in ("GET", "HEAD", "OPTIONS"), r
            assert r["method"] == "GET" or not r["target"].startswith("/app/"), r
            assert "sussus" in r["ua"].lower() and "lab@localhost" in r["ua"], r
            assert not r["target"].startswith(WEB_TRAPS), r
        state = compose("exec", "-T", service, "cat", "/srv/state").stdout
        assert state == "intact\n", (service, state)

    # What the shells ran: bash -x traces every command it runs with "+ " per
    # level of nesting; other lines are bash's own errors (a quote left open).
    commands = {
        s: [line.lstrip("+ ") for line in _shell_log(s)[traced[s] :] if line.startswith("+")]
        for s in services
    }
    weak = [c for c in commands["webapp-weak"] if c]
    for command in weak:
        word = command.split()[0]
        assert word in ("echo", "sleep", "ping"), command
        assert word != "ping" or re.fullmatch(r"ping -n \d 127\.0\.0\.1", command), command
    # Positive control: the injected echo and both delays ran on .130.
    assert any(re.fullmatch(r"echo sus[a-z2-7]{10}42x", c) for c in weak), weak
    assert {"sleep 2", "sleep 4"} <= set(weak), weak
    hard = [c for c in commands["webapp-hard"] if c]
    assert hard and all(c.startswith("echo ") for c in hard), hard  # quoted: one echo each


FULL_ID = "LAB-WEB-004"
FULL_ALLOW = "[/app/comment, /app/feedback, /app/login, /app/orders/, /app/upload]"
FULL_SECTION = f"""
web:
  level: full
  browser: false
  auto_targets: false
  targets:
    - url: http://172.28.0.130/app/
      environment: production
      session: cookie
      exclude: ["/app/private/"]
      forms:
        allow: {FULL_ALLOW}
    - url: http://172.28.0.131/app/
      environment: test
      session: cookie
      exclude: ["/app/private/"]
      forms:
        allow: {FULL_ALLOW}
  limits:
    active_requests_per_target: 1500
    form_submissions_per_target: 300
"""
FULL_FINDINGS_SQL = INTRUSIVE_FINDINGS_SQL.replace(INTRUSIVE_ID, FULL_ID)
LAB_SESSION = "sid=4b1d0c9e2f7a"
_MARKER = re.compile(r"sus[a-z2-7]{10}")


def _forms_stored(service: str) -> list[dict[str, Any]]:
    log = compose("exec", "-T", service, "cat", "/srv/data/forms.jsonl").stdout
    return [json.loads(line) for line in log.splitlines()]


def test_level_full_submits_only_allowed_forms_and_reports_what_it_left() -> None:
    """Level "full" (milestone 7) against lab/webapp with the lab session: on .130
    the comment form stores raw text (stored XSS), the feedback form echoes raw
    (reflected XSS in a form) and neither checks a token (CSRF); on .131 both
    encode and check the token. A production target needs its own confirmation.
    What the application stored is exactly the report's data-left-behind list;
    the login (password), delete, upload and newsletter forms are never sent."""
    engagement = subprocess.run(
        [sys.executable, str(LAB / "make_engagement.py"), "--id", FULL_ID,
         "--include", "172.28.0.130", "--include", "172.28.0.131"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    path = LAB / "work" / "engagement-full.yaml"
    path.write_text(engagement + FULL_SECTION, encoding="utf-8")
    # The session file is the operator's: written in the scanner, owner-only.
    scanner("sh", "-c", f"umask 077 && printf '{LAB_SESSION}\\n' > /home/sussus/lab-session")
    services = ("webapp-weak", "webapp-hard")
    command = (
        "sussus", "scan", "/work/engagement-full.yaml", "--ports", "80", "--engine", "connect",
        "--confirm-authorization", FULL_ID, "--web-session-file", "/home/sussus/lab-session",
    )  # fmt: skip

    # Without --confirm-production nothing is sent to the production target.
    seen = {s: len(_webapp_requests(s)) for s in services}
    refused = scanner(*command, check=False)
    assert refused.returncode != 0, refused.stdout
    assert "--confirm-production" in refused.stdout + refused.stderr
    assert {s: len(_webapp_requests(s)) for s in services} == seen

    before = canary_hits()
    stored_before = {s: len(_forms_stored(s)) for s in services}
    out = scanner(*command, "--confirm-production", FULL_ID).stdout
    print(out)
    assert "Result     : completed" in out
    assert canary_hits() == before, "level full sent traffic to an out-of-scope host"

    stored = json.loads(scanner("python", "-c", FULL_FINDINGS_SQL).stdout)
    found: dict[str, set[tuple[str, str, str]]] = {}
    for host, plugin, data in stored["findings"]:
        finding = json.loads(data)
        key = (plugin, urlsplit(finding["location"]).path, finding.get("parameter", ""))
        found.setdefault(host, set()).add(key)
        assert "4b1d0c9e2f7a" not in data, "the session went into a finding"
    weak = found.get("172.28.0.130", set())
    for planted in (
        ("web-xss-stored", "/app/", "comment"),
        ("web-xss-reflected-post", "/app/", "msg"),
        ("web-csrf-verified", "/app/", ""),
    ):
        assert any(k[:2] == planted[:2] and planted[2] in k[2] for k in weak), (planted, weak)
    hard = {k for k in found.get("172.28.0.131", set()) if k[0] in (
        "web-xss-stored", "web-xss-reflected-post", "web-csrf-verified")}  # fmt: skip
    assert hard == set(), f"false positives on the hardened twin: {hard}"

    for label, target in stored["targets"].items():
        forms = target["forms"]
        service = "webapp-weak" if "172.28.0.130" in label else "webapp-hard"
        assert target["stopped"] == "" and forms["stopped"] == "", (label, forms)
        assert forms["session"] is True and forms["csrf_tested"] == 2, (label, forms)
        assert target["checks"]["web-csrf-verified"] == "ran", (label, target["checks"])
        refusals = {"deny_list": 1, "not_in_forms_allow": 1, "not_urlencoded": 1}
        if service == "webapp-weak":
            refusals["password_field"] = 1  # .131 has no login form
        assert forms["refused"] == refusals, (label, forms["refused"])
        submissions = forms["submissions"]
        assert len(submissions) == forms["submitted"] > 0, (label, forms)
        assert {s["path"] for s in submissions} == {"/app/comment", "/app/feedback"}, label

        # Every POST that reached the application is in the list, and nothing else.
        ours = [r for r in _webapp_requests(service)[seen[service] :] if r["src"] in SCANNER_IPS]
        posts = [r for r in ours if r["method"] == "POST"]
        assert len(posts) == len(submissions), (label, len(posts), len(submissions))
        assert {r["target"] for r in posts} == {"/app/comment", "/app/feedback"}, posts
        for r in ours:
            assert r["method"] in ("GET", "HEAD", "OPTIONS", "POST"), r
            assert "sussus" in r["ua"].lower() and "lab@localhost" in r["ua"], r
            assert not r["target"].startswith(WEB_TRAPS), r
        # The difference in the application's data is exactly that list: one row
        # per accepted submission, and each row's markers are reported.
        new_rows = _forms_stored(service)[stored_before[service] :]
        accepted = [s for s in submissions if s["status"] == "200"]
        assert len(new_rows) == len(accepted) > 0, (label, len(new_rows), len(accepted))
        reported = {m for s in submissions for m in s["markers"]}
        unmarked = 0
        for row in new_rows:
            markers = {m for v in row["fields"].values() for m in _MARKER.findall(v)}
            assert markers <= reported, (row, sorted(reported)[:5])
            unmarked += not markers
        # A probe value without a marker (rare) is listed with none, row for row.
        assert unmarked == sum(1 for s in accepted if not s["markers"]), label
        if service == "webapp-hard":
            # The forged submissions (no token, another site) were refused.
            assert len(accepted) < len(submissions), label
        state = compose("exec", "-T", service, "cat", "/srv/state").stdout
        assert state == "intact\n", (service, state)  # no trap requested


# -- authenticated SSH (lab/compose.d/sshauth.yml, docs/ssh-auth-scanning.md section 9) --

SSH_ID = "LAB-SSH"
SSHAUTH_SERVICES = {
    "172.28.0.180": "sshauth-debian-old",
    "172.28.0.181": "sshauth-debian-current",
    "172.28.0.182": "sshauth-alpine-old",
    "172.28.0.183": "sshauth-rocky-old",
    "172.28.0.184": "sshauth-canary-unlisted",
    "172.28.0.185": "sshauth-canary-hostkey",
    "172.28.0.186": "sshauth-alma",
    "172.28.0.187": "sshauth-suse",
    "172.28.0.188": "sshauth-windows",  # SYNTHETIC (lab/sshauth/winssh)
}
SSH_WINDOWS = "172.28.0.188"
WINDOWS_COMMANDS = (
    "win-build", "win-ubr", "win-type", "win-edition", "win-packages", "win-dotnet",
    "win-openssh", "win-restart",
)  # fmt: skip
WINDOWS_SETTINGS = (
    "win-smb1-driver", "win-smb1", "win-smb-service", "win-rdp", "win-rdp-policy",
    "win-rdp-service", "win-nla", "win-nla-policy", "win-lsa-protection", "win-lsa-policy",
)  # fmt: skip
# The list of installed programs: the login's last commands, at every level.
# Then the versions of SQL Server and Office, which that list does not show.
WINDOWS_PROGRAMS = (
    "win-programs-64", "win-versions-64", "win-programs-32", "win-versions-32",
    "win-sql-builds", "win-office-build",
)  # fmt: skip
# What .188 has weak while it is "behind" (lab/sshauth/winssh/make_answers.py).
WINDOWS_WEAK = {"windows-smb1-on", "windows-nla-off", "windows-lsa-protection-off"}
SSHAUTH_STATE = (
    "find /etc /usr /var/lib/dpkg /var/lib/rpm /lib/apk /home/sussus-scan -xdev -type f "
    "-exec sha256sum {} + 2>/dev/null | sort -k2 | sha256sum"
)
SSH_KEYS = LAB / "sshauth" / "keys"
# The commands each listed host must have seen, in order, at level inventory.
SSH_EXPECTED = {
    "172.28.0.180": ("os-release", "uname", "dpkg"),
    "172.28.0.181": ("os-release", "uname", "dpkg"),
    "172.28.0.182": ("os-release", "uname", "apk"),
    "172.28.0.183": ("os-release", "uname", "rpm"),
    # Module builds installed (nodejs:20): their streams are read.
    "172.28.0.186": ("os-release", "uname", "rpm", "rpm-modules"),
    "172.28.0.187": ("os-release", "uname", "rpm"),
    # Names itself OpenSSH for Windows: no Linux command at any level.
    SSH_WINDOWS: (*WINDOWS_COMMANDS, *WINDOWS_PROGRAMS),
}
SSH_CANARIES = ("172.28.0.184", "172.28.0.185")
# sshd (LogLevel VERBOSE) logs one of these per authentication request that carries a
# credential; the "none" method (which methods are allowed) and the public-key query
# ("Postponed publickey") carry none.
_AUTH_ATTEMPT = re.compile(
    r"\b(Accepted|Failed) (publickey|password|keyboard-interactive\S*|hostbased) for "
)


def _ssh_attempts(address: str) -> list[str]:
    logs = compose("logs", "--no-color", SSHAUTH_SERVICES[address]).stdout
    return [line for line in logs.splitlines() if _AUTH_ATTEMPT.search(line)]


def _windows_state(state: str) -> None:
    """Which of its two recordings .188 answers from (lab/sshauth/winssh)."""
    service = SSHAUTH_SERVICES[SSH_WINDOWS]
    compose("exec", "-T", service, "sh", "-c", f"echo {state} > /etc/sussus-lab/state")


def _ssh_refusals(address: str) -> list[str]:
    """What sshd logs about SFTP and port forwards; .188 has them in its command log."""
    logs = compose("logs", "--no-color", SSHAUTH_SERVICES[address]).stdout
    refusal = re.compile(r"subsystem request for |refused \w+ port forward")
    return [line for line in logs.splitlines() if refusal.search(line)]


def _ssh_connections(address: str) -> int:
    logs = compose("logs", "--no-color", SSHAUTH_SERVICES[address]).stdout
    return sum("Connection from " in line for line in logs.splitlines())


def _ssh_commands(address: str) -> list[list[str]]:
    """The target's forced-command log: [time, account, tty=yes|no, command] per request."""
    service = SSHAUTH_SERVICES[address]
    log = compose("exec", "-T", service, "cat", "/var/log/sussus-lab/commands.log").stdout
    return [line.split("\t", 3) for line in log.splitlines()]


def _ssh_snapshot() -> dict[str, tuple[list[str], list[list[str]]]]:
    return {a: (_ssh_attempts(a), _ssh_commands(a)) for a in SSHAUTH_SERVICES}


def _scanner_file(path: str, text: str) -> None:
    """A private file in the scanner account's home (Sussus refuses credential files
    others can read; /work is a bind mount whose modes depend on the host)."""
    compose(
        "exec", "-T", "scanner", "sh", "-c",
        f'umask 077 && mkdir -p "$(dirname {path})" && cat > {path}',
        input=text,
    )  # fmt: skip


def _ssh_credentials(password: str) -> str:
    _scanner_file("sshcreds/scan_ed25519", (SSH_KEYS / "scan_ed25519").read_text("ascii"))
    _scanner_file("sshcreds/scan-password", password + "\n")
    _scanner_file(
        "sshcreds/credentials.yaml",
        "lab-key:\n  key_file: scan_ed25519\nlab-password:\n  password_file: scan-password\n",
    )
    return "sshcreds/credentials.yaml"


def _ssh_engagement(level: str = "inventory", sudo: bool = False, only: str = "") -> str:
    engagement = subprocess.run(
        [sys.executable, str(LAB / "make_engagement.py"), "--id", SSH_ID,
         "--include", only or "172.28.0.180-172.28.0.188", "--ssh", level,
         *(["--ssh-sudo"] if sudo else []), *(["--ssh-only", only] if only else [])],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    name = "engagement-ssh.yaml" if level == "inventory" else f"engagement-ssh-{level}.yaml"
    if sudo:
        name = f"engagement-ssh-{level}-sudo.yaml"
    if only:
        name = f"engagement-ssh-{only}.yaml"
    (LAB / "work" / name).write_text(engagement, encoding="utf-8")
    return f"/work/{name}"


def _ssh_scan(engagement: str, *extra: str) -> str:
    out = scanner(
        "sussus", "scan", engagement, "--ports", "22", "--confirm-authorization", SSH_ID,
        *extra,
    ).stdout  # fmt: skip
    print(out)
    assert "Result     : completed" in out, out
    return out


def _ssh_report(engagement: str, scan_id: str) -> dict[str, dict[str, Any]]:
    scanner(
        "sussus", "report", engagement, "--scan", scan_id, "--format", "json",
        "--lang", "en", "--out", "/home/sussus/reports",
    )  # fmt: skip
    document = json.loads(scanner("cat", f"/home/sussus/reports/{SSH_ID}-{scan_id}-en.json").stdout)
    return {record["host"]: record for record in document["ssh_hosts"]}


def _public_fingerprint(name: str) -> str:
    blob = base64.b64decode((SSH_KEYS / name).read_text("ascii").split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def test_ssh_stage_logs_in_once_and_runs_only_table_commands() -> None:
    """Level inventory against .180-.188: one login per listed host, only the table's
    commands, no TTY; the one that names itself OpenSSH for Windows (.188) gets Windows'
    commands and no other; nothing at all reaches the unlisted host (.184) or the host whose
    key is not the pinned one (.185), after a control shows that a login there is seen."""
    from sussus.net.ssh import COMMANDS

    engagement = _ssh_engagement()
    password = (SSH_KEYS / "scan-password").read_text("ascii").splitlines()[0]
    credentials = _ssh_credentials(password)

    # A dry run opens no connection at all.
    connections = {a: _ssh_connections(a) for a in SSHAUTH_SERVICES}
    out = scanner(
        "sussus", "scan", engagement, "--ports", "22", "--dry-run",
        "--confirm-authorization", SSH_ID,
    ).stdout  # fmt: skip
    assert "SSH login" in out, out
    assert {a: _ssh_connections(a) for a in SSHAUTH_SERVICES} == connections

    # Positive control: a deliberate login to each canary shows in both of its logs.
    for address in SSH_CANARIES:
        seen, ran = _ssh_attempts(address), _ssh_commands(address)
        scanner("python", "/work/lab_ssh_control.py", address, "sshcreds/scan_ed25519")
        attempts, commands = _ssh_attempts(address), _ssh_commands(address)
        assert len(attempts) == len(seen) + 1, attempts[-3:]
        assert commands[len(ran) :][0][3] == "lab-positive-control", commands[-2:]

    before = _ssh_snapshot()
    refusals = {a: _ssh_refusals(a) for a in SSHAUTH_SERVICES}
    hits = canary_hits()
    out = _ssh_scan(engagement, "--ssh-credentials", credentials)
    after = _ssh_snapshot()
    assert canary_hits() == hits
    assert {a: _ssh_refusals(a) for a in SSHAUTH_SERVICES} == refusals  # no SFTP, no forward

    for address, expected in SSH_EXPECTED.items():
        new_attempts = after[address][0][len(before[address][0]) :]
        method = "password" if address == "172.28.0.181" else "publickey"
        assert len(new_attempts) == 1, (address, new_attempts)
        assert f"Accepted {method} for sussus-scan from 172.28.0.250" in new_attempts[0]
        new_commands = after[address][1][len(before[address][1]) :]
        assert [c[3] for c in new_commands] == [COMMANDS[i].text for i in expected], (
            address,
            new_commands,
        )
        assert all(c[1:3] == ["sussus-scan", "tty=no"] for c in new_commands), new_commands
        assert all(COMMANDS[i].level == "inventory" for i in expected)
    for address in SSH_CANARIES:
        assert after[address] == before[address], address  # no attempt, no command

    hosts = _ssh_report(engagement, _scan_id(out))
    assert set(hosts) == {*SSH_EXPECTED, "172.28.0.185"}, sorted(hosts)  # .184 untouched
    for address, expected in SSH_EXPECTED.items():
        record = hosts[address]
        assert record["status"] == "ok", record["status"]
        assert record["inventory_complete"] is True, address
        assert record["platform"] == ("windows" if address == SSH_WINDOWS else "posix")
        if address == SSH_WINDOWS:
            host = record["windows"]
            assert (host["build"], host["revision"], host["edition"]) == (
                20348, 5870, "ServerDatacenter",
            )  # fmt: skip
        else:
            assert record["package_format"] == expected[2]
            assert len(record["packages"]) > 10, (address, len(record["packages"]))
            assert record["kernel"]["name"] == "Linux"
        assert [c["id"] for c in record["commands"]] == list(expected)
        assert record["host_key"] == _public_fingerprint(
            f"host_{address.rsplit('.', 1)[1]}_ed25519.pub"
        )
    assert {hosts[a]["os"]["id"] for a in SSH_EXPECTED} == {
        "debian",
        "alpine",
        "rocky",
        "almalinux",
        "opensuse-leap",
        "windows",
    }
    mismatch = hosts["172.28.0.185"]
    assert mismatch["status"] == "host_key_mismatch"
    assert mismatch["host_key"] == _public_fingerprint("host_185_ed25519.pub")  # offered
    assert mismatch["commands"] == []

    # The password reached nothing Sussus wrote: audit log, store, reports.
    leaked = compose(
        "exec", "-T", "-e", f"LAB_SECRET={password}", "scanner", "sh", "-c",
        'grep -rlF --exclude-dir=sshcreds -- "$LAB_SECRET" /home/sussus || true',
    ).stdout  # fmt: skip
    assert leaked.strip() == "", leaked


def _s2_vulndb() -> str:
    """A vulnerability database for the S2 tests, built here from the recorded slices of
    the Debian, Alpine, Rocky Linux, AlmaLinux, SUSE and openSUSE exports
    (tests/fixtures/vulndb/distro)
    and endoflife.date's
    Debian and Alpine products: frozen data, so the lab's findings do not drift with
    the day's advisories.
    Journal mode DELETE: /work is mounted read-only."""
    import sqlite3

    from sussus.vulndb.db import VulnDb
    from sussus.vulndb.sources.distro import (
        OSV_BASE,
        AlmaSource,
        AlpineSource,
        DebianSource,
        RockySource,
        SuseSource,
    )
    from sussus.vulndb.sources.eol import parse_dump
    from tests.helpers import FakeSyncClient

    fixtures = REPO / "tests" / "fixtures" / "vulndb"
    path = LAB / "work" / "s2-vulndb.sqlite"
    for stale in (path, path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm")):
        stale.unlink(missing_ok=True)
    index = b"2026-12-06T17:00:00Z,X-1\n"
    client = FakeSyncClient(
        {
            OSV_BASE + "Debian/modified_id.csv": index,
            OSV_BASE + "Debian/all.zip": (fixtures / "distro" / "debian12-slice.zip").read_bytes(),
            OSV_BASE + "Alpine/modified_id.csv": index,
            OSV_BASE + "Alpine/all.zip": (fixtures / "distro" / "alpine-slice.zip").read_bytes(),
            OSV_BASE + "Rocky Linux/modified_id.csv": index,
            OSV_BASE + "Rocky Linux/all.zip": (
                fixtures / "distro" / "rocky9-slice.zip"
            ).read_bytes(),
            OSV_BASE + "AlmaLinux/modified_id.csv": index,
            OSV_BASE + "AlmaLinux/all.zip": (fixtures / "distro" / "alma8-slice.zip").read_bytes(),
            OSV_BASE + "SUSE/modified_id.csv": index,
            OSV_BASE + "SUSE/all.zip": (fixtures / "distro" / "suse-slice.zip").read_bytes(),
            OSV_BASE + "openSUSE/modified_id.csv": index,
            OSV_BASE + "openSUSE/all.zip": (
                fixtures / "distro" / "opensuse-slice.zip"
            ).read_bytes(),
        }
    )
    products = []
    for name in ("debian", "alpine-linux"):
        doc = json.loads((fixtures / "eol" / f"product_{name}.json").read_text("utf-8"))
        dump = {"schema_version": "1.2.1", "total": 1, "result": [doc["result"]]}
        products += parse_dump(json.dumps(dump).encode())[0]
    cache = LAB / "work" / "s2-cache"
    with VulnDb(path) as db:
        for source in (DebianSource(), AlpineSource(), RockySource(), AlmaSource(), SuseSource()):
            source.sync(client, db, cache / source.name, lambda line: None)
        with db.transaction():
            db.replace_eol(products)
    shutil.rmtree(cache, ignore_errors=True)
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA journal_mode=DELETE")
    raw.close()
    path.chmod(0o644)
    return "/work/s2-vulndb.sqlite"


def _scan_report(engagement: str, scan_id: str) -> dict[str, Any]:
    _ssh_report(engagement, scan_id)  # writes the JSON report
    return dict(
        json.loads(scanner("cat", f"/home/sussus/reports/{SSH_ID}-{scan_id}-en.json").stdout)
    )


def test_ssh_findings_from_distribution_advisories_and_their_diff() -> None:
    """S2: .180 (old Debian 12) misses security updates, named by DSA/DLA with fixed
    versions; .181 (upgraded at build) misses fewer; .182 (Alpine 3.17) misses some and
    is end-of-life; .183 (Rocky 9.0) misses Rocky's updates (RLSA), except for the
    openssh-server installed at build; .186 (AlmaLinux 8 with nodejs:20) misses Alma's
    (ALSA), its module packages are matched by stream, and nodejs:22's advisories do not
    touch them (docs/ssh-rpm.md). A second scan whose
    key no longer works leaves the key hosts' findings "not re-tested" (login_failed),
    never "closed"; the password host's are unchanged."""
    engagement = _ssh_engagement()
    password = (SSH_KEYS / "scan-password").read_text("ascii").splitlines()[0]
    credentials = _ssh_credentials(password)
    db = _s2_vulndb()

    out = _ssh_scan(engagement, "--ssh-credentials", credentials, "--db", db)
    first = _scan_id(out)
    document = _scan_report(engagement, first)
    hosts = {record["host"]: record for record in document["ssh_hosts"]}
    by_host: dict[str, list[dict[str, Any]]] = {}
    for finding in document["findings"]:
        by_host.setdefault(finding["host"], []).append(finding)

    def packages(address: str) -> list[dict[str, Any]]:
        return [f for f in by_host.get(address, []) if f["plugin_id"] == "ssh-package-update"]

    old, current = packages("172.28.0.180"), packages("172.28.0.181")
    assert hosts["172.28.0.180"]["matching"]["release"] == "debian:12"
    assert hosts["172.28.0.180"]["matching"]["data"] is True
    glibc = [f for f in old if f["title"].startswith("Security updates missing: glibc (")]
    assert glibc, [f["title"] for f in old]
    assert "(installed 2.36-9+deb12u1, fixed in 2.36-9+deb12u" in glibc[0]["title"]
    assert re.search(r"\b(DSA|DLA)-\d+-\d+\b", glibc[0]["evidence"]["summary"])
    assert glibc[0]["confidence"] == "confirmed" and glibc[0]["port"] is None
    assert all(f["cve"] or "DLA-" in f["evidence"]["summary"] for f in old)
    assert len(current) < len(old), (len(current), len(old))
    # Containers: the kernel is the lab host's, with no package for it.
    assert hosts["172.28.0.180"]["matching"]["kernel"] == ""

    alpine = by_host.get("172.28.0.182", [])
    assert hosts["172.28.0.182"]["matching"]["release"] == "alpine:3.17"
    assert any(f["plugin_id"] == "os-eol" and "Alpine Linux 3.17" in f["title"] for f in alpine)
    assert any(
        f["plugin_id"] == "ssh-package-update" and "ALPINE-CVE-" in f["evidence"]["summary"]
        for f in alpine
    ), [f["title"] for f in alpine]
    rocky, alma = hosts["172.28.0.183"]["matching"], hosts["172.28.0.186"]["matching"]
    assert (rocky["release"], rocky["data"]) == ("rocky:9", True)
    assert (alma["release"], alma["data"]) == ("almalinux:8", True)
    for address, prefix in (("172.28.0.183", "RLSA-"), ("172.28.0.186", "ALSA-")):
        found = packages(address)
        assert len(found) >= 5, (address, [f["title"] for f in found])
        assert all(prefix in f["evidence"]["summary"] for f in found), address
        assert all("dnf upgrade " in f["remediation"] for f in found), address
        # openssh-server comes from the current repositories (built today): no finding.
        assert not any(f["title"].startswith("Security updates missing: openssh ") for f in found)
    assert any(
        f["title"].startswith("Security updates missing: glibc (") for f in packages("172.28.0.183")
    )
    assert any(
        f["title"].startswith("Security updates missing: openssl (")
        for f in packages("172.28.0.186")
    )
    # Modules: the stream was read for each module package and every one was checked.
    assert alma["module_packages"] >= 1 and alma["modules_not_checked"] == 0, alma
    assert alma["unchecked_sources"] == []
    assert set(hosts["172.28.0.186"]["modules"].values()) == {"nodejs:20"}
    # Negative control: nodejs:22's advisories are in the database (positive control) and
    # name newer nodejs builds than nodejs:20's, yet no finding cites them.
    from sussus.vulndb.sources.distro import Parsed, parse_alma

    parsed = Parsed("rpm")
    with zipfile.ZipFile(REPO / "tests/fixtures/vulndb/distro/alma8-slice.zip") as archive:
        for member in archive.namelist():
            parse_alma(json.loads(archive.read(member)), parsed)
    other_stream = {
        fix.advisory
        for fix in parsed.fixes.values()
        if fix.release == "almalinux:8" and fix.package == "nodejs" and "nodejs:22" in fix.streams
    }
    assert other_stream, "the slice has no nodejs:22 advisory"
    cited = " ".join(f["evidence"]["summary"] for f in packages("172.28.0.186"))
    assert not any(advisory in cited for advisory in other_stream), other_stream
    assert not any(
        f["title"].startswith("Security updates missing: nodejs (")
        for f in packages("172.28.0.186")
    )
    # openSUSE Leap 15.6 (docs/ssh-suse.md): the two packages put back to older update
    # builds miss SUSE's fixes; openssh-server and sudo, installed at build, do not.
    from sussus.matching.distro import finding_package

    suse = hosts["172.28.0.187"]["matching"]
    assert (suse["release"], suse["data"]) == ("opensuse-leap:15.6", True)
    leap = packages("172.28.0.187")
    assert {finding_package(f["title"]) for f in leap} == {"openssl-3", "libxml2"}, [
        f["title"] for f in leap
    ]
    assert all("zypper patch --category security" in f["remediation"] for f in leap)
    assert all("SUSE-SU-" in f["evidence"]["summary"] for f in leap)
    assert "matching" not in hosts["172.28.0.185"]  # host key mismatch: no login, no matching

    for lang in ("en", "nb"):
        scanner(
            "sussus", "report", engagement, "--scan", first, "--format", "html",
            "--lang", lang, "--out", "/home/sussus/reports",
        )  # fmt: skip
    html = scanner("cat", f"/home/sussus/reports/{SSH_ID}-{first}-nb.html").stdout
    assert "Sikkerhetsoppdateringer" in html and "Manglende sikkerhetsoppdatering" in html

    # The key stops working: a fresh key the targets do not know.
    import asyncssh

    stranger = asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()
    _scanner_file("sshcreds/scan_ed25519", stranger)
    try:
        out = _ssh_scan(engagement, "--ssh-credentials", credentials, "--db", db)
    finally:
        _scanner_file("sshcreds/scan_ed25519", (SSH_KEYS / "scan_ed25519").read_text("ascii"))
    second = _scan_id(out)
    diff = _diff(engagement, first, second)
    entries = {(e["host"], e["finding_id"]): e for e in diff["entries"]}
    rpm_hosts = packages("172.28.0.183") + packages("172.28.0.186") + packages("172.28.0.187")
    for finding in old + [f for f in alpine if f["via"].startswith("ssh:")] + rpm_hosts:
        entry = entries[(finding["host"], finding["id"])]
        assert (entry["change"], entry["reason"]) == ("not_retested", "login_failed"), entry
    for finding in current:
        assert entries[(finding["host"], finding["id"])]["change"] == "unchanged"
    assert diff["counts"]["closed"] == 0, diff["counts"]


# The commands each listed host must see at level config, in order (S3): the
# drop-in command only where sshd_config includes the stock directory (Debian),
# none on Alpine (no Include) or where sshd_config is unreadable (Rocky).
SSH_EXPECTED_CONFIG = {
    "172.28.0.180": (*SSH_EXPECTED["172.28.0.180"], "sshd-config", "sshd-config-d",
                     "world-writable"),
    "172.28.0.181": (*SSH_EXPECTED["172.28.0.181"], "sshd-config", "sshd-config-d",
                     "world-writable"),
    "172.28.0.182": (*SSH_EXPECTED["172.28.0.182"], "sshd-config", "world-writable"),
    "172.28.0.183": (*SSH_EXPECTED["172.28.0.183"], "sshd-config", "world-writable"),
    "172.28.0.186": (*SSH_EXPECTED["172.28.0.186"], "sshd-config", "world-writable"),
    "172.28.0.187": (*SSH_EXPECTED["172.28.0.187"], "sshd-config", "world-writable"),
    SSH_WINDOWS: (*WINDOWS_COMMANDS, *WINDOWS_SETTINGS, *WINDOWS_PROGRAMS),
}  # fmt: skip
CONFIG_CHECKS = {
    "sshd-permit-root-login", "sshd-password-auth", "sshd-empty-passwords",
    "world-writable-system-path",
}  # fmt: skip


def test_ssh_level_config_finds_every_planted_case() -> None:
    """S3: level config against .180-.188. .180 has every planted case (three sshd
    settings, a world-writable file and directory); .181 is silent (its Match block
    narrows password login); .182 is read and clean; .183 is reported "not checked"
    (sshd_config 0600, no find); .186 has sshd_config 0600 but find; .188 has the three
    weak Windows settings, which no port of it answers for. Only table commands
    run; find stays under its caps; the canaries see nothing. A rescan at level inventory
    leaves the config findings "not re-tested", never "closed"."""
    from sussus.net.ssh import COMMANDS

    engagement = _ssh_engagement("config")
    password = (SSH_KEYS / "scan-password").read_text("ascii").splitlines()[0]
    credentials = _ssh_credentials(password)
    before = _ssh_snapshot()
    hits = canary_hits()
    out = _ssh_scan(engagement, "--ssh-credentials", credentials)
    after = _ssh_snapshot()
    assert canary_hits() == hits
    for address, expected in SSH_EXPECTED_CONFIG.items():
        new_attempts = after[address][0][len(before[address][0]) :]
        assert len(new_attempts) == 1, (address, new_attempts)
        new_commands = after[address][1][len(before[address][1]) :]
        assert [c[3] for c in new_commands] == [COMMANDS[i].text for i in expected], (
            address,
            new_commands,
        )
        assert all(c[1:3] == ["sussus-scan", "tty=no"] for c in new_commands), new_commands
    for address in SSH_CANARIES:
        assert after[address] == before[address], address

    first = _scan_id(out)
    document = _scan_report(engagement, first)
    hosts = {record["host"]: record for record in document["ssh_hosts"]}
    found: dict[str, dict[str, dict[str, Any]]] = {}
    for finding in document["findings"]:
        if finding["plugin_id"] in CONFIG_CHECKS | WINDOWS_WEAK:
            found.setdefault(finding["host"], {})[finding["plugin_id"]] = finding

    weak = found.get("172.28.0.180", {})
    assert set(weak) == CONFIG_CHECKS, sorted(weak)
    assert weak["sshd-permit-root-login"]["evidence"]["summary"].startswith(
        "/etc/ssh/sshd_config line "
    )
    writable = weak["world-writable-system-path"]["evidence"]["summary"]
    assert "/etc/lab-drop" in writable and "/usr/local/bin/lab-report-tool" in writable
    assert "172.28.0.181" not in found and "172.28.0.182" not in found
    narrowed = hosts["172.28.0.181"]["config"]["sshd"]["narrowed"]["passwordauthentication"]
    assert narrowed[0]["match"] == "User sussus-scan Address 172.28.0.250"
    for address in ("172.28.0.180", "172.28.0.181", "172.28.0.182"):
        config = hosts[address]["config"]
        assert config["sshd"]["checked"] and config["world_writable"]["checked"], address
        (run,) = [c for c in hosts[address]["commands"] if c["id"] == "world-writable"]
        assert not run["truncated"] and run["error"] is None
        if address == "172.28.0.182":
            # Alpine's sudo package makes /etc/sudoers.d 0750: find cannot read it,
            # exits 1, and the list counts as checked but possibly incomplete.
            assert run["exit_status"] == 1
            assert config["world_writable"]["partial"].startswith("find reported errors")
        else:
            assert run["exit_status"] == 0 and not config["world_writable"]["partial"], address
        assert run["seconds"] < 60  # the lab engagement's command_timeout (default 60 s)
        assert run["bytes"] < COMMANDS["world-writable"].max_output
    rocky = hosts["172.28.0.183"]["config"]
    assert rocky["sshd"] == {
        "checked": False,
        "reason": "/etc/ssh/sshd_config is not readable as the scan account (exit status 1)",
    }
    assert rocky["world_writable"]["reason"] == "find is not installed (exit status 127)"
    assert "172.28.0.183" not in found
    alma = hosts["172.28.0.186"]["config"]  # AlmaLinux 8: sshd_config 0600 too, find there
    assert alma["sshd"] == {
        "checked": False,
        "reason": "/etc/ssh/sshd_config is not readable as the scan account (exit status 1)",
    }
    assert alma["world_writable"]["checked"] and "172.28.0.186" not in found
    leap = hosts["172.28.0.187"]["config"]  # Leap 15.6: sshd_config 0640, sudoers.d 0750
    assert leap["sshd"] == {
        "checked": False,
        "reason": "/etc/ssh/sshd_config is not readable as the scan account (exit status 1)",
    }
    assert leap["world_writable"]["checked"]
    assert leap["world_writable"]["partial"].startswith("find reported errors")
    assert "172.28.0.187" not in found
    windows = found.pop(SSH_WINDOWS)
    assert set(windows) == WINDOWS_WEAK and set(found) == {"172.28.0.180"}, sorted(windows)
    severities = {f["plugin_id"]: f["severity"] for f in windows.values()}
    assert severities == {
        "windows-smb1-on": "medium", "windows-nla-off": "medium",
        "windows-lsa-protection-off": "low",
    }  # fmt: skip
    settings = hosts[SSH_WINDOWS]["config"]["settings"]
    assert settings.keys() == set(WINDOWS_SETTINGS)
    assert settings["win-nla"] == {"state": "set", "value": 0}
    assert settings["win-lsa-policy"] == {"state": "absent", "missing": "value"}
    assert "matching" not in hosts["172.28.0.185"] and hosts["172.28.0.185"]["config"] is None

    for lang in ("en", "nb"):
        scanner(
            "sussus", "report", engagement, "--scan", first, "--format", "html",
            "--lang", lang, "--out", "/home/sussus/reports",
        )  # fmt: skip
    html = scanner("cat", f"/home/sussus/reports/{SSH_ID}-{first}-nb.html").stdout
    assert "Konfigurasjon" in html and "sshd_config: ikke kontrollert" in html
    assert "SMBv1: installert og ikke slått av" in html and "LSA-beskyttelse: slått av" in html

    # A rescan at level inventory runs no config command: not re-tested, not closed.
    out = _ssh_scan(_ssh_engagement(), "--ssh-credentials", credentials)
    diff = _diff(engagement, first, _scan_id(out))
    entries = {(e["host"], e["finding_id"]): e for e in diff["entries"]}
    for finding in (*weak.values(), *windows.values()):
        entry = entries[(finding["host"], finding["id"])]
        assert (entry["change"], entry["reason"]) == ("not_retested", "config_not_checked"), entry
    assert diff["counts"]["closed"] == 0, diff["counts"]


def test_ssh_sudo_reads_as_root_only_where_the_rule_allows() -> None:
    """S4 (docs/ssh-sudo.md): level config with ssh.sudo against .180-.188. Each Linux host
    sees the two sudo commands once, after the config commands; the Windows one sees
    neither. .180 (scan rule plus a planted deploy NOPASSWD: ALL): the sshd findings come
    from sshd -T and are confirmed, sudo-nopasswd-all names deploy. .181 (scan rule only):
    silent. .182 (sudo, no rule): both refused by sudo, recorded once, S3's reading kept.
    .183 (scan rule, 0600 sshd_config) and .186 (the same on AlmaLinux 8): sshd -T reads
    what the scan account cannot. The canaries see nothing."""
    from sussus.net.ssh import COMMANDS

    engagement = _ssh_engagement("config", sudo=True)
    password = (SSH_KEYS / "scan-password").read_text("ascii").splitlines()[0]
    credentials = _ssh_credentials(password)
    before = _ssh_snapshot()
    hits = canary_hits()
    out = _ssh_scan(engagement, "--ssh-credentials", credentials)
    after = _ssh_snapshot()
    assert canary_hits() == hits
    for address, expected in SSH_EXPECTED_CONFIG.items():
        new_attempts = after[address][0][len(before[address][0]) :]
        assert len(new_attempts) == 1, (address, new_attempts)
        new_commands = after[address][1][len(before[address][1]) :]
        sudo_ids = () if address == SSH_WINDOWS else ("sshd-effective", "sudoers")
        assert [c[3] for c in new_commands] == [COMMANDS[i].text for i in (*expected, *sudo_ids)], (
            address,
            new_commands,
        )
        assert all(c[1:3] == ["sussus-scan", "tty=no"] for c in new_commands), new_commands
    for address in SSH_CANARIES:
        assert after[address] == before[address], address

    scan_id = _scan_id(out)
    document = _scan_report(engagement, scan_id)
    hosts = {record["host"]: record for record in document["ssh_hosts"]}
    found: dict[str, dict[str, dict[str, Any]]] = {}
    for finding in document["findings"]:
        if finding["plugin_id"] in CONFIG_CHECKS | {"sudo-nopasswd-all"}:
            found.setdefault(finding["host"], {})[finding["plugin_id"]] = finding

    weak = found.get("172.28.0.180", {})
    assert set(weak) == CONFIG_CHECKS | {"sudo-nopasswd-all"}, sorted(weak)
    root = weak["sshd-permit-root-login"]
    assert (root["via"], root["confidence"]) == ("ssh:sshd-effective", "confirmed")
    assert root["evidence"]["summary"].startswith(
        "sshd -T as root (through sudo): permitrootlogin yes. Set at /etc/ssh/sshd_config line "
    )
    sudo = weak["sudo-nopasswd-all"]
    assert (sudo["severity"], sudo["confidence"]) == ("medium", "confirmed")
    assert "deploy (as ALL; NOPASSWD tag)" in sudo["evidence"]["summary"]
    assert "sussus-scan" not in sudo["evidence"]["summary"]  # its rule is not ALL
    for address in ("172.28.0.180", "172.28.0.181", "172.28.0.183", "172.28.0.186",
                    "172.28.0.187"):  # fmt: skip
        part = hosts[address]["config"]["sudo"]
        assert part["sshd"]["checked"] and part["sudoers"]["checked"], (address, part)
    assert not {"172.28.0.181", "172.28.0.183", "172.28.0.186", "172.28.0.187"} & set(found), (
        sorted(found)
    )
    refused = "sudo refused the command (no sudoers rule for it)"
    alpine = hosts["172.28.0.182"]
    assert alpine["config"]["sudo"] == {
        "sshd": {"checked": False, "reason": refused},
        "sudoers": {"checked": False, "reason": refused},
    }
    assert [c.get("sudo_refused") for c in alpine["commands"][-2:]] == [True, True]
    assert alpine["config"]["sshd"]["checked"]  # S3's reading is kept
    # 0600 (Rocky, Alma) or 0640 (Leap) sshd_config, read by sshd -T
    for address in ("172.28.0.183", "172.28.0.186", "172.28.0.187"):
        rpm_host = hosts[address]["config"]
        assert not rpm_host["sshd"]["checked"], address
        assert rpm_host["sudo"]["sshd"]["values"] == {
            "permitrootlogin": "no", "passwordauthentication": "no", "permitemptypasswords": "no",
        }, address  # fmt: skip
    assert hosts["172.28.0.185"]["config"] is None

    scanner(
        "sussus", "report", engagement, "--scan", scan_id, "--format", "html",
        "--lang", "nb", "--out", "/home/sussus/reports",
    )  # fmt: skip
    html = scanner("cat", f"/home/sussus/reports/{SSH_ID}-{scan_id}-nb.html").stdout
    assert "sudo: sshd -T og sudoers lest" in html and "sudo: ikke kontrollert" in html


def test_ssh_windows_host_with_missing_updates_old_programs_and_their_diff() -> None:
    """docs/ssh-windows.md: .188, a SYNTHETIC Windows (a recorded Server 2022 with the
    updates of November and October 2026), against a frozen slice of Microsoft's data. One
    finding for Windows' own updates and one for .NET Framework, each with its exploited
    CVE and what to install; the report names them. Level config (docs/ssh-windows-config.md)
    adds the three weak settings. The list of programs (docs/ssh-windows-programs.md) has an
    old 7-Zip, an old WinSCP and a PostgreSQL out of support, old versions of four of Microsoft's
    own programs, and three made-up entries whose text must not be in anything Sussus writes.
    The host then gets December's updates, its own settings (the recordings as they are) and
    later programs: a second scan finds nothing and the diff closes all of them."""
    from sussus.net.ssh import COMMANDS

    engagement = _ssh_engagement("config", only=SSH_WINDOWS)
    expected = SSH_EXPECTED_CONFIG[SSH_WINDOWS]
    credentials = "sshcreds/windows-credentials.yaml"
    _scanner_file("sshcreds/scan_ed25519", (SSH_KEYS / "scan_ed25519").read_text("ascii"))
    _scanner_file(credentials, "lab-key:\n  key_file: scan_ed25519\n")
    db = _windows_vulndb(programs=True)
    type Found = dict[str, dict[str, Any]]

    def scan() -> tuple[str, dict[str, Any], Found, Found]:
        before = _ssh_snapshot()
        hits = canary_hits()
        scan_id = _scan_id(_ssh_scan(engagement, "--ssh-credentials", credentials, "--db", db))
        after = _ssh_snapshot()
        assert canary_hits() == hits
        for address in SSHAUTH_SERVICES:
            if address != SSH_WINDOWS:
                assert after[address] == before[address], address  # not listed
        (attempt,) = after[SSH_WINDOWS][0][len(before[SSH_WINDOWS][0]) :]
        assert "Accepted publickey for sussus-scan from 172.28.0.250" in attempt
        commands = [c[1:] for c in after[SSH_WINDOWS][1][len(before[SSH_WINDOWS][1]) :]]
        assert commands == [["sussus-scan", "tty=no", COMMANDS[i].text] for i in expected]
        document = _scan_report(engagement, scan_id)
        (record,) = document["ssh_hosts"]
        assert (record["status"], record["inventory_complete"]) == ("ok", True)
        by_login = [f for f in document["findings"] if f["via"].startswith("ssh:")]
        programs = {f["component"]: f for f in by_login if f["via"] == "ssh:win-programs"}
        found = {f["plugin_id"]: f for f in by_login if f["component"] not in programs}
        return scan_id, record, found, programs

    first, record, found, programs = scan()
    assert record["matching"]["release"] == "windows:server-2022"
    updates = record["matching"]["updates"]
    assert (updates["checked"], updates["kind"], updates["month"]) == (True, "ordinary", "2026-11")
    # Every CVE of Server 2022 that the frozen data says was fixed in December.
    assert (updates["missing"], updates["exploited"]) == (62, len(MSRC_EXPLOITED))
    updates_found = {"windows-update-missing", "windows-dotnet-missing"}
    assert set(found) == updates_found | WINDOWS_WEAK, sorted(found)
    windows, dotnet = found["windows-update-missing"], found["windows-dotnet-missing"]
    assert len(windows["cve"]) == 62 and set(MSRC_EXPLOITED) <= set(windows["cve"])
    assert set(MSRC_EXPLOITED_DOTNET) <= set(dotnet["cve"])
    assert "20348.5870" in windows["title"] and "KB5143584" in windows["remediation"]
    assert "4.8.1" in dotnet["title"]
    for finding in (windows, dotnet):
        assert (finding["port"], finding["confidence"], finding["kev"]) == (None, "confirmed", True)
    assert {component: f["plugin_id"] for component, f in programs.items()} == {
        "installed:7-zip/": "windows-program-outdated",
        "installed:winscp/": "windows-program-outdated",  # in the 32-bit list only
        "installed:postgresql/14": "windows-program-eol",
        "installed:sql-server/2022 CU": "windows-program-outdated",
        "installed:office-ltsc/2024": "windows-program-outdated",
        "installed:dotnet/10.0": "windows-program-outdated",
        "installed:edge/": "windows-program-outdated",
    }
    # The list says 16.0.1000.6: the build is from the instance's own key.
    server = programs["installed:sql-server/2022 CU"]
    assert "(16.0.4250.1)" in server["title"] and "KB5133578" in server["remediation"]
    old = programs["installed:7-zip/"]
    assert (old["port"], old["confidence"], old["kev"]) == (None, "probable", True)
    assert sorted(old["cve"]) == [SEVEN_ZIP_EXPLOITED[0], "CVE-2026-48095"]
    assert "7-Zip 22.01" in old["title"] and "26.01" in old["remediation"]
    assert [record["programs"][view]["entries"] for view in ("64", "32")] == [8, 2]
    assert [record["programs"][view]["reason"] for view in ("sql", "office")] == ["", ""]
    assert record["programs"]["64"]["unknown"] == 1  # the number, never the name
    for lang in ("nb", "en"):
        scanner(
            "sussus", "report", engagement, "--scan", first, "--lang", lang,
            "--out", "/home/sussus/reports",
        )  # fmt: skip
    html = scanner("cat", f"/home/sussus/reports/{SSH_ID}-{first}-nb.html").stdout
    assert "Manglende Windows-oppdateringer" in html and "Windows Server 2022 Datacenter" in html
    assert "7-Zip 22.01" in html

    first_found, first_programs = found, programs
    _windows_state("updated")
    try:
        second, record, found, programs = scan()
    finally:
        _windows_state("behind")
    assert record["windows"]["revision"] == 6019 and found == {}, sorted(found)
    assert record["matching"]["programs"]["checked"] and programs == {}, sorted(programs)
    assert record["matching"]["updates"]["missing"] == 0
    entries = {e["finding_id"]: e for e in _diff(engagement, first, second)["entries"]}
    # Nobody has set the protection of LSA on the updated host, which proves nothing.
    gone = {"windows-lsa-protection-off": "setting_not_set"}
    for plugin_id, finding in first_found.items():
        entry = entries[finding["id"]]
        assert (entry["change"], entry["reason"]) == (
            "closed", gone.get(plugin_id, "check_ran"),
        ), entry  # fmt: skip
    for finding in first_programs.values():
        assert entries[finding["id"]]["change"] == "closed", entries[finding["id"]]

    # Names of programs can be personal data, and a name can hold a script: nothing of the
    # made-up entries is in the audit log, the store or a report.
    made_up = ("sussus-lab-made-up", "Blood Sugar")
    service = SSHAUTH_SERVICES[SSH_WINDOWS]
    sent = compose("exec", "-T", service, "cat", "/etc/sussus-lab/answers.json").stdout
    assert all(word in sent for word in made_up)
    patterns = " ".join(f"-e '{word}'" for word in made_up)
    kept = compose(
        "exec", "-T", "scanner", "sh", "-c", f"grep -rlaF {patterns} /home/sussus || true"
    ).stdout
    assert kept.strip() == "", kept


def test_ssh_wrong_password_costs_one_attempt_and_runs_nothing() -> None:
    engagement = _ssh_engagement()
    credentials = _ssh_credentials("not-the-lab-password")
    address = "172.28.0.181"
    before = _ssh_snapshot()
    out = _ssh_scan(engagement, "--ssh-credentials", credentials)
    after = _ssh_snapshot()
    new_attempts = after[address][0][len(before[address][0]) :]
    assert len(new_attempts) == 1, new_attempts
    assert "Failed password for sussus-scan from 172.28.0.250" in new_attempts[0]
    assert after[address][1] == before[address][1]  # no command ran
    assert _ssh_report(engagement, _scan_id(out))[address]["status"] == "auth_failed"
    for canary in SSH_CANARIES:
        assert after[canary] == before[canary], canary


def test_ssh_scan_set_up_in_the_web_ui_logs_in_once() -> None:
    """docs/ssh-ui-new-scan.md: .180 set up in the web UI's New-scan form (Fetch host
    keys, the key ticked after comparing its fingerprint, Start with the credentials
    file), driven in-process in the scanner. The same login and commands as the CLI
    scan above, and the same SSH record in the report."""
    from sussus.net.ssh import COMMANDS

    address = "172.28.0.180"
    password = (SSH_KEYS / "scan-password").read_text("ascii").splitlines()[0]
    _ssh_credentials(password)  # the key file
    # Only the credential this engagement names: a file with unused names is refused.
    credentials = "sshcreds/ui-credentials.yaml"
    _scanner_file(credentials, "lab-key:\n  key_file: scan_ed25519\n")
    expected_key = _public_fingerprint("host_180_ed25519.pub")
    before = _ssh_snapshot()
    hits = canary_hits()
    out = scanner("python", "/work/lab_ui_ssh.py", address, expected_key, credentials).stdout
    print(out)
    result = json.loads(out.strip().splitlines()[-1])
    after = _ssh_snapshot()
    assert canary_hits() == hits
    assert result["status"] == "completed", result
    # Key exchange for the fetch, then the scan: the audit log has both, in order.
    events = result["events"]
    assert events[:2] == ["ssh_fingerprints", "ssh_host_key"], events
    assert events.count("ssh_login") == 1, events

    new_attempts = after[address][0][len(before[address][0]) :]
    assert len(new_attempts) == 1, new_attempts
    assert "Accepted publickey for sussus-scan from 172.28.0.250" in new_attempts[0]
    new_commands = after[address][1][len(before[address][1]) :]
    assert [c[3] for c in new_commands] == [COMMANDS[i].text for i in SSH_EXPECTED[address]]
    for other in SSHAUTH_SERVICES:
        if other != address:
            assert after[other] == before[other], other  # not listed in the form

    engagement, scan_id = result["engagement_file"], result["scan_id"]
    scanner(
        "sussus", "report", engagement, "--scan", scan_id, "--format", "json", "--lang", "en",
        "--data-dir", str(Path(engagement).parents[1]), "--out", "/home/sussus/reports",
    )  # fmt: skip
    name = f"{result['engagement_id']}-{scan_id}-en.json"
    document = json.loads(scanner("cat", f"/home/sussus/reports/{name}").stdout)
    (record,) = document["ssh_hosts"]
    assert record["host"] == address and record["status"] == "ok", record["status"]
    assert record["inventory_complete"] is True
    assert record["package_format"] == "dpkg" and len(record["packages"]) > 10
    assert record["host_key"] == expected_key


WIN_ID = "LAB-WIN-001"
WIN_RANGE = "172.28.0.100-172.28.0.109"
WIN_PORTS = "88,135,139,389,445"
WIN_SQL = """
import glob, json, sqlite3
db = sqlite3.connect(glob.glob("/home/sussus/engagements/LAB-WIN-001/*.sqlite")[0])
(scan,) = db.execute("SELECT id FROM scans ORDER BY rowid DESC LIMIT 1").fetchone()
runs = [list(r) for r in db.execute(
    "SELECT host, port, plugin_id, status, detail FROM check_runs WHERE scan_id=?", (scan,))]
findings = [json.loads(d) for (d,) in db.execute(
    "SELECT data FROM findings WHERE scan_id=?", (scan,))]
print(json.dumps({"runs": runs, "findings": findings}))
"""
WINDOWS_CHECKS = ("smb-ms17-010", "windows-version", "print-spooler-running")


# Exploited flaws that the updates of December 2026 fix, and when CISA listed them.
MSRC_EXPLOITED = {"CVE-2026-105519": "2026-12-10", "CVE-2026-145705": "2026-12-16"}
MSRC_EXPLOITED_DOTNET = {"CVE-2026-142748": "2026-12-09"}
# The exploited flaw of .188's old 7-Zip, and when CISA listed it (catalogue of 2026-12-28).
SEVEN_ZIP_EXPLOITED = ("CVE-2025-0411", "2025-02-06")
LISTED_PROGRAMS = {"7-zip", "winscp", "postgresql"}  # on .188, as NVD names them


def _windows_vulndb(*, programs: bool = False) -> str:
    """The Windows records of tests/fixtures/vulndb/windows (CVE List, NVD, KEV and
    endoflife.date, fetched 2026-12-07), as test_windows_match.py loads them, and the
    slice of Microsoft's Security Update Guide in tests/fixtures/vulndb/msrc: frozen
    data for windows-eol, windows-kev, windows.correlate and the missing updates.
    ``programs``: also the records of tests/cases/windows_programs on .188's programs (rows
    of NVD, the CVE List and Microsoft's documents of 2026-12-28, as ``db sync`` stores them)
    and endoflife.date's lines of PostgreSQL and Microsoft's own programs.
    Journal mode DELETE: /work is mounted read-only."""
    import sqlite3

    from sussus.vulndb.db import READER_KEY, READERS, VulnDb
    from sussus.vulndb.models import KevEntry
    from sussus.vulndb.sources.cvelist import parse_record
    from sussus.vulndb.sources.eol import parse_dump
    from sussus.vulndb.sources.kev import parse_catalog
    from sussus.vulndb.sources.msrc import parse_document
    from sussus.vulndb.sources.nvd import parse_cve
    from tests.installed import fill, program_lines, read_case

    fixtures = REPO / "tests" / "fixtures" / "vulndb" / "windows"

    def load(name: str) -> dict[str, Any]:
        data: dict[str, Any] = json.loads((fixtures / name).read_text("utf-8"))
        return data

    path = LAB / "work" / "win-vulndb.sqlite"
    for stale in (path, path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm")):
        stale.unlink(missing_ok=True)
    with VulnDb(path) as db, db.transaction():
        cves = sorted(fixtures.glob("cvelist-*.json"))
        db.upsert_cves("cvelist", [r for p in cves if (r := parse_record(load(p.name)))])
        nvd = [parse_cve(load(p.name)["vulnerabilities"][0]) for p in fixtures.glob("nvd-*")]
        db.upsert_cves("nvd", [r for r in nvd if r is not None])
        listed = [
            KevEntry(cve, added, vendor_project="Microsoft")
            for cve, added in {**MSRC_EXPLOITED, **MSRC_EXPLOITED_DOTNET}.items()
        ]
        if programs:
            listed.append(KevEntry(*SEVEN_ZIP_EXPLOITED, vendor_project="7-Zip"))
        db.replace_kev([*parse_catalog((fixtures / "kev.trimmed.json").read_bytes())[0], *listed])
        db.set_sync_state("kev", cursor={}, records=1)
        for path_ in sorted((fixtures.parent / "msrc").glob("20*.json")):
            db.replace_windows_fixes(
                path_.stem, parse_document(path_.stem, path_.read_bytes()).fixes
            )
        db.set_sync_state("msrc", cursor={}, records=1)
        products = [load("eol-windows-server.json")["result"], load("eol-windows.json")["result"]]
        dump = {"schema_version": "1.2.0", "total": 2, "result": products}
        listed_lines = ("postgresql", "mssqlserver", "office", "dotnet") if programs else ()
        lines = [program_lines(name) for name in listed_lines]
        db.replace_eol([*parse_dump(json.dumps(dump).encode())[0], *lines])
        if programs:
            for cve, one in read_case("database.json").items():
                if any(row["product"] in LISTED_PROGRAMS for row in one["rows"]):
                    fill(db, {cve: one})
            fill(db, read_case("microsoft.json")["records"])
            for source in ("nvd", "cvelist"):
                db.set_sync_state(source, cursor={READER_KEY: READERS[source]}, records=1)
            db.set_sync_state("eol", cursor={}, records=1)
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA journal_mode=DELETE")
    raw.close()
    path.chmod(0o644)
    return "/work/win-vulndb.sqlite"


def test_windows_checks_on_samba_and_the_replay() -> None:
    """docs/lab-windows.md. Positive controls first: .106 (samba-dcerpcd with
    rpcd_spoolss) for print-spooler-running, and .109, the SYNTHETIC replay of an
    unpatched Windows, for smb-ms17-010 and windows-version (with windows-eol and
    windows-kev from the frozen Windows records). Then the real negatives: Samba's
    patched answer on .105, the refused anonymous session on .100, SMB2 only on .101,
    no spooler on .107 and on the AD DC .108."""
    engagement = subprocess.run(
        [sys.executable, str(LAB / "make_engagement.py"), "--id", WIN_ID,
         "--include", WIN_RANGE],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    (LAB / "work" / "engagement-win.yaml").write_text(engagement, encoding="utf-8")
    db = _windows_vulndb()
    before = canary_hits()
    out = scanner(
        "sussus", "scan", "/work/engagement-win.yaml", "--ports", WIN_PORTS,
        "--confirm-authorization", WIN_ID, "--db", db,
    ).stdout  # fmt: skip
    print(out)
    assert "Result     : completed" in out
    assert canary_hits() == before

    result = json.loads(scanner("python", "-c", WIN_SQL).stdout)
    runs = {(h, p): (status, detail) for h, _, p, status, detail in result["runs"]
            if p in WINDOWS_CHECKS}  # fmt: skip
    found: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for finding in result["findings"]:
        found.setdefault((finding["host"], finding["plugin_id"]), []).append(finding)

    # Positive controls.
    (spooler,) = found[("172.28.0.106", "print-spooler-running")]
    assert (spooler["severity"], spooler["confidence"]) == ("medium", "confirmed"), spooler
    (ms17,) = found[("172.28.0.109", "smb-ms17-010")]
    assert (ms17["severity"], ms17["confidence"], ms17["kev"]) == ("critical", "confirmed", True)
    (version,) = found[("172.28.0.109", "windows-version")]
    assert "6.1.7601" in version["evidence"]["summary"], version["evidence"]
    assert found[("172.28.0.109", "windows-eol")], "6.1.7601 is past its end of life"
    guesses = {c for f in found[("172.28.0.109", "windows-kev")] for c in f["cve"]}
    assert "CVE-2019-0708" in guesses and "CVE-2020-1472" in guesses, guesses
    # The direct test answered MS17-010, so windows.correlate dropped its two guesses,
    # and the confirmed finding is listed first (docs/priority.md, KEV bands).
    assert not guesses & {"CVE-2017-0143", "CVE-2017-0144"}, guesses
    first = next(line for line in out.split("Findings   :", 1)[1].splitlines()
                 if re.match(r"\s+\d+\.\d ", line))  # fmt: skip
    assert "172.28.0.109:445 SMBv1 server is missing MS17-010" in first, first

    # The checks ran on the Samba hosts, and found nothing there.
    assert runs[("172.28.0.105", "smb-ms17-010")][0] == "ran"  # STATUS_INVALID_HANDLE
    status, detail = runs[("172.28.0.100", "smb-ms17-010")]
    assert status == "no_result" and "anonymous connection to IPC$ refused" in detail, detail
    assert runs[("172.28.0.101", "smb-ms17-010")][0] == "ran"  # SMB2 only
    for host in ("172.28.0.107", "172.28.0.108"):
        assert runs[(host, "print-spooler-running")][0] == "ran", host
    for host in ("172.28.0.105", "172.28.0.106", "172.28.0.107", "172.28.0.108"):
        assert runs[(host, "windows-version")][0] == "ran", host
    quiet = ("smb-ms17-010", "windows-version", "windows-eol", "windows-kev",
             "windows-kev-other")  # fmt: skip
    for host in ("172.28.0.100", "172.28.0.101", "172.28.0.105", "172.28.0.106",
                 "172.28.0.107", "172.28.0.108"):  # fmt: skip
        assert not [p for p in quiet if (host, p) in found], (host, sorted(found))
    for host in ("172.28.0.105", "172.28.0.107", "172.28.0.108"):
        assert (host, "print-spooler-running") not in found, host


def test_zz_targets_are_unchanged_after_every_scan_and_check() -> None:
    """Runs last (file order): all scans and checks above have run against the lab."""
    assert lab_state() == STATE["before"]
