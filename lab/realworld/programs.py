"""Compare what Sussus says of web programs with what the programs say about themselves.

usage: programs.py WORK_DIR PROGRAM... [--summary FILE] [--keep-images]
       programs.py --list

Starts the newest image of each program on a Docker network without a route out, scans it
with ``sussus scan`` (web-product and the checks of recognised programs) and asks the
program inside the container for its version. Exit 1 when a program did not start, was not
recognised, was given a wrong version or none, or when the checks found another weakness
than the program has as it is started here (docs/realworld-check.md, "Programs").
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HERE = Path(__file__).parent
SUSSUS = Path(sys.executable).with_name("sussus")
NETWORK = "sussus-programs"  # internal: no route out
SUBNET = "172.31.250"  # /24; each program has its own address in it
WAIT_LIMIT = 90.0  # for a program that is not expected to give a version
WAIT = 420.0  # seconds: TeamCity, SonarQube and Nexus take minutes to start
PAUSE = 10.0
UNSURE = ("no_result", "error")  # of a check run


@dataclass(frozen=True)
class Program:
    name: str  # as web-product writes it
    image: str
    port: int
    own: tuple[str, ...]  # command in the container that prints its version
    run: tuple[str, ...] = ()  # options for docker run; {address} is its own address
    args: tuple[str, ...] = ()  # the container's command
    # The checks of the program that must give a finding, as it is started here; no other may.
    weak: tuple[str, ...] = ()
    # A known limit (docs/web-products.md): no version is accepted, a wrong one is not.
    limit: str = ""
    network: str = NETWORK


NOT_READ = "its version is not read"

PROGRAMS = {
    "grafana": Program("Grafana", "grafana/grafana", 3000, ("grafana", "--version")),
    "gitea": Program(
        "Gitea", "gitea/gitea", 3000, ("gitea", "--version"),
        ("-e", "GITEA__security__INSTALL_LOCK=true", "-e", "GITEA__database__DB_TYPE=sqlite3"),
        weak=("gitea-no-user",),
    ),
    "forgejo": Program(
        # There is no "latest": the major version is raised by hand.
        "Forgejo", "data.forgejo.org/forgejo/forgejo:17", 3000, ("forgejo", "--version"),
        ("-e", "FORGEJO__security__INSTALL_LOCK=true",
         "-e", "FORGEJO__database__DB_TYPE=sqlite3"),
        weak=("forgejo-no-user",),
    ),
    "gogs": Program(
        "Gogs", "gogs/gogs", 3000, ("/app/gogs/gogs", "--version"),
        weak=("gogs-setup-open",), limit=NOT_READ,
    ),
    "metabase": Program(
        "Metabase", "metabase/metabase", 3000,
        ("sh", "-c", "unzip -p /app/metabase.jar version.properties"),
        weak=("metabase-setup-open",),
    ),
    "nexus": Program(
        "Nexus Repository", "sonatype/nexus3", 8081, ("ls", "/opt/sonatype/nexus/bin"),
    ),
    "phpmyadmin": Program("phpMyAdmin", "phpmyadmin", 80, ("printenv", "VERSION")),
    "adminer": Program(
        "Adminer", "adminer", 8080, ("printenv", "ADMINER_VERSION"),
        # The image's own command listens on [::], which needs IPv6.
        args=("php", "-S", "0.0.0.0:8080", "-t", "/var/www/html"),
    ),
    "roundcube": Program(
        "Roundcube", "roundcube/roundcubemail", 80,
        ("grep", "RCMAIL_VERSION", "/var/www/html/program/include/iniset.php"),
        ("-e", "ROUNDCUBEMAIL_DB_TYPE=sqlite"),
    ),
    "filebrowser": Program(
        "File Browser", "filebrowser/filebrowser", 80, ("filebrowser", "version")
    ),
    "syncthing": Program(
        "Syncthing", "syncthing/syncthing", 8384, ("syncthing", "--version"),
        ("-e", "STGUIADDRESS=0.0.0.0:8384"),
        weak=("syncthing-no-password",),
    ),
    "portainer": Program(
        "Portainer", "portainer/portainer-ce", 9000, ("/portainer", "--version"),
        weak=("portainer-setup-locked",),
    ),
    "jellyfin": Program(
        "Jellyfin",
        "jellyfin/jellyfin",
        8096,
        ("sh", "-c", "/jellyfin/jellyfin --version || true"),  # prints it, then exits 1
        weak=("jellyfin-setup-open",),
    ),
    "nextcloud": Program(
        "Nextcloud", "nextcloud", 80, ("printenv", "NEXTCLOUD_VERSION"),
        ("-e", "SQLITE_DATABASE=nextcloud", "-e", "NEXTCLOUD_ADMIN_USER=labadmin",
         "-e", "NEXTCLOUD_ADMIN_PASSWORD=lab-only-not-a-secret",
         "-e", "NEXTCLOUD_TRUSTED_DOMAINS={address}"),
    ),
    "owncloud": Program(
        "ownCloud", "owncloud/server", 8080,
        ("sh", "-c", "grep OC_VersionString /var/www/owncloud/version.php"),
        ("-e", "OWNCLOUD_TRUSTED_DOMAINS={address}"),
    ),
    "vaultwarden": Program(
        "Vaultwarden", "vaultwarden/server", 80, ("/vaultwarden", "--version"),
        ("-e", "I_REALLY_WANT_VOLATILE_STORAGE=true"),
    ),
    "n8n": Program(
        "n8n", "n8nio/n8n", 5678, ("n8n", "--version"),
        ("-e", "N8N_LISTEN_ADDRESS=0.0.0.0"),
        weak=("n8n-no-owner",),
    ),
    "rabbitmq": Program("RabbitMQ", "rabbitmq:management", 15672, ("rabbitmqctl", "version")),
    "alertmanager": Program(
        "Alertmanager", "prom/alertmanager", 9093, ("alertmanager", "--version"),
        weak=("alertmanager-no-login",),
    ),
    "sonarqube": Program(
        "SonarQube", "sonarqube:community", 9000,
        ("sh", "-c", "ls /opt/sonarqube/lib/sonar-application-*.jar"),
        ("-e", "SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true"),
    ),
    "traefik": Program(
        "Traefik", "traefik", 8080, ("traefik", "version"),
        args=("--api.insecure=true", "--entrypoints.web.address=:80"),
        weak=("traefik-api-open",),
    ),
    "pihole": Program(
        "Pi-hole", "pihole/pihole", 80, ("pihole", "version"), limit="no version without a login",
        network="bridge",  # it does not start its web server without DNS
    ),
    "sonarr": Program(
        "Sonarr", "linuxserver/sonarr", 8989,
        ("sh", "-c", "cat /app/sonarr/package_info; ls /app/sonarr/bin/*.deps.json; "
         "grep -ao 'Sonarr.Common/[0-9.]*' /app/sonarr/bin/Sonarr.deps.json"),
        weak=("sonarr-no-login",),
    ),
    "plex": Program(
        "Plex Media Server", "plexinc/pms-docker", 32400, ("cat", "/version.txt"),
        weak=("plex-unclaimed",),
    ),
    "jupyter": Program(
        "Jupyter", "quay.io/jupyter/base-notebook", 8888,
        ("jupyter", "server", "--version"),
    ),
    "influxdb": Program(
        "InfluxDB", "influxdb:2", 8086, ("influxd", "version"), weak=("influxdb-2-setup-open",)
    ),
    "influxdb-1": Program(
        "InfluxDB", "influxdb:1.11", 8086, ("influxd", "version"), weak=("influxdb-1-no-login",)
    ),
    "node-red": Program(
        "Node-RED", "nodered/node-red", 1880, ("printenv", "NODE_RED_VERSION"),
        weak=("node-red-no-login",),
    ),
    "vault": Program(
        # Not "vault version": this one fails when the server does not answer.
        "HashiCorp Vault", "hashicorp/vault", 8200,
        ("vault", "status", "-address=http://127.0.0.1:8200"),
        ("--cap-add", "IPC_LOCK"),
        weak=("vault-dev-mode",),
    ),
    "openbao": Program(
        "OpenBao", "openbao/openbao", 8200, ("bao", "status", "-address=http://127.0.0.1:8200"),
        ("--cap-add", "IPC_LOCK"),
        weak=("openbao-dev-mode",),
    ),
    "teamcity": Program(
        "TeamCity", "jetbrains/teamcity-server", 8111,
        # It stays on its page for the first start, which names the version.
        ("grep", "-m1", "TeamCity version", "/opt/teamcity/logs/teamcity-server.log"),
        weak=("teamcity-setup-open",),
    ),
    "ollama": Program(
        "Ollama", "ollama/ollama", 11434, ("ollama", "--version"), weak=("ollama-no-login",)
    ),
    "tomcat": Program("Apache Tomcat", "tomcat", 8080, ("printenv", "TOMCAT_VERSION")),
    "jenkins": Program("Jenkins", "jenkins/jenkins", 8080, ("printenv", "JENKINS_VERSION")),
    "mailpit": Program(
        "Mailpit", "axllent/mailpit", 8025, ("/mailpit", "version", "--no-release-check"),
        weak=("mailpit-no-login",),
    ),
    "freshrss": Program(
        "FreshRSS", "freshrss/freshrss", 80,
        ("grep", "const FRESHRSS_VERSION", "/var/www/FreshRSS/constants.php"),
        weak=("freshrss-setup-open",),
    ),
    "pgadmin": Program(
        "pgAdmin 4", "dpage/pgadmin4", 80,
        ("sh", "-c", "cd /pgadmin4 && /venv/bin/python3 -c "
         "'import version; print(version.APP_VERSION)'"),
        ("-e", "PGADMIN_DEFAULT_EMAIL=lab@example.com",
         "-e", "PGADMIN_DEFAULT_PASSWORD=lab-only-not-a-secret",
         "-e", "PGADMIN_LISTEN_ADDRESS=0.0.0.0"),
    ),
    "privatebin": Program(
        "PrivateBin", "privatebin/nginx-fpm-alpine", 8080,
        ("grep", "const VERSION", "/srv/lib/Controller.php"),
    ),
    "sabnzbd": Program(
        "SABnzbd", "linuxserver/sabnzbd", 8080,
        ("grep", "__version__", "/app/sabnzbd/sabnzbd/version.py"),
        weak=("sabnzbd-setup-open",),
        limit="not set up, it shows its version only on the set-up page, which is not opened",
    ),
    "radarr": Program(
        "Radarr", "linuxserver/radarr", 7878, ("cat", "/app/radarr/package_info"),
        weak=("radarr-no-login",), limit=NOT_READ,
    ),
    "prowlarr": Program(
        "Prowlarr", "linuxserver/prowlarr", 9696, ("cat", "/app/prowlarr/package_info"),
        weak=("prowlarr-no-login",), limit=NOT_READ,
    ),
    "qbittorrent": Program(
        "qBittorrent", "linuxserver/qbittorrent", 8080, ("/app/qbittorrent-nox", "--version"),
        limit="its version is on the page behind the login",
    ),
    "transmission": Program(
        "Transmission", "linuxserver/transmission", 9091,
        ("transmission-daemon", "--version"),
        weak=("transmission-no-password",), limit=NOT_READ,
    ),
    "home-assistant": Program(
        "Home Assistant", "ghcr.io/home-assistant/home-assistant:stable", 8123,
        ("python3", "-m", "homeassistant", "--version"),
        weak=("home-assistant-no-owner",), limit=NOT_READ,
    ),
    "uptime-kuma": Program(
        "Uptime Kuma", "louislam/uptime-kuma:2", 3001,
        ("grep", "-m1", '"version"', "/app/package.json"),
        weak=("uptime-kuma-setup-open",), limit=NOT_READ,
    ),
    "heimdall": Program(
        "Heimdall", "linuxserver/heimdall", 80, ("grep", "'version'", "/app/www/config/app.php"),
        weak=("heimdall-no-password",), limit=NOT_READ,
        network="bridge",  # its page fetches a list of programs, and answers 500 without DNS
    ),
    "calibre-web": Program(
        "Calibre-Web", "linuxserver/calibre-web", 8083,
        ("grep", "-m1", "STABLE_VERSION", "/app/calibre-web/cps/constants.py"),
        weak=("calibre-web-setup-open",), limit=NOT_READ,
    ),
    "wordpress": Program(
        "WordPress", "wordpress", 80,
        ("grep", "^$wp_version", "/usr/src/wordpress/wp-includes/version.php"),
        weak=("wordpress-setup-open",), limit=NOT_READ,
    ),
    "drupal": Program(
        "Drupal", "drupal", 80,
        ("php", "-r", "require '/opt/drupal/vendor/autoload.php'; echo Drupal::VERSION;"),
        weak=("drupal-setup-open",), limit=NOT_READ,
    ),
    "joomla": Program(
        # The image's own start stops without a database server.
        "Joomla", "joomla", 80, ("printenv", "JOOMLA_VERSION"), ("--entrypoint", "sh"),
        args=("-c", "cp -a /usr/src/joomla/. /var/www/html/ && "
              "chown -R www-data: /var/www/html && exec apache2-foreground"),
        weak=("joomla-setup-open",), limit=NOT_READ,
    ),
    "glpi": Program(
        "GLPI", "glpi/glpi", 80, ("ls", "/var/www/glpi/version"),
        weak=("glpi-setup-open",), limit=NOT_READ,
    ),
    "hedgedoc": Program(
        # It starts only when it is told where its database is.
        "HedgeDoc", "quay.io/hedgedoc/hedgedoc", 3000,
        ("node", "-p", "require('/hedgedoc/package.json').version"),
        ("-e", "CMD_DB_URL=sqlite:///hedgedoc/public/uploads/db.sqlite",
         "-e", "CMD_SESSION_SECRET=lab-only-not-a-secret"),
        weak=("hedgedoc-guest-notes", "hedgedoc-registration-open"),
    ),
    "netdata": Program(
        "Netdata", "netdata/netdata", 19999, ("netdata", "-V"), weak=("netdata-no-login",)
    ),
    "redis-insight": Program(
        "Redis Insight", "redis/redisinsight", 5540,
        ("grep", "-m1", "appVersion", "/usr/src/app/redisinsight/api/dist/config/default.js"),
        weak=("redis-insight-no-login",),
    ),
    "activemq": Program(
        "Apache ActiveMQ", "apache/activemq-classic", 8161, ("ls", "/opt/apache-activemq"),
        limit=NOT_READ,
    ),
    "keycloak": Program(
        "Keycloak", "quay.io/keycloak/keycloak", 8080, ("/opt/keycloak/bin/kc.sh", "--version"),
        args=("start-dev",), limit=NOT_READ,
    ),
    "superset": Program(
        "Apache Superset", "apache/superset", 8088,
        ("cat", "/app/superset/static/version_info.json"),
        ("-e", "SUPERSET_SECRET_KEY=lab-only-not-a-secret"),
        # Its login page answers 500 before the database is made.
        args=("sh", "-c", "superset db upgrade && superset init && "
              "exec /app/docker/entrypoints/run-server.sh"),
    ),
}  # fmt: skip


_ADDRESS = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"


def docker(*args: str, check: bool = True, errors: bool = False, timeout: float = 900) -> str:
    """What docker printed, with ``errors`` on standard error as well."""
    result = subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=timeout, check=False
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"docker {args[0]}: {result.stderr.strip()[-300:]}")
    return result.stdout + (result.stderr if errors else "")


def same_version(read: str, own: str) -> bool:
    """The program's own answer contains the version read, whole: "2.63.23" in "File Browser
    v2.63.23/e8a388f8", "12.4.0" in "12.4.0.0", but not "13.4" in "13.4.1"."""
    if read.count(".") > 1 and read.endswith(".0") and same_version(read.removesuffix(".0"), own):
        return True  # pgAdmin: 9.20 is 92000 in its pages, read as 9.20.0
    more = r"(?![0-9])" if read.count(".") >= 2 else r"(?![0-9]|\.[0-9])"
    # Not in "go1.25.3", the compiler's; "v1.25.3" is the program's.
    return re.search(rf"(?<![0-9A-Za-z.])v?{re.escape(read)}{more}", own) is not None


@dataclass(frozen=True)
class Said:
    """What one scan said of a program."""

    titles: tuple[str, ...] = ()  # of the web-product findings
    weak: frozenset[str] = frozenset()  # the checks that found a weakness
    # Those that know neither the open nor the closed answer. The report's word for the
    # program does not tell: "open" from one check hides that another cannot.
    unsure: frozenset[str] = frozenset()
    failed: str = ""  # the last of the output of a scan that did not finish


def scan(work: Path, key: str, address: str, port: int) -> Said:
    scan_id = f"RW-{key}"
    engagement = work / f"{key}.yaml"
    made = subprocess.run(
        [sys.executable, str(HERE.parent / "make_engagement.py"), "--id", scan_id,
         "--include", address],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    engagement.write_text(made.stdout, encoding="utf-8")
    data = ("--data-dir", str(work / "data"))
    out = subprocess.run(
        [str(SUSSUS), "scan", str(engagement), "--profile", "programs", "--profiles-dir",
         str(HERE / "profiles"), "--ports", str(port), "--engine", "connect",
         "--confirm-authorization", scan_id, *data, "--audit-dir", str(work / "audit")],
        capture_output=True, text=True, timeout=300, check=False,
    )  # fmt: skip
    if "Result     : completed" not in out.stdout:
        return Said(failed=(out.stdout + out.stderr).strip()[-300:])
    report = work / f"report-{key}"
    subprocess.run(
        [str(SUSSUS), "report", str(engagement), *data, "--format", "json", "--lang", "en",
         "--out", str(report)],
        capture_output=True, text=True, timeout=300, check=True,
    )  # fmt: skip
    newest = max(report.glob("*.json"), key=lambda path: path.stat().st_mtime)
    return read(json.loads(newest.read_text(encoding="utf-8")))


def read(said: dict[str, Any]) -> Said:
    """What a report has of the one program that was scanned."""
    unsure = (run["plugin_id"] for run in said["check_runs"] if run["status"] in UNSURE)
    return Said(
        titles=tuple(f["title"] for f in said["findings"] if f["plugin_id"] == "web-product"),
        weak=frozenset(f["plugin_id"] for f in said["findings"]) - {"web-product"},
        # TeamCity's first start is a 503, so its name comes with a gap. The titles tell.
        unsure=frozenset(unsure) - {"web-product"},
    )


def check(work: Path, key: str, program: Program) -> tuple[bool, str, str, str]:
    """(right, what the program says, what Sussus says, remark)."""
    container = f"sussus-program-{key}"
    docker("rm", "-f", "-v", container, check=False)
    where = ["--network", program.network]
    if program.network == NETWORK:
        where += ["--ip", f"{SUBNET}.{10 + list(PROGRAMS).index(key)}"]
    options = [option.replace("{address}", where[-1]) for option in program.run]
    docker("run", "-d", "--name", container, *where, *options, program.image, *program.args)
    address = docker("inspect", "-f", _ADDRESS, container).strip()
    named = f"{program.name} recognised"
    wanted, now = frozenset(program.weak), Said()
    deadline = time.monotonic() + (WAIT_LIMIT if program.limit else WAIT)
    while time.monotonic() < deadline:
        if docker("inspect", "-f", "{{.State.Running}}", container).strip() != "true":
            log = docker("logs", "--tail", "5", container, check=False, errors=True)
            return False, "", "", f"the container stopped: {log.strip()[-300:]}"
        now = scan(work, key, address, program.port)
        # A program that is starting has its name on the page before it answers in full.
        whole = now.weak == wanted and not now.unsure
        if now.titles and (now.titles != (named,) or program.limit) and whole:
            break
        time.sleep(PAUSE)
    said = "; ".join(now.titles)
    try:
        # Portainer prints its version on standard error.
        printed = docker("exec", container, *program.own, errors=True, timeout=120)
        own = " ".join(printed.split())[:200]
    except RuntimeError as exc:
        return False, "", said, f"it did not give its own version: {exc}"
    if not now.titles:
        return False, own, said, now.failed or "not recognised"
    if now.weak != wanted:
        found, expected = (", ".join(sorted(ids)) or "none" for ids in (now.weak, wanted))
        return False, own, said, f"weaknesses found: {found}; expected: {expected}"
    if now.unsure:
        return False, own, said, f"cannot tell: {', '.join(sorted(now.unsure))}"
    said += "".join(f"; {check}" for check in program.weak)
    if now.titles == (named,):
        return bool(program.limit), own, said, "no version"
    version = re.fullmatch(rf"{re.escape(program.name)} (\S+) recognised", "; ".join(now.titles))
    if version is None:
        return False, own, said, "another name"
    right = same_version(version[1], own)
    return right, own, said, "" if right else "wrong version"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("work", nargs="?", type=Path)
    parser.add_argument("programs", nargs="*", metavar="PROGRAM")
    parser.add_argument("--list", action="store_true", help="print the names and exit")
    parser.add_argument("--summary", type=Path, help="append a Markdown table to this file")
    parser.add_argument("--keep-images", action="store_true")
    args = parser.parse_args()
    if args.list or args.work is None:
        print(*PROGRAMS)  # noqa: T201
        return 0
    unknown = sorted(set(args.programs) - set(PROGRAMS))
    if unknown or not args.programs:
        parser.error(f"unknown program: {', '.join(unknown)}" if unknown else "name a program")
    args.work.mkdir(parents=True, exist_ok=True)
    if NETWORK not in docker("network", "ls", "--format", "{{.Name}}").split():
        docker("network", "create", "--internal", "--subnet", f"{SUBNET}.0/24", NETWORK)
    rows = ["| Program | Its own version | Sussus | |", "|---|---|---|---|"]
    failures = 0
    for key in args.programs:
        program = PROGRAMS[key]
        start = time.monotonic()
        try:
            docker("pull", "-q", program.image)
            right, own, said, remark = check(args.work, key, program)
        except (RuntimeError, subprocess.SubprocessError) as exc:
            right, own, said, remark = False, "", "", str(exc)[-300:]
        finally:
            docker("rm", "-f", "-v", f"sussus-program-{key}", check=False)
            if not args.keep_images:
                docker("rmi", program.image, check=False)
        failures += not right
        if remark and program.limit:
            remark += f" (known limit: {program.limit})"
        verdict = ("ok" if right else "**FAILED**") + (f": {remark}" if remark else "")
        cells = (key, own, said, verdict)
        rows.append("| " + " | ".join(c.replace("|", "/").replace("\n", " ") for c in cells) + " |")
        print(rows[-1], f"{time.monotonic() - start:.0f} s", flush=True)  # noqa: T201
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as file:
            file.write("\n".join(rows) + "\n\n")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
