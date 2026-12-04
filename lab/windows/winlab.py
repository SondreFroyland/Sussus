"""Driver for .github/workflows/verify-windows.yml: Sussus on Windows, ELMAH on IIS.

Run inside the project environment (``uv run python lab/windows/winlab.py ...``):

``packages --out DIR``
    Download the NuGet packages for the IIS image from api.nuget.org, check
    their sha256, and extract the assemblies into DIR/bin-classic and
    DIR/bin-mvc (the Docker build context's ``pkg``).

``localscan --port N --out DIR``
    (A) Scan an HTTP server the workflow started on 127.0.0.1:N with the
    connect engine and, when ``nmap`` is on PATH, the Nmap engine. Writes the
    report JSON, the audit log and the store into DIR.

``elmah --image IMAGE --out DIR [--platform windows|linux]``
    (B) Start one container per ELMAH state, plant errors from inside the
    containers (``curl`` to localhost: local requests), record the ELMAH check
    with ``sussus scan --record-dir``, replay the recordings and run the
    classifier functions on the bodies, send a few single GETs from the host to
    see which requests ELMAH logs, run full scans with the connect and Nmap
    engines, and compare every container's error log and access log before and
    after. ``--platform linux`` runs the same steps against the Mono lab image
    (``lab/elmah/classic``) so the driver can be tried without Windows.

Everything the host sends to a container is a GET (Sussus's own scans add
HEAD and, with Nmap, Nmap's -sV probes). Errors are planted only by requests
made inside the container. Output: DIR/summary.json, DIR/summary.txt (also
appended to $GITHUB_STEP_SUMMARY), recordings, reports, error-log digests
(type, status, URL path and method of each entry; no messages, cookies or
query strings) and the parsed access logs. The exit status is 1 when a check
fails; the open questions (ThreadAbortException, which 404s are logged) are
answered in the summary and never fail the run.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import dataclasses
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import unquote
from xml.etree import ElementTree

PLUGIN = "elmah-log-exposed"
CANARY = "CANARY-ELMAH"

# (id, version, sha256 of the .nupkg, {member in the package: target directory}).
# The sha256 values were computed on 2026-12-04 from the files api.nuget.org served;
# the elmah ones are the same as in lab/elmah/classic/Dockerfile.
PACKAGES = [
    (
        "elmah.corelibrary",
        "1.2.2",
        "44b110422a3fdbb788fe5c497d2d1e3752c6edc2095ae4cfa5316b5c7e63ad03",
        {"lib/Elmah.dll": "bin-classic"},
    ),
    (
        "elmah.mvc",
        "2.1.2",
        "6cf71147d01d30fa7eb53469d897037f5f834e798772cdcc7adf6065c2f3de7c",
        {"lib/net40/Elmah.Mvc.dll": "bin-mvc"},
    ),
    (
        "microsoft.aspnet.mvc",
        "4.0.40804",
        "c4271f0fda4ab7ac33b0d7fd51880c9e927833b2b8c72e6a00eb065720df1d73",
        {"lib/net40/System.Web.Mvc.dll": "bin-mvc"},
    ),
    (
        "microsoft.aspnet.razor",
        "2.0.30506",
        "031cc3a2f1ac8c7074d61856bf0f8ba9c95b5738f765f014bb7e1aebb6d6519d",
        {"lib/net40/System.Web.Razor.dll": "bin-mvc"},
    ),
    (
        "microsoft.aspnet.webpages",
        "2.0.30506",
        "b53c948ad72ea3198868333cdcdcddced5a54230cd989e3a178dac45dcca7993",
        {
            "lib/net40/System.Web.Helpers.dll": "bin-mvc",
            "lib/net40/System.Web.WebPages.dll": "bin-mvc",
            "lib/net40/System.Web.WebPages.Deployment.dll": "bin-mvc",
            "lib/net40/System.Web.WebPages.Razor.dll": "bin-mvc",
        },
    ),
    (
        "microsoft.web.infrastructure",
        "1.0.0",
        "94d5011a05bd4c22cf4bdbbd871650de632c1adf0ccd210e9d7b3bd67f1c98b0",
        {"lib/net40/Microsoft.Web.Infrastructure.dll": "bin-mvc"},
    ),
]


@dataclasses.dataclass(frozen=True)
class State:
    """One container: an ELMAH configuration and what the check must report."""

    name: str
    mode: str  # web.<mode>.config in the IIS image, ELMAH_MODE of the Mono image
    plant: int  # errors planted by local requests
    wanted: str  # the request the check must send (the positive control)
    finding: bool  # the check must report it
    contains: str = ""  # text in the finding's summary
    note: str = ""


STATES = [
    State(
        "classic-open",
        "classic-open",
        3,
        "/elmah.axd",
        True,
        "classic ELMAH's error log",
        'ELMAH 1.2.2 at elmah.axd with allowRemoteAccess="true", three planted errors.',
    ),
    State(
        "classic-denied",
        "classic-denied",
        3,
        "/elmah.axd",
        False,
        "",
        'ELMAH 1.2.2 as the NuGet package installs it (allowRemoteAccess="false"): 403 '
        "RemoteAccessError, /elmah is not requested.",
    ),
    State(
        "classic-empty",
        "classic-open",
        0,
        "/elmah.axd",
        True,
        "The log is empty",
        'ELMAH 1.2.2 with allowRemoteAccess="true" and no error planted: '
        "'No errors found.' (medium, 5.3).",
    ),
    State(
        "classic-ramm",
        "classic-ramm",
        0,
        "/elmah.axd",
        True,
        "The log is empty",
        'classic-empty with runAllManagedModulesForAllRequests="true" (for the 404 '
        "experiments; recorded before them).",
    ),
    State(
        "mvc-open",
        "mvc-open",
        3,
        "/elmah",
        True,
        "served through Elmah.MVC's route",
        'Elmah.MVC 2.1.2 at /elmah, allowRemoteAccess="true", requiresAuthentication=false; '
        "/elmah.axd is a 404.",
    ),
    State(
        "mvc-default",
        "mvc-default",
        3,
        "/elmah",
        False,
        "",
        "Elmah.MVC 2.1.2 as installed (no <security>): /elmah answers ELMAH's 403.",
    ),
]

# GETs from the host, one at a time, each followed by a look at the error log.
# (state, path): which requests does ELMAH log on IIS? Static 404, extensionless
# 404, .aspx 404, .axd without a handler, what other checks ask for (/trace.axd,
# /v2/), and the ELMAH check's own requests.
EXPERIMENTS = [
    ("classic-open", "/elmah.axd"),
    ("classic-open", "/elmah"),
    ("classic-denied", "/elmah.axd"),
    ("mvc-open", "/elmah"),
    ("mvc-open", "/elmah.axd"),
    ("mvc-default", "/elmah"),
    ("mvc-default", "/elmah"),
    ("mvc-default", "/elmah.axd"),
    *[
        (state, path)
        for state in ("classic-open", "classic-ramm")
        for path in (
            "/winlab-404.txt",
            "/winlab-404",
            "/winlab-404.aspx",
            "/winlab-404.axd",
            "/trace.axd",
            "/v2/",
        )
    ],
]


@dataclasses.dataclass(frozen=True)
class Platform:
    """Where things are inside the container."""

    name: str
    port: int
    curl: str
    app_data: str
    run_args: tuple[str, ...]
    mode_map: dict[str, str]


WINDOWS = Platform(
    "windows", 80, "curl.exe", r"C:\inetpub\wwwroot\App_Data", ("--isolation=process",), {}
)
# The Mono lab image (lab/elmah/classic) plants on its own unless PLANT=0, has no
# classic-ramm mode (nginx hands every request to Mono anyway) and listens on 8080.
LINUX = Platform(
    "linux", 8080, "curl", "/srv/app/App_Data", ("-e", "PLANT=0"), {"classic-ramm": "classic-open"}
)

FAILURES: list[str] = []
LOG_LINES: list[str] = []


def say(text: str = "") -> None:
    LOG_LINES.append(text)
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def fail(text: str) -> None:
    FAILURES.append(text)
    say(f"FAIL: {text}")


def run(
    cmd: list[str], *, check: bool = True, cwd: Path | None = None, timeout: float = 1800
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(  # noqa: S603 (fixed commands: docker, sussus)
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=cwd,
        timeout=timeout,
    )
    if check and result.returncode:
        raise RuntimeError(
            f"{cmd[:6]} exited {result.returncode}\n"
            f"{result.stdout[-2000:]}\n{result.stderr[-2000:]}"
        )
    return result


# --- packages -----------------------------------------------------------------


def packages(out: Path) -> None:
    """Fetch, verify and unpack the NuGet packages for the IIS image."""
    for sub in ("bin-classic", "bin-mvc"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    for package, version, sha256, members in PACKAGES:
        url = (
            f"https://api.nuget.org/v3-flatcontainer/{package}/{version}/{package}.{version}.nupkg"
        )
        # The environment's proxy settings apply here (not to the lab requests).
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read()
        digest = hashlib.sha256(data).hexdigest()
        if digest != sha256:
            raise SystemExit(f"{package} {version}: sha256 {digest}, expected {sha256}")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for member, sub in members.items():
                target = out / sub / member.rsplit("/", 1)[-1]
                target.write_bytes(archive.read(member))
                say(f"{package} {version}: {member} -> {target}")


# --- engagement and Sussus -------------------------------------------------------


def write_engagement(home: Path, eid: str, include: list[str], exclude: list[str]) -> Path:
    home.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    inc = "".join(f"    - {a}\n" for a in include)
    exc = "".join(f"    - {a}\n" for a in exclude) or "    []\n"
    path = home / "engagement.yaml"
    path.write_text(
        f"""engagement:
  id: {eid}
  client: Sussus verification on a GitHub-hosted runner (own equipment)
  authorized_by:
    name: Lab owner
    role: Owner of the runner and the containers on it
    contact: lab@localhost
  agreement_ref: "Own lab: .github/workflows/verify-windows.yml"
  operator_contact: lab@localhost
  window:
    start: "{(now - timedelta(minutes=10)).isoformat(timespec="seconds")}"
    end: "{(now + timedelta(hours=8)).isoformat(timespec="seconds")}"

scope:
  include:
{inc}  exclude:
{exc}  allow_public: false

limits:
  global_rps: 50
  per_host_rps: 10
  per_host_concurrency: 2
  max_hosts_parallel: 10
  port_scan_pps: 500
""",
        encoding="utf-8",
    )
    return path


def sussus_exe() -> str:
    exe = shutil.which("sussus")
    if exe is None:
        raise SystemExit("sussus is not on PATH: run this through `uv run`")
    return exe


def sussus(home: Path, *args: str, timeout: float = 1800) -> subprocess.CompletedProcess[str]:
    return run([sussus_exe(), *args], check=False, cwd=home, timeout=timeout)


def scan(home: Path, eid: str, *args: str) -> tuple[str, str, str]:
    """Run a scan; (scan id, status line, output tail)."""
    started = time.monotonic()
    result = sussus(home, "scan", "engagement.yaml", "--confirm-authorization", eid, *args)
    took = time.monotonic() - started
    out = result.stdout + result.stderr
    line = next((x for x in out.splitlines() if x.startswith("Result     :")), "(no result line)")
    say(f"  sussus scan {' '.join(args)} -> exit {result.returncode}, {took:.0f} s, {line}")
    db = store(home, eid)
    scan_id = db.execute("SELECT id FROM scans ORDER BY rowid DESC LIMIT 1").fetchone()[0]
    db.close()
    if result.returncode or not line.startswith("Result     : completed"):
        fail(f"scan {' '.join(args)} did not complete (exit {result.returncode}): {out[-1500:]}")
    return scan_id, line, out[-4000:]


def store(home: Path, eid: str) -> sqlite3.Connection:
    paths = sorted((home / "engagements" / eid).glob("*.sqlite"))
    if not paths:
        raise SystemExit(f"no store under {home / 'engagements' / eid}")
    return sqlite3.connect(paths[0])


def findings(home: Path, eid: str, scan_id: str) -> list[tuple[str, int | None, str, str]]:
    db = store(home, eid)
    rows = db.execute(
        "SELECT host, port, plugin_id, severity FROM findings WHERE scan_id=?"
        " ORDER BY host, plugin_id",
        (scan_id,),
    ).fetchall()
    db.close()
    return [tuple(r) for r in rows]


def check_runs(home: Path, eid: str, scan_id: str) -> list[tuple[str, int, str, str]]:
    db = store(home, eid)
    rows = db.execute(
        "SELECT host, port, plugin_id, status FROM check_runs WHERE scan_id=?"
        " ORDER BY host, plugin_id",
        (scan_id,),
    ).fetchall()
    db.close()
    return [tuple(r) for r in rows]


def report(home: Path, eid: str, scan_id: str, out: Path) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    result = sussus(
        home,
        "report",
        "engagement.yaml",
        "--scan",
        scan_id,
        "--format",
        "json",
        "--lang",
        "en",
        "--out",
        str(out),
    )
    if result.returncode:
        fail(f"sussus report --scan {scan_id} failed: {(result.stdout + result.stderr)[-1500:]}")
        return {}
    newest = max(out.glob("*.json"), key=lambda p: p.stat().st_mtime)
    return dict(json.loads(newest.read_text(encoding="utf-8")), _path=str(newest))


# --- (A) local scan -----------------------------------------------------------------


def localscan(port: int, out: Path) -> int:
    """Scan 127.0.0.1:port (an HTTP server the workflow started) with both engines."""
    eid = "WIN-LOCAL"
    home = out / "home"
    write_engagement(home, eid, ["127.0.0.1"], [])
    say(f"## Sussus scan of 127.0.0.1:{port} on {sys.platform}")
    dry = sussus(home, "scan", "engagement.yaml", "--dry-run", "--ports", str(port))
    say("  dry run: exit " + str(dry.returncode))
    (out / "dry-run.txt").write_text(dry.stdout + dry.stderr, encoding="utf-8")
    engines = ["connect"] + (["nmap"] if shutil.which("nmap") else [])
    if len(engines) == 1:
        say("  nmap is not on PATH: Nmap engine not run")
    summary: dict[str, Any] = {"engines": {}}
    for engine in engines:
        # A closed neighbour port too: refused connections on Windows loopback are slow.
        scan_id, line, tail = scan(home, eid, "--engine", engine, "--ports", f"{port},{port + 1}")
        (out / f"scan-{engine}.txt").write_text(tail, encoding="utf-8")
        db = store(home, eid)
        engine_row = db.execute(
            "SELECT engine, status FROM scans WHERE id=?", (scan_id,)
        ).fetchone()
        hosts = [
            json.loads(d)
            for (d,) in db.execute("SELECT data FROM hosts WHERE scan_id=?", (scan_id,))
        ]
        db.close()
        services = [
            (s.get("port"), s.get("state"), s.get("name"), s.get("product"))
            for h in hosts
            for s in h.get("services", [])
        ]
        say(f"  {engine}: stored engine {engine_row}, services {services}")
        if not any(p == port and st == "open" for p, st, _, _ in services):
            fail(f"{engine} scan did not find 127.0.0.1:{port} open: {services}")
        doc = report(home, eid, scan_id, out / f"report-{engine}")
        # The Norwegian HTML and CSV reports too: file names and text with æøå on Windows.
        nb = sussus(
            home,
            "report",
            "engagement.yaml",
            "--scan",
            scan_id,
            "--format",
            "html,csv",
            "--lang",
            "nb",
            "--out",
            str(out / f"report-{engine}-nb"),
        )
        say(f"  {engine}: report --format html,csv --lang nb -> exit {nb.returncode}")
        if nb.returncode:
            fail(f"{engine}: nb html/csv report failed: {(nb.stdout + nb.stderr)[-1500:]}")
        summary["engines"][engine] = {
            "scan": scan_id,
            "result": line,
            "stored_engine": engine_row,
            "services": services,
            "findings": [(f["plugin_id"], f["severity"]) for f in doc.get("findings", [])],
        }
        say(f"  {engine}: findings {summary['engines'][engine]['findings']}")
        # Positive control for the checks stage: Python's http.server sends no
        # security headers.
        if not any(p == "http-security-headers" for p, _ in summary["engines"][engine]["findings"]):
            fail(f"{engine}: no http-security-headers finding on 127.0.0.1:{port}")
    diff = sussus(home, "diff", "engagement.yaml", "--json")
    say(f"  sussus diff --json: exit {diff.returncode}")
    (out / "diff.json").write_text(diff.stdout + diff.stderr, encoding="utf-8")
    return finish(out, summary)


# --- containers -----------------------------------------------------------------


def docker(*args: str, check: bool = True, timeout: float = 600) -> str:
    return run(["docker", *args], check=check, timeout=timeout).stdout


def ip_of(container: str) -> tuple[str, str]:
    fmt = "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.Gateway}}{{end}}"
    ip, _, gateway = docker("inspect", "-f", fmt, container).strip().partition(" ")
    return ip, gateway.strip()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def host_get(url: str, timeout: float = 30) -> tuple[int, bytes]:
    """One GET from the host, no proxy, no redirect followed. (status, body); 0 on error."""
    try:
        request = urllib.request.Request(url, method="GET")  # noqa: S310 (http:// to a lab container)
        with OPENER.open(request, timeout=timeout) as r:
            return r.status, r.read(512 * 1024)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(512 * 1024)
    except OSError:
        return 0, b""


def local_get(platform: Platform, container: str, url: str, cookie: str = "") -> str:
    """A GET made inside the container (a local request for ELMAH). Returns the status."""
    cmd = [
        "exec",
        container,
        platform.curl,
        "-s",
        "-o",
        os.devnull if platform.name == "linux" else "NUL",
        "-w",
        "%{http_code}",
    ]
    if cookie:
        cmd += ["-b", cookie]
    return docker(*cmd, url, check=False).strip()


def parse_entry(data: bytes) -> dict[str, Any]:
    """An XmlFileErrorLog entry, as type, status, URL path and method only."""
    root = ElementTree.fromstring(data)  # noqa: S314 (the lab container's own log)
    variables: dict[str, str] = {}
    for item in root.findall("./serverVariables/item"):
        value = item.find("value")
        if item.get("name") and value is not None:
            variables[item.get("name", "")] = value.get("string", "")
    return {
        "type": root.get("type", ""),
        "status": int(root.get("statusCode") or 0),
        "url": variables.get("URL") or variables.get("PATH_INFO") or "",
        "method": variables.get("REQUEST_METHOD", ""),
        "remote": variables.get("REMOTE_ADDR", ""),
        "has_query": bool(variables.get("QUERY_STRING")),
    }


def entries(platform: Platform, container: str) -> dict[str, dict[str, Any]]:
    """The container's error log: file name -> parse_entry()."""
    if platform.name == "windows":
        script = (
            f"Get-ChildItem -LiteralPath '{platform.app_data}' -Filter 'error-*.xml' | "
            "ForEach-Object { $_.Name + '|' + [Convert]::ToBase64String("
            "[IO.File]::ReadAllBytes($_.FullName)) }"
        )
        out = docker("exec", container, "powershell", "-NoProfile", "-Command", script)
    else:
        script = (
            f'cd {platform.app_data} && for f in error-*.xml; do [ -e "$f" ] && '
            'printf "%s|%s\\n" "$f" "$(base64 -w0 "$f")"; done; true'
        )
        out = docker("exec", container, "sh", "-c", script)
    found = {}
    for line in out.splitlines():
        name, sep, b64 = line.strip().partition("|")
        if sep:
            found[name] = parse_entry(base64.b64decode(b64))
    return found


def brief(entry: dict[str, Any]) -> tuple[Any, ...]:
    return (entry["type"], entry["status"], entry["url"], entry["method"])


def delta(before: dict[str, Any], after: dict[str, Any]) -> list[dict[str, Any]]:
    return [after[k] for k in sorted(after) if k not in before]


W3C_FIELDS = re.compile(r"^#Fields:\s*(.+)$")
NGINX_LINE = re.compile(r'^(\S+) "(\S+) (\S+) [^"]*" (\d+)$')


def access_log(platform: Platform, container: str) -> list[dict[str, str]]:
    """Every request the web server logged: client, method, target, status."""
    if platform.name == "windows":
        script = (
            "netsh http flush logbuffer | Out-Null; Start-Sleep -Seconds 1; "
            "Get-ChildItem 'C:\\inetpub\\logs\\LogFiles' -Recurse -Filter *.log | "
            "Sort-Object FullName | Get-Content"
        )
        text = docker("exec", container, "powershell", "-NoProfile", "-Command", script)
        return parse_w3c(text)
    text = docker("exec", container, "cat", "/tmp/access.log", check=False)  # noqa: S108
    rows = []
    for line in text.splitlines():
        if m := NGINX_LINE.match(line.strip()):
            rows.append({"client": m[1], "method": m[2], "target": m[3], "status": m[4]})
        elif line.strip():
            rows.append(
                {"client": line.split(" ", 1)[0], "method": "", "target": line, "status": ""}
            )
    return rows


def parse_w3c(text: str) -> list[dict[str, str]]:
    """IIS W3C logs: the #Fields line names the columns (c-ip, cs-method, ...)."""
    fields: list[str] = []
    rows = []
    for line in text.splitlines():
        if m := W3C_FIELDS.match(line):
            fields = m[1].split()
            continue
        if not line.strip() or line.startswith("#") or not fields:
            continue
        values = dict(zip(fields, line.split(), strict=False))
        query = values.get("cs-uri-query", "-")
        target = values.get("cs-uri-stem", "") + ("" if query in ("-", "") else "?" + query)
        rows.append(
            {
                "client": values.get("c-ip", ""),
                "method": values.get("cs-method", ""),
                "target": target,
                "status": values.get("sc-status", ""),
                # W3C logs are in UTC, to the second.
                "time": f"{values.get('date', '')}T{values.get('time', '')}",
            }
        )
    return rows


def since(rows: list[dict[str, str]], count: int, start: datetime) -> list[dict[str, str]]:
    """The requests logged after a mark: by time when the log has it (IIS flushes
    its buffer late, so a line count taken earlier can be short), else by count."""
    if rows and rows[0].get("time", "T") != "T":
        floor = start.replace(microsecond=0, tzinfo=None).isoformat()
        return [r for r in rows if r["time"] >= floor]
    return rows[count:]


def elmah_unexpected(method: str, target: str) -> bool:
    """tests/integration/test_lab.py::_elmah_unexpected: a request that mentions ELMAH
    and is not one of the check's two GETs."""
    variants = (target, unquote(target), re.sub(r";[^/?\s]*", "", unquote(target)))
    if not any("elmah" in v.lower() for v in variants):
        return False
    return method != "GET" or target not in ("/elmah.axd", "/elmah")


# --- recordings and classification ---------------------------------------------------


def classify(recording: dict[str, Any]) -> list[dict[str, Any]]:
    """The check's pure classifiers on every recorded body."""
    from sussus.plugins.api import HttpResponse
    from sussus.plugins_builtin import elmah_log_exposed as check

    rows = []
    for event in recording["events"]:
        if event.get("type") != "http" or "response" not in event:
            continue
        r = event["response"]
        body = base64.b64decode(r.get("body") or "")
        headers = tuple((k, v) for k, v in r.get("headers", []))
        response = HttpResponse(r["url"], r["status"], headers, body, r.get("truncated", False))
        pages = {
            "classic_list": check.classic_list(body, response.truncated),
            "core1_list": check.core1_list(body, response.truncated),
            "core2_shell": check.core2_shell(response.header("content-type"), body),
        }
        rows.append(
            {
                "path": event["path"],
                "status": r["status"],
                "content_type": response.header("content-type"),
                "server": response.header("server"),
                "bytes": len(body),
                "truncated": response.truncated,
                "remote_denied": check.remote_denied(response),
                **{k: dataclasses.asdict(v) if v else None for k, v in pages.items()},
            }
        )
    return rows


def replay(recording: dict[str, Any]) -> tuple[int, list[str], str]:
    """The plugin against the recording, as tests/unit/test_plugin_recordings.py does."""
    from sussus.plugins.loader import load_plugins
    from sussus.plugins.replay import ReplayContext

    plugin = next(p for p in load_plugins() if p.meta.id == recording["plugin"])
    ctx = ReplayContext(recording)
    try:
        observations = asyncio.run(plugin.run(ctx))
        ctx.finish()
    except Exception as exc:  # reported, not hidden
        return -1, [], f"{type(exc).__name__}: {exc}"
    return len(observations), [o.summary for o in observations], ""


# --- (B) the ELMAH run ------------------------------------------------------------------


def elmah(image: str, platform: Platform, out: Path, keep: bool) -> int:
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y-%m-%d")
    summary: dict[str, Any] = {"platform": platform.name, "image": image, "date": stamp}
    network: list[str] = []
    created_network = ""
    if platform.name == "linux":
        created_network = f"winlab-{os.getpid()}"
        docker("network", "create", created_network)
        network = ["--network", created_network]
    names = {s.name: f"winlab-{s.name}" for s in STATES}
    try:
        return _elmah(image, platform, out, network, names, summary, stamp)
    finally:
        if not keep:
            for container in names.values():
                docker("rm", "-f", container, check=False)
            if created_network:
                docker("network", "rm", created_network, check=False)


def _elmah(
    image: str,
    platform: Platform,
    out: Path,
    network: list[str],
    names: dict[str, str],
    summary: dict[str, Any],
    stamp: str,
) -> int:
    say(f"## ELMAH on {platform.name} ({image})")
    started = time.monotonic()
    for s in STATES:
        docker("rm", "-f", names[s.name], check=False)
        mode = platform.mode_map.get(s.mode, s.mode)
        docker(
            "run",
            "-d",
            "--name",
            names[s.name],
            *network,
            *platform.run_args,
            "-e",
            f"ELMAH_MODE={mode}",
            image,
        )
    ips: dict[str, str] = {}
    gateways = set()
    for s in STATES:
        ip, gateway = ip_of(names[s.name])
        ips[s.name] = ip
        gateways.add(gateway)
    say(f"  containers: {ips}, gateway(s) {sorted(gateways)}")
    summary["containers"] = {s.name: {"ip": ips[s.name], "mode": s.mode} for s in STATES}
    port = platform.port
    base = {name: f"http://{ip}:{port}" for name, ip in ips.items()}

    # 1. Up: GET /health.txt from the host (a static file: IIS answers before the app).
    deadline = time.monotonic() + 600
    for s in STATES:
        while host_get(base[s.name] + "/health.txt", timeout=10)[0] != 200:
            if time.monotonic() > deadline:
                tail = docker("logs", names[s.name], check=False)
                raise SystemExit(f"{s.name} did not answer /health.txt: {tail[-2000:]}")
            time.sleep(2)
    say(f"  all up after {time.monotonic() - started:.0f} s")
    summary["startup_seconds"] = round(time.monotonic() - started)

    # 2. Plant errors and run the local checks, from inside each container.
    local: dict[str, Any] = {}
    for s in STATES:
        c = names[s.name]
        statuses = [
            local_get(
                platform,
                c,
                f"http://localhost:{port}/Throw.aspx?q={CANARY}-QUERY-{i}",
                cookie=f"ASP.NET_SessionId={CANARY}-COOKIE",
            )
            for i in range(1, s.plant + 1)
        ]
        planted = entries(platform, c)
        say(f"  {s.name}: planted {len(planted)} (Throw.aspx answered {statuses})")
        if len(planted) != s.plant:
            fail(
                f"{s.name}: {len(planted)} entries after planting {s.plant}: "
                f"{list(planted.values())}"
            )
        if s.name in ("classic-denied", "mvc-default"):
            # ELMAH's Request.IsLocal: loopback, and also the server's own address.
            wanted_path = s.wanted
            before = entries(platform, c)
            via_loopback = local_get(platform, c, f"http://localhost:{port}{wanted_path}")
            via_own_ip = local_get(platform, c, f"http://{ips[s.name]}:{port}{wanted_path}")
            added = delta(before, entries(platform, c))
            local[s.name] = {
                "loopback": via_loopback,
                "own_address": via_own_ip,
                "entries_added": added,
            }
            say(
                f"  {s.name}: inside the container GET {wanted_path} "
                f"via localhost -> {via_loopback}, "
                f"via its own address {ips[s.name]} -> {via_own_ip}, entries added {added}"
            )
    summary["local_requests"] = local

    # 3. Record the check alone (connect engine, a profile with only this check).
    home = out / "home"
    eid = "WIN-ELMAH"
    write_engagement(home, eid, [ips[s.name] for s in STATES], sorted(g for g in gateways if g))
    profiles = home / "profiles"
    profiles.mkdir(parents=True, exist_ok=True)
    (profiles / "elmah-only.yaml").write_text(
        f'id: elmah-only\nname: ELMAH check only\nports: "{port}"\n'
        "checks:\n  categories: []\n  include: [elmah-log-exposed]\n",
        encoding="utf-8",
    )
    snap = {s.name: entries(platform, names[s.name]) for s in STATES}
    say("### Recording (elmah-only profile, connect engine)")
    rec = out / "rec"
    scan_id, _, _ = scan(
        home, eid, "--profile", "elmah-only", "--engine", "connect", "--record-dir", str(rec)
    )
    summary["record_scan"] = {"scan": scan_id, "entries_added": {}}
    for s in STATES:
        added = delta(snap[s.name], entries(platform, names[s.name]))
        summary["record_scan"]["entries_added"][s.name] = added
        say(f"  {s.name}: entries added by the recording scan: {added}")
    recordings: dict[str, Any] = {}
    fixtures = out / "fixtures"
    fixtures.mkdir(exist_ok=True)
    for s in STATES:
        path = rec / f"{PLUGIN}__{ips[s.name]}_{port}.json"
        if not path.exists():
            fail(f"{s.name}: no recording {path.name}")
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        where = (
            "IIS 10 and .NET Framework 4.8 in a Windows Server Core ltsc2022 container on a "
            "GitHub windows-2022 runner"
            if platform.name == "windows"
            else "Mono lab image (driver dry run)"
        )
        data["expect"] = {
            "observations": 1 if s.finding else 0,
            "note": f"{where}, {stamp}: {s.note}",
        }
        if s.contains:
            data["expect"]["contains"] = s.contains
        count, summaries, error = replay(data)
        rows = classify(data)
        ok = count == (1 if s.finding else 0) and (
            not s.contains or any(s.contains in x for x in summaries)
        )
        sent = [
            f"{e.get('method')} {e.get('path')}" for e in data["events"] if e.get("type") == "http"
        ]
        recordings[s.name] = {
            "requests": sent,
            "replay_observations": count,
            "summaries": summaries,
            "replay_error": error,
            "classified": rows,
        }
        say(f"  {s.name}: requests {sent}, replay -> {count} observation(s) {error}")
        for row in rows:
            say(
                f"     {row['path']}: {row['status']} {row['content_type']} server={row['server']} "
                f"denied={row['remote_denied']} classic={bool(row['classic_list'])} "
                f"core1={bool(row['core1_list'])} core2={bool(row['core2_shell'])}"
            )
        if not ok:
            fail(
                f"{s.name}: replay gave {count} {summaries} {error}, "
                f"expected {s.finding} {s.contains!r}"
            )
        name = (
            f"iis-{s.name}_{port}.json" if platform.name == "windows" else f"{s.name}_{port}.json"
        )
        (fixtures / name).write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    summary["recordings"] = recordings

    # 4. Single GETs from the host: which requests does ELMAH log?
    say("### Single GETs from the host")
    experiments = []
    for state, target in EXPERIMENTS:
        c = names[state]
        before = entries(platform, c)
        status, _ = host_get(base[state] + target)
        added = delta(before, entries(platform, c))
        experiments.append(
            {"state": state, "path": target, "status": status, "entries_added": added}
        )
        say(
            f"  {state}: GET {target} -> {status}, entries added "
            f"{[(e['type'], e['status'], e['url'], e['method']) for e in added]}"
        )
    summary["experiments"] = experiments
    for e in experiments:
        listed = (
            e["state"] in ("classic-open", "mvc-open") and e["path"] == STATE_BY[e["state"]].wanted
        )
        if listed and e["entries_added"]:
            fail(f"{e['state']}: reading the list (GET {e['path']}) wrote {e['entries_added']}")
        if e["state"] == "classic-denied" and e["path"] == "/elmah.axd":
            if e["status"] != 403:
                fail(
                    f"classic-denied: GET /elmah.axd from the host gave {e['status']}, expected 403"
                )
            if e["entries_added"]:
                fail(f"classic-denied: the 403 wrote {e['entries_added']}")

    # 5. Full scans (the default profile on the one port), connect and then Nmap.
    engines = ["connect"] + (["nmap"] if shutil.which("nmap") else [])
    if len(engines) == 1:
        say("nmap is not on PATH: Nmap engine not run")
    summary["scans"] = {}
    for engine in engines:
        say(f"### Full scan, {engine} engine")
        marks = {s.name: len(access_log(platform, names[s.name])) for s in STATES}
        time.sleep(2)  # the log's clock has whole seconds: keep earlier requests out
        mark_time = datetime.now(UTC)
        snap = {s.name: entries(platform, names[s.name]) for s in STATES}
        scan_id, line, tail = scan(home, eid, "--engine", engine, "--ports", str(port))
        (out / f"scan-{engine}.txt").write_text(tail, encoding="utf-8")
        found = findings(home, eid, scan_id)
        doc = report(home, eid, scan_id, out / f"report-{engine}")
        per: dict[str, Any] = {}
        for s in STATES:
            ip = ips[s.name]
            mine = [f for f in found if f[0] == ip]
            elmah_found = [f for f in mine if f[2] == PLUGIN]
            added = delta(snap[s.name], entries(platform, names[s.name]))
            requests = since(access_log(platform, names[s.name]), marks[s.name], mark_time)
            ours = [r for r in requests if r["client"] not in ("127.0.0.1", "::1", ip)]
            methods = sorted({r["method"] for r in ours})
            unexpected = sorted(
                {
                    (r["method"], r["target"])
                    for r in ours
                    if elmah_unexpected(r["method"], r["target"])
                }
            )
            elmah_requests = sorted(
                {
                    (r["method"], r["target"], r["status"])
                    for r in ours
                    if "elmah" in r["target"].lower()
                }
            )
            severity = [
                (f["severity"], f["evidence"].get("summary", "")[:160])
                for f in doc.get("findings", [])
                if f["host"] == ip and f["plugin_id"] == PLUGIN
            ]
            per[s.name] = {
                "findings": [(f[2], f[3]) for f in mine],
                "elmah": severity,
                "entries_added": added,
                "requests": len(ours),
                "clients": sorted({r["client"] for r in ours}),
                "methods": methods,
                "elmah_requests": elmah_requests,
                "unexpected_elmah_requests": unexpected,
            }
            say(
                f"  {s.name}: elmah {severity}; {len(ours)} requests from {per[s.name]['clients']} "
                f"methods {methods}; ELMAH requests {elmah_requests}"
            )
            say(f"     entries added: {[brief(e) for e in added]}")
            if s.finding and not elmah_found:
                fail(f"{engine}: no {PLUGIN} finding on {s.name} ({ip})")
            if not s.finding and elmah_found:
                fail(f"{engine}: {PLUGIN} finding on the twin {s.name} ({ip})")
            if unexpected:
                fail(f"{engine}: {s.name} was asked for {unexpected}")
            if ("GET", s.wanted) not in {(r["method"], r["target"]) for r in ours}:
                fail(f"{engine}: {s.name} did not see GET {s.wanted} (positive control)")
            # IIS replaces ELMAH's 403 body with its own, so after a denied /elmah.axd the
            # check cannot tell ELMAH's refusal and asks /elmah too (decision log). Only a
            # list at /elmah.axd must end the check.
            listed = ("GET", "/elmah.axd", "200") in {
                (r["method"], r["target"], str(r["status"])) for r in ours
            }
            if (
                s.wanted == "/elmah.axd"
                and listed
                and ("GET", "/elmah") in {(r["method"], r["target"]) for r in ours}
            ):
                fail(f"{engine}: {s.name}: /elmah asked although /elmah.axd listed errors")
            if engine == "connect" and set(methods) - {"GET", "HEAD", "OPTIONS"}:
                fail(f"{engine}: {s.name} saw methods {methods}")
            for entry in added:
                if entry["type"].endswith("TestException"):
                    fail(f"{engine}: {s.name}: a TestException was logged: {entry}")
                if (
                    entry["url"].lower().startswith("/elmah")
                    and entry["status"] != 404
                    and s.name != "mvc-default"
                ):
                    fail(f"{engine}: {s.name}: an ELMAH request was logged as an error: {entry}")
        text = json.dumps(doc)
        positive = any(
            f["plugin_id"] == PLUGIN and f["host"] == ips["classic-open"]
            for f in doc.get("findings", [])
        )
        if not positive:
            fail(f"{engine}: positive control: no {PLUGIN} finding for classic-open in the report")
        elif CANARY in text:
            fail(
                f"{engine}: {CANARY} in the JSON report: "
                f"{sorted(set(re.findall(CANARY + r'[\w-]*', text)))}"
            )
        else:
            say(f"  {CANARY} absent from the JSON report (positive control present)")
        summary["scans"][engine] = {
            "scan": scan_id,
            "result": line,
            "per_state": per,
            "check_runs": check_runs(home, eid, scan_id),
        }

    # 6. Artifacts: error-log digests and parsed access logs.
    log_dir = out / "logs"
    log_dir.mkdir(exist_ok=True)
    for s in STATES:
        c = names[s.name]
        (log_dir / f"{s.name}-errors.json").write_text(
            json.dumps(entries(platform, c), indent=1), encoding="utf-8"
        )
        (log_dir / f"{s.name}-access.json").write_text(
            json.dumps(access_log(platform, c), indent=1), encoding="utf-8"
        )
        (log_dir / f"{s.name}-docker.txt").write_text(
            docker("logs", c, check=False), encoding="utf-8"
        )
    return finish(out, summary)


STATE_BY = {s.name: s for s in STATES}


def finish(out: Path, summary: dict[str, Any]) -> int:
    summary["failures"] = FAILURES
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(summary, indent=1, default=str), encoding="utf-8")
    say("")
    say("RESULT: " + ("FAILED: " + "; ".join(FAILURES) if FAILURES else "all checks passed"))
    (out / "summary.txt").write_text("\n".join(LOG_LINES) + "\n", encoding="utf-8")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with Path(step_summary).open("a", encoding="utf-8") as handle:
            handle.write("```\n" + "\n".join(LOG_LINES)[-60000:] + "\n```\n")
    return 1 if FAILURES else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("packages")
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("localscan")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("elmah")
    p.add_argument("--image", required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--platform", choices=("windows", "linux"), default="windows")
    p.add_argument("--keep", action="store_true", help="leave the containers running")
    args = parser.parse_args()
    if args.cmd == "packages":
        packages(args.out)
        return 0
    if args.cmd == "localscan":
        return localscan(args.port, args.out.resolve())
    platform = WINDOWS if args.platform == "windows" else LINUX
    return elmah(args.image, platform, args.out.resolve(), args.keep)


if __name__ == "__main__":
    sys.exit(main())
