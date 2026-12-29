"""A Prometheus server answers its HTTP API without authentication.

What is sent (all GET, no credentials, no body), in this order:

1. ``GET /api/v1/status/buildinfo``: identifies the server. 200 JSON with
   ``status == "success"`` and string ``version``, ``revision`` and
   ``goVersion`` in ``data`` (new in 2.14). With basic auth configured
   (``--web.config.file``), every path answers 401 ``Unauthorized`` with
   ``WWW-Authenticate: Basic`` (observed on 3.16.0; the research saw the same
   on 2.55.1): nothing more is sent.
2. ``GET /api/v1/status/flags``: the command-line flags as strings (new in
   2.2). It must hold ``config.file``, ``storage.tsdb.path``,
   ``web.enable-admin-api`` and ``web.enable-lifecycle``. This refuses the
   lookalikes the research ran: VictoriaMetrics answers buildinfo with only a
   version and flags with 400; Thanos query answers both, but its flags have
   none of those keys. Only five booleans are read: ``web.enable-admin-api``,
   ``web.enable-lifecycle``, agent mode, the remote-write receiver and the OTLP
   receiver. Agent mode is the ``agent`` flag on 3.x and ``agent`` in the
   comma-separated ``enable-feature`` on 2.x (2.55.1 with
   ``--enable-feature=agent`` has no ``agent`` key, observed); the 2.x features
   ``remote-write-receiver`` and ``otlp-write-receiver`` turn the receivers on
   like the 3.x flags ``web.enable-remote-write-receiver`` and
   ``web.enable-otlp-receiver``. Each is stored as ``true``, ``false`` or ``?``
   (any other value), never as the server's text. ``web.config.file`` says
   nothing about authentication (a TLS-only web configuration sets it, and with
   basic auth the flags are not readable at all).
3. ``GET /api/v1/targets?state=active`` (up to 4 MiB): the scrape targets.
   Only counts are kept: active targets, distinct scrape hosts, scrape pools.
4. ``GET /api/v1/status/config`` (up to 4 MiB): the loaded configuration as
   YAML. Typed secrets come back as ``<secret>`` (JSON-escaped as
   ``\\u003csecret\\u003e``); host names, user names and URLs are in clear.
   Only the length, the number of scrape jobs and the number of ``<secret>``
   placeholders are kept.

A body cut off at the limit still counts when it starts with the documented
shape (``{"status":"success","data":{"activeTargets":[`` or
``{"status":"success","data":{"yaml":"``); its counts are then "N or more".

Verdicts (one observation at most): identified and targets or configuration
readable is confirmed (5.3: Prometheus's security model presumes untrusted
users can reach the endpoint, and typed secrets are redacted). The flags
raise it through the observation's vector, built from three parts: the admin
API on (and not agent mode, where the admin routes answer "unavailable with
Prometheus Agent", observed on 3.16.0 and 2.55.1) sets I:H and A:H (delete
series, snapshots that fill the disk); the lifecycle API sets A:H (``/-/quit``
stops the server; ``/-/reload`` only re-reads the file on disk); a receiver on
sets I:L at least (anyone can push samples; the write routes have no
authentication of their own). So admin 9.4, lifecycle alone 8.2, a receiver
alone 6.5, lifecycle and a receiver 8.6. Those endpoints are never called: the
flags say they are enabled. Identified but targets and
configuration both refused (e.g. a proxy filtering paths) is probable. 401,
403 or no markers is nothing.

Route prefix: with ``--web.route-prefix=/x``, or ``--web.external-url`` with a
path and no ``--web.route-prefix=/``, the API moves under the prefix: the root
API paths answer 404 and ``GET /`` answers 302 with ``Location: /x``
(web/web.go: ``http.Redirect(w, r, o.RoutePrefix, http.StatusFound)``;
cmd/prometheus/main.go makes the prefix ``"/" + strings.Trim(prefix, "/")``,
so there is no trailing slash; observed on 3.16.0 and 2.55.1, also ``/a/b``).
Only when the root buildinfo answers 404, ``GET /`` is sent (1 KiB of body,
redirects not followed). Its answer names a prefix only when it is 301, 302,
303, 307 or 308 with exactly one ``Location`` that is a path of one to four
unreserved segments (letters, digits, ``.``, ``_``, ``~``, ``-``; not ``.`` or
``..``), with an optional trailing slash, no query or fragment, at most 100
characters, or an absolute URL with that path whose scheme and authority are
the service's own as the check addresses it (``http://<ip>:<port>``, the port
left out when it is the scheme's default, IPv6 in brackets; nginx's
``absolute_redirect`` makes a reverse proxy's redirect absolute). A prefix is
not used when the web stage's debug-endpoint rule refuses ``prefix + "/"`` or
``prefix + "/api/v1/status/buildinfo"`` (e.g. ``/actuator``, ``/debug/pprof``,
``/_profiler``, ``/env``), when a segment names a state-changing action by the
web stage's deny list (``/logout``, ``/logout.php``, ``/install.php``,
``/admin/reset``: on a PATH_INFO stack ``GET /logout.php/api/...`` runs the
script), or when it starts with one of Prometheus's own route trees (``/-/``,
``/debug/``, ``/api/v1/``). Then every request above is sent under the prefix,
and the prefixed buildinfo must identify Prometheus as above. Any other answer
to ``GET /`` ends the check: a service on 9090 that is not Prometheus costs at
most two more requests (``GET /`` and the prefixed buildinfo), three when the
prefixed buildinfo looks like Prometheus (Thanos: the flags then refuse it).
The evidence names the prefixed paths and how the prefix was
learned; the prefix keeps observations apart (``discriminator``; empty for the
root, so earlier findings keep their ids).

Why it is read-only: these four routes are registered with ``r.Get`` and only
return state (web/api/v1/api.go: serveBuildInfo, serveFlags, targets,
serveConfig). Never requested, at the root or under a discovered prefix:
``/-/quit``, ``/-/reload``, ``/api/v1/admin/*``, ``/debug/*`` (pprof), query endpoints,
``/api/v1/status/runtimeinfo`` (host name and working directory). HEAD is not
used: the API answers it 405 ``Allow: GET, OPTIONS``.

What is stored: version, revision (12 characters) and Go version (control
characters removed; a version that is empty after that is not identified),
the five booleans, status codes and counts. Never target names, URLs, labels, errors,
the YAML, paths or the flags map. A finding carries the version as
the component ``prometheus:prometheus``, so it is matched against known
vulnerabilities. That is NVD's CPE (CVE-2019-3826, CVE-2021-29622,
CVE-2026-42151 in the NVD feed of 2026-12-04), the spelling the GitHub CNA
(">= 2.23.0, < 2.27.1" in CVE-2021-29622) and VulnCheck (CVE-2026-119566) write,
and endoflife.date's identifier. Checked against the whole CVE List and an NVD
mirror of 2026-12-04 (decision log): the lab's 3.16.0 matches nothing.

Sources (read 2026-12-04, from github.com/prometheus): prometheus v3.16.0
web/api/v1/api.go, web/web.go, cmd/prometheus/main.go, docs/querying/api.md,
docs/command-line/prometheus.md, docs/configuration/https.md;
exporter-toolkit v0.20.0 web/handler.go; common v0.72.1 config/config.go;
docs docs/operating/security.md. Observed on prom/prometheus v3.16.0 (open
with admin and lifecycle flags, basic auth) in the lab and, by the research,
v2.55.1, agent mode, a TLS-only web configuration, VictoriaMetrics v1.157.0
and Thanos v0.42.5.

Covered without discovery: ``--web.external-url`` with a path together with
``--web.route-prefix=/`` (a reverse proxy that strips the path) keeps the API
at the root (observed on 3.16.0: buildinfo 200, ``GET /`` -> 302 to
``/<path>/query``).

Not covered: a prefixed server whose ``GET /`` does not redirect to the
prefix (e.g. a reverse proxy whose root answers 404, or a cross-origin
redirect); versions before 2.14 (no buildinfo); other ports than 9090
(including a reverse-proxy subpath on 80 or 443); Cortex, Mimir and other
API-compatible products were not run (the flag keys should refuse them).
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass

from sussus.plugins.api import (
    AppliesTo,
    Component,
    Confidence,
    HttpResponse,
    LocalizedText,
    NoResult,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
    debug_endpoint,
    denied_name,
    path_refusal,
)

BUILDINFO = "/api/v1/status/buildinfo"
FLAGS = "/api/v1/status/flags"
TARGETS = "/api/v1/targets?state=active"
CONFIG = "/api/v1/status/config"
BIG_BODY = 4 * 1024 * 1024
CPE = "prometheus:prometheus"
ROOT = "/"
ROOT_MAX_BODY = 1024
REDIRECTS = frozenset({301, 302, 303, 307, 308})
MAX_PREFIX = 100
# Prometheus's own route trees (web/web.go: /-/quit, /-/reload, /api/v1/admin/...,
# /debug/pprof/...): a real route prefix never starts there, and a prefix that did
# would put the next requests inside them.
RESERVED_PREFIXES = (("-",), ("debug",), ("api", "v1"))
# A root redirect's Location: an optional absolute origin, then 1-4 unreserved segments
# and an optional trailing slash. No userinfo, query, fragment, percent-escape or
# backslash can match; "." and ".." segments are refused separately.
_PREFIX_LOCATION = re.compile(
    r"(?:(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<authority>[^/?#\\]*))?"
    r"(?P<path>(?:/[A-Za-z0-9._~-]{1,40}){1,4})/?"
)
_AUTHORITY = re.compile(
    r"(?:\[(?P<v6>[0-9A-Fa-f:.]{2,45})\]|(?P<v4>[0-9.]{7,15}))(?::(?P<port>[0-9]{1,5}))?"
)

_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:{}/A:{}"
ADMIN_VECTOR = _VECTOR.format("H", "H")
LIFECYCLE_VECTOR = _VECTOR.format("N", "H")
RECEIVER_VECTOR = _VECTOR.format("L", "N")

REQUIRED_FLAGS = (
    "config.file",
    "storage.tsdb.path",
    "web.enable-admin-api",
    "web.enable-lifecycle",
)
# The booleans that are reported, in order, with the 2.x --enable-feature name that turns
# each on (None: no such feature). "agent" and the OTLP receiver flag are 3.x only.
REPORTED_FLAGS = (
    ("web.enable-admin-api", None),
    ("web.enable-lifecycle", None),
    ("agent", "agent"),
    ("web.enable-remote-write-receiver", "remote-write-receiver"),
    ("web.enable-otlp-receiver", "otlp-write-receiver"),
)
TARGETS_PREFIX = b'{"status":"success","data":{"activeTargets":['
CONFIG_PREFIX = b'{"status":"success","data":{"yaml":"'
# A key, never string content: a quote inside a JSON string is escaped.
_SCRAPE_URL_KEY = b'"scrapeUrl":"'
# "(?:-[ \t]*)?", not "-?[ \t]*": two adjacent blank runs backtrack quadratically on a
# long line of blanks, and the body can be 4 MiB.
_JOB = re.compile(r"^[ \t]*(?:-[ \t]*)?job_name:[ \t]", re.M)
_JOB_ESCAPED = re.compile(rb"\\n[ \t]*(?:-[ \t]*)?job_name:[ \t]")
_SECRET_ESCAPED = re.compile(rb"\\u003csecret\\u003e|<secret>")


@dataclass(frozen=True, slots=True)
class BuildInfo:
    version: str
    revision: str
    go_version: str


@dataclass(frozen=True, slots=True)
class Targets:
    active: int
    hosts: int | None  # None when the body was cut off
    pools: int | None
    truncated: bool


@dataclass(frozen=True, slots=True)
class Config:
    length: int  # bytes of YAML, or of the cut-off answer
    jobs: int
    secrets: int
    truncated: bool


def _json(body: bytes) -> object:
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None


def _success_data(body: bytes) -> dict[str, object] | None:
    data = _json(body)
    if not isinstance(data, dict) or data.get("status") != "success":
        return None
    inner = data.get("data")
    return inner if isinstance(inner, dict) else None


def _clean(text: str, limit: int = 40) -> str:
    return "".join(c for c in text[:limit] if c.isprintable())


def build_info(body: bytes) -> BuildInfo | None:
    """The build information of a Prometheus buildinfo answer, or None if it is not one."""
    data = _success_data(body)
    if data is None:
        return None
    version, revision, go = data.get("version"), data.get("revision"), data.get("goVersion")
    if not isinstance(version, str) or not isinstance(revision, str) or not isinstance(go, str):
        return None
    clean = _clean(version).strip()
    if not clean:
        return None
    return BuildInfo(clean, _clean(revision, 12), _clean(go))


def server_flags(body: bytes) -> dict[str, str] | None:
    """The reported booleans of a Prometheus server's flags answer, or None.

    None unless every key Prometheus always has is present as a string (Thanos
    and VictoriaMetrics answer differently). Each value is "true", "false" or
    "?"; a boolean is left out when neither its flag nor ``enable-feature`` is
    there to say.
    """
    data = _success_data(body)
    if data is None or not all(isinstance(data.get(key), str) for key in REQUIRED_FLAGS):
        return None
    features_value = data.get("enable-feature")
    features: set[str] | None = None
    if isinstance(features_value, str):
        features = {part.strip() for part in features_value.split(",")}
    result: dict[str, str] = {}
    for key, feature in REPORTED_FLAGS:
        value = data.get(key)
        if feature is not None and features is not None and feature in features:
            result[key] = "true"
        elif isinstance(value, str):
            result[key] = value if value in ("true", "false") else "?"
        elif feature is not None and features is not None and key == "agent":
            result[key] = "false"  # 2.x: agent mode only through enable-feature
    return result


_URL_HOST = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/@?#]*@)?(\[[^\]/]*\]|[^:/?#]*)")


def _url_host(url: str) -> str | None:
    """The host of a scrape URL ("[::1]" kept in brackets), lower-cased; None if none."""
    match = _URL_HOST.match(url)
    return match[1].lower() if match and match[1] else None


def active_targets(response: HttpResponse) -> Targets | None:
    """Counts from a targets answer, or None if it is not 200 with the documented shape."""
    if response.status != 200:
        return None
    if response.truncated:
        if not response.body.startswith(TARGETS_PREFIX):
            return None
        return Targets(response.body.count(_SCRAPE_URL_KEY), None, None, True)
    data = _success_data(response.body)
    targets = data.get("activeTargets") if data is not None else None
    if not isinstance(targets, list):
        return None
    hosts: set[str] = set()
    pools: set[str] = set()
    for target in targets:
        if not isinstance(target, dict):
            continue
        url, pool = target.get("scrapeUrl"), target.get("scrapePool")
        host = _url_host(url) if isinstance(url, str) else None
        if host:
            hosts.add(host)
        if isinstance(pool, str):
            pools.add(pool)
    return Targets(len(targets), len(hosts), len(pools), False)


def loaded_config(response: HttpResponse) -> Config | None:
    """Counts from a configuration answer, or None if it is not 200 with the documented shape."""
    if response.status != 200:
        return None
    body = response.body
    if response.truncated:
        if not body.startswith(CONFIG_PREFIX):
            return None
        rest = body[len(CONFIG_PREFIX) :]
        # A job always follows a newline (scrape_configs: comes first).
        jobs = len(_JOB_ESCAPED.findall(rest))
        return Config(len(body), jobs, len(_SECRET_ESCAPED.findall(rest)), True)
    data = _success_data(body)
    yaml = data.get("yaml") if data is not None else None
    if not isinstance(yaml, str):
        return None
    return Config(len(yaml.encode("utf-8")), len(_JOB.findall(yaml)), yaml.count("<secret>"), False)


def _n(count: int | None, noun: str, *, more: bool = False) -> str:
    """ "3 scrape jobs", "1 scrape job", "2 or more scrape jobs"."""
    if more:
        return f"{count} or more {noun}s"
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _same_origin(
    scheme: str, authority: str, *, tls: bool, address: str, port: int, site: str = ""
) -> bool:
    """Whether an absolute Location's scheme and authority are the service's own, as
    ``ctx.http`` addresses it: the IP literal (IPv6 in brackets), or the ``site`` asked by
    name, and the port, which may be left out only when it is the scheme's default."""
    own_scheme = "https" if tls else "http"
    if scheme.lower() != own_scheme:
        return False
    if site:
        default = [site] if port == (443 if tls else 80) else []
        return authority.lower() in (f"{site}:{port}", *default)
    match = _AUTHORITY.fullmatch(authority)
    if match is None:
        return False
    host = match["v6"] if ":" in address else match["v4"]
    if host is None:
        return False
    try:
        if ipaddress.ip_address(host) != ipaddress.ip_address(address):
            return False
    except ValueError:
        return False
    if match["port"] is None:
        return port == (443 if tls else 80)
    return match["port"] == str(port)


def route_prefix(
    status: int, locations: list[str], *, tls: bool, address: str, port: int, site: str = ""
) -> str | None:
    """The route prefix a root redirect names (``/prom``), or None.

    Only a redirect status with exactly one short same-origin Location of plain
    path segments counts, and only a prefix that the debug-endpoint rule lets
    through, that names no state-changing action (the web stage's deny list:
    ``/logout``, ``/install.php``) and that is not one of Prometheus's own route
    trees (``RESERVED_PREFIXES``).
    """
    if status not in REDIRECTS or len(locations) != 1:
        return None
    match = _PREFIX_LOCATION.fullmatch(locations[0])
    if match is None:
        return None
    if match["scheme"] is not None and not _same_origin(
        match["scheme"], match["authority"], tls=tls, address=address, port=port, site=site
    ):
        return None
    prefix = match["path"]
    segments = prefix.split("/")[1:]
    if len(prefix) > MAX_PREFIX or any(seg in (".", "..") for seg in segments):
        return None
    if debug_endpoint(prefix + "/") or debug_endpoint(prefix + BUILDINFO):
        return None
    if any(denied_name(seg) for seg in segments):
        return None  # GET /logout.php/api/... runs logout.php on a PATH_INFO stack
    lowered = tuple(seg.lower() for seg in segments)
    if any(lowered[: len(tree)] == tree for tree in RESERVED_PREFIXES):
        return None
    return prefix


def _targets_line(path: str, response: HttpResponse, targets: Targets | None) -> str:
    line = f"GET {path}: HTTP {response.status}"
    if targets is None:
        return line
    if targets.truncated:
        return (
            f"{line}, cut off after {len(response.body)} bytes: "
            f"{_n(targets.active, 'active target', more=True)} (names withheld)"
        )
    return (
        f"{line}, {_n(targets.active, 'active target')}, {_n(targets.hosts, 'distinct host')}, "
        f"{_n(targets.pools, 'scrape pool')} (names withheld)"
    )


def _config_line(path: str, response: HttpResponse, config: Config | None) -> str:
    line = f"GET {path}: HTTP {response.status}"
    if config is None:
        return line
    if config.truncated:
        size = f"cut off after {config.length} bytes"
    else:
        size = f"{config.length} bytes of YAML"
    more = config.truncated
    return (
        f"{line}, {size}, {_n(config.jobs, 'scrape job', more=more)}, "
        f"{_n(config.secrets, '<secret> placeholder', more=more)} (contents withheld)"
    )


def _readable(targets: Targets | None, config: Config | None) -> str:
    """What was readable, with the verb: "... were readable" or "... was readable"."""
    parts = []
    if targets is not None:
        hosts = "" if targets.hosts is None else f" on {_n(targets.hosts, 'host')}"
        active = _n(targets.active, "active target", more=targets.truncated)
        parts.append(f"the scrape targets ({active}{hosts})")
    if config is not None:
        jobs = _n(config.jobs, "scrape job", more=config.truncated)
        secrets = _n(config.secrets, "secret", more=config.truncated)
        parts.append(f"the loaded configuration ({jobs}, {secrets} shown as <secret>)")
    verb = "was" if targets is None else "were"  # the targets phrase is plural
    return " and ".join(parts) + f" {verb} readable"


def escalation(flags: dict[str, str], flags_path: str = FLAGS) -> tuple[str, list[str]]:
    """The observation's CVSS vector ("" for the plugin's own) and sentences about the flags
    (read from ``flags_path``, which carries the route prefix)."""
    admin = flags.get("web.enable-admin-api") == "true"
    lifecycle = flags.get("web.enable-lifecycle") == "true"
    agent = flags.get("agent") == "true"
    receiver = (
        flags.get("web.enable-remote-write-receiver") == "true"
        or flags.get("web.enable-otlp-receiver") == "true"
    )
    notes: list[str] = []
    vector = ""
    if agent:
        notes.append(
            "It runs in agent mode: it keeps no queryable time series and does not serve the "
            "admin API."
        )
    if admin and not agent:
        vector = ADMIN_VECTOR
        notes.append(
            "Its flags show the admin API is enabled (--web.enable-admin-api): anyone who "
            "reaches it can delete series and create snapshots that fill the disk."
        )
    if lifecycle:
        lead = (
            "The lifecycle API is enabled too"
            if vector
            else "Its flags show the lifecycle API is enabled"
        )
        vector = vector or LIFECYCLE_VECTOR
        notes.append(
            f"{lead} (--web.enable-lifecycle): anyone who reaches it can stop the server "
            "with /-/quit."
        )
    if flags.get("web.enable-remote-write-receiver") == "true":
        notes.append("The remote-write receiver is on: anyone can push samples into it.")
    if flags.get("web.enable-otlp-receiver") == "true":
        notes.append("The OTLP receiver is on: anyone can push metrics into it.")
    if (admin and not agent) or lifecycle or receiver:
        notes.append(f"This was read from {flags_path}; those endpoints were not called.")
    if receiver:
        integrity = "H" if admin and not agent else "L"
        availability = "H" if (admin and not agent) or lifecycle else "N"
        vector = _VECTOR.format(integrity, availability)
    return vector, notes


class PrometheusNoAuth(Plugin):
    meta = PluginMeta(
        id="prometheus-no-auth",
        name="Prometheus answers its API without authentication",
        category="service",
        severity=Severity.MEDIUM,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        cwe=("CWE-306", "CWE-200"),
        description=(
            "The Prometheus HTTP API answers without credentials. Anyone who can reach it can "
            "read the loaded configuration (typed secrets are shown as <secret>, but internal "
            "host names, user names, URLs and anything kept outside secret fields are in "
            "clear), the scrape targets (the internal topology) and build details, and, unless "
            "it runs in agent mode, query every stored time series and run expensive queries. "
            "With --web.enable-admin-api anyone can also delete series and create snapshots; "
            "with --web.enable-lifecycle anyone can stop the server. Prometheus presumes that "
            "untrusted users can reach this endpoint, so only its network position or an "
            "authentication layer protects it."
        ),
        remediation=(
            "Enable authentication: start Prometheus with --web.config.file pointing at a web "
            "configuration with basic_auth_users (bcrypt hashes) and tls_server_config (basic "
            "auth without TLS sends the password in clear), or put an authenticating reverse "
            "proxy in front and bind Prometheus to an internal address (--web.listen-address). "
            "Keep --web.enable-admin-api and --web.enable-lifecycle off unless they are needed, "
            "restrict --web.cors.origin (default '.*'), allow TCP 9090 only from the hosts that "
            "query it (Grafana, Alertmanager, federation), and keep credentials in secret "
            "fields or *_file options, never in URLs or labels."
        ),
        references=(
            "https://github.com/prometheus/docs/blob/main/docs/operating/security.md",
            "https://github.com/prometheus/prometheus/blob/v3.16.0/docs/querying/api.md",
            "https://github.com/prometheus/prometheus/blob/v3.16.0/docs/configuration/https.md",
            "https://github.com/prometheus/prometheus/blob/v3.16.0/docs/command-line/prometheus.md",
        ),
        applies_to=AppliesTo(ports=(9090,)),
        translations={
            "nb": LocalizedText(
                name="Prometheus svarer på API-et sitt uten autentisering",
                description=(
                    "HTTP-API-et til Prometheus svarer uten påloggingsinformasjon. Alle som kan "
                    "nå det, kan lese den innlastede konfigurasjonen (verdier i hemmelighetsfelt "
                    "vises som <secret>, men interne vertsnavn, brukernavn, URL-er og alt som "
                    "ligger utenfor hemmelighetsfelt, står i klartekst), scrape-målene (den "
                    "interne topologien) og byggedetaljer, og, hvis den ikke kjører i agent-modus, "
                    "spørre mot alle lagrede tidsserier og kjøre tunge spørringer. Med "
                    "--web.enable-admin-api kan alle også slette serier og lage snapshots; med "
                    "--web.enable-lifecycle kan alle stoppe serveren. Prometheus forutsetter at "
                    "ikke-klarerte brukere kan nå dette endepunktet, så bare plasseringen i "
                    "nettverket eller et autentiseringslag beskytter det."
                ),
                remediation=(
                    "Slå på autentisering: start Prometheus med --web.config.file som peker på "
                    "en web-konfigurasjon med basic_auth_users (bcrypt-hasher) og "
                    "tls_server_config (basic auth uten TLS sender passordet i klartekst), eller "
                    "sett en omvendt proxy med autentisering foran og bind Prometheus til en "
                    "intern adresse (--web.listen-address). La --web.enable-admin-api og "
                    "--web.enable-lifecycle være av hvis de ikke trengs, begrens "
                    "--web.cors.origin (standard '.*'), tillat TCP 9090 bare fra vertene som "
                    "spør mot den (Grafana, Alertmanager, føderering), og hold "
                    "påloggingsinformasjon i hemmelighetsfelt eller *_file-valg, aldri i URL-er "
                    "eller etiketter."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        sent = [BUILDINFO]
        learned: list[str] = []  # how the prefix was learned, for the excerpt
        prefix = ""
        build = await ctx.http("GET", BUILDINFO)
        if build.status == 404:
            # Maybe a route prefix: Prometheus redirects / to it (see the docstring).
            root = await ctx.http("GET", ROOT, max_body=ROOT_MAX_BODY)
            sent.append(ROOT)
            locations = root.header_values("location")
            named = route_prefix(
                root.status,
                locations,
                tls=ctx.service.tls,
                address=ctx.address,
                port=ctx.service.port,
                site=ctx.site,
            )
            if named is None:
                return []  # not a redirect to a usable prefix
            if path_refusal(ctx, named + BUILDINFO) == "excluded":
                raise NoResult(f"GET {ROOT} redirects to {named}, which the engagement excludes")
            prefix = named
            learned.append(
                f"GET {BUILDINFO}: HTTP 404; GET {ROOT} -> {root.status} Location: {locations[0]}"
            )
            sent.append(prefix + BUILDINFO)
            build = await ctx.http("GET", prefix + BUILDINFO)
        info = build_info(build.body) if build.status == 200 else None
        if info is None:
            return []  # 401 with basic auth, a front proxy, or not Prometheus
        flags_path, targets_path, config_path = (prefix + p for p in (FLAGS, TARGETS, CONFIG))
        sent += [flags_path, targets_path, config_path]
        flags_response = await ctx.http("GET", flags_path)
        flags = server_flags(flags_response.body) if flags_response.status == 200 else None
        if flags is None:
            return []  # not a Prometheus server (Thanos, VictoriaMetrics, ...)
        targets_response = await ctx.http("GET", targets_path, max_body=BIG_BODY)
        targets = active_targets(targets_response)
        config_response = await ctx.http("GET", config_path, max_body=BIG_BODY)
        config = loaded_config(config_response)

        flag_text = ", ".join(f"{key}={value}" for key, value in flags.items())
        excerpt = "\n".join(
            (
                *learned,
                f"version: {info.version} (revision {info.revision}, {info.go_version})",
                f"flags: {flag_text}",
                _targets_line(targets_path, targets_response, targets),
                _config_line(config_path, config_response, config),
            )
        )
        component = Component(
            "cpe", CPE, info.version, prefix + BUILDINFO, display_name="Prometheus"
        )
        request = "; ".join(f"GET {path}" for path in sent)
        node = f"Prometheus {info.version}"
        if prefix:
            node += f" under the route prefix {prefix}"
        if targets is None and config is None:
            return [
                Observation(
                    summary=(
                        f"{node} returned its build information and flags without credentials, "
                        f"but the targets ({targets_response.status}) and configuration "
                        f"({config_response.status}) answers were not readable."
                    ),
                    excerpt=excerpt,
                    request=request,
                    confidence=Confidence.PROBABLE,
                    component=component,
                    discriminator=prefix,
                )
            ]
        vector, notes = escalation(flags, flags_path)
        readable = _readable(targets, config)
        summary = " ".join([f"{node} answered its API without credentials: {readable}.", *notes])
        return [
            Observation(
                summary=summary,
                excerpt=excerpt,
                request=request,
                confidence=Confidence.CONFIRMED,
                redacted=True,
                component=component,
                cvss_v31=vector,
                discriminator=prefix,
            )
        ]


PLUGIN = PrometheusNoAuth()
