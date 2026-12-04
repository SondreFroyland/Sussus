"""HashiCorp Consul answers its HTTP API without an ACL token.

What is sent (all GET, no token, no body):

- ``GET /v1/agent/self`` (up to 1 MiB; 12-19 KB were seen on near-empty
  agents): the agent's configuration. ``Config.Version`` and ``Config.Server``
  are the stable part; ``DebugConfig`` is the full runtime configuration, with
  ``ACLsEnabled``, ``ACLResolverSettings.ACLDefaultPolicy`` (a top-level
  ``ACLDefaultPolicy`` in 1.9 and older), ``EnableRemoteScriptChecks`` and
  ``AllowWriteHTTPFrom``. ``Stats.consul.acl`` says "disabled", "enabled" or
  (1.4 to about 1.10) "legacy". Before 1.4 there is no ``ACLsEnabled``: ACLs
  are on exactly when ``DebugConfig.ACLDatacenter`` is not empty (later
  versions keep that field, a dev agent sets it with ACLs off, so
  ``ACLsEnabled`` wins when present). Dev agents pretty-print. With ACLs on
  and nothing granted, the answer is 403 text/plain "Permission denied..."
  (1.9: just "Permission denied").
- ``GET /v1/catalog/services``: the service names the anonymous token may see.
  ACLs filter this list, they do not refuse it: ``{}`` under ACLs means
  filtered (a working cluster always has the servers' own ``consul`` service).
- ``GET /v1/kv/?keys&separator=/``: only the top-level KV prefixes, names
  only (``keys``); never a request that returns values. The root of the store
  answers ``[]``, not 404, when nothing is visible.
- ``GET /v1/agent/members`` (up to 1 MiB), only from an agent with ACLs off
  that is not a server: the LAN members' serf tags. Servers carry ``role``
  "consul" and ``acls`` "1" or "0" (server_serf.go, ACLModeEnabled and
  ACLModeDisabled), which says whether the servers behind this agent enforce
  ACLs. Only those two tags are read; names and addresses are not kept.

Identifying Consul: any ``X-Consul-*`` response header (every /v1 answer has
``X-Consul-Default-Acl-Policy`` from 1.9.0; catalog and KV answers carry
``X-Consul-Index`` in every version), or the agent/self JSON shape
(``Config.Version`` and ``DebugConfig`` or ``Stats.consul``). A 403 from a
front proxy without any ``X-Consul-*`` header is nothing. The default-policy
header is "allow" when ACLs are off too, and "deny" can sit in front of an
anonymous token that reads everything, so the header alone decides nothing.

Verdicts: ACLs off on a server agent, or on a client agent whose servers all
report ``acls`` "0": critical. If ``EnableRemoteScriptChecks`` is on and
``AllowWriteHTTPFrom`` empty, the agent runs the configuration Consul logs as
DANGEROUS (anyone who can reach the API can register a check that runs a
command); a non-empty ``AllowWriteHTTPFrom`` limits writes to those networks,
which the scanner cannot see from outside, so an agent whose reads are confirmed
(a server, or a client of acls=0 servers) is scored on its reads only (7.5).
A client agent with ACLs off forwards catalog and KV requests to its servers,
and when they enforce ACLs it shows what they let the anonymous token see (seen
with 1.22.7: a DNS-style read policy shows the ``consul`` service, and KV
writes through the client are refused). So the visible ``consul`` service proves
nothing about the cluster. Such a client is reported with remote script checks
on (the local agent registers checks without ACLs: critical; probable critical
when ``AllowWriteHTTPFrom`` is non-empty, since it has no confirmed reads to
score and the write was not tried), or with KV prefixes listed (7.5, as on a
server with default deny); its other local endpoints are not reported. When the
member list does not say what the servers do, a visible ``consul`` service or KV
listing is probable critical.
ACLs on: the default policy "allow" with something readable is critical
(``Stats``/``ACLDatacenter`` alone can say "on" in old versions), except on a
client agent: there the policy is the client's own and covers only its local
API, while the servers decide over the cluster data (seen with 1.22.7: a client
with default allow joined to deny servers refused anonymous KV writes). Such a
client is treated like one without ACLs: probable critical with remote script
checks (not tried), 7.5 with KV prefixes listed, otherwise nothing. "deny"
with agent/self or KV readable for the anonymous token is 7.5
(confidentiality: writes are not tried). A visible catalog alone is not
reported: anonymous ``service:read``/``node:read`` is often granted on
purpose so that DNS works.

Why it is read-only: agent/self, agent/members, catalog/services and KV keys
listing only read state (agent_endpoint.go AgentSelf and AgentMembers,
catalog_endpoint.go, kvs_endpoint.go ListKeys). HEAD is not used (agent/self
answers 405).

What is stored: the version, server or client, the ACL state and default
policy, the script-check booleans, the number of ``AllowWriteHTTPFrom``
networks, status codes, the servers' ACL tag, and counts of services, KV
prefixes and servers. Never service names, KV names (not even hashed: they are
short and guessable, and every catalog has ``consul``), node names, datacenter,
addresses, node IDs, CIDRs or tokens. agent/self masks fields whose name
contains key/token/secret as "hidden", but service meta and check headers come
back verbatim, so nothing else from it is kept.

CVE matching: a finding with agent/self carries the version as the component
``hashicorp:consul`` (NVD's CPE, e.g. CVE-2022-29153; the HashiCorp CNA writes
"HashiCorp"/"Consul", the same name). ``Config.Version`` is
``VersionWithMetadata()`` from 1.12.1 (agent/agent_endpoint.go: "We expect the ent
version to be part of the reported version string"): Enterprise builds set the
metadata to "ent" or "ent.<...>" (version/version.go, IsEnterprise), so
1.15.2+ent is matched as 1.15.2 with the edition "enterprise", a version without
metadata as "community" (NVD lists some versions for one edition only), and
other metadata with the edition unknown. Older Enterprise agents said "+ent"
too: the fix (commit 346b68a4, PR 12961, release note "api: agent/self now
returns version with +ent suffix for Enterprise Consul") says tools "expect
something like 1.12.0+ent for enterprise and simply 1.12.0 for OSS. This was
accidentally broken during the runup to 1.12.x", and Nomad 1.2.0 (before Consul
1.12.0) tells Enterprise from the "ent" metadata of this field
(command/agent/consul/self.go ``SKU``). So only a plain 1.12.0 (and its
pre-releases) has the edition unknown, and Enterprise-only CVEs stay
conditional matches there; a plain version that does not parse is unknown too.
Not verified: the OSS tree cannot show what Enterprise 1.10.x and 1.11.x patch
releases built after May 2022 report.
A hardened agent (no finding) is not matched, and ``sussus diff`` keeps the older
scan's matches "not re-tested" then (rule 6 in ``report/diff.py``).

Sources (read 2026-12-04): hashicorp/consul v1.22.7 agent/http.go,
agent/acl_endpoint.go, agent/agent_endpoint.go, agent/config/runtime.go and
builder.go (validateRemoteScriptsChecks, the DANGEROUS warning),
agent/consul/rpc.go, kvs_endpoint.go, catalog_endpoint.go, acl.go,
server_serf.go and client_serf.go, agent/metadata/server.go (TagACLs),
agent/structs/acl.go (ACLMode);
hashicorp/web-unified-docs consul v1.22.x api-docs/agent, catalog, kv,
api-structure, acl/tokens and configuration-file/general.mdx and acl.mdx.
Observed in hashicorp/consul 1.22.7 (lab/infra/consul; also as client agents
and with other ACL settings), 1.15.10 (research only), 1.9.17, 1.8.19 and
consul 1.3.1 (dev mode and legacy ACLs).

Not covered: Consul on other ports than 8500/8501; an agent/self answer over
1 MiB (reported as probable); Enterprise namespaces and
partitions; whether the anonymous token may write (nothing is written, no
check is registered); a client agent's own unprotected endpoints when remote
script checks are off; a client agent with ACLs on and default allow whose
servers have ACLs off (its member list is not read).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass

from sussus.plugins.api import (
    AppliesTo,
    Component,
    Confidence,
    HttpResponse,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
)

AGENT_SELF = "/v1/agent/self"
CPE = "hashicorp:consul"  # NVD's spelling (CVE-2021-41803, CVE-2022-29153, CVE-2024-10005)
CATALOG = "/v1/catalog/services"
KV_PREFIXES = "/v1/kv/?keys&separator=/"
MEMBERS = "/v1/agent/members"
MAX_SELF = 1024 * 1024
MAX_LIST = 256 * 1024
OPEN = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
READ = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
POLICIES = ("allow", "deny")
# A complete JSON string, and whether an object value list follows it (a catalog key).
# Dev agents pretty-print their answers, hence the optional whitespace.
_STRING = re.compile(rb'"((?:[^"\\]|\\.)*)"(\s*:\s*\[)?')
_SELF_START = re.compile(rb'\{\s*"Config"\s*:\s*\{')
_OBJECT_START = re.compile(rb'\{\s*"')
_LIST_START = re.compile(rb'\[\s*"')
_RELEASE = re.compile(r"(\d+)\.(\d+)\.(\d+)(?![\d.])")


@dataclass(frozen=True, slots=True)
class Agent:
    """What ``/v1/agent/self`` says about the agent."""

    version: str
    server: bool | None
    acls: bool | None  # None: the answer does not say
    policy: str | None  # "allow" / "deny" from the configuration
    remote_scripts: bool
    write_from: int  # networks in allow_write_http_from


def _json(body: bytes) -> object:
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None


def _printable(text: str, limit: int = 40) -> str:
    return "".join(c for c in text if c.isprintable())[:limit]


def _acls(debug: dict[str, object], stats: dict[str, object]) -> bool | None:
    enabled = debug.get("ACLsEnabled")
    if isinstance(enabled, bool):
        return enabled
    datacenter = debug.get("ACLDatacenter")
    if "ACLsEnabled" not in debug and isinstance(datacenter, str):
        return datacenter != ""  # before 1.4: ACLs are on when acl_datacenter is set
    state = stats.get("acl")
    if state == "disabled":
        return False
    if state in ("enabled", "legacy"):
        return True
    return None


def component(version: str) -> Component | None:
    """``Config.Version`` for CVE matching: build metadata split off, its edition kept."""
    release, plus, metadata = version.partition("+")
    if not release:
        return None
    if plus:
        edition = "enterprise" if metadata.startswith("ent") else ""
    else:
        # Only 1.12.0 Enterprise lost its "+ent" (commit 346b68a4, fixed in 1.12.1).
        numbers = _RELEASE.match(release)
        broken = numbers is None or tuple(map(int, numbers.groups())) == (1, 12, 0)
        edition = "" if broken else "community"
    name = "Consul Enterprise" if edition == "enterprise" else "Consul"
    return Component("cpe", CPE, release, AGENT_SELF, edition=edition, display_name=name)


def agent_info(body: bytes) -> Agent | None:
    """The agent's version and security settings, or None if ``body`` is not agent/self."""
    data = _json(body)
    config = data.get("Config") if isinstance(data, dict) else None
    if not isinstance(data, dict) or not isinstance(config, dict):
        return None
    version = config.get("Version")
    debug = data.get("DebugConfig")
    stats = data.get("Stats")
    consul = stats.get("consul") if isinstance(stats, dict) else None
    if not isinstance(version, str) or not (isinstance(debug, dict) or isinstance(consul, dict)):
        return None
    debug = debug if isinstance(debug, dict) else {}
    consul = consul if isinstance(consul, dict) else {}
    server = config.get("Server")
    if not isinstance(server, bool):
        mode = debug.get("ServerMode")
        server = mode if isinstance(mode, bool) else None
    resolver = debug.get("ACLResolverSettings")
    policy = resolver.get("ACLDefaultPolicy") if isinstance(resolver, dict) else None
    if policy is None:
        policy = debug.get("ACLDefaultPolicy")
    write_from = debug.get("AllowWriteHTTPFrom")
    return Agent(
        version=_printable(version),
        server=server,
        acls=_acls(debug, consul),
        policy=policy if policy in POLICIES else None,
        remote_scripts=debug.get("EnableRemoteScriptChecks") is True,
        write_from=len(write_from) if isinstance(write_from, list) else 0,
    )


@dataclass(frozen=True, slots=True)
class Listing:
    """Names from a catalog or KV answer; ``more`` when the body was cut off."""

    names: list[str]
    more: bool = False

    def describe(self, one: str, many: str) -> str:
        if self.more:
            return f"{len(self.names)} or more {many}"
        return _plural(len(self.names), one, many)


def _plural(count: int, one: str, many: str) -> str:
    """``1 server``, ``2 servers``."""
    return f"{count} {one if count == 1 else many}"


def _strings(body: bytes) -> Iterator[re.Match[bytes]]:
    """The complete JSON strings of ``body`` in order, up to the first unterminated one.

    Only the cut-off tail can hold an unterminated string, so stopping there keeps
    the scan linear: ``finditer`` would retry from every quote of a hostile body.
    """
    pos = 0
    while (start := body.find(b'"', pos)) != -1:
        match = _STRING.match(body, start)
        if match is None:
            return
        yield match
        pos = match.end()


def _unescape(raw: bytes) -> str:
    """A string captured by ``_STRING``, decoded as the complete-body path would."""
    try:
        value = json.loads(b'"' + raw + b'"')
    except ValueError:
        return raw.decode("utf-8", "replace")
    return value if isinstance(value, str) else raw.decode("utf-8", "replace")


def service_names(body: bytes, *, truncated: bool) -> Listing | None:
    """The service names of a catalog answer, or None if it is not one.

    A cut-off body gives the names whose tag list had started.
    """
    if truncated:
        if not _OBJECT_START.match(body):
            return None
        found = [m.group(1) for m in _strings(body) if m.group(2)]
        return Listing([_unescape(n) for n in found], more=True)
    data = _json(body)
    if not isinstance(data, dict) or not all(isinstance(v, list) for v in data.values()):
        return None
    return Listing(list(data))


def kv_names(body: bytes, *, truncated: bool) -> Listing | None:
    """The names of a KV keys listing, or None if it is not one.

    A cut-off body gives the names that are complete.
    """
    if truncated:
        if not _LIST_START.match(body):
            return None
        found = [m.group(1) for m in _strings(body)]
        return Listing([_unescape(n) for n in found], more=True)
    data = _json(body)
    if not isinstance(data, list) or not all(isinstance(n, str) for n in data):
        return None
    return Listing(data)


def consul_header(response: HttpResponse) -> bool:
    """True when the answer carries any ``X-Consul-*`` header."""
    return any(name.lower().startswith("x-consul-") for name, _ in response.headers)


@dataclass(frozen=True, slots=True)
class Servers:
    """What the servers' serf tags in ``/v1/agent/members`` say about their ACLs."""

    count: int
    acls: bool | None  # True: a server enforces ACLs; False: none does; None: unknown


def server_acls(body: bytes) -> Servers | None:
    """The servers' ``acls`` tags of a LAN member list, or None if ``body`` is not one.

    Servers carry ``role`` "consul" and ``acls`` "1" (enabled) or "0" (disabled);
    names, addresses and the other tags are not read.
    """
    data = _json(body)
    if not isinstance(data, list):
        return None
    modes = []
    for member in data:
        tags = member.get("Tags") if isinstance(member, dict) else None
        if isinstance(tags, dict) and tags.get("role") == "consul":
            modes.append(tags.get("acls"))
    acls: bool | None = None
    if "1" in modes:
        acls = True
    elif modes and all(mode == "0" for mode in modes):
        acls = False
    return Servers(len(modes), acls)


def _role(agent: Agent) -> str:
    if agent.server is None:
        return "agent"
    return "server agent" if agent.server else "client agent"


@dataclass(frozen=True, slots=True)
class Lists:
    """The catalog and KV answers and what they listed."""

    catalog: HttpResponse
    services: Listing | None
    kv: HttpResponse
    prefixes: Listing | None

    def seen(self) -> str:
        if self.services is not None:
            left = f"the catalog listed {self.services.describe('service', 'services')}"
        else:
            left = f"the catalog answered {self.catalog.status}"
        if self.prefixes is not None:
            one, many = "top-level prefix", "top-level prefixes"
            right = f"the KV listing showed {self.prefixes.describe(one, many)}"
        else:
            right = f"the KV listing answered {self.kv.status}"
        return f"{left} and {right}"


def _scripts(agent: Agent) -> str:
    if agent.remote_scripts and not agent.write_from:
        return (
            " Remote script checks are enabled without allow_write_http_from, the configuration "
            "Consul itself logs as DANGEROUS: anyone who can reach the API can register a health "
            "check that runs a command on the agent's host (not tried)."
        )
    if agent.remote_scripts:
        return " Remote script checks are enabled too; registering one is such a write."
    return ""


def _networks(agent: Agent) -> str:
    return _plural(agent.write_from, "network", "networks")


def _open_summary(agent: Agent, lists: Lists, servers: Servers | None) -> str:
    cluster = ""
    if servers is not None and servers.acls is False:
        count = _plural(servers.count, "server", "servers")
        cluster = f", and so do its {count} (serf tag acls=0 in /v1/agent/members)"
    if agent.write_from:
        access = (
            "reads are open to anyone who can reach the port; HTTP writes are limited to the "
            f"{_networks(agent)} in allow_write_http_from, and whether this scanner is inside "
            "them was not tested"
        )
    else:
        access = "reads and writes are open to anyone who can reach the port"
    return (
        f"Consul {agent.version} ({_role(agent)}) has ACLs disabled{cluster}: without a token "
        f"{lists.seen()}, and {access}.{_scripts(agent)}"
    )


def _unknown_servers_summary(agent: Agent, lists: Lists, members: HttpResponse) -> str:
    return (
        f"Consul {agent.version} ({_role(agent)}) has ACLs disabled, and without a token "
        f"{lists.seen()}. Whether its servers enforce ACLs could not be read from "
        f"/v1/agent/members (HTTP {members.status}{', cut off' if members.truncated else ''}), "
        "so reads and writes through this agent may be open to anyone who can reach the port."
    )


def _servers_text(servers: Servers | None) -> str:
    if servers is not None and servers.acls is True:
        return "Its servers enforce ACLs (serf tag acls=1 in /v1/agent/members) and filter"
    return "Whether its servers enforce ACLs could not be read; they may filter"


def _client_summary(agent: Agent, lists: Lists, servers: Servers | None) -> str:
    if agent.write_from:
        limit = (
            f"; registering one is a write, limited to the {_networks(agent)} in "
            "allow_write_http_from, and whether this scanner is inside them was not tested"
        )
    else:
        limit = ", the configuration Consul itself logs as DANGEROUS"
    return (
        f"Consul {agent.version} (client agent) has ACLs disabled and remote script checks "
        "enabled: anyone who can reach its HTTP API can register a health check that runs a "
        f"command on this host (not tried){limit}. {_servers_text(servers)} the cluster data: "
        f"without a token {lists.seen()}."
    )


def _local_allow_summary(agent: Agent, lists: Lists) -> str:
    limit = (
        f" HTTP writes are limited to the {_networks(agent)} in "
        "allow_write_http_from; whether this scanner is inside them was not tested."
        if agent.write_from
        else ""
    )
    return (
        f"Consul {agent.version} (client agent) has ACLs enabled with its own default_policy "
        "allow and remote script checks enabled: unless an ACL rule denies it, anyone who can "
        "reach its HTTP API can register a health check that runs a command on this host (not "
        f"tried).{limit} The servers' ACLs govern the cluster data: without a token "
        f"{lists.seen()}."
    )


def _client_read_summary(agent: Agent, acls: bool, prefixes: Listing) -> str:
    one, many = "top-level KV prefix was", "top-level KV prefixes were"
    if acls:
        state = "has ACLs enabled; its own default_policy allow covers only its local API"
    else:
        state = "has ACLs disabled and its servers enforce ACLs"
    return (
        f"Consul {agent.version} (client agent) {state}, but the servers have granted the "
        f"anonymous token read access: without a token {prefixes.describe(one, many)} listed. "
        "Writes were not tried."
    )


def _acl_summary(agent: Agent | None, policy: str | None, prefixes: Listing | None) -> str:
    seen = []
    if agent is not None:
        seen.append("the agent configuration (/v1/agent/self) was readable")
    if prefixes is not None and prefixes.names:
        one, many = "top-level KV prefix was", "top-level KV prefixes were"
        seen.append(f"{prefixes.describe(one, many)} listed")
    what = " and ".join(seen)
    name = f"Consul {agent.version}" if agent is not None else "Consul"
    if policy == "allow":
        text = (
            f"{name} has ACLs enabled with default_policy allow: without a token {what}, and "
            "whatever no rule denies can be changed as well."
        )
    elif policy == "deny":
        text = (
            f"{name} has ACLs enabled with default_policy deny, but the anonymous token has "
            f"been granted read access: without a token {what}. Writes were not tried."
        )
    else:
        text = f"{name} has ACLs enabled, but without a token {what}. Writes were not tried."
    if agent is not None and agent.remote_scripts:
        text += (
            " Remote script checks are enabled; whether the anonymous token may register one "
            "was not tried."
        )
    return text


def _excerpt(
    own: HttpResponse,
    agent: Agent | None,
    acls: bool | None,
    policy: str | None,
    header: str,
    lists: Lists,
    members: HttpResponse | None,
    servers: Servers | None,
) -> str:
    first = f"GET {AGENT_SELF}: HTTP {own.status}" + (" (cut off)" if own.truncated else "")
    if agent is not None:
        first += f", Consul {agent.version}, {_role(agent)}"
    state = {True: "enabled", False: "disabled", None: "unknown"}
    second = f"ACLs: {state[acls]}; default policy: {policy or 'unknown'}"
    if header:
        second += f"; X-Consul-Default-Acl-Policy: {_printable(header, 10)}"
    lines = [first, second]
    if agent is not None:
        lines.append(
            f"remote script checks: {'on' if agent.remote_scripts else 'off'}; "
            f"allow_write_http_from: {_networks(agent)}"
        )
    # Counts only: service names and KV prefixes are guessable, so even a hash of
    # them would give them away.
    rows = (
        (CATALOG, lists.catalog, lists.services, ("service", "services")),
        (KV_PREFIXES, lists.kv, lists.prefixes, ("top-level prefix", "top-level prefixes")),
    )
    for path, response, listing, (one, many) in rows:
        line = f"GET {path}: HTTP {response.status}"
        if listing is not None:
            line += f", {listing.describe(one, many)}"
            if listing.names:
                line += " (names withheld)"
        lines.append(line)
    if members is not None:
        line = f"GET {MEMBERS}: HTTP {members.status}" + (" (cut off)" if members.truncated else "")
        if servers is not None:
            count = _plural(servers.count, "server", "servers")
            line += f", {count}, servers' ACLs: {state[servers.acls]}"
        lines.append(line + " (names and addresses withheld)")
    return "\n".join(lines)


class ConsulAnonymousAccess(Plugin):
    meta = PluginMeta(
        id="consul-anonymous-access",
        name="Consul HTTP API answers without an ACL token",
        category="service",
        severity=Severity.CRITICAL,
        # ACLs off: every read and write of the API (KV, catalog, service and
        # check registration) is open, and KV often holds configuration secrets.
        cvss_v31=OPEN,
        cwe=("CWE-306", "CWE-284"),
        description=(
            "The HashiCorp Consul HTTP API answers requests that carry no ACL token: ACLs are "
            "disabled, or the anonymous token is allowed to read. Anyone who can reach the port "
            "can read the key/value store (often configuration and secrets), the service catalog "
            "and the agent's configuration, and with ACLs off also change or delete them and "
            "register services and health checks. With enable_script_checks on, a registered "
            "check can run commands on the agent's host."
        ),
        remediation=(
            'Enable ACLs on every agent (acl { enabled = true, default_policy = "deny" }), give '
            "each agent its own token and the anonymous token at most the node:read and "
            "service:read that DNS needs, never key:read or agent:read. Keep "
            "enable_script_checks off (use enable_local_script_checks if script checks are "
            "needed); where remote script checks cannot be avoided, ACLs and "
            "http_config.allow_write_http_from are the mitigations Consul names. Bind the HTTP "
            "API to localhost or a management network and prefer HTTPS. Rotate secrets that were "
            "stored in KV, service meta or check headers while the API was reachable."
        ),
        references=(
            "https://github.com/hashicorp/web-unified-docs/blob/main/content/consul/v1.22.x/content/docs/reference/agent/configuration-file/acl.mdx",
            "https://github.com/hashicorp/web-unified-docs/blob/main/content/consul/v1.22.x/content/docs/reference/agent/configuration-file/general.mdx",
            "https://github.com/hashicorp/web-unified-docs/blob/main/content/consul/v1.22.x/content/api-docs/agent/index.mdx",
            "https://www.hashicorp.com/blog/protecting-consul-from-rce-risk-in-specific-configurations",
        ),
        applies_to=AppliesTo(ports=(8500, 8501)),
        translations={
            "nb": LocalizedText(
                name="Consul HTTP-API svarer uten ACL-token",
                description=(
                    "HTTP-API-et til HashiCorp Consul svarer på forespørsler uten ACL-token: "
                    "ACL-er er slått av, eller det anonyme tokenet har lov til å lese. Alle som "
                    "kan nå porten, kan lese nøkkel/verdi-lageret (ofte innstillinger og "
                    "hemmeligheter), tjenestekatalogen og agentens konfigurasjon, og når ACL-er er "
                    "av, også endre eller slette dem og registrere tjenester og helsesjekker. Med "
                    "enable_script_checks på kan en registrert sjekk kjøre kommandoer på agentens "
                    "vert."
                ),
                remediation=(
                    "Slå på ACL-er på alle agenter (acl { enabled = true, default_policy = "
                    '"deny" }), gi hver agent sitt eget token og det anonyme tokenet høyst '
                    "node:read og service:read som DNS trenger, aldri key:read eller agent:read. "
                    "La enable_script_checks være av (bruk enable_local_script_checks om det "
                    "trengs skriptsjekker); der eksterne skriptsjekker ikke kan unngås, er ACL-er "
                    "og http_config.allow_write_http_from tiltakene Consul selv nevner. Bind "
                    "HTTP-API-et til localhost eller et administrasjonsnett og bruk helst HTTPS. "
                    "Bytt ut hemmeligheter som lå i KV, tjeneste-meta eller sjekk-headere mens "
                    "API-et var tilgjengelig."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        own = await ctx.http("GET", AGENT_SELF, max_body=MAX_SELF)
        agent = agent_info(own.body) if own.status == 200 and not own.truncated else None
        denied = own.status == 403 and own.body.startswith(b"Permission denied")
        cut = own.status == 200 and own.truncated and _SELF_START.match(own.body) is not None
        if agent is None and not (denied or cut or consul_header(own)):
            return []  # not Consul, or a front proxy answering for it
        catalog = await ctx.http("GET", CATALOG, max_body=MAX_LIST)
        kv = await ctx.http("GET", KV_PREFIXES, max_body=MAX_LIST)
        if agent is None and not any(consul_header(r) for r in (own, catalog, kv)):
            return []  # a "Permission denied" without any Consul header
        services = (
            service_names(catalog.body, truncated=catalog.truncated)
            if catalog.status == 200
            else None
        )
        prefixes = kv_names(kv.body, truncated=kv.truncated) if kv.status == 200 else None
        header = (own.header("x-consul-default-acl-policy") or "").strip().lower()
        policy = agent.policy if agent is not None and agent.policy else None
        if policy is None and header in POLICIES:
            policy = header
        # A 403 "Permission denied" from Consul itself means ACLs are on.
        acls = agent.acls if agent is not None else (True if denied else None)
        lists = Lists(catalog, services, kv, prefixes)
        # An agent without ACLs that is not a server forwards the catalog and KV
        # requests to servers that may enforce ACLs: their serf tags say whether.
        members = None
        servers = None
        if acls is False and agent is not None and agent.server is not True:
            members = await ctx.http("GET", MEMBERS, max_body=MAX_SELF)
            if members.status == 200 and not members.truncated:
                servers = server_acls(members.body)
        excerpt = _excerpt(own, agent, acls, policy, header, lists, members, servers)
        sent = [AGENT_SELF, CATALOG, KV_PREFIXES] + ([MEMBERS] if members is not None else [])

        def observe(
            summary: str,
            vector: str,
            *,
            title: str = "",
            confidence: Confidence = Confidence.CONFIRMED,
        ) -> list[Observation]:
            return [
                Observation(
                    summary=summary,
                    excerpt=excerpt,
                    request="; ".join(f"GET {path}" for path in sent),
                    confidence=confidence,
                    title=title,
                    redacted=any(x is not None and x.names for x in (services, prefixes)),
                    component=component(agent.version) if agent is not None else None,
                    cvss_v31="" if vector == OPEN else vector,
                )
            ]

        has_kv = prefixes is not None and bool(prefixes.names)
        sees_cluster = has_kv or (services is not None and "consul" in services.names)
        read_title = "Consul ACLs let anonymous requests read data"
        script_title = "Consul client agent accepts remote script checks without ACLs"
        if acls is False and agent is not None:
            if agent.server is True or (servers is not None and servers.acls is False):
                # Reads are confirmed; writes only when allow_write_http_from does not limit them.
                return observe(
                    _open_summary(agent, lists, servers), READ if agent.write_from else OPEN
                )
            if agent.remote_scripts:
                return observe(
                    _client_summary(agent, lists, servers),
                    OPEN,
                    title=script_title,
                    confidence=Confidence.PROBABLE if agent.write_from else Confidence.CONFIRMED,
                )
            known = servers is not None and servers.acls is True
            if known and has_kv and prefixes is not None:
                return observe(_client_read_summary(agent, False, prefixes), READ, title=read_title)
            if not known and sees_cluster:
                return observe(
                    _unknown_servers_summary(agent, lists, members or own),
                    OPEN,
                    confidence=Confidence.PROBABLE,
                )
            return []  # the servers enforce ACLs; a visible catalog alone is not reported
        if acls is True:
            if agent is not None and agent.server is False and policy == "allow":
                # The client's own default policy governs only its local API; the
                # servers decide over the cluster data and filter what it returns.
                if agent.remote_scripts:
                    return observe(
                        _local_allow_summary(agent, lists),
                        OPEN,
                        title="Consul client agent may accept remote script checks without a token",
                        confidence=Confidence.PROBABLE,
                    )
                if has_kv and prefixes is not None:
                    return observe(
                        _client_read_summary(agent, True, prefixes), READ, title=read_title
                    )
                return []  # like a client without ACLs: its local API is not reported
            if agent is None and not has_kv:
                return []  # nothing readable; a visible catalog alone is not reported
            return observe(
                _acl_summary(agent, policy, prefixes),
                OPEN if policy == "allow" else READ,
                title=read_title,
            )
        if agent is not None or cut:
            reason = (
                "the body was cut off at 1 MiB"
                if cut
                else "the answer does not say whether ACLs are on"
            )
            return observe(
                "Consul's agent configuration (/v1/agent/self) was readable without a token, so "
                f"anonymous requests have at least agent:read; {reason}.",
                READ,
                confidence=Confidence.PROBABLE,
            )
        return []


PLUGIN = ConsulAnonymousAccess()
