"""Apache Solr answers its admin API without authentication.

Two GET requests, nothing else:

1. ``GET /solr/admin/info/system?wt=json``: the node's system information
   (SystemInfoHandler; it only reads, its permission is ``config-read``). A
   Solr body is a JSON object with ``lucene["solr-spec-version"]`` and
   ``mode`` "std" or "solrcloud"; a secured node answers 401 with
   ``WWW-Authenticate: Basic realm="solr"``. Whether an authentication plugin
   is configured is the presence of ``security.authenticationPlugin``; the
   ``security`` object is not empty on an open node in SolrCloud mode or on
   Solr 10 (it carries ``"tls": false``), so only that key counts.
2. Only when 1 is Solr: ``GET /solr/admin/cores?action=STATUS&indexInfo=false&wt=json``.
   STATUS is one of the two CoreAdmin actions Solr declares read-only
   (``core-admin-read``); it does not load lazily loaded cores. The core names
   stay out of the report (count and hash only).

Verdicts: no authentication plugin and an anonymous STATUS listing is the
Docker default, every API open (critical, the metadata vector). An
authentication plugin with ``blockUnknown`` false and an anonymous STATUS
listing gets a lower vector of its own: the edit permissions
(``core-admin-edit``, ``update``) can be protected separately, and nothing
here tries them. Solr before 8.6 does not report the ``security`` block at
all (SystemInfoHandler gained it in 8.6.0); there an anonymous STATUS
listing means either no authentication plugin or ``blockUnknown`` false
(the default before Solr 9), and both normally leave every API open, so it keeps
the critical vector and the text says the state is not reported. A missing
block on 8.6 or later, or a body cut off before it, is "unknown" with the
lower vector. STATUS answering 401/403 or anything else is no finding, as
for elasticsearch-no-auth: the core data is protected.

What is stored: the spec version, the mode, the plugin class names and the
core count with a hash. Never ``node``, ``zkHost``, ``solr_home``,
``core_root``, ``solr-impl-version``, ``jvm`` (its command line carries
-D options such as the Jetty stop key) or ``system``. A finding carries the
spec version as the component ``apache:solr`` (NVD's CPE, e.g. CVE-2019-17558;
the matcher also reads the Apache CNA's spelling), so it is matched against
known vulnerabilities; a node without a finding is not, and ``sussus diff``
keeps the older scan's matches "not re-tested" when this check reports nothing
(rule 6 in ``report/diff.py``).

Never requested: other CoreAdmin actions (CREATE, UNLOAD, RELOAD, ... are
plain GETs that change state), ``/admin/info/logging`` (``set=`` changes log
levels), ``/admin/authentication`` (returns the credential hashes when
blockUnknown is false), config, schema, update or collection APIs. The Admin
UI (``/solr/``) and ``/solr/admin/info/key`` answer 200 even with
blockUnknown true, so they prove nothing and are not used.

Sources (Solr Reference Guide 9.x and Solr source, branch_9x, read 2026-12-04
from github.com/apache/solr): basic-authentication-plugin.adoc,
authentication-and-authorization-plugins.adoc, rule-based-authorization-plugin.adoc,
coreadmin-api.adoc, implicit-requesthandlers.adoc, SystemInfoHandler.java,
CoreAdminHandler.java, CoreAdminParams.java, BasicAuthPlugin.java;
SystemInfoHandler.java at lucene-solr releases/8.5.0 and 8.5.2 (no security
block) and 8.6.0 (adds it); for 8.x the Reference Guide's AsciiDoc
(basic-authentication-plugin.adoc, authentication-and-authorization-plugins.adoc)
at the lucene-solr release tags 8.0.0, 8.5.2 and 8.6.3 (solr.apache.org was
not reachable from the research host). Bodies observed on solr 5.5.5, 6.6.6, 7.7.3,
8.0.0 and 8.5.2 (no security block; 8.0.0 and 8.5.2 also with the guide's
security.json, blockUnknown false and true), 8.6.3 and 8.11.4 (security block
with the full class names, ``org.apache.solr.security.BasicAuthPlugin``), 9.11.0
(open, blockUnknown true, blockUnknown false with and without core-admin-read
protected) and 10.1.0 (standalone and SolrCloud).

Not covered: Solr on another port or behind a context path other than
``/solr``; the v2 API alone (``/api/node/system``, a different body on Solr
10); authentication plugins other than the ones whose class name the node
reports; whether the edit actions are open when an authentication plugin is
configured.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from sussus.plugins.api import (
    AppliesTo,
    Component,
    Confidence,
    LocalizedText,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
    fingerprint,
)

SYSTEM = "/solr/admin/info/system?wt=json"
CORES = "/solr/admin/cores?action=STATUS&indexInfo=false&wt=json"
REQUEST = f"GET {SYSTEM}; GET {CORES}"
CPE = "apache:solr"  # NVD's spelling (CVE-2019-17558, CVE-2021-27905, CVE-2024-45216)
# Anonymous requests reach the core admin read API on a node that has an
# authentication plugin (blockUnknown false): read access shown, edits not tried.
ANONYMOUS_READ = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
MODES = ("std", "solrcloud")
UNKNOWN = "unknown"  # the authentication state could not be read
NOT_REPORTED = "not reported"  # Solr before 8.6: no security block in system information

_SPEC = re.compile(rb'"solr-spec-version"\s*:\s*"([^"\\]{1,80})"')
_MODE = re.compile(rb'"mode"\s*:\s*"(std|solrcloud)"')
_STATUS = re.compile(rb'"status"\s*:\s*\{')
_NAME = re.compile(rb'"name"\s*:\s*"')
_MAJOR_MINOR = re.compile(r"(\d+)\.(\d+)")


@dataclass(frozen=True, slots=True)
class SystemInfo:
    version: str
    mode: str
    # The authentication plugin's class name, "" when none is configured,
    # NOT_REPORTED before Solr 8.6, UNKNOWN when it could not be read.
    authentication: str
    authorization: str
    cut_off: bool = False  # the body was cut off before the security block


def _clean(value: object) -> str:
    text = value if isinstance(value, str) else ""
    return "".join(c for c in text if c.isprintable())[:80]


def _without_security_block(version: str) -> str:
    """The authentication state of a body that has no security block."""
    found = _MAJOR_MINOR.match(version)
    if found is not None and (int(found[1]), int(found[2])) < (8, 6):
        return NOT_REPORTED
    return UNKNOWN  # 8.6 or later always reports it (8.6.3 to 10.1 seen): do not guess


def system_info(body: bytes, *, truncated: bool = False) -> SystemInfo | None:
    """What a Solr system information body says, or None if it is not one."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return _cut_off_system_info(body) if truncated else None
    if not isinstance(data, dict):
        return None
    header = data.get("responseHeader", {"status": 0})
    lucene = data.get("lucene")
    mode = data.get("mode")
    if not isinstance(header, dict):
        return None
    status = header.get("status")
    if type(status) is not int or status != 0:
        return None
    spec = lucene.get("solr-spec-version") if isinstance(lucene, dict) else None
    version = _clean(spec)[:40]
    if not version or mode not in MODES:
        return None
    security = data.get("security")
    if not isinstance(security, dict):
        return SystemInfo(version, str(mode), _without_security_block(version), "")
    authentication = security.get("authenticationPlugin")
    return SystemInfo(
        version,
        str(mode),
        _clean(authentication) or ("" if authentication is None else UNKNOWN),
        _clean(security.get("authorizationPlugin")),
    )


def _cut_off_system_info(body: bytes) -> SystemInfo | None:
    """The markers of a system information body that was cut off; the security
    block comes after ``jvm``, so the authentication state stays unknown."""
    spec, mode = _SPEC.search(body), _MODE.search(body)
    if not body.lstrip().startswith(b"{") or spec is None or mode is None:
        return None
    version = _clean(spec[1].decode("utf-8", "replace"))[:40]
    if not version:
        return None
    authentication = _without_security_block(version)
    return SystemInfo(version, mode[1].decode(), authentication, "", authentication == UNKNOWN)


def core_names(body: bytes) -> list[str] | None:
    """The core names of a CoreAdmin STATUS body, or None if it is not one."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    status = data.get("status") if isinstance(data, dict) else None
    if not isinstance(status, dict) or not all(isinstance(v, dict) for v in status.values()):
        return None
    return list(status)


def cut_off_core_count(body: bytes) -> int | None:
    """How many cores a cut-off STATUS body shows at least, or None if it is not one."""
    status = _STATUS.search(body)
    if not body.lstrip().startswith(b"{") or status is None:
        return None
    return len(_NAME.findall(body, status.end()))


class SolrNoAuth(Plugin):
    meta = PluginMeta(
        id="solr-no-auth",
        name="Apache Solr admin API answers without authentication",
        category="service",
        severity=Severity.CRITICAL,
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe=("CWE-306",),
        description=(
            "Apache Solr answers its admin API to callers without credentials. Without an "
            "authentication plugin (the Docker image's default) every API is open: anyone who "
            "can reach the port can read and change every index and create, reload, swap and "
            "unload cores through the CoreAdmin API, whose actions are plain GET requests. "
            "With an authentication plugin and blockUnknown false, anonymous callers get "
            "every action the authorization rules leave unprotected."
        ),
        remediation=(
            "Put a security.json with an authentication plugin (for example "
            "solr.BasicAuthPlugin) and solr.RuleBasedAuthorizationPlugin in SOLR_HOME before "
            "Solr starts (in ZooKeeper for SolrCloud), and keep blockUnknown true: it is the "
            "default from Solr 9, but Solr 8 defaults to false, so set it there explicitly. If "
            "blockUnknown must be false, bind the 'all' permission to a role as the last "
            "permission. Use TLS, since Basic credentials travel in clear text, and do not "
            "expose port 8983 beyond the application hosts that need it."
        ),
        references=(
            "https://solr.apache.org/guide/solr/latest/deployment-guide/basic-authentication-plugin.html",
            "https://solr.apache.org/guide/solr/latest/deployment-guide/authentication-and-authorization-plugins.html",
            "https://solr.apache.org/guide/solr/latest/deployment-guide/rule-based-authorization-plugin.html",
            "https://solr.apache.org/guide/solr/latest/configuration-guide/coreadmin-api.html",
        ),
        applies_to=AppliesTo(ports=(8983,)),
        translations={
            "nb": LocalizedText(
                name="Admin-API-et til Apache Solr svarer uten autentisering",
                description=(
                    "Apache Solr svarer på admin-API-et sitt til klienter uten "
                    "påloggingsinformasjon. Uten en autentiserings-plugin (standardoppsettet i "
                    "Docker-imaget) er hele API-et åpent: alle som kan nå porten, kan lese og "
                    "endre alle indekser og opprette, laste på nytt, bytte og fjerne kjerner "
                    "gjennom CoreAdmin-API-et, der handlingene er vanlige GET-forespørsler. Med "
                    "en autentiserings-plugin og blockUnknown false får anonyme klienter alle "
                    "handlingene som autorisasjonsreglene lar være ubeskyttet."
                ),
                remediation=(
                    "Legg en security.json med en autentiserings-plugin (for eksempel "
                    "solr.BasicAuthPlugin) og solr.RuleBasedAuthorizationPlugin i SOLR_HOME før "
                    "Solr starter (i ZooKeeper for SolrCloud), og behold blockUnknown true: det "
                    "er standard fra Solr 9, men Solr 8 har false som standard, så sett det "
                    "uttrykkelig der. Må blockUnknown være false, knytt tillatelsen 'all' til en "
                    "rolle som siste tillatelse. Bruk TLS, siden Basic-påloggingen sendes i "
                    "klartekst, og ikke eksponer port 8983 for andre enn applikasjonsvertene som "
                    "trenger den."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        system = await ctx.http("GET", SYSTEM, max_body=262144)
        info = (
            system_info(system.body, truncated=system.truncated) if system.status == 200 else None
        )
        if info is None:
            return []  # 401: authentication required; anything else: not Solr
        cores = await ctx.http("GET", CORES, max_body=1048576)
        if cores.status != 200:
            return []  # core admin read is protected, as elasticsearch-no-auth
        names = core_names(cores.body)
        if names is not None:
            count = f"{len(names)}"
            digest = fingerprint("\n".join(sorted(names)).encode()) if names else ""
            listed = f"{count} {'core' if len(names) == 1 else 'cores'}"
        else:
            at_least = cut_off_core_count(cores.body) if cores.truncated else None
            if at_least is None:
                return []  # a 200 that is not a STATUS listing
            count, digest = f"{at_least} or more", ""
            listed = f"{count} cores"
        listing = f"cores: {count}"
        if digest:
            listing += f" (names withheld, sha256 {digest})"
        elif count != "0":
            listing += " (listing cut off, names not hashed)"
        excerpt = f"solr-spec-version: {info.version}\nmode: {info.mode}\n"
        if info.authentication == NOT_REPORTED:
            excerpt += "authentication plugin: not reported (Solr before 8.6)\n"
        elif info.authentication == UNKNOWN:
            why = "system information cut off" if info.cut_off else "not in system information"
            excerpt += f"authentication plugin: unknown ({why})\n"
        elif info.authentication:
            excerpt += f"authentication plugin: {info.authentication}\n"
            excerpt += f"authorization plugin: {info.authorization or 'none'}\n"
        else:
            excerpt += "authentication plugin: none\n"
        excerpt += listing
        node = f"Solr {info.version} ({'SolrCloud' if info.mode == 'solrcloud' else 'standalone'})"
        answered = f"{node} answered its admin API without credentials and listed {listed}"
        if info.authentication == "":
            summary = (
                f"{answered} (CoreAdmin STATUS); no authentication plugin is configured, so "
                "every API is open. A secured node answers 401."
            )
            vector = ""
        elif info.authentication == NOT_REPORTED:
            summary = (
                f"{answered} (CoreAdmin STATUS); Solr before 8.6 does not report its "
                "authentication state, and an anonymous core listing there means either no "
                "authentication plugin or blockUnknown false (the default before Solr 9), both "
                "of which normally leave every API open; if an authentication plugin is "
                "configured, its authorization rules may still protect edit actions (not "
                "tried). A secured node answers 401."
            )
            vector = ""
        elif info.authentication == UNKNOWN:
            why = (
                "because the system information was cut off"
                if info.cut_off
                else "from the system information"
            )
            summary = (
                f"{answered} (CoreAdmin STATUS); whether an authentication plugin is "
                f"configured could not be read {why}."
            )
            vector = ANONYMOUS_READ
        else:
            summary = (
                f"{node}: authentication is configured but anonymous requests reach the admin "
                f"API (core status readable, {listed}); which actions are open depends on "
                "the authorization rules (blockUnknown is false; edit actions were not tried)."
            )
            vector = ANONYMOUS_READ
        return [
            Observation(
                summary=summary,
                excerpt=excerpt,
                request=REQUEST,
                confidence=Confidence.CONFIRMED,
                redacted=names is None or bool(names),  # names hashed or left out
                component=Component("cpe", CPE, info.version, SYSTEM, display_name="Apache Solr"),
                cvss_v31=vector,
            )
        ]


PLUGIN = SolrNoAuth()
