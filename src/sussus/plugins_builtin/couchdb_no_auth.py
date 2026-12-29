"""Apache CouchDB answers anonymous users as an administrator, or lists and opens databases.

What is sent (all GET, no credentials, no cookie):

- ``GET /``: the welcome document identifies CouchDB (``"couchdb": "Welcome"``,
  ``version``, ``vendor.name`` "The Apache Software Foundation" or a ``Server``
  header ``CouchDB/...``, or just ``CouchDB`` under ``[chttpd]
  server_header_versions = false``, since the vendor name is a configuration value).
  Couchbase Sync Gateway also says "Welcome" but adds ``ADMIN`` /
  ``persistent_config`` and its own vendor name: refused, as is Cloudant.
  A 401 here means ``require_valid_user`` is on: nothing to report.
- ``GET /_session``: the context of a request without credentials. The role
  ``_admin`` means every anonymous client is a server admin. With ``name`` null
  that is "admin party": no server admin is defined, so everyone is one. 2.x
  starts like that without an admin; 3.0+ refuses to start without one, but
  deleting the last admin at runtime gives admin party again (both seen in the
  research lab). With a name, something in front of CouchDB (for example a
  reverse proxy that adds an admin's credentials) logged the request in; the
  name is not stored. Either way nothing else is requested.
- ``GET /_all_dbs?limit=100`` with ``Accept: application/json`` (with text/html a
  401 turns into a redirect to the login page): 200 is the 2.x default and
  ``admin_only_all_dbs = false`` in 3.x; the 3.x default answers 401.
- ``GET /<db>`` (database information: name, document count, sizes; no
  document) for at most 20 listed names that match CouchDB's own name pattern,
  do not start with ``_`` or ``userdb-`` and hold no ``/``. Names with ``/``
  are counted but never probed: CouchDB itself takes ``%2F`` as part of the
  name, but a reverse proxy that decodes the path (nginx with a URI on
  ``proxy_pass``) would forward ``/a/b``, a document ``b`` of database ``a``,
  and the Server header cannot tell such a proxy apart. The rest of the name is
  percent-encoded in full. 200 with ``db_name`` equal to the name means
  anonymous users are members.

Why it is read-only: ``/_session`` only reports the caller's context (login is
POST, logout DELETE); the listing and database information are GETs that read
metadata. No document, ``_all_docs``, ``_security``, ``_users`` or ``_config``
is ever requested. Residual risk: a proxy that maps paths in some other way
than decoding them is not known to the check; a path without ``/`` in the name
is still one path segment after decoding.

What is stored: the version, status codes, counts, the sum of ``doc_count``
and a hash of the database names. Never names (of databases or of the
``/_session`` user), ``uuid``, ``git_sha``, ``update_seq`` or sizes. A finding
carries the version as the component ``apache:couchdb`` (NVD's CPE, e.g.
CVE-2022-24706; the matcher also reads the Apache CNA's spelling), so it is
matched against known vulnerabilities; a server without a finding is not, and
``sussus diff`` keeps the older scan's matches "not re-tested" when this check
reports nothing (rule 6 in ``report/diff.py``).

Sources (read 2026-12-04): CouchDB 3.5.1 and 2.3.1 rel/overlay/etc/default.ini;
src/docs/src/whatsnew/3.0.rst, config/http.rst, config/couchdb.rst,
config/auth.rst, api/server/common.rst, api/server/authn.rst,
api/database/security.rst; couchdb-docker 2.3.1 and 3.5.1 docker-entrypoint.sh;
couchbase/sync_gateway rest/api.go; observed in containers couchdb:2.3.1 and
couchdb:3.5.1 (lab/infra/couchdb).

Not covered: CouchDB on ports other than 5984/6984 (Nmap's version detection names it
``http``, product "CouchDB httpd", never ``couchdb``); port 5986 (the 2.x node-local
interface lists shard names such as ``shards/00000000-1fffffff/db.1796360939``, which
are not probed); an open database whose name holds ``/`` (counted, not probed); a 3.x
server whose ``/_all_dbs`` is closed but which has an explicitly opened database (it
cannot be found without guessing names; the run then carries ``LIST_CLOSED``, so that
``sussus diff`` does not close an older finding about such a database); CouchDB 1.x;
whether anonymous users can write documents (a ``validate_doc_update`` function can
refuse that; nothing is written).
"""

from __future__ import annotations

import json
import re

from sussus.plugins.api import (
    AppliesTo,
    Component,
    Confidence,
    LocalizedText,
    NothingFound,
    Observation,
    Plugin,
    PluginMeta,
    ProbeContext,
    Severity,
    fingerprint,
)

VENDOR = "The Apache Software Foundation"
CPE = "apache:couchdb"  # NVD's spelling (CVE-2017-12635, CVE-2022-24706, CVE-2023-26268)
LIMIT = 100
LISTING = f"/_all_dbs?limit={LIMIT}"
MAX_PROBES = 20
# CouchDB's DBNAME_REGEX (couch_db.erl); used with fullmatch.
DB_NAME = re.compile(r"[a-z][a-z0-9_$()+/-]*")
MAX_DOC_COUNT = 10**15
# RFC 3986 unreserved characters; everything else in a name is percent-encoded.
_UNRESERVED = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
OPEN_DATA = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
LISTING_ONLY = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
# report/diff.py has the same three texts (pinned in tests/unit/test_report_diff.py).
OPEN_TITLES = (
    "CouchDB databases readable without authentication",
    "CouchDB has empty databases open to anonymous users",
)
LIST_CLOSED = "the database list is closed, so no database was asked for"
PARTY = "party"
PROXIED = "proxied"


def _json(body: bytes) -> object:
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None


def welcome(body: bytes, server: str | None) -> str | None:
    """The version when ``body`` is Apache CouchDB's welcome document, else None."""
    data = _json(body)
    if not isinstance(data, dict) or data.get("couchdb") != "Welcome":
        return None
    version = data.get("version")
    if not isinstance(version, str) or "ADMIN" in data or "persistent_config" in data:
        return None  # Couchbase Sync Gateway
    vendor = data.get("vendor")
    name = vendor.get("name") if isinstance(vendor, dict) else None
    if isinstance(name, str) and any(w in name.lower() for w in ("couchbase", "cloudant")):
        return None
    server = server or ""
    if name != VENDOR and server != "CouchDB" and not server.startswith("CouchDB/"):
        return None
    return "".join(c for c in version if c.isprintable())[:40]


def anonymous_admin(body: bytes) -> str | None:
    """How a ``/_session`` answer to a request without credentials holds ``_admin``.

    PARTY for ``name`` null (no server admin defined), PROXIED for a string name
    (something in front logged the request in), None without the role.
    """
    data = _json(body)
    ctx = data.get("userCtx") if isinstance(data, dict) else None
    if not isinstance(ctx, dict) or "name" not in ctx:
        return None
    roles = ctx.get("roles")
    if not isinstance(roles, list) or "_admin" not in roles:
        return None
    if ctx["name"] is None:
        return PARTY
    return PROXIED if isinstance(ctx["name"], str) else None


def database_names(body: bytes, *, truncated: bool) -> list[str] | None:
    """The names in an ``/_all_dbs`` answer, or None if it is not a list of strings.

    A cut-off body gives the names that parsed completely.
    """
    if not truncated:
        data = _json(body)
        if not isinstance(data, list) or not all(isinstance(n, str) for n in data):
            return None
        return data
    text = body.decode("utf-8", "replace")
    decoder = json.JSONDecoder()
    pos = len(text) - len(text.lstrip())
    if not text.startswith("[", pos):
        return None
    names: list[str] = []
    pos += 1
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        try:
            value, pos = decoder.raw_decode(text, pos)
        except (ValueError, RecursionError):
            return names  # the cut is here (or an element nested too deep to decode)
        if not isinstance(value, str):
            return None
        names.append(value)
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text) or text[pos] != ",":
            return names
        pos += 1


def database_path(name: str) -> str | None:
    """``/`` plus the fully percent-encoded name, for names CouchDB itself allows.

    None for per-user databases and for names with ``/`` (see the module docstring).
    """
    if DB_NAME.fullmatch(name) is None or name.startswith("userdb-") or "/" in name:
        return None
    path = "/" + "".join(c if c in _UNRESERVED else f"%{ord(c):02X}" for c in name)
    return path if len(path) <= 512 else None


def doc_count(body: bytes, name: str) -> int | None:
    """The document count when ``body`` is the database information of ``name``."""
    data = _json(body)
    if not isinstance(data, dict) or data.get("db_name") != name:
        return None
    count = data.get("doc_count")
    if not isinstance(count, int) or isinstance(count, bool):
        return None
    return count if 0 <= count < MAX_DOC_COUNT else None


class CouchdbNoAuth(Plugin):
    meta = PluginMeta(
        id="couchdb-no-auth",
        name="CouchDB accessible without authentication",
        category="service",
        severity=Severity.CRITICAL,
        # Admin party (or _admin for a request without credentials): every client
        # is server admin. Readable databases with documents carry OPEN_DATA (7.5);
        # a listing alone, or open but empty databases, LISTING_ONLY (5.3).
        cvss_v31="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe=("CWE-306", "CWE-1188"),
        description=(
            "Apache CouchDB answers anonymous requests with more than its welcome document. In "
            '"admin party" no server admin is defined, so every client is one: anyone who can '
            "reach the port can read, change and delete every database and change the server "
            "configuration. A reverse proxy that adds an admin's credentials to every request "
            "has the same effect. Short of that, anonymous users may list the databases and read "
            "those whose _security object has no members; anonymous users can also write "
            "documents to such databases unless a validate_doc_update function refuses it "
            "(the check does not try)."
        ),
        remediation=(
            "Define a server admin and keep it defined: CouchDB 3.x refuses to start without "
            "one, but deleting the last admin at runtime still gives admin party. 2.x is end of "
            "life: upgrade to a supported 3.x release. Never let a proxy add admin credentials "
            "to requests it forwards. Keep [chttpd] admin_only_all_dbs = true "
            "and [couchdb] default_security = admin_only (the 3.x defaults), give every database "
            "a _security object with members, consider [chttpd] require_valid_user = true, and "
            "restrict ports 5984, 5986 and 6984 to the application hosts."
        ),
        references=(
            "https://github.com/apache/couchdb/blob/main/src/docs/src/whatsnew/3.0.rst",
            "https://github.com/apache/couchdb/blob/main/src/docs/src/config/http.rst",
            "https://github.com/apache/couchdb/blob/main/src/docs/src/api/database/security.rst",
            "https://github.com/apache/couchdb/blob/main/src/docs/src/api/server/authn.rst",
        ),
        # "couchdb" comes only from Nmap's port table (5984, listed anyway); kept for
        # a services table that names CouchDB on another port.
        applies_to=AppliesTo(services=("couchdb",), ports=(5984, 6984)),
        translations={
            "nb": LocalizedText(
                name="CouchDB tilgjengelig uten autentisering",
                description=(
                    "Apache CouchDB svarer på anonyme forespørsler med mer enn "
                    "velkomstdokumentet. I «admin party» er ingen serveradministrator definert, "
                    "så alle klienter er administrator: alle som når porten, kan lese, endre og "
                    "slette alle databaser og endre serverkonfigurasjonen. En omvendt proxy som "
                    "legger en administrators påloggingsinformasjon til hver forespørsel, har "
                    "samme virkning. Ellers kan anonyme brukere liste databasene og lese de "
                    "databasene som har et _security-objekt uten medlemmer; anonyme brukere kan "
                    "også skrive dokumenter i slike databaser, med mindre en "
                    "validate_doc_update-funksjon nekter det (kontrollen prøver ikke dette)."
                ),
                remediation=(
                    "Definer en serveradministrator og behold den: CouchDB 3.x nekter å starte "
                    "uten, men sletter man den siste administratoren mens serveren kjører, blir "
                    "det admin party igjen. 2.x har ikke lenger støtte, så oppgrader til en "
                    "støttet 3.x-versjon. La aldri en proxy legge administratorens "
                    "påloggingsinformasjon til forespørsler den sender videre. Behold [chttpd] "
                    "admin_only_all_dbs = true og [couchdb] "
                    "default_security = admin_only (standard i 3.x), gi hver database et "
                    "_security-objekt med medlemmer, vurder [chttpd] require_valid_user = true, "
                    "og begrens portene 5984, 5986 og 6984 til applikasjonsvertene."
                ),
            )
        },
    )

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        root = await ctx.http("GET", "/")
        version = welcome(root.body, root.header("server")) if root.status == 200 else None
        if version is None:
            return []  # 401 under require_valid_user, or not Apache CouchDB
        part = component(version)
        session = await ctx.http("GET", "/_session")
        how = anonymous_admin(session.body) if session.status == 200 else None
        if how is not None:
            return [_admin_observation(version, how, part)]
        listing = await ctx.http("GET", LISTING, headers={"Accept": "application/json"})
        names = (
            database_names(listing.body, truncated=listing.truncated)
            if listing.status == 200
            else None
        )
        if listing.status in (401, 403):
            raise NothingFound(LIST_CLOSED)  # the 3.x default: a database may still be open
        if names is None or not any(not n.startswith("_") for n in names):
            return []  # nothing but system databases
        more = " or more" if listing.truncated or len(names) >= LIMIT else ""
        targets = [(n, p) for n in names if (p := database_path(n)) is not None][:MAX_PROBES]
        readable = documents = 0
        for name, path in targets:
            info = await ctx.http("GET", path)
            count = doc_count(info.body, name) if info.status == 200 else None
            if count is not None:
                readable += 1
                documents += count
        digest = fingerprint("\n".join(sorted(names)).encode())
        excerpt = (
            f"GET /: CouchDB {version}\n"
            f"GET {LISTING}: HTTP 200, {len(names)}{more} databases "
            f"(names withheld, sha256 {digest})\n"
            f"GET /<db>: {readable} of {len(targets)} probed answered 200 with their information"
        )
        request = f"GET /; GET /_session; GET {LISTING}; GET /<db> x{len(targets)}"
        listed = f"CouchDB {version} listed {_count(len(names), 'database', more)}"
        probed = f"{readable} of {_count(len(targets), 'probed database')}"
        if readable and documents:
            return [
                Observation(
                    summary=(
                        f"{listed} without credentials, and {probed} "
                        f"{'was' if len(targets) == 1 else 'were'} readable anonymously "
                        f"({_count(documents, 'document')})."
                    ),
                    excerpt=excerpt + f"\ndoc_count total: {documents}",
                    request=request,
                    confidence=Confidence.CONFIRMED,
                    redacted=True,
                    title=OPEN_TITLES[0],
                    component=part,
                    cvss_v31=OPEN_DATA,
                )
            ]
        if readable:
            # Open to anonymous members but empty: no data shown to be readable.
            return [
                Observation(
                    summary=(
                        f"{listed} without credentials, and {probed} "
                        f"{'was' if len(targets) == 1 else 'were'} open to anonymous users "
                        "but held no documents (anonymous users may be able to write to "
                        "them; not tried)."
                    ),
                    excerpt=excerpt + "\ndoc_count total: 0",
                    request=request,
                    confidence=Confidence.CONFIRMED,
                    redacted=True,
                    title=OPEN_TITLES[1],
                    component=part,
                    cvss_v31=LISTING_ONLY,
                )
            ]
        if targets:
            rest = f"none of the {_count(len(targets), 'probed database')} was readable anonymously"
        else:
            rest = (
                "no listed database was eligible for probing (system or per-user "
                "databases, or names with /)"
            )
        return [
            Observation(
                summary=f"{listed} without credentials; {rest}.",
                excerpt=excerpt,
                request=request,
                confidence=Confidence.CONFIRMED,
                redacted=True,
                title="CouchDB lists its databases without authentication",
                component=part,
                cvss_v31=LISTING_ONLY,
            )
        ]


def component(version: str) -> Component | None:
    """The version from the welcome document (``GET /``), for CVE matching."""
    return Component("cpe", CPE, version, "/", display_name="Apache CouchDB") if version else None


def _count(n: int, noun: str, more: str = "") -> str:
    """``1 database``, ``2 databases``, ``100 or more databases``."""
    return f"{n}{more} {noun}{'' if n == 1 and not more else 's'}"


def _admin_observation(version: str, how: str, part: Component | None) -> Observation:
    if how == PARTY:
        summary = (
            f"CouchDB {version} is in admin party: GET /_session without credentials "
            "returned the server-admin role (_admin), so anyone who can reach it can read, "
            "change and delete every database and change the server configuration."
        )
        detail = "userCtx.name null"
    else:
        summary = (
            f"CouchDB {version} gives requests without credentials the server-admin role: "
            "GET /_session without credentials returned _admin for a named user (for example "
            "a reverse proxy in front that adds an admin's credentials), so anyone who can "
            "reach it can read, change and delete every database and change the server "
            "configuration."
        )
        detail = "userCtx.name set (withheld)"
    return Observation(
        summary=summary,
        excerpt=(
            f'GET /: CouchDB {version}\nGET /_session: HTTP 200, {detail}, roles include "_admin"'
        ),
        request="GET /; GET /_session",
        confidence=Confidence.CONFIRMED,
        redacted=how == PROXIED,  # the user name is withheld
        component=part,
    )


PLUGIN = CouchdbNoAuth()
