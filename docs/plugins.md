# Writing a check plugin

A check is a plugin: metadata that describes the weakness, plus a probe that
looks for it on one service. Plugins are loaded from
`src/sussus/plugins_builtin/` and from any directory passed with
`--plugin-dir`. Every plugin is validated when it is loaded; one invalid
plugin stops the scan before any traffic.

Web application checks (crawl, page checks, probes, form submission) are not
plugins: they are built into the web stage (`src/sussus/web/`) and configured
by the engagement's `web:` section ([web-app-testing.md](web-app-testing.md)).
There is no plugin API for POST requests, the browser or the callback listener.

## Rules every check follows

These come from the engagement rules (ARCHITECTURE.md section 2) and are not
negotiable:

- **Detection only.** Read-only requests (`GET`, `HEAD`, `OPTIONS`) and fixed,
  reviewed payloads. Nothing that changes state on the target, nothing that
  could take it down.
- **No guessing.** No credentials, no wordlists, no brute force. A path list is
  short, fixed and written in the plugin. The only logins a check may try are
  anonymous FTP (a published, non-secret account), the anonymous SMB null
  session of `smb-ms17-010` (empty account and passwords, never `guest`) and the
  anonymous LDAP simple bind of `ldap-anonymous-access` (empty name and password),
  all decided by the owner. An unauthenticated DCE/RPC bind (no credentials, no
  authentication verifier), as `print-spooler-running` makes to read the
  endpoint map on port 135, is not a login.
- **Say when you cannot tell.** A check that reached the service but cannot
  decide (its tool printed nothing readable, the service refused a step the
  check needs) raises `NoResult("why")`. Returning `[]` means "looked, not
  there"; the report then calls the coverage complete, and `sussus diff` closes an
  earlier finding. `NoResult` is a coverage gap, and a `per_host` check is tried
  again on the host's next port. An answer there stands for the whole host, so the
  first port is then no gap.
  - **Silence is not "no".** An empty read, a connection closed too early, half an
    answer and "too many connections" say nothing about the weakness: return
    `self.no_answer(ctx.service, "why")`. It raises `NoResult`, except on a port
    where discovery recognised another service by its answer: there the check came
    by the port number alone, and there is nothing to find. A `per_host` check raises
    `NoResult` itself: another service on 445 must not answer for the host.
    `session.timed_out`
    tells a read that ran out of time from one the server ended.
    `answers_in_tls(data)` tells a TLS alert, which many servers send when they are
    spoken to in plain text.
  - **Return `[]` only on an answer that says no**: a refusal (`-NOAUTH`, Unauthorized,
    `530`), or another protocol.
  - **Keep what you found.** When a later step gets no answer:
    `raise NoResult("why", observations)`. What the check found before it had to stop
    becomes findings, and the check is still a gap for the rest.
  - **HTTP 429, 502, 503 and 504** (`NOT_SERVED`) come from a rate limit, a proxy or a
    server in maintenance, not from the application. The engine records the check as
    `no_result` by itself when one of its requests was answered with one of them.
    A 500 is the application's own answer. The checks of one web program have a rule of
    their own, below.
  - **Nothing to ask with is not "no" either.** A check that lacks something on Sussus's
    side, such as a name for the host in scope, raises `NotRun("needs ...")` before it
    sends anything. The report lists it as not run, and `diff` closes nothing on it.
  - **A clean answer that leaves something open**: `raise NothingFound("what it leaves open")`.
    The check counts as run, and the detail is stored for `diff` and the Windows guesses.
    `couchdb-no-auth` uses it when the list of databases is closed.
  - **A redirect is not the page.** An application whose `/` sends everyone to `/login`
    answers there. `landing(ctx)` follows redirects on the same service, at most `MAX_HOPS`
    pages, and says why when it did not reach the last one; `own_path(ctx, url, base)` gives
    the path of a URL from an answer when it leads to the same service. Ask
    `path_refusal(ctx, path)` before you request such a path: it refuses what the web stage
    refuses, the engagement's `exclude` included. When it says `"excluded"` for a page the
    check would have read, end with `NoResult(excluded_gap([path]), found)`: otherwise
    `diff` closes what that page showed before. In a YAML check:
    `follow_same_origin: true` under `http` (GET only). Neither leaves the scheme, port
    and host that were asked.
  - **A check can run more than once on a port.** When the server sends it to a name of the
    host, the engine runs every HTTP check again by that name: `ctx.site` is the name
    (empty by address), `ctx.http` sends it as `Host` and SNI, and `ctx.address` is the
    same. A check that compares an answer with its own address must accept `ctx.site` too.
    A redirect to another name needs no handling: the engine reads it. By name,
    `follow_redirects=True` has no effect, since the client would look the name up; use
    `landing(ctx)`. Write every path a finding rests on in `Observation.request`
    (`GET / ; GET /login`): `diff` asks for each where it was sent.
  - **A new check whose answer depends on the host's name** (SNI, a zone) goes in
    `_ABOUT_A_NAME` in `report/diff.py`, and one that only follows links to that name in
    `_FOLLOWS_A_NAME`. `web-product` asks by the address and by every name, and stands in
    `_BY_EVERY_NAME`: `diff` closes nothing of it before the names that showed the program
    were asked again. A test fails until a new check is in the right one.
  - `tests/unit/test_plugins_silence.py` runs every built-in check, new ones included,
    against services that never answer, and with and without a name for the host. The
    checks of one web program get a recording of theirs, and then the same without the
    answers they need.
- **Confirm the protocol before reporting.** The connect engine names services
  from a port table, so a plugin must check that the answer really is the
  protocol it expects.
- **Confidence says how you know:**
  - `confirmed`: the weak behaviour was observed directly (a TLS 1.0 handshake
    completed, Redis answered `INFO` without a password, AXFR returned records);
  - `probable`: the server claims it (an `Allow:` header listing `PUT`) or two
    independent signals agree;
  - `possible`: a version or banner alone.
- **Redact sensitive evidence.** When the evidence is itself a secret (`.env`,
  `.git/config`, configuration dumps, database lists), keep key names, sizes and
  a hash: use `redact_pairs()` and `fingerprint()` and set `redacted=True`.
- **Debug endpoints: read the list, open nothing.** A heap dump is written for
  every GET or HEAD of `/actuator/heapdump`; `Trace.axd?clear=1` wipes the trace
  log; an Actuator `env`, a Symfony profile and `trace.axd?id=N` hand out
  secrets and other users' requests; ELMAH's `/elmah.axd/test` writes an error
  entry even when access is denied. The debug checks
  (`spring-boot-actuator-exposed`, `symfony-profiler-exposed`,
  `aspnet-trace-exposed`, `elmah-log-exposed`) read only a list or a redirect
  and say what it shows.
  The web stage never requests these paths at all (`debug_endpoint` in
  `sussus/web/urls.py`, applied to the crawler, the probes, the form submitter
  and every request a page makes in the contained browser). Neither does a
  check that follows paths a page names: `web-js-libraries` skips a script
  path the web stage's own gate refuses (`request_refusal`, the one the
  contained browser uses: debug endpoints, deny-listed names and paths, action
  parameters' values; a page with `<script src="/elmah.axd/test">` would
  otherwise write an ELMAH entry), and `prometheus-no-auth` refuses a route
  prefix from a redirect that `debug_endpoint` or `denied_name` refuses. A new
  check that requests paths taken from a response must do the same; these
  functions are exported by `sussus.plugins.api`. For a redirect or the icon a
  page names, `redirect_path` and `icon_path` give a path on the same scheme, host and
  port that this gate does not refuse. `path_refusal(ctx, path)` knows the engagement's
  `exclude` as well (`web-product` uses all three, and gives the name it asks by as a
  third argument: an exclusion is written for one name).
- **Versions are not your job.** CVE and end-of-life findings for versions come
  from the vulnerability database (phase 3). A plugin reports behaviour and
  configuration. A check that reads a product version from the service (an API
  answer, a page) hands it over as the observation's `component`
  (`Component("cpe", "vendor:product", version, seen_at)`, NVD's spelling,
  optional `edition` and `display_name`), and the database does the matching;
  `web-app-versions` and the infra checks do this. A check that names a product without a
  version may leave the version empty (`web-product`): nothing is matched then, and in a diff
  the product's earlier matches are "not re-tested" instead of "closed".

## Metadata

```yaml
meta:
  id: http-security-headers          # lower-case, dashes; stable: it is part of finding ids
  name: Missing HTTP security headers
  category: web                      # tls, ssh, web, service, smb, rdp, dns, other
  severity: low                      # must match the band of the CVSS score
  cvss_v31: CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N   # required unless severity is info
  cve: []                            # only when the check detects one specific CVE
  cwe: [CWE-693]
  description: What the weakness is and why it matters.
  remediation: What to change.
  references: [https://...]
  applies_to:                        # a matching service name OR port; tls narrows it
    services: [http, https]
    ports: [8080]
    tls: false                       # optional
  requires: []                       # [nmap] for checks that run NSE scripts
  per_host: false                    # true: run once per host, on the first service that answers
```

The score is computed from the vector (`sussus/plugins/cvss.py`), never typed by
hand, and the severity must match its band. Run `sussus plugins list` to
validate.

Service names in `applies_to.services` are the names discovery gives, as Nmap writes them
in its XML (`http` with TLS for what Nmap's normal output shows as `ssl/http`) or as the
connect engine reads them from a banner. When Nmap's `-sV` finds no match, the name comes
from Nmap's port table (`fmtp` for 8500, `zeus-admin` for 9090, `etcd-client` for 2379,
`unknown` when the table has none); if the fingerprint shows an HTTP/1.x status line, the parser names the service
`http` instead and keeps Nmap's name in its extra info (ARCHITECTURE.md, decision log
2026-12-04). A check for one product on a known port should still list that port.

## YAML plugins

For one fixed request and literal matchers. See
`src/sussus/plugins_builtin/http-security-headers.yaml`.

```yaml
probe:
  http: {method: GET, paths: [/.git/HEAD, /.git/config]}   # at most 25 fixed paths
  # or: tcp: {send: "stats\r\n", read: 4096}                # send is optional (banner)
match:                       # all given conditions must hold
  status: [200]
  missing_headers: [...]     # holds when at least one is missing
  present_headers: [...]
  header_contains: {content-type: text/plain}
  body_contains: ["ref: refs/"]
  body_not_contains: ["<html"]
  regex: '^\[core\]'          # length <= 200, no nested quantifiers or alternation in a repeated group
report:
  summary: "{request} answered {status}"   # also {path}, {missing}
  excerpt: headers            # none, headers, body, redacted (headers: names, and values of
                              # those named under match; never a cookie's)
  confidence: confirmed
```

Each matching path gives one finding (the path is part of its id).

## Checks of one recognised web program

A weak setting in one program (no login, a set-up never finished) is a row of data in
`src/sussus/plugins_builtin/programs/<id>.yaml`. It runs where `web-product` recognised its
program, once for each address or name the program was seen at. The design is in
[`web-weaknesses.md`](web-weaknesses.md), the engine and the whole condition language in
`src/sussus/plugins/programs.py`. A `--plugin-dir` can hold such rows too, for a program that has
a row in `src/sussus/recognition/products.py`.

```yaml
id: syncthing-no-password
program: Syncthing            # the name in src/sussus/recognition/products.py
# name, severity, cvss_v31, cwe, description, remediation, references, nb: as in any check
access: open                  # or setup, sign_up, public: what the report calls the program
summary: Syncthing treats a visitor without a password as logged in.
ask: /meta.js                 # at most three paths besides "/"; "HEAD /path" for a HEAD. All the
                              # checks of the program together get two of them at each name
weak: [all, [status, 200], [re, body, '...']]
safe: [all, [status, 401, 403], [re, body, '...']]  # null when it has no closed state
unless: [other-check]         # does not apply where that check found the program weak
versions: {below: "6"}        # with unread: true also where the version was not read
login_covers_all: {below: "1.26"}  # the program's own 401 on "/" means that it now has a login
own_401: [re, body, '...']    # and this is how to know it from a proxy's; the two go together
own_statuses: [503]           # the program itself answers with this 429, 502, 503 or 504
secret: true                  # an answer can hold a password, a key or private names
```

- **`weak` and `safe` are both needed.** An answer that fits neither, or both, is a coverage
  gap ("cannot tell"). So `safe` names a sign of the closed state, never "not weak".
- **A 429, 502, 503 or 504 is not the program's answer.** Nothing in it is a sign of `safe`,
  whatever its page says. `own_statuses` is the exception, for a program that is known to
  answer so: the health path of a sealed Vault says with a 503 that it is initialised. `weak`
  may name such an answer (TeamCity's first start is a 503).
- **Name the program first.** The row runs only where `web-product` gave the name, also in the
  closed state. If the login page does not name the program, add that to its row in
  `recognition/products.py`.
- **Header names** are compared as `X-Pi-Hole`, each word with one capital, however the server
  spells them. The loader refuses `[has, header, "X-Pi-hole:"]`, which could never fit.
- **Nothing of an answer is kept**, only which conditions held, with path and status. With
  `secret: true`, `--record-dir` leaves the answer out too (`--record-secrets` keeps it, for a
  lab of your own).
- **Find out what the requests change.** Compare the program's data before and after them.

Each row needs a recording of the weak state and one of the closed state in
`tests/fixtures/programs/`, made from the real program
(`tests/unit/test_program_recordings.py`). Take keys and cookies out before committing.

## Python plugins

For anything with a conversation or binary parsing. A module defines
`PLUGIN = MyPlugin()`; see `src/sussus/plugins_builtin/redis_no_auth.py`.

```python
from sussus.plugins.api import AppliesTo, Observation, Plugin, PluginMeta, ProbeContext


class MyCheck(Plugin):
    meta = PluginMeta(...)

    async def run(self, ctx: ProbeContext) -> list[Observation]:
        async with ctx.tcp() as session:  # bounded TCP conversation
            await session.send(b"...")
            reply = await session.read_until(b"\r\n", 4096, wait=3.0)
        response = await ctx.http("GET", "/path")  # read-only HTTP (https if the service is TLS)
        by_name = await ctx.http("GET", "/", hostname=ctx.hostnames[0])  # see below
        result = await ctx.tls()  # one TLS handshake: version, cipher, leaf certificate
        outputs = await ctx.nse(("smb-protocols",))  # allow-listed NSE scripts; requires: [nmap]
        return [Observation(summary="...", excerpt="...", confidence=...)]


PLUGIN = MyCheck()
```

`ctx.hostnames` holds the names of the host that are listed in scope, and may be empty.
`ctx.http(..., hostname=name)` asks for one of them, in `Host` and SNI, at the address that is
being scanned; any other name is refused before anything is sent. Without it the request goes to
the address, and a reverse proxy then shows its default page.

When one check covers cases of different weight (an open Tomcat Manager next
to a status page), an `Observation` can carry its own `cvss_v31`; the finding's
severity then follows that vector instead of the metadata's.

`ctx.nse` runs Nmap against the one port with only the requested scripts and no
version detection; host scripts (`hostrule`, e.g. `smb-protocols`) are included.

A read that comes back short or empty has two causes: the server closed the
connection, or it went silent and the time ran out. `session.timed_out` tells which
(`True` after a timeout). Silence never shows that a weakness is absent, since a
filter in between looks the same: raise `NoResult("...")` then, and the report lists
a coverage gap. A server that resets the connection before it sent anything makes the
read raise `ConnectionResetError`; what arrived before a reset is returned.

Every read has a timeout and a size cap; a whole plugin run is limited to 60
seconds. Return an empty list when nothing is wrong. Exceptions other than
scope and audit errors are recorded as "no result" or "plugin error" for that
check and the scan goes on. Let a network error (`OSError`) end the run rather
than catching it: after three checks on one port in a row end that way, the
engine asks the port once whether it answers at all, and if not, sends it no
more checks (category `tls` checks are never skipped), so a port that rejects
every connection cannot get its host marked as not answering.

### Python plugins from outside the package

A Python plugin runs inside the scanner process, which can open sockets. So a
Python file in a `--plugin-dir` is only loaded when the operator passes
`--trust-plugin-code` (to `scan`, `report` and `plugins list`), after reading
it. The audit record of each scan lists every external plugin file with its
SHA-256. YAML plugins need no flag: they only describe one request, and the
engine sends it.

Before that, every external Python file passes a static check
(`sussus/plugins/safety.py`), and so does every built-in one. A plugin may
import only `sussus.plugins.api` (its `__all__`), a few harmless standard
modules (their public names) and the parsing parts of `cryptography`. It may
not use a module as a value, touch private or dunder attributes (`ctx._net`,
`__loader__`), name I/O modules or functions as attributes, build classes with
`type()` or metaclasses, use class patterns in `match`, subclass pydantic
models, or write string annotations outside `Literal`. The check was
red-teamed in phase 6 (ARCHITECTURE.md section 17). It catches mistakes and
the known tricks; it is not a sandbox, which is why the flag exists.

## Translations

Reports can be written in Norwegian (bokmål). A plugin gives its Norwegian
`name`, `description` and `remediation` under `translations`, keyed `nb`; the
English fields are the fallback when a language is missing. The same limits
apply (name 3-120 characters, the others 10-2000). Every built-in check has an
`nb` translation, and `tests/unit/test_plugin_translations.py` keeps it that
way. Keep configuration directives, commands, file and product names as they
are; translate the prose. Use the report's own terms: scope is "omfang",
deprecated is "avviklet" (the test rejects a few known stray words).

In a Python plugin:

```python
from sussus.plugins.api import AppliesTo, LocalizedText, PluginMeta, Severity

meta = PluginMeta(
    id="telnet-cleartext",
    name="Telnet service (clear-text logins)",
    category="service",
    severity=Severity.MEDIUM,
    cvss_v31="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
    description="A Telnet server is running. Telnet sends logins unencrypted.",
    remediation="Disable Telnet and use SSH for remote administration.",
    applies_to=AppliesTo(services=("telnet",), ports=(23,)),
    translations={
        "nb": LocalizedText(
            name="Telnet-tjeneste (pålogging i klartekst)",
            description="En Telnet-server kjører. Telnet sender pålogginger ukryptert.",
            remediation="Slå av Telnet og bruk SSH til fjernadministrasjon.",
        )
    },
)
```

In a YAML plugin, under `meta` (YAML files are read as UTF-8):

```yaml
meta:
  # id, name, severity, description, remediation, ... as above
  translations:
    nb:
      name: Manglende HTTP-sikkerhetsheadere
      description: >-
        Webserverens svar på en forespørsel etter / mangler én eller flere
        HTTP-responsheadere som beskytter mot XSS og clickjacking.
      remediation: >-
        Send Content-Security-Policy og X-Content-Type-Options: nosniff.
```

## Testing against the lab

1. Plant the weakness in the lab, and next to it a hardened twin that must
   **not** be reported. Each check family has its own file in `lab/compose.d/`.
2. Record a scan: `sussus scan ... --record-dir rec` inside the lab scanner.
3. Copy the transcripts to `tests/fixtures/plugins/<plugin id>/<host>_<port>.json`
   and add an `expect` block:
   `{"observations": 1, "contains": "text in the summary", "note": "what this is"}`.
   With `"not_run": "text"` or `"leaves_open": "text"` the check must raise `NotRun` or
   `NothingFound` with that text.
4. `tests/unit/test_plugin_recordings.py` replays every transcript. It fails if
   the plugin sends anything other than what it sent in the lab, and requires a
   positive and a negative recording for every plugin.
