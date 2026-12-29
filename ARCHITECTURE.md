# Sussus — Architecture and Plan

Status: **Approved 2026-12-01. Phase 1 implemented.** See section 17 for decisions made since approval.

Sussus is a network and web vulnerability scanner for **authorised** security testing only.
It detects; it never exploits. This document explains what will be built, why each choice
was made, and in what order.

---

## 1. Decisions already taken (from the owner)

| Topic | Decision |
|---|---|
| Dev/test environment | WSL2 (Debian or Kali) + Docker on the Windows 11 dev machine |
| Privileges | Unprivileged by default; SYN scan, ARP discovery and UDP enabled automatically when raw sockets are available |
| Scale | Up to a few hundred hosts per engagement |
| Licence | Private, internal use. Dependencies kept permissive so the project can be opened later |

## 2. Non-negotiable rules and where they are enforced

Each rule is enforced by one component, so there is exactly one place to audit.

| # | Rule | Enforced by |
|---|---|---|
| 1 | Scope is enforced in code | `scope.ScopeGuard` + `net` package (the only code allowed to open sockets) |
| 2 | Private addresses by default | `engagement` model validation + start-up confirmation |
| 3 | Detection only: no exploitation, no data extraction. Sussus never logs in, except where the engagement's `ssh` section names the host, the account and the credential: then it logs in once per scan with exactly that credential and runs read-only commands from a fixed, reviewed table. Every login and command is audited. One more exception (owner, 2026-12-07): the check `smb-ms17-010` opens an anonymous SMB session (empty account name, empty passwords; never `guest` or any named account) to reach `IPC$` and send one fixed transaction. Another (owner, 2026-12-08): the check `ldap-anonymous-access` sends an anonymous LDAP simple bind (empty name, empty password, RFC 4513 5.1.1; never a name) and reads at most three entry names, storing only their number and a hash. | Plugin API offers no write primitives; HTTP method allow-list; NSE allow-list; web testing only as the engagement's `web` section allows (section 5); `ScopeGuard.authorize_login` + `net/ssh.py` (command table, one identity, host-key check) |
| 4 | Visible and traceable | Fixed User-Agent, no evasion flags, `audit` hash-chained JSONL |
| 5 | Gentle on targets | `ratelimit` (global + per host), timeouts, circuit breaker, SIGINT handling, `--dry-run` |
| 6 | Target data stays local | `vulndb` is a full local mirror; the sync client and the scan client are separate objects with disjoint destinations |

## 3. Component overview

```
                      engagement.yaml
                            |
                  +---------v----------+
                  | engagement (model) |  parse, validate, sha256
                  +---------+----------+
                            |
     +----------------------v-----------------------+
     | scope.ScopeGuard                             |
     | authorize(ip, port, proto) -> Permit | Denied|
     +----------------------+-----------------------+
                            | Permit (unforgeable token)
     +----------------------v-----------------------+       +-------------+
     | net  (only package that imports socket/ssl/  |<----->| ratelimit   |
     |       httpx/asyncio streams/subprocess-nmap) |       +-------------+
     |  tcp.open()  http.get()  dns.query()  nmap() |------>| audit JSONL |
     +---+----------------+----------------+--------+       +-------------+
         |                |                |
   +-----v-----+   +------v------+   +-----v------+
   | discovery |   | plugins     |   | (no other  |
   | nmap /    |   | YAML+Python |   |  network   |
   | connect   |   | via Probe-  |   |  access)   |
   +-----+-----+   | Context     |   +------------+
         |         +------+------+
         | services       | findings + evidence
   +-----v----------------v------+      +--------------------+
   | store (engagement SQLite)   |<-----| matching (CPE,     |
   | hosts, services, tasks,     |      | ranges, EOL)       |
   | findings, scans             |      +---------^----------+
   +-----+-----------------------+                |
         |                              +---------+----------+
   +-----v---------+                    | vulndb (SQLite)    |
   | report / diff |                    | CVE, KEV, EPSS,EOL |
   | HTML JSON CSV |                    +---------^----------+
   +---------------+                              | `db sync` only
                                        +---------+----------+
                                        | sources (adapters) |
                                        +--------------------+
```

### Package layout

```
src/sussus/
  cli/            Typer app: scope, db, scan, report, diff, plugins, profiles, new, ui
  engagement/     Pydantic models for engagement.yaml, hashing, confirmation, builder
  service/        scan and report services shared by the CLI, the wizard and the web UI
  ui/             web UI application (no I/O): routes, security gate, jobs, templates
  scope/          ScopeGuard, Permit, address classification
  net/            guarded TCP, TLS, HTTP, DNS, UDP, nmap runner, the UI's loopback listener
  ratelimit/      token buckets, per-host concurrency, circuit breaker
  audit/          append-only hash-chained JSONL writer
  discovery/      Scanner protocol, NmapScanner, ConnectScanner, CPE normalisation
  vulndb/         schema, source adapters, sync orchestration
  matching/       CPE matching, version ranges, EOL, confidence
  plugins/        loader, validator, YAML engine, Python base class, replay harness
  plugins_builtin/  the shipped checks (YAML + Python)
  findings/       Finding model, stable ids, dedup, prioritisation
  store/          engagement database, task queue, resume
  report/         Jinja2 HTML, JSON, CSV, i18n (nb/en)
  scan/           plan, runner, scan profiles
  logging.py      structlog setup with secret redaction
lab/              docker-compose lab
tests/unit  tests/scope  tests/integration  tests/fixtures
docs/           plugin guide, priority formula, data sources
```

## 4. Scope enforcement (rule 1 and 2)

This is the part that must never fail, so it is designed around one idea:
**code that can send traffic cannot be reached without a `Permit`, and only `ScopeGuard` can create one.**

- `ScopeGuard.authorize(ip, port, proto)` takes an **IP address**, never a hostname. It checks,
  in order: hard-deny list → exclusions → inclusions → time window. It returns a `Permit` or
  raises `OutOfScope`. Every decision is written to the audit log.
- **Hostnames** are resolved by Sussus itself. Each resolved address is authorised separately,
  and the connection is made to that exact IP (the hostname is used only for SNI and the `Host`
  header). This closes the gap between "checked" and "connected" (DNS rebinding / round-robin
  answers pointing out of scope). A hostname listed in scope never implicitly authorises the
  addresses it resolves to if those are public and not listed. A resumed scan resolves the names
  again: a name counts for the addresses it has now, or for those it had if DNS has no answer.
- **HTTP redirects** are never followed automatically (`follow_redirects=False`). The HTTP
  client handles each hop itself: parse `Location` → resolve → authorise → connect. An
  out-of-scope hop is recorded as "redirect to out-of-scope target, not followed". Hop limit 5.
- **Nmap** receives only IP literals that already hold a permit, always with `-n` (no DNS), and
  the engagement exclusions are also passed with `--exclude` as a second barrier. Nmap never
  gets a CIDR larger than what the guard approved address by address.
- **Hard-deny list** (cannot be overridden by the file): multicast, broadcast, `0.0.0.0/8`,
  unspecified, and the scanner's own addresses. Loopback and link-local (including cloud
  metadata `169.254.169.254`) are denied unless listed explicitly.
- **Private by default**: RFC 1918, CGNAT is *not* treated as private, IPv6 ULA `fc00::/7`.
  A public address requires three things: it is listed explicitly (no public range wider than
  a configurable prefix without `allow_large_public_ranges`), `allow_public: true` is set, and
  the operator types the engagement reference at start-up. Non-interactive runs must pass
  `--confirm-authorization <reference>`; the confirmation is audited.
- **IPv6**: addresses are canonicalised; IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is unwrapped
  before the check so it cannot bypass an IPv4 exclusion. Zone ids are rejected.
- **Time window**: checked at start and before every task. When the window closes, running
  tasks finish their current request, state is saved, and the scan stops as "paused: window".
- **Architecture test**: a unit test walks the AST of the whole package and fails if anything
  outside `sussus.net` imports `socket`, `ssl`, `httpx`, `asyncio.open_connection`,
  `subprocess`, or `dns.*query`. Plugins receive a `ProbeContext` bound to one
  host/port and have no other way to reach the network.

### `engagement.yaml` (shape)

```yaml
engagement:
  id: ACME-2026-014
  client: ACME AS
  authorized_by: { name: "...", role: "...", contact: "..." }
  agreement_ref: "SoW ACME-2026-014, signed 2026-11-20"
  operator_contact: security@example.org      # goes into the User-Agent
  window: { start: "2026-12-05T18:00+01:00", end: "2026-12-06T06:00+01:00" }
scope:
  include: ["10.20.0.0/24", "fd00:20::/64", "intranet.acme.example"]
  exclude: ["10.20.0.1", "10.20.0.200-10.20.0.210"]
  allow_public: false
limits:
  global_rps: 50
  per_host_rps: 5
  per_host_concurrency: 2
  max_hosts_parallel: 10
report: { language: nb }
```

The SHA-256 of the file is stored in the audit log and in every scan record. A resumed scan
refuses to continue if the hash changed, unless `--accept-scope-change` is given; the new
(current) scope is always the one enforced.

## 5. Detection only (rule 3)

- The plugin API exposes **read primitives only**: `tcp_banner`, `tcp_exchange` (fixed,
  reviewed payloads), `http_get/head/options`, `tls_probe`, `dns_query`. There is no generic
  "send arbitrary HTTP method" for YAML plugins; the HTTP client rejects anything other than
  `GET`, `HEAD`, `OPTIONS`.
- No credentials are ever guessed. No plugin takes a wordlist. The only credentials Sussus
  uses are those the operator supplies for authenticated SSH scanning
  (`docs/ssh-auth-scanning.md`): exactly one identity per listed host, offered once per
  host per scan, never on a host it is not listed for, never retried after a failure, and
  never stored, logged or reported. A host key that does not match the engagement's pin or
  known_hosts ends the connection before any credential is sent.
- Response bodies are capped (default 64 KiB read, 2 KiB stored as evidence).
- **Evidence redaction**: when the evidence itself is sensitive (`.env`, `.git/config`,
  Redis `INFO`, phpinfo), the finding stores key names, sizes and a hash, with values masked.
  The report proves exposure without becoming a leak.
- **NSE**: scripts are selected by **explicit name from an allow-list**, never by category
  (`-sC` is not used). At start-up Sussus reads Nmap's `script.db` and refuses any script that
  is not in category `safe` or that is in `exploit`, `brute`, `dos`, `intrusive`, `fuzzer`,
  `malware`.
- Lab acceptance: integration tests snapshot each lab service's state before and after a scan
  and require them to be identical.
- **Web testing** (`docs/web-app-testing.md`, approved 2026-12-03) is the one place where
  Sussus sends input of its own choosing to an application, and only as far as the
  engagement's `web` section allows, signed by the authoriser: inert markers in GET
  parameters (level `active`), intrusive probes from fixed templates (`intrusive: true`:
  `sleep`/`echo`/`ping 127.0.0.1`, a fetch of Sussus's own callback URL, a known harmless
  file matched by signature and never stored), and submission of forms found on listed
  targets and form paths (level `full`). The only variable parts of a template are a random
  marker of `[a-z2-7]` and a delay. `ALLOWED_METHODS` of the HTTP client is unchanged; a form
  is sent only by `GuardedFormSubmitter` with its own permit. Every such request is audited,
  and every submission is reported as data left behind.
- **Authenticated SSH** (`docs/ssh-auth-scanning.md`, approved 2026-12-06): commands are
  constant strings from `net/ssh.py`'s table, chosen by id and level; nothing from the
  target or the operator is ever put into a command. No PTY, no subsystems (SFTP), no
  environment variables, no forwarding of any kind. The SSH "exec" request hands the
  string to the account's login shell (sshd(8): "via the user's shell using its -c
  option"), so "no shell" is not a property Sussus can promise; the guarantee is that the
  string is fixed and reviewed. Output is attacker-controlled input: size-capped, parsed
  defensively, and only the parsed facts are stored. The report lists the commands that
  ran and says that the login left records in the target's logs.
  A server that identifies itself as OpenSSH for Windows gets only commands marked for Windows,
  and no other server gets those. Its default shell runs the string: `/c "<string>"` for cmd,
  `-c` for PowerShell (`docs/ssh-windows.md`).
  With `ssh.sudo: true`, the two `sudo`-level commands of the table run as `sudo -n`;
  Sussus never sends a sudo password, and the target's own sudoers rule
  (`docs/ssh-sudo.md`) limits the account to exactly those commands.

Borderline checks that I want you to approve explicitly are listed in section 15.

## 6. Visible and traceable (rule 4)

- User-Agent: `Sussus/<version> (authorized security scan; engagement <id>; contact <operator_contact>)`.
- Never used: fragmentation, decoys, source-port spoofing, MAC spoofing, randomised timing for
  evasion, proxy chains, header tricks against WAFs. Nmap arguments are built from a fixed
  allow-list of options; a unit test asserts no evasion flag can be emitted.
- **Audit log**: `audit/<engagement-id>.jsonl`, opened with `O_APPEND` and an exclusive lock
  (one writer). Lifecycle records are fsynced immediately, others at most once per second and
  on close. Each record carries the SHA-256 of the previous record (hash chain), so edits and
  removed records are detectable with `sussus audit verify`. A chain cannot protect its own
  end: to detect a removed tail or an edited last record, the operator stores the *head*
  (record count and last hash, printed after every run) outside the scan host and passes it
  to `audit verify --expect-records/--expect-hash`. Records: scan start/stop, OS user and
  `--operator`, engagement hash, authorisation confirmation, every scope denial, every
  target/port/check executed, every skip with reason. No secrets, no response bodies.
  If the log cannot be written, no further traffic is sent.

## 7. Gentle on targets (rule 5)

- Token bucket globally and per host; per-host concurrency cap; connect/read timeouts on
  every call.
- Per-host circuit breaker: after N consecutive timeouts/resets the host is backed off
  exponentially, then marked "degraded, remaining checks skipped" instead of being hammered.
- Nmap is run with `--max-rate`, `--max-parallelism` and `--host-timeout` derived from the
  engagement limits, timing template never above `-T3`, default version intensity. The TCP
  port sweep has its own cap of 8 outstanding probes; version detection runs on the open
  ports only, at `per_host_concurrency`.
- Ctrl+C: first signal stops scheduling, cancels work in flight (which terminates Nmap) and
  persists state so the scan can be resumed. Second signal aborts immediately.
- `--dry-run` only builds and prints the plan. The planning code has no access to a network
  backend at all (the architecture test enforces it), and tests run it with every socket and
  process primitive patched to fail. DNS is not resolved in dry-run (it would be traffic);
  hostnames are shown as "to be resolved and re-checked".

## 8. Target data stays local (rule 6)

- `sussus db sync` is the **only** command that talks to the internet. It uses a dedicated
  client with a fixed allow-list of source hosts and downloads **whole datasets**, never
  per-product or per-CVE queries derived from scan results.
- Scan-time lookups hit only the local SQLite file. The scan client cannot reach anything
  outside scope; the sync client cannot reach anything except the source hosts.
- Secrets (`SUSSUS_NVD_API_KEY`, …) are read from the environment into `SecretStr`. A structlog
  processor redacts known secret values and common token patterns from every log line.

## 9. Discovery

- `Scanner` protocol with two implementations:
  - `NmapScanner`: runs Nmap as a subprocess, `-oX -`, parsed with `defusedxml` into typed
    models. Unprivileged: `-sT -sV`. With raw sockets: `-sS -sV`, ARP/ICMP discovery and a
    short UDP list (53, 111, 123, 2049, 11211). SNMP (161) is left out: Nmap's version
    probe for it sends the community string `public`, which is a credential guess.
  - `ConnectScanner`: asyncio connect scan + banner grab, used when Nmap is missing. Less
    accurate service detection; the report states which engine was used. It sends one
    `HEAD /` to silent plain-HTTP ports and one TLS handshake to silent conventional HTTPS
    ports (`TLS_HTTP_PORTS`), and sets `tls` from those (decision log, 2026-12-04).
- Nmap is called as an external process (no GPL Python bindings linked in).
- When `-sV` finds no match, Nmap names a TCP port from its port table (`unknown` if the
  table has nothing). If the service fingerprint (`servicefp`) shows a probe answer that
  starts with an HTTP/1.x status line, the parser names the service `http` (TLS kept from
  `tunnel="ssl"`), so the checks that select web servers by name run on it, as they do
  under the connect engine. Nmap's own name is kept in `extra_info` (decision log,
  2026-12-04).
- Service → **CPE 2.3**: Nmap's CPE 2.2 URIs are converted; a small curated mapping covers
  products where Nmap gives a name but no CPE. Anything unmapped is kept as "unidentified
  product" and reported, not silently dropped.

## 10. Vulnerability database

### What was verified on 2026-12-01

| Source | Verified | Still to verify before implementing (Phase 3 gate) |
|---|---|---|
| NVD policy | NIST page: from 2026-04-15 only KEV, federal-use and EO 14028 critical software are prioritised; others are "Lowest Priority – not scheduled"; pre-2026-03-01 backlog is "Not Scheduled"; NVD no longer routinely adds its own score when the CNA gave one | Exact `vulnStatus` strings in API output |
| NVD API 2.0 | Rate limit 5 req/30 s without key, 50 with key (official page via search snippet) | Docs pages are JS-rendered and could not be read by my fetch tool: date-range limits, page size, required attribution notice, key header. Will be read in a real browser before coding |
| CVE List (cvelistV5) | Daily baseline zip `YYYY-MM-DD_all_CVEs_at_midnight.zip`, hourly delta zips; records in 5.0/5.1/5.2 format; containers: CNA, "CVE Program Container", optional ADP containers; governed by CVE Program Terms of Use | Terms-of-use text; internal zip layout; delta manifest fields |
| CISA Vulnrichment | SSVC for all analysed CVEs, CWE/CVSS for some, KEV block; **CPE only until 2024-12-10**; pushed into CVE records as the CISA ADP container; CC0 | Exact ADP container title/shortName |
| EPSS | Free; bulk daily CSV is the intended way to mirror, API is for small lookups; attribution requested | Current CSV host (it has moved), exact terms on first.org |
| EUVD | Unofficial descriptions of the API only | Official API docs, any bulk export, rate limits, terms |
| endoflife.date | API v1 exists (beta, reworked May 2025) | Endpoint list, rate limits |
| CISA KEV, OSV | Not yet checked | Feed URL/schema; OSV bulk export per ecosystem |

### Source selection

| Source | Role | v1? | Why |
|---|---|---|---|
| CVE List V5 | Backbone: every CVE, CNA scores and affected products, CISA ADP data | Yes | Complete, bulk-downloadable, covers what NVD no longer enriches. Makes a separate Vulnrichment sync unnecessary |
| NVD API 2.0 | CPE match criteria and NVD scores where they exist | Yes | Still the best CPE applicability data for the CVEs it does enrich |
| CISA KEV | Known exploitation | Yes | Top prioritisation signal |
| EPSS | Exploit probability | Yes | Second prioritisation signal |
| endoflife.date | EOL dates | Yes | Drives the "unsupported software" check |
| OSV (npm only) | JavaScript library advisories | Phase 4, if bulk export terms allow | CPE data for JS libraries is poor; OSV is package-native |
| EUVD | Extra scores/aliases | Deferred, adapter slot kept | No verified bulk export or terms; little data not already in the sources above |

### Schema principles

- Two databases: `vulndb.sqlite` (shared, rebuildable, no customer data) and one
  `engagement.sqlite` per engagement (customer data). Deleting a customer's data is deleting
  one directory.
- **Provenance on every datum**: scores and product applicability are stored as rows keyed by
  `(cve_id, source)` — e.g. `cve_metric(cve_id, source, cvss_version, vector, base_score)`,
  `cve_affected(cve_id, source, cpe/vendor/product, range fields)`. Sources are never merged
  into one "truth" row. The source used for a finding's severity is chosen by a documented
  precedence order and shown in the report.
- `source_sync(source, last_success, cursor, record_count)` gives incremental sync and lets
  the report state how old the data is. A scan warns if the database is older than 7 days.
- Each source is an adapter: `fetch → raw cache on disk → normalise → upsert`. Adapters are
  tested against recorded files only.

## 11. Matching and confidence

- CPE matching follows the NVD applicability model (vendor/product/version/update with
  `versionStart/End Including/Excluding`). CNA "affected" ranges from CVE records are
  normalised to the same internal range type.
- Version comparison is our own tolerant comparator. A version that cannot be parsed is never
  guessed: the candidate is reported as `possible` with the reason.
- **Unrated ≠ low**: a CVE with no score or no product data gets severity `unrated`
  ("ikke vurdert"). It has its own bucket in the report and never sorts below Low.
- Confidence:

| Level | Meaning | Example |
|---|---|---|
| `confirmed` | The vulnerable behaviour or configuration was observed directly | Server completed a TLS 1.0 handshake; Redis answered `INFO` without auth |
| `probable` | Strong indirect evidence, more than one independent signal | Version match **and** a vulnerable feature/config is visibly enabled |
| `possible` | Version match only | `Apache/2.4.49` banner vs CVE range. Banners with distro packaging (`Debian`, `Ubuntu`, `el9`) add an explicit "fix may be back-ported" note |

## 12. Plugins

- Common metadata (Pydantic): `id`, `name`, `category`, `severity`, `cvss` vectors, `cve`,
  `cwe`, `description`, `remediation`, `references`, `applies_to` (service names, ports, CPE
  patterns), `requires` (e.g. `nmap`, `raw_sockets`).
- **YAML plugins**: banner match or HTTP request + matchers (status, header, regex, body
  hash) + evidence extractor. Regexes are compiled with length limits to avoid ReDoS on
  hostile responses.
- **Python plugins**: subclass `Plugin`, implement `async def run(ctx: ProbeContext) -> list[Finding]`.
- Loader discovers the built-in directory plus `--plugin-dir` (Python files there only with
  `--trust-plugin-code`); every plugin is validated at
  start-up (schema, unique id, forbidden methods, references resolvable) and the scan refuses
  to start on an invalid plugin.
- **Replay harness**: `ProbeContext` is an interface; tests inject a recorded-transcript
  implementation, so every plugin is unit-tested offline against captured responses.
- Protocol probes are implemented natively where the exchange is small and well specified:
  - **TLS**: a minimal hand-built ClientHello per protocol version/cipher group, parsing only
    the ServerHello/alert. Reason: modern OpenSSL builds cannot offer SSLv3/TLS 1.0, so the
    stdlib `ssl` module cannot detect them; `sslyze` would work but is AGPL. Certificates are
    parsed with `cryptography`.
  - **SSH**: read banner and the server's `KEXINIT`, then disconnect. No auth attempt.
  - HTTP, Redis, Memcached, MongoDB, Elasticsearch, Docker API, FTP, rsync, VNC, Telnet, DNS
    (`dnspython`): native.
  - **SMB, RDP, NFS**: via allow-listed safe NSE scripts in v1 (hand-rolled SMB/RDP packets
    are a larger risk than a vetted script). These checks report "not run: requires Nmap"
    under the fallback scanner.

## 13. Findings, prioritisation, reporting

- **Stable id**: `sha256(host_ip | proto | port | plugin_id | discriminator)` where the
  discriminator is e.g. the CVE id or the exposed path. Same issue on the same service → same
  id across scans, which is what makes `diff` (new / closed / unchanged) and dedup trivial.
- **Priority** (checked against lab data in phase 5, documented in `docs/priority.md`):
  - `C = highest stored CVSS base score / 10` (3.1 or 4.0), or the midpoint of the severity
    band for a finding without one; `E = EPSS probability`, or `E = C` when no EPSS exists
    (configuration findings are not penalised for lacking a CVE).
  - KEV and `confirmed`: `score = 95 + 5·C`; KEV otherwise (a version match): `score = 90 + 5·C`.
    Otherwise: `score = 90 · (0.5·E + 0.5·C)`. (Until 2026-12-07 KEV was `90 + 10·C` for
    every confidence; decision log "KEV for check findings, confirmed before guesses".)
  - `unrated` findings are not scored. They sort just below a High with CVSS 7.0 and no EPSS
    (62.999), or, when in KEV, just below a KEV finding with CVSS 7.0 in their band (98.499
    confirmed, 93.499 otherwise): never below Low, and a KEV finding always outranks a
    non-KEV one. Outside KEV, confidence is shown and used as a tie-breaker, never as a
    multiplier — a `possible` KEV match still comes before every non-KEV finding.
- **Reports**: one self-contained HTML file (inline CSS, no scripts, no external requests,
  print stylesheet for PDF) with executive summary, scope and method, findings by priority,
  per-host view, optional changes since a baseline scan, raw-data appendix; plus JSON and CSV
  (`docs/report-format.md`). Text comes from `nb`/`en` catalogues and the checks'
  translations. Evidence is attacker-controlled input, so templates use strict autoescaping,
  links are http(s) only and the report carries a restrictive CSP `<meta>`; CSV cells are
  guarded against formula injection, also after `;` and line breaks inside a cell.
- **Diff**: a finding missing from the newer scan is *closed* only when the newer scan looked
  again: its check ran on that service (`check_runs`), or the port was certainly probed and
  is now closed. Otherwise it is *not re-tested*, with the reason (host down or incomplete,
  port not probed, the two scans disagree on TLS for the port, check needs Nmap, no answer,
  no version seen, no database).
- **Resume**: the scan is a table of idempotent tasks (`host × stage × plugin`) with status in
  the engagement database. `scan --resume <scan-id>` re-validates the engagement and continues
  with tasks not marked done, with the port list the scan started with.

## 14. Tooling

| Choice | Reason |
|---|---|
| `uv` + `uv.lock` | Reproducible, hash-locked installs; fast in CI |
| Typer | Typed sub-commands on top of Click |
| Pydantic v2 | Validation at every boundary (engagement file, plugin metadata, source records) |
| httpx | Async, lets us own redirect handling and connect to pinned IPs |
| SQLite (stdlib `sqlite3`, WAL) | No server, one file per engagement, easy to hand over or delete |
| structlog | JSON logs with a redaction processor |
| Ruff, mypy `--strict`, pytest, pytest-asyncio | Quality gates, all run in GitHub Actions |
| defusedxml, cryptography, dnspython, Jinja2, PyYAML (`safe_load` only) | Narrow, well-maintained, permissively licensed |

Development happens inside WSL. The repository stays in `D:\Sårbarhetsscanner`
(`/mnt/d/...`), with the virtualenv placed on the Linux filesystem for speed.

### Lab

- Docker Compose, network declared `internal: true` (no route out), fixed IPv4 subnet plus an
  IPv6 ULA subnet.
- The scanner runs **as a container on the lab network** for integration tests, so behaviour
  is identical on WSL, native Linux and CI.
- A **canary** container sits on a second network that is *not* in scope and logs every
  connection attempt. Integration tests assert the canary saw nothing, including when lab
  services redirect to it or lab DNS names resolve to it.
- Planted services cover every built-in check category (weak TLS, weak SSH, exposed web files,
  unauthenticated data stores, SMBv1, AXFR, …).

## 15. Open points that need your answer

1. **Anonymous FTP** is detected by logging in as `anonymous` once. It is a login, but with a
   published, non-secret account and no guessing. OK to include? (My recommendation: yes.)
2. **Open resolver** check: one recursive query through the target resolver makes *it*
   contact third-party name servers. Recommendation: one query for a fixed IANA-reserved name
   (`example.com`), configurable, and documented in the method section.
3. **Zone transfer**: request AXFR, stop reading after the first 20 records, store record
   count and the first 5 names as evidence. OK?
4. **SMB/RDP/NFS via allow-listed safe NSE scripts** rather than native code in v1. OK?
5. **HTTP `TRACE`**: send one `TRACE` request (read-only by spec) or infer from `OPTIONS`
   only? Recommendation: `OPTIONS` only in v1.
6. Do you have an **NVD API key**? Without one the first sync is roughly ten times slower.
7. Is there a **GitHub repository** (private) I should target for CI, or do you create it and
   add the remote yourself?

## 16. Phases and exit criteria

| Phase | Content | Done when |
|---|---|---|
| 0 | This document | Approved by owner |
| 1 | Engagement model, `ScopeGuard`, `net` skeleton, audit log, rate limiter, CLI skeleton (`scope validate`, `scan --dry-run`), data model, CI | Scope test suite green (CIDR edges, exclusions, IPv6, mapped addresses, hostnames resolving out of scope, redirects); Ruff/mypy/pytest green in CI |
| 2 | Docker lab + canary, `NmapScanner`, `ConnectScanner`, CPE normalisation | Demo: lab scan lists hosts/ports/services with CPEs; canary log empty |
| 3 | Source adapters, `db sync`, matching, confidence, EOL | Doc/terms check per source recorded in `docs/data-sources.md`; demo: version-based CVE and EOL candidates for lab services, each with source |
| 4 | Plugin framework, replay harness, ≥ 25 built-in checks, plugin guide | Every plugin has a replay test; demo: planted lab issues found; lab state unchanged |
| 5 | Finding ids, dedup, prioritisation, HTML/JSON/CSV, `diff` | Demo: report from lab scan in `nb` and `en`; diff between two lab states shows new/closed/unchanged |
| 6 | End-to-end test, resume test, README, packaging | All "done when" criteria in the brief demonstrated |

| 7 | Web testing: engagement `web` section, production confirmation, crawler, passive page checks (`docs/web-app-testing.md`) | See `docs/web-app-testing.md` section 10 |
| 8 | Web testing: browser containment spike, level 2 probes and DOM XSS, intrusive probes and the callback listener | See `docs/web-app-testing.md` section 10 |
| 9 | Web testing level 3: form submission on listed forms (amends rule 3) | See `docs/web-app-testing.md` section 10 |

| S0-S4 | Authenticated SSH scanning (amends rule 3 and section 5); S4 `ssh.sudo` (`docs/ssh-sudo.md`) | See `docs/ssh-auth-scanning.md` section 10 |

Later, not now: scheduled scans. (The `sudo` switch of SSH scanning was approved and built after S3: S4.) (A local web UI was added after
phase 6 at the owner's request; see the decision log.)

## 17. Decision log

**2026-12-01, approval.** Section 15 points 1–5 accepted as recommended: anonymous FTP login
is allowed; open-resolver check uses one query for `example.com` (configurable); AXFR stops
after 20 records; SMB/RDP/NFS use allow-listed safe NSE scripts; `OPTIONS` only, no `TRACE`.
Points 6 (NVD API key) and 7 (GitHub repository) are still open.

**2026-12-01, phase 1 implementation.**

- A `Permit` carries an HMAC tag keyed by a secret held only by the issuing `ScopeGuard`.
  The first design (a private sentinel object) allowed a permit to be copied with a different
  address inside the process; the tag makes any altered or hand-made permit fail
  `ScopeGuard.verify`, which runs immediately before every connection.
- The HTTP transport re-checks that the destination IP and port of each outgoing request
  equal those in its permit. This is a second barrier below the redirect logic.
- Every address of a scope entry is a target, including the first and last address of a CIDR
  block. An entry is a scope statement, not necessarily one subnet, so network/broadcast
  addresses are not guessed.
- IPv6 ranges too large to enumerate (more than 65 536 addresses in total) define what is in
  scope but are not swept; only individually listed addresses and hostnames inside them are
  scanned. Multicast-based IPv6 discovery is not used because multicast is on the hard-deny
  list.
- A dry run writes one `dry_run` record to the audit log. It resolves no hostnames.
- `psutil` added to enumerate the scanner's own interface addresses for the hard-deny list.

**2026-12-02, adversarial review of phase 1.** Four reviewers attacked the phase 1 code and a
second agent tried to reproduce each finding; 27 of 28 verified findings were real. None had
caused traffic, because live scanning did not exist yet. Changes that affect behaviour:

- `scope.exclude` accepts only addresses, networks and ranges. A hostname there only blocked
  requests using that name; the host was still swept by IP.
- Entries that look like a damaged IP address or Nmap shorthand (`10.20.0.200-210`,
  `10.20.0.5O`) are rejected instead of being read as hostnames. Hostnames must be ASCII
  (write the `xn--` form). Duplicate YAML keys and merge keys are rejected. Window times must
  be ISO-8601 strings with an offset.
- **Only hostnames listed in `scope.include` are ever sent to a resolver** (a DNS query is
  traffic, and a redirect lets the target choose the name). A redirect to an unlisted name
  is reported as blocked. This is stricter than the first design, which resolved the name
  and then checked the address.
- Cloud metadata addresses (169.254.169.254, fd00:ec2::254) are their own class: scannable
  only when listed on purpose, never through a hostname or a wider range.
- HTTP client: URLs with `user:password@` are refused; no cookie jar; no connection reuse;
  callers may set only a small allow-list of headers, and those are not forwarded to another
  host after a redirect; the body cap applies to raw bytes; one audit record per request
  sent, whatever the outcome; a total deadline per request.
- Rate limiter: no start-up burst (one token), so the configured rate holds from the first
  second.
- The backend itself verifies permits, and a permit is re-issued after waiting in the rate
  limiter, so a long queue can neither use a stale permit nor outlive the time window.
- The architecture test is now an import allow-list; backends may be named only by
  `sussus.cli.main`.
- Known and accepted: `per_host_concurrency` limits connection *attempts* in flight, not the
  lifetime of an open connection. To be solved by the plugin `ProbeContext` in phase 4.

**2026-12-02, phase 2.**

- Every live scan requires the operator to repeat the engagement id (interactively or with
  `--confirm-authorization`), not only scans with public addresses. One code path, and the
  confirmation is tied to one agreement.
- Discovery is one Nmap `-sn` run per batch of at most 256 addresses; port scanning is one
  Nmap process per live host, so progress is saved per host and a scan can resume.
- Nmap output is not trusted: a host in the XML that was not authorised makes the run count
  as failed. `--max-rate` does not limit `-sV` probes; `--max-parallelism` is set from
  `per_host_concurrency` to bound them.
- UDP/161 is not scanned (see section 9).
- The connect engine uses the port-scan budget (`limits.port_scan_pps`) with the circuit
  breaker off and a 3 s connect timeout: an unanswered port is a result, not a failing host.
  It never writes to a port outside a fixed list of plain-HTTP ports (raw-print ports would
  print the bytes), detects no TLS, and uses a curated list of 151 ports, not Nmap's data.
  (Superseded 2026-12-04: it now also sends a ClientHello to the conventional HTTPS ports
  and recognises TLS there; see "TLS handshake on conventional HTTPS ports".)
- CPE: Nmap's vendor names differ from NVD's for some products (`igor_sysoev:nginx`,
  `redislabs:redis`); the known aliases are added next to Nmap's own name. The product table
  and the aliases are **not yet validated against the CPE dictionary** (phase 3 test).
- Lab: verified on Docker 26.1.5 in WSL2. Integration tests take about nine minutes, mostly
  the connect engine probing 240 empty addresses one port at a time.

**2026-12-02, phase 3.**

- Every data source was checked against the live service before any code was written, and
  each fact was re-checked by a second agent. Results and real samples: `docs/data-sources.md`,
  `tests/fixtures/vulndb/`.
- Sources in use: CVE List V5 (backbone: all CVEs, CNA and CISA ADP scores and product data),
  NVD year feeds (CPE applicability and NVD's own scores), CISA KEV, EPSS, endoflife.date.
  NVD is read from its bulk JSON feeds, verified by SHA-256, not by paging the API (the API's
  result set shifts while paging). **The NVD API key is therefore not used.**
- Deferred: OSV (terms allow it, but nothing consumes npm advisories until the JavaScript
  library check in phase 4) and EUVD (dumps exist for id mapping and EU KEV only; the benefit
  over CISA KEV could not be demonstrated).
- Provenance: every score and every product statement is a row with its source (`nvd`,
  `cna:<name>`, `adp:<name>`). Sources are never merged. Severity is taken from the most
  trusted source that has a score (NVD, then the CNA, then an ADP) and the newest CVSS version
  it gives; the finding names the source used. No score at all is `unrated`.
- Matching: a service with no detected version gets no CVE findings (never "every CVE of the
  product"). Version-only matches are always `possible`. NVD range bounds are compared with
  the CPE version attribute alone, as NVD's own expansion does (9.8p1 is inside "<= 9.8");
  CNA ranges are compared with the full version. Distribution package versions (rpm, deb) are
  never compared with an upstream banner version. A version that cannot be parsed is not
  guessed.
- CNA data: `versions[].changes` and `defaultStatus` are interpreted, because ignoring them
  marked fixed releases as affected in real records.
- End of life: a release cycle is end-of-life when its date has passed (strictly), using
  endoflife.date. Severity is High by policy (no more security fixes); confidence is
  `probable`, or `possible` when the service looks distribution-packaged.
- Priority score: implemented as documented in `sussus/findings/priority.py` (KEV first, then
  EPSS and CVSS; unrated findings listed directly after the High band).
- The db-sync client can reach only the listed data hosts (GET, https, default port), so a
  sync cannot touch a target, and the scan client cannot reach a data source.
- Measured on the first real sync (2026-12-02): 436 384 CVEs, 4.1 million product
  statements, 1.5 GB database, about 7 minutes on the dev machine. Lab scan with the database:
  239 findings; the planted Apache 2.4.49 flaws (CVE-2021-41773, CVE-2021-42013) rank first,
  both in KEV; nginx 1.18 and MongoDB 4.4 are reported as end-of-life.
- Known noise: NVD entries that list a product with no version (for example CVE-2008-3844
  for OpenSSH, which is about tampered RHEL packages) match every version. They are reported
  as `possible` like all version matches.
- The curated CPE product table from phase 2 was checked against the synced NVD data: two
  names were wrong (IIS, Express) and are corrected.

**2026-12-03, phase 4.**

- Plugin framework as planned in section 12: metadata validated at load (the CVSS 3.1 score
  is computed from the vector and the severity must match its band), YAML for fixed
  requests with literal matchers and bounded regexes, Python for conversations. Checks get
  a `ProbeContext` only: bounded TCP sessions, read-only HTTP, one TLS handshake, and
  allow-listed NSE scripts, all through `GuardedNet`. External plugin files are checked for
  imports before they are loaded (stops honest mistakes; not a sandbox).
- Every check has a positive and a negative transcript. Most are recorded in the lab
  against a planted service and its hardened twin; synthetic ones are labelled as such
  (NFS, SSL 3.0/RC4/EXPORT acceptance, TLS hostname mismatch, the SMB fixtures, which are
  Nmap output from the lab transplanted into the transcript). Replay fails if a check sends
  anything other than what it sent in the lab.
- 39 built-in checks (corrected in phase 6; this entry first said 38): the three reference
  checks, five families built in parallel and the two inventory checks below. By family:
  web 14, services 10, TLS 6, SSH 4, DNS 2, SMB 2, RDP 1. Each family was reviewed adversarially against the whole lab (false
  positives first) and fixed; 28 reviewer findings were real and fixed.
- Framework changes the families asked for: NSE check runs skip `-sV` (it took 80 s of a 60 s
  budget against an NLA-only RDP server); host-script output reaches checks (SMB scripts
  are `hostrule`); `per_host` checks run once per host (SMB on 139 and 445); an observation
  may carry its own CVSS vector (open Tomcat Manager 9.8 next to status pages 5.3; CORS
  without credentials 4.3); HTTP transport errors count as "no result", not "plugin error";
  the certificate handshake excludes anonymous suites.
- Decisions on the families' open questions: `ssh-weak-mac` keeps `umac-64` (low; RFC 4418
  calls 64-bit tags adequate for many uses, so the description says so) and therefore
  reports stock OpenSSH; `tls-cert-hostname-mismatch` keeps the CN fallback for
  certificates without DNS names (RFC 6125 6.4.4; RFC 9525 forbids it, and the summary
  cites both); `rdp-no-nla` keeps its fixed 19-byte X.224 request as a fallback when the
  Nmap script fails (read-only, no cookie, closes before TLS); IIS directory listings and
  default pages are not detected (no primary source for the markup); the open Tomcat Manager
  stays in the CI lab (internal network, no Docker socket).
- Third-party components: OSV (npm, GitHub advisories) added as a source. `web-js-libraries`
  identifies libraries by licence banner (confirmed) or versioned path (probable) and fetches
  only same-origin scripts; `web-app-versions` reads generator tags and `X-Powered-By`.
  Components are matched locally against the database. OSV limits: advisories without a CVE
  alias are not stored, CVSS 4.0 vectors are not scored, `last_known_affected_version_range`
  is ignored.
- State-unchanged test: the lab integration run snapshots every planted service (container
  start time and restart count, data counts, served files and configuration) before the
  scans and compares after.
- Lab demo (2026-12-03, WSL2, 51 hosts up, 18 ports, all 39 checks): the Nmap engine found
  every planted weakness (120 findings), the connect engine all except the four that need
  Nmap (85 findings); hardened twins only showed findings that are true of them (missing
  security headers, self-signed lab certificates, no HSTS). The integration test asserts
  both. Known gaps: the connect engine marks no service as TLS (true then; since
  2026-12-04 it recognises TLS on conventional ports), so web checks on 443 send
  plain HTTP there and TLS-only weaknesses are found by the Nmap engine only;
  `dns-zone-transfer` needs a zone name in scope, which the main lab engagement does not
  have (its positive is recorded from the family's own scanner).

### Phase 5 (2026-12-03): reports and diff

- CI found two lab services that crash only on GitHub runners (kernel 7.0, Docker 29).
  FreeRDP's server raced Xvfb (fixed by waiting for the X socket). vsftpd's standalone
  listener dereferenced NULL (seen in `dmesg` on a throwaway debug branch); the lab now runs
  vsftpd in inetd mode under `tcpserver`, verified with 30 logins on a runner.
- Store schema 2 adds `scan_info` (engagement text and hash, port list, engine, checks,
  vulnerability-database state) and `check_runs`: per service and check, whether it `ran`,
  gave `no_result`, hit an `error` or was `not_run`, with a reason. Only `ran` proves
  absence, which is what lets `diff` tell *closed* from *not re-tested*.
- Diff coverage rules are in `report/diff.py`. Two cases came from the lab rather than from
  design: a per-host check (SMB) answers on one port and records "answered on port N" on the
  others, and the connect engine did not detect TLS then (it now does on conventional
  ports only), so web checks against 443 "ran" with plain HTTP. A finding is therefore not closed when the scans disagree on TLS for its port
  (`service_differs`).
- A scan cannot be resumed with another `--ports`: hosts finished before the stop used the
  first list, and the diff relies on the recorded list.
- Check names, descriptions and remediation have Norwegian translations in each check's
  metadata (`PluginMeta.translations`), so a new check brings its own text and the core is
  untouched. A check without one falls back to English.
- Priority: an unrated finding used to sort in a block of its own; it now sorts just below a
  CVSS 7.0 High (or KEV equivalent), so a KEV finding always outranks a non-KEV one.
- Lab demo (2026-12-03, WSL2, all 15 integration tests green). Nmap scan then connect scan
  of the main lab: 85 unchanged, 3 new, 0 closed, 38 not re-tested (34 `service_differs`
  on TLS ports, 4 `check_not_run` for the checks that need Nmap); before the TLS rule the
  same pair reported 28 planted weaknesses as closed. Diff target .15: two scans in the same
  state differ in nothing; after switching state, the exposed `.git` is closed (check ran),
  the exposed `.env` is new and the two header/default-page findings are unchanged. Reports
  in nb and en (HTML, JSON, CSV) were written from the third scan with the second as
  baseline; the test checks the CSP, the language, the CSV rows and that the `.env` secret
  value is redacted.

### Phase 6 (2026-12-03): end to end, resume, packaging

- The plugin import check was red-teamed (an adversarial review wrote plugins meant to
  get past it). The first version was a deny-list and lost: a module used as a value,
  `from enum import bltns`, `typing.get_type_hints` on a string annotation, a pydantic
  model's string annotations, class patterns in `match`, `type()` with three arguments and
  frame attributes each reached code or the raw network. It is now an allow-list per module
  (its `__all__`, never a module as a value), with string annotations allowed only inside
  `Literal`. A static check of Python is still not a sandbox, so an external Python plugin
  loads only with `--trust-plugin-code` and `scan_authorized` records each file's SHA-256.
  YAML plugins need no flag: the engine sends their one request. Real isolation (a child
  process without network, the probe context over a pipe) is left for later.
- Resume, reviewed against real stops: targets are registered on every run, so a stop
  before hostnames were resolved no longer ends as `completed`; pending discovery tasks for
  targets no longer in scope are skipped with a `scope_denied` audit record; check tasks are
  registered before the stop check, so a stop between the port and the check stage leaves
  the checks pending instead of lost; a completed scan cannot be resumed.
- Refusals are tested as a matrix: six commands that take an engagement file, fifteen kinds
  of unusable file, each with exit 2, no request and no audit log. Blank authoriser fields,
  agreement reference and client are invalid (they name nobody), and so is a finding with a
  blank evidence summary or severity source.
- Lab additions: the canary control checks each canary on its own (one count over both
  could pass with one deaf canary), a real SIGINT to the scanner process mid-scan followed by
  a resume, the JSON/CSV report of the lab scan field by field, the audit chain anchored to
  the printed head (with a wrong head refused), and nginx's own access log during the
  connect scan: only GET/HEAD/OPTIONS, the engagement User-Agent, at most `per_host_rps` a
  second.
- Nmap's own traffic, found through nginx's access log and decided by the owner on
  2026-12-03. `-sV` always runs Nmap's NSE scripts of category `version` (nmap.cc turns them
  on with service detection; no option turns them off), next to the script allow-list that
  governs the checks. In the lab `vmware-version` sent `POST /sdk`, `hnap-info` and
  `http-trane-info` fetched their paths, all with Nmap's User-Agent, and version detection's
  own probes (`GET /`, `OPTIONS /`) carry none. The category also holds `iec61850-mms`
  (Nmap calls it intrusive). The owner accepted this: Nmap may run with its own User-Agents
  and may run `vmware-version` and `iec61850-mms`. So the engagement User-Agent and the
  GET/HEAD/OPTIONS limit are rules for Sussus's own HTTP client, and the lab's access-log
  test covers the connect engine. A fix was built and checked in the lab (`--datadir` with
  a `script.db` that lists only the allowed scripts leaves `-sV` no version scripts to run,
  and version detection still works) and then dropped after that decision; it is the way
  back if that decision changes. The `snmp-info` version script never runs because
  UDP/161 is not scanned.
- Lab run (2026-12-03, WSL2): all 18 integration tests green. The connect scan's report
  holds 88 findings (68 confirmed, 20 probable), each with evidence, severity source and
  confidence. The resume test stopped a scan of .10-.40 after two hosts with a real SIGINT
  (exit 5); the resume completed it, found the planted weaknesses in the range, and the
  audit log verified against the printed head. The lab scanner runs as a normal user; the
  privileged paths have their own test (next entry).
- Privileged scan in the lab (`test_privileged_nmap_scan_finds_the_weaknesses_and_stays_in_scope`):
  `docker compose exec -u root` in the same scanner image (Docker's default `NET_RAW`), its own
  engagement id and files under `/tmp/root`, against .90-.115, a range that holds the
  excluded canary. The audit log shows `-sS`, `-PE` and `-sU` and no `-sT`, `53/udp` is
  found, the planted weaknesses in the range (SMB and RDP included) are found with no false
  positive on the twins, both canaries stay silent and the targets are unchanged. One gap:
  on a flat Ethernet segment Nmap as root pings local targets with ARP, not with `-PS`/`-PE`,
  so the test shows ICMP echo is requested, not that it was sent. Forcing it would need
  `--disable-arp-ping` on the allow-list, which was not worth it. The FreeRDP lab service now
  waits up to 30 s for its X display: when WSL restarts every container at once, 10 s was
  too short.
- Packaging: CI builds the wheel and installs it alone outside the checkout (`--version`,
  39 checks, a dry run); the quality job runs on Python 3.12 and 3.13. The acceptance
  criteria map to their tests in `docs/acceptance.md`.

### After phase 6 (2026-12-03): scan profiles, own-system basis, wizard and web UI

The owner asked for an easier way to test a target than writing YAML, with a choice of
scan types as in other scanners, and chose (2026-12-03) both a terminal wizard and a local
web UI, a separate "own system / lab" mode, and for the web UI live progress with stop,
reports and history, custom profiles and a dry-run preview. Design and use: `docs/ui.md`.

- Scan profiles (`scan/profiles.py`): ports plus a check selection by category, with
  `include`/`exclude`. Seven built-ins; custom profiles are `<id>.yaml` files read with the
  engagement file's strict loader, and may not reuse a built-in id. `scan --profile`
  defaults to `basic` (top-1000, every check), which is what a scan did before, so existing
  commands behave as they did. The profile is stored in `scan_info` and named in
  `scan_authorized` and `dry_run`; a resume with another profile is refused.
- `engagement.basis: own_system | agreement` (default `agreement`). `own_system` is enforced
  in the model, not in the forms: it refuses public addresses even with `allow_public`. The
  builder fills in the client and the authoriser (the operator) and records the confirmation
  time as the agreement reference. Typing the engagement id to start is unchanged; the
  prompt asks the operator to confirm ownership instead.
- The wizard and the web UI write ordinary engagement files through `parse_engagement`, so
  they are validated, hashed and audited exactly like hand-written ones, and the CLI can
  resume a scan started in the UI. Files are written 0600 with `O_EXCL`; different content
  under an existing id is refused.
- `sussus.service.scan` holds what `cli/main._live_scan` did (window, confirmation, Nmap
  lookup, store, `scan_authorized`, the runner, findings) without Typer, and is a second
  composition root (it may name `LiveBackend`). The CLI keeps its output and exit codes; the
  existing CLI tests were the safety net for the move.
- The web UI's listener (`net/ui_server.py`) is the only listening socket in Sussus. Its
  address is fixed to 127.0.0.1 with no option; the application (`sussus.ui`, no I/O, tested
  without a socket) adds a printed start token exchanged for a `SameSite=Strict` cookie, a
  CSRF token and `Origin` check on POST, a `Host` check against DNS rebinding and a CSP
  without inline script. `Referrer-Policy` is `same-origin` because `no-referrer` makes
  Chromium send `Origin: null` on form posts, which the Origin check (rightly) refuses.
- One scan at a time, in a background thread with its own event loop: the engagement's rate
  limits are per scan. The engagement store is opened in that thread (SQLite connections
  are tied to their thread; the first walkthrough failed on exactly this). Progress is read
  through a separate read-only connection. A scan recorded as running with no live job is
  shown as stopped unexpectedly and can be resumed.
- Report writing moved to `sussus.service.report`, shared by `sussus report` and the UI.
- Verified: unit and scope tests for the gate, preview (no packet, a `dry_run` record),
  refused starts, a full start-scan-report run against 127.0.0.1, profiles and the
  listener; a Playwright walkthrough in Chromium on Linux with the connect engine. Not run:
  the lab through the UI, the Nmap engine through the UI, Windows/WSL, other browsers.
- UI polish (2026-12-03, owner asked for a nicer look and a way back from a report): CSS
  and markup only (breadcrumbs, active menu item, severity tiles, report list with formats).
  A served HTML report gets a bar with links back to the scan and engagement, inserted
  after `<body>` in the response only: the file on disk is the deliverable and stays as
  written. The bar is plain HTML with inline CSS (the report policy allows no script) and
  is hidden when printed.
- The web UI and `sussus new` are English only (owner, 2026-12-03: translated UI text read
  oddly). The Norwegian catalogues, the UI's language cookie and `/lang`, and `sussus new
  --lang` are gone; the wizard asks for the report language instead, which `--lang` used to
  set implicitly. Reports are unchanged: the
  report language is still chosen per report, and profiles keep their `translations.nb`
  for the CLI.
- Devops check family, first pass (2026-12-03, owner chose it from a ranked list):
  `docker-registry-open` (GET /v2/ must be 200 with `Docker-Distribution-API-Version`, then
  the catalog), `jenkins-anonymous-read` (GET /api/json with `X-Jenkins`; `useSecurity:
  false` raises it to 9.8) and `kubernetes-anonymous-access` (kubelet GET /pods on 10250 and
  10255, API server GET /api/v1/namespaces on 6443). The API server's `/version` is never a
  finding: RBAC gives it to `system:unauthenticated` by default. Names of repositories, jobs,
  pods and namespaces stay out of reports (count and hash). The registry and Jenkins are real
  images in the lab. Kubernetes is a stub, like the Docker one, because a cluster needs a
  privileged container. Its bodies follow the PodList, NamespaceList and Status objects of
  the API reference, so the kubelet and API-server recordings show the documented shape and
  not a real server's answer. Left out: Actuator `heapdump`/`threaddump` (a HEAD may still
  make the JVM take the dump) and etcd (v3 reads are POST). Debug endpoints come next, with
  real applications in the lab.
- TLS in the connect engine (2026-12-04, found while verifying the infra checks: Consul with
  `ports { https = 8501 }` got Go's 400 and the check was recorded as `ran`). The engine
  marked no service as TLS, so `ProbeContext.http` spoke plain HTTP to TLS ports. It now
  reads the answer to its one `HEAD /` (sent only to silent ports in `PLAIN_HTTP_PORTS`,
  unchanged) and sets `tls=True` when (a) a 400 carries a known "plain HTTP sent to an
  HTTPS port" text, or (b) a bare 400 is followed by one completed TLS handshake through
  `GuardedNet.tls_handshake` (scope, rate limit and audit as for every other probe). The
  texts were copied from the sources, not from memory (`banners.py` cites the files): Go
  net/http writes a fixed reply with body for any method; Apache mod_ssl turns the request
  into `GET /`, so its 400 page and reason arrive even for HEAD; nginx's 497 page is not
  sent for HEAD (`header_only`), so nginx gives a bare 400 and needs case (b). A bare 400
  alone is not trusted: any HTTP server may send one. The 400 is now read to its end (the
  server closes) so that a body can be seen. Every decision is audited as `tls_detect`.
  Recognising TLS also lets the TLS checks run on such a port.
  Verified: a connect scan of a Go 1.24 HTTPS-only server on 127.0.0.1:8080 sent all 40
  check requests over HTTPS (all 200, before the change: 39 plain requests, all 400) and
  ran the TLS checks. Not verified against a real nginx or Apache (the bare-400 path is
  covered by a loopback TLS listener that answers like nginx).
- TLS handshake on conventional HTTPS ports (2026-12-04, owner's decision after the entry
  above left 443, 8443, 6443, 8501 and 6984 unrecognised). This widens what the connect
  engine sends: a silent port in `TLS_HTTP_PORTS` (every port the port table names
  `https`) now gets one TLS handshake through `GuardedNet.tls_handshake` after the banner
  wait, on a second connection; nothing is written on the first. A completed handshake
  sets `tls=True`; a failed one changes nothing. A ClientHello is what any client sends
  first on such a port, and nothing in `NEVER_SEND_PORTS` can be on the list (checked when
  the scanner is built). A port that greets or hangs up gets no handshake. Consul's 8501
  and CouchDB's 6984 joined the port table as `https`, for explicit port lists only (not
  in the curated top-N list): Consul's ports reference lists the HTTPS API on 8501,
  disabled by default (`https = -1` in `agent/config/default.go`), and CouchDB's
  `config/http.rst` serves HTTPS on 6984. TLS on other ports, and non-HTTP TLS
  (IMAPS, LDAPS, SMTPS), is still not recognised by this engine. Verified: a connect scan
  of Go HTTPS-only servers on 127.0.0.1:8443 and 127.0.0.1:8501 sent all 80 check
  requests over HTTPS (all 200, none plain) and ran the TLS checks. Not run in the lab
  locally (no Docker daemon here; CI's `lab` job runs it) nor on Windows/WSL. Run later
  the same day against CouchDB 3.5.1 `[ssl]` on 6984 and Consul 1.22.7 `https` on 8501
  (scratch containers on the lab network): the same check runs, verdicts and evidence as
  under Nmap. A Consul port with `verify_incoming` then cost the host every finding,
  those on 8500 included (fixed: "ELMAH verdict, CNA comparator text, Nmap on Windows").

### Web application testing (2026-12-03): proposal and approval

The owner asked for XSS, CSRF and similar web checks "as OWASP ZAP does, without
exploiting". The design is in `docs/web-app-testing.md`: a crawler locked to one origin, a
`web` section in the engagement (`level: off | passive | active | full`, listed targets),
passive page checks (level 1), inert GET markers in query parameters (level 2) and, as an
amendment to rule 3, submission of listed forms with a data-left-behind report (level 3).
The owner approved it the same day with three changes: level `full` is allowed on
`environment: production` behind a warning and a separate yes (CLI `ja`/`yes` or
`--confirm-production`, a checkbox in the web UI); the headless browser for DOM XSS is built
now (Playwright as an optional extra, every request routed through `GuardedHttpClient`, a
containment spike first); and path traversal, time-based SQL injection, command injection,
SSRF and file inclusion are added. Those five make the target do something (sleep, echo,
fetch a callback, read a known file), so they sit behind a separate `intrusive: true` that
the authoriser signs, and the only callback target is Sussus's own listener. Rule 3 now reads
"Detection only: no exploitation, no data extraction", and section 5 says what web testing
may send.

### Phase 7 (2026-12-03): crawler, page checks, web report

Milestones 1-3 of the web plan. The `web` engagement section with the production warning,
the crawler (`sussus/web/`: origin and base-path lock, deny list judged on decoded words,
redirects offered as links instead of followed, a hard request budget), `STAGE_WEB` in the
runner with one task per target and resume of an unfinished target as a whole, store schema
3 (`web_targets`, `web_pages`), ten page checks as pure functions over the crawled pages,
`location` on findings, diff rule 0 (a web finding is closed only when its target was
crawled again, its check ran and its page was fetched), a web section in the HTML report,
`web_targets` in the JSON export and `location` in the CSV.

Choices:
- Page checks are not plugins: they have no context and no network at all, so the plugin
  count (39) is unchanged. Their metadata uses `PluginMeta`, so the report and the nb
  translations work as for plugins.
- A web finding's id uses the origin's host, not its address, so an application that moves
  to another address keeps its findings.
- A redirect's `Location` is offered to the frontier at the same depth, so it passes the
  same origin, base-path and deny-list rules as a link; the client never follows redirects.
- `collections` and `itertools` stay off the import allow-list: the crawler uses a list
  with a head index and a `dict` subclass for counting.

Lab demo (`compose.d/webapp.yml`, .120 planted, .121 hardened twin, traps): a mini lab with
only the two web applications (IPv4; this machine's Docker has no IPv6) ran the integration
test function with the scan started from the host: 7 pages and 7 requests per target, all GET
with the engagement User-Agent; the traps were refused (deny list 2, excluded 1, outside the
base path 1, the canary as another origin) and never requested; `/srv/state` stayed
`intact`; 11 findings on .120 covering the nine checks that can fire over HTTP, 0 on .121.
The full lab run (with the canaries and the IPv6 target) is CI's `lab` job.

Not done yet, stated in `docs/web-app-testing.md`: `http-insecure-cookie` still reads only
`GET /`, same-origin JS files are not fetched for `web-dom-xss-sink`, and `web-mixed-content`
has no lab case (unit tests only).

### Milestone 4 (2026-12-03): contained browser, decision gate

The spike ran an escape page against a canary, first without containment (it reached the
canary 28 times over TCP, and over UDP through WebRTC), then with the planned containment:
context-wide routing through `GuardedHttpClient`, blocked service workers, closed WebSockets
and the flags. That stopped everything except WebRTC, whose STUN/TURN packets left over UDP
despite `--force-webrtc-ip-handling-policy`. The plan said to stop and report; the owner chose
the recommendation: Chromium runs in an empty network namespace (`unshare --net`, mapped root
in a user namespace), which stopped WebRTC too, and the browser is not started where no such
namespace can be made. Routing, the WebRTC-removing init script and the flags stay as inner
layers.

Choices:
- `find_browser` probes `unshare` (a process), so like `find_nmap` it belongs to the
  composition root; `BrowserSession` launches Chromium through a generated wrapper script
  (`unshare ... -- chromium "$@"`) passed as Playwright's `executable_path`. No backend
  method: traffic never leaves through the browser, only through `GuardedHttpClient`.
- Playwright is an optional extra (`sussus[browser]`) and a dev dependency, so mypy and the
  containment tests have it; CI's `quality` job installs Chromium and sets
  `SUSSUS_REQUIRE_BROWSER=1`, so those tests fail rather than skip. The first CI run
  showed what that is for: GitHub's Ubuntu 26.04 runner refuses unprivileged user
  namespaces (AppArmor), so the `quality` and `lab` jobs set
  `kernel.apparmor_restrict_unprivileged_userns=0`, as a Debian or WSL2 machine has it.
- The lab scanner gets Docker's default seccomp profile plus `unshare`
  (`lab/scanner/seccomp.json`, from `moby/profiles` `seccomp/default.json`, 2026-12-03) and
  no added capabilities.

Verified here: `tests/scope/test_browser_containment.py` (positive control, then the escape
page against `FakeBackend` with a canary on 127.0.0.1: no canary hit, only GET to the target
with the engagement User-Agent; the namespace has only `lo`), and `lab_browser.py` against the
lab web application on a local IPv4 bridge (status 200; 19 other-origin requests, one POST,
one WebSocket and two popups refused; only GET with the engagement User-Agent reached the
app; app state unchanged). Docker here can do neither IPv6 nor apt in builds, so the full lab
test (`test_browser_escape_page_reaches_nothing_but_the_target`, with the canary's own packet
log and WebRTC's UDP as positive controls) runs in CI's `lab` job only.

The lab test passed in CI's `lab` job on the second run (17 passed, 4 skipped). The first
run failed one positive control: the canary saw no WebRTC UDP from the uncontained browser.
The control now also opens WebRTC on a page that stays open and prints the gathered ICE
candidates. Locally the same Chromium sends STUN packets either way, and the CI run that
passed did not show which of the two pages sent them.

### Milestone 5 (2026-12-03): level 2 probes and DOM XSS

Built as designed in `docs/web-app-testing.md` sections 5.1-5.7, 5.10 and 5.11:
- `web/reflect.py`: markers and a small HTML lexer for reflection contexts. It knows when a
  backslash escapes a quote in a script string. Confirmation uses `html.parser`.
- `web/probes.py`: the probe engine behind a fetcher protocol, so it is unit-tested against
  a simulated application and its safe twin.
- `web/dom.py`: DOM XSS in `BrowserSession`, which gained per-session init scripts, a
  per-visit page script and an `inspect` function.
- `WebStage` runs them on listed targets at level `active` or `full`.

Choices:
- **Findings carry the parameter.** Findings get `parameter` (the probed query parameter).
  `diff` closes a probe finding only when the same path and parameter were probed to the end
  again, and closes a DOM finding only when its page was loaded in the browser to the end
  again. The CSV export gets a `parameter` column, and the report shows the parameter next to
  the location.
- **Similarity without `difflib`.** `difflib` is not on the import allow-list. Path traversal
  compares visible words as multisets (`2 * common / total`, the same measure as difflib's
  ratio). The values sent are removed first.
- **Stored input.** A stored marker is any issued marker in an answer to a request that did
  not carry it. That covers later probes as well as the final refetch.
- **Browser requests share the probe budget.** DOM checks load at most 40 pages per target,
  and the requests the browser makes count against the same `active_requests_per_target`.
  The inspection function names no marker: Playwright may evaluate it through the wrapped
  `eval`, which would otherwise note every marker as a code-sink hit. The first scope run
  showed exactly that.
- **Not done:**
  - Browser confirmation of reflected XSS. `html.parser` confirms instead.
  - The severity rule of open point 3 (high for a page with a password field or no CSP).
    Every probe finding stays medium.

Verified here:
- Unit tests: the context table, the probe engine with a twin, the budget and 5xx stops,
  and parameter collection.
- `FakeBackend` scope tests for the probes, and for DOM XSS with a real Chromium. The DOM
  test covers fragment, query, referrer, `window.name` through `eval`, and an encoded twin.
- `test_web_probes_find_each_planted_case_and_spare_the_encoded_twin` against the local
  mini lab (IPv4 only, the scanner on the host). Every planted case was found with the
  expected confidence, the stored indicator and DOM XSS included, and nothing was found on
  .121. Only GET with the engagement User-Agent reached the app. App state was unchanged.
  The full lab run is CI's.

### Milestone 6 (2026-12-03): intrusive probes and the callback listener

Built as designed in `docs/web-app-testing.md` sections 5.8, 5.9 and 5.11:
- `web/timing.py`: the timing engine, pure decisions over an injected `measure`. Baseline of
  three (skipped above 1.5 s spread), probe `d` = 2 s, control 0, repeat `2d`, each delay
  charged to the target's time budget; a template whose worst case does not fit is not sent.
- `web/intrusive.py`: `IntrusiveProber`, a `Prober` that runs after level 2 with its own
  request budget: confirmed file read, SSRF and remote inclusion through the listener, SSTI,
  boolean SQL, command echo, then SQL and command delays. Metadata for `web-sqli` and
  `web-command-injection` (critical), `web-ssti` and `web-ssrf` (high), with nb text.
- `net/callback.py`: `CallbackPool` and `CallbackListener`, the second listener in Sussus.
  Only the composition root creates the pool; the web stage gets a factory.
- `WebStage` runs the intrusive phase when the plan has `intrusive`; the diff uses
  `summary["intrusive"]["probed"]` for intrusive findings.

Choices:
- **A file read never stores the file.** Evidence holds the signature's name, the value sent
  and a SHA-256 of the answer. An observation may now carry its own CVSS vector, so a read
  file is high while the check stays medium.
- **No crossing between SQL and shell.** In the timing phase the kind with evidence goes
  first and a found kind stops the other: the lab showed SQL Server's `WAITFOR` reaching a
  shell otherwise (harmless, `command not found`, but not what the design promises).
- **Windows echo.** `&echo M%COMSPEC:~0,0%42x` replaces `&echo M^42x`: a filter that strips
  characters from a reflection would have turned the latter into a match.
- **5xx rule, revisited (level 2 too).** Three 5xx answers in a row no longer stop a target
  while the parameter's original value still answers (rechecked at most ten times per
  parameter). The lab's PostgreSQL number column answers 500 to any text, and level 2 had
  stopped the whole target on it.
- **A host given up on keeps its findings.** When the circuit breaker declares the host
  degraded during the probes, they stop (`host_degraded`) and the target's results are
  saved. Before, the runner dropped the whole target. The lab app crashing on a URL with a
  space found this.
- **Evidence masks values.** The original value of a parameter (it may be a token) and the
  markers are replaced by placeholders in the evidence.
- **Not done:** MSSQL and Windows templates are unverified (the lab is Linux, no SQL
  Server). Oracle and SQLite delays are not covered. Callbacks through a firewall that
  drops them are reported as "not detected".

Verified here:
- Unit tests: the timing engine, the intrusive engine against a simulated app with a fake
  clock and listener (and its safe twin), budgets, the time budget, a degraded host, payload
  500s, no SQL to a found shell.
- `FakeBackend` scope tests: the stage with intrusive probes (GET only, values with a URL
  only for the listener, no listener means `not_run`), and the listener on 127.0.0.1
  (fixed text for announced markers only, 1 KiB, connection cap, shared and closed, a port in
  use).
- The lab test `test_intrusive_probes_find_each_planted_case_and_spare_the_safe_twin` against
  the local mini lab (IPv4, the scanner on the host, with MariaDB 11.8 and PostgreSQL 17).
  All nine planted cases were found, nothing on .121. Each delay measured 2.1 s, 0.0 s and
  4.1 s, so it ran once and not once per row of the 2000-row tables. The shells ran only
  `echo` and `sleep`. The listener got two calls from .120 and none from .121. The intrusive
  phase sent 393 requests to .120 and 402 to .121 and spent 18.2 s of its time budget on
  .120. Level 1 and level 2 lab tests still pass on the new app. The full lab run is CI's.

Merge of `main` (2026-12-03): the devops family took .120-.129, so the lab web application
moved to .130 (`fd00:28::130`) and .131. Addresses in the entries above are as they were then.

### Milestone 7 (2026-12-03): level 3, form submission

Built as designed in `docs/web-app-testing.md` section 6 and 7.3 (as built: 6.5 and 7.3):
- `SubmissionPermit` from `ScopeGuard.authorize_submission` (level `full`, a target of that
  origin listing the path under `forms.allow`, the window open), and `GuardedFormSubmitter`
  in `sussus.net`, which only the composition roots build, at effective level `full`. The
  HTTP client's transport refuses every method but GET/HEAD/OPTIONS unless the request
  carries a permit it verifies for that path: a second lock behind the submitter's.
- `web/submit.py` and `web/postform.py`: allowed POST forms once each, the level 2 (and
  intrusive) probes in their free-text fields, `web-xss-reflected-post`, `web-xss-stored`
  and `web-csrf-verified`; the form budget; the data-left-behind list in each target's
  `forms` summary, and the report section "Data left behind by this scan".
- `--web-session-file`: a test account's cookie, sent with every GET (crawl, probes,
  browser) and POST to `session: cookie` targets. Never stored; the audit gets its names.
- The HTML reader now gives fields the values a browser would send (checked boxes, the
  selected option, textarea text).

Choices:
- **Every form submission is listed, even a failed one.** A request that left but got no
  answer may still have been stored; only a refusal before sending is left out.
- **The session file and the target go together.** A `session: cookie` target without the
  file, or the file without such a target, refuses the scan: either alone would run a scan
  that is not what the operator thinks.
- **A session that ends stops the crawl.** A 401 or a redirect to a login-like path ends the
  crawl for that target with a note, and nothing is probed: probing a logged-out
  application would report on pages the operator did not mean to test.
- **`forms.allow: "*"` is not listed before the scan.** The forms are known only after the
  crawl; the report lists what was submitted and what was refused, by reason.

Verified here:
- Unit and `FakeBackend` scope tests: the permit (no permit below `full`, for an unlisted
  path, after the window, forged, for another form), the transport lock, the submitter (the
  exact form, defaults kept, password/file/`_method` forms never sent), the stage against a
  stateful simulated application (allowed forms only, stored and reflected XSS, budget,
  data left behind = POSTs = `web_submit` records), the session (only to the target, never
  in the audit log or the outcome, CSRF with and without a token, the crawl stopping when
  the session ends, the browser sending it before the page's own cookies, with Chromium),
  the CLI refusals and the report section in both languages.
- The lab app (version 4) run outside Docker on 127.0.0.1 and scanned at level `full` with
  the lab session: refused without `--confirm-production`, nothing sent; on the weak mode 14
  submissions, 14 stored rows, all markers reported, stored XSS, XSS in a form and CSRF
  confirmed; on the hard mode 12 submissions, the 2 forged ones refused (403), 10 stored
  rows, none of those findings; level 2 on the hard mode still finds nothing. The Docker
  lab run of `test_level_full_submits_only_allowed_forms_and_reports_what_it_left` is CI's.
- Not verified: the POST variants of the intrusive probes against a real application,
  Windows and WSL, and the web UI (it has no session file field; `session: cookie` is
  refused by the shared `confirm()`, untested through the UI).

### Milestone 8 (2026-12-03): adversarial review of the web stage

Three reviews attacked the parts of the web stage that can change or reach something: the
callback listener, form submission (the permit, the form choice, data left behind) and the
contained browser. Each finding was reproduced before it was fixed, and each fix has a test
that fails on the old code (`docs/acceptance.md`). 21 findings, none of which let traffic
leave scope; the browser review got nothing out of the browser with containment as shipped.

Callback listener (5): one lifetime cap of 200 connections shared by all targets, so one
hostile host could blind it, and refusals the prober never saw; `address: auto` handing a
public target a private address (NAT); `base` failing once closing began, losing a late
genuine callback; a reset connection leaving no audit record; the pool's lock held across a
slow close. Now: at most 200 open and 50 per source address; refusals audited
(`web_callback_refused`) and reported by the stage (`callback_refused`, a note); NAT
refused; the port fixed at start; resets audited; per-address locks and a shielded close.
Also: a diff never closes an SSRF finding (`callback_not_proof`), and
`web.callback.address` refuses link-local, reserved, broadcast, `0.0.0.0/8` and IPv4-mapped
addresses.

Form submission (9, two serious):
- **Data left behind was lost when a target failed after POSTs** (a transport error in the
  CSRF check, the time window closing): the runner stored nothing. The stage now hands over
  what it did (`interrupted`), the runner stores it on every way out, cancellation
  included, and a resume keeps the earlier run's submissions.
- **A percent-encoded action crashed the target after its `web_submit` record**: the
  transport compared httpx's decoded path with the permit's raw one. It compares the raw
  path on the wire now, and binds scheme and Host too.
- `forms.allow` was a plain string prefix (`/app/comment` allowed `/app/commentadmin`), and
  `/app/comment/..;/admin` escaped it: rules now match on a segment boundary, and paths with
  dot segments, parameters, empty segments or encoded separators are refused
  (`unusual_path`); excludes are also matched against a lenient server's reading.
- Method overrides in the action's query, under PHP-mangled or header-style names, and
  action values (`action=delete`) in hidden fields were not refused; now they are.
- A password or file field attached with `form="id"` or placed after a nested `<form>`
  was not seen as its form's: the HTML reader now follows the browser.
- `session_ended` now also reads OAuth 2 / OpenID Connect and SAML paths as a login.

Contained browser (7): a page spinning its main thread hung a visit for good (no time limit
on `evaluate`); the page decided the size of the `inspect` result (200 MB through a replaced
`slice`); Sussus's `--disable-features` replaced Playwright's (Chromium obeys the last),
turning HTTPS upgrades back on so that every `http://` visit to a public name failed while
the check said "ran"; one visit could fetch a page budget past the target's; a second
cancellation while closing left the driver and the temporary directory behind; refused URLs
were logged with the path decoded; requests of a SharedWorker and WebSockets opened in a
worker pass the route handler unseen. All fixed but the last, which only the flags and the
network namespace stop: the docs no longer claim otherwise.

Decided not to change, for the owner to judge:
- Remote file inclusion is confirmed when the listener's fixed text shows in the answer, as
  the approved design says; a target that fetches and echoes a URL without including it
  would be reported as inclusion too. The evidence says what was seen.
- A callback from an address outside the scope still counts (the target's back end may
  live there); its source address is in the evidence.
- The `web_submit` record is written before the POST is sent; the `http_request` record
  says whether it left.
- The `http_request` record keeps the full URL of each request, query values included, also
  those a page in the browser chose; the operator's session cookie is never in it.
- A crashing renderer writes a minidump into the browser's temporary home, which is removed
  when the session closes but stays after a `SIGKILL`.

Verified here: unit and `FakeBackend` scope tests, the browser tests with Chromium, the
reviewers' reproductions run again after the fixes. Not verified: the lab run of these
changes is CI's; Windows and WSL.

### Debug endpoints (2026-12-03): Actuator, Symfony profiler, trace.axd

The owner asked for the next devops item, debug endpoints (Spring Boot Actuator, the Symfony
profiler), and then trace.axd. Research read the sources, not memory: the Actuator and
actuator-autoconfigure sources jars 2.0.9-4.2.0 from Maven Central, web-profiler-bundle
4.4.47, 6.4.51 and 7.4.24, Microsoft's reference source (`System.Web/Handlers/
TraceHandler.cs`) and Mono 6.8's. docs.spring.io, symfony.com and learn.microsoft.com were
not reachable; the documentation sources on raw.githubusercontent.com were read instead. A
critic checked the load-bearing claims and corrected three (below).

Three checks, each reading a list and opening nothing:

- `spring-boot-actuator-exposed`: `GET /actuator`. The discovery page lists only endpoints
  exposed over HTTP, so its link names are the evidence; nothing listed is ever requested.
  A GET or HEAD of `heapdump` writes a heap dump (the lab's HEAD answered with
  Content-Length 33369067), and `env`, `configprops`, `threaddump`, `httpexchanges` and
  `logfile` return secrets or other users' requests. Accepted only as a JSON object whose
  one key is `_links`, every link `{href, templated}`, with an Actuator media type
  (`templated` may be missing under the v2/v3 types: before 3.0 the application's
  ObjectMapper writes the links and may drop `false`). A server that answers a path that
  does not exist the same way is not reported. High when `env`, `heapdump`, `configprops`,
  `threaddump`, `httpexchanges`/`httptrace`, `logfile`, `jolokia`, `gateway`, `sessions` or
  `shutdown` is listed; medium (5.3) when only operational endpoints are (beans, mappings,
  metrics); nothing for Boot's defaults (health, info). "Probable": whether Spring Security
  guards a listed endpoint cannot be told without requesting it.
- `symfony-profiler-exposed`: the headers of `GET /` (`X-Debug-Token`,
  `X-Debug-Token-Link`) and `GET /_profiler/`, which answers 302 to
  `/_profiler/empty/search/results?limit=10` (`ProfilerController::homeAction`). The
  redirect is not followed: the results list other clients' requests and tokens. No
  profile is opened, ours included: its request panel shows the server's environment
  (`APP_SECRET`, `DATABASE_URL`). The critic found that the "Token not found" page first
  proposed as a probe starts a session on 4.4-7.0 (a state change), so it is not used. High
  when the pages answer; medium when only the header shows the profiler collecting. The
  token is six hex digits (a hash of it can be reversed), so evidence says only "present".
- `aspnet-trace-exposed`: `GET /trace.axd`, no query. `?clear=` empties the log (any
  value, `HttpRuntime.Profile.Reset()`), `?id=N` is another user's request with its
  cookies, headers and form fields, so neither is ever sent. A finding needs status 200,
  `Trace.axd?clear=1` and the class `tracecontent`: code literals in both Microsoft's and
  Mono's handler (the headings are translatable resources on .NET Framework). Evidence:
  rows listed, "Remaining:", whether a physical path is shown; no paths. The remote 403
  "Trace Error" is not reported: on .NET Framework it is also the default configuration's
  answer (the `localOnly` check runs before the `enabled` check).

Found while designing these, and fixed first (it was a gap in the web stage, not in the new
checks): the crawler would have followed a link or a robots.txt line to
`/actuator/heapdump`, `Trace.axd?clear=1`, `trace.axd?id=0` or `/_profiler/<token>`, and the
contained browser would have fetched `/_wdt/<token>` for the Symfony toolbar's script. Now
`debug_endpoint` in `web/urls.py` refuses `heapdump`, `threaddump`, `jolokia`, `httptrace`,
`httpexchanges`, `logfile`, `_profiler`, `_wdt`, `trace.axd` and `elmah.axd` in any
segment, anything below `/actuator/`, and Spring Boot 1.x root endpoints (`/env`,
`/configprops`, `/dump`, `/trace`, `/heapdump`, `/jolokia`), as written and as a lenient
server reads the path. The crawler, probes and form submitter use it through
`deny_reason` (reason `debug_endpoint`, audited and listed in the report), and the browser
through a `refuse` callback the stage passes to `BrowserSession`. A Symfony profile token
in a kept URL is masked (`/_profiler/<token>`). In the lab, a level 2 scan of pages that
link to all of these refused 12 links and the toolbar's `/_wdt/<token>`, and the servers'
logs show none of them.

Lab (`lab/compose.d/debug.yml`, .140-.146): Spring Boot 4.2.0 with every endpoint exposed
and heapdump granted / with defaults; Symfony 6.4.5 built from Ubuntu 24.04's packages
(Composer's downloads come from GitHub, which this sandbox cannot reach; the app needs a
four-line `Composer\InstalledVersions` shim) in dev with the profiler / in prod / in dev
without the profiler's routes; ASP.NET on Mono 6.8 behind nginx (xsp4 from the same
release does not start) with trace for remote clients / local only. Each logs every
request. Recorded here: each check found exactly its planted case and stayed silent on the
twins and on the other families' hosts.

Not covered: Spring Boot 1.x and management base paths other than `/actuator`; Symfony's
legacy `app_dev.php` and a profiler under a prefix no response names; IIS itself (the
trace markers come from Microsoft's source, the recording from Mono); ELMAH (`elmah.axd`
is refused by the web stage but has no check yet).
Verified here: unit, scope and recording tests; the browser tests with Chromium; both
debug lab tests against the family on this host (the scan ran from the host, not the
lab's scanner container). Not verified: the full lab run (CI's), Windows and WSL.

Adversarial review of the above (same day), one blocking finding and four to fix:

- Blocking: a robots.txt `Sitemap:` line was fetched after an origin check only.
  `Sitemap: /actuator/heapdump;.xml` returned a 33 MB heap dump from the lab's Tomcat
  (which drops `;.xml`), and `/Trace.axd?clear=1&x=.xml` would clear the trace. Sitemaps
  now go through `deny_reason` and their refusals are audited. `WebContext.fetch` refuses
  every debug endpoint before a request exists, so a missed call site cannot send one. The
  lab's Spring robots.txt keeps the trap, and the web-stage test counts it among the
  refusals.
- The browser let through any URL `normalize` rejects (too long, invalid UTF-8 in the
  query), past the deny list and the excludes. It now refuses them as `invalid`, and also
  holds the path as the page wrote it against the debug endpoints: the browser forwards
  the raw URL, and IIS reads `%u0061` as `a`.
- Spring Boot 1.x endpoints were refused at the root only. They are now refused as the last
  segment at any depth (a context path or `management.context-path`), before a property
  name (`/env/<name>`), and with an extension (Spring MVC's suffix match). The rule also
  covers `/sessions` and `/auditevents` at the root, `/elmah`, and trailing dots and
  spaces. The price is that a few ordinary pages (`/docs/trace`) are not crawled; the
  report lists them.
- Profile tokens behind an encoded separator (`/_profiler%2F1c3375`; Symfony's router
  matches the decoded path) were refused but kept in the skip record and the browser's
  audit, and a crawled redirect to a profile was stored unmasked. Both maskers, and
  `page_row`, now handle these; one test holds the two maskers to the same answers.
- The lab log assertions skipped lines they could not parse and matched targets only as
  written. They now see every scanner line, as written, decoded and without path
  parameters.
- Smaller: `aspnet-trace-exposed` sends a control request (a path that does not end in
  `trace.axd`, since IIS and Mono serve the handler in any directory). The Symfony
  control is also held against its own prefix.
- Left as they are: `loggers` stays medium (its GET reads levels; a POST changes them,
  which is integrity, not the confidentiality the high rating stands for). The Symfony
  prefix taken from `X-Debug-Token-Link` is not run through the deny list (plugins cannot
  import the web package). That request is a GET of a path that ends in `/_profiler/`,
  named by the server itself. Apps in an IIS virtual directory are not covered by the
  trace check.

A second review, of those fixes (four lenses, each finding re-checked by a separate
verifier), confirmed one more blocking gap and five smaller ones:

- Blocking: an encoded semicolon passed every rule. `/actuator%3Bx/env%3Bx` reaches
  Tomcat as `/actuator;x/env;x` behind nginx, which decodes before it proxies. Checked on
  local containers: env and a thread dump, and a heap dump through a `Sitemap:` line.
  `_lenient` now decodes `%uXXXX`, then every percent-escape once, and only then drops
  path parameters. Segment names are also read without their parameters.
- `/manage/configprops/<prefix>` was not refused (Boot 2.5+ has a prefix selector). A
  segment after any Spring Boot 1.x name is now read as a selector, as for env.
- Refusing every URL longer than the crawler's cap lost a DOM-XSS finding on a page near
  the cap: the probe's own visit with a marker was refused. The browser now judges long
  URLs without the cap and refuses only those that cannot be read. The extension rule
  also refused `/assets/env.js`, which single-page apps load for their configuration.
  Static-file extensions are now let through for the Spring Boot 1.x names (heapdump,
  jolokia and the profiler stay refused with any extension).
- The maskers missed tokens in paths the rules refuse (`/_profiler//t`, `/_wdt./t`,
  `/_profiler.php/t`, `%u` escapes). There is now one masker, in `web/urls.py`, which the
  browser imports. It reads a segment as `debug_endpoint` does and masks every segment
  after it. A stored redirect also drops credentials and the fragment (an OAuth callback
  carries its token there).
- Tests that only one rule can satisfy now cover the trailing-dot rule and the sitemap's
  `.xml` requirement.

A third round (same shape) confirmed one blocking finding and four smaller ones, all
fixed with tests:

- Blocking: a lone surrogate escape (`Location: /%uD800`) made the new `%u` decoding
  raise, so one redirect failed the whole web target, and the browser lost audit records.
  Surrogates are now left as written.
- `/manage/auditevents` (Boot 1.x below a management context path) lists logins with
  their session ids. A verifier built a Boot 1.5.22 app and took over a session with one.
  `auditevents` now joins the names refused at any depth. Actuator's `sessions` is refused
  at the root, and at any depth when asked with a `username`.
- Double-encoded profiler paths (`%255Fwdt`) were refused but stored unmasked. The masker
  now also reads the path as a lenient server does.
- A stored `Location` kept credentials in shapes a browser reads as userinfo
  (`http:\\user:pw@h`, `https:user:pw@h`, a tab in the scheme). Credentials are now
  dropped from any `@` before the first path separator.
- Excludes written with escapes (`/my%20files/`) stopped matching paths with
  `;jsessionid=` once the lenient reading decoded the path. The exclude is now read the
  same way.

A fourth round, on the third round's fixes, found nothing blocking. It confirmed four
smaller faults, all fixed with tests, and none of them leaked a token:

- `masked_location` sent a whole absolute URL through the lenient view, so a redirect to
  another host was stored as a path on the crawled one. Now only the path is masked.
- A token inside the profiler segment (`/_wdt%252E%255Ct/x`, `/_profiler;t/x`) was kept
  when another segment followed it.
- `/@alice/settings` lost its first segment as if it were userinfo. An authority now needs
  a scheme or two leading slashes, as in a WHATWG parser.
- An exclude such as `/..;/` read leniently became `/` and excluded the whole target. An
  exclude is now percent-decoded only.

This round found nothing blocking, so the loop of reviews ends here.

The lab job on 07a355e ran the GitHub runner out of disk (the family's Maven, PHP and Mono
images). The job now removes toolchains the lab does not use before it starts.

### Infra checks (2026-12-04): CouchDB, Solr, Consul, etcd, Prometheus

The owner said go on with the list the debug entry ended with. Each product was researched
by one agent from primary sources (the projects' docs and code on
raw.githubusercontent.com; solr.apache.org, etcd.io and NVD were not reachable) and from
real containers. A second agent then tried to refute each proposal; its verified
corrections changed the design. Each check was built with its lab twins and recordings and
reviewed by two more agents, one looking at safety and secrets and one at false positives
and negatives. About 45 verified findings were fixed. Five checks, category `service`, GET
only, evidence keeps versions, status codes and counts:

- `couchdb-no-auth` (5984, 6984): `GET /` must be Apache CouchDB's welcome document.
  Couchbase Sync Gateway's lookalike and the Couchbase and Cloudant vendors are refused.
  Then three verdicts:
  - Admin party: `GET /_session` without credentials returns the `_admin` role. Critical,
    and nothing more is requested. 3.x refuses to start without an admin, but deleting the
    last admin at runtime gives admin party again (shown on 3.5.1).
  - Open databases: `GET /_all_dbs?limit=100` lists databases, and `GET /<db>` is sent for
    at most 20 listed names. Excluded are `_*`, `userdb-*` and names with `/`: a decoding
    proxy turns `/a%2Fb` into a document read. High (7.5) when a readable database holds
    documents.
  - Listing only: medium.

  Database names are counted and hashed, never stored.
- `solr-no-auth` (8983): `GET /solr/admin/info/system?wt=json`, then CoreAdmin `STATUS`
  with `indexInfo=false`, a read-only action (`core-admin-read`). It never sends another action or calls
  logging, auth or config handlers.
  - No authentication plugin: critical, every API is open. `{"tls": false}` on SolrCloud
    and Solr 10 still means no plugin.
  - A plugin with `blockUnknown: false` and the core list readable: medium. Which actions
    are open depends on the authorization rules, which are not tried.
  - Before 8.6 there is no `security` block (seen on 5.5, 6.6, 7.7, 8.0 and 8.5; 8.6.3 and
    8.11.4 have it, with the full class names). An anonymous core list there is critical:
    both possible setups normally leave everything open. A pre-8.6 node whose
    authorization rules protect update and core-admin-edit is over-rated (known limit);
    the summary says those rules may still protect edit actions (not tried).
  - A 401 or 403 on STATUS gives nothing, as in `elasticsearch-no-auth`.
- `consul-anonymous-access` (8500, 8501): `GET /v1/agent/self`, `/v1/catalog/services` and
  `/v1/kv/?keys&separator=/`. The KV request returns top-level prefixes only, never values.
  - ACLs off on a server agent: critical (7.5 when `allow_write_http_from` limits writes,
    which the scanner cannot see from outside). The text says when remote script checks are
    on, the configuration Consul itself logs as DANGEROUS. No check is ever registered.
  - Client agents: a reviewer showed that a client without ACLs, joined to servers that
    enforce them, looked open. Now `GET /v1/agent/members` is read for such an agent, and
    the servers' `acls` serf tag decides. When the member list cannot be read or has no
    `acls` tag, a visible `consul` service or KV listing is probable critical.
  - Otherwise catalog-only exposure gives nothing (ACLs on, or a client whose servers
    enforce them): anonymous service and node read is usually granted on purpose for DNS.
  - Service and KV names are not even hashed: they are short and guessable.
- `etcd-no-auth` (2379):
  - `GET /version`.
  - `GET /metrics`: `etcd_debugging_auth_revision` 1 means v3 RBAC was never set up. Enabling
    it needs a root user, and every user or role change commits a new revision.
  - `GET /v3/kv/range`: a GET to a POST-only gateway route. 405 (3.1-3.5), or 501 with gRPC
    code 12 in a JSON body (3.6, 3.7), shows the gateway is mounted. 3.3 uses `/v3beta` and
    3.2 `/v3alpha`.

  Below 3.6 it also sends `GET /v2/auth/enable`. When `/version` answers 404 and `/metrics`
  has etcd lines, `GET /proxy/health` tells etcd grpc-proxy (200, probable unless the auth
  revision is above 1) from a metrics-only listener (404, nothing). A 421 with etcd's
  host allow-list text (`--host-whitelist`, plain HTTP only; gRPC still answers) is probable. The critic caught that the proposed
  `GET /v2/keys` returns the top-level values, so it is never sent. A catch-all server that
  copies `/version` is refused. A rare false positive is documented: auth enabled on 3.0
  and no user changed since.
- `prometheus-no-auth` (9090): `GET /api/v1/status/buildinfo` and `/status/flags`. The flags
  must have `config.file`, `storage.tsdb.path` and the two `web.enable-*` keys. Buildinfo
  (string revision and goVersion) refuses VictoriaMetrics, the flag keys refuse Thanos. Then targets and config, up to 4 MiB each, are read
  for counts only.
  - Base medium (5.3): Prometheus's security model expects untrusted readers, and typed
    secrets come back as `<secret>`.
  - The flags raise the vector without calling those endpoints: the admin API outside agent
    mode 9.4, lifecycle 8.2, remote-write or OTLP receiver at least `I:L`.
  - The version goes to local CVE matching as CPE `prometheus:prometheus`, NVD's spelling
    (checked later: "Infra checks verified" below).

Also fixed in the web stage: Prometheus, Consul and etcd link to Go's `/debug/pprof/`,
whose `profile?debug=1` runs a 30-second CPU profile. `pprof` joined `DEBUG_SEGMENTS`.

Lab (`lab/compose.d/infra.yml`, .150-.160, IPv4 only): CouchDB 2.3.1 admin party, 3.5.1
hardened, 3.5.1 with open databases; Solr 9.11.0 open and with BasicAuth; Consul 1.22.7
without ACLs (with script checks) and with deny; etcd 3.6.17 open and with RBAC; Prometheus
3.16.0 open (admin and lifecycle on) and with basic auth. Every healthcheck passes only
once the planted data is in place and an anonymous client sees the promised state.
`lab_state()` reads each twin's data, revisions and (Prometheus) the request counters of
the admin, lifecycle, debug and query handlers, so a call to one of them would show. Run
from the merged compose file on a Docker network from this host (connect engine, all ports
of the lab test, twice):
- the six planted findings were found;
- no twin had a finding other than the general HTTP ones;
- every state was unchanged;
- the Prometheus canary user name was in no report.

In CI the first full lab run failed at start-up: with all 82 services built and started at
once, MariaDB's entrypoint ran out of its 30 seconds to start the temporary server (no OOM,
3.3 GB available). The lab test now starts every service except `infra-*` first, then the
rest. The lab job went from about 30 to 37 minutes (timeout 60); under Nmap -sV the etcd
hosts take about 90 s each.

Not verified at the time: Nmap's names and TLS detection, CouchDB 6984 and Consul 8501 over
TLS, Solr 8.0-8.5, Prometheus behind a route prefix, the CPE spelling (checked afterwards,
see the next entry; Solr only 8.0.0 and 8.5.2); still not verified: older Consul and etcd
versions beyond those run in scratch containers (each module's docstring), Windows/WSL.

### Infra checks verified (2026-12-04): Nmap, TLS, Solr 8, route prefix, versions

The owner asked to verify what the infra entry left open. One agent per item ran it against
real containers or read the primary sources, and a second agent tried to refute every
problem it reported. What was verified, and what changed:

- Nmap 7.94SVN (`apt-get update` first, then `apt-get install nmap`, works in the cloud
  sessions), privileged `-sS -sV`, two scans of .150-.160 plus one connect scan: the six
  planted findings were found in each, no twin had an infra finding, every state was
  unchanged, and the connect scan gave the same findings and evidence. Nmap's names: 5984
  `http` (product "CouchDB httpd"), 8983 `unknown` (Solr 8.5.2 and later: the 302 to `/solr/`
  carries security headers Nmap's signatures do not match; Solr 8.0.0 is `http Apache
  Solr`), 8500 `fmtp` (port table), 2379 `etcd-client`, 9090 `http` "Golang net/http
  server" with Nmap's guess `cpe:/a:protocol_labs:go-ipfs` (unversioned, so it matches
  nothing) and `zeus-admin` for the basic-auth twin. Every infra check matched by port and
  ran. What Nmap's version scripts sent (POST `/sdk`, `/HNAP1`, `/evox/about`) got 404
  everywhere; the etcd write and maintenance RPC counters did not move. Under Nmap the
  generic HTTP checks did not run on ports Nmap does not name `http`; since the servicefp
  change ("HTTP services Nmap does not recognise", below) they do on 8983, 8500, 9090 with
  basic auth and 2379.
- TLS: CouchDB 3.5.1 with `[ssl] enable = true` on 6984 and Consul 1.22.7 with
  `ports { https = 8501 }` gave the same verdicts and evidence over HTTPS as on 5984/8500
  when Nmap detected TLS (`tunnel=ssl`); Consul with `verify_incoming` gave `no_result`
  (SSLError), as a client-certificate setup should. A server open on both ports gives one
  finding per port, as `docker-api-exposed` does on 2375/2376: each port is its own
  exposure. Under the connect engine as it was then (no TLS detection), CouchDB 6984 was
  `no_result` and Consul 8501 got Go's plain-HTTP 400 and read as `ran`. Since PR #5 the
  connect engine names both `https` with TLS after one handshake and gives the same
  verdicts as Nmap (verified later the same day, see "TLS handshake on conventional HTTPS
  ports").
- Solr 8.0.0, 8.5.2 and 8.6.3, each open and with the 8.x Ref Guide's BasicAuth
  `security.json` (`blockUnknown` false and true), and 8.11.4 with `blockUnknown` false
  (the Ref Guide was read as AsciiDoc at the lucene-solr release tags, solr.apache.org
  answered 403): verdicts as designed. Unit tests
  now pin the 8.6 boundary with the real 8.5.2 and 8.6.3 bodies (a mutation to `< (9, 0)`
  used to pass).

Prometheus route prefix. With `--web.route-prefix=/x`, or `--web.external-url` with a path
and no `--web.route-prefix=/`, the API moves under the prefix: the root buildinfo answers
404 and the check gave up after one request, so every such server was missed (3.16.0 and
2.55.1, both flags, a two-segment prefix; a reverse proxy in front). The server names its prefix itself: `GET /` answers 302
`Location: /x` (web/web.go `http.Redirect(w, r, o.RoutePrefix, 302)`, no trailing slash).
The check now sends `GET /` (1 KiB, no redirect following) only after that 404, and uses
the Location only when the status is 301/302/303/307/308, there is exactly one Location,
and it is 1-4 unreserved path segments (optional trailing slash; no query, fragment,
percent-escape, backslash, `.` or `..`; at most 100 characters) or an absolute URL with
the service's own scheme and authority as `ctx.http` builds it (the IP literal, IPv6 in
brackets, the port left out only when it is the scheme's default; nginx's
`absolute_redirect` makes a proxy's redirect absolute). A cross-origin Location ends the
check. The prefix is refused when the web stage's `debug_endpoint` refuses
`prefix + "/"` or `prefix + "/api/v1/status/buildinfo"` (`/actuator`, `/debug/pprof`,
`/_profiler`; `/env` and `/trace` only by the first form), when a segment names a
state-changing action by the web stage's deny list (`denied_name`: `/logout`,
`/logout.php`, `/install.php`, `/admin/reset`; on a PATH_INFO stack
`GET /logout.php/api/v1/status/buildinfo` runs logout.php, shown by the review against
`php -S`), and when it starts with one of Prometheus's own route trees (`/-/`, `/debug/`,
`/api/v1/`), so `/-/quit`, `/api/v1/admin/*` and `/debug/*` stay unrequested under a
prefix too. The target chooses part of the path, so the web stage's rules apply to it:
`debug_endpoint` and `denied_name` are re-exported by `sussus.plugins.api` instead of
local lists, which would drift. Everything after that runs the same flow under the
prefix (the prefixed buildinfo must be Prometheus JSON, the flag keys must match). Cost:
no extra request on a server whose root buildinfo answers 200 or 401; at most two (GET /
and one buildinfo) on another service on 9090 that answers 404, three when the prefixed
buildinfo looks like Prometheus (Thanos: the flags then refuse it). Evidence: the real
paths in every line (the summary's "This was read from <prefix>/api/v1/status/flags"
too), an excerpt line
`GET /api/v1/status/buildinfo: HTTP 404; GET / -> 302 Location: /prom`, the prefix in
the summary, the component's location is the prefixed buildinfo path, and the
prefix is the observation's discriminator (empty for the root, so existing finding ids are
unchanged; checked: 172.28.0.159 keeps `df8d48011feda8f95ea4`). Still not covered: a
prefixed server whose root does not redirect (a proxy whose `/` answers 404), and reverse
proxies on other ports than 9090 (that would need path guessing on every web port).
`--web.external-url` with a path plus `--web.route-prefix=/` keeps the API at the root and
was already found. Lab: .170, 3.16.0 with `--web.route-prefix=/prom`; scanned with the
connect engine and with Nmap 7.94SVN together with .159/.160: .159 and .160 made the same
requests as their recordings, .170 is a confirmed 5.3 finding with six requests.

Versions matched against known vulnerabilities:

- `couchdb-no-auth`, `solr-no-auth`, `consul-anonymous-access` and `etcd-no-auth` read a
  version but emitted no component, and Nmap gives no versioned CPE for these services
  (CouchDB httpd has a version but no CPE; Consul and Solr have a CPE without a version),
  so their versions were never matched. Each finding now carries a `cpe` component with
  NVD's spelling, checked in the NVD feed of 2026-12-04 (fkie-cad mirror) and in single
  NVD records:
  - `apache:couchdb` from the welcome document (`GET /`): CVE-2017-12635, CVE-2022-24706,
    CVE-2023-26268;
  - `apache:solr` from `lucene.solr-spec-version`: CVE-2019-17558, CVE-2021-27905,
    CVE-2024-45216;
  - `hashicorp:consul` from agent/self `Config.Version`: CVE-2021-41803, CVE-2022-29153,
    CVE-2024-10005;
  - `etcd:etcd` from `/version` `etcdserver`: CVE-2018-16886, CVE-2020-15106,
    CVE-2023-32082. The grpc-proxy and host allow-list findings carry none.
  A component only travels with a finding: a hardened instance is not matched.
- `prometheus:prometheus` (`prometheus-no-auth` already emitted it): NVD's CPE (six CVEs,
  among them CVE-2019-3826, CVE-2021-29622, CVE-2026-42151), and VulnCheck's CNA rows use
  the same vendor and product, so CNA-only CVEs (CVE-2026-119566) match too. (Corrected
  later the same day: this said the GitHub CNA, whose rows were not read as ranges then;
  see "CNA comparator text".) In a real scan
  3.8.1 got CVE-2026-40179, -42151, -42154, -44903 and -119566, 2.55.1 the last four; the
  lab's 3.16.0 matches nothing.
- Consul Enterprise: from 1.12.1 agent/self reports `VersionWithMetadata()`
  (agent/agent_endpoint.go: "We expect the ent version to be part of the reported version
  string"; agent/config/runtime.go), and Enterprise builds set the metadata to "ent" or
  "ent.<...>" (version/version.go `IsEnterprise`). `1.15.2+ent` would not compare as a
  version, so the check splits it: version 1.15.2, edition `enterprise`. No metadata is
  `community`, other metadata an unknown edition. Older Enterprise agents said `+ent` as
  well: the fix (commit 346b68a4, PR 12961; release note "api: agent/self now returns
  version with +ent suffix for Enterprise Consul") says tools "expect something like
  1.12.0+ent for enterprise and simply 1.12.0 for OSS. This was accidentally broken during
  the runup to 1.12.x", and Nomad 1.2.0 (November 2021, before Consul 1.12.0) tells
  Enterprise from the `ent` metadata of this field (command/agent/consul/self.go `SKU`).
  So only a plain 1.12.0 (and its pre-releases), or a version that does not parse, has an
  unknown edition; there Enterprise-only CVEs stay conditional matches with the edition
  note. A plain 1.8.4 is Community, and CVE-2020-25201 (enterprise 1.7.0-1.8.4 only) is
  dropped. Not verified: the OSS tree cannot show what Enterprise 1.10.x and 1.11.x patch
  releases built after May 2022 report (the fix went into 1.12.1). The evidence still
  shows the version as reported.
- Matcher, sw_edition: NVD lists some Consul versions for one edition only (e.g.
  CVE-2020-25201 only `consul:*:*:*:*:enterprise` 1.7.0-1.8.4; CVE-2024-10005 community
  1.4.1-<1.20.1 but enterprise 1.9.0-<1.15.15), and the matcher ignored the attribute. Now
  a criterion with a concrete edition (not `*` or `-`) does not match a different known
  edition (on the detected side `-` and `community` count as the same); against an unknown
  edition (Nmap CPEs, or a check that cannot tell) it is a conditional match whose note
  names the edition(s). A `-` criterion means "no edition", the ordinary release: on its own it
  covers every edition (CVE-2023-0845: only a `-` row, "Consul and Consul Enterprise"),
  and it always covers an unknown edition, with no edition note. Only a known edition
  that differs is excluded by a `-` row that the same source lists beside concrete
  editions: CVE-2025-11374 and CVE-2025-11375 list consul `-` < 1.22.0 beside
  enterprise < 1.18.12, 1.19.0-<1.20.8 and 1.21.0-<1.21.6, fixed in Enterprise 1.21.6,
  so Enterprise 1.21.6 no longer matches through NVD (it still matches through the
  HashiCorp CNA row "< 1.22.0", which does not separate the editions). Reading `-` as
  "community" for an unknown edition was tried and dropped (review round 2): in NVD,
  `-` beside `lts` is Jenkins' weekly line (CVE-2024-23897: `-` < 2.442, `lts` <
  2.426.3), beside `supported_preview` BIND's regular release (CVE-2023-4408), beside
  `lts` Node.js' current line; none has a "community" edition, and Nmap's CPEs for BIND
  and Jenkins carry no edition, so the note would have named an edition that does not
  exist on very common detections. When the rows that cover the version span both `community`
  and `enterprise`, Consul's only editions, the match is unconditional
  even with the edition unknown (CVE-2024-10086: enterprise 1.4.1-<1.15.15, community
  1.4.1-<1.20.0, on 1.8.4); other sets of editions are all named in the note ("for the
  open_source and plus editions only"). On the verifier's real-data database, Consul 1.8.4
  community lost the three enterprise-only CVEs (CVE-2020-25201, CVE-2021-28156,
  CVE-2021-41805); with the edition unknown they and the community-only
  CVE-2024-10005/10006 are conditional, 1.15.2 and 1.22.7 have no conditional match.
- Matcher, CNA spelling: the Apache CNA writes vendor "Apache Software Foundation"
  (sometimes "Apache" or "n/a") and product "Apache CouchDB"/"Apache Solr", stored as
  apache_software_foundation:apache_couchdb, where NVD says apache:couchdb. CVEs
  that NVD has not analysed (CVE-2026-107755, CVE-2026-86471, CVE-2026-90797..90800 for
  CouchDB < 3.5.3) were never matched. A lookup of `apache:<product>` now also reads the
  CNA and ADP rows (never NVD rows) under `apache_software_foundation:<product>`,
  `apache_software_foundation:apache_<product>` and `apache:apache_<product>`, which covers
  every Apache spelling in the CVE List records read (CouchDB, Solr, Camel, OFBiz,
  DolphinScheduler; Nmap's apache:http_server gets the same). ADP rows read through the
  alias count only for a CVE that neither NVD nor a CNA lists for the product: CISA-ADP
  writes generic "< fix" ranges (CVE-2024-38472: ADP httpd "< 2.4.60", NVD and the CNA
  2.4.0 to < 2.4.60), which would have put httpd 2.2/2.0/1.3 on it. Accepted noise: a CNA's
  own range is used as written, so Struts 2.5.33 gets CVE-2023-34149/34396 from the CNA's
  "0 to 6.1.2" row where NVD says < 2.5.31 (no Sussus path detects Struts today); on a
  1,057-CVE real sample (httpd, Tomcat, Struts, ActiveMQ) every other new match came from
  the CNA's own ranges. No alias for etcd:
  `redhat:etcd` holds only CVE-2018-1098, CVE-2018-1099, CVE-2020-15114/15115/15136, all
  fixed by 3.3.23 and 3.4.10 (2020), and the etcd-io CNA rows ("< 3.5.33") were text the
  matcher did not read as ranges (since "CNA comparator text": it does, with an etcd-io
  alias). HashiCorp's CNA writes "Consul" and "Consul
  Enterprise" side by side; no CVE in the records read lists only "Consul Enterprise", so
  no alias for it either.
- Matcher, "all versions": the alias brought CVE-2018-17188, whose CNA row says version
  "All" (stored with no version) while NVD says < 2.3.0, onto CouchDB 3.5.1. A CNA or ADP
  source that names no version at all for a CVE is now undecidable when another source
  states versions for the same CVE and product; alone it still means every version. A
  source that lists unaffected versions (the Linux kernel shape) is not affected.
- Evidence: a component's CVE and end-of-life findings said "Banner reports prometheus
  3.8.1" for a version read from an API. Now "GET /api/v1/status/buildinfo reports
  Prometheus 3.8.1" (`Component.display_name`; a `seen_at` that is not a path is used as
  written, "The x-powered-by header reports ..."). npm components keep their wording.
- ELMAH: no NVD record of the 2026-12-04 feed contains "elmah" (all 118 MB re-searched), no
  OSV NuGet/Go/Maven advisory names it and endoflife.date has no product, so an ELMAH check
  has no CPE component to emit.
- Verified: the verifier's database built from the real NVD and CVE List records (318 CVEs
  per source mentioning these products) with Sussus's own parsers; a connect-engine scan of
  the lab twins .150-.158 with that database: CouchDB 2.3.1 (.150) 10 CVEs (CVE-2022-24706
  among them, not CVE-2018-17188), CouchDB 3.5.1 (.152) 6 CNA-only CVEs, Consul 1.22.7
  (.155) 18 CNA rows, Solr 9.11.0 and etcd 3.6.17 none, as the data says; the requests
  equal the recordings.
- Diff: a component's CVE or end-of-life finding closes only when the check that handed
  over the component (`via`) reported on that service again. The infra checks read the
  version and report nothing once authentication is fixed, and `web-app-versions` reports
  nothing once a generator tag or `X-Powered-By` header is hidden (which patches nothing),
  so their silence says nothing about the version; such findings stay "not re-tested".
  The exception is `web-js-libraries`, which reports the libraries it recognises on a start
  page that answers 200 (in up to eight same-origin scripts it may fetch): when it ran and
  reported nothing, the library is normally gone and its matches close (final review:
  otherwise removing jQuery 1.x would never close its CVEs). A start page that no longer
  answers 200 (a login redirect; not a 503 during maintenance since 2026-12-27, see "No
  answer is not nothing found"), or a library moved to a ninth or
  refused script, closes them too: accepted. A via finding
  without a component (version unreadable this time) still closes the match: accepted,
  rare, and visible in the newer scan's evidence.

Each change was reviewed adversarially: the prefix until a round found nothing new (one
round of fixes); versions and matcher in three rounds, each with fixes; then a final review
of the whole change in three rounds, each with fixes (the web-js-libraries exception to the
diff rule, its wording, and the edition of plain Consul versions), followed by confirming
rounds. Not verified: a fully synced vulnerability database
(the Apache alias and the "all versions" rule on Nmap's httpd and Tomcat matches), a real
Consul Enterprise agent, Solr 8.1-8.4, 8.6.0-8.6.2 and SolrCloud on 8.x, unprivileged Nmap
(`-sT`) and Nmap 7.95, the full lab test with .170 (locally and in CI: `PLANTED`,
`lab_state` and the second-wave start-up; the 37-minute CI figure predates .170), the
route prefix over HTTPS, with basic auth and on IPv6 targets (unit tests only), CouchDB
with client-certificate enforcement, CouchDB or Consul serving only TLS, Windows/WSL.

### ELMAH (2026-12-04): `elmah-log-exposed`

The debug entry left ELMAH without a check. Two agents researched classic ELMAH (1.2.2 and
Elmah.MVC 2.1.2, source at tag v1.2-sp2, Mono 6.8 containers) and ElmahCore (1.2.7 and
2.0.0-2.1.2, source at the tags, the NuGet DLLs, ASP.NET Core 8 containers), and for
each, a second agent tried to refute the findings; the verified corrections are in the
design. One check, category `web`, 7.5 High:

- Requests: `GET /elmah.axd`; only when that is neither the list nor ELMAH's own 403
  ("You are attempting to access ELMAH from a remote machine"), `GET /elmah` (Elmah.MVC's
  route and ElmahCore's path). No query string, no retry, no redirect followed, no control
  request: on an ELMAH site every 404 is a log entry, and the markers are code literals.
  Never `/test` (it throws before the authorization check and writes an entry even when
  access is denied, for GET and HEAD), detail, html, xml, json, rss, digestrss, download,
  about, stylesheet, `api/*` (ElmahCore's JSON holds cookies and headers), `exception/*`
  and `status/*` (the server fetches Microsoft and MDN pages).
- Markers only from the page chrome before the first `<table id="ErrorLog"` (or `No errors
  found.`): a critic showed that ElmahCore 1.x writes messages into the list unescaped, so an
  error message could forge any marker, the counts, or move a classic page into the 1.x
  variant. Classic: the speed bar with `/digestrss` and "Download the entire log as CSV",
  "Errors N to M of total T" (or the empty log), and the footer "Powered by ELMAH, version"
  unless the page was cut off (a critic filled 15 rows with 4000-character messages: the
  footer sat past 256 KiB; the cap is 512 KiB and a cut-off page is still reported, version
  "not shown"). Quoting and whitespace are loose so Elmah.AspNet 2.0 alpha's Razor page
  passes. ElmahCore 1.x: its exact brand link before `<h1 id="PageTitle">`; the footer
  version maps 1.2.77.0 to 1.2.7 (a typo in that release's csproj). ElmahCore 2.x: the
  `window.$elmah_root` literal ending in `/elmah`, `<div id="app"></div>` and the app
  bundle hash, which gives the release. The shell is static, so these are searched in the
  whole body; the list rules are tried first, and the shell rule refuses a body with an
  error table, "No errors found." or the 1.x brand (review round 2).
- Counts are printed with `N0` in the server's culture: the critic showed the proposed
  regex stored 12 for "12 345" (nb-NO). The whole token is parsed, with any separator, or
  "not shown". The log provider's name is kept only if it is one of ELMAH's nine built-in
  names (`ErrorLog.Name` defaults to the type name of a custom provider).
- An empty log (`No errors found.`) was 5.3 Medium: remote access is open, the next error
  will be exposed. Only when nothing logged an error before this check (review round 3,
  below). Dropped the same day: an open list is High whatever it holds (entry "ELMAH
  verdict, CNA comparator text, Nmap on Windows"). The 2.x shell carries no data; the count is not visible without the API,
  which Sussus never calls. 1.x findings warn that the page is a stored XSS: the operator
  must not open it in a normal browser session.

Side effects, verified: the list request writes nothing (classic 200 and 403, ElmahCore 1.x
and 2.x). But `GET /elmah.axd` on an ElmahCore or Elmah.MVC host is a logged 404; a default
Elmah.MVC install that refuses remote access logs a ThreadAbortException per `GET /elmah`
(Mono; .NET Framework unknown); an ElmahCore host whose `OnPermissionCheck` refuses without
an authentication scheme logs an InvalidOperationException (500). At most two entries per
host and scan, never error content; ErrorMail or ErrorTweet may forward them. The lab showed
that the rest of a scan costs more on an ELMAH host: about 35 logged 404s per scan (other
checks' paths), and on Mono `aspnet-trace-exposed`'s `GET /trace.axd` with tracing off
(TraceNotAvailableException, 500) and Nmap's `POST /sdk` (logged as a 500 HttpException
"Method 'POST' is not allowed", corrected later the same day; first written as 405). That is how ELMAH works and
was accepted, as for any logging target; it is documented here, not changed.

Lab (`lab/compose.d/elmah.yml`, .161-.165): ELMAH 1.2.2 open at elmah.axd (three planted
errors) and with ELMAH's default (403); Elmah.MVC 2.1.2 open at /elmah; ElmahCore 2.1.2 with
`AddElmah()`'s defaults and with cookie authentication (302). One Mono image (the trace.axd
stack plus Mono's MVC 3, mode chosen at run time; the NuGet packages are fetched from
api.nuget.org pinned by sha256) and one ASP.NET Core image (packages restored from
nuget.org, versions pinned). The planted errors carry cookie and query canaries, and the
host names are canaries too (the list's title shows the machine name). Deviations from the
design, each with a reason seen in the lab:
- `lab_state()` reads the planted errors and every non-404 entry for a path under `/elmah`
  (plus any TestException), not every non-404 entry: the entries other checks and Nmap
  write (above) would otherwise fail the snapshot for something this check does not do.
- The ElmahCore lab logs to XmlFileErrorLog: the default MemoryErrorLog keeps 15 entries,
  and one scan's 404s pushed the planted errors out.
- The lab app answers `/` for every method (a 405 would be logged) and its loopback-only
  count endpoint gives others a typed 404 (not logged).
- The "Securing Error Log Pages" reference is the page's source in the elmah.github.io
  repository on raw.githubusercontent.com: elmah.github.io itself was not reachable here.

Recorded from temporary containers on .166-.169 (removed): the empty classic log, Elmah.MVC
as installed (403, and the ThreadAbortException it logs), Elmah.MVC with
`requiresAuthentication` (302), ElmahCore 1.2.7 and ElmahCore denying without
authentication (500, and the entry it logs). Scanned from this host on the shared Docker
network, twice with the connect engine and once with Nmap 7.94: the three planted findings
in every scan, no finding on the twins but the general HTTP ones, the state unchanged, each
ELMAH-related request in the access logs one of the check's two GETs (and `/elmah` never
asked where `/elmah.axd` answered), no `CANARY-ELMAH` in the JSON report.

Adversarial review, round 1: a hostile server could stall the whole scan. Unbounded `\s+`,
`\s*` and `[^>]*` in the provider and footer regexes backtracked quadratically on a body
like "This log is provided by the " plus spaces (29 s for 23 KiB, hours at 512 KiB), and a
regex blocks the event loop, where the plugin timeout cannot interrupt it. Every repetition
in the body regexes is now bounded, and a unit test runs 512 KiB floods with a time limit.
The review also found that the check broke `test_web_stage_never_requests_the_debug_endpoints`,
which banned any ELMAH request outright: that scan also runs the checks stage, so the
check's two fixed GETs are now allowed there and nothing else ELMAH-related (the web
stage's refusal of the elmah.axd link is still counted). Smaller fixes: the empty log's
evidence no longer prints a stats sentence the page never showed, the ElmahCore lab plants
its errors once per container and is healthy on the plants rather than on any entry, and
wording.

Adversarial review, round 2. (1) The 2.x rule was tried first and searched the whole
body: one request whose message carried the shell's three markers made a real ElmahCore
1.x list (15 of 1014 errors, verified live with 1.2.7) come out as a data-less 2.x shell,
without the stored-XSS warning. The lists are now tried first and the shell rule refuses a
list page. (2) The round-1 floods held the sentence once; repeating "This log is provided
by the" plus spaces up to 512 KiB still held the event loop for about 2.5 s per response
(40 x 100 x 40 steps per occurrence under a findall). The provider is now matched once, at
the sentence's last occurrence (the footer's own), and the unit floods include the
repeated sentence; the footers stay a findall (their repeated floods took at most
0.004 s). (3) Outside this check: `web-js-libraries` fetched up to eight same-origin
`<script src>` paths from `/` without the web stage's guard, so a page with
`<script src="/elmah.axd/test">` made the checks stage write an ELMAH TestException
(verified live against the denied classic image), and the same held for
`/Trace.axd?clear=1` and `/actuator/heapdump`. It now skips a path the web stage's own
gate refuses (`request_refusal`, as for the contained browser: debug endpoints, Actuator's
`sessions?username=`, deny-listed segments and parameter names, action parameters'
values; the final review found that a copy of the rules had drifted) and still reads the
library from the path itself. No central guard in `LiveProbeContext.http` yet: the dedicated
debug checks request these paths on purpose. The other built-in checks that build a path
from a response do so only after the product identified itself (`couchdb-no-auth`'s
`/<database>` from CouchDB's `_all_dbs`) or apply the guard (`prometheus-no-auth`'s
prefix).

Adversarial review, round 3: the 5.3 empty-log verdict is not reached in a default scan.
The engine runs a service's checks one at a time in id order, so `aspnet-trace-exposed`
(`GET /trace.axd`) and `docker-registry-open` (`GET /v2/`) run before this check on every
HTTP service, and the Nmap engine's -sV probes run before the checks stage (the web stage
runs after it, `scan/runner.py`: corrected later the same day, this said before). ELMAH
logs their 404s and 500s. A reviewer started the classic image with no errors
on .166 and ran one default connect scan: the check read "Errors 1 to 2 of total 2" (the
scan's own 500 and 404) and reported 7.5 High. The check cannot tell the scan's entries
from the application's (it reads no message), and running it first would not help with
Nmap's probes, so the verdict stays: a list with entries is High. The summary and
excerpt of every non-empty list now say that the count may include errors this scan
caused, so the log may have been empty before the scan. The 5.3 verdict applied only when
nothing logged an error first (dropped later the same day: "ELMAH verdict, CNA comparator
text, Nmap on Windows"), in practice a connect-engine scan (`--engine connect`; a
profile has no engine setting and `auto` means Nmap when it is installed) with no `web:`
stage and a profile that runs this check alone, `checks: {categories: [], include:
[elmah-log-exposed]}` (`include` alone adds to the default `categories: all`). Under Nmap
the -sV probes (`GET /nmaplowercheck...`, `/HNAP1`, `/evox/about`, `POST /sdk`) are logged
first; a reviewer found an ELMAH entry for each on .161. The empty-log recording was made
with the connect engine and `categories: [smb]` plus that `include`, so nothing else
reached 8080; the default-scan case is recorded as
`172.28.0.166_8080_after-other-checks.json`.

Adversarial review, round 4: the headline count was forgeable on ElmahCore 1.x. The summary
took the number of errors listed from the distinct detail links between the table start and
the next `</table>`, which is after the chrome. A reviewer sent one request whose message
held `</table>` to a 1.2.7 container on .166 and the scan reported "listing 1 error of 5 in
all" next to "Errors 1 to 5 of total 5"; links injected in a message raised the count
instead (504 of 4 in a unit test). The count now comes from "Errors N to M" (chrome,
M - N + 1); the link count is the fallback only when that sentence is missing, and the 1.x
excerpt shows it on its own line, says when it differs, and says that messages can forge
it. So the chrome-only rule above holds for the markers, the stats sentence and the
variant; three things are still read after the table start, best effort: the link count,
the 1.x footer version and the log provider's sentence (each at its last occurrence). A
cut-off page no longer says "there may be more" when the count comes from the sentence.
A round-3 reviewer's scratch test, not reported then, showed that a page served as
ISO-8859-1 (`responseEncoding`, nb-NO) prints the group separator as the single byte 0xA0,
which the count parser decoded as UTF-8 and dropped ("of total 1 006" became "not
shown"); a token that is not UTF-8 is now decoded as Windows-1252.

Not verified: IIS and .NET Framework (the classic markers and the 403 come from the source
and Mono; whether a denied Elmah.MVC request logs a ThreadAbortException there is unknown;
run later the same day, see "ELMAH verdict, CNA comparator text, Nmap on Windows"),
ELMAH 1.0-1.2 SP1 and Elmah.AspNet 2.0 alpha in a container (the latter from its source
only), ElmahCore 1.0-1.2.6 and 2.0.0-2.1.1 in containers (the bundle map comes from the tags
and the NuGet DLLs), JWT or other challenge schemes, applications below a path base or with
a custom path (not covered), the full lab test in CI and on Windows/WSL.

**2026-12-04, HTTP services Nmap does not recognise.** Under `--engine nmap` the generic
HTTP checks and the web stage skipped Solr 8.5.2 and later on 8983 (`unknown`), Consul on
8500 (`fmtp`) and Prometheus with basic auth on 9090 (`zeus-admin`): `-sV` found no
match, so the name came from Nmap's port table, and those checks select by name. The
connect engine names the same ports `http` (8500 and 8983 from its port table, 9090 from
the status line of its `HEAD /`), so the two engines ran different checks against the
same lab. The rename also covers etcd on 2379 (Nmap's `etcd-client`; its probes get
`HTTP/1.1 400`), which the connect engine still names `etcd-client`: there the engines now
differ the other way (Nmap: the generic HTTP checks and a web auto target, which find
nothing on etcd's 404s; connect: `etcd-no-auth` only, which selects by port). Accepted and
documented, seen 2026-12-04 in a merged scan.

- `nmap_xml._parse_service` now looks at the `servicefp` attribute when the method is
  `table` (Nmap gives no match that way: `portlist.cc`, `setServiceProbeResults`, sets
  `SERVICE_DETECTION_TABLE` and confidence 3 for no match) and the port is TCP. If any
  probe answer in it starts with `HTTP/1.0` or `HTTP/1.1`, a space and a code from 100 to
  599, the service is named `http`, `detection` becomes `banner` and `confidence` 7 (what
  the connect engine gives a bare status line), `banner` holds the status line (`HTTP/1.1
  302`) and `extra_info` keeps Nmap's name (`no Nmap version match (Nmap name: fmtp)`;
  the field is free for this: Nmap writes no extra info without a match). `tunnel="ssl"`
  still sets `tls`.
- The name is `http`, not `ssl/http`: Nmap's XML never writes `ssl/http` (that is the
  normal output's way of showing `tunnel="ssl"`), and a probed HTTPS service already
  arrives here as `http` with `tls`. Product and version stay empty, so nothing new is
  matched against the vulnerability database.
- A version match (`method="probed"`, which includes soft matches) is never overridden,
  although a soft match may also carry a fingerprint (`service_scan.cc`,
  `shouldWePrintFingerprint`). UDP is left alone (no fingerprint at the UDP intensity of
  2 anyway). A status line inside an answer, `RTSP/1.0` or `SIP/2.0` lines and codes
  outside 100-599 do not count.
- Format, from Nmap's source rather than from memory: `nmap.dtd` declares `servicefp
  CDATA #IMPLIED` on `<service>`; `service_scan.cc` (`addToServiceFingerprint`) writes
  each answer as `%r(<probe>,<length in hex>,"<bytes>")`, letters and digits as they are,
  `.` as `\.`, a space as `\x20`; `output.cc` (`servicefp_sf_remove`) drops the `\nSF:`
  line breaks from the XML attribute. Nmap prints the fingerprint only at version
  intensity 7 or more; Sussus's TCP scan uses the default (7). The parser reads at most
  8 KiB of the attribute (Nmap stops adding answers at about 2 200 characters).
- Verified with Nmap 7.94SVN `-sT -sV`, installed in a cloud container, against the lab's
  own images run there on Docker's default bridge (the lab network could not be created:
  no IPv6 in that container): Solr 9.11.0 (`unknown`), Consul 1.22.7 (`fmtp`) and
  Prometheus 3.16.0 with basic auth (`zeus-admin`), all `method="table"` with HTTP status
  lines in the fingerprint; plus two loopback stubs for TLS with a bare 302
  (`ssl/unknown`) and a non-HTTP line protocol (`sw-orion`). Both recordings are in
  `tests/fixtures/nmap/recorded/` and in the unit tests, which also check that the
  generic HTTP checks, the infra checks and the web stage select the renamed services.
  End to end, `sussus scan --engine nmap` (as root, so SYN scan; web stage off) against
  the same three containers named all three `http`, ran 19 checks on each (the generic
  HTTP ones plus `solr-no-auth`, `consul-anonymous-access` or `prometheus-no-auth`) and
  reported the open Solr and Consul; Prometheus with basic auth gave no finding.
  The CI lab job passed with this change (PR #6): under both engines every planted
  weakness was found, no hardened twin had a finding outside the general HTTP ones, and
  every lab state was unchanged, now that the generic HTTP checks also run on the infra
  hosts under Nmap (the lab test runs no web stage there; a manual Nmap scan of .150-.170
  with web level passive and active left every state unchanged and every ELMAH log
  clean, and its only new finding was `web-csp-weak` on Consul's `/ui/`, true of the ACL
  twin too). Its output does not list service names, so the names Nmap gave in CI were
  not seen. Not verified: Solr 8.x, Windows/WSL.

### ELMAH verdict, CNA comparator text, Nmap on Windows (2026-12-04)

The owner asked to fix three known limits and to verify what had not been verified. PR #5
(TLS in the connect engine) and PR #6 (servicefp) were merged into this branch first
(b159ff3; the CI lab job passed on it).

- **ELMAH, empty log.** The 5.3 Medium for an empty list depended on scan order: earlier
  checks (`aspnet-trace-exposed`, `docker-registry-open` where it applies) and Nmap's -sV
  probes put entries in the log first, a rescan sees its own, and the 404 entries keep the
  request's cookies. An open list is now 7.5 High whatever it holds; the summary of an empty
  one says that the next error, with that request's cookies, query string, form fields and
  server variables, will be exposed. Considered and rejected: running the check first
  (would not help with Nmap's probes, which come before the checks stage) and reading the
  entries' messages (Sussus reads no error content).
- **CNA comparator text.** GitHub's CNA writes the range into `versions[].version`
  (">= 2.23.0, < 2.27.1"), and so do GitLab, SAP and others: in the CVE List at
  0e7894ef, 33 956 GitHub_M items and more than 5 900 from other CNAs. `versions.comparators`
  reads a conjunction of at most four `<`, `<=`, `>`, `>=`, `=` terms strictly (anything
  else, "< 3.1 SP04" or "<=19.1.8 and <=20.0.5", stays unread, as before). An affected row
  needs an upper bound or `=`; a lower bound alone is read only for an unaffected row.
  `etcd:etcd` now also reads CNA rows under `etcd-io:etcd` (`matcher.CNA_SPELLINGS`). On a
  37-CPE sample against a database loaded from the CVE List and an NVD mirror (below) the
  matches went from 1 136 to 1 174, none lost: etcd 3.5.0 and 3.6.12 gained CVE-2026-73499
  and -73500, Prometheus 2.26.1 CVE-2021-29622 and -42151, GitLab 15.0.0 two, Symfony 6.4.5
  thirty; each checked against its row. CVE-2026-119566, cited earlier as a GitHub CNA
  match, comes from VulnCheck's structured rows (corrected above).
- **Generic HTTP checks on Nmap-unnamed ports**: PR #6 (merged). **TLS in the connect
  engine**: PR #5 (merged).
- **A port that wants a client certificate** (found by the end-to-end run of the merged
  engines): the connect engine marks Consul's `verify_incoming` port 8501 TLS (under TLS
  1.3 the handshake completes before the "certificate required" alert), every HTTP check
  there failed, the circuit breaker marked the host degraded after twelve failures, and the
  runner dropped the host's whole result, the critical `consul-anonymous-access` on 8500
  included. Under Nmap the same happened with mTLS on 443 before either PR. Fixed in three
  places. (1) A TLS alert from the peer is an answer for the breaker (`http._tls_alert`):
  only a plain `ssl.SSLError` or a certificate verification error; an EOF, a reset or a
  timeout still counts. (2) After `SILENT_PORT_LIMIT` (3) checks on one port in a row
  without an answer, the engine asks the port once whether it answers at all
  (`context.port_answers`: `HEAD /` for a web service, a TCP connect otherwise, audited as
  check `port-probe`); if not, the rest of that port's checks are recorded `no_result`
  without being sent. Handshake-only checks (category `tls`) are never skipped. (3) A host
  that stops answering keeps what was found before (`HostResult.degraded`; the task stays
  `skipped`). (2) is needed because under TLS 1.3 about half the rejections arrive as a
  reset rather than an alert (measured on loopback: 15 of 30). A loopback test with an
  mTLS listener and a plain port on the same address fails with neither (1) nor (2).

  Adversarial review of the first version (three lenses, each finding verified by a
  second agent) confirmed three defects, all fixed and covered by loopback tests: a TLS
  read cancelled by a timeout leaves an `ssl.SSLWantReadError` in the chain, which the
  first `_tls_alert` took for an alert, so a hung TLS host never tripped the breaker (a
  hung port now degrades the host after 12 requests, as plain HTTP does); a port that
  drops only scanner paths (a WAF, nginx's `return 444`) lost every check after three,
  also those that only request `/` (hence the port probe); and on a TLS 1.2 mTLS port the
  certificate checks' failed handshakes skipped the protocol and cipher checks, which need
  only the ServerHello (hence no skipping for `tls`).

  The Consul repro was scanned again with the final code (six Consul and CouchDB twins on
  .200-.205, plain and TLS ports). Connect engine: no host degraded; on the
  `verify_incoming` port 8501 three checks got a TLS alert, the port probe (`HEAD /`) got
  one too, the other 18 HTTP checks were not sent, all six `tls-*` checks ran, and 8500 on
  the same host kept its critical `consul-anonymous-access`; the other four hosts gave the
  same 188 check runs and 20 findings as before the fix. Nmap with mTLS on 443 and plain
  8500 (the scan that once ended with no check runs at all): two findings, the critical one
  on 8500 and a self-signed certificate on 443. Lab state unchanged; Consul's own log of
  `/v1/` requests matched the audit.
- **Nmap on Windows.** Nmap sets `isr00t = 1` on Windows (`NmapOps.cc`), so with Npcap it
  would send raw SYN and ARP although Sussus describes an unprivileged scan there. Sussus
  now passes `--unprivileged` whenever it does not run Nmap privileged (`nmap.cc` clears
  `isr00t` for it).
- **Windows, run on GitHub's runners** (a throwaway branch with its own workflow, deleted
  afterwards): ruff, mypy and pytest on windows-2025 with Python 3.13 (5 041 passed) and
  on windows-2025 and windows-2022 with Python 3.12.10 (one failure, fixed: 3.12.10, the
  last Windows installer of 3.12, and Debian 13's 3.13.5 parse `<title>` and `<textarea>`
  as markup; `web/html.py` now switches those to text itself). A connect scan of a local
  `http.server` and the HTML/CSV reports worked. Nmap: 7.94 has no Windows zip (its URL
  answered 404); the newest zip on nmap.org/dist is 7.92 (checked against its sha256
  digest file). With it and no Npcap, `--engine nmap` scanned the same server and gave
  the same finding as the connect engine. A second run with the fixes below passed
  everything except one loopback test that asserted too much (the client alone keeping a
  TLS 1.3 mTLS host out of the breaker; on Windows the rejection arrives as a reset more
  often), now limited to TLS 1.2. A third run on the final code passed every job (both
  Windows images, both Pythons, WSL2 and IIS).
- **WSL2**: Debian 13.5 under WSL2 (kernel 6.18) booted on windows-2025; Python 3.13.5,
  Nmap 7.95. Two failures: the RCDATA one above and `sussus scan` dying because
  Playwright's Node driver lacked `libatomic.so.1`; `find_browser` now reports a driver
  that does not start as no browser, and the browser checks are recorded as not run. In
  the second run (libatomic still missing) both passed; the only failure was the
  over-strict TLS 1.3 test above.
- **ELMAH on IIS 10 and .NET Framework 4.8** (Windows Server 2022 containers, ELMAH 1.2.2
  and Elmah.MVC 2.1.2 from NuGet, sha256-checked): open classic, open RAMM and open
  Elmah.MVC lists were High, the denied classic and the default Elmah.MVC (local only)
  gave no finding, and a connect scan sent only GET, HEAD and OPTIONS (46 requests). IIS
  replaces ELMAH's 403 body with its own, so the check does not recognise the denial and
  also asks `/elmah` (a 404, harmless). Unlike Mono, a denied Elmah.MVC request logs no
  ThreadAbortException; IIS logs only managed 404s (`.aspx`), not static, extensionless or
  unmapped `.axd` ones, and `aspnet-trace-exposed`'s `GET /trace.axd` logs a 403
  HttpException (Mono: a 500). The empty classic log was High with one entry: that 403.
  The second run scanned the same six sites with Nmap 7.92 too (`-sV` adds GET probes and
  `POST /sdk`): the same verdicts, and every harness check passed.
- **Consul Enterprise**: verified statically on 14 signed builds (1.8.4+ent to 1.22.7+ent
  and FIPS, plus community 1.12.0 and 1.22.7): what `version_ent.go` assigns, and from the
  OSS source at each tag what agent/self reports. Only 1.12.0 Enterprise loses `+ent`
  (edition then unknown, as designed). No agent was started: running the binaries was
  refused in this session, and 1.10 and later need a license.
- **Vulnerability database**: `sussus db sync` cannot reach NVD, CISA, EPSS or
  endoflife.date from the cloud sandbox (OSV synced: 6 805 records). A database was loaded
  instead from git clones of the CVE List and of a third-party NVD 2.0 mirror, through
  Sussus's own parsers: 438 498 CVEs. Matches for CouchDB, Solr, Consul, etcd and Prometheus
  were checked row by row; two known data-driven errors remain (CVE-2019-0193 on Solr
  8.0.0 missed, the CNA writes "all prior to 8.2.0"; CVE-2024-52012, Windows only, matched
  on Linux because NVD's configuration has no platform).

Not verified: a live Consul Enterprise agent, a real `db sync`, the owner's Windows 11 with
Npcap and Nmap installed (here Nmap ran without Npcap), WSL2 with Docker and the full lab.

### Triage (2026-12-05): accepted risk and false positives

- `sussus triage accept|false-positive ENGAGEMENT FINDING_ID --reason TEXT
  [--until YYYY-MM-DD] [--operator NAME]`, `triage clear`, `triage list [--json]`.
  Subcommands rather than `--accept`/`--false-positive` flags on one command: each state
  has its own help text, and the two cannot be given together.
- Store schema 4 adds the `triage` table, keyed by finding id and not by scan. The id is
  stable for the same weakness on the same service, so a decision carries over to the
  next scan; a host that moves, or a version match whose discriminator changes, is a new
  finding and needs a new decision (guessing that two ids are the same finding is worse).
- A decision must name an existing finding and give a reason of at least three
  characters; `--until` is an inclusive UTC date and may not be in the past. Each change
  is written to the hash-chained audit log with the OS user, and the command prints the
  new audit head, because the head saved after the last scan no longer matches.
- Nothing is hidden. Reports read the decisions when they are built, not when the scan
  ran: open findings are counted and listed as before; suppressed ones get their own
  section ("Suppressed findings" / "Undertrykte funn") with the decision, the reason and
  who made it, a separate tile on the cover, and a sentence in the assessment. When the
  only Critical or High findings are suppressed, the assessment does not say "none are
  rated Critical or High". JSON has a `suppressed` list beside `findings`; CSV keeps every
  row, suppressed ones last, with `triage` and `triage_reason` columns. Hosts and web
  applications still list every finding, in HTML marked "Suppressed", in JSON by id. `format_version` stays 1 (keys were added; a store
  without decisions gives the same report as before).
- An expired decision changes nothing: the finding is open again. A damaged `until`
  value keeps the decision active rather than silently reopening or crashing.
- `sussus diff` (CLI, web UI, and the `--baseline` part of a report) never changes what
  it calls new, closed or unchanged because of a decision; it marks the entries under a
  decision that holds. A suppressed finding that comes back after being closed is
  therefore still reported as new, with its mark.

### First real-network scan (2026-12-05)

Engagement `own_system`, a private /24 without the router, speed `gentle`
(`per_host_concurrency: 1`). Two scans: the connect engine on Windows 11 (no Nmap
installed), then Nmap 7.95 as root under WSL2 with `networkingMode=mirrored`.

- Verified: a real `db sync` of every source (NVD's "9 663 records" is the modified feed
  of that sync; the database holds 328 201 CVEs from NVD); under mirrored networking the
  scanner recognises its own LAN address and skips it, Nmap's ARP discovery works and
  found a host the connect engine's TCP discovery missed; stop and resume on a real
  network; `diff` between the two scans keeps the connect scan's finding as not re-tested
  (host incomplete), not closed.
- Found and fixed (below): **a SYN scan as root under WSL2 mirrored networking hides
  open ports.** Under Nmap three of five hosts hit the 900 s host timeout and lost every port
  (`--host-timeout` discards the host), among them one where the connect scan had found
  three open ports and a finding. Two reruns on six ports
  (22,80,443,8008,8009,8443), minutes apart:
  - As root (`-sS`): every host finished, but host A (a media streamer) showed no open port,
    and the scans were slow (host B 6.1 s, host A 7.7 s, host C 18.4 s for six ports).
  - Without root (`-sT`, the same WSL, the same limits): host A showed 8008, 8009 and 8443
    open with two findings, and every host without an open port took 0.4 s.
  So replies to Nmap's raw SYN probes are lost or late on that path, and that, not
  `--max-parallelism 1`, made the full scan run past the timeout (first suspected; with
  `-sT` and the same cap the probes are fast). Which replies are lost is not known; ARP
  discovery as root worked (and found a host `-sT` discovery missed). Raw UDP there is
  not trusted either: the silent host's five UDP ports were all `open|filtered`, and in
  the rerun the host was missing from the UDP output. Not checked: WSL2 in NAT mode,
  native Linux on the same network.
- Fix (owner's decision): under WSL, read from `/proc/sys/kernel/osrelease` (sudo drops
  `WSL_DISTRO_NAME`), a root scan uses `-sT` for ports and NSE scripts and runs no UDP
  scan; discovery keeps ARP and ICMP. It applies to every WSL, not only mirrored
  networking, because NAT mode was not checked and is detected less reliably. A Docker
  container under WSL sees the same kernel release but has its own network namespace
  (the lab's scanner container, whose root test needs SYN and UDP), so `/.dockerenv`
  excludes it; both files were checked in the owner's WSL2. The engine
  description in the report says so; a host is not marked incomplete for the missing UDP
  scan. The full root scan of the network with the fix (scan `7743d50bd325`, WSL
  3.0.5, mirrored): 7 hosts up, every one complete, 565 s in all (host A, with
  five open ports under `-sV`, 357 s of it); host A showed 8008, 8009, 8443, 9080
  and 10001 and three findings. Before the fix the same scan lost three of five hosts
  to the 900 s timeout and took 19 minutes.
- Fixed in the report: an `open|filtered` port (a UDP port Nmap had no answer from) was
  listed like a running service; it is now marked "no answer: open or filtered". The
  coverage section said every check ran and answered while three hosts had no port data;
  hosts whose scan stopped early are now listed there with their note.
- "Performed by" read `uid:0` under `sudo`. As root, `os_user` now adds sudo's
  `SUDO_USER` and `SUDO_UID` beside the kernel's id, e.g. `uid:0 (sudo from alice,
  uid:1000)`: only root's environment is read (root could claim anything anyway), the
  kernel's id stays first, and a name that is not plain ASCII (letters, digits, `._-`,
  at most 32) or a non-numeric uid is ignored. A non-root run still ignores the
  environment entirely.
- A scanner host without a network: after a reboot WSL could not set up mirrored
  networking (`0x8007054f`) and fell back to `networkingMode None` (fixed by `wsl
  --update` to 3.0.5); a scan started then would have reported "0 hosts up" like a real
  result. `plan_scan` now refuses a scan (dry run included, nothing written to the audit
  log) when the machine has no address besides loopback and the scope holds a
  non-loopback target or a hostname; a loopback-only scope still runs. Checked in the
  owner's WSL2: in a network namespace with only loopback (`unshare -rn`) the dry run is
  refused, and `_os_user()` under `unshare -r` with the sudo variables set reads as
  above.

### Authenticated SSH scanning (2026-12-06): proposal and approval

The owner chose authenticated SSH scanning as the next feature after the first
real-network scan. It changes the rule that Sussus never logs in, so it went the way web
testing did: a design (`docs/ssh-auth-scanning.md`), then approval. Approved on
2026-12-06 with every recommendation of its section 11:

1. asyncssh (`EPL-2.0 OR GPL-2.0-or-later`), pinned `asyncssh[bcrypt]>=2.24.2`, imported
   by `net/ssh.py` only: a deliberate exception to "dependencies kept permissive". It is the
   only candidate that is asyncio and runs over a socket Sussus opened itself to the
   permit's IP; paramiko is LGPL and threaded, the system `ssh` cannot use Sussus's socket
   and needs an askpass process for passwords. EPL-2.0 is weak copyleft on the library's
   own files; it is used unmodified.
2. Debian, Ubuntu and Alpine first, the RHEL family right after; Fedora has no OSV data.
3. One finding per source package, 4. vulnerabilities without a fix counted only, 5.
   `confirmed` when the installed version is below the distribution's fixed version,
   6. `sudo` postponed until after S3, 7. password authentication supported (prompt or a
   0600 file), 8. CLI only in v1 (the web UI refuses an engagement with SSH), 9. `root` as
   the scan account only with `allow_root_login: true`, 10. Ubuntu's and Alpine's CC-BY-SA
   data accepted with a link per advisory as attribution for a private tool, to be revisited
   before the project is opened.

Rule 3 and section 5 now carry the amendment text of the design's section 3.

S0 (verification, 2026-12-06), facts the implementation relies on, checked against the
source rather than taken from the research notes:

- asyncssh 2.24.2 (installed source): `connect(sock=...)` calls
  `loop.create_connection(conn_factory, sock=sock)` and opens nothing itself. The known
  hosts argument may be the tuple of lists `(trusted host keys, trusted CA keys, revoked
  keys)` "to load without doing any matching"; host keys are then checked with `key not in
  self._trusted_host_keys` and the default client's `validate_host_public_key` returns
  False. `known_hosts=None` leaves `_trusted_host_keys` at None, which accepts any key (the
  wrapper never passes None). With `config=()` asyncssh reads `~/.ssh/config`; `client_keys`
  of `()` or `[]` loads the default `~/.ssh/id_*` keys, `None` disables public-key
  authentication and the agent; an empty `x509_trusted_certs` default reads
  `~/.ssh/ca-bundle.crt`; GSS key exchange and authentication default to on;
  `request_pty` defaults to the config's `RequestTTY`, true. `client_version` is an option.
  An agent key is taken by Sussus itself (`connect_agent`, `get_keys`) and passed as the one
  client key with `agent_path=None`, so asyncssh never asks the agent for others.
- OSV distro records (fetched 2026-12-06): `DSA-5496-1` lists `upstream: ["CVE-2023-4863",
  "DEBIAN-CVE-2023-4863"]`, `affected[].package` `{name: firefox-esr (source), ecosystem:
  Debian:11|Debian:12}` and one `ECOSYSTEM` range `introduced 0, fixed
  102.15.1esr-1~deb11u1`; `DEBIAN-CVE-2023-4863` has `ecosystem_specific.urgency`
  ("unimportant" for chromium on Debian 12-14); `USN-6369-1` has `related`/`upstream` with
  the CVE and `UBUNTU-CVE-*`, `ecosystem: Ubuntu:20.04:LTS` and
  `ecosystem_specific.binaries`. Exports: Debian 90.9 MB, Ubuntu 931.9 MB, Alpine 10.2 MB
  (`all.zip`, 2026-12-05), each with a `modified_id.csv` index.

### Authenticated SSH, S1 lab (2026-12-06)

Six login targets, .180-.185 (`lab/compose.d/sshauth.yml`, images in `lab/sshauth/`), as
the design's section 9 planned, with these decisions and findings:

- The forced-command log cannot be a root-owned file the wrapper appends to: sshd runs
  `ForceCommand` as the logged-in account. The wrapper writes to a FIFO (mode 0622) that
  a root process started by the entrypoint drains into
  `/var/log/sussus-lab/commands.log`. The account could add a line but not change or
  remove one, which is what the test needs: every request Sussus makes passes through
  the wrapper.
- .181 is the "hardened" twin and the password-login host. `PasswordAuthentication no`
  globally plus a `Match User sussus-scan Address 172.28.0.250` block that allows it:
  the planned `sshd-password-auth` check is silent when a `Match` block narrows password
  login (6.3), so the twin stays clean and both login paths are tested.
- Lab settings are put in front of the distribution's `sshd_config` (first value wins),
  through `cat >` so the file keeps its packaged mode; that mode is the fact .183 exists
  for. Verified in the lab: Debian 12 and Alpine 3.17 ship `sshd_config` 0644 (Alpine 3.17
  has no `Include` and no drop-in directory); Rocky 9 (openssh-server 9.9p1-17.el9_9) ships
  it 0600 with `sshd_config.d` 0700, so the scan account cannot read either (design 6.3
  updated).
- The Rocky 9.0 image carries systemd's `/run/nologin`; `pam_nologin` then refuses every
  account. sshd ends that with `fatal()` after the signed public-key request, without a
  `USERAUTH_FAILURE`, so asyncssh sees a lost connection and Sussus records
  `protocol_error`, not `auth_failed`. That is accurate (the server did not answer the
  request) and is left as it is; the image removes the file, as a real host's boot does.
- An authentication attempt is an `Accepted`/`Failed` line for `publickey`, `password`,
  `keyboard-interactive` or `hostbased` in sshd's VERBOSE log. sshd also logs
  `Failed none` (on .180, where empty passwords are allowed) and `Postponed publickey`
  (the key query); neither carries a credential.
- Canary silence on .184 and .185 is asserted after a positive control:
  `tests/integration/lab_ssh_control.py` logs in to each from the scanner with the lab
  key (accepting any host key; test code), and the test sees that login in both logs.

Verified in a cloud session (Docker 29.9.3, kernel without IPv6), not with the full lab:
the six images build with the session proxy's CA added in a scratch copy of the
Dockerfiles; a scratch compose file (IPv4 only) ran a slim scanner image (no Chromium)
and the six targets, and `test_ssh_stage_logs_in_once_and_runs_only_table_commands`,
`test_ssh_wrong_password_costs_one_attempt_and_runs_nothing` and the targets' state
hashes passed twice in a row, with `test_lab.compose` pointed at that file. Results:
.180-.183 logged in once each (key, password, key, key), ran `os-release`, `uname` and
their package command (111 dpkg packages on .180/.181, 18 apk, rpm on .183), no TTY;
.185 `host_key_mismatch` with the key it offered; .184 untouched; a wrong password gave
one `Failed password` and no command. The full CI lab job then passed with them (PR #10
at 0a17ead: 25 passed, 4 skipped, 40 minutes of tests, 42 of the job's 60 minutes). Not
yet run in the owner's WSL lab.

### Xvfb reset race (2026-12-06)

The CI lab job failed twice on PR #10 (a docs-only commit after a green run of the same
code) before any test: `netsvc-rdp-nla` exited 255 with "failed to open display: :0"
although its Xvfb had reported ready. Root cause: FreeRDP's shadow server opens the X
display, closes it and opens it again (strace: two `connect` calls to
`@/tmp/.X11-unix/X0` 6 ms apart), and Xvfb resets itself when its last client
disconnects unless started with `-noreset`; a reopen during the reset fails. Reproduced
in the image with Xvfb pinned to a busy CPU: an immediate second `xdpyinfo` failed 4, 4
and 2 times in 200 without `-noreset`, 0 of 200 three times with it. A throwaway
workflow on the runners (12 lab first-wave starts, with and without the SSH targets) did
not hit it, so its rate on CI is low and load-dependent; the earlier fixes (waiting for
the display) narrowed the window but could not close it. `start-shadow.sh` now passes
`-noreset`.

The run with that fix (c84e11b) then failed on MariaDB instead: its entrypoint gave up on
the temporary server after 34 s, the first-wave failure that made the infra and ELMAH
families a second wave (2026-12-04). The six SSH targets had joined the first wave; they
start in the second wave now too.

### Authenticated SSH, S2 (2026-12-06): distribution advisories and matching

S2 of `docs/ssh-auth-scanning.md`: the logged-in hosts' packages are matched against
their distribution's own advisories. Facts and their sources are in
`docs/data-sources.md`, "OSV (distribution advisories)". Decisions:

- **Sources.** `debian` and `alpine` read OSV's per-ecosystem `all.zip`. The download is
  skipped while the first line of `modified_id.csv` is unchanged. `ubuntu` reads
  Canonical's `osv-all.tar.xz` (70 MB against OSV's 932 MB, up to about two days older),
  in memory, so `security-metadata.canonical.com` joined the sync allow-list and `lzma` and
  `tarfile` the architecture allow-list. Red Hat, Rocky and AlmaLinux come later (owner's
  order). The vulnerability database moves to schema 2: `distro_fix` holds one row per
  (release, package, CVE, advisory) with the lowest fixed version, and `distro_open` holds
  the CVE ids without a fix per (release, package). A schema-1 file is upgraded when it is
  opened for writing; opened read-only, it works without distribution data.
- **Size and time.** A run against downloaded real data (fed through a fake client,
  because cloud sessions cannot run `db sync`): Alpine 2 s (121,101 fixes), Debian 7 s
  (238,809), Ubuntu 113 s (1,220,608 fixes; 2.39 million no-fix entries kept as 16,156
  lists). The database grew to 191 MB. The advisory URL is derived from the id, not
  stored, which saved 85 MB.
- **Rule per (package, CVE).** A published advisory (DSA, DLA, DTSA, USN, Alpine) wins,
  with its lowest fixed version. Otherwise a tracker row (`DEBIAN-CVE`, `UBUNTU-CVE`)
  counts, unless it is Debian urgency `unimportant`. Otherwise the CVE has no fix and is
  counted, not reported (owner's decision). One finding per source package,
  `ssh-package-update`, confidence confirmed, rated by its worst CVE (KEV and the highest
  EPSS carried along). Its title names the installed version and the version that
  closes every missing advisory.
- **Advisories without a CVE count.** In the lab, .180 gets "Security updates missing:
  tzdata", from a DLA with no CVE (Debian 12 is in LTS, and LTS ships tzdata as DLAs).
  Kept: the distribution published it as an advisory, and the finding names the DLA.
- **Ubuntu Pro** and FIPS/Realtime ecosystems are skipped. A host is matched against its
  plain release, so a fix published only in Pro (ESM) counts as "no fix".
- **Versions.** The comparators agree with the tools on every pair tested: dpkg 1.21.22
  (4,013 pairs), `rpm.vercmp` 4.16.1.3 (1,260) and apk-tools 2.12.10 (2,616). They are
  stricter than the tools on malformed versions (`a1.0` and `1.0-r_1` for dpkg; `1.0-1-2`
  for rpm; `v1.0` and an empty version for apk). Such a version raises `BadVersion`, and
  the package is reported as not matched rather than guessed.
- **Kernel.** Only the running kernel's image package is matched (`linux-image-<uname -r>`
  or `-unsigned-`), with its own binary version. `linux-signed[-x]` maps to `linux[-x]`
  on Ubuntu, and `linux-signed-*` to `linux` on Debian. Other kernel source packages are
  set aside: an installed but not running kernel is not a finding. A newer installed
  kernel than the running one gives `kernel-reboot-pending`, rated like the running kernel's
  missing updates and at least Low. In containers (the lab), the
  kernel is the host's and has no package, so the note "kernel not matched" appears.
- **OS end of life.** `os-eol` (High) comes from endoflife.date's `debian`, `ubuntu` and
  `alpine-linux` products.
- **Only logged-in hosts are matched.** The lab showed an empty `matching` record on .185
  (host-key mismatch); now a host without a login gets none, and its status says why.
- **Diff.** For `via: ssh:*` findings, rules S1-S5 (`report/diff.py`): a missing finding
  is "not re-tested" when the stage did not run, the login failed, the host key was not
  verified, the inventory command failed, the database had no data for the release, or
  the kernel was not matched; otherwise it is "closed".

Lab (`test_ssh_findings_from_distribution_advisories_and_their_diff`). The test builds
`lab/work/s2-vulndb.sqlite` from recorded slices (`tests/fixtures/vulndb/distro/`) and
endoflife.date fixtures, so the findings do not drift with the day's advisories. Run in a
cloud session against the scratch IPv4 lab used for S1, with a rebuilt slim scanner:
.180 had 21 packages missing updates out of 78 matched (glibc `2.36-9+deb12u1`, fixed in
`2.36-9+deb12u14`, with DSA/DLA ids) and 169 no-fix CVEs; .181 had 0; .182 (Alpine 3.17)
had 3 (openssl, busybox, musl) and an `os-eol` finding; .183 (Rocky) was parsed with the
note "no distribution advisories". The package findings are unrated there because the lab
database has no NVD or CVE List data. A second scan with a key the targets do not know
left every finding on .180 and .182 "not re-tested" (`login_failed`). The password host
.181 stayed "unchanged", and nothing was "closed". The wrong-password test and the
targets' state hashes passed in the same run.

Not demonstrated in the lab: "closed" after an upgrade. Upgrading a package on a target
would break the unchanged-state invariant every lab run asserts, so that rule is covered by
unit tests (`test_report_diff.py`). Not verified: `db sync` over the network (blocked from
cloud sessions; the adapters ran on downloaded files), the full lab and the owner's WSL,
an Ubuntu target (Ubuntu is covered by recorded fixtures only), and a real kernel package
(unit tests only).

### Authenticated SSH, S3 (2026-12-06): level config

S3 of `docs/ssh-auth-scanning.md`: `sshd_config` checks and world-writable system paths, at
`ssh.level: config`. Facts are in `docs/data-sources.md`, "sshd_config and find". Each rule
the evaluator applies was run through `sshd -T` in the lab's Debian 12 image first. The
unit test's twelve cases were then run through `sshd -T` again and all twelve agreed.
Decisions:

- **Evaluation** (`ssh/sshd_config.py`):
  - The first value wins.
  - A matching Match block overrides the global value, and `Match all` matches every
    connection.
  - `Include` is read where it stands and inherits that line's Match context. A Match
    inside an included file ends with that file.
  - Keywords and yes/no values are case-insensitive, and `=`, quotes and a trailing
    comment are accepted.
  - The checks use the **general** value: the one a connection gets when no specific
    Match block selects it. A setting enabled only inside a Match block narrows it and is
    not a finding. It is kept in the record as `narrowed`, which is how .181 stays silent.
  - Other `Include` paths are named as unread in the evidence. Rocky's `50-redhat.conf`
    includes a crypto-policies file, for example.
  - Confidence is `probable` for all three sshd checks. Only `sshd -T` as root shows the
    effective value, which is a question for S4.
- **Defaults count.** OpenSSH defaults to `PasswordAuthentication yes` on Debian 12,
  Ubuntu 24.04, Alpine 3.17 and Rocky 9. A stock host therefore gets `sshd-password-auth`
  (Low), with "not set; OpenSSH's default is yes" as evidence. That is what sshd does.
  Hiding it because it is the default would report a host as closed to password guessing
  when it is not.
- **Severities** (Sussus policy, stated in `severity_source`):
  - `sshd-permit-root-login`: Medium.
  - `sshd-password-auth`: Low.
  - `sshd-empty-passwords`: High.
  - `world-writable-system-path`: High.
- **World-writable findings.** One `world-writable-system-path` finding per host lists the
  paths (50 shown, 200 kept, the count). It is `confirmed`, because find listed them. All
  four checks are host-level (`port` null).
- **Command changes** (the table digest changed with them):
  - `sshd-config-d` now prints `#sussus-unreadable <path>` for a drop-in or a directory
    the account cannot read. Before, Rocky's 0700 directory looked the same as an empty
    one.
  - `world-writable` prints with `-print0`. A file name with a newline can no longer
    forge a path line, and the parser keeps only entries that end with NUL, so a cut
    tail is dropped.
  - Busybox find on Alpine 3.17 accepts every option used.
- **When the commands run.** The drop-in command runs only when `sshd_config` includes the
  stock directory: on Debian, not on Alpine (no Include), and not when the file is
  unreadable. That is one command fewer on a target that does not need it.
- **find's exit status.** Exit 1 (some directories unreadable to a plain account) is
  common. On this session's Ubuntu-based container, find gave exit 1 over 104,802 entries
  for `/etc/redis`, `/etc/polkit-1/rules.d` and others, in 0.22 s with a warm cache. The
  list counts as checked and is marked `partial`. Exit 127 means find is not installed
  (Rocky 9 minimal), and the check is "not checked". A timeout keeps the sshd result and
  marks find as not finished.
- **Where findings are made.** They need no vulnerability database, so the runner stores
  them when the host's SSH run ends. The host record keeps a compact `config` part:
  values with file and line, narrowed settings, unread includes, and paths. Raw output is
  never kept.
- **Diff rule SC.** A config finding closes when its check ran in the newer scan.
  Otherwise it is "not re-tested" (`config_not_checked`), with the record's reason: level
  config not run, file unreadable, find missing, or a command that did not finish.
- `CommandRun` records `seconds`, so the report and the lab can show find's time.

Lab (`test_ssh_level_config_finds_every_planted_case`), run in a cloud session against the
scratch IPv4 lab with a rebuilt scanner, together with the S1 and S2 SSH tests and the
wrong-password test. All passed, and the targets' state hashes were unchanged:

| Host | Result |
|---|---|
| .180 | `PermitRootLogin yes` (Medium), `PasswordAuthentication yes` (Low) and `PermitEmptyPasswords yes` (High) from `/etc/ssh/sshd_config` lines 15-17; `/etc/lab-drop` and `/usr/local/bin/lab-report-tool` (High) |
| .181 | no config finding; the `Match User sussus-scan Address 172.28.0.250` block recorded as narrowed |
| .182 | read and clean |
| .183 | "not checked": `sshd_config` exit 1, find exit 127 |

- Commands on each target were the table's, in order, without a TTY. The canaries saw
  nothing.
- find took 10-24 ms there and printed at most 45 bytes against its 256 KiB cap and the
  60 s command timeout.
- A rescan at level inventory left the four .180 findings "not re-tested"
  (`config_not_checked`), and nothing was "closed".

Recorded fixtures (`tests/fixtures/ssh/lab180`-`lab183`, `ubuntu2404`) are the exact
commands' output as the scan account; stock Ubuntu 24.04 is the source of the
exit-1-with-no-paths case.

Not verified:
- find's time on a large real host with a cold cache; the lab's containers are small.
- The full lab job, the owner's WSL, and Windows.
- An Ubuntu target in the lab; Ubuntu is covered by fixtures only.
- A remote process killed after a timeout: asyncssh's channel is left to close with the
  connection, and whether sshd stops `find` then was not tested.

### Authenticated SSH, S4 (2026-12-06): `ssh.sudo`

S4 of `docs/ssh-auth-scanning.md`, as its own design note (`docs/ssh-sudo.md`), which the
owner approved on 2026-12-06 with `sudo-nopasswd-all` at Medium. Facts are in
`docs/data-sources.md`, "sudo, `sshd -T` and `cvtsudoers`". All were checked in the lab
images, with sudo 1.9.12p2 (Alpine 3.17), 1.9.13p3 (Debian 12) and 1.9.17p2 (Rocky 9).

Decisions:

- **Two commands, as `sudo -n`.** The commands are `sudo -n /usr/sbin/sshd -T` and
  `sudo -n /usr/bin/cvtsudoers -f json /etc/sudoers`. They are in the table at level
  `config`, marked `sudo`. They run only with the plan's `sudo`, which needs level
  `config` and is dropped by a profile that lowers the level. No argument holds `,` or
  `=`, because a sudoers rule would have to escape those. sudo refused every other
  argument list in the lab.
- **`sshd -T` without `-C`.** sshd then prints the global values plus `Match all` and no
  other block. That is S3's "general" value, now from sshd itself, so the three sshd checks
  are `confirmed` (`via` `ssh:sshd-effective`). The evidence keeps S3's file and line where
  the files were readable, and says so when they disagree. Rocky's 0600 file is "checked"
  now.
- **A refusal is one flag.** sudo's own messages start with `sudo: `. `net/ssh.py` reads
  only that prefix of stderr, and only for a sudo command, and returns `sudo_refused`.
  stderr itself is still never kept. Both commands are tried once each: a rule may name
  one and not the other. A refusal is recorded, not retried.
- **sudoers evaluation, checked against sudo.** 88 user cases from 26 sudoers setups were
  recorded with sudo's own answer (`sudo -n -u root id`) on all three versions, which gave
  the same answers. The cases are fixtures (`tests/fixtures/ssh/sudoers`), and the unit
  test compares every one. What sudo showed:
  - a `NOPASSWD:`/`PASSWD:` tag beats every Defaults;
  - otherwise a user binding beats a runas binding, which beats the global value, in
    either file order;
  - `Defaults:root` does not apply to running as root;
  - `(ALL, !root)` gives no root;
  - `ALL, !/usr/bin/passwd` still gives everything else.
- **What stays "probable".** cvtsudoers' JSON prints `Defaults:name` and `Defaults>name`
  the same way. A grant that rests on such a binding is `probable`. So is a grant that
  rests on group membership (not read) or on the host's name (not read). That is why
  `Defaults:root !authenticate` is reported as probable although sudo ignores it for
  running as root, and why a rule limited to host `web1` is probable on any host.
- **Severity** `sudo-nopasswd-all`: Medium (owner's choice), Sussus policy. One finding per
  host lists who, as whom, and why (at most 50 shown). The sudoers file is never kept.
- **Diff, rule SC.** `sudo-nopasswd-all` closes only when cvtsudoers ran. An sshd finding
  closes when the files or `sshd -T` were checked.

Lab: sudo in .180 (the documented rule plus a planted `deploy ALL=(ALL) NOPASSWD: ALL`),
.181 and .183 (the rule), and .182 (no rule). `test_ssh_sudo_reads_as_root_only_where_the_rule_allows`
passed in a cloud session against the scratch IPv4 lab, together with the other four SSH
tests, and the targets' state hashes were unchanged:

| Host | Result |
|---|---|
| .180 | the three sshd findings confirmed through `sshd -T`; `sudo-nopasswd-all` names `deploy` (confirmed, NOPASSWD tag) |
| .181 | silent; the password Match block is still narrowed |
| .182 | both commands refused by sudo and recorded once; S3's file reading kept |
| .183 | `sshd -T` read the values the scan account could not (`no`, `no`, `no`) |

A side effect, kept: Alpine's sudo package makes `/etc/sudoers.d` 0750. find as the scan
account now exits 1 on .182, and the list is "partial". The S3 lab test and the recorded
fixture were updated to match.

Not verified:
- The full CI lab job, the owner's WSL, and Windows.
- Syslog lines on the targets: the lab containers run no syslog.
- sudo older than 1.9.12, and sudoers from LDAP or SSSD (the report says "sudoers file
  only").

### Windows/SMB: MS17-010, silent SMB checks, NoResult (2026-12-07)

The owner scanned a Windows Server 2008 R2 - 2012 domain controller they know is
vulnerable to EternalBlue (Nmap 7.991, connect scan, profile infrastructure). The scan
gave no findings, and every check was recorded as `ran`.

What was found:

- **Nmap's own version probe saw SMBv1.** The -sV match "Microsoft Windows Server 2008 R2 -
  2012 microsoft-ds" in `nmap-service-probes` matches only a reply to the SMBv1
  `SMBProgNeg` probe (`\xffSMBr`, dialect index 7, NT LM 0.12). So `smbv1-enabled`
  should have reported. It ran on port 139 (the first applicable port), and
  `smb-protocols` printed nothing it could read there. The check returned "no
  finding", the engine recorded `ran`, and the report called the coverage complete.
  Why the script printed nothing on 139 is not known: the owner's output was not seen.
- **Nmap 7.94 (Debian package) spells SMB2 dialects `2:0:2` ... `3:1:1`**, because its
  `stdnse.tohex` ignores the separator. 7.93 printed `202`, and the current source prints
  `2.0.2`, `2.1`, `3.0`. Neither SMB check read the colon form. `smb-signing-not-required`
  therefore missed every unsigned server under 7.94 without a sign. The scratch Samba
  below showed it.
- **Windows vulnerabilities are not version-matched, and that is deliberate.** Nmap gives
  only `cpe:/o:microsoft:windows` and "2008 R2 - 2012", which says nothing about the
  patch level. `service_cpes` keeps only part `a`.

Decisions:

- **`NoResult` in the plugin API.** A plugin that reached the service but cannot tell
  raises `NoResult(detail)`. The engine records `no_result` with the detail. That counts
  as a coverage gap in the report and is never "closed" in `diff`. It does not count
  towards `SILENT_PORT_LIMIT` (the port answered). A per-host check is then tried on the
  host's next port, so 445 runs after 139 fails. `smbv1-enabled` and
  `smb-signing-not-required` raise it when the script prints nothing they can read.
  Before, they returned "no finding".
- **`smbv1-enabled` falls back on 445** to one SMB1 NEGOTIATE offering only NT LM 0.12.
  This is the same request `smb-ms17-010` opens with, and it is not a login. An NT LM
  0.12 response (word count 17, dialect index 0) is a confirmed finding. A refusal
  (0xFFFF), an SMB2 reply or a closed connection is no finding.
- **All three dialect spellings are read** by both SMB checks.
- **`smb-ms17-010` (Critical, PR:N 9.8).** The owner chose a native check with only a
  null session (not Nmap's `smb-vuln-ms17-010`), and rule 3 now names that exception.
  Nmap's smbauth adds `guest` with an empty password to the accounts it tries. The
  scratch run's debug log showed it trying `guest`, which is a default-credential
  attempt, and `--script-args smbnoguest` is not on the option allow-list. The exchange
  is NEGOTIATE (NT LM 0.12, no extended security, no Unicode), anonymous
  SESSION_SETUP_ANDX, TREE_CONNECT_ANDX `IPC$`, then the transaction Nmap and Metasploit
  send (TRANS_PEEK_NMPIPE on FID 0, byte for byte, a test asserts it). It ends with
  TREE_DISCONNECT and LOGOFF_ANDX. 0xC0000205 is a finding. 0xC0000008 and 0xC0000022
  are patched. A refused session or `IPC$` connection, and any other status, are
  `no_result`. NVD rates CVE-2017-0144 8.8 with PR:L; the finding exists only where an
  anonymous session worked, so PR:N.
- Plugin findings that name CVEs did not get KEV/EPSS from the local database (only
  version matches did). Fixed on 2026-12-07: decision log "KEV for check findings,
  confirmed before guesses".

Verified (cloud session, Samba 4.19.5 in a network namespace, three servers on
10.99.0.2-4: NT1 with anonymous access, NT1 with `restrict anonymous = 2`, SMB2_02
minimum; Nmap 7.94SVN; a full `sussus scan --record-dir`, profile infrastructure, ports
139,445):

- `smb-ms17-010`: .2 `ran`, no finding (STATUS_INVALID_HANDLE; Nmap's script says the
  same of it). .3 `no_result` ("anonymous connection to IPC$ refused (status
  0xc0000022)"). .4 `ran`, no finding (dialect refused).
- `smbv1-enabled` found .2 and .3, not .4. `smb-signing-not-required` found all three
  (`server signing = auto`). Before the dialect fix it found none.
- Recordings are in `tests/fixtures/plugins/smb-ms17-010/` and the two other SMB checks.
  The positive MS17-010 recording is SYNTHETIC: the live .2 exchange with the
  transaction status set to 0xC0000205.

Not verified: a live unpatched Windows (a test domain controller is the first), Windows that
refuse null sessions (2016 and later; expect `no_result`), port 139 for MS17-010 (not
offered: it needs a NetBIOS session request), and why `smb-protocols` printed nothing
on the owner's port 139.

### Windows version, end of life and KEV per release (2026-12-07)

The owner asked that a host running old software be checked for the most common
vulnerabilities of its version, and chose "KEV, one finding per CVE": one Possible
finding per CVE in CISA's KEV catalogue that the local data lists for the detected
release.

- **The version.** `windows-version` (Info, port 445, per host) sends SMB2 NEGOTIATE and
  one SESSION_SETUP carrying an SPNEGO NegTokenInit with an NTLM NEGOTIATE that names no
  user, reads the NTLM CHALLENGE (Version field: major, minor, build; AV pairs: NetBIOS
  and DNS names) and closes. No AUTHENTICATE message is ever sent, so this is no login
  and needs no rule 3 exception (a test asserts no type 3 message leaves). Nmap's
  `smb-os-discovery` was not used: it goes through `smbauth`, which tries `guest`.
  Samba answers 6.1.0 (build 0): no finding. A challenge without a version (Windows
  before Vista) is an Info finding without a component. No challenge is `no_result`.
- **The release.** `matching/windows.py` maps the build to a release table
  (Server 2003 to 2025, XP to 11 with every Windows 10/11 feature release in
  endoflife.date). 6.1.7601 is both Windows 7 SP1 and Server 2008 R2 SP1; Kerberos,
  "Windows Server" or "Active Directory" in the host's banners pick the server, a
  client name picks the client, otherwise both are kept and the findings say "or".
- **End of life** (`windows-eol`, High): only when every candidate endoflife.date cycle
  (every edition) is past its end; Confirmed with one candidate, Probable with two. The
  text says when paid ESU ends or ended. Not `os-eol`: the report labels that one
  "authenticated".
- **KEV** (`windows-kev`, Possible, `kev=True`, EPSS from the database, severity from
  the CVE's CVSS): every KEV CVE under vendor "Microsoft" with a stored applicability
  statement (CVE List CNA or NVD, status affected) naming the release. Microsoft's data
  has three shapes, all in the fixtures (`tests/fixtures/vulndb/windows/`, fetched
  2026-12-07): CNA CPEs (`windows_server_2008_R2`; NVD writes `windows_server_2008`
  version `r2`), product names with build ranges (6.1.7601.0 to 6.1.7601.27277; a
  stated build must be the release's), and free text in older records ("Windows Server
  2008 SP2 and R2 SP1; ... Windows Server 2012 Gold and R2", product "Windows SMB").
  The build revision (patch level) is not on the wire, hence Possible.
- **Only what the network reaches.** Measured against the whole catalogue (2026-12-04:
  392 Microsoft CVEs, their CVE List records fetched from cvelistV5): Server 2008 R2 is
  named by 127 KEV CVEs, Server 2019 by 165, Windows 10 22H2 by 83. Most are local
  privilege escalations or need a user to open something. A finding of its own goes only
  to a CVE whose CVSS says AV:N and UI:N in any stored 3.x/4.0 vector (Microsoft scores
  Zerologon AV:L, NVD AV:N: either is enough), or AV:N in a 2.0-only record, or that has
  no vector; 17 for Server 2008 R2 (MS17-010, BlueKeep, SIGRed, PrintNightmare,
  noPac, PetitPotam ...), 8 for Server 2022. The rest are one Info finding,
  `windows-kev-other`, listing them. Some remote ones need a role the host may not run
  (DNS server for SIGRed, WSUS, IKE): still Possible.
- Release table: every Windows 10 and 11 release in endoflife.date (1903/1909 for
  SMBGhost included).
- **Diff.** Both kinds sit on the port the version was read from and have `via`
  `windows-version`. They have no check run of their own: rule 6 needs the runs of
  `windows-version` and `cve-match` (recorded only when a database was used) and a
  version reported again on that port.

Verified: unit tests over the real fixtures (DC 6.1.7601 with Kerberos: MS17-010
CVE-2017-0143/0144, BlueKeep CVE-2019-0708, Zerologon CVE-2020-1472; 2012 R2: no
BlueKeep; 10.0.17763: Zerologon only; CVE-2024-38063, not in KEV, never). The check
against Samba 4.19.5 in a cloud namespace (6.1.0, no finding). Not verified: a live
Windows challenge (the positive recording is SYNTHETIC: the Samba exchange with the
Version field set to 6.1.7601), a run against a fully synced database (how many KEV
findings a 2008 R2 host gets, and how long the lookup takes), LDAP rootDSE as a second
source (not built).

### Host assessment, MS15-034, direct tests over version guesses (2026-12-07)

The owner asked that a scan can mark each host as most likely vulnerable, somewhat
vulnerable or most likely not vulnerable, and chose "suggested, with override": Sussus
suggests a level, the operator can set another in the web UI or the CLI, and the report
shows both and who set it.

- **Suggestion** (`findings/verdict.py`, first rule that applies): critical/high
  confirmed or probable, or KEV confirmed or probable -> *likely_vulnerable*; medium,
  unrated, critical/high only possible, an incomplete host, or a check with `no_result`
  or `error` on the host -> *somewhat_vulnerable*; else *likely_not_vulnerable*. False
  positives do not count; accepted risks do (a real weakness the owner lives with).
  `not_run` is no gap here: it means "does not apply" (needs Nmap, no web stage), and the
  report's coverage section lists it. A host that could not be fully checked is never
  called most likely not vulnerable.
- **Override**: store schema 6, table `host_verdicts` keyed by (scan, host): a host
  patched since is a different matter, unlike triage, which follows the finding id. A
  damaged level in the table is ignored. `sussus verdict list|set|clear` and the scan page
  of the web UI (POST with the CSRF token, refused while the scan runs) write
  `host_verdict` / `host_verdict_cleared` to the audit log.
- **Report**: a table in the summary (level, basis, override with operator, date and
  reason); JSON `hosts[].verdict` (`level`, `suggested`, `override`), added without
  raising `format_version`. The shared code is `report/verdict.py`, so CLI, UI and
  report show the same thing.
- **`http-ms15-034`** (Critical, CVE-2015-1635): one `GET /` with
  `Range: bytes=0-18446744073709551615`, as Nmap's `http-vuln-cve2015-1635` (categories
  vuln, safe). A range starting at 0 reads nothing out of bounds; the denial-of-service
  variant starts later and is never sent. 416 "Requested Range Not Satisfiable" from a
  Microsoft `Server` is a finding, "invalid header name" is patched, another Microsoft
  answer is `no_result`, a non-Microsoft server nothing. It asks only HTTP services with
  no product or a Microsoft one. `Range` was already on the HTTP client's header
  allow-list. Recordings are SYNTHETIC (no Windows in reach).
- **Direct tests over version guesses** (`matching.windows.correlate`, run in
  `finalize_findings`): where `smb-ms17-010` or `http-ms15-034` ran on the host, the
  `windows-kev` findings for the same CVEs are removed (the direct test's own finding
  stands when it found the flaw); where it gave `no_result`, the guess stays with the
  reason. BlueKeep (CVE-2019-0708) becomes Probable when `rdp-no-nla` found RDP without
  NLA; with NLA enforced, or no RDP port open, the evidence says so and it stays
  Possible. On a rerun nothing changes twice.
- **Not built**: a separate anonymous IPC$ check. Anonymous IPC$ tree connects succeed
  by default on Windows that still restrict what a null session can read, so the bare
  connect is a poor signal; the real exposure is what LSA/SAMR return to a null session,
  which needs RPC queries beyond the one rule 3 exception. `smb-ms17-010` already
  reports a refused null session as `no_result`. SMBGhost: no check of its own; the
  release table now has Windows 10 1903/1909, so `windows-kev` reports CVE-2020-0796
  there. Print Spooler over the endpoint mapper (135): built since (entry "Print Spooler over the endpoint mapper").

Verified: unit tests; a scan of the three Samba servers in the cloud namespace, then
`sussus verdict list` (.2 and .4 somewhat vulnerable on SMB signing and SMBv1, .3 also
with the MS17-010 gap), `verdict set`, and the Norwegian HTML report (screenshot
checked). Not verified: any of it against a Windows host.

### Port count on the scan page (2026-12-07)

The owner asked for the port stage to show ports checked out of ports to check, not hosts.
Scanners take an optional `progress(done, total)` (`discovery/base.PortProgress`); the
runner passes it per host (`on_ports`), and the UI's `ScanJob` keeps the latest pair per
address in memory. `ui/jobs._port_stage` sums them: a host not started yet counts the usual
total, a host stopped early keeps the count it reached. Hosts are still shown beside it.

- Connect engine: exact, one call per port checked.
- Nmap: port scans now carry `--stats-every 2s` (output only; on the option allow-list),
  and `LiveBackend.run_nmap` hands stdout chunks to a listener as they arrive. The count is
  `<taskprogress percent>` of the `Connect Scan`, `SYN Stealth Scan` or `UDP Scan` task
  times the run's `<scaninfo numservices>`; any later task (Service scan) and the end of
  the run count the run in full. Checked against Nmap 7.94 on 127.0.0.1: SYN, connect and
  UDP runs write those names, the XML stays parseable, and a UI scan of 4000 TCP + 5 UDP
  ports counted up in steps to 4005/4005.
- Found while checking: Nmap 7.94 writes the progress lines only when the process has a
  controlling terminal. Run from this session's shell, which has none, it wrote none; under
  `script` it did, also with stdin and stdout redirected. `sussus ui` started from a
  terminal has one; under a service or in CI the count stays at 0 until each run ends. Not
  worked around (no pty for Nmap).
- Not verified: Windows Nmap, and a run of several hosts in parallel against a real
  network.

### Port-scan budget, host timeout and incomplete hosts (2026-12-07)

The owner's scan of one web host with profile `full` ("Fast": `port_scan_pps` 1000,
`max_hosts_parallel` 16) found no open port. The audit log showed why: Nmap got
`--max-rate 62.5` (1000 / 16, although only one host was planned) for `-p 1-65535`, about
17.5 minutes of probes against `--host-timeout 900s`. Nmap gave up on the host exactly 900 s
later and kept none of its ports (`host_scanned`: `complete: false`, `open: []`); with no
service there were no checks, and the scan page said "completed" with nothing about it.
With the builder's presets, `full` could finish no host at any speed (62.5, 30 or 25
probes/s per host).

- The budget is split over the hosts that can be scanned at once:
  `min(max_hosts_parallel, addresses in the plan)`, or `max_hosts_parallel` when names are
  resolved at scan time (`scan/plan.py`, `ScanPlan.port_rate`). The hosts scanned at once
  still never exceed `port_scan_pps` together. Nmap (`--max-rate`, also for check scripts)
  and the connect engine's per-host limit take the plan's rate.
- `ScanPlan.warnings`: when one host needs at least 80 % of the host timeout for its ports
  at that rate (version detection comes on top), the dry run and the UI preview warn.
- The scan page marks a host whose port scan did not finish ("port scan not complete" and
  the scanner's note) and puts a line about it first under Notes.
- Verified: unit tests, and a UI scan through Nmap 7.94 (root, so SYN and UDP) of
  127.0.0.1, `1-65535` at "Fast": `--max-rate 1000`, the host complete with its 3 open
  ports in 3 minutes, version detection included. Not verified: a real network.

### Print Spooler over the endpoint mapper (2026-12-07)

The owner asked for the Print Spooler check that the previous entry left unbuilt.
`print-spooler-running` (Medium, CVSS 3.1 AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N: a domain
user makes the host authenticate elsewhere, the "printer bug") asks the DCE/RPC endpoint
mapper on TCP 135 whether the spooler's interfaces are registered: MS-RPRN
(12345678-1234-ABCD-EF00-0123456789AB v1.0) and MS-PAR
(76F03F96-CDFD-44FC-A22C-64950A001209 v1.0). The endpoint map drops a server's entries
when it stops (RpcEpRegister remarks), so an entry means the service runs.

- **Rule 3.** The bind carries no credentials and no authentication verifier (auth_type
  none), so nothing logs in; `ept_lookup` reads the endpoint map, the directory every
  RPC client reads before it connects (`rpcdump.py` does the same, over the whole map).
  No new exception was needed. The lookup asks only about the two print interfaces
  (`RPC_C_EP_MATCH_BY_IF`), and a lookup handle left open is released
  (`ept_lookup_handle_free`).
- **Native, not Nmap.** Nmap has no anonymous endpoint-mapper script (`msrpc-enum` goes
  through SMB and its guest fallback). The PDUs are built from C706 chapters 12 and 14
  and Appendices I, L, N, O and [MS-RPCE] 2.2.1.2.4/2.2.1.2.8; the bind is byte for byte
  impacket 0.13.1's. A research pass read the specifications, impacket, Wireshark's
  dissector and Samba's source; a second pass tried to refute that layout field by field
  and decoded every captured PDU with its own parser. The facts and their sources are in
  the plugin's docstring.
- **Servers differ from the specification**, so the check reads with care:
  - Samba returns `ept_s_not_registered` (0x16C9A0D6) together with its last entries
    (MS-RPCE says 0), so impacket's rpcdump shows nothing against Samba. Entries decide,
    not the status alone.
  - Samba numbers `vers_option` from 0 and compares the requested major version with the
    registered minor. The lookup sends version 0.0 with `RPC_C_VERS_ALL`, which MS-RPCE
    says matches every version and which Samba answers.
  - Samba applies `max_ents` before filtering, so an empty page with a live handle means
    "more pages". The walk follows the handle, stops after 8 pages (`no_result`) and
    releases it.
  - The server's filter is not trusted: an entry counts only when its tower's first
    floor names the interface (a Netlogon UUID differs from MS-RPRN in the last bytes).
- **Outcomes.** An entry: a finding, confirmed when a remote binding (ncacn_ip_tcp,
  ncacn_np, ncacn_http) is listed, probable when only ncalrpc is (Windows does not
  register the well-known `\pipe\spoolss`, so remote calls may still get through).
  Neither registered: no finding. A fault (access denied under `RestrictRemoteClients`,
  the default on Windows client SKUs), a refused bind, another status, or an unreadable
  answer: `no_result`. When the MS-RPRN lookup found the spooler and the MS-PAR lookup
  then fails, the finding stands and says so. The check asks port 135 only: Nmap names
  Windows' dynamic RPC ports `msrpc` too, and a per-host check that gets no result moves
  on to the next matching port.
- **Correlation** (`windows.correlate`): the `print-spooler-running` finding becomes
  High on a host that offers Kerberos (88) and LDAP (389/636/3268/3269): a domain
  controller, where Microsoft (Defender for Identity) wants the spooler off. The raised
  finding drops the check's CVSS (5.4, the printer bug on any host), which would
  otherwise rank it as a Medium one. The rating depends on 88 and LDAP being scanned:
  when a later scan leaves those ports out, the diff shows the severity change with both
  ratings' sources ("plugin print-spooler-running; High on a domain controller ->
  plugin print-spooler-running (CVSS 3.1)"). A
  `windows-kev` guess whose title names the Print Spooler (of the KEV entries naming it,
  only CVE-2021-34527 passes the remote filter) is annotated: running, looks stopped, or
  unknown with the reason. It is not dropped: the check does not tell the patch level,
  and a stopped spooler can be started again.

Verified: unit tests (requests against impacket's and Samba-accepted bytes, every refusal
and broken answer, paging, fragments, full-pointer aliases); a scan with Nmap 7.94 of two
Samba 4.19.5 samba-dcerpcd servers in a cloud namespace (.2 with `rpcd_spoolss`: Medium,
confirmed, `ncacn_np:[\pipe\spoolss]` and `ncalrpc:[rpcd_spoolss]`; .3 without it: no
finding); recordings of both. An adversarial review (four lenses, each finding put to a
skeptic) found ten problems, all fixed: a header-only PDU (a shutdown) crashed the check
on the live session's read-size rule, which the replay session now applies too; the
replay now also checks that a check ending in `no_result` did everything it recorded;
the dynamic-port retries, the lost MS-RPRN finding, the CVSS of the raised finding, the
diff text, and tests that did not reach their branch. The Windows-shaped recording is
SYNTHETIC. Not verified:
any Windows host (which bindings a Windows spooler registers, the status Windows returns
on the last page, the fault under `RestrictRemoteClients`), and the DC rating against a
live domain controller.

### KEV for check findings, confirmed before guesses (2026-12-07)

The first scan of a test Windows domain controller from Kali (Nmap 7.991,
unprivileged; 23 findings) put 15 `possible` `windows-kev` guesses at the top (99.8 and
100.0) and the confirmed `smb-ms17-010` (EternalBlue) out of sight under "... and 8 more".
Two causes:

- A check's finding named its CVEs but never got KEV or EPSS: only the matcher looked
  them up. `matching.matcher.exploit_data` now does it for every stored finding with
  CVEs, in `finalize_findings` while the database is open (a finding is in KEV when any
  of its CVEs is; EPSS is the highest; values already set are kept). Today that is
  `smb-ms17-010` and `http-ms15-034`.
- Even in KEV, EternalBlue (9.8, 99.8) would have tied with ten guesses scored 9.8 and
  ranked below Zerologon and SIGRed (10.0, 100.0): the formula let confidence only break
  ties. A Windows build in the KEV catalogue brings a dozen remote KEV guesses at once,
  most 9.8 or 10, so a confirmed finding there can never lead. The KEV range is now two
  bands: `95 + 5·C` for `confirmed` and `90 + 5·C` for everything else (`probable`
  included: BlueKeep with NLA off is still a guess at the patch level). A confirmed KEV
  finding outranks every KEV guess (at 95.0 the two meet; confidence breaks the tie), and
  every KEV finding still outranks every non-KEV one (at most 90). Outside KEV nothing
  changed: there the reason for "confidence only breaks ties" (a `possible` KEV match on a
  back-ported package should not sink below hardening items) still holds.

Effect: KEV guesses that scored 99.8 now score 94.9, so the lab ordering in
`docs/priority.md` keeps its order with new numbers. Test:
`test_windows_match.py::test_a_confirmed_check_finding_gets_kev_and_ranks_above_the_guesses`
(the module's real Microsoft, NVD and KEV records, constructed EPSS scores, through
`finalize_findings`; it caught the first version calling the database after it was
closed). The report reads stored findings, so an old scan keeps its old flags.

Verified the same day: the full scan of the test DC was rerun from Kali (scan
`8349a3a252b1`, 23 findings). `smb-ms17-010` was first, 99.9, marked KEV with EPSS 1.00;
the `possible` guesses followed from 95.0 (Zerologon, SIGRed) down. Still open from that
scan: the CVE-2015-1635 guess survives `http-ms15-034` on WinRM 5985, and KEV guesses
for services the host does not show (WSUS, the SMB client, win32k).

The surviving MS15-034 guess looked as if it carried no note. The owner's `check_runs`
for scan `8349a3a252b1` show `http-ms15-034` on 5985 ended in `no_result` ("Microsoft
server answered 404 without either marker"), and a fake HTTPAPI server on 127.0.0.1:5985
(404, `Server: Microsoft-HTTPAPI/2.0`, the body HTTP.sys sends) gave the same. With that
run `correlate` adds "The direct test http-ms15-034 could not tell: ..." (checked through
`finalize_findings` with a script). The evidence the owner pasted came from the older
report (`9d1ad22449e5`): the `jq` ran before the newer report was written. A guess survives
`no_result` by design; only `ran` drops it. Separately, `correlate` noted only
`no_result`, so a test that failed (`error`) or did not run (`not_run`) left a guess
silent; it now says which (`_gap`: no_result first, then error, then not_run; the spooler
guess the same). `check_gaps` is not among the verdict's reasons on the test DC because a firm
serious finding decides the level first (`findings/verdict.py`).

### Windows KEV guesses the host does not show (2026-12-07)

The test DC scan had three `windows-kev` guesses for things the host gave no sign of.
The owner agreed to move them into the `windows-kev-other` summary (Info) instead of
deleting them. Each move is a stated rule, researched from primary sources the same day
(a workflow of three agents; records in `tests/fixtures/vulndb/windows/`):

- **Local only by the description.** CVE-2015-2360 (Win32k) "allows local users to gain
  privileges"; NVD's own vector is CVSS 2.0 AV:L, but CISA's ADP (Vulnrichment, 2025-10-21)
  scored it CVSS 3.1 AV:N/PR:L/UI:N, and `remote` takes any AV:N/UI:N. `local_only` now
  sets aside a CVE whose description says "allows local users". Measured over the live
  catalogue: 29 of Microsoft's 393 KEV CVEs say "local users", and CVE-2015-2360 is the
  only one of them `remote` called remote.
- **A server role that is not there.** CVE-2025-59287 needs the WSUS role. Microsoft
  Learn: 8530/8531 by default since Server 2012, 80/443 with "use the existing IIS Default
  Web site" (and WSUS 3.0 SP2); the ports can be changed, but WSUS runs in IIS. Set aside
  only when none of 80, 443, 8530, 8531 is open and no open service's product names IIS
  (`PREREQUISITES`). WinRM's HTTPAPI is not IIS.
- **SMB signing (correlate).** CVE-2025-33073 is not a client-only flaw, which is what
  the owner was first told: MSRC's FAQ, Synacktiv and RedTeam Pentesting describe an
  authenticated remote attack (a domain account coerces the host, e.g. PetitPotam, and its
  own login is relayed back to it over SMB) giving SYSTEM, with no user's action. Requiring
  SMB signing blocks it even unpatched (Synacktiv), and domain controllers require it by
  default (Microsoft's policy page; RTP: "excluding domain controllers"). So `correlate`
  sets it aside only when `smb-signing-not-required` ran on the host and found signing
  required; where signing is not required the guess stays with that said, and where the
  check did not run cleanly the guess stays with "unknown". RTP suspects the flaw may not
  be specific to SMB (Kerberos); no other route is published.

`_set_aside` adds the CVE to the host's summary finding, under its own heading ("A setting
of this host blocks the published exploit of these:"), or makes one from the guess when the
host has none (with the guess's `via`, so `diff` can close it later).

Reviewed adversarially the same day (two reviewers, each finding verified by a third
agent; seven confirmed, all fixed):

- The summary's description was cut at 2000 characters; it is the only list of its CVEs
  (Server 2008 R2 sets aside about 110), so ids fell off and `_set_aside` then counted
  fewer. It is no longer cut.
- The WSUS rule took ports the scan never probed as closed: 8530 and 8531 are in neither
  Nmap's top 1000 nor the connect engine's list. `windows_findings` now gets the TCP ports
  of an explicit port list (`scanned`; None for a top-N list) and sets the guess aside only
  when all four ports were scanned on a complete host; otherwise the guess stays and says
  which ports were not scanned. On the owner's default (top-1000) scan the WSUS guess
  therefore stays; `--ports` with 80,443,8530,8531 settles it.
- A summary made by `_set_aside` had no `via`; `diff` called a set-aside guess "closed".
  It is now not re-tested [`set_aside`] with the summary's title.
- The signing case was filed under "These need a service this host did not show".
- Two documentation errors: the MS15-034 paragraph above, and the priority text, which
  said version matches use the lower KEV band. The band follows confidence: the SSH stage's
  `ssh-package-update` and `kernel-reboot-pending` are `confirmed` (the distribution's own
  fixed version against the installed package) and use the upper band.

Verified on the test DC the same day (Kali, Nmap -sT, `--ports 135,445,5985,80,443,8530,8531`): open were 135, 445 and 5985 (WinRM, HTTPAPI);
20 findings instead of 23, EternalBlue first, and the summary "154 more" (151 before):
CVE-2015-2360, CVE-2025-59287 and CVE-2025-33073 moved into it. A first rerun still
showed 23: it ran on a checkout from before the change (the summary's old wording gave
it away).

### SSH logins in the New-scan form (2026-12-07)

Part 2 of SSH in the web UI (`docs/ssh-ui-new-scan.md`, approved by the owner): the New-scan
form writes the `ssh:` section, and **Fetch host keys** gets the keys to pin without the
terminal.

- The section is written by the engagement builder and read back by `parse_engagement`, so
  the form gets every rule of a hand-written file (scope, overlap, pins or known_hosts,
  root, sudo with config) as the model's own text.
- Fetching keys needs an engagement, and the model refuses a login row with no pin. The
  fetch therefore runs against the form's engagement *without* its ssh section (scope and
  window as typed), through `fetch_host_keys`, which `ssh_fingerprints` now calls too. The
  scope guard, not the request list, decides what is contacted. The fetch has its own typed
  confirmation and audit record, and the generated engagement id is kept from the fetch on,
  so the fetch, the preview and the scan share one audit file.
- No trust on first use: offered keys are unticked. A ticked key comes back from the
  browser as `row|line` and is only taken when the row exists and the line parses.
- The owner chose a root checkbox per row (the note recommended leaving root to
  hand-written files). It writes `allow_root_login: true`; its text says the authoriser
  must have agreed.
- The preview lists pinned fingerprints, and warns when the engagement logs in but the
  profile does not (Discovery, Quick, Web, TLS).
- Verified: unit tests, including the whole path against asyncssh on 127.0.0.1; the lab
  script against that server; and a walk through the pages in headless Chromium. The lab
  test for .180 runs in the CI lab job. Not verified: other browsers, Windows.

### Authenticated SSH for the RHEL family (2026-12-07)

Design `docs/ssh-rpm.md`, approved by the owner: all three sources; module packages matched
by stream (not left out); every kernel package matched (not only the running kernel); a
new lab host .186.

- Data: OSV's `Red Hat`, `Rocky Linux` and `AlmaLinux` exports, read on 2026-12-07
  (`docs/data-sources.md`, "Checked for the RHEL family"). Adapters `redhat`, `rocky` and
  `almalinux` in `vulndb/sources/distro.py`, in `SOURCE_ORDER` after `ubuntu`. Release
  keys `rhel:N`, `rocky:N`, `almalinux:N`. Each distribution is matched only against its
  own data, because Rocky and Alma rebuild packages.
- Rows are binary RPMs. CVEs come from `upstream` and `related` (26 Rocky records have
  them only in `related`). Skipped:
  - bug-fix and enhancement errata without a CVE;
  - withdrawn records;
  - RHEL's extended streams (EUS, AUS, TUS, E4S, ELS) and layered products;
  - Rocky's `RXSA` cloud-SIG kernels.
- RHEL 10 has one ecosystem per minor release. Per (binary, CVE), the rows of the newest
  minor win, which is the build `dnf upgrade` installs.
- A missing Alma epoch is 0. The design note first proposed giving it the installed
  epoch; a comparison with Rocky's rows showed that Alma leaves it out only when it is 0.
- Module builds: no field names the stream, so the adapter reads `module:stream` from the
  summary (one or more, `virt:rhel and virt-devel:rhel`). It keeps those rows as kind
  `module`, with the streams in the `urgency` column (no schema change). Records that name
  none (Red Hat 398, Rocky 269, Alma 237 rows) are counted in the sync detail.
  - On the host, the new command `rpm-modules` (`%{MODULARITYLABEL}`) runs only when a
    module build is installed: rpm 4.11 rejects the tag for the whole query.
  - A module build is judged only against module rows of its stream. It is "not checked"
    when its stream is unknown, or when the binary has module rows but none of its stream
    (a stream spelled otherwise, like Rocky's `go-toolset:Rocky Linux8`).
  - Diff rule SM keeps such a source's finding "not re-tested" (`module_not_checked`).
- Kernel: installonly kernel packages (`kernel`, `kernel-core`, `kernel-modules*`,
  `-devel`, `-rt`, `-64k` ...) are judged at the running kernel
  (`<version>-<release>.<arch>` = `uname -r`). Without a running one, as in a container,
  they are judged at their newest installed version, and a note says so. Older kernels kept
  beside the running one are not judged. `kernel-tools`, `kernel-headers` and the other
  binaries from `kernel` are judged like any package. `kernel-reboot-pending` compares the
  newest installed `kernel-core` with the running one.
- Findings stay one per source RPM (`openssl`), with remediation `dnf upgrade <binaries>`
  and links to the errata pages. Notes: the data lists fixes only (no "no fix" counts);
  RHEL hosts are matched against the main stream.
- Verified: unit tests with recorded records. Recorded Rocky 9.9 and AlmaLinux 8.10 (with
  `nodejs:20`) hosts give exactly the source packages `dnf updateinfo list --security`
  listed in the same containers (6 and 9), against the slices and against the full
  exports. The Alma host's `nodejs:22` and `nodejs:24` advisories do not match.
  - Full exports through the adapters: Red Hat 930,635 rows in 16 s, Rocky 111,176 in 3 s,
    Alma 435,649 in 5 s; 171 MB of database for the three.
  - Not verified: a subscribed RHEL host or an EUS one, a real-time or 64k kernel's
    `uname -r` (a `+rt` suffix is accepted, unchecked), `uname -r` on a booted Rocky or
    Alma machine, and a real `db sync` of the three sources.

### Small gaps: CentOS Stream end of life, session file in the web UI, restrict (2026-12-08)

- `os-eol` for the RHEL family had no test. Writing one turned up a bug: CentOS Stream
  and CentOS Linux share `ID=centos` and `VERSION_ID` (checked on the stock images; only
  `NAME` differs). Stream 8 was reported with CentOS Linux 8's end of life (2021-12-31
  instead of 2024-05-31), and Stream 9 and 10 never got a finding, because the `centos`
  product has no cycle 9 or 10. os-release's `NAME` is now kept (`OsRelease.name`, in the
  report's `os` record); `eol_product_name` sends `CentOS Stream` to `centos-stream`
  (`PRETTY_NAME` decides for older records). The IDs of Amazon Linux, openSUSE Leap,
  Oracle Linux, Fedora and RHEL UBI were checked against the table on stock images.
- Web UI: an imported engagement with a `session: cookie` target gets a session-file
  path on the confirmation page and the resume form, read like `--web-session-file`.
  The path is not remembered (unlike the SSH credentials file): a session is short-lived
  and belongs to one engagement. (The New-scan form writes such targets since: next entry.)
- `restrict,from=` on the scan key: verified on the Debian, Alpine, Rocky and Alma lab
  images (`docs/ssh-scan-account.md` section 9); the committed images keep the plain key.

### Session cookie targets in the New-scan form (2026-12-08)

- The New-scan form's web settings apply to every listed web target (environment, forms
  allow). A session cookie does not: it belongs to one application, and the same cookie
  sent to a second origin would hand that application's session to another server. So the
  form takes a list of the targets that log in (`web_session_targets`), not a checkbox.
- Each entry must be one of the form's web targets, written the same way (only outer
  spaces are ignored); anything else refuses the form with a message naming the entry.
  No normalisation (trailing slash, default port): a near miss is more likely a typo than
  intent, and the operator should see it. With web testing off the list is ignored, like
  the other web fields.
- The cookie stays out of the form and the file; the confirmation page asks for the
  session file as for an imported engagement. The engagement summary marks the targets
  that log in.
- Walked through in headless Chromium against two local HTTP servers: refused target,
  confirmation field, a 0644 file refused (path kept, value never in the page), a good
  file (cookie only at the marked origin, the other target crawled without it), Stop, and
  Resume with the file asked again (0644 refused there too). Found and fixed: the help text
  said "when you press Start" on the resume form too; the summary did not show which target
  logs in. Seen, not changed: the typed engagement id and the preview's audit head are not
  kept on a refused page (as for every refusal there), and the UI has no favicon (one 404
  per page in the console).
- Lab webapp (.130/.131, cloud scratch lab, same day): level full from the New-scan form,
  the session cookie on .130 only, with a marker cookie added to the session file. The
  operator's cookie reached every web-stage request to .130 and no request to .131; .130's
  forms were accepted (14), .131's refused (0 stored); the scan completed after Stop and
  Resume. Four .131 requests carried the lab's `sid` from the contained browser's own jar
  (the app sets it on `/app/` for anyone): accepted as browser behaviour, not the
  operator's session. The form writes no `exclude`, so `/app/private/` (excluded only in the
  hand-written lab engagements) was crawled. Details in docs/web-app-testing.md 7.3.
- The owner then asked for an exclude field: "Paths never requested" writes `exclude` on
  every web target (one list, like form paths). The builder checks each prefix against the model's own pattern (`web._PATH`)
  first, so the form shows "excluded path X: write a path prefix that starts with /"
  instead of the regular expression. The engagement summary lists excluded paths. In the
  same lab run with `/app/private/` excluded, neither target saw a request under it.
- Then per target too: a second field takes one line per target, `<base URL> <path> ...`,
  the URL checked as for session targets (one of the web targets, written the same way).
  A target's list is the shared paths, then its own, each once; more than the model's 50
  is named per target before the model would refuse it. A text field rather than a row
  per target: the targets are already one text field, and a line keeps URL and paths
  together without the form having to know the target list before it is submitted.
  Lab run (same scratch lab and walk-through, `/app/private/` excluded on .130 only):
  .130 saw no request under it, .131 requested `/app/private/notes` (the positive control
  in the same scan); the rest as before (cookie on .130 only, 14 forms stored there, none
  on .131, Stop/Resume, value in no file).
- `sussus new` asks the same (owner's request): the shared paths after the web environment,
  then one question per target when there are several. Each answer is checked as it is
  typed (`builder.exclude_path_problems`) and asked again, as the wizard does for scope
  entries; a single target gets no second question, the shared one already covers it.
- And the session cookie (owner's request): `sussus new` asks per web target "test it
  logged in?" (a yes/no each, default no), so the cookie's origins are exactly the ones
  answered yes. Starting at once with such a target asks for the session file's path and
  reads it with `read_session_file` (a refused file is named and asked again; Enter starts
  nothing and prints the `sussus scan` command with `--web-session-file <PATH>`), the same
  as the web UI's confirmation page. Tested in `tests/unit/test_wizard.py` against two local
  servers: the cookie at the marked one, none at the other, the value in no file or output.
- Windows (2026-12-09, a throwaway branch with its own workflow, deleted afterwards):
  ruff, mypy and pytest on windows-2025 (Python 3.13 and 3.12) and windows-2022 (3.12),
  5 914 passed and 67 skipped on each; then `sussus new` as a console process (answers on
  stdin, the engagement id typed once the dry run named it) with a shared and a per-target
  excluded path and the session cookie on one of two local servers: the cookie reached
  only that one, neither saw a shared-excluded path, the per-target path was requested
  only where it was not excluded, the value in no file or output. File modes are not
  checked on Windows (`web/session.py` checks POSIX modes only), so the chmod refusal was
  not part of it.

### LDAP anonymous access (2026-12-08)

The owner asked for the next check and chose `ldap-anonymous-access` (56 checks). Three
research lanes (wire format, Active Directory, OpenLDAP and 389-ds) ran against slapd and
Samba in scratch containers before any code; the owner then decided:

- **Bind.** One anonymous simple bind (version 3, empty name, empty password, RFC 4513
  5.1.1), and the check carries on whatever it answers. Rule 3 names it as an exception
  (owner, 2026-12-08). Never a name with an empty password (the "unauthenticated" form of
  5.1.2), never a password. Why bind at all, and why carry on: slapd's `olcDisallows:
  bind_anon` refuses the bind (48) and still answers searches on the same connection, and
  `olcRequires: bind` answers "BIND required" (1) until a bind, which a refused anonymous
  bind satisfies. A probe without a bind misses the second; one that stops at a refused bind
  (as `ldapsearch -x` does) misses the first.
- **Severity.** Medium (CVSS 3.1 C:L, 5.3) in general; High (C:H, 7.5) when the root DSE
  announces Active Directory (`supportedCapabilities` 1.2.840.113556.1.4.800, [MS-ADTS]
  3.1.1.3.4.3.1; Samba AD announces it too) and the people search lists names.
- **Data.** At most three entry names in all (attribute list `1.1`, so no attributes),
  stored only as a count and a sha256 of the folded names: DNs of people are personal data.

How it works (module docstring for the details):

- One connection to a plain-TCP port that discovery names `ldap`, or to 389 or 3268
  whatever its name (LDAPS 636/3269 and StartTLS need a TLS session the plugin API does
  not offer). Bind, root DSE (four named attributes, never `*` or `+`), then the searches,
  then an unbind. Requests and the reader are hand-written BER
  (RFC 4511 Appendix B, X.690 definite lengths, long form 0x81-0x84 because Active
  Directory sends 0x84); the requests equal what `ldapsearch -x` (OpenLDAP 2.6.10) sends,
  byte for byte (unit test). Caps: 64 KiB per message, 256 KiB per connection, ten
  references (never followed), three entries read whatever the server's limit is (Samba
  ignores sizeLimit and streamed every entry).
- Base: on Active Directory `defaultNamingContext` alone; elsewhere each naming context in
  turn (the default first when the root DSE names one, as 389 Directory Server does with
  its first suffix), at most four, until one is readable; never a guessed DN.
  Each search asks for no more entries than the check may still read, so the three-name
  limit holds across them. Contexts left unsearched (the cap, or the names used up) are a
  `NoResult` when nothing was found.
- Active Directory first gets `(objectCategory=person)`: the server turns the class name
  into its defaultObjectCategory ([MS-ADTS] 3.1.1.3.1.3.5), so it lists user accounts and
  contacts. Names there are the High finding. Only when that search succeeds with none
  does `(objectClass=*)` follow (Medium, "Active Directory answers anonymous searches").
  Without that first search, Samba with `dSHeuristics` 0000002 and default permissions
  came out High with no account readable.
- A finding needs an entry below the base. The base alone (Samba's state with anonymous
  operations on but default permissions) is not one; the base alone with sizeLimitExceeded
  is a `NoResult` (see the sixth review round below). The result code never decides alone and the diagnostic text never does (RFC
  4511 4.1.9); both go into the evidence. confidentialityRequired and strongerAuthRequired
  are `NoResult` (the check cannot open the protected connection), as are busy,
  unavailable, timeLimitExceeded and the like, an unreadable answer, and a server that
  closes or goes silent before it has answered (after a bind it accepted, or refused with
  one of those codes, or with a Notice of Disconnection) or during a search. So is a root
  DSE that returns no entry or names no naming context (OpenLDAP's root DSE has its own
  access rules, so the data may still be open). Names read before such a close still
  count. A bind refused for any other reason followed by a plain close, a root DSE refused
  with an error code, and refused or empty searches are "no finding".

Verified (scratch IPv4 network, as for S1; this session's kernel has no IPv6):

- OpenLDAP 2.5.13 (Debian 12's slapd) in six lab hosts .190-.194 and .198
  (`lab/compose.d/ldap.yml`, `lab/ldap/`): the default access list (found), users-only ACL
  (32, silent), `olcRequires authc` (53, silent), `olcDisallows bind_anon` (found, the
  summary says the bind was refused), `olcRequires bind` (found), and a closed first
  database with an open second one (found under the second). Each healthcheck tells its
  variant from the others (`lab/ldap/health.sh`). The planted people come right after the
  suffix, so the check reads `uid=alice` on .190; directory state hash unchanged and no
  restarts after a scan; none of the names read below a base in the HTML, JSON or CSV
  report.
- Samba 4.17.12 AD DC (Debian 12) in three privileged scratch containers .195-.197, on 389
  and 3268: default (operationsError "00002020: Operation unavailable without
  authentication", silent), `dSHeuristics` 0000002 (Medium, no people), plus the ACE
  `(A;CI;RPLCLORC;;;AN)` on the domain head (High). Their recordings carry a note; they are
  not lab hosts, because Samba's AD DC needs a privileged container. On 3268 the global
  catalog with the same base also spans the Configuration partition.
- Eleven recordings in `tests/fixtures/plugins/ldap-anonymous-access/`; unit tests for the
  request bytes and hostile answers (indefinite and oversized lengths, wrong message IDs,
  Notice of Disconnection, endless references and entries, a named root DSE entry).
- Nmap 7.94 names slapd 2.5 "OpenLDAP 2.2.X - 2.3.X"; `discovery/cpe.py` treats a version
  range as any version, so no CVE follows from it.

Adversarial review (four reviewers, one verifier each), all fixed: the DN comparison
was quadratic on a long run of spaces (60,000 spaces held the event loop for minutes;
now a split, linear); only the first naming context was searched (a delta-syncrepl
provider's closed `cn=accesslog` hid an open directory; host .198 now); a zero-length
message reached the session as a read of 0 bytes (ValueError, now unreadable); any close
after a refused bind was "no finding", even after busy/unavailable/protection codes or with
names already read; root DSE references had no count; the lab canary named entries the
check never read (the tree now puts the people first); two healthchecks did not tell
their variant from the open one; the total-cap test never reached the cap; the High test
did not check the severity band; and the docs said 389/3268 where the check runs on
every port named `ldap`. A second round on those fixes found three more, fixed too: a
search cut off at the shared name budget with only its base read was "no finding" (now a
`NoResult`); a root DSE answered busy, unavailable and the like was "no finding" (now a
`NoResult`); and a reset, or the reference cap, after names below the base threw them
away (now the finding). A third round found two: 389 DS names a default naming context
too, so its other suffixes went unsearched (the default alone is now for Active Directory
only), and a message broken by a close after names below the base threw them away (now
the finding, as after a close between messages). A fourth round found two: a root DSE
hidden by its own access rules (success, no entry) or without naming contexts was "no
finding" while the data was open (reproduced against slapd 2.6), and a Notice of
Disconnection after a refused bind was "no finding"; both are `NoResult` now. A fifth
round found one: after a refused bind, a close once the root DSE answer had begun was "no
finding" (now `NoResult`; only a close before any answer is "closed"). A sixth round found
a false finding, reproduced against slapd 2.6.10: with `limits anonymous size=1` and the
children only searchable (`by * search`), slapd sends the base and sizeLimitExceeded and
never a child, and the old rule ("sizeLimitExceeded with at least one entry") called it
readable. slapd counts an entry against the limit before it checks read access, so the
same answer comes from a server whose children are readable; the two cannot be told apart,
so it is a `NoResult` now. Mutants of each fix make the unit tests fail.

Not verified: a real Windows domain controller (the test DC: its answer to an anonymous
search, the diagnostic text, whether it honours sizeLimit), AD LDS, 389 Directory Server
(read from its source only), OpenDJ and other servers, LDAPS and StartTLS. The lab job on
`wsl-lab` passed with the new family (09c8092: 29 passed, 4 skipped, pytest 25 minutes; a
first attempt died when the runner lost its connection).

### Three design notes approved: SUSE, scheduled scans, Windows lab (2026-12-08)

The owner chose three next steps and approved a note for each, every question as
recommended:

- `docs/ssh-suse.md`: one source `suse` from OSV's `SUSE` and `openSUSE` exports
  (CC BY 4.0); each installed binary matched against `ecosystem_specific.binaries`
  (never `ranges[].fixed`, which is a subpackage's version in 31 entries); release keys
  `sles:N.N`, `opensuse-leap:N.N`, `opensuse-tumbleweed`; LTSS rows only when the host
  shows an LTSS product; vulndb schema 3 with an advisory-to-CVE table; lab host .187
  (Leap 15.6, two downgraded packages); SLE Micro later. The prototype matched zypper's
  CVEs on Leap 15.6 (51 = 51) and Leap 16.0 (92 of 95, three missing from OSV's record),
  and 0 = 0 on stock SLES, Leap and Tumbleweed images. Facts: `docs/data-sources.md`,
  "Checked for SUSE and openSUSE".
- `docs/scheduled-scans.md`: a schedule confirmed once by typing the engagement id and
  `schedule`, bound to the engagement file's hash, at most 90 days and never past the
  window; `agreement` needs `info.recurring: true`; started by Windows Task Scheduler
  while the owner is logged on; SSH only with key files without a passphrase; notices
  local only (file, web UI, Windows toast), so rule 6 is unchanged.
- `docs/lab-windows.md`: Samba 4.19.5 services .105-.108 (anonymous `IPC$`, spoolss on and
  off, an unprivileged AD DC via `xattr_tdb`), checked in a cloud session; .109 a strict
  replay of the recorded Windows answers, marked SYNTHETIC, as the positive control for
  `smb-ms17-010` and `windows-version`; no Windows-runner workflow for now.

### Windows checks in the lab (2026-12-08)

Built from `docs/lab-windows.md` (approved): lab hosts .105-.109 and
`test_windows_checks_on_samba_and_the_replay`. Real Samba 4.19.5 (Ubuntu 24.04) gives the
spooler's positive and negative controls (.106/.107), the patched MS17-010 answer (.105)
and an unprivileged AD DC (.108, `xattr_tdb`); .109 is SYNTHETIC, a strict replay of the
recorded unpatched-Windows answers. `smb-ms17-010` puts the target address in its tree
path, so the replay's requests are made by running the check against the recorded
answers with the lab address (`lab/netsvc/winreplay/make_conversations.py`, kept in step
by a unit test). Verified on a scratch network with the lab's images and addresses (doc
section 7), then in the lab job on `wsl-lab` (ae22cde: 30 passed, 4 skipped).

### Samba without SMB1: Nmap's "4.6.2" is no version (2026-12-08)

The Windows lab showed every Samba 4.19 host that refuses SMBv1 with a Possible
`cve-version-match` for CVE-2020-1472 (Zerologon also names Samba). Nmap's -sV gave
"Samba smbd 4.6.2" and `cpe:/a:samba:samba:4.6.2`: in nmap-service-probes (7.94, line
13842) that match is Samba's answer to the SMBv1 NEGOTIATE probe with dialect index
0xFFFF, i.e. "every SMBv1 dialect refused", which every Samba since 4.11 gives by default
(4.11.0 release notes: `server min protocol` now SMB2_02). Nmap's current probe file
names the same answer "4" (`cpe:/a:samba:samba:4`), which falls inside ranges such as
"< 4.10.18" just the same. `discovery/nmap_xml.py` now keeps the product, drops these two
versions from the service and from Nmap's CPE, and says why in `extra_info`. Checked on
a scratch network (Nmap 7.94, Samba 4.19.5 with SMB1 off, the Windows fixture database):
the Zerologon match before, none after. By diff's coverage rules the old match should show as
"not re-tested" after the change, not "closed" (not run).

### Authenticated SSH for SUSE and openSUSE (2026-12-08)

Built from `docs/ssh-suse.md` (approved): source `suse` (OSV's `SUSE` and `openSUSE`
exports in one sync, CC BY 4.0), release keys `sles:<sp>/<module>`, `sles:<sp>/ltss`,
`sles:12.5`, `sles:16.N`, `opensuse-leap:N.N`, `opensuse-tumbleweed:rolling`; each binary
judged at its own version from `ecosystem_specific.binaries`. Two changes from the note,
both from the data: a SLES 15 host is matched only against the modules it has
(`sle-module-*-release` in the rpm list; rpm-ndb has other builds in Public Cloud), and
LTSS is read from the `sles-ltss-release` package, so no new command. vulndb schema 3
adds `distro_advisory_cve` (rows with `cve_id` `*`), 154,104 rows for the full exports.
Recorded hosts equal zypper (Leap 15.6, 16.0 less three CVEs OSV lacks, Tumbleweed,
SLES 15 SP6 with and without LTSS). Lab host .187 (Leap 15.6) joins the SSH lab tests;
checked on a scratch network, then in the lab job (GitHub's runner at 03a82bf, `wsl-lab`
at 82d6e18: 30 passed, 4 skipped). Merged as PR #27.

### Scheduled scans (2026-12-08)

Built from `docs/scheduled-scans.md` (approved): `sussus schedule add` asks for the
engagement id and then the word `schedule`, writes `<data dir>/<id>/schedules/<name>.yaml`
(0600) bound to the engagement file's and the profile's hashes, and audits
`schedule_confirmed`. `sussus schedule run` (what Windows Task Scheduler starts) refuses,
audits `schedule_refused` and leaves a notice when the schedule expired (90 days at most,
never past the window), a file changed, the window or the schedule's hours are closed, or
the last run was under an hour ago; otherwise it runs through `service.scan` as `sussus
scan` does, with `confirmed_by` `schedule:<name>` and the confirming operator in
`scan_authorized`. Client engagements need `engagement.recurring: true`; production web
targets with form submission or intrusive probes, `session: cookie` targets and SSH
credentials other than key files without a passphrase are refused. Each run is diffed
against the schedule's previous run; notices stay on this machine (`notices.jsonl`, the
web UI, a Windows toast with counts only): rule 6 unchanged. `net/desktop.py` starts
`powershell.exe` and `schtasks.exe` (composition roots only). Not verified on Windows.

### LDAP lab healthchecks on GitHub-hosted runners (2026-12-09)

- The first lab job on a GitHub-hosted runner since the LDAP family (PR #25, 5d34c7d) failed
  before any test: `ldap-authc` stayed unhealthy past its 30 checks (2 s apart) while the
  rest of the first wave, some 80 containers, came up; the runner had 144 MB of memory
  free. Built and started alone in a cloud session, the same image is healthy within
  seconds and `health.sh refused` answers in 0.1 s. The cause on the runner is not known:
  the lab test printed logs only for containers that had exited, not for one running but
  unhealthy.
- Changed, in `main` through PR #28 and in PR #31 at the same time (#31 then took main's
  version): every LDAP healthcheck gets `start_period: 60s` (failures in that time do not
  count; a healthy answer still counts at once), and the lab test's failure output covers
  unhealthy containers too, with `.State.Health` (the last probe outputs; checked against a
  scratch compose project with one always-failing healthcheck).
- The same evening, other branches' lab jobs on GitHub-hosted runners (claude/samba-version,
  claude/scheduled-scans) failed the same way, and one of them printed the state:
  `ldap-open` OOM-killed (exit 137) at its 128 MB limit after 64 s in which slapd never
  answered ("Can't contact LDAP server"), with 185 MB free on the runner. In a cloud
  session slapd holds 20-30 MB once up (ldap-open 19.5 MiB, ldap-authc 29.6 MiB) and was
  never killed at 128 MB. What makes it grow there is not known; the LDAP services now get
  256 MB (also in `main` through PR #28). The PR #25 lab job, re-run once without any
  change, passed (30 passed, 4 skipped, 53.5 minutes of its 60), so the failure is not
  every time.
- With 256 MB and the start period, PR #31's lab job got every container up (106 running
  at the end) but hit the job's 60-minute timeout with nothing of pytest in the log
  (Python buffers its output without a terminal). The lab job now has
  `PYTHONUNBUFFERED=1`; `main` had meanwhile raised its timeout to 90 minutes (and the LDAP
  memory to 256 MB) on its own. The runner's disk was 98 % full at the end (2.2 GB free;
  images 37.8 GB, build cache 12.2 GB).
- Then on `wsl-lab` (4766ce4, before the merge with `main`): 30 passed, 4 skipped, pytest
  29 minutes, with the LDAP services at 256 MB and a 120 s start period. What PR #31 adds
  over `main` in the end is `PYTHONUNBUFFERED=1` and this entry.
- **Cause found (2026-12-27).** `setup.sh` loaded the directory with `slapadd -q`, which makes
  `data.mdb` as large as `olcDbMaxSize`: 1 GB, all of it on disk, for 8 entries. `slapd` opens
  the file for writing, so overlayfs first copies the whole file into the container, and those
  pages count against the container's memory limit. With a slow disk the limit is reached before
  they are written out. `-q` is gone (see "The lab scans more hosts at a time").

### SSH logins: agent keys, and a login that hangs (2026-12-26)

Two older bugs in `net/ssh.py::open_ssh`, found in a code review, and a third found while
fixing them.

- **Agent keys never worked.** The key was chosen with `SSHKey.get_fingerprint`, which
  asyncssh's object for an agent key does not have. The `AttributeError` came after the TCP
  connect and before the login: no `ssh_login` record, and no SSH section for the host. The
  fingerprint is now computed from the key's public blob. No test had used an agent.
- **A login that hangs is `timeout`, not `protocol_error`.** asyncssh's login timer ends in
  `ConnectionLost`, the same error as a server that hangs up. `asyncio.timeout` around the
  call now fires first, as in `fetch_host_key`, and the rate limiter counts a failure for the
  host. A server that hangs up is still `protocol_error`.
- **An agent that never answers** held the login, and so the scan, without a time limit. It
  now has 10 s to list its keys (`AGENT_TIMEOUT`); after that the result is
  `credential_unavailable`. The time to sign, with any prompt the agent shows, counts in the
  30 s of the login.

**Checked** besides the unit tests, which use a fake agent: OpenSSH 9.6's `ssh-agent` and
`sshd` in a cloud session, with ed25519, RSA and ECDSA keys, a key loaded with its
certificate, and one `sussus scan` with `agent: true` before and after the fix.

**Not verified:** other agents (gpg-agent, a password manager's, a forwarded one), hardware
keys, a real host that hangs, the lab.

**Left as it is.** An agent that holds only the certificate, not the key, gives
`credential_unavailable`.

### A resume after DNS has changed (2026-12-27)

**Why.** A scan was stopped during the checks, with the SSH login of a host named in `ssh.targets` still to come, and resumed while DNS failed. The host lost its name, was port-scanned again, and its SSH task could neither run nor end: every later resume ended as interrupted, also with DNS back. The entry "Every in-scope name of an address is kept" had since fixed that case, by storing the names. Three faults were left, each reproduced through the real runner:

- **A name that had moved still counted at its old address.** `resolved_names` only grew, and a stored `Host` never lost a name. `ScopeGuard` allows any private address that comes with a listed name. So when only the name was in scope, the resume scanned the old address, ran the checks and logged in there with the operator's credential, although the address may belong to another machine by now. In the namespace test below, the old code sent it 45 HTTP requests and a login.
- **A web task that never ended.** A service was queued by its address while the name did not resolve. On the resume the name resolved, a listed web target covered the service, and the queued task matched no target any more. It stayed pending for good.
- **Nothing closed an SSH or check task that matches no host.** With the names stored this is hard to reach, but a scan an older version began could have one.

**What was built** (`scan/runner.py`).

- **An answer from DNS replaces what was stored for that name.** An address the name no longer leads to loses the name, in `resolved_names` and in the stored host. That is one place for every later stage: checks, SSH and web all authorise a host by its stored names. The scan notes the move, and the audit log has it as `name_moved`.
- **No answer changes nothing.** The addresses from earlier in the scan are used, and a note says so. The guard still decides on each of them, under the engagement file in force now.
- **A task that cannot run is closed as `skipped`, with the reason.** The runner asks the guard before the port scan, the checks and the logins too, not only before discovery. An old address that is in scope by itself goes on being scanned, without the name. The host then has a coverage gap, as before.
- **The covered web service is `done`, not `skipped`** ("covered by the listed target ..."). The listed target's own task says how the service was tested, so another gap for it would be wrong.

**Logins.** A host with a finished SSH stage is never logged in to again. A login that a stop cut off is redone once by the resume, as section 4 of `docs/ssh-auth-scanning.md` says, but not at an address the name has left. A host is an address here, as everywhere in Sussus: when a machine that was read gets a new address and its name follows, the resume reads it there as another host.

**Web stage, otherwise as it was.** A listed web target whose name does not resolve on the resume is closed as "does not resolve", as in a new scan. The web client resolves names itself, right before it connects, and does not use the stored addresses. It is a gap in the report.

**Left over.**

- A closed task is not opened again when the name comes back to the address in a third run. It is listed under "Tasks not completed", and a new scan covers it.
- A DNS server that gives a different part of a name's addresses each time looks like a move. The addresses left out are then closed with that reason, not scanned.

**Checked.** Unit tests through the runner (`test_runner_ssh.py`, `test_runner_web.py`): DNS failing and answering on the resume, with the network in scope and with the name only; three resumes without DNS and one with it; a name that moved inside the scope and out of it, before the port scan, during the checks and in the middle of a login; two names that swap addresses; the state an older version left behind; and the web cases. The tests of the three faults fail on the old runner. `sussus scan` in a network namespace with a real SSH and web server, stopped with SIGINT during the checks: a moved name (name only in scope, both engines; network in scope, connect engine) and DNS without an answer (both scopes, connect engine). Each resume completed with one login, and nothing went to the old address when only the name was in scope. Not verified: the lab, a real network, a real DNS server (the names came from the hosts file).

## 18. Known limits of what I can verify

- The lab is one Docker host. Behaviour on real switched networks, through firewalls that
  drop instead of reject, and at engagement scale is not verified from here.
- ICMP echo discovery is requested as root but, on a local Ethernet segment, Nmap uses ARP
  instead; it has not been observed on the wire.
- Nmap runs a SYN scan only as root; a capability (`CAP_NET_RAW`) on the binary is treated
  as unprivileged because `--privileged` is not on the option allow-list. Every other run
  gets `--unprivileged`, also on Windows, where Nmap would otherwise use Npcap. Under
  WSL (a kernel release containing "microsoft", outside a Docker container) a root scan
  uses `-sT` for ports and scripts and runs no UDP scan; only discovery keeps its raw
  probes.
- The connect engine recognises TLS only on its conventional HTTP and HTTPS ports, and
  cannot run the Nmap-based checks (SMB, RDP); the diff marks what it could not re-test
  instead of closing it. On any other TLS port an HTTP check speaks plain HTTP; when the
  server answers that with a 400 (Go, nginx) the check reads as `ran` with nothing found,
  and diff rule 5 keeps an Nmap scan's findings there not re-tested.
- A TLS port that wants a client certificate gets three HTTP checks and one `HEAD /`;
  the rest of its HTTP checks are recorded `no_result` without being sent (its TLS checks
  run). A port whose own `HEAD /` is also dropped while some other path would answer is
  treated the same way.
- A web server that Nmap does not recognise is named `http` only when its fingerprint
  shows an HTTP/1.x status line (decision log, 2026-12-04). One that never starts an
  answer to Nmap's probes with one (an HTTP/2-only server, for example) keeps its
  port-table name, and the checks that select by name skip it unless it is on one of
  their ports.
- A trusted Python plugin runs in the scanner process. The guarded context is its only
  sanctioned way out, and the import check refuses the known ways around it, but a
  determined author could still reach the raw backend; `--trust-plugin-code` is the
  control.
- Source documentation marked "still to verify" above is not yet confirmed and nothing will be
  implemented from memory.

### Real-world check on GitHub runners: Rocky source names and epochs (2026-12-09)

What ran: a throwaway workflow (branch `realworld-check`; this session cannot delete branches, the owner deletes it) on
GitHub's `ubuntu-24.04` runners:

- a real `db sync` of each distribution source;
- an SSH self-scan of the runner, level config with `sudo: true`, compared with `apt list --upgradable`;
- booted Rocky 9.4 and AlmaLinux 9.4 cloud images (vault, SHA-256 checked) under QEMU/KVM, set up by cloud-init. The setup was a scan account with a `restrict,from="10.0.2.2"` key, the sudo rule, a pinned host key, and an admin account `ops` for the comparison. These hosts were compared with `dnf updateinfo list --security`.

**Sync** (runner, one source at a time):

| Source | Time | Database after |
|---|---|---|
| kev | 2 s | 2 MB |
| epss | 3 s | 18 MB |
| eol | 1 s | 19 MB |
| debian | 9 s | 44 MB |
| ubuntu | 93 s | 201 MB |
| alpine | 3 s | 212 MB |
| redhat | 17 s | 314 MB |
| rocky | 3 s | 327 MB |
| almalinux | 7 s | 377 MB |

The resulting `distro_fix` table has 3,081,726 rows.

**Each scan took 3 to 6 s.**

**Rocky 9.4: two data facts the design note missed** (`docs/ssh-rpm.md` section 2, now corrected). At first Sussus found 71 source packages against dnf's 87.

- Most of Rocky's records name only the source RPM (`bzip2`, `icu`, `attr`, `kernel` 132 times against `kernel-core` 34). Red Hat's and Alma's records name binaries.
  - The host had `bzip2-libs`, `libicu` and `libattr`, so their fixes were never looked up.
  - Every binary is now matched by its own name and by its source RPM's name. They share epoch, version and release, so a source row's fixed version holds for the binary.
- Rocky's export keeps only the last digit of an epoch, as compared with Alma's export:

  | Package | Rocky gives | Real epoch |
  |---|---|---|
  | `bind` | 2 | 32 |
  | `dhcp`, `aspell` | 2 | 12 |
  | `libpcap`, `tcpdump` | 4 | 14 |
  | `qemu-kvm` | 5, 7, 8 | 15, 17, 18 |

  No Rocky host could have had a `bind` finding.
  - On a `rocky:` host, a one-digit fixed epoch that is the last digit of a longer installed epoch is now read as that epoch. An epoch never goes down, so this is safe.

After both fixes, 84 of 87, both on the VM and in an offline replay of the same inventory against the full export. The three left are not matching faults:

- RLSA-2023:2459 (kpartx) and RLSA-2023:6705 (procps-ng) are not in the OSV export;
- `libldb` is built from `samba` since 9.8, and Rocky's row names `samba`.

**AlmaLinux 9.4:**

- Every one of dnf's 83 source packages was found.
- Sussus also had `zstd` (ALSA-2026:109348, published 2026-12-07). `zstd 1.5.5-1.el9_9.1` is in the mirror's baseos, but that mirror's updateinfo (generated 09:45 the same day) does not list the advisory yet. Sussus is right here; dnf lags.

On both VMs:

- `kernel-reboot-pending` fired after `dnf upgrade kernel-core` without a reboot (positive control).
- `sshd_config` is 0600, so the files were not read; `sshd -T` through sudo gave the values.
- `sudo-nopasswd-all` named the planted `ops` and the image's own default user.
- The advisory-id comparison is approximate (a finding names at most 20).

**Ubuntu 24.04 runner** (1212 packages, kernel `7.0.0-1020-azure`):

- 27 `ssh-package-update` findings and none that apt did not list.
- apt listed 6 more source packages:
  - `linux` (`linux-libc-dev`, `linux-tools-common`) is set aside by the S2 kernel rule, because the azure kernel runs.
  - For `tar`, `popt`, `cups` and `libheif`, Canonical's OSV data (fetched the same evening) still lists the CVEs without a fix for 24.04; for `libxi` it lists only the older fix. The archive's `-security` pocket is ahead of the tracker. These CVEs are counted in `no_fix_cves` (3503), not findings.

The config level found real settings on the runner image:

- `sudo-nopasswd-all` for `runner` and `packer`;
- `PasswordAuthentication yes` from `/etc/ssh/sshd_config.d/50-cloud-init.conf`, which the scan account cannot read and `sshd -T` showed;
- 4265 world-writable paths under `/usr/share`. `find`'s output was cut at `max_output`.

`visudo -c` fails on the image itself (`/etc/sudoers.d/runner` is 0644).

### Weekly real-world check (2026-12-09)

The one-off check above became workflow `realworld.yml` (`docs/realworld-check.md`). It runs every Monday and by hand.

**What it runs.** Eight pinned cloud images (Debian 12 and 13, Ubuntu 22.04 and 24.04, Rocky 8 and 9, Alma 8 and 9) are booted under QEMU/KVM with a cloud-init scan account. Sussus scans each at level config with sudo, and `lab/realworld/compare.py` compares the result with apt or dnf.

**When it fails.** The comparison does not use Sussus's matcher. A job fails only on one of these:

- the database has a newer fix for the binary or its source package, and Sussus did not report it;
- the login, the inventory or the release match fails;
- the kernel control finds no `kernel-reboot-pending` after a newer kernel was installed without a reboot.

Data that lags the archive is listed, but does not fail the job.

**Choices:**

- Old point releases are used on purpose, so that every image lacks 23 to 109 security updates.
- A Sussus-only fix counts as confirmed when apt offers a newer build of one of its binaries from any suite. `apt list` shows only the newest candidate's suites.
- Debian's signed kernel sources count as the kernel.

**Checking the check:**

- The Rocky 9.4 report from before the fix in the entry above gives 13 `matcher` entries. These are exactly the packages the fix added.
- The first matrix run found two faults in the check itself, both fixed:
  - Debian's kernel metapackage `linux-image-cloud-amd64` was filtered out as versioned;
  - `linux-signed-amd64` was not counted as the kernel.
- The second run was green on all eight images.
- Every job has 0 `matcher` entries. The `data` entries are Rocky export gaps and Ubuntu rebuilds that no USN names.

**Also in this change.** The `world-writable` count is marked "at least" when the output was cut or the 10,000-path cap was reached. On the GitHub runner, `max_output` had cut the list at 4265 paths.

### Red Hat's advisories as a fallback for Rocky and AlmaLinux (2026-12-10)

The design is in `docs/ssh-rhel-fallback.md`. The owner approved it with the recommended answers.

**Why.** Rocky's OSV export misses some advisories, for example RLSA-2024:3214 for gmp and RLSA-2024:0131 for pixman, while dnf on the host lists them. Red Hat's export has the RHSA twin.

**What was built.** On Rocky and AlmaLinux hosts, `ssh-package-upstream-fix` is reported with confidence Possible. A Red Hat row produces it only when all of these hold:

- the advisory is an RHSA;
- it has no RLSA or ALSA twin, by `YYYY:NNNN`, in the rebuild's own data;
- the rebuild names no build at or above Red Hat's fix (compared without the epoch and without `.rocky.*`/`.alma.*`);
- the fix is newer than the installed build;
- the package is not the kernel and has no `ssh-package-update` finding.

The finding never claims that the rebuild ships the fix. Diff rule SU closes it as `superseded_by_distribution` when the rebuild's own advisory appears, and does not re-test it without Red Hat data.

**Changed on building.** The approved rule to skip rows built for an earlier minor release (`el9_2` on 9.4) was dropped. Its premise was wrong: the adapter stores only RHEL's main-stream ecosystems, so the suffix names the release the build was made on, not an EUS stream. RHEL 9.4 gets shim `15.8-4.el9_3`, and the rule hid that hit.

**Checked.** The real-world inventories (run 48420222079), replayed against the exports of 2026-12-10, gave these fallback findings:

- Rocky 8: 4, of which dnf lists gmp and pixman;
- Rocky 9: 2;
- Alma 8: 0;
- Alma 9: 1.

Not verified: whether Rocky's and Alma's repositories carry the five fixes that dnf does not list.

### One summary per host for missing package updates (2026-12-10)

The design is in `docs/report-package-summary.md`. The owner approved it with the recommended answers.

**Why.** An old host gives 84 to 91 `ssh-package-update` findings. The report listed each one as a full article, and never stated the one action that fixes them all.

**What was built** (`report/packages.py`):

- **Summary per host.** Each host gets one summary: how many packages lack updates, the packages with KEV, how many have an EPSS of at least 0.1, the highest rating, one command, and "then reboot" when the kernel needs it. The summary appears in the SSH section and under the host.
- **Findings section.** A package finding that is not in KEV, has an EPSS below 0.1, and is not in the top list goes into one `<details>` per host. Every article keeps its anchor.
- **Unchanged:** findings, tiles, JSON and CSV rows, and the diff. JSON gets `ssh_hosts[].package_summary`.

**Print.** Chromium does not print the content of a closed `<details>`. The print stylesheet opens it with `::details-content`. This was checked in Chromium 158: 12 of 12 articles printed with the rule, 7 without it.

### Port-scan budget shared by the hosts that are up (2026-12-26)

**Why.** The budget was split over `min(max_hosts_parallel, planned addresses)` before discovery. A `/24` with one live host scanned it at a tenth of `port_scan_pps` and left the rest unused. All 65535 ports then need 36 minutes at the default limits, past the host timeout of 15, and the host lost every port.

**What was built.** After discovery the runner calls `Scanner.share_port_budget` with the number of hosts it is about to port-scan. The rate per host becomes `port_scan_pps / min(max_hosts_parallel, hosts up)`.

- **The total is unchanged.** The hosts scanned at once never exceed `port_scan_pps` together. One host can now get all of it, as a one-host plan already allowed. Ten or more live hosts get the same rate as before.
- **Resume** counts the hosts that are left. Names resolved at scan time count as the addresses that are up.
- **Connect engine.** The rate sits in the port scan's limiter, which is the only one built `adjustable`. The limiter for checks and web requests refuses the change, so `per_host_rps` stays what the engagement says.
- **Audit.** The new record `port_budget` states the hosts and the rate per host.
- **Dry run and preview** cannot know which hosts are up. They show the rate with every address up, and the host-timeout warning says so.

**Checked.** Scans of one live host among 17 addresses, default limits, a network namespace on one machine (no latency), Nmap 7.94 as root. The open ports and the number of findings were the same before and after:

| Scan | Before | After |
|---|---|---|
| Nmap TCP scan, top-1000 | 38.6 s | 8.6 s |
| Nmap TCP scan, 1-6000 | 205.3 s | 25.3 s |
| Connect engine, port stage, 1-1000 | 34.1 s | 3.7 s |

Service detection takes about 5 s of each Nmap scan at any rate. Not verified: a real network, all 65535 ports.

**Lab.** The lab job passed with this change and the next entry's on `wsl-lab` (2026-12-26, f004932: 30 passed, 4 skipped, pytest 33 minutes): the full scan with each engine, the root Nmap scan, resume, and the scope checks. It shows that they work and stay in scope, not how fast they are; the times above come from the namespace.

**Left over.** On a host that drops probes, `--max-parallelism` 2 is the limit, not the rate. The next entry covers it.

### Port sweep and service detection are two Nmap runs (2026-12-26)

**Why.** One run did both, with `--max-parallelism` from `per_host_concurrency` (2) to bound the connections version detection opens. The same cap held the port sweep back. When a firewall drops probes, each one waits for its timeout, two at a time: 1000 ports took 114 s at 300 probes/s with 2 outstanding probes, 33 s with 8 and 17 s with 20.

**What was built.** The owner approved a cap of 8 for the sweep.

- **Sweep** (`build_command` mode `sweep`): no `-sV`, `--max-parallelism` 8 (`SWEEP_PARALLELISM`), or `per_host_concurrency` when that is higher. The connect engine already used 8. It applies at every speed, "gentle" included. The rate limit is unchanged.
- **Service detection:** `-sV` on the ports the sweep found open, still at `per_host_concurrency`. No open port means no second run.
- **Time:** detection gets what the sweep left of the host timeout, at least 60 s, so a host can run up to a minute past it.
- **Failure:** when detection fails or times out, the open ports are kept with the port table's names and the host is marked incomplete. Before, the host lost every port.
- **Audit:** the purposes are now `tcp port scan` and `tcp version detection`, two `nmap_start` records per host with open ports.
- UDP and check scripts are unchanged.

**Checked.** `sussus scan`, top-1000, Nmap 7.94 as root, network namespaces on one machine. The open ports were the same before and after.

| Host | TCP before | TCP after |
|---|---|---|
| Drops every probe except to 22 and 80 | 106.5 s | 31.6 s |
| Refuses closed ports (three runs each) | 8.6-8.7 s | about 8.8 s |

Test hosts must not share a namespace: they then share the kernel's ICMP rate limit, and the UDP scan of one slows the others. The lab job passed (previous entry). Not verified: a real network, a scan run directly in WSL (the lab scans from a container), devices that handle 8 half-open connections badly.

### Windows over SSH: design note (2026-12-26)

**Why.** The network shows a Windows release, not its updates, so every exploited CVE that names the release becomes a guess. A login can read one number, the update revision, that says which cumulative update a host has.

**Status.** The owner approved `docs/ssh-windows.md` the same day, every question as recommended. Rule 3 stands as written. What is built is in the next entry.

**Measured before writing**, because Microsoft publishes no schema for its data and the documentation did not answer the questions (`docs/data-sources.md`, "MSRC (Windows updates)" and "Windows over SSH"):

- The commands were run over SSH as a standard account on GitHub's Windows Server 2022, Server 2025 and Windows 11 machines, with three shells. Older states came from Microsoft's Server images.
- The rule was run over all 132 documents and compared with Microsoft's release calendar, and its result with Microsoft's own update agent.

**What the checks changed.** The first draft was reviewed adversarially, each finding checked by a second reader, and these parts were wrong:

- A fully updated Server 2022 machine would have got a false finding with an exploited CVE: its package list also names an older .NET version. An eighth command now reads which version is active.
- Separate updates for hotpatched hosts were taken for the month's ordinary update, so two PowerShell flaws were called fixed. They are now recognised from Microsoft's rows.
- The guide said to open port 22 last. Adding the OpenSSH server also adds a firewall rule that is open to every sender.
- Reading the registry over SMB was written off as needing an administrator. A standard account can read the revision on Server 2022 and 2025, so it is now a real alternative in question 1.

**Found on the way.** A Windows host in the `ssh` section got the Linux commands, and with Git's tools installed Sussus stored a finding from the wrong `sshd_config` (next entry).

**Not verified.** A hotpatched host, domain accounts, and a login on Windows 10, Server 2016 and Server 2019 (section 9 of the note).

### Windows hosts get no Linux commands (2026-12-26)

**Why.** Every command in the table is written for Linux. On a Windows host with Git's or Cygwin's tools some of them answer, from files the Windows server never reads.

**Decided.**

- **Microsoft's server is left before the login**, not only before the first command. The first login of an account creates a profile on the host, and there is nothing to read yet. asyncssh calls `begin_auth` when the host key is verified and before the user name is sent; the name the server gave itself (`OpenSSH_for_Windows_...`) is tested there. Result `windows_not_supported`: a result, not a failure, so the host is not listed among the tasks that did not finish.
- **An untrusted host key still comes first**: the result is then `host_key_mismatch`.
- **Another SSH server on Windows** cannot be told from its name. The run ends after `uname` when it answers `..._NT`, and when neither `os-release` nor `uname` gives an answer. The note names what `uname` said, and a run that stops before the config commands records why, so the diff shows the real reason. A Unix without `os-release` (the BSDs, macOS) still gets the config commands.
- **Old wrong findings** become "not re-tested" in a diff, not "fixed": the newer scan did not check them.

**Checked** on GitHub's Windows Server 2022 and 2025 (their own OpenSSH server, a new standard account, level `config`), with the old code as the control:

| | Before | After |
|---|---|---|
| Result | logged in, 5 commands | `windows_not_supported`, no command |
| Finding `sshd-password-auth` (false) | yes | no |
| Profile folder for the account | created | not created |
| The server's log | the user name and the key | "Received disconnect ... Windows is not supported [preauth]", no user name |

MSYS2's SSH server on the same machines (`uname` answers `MSYS_NT-10.0-20348` and `-26100`, `os-release` `ID=msys2`): the old code stored the false finding there too, the new code stops after `os-release` and `uname`.

**Not verified.** Cygwin's and Bitvise's servers: the rule is tested on made-up answers only.

### web-product names the program behind a web port (2026-12-26)

**Why.** Behind most web ports Sussus saw "http" and nothing more, so its CVE database had no product to look up. Design, approved by the owner the same day: `docs/web-products.md`. This is phase P1, names only: no version, no CVE matching, no `Component`.

- **Library.** `recognition/library.jsonl`, made by `tools/import_nuclei.py` from the Nuclei templates (MIT, commit in the file's first line) and committed. It holds conditions on an answer and **no path**, so it cannot cause a request. An update is a pull request.
- **Narrower, never wider.** The importer drops ways to match that say too little, holds a bare name against the page's title only and as a whole word, does not count links, vague paths or a vendor's name, and puts an upper bound on every repeat in a regular expression. An icon that several products have proves only what their names have in common.
- **Own rows** (`recognition/products.py`) name what the library misses, and win where it is wrong: Vaultwarden serves Bitwarden's pages, Alertmanager has Prometheus's icon.
- **Requests.** `GET /`, three redirects and two icons at most, all on the same service and through `request_refusal`; eight requests at most.
- **Evidence** is the ids of the recognisers, never the page or where it redirected to. "No result" when the service answers 429 or 5xx, and when more than three programs fit.
- **`request_refusal` is stricter for everyone.** The path as written is held against the deny list and the excludes too: `/logout/%2e%2e/x` was approved and sent as it stood. This also covers `web-js-libraries` and the contained browser.
- **The report** adds the program to the title in both languages; the translated title alone did not say which program it was.

**Checked** against 58 programs in containers, recorded in `tests/fixtures/plugins/web-product`. Of the 34 in the design, 33 get their name and none a wrong one. Of 25 programs chosen before anything was known about them, the first answer was right for 12, missing for 11 and wrong for 2; one of the 12 also got a wrong name beside the right one. The causes are fixed, and those programs have rows now. An adversarial review found about 45 pages and headers that only say a name and were taken for the program, 12 shared icons, and the `%2e%2e` path; all are fixed and in the tests, and the blind sets were not run again afterwards. HTTPS was tried once (Portainer, 9443). Not verified: real appliances, Windows.

### Windows hosts over SSH: login, eight commands, end of life (2026-12-26)

**Why.** Phase W1 of `docs/ssh-windows.md`: Sussus logs in to Microsoft's OpenSSH server and reads which Windows it is. Which updates are missing comes with W2; until then the report says that this is not checked.

**Decided.**

- **The platform is part of the command table.** Each command names the kind of server it is for, and a session refuses the other kind. The kind is what the server called itself before the login. The eight `win-*` commands are `C:\Windows\System32\reg.exe query` on constant keys, with `/reg:64`.
- **`account_refused` is a result of its own.** Windows drops the connection for an account that is disabled, or that may not log on over the network. It counts as done, so a resumed scan does not try the login again.
- **The end of support is judged for the edition**, from the registry's `EditionID` and a table with its sources. An unknown edition gives a finding only when support has ended for every edition. When it has ended for some, a note says so and nothing counts as checked.
- **The login's finding replaces the network's** when the two builds can be one machine. Versions that share system files count as one: Windows 10 22H2 (19045) presumably shows 19041 over the network, as 20H2 and 21H1 do (`docs/data-sources.md`), and that reads as version 2004, ended in 2021.
- **The finding's id names the release**, not the edition's end date, so an accepted risk survives a scan that could not read the edition.
- **Windows Server's channel releases** (1709 to 20H2, 23H2) get their end of life too. Azure Local uses the same builds with other dates and is not judged.
- **The confirmation names the Windows commands**, because the engagement does not say which hosts are Windows.
- **A Windows host is a coverage gap also after a whole login** (`ssh_incomplete` with `windows_updates`), because nothing judges yet which updates are missing. So it is never "most likely not vulnerable" on the login's word alone.
- `administrator` needs `allow_root_login: true`, as `root` does.

**Reviewed adversarially**, four readers, each finding checked by a second one. What held was fixed: the confirmation listed the Linux commands only; an open question about the edition was called judged, and a diff then called the old finding fixed; a Windows 10 22H2 host kept a false finding with the note that the SSH port may lead to another machine; and a report on Windows hosts alone said that Sussus had run two commands as root.

**Run on real machines.** GitHub's Windows Server 2022, Windows Server 2025 and Windows 11 25H2 (ARM64), with the account guide's own blocks cut out of the document and run in order, then `sussus scan` over SSH: the build, revision and edition equalled the machine's own on all three, with cmd and with PowerShell as the server's shell. Windows 11 25H2 says build 26100 over the network and 26200 in the registry, so the rule about shared system files is needed. The recordings are in `tests/fixtures/ssh/windows`. What the runs changed: the guide deleted the account's profile right after the last login, which Windows refuses, because its SSH server never unloads a profile; the account is now switched off at once and removed after a restart. `New-LocalUser` also leaves "Password required: No"; the guide sets it. Not run: Windows 10, Windows Server 2016 and 2019 (their registry was read from Microsoft's images), domain members, the lab (no Windows host there before W3).

### A missing SSH login is a coverage gap (2026-12-26)

**Why.** A code review found that two parts of the report ignored the SSH stage. For a host listed in the `ssh` section where the login failed, the assessment could be "most likely not vulnerable", and Coverage gaps could say "Every check that applied to a service ran and gave an answer". The rule in `findings/verdict.py` and section 8.2 of `docs/ssh-auth-scanning.md` say otherwise. It held for every failed login since S1.

**What was built.** `ssh.inventory.ssh_gaps` gives at most one gap per host, from the scan's SSH records and the hosts it was to log in to: those queued for the SSH stage and those the stored SSH plan names. The assessment and the Coverage gaps section both use it.

- **`ssh_no_login`:** the record's status is not `ok`. A status that a later version adds counts too. Also a listed host the scan has no result for (down, not resolved, port scan failed): it has no level, but Coverage gaps names it. Of a listed network only the addresses discovery found up count, since most are unused. Of a name each address counts, except an unreachable one of the other IP version: that is normally the machine already read.
- **`ssh_incomplete`:** the host was scanned, but its SSH run did not finish or was never started. Four cases:
  - a command failed, and the ones after it were skipped;
  - the package list was not read, or only in part (operating system not known, a Windows host behind another SSH server, output cut, non-zero exit);
  - the module streams were not read (`rpm-modules` cut or non-zero exit), so no module package was matched;
  - the host has no record: the scan was stopped or died, the window closed, or the host stopped answering during its run. The records alone would hide this case, and the queue alone would hide a scan that died before the SSH stage: hosts are queued only after the checks.

**Effect.**

- Both are reasons for "somewhat vulnerable", next to `host_incomplete` and `check_gaps`. A firm serious finding still decides the level first, and the operator's level still holds.
- `sussus verdict`, the scan page and the report go through `report/verdict.py`, so they agree. The report and the scan page now share the text too (`i18n.verdict_reason_text`).
- Levels are computed when shown, so an old scan's report changes when it is made again.
- JSON: two new reason keys in `hosts[].verdict`; `format_version` stays 1.

**Not counted as a gap:**

- A config command that ran but could not read its file: an `sshd_config` only root can read (the default on RHEL, Rocky and Alma), or a sudo refusal. The run was done, and the SSH section says "not checked" with the reason. Counting it would lift every such host at level `config` without sudo to "somewhat vulnerable".
- A scan whose profile turns SSH off (`level_off_in_profile` in section 8.2): it has no SSH records. The entry "SSH turned off by the scan profile is stated in the report" covers it.

**Two names for one address, since fixed** (next entry). When two in-scope names resolved to one address, the runner kept the last one. If the `ssh` section listed only the other, Sussus did not log in. The scan stores every name's addresses (`resolved_names` in `scan_info`), so such a host got the gap `no_result`, and a host that was logged in to under one name is not called missing under the other. A scan from before `resolved_names` has no such list: a listed name that left no trace there is not mentioned.

**Checked.** A review of the first version, with three readers and each finding reproduced through the real runner, found the scan that dies before its SSH stage, the listed host that is down, the unread module streams and the two names. A second review, of those fixes, added the name with two machines and the live host in a listed network whose port scan failed. Unit tests: every login result, an early stop, a scan that dies during the checks and a complete login, through the runner, the HTML report in both languages, the JSON export, the scan page and `sussus verdict`. The lab job passed with the change on `wsl-lab` (423fc2e, before the merge with the entry above and the review: 30 passed, 4 skipped, pytest 31 minutes). Its tests do not look at the new reasons.

### Every in-scope name of an address is kept (2026-12-26)

**Why.** `ScanRunner._register_targets` kept one name per address: the last one in `scope.include` that resolved to it. The SSH stage matches `ssh.targets` on a host's names, so a dropped name gave three faults, each reproduced through the real runner:

- **A login silently skipped.** `ssh.targets` listed the dropped name: no login, no task, no record, no note. Swapping the names in `scope.include` made the login happen.
- **A guess between credentials.** Two entries named the host, each by its own name. Sussus logged in with the entry of the last name. Section 2.2 of `docs/ssh-auth-scanning.md` forbids that, and rule 3 allows one credential per host.
- **A resume that differed.** After a stop while names were being resolved, the resume registered the address a second time, under its name. The host was port-scanned twice, and the scan that finished last decided whether the name was kept.

**What was built.** An address has one discovery task and one port scan, and `Host.hostnames` holds every in-scope name that resolves to it.

- **SSH:** the login happens when any of the names is listed, with that entry's account. A host that two entries name, through two names or a name and an address, is `ambiguous_target` and gets no login.
- **SNI and Host are unchanged.** The name listed last is still the first in `Host.hostnames`. The engines, the checks and the `hostname` of findings use the first one.
- **Resume:** the names are stored with the scan, in the `resolved_names` of the entry above (name to addresses), which the report reads too. A resume adds what it resolves to them (since changed for a name that has moved, see "A resume after DNS has changed") and registers only addresses that have no task. A host scanned before the stop gets a name learned later without a new port scan. Names no longer in scope are left out, and a host still in scope through another name is scanned through that one. A scan an older version began can be resumed.
- **Report:** the host lists all its names, and the gap `no_result` for a login skipped this way no longer occurs. A listed name that does not resolve, or whose host is down, is still a gap.

**Not chosen: preferring the name `ssh.targets` lists.** It is a smaller change, but it cannot see that two entries name the host. It would also change SNI and Host in the checks because of an unrelated section, so findings would differ from an earlier scan of the same host.

**Web stage.** A web target listed by any name of the host now covers its service on that port (`WebStage.targets`), as its rule says. Before, a target listed by the dropped name did not count, and the service was also crawled passively at its address. That extra crawl is gone. Where the address answers with another site than the listed name does, that site is now crawled only if it is listed as a target.

**Left over.**

- The checks still use one name per address: `tls-cert-hostname-mismatch` and `dns-zone-transfer` look at the first name only.
- `ssh.known_hosts` is searched by address and by one name, the first that the entry lists. If the file has the key under another name of the same entry, the login ends as `host_key_unknown`, which is recorded and is a coverage gap.

**Checked.** Unit tests through the runner: both orders, with and without the address in scope, two entries (two names, name and address), one entry with both names, a stop after each lookup, a name that stops resolving, a name first resolved on the resume, a scan an older version began, and a narrowed scope. They fail on the old runner. `sussus scan` with the connect engine in a network namespace, old and new code side by side: the login happens in both orders and not with two entries, and the server saw the same SNI and Host values, as often, with the same seven findings (before the names were stored as `resolved_names`; the unit tests ran again after). An Nmap scan of a host with two names there keeps both (after the next entry's fix), without an SSH login. Not verified: the lab, a real network.

### A host in scope only through a name is scanned like any other (2026-12-26)

**Why.** `ScopeGuard` allows a private address that is not in `scope.include` when it is given the listed name that resolved to it. Several callers did not pass the name, so the address was refused (`not listed in scope.include`). Seen with real scans in a network namespace, where only the host's name was in scope:

- **Nmap engine:** nothing of the host was scanned. Beside another host in scope by address, it was recorded as **down** and the scan as completed. Alone, the scan ended as interrupted.
- **Connect engine:** discovery and port scan worked, since they pass the name. The first check that sent HTTP was refused, so the host's checks ended as skipped with a note, and so did the web stage for its services.

**What was built.** Every caller now passes the name with the address:

- `GuardedNet.run_nmap(hostnames=...)` takes a name per address. The Nmap scanner and the NSE checks use it. Nmap itself still gets addresses only.
- `GuardedHttpClient.request(scope_name=...)` for the checks, the port probe and the crawl of web services found by the port scan.
- `ScopeGuard.listed_name` picks the first of a host's names that `scope.include` lists.

**The scope is not wider.** The guard's rules are unchanged: the name must be listed, the address must be private, and exclusions and the time window come first. The name counts for one address: in the HTTP client for the literal address in the caller's URL. A redirect to another address or name is judged on its own, also after a hop through a listed host.

**The requests are the same.** `scope_name` is never sent: `Host` stays the address and there is no SNI. Sending the name would change what the checks see on every host that has one, and findings would differ from earlier scans. (Since 2026-12-27 the checks ask once more by a name that the server itself sends them to: "A server that sends everyone to its own name".)

**Name-based virtual hosts.** Built on 2026-12-27 (`address=`, see that entry). A check that asks for a site by name at the scanned address needs a client that pins the request to that address. The rule for it: the address must be in scope by itself or through `scope_name`, the name the scan resolved it from. The host in the URL never authorises the address, because a page, a redirect or a certificate may have chosen it.

**Effect on earlier scans.** A host in scope only by name that an Nmap scan called down was not scanned. A resume does not redo its discovery, so it needs a new scan.

**Checked.** `tests/scope/test_name_scope.py`: Nmap, NSE, HTTP, the port probe, the crawl, a whole `sussus scan` over a fake backend, and the refusals (unlisted name, excluded, public or neighbouring address, redirects). Whole scans there also cover a name that leads to an excluded address, alone or beside one in scope whose site links and redirects to it: the excluded address gets nothing. In a network namespace, old and new code with both engines (Nmap 7.94): the host in scope only by name went from no checks to 50 checks run, with the same seven findings from both engines. A host listed by address beside it got the same requests and findings as before, and a machine outside the scope that a page redirected to was never contacted. An NSE check ran there too. Not verified: the lab, a real network, IPv6.

### SSH turned off by the scan profile is stated in the report (2026-12-26)

**Why.** Section 8.2 of `docs/ssh-auth-scanning.md` listed the reason `level_off_in_profile`, but it was never built. The profiles `quick`, `discovery`, `tls` and `web` turn SSH login off. The stage then does not run and leaves no records, so the report of such a scan did not say that the login the engagement asks for never happened. Coverage gaps could even say "Every check that applied to a service ran and gave an answer".

**What was built.** Coverage gaps now says that the engagement asks for authenticated SSH scanning at its level and that the named profile turned it off. It then lists the hosts of the scan that an `ssh.targets` entry names, when there are any.

- **The assessment does not change** (owner's decision). The operator chose the narrower profile, which is not a login that was tried and failed. That is why it is `ReportData.ssh_not_run` and not one of `ssh_gaps`. A host can therefore be "most likely not vulnerable" after a `quick` scan that never read its packages; the coverage section is where the report says so.
- **Source of the answer:** the engagement copy and the profile record in `scan_info`. Scans have stored both since the `ssh` section exists, so a report made again for an older scan says it too. When either is missing, nothing is claimed.
- **One rule for which hosts are listed:** `SshPlan.entries_for`, used by the SSH stage and by the report. The report also gives it the other names of an address (`resolved_names`), as `ssh_gaps` does.
- **JSON:** `scan.ssh_not_run`, null or `{reason, level, hosts}`; `format_version` stays 1. CSV holds findings only and is unchanged.

**Not covered.** A custom profile that lowers level `config` to `inventory` is not stated: the login happened, and the SSH section shows what was read.

**Checked.** Unit tests: the HTML report in both languages with SSH off by profile, with SSH on and without an `ssh` section; the JSON value for every built-in profile; a `discovery` scan through the CLI against an SSH server on 127.0.0.1 that got no login. Not run in the lab.

### Checks that did not finish are a coverage gap (2026-12-26)

**Why.** The assessment read only the recorded check runs and `host.complete`, which is true once the port scan is done. A host whose checks never ran was "most likely not vulnerable", with the text "on a host checked to the end". Reproduced with `sussus scan` against a local web server that stopped answering when the checks began: the scan was killed with SIGKILL, or stopped with Ctrl+C, and both gave that level. With a vulnerability database, Coverage gaps also said "Every check that applied to a service ran and gave an answer": `finalize_findings` stores a run per service for the version matching, after a stopped scan too. The entry "A missing SSH login is a coverage gap" fixed the same for the SSH stage.

**What was built.** `scan_stage_gaps` in `report/verdict.py`. The assessment and the Coverage gaps section both use it.

- **`checks_incomplete`:** the host has open services and its `checks` task is `pending`, `failed` or `skipped`. A host that stopped answering halfway is `skipped` and counts, although some of its checks ran.
- **`web_incomplete`:** the web stage had the same hole. A web application counts for every host that the address or name in its URL led to (`resolved_names`, see the entry "A missing SSH login is a coverage gap"). One on a host the scan did not find is named in Coverage gaps only.
- **A scan that died before it queued the work.** The runner queues each stage after the port scan, so the queue alone would hide this. For a scan that never completed, a host with open services and no `checks` task is `pending` when `scan_info` says the scan had checks. The web applications it was to crawl come from the stored web plan and the function the runner itself uses (`web.stage.crawl_targets`).
- **A completed scan** has queued everything, so there the queue is the whole answer. Working the targets out again would invent gaps in old reports whenever a later version recognises more services as web servers.

**Checks turned off** (`--no-checks`, the profiles `discovery` and `inventory`): a gap of its own, `checks_off`, for a host with open services that no SSH login looked at.

- Without checks and without a login, nothing tested the host. "Most likely not vulnerable" would rest on version numbers alone, or on nothing when there is no database. So after a `discovery` scan, every host with an open port is at least "somewhat vulnerable", with this reason. That says less about each host, but it does not call an untested host safe.
- A completed SSH login is an exception. The profile `inventory` turns the checks off on purpose and reads the host's packages instead. Calling a fully patched host "somewhat vulnerable" there would make the level useless.
- A profile that runs only some of the checks (`tls`, `web`) is not a gap: what the operator chose ran to its end, and the report lists it.
- Coverage gaps says it in one sentence, not one line per host.

**Effect.**

- The reasons lead to "somewhat vulnerable". A firm serious finding still decides first, and the operator's level still holds.
- `sussus verdict`, the scan page and the report agree, as they all go through `report/verdict.py`. Levels are computed when shown, so an old scan's report changes when it is made again.
- JSON: three new reason keys; `format_version` stays 1. Of a failure, the reason has only the error's type, because the message can quote what a target sent. `incomplete_tasks` has all of it.

**Known limits.**

- A web application that was crawled, but whose probes stopped early (request budget, server errors, session ended, host stopped answering) or that never answered, has a finished task and is no gap. The report's web section and the scan's notes say so.
- In a scan from before `resolved_names` was stored, a host has only the last of its names. A web application listed under another is in Coverage gaps, but not in that host's assessment.
- A host whose port scan failed or never ran is not among the scan's hosts, so it gets no assessment. The report names it only under "Tasks not completed".
- A scan made before `scan_info` (store schema 1) does not say whether it had checks, so only its queue counts.

**Checked.** `tests/unit/test_unfinished_stages.py`, through the real runner: a stopped scan and its resume, a window that ends, a scan that dies before and during the checks and before the web stage, checks that failed or were skipped in four ways, checks turned off, two names for one address, and a completed scan. It looks at the levels, the HTML report in both languages, the JSON export and `sussus verdict`; `test_ui_app.py` looks at the scan page. The gap tests fail when the fix is taken out. The killed, stopped, unchecked and completed scans above were also run for real on loopback, with the old and the new code reading the same store. The lab job passed on `wsl-lab` (39b102d: 30 passed, 4 skipped, pytest 34 minutes). Its tests do not look at the new reasons.

### The lab scans more hosts at a time (2026-12-26)

**Why.** The lab job took 29 to 47 minutes, and with one self-hosted runner every pull request waited for the ones before it. Two scans of the whole lab, one per engine, took 13 of 29 minutes (run 52017329406). They mostly waited: the connect engine for about 150 empty addresses, ten at a time; Nmap for services that never answer its version probes (up to 164 seconds for one memcached with authentication).

**What was changed.**

- `lab/make_engagement.py` writes `max_hosts_parallel` 64, `global_rps` 400 and `port_scan_pps` 5000 (before 10, 50 and 500). `per_host_rps` (10) and `per_host_concurrency` (2) are as before, and so is every check. `--limits normal` gives the old values.
- The resume test keeps the old values: it needs hosts left to scan when the signal comes, and one lab scan should run with the limits of a normal engagement.
- `lab_state()` asks Docker for all containers in one call and reads the services' data eight at a time.
- The scanner image installs the dependencies and Chromium before it copies `src/`, so a source change rebuilds seconds of it instead of all of it.
- `lab.yml` run by hand can choose GitHub's runner.
- The LDAP images are built without `slapadd -q`. The first lab job with this change, on GitHub's runner, stopped before any scan: `ldap-requirebind` was OOM-killed while it copied its 1 GB database file ("LDAP lab healthchecks on GitHub-hosted runners" has the cause). Each of the six images is now 203 MB instead of 1.28 GB; that job took a minute to export them. Old and new images hold the same entries and configuration (four of the six variants compared with `slapcat`, without UUIDs, timestamps and password hashes). A container is healthy in 0.15 seconds with a peak of 6 MB, before 0.8 to 1.2 seconds at its 256 MB limit.

**Checked** in a cloud session with 38 of the lab's hosts on an IPv4-only network (4 CPUs, Nmap 7.94), old and new limits against the same containers:

| Scan | Old | New | Findings | Check runs |
|---|---|---|---|---|
| connect | 451 s | 91 s | 74, the same | 595, the same |
| nmap | 298 s | 214 s | 73, the same | 624, the same |

Severity, confidence, services and versions were the same too. nginx's log showed at most 10 requests from Sussus in a second. The old and new `lab_state()` returned the same state from the same calls (with Docker stubbed), and a target that is down still fails it. The scanner image took 82 seconds from nothing and 4 seconds after a change in `src/`.

**The whole lab** passed on GitHub's 4-CPU runner (37afa1b: 30 passed, 4 skipped, pytest 26 minutes, job 28). A run there on 2026-12-09 took pytest 54 minutes. Against the run on `wsl-lab` the same evening with the old limits (a88c0d9, pytest 28 minutes, 24 CPUs), the Nmap scan took 232 seconds instead of 437 and the connect scan 81 instead of 363; starting the lab took 459 seconds instead of 164, because GitHub's runner builds every image. Not timed on `wsl-lab` with the new limits.

**Not changed.** The Nmap scan cannot be shorter than its slowest host. The three start-up waves stay: GitHub's 4-CPU runner needs them.

### Web testing turned off or lowered by the scan profile is stated in the report (2026-12-26)

**Why.** The same hole as for SSH, in the web part. The profiles `discovery`, `tls`, `infrastructure` and `inventory` turn web application testing off, and `quick` caps it at `passive`. With web testing off there is no web section in the report, and with a lowered level the section does not say that the engagement asked for more. Coverage gaps could say "Every check that applied to a service ran and gave an answer" in both cases.

**What was built.** Coverage gaps names the profile and says which of these holds:

- Web testing was turned off, so no web application was crawled. The engagement's level is named.
- The level was lowered to `passive` or `active`, and what Sussus does not do at that level. The engagement's level is named.
- The intrusive probes the engagement allows did not run. This is a line of its own, alone or after the second: a custom profile can turn off the probes only (`web_intrusive: false`). It is left out when web testing was off altogether.

Then it lists the engagement's `web.targets`, when there are any.

- **A lowered level is stated too** (owner's decision). `quick` is a built-in profile, and a reader of its report could not see that an engagement at level `full` was only crawled.
- **The assessment does not change**, as for SSH: the operator chose the profile.
- **Source of the answer:** the engagement copy compared with the web plan in `scan_info.web`, which is what the scan ran with. Only the profile can make them differ (`service.scan.web_plan`), and the profile record gives its name. The web plan and the profile's cap on it came with the `web` section itself (commit 1c943aa); the engagement copy and the profile record are older. So a report made again for an older scan says it too. When one is missing, nothing is claimed, also when an engagement file is given to `sussus report`.
- **JSON:** `scan.web_reduced`, null or `{reason, level, scan_level, intrusive_off, targets}`; `format_version` stays 1. It is not named `web_not_run` after `ssh_not_run`, because at a lowered level web testing did run. CSV holds findings only and is unchanged.

**Not covered.** With `auto_targets` a scan also crawls the web services the port scan finds. When the profile turned web testing off, these are not listed as missed; the hosts section shows the services. The SSH entry's exception stands: a custom profile that lowers SSH from `config` to `inventory` is not stated.

**Checked.** Unit tests: the HTML report in both languages with web testing off by profile, lowered, without the intrusive probes, with web testing on, and without a `web` section; the JSON value for every built-in profile and three custom ones; a `tls` and a `quick` scan through the CLI against a web server on 127.0.0.1. Not run in the lab.

**Reviewed** (three readers, each finding reproduced by a second one). The text for level `active` said that Sussus submits no forms. It does fill in GET forms at that level (`web/probes.py`), and a scan reported cross-site scripting in such a form beside that sentence; both languages now say POST. A long URL among the listed applications ran off the page and shrank the printed report: paragraphs wrap now. Tests were added for the full text of every line, for web testing and SSH taken away together, and for these lines beside a check that gave no answer.

### Packages compared with nothing are a coverage gap (2026-12-26)

**Why.** After a whole SSH login the assessment took for granted that the packages had been compared with the distribution's advisories. When there was nothing to compare them with, the host was still "most likely not vulnerable", and Coverage gaps could say "Every check that applied to a service ran and gave an answer". Reproduced through `finalize_findings` and `build_report` in four cases: Debian without a vulnerability database (checks on, and checks off), Debian with an empty database, and Fedora, which has no advisory source. With the checks off, nothing at all had judged the host: the exception in `scan_stage_gaps` for a host that a login read (the entry "Checks that did not finish are a coverage gap") rested on the same assumption.

**What was built.** A gap of its own, `ssh_not_matched`, from `ssh.inventory.ssh_gaps`: the login is `ok` and the run finished, but the host record's `matching` is missing or its `data` is not true. `ssh.inventory.not_matched` gives the reason, and the update cell in the SSH table shows the same text:

- **`no_database`:** the scan had no vulnerability database (`vulndb: null` in `scan_info`). The cell was empty before.
- **`matching_not_run`:** no result, although nothing says that the database was missing. The scan was killed before the matching, the matching failed (a damaged database), or the scan is older than the matching.
- **`no_advisory_source`:** Sussus has no source for the distribution or the version.
- **`no_advisory_data`:** there is a source, but the database has nothing for the release: it is empty, or that source was never synced.

A login that did not happen or did not finish keeps its own reason; a host has at most one SSH gap. A Windows host never gets this one: after a whole login it has `windows_updates` (the entry "Windows hosts over SSH: login, eight commands, end of life"), with or without a database.

**Consequence: a distribution without a source is always at least "somewhat vulnerable"** (owner's decision). This holds for Fedora, CentOS and CentOS Stream, Oracle Linux, Amazon Linux, derivatives such as Raspbian, and Debian testing and unstable, which have no `VERSION_ID`. A new scan or `sussus db sync` does not change it, and neither does a fully updated host. Only the operator can set the lower level, per scan, with `sussus verdict`. The alternative was to name the host in Coverage gaps and leave the level alone, as for SSH turned off by the profile. It was not chosen: there the operator asked for less, while here the operator asked for the packages to be judged and Sussus could not do it.

**Also changed in the report.** The text on how packages are matched, under the SSH table, is shown only when at least one host's packages were. It said "Installed packages were matched against the distribution's own advisories" also when none were. For a package list that was not read whole, the cell now says so; it used to say "no advisory data for this release".

**Effect.**

- The reason leads to "somewhat vulnerable". A firm serious finding still decides first, and the operator's level still holds.
- Levels are computed when shown, so an old scan's report changes when it is made again. A scan without a database keeps the gap until a new scan is made after `sussus db sync`. `sussus watch` compares its packages with newer data too, and what that finds counts beside the gap (entry "New vulnerabilities without a new scan, P4"); that it finds nothing does not close the gap.
- JSON: one new reason key; `format_version` stays 1.

**Known limits.**

- `data` says that the database has rows for the release, not that they are complete or fresh. An outdated source is stated under "Vulnerability data", and it is no gap.
- Module packages whose stream the advisories do not name are counted in the host's notes (`modules_not_checked`), and they are no gap.
- Only SSH hosts are covered. For a host without a login, a missing database is stated in the summary and under "Vulnerability data", and it does not change the level.

**Checked.** `tests/unit/test_ssh_not_matched.py`: the login through the real runner against a fake SSH server, then `finalize_findings` with a real small database. It has the four cases above, Debian without `VERSION_ID`, a damaged database, a package list that was cut, a host whose packages were compared (no gap, with the checks on and off), and a scan without a database that `sussus watch` compared later. It looks at the level, the JSON export and the HTML report in both languages. The gap tests fail when the fix is taken out. The shared fakes in the other SSH tests now carry a `matching` record, as `finalize_findings` leaves it. Not verified: the lab, a real Fedora host.

### web-product reads versions, and their CVEs follow (2026-12-26)

**Why.** Phase P2 of `docs/web-products.md` (section 12, "P2 as built"): a name without a version matches nothing.

- **Only the version leaves the reader** (`recognition/version.py`). The answer that holds it can hold secrets too: Sonarr's has its API key.
- **Fixed paths, after recognition only.** At most two per program and three programs, GET, each through `request_refusal`. A path is never tried to see whether a program is there.
- **By name at the same address.** `ctx.http(..., hostname=)` takes only names of the host that are listed in scope, and the client connects to the address that was scanned (`request(..., address=)`), whatever DNS says at that moment. The name in the URL never puts the address in scope: the address must be listed, or covered by `scope_name` (entry "A host in scope only through a name").
- **Store schema 7**, table `components`: what was named, in which version, by which check. A component without a version is stored too; that is how a diff knows that a program is still there and its version hidden.
- **Diff.** A match on a component closes only when the newer scan read a version of the same product on that port (rule for every `via` check that hands over a component). With two sites of a program on the port, both versions must have been read.
- **`NoResult` can carry observations.** A check that must stop (the service no longer answers, 60 requests, 30 seconds) reports what it found and stays a coverage gap for the rest.
- **KEV without a version** is a sentence in the Info finding, not a finding per guess: the Windows work had to undo those.
- **The report** sums up version matches per program, with the lowest later version none of them is listed for. "Lowest clean version" is computed from the versions the sources name, never guessed; "> X" when they only name the last affected one, and nothing when a range cannot be compared.
- **A weekly check** starts the newest image of 33 programs and compares (`lab/realworld/programs.py`). Its first run found three stale rows.

**Checked and not verified:** section 12 of the note. In short: the lab test and the comparison were run in a cloud session, not yet by CI; no real appliance, no scan from Windows. Reviewed adversarially by two agents; what they found is fixed and listed there.

### The unit and scope tests run in parallel (2026-12-26)

**Why.** The suite took 162 s on four CPUs and used 61 s of CPU; the rest was waiting, one test at a time. On `wsl-lab` the Tests step takes about 173 s, twice per run (Python 3.12 and 3.13).

**What was built.** `pytest -n 8 --dist worksteal` (pytest-xdist) in CI and in the documented commands: 23 s on the same machine. The same 6305 tests are collected, and as many pass (6259) and skip (46) as before.

- **Not in `addopts`.** `tests/integration` starts one Docker lab per module and compares its state before and after, so it must stay in one process.
- **Waiting that tested nothing is gone.** Loopback servers are polled every 10 ms, because `shutdown()` waits for the next poll (`SERVER_POLL_S`). Loopback scans that are not about pacing run with `LOOPBACK_LIMITS`. `test_live_scan_end_to_end` and `test_start_scan_progress_and_report` keep the default limits.
- **CPU that tested nothing is gone.** Encrypted test keys use 16 bcrypt rounds in place of 128. The deeply nested YAML file has a bracket per line; it still ends in the same `RecursionError`.
- **Bounds on time measure CPU time.** The tests that a parser is linear on hostile input used the wall clock, which other processes on the same CPUs stretch. They use `time.process_time()` now. A quadratic version of the LDAP name folding still fails its test.
- **CI's `quality` and `package` run on GitHub's runners again**, unless `CI_RUNNER` names another. They followed `LAB_RUNNER` while the repository was private and out of Actions minutes. On the one WSL runner they queued behind the lab, up to 45 minutes. Only the lab job uses `LAB_RUNNER` now.

**Checked.** Two whole suites at the same time on four CPUs (16 processes) passed. A test that hangs still prints its stack with `faulthandler_timeout` under xdist. Eight processes were faster than 6, 12 and 16 on four CPUs. Not measured: `wsl-lab`, Windows.

### GET requests that change something without saying so (2026-12-27)

**Why.** The research for `docs/web-weaknesses.md` found GET requests that break rule 3 and that the deny list let through. A crawl at level `passive` followed HedgeDoc's `/new` link and left an empty note.

- **Refused now:** `/new` directly below the application's own path, a guest login, and the requests of Jellyfin, ActiveMQ, FreshRSS and n8n that were seen to change something (`DENY_SEQUENCES` and `_changes_by_get` in `web/urls.py`, listed in `docs/web-app-testing.md` section 3.3). It holds for the crawler, the probes, the form submitter, the contained browser, `web-js-libraries` and the redirects `web-product` follows.
- **Not every `new`.** `/users/new` shows an empty form in most applications, and refusing it would cost the forms on it. `/new` right below the base path is rare, and where it exists it often makes something.
- **`wizard` is refused as a whole segment**, like `install`. On Windows, SABnzbd's set-up page stores the installer's language when it is opened (read in its source). The cost: `web-product` no longer reads the version of an SABnzbd that is not set up, because that page held it. It is still named, by its icon.
- **Accepted:** HedgeDoc stores its own help pages on first view.

**Checked.** A passive crawl of HedgeDoc 1.12.3 leaves no empty note, and `/new` is in the audit log as skipped (`deny_list`). Not run: a crawl of TeamCity, Jellyfin, ActiveMQ, FreshRSS or n8n; their paths are unit tests.

### An excluded robots.txt is not requested (2026-12-28)

**Why.** `web.targets[].exclude` lists path prefixes that are never requested. The crawler asks for `/robots.txt` on its own when the target's base path is `/`, and it did so without looking at `exclude`. The default `/sitemap.xml` and the sitemaps named in robots.txt were already held against it. An `exclude` of `/`, which covers everything, still sent that one request.

- **One rule for both.** `Frontier.may_fetch_source` judges robots.txt and the sitemaps with `deny_reason`, as a link is judged. An excluded one is counted and leaves an audit record `web_link_skipped` with the reason `excluded`.
- **The sitemap is still asked for** when only `/robots.txt` is excluded: nothing excludes it.
- The other parts of the web stage that choose an address (the probes, the form submitter, the contained browser) were read again and already use `exclude`.

**Checked.** `tests/scope/test_web_crawl_scope.py`: five `exclude` lists that failed on the old code, and one that leaves robots.txt alone. `sussus scan` with the connect engine against a local web server, old and new code: with `/robots.txt` excluded the server saw one request for it before and none now, with `/` excluded one request before and none now, and without an `exclude` the same requests as before. Not run: the lab. Its web applications exclude other paths.

### Programs that NVD lists under several names (2026-12-27)

**Why.** Sussus looked up one name per web program. RabbitMQ is `vmware:rabbitmq` in 6 CVEs and `broadcom:rabbitmq_server` in 80. CVE-2026-21589 (KEV) names only the Data Center editions of Confluence, Jira and Bitbucket.

- **`WEB_PRODUCT_NAMES`** (`discovery/cpe.py`) lists the names of 18 programs, next to the ones for nginx and others. A match keeps the program's first name, so findings, triage and `diff` see one product. It holds for what Nmap names as well.
- **Only one program with one line of versions.** Nextcloud's old name also covers its phone apps, and Pivotal's RabbitMQ also a Cloud Foundry tile with a CVE for "all versions". Both are left out.
- **A part with its own version** (`Observation.parts`): Pi-hole's core is matched next to its web interface, which finds CVE-2020-8816 (KEV) in 4.3.2.
- **Three versions more:** n8n 3 (Base64 on its start page), RabbitMQ 4 and Alertmanager.

**Checked.** All names exist in a synced database (`test_vulndb_real.py`, run in a cloud session). The newest n8n, RabbitMQ, Alertmanager, Nexus, ownCloud, Roundcube, Traefik, File Browser and pgAdmin get no match under their new names. Still missed: CVE-2023-49103 (KEV), in an ownCloud app whose version ownCloud does not show.

### Checks of one recognised web program each, P3a (2026-12-27)

**Why.** 21 installations of 16 programs were scanned. 17 stood open to a stranger, and the report called 15 of those "most likely not vulnerable". Design and the owner's answers: `docs/web-weaknesses.md`; the rows: `docs/web-weaknesses-rows.md`.

- **A check is a YAML row** in `plugins_builtin/programs/`, run by `plugins/programs.py`. It belongs to the category `web` and runs by default. 33 rows for 24 programs, so 90 checks.
- **`weak` and `safe` are both written down.** An answer that fits neither, or both, is "cannot tell" and a coverage gap. Only a safe answer closes an older finding.
- **A second round after `web-product`**, on the pages it fetched, once per name the program was seen at. At most two more fixed paths, GET or HEAD, each through `request_refusal`; a 401 or 403 stops further ones unless the row says that its path has a login of its own. The limits of `web-product` (60 requests, 30 seconds) cover both rounds.
- **The evidence is Sussus's own words**: which sign fitted, never a piece of the answer. Sonarr's start page holds its API key, Vaultwarden's admin page the SMTP password. `--record-dir` leaves out the answers of such paths (`secret` in the rows and in `recognition/products.py`), and keeps only the status of what other checks fetched on such a port, unless `--record-secrets` is given. Its files are readable by the user only. Without `web-product` nothing tells which pages hold keys, so everything is left out.
- **The name asked is part of the finding's id.** Two programs behind one port differ only by it, and a safe answer from one must not close the finding of the other. Names that show one page share a finding: its id holds the first of them all, `Finding.sites` those that are weak, and `diff` closes it only when every one of them is safe.
- **Store schema 8**, table `web_programs`: the program, the status of its start page and what every check answered, per name. The report's table of programs lists every recognised program with its access.
- **Diff rule "401 on the start page"** for Syncthing before 1.26 (`login_covers_all`; Alertmanager and Mailpit follow in P3b): with a login, every page answers 401, the program is no longer recognised, and the finding would never close. For others a 401 proves nothing: a proxy can guard the pages and leave the API open.
- **A set-up that was never finished is Critical** (the owner's choice), and the text says that a new program holds nothing yet.
- **Programs with a published default password** get a line in the Info finding. Sussus never tries it.
- **`http-security-headers` kept cookies.** Its evidence quoted every header of the answer, so the session cookie of an open Syncthing or Grafana was in the store and the report. `excerpt: headers` in a YAML check now lists header names, and values only of the headers the check asks about, never a cookie's. Older stores keep what they have.
- **A triage decision holds for the names the finding had** (table `triage_sites`). Two servers of one program show the same page and share a finding: accepting the one that is open on purpose hid the other when it opened. `diff` calls a finding with a new name new (`weak_at_new_name`).
- **`http://` from a page over HTTPS is the same service** when name and port fit (`recognition/pages.py`): programs behind a proxy that ends HTTPS answer that way, and their login page was never seen.
- **Reviewed adversarially** in two rounds of four and three reviewers; what they found and what is left: `docs/web-weaknesses.md`, section 14.

### New vulnerabilities without a new scan, P4 (2026-12-27)

**Why.** A scan's report is right on the day of the scan. 34 programs that nobody updated since 27 June had 495 new matches in 23 of them by 26 December, and 15 had entered KEV; a report from June shows none. Design, figures and the owner's answers: `docs/new-cves.md`.

- **`sussus watch`** matches the stored scans of the last 90 days again (`matching/stored.py`, `watch/`), with the matching a scan uses. It sends nothing to a target. `db sync --watch` does it for every engagement after a sync; `watch --install` puts that in Task Scheduler, or prints the line for systemd and cron.
- **The step belongs to each CVE on each thing:** listed, serious, exploited. News is a CVE that appears or moves up. The table `finding_steps` holds what has been told, so scheduled scans and `watch` share it.
- **What a version cannot show is not told as serious:** a distribution's package by its banner, a Windows release, a CVE that needs another component or edition, an update on a machine that installs updates by itself.
- **Store schema 9:** `finding_steps`, `watch_findings` and `watch_runs`, and three columns in `components` that matching needs and the scan threw away. The scan's own findings are never changed.
- **A changed Sussus is not news.** A hash of the matching code is kept per run. When it differs, `db sync --watch` compares with the old data first, and what appears then has a heading of its own.
- **A scan counts until a newer one closes the match**, with the rules of `diff`.
- **The report** shows what came later in a section of its own, and the host's mark counts it, with the date.
- **Ubuntu's file is fetched only when it has changed** (`SyncNotModified` in `net/sync_client.py`): 2 minutes and 7 seconds the first time, 0.9 seconds after.

**Checked.** A store of 45 addresses and the real database: compared with the data it was scanned with, nothing is new; with the data of the next day, 4 to 6 lines, and nothing the second time. A run with one day of NVD, KEV and EPSS took 7 seconds. Not run: the desktop notice and Task Scheduler on Windows, and two syncs of every source a day apart.

### What the review of `sussus watch` changed (2026-12-28)

**Why.** Three reviewers tried to break P4, and one more ran each finding: 45, all real. Before its first use, `watch` was silent about some of what matters most and loud about what does not. The findings that mattered most: `docs/new-cves.md`, section 13.

- **What the scan could read is judged per part** (services, checks, login), not per scan. A scan without a login no longer turns packaged services into news: it uses the package list of the scan beside it.
- **A package list decides only for what the distribution builds and publishes about**, in the same version, and only while the distribution gets updates.
- **Told is told, and nothing is lost.** The notice is written first and the news is stored after it, in one transaction (`store.whole`). When the notice cannot be written, nothing is stored, and the next run tells it.
- **A missing source ends nothing.** An empty NVD table after a rebuilt database used to look like an NVD that had taken back every CVE.
- **A false positive is final**, on a package too, as the owner answered. As built first, a new CVE in the package was told anyway.
- **An unread store, folder or notice file gives exit code 5**, and `--quiet` keeps findings out of the system's log.
- **`schtasks /Create /F`**, also in `schedule install`: without `/F` it asks before it replaces a task, and nobody sees the question.
- **Milestones ("10.1.0-M1") sort between beta and rc.** Tomcat's CVE records start their ranges at one, so Tomcat 10.1.58 was called free of two CVEs that it has, and 10.1.34 had 11 CVEs nobody mentioned. Every version of that form in the CVE data is a milestone.

**Checked.** The stored scan of 45 addresses again, with the data of two days: nothing new the first day, 3 lines the next, none the second time. The names of the programs were compared with 10,500 source packages of Debian, Ubuntu, Alpine and AlmaLinux from a real `db sync`. The printed command lines were read back by a shell. Not run: anything on Windows.

### The review of P3b, P3c and P4 (2026-12-28)

**Why.** Three reviewers tried to break everything built on the branch since P3a, and one more checked each finding: 63, nearly all by running them, and none was rejected. Each is fixed, or is a limit named in the docs. What mattered most is in `docs/web-weaknesses.md`, section 15, and `docs/new-cves.md`, section 13.

- **A login that covers every path closes a finding only by the program's own 401** (`own_401` beside `login_covers_all` in a row). A proxy's 401 on `/` closed the finding of an Alertmanager whose API was still open.
- **`diff` and `watch` go by the port numbers a scan stored.** `top-1000+checks` in two scans can stand for different ports: with another profile, or another version of Sussus. The same words then closed findings on ports nobody had asked. A resume with other checks is refused for the same reason (`check_ports` in `scan_info`).
- **An answer of up to 1 MB is read, and its first 128 KB and last 32 KB are kept** (`MAX_VISIT_BODY`). Superset's page has what tells who the visitor is behind a language file of up to 700 KB. The rows still search 160 KB at most.
- **The limit of two pages stays.** Where three would have told more (a Gitea with a login through GitHub, and OpenID), the answer is "cannot tell". Three pages would need the owner's yes.
- **OpenBao has two rows of its own.** Its 2.0 and 2.1 were called Vault, and had Vault's findings.
- **What the comparison knows and does not tell is stored too** (`decided` in `finding_steps`). Otherwise a CVE that the package list had decided was news the day the list was too old.
- **A resumed scan is compared by what it had read when its findings were computed** (`matched_at` in `scan_info`), each stage of a host by itself.
- **Schedules made before this with the profile `basic` or `infrastructure` must be confirmed again**, since the profile's ports changed. The refusal says how.

**The fixes were checked too**, by three reviewers who ran them: ten findings, one of them serious (a host left out of the comparison during a resume; `docs/new-cves.md`, section 13). That one was also tried with a real scan of two containers: stopped after the ports, compared, resumed, killed during the checks, compared, and resumed to its end. Each new CVE was told once. Three findings were about rows and reading:

- **"Safe" needs the program's own page.** A Gitea older than 1.14 that was never set up counted as set up when a proxy, or another server's 404, answered for its second page.
- **A start page that is slow or never ends is cut, not lost.** Reading up to 1 MB made a camera's endless picture run into the 30-second deadline. After the first 128 KB the rest is waited for five seconds (`enough` in `GuardedHttpClient.request`). Measured on 127.0.0.1 at 25 KB/s: 10 seconds and a page, before that 30 seconds and none.
- **What a cut page does not show is not known to be missing** (`HttpResponse.end_read`, `_may_hold` in `plugins/programs.py`). "Safe" often means that a sign is not there, and the sign may stand after what was read: the answer is "cannot tell".
- **phpMyAdmin with two servers**, the first with HTTP Basic and the second with the login form, is closed and not "cannot tell".

**Lab and weekly job.** The whole lab job passed with everything on this branch on GitHub's runner (52b155f: 33 passed, 4 skipped, pytest 35 minutes), and the weekly job with its 57 images and eight virtual machines (run 52325230004). No lab host shows the rows of P3b and P3c: the weekly job and the recordings do.

**Maven Central answered 429** to GitHub's runner for ten minutes, so the lab did not start. After two refusals the build of the Spring image takes the same files from the mirror that Google hosts (`lab/debug/spring/mirror.xml`). It is not an officially supported product, and only the lab uses it.

### 60 more checks of recognised web programs, P3b and P3c (2026-12-28)

**What.** 40 weaknesses in 29 development, operations and office programs, and 20 where anyone may make an account or read something that can be public on purpose. 93 checks for 54 programs, 150 in all. Rows, recordings and limits: `docs/web-weaknesses-rows.md`; what running them changed: `docs/web-weaknesses.md`, section 15.

- **Registration and public pages are Info** (the owner's choice), so they do not change the mark for the host. TeamCity and File Browser are High: a new account there gets at what others have.
- **Closed must be the program's own word.** A 401 or 403 on one path is a proxy's unless it carries a sign of the program. Alertmanager, Mailpit and Redis Insight have no such sign and therefore no safe answer.
- **Closing the form does not close registration** in Gitea and Forgejo: registration with an OpenID has a setting of its own, which older installers turned on. The row asks for both.
- **Joomla's unfinished set-up is Critical**, not High as in the approved plan: its container images switch off the proof of access, and nothing shows which kind it is.
- **Two more pages for each program and name** is a limit in the engine now (`MAX_ASKED` in `plugins/programs.py`), not only a property of the rows. A page that only a settled part of a condition is about is not asked for.
- **The weekly job** starts 57 images of 56 programs, 36 of them weak as they start.

### NVD gives programs new names (2026-12-27)

**Why.** Under the names Sussus used, nginx had no CVE after February 2025, and MySQL none of the 155 that `oracle:mysql_server` got in a year. NVD had moved them, and Keycloak too. Nothing failed: a name without new CVEs looks like a program without new CVEs. The new names are in `discovery/cpe.py`.

**`lab/realworld/names.py`** looks for the next one every week (job `names` in `realworld.yml`): the newest CVE under a program's names against the newest under names like them, that is the same words, or the same vendor and more words. It fails the job when such a name has gone on for 120 days longer. With the old names it finds all three; with today's, none of 96 programs has moved. A move to a name with other words shows only when NVD has taken every older CVE along; that fails the job too.

### The default scan asks on the ports the checks are for (2026-12-28)

**Why.** The default profile scanned Nmap's 1000 most common TCP ports and ran every check. 31 of the ports the checks are for are not among the thousand: 6379 (Redis), 27017 (MongoDB), 2375 (Docker), 11211 (memcached), 2379 (etcd), 10250 (kubelet), and those of Jellyfin, Sonarr, Radarr, Home Assistant, Plex, Ollama and other home programs. Their checks never ran in a default scan, and the report did not say so. Found while the ports of the checks in P3 were gone through; the lab had not shown it because its scans name their ports.

- **`top-N+checks`** is the N most common ports and every port in `applies_to.ports` of the scan's checks. The profiles `basic` and `infrastructure` use it. `top-1000` and any list given by hand are exactly that, as before. `quick` is still the 100 most common.
- **One Nmap run.** `--top-ports` takes no other ports beside it. Nmap is therefore started once without a target (`list_top_ports`: no packet), says which ports its thousand are, and the sweep gets one list. If it does not say, the thousand are scanned alone and the scan warns.
- **Cost:** 1031 ports for 1000.
- The first scan after the change can show services as new in `diff` that have been there all along.

**Checked.** A Redis without a password on its usual port, Nmap 7.94 as root: no finding with `top-1000`, one Critical with the new default. Not run on a real network.

### A silent SMB server has not refused SMBv1 (2026-12-26)

**Why.** When Nmap's `smb-protocols` prints no dialect list on port 445, `smbv1-enabled` sends one SMBv1 negotiate request itself. Everything except an acceptance then counted as "SMBv1 not accepted", no answer included, and the engine recorded `ran`. A filter that drops the request hid the finding, and the report called the check done.

Nmap's list has the same hole. The script leaves a dialect out when the server refused it and also when the server never answered, so a filter that drops only SMBv1 gives the same list as a server without SMBv1. The check took such a list as "not accepted" without asking.

**When the check asks.** On port 445 it now sends its own request whenever Nmap's output does not show SMBv1, with or without a dialect list (the owner's choice, 2026-12-26). That is one more connection to each such host, with the request that `smb-ms17-010` already sends there. A list that shows SMBv1 is evidence enough and gets no request.

**What counts as an answer.** "No finding" now means that the server said no to that request. Two answers do:

- a refusal: a negotiate response with dialect index 0xFFFF, or an SMB2 message;
- a connection that the server ended without an answer, by an orderly close or a reset.

Everything else raises `NoResult` with the reason: silence for 10 seconds, an answer that stops halfway, an SMB error status, a dialect that was not offered, and bytes that are not SMB. The request itself is unchanged.

**A reset counts as a closed connection.** [MS-SMB2] 3.3.5.3.2 says that a server without SMB1 "MUST disconnect the connection [...] without sending a response", and Microsoft's "SMB is Dead, Long Live SMB!" shows Windows doing it with a TCP reset (both read 2026-12-26). Before, a reset was `no_result`, so the answer of the servers the rule is about did not count. A reset after the answer has begun is still `no_result`.

**Telling silence from a closed connection.** `read`, `read_exactly` and `read_until` return the same short answer for both. They still do, so the other checks are untouched, but the session now has `timed_out`: whether the last read stopped because its time ran out. A recording keeps it on the step (`"timed_out": true`) only when it is set, so older recordings stay valid; in those, silence replays as a closed connection. Replay raises a recorded `ConnectionResetError` as one, as the live session does. `rdp-no-nla` does not need the difference: it treats both as `no_result`.

**`smb-ms17-010`** opens with the same request and had the same fault, with a worse effect: its `ran` also takes the `windows-kev` guesses for MS17-010 off the host (`DIRECT_TESTS` in `matching/windows.py`), so a filter that drops SMBv1 made an unpatched Windows look tested. It now judges the reply to that first request by the same rules. A server without SMBv1 that resets the connection was `no_result` and is now `ran`, which removes the guesses there, as it should. The steps after the first reply are unchanged; they already gave `no_result`. Built-in checks do not share code, so the rules are written out in both files, and the same tests run against both.

**Port 139.** `smbv1-enabled` has no request of its own there (it would need a NetBIOS session first), so a list without SMBv1 is `no_result` and the engine goes on to 445. Before, 139 came first and settled the matter for the whole host, so 445 was never asked.

**A per-host check that answers on a later port.** The engine recorded "answered for the host on port N" only on the ports after N; a port before it that could not tell stayed a coverage gap. With the change above, every Windows host with both ports open would have had one. An answer now stands for the host's earlier ports too: the `no_result` becomes `ran` with the same detail, and its note goes away. A plugin error stays. This holds for `smb-signing-not-required` as well, the only other per-host check with more than one port.

**Known limits.**

- A host with only port 139 open, or scanned without 445, gets a coverage gap when Nmap does not list SMBv1.
- A filter that resets the connection, or closes it, looks like a server without SMBv1. For `smb-ms17-010` that also removes the guesses.
- An answer of one to three bytes followed by a reset counts as a reset without an answer, in both checks: `read_exactly` loses what it had read when the connection is reset. A reset after the 4-byte length is `no_result`, and `smb-ms17-010` says so in words, because its reason ends up in the evidence of the guesses. (Since 2026-12-27 `read_exactly` keeps what arrived before a reset: one to three bytes are "not an SMB message", and a longer cut answer "stopped after 36 of 69 bytes".)

**Checked.** `tests/unit/test_smbv1_answers.py`: servers on 127.0.0.1 that are silent, close, reset, refuse, accept and send garbage, each with both checks, through the check engine and then replayed from the recording. The tests for silence and unreadable answers, and those for a reset, fail on the old checks. `sussus scan` with Nmap 7.94, old and new code, between two network namespaces:

| Port 445 of the target | Old | New |
|---|---|---|
| Samba 4.19.5, SMBv1 on | found | found |
| Samba 4.19.5, SMBv1 off | `ran` | `ran` |
| Never answers | `ran` | `no_result` |
| Samba 4.19.5, SMBv1 on, scanner outside its `hosts allow` | `ran` | `no_result` |
| Resets after the request | `no_result` | `ran` |
| Closes after the request | `ran` | `ran` |
| Samba 4.19.5, SMBv1 on, behind a filter that drops only SMBv1 | `ran` | `no_result` |

The fourth row is a server that refuses the scanner's address with a NetBIOS message and never looks at the request. A second run had ports 139 and 445 open on each target:

| Target | 139 old | 445 old | 139 new | 445 new |
|---|---|---|---|---|
| Samba, SMBv1 off | `ran` | `ran` (answered on 139) | `ran` (answered on 445) | `ran` |
| Samba, SMBv1 on, behind the filter | `ran` | `ran` (answered on 139) | `no_result` | `no_result` |
| Samba, SMBv1 off, only 139 open | `ran` | | `no_result` | |

The report lists the last two as coverage gaps and the first as none.

A third run had `smb-ms17-010` and the Windows data of the lab test (`_windows_vulndb`):

| Target | `smb-ms17-010` old | New |
|---|---|---|
| The lab's SYNTHETIC unpatched Windows | found | found |
| The same behind a filter that drops only SMBv1 | `ran`, both MS17-010 guesses removed | `no_result`, both kept with the reason |
| Samba, SMBv1 on, scanner outside its `hosts allow` | `ran` | `no_result` |
| Samba, SMBv1 off | `ran` | `ran` |

The lab job passed on `wsl-lab` (75de5e9: 30 passed, 4 skipped), but none of its hosts is silent. Not verified: a Windows host.

### Windows hosts over SSH: missing updates, .NET Framework, outdated OpenSSH (2026-12-26)

**Why.** Phase W2 of `docs/ssh-windows.md`. The network gives a guess per exploited CVE that names the Windows release (109 for Server 2022); the update revision and the list of update packages, which W1 reads, answer nearly all of them.

**Decided.**

- **Source `msrc`**: Microsoft's own monthly documents, the 132 for Windows, read whole (371 MB the first time, afterwards only the documents whose date in Microsoft's list has moved). The Linux documents are left out. One row per CVE, release, processor and update goes into `windows_fix` (schema 4).
- **The rule is `matching/windows_update.py`**, and it answers `fixed`, `missing` or `undecided` with a reason. A hotpatched host is judged by its baseline and its hotpatch. An update that Microsoft ships beside the monthly one is never called installed, because how it looks in the package list is not known.
- **One finding per host for Windows and one for .NET Framework**, with the exploited CVEs in the id: another exploited CVE makes another finding, so an accepted risk does not hide it. The CVEs are stored exploited ones first, then by EPSS, and the HTML report cuts the list.
- **`windows-openssh-outdated` needs no login.** A server name below 9.5 is Windows' server without an update since October 2024, or an old build from GitHub. The connect engine now calls the product "OpenSSH for Windows", so it is no longer matched against the OpenSSH project's version ranges.
- **A login answers the network's guesses**, but only when both can be one machine, and never for the five CVEs where Microsoft asks for more than the update. A direct test that disagrees with the login keeps its finding, and the finding says so.
- **Extended Security Updates** show in the build: a host with a monthly update from after the end of support has them.
- **A diff closes these findings only when the newer scan judged the same question**, and says "replaced" when another finding of the same kind took over. A scheduled scan reports a failed login as a problem.
- **What a login could not tell counts in the host's assessment** (`matching/windows_gaps.py`). A login removes the network's guesses, so a host whose updates were not judged would otherwise look clean. This takes the place of phase W1's `windows_updates`, and Coverage gaps names the host too; `windows_inventory` stays for a login that did not read everything.

**Reviewed adversarially** (four reviewers, each checked by another who had to reproduce every finding; all but one held). The faults that gave a wrong answer, all fixed:

- A client product without a processor in its name, a .NET name without one (Microsoft writes some so since August 2026) and a build with an odd ending were dropped without a word, so a missing fix was not seen. The reader now reads them, and `db sync` counts the rows whose product looks like a Windows release but is spelled in a way it does not know.
- An update that has no build in one row and one in another gave "missing" on a host that had it. The build is now taken from the release's other rows with the same KB, when they agree.
- A host without a readable package list, or with a release Sussus does not know, was called "most likely not vulnerable". The gaps above came of that.
- The build cannot show that an OpenSSH server for Windows is updated (a feature added later starts at its first version), so a guess about it is never "fixed" by the build alone.
- With two .NET Framework updates in the list and a restart pending, the older one was judged and a fixed CVE called missing; it is undecided now.
- In a diff, a guess could close as "replaced" without any finding that names the CVE, and a scan with older Microsoft data could close a finding. A resumed scan dropped findings before the new ones were saved.
- A shrunken list or document from Microsoft could empty the table. Both are refused, and the stored rows stay. A single document that disappears from the list is kept.

**Reviewed a second time**, the fixes above and the rule, three reviewers and a verifier each: 24 of 25 findings held. The ones that gave a wrong answer, all fixed:

- A hotpatched host newer than the data was judged by the update its image was made with, which stays in the package list: 628 false "missing". Its baseline is now "not known".
- One separate update (KB5123607) is called a hotpatch in Microsoft's rows, so an up-to-date Windows 11 host of August 2026 lacked it for good.
- On Server 2016 the .NET Framework fixes that come with Windows itself were in no finding, CVE-2026-142748 among them, though the report said that Windows' update covers them.
- A hotpatched host just after a new baseline was said to have an older month than it had.
- A scheduled scan called old findings new when a login broke off after the build was read, and a scan resumed against an older database lost findings.

One was a fault in Microsoft's rows (May 2026, two releases), and is documented instead: the fix that was proposed would have given a false "fixed" elsewhere. One was not taken: refusing a document that renames a release would keep every other release's new months out too.

**Reviewed a third time**, the fixes of the second review, in the same way: all 16 findings held. The ones that gave a wrong answer, all fixed:

- A hotpatched host of late 2025 was put on the month's extra update for WSUS, which it had not installed, so the exploited CVE-2025-59287 counted as fixed.
- When a login read less than the one before, the finding's id lost a CVE, and the diff and the schedule's notice called an old finding new. A finding that disappeared and came back was not told, though every login could see it.
- On Server 2016 a login that did not read the version of .NET Framework was said to have checked all of Windows' updates, and an update to .NET Framework 4.8 closed the finding without a word about the .NET flaw in it.
- A host without a login lost its OpenSSH flaws when a scan was matched again with older data.

**Reviewed a fourth time**, the fixes of the third review, two reviewers and a verifier each: 10 of 11 findings held. Fixed:

- The first fault above was only half gone: a hotpatched host that had downloaded the extra update for WSUS still counted CVE-2025-59287 as fixed. Microsoft says that a host which installs that update gets no hotpatches until the next baseline, so it is never the baseline of one.
- Server 2025 on its first two hotpatches (November and December 2024) was told that the hotpatch's own CVEs are missing, because the rows know no baseline before them. They are undecided now.
- When the login broke off before `win-restart`, a .NET Framework update that waits for a restart counted as installed.
- **The notice of a scheduled scan** compared with the last login through a rule of its own, which knew Windows only. A Linux login that broke off for one night made all the host's old findings look new, and an update rolled back after an incomplete login was not told. It now asks the diff's rules backwards, and compares builds first.
- Rarer cases of old findings told as new: Extended Security Updates that a broken-off login did not see, older data or no catalogue from CISA for one night, and a GitHub build of OpenSSH after CISA adds a flaw of Windows' own server. (The fifth review found that these were not all of them.)

One is a gap in Microsoft's rows (the hotpatch of February 2024) and is documented: naming it in the code would leave the same 40 CVEs open on hosts that have the fix. One was not taken: judging a server's OpenSSH anew with older data would lose its newest flaws.

**Reviewed a fifth time**, the fixes of the fourth review, one reviewer and a verifier: all five findings held. The first three had one cause: the notice of a scheduled scan did not remember what it had left out.

- Support that ended on a night when the login failed was never told: that night the finding was left out, and the next night it was no longer new. The same with Extended Security Updates that a host lost. A run now stores what it held back (`held_back` in its `scan_info`), and a finding that was held back does not count as known.
- A flaw of Windows' own OpenSSH server that CISA adds on such a night was never told either, because the finding's id named the exploited flaws of the whole database. It names the finding's own now, and a finding that names fewer of them is the same finding.
- One night with poorer data still made old findings look new when the finding was there that night too: older data from Microsoft, an OpenSSH server without CISA's catalogue, and an unchanged .NET Framework on a host whose Windows was updated.
- A test of the fourth review's fix could not fail.
- Older than this phase: `os-eol` of a Linux host closed as fixed when the database had no dates for the release. It is "not re-tested" now.

The reviewer's and the verifier's random sequences of nights (whole, broken-off and failed logins, hosts away, older or missing data; about 2,500 of them after the fixes) lose no finding any more. A new finding can still be told twice: when it appears on a night with poorer data, and again when more exploited flaws are known.

**Reviewed a sixth time**, the fixes of the fifth review, one reviewer and a verifier: all four findings held, two of them made by those fixes. All are about the notice of a scheduled scan:

- An old OpenSSH server for Windows that came back after its port had been closed was not told. A run that found the port closed now shows that the server was gone.
- The notice kept every earlier run in memory (878 MB for ten hosts and 90 nights). It reads one at a time now (112 MB).
- Older than this phase: what a run found that was killed before its notice (a restart at night, a full disk) was never told, because the next run compared with it. Only a run whose notice was made counts as the previous one now.
- No test saw a scheduled run tell a finding, or store what it held back. Three live tests do.

A last reader of these fixes found two smaller faults, both reproduced: a run that died was mentioned nowhere, and when the first run of a schedule died, the next one had nothing to compare with and did not say so. The notice now counts the runs that did not finish and says when the run it compares with started, and a run that fails with an error leaves a notice itself.

**Merged with main's coverage gaps** (the entries above on a missing SSH login and unfinished checks), and that merge reviewed:

- The notice of a scheduled scan had a rule of its own for logins, from the stored records only. A host without a record, a listed name that no host has and a Linux login that read half the package list were gaps in the report and not in the notice, while their findings were held back. It takes them from the report's own rule now (`scan_ssh_gaps`), and unfinished checks and web applications from `scan_stage_gaps`.
- An OpenSSH server for Windows below 9.5 looked better than a newer one when the scan had no vulnerability database: its finding is only made with one, and no gap said so.

**Merged with the resume after DNS has changed and the silent SMB servers** (the entries above of those names), and that merge reviewed by three reviewers, with a verifier for the findings of each: all seven findings held. Fixed:

- A scheduled scan held back a host's guesses for ever, without a word, when no login was due at the host any more: its name led to another address, or the engagement no longer listed it. A finding is now held back only where the scan was to log in (`_login_due` in `service/schedule.py`). Elsewhere it is news, told once.
- A guess that a clean direct test had removed left no trace of the login's answer. On a night when the test got no answer and the login failed, a fixed flaw was then told as new. The answer is recorded now, except for a flaw that the direct test found.
- Older than this phase: a diff said "the check ran and no longer reports the finding" of an MS17-010 guess when the direct test had just confirmed the flaw. It says "replaced" now.
- The live tests of scheduled scans gave their port back to the system between two servers, so another test process could take it.
- Three statements in the documents. One said that the rule had been tested on Windows 11 23H2 and 26H1 and Windows 10 LTSC. It had not, and has been now (below).

Those fixes reviewed again, by two reviewers and two verifiers: all nine findings held, five of them inexact statements in the documents. Fixed:

- A finding was still held back for ever when the name now led to a host that was down, or to an address out of scope. Only a name that DNS gave no answer for can still lead where it did.
- The login's answer beside a clean direct test was lost when the scan had been stopped between the two and resumed. Which guesses the direct tests removed is stored now (`tested_guesses` in `scan_info`).
- With a restart pending, the advice for an old OpenSSH server said that a newer package was installed. The package list cannot show that. The advice names the updates first and adds that one of them may be waiting for the restart.
- Three conditions could be removed without a failing test.

**Merged with `sussus watch`** (2026-12-28; the entries on P4 above). Main had moved all matching of a stored scan into `matching/stored.py`, which a scan's end and `watch` share. The Windows matching went with it, so `watch` tells of updates that came out after a scan. What the merge decided:

- **An update from after the login is only listed**, also against an exploited flaw, and counts in the host's assessment as possible (`Doubt.LATER_UPDATE`). The owner approved for P4 that Windows is only listed, because a PC that updates itself would give a notice about once a month. A flaw that the scan had named, or an update that was out before the login, is told like any other.
- **What was told is remembered by host and check** for the three findings whose ids name the exploited flaws (`thing` in `watch/steps.py`). By id, one more exploited flaw would have made all the host's missing updates news, in `watch` and in the schedule's notice, and have counted them twice in the assessment.
- **A guess that a login answered stays answered in `watch` too**, also when a newer scan did not log in: by the diff's own rule (`held_back`). Data that is older than the scan's, or that lacks Microsoft's, takes nothing back.
- **A login from before the first Extended Security Updates came out does not show that a host lacks them**, when its scan is matched again later (`read` in `has_esu`).
- **The schedule's notice uses both rules.** First what is held back is left out, in every form. Of the rest, what `watch` told since the last run that could judge the finding is not told again, unless it is worse now. A run that died before its notice, and what a run held back, do not count as told.

**The merge reviewed** (2026-12-28 and 29) by six readers, two of them from the session that built `watch`, with every finding run on the merge and on both parents. What mattered most, and what was decided:

- **The report said "most likely not vulnerable" of a host that lacked updates** when the disk was full, or the process was killed, between the host's record and its findings. What matching stores is one transaction now (`EngagementStore.whole`).
- **An update belongs to its own month, not to that of the document that names the flaw** (`ReleaseData.came_in`). October 2026's document names CVE-2026-111497, which only November's update fixes: it was told as exploited to hosts that updated themselves. December's names two flaws that November's update had fixed: they were only listed for hosts that had lacked it for weeks. In Microsoft's data since 2025, 482 pairs of a flaw and a release are of the first kind and 2,382 of the second. The day of an update beside the monthly one is in no data. That one still counts as later than the login when the host had the month's own: a KEV entry before the login does not show that the update was out, since such updates come against flaws that are exploited already.
- **The OpenSSH server for Windows was told again** by the schedule each time a login failed or worked again, and `watch` was silent when one of its flaws was exploited after a failed login. The server's finding from the last login that could tell stands now, also when it says that the server is a build from GitHub, without known flaws. The finding without flaws is no news once they were named (`told_step`).
- **Flaws that one night did not name were told again**, after a login that did not read .NET Framework for example. For a host with the same build, all that was told since it got that build counts.
- **The host's assessment** weighs the flaws whose update came after the login apart from the others (`Found.sure`), and counts what `watch` found on a Windows host once.
- **A login of a resumed scan** answers the guesses of a newer scan too.
- **A weakness at one more name of the host, a package rated Low, and support that has ended** were lost or told twice in the schedule's notice.
- **A decision on one of the three Windows findings ends when another flaw is exploited**, a false positive too. That follows from the id, as the owner chose for W2, and `docs/new-cves.md` says so now.

**Merged with the gap for packages that were compared with nothing** (the entry of that name above). It stays a gap of Linux hosts: what a login to a Windows host left unjudged is `matching/windows_gaps.py`, so the reason `windows_updates` is gone. A scheduled scan does not name such a host in its notice. Nothing went wrong that night, and a host whose distribution no source covers would have given a notice every night. The same goes for a host without a package database that Sussus knows, such as Arch.

**The fixes reviewed** (2026-12-29) by three readers, with every finding run by another one on the code before and after. Seventeen held, and two of them mattered:

- **A run without a database hid a flaw that had entered KEV.** Its findings have no steps, and the next run took everything as told. The next run now compares with the last one before it that kept its steps. A finding that was new in the run without a database is told as exploited by the next one, because that run could not know it.
  The first version of this fix told an accepted risk as exploited again after such a night. A run without a database, or whose comparison failed, had also always been taken as proof that matches by version were gone, so the next run told every one as new. It now says nothing about findings that only the database makes (`_standing`). A scan of another host does not say that a finding was gone either (`last_that_kept`).
- **A login that could not name the flaws of an OpenSSH server for Windows silenced them in `watch`**: a login to another port of the host, or one that did not read whether it is a server or a client. A finding without flaws now stands only for the login's own port, and only when the login shows a build from GitHub.

The others: a flaw is news again when the host lacks it again after a newer build, .NET Framework or OpenSSH server; a new flaw that the network names of a server from GitHub is held back also when the finding is known; another host key ends what the old login said of the server; an ordinary host's update is not dated by a hotpatch, and an update that two months name as often is of the later one; a High flaw stays sure when NVD is missing; `diff` finds when `watch` told of an update also when the login did not read the package list. A report and a diff read one state of the store (`EngagementStore.snapshot`): they could take a host's record from before the matching and its findings from after it.

Checked with random nights and random `watch` runs on the old and the new code: the only differences were fewer repeats and the news that had been lost. In 110 random sequences where a quarter of the runs had no database, the notices told 362 things instead of 577, and nothing was lost.

**Merged with "No answer is not nothing found"** (2026-12-29; the entries below). Both sides had new rules for `diff`. Where they met:

- **A guess that a direct test confirmed** is "not re-tested" with `found_directly`, as `main` has it. This entry had closed it as `replaced`.
- **A database that lacks a source, or has an older copy of it,** closes nothing that rests on it. `windows-openssh-outdated` rests on none: the server's own version makes the finding, and Microsoft's data only names its flaws. (The merge first said `msrc` there, so a server that had been updated was "not re-tested". Three readers of the merge found it.) The findings about missing updates keep their own rule, which goes by Microsoft's month. The rule is left out where a scheduled run looks back (`shown_gone`): the data of an earlier scan is always older.
- **A certificate finding for another name** has the id of the old one. The schedule's notice compares findings by id, so it would have left the new one out (`says_again`).

Left as they are: a flaw that enters KEV on a night without a login is told from the network although the last login's build has the fix (`docs/scheduled-scans.md`), and a database that has lost one of Microsoft's months can tell a flaw of the OpenSSH server once more.

The tests are `tests/unit/test_watch_windows.py`. Nothing of the merge was run on a real Windows host.

**Run.** A real sync of `msrc` with the reviewed code took 101 s and gave 157,440 rows; a second one read only the list (0.4 s). The rule, run over the synced rows, was compared with Microsoft's release calendars: 4,549,933 answers for eight releases, none wrong, and 6,681,643 for Windows 11 23H2 and 26H1 and Windows 10 LTSC 2016, 2019 and 2021, none wrong (ordinary updates; 7,395 more are undecided, and 5,793 were left out: `docs/data-sources.md`). Two of the first differ from the first version of the rule, both the separate update KB5123607 above. Every hotpatch since January 2026 was also replayed on its own baseline with an old package left in the list, against the whole data and against data cut at nine months: 288 hosts, no false "missing" and no false "fixed". It went through a cloud session's proxy, with a transport made for that run: `sussus db sync` itself uses no proxy.

**On Windows** (2026-12-27, GitHub's Server 2022, Server 2025 and Windows 11 25H2 on ARM64; the account made with the guide's own blocks): `sussus db sync --source msrc,eol,kev,epss` took 89 to 91 s, and a second one read only the list. The first login on each machine took 12 to 17 s, because Windows creates the account's profile then; each scan's login ran its eight commands in under half a second. Sussus found no missing update of Windows or .NET Framework. Microsoft's update agent agreed: nothing to offer on Server 2025, only Defender's own updates on Windows 11. On Server 2022 it offered the month's update again, because the OpenSSH server had been added after it, and there Sussus reported `windows-openssh-outdated`. After that update was installed with the server running, `sshd.exe` was still 8.1.0.1, a restart was pending, and the finding rightly stayed. Its advice said to restart the service, and now says to restart the host. **Not run:** a real host that lacks updates (all three machines were up to date), a hotpatched host, a domain member, a real login on Windows 10, Server 2016 or Server 2019, and the guesses' answers on a real machine (the CVE sources were not synced there).

### A silent RDP server is no proof of NLA (2026-12-26)

**Why.** `rdp-no-nla` returned "no finding" for every answer it did not understand: no script output, a table without protocols, a closed connection, bytes that are not an X.224 confirm, every failure code except 2 (standard RDP security only, a finding). The engine records that as `ran`. The coverage section then showed no gap, and `matching.windows` wrote "RDP requires NLA (rdp-no-nla ran and found it enforced)" on the BlueKeep guess (CVE-2019-0708). Reproduced with real scans of stand-in servers on loopback: one that closes the connection, one that never answers, one that sends an SSH banner and one that refuses every protocol were all said to require NLA.

**The check.** "No finding" now means that the answer showed NLA. Two answers do:

- the table of Nmap's `rdp-enum-encryption` has `CredSSP (NLA): SUCCESS` and neither `Native RDP` nor `SSL`;
- the check's own request, which offers only TLS, is refused with failure code 5, HYBRID_REQUIRED_BY_SERVER.

Everything else raises `NoResult` with the reason. What counts as a finding is unchanged, and so is what the check sends.

**The failure codes** were read in MS-RDPBCGR 2.2.1.2.2 (2026-12-26). Only code 5 asks for CredSSP. The task also named "HYBRID_REQUIRED with early user auth", but there is no such failure code: early user authorisation exists only as a protocol to request or select (PROTOCOL_HYBRID_EX). The nearest name is code 6, SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER, which asks for TLS with a client certificate. Code 7 asks for Entra ID. Neither is CredSSP, so both are `no_result`.

**The BlueKeep guess.** A run that could not tell, failed or did not run gives "Whether RDP requires NLA is unknown", with the reason, as the Print Spooler rule does. Before, a check that did not run (no Nmap) added nothing. The check runs per port and the guess is about the host, so such a run on one port also outweighs NLA seen on another. A port found to accept connections without NLA still decides.

**Effect.** Hosts whose RDP answers cannot be read get a coverage gap, so they are at least "somewhat vulnerable". A scan made before this change keeps its `ran` records and its notes; only a new scan corrects them.

**Known limits.**

- Nmap 7.94 prints nothing when the server refuses every protocol, so the reason is then only "rdp-enum-encryption printed nothing". The check does not send its own request in that case, as before.
- A missing row in the table is read as a refusal. That holds for the script of Nmap 7.94, which ends with an error text when a request gets no readable answer. Other versions were not read.

**Checked.** Unit tests, with three new recordings of the stand-ins; the new tests fail on the old code. `sussus scan` with Nmap 7.94, old and new code against the same six stand-ins (the lab's Windows 6.1.7601 replay on port 445 gave the BlueKeep guess): the four above went from `ran` to `no_result`, each with its reason in the report's Coverage gaps and in the note, while the one that requires NLA and the one that accepts TLS came out as before. The three RDP lab hosts (.102-.104), built from the lab's Dockerfiles in a scratch network and scanned from the host: both xrdp servers are found, and FreeRDP with NLA only is `ran` without a finding. The lab job passed on GitHub's runner (25808f3, 2026-12-27: 30 passed, 4 skipped, pytest 29 minutes). It requires the findings on .102 and .103 and none on .104, but it does not look at the status of the check, and no RDP host in the lab is silent. Not verified: a Windows host.

### No answer is not "nothing found" (2026-12-27)

**Why.** A check that returns nothing is recorded as `ran`, which means "looked, not there". The assessment reads it that way, and `sussus diff` closes an earlier finding on it. On 2026-12-26 this was fixed for RDP, SMBv1 and MS17-010, one check at a time. All 56 checks were then run against stand-ins that never give a usable answer: 16 more recorded `ran` for silence, and all 29 checks that use HTTP did so for a 429, 502, 503 or 504. Reproduced with `sussus scan` against real servers in a network namespace: Redis and vsftpd stopped with SIGSTOP and nginx answering 503 gave "Closed (5)" in the diff, an open Redis (critical) and an exposed Git repository (high) among them. Nothing had been fixed.

**The rule.** `[]` is for an answer that says no: a refusal, or another protocol. Everything else is `no_result` with the reason. Three things in the plugin API carry it:

- **`Plugin.no_answer`** raises `NoResult`. On a port where Nmap recognised another service by its answer it returns `[]` instead: the check came by the port number alone (HTTP on 6379), and a gap there would be noise.
- **`NoResult` takes observations.** What a check found before it had to stop becomes a finding, and the check is still a gap for the rest. The five checks that ask for several paths lost what they had found when a later path was not answered.
- **429, 502, 503 and 504** come from a rate limit, a proxy or a server in maintenance. The engine records the check as `no_result` when one of its requests got such an answer, so new checks and YAML checks follow without doing anything. A 500 is the application's own answer and still counts. This ends the exception that a 503 on the start page closed the matches of `web-js-libraries`.

**What counts as an answer, per check.**

- **Redis:** the known refusals. A TLS alert, "max number of clients" and a renamed `INFO` are gaps.
- **Memcached:** with `-S` (SASL, which the check's own remediation recommends) or `-B binary` a server says nothing to the text protocol. Silence is now followed by the same read-only question in the binary protocol. "Auth failure." is the refusal, and an open binary-only server, which was never found before, is a finding.
- **MongoDB:** code 13 (Unauthorized) is the refusal. A secondary answers 13435 to a client that did not say it may read there, so the check asks once more with `$readPreference: secondaryPreferred`. Before, an open secondary was never found.
- **FTP:** a 5xx to the login, unless the text asks for TLS or says that the server is full (ProFTPD's `MaxClients` uses 530). Any other answer but 230, and a login reply that never came, is a gap. A login reply that comes only after `QUIT` was sent is read as the login reply.
- **VNC, rsync, SSH, DNS:** half a greeting or none, "Exceeded MaxStartups" and an unreadable DNS message are gaps. Unbound refuses a client with a bare header, without the question; that is a refusal.
- **Telnet:** silence is a gap. So is a greeting without option negotiation from a server that Nmap knew as Telnet by that greeting ("Another telnet session is in progress"). Negotiation after some text now counts there too.
- **TLS versions and ciphers:** an alert is a refusal. A closed or reset connection is one only on a port that speaks TLS, shown by another answer or by one ordinary handshake that is made only then. Two alerts may be about the host name (`unrecognized_name`, `internal_error`) and need the same handshake. A warning alert is skipped, as a TLS client does: OpenSSL can send one about the name and then complete the handshake, and TLS 1.0 was missed behind it. Silence is a gap. One silent probe now costs the check its `ran`; the findings of the others stay.
- **NFS:** Nmap's script prints nothing both without NFS and when mountd hangs. The check then asks rpcbind for its list of programs, as the script itself does first. No mountd in the list is an answer, so a host that only runs rpcbind gets no gap. The check no longer applies to mountd's own port: the script crashes there (Nmap 7.94) and never gave a result.
- **A reset after some data:** what came before it is the answer (`net/session.py`). Redis in protected mode writes `-DENIED` and closes with the command unread, so its refusal was lost about every other time.
- **YAML checks:** a TCP check that read nothing is a gap.

**The contract.** `tests/unit/test_plugins_silence.py` runs every built-in check, on every service name and port it applies to, against a service that is silent, closes or resets, and every HTTP check against the four statuses. A check that is added later fails there until it tells the two apart. `rdp-no-nla` was an expected failure there until the entry above was merged. For `smbv1-enabled` and `smb-ms17-010` a closed connection is the answer "no" (the entry above), so only silence is tried on them.

**Effect.** More gaps, all of them questions that got no answer. A host with one is at least "somewhat vulnerable". A web port that always answers 503 (a load balancer without a backend) gets a gap for each web check. A scan made before this change keeps its `ran` records.

**Known limits.**

- `dns-zone-transfer` and `tls-cert-hostname-mismatch` need a name in scope. Without one they sent nothing and still recorded `ran`; the next entry fixes this.
- A mountd behind a filter and one that hangs look the same, so both are gaps.
- A telnet server that only ever sends text gets a gap in every scan.
- `https-hsts-missing` judges the page it gets, a 401 or 404 included. nginx leaves the header out of those unless `add_header` says `always`.

**Checked.** Unit and scope tests. The two scans above, repeated: the healthy host has the same nine findings and no gap in its 27 check runs, and after the servers hang the diff says "Closed: 0, Not re-tested: 9". Old and new code against real servers, through the engine: vsftpd (full, TLS only, anonymous off), Redis (password, TLS, full, `INFO` renamed), Memcached (password, SASL, full, binary only), a MongoDB 7.0 replica set, Unbound, rpcbind with and without mountd, and for TLS nginx (TLS 1.3 only, 1.2 and 1.3, client certificates, unknown names rejected), Go, Java, Node and OpenSSL. Every healthy or refusing server gives the same result as before, or the one described above. 63 of the lab's hosts (.10-.114 and LDAP), built from the lab's files in a scratch network and scanned with both versions: the same 612 check runs with the same status and detail, and the same 133 findings. Not verified: the lab job itself, the lab's other families, Windows servers.

**Reviewed** by a second reader, who ran the change against stand-ins and real servers. Ten findings, each reproduced and fixed. Four were new: Unbound's refusal, mountd's own port and Memcached with SASL gave gaps on healthy servers, and MongoDB's error code went unfiltered into the reason, so a server could write control characters to the operator's terminal (`NoResult` now removes them for every check). Six were older cases of the same fault: the warning alert, telnet greetings, ProFTPD's 530, the lost data before a reset, `web-js-libraries` and YAML checks.

### A check without a name to ask about did not run (2026-12-27)

**Why.** `dns-zone-transfer` asks for the zone that the host's name lies in, and `tls-cert-hostname-mismatch` compares the certificate with that name. Two things made the diff close findings that were still open, both seen with BIND and nginx:

- **No name in scope.** Both checks sent nothing and recorded `ran`. A scan of the same host by address alone "closed" an open zone transfer.
- **Another name.** Both ask about the first of the host's names, which is the one listed last in `scope.include`. Adding a name for the same address changed the question, so the finding about the old name was "closed" by an answer about the new one.

**What was built.**

- **`NotRun`** in the plugin API, for a check that lacks something on Sussus's side. It is raised before anything is sent. The engine records `not_run` with the reason, as it does for "needs Nmap". Nothing was sent, so it does not count as a check that ran, nor for or against the port being silent.
- **`name_not_checked`** in the diff, for these two checks (since the next entry, for every check whose answer depends on the name): a finding is closed only when the newer scan asked about the same name. The name comes from the host's names and the scan's `resolved_names`, which are stored already. The rule also covers scans made before this change, which recorded `ran` without a name.

**`not_run`, not `no_result`.** The report lists both under Coverage gaps, and the diff closes nothing on either. The difference is the assessment: `no_result` makes a host at least "somewhat vulnerable". Most scans list addresses only, and there every TLS port would do that because of how the scope is written, not because of the host.

**Effect.** In a scan by address, Coverage gaps has one row per check with the TLS and DNS ports it did not run on, and the count in the summary includes them. No line per port is written to the terminal.

**Known limits.**

- Only the first name is checked, also when the host has several.
- `ns1.example.org` and `ns2.example.org` lead to the same zone. When the scope goes from one to the other, a zone transfer that was fixed is "not re-tested" and not "closed".

**Checked.** Unit and scope tests, and BIND and nginx on 127.0.0.1 with and without a name in scope. The review of this change is the next entry.

### More checks that called something else a no (2026-12-27)

**Why.** The two entries above end the cases where silence was read as "not there". A review then looked for the rest of the family: a check, or `diff`, that gets an answer, but to another question than the finding asks. Several agents searched, and others tried to reproduce every hit against real servers (BIND, Redis, nginx, PHP, Go, Node, OpenSSH, Chromium). What they reproduced is fixed here, apart from the three at the end.

**Checks that now see more.**

| Check | Before | Now |
|---|---|---|
| `dns-zone-transfer` | stopped after the first open zone, so the second one looked closed | asks for the parent zone and the name itself; one finding for each |
| `dns-open-resolver` | NXDOMAIN for the test name was a no | NXDOMAIN with recursion offered is an answer from a resolver |
| `redis-no-auth` | `-NOPERM` was a no | `no_result`: an ACL that closes `INFO` may leave the rest open |
| `kubernetes-anonymous-access`, `jenkins-anonymous-read` | a list longer than the read limit did not parse, and was a no | read as far as it goes |
| `vnc-no-auth` | only the security type "None" | also VeNCrypt's types without a password (`TLSNone`, `X509None`) |
| `http-exposed-env`, `http-exposed-backup` | one byte outside UTF-8, or a comment before `<configuration>`, hid the file | both are read |
| `symfony-profiler-exposed` | the prefix was read from the headers of `/` only, which another server may answer | also from the application's own 404 for `/_profiler/` |
| `rsync-modules-listed`, `nfs-exports` | names outside ASCII, exports after the fiftieth | read, and counted |
| `http-security-headers`, `http-insecure-cookie`, `http-cors-misconfig` | judged `/` alone, also when it only redirects to `/login` | follow a redirect on the same service, at most `MAX_HOPS` times (`plugins.api.landing`) |
| `web-js-libraries` | missed a script written with the site's full URL, without quotes, or far down the page | reads all three |

**A clean run can say what it leaves open.** `NothingFound(detail)` in the plugin API records `ran` with a detail. Three checks use it: `http-ms15-034` against a web server that is not IIS (it no longer sets the KEV guess for CVE-2015-1635 aside), `couchdb-no-auth` when the list of databases is closed (an open database it found earlier may still be open), and `smb-ms17-010` when the server ended the negotiation (worth nothing when `smbv1-enabled` found SMBv1 in the same scan).

**What `diff` asks before it writes "closed".** The rules are in the docstring of `report/diff.py`; new are:

- **The same name**, for all TLS checks as well as zone transfers. A server chooses certificate, protocols and ciphers by the name it is asked for. The name is stored when the checks run (`checked_names` in `scan_info`), because a resumed scan can have another scope.
- **The same product.** `web-app-versions` reports several. When PHP hides its version and WordPress does not, the CVE for PHP was closed on the word of WordPress. Findings carry `component` now.
- **The same sources.** A database without `eol`, `kev` or a CVE source that the older scan had closes nothing that rests on it. Neither does an older copy of a source (`component_sources` in `scan_info`).
- **As much of the version.** "Apache/2.4" after "Apache/2.4.48" matches no range.
- **UDP only when UDP was scanned** (`udp_ports` per host). The port list names TCP ports.
- **sshd files.** An unreadable file that sshd reads before the value can hold another one; sshd uses the first.
- **Web applications.** A page or probe that got a 429, 502, 503 or 504, lost its connection or met the end of the session was not tested. A 403 is an answer. A page the browser did not load to the end, or whose script was not served, was not visited. Stored XSS, CSRF and remote includes are closed only by their own test (rule 0). A finding on one page of a front controller (`/index.php?page=...`) is not closed by a probe of another.

**Effect.** More rows say "not re-tested" and fewer say "closed". A few checks send more: the HTTP checks up to three GETs more to a service that redirects, `symfony-profiler-exposed` one, and `dns-zone-transfer` asks for both zones each time. The web stage sends what it did, plus the original request of a parameter once more when the crawl got a 429, 502, 503 or 504 for it, and one GET for each further page (at most five) that showed a stored marker at the same path. Scans from before this change can be compared as before, but a CSRF, stored XSS or DOM XSS finding is closed only by a scan made after it.

**Known limits.**

- A weakness fixed at the same time as the scope got another name is "not re-tested" in that one comparison.
- A firewall that answers payloads with 429 or 503 keeps a web finding "not re-tested" for good.
- A page that needs more than 15 s to load is never tested for DOM XSS. A note says how many.
- `.env` and `web.config` in UTF-16 are not recognised.
- Scripts under a site name that is not in scope are not fetched.
- A query parameter is probed on one page per path. With a front controller, `q` on a second page is neither probed nor closed; `diff` names the page that was probed.
- The shorter version is noticed on the service itself, not on a component (`PHP/8.1` after `PHP/8.1.2`).

**Paths from an answer.** A check that asks for a path an answer chose (a redirect, a script, a prefix) puts it through `path_refusal`: the web stage's gate, the engagement's `exclude` for that service included (`WebConfig.excluded_at`). What a redirect carries is masked in evidence and gap texts (`shown_path`): it can be a session id or a one-time code.

**Checked.** All unit and scope tests pass. Each verifier's script was run again against the real servers with the fixed code: every false "closed" is gone, and a finding that was really fixed still closes. 63 of the lab's hosts, in a scratch network in a cloud session, scanned with this code and with the code on `main`: 612 check runs, the same 133 findings, and three kinds of difference, all meant (15 zone transfer and certificate name checks are `not_run` without a name, and `http-ms15-034` says what it leaves open on three hosts). The lab's web application, in a scratch network too, at level full with intrusive probes and Chromium and with stand-ins for its two databases: the same 41 findings as with `main`, and no trap requested. Both ran again after the review below. Not verified: the lab job itself, a Windows server, and the lab families devops, debug, infra, ELMAH and SSH.

**Reviewed.** Three reviewers tried to break the result, one for `diff`, one for the checks and one for the web stage, and reproduced 19 defects. All are fixed, with a test for each, and the reviewers' own scripts were run again. The ones that matter most:

- `nfs-exports` got a list cut at 16 KB, and the export at the cut, its clients gone, was "open to every host". The last export of a cut list is dropped, and the run is a gap.
- `landing` followed a redirect into a path the engagement excludes.
- One 429 for the crawl's request to a page made that answer the baseline: no comparison worked, and a critical SQL injection was "closed".
- A page whose script got a 503 loaded "to the end", so its DOM XSS was "closed".
- A session that ended after the probes confirmed nothing and closed a stored XSS, and gave a protected form a "verified" CSRF. While at it: two redirects with the same empty body no longer count as the same answer when they lead to different places.
- The stored text was looked for on the last page with that path, not on the one that had shown it.
- A dropped connection in the last form checks lost every finding of the form phase.

Running the lab's web application afterwards showed one more, in this change itself: a page that writes the value into a header with its line break answers with something that is not HTTP, and the intrusive probes called that no answer, on every scan. It is an answer to the value (`net.http.unreadable_header`), as long as the value had a line break; anything else that cannot be read is still a gap.

**Reviewed again after the merge of `main`** (the entry on silent SMB servers above). Two reviewers looked for what the two changes do to each other, and two others tried to refute them. The merge itself broke nothing, but twelve older defects in the same code came up. Eight are fixed, each with a test that fails without the fix, and the reviewers' scripts and scans (Nmap against stand-in SMB servers in a network namespace) were run again:

- `smb-ms17-010` read a reset as "no SMBv1", also when `smbv1-enabled` had just found SMBv1 on the same host: EternalBlue was "closed" and its KEV guesses dropped. Now the finding is "not re-tested" and the guesses stay, with a note.
- A guess that the newer scan confirmed was "closed". It is "not re-tested", with the confirmed finding named (`found_directly`).
- A finding of a check that asks once per host was "closed" with its port (139), although the check could not tell on 445, or still reported there.
- A check whose finding was lost to an error on 445 still answered for 139.
- `ldap-anonymous-access` read silence after a refused bind as a closed directory. Only a close is one now.
- `tls-legacy-protocol` and `tls-weak-cipher` read a reset inside a ServerHello, or before the question was sent, as "refused".
- A recording did not replay as the scan had gone: a reset at connect, a read cut by the time limit, a 503, the paths the engagement excludes. This touches recordings and tests only.

Left as they are:

- **A server on 445 that ends every connection, SMB2 too,** closes the SMBv1 findings (known since the entry on silent SMB servers).
- **A second SMB server on another port of the address** answers for the host, as the rule for such checks says. A silent 445 beside a patched 1445 closes EternalBlue.
- **A port where another service now answers** gives a gap on a reset and none on a close. For SMB it is always a gap, because another service on 445 must not answer for the host. Both err on the careful side.

**Reproduced, but not fixed here.** It got a pull request of its own, the entry "A server that sends everyone to its own name":

- **A site that sends everyone to its own name** (`http://10.0.0.5/` to `https://www.example.org/`, both in scope): the path checks ask by address and record that the file is not there. Host and SNI are the address by an earlier decision. Counting it as a gap would give every healthy site of this kind one gap per check, so this needs a decision, not a patch.

**Two more, on the owner's word.** Both were on that list until the owner chose:

- **MS15-034 behind a hidden `Server` header.** `http-ms15-034` read the vulnerable answer without the header as another web server's, so `diff` closed the finding of a host that had only hidden it. It is `no_result` now. It is no finding: a proxy can hide the header of nginx too, whose answer has the same words (seen on nginx 1.24). The price is a gap on such a server. A patched HTTP.sys is recognised by its text, header or not.
- **A certificate mismatch for another name.** The finding's id does not hold the name, so a mismatch for `b` after one for `a` was "unchanged". `diff` compares the names: the one for `b` is new, the one for `a` "not re-tested", under one id. The id stays as it is, because a name in it would call every such finding closed and new after the upgrade and drop the triage decisions on them. A decision on the id therefore still holds for both names.

Checked with whole scans (Nmap, the CLI, two network namespaces) of a stand-in IIS and a TLS server under two names, before and after: "closed" and "unchanged" became "not re-tested", and the patched answer still closes the finding.

**What two reviewers and a verifier found in those two.** All seven confirmed by reproduction, and fixed:

- **A nameless server that gives any other answer** (200, a redirect, 404) still counted as "another web server", and `diff` closed the finding. The run is clean, so there is no gap on every server that sends no `Server` header, but it carries `UNNAMED_SERVER`: `diff` closes nothing on it, and the KEV guess stays. The patched answer closes as before.
- **Two `Server` headers.** Only the first was read, so `edge` before `Microsoft-IIS/8.5` was another web server. All are read. Seen from a stand-in only: HAProxy and nginx put their own header last.
- **Port 8080.** Nmap names it `http-proxy` when it does not know the server, and `http-ms15-034` did not ask such a port. It does, unless Nmap names another product.
- **Apache does not answer 416** to this range: 2.4.49 and 2.4.62 send the whole page with 200. The texts name nginx only.
- **Which name a new certificate finding is for** was in no text. It is the entry's detail in `diff`, the report and a schedule's notice.
- **"New", first seen last month.** The report took the date from the id, so from the other name's finding. Such a finding no longer counts for the date.
- **Another certificate for each name.** An expired, self-signed or weak certificate was "unchanged" also when the two names have one each. The excerpt tells them apart. Two certificates with one subject still look alike to `tls-cert-self-signed`.

**A session in the evidence.** The lab job failed on this: `http-security-headers` now reads the page that `/` redirects to, and quoted its `Set-Cookie` with the value. It did so before too, for a cookie set at `/` itself. A YAML check that quotes headers now masks cookie values and cuts a redirect before its query and path parameters.

**Merged with `main` (2026-12-28).** `main` had meanwhile got `web-product`, 93 checks of one web program each, `sussus watch` and store schema 9. All 150 checks are now held to the rule, by `test_plugins_silence.py`. Where the two sides met:

- **The checks of one web program** get their pages from `web-product`, so they are run on a recording of their program, and then without the answers they rest on. A 429, 502, 503 or 504 is no sign that a program is closed, whatever its page says: an error page can carry a program's name and headers. A Drupal or Joomla in maintenance mode was called closed on such a page, and is "cannot tell" now. The exception is written in the row (`own_statuses`): a sealed Vault or OpenBao says with a 503 on its health path that it is initialised. A sign of a *weak* program still counts there, because TeamCity's first start is a 503.
- **`web-product`** says "no result" when the start page sends the visitor to a page it did not read (refused, a loop, or the fourth redirect) and nothing names the program; AdGuard Home before its set-up is one. So it does when a page that names nothing was cut off (the server stalled, or the page is longer than 1 MB). It does not follow a redirect, or fetch an icon, into a path the engagement excludes. A program that was named stays a finding when a later request got no answer (its version path, the page `/` leads to, an icon), and that request is a gap, as a 503 to it is; `main` recorded a clean run. The same goes for an address that answered and could not be judged (a 500, a redirect loop) while a name showed a program. Only an address without any answer is no gap then: many servers show their programs by name only. A 503 on a version path that carries the program's version is no gap. A program named from a 503 start page is a finding and a gap, so the weekly job no longer counts that gap against TeamCity's first start.
- **`web-product` in `diff`.** It asks by the address and by every name, so what it found closes only when every site that had shown the program was asked again (`site_not_asked`), and a match by the version only when each of them told a version again. When they did, a gap in the rest of the run does not hold the match open. Otherwise a proxy that answers 503 by address, an icon that never answers or a TeamCity that starts with a 503 would keep the CVE of a replaced version for good, and `sussus watch` would tell it as exploited after every update.
- **`sussus watch`** matches both scans with the data of today, so the rule about a database that lacked a source is left out there. With it, a program that had been updated was still told as news. "Not re-tested" also covers two cases that `main` called closed, and where the newer scan has the vulnerability in another finding: a guess that a direct test confirmed (`found_directly`), and a finding of a per-host check that is now on another port. `watch` drops the older one, so that it is told once.
- **Findings from a component** carry its product in the same words from a scan (`plugins/engine.py`) and from `watch` (`matching/stored.py`); the two are compared by it.
- **Quoted headers.** Both sides had stopped `http-security-headers` from showing a session. Now a header the row does not ask about gives only its name, and one it asks about its value, masked as above.
- **The Windows guesses.** "Answered for the host on port 445" on port 139 counted as an answer of its own, so a guess for MS17-010 was dropped although 445 had said only that no SMBv1 server answered and `smbv1-enabled` had found one.

Checked with the unit and scope tests, and with whole scans (Nmap, the CLI, `diff` and `watch`) of a stand-in on 127.0.0.1 that shows Grafana by name and answers 503 by address. The lab job, real servers and Windows were not run again after the merge.

### GET links that create something or log in (2026-12-27)

**Why.** Rule 3 forbids both, and the deny list knew them only by words such as `logout` and `delete`. A passive crawl of HedgeDoc 1.12.3 followed the start page's link to `/new` and left an empty note. The entry "GET requests that change something without saying so" above was written on another branch the same day and reached main first. This one keeps its list and adds what it left open: HedgeDoc below a path of its own, and one rule that every part of the web stage asks. The list (`web/urls.py`, reason `deny_list`):

| Product | GET | Effect | Seen |
|---|---|---|---|
| HedgeDoc 1.12.3 | `/new` | an empty note | by scan |
| Jellyfin 10.10.7, set-up not finished | `/Startup/User`, `/Startup/FirstUser` | the user `root`, administrator, without a password | by request, and by a page's own script in the contained browser |
| FreshRSS 1.26.3, set-up not finished | `/i/?step=5` | marks the set-up as done; `/i/` answers only with an error from then on | by request |
| ActiveMQ 6.1.6 | `/api/message/<queue>`, `/api/message?destination=...` | takes a message off the queue | by request |
| n8n 1.20.0 without an owner | `/rest/login` | sets the owner's session cookie | by request; 1.70.0 answers 401 |
| TeamCity | `/guestLogin.html?guest=1`, `/guestAuth/...` | logs in as guest | reported, not run again for this change |

Two of these were not in the report that started this. `/Startup/FirstUser` is a second route to the same action. ActiveMQ takes the queue's name in the parameter `destination` too.

**Whole paths, not words.** `user`, `message`, `login` and `step` are ordinary words, so a word rule would cost much of a normal site. The paths match by whole segments below any prefix, in lower case, as written and as a lenient server reads them, as the debug endpoints do (`DENY_SEQUENCES`). `/startup/users`, `/api/messages/7`, `/login`, `/guestbook` and `/setup?step=5` are still fetched. FreshRSS is refused for every `step`: PHP reads `05` and `5.0` as 5, and without a session the other steps only redirect to step 0.

**`/new`.** The same path creates a note in one application and shows an empty form in most others. What was weighed:

- **Refuse every last segment `new`.** Safest, but `/posts/new` is where Rails, Symfony and Gitea keep the form that creates a post. Level `full` finds the forms it may submit by crawling, so stored XSS in such applications would go untested, and `/session/new` is Rails' login page.
- **Judge by the segment before it** (a plural is a list with a form). Symfony names its lists in the singular, and `/notes/new` may be HedgeDoc served below `/notes/`.
- **Refuse only `/new` at the root.** HedgeDoc is often one application among several behind a reverse proxy (`CMD_URL_PATH`), and then the link is `/pad/new`.

**Chosen:** `new` is refused directly below the target's base path, always, and as `X/new` when the page at `X/` has HedgeDoc or CodiMD in its title; both put their name in the title of every page. To know that in time, the crawler reads `X/` before `X/new` when it has not read `X` already. Without this, a portal whose only link was `/pad/new` still got its empty note (seen in a test). What it costs:

- a list or form at exactly `/new` (Discourse's list of new topics) is not crawled; the report lists it as skipped;
- one GET of `X/` for a link to `X/new` that is found before `X` is read. `X/` is a URL that no page linked to; it passes the same rules as a link.

**One rule for everyone.** `CrawlTarget.refusal` carries the target's `exclude`, its base path and the applications the crawl recognised. The crawler (links, redirects, robots.txt, sitemaps), the probes and the form submitter ask it; the contained browser gets the same values through `request_refusal`. The report's texts say "could change data or log in" now, in both languages.

**HedgeDoc's help pages: accepted.** `/features`, `/release-notes`, `/yaml-metadata` and `/slide-example` are copied into the database the first time anyone opens them. Refusing them would mean refusing ordinary names such as `/features` everywhere, or a list of one product's documentation. The text is HedgeDoc's own, any visitor causes it, and it happens once per installation.

**Known limits.**

- With `CMD_ALLOW_FREEURL=true` (off by default) HedgeDoc creates a note for any path that does not exist. The crawl's own `/sitemap.xml` did so in a test, and the fixed paths of the per-service checks would too. Nothing in a URL tells this in advance.
- Another product that creates something at `X/new`, or a HedgeDoc whose page at `X/` cannot be read (an error, a login in front, the page limit), is not recognised. A listed target has `exclude` for that; an auto target must be listed first.
- The contained browser knows only the applications the crawl read. A script elsewhere that requests `/pad/new` is let through when no page below `/pad/` was crawled.
- The list is of known cases. A GET that changes something under an ordinary name still gets through.

**Checked.** Unit tests for each path, its spellings and the near misses. `tests/scope/test_web_deny_scope.py` runs level `full` against a host that notes every effect, with links, a redirect, GET and POST forms and a page's script in a real Chromium; both tests fail on the old rules. Real containers, connect engine, old and new code:

| Target | Old | New |
|---|---|---|
| HedgeDoc 1.12.3, passive, auto target | 5 notes, 1 empty | 4 help pages, none empty |
| The same behind nginx at `/pad/`, linked only as `/pad/new` | 1 empty note | none; `/posts/new` beside it fetched |
| Jellyfin's set-up page, one long visit in the contained browser | administrator created | refused, no user |

Level `active` with the browser was run with the new code only, on HedgeDoc (no empty note), and on Jellyfin and FreshRSS before their set-up (no user created, set-up not marked as done). n8n's page never got as far as `/rest/login` in the contained browser, with old or new rules, so there the browser is covered by the test page only. CodiMD was read, not run: its route table and titles match HedgeDoc's. Not run: TeamCity.

The container runs were made before this list was joined with the other branch's (2026-12-28); the unit tests of both and the two end-to-end tests pass on the joined rules. The lab job passed before that (c6e8991: 30 passed, 4 skipped), but no lab host is one of these programs.

### A server that sends everyone to its own name is asked by that name (2026-12-27)

`http://10.0.0.5/` answers every request with a redirect to `https://www.example.org/`, the same server under its own name. The checks ask by address, so `/.git/HEAD` was "not there": a first scan reported nothing, and `diff` closed findings that the site still showed to every visitor. Reproduced with real nginx: five findings on port 80 "closed" while each file answered 200 under the name. Counting it as a gap would have given every healthy site of this kind one gap per check, so the owner chose to ask again.

**The rule.** When an answer sends a check to a name of the host, every HTTP check runs once more with that name as `Host` and SNI, at the same address (`CheckEngine._ask_by_name`).

- **Which names.** Only a name the server itself pointed to, or one that an earlier scan in the same store asked here. It must be in `scope.include`, and DNS must have led from it to this address. What is sent is Sussus's own copy of the name, never the text of the `Location`.
- **Which ports.** The port the redirect names, and the port that sent it: `http://www...` can still serve the files that `http://10.0.0.5/` no longer does. One name can lead to the next (`example.org`, then `www.example.org`).
- **Which checks.** Every one that applies, except those that send no HTTP, such as the TLS checks. That includes checks that were held back because the address was silent: a default server that refuses a handshake without a name (nginx `ssl_reject_handshake`) is common.
- **Always, without comparing.** Two sites can have the same start page and the same 404 and still differ in one path.
- **At most six per host** (`MAX_SITES`, a port asked by a name), since the redirect is the target's choice. A site that does not answer one `GET /` costs that request and one to the address, which keeps it from tripping the host's circuit breaker.

**The scope is not wider.** `GuardedHttpClient.request(address=...)` takes the name from the URL for `Host` and SNI, and the address from the scan, so the name cannot authorise anything. It must be listed, no name is looked up, and no redirect is followed. The transport, the last line of defence, now refuses a `Host` or SNI that is neither the permit's address nor a listed name. The audit log gets a `check_site` record before the first request (the name, what led to it, and the name that puts the address in scope). Each `http_request` record has the name in `url` and the address in `ip`.

**Excluded paths** (`exclude` on a web target) are not requested by name, on any port, although a check's fixed paths are requested by address as before: by name they reach the application the exclusion was written for. An exclusion written for the host's address or another of its names holds on both 80 and 443, where one application often answers to all names; one for port 8443 does not blank 443. The check is a gap that names the paths, also when it left the path out itself because an answer chose it (a script, a profiler, the page `/` leads to). `diff` still closes a finding of it that rests on other paths, since the exclusion is there in every scan. With `/` excluded, the site gets no request at all from the checks.

**One run per name, not one per check.** `CheckRun.site` is the name asked, and `CheckRun.moved_to` where the answers sent the check: the path asked for and the site it led to, or `*` when every path led to one. A path that led to another on the same service goes where that one went. A first version merged the two answers into one run. A reviewer built it and `diff` said "closed" in seven setups where the weakness was still there: other code compares a run's detail as text, and one status cannot stand for two sites. `Finding.sites` lists the names that showed a finding, with "" for the address. Both are in store schema 10 (table `site_runs`; `check_runs` keeps the address's runs as before). Finding ids are unchanged, so a triage decision made for the address also holds for the name.

- `diff` judges a finding by every name it was seen by, and follows `moved_to` to the runs that asked there, for the paths the finding rests on (`evidence.request`). When nobody asked there, it is "not re-tested". A path that was not sent on is judged by the run itself. So a finding closes when the site has been asked and is clean, also when the address no longer answers anything itself.
- A weakness that moved with its site (from `http://10.0.0.5/` to `https://www.example.org/`) is "not re-tested" at the old port, "still reported at www.example.org:443", and new at the other.
- What the address showed of a check that got only redirects is dropped when the site they led to has answered: a missing HSTS header on the redirect says nothing about the site. Software that named itself there (`X-Powered-By` on the redirect) and an insecure cookie that it set are kept: they are there whatever comes after.
- When both show a finding, the one with the higher CVSS score is kept, then the confirmed one, then the site's. Its `evidence.request` names the requests of both.
- Coverage gaps does not list the address's silence when the site was asked, and the host assessment does not count it. Silence of a site asked by its name is always a gap.

**A name nobody asked** (not in scope, in scope at another address, on a port that was not scanned, over the limit): `diff` closes nothing that a check was sent there for. Coverage gaps, and `scan.sites_not_asked` in the JSON report, name the site. The report does not advise listing it: the target chose the name. A site that some check asked is not named there. The host assessment does not count these.

**Which redirects count.** To a name of the host: all. To any other name: one to the path asked for or to `/`, without a query of its own. A login service in front of the application gets another path or the way back in the query, and an application that moved behind one is a real fix. A start page that leads to another page of such a name counts when other paths lead to that name too, on any port of the host. A redirect that puts something in front of the path (`/.env` to `/app/.env`, `/` to `/shop/`) counts, but no check asks the site for that page, so `diff` closes nothing on it, unless the site's own `/` leads there. Repeated slashes are one, and a missing last slash makes no other page.

**A check that was shut out.** A default server can also refuse everyone who does not give the name. Then the check has no redirect of its own, and `_shut_out` works out where it has to ask (`moved_to` as above):

- *When.* The check was refused (401 or 403; 400 from IIS and Django, and 421, for a name they do not know), and no check got an answer of the port's own (a page, a 404); or it got no answer, and no check got any HTTP answer from the port, redirects included. A port that serves something speaks for itself, and a 403 there is the usual fix. A port that redirects but lost one request has a gap for that path. HTTP 429, 502, 503 and 504 are nobody's answer.
- *Where.* Where the port sends visitors of its start page. Without that, where the other ports send visitors of theirs, if that is this port, and per path where they sent the same check: a CDN for `/static/` must not decide for `/.git/HEAD`. Without that, wherever the port sends anyone. When the ports name two sites, the one that nobody asked counts, then one that gave no answer: a clean site must not speak for the other. A site is never pointed to itself.

**Cost.** 46 requests per site with the built-in checks, about 9 seconds at 5 requests per second. A host with http and https and one name goes from about 100 requests to 200. The rate does not change. A host without a name in scope, or whose server points to none, gets the same requests as before.

**Not covered.**

- A site that its address does not mention: a default server that answers 404, or redirects to `https://$host/`. Nothing says that there is a site to ask for.
- A redirect to the address itself, on another port or from a site by its name, is not followed by `diff`: port 443 has runs and gaps of its own, but a finding on port 80 closes. Neither is one that puts something in front of the path on the same service (`/.env` to `/app/.env`).
- A port that answered before and is silent to every check now counts as a default server when a redirect leads to it. If its site is clean, the finding closes, although the files may be there for someone the filter lets through.
- An excluded path that a check needs before it can ask for the others: `diff` takes the others as asked for.
- TLS checks still use the host's first name. A certificate shown only to another name is not looked at.
- The web stage: it has `web.targets` for this.
- Redirects by JavaScript or `<meta http-equiv="refresh">`.

**What the review of the first version found** (2026-12-28; five reviewers, each finding tried by another: 34 held, 2 did not). Two rules of the first version closed findings that were still there, reproduced with real nginx:

- *One redirect stood for the whole run.* `/files/` led to a clean site, `/uploads/` answered 503, and the open listing at `/uploads/` was "closed" by the clean site's answer. A CDN redirect for `/static/` did the opposite and kept every finding of the check open for good. Hence the site per path.
- *A check without an answer went wherever any redirect led*, although the port served pages to the checks before it. Rate limiting was enough. Hence the condition that the port has no answer of its own.

A host that stopped answering in the middle also lost the note of where its checks had been sent. The stand-in answer for an excluded path was 403, which a check can take for a finding; it is 503 now, which the checks already read as "not the application's answer" (`NOT_SERVED`). The rest was about texts and counts, and rules that no test held.

**What the review of the second version found** (2026-12-28; two reviewers, each with a checker: 18 findings, all held, two of them the same). The worst was a mistake in the first review's own fix: "no answer of its own" did not count redirects, so on a port that redirects everything one lost request to `/uploads/` was enough for the clean site to close an open listing there. The rest, all reproduced:

- The guess took the first redirect it met, so a CDN could keep findings open for good, or a clean site close one that belonged elsewhere. Hence the start page first, and the path.
- Paths were compared as written: `/..;/manager/html` and `/%7Ebackup/` never matched. Both sides go through `plain_path` now.
- `web-js-libraries` named only `/`, not the script it had read the version in. Its `evidence.request` has both now. (A finding from an older scan has `/` only.)
- An exclusion written for the address did not hold by name, a query that could not be read switched the exclusion off, and one excluded path kept every finding of the check open.
- An insecure cookie on the redirect was dropped, and so was a finding on a redirect to a dead site when another site was clean.

**What the review of the third version found** (2026-12-28; two reviewers, each with a checker: 13 findings, all held, two of them the same). Five were new with the second round of fixes. The two worst: a site asked by its own name that went silent was judged by another site, which closed its findings and hid its gaps; and a prefix or an extra slash in the redirect (`https://www.example.org/$request_uri`) made a healthy host "somewhat vulnerable" and kept fixed findings open for good. The others led to the rules above for two sites, for 400 and 421, for the start page and for paths that a check leaves out itself.

Random servers with a known truth were scanned twice and compared (2 ports, 4 names, 8 paths, redirects, refusals and lost answers). Of 969 findings that `diff` closed, 7 may still have been there, against 19 of 1063 before the second round of fixes: 6 on a port gone silent (the third limit above), and one whose path leads to the start page now. Every rule above has a test that fails without it: 74 were taken out one at a time.

**Merged with `web-product` (2026-12-28).** `main` had meanwhile got its own way to ask by name: `web-product` (P1-P3) asks the address and every name in scope, always, and the checks of one web program use its pages. Where the two meet:

- **One way to ask by name in the HTTP client**, `address=` of P2. `ask_as` is gone; the check of `Host` and SNI in the transport is kept. A context has the host's names (`hostnames`) and the name this round asks by (`site`).
- **`web-product` and the checks of one program are not run again for a site.** They have asked there. `web-product` keeps one run, for the address, and `moved_to` in it. `diff` reads from the stored programs which names it asked by (`_by_key`).
- **An excluded path is not requested by name there either**: not by `web-product` (its start page, icon or version page), and a program whose check needs such a path is "cannot tell".
- **`Finding.sites` is one field with one meaning**, the names that showed the finding. The rules for a program's weakness (rule P in `report/diff.py`) hold only for those. A finding of any other check that both scans have is new at a name only where the older scan's check had got the site's own answer and not seen it: the older scan may not have asked there.
- **A version** that a check read by a name is stored with it (`components.sites`), so `sussus watch` and a scan say the same of its CVEs, and `diff` closes them only when every such place told a version again.
- **An address without an answer** is still a gap for `web-product` when no name shows a program, also when the site was asked: it may show one to somebody else. Every other check asks the site instead, and has no gap then.
- **Store schema 10**: `site_runs` and `components.sites`. A store from before it that is opened read-only is read without them.

**The review of that merge (2026-12-29).** Three reviewers, each with a verifier who ran every finding again: 24 findings (20 without the doubles), all real, all where the two ways to ask by name meet. Each has a test that fails without its fix, except two: a sentence in the report format, and `diff`, which had become 9 times slower on 10,000 findings. What was decided:

- **What `web-product` meets at an icon is not where the site is.** Only its start page counts for the rounds by name (`Trail.only_the_start_page`). A web server's own 404 for `/favicon.ico` made a port that refuses everyone look as if it had shown its site, and closed findings; an icon on a CDN became "a site nobody asked" and kept a fixed one open.
- **An exclusion is for the name it was written for**, also in `web-product` (`exclude_by_name`, the third argument of `path_refusal`). One list for all names lost the programs of the address and of the other names. A program that only an excluded icon could name is a gap, and a finding that rests on an icon has its path in `evidence.request`.
- **A name whose `/` is excluded keeps nothing open elsewhere**: `web-product` then ends with just that text, which `diff` knows. A silent name or one that answers 503 still does.
- **The address's redirect says nothing about a program that only a name showed**, so a version updated at www closes although the address leads to a name nobody asks.
- **By address is a place like any name.** `sites` is empty there, which `TriageRecord.covers` and `new_names` took for "nowhere": a decision made for www hid the same weakness when it opened at the address, and `diff` called it unchanged. A decision about a finding that only `sussus watch` has gets its names too.
- **New at a name is judged by the paths of the finding**, as closing is: another page of the site that is excluded or leads to a CDN no longer hides it.
- **`sussus watch` keeps names apart.** Two versions of one product at two names are one finding with both names, as in the scan (`match_components`; only the copies of one check, since a list of names on a finding from `web-product` would make it a program's weakness). Another program at the address does not mean that the one at www is gone. A distribution's package decides only when every name shows its version.
- **The table of programs** asks the older checks (Jenkins and four more) for their run at the program's own name. The last run on the port used to win.
- **`--record-dir`** keeps only the status of answers by a name whose start page `web-product` did not get: nobody knows whether that program's pages hold keys.

Two more reviewers read those fixes and found seven errors in them, run again by two verifiers and fixed. One more was refuted: `diff` still calls a program at www closed when www itself sends everyone to another port, since `web-product` does not store where a name led.

- **An exclusion must not hide a failure.** `web-product` stored only the first gap when it named no program, so "/ is excluded" stood for a name that answered 500 as well, and `diff` closed what was there. It ends with the text of an exclusion only when nothing else went wrong at any name (`LeftOut`).
- **An excluded icon keeps nothing open elsewhere** either. The run then names every path left out, and `diff` judges a finding by its own; "/" among them is a name that was not asked (`site_not_asked`).
- **An icon after a redirect** is in `evidence.request` with both paths.
- **`exclude_by_name` is filled for every check**: an operator's own that asks by `hostname=` got the exclusions of the address.
- **`sussus watch`: another program** is judged by the program's name, not its product (Pi-hole's core is a part, and Jupyter has two products), and where the address sends everyone (`diff.answered_at`). A store from before schema 8 does not say which name it was: any of the port.
- **`sussus watch`: a package and a container** that `web-product` read at two names share a finding, which tells one version. The package list decided for both, so an exploited vulnerability in the container was never told. `listed_versions` gives every version that the finding holds for.

One last reviewer read these, and found four errors. Three are fixed:

- **A hidden version is not another program.** With `expose_php=Off`, `sussus watch` took the WordPress on the same page, or behind the redirect, for what had replaced PHP, and an exploited vulnerability in PHP was only listed. What the older scan saw there as well replaces nothing.
- **An icon that named the program at one name only** was not in `evidence.request` when the address showed the same version by other means, so excluding it later closed a finding that nobody had looked at. Every icon at any name is there now.
- **A program that was updated where its address now leads** kept its matches open for good: `diff` wanted a version by address, where there is only a redirect. It follows the redirect, as `watch` does. The same version there is still reported, so it is not closed.

The fourth is a limit: when the start page at one name leads to a page that the engagement excludes, what `web-product` found at other names stays "not re-tested". `evidence.request` does not say which page named a program, so closing it could be wrong.

**The merge with the updates of Windows (2026-12-29).** Four reviewers read where the two meet (`diff`, the notices of scheduled scans, `sussus watch`, the store and the reports), and one ran their findings again: four, all in the notices, three of them real. A notice compares a finding with the last run that could tell of it, which may be older than the previous one, and that knew nothing of names:

- **What is new at a name is taken from the run that judged the finding** (`Judged`). After a night without a database, a version that had come to www was told as new at the address, where it was old.
- **What `sussus watch` told of a program at one name says nothing about another** (`told_before` gives the names). An exploited vulnerability that reached www after `watch` had told of the address was never in a notice. Without the merge this was so only when no night lacked its database.
- **A check that was sent on to a silent site did not look** (`last_that_kept`). The address's own "ran" made a known, exploited finding "more urgent" once more.

A limit: a version that comes to a name which was asked for the first time on a night without a database, and was clean then, is in the report but not in the notice. The run that judges it never asked by that name, so nothing there says that it is new. 150 random series of nights without names gave the same notices as `main` did; in 150 with names, nothing new was left out and nothing was told twice.

### Windows hosts over SSH: a synthetic lab host and a weekly check (2026-12-26)

**Why.** Phase W3 of `docs/ssh-windows.md`. Docker on Linux cannot run Windows, so the lab could not show the path from login to report, and nothing showed what a change in Microsoft's data, its update agent or GitHub's Windows does to Sussus.

**Decided.**

- **Lab host .188 is SYNTHETIC**: an asyncssh server that names itself `OpenSSH_for_Windows_9.5` and answers the eight commands from the recorded Server 2022 (`lab/sshauth/winssh`). It writes the same two logs as the other login targets, so the lab's tests of the SSH stage read them all in one way. What it cannot show is Windows itself: that is the weekly check's part.
- **The state "behind" is typed in, the rest is recorded.** `make_answers.py` replaces the build and the update packages' names in the recording, refuses when one is not there, and a unit test keeps the committed file equal to its output.
- **The weekly check is two jobs in `realworld.yml`**, on GitHub's Windows Server 2022 and 2025. The account is set up by the guide's own PowerShell blocks. Microsoft's update agent is asked the same question as Sussus: is a security update missing for Windows, or for .NET Framework?
- **The job fails both ways**: on an update Sussus missed although the database has it, and on one that only Sussus sees. An update the data does not know is shown and passes, as in the Linux jobs.
- **Old container images are the positive control.** GitHub's machines are updated every week, so without the images a rule that never finds anything would pass most weeks. They are read without a login, and Microsoft's agent answers from its offline catalogue.

**Checked.** The lab tests of the SSH stage (seven) and of the Windows checks ran against a scratch lab in a cloud session. The comparison was tried on the agent's answers for the four images from the same day, against the whole of Microsoft's data: both said that Windows and .NET Framework lack an update, for all four.

**Reviewed**, two reviewers and a verifier each; no fault in Sussus itself. Fixed in the weekly check:

- It would have failed every week on Windows Server 2022. The account step adds the OpenSSH server at its first version, and Microsoft's agent then offers the month's update again. The agent is asked first now.
- A step of the guide that failed through a program's exit status or through the guide's own warning passed. Both fail the job now, and `windows_account_check.ps1` reads what the guide says to look at: a key logs in just as well without the four rights of step 5.
- A missed .NET Framework update passed when the installed one is not in Microsoft's data (a month without a security fix). The version is now read from the package's name.
- A failed comparison of the machine skipped the older images.

Fixed in the lab:

- **.188 did not log everything it refuses.** asyncssh turns down SFTP, port forwards and a wrong signature before the server's own code sees them, and a terminal without a name looked like none. Sussus could have opened SFTP or tried two logins on a Windows host, and the lab test would have passed. All of them are logged now, as sshd does on the other targets.
- The lab test counts the missing CVEs (62) instead of asking for more than none and uses CISA's own dates. The lab's start puts the host back to "behind", in case the last run was killed.

**Run on GitHub** (2026-12-29), both jobs green at the first try. Neither machine lacked an update, and Microsoft's agent agreed. Both said that Windows and .NET Framework lack an update in all four images. So a missing update is shown for images only, not yet for a machine that Sussus logged in to (`docs/realworld-check.md`, "Windows").

### Settings on Windows hosts: design note, nothing built (2026-12-29)

**Why.** Phases W1 to W3 say which updates a Windows host lacks. A fully updated host can still be open because of a setting, and with `level: config` Sussus runs nothing more on Windows than at level `inventory`.

**Status.** `docs/ssh-windows-config.md` is a proposal. Its questions 1 to 3 need the owner's explicit answer: a program other than `reg.exe`, settings beyond the four that the approved phase names, and two reads that set off a "high" alarm in a common rule set. Only documents changed; section 2 stands as written.

**Measured before writing** (`docs/data-sources.md`, "Windows settings"): the commands were run over SSH as a standard account on GitHub's Windows Server 2022, Server 2025 and Windows 11 machines, with three shells. Default values of older releases came from Microsoft's container images.

**What the checks changed.** The draft was reviewed adversarially. These parts were wrong:

- `AlwaysInstallElevated` was High, because Microsoft writes that any user can set the user's half of it. An ordinary account was refused that on all three machines, so it is Medium.
- "Absent" and "refused" were one answer. `reg.exe` ends with 1 for both, but what it prints tells them apart, so a policy that was removed closes its finding and a refused key does not.
- The older firewall policy key `StandardProfile` was trusted as Microsoft describes it. A 0 written there turned nothing off on any of the three machines. No control was run, so this does not show that the description is wrong. Where the key differs from the local value, the profile is "not known".
- `AllowUsers` was read like the other settings, where the first line wins. The SSH server adds up the names from every line, so a second line could have hidden that passwords are accepted.
- The network checks counted a silent server as a refusal, which would have hidden the login's finding. Both were fixed on 2026-12-26, before this note.

**Not verified.** Server 2016 and 2019, Windows 10, a domain member, and settings that come from a policy or from Intune (section 8 of the note).

### Settings on Windows hosts: ten values, three findings (2026-12-29)

**Why.** Phase W4 of `docs/ssh-windows.md`. The owner asked for the build and has not answered the note's questions 1 to 3. The note says what an unanswered question means: what 1 to 3 decide is left out, 4 and 5 are built as recommended (`docs/ssh-windows-config.md`, section 10).

**Decided.**

- **Ten commands more at level `config`, one named value each.** Never a whole key: some of these keys hold a logon notice, the names of servers or a password.
- **`reg.exe`'s error text leaves `net/ssh.py` as a number only.** It ends with 1 for an absent value, an absent key and a refused one. What it prints on standard output and which of the login's error texts it used tell the three apart, in any language. The text itself is not kept: it is the host's.
- **Three findings**: `windows-smb1-on` and `windows-nla-off` (Medium), `windows-lsa-protection-off` (Low, only when somebody switched it off). All `probable`: Sussus reads a setting, not what the host does.
- **What a server answers counts more than a setting.** Where `smbv1-enabled` or `rdp-no-nla` found the weakness, its finding gets the setting as evidence. Where every port of it refused, there is no finding. Otherwise the login's finding stands. Nothing is combined when the network showed a build that cannot be the login's machine.
- **They are made in the last step of a scan, with or without a database**, and carry `via` `ssh:settings`. The findings that begin with `ssh:win-` are made anew by every comparison with the database, `sussus watch` included, and these do not rest on it.
- **Only the eight commands of level `inventory` decide whether the update list is complete.** A settings command that breaks off leaves its own value and the later ones unread.
- **A schedule that logs in at level `config` must be confirmed again.** Until now that level did nothing on Windows. The file does not say which hosts are Windows, so a schedule for Linux hosts only is stopped too. `schedule add` now shows what each host will be asked.
- **Diff rule SW1**: a finding closes when the newer login read that the setting is no longer weak, or that the value is gone, which has a reason of its own. The login's and the network's finding of one weakness count as one.

**Checked.** Unit tests on recordings from three real machines, and a table of what an untouched host has, per release. A real `asyncssh` server for the error texts. The Windows part of the weekly check, 2026-12-29, on GitHub's Server 2022 and Server 2025: all ten values read, nothing weak at first, and `windows-nla-off` and `windows-lsa-protection-off` found after both were made weak.

**Reviewed adversarially** before the merge: 39 reports, 38 of them held (several twice). What changed:

- **A scan that ended before its last step closed every finding of a setting** as "the server refuses", LSA protection included, which has no network check. Such a finding is now "not re-tested".
- **An unreadable vulnerability database cost the settings' findings**, which do not rest on it.
- **Two empty lines from a shell made a refused key look like an absent value**, and for `SMB1` that means on. An absent value now counts only in a login where every value begins the way `reg.exe` begins it.
- **The advice on LSA protection named a policy that Server 2019 and 2022 do not read.** It names the registry value first now, and says so.
- **One setting stood for the network's finding on every port**: a second Remote Desktop server without NLA was new in the diff and missing from the notice.
- **What is not known says why and where**: the host's row names each value that was not read, the change table no longer says that a check did not run when it did, and a setting that broke off no longer hides that the host's updates are open.
- **The weekly check passed when only LSA protection was weak**, which both sides read from the same registry value.

**The fixes were reviewed once more**: 12 further faults, three of them Medium.

- **The login's finding was paired with the wrong server.** Beside two Remote Desktop servers, one repaired and one silent, it stood for the repaired one, so the repair was not shown and a return was not told. A port that answered in the login's own scan is left out now.
- **`sussus scan` said "could not be computed" and listed nothing** when the database was unreadable, although the settings' findings had been made and stored. It lists them now, and it and the notice say what is missing.
- **The advice on LSA protection offered the value 2 to every release.** Microsoft writes that only Windows 11 22H2 and later enforce it.
- **Two machines at one address**: what the older scan alone knew of them was not used, and a scheduled scan told a weakness again after a night when the login had reached the other.
- **A Windows host with another SSH server than Microsoft's** was called another machine.
- The rest was about what the report says of a login that ended early.

After these fixes every pair of 480 states of a host with two Remote Desktop ports was compared: no finding was lost or listed twice, and no repair or return on a port was missed where the network showed no version.

One report was refuted: a triage decision on the login's finding also keeps the network's finding out of the next notice. That follows from counting the two as one weakness, and `windows-eol` works the same way. The report still lists the network's finding as open.

**Not verified.** A real machine with the SMBv1 server: GitHub's do not have its files. Windows Server 2016 and 2019, Windows 10, a domain member, settings from Intune, and a shell with a profile that prints.

### Installed programs on Windows: design note, nothing built (2026-12-29)

**Why.** 368 of the 1870 flaws in CISA's catalogue are in programs from other vendors that normally stand in Windows' list of installed programs, against 288 in Windows itself. Sussus reads none of them.

**Status.** `docs/ssh-windows-programs.md` is a proposal. The owner has said yes to reading names and versions, and to the build once the note is merged. One question needs an explicit answer: two more commands for Office and SQL Server, which read outside the list. Only documents changed; section 2 stands as written.

**Measured before writing** (`docs/data-sources.md`, "Installed programs on Windows"): the four commands over SSH as a standard account, on thirteen GitHub machines, about 60 programs installed on ten of them. A trial version of the comparison on NVD's real data: 707 cases, and 56 flaws drawn at random whose 428 answers were written down first (410 as expected). The cases and the trial's known faults are in `tests/cases/windows_programs/`.

**What the trial changed.** The first draft compared an installed program the way the network scan compares a service.

- **That comparison is itself wrong for five programs.** Most of PostgreSQL's own records are marked `rpm` and are never compared, so 89 flaws are missed on some or all versions without a word. The newest MySQL, nginx and Jenkins get false hits, and part of Grafana's flaws are never looked up. They are repaired first, in a pull request of their own.
- **Neither source is enough alone.** Taking NVD's and the vendor's rows together gives false hits on updated programs; NVD alone lacks half of Firefox's flaws from 2026. NVD decides, and the vendor fills in.
- **The version in the list is not always the program's.** Jenkins 2.426.1 stands there as 2.255.4261. A row is built only when its name and version were seen in a real registry, so nine server programs wait, and Exchange.
- **The list shows SQL Server's build after a cumulative update**, in an entry of its own, and Office's build right after installation. The first draft said that it shows neither. Office after an update was not tried.
- **Not every rule for the installed programs fits the network scan.** Leaving out records for other systems and records without a version lost true hits when tried there.

**What the review changed** (72 reports, 71 of them held in whole or in part):

- **An updated host could be called "most likely vulnerable"** for a flaw that nobody has fixed. A program that is the newest release of its line is no longer "outdated"; such flaws are counted, as for Linux packages.
- **The end-of-life data calls every browser version "ended" when the next one comes.** Four programs never get that finding.
- **Chrome and Edge have a second channel for companies.** Its updated builds got over a thousand false hits.
- **The command's last line is in the host's language.** Only the number in it is read. The draft would have called the list unread on every Windows that is not English.
- **A triage decision would have hidden a flaw that is exploited later**, against what the owner chose for the Windows updates.
- **A program whose name only resembles a known one vanished in a count.** It is named as not compared.
- **The numbers for PostgreSQL were too high in one place**: 50 flaws are never found and 39 on some versions, not 89 and never.
- **Two rules answered the same case differently** (found by a second check of the rewritten note, 30 reports). For old Firefox and Thunderbird lines the answer is "not settled", for other programs "possible".
- **The rule for Extended Stable would have cleared old browsers**: Google gives Windows two builds of one release, and the records name the lower one. The rule now also asks how old the version is.

**Not verified.** A complete run on a host, the CVE List itself (the trial read the vendors' rows from NVD's feeds), Windows 10, Server 2016 and 2019, a domain member, a Windows that is not English, any Exchange or SharePoint server, and what Microsoft Defender for Endpoint makes of the commands (section 10 of the note).

### Version matches: what the vendors' rows mean (2026-12-29)

**Why.** The trial for installed programs on Windows found that today's network scan is wrong for five server programs (`docs/ssh-windows-programs.md`, section 5.1). It is repaired first, in a pull request of its own.

**Decision.**

- **`matching/rows.py` reads the rows of the CVE List as their vendors mean them.** PostgreSQL's own records count although they are marked `rpm`. A fix in the version's own line counts more than a range that ends in another line. An open range ends where the first line with a fix starts. "8.4.0-8.4.13" (Oracle, Joomla) and "12.1.0 to 12.1.12" (everybody) are ranges. NVD's rows are not touched.
- **NVD decides where it names a fix the version has, or names another edition alone.** A row of the CVE List then counts only when it says both from where and to where, or ends in the version's own line (three numbers or more).
- **Database schema 5.** `affected.platforms` holds the systems a row is about, for the comparison of installed programs; the network scan does not use it. A start of "0" is stored. NVD and the CVE List each have a number for how they are read (`READERS`), and are read again in full, once, when it differs. Until then the versions are compared as before, and the report, `db status` and the notice say so.
- **`diff` tells a new way of comparing from a change on the host** (rule V in `report/diff.py`): a match on the same version that is gone is `compared_anew` or `data_changed`, not fixed; one that is new, on a CVE that no source has changed since the data of the older scan, is `compared_anew`. A notice gives the number of those, and names only the exploited ones. `sussus watch` puts them under "Sussus reads more than before".

**Alternatives rejected.**

- **NVD always decides.** Tried first. It lost real flaws where NVD names one tested version (Cacti, CVE-2023-39360) or starts later than the version (Redis before 6.2, Squid before 5, Jira before 8.5).
- **Joining a range that is split over two rows.** Confluence 7.7 has the exploited CVE-2022-26134 and stands between two ranges. Only what is older than the first start is left out now.
- **Saying in the notice which old flaws were added.** A host with an old PostgreSQL gets about 90 at once, none of them news.
- **Going by the day a CVE was published.** Tried first. NVD often gives an old CVE its versions weeks later, and a real new Critical would only have been counted. `cve.modified` is now the last day any source changed the CVE.
- **Rules for one record.** The review found that Gitea's rows lose one flaw on old versions. A rule for one product and one CVE is not worth its price. (Metabase got a rule, because all its records need it: a release is 0.56.3 in the free edition and 1.56.3 in the paid one, and records write either, both, "x.56.3" or "56.3". Compared as numbers, "< 1.53.8" was every 0.x.)

**Measured** on NVD's real data, old code against new. On the trial's 178 versions of eleven programs, judged by each flaw's text: PostgreSQL 415 right matches became 1160 and 749 missed became 4; MySQL's 727 wrong ones 9, nginx's 32 one, Jenkins' 51 none; no right match of these was lost. On 137 names and 2542 versions every group of differences was read by hand. The newest MySQL 8.4 has 6 matches instead of 52, the newest nginx and Jenkins none. On all 19,365 pairs of program and version that the data names, "NVD decides" lost six right flaws (Jira, Traefik, MySQL, Cacti: NVD's fix is lower than the text's), until a row that ends in the version's own line was let through. That adds nine flaws, seven right by their text, two where the vendor's row and the text disagree. The weekly check read the real CVE List and NVD in full before the review's changes: 188 newest releases, no match that was not known. With the final code the same script gives the same tables on the data of the 137 names.

**Reviewed adversarially** before the pull request: five reviewers and as many opponents, 34 findings, 32 of them corrected. What mattered most: a new Critical on an old CVE was only counted; a store from before the change told years of old flaws as news; whoever writes a CVE record could make NVD's reader take minutes (thousands of systems joined with AND, compared with each other); Jenkins before 2.242 got no advice; and the report said that one upgrade removes every flaw, although those whose sources name no version stay (they are counted beside the version now, `matches_without_version`).

**The corrections reviewed** by three reviewers and as many opponents, who ran each finding on the code before and after. Eleven findings, ten held:

- `sussus watch` said "no fixed release is named" for a whole program when its worst flaw named no version. The line now has the advice for the others and counts that one, as the program table does.
- "Before 3.0.0" was read as a fix in the 3.0 line, so SABnzbd 3.0.x lost its vendor's "before 3.2.1". The end of a range that starts a whole major version is no fix in it. "Before 8.5.0" can be one (Jira, CVE-2020-14172): leaving out every end in 0 gave 28 wrong matches.
- Metabase was told to go to an older release. With the rule above its newest version has no false match any more, and four flaws from 2026 match that did not (one of them SQL injection without a login).
- Old flaws were still told as news in three cases: one that lost its condition ("only on Windows", Tomcat's CVE-2017-12615) when NVD was read again; what a check read when a sync ended while the checks ran; a scan that another Sussus resumed. The other way round, an advisory that OSV had changed while an older Sussus still synced was only counted. Each OSV sync now takes the day of every advisory from the index it fetches anyway. (A reader number for OSV was tried: every program would have been compared the old way until 220 MB was fetched again.)
- A program with old and new flaws was counted as two in the newer scan's report.
- Not corrected: a source whose own data stood still for days before the last sync. The finding is then counted, not named. To keep the age of each source's data with every scan is more than that is worth.

**Not verified.** That a real Grafana security build shows "+security-01" on its page. The advice for a version line can still name a release of a later line (MySQL 8.4.5: "> 26.10").

### Installed programs on Windows: the table and the comparison (2026-12-29)

**Why.** Step 1b of `docs/ssh-windows-programs.md`. Reading a host's list is step 1c, the next entry.

**Decision.** Section 5.4 of the note has what is built and where it differs from the design. The reasons that are not there:

- **A table of 35 programs, and no general reader.** Every name in it was seen in a real list, and every CPE and vendor's spelling in the data. What is not in the table is counted.
- **All flaws of a program are read once for each program**, and each installed version is judged by them. The network scan's matcher asks per version, and does not know lines, tracks or advice.
- **The advice is a release that the data names**: a fix, or the newest of a line. The one with the fewest flaws left wins, in the own line if it is supported.
- **Text is read only where the vendor writes it in fixed forms**, and only to lower an answer or to name a fix. A text that nobody can read is kept as unread.

**Reviewed adversarially** (advice, data, table, hostile records; 35 findings, each tried by a second agent, 31 held). The worst: Jenkins before 2.346 was told to stay in a dead line; Git's and Python's advice named releases that do not exist for Windows; one broken CVE record could cost a program all its flaws; one fix for Android turned an updated Chrome Extended Stable into 1117 false hits; a crafted record took 25 seconds per version.

**Two corrections were tried and taken out again.** Leaving out a fix that is far above the others: in NVD's data half of such leaps are real changes of numbering (Opera, Adobe AIR), so an installed new version would be "not compared". Catching every exception per record: it would hide real faults, and the two that were found are corrected where they arise.

**Known limits.** The advice can name a release of a later line. A program that its CNA renames loses its flaws without a word. Seven programs have no list of releases, so the advice is "later than" the last one that is known to be affected.

**Not verified.** The weak points of the note's section 10. That real MongoDB Enterprise and Tomcat services with other names look as the table expects: the names are from the installers, not from a list.

### Installed programs on Windows: the login, the findings and the rest (2026-12-29)

**Why.** Step 1c of `docs/ssh-windows-programs.md`: a login to a Windows host now reads its list of installed programs, and phase 1 is built.

**Decision.** Section 7.1 of the note has what is built and where it differs from the design; rule WP in `report/diff.py` has the comparison of scans. The reasons that are not there:

- **The list is read in memory and dropped.** `ssh/windows_programs.py` gives the table's own program keys, versions that are digits, and numbers. No text from the host can reach the database, the report, the log or an error message, because the record has no field for it.
- **The four commands run last**, after the settings, so that a list that hangs costs nothing of what was read before. A list that was not read to its end is a coverage gap, and none of its programs is judged by it.
- **One finding per program and line, with all its flaws.** Its id holds the exploited ones, so a triage decision ends when one more is exploited. That id changes for other reasons too (CISA's catalogue was missing for a night), so `diff`, `watch` and the notices go by host, program and line.
- **"No update" and "outdated" are two checks**, because the advice is another: limit who can reach the program, or update it.
- **An older line in the list does not repair itself.** A program that is there in two versions of one line is judged by the lowest.
- **`diff` says "updated" only when every entry has a later version.** Everything else that makes a finding go away has a reason of its own, and "not tested again" when the newer scan knew less than the older one.

**Reviewed adversarially** (login and storage, findings and report, comparison of scans, watch and schedules; 23 findings, each tried by a second agent, 22 held). The worst:

- An exploited flaw that was only possible was told nowhere when the program also had one that was sure: the finding counts such flaws and names none, and `watch` and the notices read the names.
- A schedule never told of a program that another scan had seen in between. In steady use: a weekly schedule with a high limit saw it first and kept silent, and the nightly one took it for told. It was so for every finding whose urgency had changed, not only for programs.
- Firefox ESR 60 had no finding: it shared its row with the ordinary Firefox, which has no support dates.
- When a command of the list broke off, the report no longer said that the updates and settings were not judged either.
- "No release fixes it" was said of flaws that a later line does not have, and the block could contradict the finding on what to do.
- An update within a line that is out of support was called "replaced by another finding that covers it", which none did.

The one that did not hold: `diff` closes an updated program although some of its flaws are left. That is written down as a limit, and the report says how many.

The corrections were reviewed once more, with 394 random histories of seven nights. Four faults, all corrected. The worst: a risk that was accepted after a scan by hand had shown it was told by the next scheduled run, because that scan no longer counted. Now what any scan showed before the decision does.

**Known limits.** A version that a program shows on a port and an entry in the list are not known to be the same installation. What is left in an updated program is a number, not names. An entry that only resembles a program is not remembered when the program itself is in the list too. A later line without long-term support is not looked at when another line has it, so "no released fix" can be said although such a line has one (MySQL's innovation releases; seen with made-up data only).

**Checked on real machines** (GitHub's Windows Server 2022 and 2025, 2026-12-29, with the weekly check and a real `db sync`): both lists were read with the guide's own account (244 and 417 names on Server 2022, 254 and 185 on 2025), all nine programs that the check asks for their version had the one that Sussus had read, and the old Python 3.11 and 3.12 were found.

**Not verified.** Windows 10, Server 2016 and 2019, a domain member, and a list with programs that only an administrator would see. The desktop notice and Task Scheduler on Windows. Section 10 of the note has the rest.

### Installed programs on Windows: Microsoft's own programs (2026-12-29)

**Why.** Phase 2 of `docs/ssh-windows-programs.md`. SQL Server, Office, Edge, .NET, Visual Studio and PowerShell are on most Windows hosts, and phase 1 said nothing of them. The owner said yes to the two extra commands the same day.

**Decision.** Section 9.1 of the note has what is built. The reasons that are not there:

- **Microsoft's documents decide, and NVD helps where they are silent.** NVD's ranges for these programs were tried first. They give the newest security-only SQL Server an old flaw, .NET fixes that were never released, and Chrome's numbers as Edge's.
- **A judge of its own for each program** (`matching/microsoft/`), behind the common one of phase 1. The rows look alike and mean different things: SQL Server has two branches, Edge two channels under one name, .NET the numbers of two products, and Office no builds before September 2026.
- **"Not settled" is an answer.** A flaw without a build, a line that Microsoft does not name and a preview's row are not turned into yes or no. The report gives the number, and names the exploited ones.
- **Two commands instead of a wider search.** The list shows SQL Server's first release for ever, and Office's number can be ahead of what is on the disk. Both commands search one key for one value.
- **The instance's name is dropped while the answer is read**, like the names in the list. It is the customer's own text.
- **No Exchange and no SharePoint.** Nobody has seen their entries in a real list, and what Exchange's shows after an update was read out of installers. The rows are stored, so a real entry is all that is missing.
- **`msrc` is not one of the sources whose reader number stops every comparison** (`READERS` in `vulndb/db.py`). Without Microsoft's new rows only these programs are "not compared"; everything else goes on.
- **A document whose program rows cannot be read does not cost the Windows updates.** They are stored, and so are the rows about the other programs. The rows that are gone from a program that lost many are kept, and the document is read again the next time (`_keep_lost` in `vulndb/sources/msrc.py`). Many is: more than half of 50 rows or more, or every row of a program or a version line that had five or more flaws. A program's relatives count with it, because one new name can hit .NET and all its packages, and the packages count as one program. What the document still says of the other flaws is used, unless a build that was there cannot be read any more.
- **One finding per program, also when its exploited flaws are only possible.** They lead the finding when no sure flaw is exploited, and the title says which kind they are. An old WebView2 has two sure flaws and 28 exploited possible ones, and told of the two alone it looked better than a newer one.
- **SQL Server 2014 and older are judged by their support only.** Sussus does not read Microsoft's rows about them. They have been out of support since July 2024 at the latest, so the advice would be the same. The report says that their flaws were not compared.
- **A version that was not found is a gap.** When the list names SQL Server and its own command gave nothing, the host is not said to be without findings on it.
- **The schedules must be confirmed once more** (`LOGIN_LIST` 3): the confirmation names the two new commands.

**Reviewed adversarially** (the reader, the developer tools and browsers, SQL Server and Office, the words, two points in time; 39 findings, some of them the same, all reproduced and corrected). The worst:

- An old WebView2 got a milder finding than a newer one (the point about exploited flaws above).
- An SQL Server whose version could not be read took its coverage gap away, and the host looked fine.
- When endoflife.date was one release behind Microsoft, an outdated Visual Studio was called the newest, and its fix "not released".
- ASP.NET Core's flaws were counted against a .NET Runtime alone.
- A document of Microsoft's that was missing while the new reader read everything again never got its program rows, and nothing said so.
- `watch` gave a desktop notice every month, when the month's own version of Visual Studio went out of support.
- A test version of .NET 11 kept an updated .NET 8 "not tested again".
- The number that tells whether two comparisons were made by the same code left out the new package, so a corrected rule would have looked like news from the data.

**The corrections were reviewed once more** (the data and the judges, the words and two points in time): 11 findings, all corrected. The worst: a .NET was told as updated while a vulnerable one for another kind of processor stood in a list that was not read that night. A runtime whose list was not read is unknown instead of as old as the other parts. Also corrected: CVE-2026-96233 has "ASP.NET Core" in its title and is in the runtime too (Microsoft gives .NET Framework updates for it); one program that Microsoft calls something else held back the document for all of them; and SQL Server 2014 was "most likely not vulnerable" when there was no data on its support.

**And those corrections a third time**: 15 findings, most of them made by the corrections themselves. One was serious: a document where one program had lost its rows also lost Visual Studio's, without a word, when the two had flaws in common. What to keep was decided per program by the number of rows. Now it is decided by which flaws are gone from which version line. The other that mattered was a .NET that was never told as updated, because a list that nobody could read had once shown a *current* .NET. A finding now records which lists show a part with one of the flaws (`behind`), and only those must be read. The first try compared version numbers instead, and closed six findings too early in 2,500 random pairs of logins. 14 are corrected, each with a test that fails on the code before it, and one is the first of the known limits.

**A last look, at these corrections only**: 6 findings, all corrected, each with a test that fails on the code before it.

- A version line that Microsoft itself withdraws looks like one that got a new name, so its rows stay. But the rows of the program's other lines were kept too, and a corrected build was never used. Now only what is gone is kept.
- A product that Sussus does not know yet (SQL Server 2028) made a withdrawn row of a known one stay, when it had stood beside it all the time. Only a name that is new for the flaw counts as a new name.
- .NET's packages could all be lost at once without a word, because none of them has five flaws alone.
- A .NET on a host where one of the two lists can never be read was never told as updated, and `sussus watch` gave desktop notices about versions that were gone. The rule that a list nobody has read must be read first is out. In its place `watch` remembers a list that showed the old version on an earlier night and that no login has read since, now for every program (`owed` in `watch/compare.py`).
- A record from before `behind` existed made an updated program "not tested again".

23,492 random nights of documents and 7,500 random pairs of .NET logins broke none of the rules that test programs held them to.

What held: 51 builds of SQL Server and 17 of Office against another program that read the 132 raw documents; 84,735 random answers without a crash; no instance name in the database, the log or a report.

**Known limits.** An old .NET entry that stays beside a newer one is told as new on a night when only the list with the newer one is not read. `diff` compares two scans and knows of no third: when a list has not been read in either of them, a program that is updated in the other list is told as updated, and an older one in the unread list shows only as the coverage gap that the report has for the list. Rows stay when Microsoft withdraws them for more than half of a program's flaws, or for a whole version line that had five or more. Nothing tells that from a new name, so the document is read again every night and `db sync` says so each time. Microsoft's documents leave out .NET 10.0 on Windows for 22 flaws, and 36 pairs of a flaw and a line are in neither source. Visual Studio's number of flaws is "at least". Two old builds of Edge get a false flaw each or two, and the Extended Stable channel can be told wrongly for 19 old ordinary builds. Which part of .NET a flaw is in is not kept, so an update of another part closes the finding as updated. The list can show Edge's new version while the old one still runs. How many instances of SQL Server have the same version is not told. A 32-bit SQL Server on a 64-bit Windows has its key in another place, which is not read: the host then gets a coverage gap ("version not found").

**Not verified.** An SQL Server engine and an Office LTSC on a real host: GitHub's machines have neither, so the two commands have only been run where their keys are missing, and against the lab's typed-in answers. (The other programs were read on GitHub's Server 2022 and 2025 the same day, after a real `db sync`: Edge, WebView2, .NET, Visual Studio and PowerShell had the versions that their own files say. A .NET that was unpacked and not installed is not in Windows' list, and is not seen.) What `PatchLevel` shows after an uninstall, and `OfficePackageVersion` after an update. An Edge on the Extended Stable channel. The names of these programs on Windows in another language.

### The report's list of what to do (2026-12-29)

Design and as built: `docs/report-action-list.md`; fields and columns: `docs/report-format.md`. The report had one article per finding, and 716 findings on eight Linux machines were five things to do. The section "What to do" ("Dette bør gjøres") says what, on which hosts and in what order. It takes the place of the five highest findings in the summary, and is in the JSON (`action_list`), in a column of the CSV and in a file of its own (`-actions.csv`) for a ticket system.

**Decisions** (the owner's four questions in the note are not answered; built as recommended):

- **Nothing is judged anew.** The list is made from the report's findings in the report's own order, for every output by the same code (`report/actions.py`). It changes no finding and no id, and no host is asked for more. `diff` had to change: see the two rules and `DiffEntry.looked` below.
- **Every open finding has one place**: a group of hosts that are told the same and have the same mark, a question, or a finding that asks for nothing. A test goes through every check, so a new one cannot be forgotten.
- **One rating for a row would be wrong for most of its hosts**, so the hosts stand in groups, each with its own mark.
- **What a Linux distribution keeps up to date is not told to get a new version number.** The rule is the one that `sussus watch` has (`HostFacts`). It counts only when the distribution's advisories name the package, which the scan now records (`named_sources`): a build from EPEL has the same kind of version number and nobody's advisories.
- **What an update leaves is said.** The release to install can have the exploited flaw too, and a .NET that is "updated" by installing the next line stays on the host. The comparison knows both and records them (`advice.then`, `last_of_line`, `last_of_line_exploited`).
- **A host that was not looked at is not done.** With an earlier scan the section has three lists: done, no longer found, and not looked at this time. The last two are there because "Done: Redis accepts commands without authentication" is no sentence, and because a machine that was switched off would else close its own ticket. The file has a row for each.
- **`diff`'s reasons are sorted into those that mean fixed and those that do not** (`FIXED`, `_NOT_FIXED`). A new reason fails a test until somebody has decided.
- **The apt command got `--with-new-pkgs`.** Without it apt never installs a new kernel, and the host restarts into the old one. The weekly check now runs the printed command on Debian 12 and 13 and Ubuntu 22.04 and 24.04, restarts and scans again: nothing was left that apt could update (2026-12-29).

- **New means that the earlier scan looked there.** `diff` compares the scans the other way round for each new finding (`DiffEntry.looked`), with the rules that decide whether a finding that is gone was looked for. A flaw that became known since then is new.
- **`diff` has two more rules** because the list would have told a customer that something was done: a package that is installed in the same version, and an end of life of the same release, are closed as `data_changed` and not as "the check ran again"; and a package without an update that got one is `replaced`. The second look made the first of them whole: the same build of Windows seen from the network, releases that have no advisories (Fedora, Oracle Linux), Debian's kernel, and `login_showed_support` for an end of life that a login shows not to hold (paid updates, LTSC).

**Reviewed adversarially** by three readers and one who tried to refute them: 41 findings, and all held (five in part). Section 7 of the note has the worst. **The corrections were looked at once more** by two readers, each with somebody who tried to refute them: 21 findings, 19 held and two in part, all corrected. Half were older than the corrections. The worst was a decision about one finding that hid an exploited one on the same host, which nobody had looked at since: it stood neither in the list nor under "not looked at". **Those corrections were read once more**, by one reader and one who tried to refute it: five findings, four held and one in part, all corrected. The worst was older than all of them: "Install the Windows updates" was done, with EternalBlue behind a port that a firewall had closed, because another update was in place. A closed port is settled by the same flaw in the same version elsewhere, or by a login that read the host; by nothing else.

**Known limits.** The list says nothing of which findings one command would accept (question 4). A report of a scan from before this entry cannot tell a distribution's package from another repository's, and says "check that the distribution's updates are installed".

**Not verified.** Section 5 of the note.
