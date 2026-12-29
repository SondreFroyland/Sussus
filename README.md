# Sussus

A network and web vulnerability scanner for **authorised** security testing.
Sussus detects and reports; it never exploits.

> ## Authorised use only
>
> Scanning systems without permission is illegal in most jurisdictions,
> including under the Norwegian Penal Code (§ 204).
> Only use Sussus against systems you own, or where the system owner has given
> **written** permission that covers the targets, the time window and the
> type of testing. Sussus will not start without an engagement file that
> records who authorised the test and a reference to the agreement, and it
> writes an audit log of everything it does. You are responsible for staying
> within that agreement.

## Status

Version 0.1.0, phases 0-6 of [ARCHITECTURE.md](ARCHITECTURE.md) done:
engagement files and scope enforcement, discovery, a local vulnerability
database, 150 built-in checks, reports (HTML, JSON, CSV in Norwegian or English)
and scan-to-scan diffs. Since then: scan profiles, a local web UI (`sussus ui`),
a terminal wizard (`sussus new`) and web application testing in three levels
(crawl, inert probes, form submission; see below). How each acceptance
criterion is shown: [docs/acceptance.md](docs/acceptance.md).

## Install

Python 3.12 or newer. Straight from GitHub, with pip (a virtual environment or
[pipx](https://pipx.pypa.io/) keeps it apart from your system Python):

```sh
pip install "git+https://github.com/SondreFroyland/Sussus"
# or: pipx install "git+https://github.com/SondreFroyland/Sussus"
sussus --version
```

From a checkout, with [uv](https://docs.astral.sh/uv/):

```sh
git clone https://github.com/SondreFroyland/Sussus
cd Sussus
uv sync                  # development: creates .venv from uv.lock
uv build                 # or build a wheel and install it anywhere:
pip install dist/sussus-0.1.0-py3-none-any.whl
sussus --version
```

Nmap is optional. With Nmap installed (`--engine auto`, the default) Sussus
uses it for ports, versions and the SMB/RDP checks; as root it runs a SYN scan,
otherwise a TCP connect scan with `--unprivileged` (a capability such as
`CAP_NET_RAW` on the binary is not used; on Windows Nmap would otherwise use Npcap). Under
WSL a root scan still connects (`-sT`) and skips UDP, because replies to raw port probes were
lost there; discovery as root (ARP, ICMP) is kept. Nmap's version detection also runs Nmap's own `version` scripts,
with Nmap's User-Agent. Without Nmap the built-in connect engine names services from a
port table and banners, recognises TLS on conventional HTTPS ports by one handshake
(see Known limits), and checks that need Nmap are recorded as not run.

## Quick start

```sh
sussus ui      # a local web page: pick a kind of scan, fill in a form, preview, start
sussus new     # the same questions in the terminal
```

Both write the engagement file for you (step 1 below), show the plan before
anything is sent, and start the scan once you type the engagement id. Choose
*own system / lab* for machines you own or run (private addresses only), or
*client engagement* to record who authorised the test. The web UI listens on
127.0.0.1 only and needs the secret link it prints. Details and its security
model: [docs/ui.md](docs/ui.md).

Scan profiles choose the ports and checks (`sussus profiles list`):

| Profile | Ports | Checks |
|---|---|---|
| `discovery` | top-100 | none (versions are still matched) |
| `quick` | top-100 | all |
| `basic` (default) | top-1000 and those of the checks | all |
| `full` | 1-65535 | all |
| `web` | common web ports | web, tls |
| `tls` | common TLS ports | tls |
| `infrastructure` | top-1000 and those of the checks | ssh, smb, rdp, dns, service |

Custom profiles are YAML files in `profiles/` (the web UI has an editor); see
[examples/profiles/web-and-ssh.yaml](examples/profiles/web-and-ssh.yaml).

## A scan, step by step

1. **Write the engagement file** (start from
   [examples/engagement.example.yaml](examples/engagement.example.yaml)): who
   authorised the test and under which agreement, the targets and exclusions,
   the time window, the rate limits and the report language. Public addresses
   need `allow_public: true`; Sussus refuses to start on a missing or invalid
   file, outside the window, or on a target that is not listed.
2. **Look before sending anything:**

   ```sh
   sussus scope validate engagement.yaml   # how each scope entry is read
   sussus scan engagement.yaml --dry-run   # exactly what would be scanned; sends no packet
   ```

3. **Scan.** Sussus prints the engagement and asks you to type its id
   (`--confirm-authorization ID` for unattended runs, after reading it):

   ```sh
   sussus scan engagement.yaml [--profile basic] [--ports top-1000|22,80,443] [--engine auto|nmap|connect]
   ```

   `--ports` overrides the profile's ports.

   Ctrl+C stops cleanly: work in flight finishes, the rest stays pending, and
   the exit code is 5. A second Ctrl+C aborts. Resume with
   `sussus scan engagement.yaml --resume SCAN_ID`, using the same `--profile`
   and `--ports`.
   A resume re-checks the engagement file: if it changed, pass
   `--accept-scope-change` to continue under the current file (targets no
   longer in scope are skipped and logged). A completed scan cannot be resumed.
4. **Report and compare:**

   ```sh
   sussus report engagement.yaml [--scan ID] [--baseline ID] [--lang nb|en] [--format html,json,csv,actions]
   sussus diff engagement.yaml [OLD NEW] [--json]
   ```

   The report starts with one list of what to do: 723 findings on eight hosts can be five
   actions, each with its hosts, and what comes first. `actions` is the same list as a CSV
   file with one row per action and host ([docs/report-action-list.md](docs/report-action-list.md)).
   Findings are sorted by priority (CVSS, EPSS and CISA KEV, then
   confidence; see [docs/priority.md](docs/priority.md)). Every finding carries evidence, the
   source of its severity and a confidence (`confirmed`, `probable`,
   `possible`). A diff only calls a finding *closed* when the new scan ran the
   same check on the same service; otherwise it is *not re-tested*. Formats:
   [docs/report-format.md](docs/report-format.md).

   A finding the owner accepts, or that turns out to be a false positive, can be
   suppressed with a reason and an optional last day; it is recorded in the audit
   log and moves to its own section of the report (never out of it):

   ```sh
   sussus triage accept engagement.yaml FINDING_ID --reason "..." [--until YYYY-MM-DD]
   sussus triage false-positive engagement.yaml FINDING_ID --reason "..."
   sussus triage list engagement.yaml
   sussus triage clear engagement.yaml FINDING_ID
   ```

   Each host also gets an assessment: *most likely vulnerable*, *somewhat
   vulnerable* or *most likely not vulnerable*. Sussus suggests one from the
   findings, KEV and what it could not check (rules in `findings/verdict.py`);
   the operator can set another per scan, on the scan page of the web UI or
   here. Reports show both, with who set it and why; it is written to the audit log:

   ```sh
   sussus verdict list engagement.yaml [--scan ID] [--json]
   sussus verdict set engagement.yaml HOST likely|somewhat|unlikely --reason "..." [--scan ID]
   sussus verdict clear engagement.yaml HOST [--scan ID]
   ```
5. **Verify the audit log.** Each scan appends to a hash-chained JSONL log
   (`audit/<engagement id>.jsonl`) and prints its *head* (record count and last
   hash) at the end. Keep the head somewhere other than the scan host:

   ```sh
   sussus audit verify audit/ID.jsonl --expect-records N --expect-hash HEX
   ```

6. **Scan again on a schedule** ([docs/scheduled-scans.md](docs/scheduled-scans.md)). The
   operator confirms once, typing the engagement id and then `schedule`; the confirmation
   is bound to the engagement file's hash and holds 90 days at most, never past the
   window. A client engagement needs `recurring: true` (the agreement allows repeated
   scans). Each run is diffed against the schedule's previous run; a new finding, host or
   open port, or a problem, leaves a notice on this machine (`sussus notices`, the web UI,
   a Windows toast with counts only):

   ```sh
   sussus schedule add engagement.yaml nightly --every "daily 02:30" --hours 01:00-06:00
   sussus schedule install engagement.yaml nightly [--apply]   # Windows Task Scheduler
   sussus schedule list engagement.yaml
   sussus notices engagement.yaml
   ```
7. **Hear about new vulnerabilities without scanning again**
   ([docs/new-cves.md](docs/new-cves.md)). Each day the vulnerability database knows more, and
   what the last scans found is compared with it again. Nothing is sent to the targets:

   ```sh
   sussus watch engagement.yaml [--all]      # compare now, and list what is new since the scans
   sussus watch --install 06:40 [--apply]    # every day by itself: db sync, then every engagement
   ```

   A program or package you have that got a serious CVE, or whose CVE entered CISA KEV, gives
   a desktop notice with counts only; the rest is in `sussus notices` and the web UI. The report
   of the last scan shows it under "Found after the scan". A scan older than 90 days is not
   compared any more, and neither is a client engagement after its window.

Exit codes: 0 done, 2 refused (invalid input, scope, window, confirmation),
4 a data source could not be synced, 5 the scan stopped and can be resumed, or `watch` or
`db sync --watch` could not compare everything.

## Vulnerability data

```sh
sussus db sync     # first run downloads about 1.8 GB and builds a 1.9 GB database
sussus db status   # what is loaded, how old it is, and the source notices
sussus db sync --watch   # the same, and then compare every stored scan with the new data
```

The database holds public data only (CVE List, NVD, CISA KEV, EPSS,
endoflife.date, OSV for JavaScript libraries, the Linux distributions' advisories
and Microsoft's update data) and is synced as whole datasets.
A scan looks products up locally, so nothing about a target is ever sent to a
third party. A finding based only on a version number is `possible`:
distributions back-port fixes without changing the version. Sources:
[docs/data-sources.md](docs/data-sources.md).

Nmap names servers such as nginx, but not the program behind them. The check
`web-product` recognises programs from their start page (Grafana, Nextcloud, a
router's login page) with a library of about 3,500 recognisers and, for 50 of
them, reads the version that the program gives to anyone;
[docs/web-products.md](docs/web-products.md).

For 54 programs, 93 checks then look for a login that is off or missing and for a set-up
nobody finished: a Sonarr or Node-RED open to everyone, a Portainer or Gitea whose first
visitor becomes administrator. Where anyone may make an account, or read something that is
often public on purpose, the report has a note about it. They read the
start page and at most two fixed pages more, with GET or HEAD, and never try a password
([docs/web-weaknesses.md](docs/web-weaknesses.md)). An answer that fits neither the open nor
the closed state is reported as a gap, not as safe.

This product uses the NVD API but is not endorsed or certified by the NVD.

## Checks and plugins

`sussus plugins list` validates and lists every check. New checks go in a
directory passed with `--plugin-dir`, no core change needed; see
[docs/plugins.md](docs/plugins.md). YAML checks describe one fixed request.
A Python check runs inside the scanner process, so an external one is only
loaded with `--trust-plugin-code`, after you have read it; its file hash goes
into the audit log.

## Web application testing

An optional `web:` section in the engagement file turns on testing of web
applications, in the spirit of an active scanner such as ZAP but without
exploitation. Design and every rule: [docs/web-app-testing.md](docs/web-app-testing.md).

| `web.level` | What is sent |
|---|---|
| `off` (default) | nothing beyond the per-service checks |
| `passive` | a crawl with GET inside each target's origin and base path, and page checks (CSP, framing, forms without a CSRF token or over HTTP, password autocomplete, session ids in URLs, mixed content, error pages, SRI, DOM sinks) |
| `active` | also inert markers in query parameters: reflected XSS, open redirect, header injection, SQL errors, path traversal by comparison, include errors, stored input; DOM XSS in a contained headless browser |
| `full` | also the POST forms listed under `forms.allow` (path prefixes on a segment boundary: `/app/comment` allows `/app/comment/new`, not `/app/commentadmin`): the same probes in form fields, stored XSS and, with a session, a verified CSRF check |

`intrusive: true` adds probes that make the target do something: SQL and
command injection by delay (`sleep`) and `echo`, SSTI, SSRF and remote
inclusion against Sussus's own callback listener, and a confirmed read of a
known harmless file. Every template is fixed; the only variable part is a
`sus...` marker.

```yaml
web:
  level: active
  intrusive: false
  targets:
    - url: http://10.0.0.5/app/          # the host must be in scope.include
      environment: test                  # production | staging | test
      exclude: ["/app/admin/"]
      session: none                      # cookie: see --web-session-file
      forms: { allow: ["/app/comment"] } # level full only
```

- Levels `active` and `full` apply only to targets listed by URL. Links that
  read like they change data (logout, delete, ...) are never requested; the
  report counts them.
- A production target at level `full` or with `intrusive` needs a second yes
  (`--confirm-production ID` when unattended).
- `full` never submits a form with a password or file field, a multipart body,
  a `_method` override or a deny-listed name. Each POST needs a submission
  permit from the scope guard, and the report lists every submission under
  *Data left behind by this scan* with the markers to search for.
- `--web-session-file PATH` gives a test account's cookie (`name=value`,
  `chmod 600`) to targets with `session: cookie`. It is sent to their origin
  only and never stored or logged; a 401 or a redirect to a login page stops
  that target's crawl.
- The DOM checks need the `browser` extra (`pip install 'sussus[browser]'`,
  then `playwright install chromium`, or `SUSSUS_CHROMIUM=<path>`). Without it
  they are recorded as not run.

## Known limits

- The connect engine recognises TLS only where it probes for it: on
  conventional HTTPS ports (443, 8443, 6443, 8501, 6984 and the like) by one
  TLS handshake, and on conventional plain-HTTP ports (80, 8080, 9000 and the
  like) when the server refuses the plain `HEAD` request the way Go, nginx
  and Apache do. TLS on any other port (an HTTPS API on an unusual port,
  IMAPS and other non-HTTP TLS) is taken for plain: its HTTP checks speak
  plain HTTP and its TLS checks run on the usual TLS ports only. It also
  cannot run the SMB and RDP checks (they need Nmap). A diff against an Nmap
  scan calls the findings it could not re-test *not re-tested*, never fixed.
- A port that answers three checks in a row with nothing (a TLS port that
  wants a client certificate, for example) is asked once whether it answers at
  all (`HEAD /`, or a TCP connect for other services). If it does not, it gets
  no further checks except the TLS ones; those are recorded as `no_result`. A
  host that stops answering keeps the findings made before it did.
- The static check on Python plugins catches mistakes and known tricks; it is
  not a sandbox. `--trust-plugin-code` is the control.
- UDP covers only a short fixed list (53, 111, 123, 2049, 11211), and only with
  Nmap running as root. UDP/161 is never scanned: SNMP would need
  community-string guessing.
- Version-based findings cannot see back-ported fixes; they stay `possible`.
- Web: the Windows command and SQL Server delay templates are not verified (the
  lab is Linux). A callback that a firewall drops is reported as not detected,
  not as safe, and a diff never closes an SSRF finding. In the web UI, the session file
  is a path on the confirmation page (imported engagements only). In the browser, requests of a SharedWorker and WebSockets
  opened in a worker are not seen by the route handler; only the browser's own
  lack of network stops them (the milestone 8 review found nothing getting out).

## Lab

`lab/` holds a Docker Compose lab with deliberately weak services and hardened
twins on an isolated network, plus two canary hosts that log every packet they
receive. See [lab/README.md](lab/README.md).

```sh
SUSSUS_LAB=1 uv run pytest tests/integration   # needs Docker; about 30 minutes
```

## Safety properties

| Property | How |
|---|---|
| Nothing outside scope is contacted | Every address needs a permit from `ScopeGuard`; only the `sussus.net` package can open sockets, and a test enforces that |
| DNS and redirects cannot widen scope | Hostnames are resolved by Sussus and each address is checked; redirects are checked hop by hop and never followed blindly |
| Private addresses by default | Public ranges need `allow_public: true` and operator confirmation |
| Detection only | The HTTP client only has `GET`, `HEAD` and `OPTIONS`. Web level `full` posts listed forms only, each with an HMAC permit from the scope guard that the transport checks again, and reports what it left behind |
| The browser reaches only the target | Every request of a page, frame or dedicated worker of the headless Chromium is routed through the scope-checked HTTP client; other origins, WebSockets, service workers and non-GET methods are refused, and the browser has no network of its own (an empty network namespace) |
| Traceable | Identifying User-Agent, hash-chained append-only audit log |
| The web UI is the operator's alone | Bound to 127.0.0.1 in code; secret start link, `SameSite=Strict` cookie, CSRF token and `Origin` check, `Host` check, strict CSP |

## Development

```sh
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest -n 8 --dist worksteal   # all tests, in parallel; without -n for a single file
```

## License

MIT, see [LICENSE](LICENSE). The recognisers in `src/sussus/recognition/library.jsonl` come from
[Nuclei templates](https://github.com/projectdiscovery/nuclei-templates), also MIT
(`LICENSE.nuclei-templates` beside the file).
