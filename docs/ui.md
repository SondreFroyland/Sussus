# Starting a scan without writing YAML: profiles, `sussus new` and `sussus ui`

Three ways to start a scan, all with the same rules underneath:

| Front end | For |
|---|---|
| `sussus ui` | A local web page: choose a kind of scan, fill in a form, preview, start, follow it live, write reports, compare scans, manage profiles. |
| `sussus new` | The same questions in the terminal, one at a time. |
| `sussus scan FILE --profile ID` | A hand-written or saved engagement file; unattended runs. |

`sussus new` and `sussus ui` write an ordinary engagement file
(`engagements/<id>/engagement.yaml`, mode 0600) and validate it with the same parser as a
hand-written one. The file is what is hashed into the audit log and stored with each
scan, so a scan started from the web page can be repeated or resumed from the command
line:

```sh
sussus scan engagements/LAB-20261203-1415/engagement.yaml --profile web
```

Nothing is relaxed for the new front ends: the scope guard, the time window, typing the
engagement id to start, the audit log and the rate limits are the same code
(`sussus.service.scan`, shared by all three).

## Own system or client engagement

Each engagement has a basis (`engagement.basis` in the file):

- `own_system`: you own or run every target (your lab, your home network). The form asks
  only for targets and your name; Sussus fills in the client ("Own system / lab"), names
  you as the person who authorised the test and records the time you confirmed ownership
  as the agreement reference. The model refuses public addresses for this basis, whatever
  `allow_public` says: testing something on the internet needs a client engagement.
- `agreement` (the default for hand-written files): a written agreement with the owner.
  The form asks for the client, who authorised the test (name, role, contact) and the
  agreement reference. Public addresses need the extra `allow_public` confirmation, as
  before.

The report cover and `sussus scope validate` show the basis.

The id is generated (`LAB-YYYYMMDD-HHMM` or `<CLIENT>-YYYYMMDD-HHMM`) unless you give one;
a generated id that already exists gets a `-2`, `-3` suffix. An existing engagement file is
never overwritten with different content.

Speed presets set the engagement's limits:

| Preset | global req/s | per host req/s | per host parallel | hosts parallel | port scan pps |
|---|---|---|---|---|---|
| gentle | 10 | 2 | 1 | 4 | 100 |
| normal | 50 | 5 | 2 | 10 | 300 |
| fast | 200 | 20 | 4 | 16 | 1000 |

Answers you give (your name and contact, the last client and authoriser, profile and
speed) are remembered in `~/.sussus/operator.json` to fill in the next form. Targets are
not remembered.

## Scan profiles

A profile says which ports to scan and which checks to run, like a policy template in
other scanners. Version matching against the local vulnerability database always runs.

| id | Name | Ports | Checks |
|---|---|---|---|
| `discovery` | Host discovery | top-100 | none |
| `quick` | Quick scan | top-100 | all |
| `basic` (default) | Basic network scan | top-1000 and those of the checks | all |
| `full` | Full scan | 1-65535 | all |
| `web` | Web applications | 80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9443 | web, tls |
| `tls` | TLS/SSL | 443, 465, 636, 853, 990, 993, 995, 3389, 5986, 8443, 9443 | tls |
| `infrastructure` | Infrastructure and services | top-1000 and those of the checks | ssh, smb, rdp, dns, service |

```sh
sussus profiles list
sussus profiles show web          # the profile as YAML, with the checks it selects
sussus scan engagement.yaml --profile tls [--ports 443,8443]   # --ports overrides the profile
```

The port-scan budget (`port_scan_pps`, set by the speed) is shared by the hosts scanned at
once: one host gets all of it, many hosts get `port_scan_pps / max_hosts_parallel` each.
Only hosts that discovery found up count, so a `/24` with one live host scans that host at
the full budget. The dry run cannot know that and shows the rate with every address up.
The port sweep keeps up to 8 probes outstanding per host at every speed; service detection
and checks keep to `per_host_concurrency`.
`full` on many hosts at a gentle speed can need longer per host than the host timeout
(15 minutes); the dry run and the preview warn when that is likely, because a host that
times out is reported without any open port.

`--no-checks` is the same as a profile without checks. A resumed scan must use the
profile it started with. The whole profile is stored with the scan; the `scan_authorized`
and `dry_run` audit records name it and list the checks it selected, and the report names it.

### Custom profiles

Custom profiles are YAML files named `<id>.yaml` in the profiles directory (`profiles/`,
or `--profiles-dir`). The web UI's profile editor writes them; you can also write them by
hand. Example: [examples/profiles/web-and-ssh.yaml](../examples/profiles/web-and-ssh.yaml).

| Field | Meaning |
|---|---|
| `id` | 2-40 characters, `a-z`, `0-9` and `-`; must match the file name and must not be a built-in id |
| `name`, `description` | English text; `translations.nb.name` / `.description` for Norwegian |
| `ports` | as `--ports`: `top-100`, `top-1000`, `1-65535` or a list such as `22,80,8000-8100`. `top-1000+checks` adds every port that a chosen check is for: Nmap's thousand most common leave out Redis, MongoDB, the Docker API, Jellyfin, Plex and more |
| `checks.enabled` | `false` runs no checks |
| `checks.categories` | `all`, or a list of `web`, `tls`, `ssh`, `smb`, `rdp`, `dns`, `service` |
| `checks.include` / `checks.exclude` | check ids to add to or remove from the categories |
| `skip_discovery` | treat every target as up (no ping) |

Files are read with the same strict loader as engagement files: unknown fields, unknown
check ids and a selection that ends up empty are errors, reported by `sussus profiles
list`. A selected category keeps new checks added to it later; single checks chosen in the
editor are stored under `include`.

## The web UI

```sh
sussus ui                 # opens the browser
sussus ui --no-browser    # only prints the link
```

Sussus prints a link such as `http://127.0.0.1:41723/?token=...` and opens it. Keep the
terminal open: Ctrl+C stops the UI; a running scan is stopped cleanly first (it can be
resumed), and a second Ctrl+C exits at once with code 5.

Pages: the dashboard (engagements and their scans), *New scan* (profile cards, then the
form), the preview, the scan page (stages, hosts and open services, findings per severity,
updated every two seconds; Stop and Resume; once the scan has stopped, the assessment per
host: Sussus's suggested level with its basis, and a form to set another level with a reason,
written to the audit log with `"via": "ui"` and the operator name from the last form, or
the OS account), the engagement page (rescan with another
profile, reports, diff between two scans, notices, and when the scans were last compared with new
vulnerability data), and *Profiles*. Once `sussus watch` has found something after a scan, its page
lists it under "Found after the scan" ([`new-cves.md`](new-cves.md)); the UI itself does not sync or
compare. A finished engagement file can
also be pasted on the dashboard.

The web UI and `sussus new` are in English only. The report language (Norwegian or English) is still a
choice in the form, on the scan page and in the wizard.

A report opened from the UI has a bar at the top with links back to the scan and the
engagement and the JSON/CSV downloads. The bar is added when the UI serves the page; the
report file itself is unchanged, and the bar is not printed.

The preview is a dry run: it shows the plan (stages, ports, checks, limits, the
engagement file) and writes a `dry_run` record with `"via": "web-ui"` to the audit log;
no packet is sent and the engagement file is not written yet. Start is enabled once you
type the engagement id, and it starts exactly the previewed file and plan.

### Authenticated SSH

An engagement with an `ssh:` section logs in from the UI as from the CLI
(`docs/ssh-ui.md`). The section comes from an imported or opened file, or from the *New
scan* form's "SSH login" fieldset (`docs/ssh-ui-new-scan.md`): a level, sudo, an optional
`known_hosts` path, and one row per login (hosts, user, credential name, port, host keys,
allow root login). **Fetch host keys** asks for the engagement id, then completes the key
exchange with the rows' single hosts (no credential, on the audit log) and lists each
offered key with its fingerprint, unticked. Compare it with the server's own
(`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) and tick it: only ticked keys go back
into the row. The engagement id stays the same from that fetch to the scan. A profile
without SSH (Discovery, Quick, Web, TLS) gets a warning in the preview: it logs in
nowhere. The preview lists the SSH
targets, the level and the read-only commands, and the pinned host keys or the
`known_hosts` file. The confirmation form takes the path of the credentials file, the same
YAML as `--ssh-credentials`, read by the `sussus ui` process when you press Start; a
relative path is read from the directory `sussus ui` was started in. The path is remembered
in `~/.sussus/operator.json`.

A key with a passphrase or a `password: prompt` entry: Start sends nothing and the page
comes back with one password field per such credential. The values go only in that POST,
are passed to the log redactor, are never written or sent back in a page, and are dropped
with the scan, so a retry (or a resume) asks again. A browser may offer to save a password
field; decline. Errors are the CLI's texts and name the credential, never a value.

The scan page counts the port stage in ports (checked/to check) next to the hosts. With
the connect engine the count is exact. With Nmap it is Nmap's own percentage of its port
scan, every 2 seconds, and only when `sussus ui` runs in a terminal (Nmap writes no
progress without one); otherwise a host's ports count when its scan ends.

One scan runs at a time. The engagement's rate limits are per scan, so two scans side by
side would double the load on a target.

### Excluded paths

The *New scan* form's "Paths never requested" field takes path prefixes (`/app/admin/`
`/app/logout`, separated by spaces, commas or new lines) and writes them as `exclude` on
every web target, like the form-paths field. Each must start with `/` and hold no host,
space, `?` or `#`; another entry refuses the form and names it. "Paths never requested on
one application" adds paths for a single target: one line per target, its base URL from the
web-target list first (written the same way, or the form is refused), then its paths, as in
`https://app.example/ /app/admin/ /app/logout`. A target gets the shared paths and then its
own, each once, at most 50 (the engagement file's limit). The engagement summary lists them
per target ("never requests ...").

`sussus new` asks the same after the web environment: the shared paths, then, when there
is more than one web target, more paths for each target in turn (Enter for none). A path
that is not a valid prefix is named and asked again.

It then asks, per web target, whether to test it logged in with a session cookie of a test
account (`session: cookie`). When such a target is in the scan and you start it at once,
`sussus new` asks for the session file's path, the same file as `--web-session-file`, read
with the same checks (a file others can read is named and asked again); Enter starts
nothing and prints the `sussus scan` command with `--web-session-file <PATH>`. The value is
never printed, stored or logged; the audit names the cookies.

### Web session cookie

A web target with `session: cookie` comes from an imported engagement or from the *New
scan* form's "Log in with a session cookie" field: web applications from the form's own
list, one per line, written exactly as there (a URL that is not on the list is refused, so
a typo never sends the cookie elsewhere); the other targets are tested without it. The
engagement summary marks such a target "logs in with a session cookie". The confirmation
form then adds a **Web session** field: the path of the session file, the same as
`--web-session-file` (`name=value` cookies, chmod 600), read when the scan starts and sent
to those targets only. The page comes back with the path, never the file's content; the
path is not remembered, and a resume asks for it again (the resume form has the same
field).

### Security model

The UI is a local listener on the operator's own machine. It is the only listening
socket in Sussus (`sussus.net.ui_server`), and it is built to be reachable only by the
operator who started it:

| Threat | Defence |
|---|---|
| Someone on the network | The address is fixed to 127.0.0.1 in code; there is no option to change it. |
| Another user on the same machine | Every request needs a session cookie. The browser gets it only by opening the link with a 256-bit random token that `sussus ui` prints; the token is exchanged for an `HttpOnly; SameSite=Strict` cookie and removed from the address bar. Token and cookie are compared in constant time and change on each start. |
| A web page in the operator's browser (CSRF) | The cookie is `SameSite=Strict`, and every POST also needs a per-process CSRF token and, when the browser sends one, an `Origin` of this UI. |
| DNS rebinding (a hostile name re-pointed to 127.0.0.1) | The `Host` header must be `127.0.0.1:<port>` or `localhost:<port>`. |
| Script injection | Jinja2 autoescaping; a strict Content-Security-Policy (`script-src 'self'`, no inline script or event handlers, no other origins, `frame-ancestors 'none'`). Reports are served with their own policy that allows no script at all. |
| Path tricks | Engagement, scan, profile and report names are checked against fixed patterns; static files are served by name from a fixed list. |
| Large requests | Bodies over 1 MiB are refused. |

Responses also carry `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
`Cache-Control: no-store` and `Referrer-Policy: same-origin` (not `no-referrer`, which
makes browsers send `Origin: null` on form posts). The link printed in the terminal
grants access to the UI: do not paste it anywhere.

## Not verified

- SSH from the UI is tested in-process against an asyncssh server on 127.0.0.1
  (`tests/unit/test_ui_app.py`). A New-scan SSH scan of the lab's .180 is in the lab job
  (`test_ssh_scan_set_up_in_the_web_ui_logs_in_once`). The New-scan SSH path was walked
  through in headless Chromium against 127.0.0.1 (`docs/ssh-ui-new-scan.md`, "Built").
- The web UI was walked through in Chromium (Playwright) on Linux, against a local test
  server, with the connect engine. Other browsers, Windows/WSL and a scan through the UI
  with the Nmap engine or against the Docker lab have not been run.
