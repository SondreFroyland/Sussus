# Web application testing: design (levels 1-3)

Status: **approved by the owner on 2026-12-03**, with the changes recorded in section 9
(production allowed with a warning, the headless browser now, and five intrusive probe
families added). Implementation follows the phases in section 10; this document is updated
as each phase lands. Rule 3 of `ARCHITECTURE.md` section 2 is amended accordingly.

The owner asked for web application tests for XSS, CSRF and similar weaknesses the way
OWASP ZAP does, without exploiting them. There are three levels and one extra switch, each an
opt-in that the authoriser signs in the engagement file:

| Level | Name in the engagement | What Sussus sends | Rule changes |
|---|---|---|---|
| 1 | `passive` | GET requests that follow links inside one origin (a crawl); no input of its own | none |
| 2 | `active` | level 1, plus GET requests with inert markers in query parameters, and a headless browser that loads pages with markers (section 5.10) | wording of section 5 ("fixed payloads") |
| 2+ | `active` with `intrusive: true` | level 2, plus fixed probes that make the target do something: sleep, echo, fetch our callback URL, read a known harmless file (section 5.8) | rule 3 amended |
| 3 | `full` | level 2 (and 2+ when `intrusive` is set), plus POST submissions of forms found on the target and listed in the engagement | rule 3 amended |

Each level includes the one below. A scan profile can lower the level for one run, never
raise it above what the engagement allows. `intrusive` has no effect at level 1.

## 1. Goals and non-goals

Goals:

- Find the common web weakness classes (reflected and stored XSS, missing CSRF protection,
  open redirect, header injection, SQL error leakage, weak browser-side defences) in
  applications that are in scope, with evidence a developer can act on.
- Keep every existing guarantee: scope in code, only `sussus.net` touches the network, the
  engagement User-Agent, rate limits, the audit log, resume, redacted evidence.
- Each level-2 payload is **inert**: it proves that input reaches the page unencoded, never
  runs code in a browser, never reads data that was not already served, never changes data.
- Each intrusive probe (2+) does the least that proves the weakness: `SLEEP`/`sleep` of a
  few seconds, `echo` of a computed marker, a fetch of Sussus's own callback URL, or reading a
  known, world-readable file whose content is matched by a signature and never stored.

Non-goals (at any level; section 8):

- Exploitation, data extraction, proof-of-concept scripts (`alert(1)` or similar), shells,
  commands other than `echo`, `sleep` and `ping 127.0.0.1`.
- Out-of-band payloads towards third parties: the only callback target is Sussus itself.
- XXE, deserialisation payloads, `UNION`/stacked-query extraction.
- Credential guessing, login forms, account creation, password reset flows.
- WAF evasion (encodings chosen to slip past filters, case tricks, header tricks).
- Coverage equal to ZAP or Burp. Sussus stays a network scanner with a careful web module.
  The report says what was not covered (section 7.1).

## 2. Web targets

Today a check talks to one service by IP literal (`LiveProbeContext.http` builds
`scheme://ip:port/path`), so `Host` is the IP and HTTPS sends no SNI. A web application is
usually a named virtual host with a base path, so the web module works on **web targets**,
not services.

### 2.1 Engagement section

```yaml
web:
  level: passive            # off | passive | active | full    (default: off)
  intrusive: false          # level 2 and 3: the probes of section 5.8 (default: false)
  browser: true             # level 2 and 3: use a headless browser when installed (5.10)
  auto_targets: true        # level 1 only: crawl HTTP services found by the port scan
  callback:                 # intrusive only: where targets reach Sussus (section 5.9)
    address: auto           # auto = the scanner's own address on the route to the target
    port: 0                 # 0 = a free port chosen at start
  targets:                  # required for levels 2 and 3
    - url: https://intranet.acme.example/app/
      environment: production      # production | staging | test   (required)
      max_pages: 200               # default 100, at most 2000
      max_depth: 4                 # default 3, at most 10
      exclude: ["/app/logout", "/app/admin/"]   # path prefixes never requested
      session: none                # none | cookie   (section 7.3)
      forms:                       # level 3 only (section 6.1)
        allow: ["/app/profile", "/app/comments"]
  limits:
    max_requests_per_target: 1000  # crawl + probes, all levels together
    active_requests_per_target: 400
    form_submissions_per_target: 50
    time_probe_seconds: 120        # total induced delay per target (section 5.8.4)
```

Validation (in `engagement/models.py`, so the wizard, the web UI and hand-written files get
the same rules):

- The host of each `url` must be in `scope.include`: an IP address in scope, or a hostname
  listed there (only listed hostnames are ever resolved). Userinfo, fragments and non-ASCII
  hosts are refused, as in the HTTP client.
- `level: active` or `full` needs at least one listed target. Levels 2 and 3 never apply to
  `auto_targets`: an operator must name every application that gets payloads.
- `level: full` needs `forms.allow` on at least one target.
- `web` is part of the engagement file, so it is in the SHA-256, in `scan_authorized` and in
  the confirmation prompt: "Web testing: level ACTIVE on 2 targets (listed below)". With
  `full` the prompt also says "Forms will be submitted; data will be left behind", and with
  `intrusive` "Intrusive probes: the targets will sleep, echo, fetch a callback URL".

### 2.1.1 Production targets (owner's decision 2026-12-03)

A target with `environment: production` may be tested at level `full` or with `intrusive`,
but the operator must say yes to a separate warning after the engagement id:

- CLI: a warning lists the production targets and what will be done to them; the operator
  types `ja` (nb) or `yes` (en). Without a terminal, `--confirm-production <engagement-id>`
  is required, as `--confirm-authorization` is for the id.
- Web UI: a warning box and a checkbox; the start button stays disabled until both the id is
  typed and the box is ticked, and `_start`/`_resume` refuse on the server without the box.
- Wizard: a yes/no question that defaults to no.
- The audit record `scan_authorized` carries `production_confirmed: interactive|flag`.

The warning is not shown when no production target gets level `full` or intrusive probes.

### 2.2 Auto targets (level 1 only)

With `auto_targets: true`, every open HTTP(S) service from the port scan becomes a target
`scheme://ip:port/` with the defaults above, `environment` unknown and level capped at
`passive`. This gives the existing web checks a crawl instead of only `GET /`. A service that a
listed target covers, by the host's address or any of its in-scope names, is not crawled again;
if the scan learns the name only on a resume, the service's own task ends as covered.

### 2.3 Profiles

`ScanProfile` has `web: off | passive | active | full` and `web_intrusive: true | false`.
A profile only caps what the engagement authorises: the effective level is the lower of the
two, and `web_intrusive: false` turns intrusive probes off for a run. The default is `full`
and `true` (the engagement decides), which is what `basic`, `full` and `web` use; `quick` caps
at `passive`; `discovery`, `tls`, `infrastructure` and `inventory` switch web testing off. The
effective plan (`WebPlan.record()`) is stored in `scan_info` and in `scan_authorized`, and a
resume with another effective plan is refused, as with profiles. The report says what a profile
took away (section 7.1).

## 3. Crawler (shared by all levels)

### 3.1 Placement

- `sussus/web/` holds pure code without I/O: the URL model, the HTML parser, the crawl
  frontier and policy, the reflection analysis and the page checks. It is tested without a
  socket.
- Requests go through `GuardedHttpClient.request` with the target's URL (hostname or IP),
  so scope, DNS rules, redirect handling, the body cap, the User-Agent, rate limits and one
  audit record per request apply unchanged. The audit `check` field is `web-crawl`,
  `web-probe:<check-id>` or `web-submit:<check-id>`.
- A small `WebContext` (the web counterpart of `LiveProbeContext`) is the only object the web
  stage gets. It exposes `fetch(url)` for one origin and refuses any other origin before a
  request is built.

### 3.2 Origin lock and URL policy

- Only URLs with the same scheme, host and port as the target, under the target's base path,
  are queued. Links to other origins are recorded (count and host, for the report) but not
  requested, even when the other origin is in scope: it is another target.
- Redirects are not followed by the client. The crawler offers a `Location` to its frontier
  like a link, so a redirect to another origin or to a denied path (`/logout`) meets the same
  rules as a link to it. A redirect counts as the same depth as the page that sent it.
- URLs are normalised (scheme and host lower case, default port dropped, dot segments
  removed, query parameters sorted) and deduplicated. At most 3 query-value variants per
  path and parameter-name set, so calendars and pagination cannot fill the budget.
- Path and query together at most 512 bytes, ASCII after percent-encoding (the existing
  `check_path` rule).
- `robots.txt` and `sitemap.xml` are read as link sources only (open point 9). They do not
  limit the crawl: the engagement does.

### 3.3 Links that are never requested

A GET request can change state, or log in, in a badly written application. The crawler never
requests:

- a path under any `exclude` prefix of the target, `/robots.txt` and `/sitemap.xml` included (the
  crawler asks for those two on its own; until 2026-12-28 it asked for an excluded `/robots.txt`);
- a URL whose path or query parameter *names* match the built-in deny list: `logout`,
  `log-out`, `signout`, `sign-out`, `delete`, `remove`, `destroy`, `drop`, `purge`, `reset`,
  `unsubscribe`, `cancel`, `revoke`, `disable`, `approve`, `confirm`, `activate`, `install`,
  `upgrade`, `restart`, `shutdown`, `checkout`, `pay`, `purchase`, `order`, `transfer`,
  `send`, `guest-login`, `guest-auth` (TeamCity logs a visitor in as guest at
  `/guestLogin.html` and below `/guestAuth/`); whole path segments or names only,
  case-insensitive, after percent-decoding, with `_`/`-` and camel case treated as word
  boundaries;
- a URL whose query has a parameter named `action`, `cmd`, `do`, `op` or `method` with a
  value that matches the list above;
- a request known to change something or log in without such a word, below any prefix
  (`DENY_SEQUENCES` and `_changes_by_get` in `web/urls.py`; seen on the servers themselves,
  `docs/web-weaknesses.md` section 6):

  | Path | What a GET does |
  |---|---|
  | `/Startup/User`, `/Startup/FirstUser` | Jellyfin creates the administrator, without a password, while its set-up is not finished |
  | `/rest/login` | n8n without an owner account hands out the owner's session |
  | `/api/message` and everything below it | ActiveMQ takes a message off the queue |
  | `/i/` or `/i/index.php` with a parameter `step` | FreshRSS ends its set-up at step 5, done or not |
  | a path segment `wizard` | a set-up wizard, like `install`; SABnzbd's stores a language on Windows |

- a last segment `new`, in two places only (below).

**`new`.** HedgeDoc and CodiMD create an empty note for every GET of `/new`; in most other
applications `/posts/new` shows an empty form, and the forms are worth testing. Refused are:

- `new` directly below the target's base path (`/new`; `/app/new` for a target `/app/`). The
  cost is a page `/new` that only lists new things;
- `<path>/new` when the page at `<path>/` has HedgeDoc or CodiMD in its title. When a link to
  `<path>/new` is found and `<path>` has not been read, the crawler reads `<path>/` first.
  That costs one request, and it catches a portal whose only link is `/pad/new`.

Every other `new` is fetched. ARCHITECTURE.md, "GET links that create something or log in",
says why. An application that creates something at another `.../new` needs an `exclude`.

HedgeDoc also copies four help pages (`/features` and so on) into its database the first time
anyone opens them. They are ordinary pages with its own text, and the crawl does open them.
That is accepted.

The rules hold wherever a URL is chosen (`CrawlTarget.refusal`, `request_refusal`): links,
redirects, robots.txt and sitemaps in the crawler, the probes' parameters, the form
submitter's actions, and every request a page makes in the contained browser.

Every skip leaves an audit record with the reason `deny_list` or `excluded`, and the report
lists skipped paths (counts per prefix), so the operator sees what was not tested.

**Accepted: pages that an application stores on first view.** HedgeDoc copies its own help
pages (`/features`, `/release-notes`, `/yaml-metadata`, `/slide-example`) into its database
the first time anyone opens them, so a crawl of a fresh installation leaves up to four notes
with HedgeDoc's own text. They are ordinary pages, any visitor has the same effect, and it
happens once.

### 3.4 What is fetched and kept

- Only `GET`. `text/html` and `application/xhtml+xml` are parsed; same-origin JavaScript is
  fetched for the DOM checks (at most 20 files a target, first 64 KiB each; scripts on
  other origins are never fetched, as in `web-js-libraries`); everything else is recorded by status and type only.
- The parser is the standard library's `html.parser.HTMLParser`: no new dependency,
  tolerant of broken markup, linear. Hostile input is bounded: at most 2 000 links, 200 forms
  and 200 inputs per form per page; attribute values over 2 KiB are cut.
- Store schema 3 adds `web_targets` (one summary per target: pages, requests, skips by
  reason, other origins seen, why the crawl stopped) and `web_pages` (scan, target, masked
  URL, depth, status, content type, SHA-256 of the body, the forms without values as JSON);
  `web_probes` follows with level 2. Query values are masked in what is stored
  (`?id=<5 chars>`), because URLs carry tokens. Bodies are not stored beyond the evidence
  snippet a finding needs.
- Resume: one task per web target (stage `web`, key = the target's label). A target is
  stored when it is finished (`web_targets` and its `web_pages` in one transaction); a
  stopped scan redoes an unfinished target as a whole and skips the finished ones. Storing
  the frontier would mean storing full URLs with their query values, which this design
  avoids.
- `robots.txt` and `sitemap.xml` are read only when the target's base path is `/`: under a
  narrower base path they lie outside the origin lock. An `exclude` that covers one of them holds
  (section 3.3).

### 3.5 Cookies

The client keeps no cookie jar, so an unauthenticated crawl sees each page as a new visitor.
`Set-Cookie` headers from every page are recorded (names and attributes, never values) for the
cookie checks. Authenticated crawling is section 7.3.

## 4. Level 1: passive analysis

Level 1 adds no input of its own. Its checks are a new plugin kind, **page checks**: pure
functions over the stored pages, `def analyse(pages: Sequence[Page]) -> list[Observation]`.
They get no context and no network capability at all, so external page checks can later be
loaded without `--trust-plugin-code` concerns about traffic (the import allow-list still
applies).

| Check id | What it reports | CWE | Severity | Confidence |
|---|---|---|---|---|
| `web-form-no-csrf-token` | A `method=post` form with no hidden field whose name looks like an anti-CSRF token (`csrf`, `xsrf`, `_token`, `authenticity_token`, `__RequestVerificationToken`, `csrfmiddlewaretoken`, `nonce`), on an origin whose cookies are not `SameSite=Lax/Strict` | 352 | medium | probable |
| `web-csp-weak` | CSP missing on pages with forms or scripts, or with `unsafe-inline` (without nonce or hash), `unsafe-eval`, `*`/`data:`/`http:` in `script-src`, no `object-src`, no `base-uri` | 693 | low | confirmed |
| `web-clickjacking` | A page with a form and neither `frame-ancestors` nor `X-Frame-Options` | 1021 | low | confirmed |
| `web-form-cleartext` | A password field on `http:`, or a form on `https:` whose action is `http:` | 319 | medium | confirmed |
| `web-mixed-content` | An `https:` page that loads a script, stylesheet or frame over `http:` | 319 | low | confirmed |
| `web-sri-missing` | A script from another origin without `integrity` | 353 | info | confirmed |
| `web-session-in-url` | Session identifiers in links (`jsessionid`, `PHPSESSID`, `sid`, `session`) | 598 | medium | probable |
| `web-error-disclosure` | Stack traces and framework/database error pages in crawled responses (a fixed list of signatures) | 209 | low | confirmed |
| `web-dom-xss-sink` | In inline script (same-origin JS files are not fetched yet): a source (`location.hash`, `location.search`, `document.URL`, `document.referrer`, `window.name`, `event.data`) within the same statement as a sink (`innerHTML`, `outerHTML`, `document.write`, `eval`, `setTimeout`/`setInterval` with a string, `jQuery(...)`/`.html(...)`) | 79 | low | possible |
| `web-password-autocomplete` | A password field without `autocomplete="new-password"`/`"current-password"`/`"off"` | 522 | info | confirmed |

The existing per-service checks (`http-security-headers`, `http-insecure-cookie`,
`http-cors-misconfig`, `web-js-libraries`) keep running on `GET /`. Not done yet: with a
crawl, `http-insecure-cookie` should also read the cookies recorded on every page, so that a
cookie set only by the login page is seen (the page rows keep cookie names, and
`web-form-no-csrf-token` reads every page's `SameSite`). Overlap with `http-security-headers` is avoided by reporting CSP and
framing in the page checks only on pages that need them (forms, scripts), with the header
check still covering `/`.

Limits that the report states: a missing token is not proof of a CSRF weakness (a single
page application may send the token in a header, and `SameSite` cookies may protect
anyway); this is why the confidence is `probable`, as ZAP's passive rule is "tentative". The
DOM rule is a pattern match, not data-flow analysis, so it is `possible`.

## 5. Level 2: active probes with GET

Only for listed targets. Every probe is a GET request to a URL the crawler found, with one
query parameter changed; nothing else is changed. Parameters come from links and from forms
with `method=get` (their fields become query parameters, as a browser would send them).
Path segments, headers and cookies are not probed.

Level 2 probes run only on listed targets.

### 5.1 Markers

- A marker is `sus` plus 10 random base32 characters (lower case, digits 2-7), unique per
  scan, URL and parameter, kept in `web_probes` so any later sighting maps back to the
  request that planted it.
- Markers are inert. The probes contain no `<script`, no event handler, no `javascript:`
  URL that does anything, no quote followed by code. The strongest probe is an unknown
  custom element without attributes (`<susxxxxxxxxxx>`), which a browser renders as an empty
  inline element.
- Characters are chosen so that a stored copy cannot break the page it lands in: `<` is never
  followed by `/` (that would open a bogus comment or end tag that swallows text).

### 5.2 Reflected XSS (`web-xss-reflected`, CWE-79)

Per parameter, at most three requests, stopping as soon as an answer settles it:

1. **Reflection**: value = marker `M1`. If `M1` does not appear in an HTML response, stop.
2. **Encoding**: value = `M2'"<>M3`. The analyser finds each place `M2` occurs and
   determines the context there from the parsed document: HTML text, a quoted attribute
   (`"` or `'`), an unquoted attribute, a URL attribute (`href`, `src`, `action`,
   `formaction`), inside `<script>` (in a string or not), inside a comment, inside
   `<textarea>`/`<title>` (RCDATA), or not HTML at all. It then records which of `' " < >`
   came back unencoded. A context is **breakable** when the characters needed to leave it
   came back raw: `<` in text, the matching quote in a quoted attribute, `>` in an unquoted
   one, the string's quote in a script string, `<` in RCDATA (with the end tag).
3. **Confirmation** (only when breakable): text context, value = `<M4>`; attribute
   context, value = `M4" sus=M5` (or with `'`). If the response contains the element or the
   attribute as parsed by the HTML parser, the injection is confirmed.

Outcome: confirmed (step 3 parsed) or probable (step 2 breakable, step 3 filtered).
Severity medium by default (high when the page has a password field or no CSP, open point 3
for the exact rule). Evidence: method, path, parameter name, the context, which characters
came back raw, and 60 characters around the reflection with other query values masked.

URL attributes: when `M1` lands at the start of `href`/`src`, one extra probe sends
`javascript:M6` (an undefined identifier, so it would do nothing even if clicked) and checks
whether the attribute keeps the scheme. Reported as probable.

### 5.3 Open redirect (`web-open-redirect`, CWE-601)

For parameters whose value looks like a URL or path, or whose name is `next`, `url`,
`redirect`, `return`, `returnTo`, `continue`, `dest`, `goto`: one request with
`https://M7.example.invalid/`. The redirect is **not followed** (the host is out of scope and
`.invalid` never resolves, RFC 6761); the finding is a 3xx with a `Location` that starts with
that value, or a `<meta http-equiv=refresh>`/`Refresh` header with it. Confirmed.

### 5.4 Header injection (`web-crlf-injection`, CWE-113)

For parameters that already appear in a response header (seen in step 1, e.g. in `Location`
or `Set-Cookie`): one request with `M8%0d%0aSus-Probe:%20M9`. Confirmed if the response has a
header named `Sus-Probe` with value `M9`. The injected header affects only that one
response; the unique URL means a cache cannot serve it to anyone else.

### 5.5 SQL error disclosure (`web-sqli-error`, CWE-89)

One request with the original value followed by a single `'`. Reported when the response
holds a database error signature (fixed list per engine, matched with the bounded regex rules
of the YAML engine) that the baseline did not hold. Probable, since an error proves broken
quoting, not exploitability. Boolean and time-based probes are intrusive (section 5.8).

### 5.6 Stored reflections

After the probes, the crawler fetches every page it has seen once more (budget permitting)
and searches all responses for any marker issued in this scan. A marker found on another
URL than where it was sent is `web-xss-stored-indicator` (CWE-79, possible): input from a
GET request was stored and rendered elsewhere (search history, "recent" lists, logs shown in
an admin page). The finding names both URLs.

Implementation (milestone 5): a marker counts as stored when it comes back in the
answer to any request that did not carry it, whether a later probe or the refetch.

### 5.7 Path traversal by comparison (`web-path-traversal`, CWE-22, part 1)

For parameters whose value looks like a file name or path (an extension, a `/`, or a name
such as `file`, `path`, `page`, `doc`, `template`, `include`, `lang`): three requests, no file
outside the application is named.

1. `./v` and `M/../v`, where `v` is the original value. Both must give the baseline answer
   (same status, body hash or a similarity of at least 0.98 over the visible text).
2. `M.x` (a name that cannot exist) must give a different answer.

When all three hold, the parameter is a path that the server resolves with `..` and is
reported as probable. Confirmation reads a known file and is intrusive (5.8.1).
The similarity is computed over the visible words as multisets (`2 * common / total`, the
same measure as difflib's ratio, which the import allow-list does not offer), with the
values sent removed first. Include
errors (`failed to open stream`, `include(`, `require_once(`, `Failed opening`) in any
answer are reported as `web-file-inclusion` (CWE-98, probable).

### 5.8 Intrusive probes (`intrusive: true`)

Each family below has a fixed list of templates, reviewed like NSE scripts. The only variable
part is the marker `M` (or the delay `d`). Probes run in this order per target, after the
level-2 probes, and stop for a parameter at the first positive result.

Implemented in milestone 6 as `sussus/web/intrusive.py` (`IntrusiveProber`, a `Prober` that
runs after the level 2 run on the same parameters and uses what it saw). The intrusive phase
has its own request budget of `active_requests_per_target` (the level 2 probes and the
browser visits each have one too); in the lab a site of 19 parameters took about 400
requests, so raise the budget for larger sites. SSTI runs only on parameters level 2 saw
reflected. A parameter counts as probed (`summary["intrusive"]["probed"]`) only when every
step ran for it, timing included; the diff closes an intrusive finding, and a confirmed path
traversal or file inclusion, only for those.

#### 5.8.1 Path traversal and local file inclusion, confirmed

At most 6 requests per parameter that passed 5.7 or showed include errors:
`../` x 8 + `etc/passwd`, `/etc/passwd`, `..%2f` x 8 + `etc%2fpasswd`, the same with a
trailing `%00` only when the value had an extension, `..\` x 8 + `windows\win.ini` and
`C:\windows\win.ini`.
A hit is the signature `root:[^:\n]*:0:0:` (passwd) or `[fonts]`/`; for 16-bit app support`
(win.ini) in an answer whose baseline lacked it. Evidence holds the signature's name, the
template and the SHA-256 of the answer; the content is never stored (`redacted: true`).
Reported as `web-path-traversal` (confirmed), and as `web-file-inclusion` (confirmed) when
the same parameter showed include errors. The finding replaces the probable one of level 2,
and its severity follows its own vector (`C:H`, high) rather than the check's.

#### 5.8.2 Remote file inclusion and SSRF (callback)

- SSRF (`web-ssrf`, CWE-918): parameters whose value is a URL, or whose name is `url`, `uri`,
  `link`, `src`, `dest`, `callback`, `webhook`, `feed`, `image`, `img`, `proxy`, `fetch`,
  `load`, `remote`, `endpoint`. Confirmed when the callback listener (5.9) receives `M`; the
  finding names the source address of that connection, which may be another host than the
  target (a back end).
- RFI (`web-file-inclusion`, CWE-98): for the file-like parameters of 5.7. The listener
  answers `/M.txt` with the inert text `M-rfi-ok` (no `<?php`, no markup). That text in the
  target's answer confirms remote inclusion without running any code; a callback alone is
  reported as SSRF.
- As built, both share one request per parameter, `http://<callback>/M.txt` (a URL-like or
  file-like parameter, at most 20 per target).
- Targets are never pointed at internal addresses, metadata services or third parties. If no
  callback arrives (for example a firewall), the report says "not detected", not "not
  vulnerable".

#### 5.8.3 SSTI (`web-ssti`, CWE-1336)

Two requests: `M{{7*191}}x` and `M${7*191}x`. Confirmed when `M1337x` appears and the baseline
lacked it.

#### 5.8.4 Timing engine

Shared by time-based SQL injection and blind command injection:

- Baseline: three requests with the original value; skip the parameter (with a note) when
  the spread exceeds 1.5 s.
- Delay `d` = 2 s; the probe must take at least `median + d - 0.5` s, a control template
  with delay 0 must stay within the baseline, and a repeat with `2d` must take at least
  `median + 2d - 0.5` s. Anything else is no finding.
- `d` plus the slowest baseline must fit under `limits.read_timeout_s`; otherwise skipped.
- One timing probe at a time per host, in a phase of their own after all other probes, so
  other traffic does not distort the timing.
- `limits.time_probe_seconds` (default 120) caps the induced delay per target; the report
  states how many parameters were not tried.

#### 5.8.5 SQL injection, boolean and time based (`web-sqli`, CWE-89)

- Boolean (moved here from level 3): `v' AND 'M'='M` and `v' AND 'M'='N` (and the numeric
  forms `v AND 1=1` / `v AND 1=2`). Probable when the first matches the baseline, the second
  differs, and a repeat agrees.
- Time: templates that make the database sleep once per statement, not once per row:
  - MySQL/MariaDB: `v' AND (SELECT 1 FROM (SELECT SLEEP(d))M) AND 'M'='M` (a derived table is
    evaluated once);
  - PostgreSQL: `v' AND (SELECT 1 FROM pg_sleep(d)) IS NOT NULL AND 'M'='M` (an uncorrelated
    subquery is an init plan, evaluated once);
  - MSSQL: `v';WAITFOR DELAY '0:0:d'--`;
  - numeric forms without the quotes.
  The lab holds a table of many rows behind a vulnerable query and the test requires the
  measured delay to stay under `2d`, which shows the "once" claim on MariaDB and PostgreSQL.
  MSSQL is not in the lab and is marked unverified. SQLite (no sleep function) and Oracle
  are not covered.
- Confirmed when the timing engine accepts the result.

#### 5.8.6 Command injection (`web-command-injection`, CWE-78)

- Echo first, which needs no timing: `v;echo M$((40+2))x`, the same after `|`, `&&`,
  `%0a`, inside `` `...` `` and `$(...)`, and for Windows `v&echo M%COMSPEC:~0,0%42x` (cmd
  expands the empty substring). Confirmed when `M42x` appears: the payload itself does not
  contain `42`, so a plain reflection cannot match. (The design had `M^42x`; a filter that
  only strips characters would turn that reflection into `M42x`.)
- Then time: `v;sleep d`, `v|sleep d`, `` v`sleep d` ``, `v$(sleep d)`, and for Windows
  `v&ping -n d+1 127.0.0.1`.
- At most 14 requests per parameter. No other command is ever sent.
- In the timing phase, SQL delays go first for a parameter where an SQL error or an SQL
  condition was seen, command delays first otherwise; once one kind is found (an echo
  included) the other is not sent, so a shell does not get SQL Server's `WAITFOR` and a
  database does not get `sleep`.

### 5.9 Callback listener

- `sussus/net/callback.py`, started only when the effective level has intrusive probes and
  stopped when the web stage ends. It is the second listener in Sussus, beside the web UI's
  loopback listener.
- It binds the scanner's own address on the route to the targets (or `web.callback.address`
  and `port`), accepts only `GET /M` and `GET /M.txt` for markers issued in this scan, answers
  with fixed text, takes at most 200 connections and 1 KiB per request, and closes idle
  connections after 5 s. After the milestone 8 review: at most 200 connections open at once,
  and at most 50 served per source address over the listener's life, so one hostile host
  cannot use it up for the others; a refused connection is audited (`web_callback_refused`,
  the first 100) and counted, and the web stage reports the count (`callback_refused` and a
  note), because a refused connection may have been a genuine callback. With `address: auto`
  a private route address for a public target is refused (NAT). A diff never closes an SSRF
  finding: no callback is not proof (reason `callback_not_proof`).
- Each connection leaves an audit record (`web_callback`) with the source address, the marker
  and whether it was known.
- Implemented in milestone 6: `CallbackPool` (created by the composition root only) opens one
  `CallbackListener` per local address while a target's intrusive phase runs, shared by the
  targets that run at the same time, and closes it after the last; the address on the route
  comes from a UDP `connect`, which sends nothing. The web stage gets only a factory typed
  with `sussus.web.intrusive.Callback`. A raw request path is never recorded, only a
  marker-shaped one. Without a listener (no route, the port taken) `web-ssrf` is recorded as
  `not_run` and the report says SSRF and remote inclusion were not tested.

### 5.10 Headless browser and DOM XSS (owner's decision: now)

The browser is an optional extra (`sussus[browser]`, Playwright, Apache-2.0, with its
Chromium or `SUSSUS_CHROMIUM`). Without it the browser checks report "not run: needs
browser", as the Nmap checks do without Nmap.

Containment (built in milestone 4 after the spike; owner's decision 2026-12-03,
`src/sussus/net/browser.py`, outermost layer first):

- **No network at all.** Chromium runs in an empty network namespace (`unshare --net`, in a
  user namespace when Sussus is not root): its only interface is `lo`. Playwright drives it
  over a pipe, so it needs no network to be controlled. Where such a namespace cannot be
  made (user namespaces disabled, or blocked by seccomp or AppArmor) the browser is not
  started and the browser checks report why; there is no weaker fallback.
- **Every request is ours to make.** `context.route("**/*")` on the browser context (page
  routes miss the first request of a popup) sees each request of every page, frame, popup
  and dedicated worker (not of a SharedWorker: see the milestone 8 review below). Same origin and GET/HEAD: fetched through `GuardedHttpClient` (no redirect
  following, 1 MiB cap, check name `web-browser`) and handed back with `route.fulfill`.
  Another origin: aborted. Another method: answered 405 locally, never sent. At most 100
  requests per page. Each refusal is audited (`browser_request_refused`, URL without query).
- **No side channels.** `service_workers="block"` (requests handled by a service worker are
  not routed otherwise), `route_web_socket` closes every WebSocket of a page or frame, an init script removes
  the WebRTC API from every frame, popups are closed, downloads are off, dialogs dismissed.
- **Flags as a last layer.** A dead proxy (`--proxy-server` to a closed loopback port, with
  loopback no longer bypassed), `--host-resolver-rules="MAP * ~NOTFOUND"`, QUIC off, WebRTC
  limited to the proxy, no background networking or component updates.

What the spike showed (local Chromium 153, Playwright 1.63 and 1.65): without containment the
escape page reached the canary 28 times (fetch, XHR, WebSocket, EventSource, beacon, ping,
service worker, worker, shared worker, popup, form, frame, CSS, font, media, prefetch, a
redirect out, TLS) plus WebRTC's UDP. Routing and the flags stopped all of it except WebRTC:
STUN and TURN packets left over UDP despite `--force-webrtc-ip-handling-policy`. The empty
network namespace stopped that too. Two further facts: a worker's requests are routed like
a page's, and a 3xx response handed back with `route.fulfill` is not followed by Chromium
(not even to the same origin), so redirects must be resolved by our own code where the probes
need them (milestone 5).

Milestone 8 review (a second agent tried to get out, canary on 127.0.0.1, with and without
the namespace and the flags): with containment as shipped the canary saw nothing, from any of
some forty vectors (preloads, manifests, frames of every kind, workers and worklets,
WebSockets from pages, frames and workers, WebTransport, CSP and NEL reports, popups, WebRTC
from every kind of frame). It found that requests of a SharedWorker and WebSockets opened in
a worker pass the route handler and `route_web_socket` unseen: only the flags and the
namespace stop them, so the claims above are narrowed to pages, frames and dedicated workers.
Fixed after the review: a page that spins its main thread no longer hangs a visit (every
step has a time limit); the page can no longer hand back an unbounded `inspect` result (one
JSON string, at most 64 KiB, its length checked in the page); Sussus's `--disable-features`
repeats Playwright's own list (Chromium obeys only the last switch, so HTTPS upgrades had come
back on and every `http://` visit to a public name failed); one visit fetches no more than
what is left of the target's budget; a second cancellation still stops the driver and removes
the temporary directory. Not changed: the `http_request` record keeps the full URL of each
request, query values the page chose included, as for every request Sussus sends (the
operator's session cookie is never in it); a crashing renderer writes a minidump into the
browser's temporary home, which is removed when the session closes but stays after a
`SIGKILL`.

Known limits: Chromium's own sandbox is off (Playwright's default), so a renderer exploit in
a hostile page would run as the scanning user, though without any network. On Ubuntu 24.04
and later, AppArmor blocks unprivileged user namespaces unless a profile allows them; in
Docker, the default seccomp profile blocks `unshare` (the lab scanner uses that profile plus
`unshare`, `lab/scanner/seccomp.json`).

DOM XSS (`web-xss-dom`, CWE-79): an init script wraps the sinks (`innerHTML`/`outerHTML`
setters, `insertAdjacentHTML`, `document.write`, `eval`, `Function`, string `setTimeout` and
`setInterval`, `createContextualFragment`). Each page is loaded with markers in
`location.hash`, in each query parameter, in `document.referrer` and in `window.name`.
Confirmed when the inert element `<M>` exists in the DOM; probable when the marker reaches a
sink unencoded. The browser also confirms level-2 reflected XSS with a real HTML parser.

Implementation (milestone 5, `src/sussus/web/dom.py`):
- **Loads per page.** Each crawled HTML page with script gets one load with markers in the
  fragment, the referrer and `window.name`, and one load per query parameter. In that load
  only that parameter is changed, so the server sees the same kind of request as from a
  GET probe.
- **Limits.** At most 40 loads per target. The browser's requests count against
  `active_requests_per_target`.
- **Code sinks.** A marker that reaches a code sink (`eval`, `Function`, a string timer) is
  probable. So is one that reaches an HTML sink with its `<` intact while no element
  appears.
- **Not built.** The browser does not confirm reflected XSS: the step-3 confirmation uses
  Python's `html.parser`.

### 5.11 Budget and gentleness

- At most `active_requests_per_target` probe requests; parameters are probed breadth-first
  across pages, so a budget cut leaves a shallow but even coverage, and the report states
  how many parameters were not probed.
- Per-host rate and concurrency limits apply unchanged; probes of one target run one at a
  time.
- A parameter is skipped when its URL is on the deny list (section 3.3) or its name is on it.
- Timeouts and resets count towards the per-host circuit breaker as today. In addition,
  three 5xx answers in a row to probes on one target stop its probes, with a note in the
  report, unless the parameter's original value still gets a good answer (asked again at
  most ten times per parameter; milestone 6: a number column answers 500 to any text).
  When the circuit breaker gives up on the host, the probes stop (`host_degraded`) and keep
  what they found.

## 6. Level 3: form submission (changes rule 3)

Level 3 is where ZAP's active scan actually changes the target. It is the part with real
cost: data is created in the application and stays there. It is proposed with these limits,
all enforced in code.

### 6.1 What may be submitted

- Only forms that the crawler found on the target, to the form's own `action`, with the
  form's own fields. Sussus never builds a request body from scratch.
- Only forms whose action path matches `forms.allow` of the target. `"*"` is accepted only if
  written out, and the confirmation prompt then lists every form it matches before the scan
  starts (dry run shows the same list).
- Never: forms with a password field (no logins, no password changes), forms with a file
  input, forms whose action or any field name matches the deny list (section 3.3), forms
  with a `_method` field that is not `POST`.
- Method `POST` only, body `application/x-www-form-urlencoded` only. No `PUT`, `PATCH`,
  `DELETE`, JSON or multipart.
- Fields keep the values the page gave them (hidden fields, the first option of a select,
  `checked` boxes); free-text fields get a marker; one field at a time carries a probe.

### 6.2 Enforcement

- `sussus.net` gets a `GuardedFormSubmitter` beside `GuardedHttpClient`. The HTTP client
  itself keeps refusing everything but `GET/HEAD/OPTIONS`; the submitter's only method is
  `submit(permit, form, field, value)`, where `form` is the parsed form object from the
  store, and it sends exactly that form.
- The submitter needs a **submission permit** that `ScopeGuard` issues (with the same HMAC
  as today's permits) only when the engagement says `level: full` and the form's action path
  is allowed for the target. A permit names origin, path and form fingerprint, and the
  backend verifies it immediately before sending, like `Permit` today.
- Only the composition roots can construct the submitter, and only when the effective level
  is `full`; the architecture test gets one line allowing `sussus.web.submit` to import it.
  Plugins (YAML or Python) never see it: there is no plugin API for submissions.
- Each submission leaves an audit record (`web_submit`) with origin, path, field name and
  marker, and is appended to the scan's **data-left-behind** list in the store.

### 6.3 Checks at level 3

| Check id | Method | Requests per form | Confidence |
|---|---|---|---|
| `web-xss-reflected-post` | Section 5.2 with the probe in a form field | at most 3 per free-text field | confirmed / probable |
| `web-xss-stored` | Submit a marker in each free-text field, then re-crawl (GET) and look for it raw; confirm with `<M>` in the same field | 2 per field + re-crawl | confirmed / probable |
| `web-csrf-verified` | Only with a session (7.3): submit the form once normally, then once with the token field removed and `Origin`/`Referer` set to `https://example.invalid`; vulnerable if the second answer matches the first (status and page structure) and is not an error | 2 | confirmed |
| POST variants of 5.2-5.8 | The same templates in one form field at a time; the intrusive ones only with `intrusive: true` | as in section 5 | as in section 5 |

`web-csrf-verified` performs the form's action twice. That is why it runs only on allowed
forms and only with a session the operator supplied for a test account.

### 6.4 Data left behind

The report gets a section "Data left behind by this scan": each submission with origin,
path, field and marker, so the client can find and remove it (every marker starts with
`sus`). The lab test compares the application's database before and after and requires the
difference to be exactly that list.

### 6.5 As built (milestone 7)

- `scope/guard.py`: `SubmissionPermit` (HMAC over origin, path, fingerprint, expiry and the
  engagement hash; 60 s, never past the window's end) from `authorize_submission`, checked
  again by `verify_submission`. `form_allowed` reads `forms.allow` as path prefixes, `"*"`
  as everything under the target's base path (on a segment boundary since the review: 6.6).
- `net/forms.py`: `GuardedFormSubmitter`, built by the composition roots only, at effective
  level `full` only. It refuses a form with more than 100 fields, a password or file field,
  or a `_method` other than POST, and a permit for another form. It writes one `web_submit`
  audit record (field names and markers, no values). The transport refuses any method but
  GET/HEAD/OPTIONS unless the request carries a verified permit for that path, as
  `application/x-www-form-urlencoded`. A form submission never follows a redirect.
- `web/submit.py`: which forms (`post_forms`: one per fingerprint, at most 50 per target,
  each refusal counted by reason), `FormContext` (origin lock, the form budget, the
  data-left-behind list, which also holds a submission that failed after it was sent),
  `confirm_stored` and `check_csrf`. The level 2 probes (and with `intrusive` the intrusive
  ones) run on form fields through the same `Prober`, with `FormContext` as its poster.
- Data left behind is the `forms` summary of each web target (`submissions`), not a table
  of its own; the report shows it per application (`docs/report-format.md`).
- **Changed from 6.1:** with `"*"` the confirmation cannot list the forms it matches,
  because the forms are known only after the crawl. The report lists every form that was
  submitted and every one refused, by reason.
- Not verified in the lab: the POST variants of the intrusive probes (the lab forms do not
  reach a shell or a database; `FakeBackend` scope tests cover them).

### 6.6 After the milestone 8 review

- **`forms.allow` matches on a segment boundary.** `/app/comment` allows `/app/comment` and
  `/app/comment/new`, never `/app/commentadmin`; a rule ending in `/` allows what is below
  it. Before, it was a plain string prefix.
- **One spelling of the path.** The guard and the web stage refuse an action path with dot
  segments, path parameters (`;`, so Tomcat's `/app/comment/..;/admin`), empty segments,
  backslashes or encoded separators (`%2e`, `%2f`, `%5c`, `%00`, `%25`): reason
  `unusual_path`. The transport compares the raw path as it goes on the wire with the
  permit's, and binds the scheme and Host header to the permit's origin. Excludes are also
  matched against the path as a lenient server reads it (parameters dropped, `%2F` decoded).
- **Every spelling of a method override.** `_method` in the action's query, PHP-mangled
  names (`.method`, ` _method`) and header-style names (`X-HTTP-Method-Override` and the
  like) with anything but POST refuse the form, in the web stage and again in the
  submitter. A field named like an action parameter (`action`, `op`, `cmd`, ...) whose
  value is on the deny list (`delete`, ...) refuses it too.
- **Fields belong to the form a browser gives them.** A `<form>` inside an open one is
  ignored, and a field with `form="id"` belongs to the form with that id (or to none), so a
  password or file field placed that way refuses its form.
- **Data left behind survives an error.** If a target ends early after its crawl (an
  error, a stop, the window closing), the stage hands over what it did, and the runner
  stores it: the `forms` summary lists every submission sent before (`stopped:
  interrupted`), also across a resume that redoes the target.
- Not changed: the `web_submit` record is written before the POST is sent. A request that
  never left then has a `web_submit` record but no `http_request` record; a record after
  sending could be lost with a request that did leave.

## 7. Cross-cutting

### 7.1 Findings and diff

- A web finding is keyed by origin, plugin, path and parameter (or form fingerprint):
  `Finding.new_id(host, "tcp", port, plugin_id, discriminator=f"{path}?{param}")`. `host` is
  the target's IP, `hostname` the target's name.
- `diff`: a web finding whose page was not crawled or whose parameter was not probed in the
  newer scan is "not re-tested", never "closed" (the coverage rule that exists for checks).
- The report gets a "Web application" section per target: pages crawled, skipped (by
  reason), parameters probed, budget used, forms submitted, and the list of checks not run
  at the effective level.
- Coverage gaps says when the scan's profile turned web testing off, lowered its level or
  turned off the intrusive probes the engagement allows (2.3). It names the profile, and the
  engagement's level when web testing was turned off or lowered, says what the scan did not
  do, and lists the engagement's `web.targets`. It is read from the engagement copy, the
  profile and the web plan stored with the scan, so reports made again for older scans say it
  too. It does not change the host assessment (owner's decision, 2026-12-26, as for SSH).
  JSON: `scan.web_reduced`.

### 7.2 Evidence and redaction

Evidence holds the request line with other query values masked, the field or parameter
name, the marker and 60 characters on each side of the reflection, never whole pages. Error
pages (`web-error-disclosure`, `web-sqli-error`) store the matched signature and the
exception class or database name, with paths and values masked.

### 7.3 Authenticated testing (open point 7)

`session: cookie` lets the operator give a session cookie for a test account at run time
(`--web-session-file PATH`, a file with `name=value` pairs, read with 0600 checked). It is
never in the engagement file, the store, the audit log or the report; the audit records that
a session was used and the cookie names. The cookie is sent only to the target's origin (the
client already keeps caller headers to the first origin). Logout links are on the deny list,
and a crawl that sees the session end (a redirect to a login page) stops for that target
with a note. No username or password is ever handled.

As built (milestone 7): `web/session.py` reads the file (`name=value` per line or separated
by `;`, as a browser's developer tools copy them; at most 8 KiB and 50 cookies; on POSIX
the file must not be readable by group or others). The cookie goes with every GET of the
crawl, the probes and the contained browser, and with every form submission, to targets
with `session: cookie` only. `scan_authorized` records the cookie names. A `session:
cookie` target without `--web-session-file` refuses the scan, as does the file without
such a target. The session counts as ended on a 401 or a redirect to a path that reads like
a login (`login`, `logon`, `signin`, `sign-in`, `auth`, `sso`); the crawl then stops for
that target (`stopped: session_ended`) and nothing is probed. Not built: noticing the end
of the session during the probes (the answers then just stop showing the logged-in pages).
In the web UI (since 2026-12-08), an imported engagement with a `session: cookie` target
gets a session-file field on the confirmation page and on the resume form: the path of the
same file, read by the `sussus ui` process with the same checks when you press Start, and
asked again on each resume. The path is not remembered; the value is never sent back in a
page. Since 2026-12-08 the New-scan form writes `session: cookie` too: a field lists the
web targets that log in, each one of the form's web targets written the same way (another
URL refuses the form); the cookie itself is never part of the form or the file. Walked
through in headless Chromium: the confirmation field, a 0644 file refused (path kept, value
never in the page), a good file (cookie only at the marked target's origin, the other target
crawled without it), and Stop then Resume with the file asked again (0644 refused there too). Run the
same way against the lab webapp (2026-12-08, a cloud scratch lab with .130/.131 and their
databases, IPv4 only, connect engine, port 80): a New-scan engagement at level full, both
targets, the session cookie on .130 only, the session file `sid=4b1d0c9e2f7a; opmark=op7x9`
(the second cookie marks the operator's header). Start, Stop and Resume as above; the scan
completed. On .130 every request of the web stage carried the operator's cookie (172 of
245; the other 73 were the checks stage's own requests, `/.env`, backups and the like,
which never carry it), 14 form submissions were accepted and stored, and the planted cases
of levels 1 to 3 were found (stored and POST-reflected XSS, verified CSRF among them). On
.131 not one request carried the operator's cookie; its 6 submissions were refused by the
application and nothing was stored. Four requests to .131 did carry `sid`: the contained
browser's own cookie jar, holding the cookie the lab app hands out on `/app/` to everyone
(the browser passes the page's own cookies on, as a browser does). The value was in no file
Sussus wrote; the audit named the cookies (`sid`, `opmark`) at start and at resume. In that
run the New-scan form had no `exclude` field yet, so the crawl requested `/app/private/notes`
(the lab engagements exclude it by hand; a GET there changes nothing). The form has one since
(its "Paths never requested" field writes `exclude` on every web target). The same lab run
with `/app/private/` there: the summary named it for both targets, neither target saw a
request under `/app/private/` (the run before, otherwise the same, had requested
`/app/private/notes` on each), and the rest matched: the operator's cookie on .130 only (169
web-stage requests), 14 submissions stored on .130 and none on .131, the same findings, Stop
and Resume, the value in no file. Then with `/app/private/` excluded for .130 only (the form's
per-target field): .130 saw no request under it and .131 requested `/app/private/notes`. `sussus new`
asks per target too, and for the session file when the scan starts there (section
`docs/ui.md`, "Excluded paths").

### 7.4 Rule wording

- Section 5 ("fixed, reviewed payloads"): becomes "fixed, reviewed payload templates; the
  only variable parts are a random marker of `[a-z2-7]` and the delay of a timing probe".
- Rule 3: "Detection only: no exploitation and no data extraction. Sussus sends read requests
  only, except what the engagement's `web` section switches on: inert markers (level 2),
  intrusive probes from fixed templates (`intrusive`), and submission of forms it found on
  listed targets and form paths (level 3). Every such request is audited, and every
  submission is reported as data left behind."

## 8. Not included, and why

- **Running ZAP as an engine**, as Nmap is. ZAP's own traffic would not pass `ScopeGuard`
  unless forced through the same proxy, and its active rules include payloads that this
  document excludes. Running ZAP next to Sussus, separately authorised, is the better answer
  when full coverage is needed.
- XXE, deserialisation, `UNION` or stacked-query extraction, out-of-band callbacks to
  anything but Sussus, brute force: they extract data, reach third parties or run code of
  our choosing, which is exploitation.
- Time-based SQL injection on SQLite (no sleep function; the alternatives burn CPU) and
  Oracle (needs privileges the application rarely has).

## 9. Owner's decisions (2026-12-03)

1. Default level `off`; the wizard and web UI suggest `passive`. **Approved.**
2. `auto_targets` for level 1, at most 50 pages each. **Approved.**
3. Inert confirmation probes in level 2; severity medium, high when the page has a password
   field or no CSP. **Approved.**
4. SQL error probe (one `'`) in level 2. **Approved.**
5. Header injection probe in level 2. **Approved.**
6. Level 3 and production: **changed.** Allowed, with a warning and a separate yes
   (section 2.1.1). The same applies to intrusive probes on production.
7. Authenticated testing with a session cookie from a file, test accounts only. **Approved.**
8. Headless browser for DOM XSS: **changed, now** (section 5.10).
9. robots.txt and sitemap.xml as link sources only. **Approved.**

Added by the owner: path traversal, time-based SQL injection, command injection, SSRF and
file inclusion. They are the intrusive probes of section 5.8, behind `intrusive: true` so the
authoriser signs them separately from the inert markers.

## 10. Phases

| Phase | Content | Done when |
|---|---|---|
| 7 | `web` engagement section and validation, production confirmation, profiles' `web` field, crawler (`sussus/web/`, `WebContext`), store schema 3, page checks of level 1, report section, lab web application (below), docs | Lab demo: every planted level-1 issue found, twins silent; the trap URLs are never requested (access log); app logs show only GET with the engagement User-Agent; app state unchanged; resume of a stopped crawl |
| 8a | Browser spike: `net/browser.py` containment and the escape page | Nothing from the escape page reaches the canary or the `outside` network, after a positive control |
| 8b | Level 2: markers, context analyser, `web-xss-reflected`, `web-open-redirect`, `web-crlf-injection`, `web-sqli-error`, path traversal by comparison, include errors, stored indicator, DOM XSS, budgets | Lab demo: each reflection context found with the right confidence; encoded twins silent; budget respected; only GET; app state unchanged |
| 8c | Intrusive probes: callback listener, SSRF, RFI, SSTI, timing engine, SQL injection (boolean and time), command injection, confirmed path traversal and LFI | Lab demo: each planted case found, twins silent; the delay stays under `2d` on a table of many rows (MariaDB, PostgreSQL); only `echo`, `sleep` and `ping 127.0.0.1` reach the lab app's shell log |
| 9 | Level 3: submission permit, `GuardedFormSubmitter`, POST variants, stored XSS, CSRF verification, session cookie, data-left-behind report | Lab demo: only allowed forms submitted; password, file and denied forms never posted; the app's database difference equals the reported list; production needs the extra yes |

### Lab application

A small application of our own (Python, standard library or a minimal framework,
`lab/compose.d/webapp.yml`, fixed IPv4 and IPv6 outside the dynamic range) with a planted
case and a safe twin for each check: reflections in text, both attribute quotes, unquoted
attribute, `href`, script string and `<textarea>`, each also in an encoded twin; POST forms
with and without a token; an open redirect and a checked twin; a header reflection; a SQLite
query with and without parameters; a guestbook (stored XSS, level 3); a DOM sink page; a CSP
and framing matrix; a file viewer with and without a base-directory check; a URL fetcher
(SSRF) and an include of a remote URL (RFI); a template rendered from input (SSTI); a
"ping" form that passes input to a shell; MariaDB and PostgreSQL queries over a table of many
rows; an escape page for the browser spike. It holds **trap URLs** (`/admin/delete-all?confirm=1`, `/logout`, a link
excluded in the lab engagement) that act as canaries: a request to any of them fails the
test. The app logs every request and exposes its database checksum for the state snapshot.

**Version 1 (phase 7)**: `lab/webapp/app.py`, standard library only, one image in two modes:
`webapp-weak` on 172.28.0.130 and `fd00:28::130` has a page for each level 1 check except
mixed content (the lab app is plain HTTP; that check is unit-tested only); `webapp-hard` on
.131 is the same site with each weakness fixed. Both hold the traps `/app/logout`,
`/app/admin/delete-all?confirm=1`, `/app/private/` (excluded in the lab engagement),
`/outside` (outside the base path) and a link to the canary 172.29.0.66. Every request is
logged to `/srv/log/requests.jsonl`; a requested trap also writes to `/srv/state`, which
`lab_state()` compares. The test is
`tests/integration/test_lab.py::test_web_crawl_finds_the_planted_page_weaknesses_and_spares_the_twin`.
Later phases add their pages to the same app.

**Version 2 (milestone 5)** adds a page per level 2 probe, linked from the index. On .130
the pages are weak; on .131 they encode, validate or parameterise:

| Page | Planted case | Expected finding |
|---|---|---|
| `/app/search?q=` | reflected in text | XSS, confirmed |
| `/app/attr`, `/app/single`, `/app/unquoted` (`?v=`) | reflected in an attribute | XSS, confirmed |
| `/app/js?v=` | reflected in a script string | XSS, probable |
| `/app/area?v=` | reflected in a `<textarea>` | XSS, probable |
| `/app/link?u=` | `href` that keeps `javascript:` | XSS, probable |
| `/app/go?next=` | open redirect; its `Location` also takes CR LF | open redirect, header injection |
| `/app/lang?l=` | value copied into `Set-Cookie` | header injection |
| `/app/item?id=` | SQLite query built from text | SQL error |
| `/app/view?file=` | file viewer that resolves `..` (virtual files) | path traversal |
| `/app/show?page=` | include warning for an unknown page | file inclusion |
| `/app/recent` | shows every search | stored input |
| `/app/dom` (existing) | `location.hash` to `innerHTML` | DOM XSS, confirmed |

The test is
`tests/integration/test_lab.py::test_web_probes_find_each_planted_case_and_spare_the_encoded_twin`
(engagement `LAB-WEB-002`, level `active`).

**Version 3 (milestone 6)** adds the intrusive pages. `/app/view` now reads real files under
`/srv/files`. Two databases sit on `dbnet`, an internal network the scanner cannot reach:
MariaDB (`users`, 2001 rows) and PostgreSQL (`orders`, 2000 rows). Every shell runs as
`bash -x`; its trace goes to `/srv/log/shell.log`. On .131 each page quotes, validates or
parameterises.

| Page | Planted case | Expected finding |
|---|---|---|
| `/app/item?id=` | SQLite (no sleep function), text | SQL injection, probable (true/false) |
| `/app/user?name=` | MariaDB, text | SQL injection, confirmed (delay) |
| `/app/invoice?id=` | PostgreSQL, a number | SQL injection, confirmed (delay) |
| `/app/ping?host=` | `echo PING <host>` in a shell, output shown | command injection, confirmed (echo) |
| `/app/export?fmt=` | the same, output not shown | command injection, confirmed (sleep) |
| `/app/hello?name=` | `{{a*b}}` evaluated | SSTI, confirmed |
| `/app/fetch?url=` | fetches an `http://` URL with an IP address | SSRF, confirmed |
| `/app/show?page=` | includes an `http://` URL | file inclusion, confirmed (remote) |
| `/app/view?file=` | reads any file | path traversal, confirmed (`/etc/passwd`) |

(`/app/invoice` is not `/app/order`: "order" is on the crawler's deny list.) The test is
`tests/integration/test_lab.py::test_intrusive_probes_find_each_planted_case_and_spare_the_safe_twin`
(engagement `LAB-WEB-003`): every planted case found, nothing on .131, each delay about 2 s
and 4 s (once, not once per row), the shells ran only `echo`, `sleep` and `ping`, no file
content stored, no canary hit, the databases unchanged (`lab_state()`).

**Version 4 (milestone 7)** adds POST forms to the index. Two may be submitted, and only
with the lab session cookie `sid=4b1d0c9e2f7a`; on .131 they also check the anti-CSRF token.
Each accepted submission is appended to `/srv/data/forms.jsonl`, the application's
"database" for the comparison. Any other POST is answered 405; the test reads the request
log to show the scan sent none (Nmap's `-sV` probes and the browser test's uncontained
positive control do POST there).

| Form | Planted case (.130) | Expected |
|---|---|---|
| `/app/comment` (`comment`) | stored, shown raw on `/app/comments` | stored XSS, confirmed; CSRF, confirmed |
| `/app/feedback` (`msg`) | echoed raw | XSS in a form, confirmed; CSRF, confirmed |
| `/app/login` | password field (.130 only) | refused: `password_field` |
| `/app/orders/delete` | a delete | refused: `deny_list` |
| `/app/upload` | multipart with a file | refused: `not_urlencoded` |
| `/app/newsletter` | not in `forms.allow` | refused: `not_in_forms_allow` |

The test is
`tests/integration/test_lab.py::test_level_full_submits_only_allowed_forms_and_reports_what_it_left`
(engagement `LAB-WEB-004`, .130 as `production`): refused without `--confirm-production`
and nothing sent; then the three findings on .130 and none of them on .131; every POST
that reached the application is in the data-left-behind list; the new rows in
`forms.jsonl` are exactly the accepted submissions, with reported markers; the refused
forms counted by reason; the scan's POSTs went to the two allowed forms only.

## 11. Code map (as built)

```
src/sussus/engagement/web.py  the web: section, WebTarget, Origin, WebPlan, limits (validation)
src/sussus/web/
  model.py        Page, Form, Field (pure data)
  urls.py         normalisation, origin lock, deny list
  html.py         bounded reader on html.parser.HTMLParser (links, forms, field defaults)
  crawl.py        CrawlTarget, frontier, policy and the fetch loop (asks WebContext to fetch)
  context.py      WebContext: GET for one origin through GuardedHttpClient, with its budget
  checks.py       level 1 page checks (pure functions) and the finding builder
  reflect.py      markers, context analysis, breakability table
  probes.py       level 2 probes (Prober), also for POST form fields
  timing.py       timing engine (pure decisions; the clock is injected)
  intrusive.py    intrusive probes (IntrusiveProber)
  dom.py          DOM XSS over the contained browser
  postform.py     POST forms as probe targets (PostForm, FormParam, FormRequest)
  submit.py       level 3: which forms, FormContext, stored XSS, CSRF, data left behind
  session.py      the operator's session file, session end
  stage.py        WebStage: one target's run, level by level
src/sussus/scope/guard.py   SubmissionPermit (authorize_submission, verify_submission)
src/sussus/net/forms.py     GuardedFormSubmitter (level 3; composition roots only)
src/sussus/net/browser.py   Chromium launch, namespace and request routing
src/sussus/net/callback.py  callback listener (intrusive)
```

Tests: unit tests for URL normalisation, the deny list (including percent-encoded and
mixed-case names), the parser on hostile HTML (deep nesting, huge attributes, unclosed
tags), the context table (one case per context and character); `tests/scope/` FakeBackend
tests for the origin lock, redirects out of origin, out-of-scope links, the deny list, the
submission permit (forged, wrong path, wrong form, level not `full`); replay fixtures per
check in `tests/fixtures/web/<id>/`.
