# Web application testing: design proposal (levels 1-3)

Status: **proposal, not approved** (2026-12-03). Nothing here is implemented. Every point in
section 9 needs the owner's answer before the matching phase starts, and level 3 changes
rule 3 of `ARCHITECTURE.md` section 2, so it needs an explicit amendment of that rule.

The owner asked whether Sussus can test web applications for XSS, CSRF and similar
weaknesses the way OWASP ZAP does, without exploiting them. This document proposes three
levels, each a separate opt-in that the authoriser signs in the engagement file:

| Level | Name in the engagement | What Sussus sends | Rule changes |
|---|---|---|---|
| 1 | `passive` | GET requests that follow links inside one origin (a crawl); no input of its own | none |
| 2 | `active` | level 1, plus GET requests with inert markers in query parameters | wording of section 5 ("fixed payloads") |
| 3 | `full` | level 2, plus POST submissions of forms found on the target, listed in the engagement | rule 3 amended |

Each level includes the one below. A scan profile can lower the level for one run, never
raise it above what the engagement allows.

## 1. Goals and non-goals

Goals:

- Find the common web weakness classes (reflected and stored XSS, missing CSRF protection,
  open redirect, header injection, SQL error leakage, weak browser-side defences) in
  applications that are in scope, with evidence a developer can act on.
- Keep every existing guarantee: scope in code, only `sussus.net` touches the network, the
  engagement User-Agent, rate limits, the audit log, resume, redacted evidence.
- Each payload is **inert**: it proves that input reaches the page unencoded, never runs code
  in a browser, never reads data that was not already served, never changes data at levels
  1 and 2.

Non-goals (not proposed at any level; section 8):

- Exploitation, data extraction, proof-of-concept scripts (`alert(1)` or similar).
- Time-based or out-of-band payloads (SQL `SLEEP`, DNS callbacks, SSRF to third parties).
- Command injection, path traversal that reads files, XXE, deserialisation payloads.
- Credential guessing, login forms, account creation, password reset flows.
- WAF evasion (encodings chosen to slip past filters, case tricks, header tricks).
- Coverage equal to ZAP or Burp. Sussus stays a network scanner with a careful web module.
  The report says what was not covered (section 6.4).

## 2. Web targets

Today a check talks to one service by IP literal (`LiveProbeContext.http` builds
`scheme://ip:port/path`), so `Host` is the IP and HTTPS sends no SNI. A web application is
usually a named virtual host with a base path, so the web module works on **web targets**,
not services.

### 2.1 Engagement section

```yaml
web:
  level: passive            # off | passive | active | full    (default: off)
  auto_targets: true        # level 1 only: crawl HTTP services found by the port scan
  targets:                  # required for levels 2 and 3
    - url: https://intranet.acme.example/app/
      environment: production      # production | staging | test   (required)
      max_pages: 200               # default 100, at most 2000
      max_depth: 4                 # default 3, at most 10
      exclude: ["/app/logout", "/app/admin/"]   # path prefixes never requested
      session: none                # none | cookie   (section 7.3)
      forms:                       # level 3 only (section 5.1)
        allow: ["/app/profile", "/app/comments"]
  limits:
    max_requests_per_target: 1000  # crawl + probes, all levels together
    active_requests_per_target: 400
    form_submissions_per_target: 50
```

Validation (in `engagement/models.py`, so the wizard, the web UI and hand-written files get
the same rules):

- The host of each `url` must be in `scope.include`: an IP address in scope, or a hostname
  listed there (only listed hostnames are ever resolved). Userinfo, fragments and non-ASCII
  hosts are refused, as in the HTTP client.
- `level: active` or `full` needs at least one listed target. Levels 2 and 3 never apply to
  `auto_targets`: an operator must name every application that gets payloads.
- `level: full` needs `forms.allow` on at least one target, and is refused on targets with
  `environment: production` (open point 6).
- `web` is part of the engagement file, so it is in the SHA-256, in `scan_authorized` and in
  the confirmation prompt: "Web testing: level ACTIVE on 2 targets (listed below)". With
  `full` the prompt also says "Forms will be submitted; data will be left behind".

### 2.2 Auto targets (level 1 only)

With `auto_targets: true`, every open HTTP(S) service from the port scan becomes a target
`scheme://ip:port/` with the defaults above, `environment` unknown and level capped at
`passive`. This gives the existing web checks a crawl instead of only `GET /`.

### 2.3 Profiles

`ScanProfile` gains `web: off | passive | active | full` (default `passive` for the `web`
and `full` profiles, `off` for the others). The effective level is the lower of the profile
and the engagement. It is stored in `scan_info`, and a resume with a different effective
level is refused, as with profiles today.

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
- Redirects are followed by the client inside scope as today; a page whose final URL is in
  another origin is stored as a redirect and not parsed.
- URLs are normalised (scheme and host lower case, default port dropped, dot segments
  removed, query parameters sorted) and deduplicated. At most 3 query-value variants per
  path and parameter-name set, so calendars and pagination cannot fill the budget.
- Path and query together at most 512 bytes, ASCII after percent-encoding (the existing
  `check_path` rule).
- `robots.txt` and `sitemap.xml` are read as link sources only (open point 9). They do not
  limit the crawl: the engagement does.

### 3.3 Links that are never requested

A GET request can change state in a badly written application. The crawler never requests:

- a path under any `exclude` prefix of the target;
- a URL whose path or query parameter *names* match the built-in deny list: `logout`,
  `log-out`, `signout`, `sign-out`, `delete`, `remove`, `destroy`, `drop`, `purge`, `reset`,
  `unsubscribe`, `cancel`, `revoke`, `disable`, `approve`, `confirm`, `activate`, `install`,
  `upgrade`, `restart`, `shutdown`, `checkout`, `pay`, `purchase`, `order`, `transfer`,
  `send`; whole path segments or names only, case-insensitive, after percent-decoding, with
  `_`/`-` treated as word boundaries;
- a URL whose query has a parameter named `action`, `cmd`, `do`, `op` or `method` with a
  value that matches the list above.

Every skip leaves an audit record with the reason `deny_list` or `excluded`, and the report
lists skipped paths (counts per prefix), so the operator sees what was not tested.

### 3.4 What is fetched and kept

- Only `GET`. `text/html` and `application/xhtml+xml` are parsed; same-origin JavaScript is
  fetched for the DOM checks (at most 20 files a target, first 64 KiB each; scripts on
  other origins are never fetched, as in `web-js-libraries`); everything else is recorded by status and type only.
- The parser is the standard library's `html.parser.HTMLParser`: no new dependency,
  tolerant of broken markup, linear. Hostile input is bounded: at most 2 000 links, 200 forms
  and 200 inputs per form per page; attribute values over 2 KiB are cut.
- Store schema 3 adds `web_pages` (scan, target, normalised URL, depth, status, content
  type, SHA-256 of the body, the parsed links/forms/scripts as JSON) and `web_probes` (level 2
  and 3 requests: URL, parameter, marker, outcome). Query values are masked in what is stored
  (`?id=<5 chars>`), because URLs carry tokens. Bodies are not stored beyond the evidence
  snippet a finding needs.
- Resume: the frontier is the set of `web_pages` rows not yet fetched; a stopped crawl
  continues where it was. Probes are tasks like today's checks.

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
| `web-dom-xss-sink` | In inline or same-origin JS: a source (`location.hash`, `location.search`, `document.URL`, `document.referrer`, `window.name`, `event.data`) within the same statement as a sink (`innerHTML`, `outerHTML`, `document.write`, `eval`, `setTimeout`/`setInterval` with a string, `jQuery(...)`/`.html(...)`) | 79 | low | possible |
| `web-password-autocomplete` | A password field without `autocomplete="new-password"`/`"current-password"`/`"off"` | 522 | info | confirmed |

The existing per-service checks (`http-security-headers`, `http-insecure-cookie`,
`http-cors-misconfig`, `web-js-libraries`) keep running on `GET /`. With a crawl,
`http-insecure-cookie` also reads the cookies recorded on every page, so a cookie set only by
the login page is seen. Overlap with `http-security-headers` is avoided by reporting CSP and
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
quoting, not exploitability. No boolean or time-based probes at this level (open point 4).

### 5.6 Stored reflections

After the probes, the crawler fetches every page it has seen once more (budget permitting)
and searches all responses for any marker issued in this scan. A marker found on another
URL than where it was sent is `web-xss-stored-indicator` (CWE-79, possible): input from a
GET request was stored and rendered elsewhere (search history, "recent" lists, logs shown in
an admin page). The finding names both URLs.

### 5.7 Budget and gentleness

- At most `active_requests_per_target` probe requests; parameters are probed breadth-first
  across pages, so a budget cut leaves a shallow but even coverage, and the report states
  how many parameters were not probed.
- Per-host rate and concurrency limits apply unchanged; probes of one target run one at a
  time.
- A parameter is skipped when its URL is on the deny list (section 3.3) or its name is on it.
- Timeouts and resets count towards the per-host circuit breaker as today. In addition,
  three 5xx answers in a row to probes on one target stop its probes, with a note in the
  report.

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
| `web-sqli-boolean` | Compare `v' AND '1'='1` and `v' AND '1'='2` with the baseline (GET parameters and form fields); vulnerable when the first matches the baseline and the second differs consistently on a repeat | 4 | probable |
| `web-ssti` | Value `M{{7*191}}M` and `M${7*191}M`; vulnerable if `M1337M` appears | 2 | confirmed |

`web-csrf-verified` performs the form's action twice. That is why it runs only on allowed
forms and only with a session the operator supplied for a test account.

### 6.4 Data left behind

The report gets a section "Data left behind by this scan": each submission with origin,
path, field and marker, so the client can find and remove it (every marker starts with
`sus`). The lab test compares the application's database before and after and requires the
difference to be exactly that list.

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

### 7.4 Rule wording

- Section 5 ("fixed, reviewed payloads"): becomes "fixed, reviewed payload templates; the
  only variable part is a random marker of `[a-z2-7]`".
- Rule 3, if level 3 is approved: "Detection only. Sussus sends read requests only, except
  that with `web.level: full` it may submit forms it found, on targets and form paths the
  engagement lists, with inert markers; every submission is reported as data left behind."

## 8. Not proposed, and why

- **Confirmed DOM XSS in a headless browser.** It needs Chromium (a process spawned from
  `sussus.net`) running the target's own JavaScript, which makes requests Sussus did not
  choose. It can be made safe: Chromium started with `--proxy-server` pointing at an
  in-process proxy that sends every request through `GuardedHttpClient` (and refuses
  non-GET below level 3) and `--host-resolver-rules="MAP * ~NOTFOUND"` so it cannot resolve
  names itself. That is a phase of its own; proposed for later.
- **Running ZAP as an engine**, as Nmap is. ZAP's own traffic would not pass `ScopeGuard`
  unless forced through the same proxy, and its active rules include payloads that this
  document excludes. Running ZAP next to Sussus, separately authorised, is the better answer
  when full coverage is needed.
- Time-based SQL injection, command injection, path traversal, XXE, SSRF, deserialisation,
  brute force: they load the target, reach third parties, or prove the weakness by reading
  or executing something, which is exploitation.

## 9. Open points for the owner

1. **Default level**: `off` (existing engagement files behave as now) or `passive`?
   Recommendation: `off`; the wizard and web UI offer `passive` as the suggested choice.
2. **`auto_targets` for level 1**: crawl every HTTP service found, by IP, with the default
   budget? Recommendation: yes, at most 50 pages each.
3. **Inert confirmation probes in level 2** (`<susxxxx>` element, `sus=` attribute): OK?
   Recommendation: yes; severity medium, high when the page has a password field or no CSP.
4. **SQL error probe in level 2** (one `'`): OK, or move it to level 3? Recommendation: level 2.
5. **Header injection probe in level 2**: OK? Recommendation: yes.
6. **Level 3 and production**: refuse `environment: production` for `full`?
   Recommendation: refuse in v1.
7. **Authenticated testing with a session cookie** from level 1: OK? Recommendation: yes, test
   accounts only, cookie from a file at run time.
8. **Headless browser for DOM XSS**: later, as its own phase? Recommendation: later.
9. **robots.txt and sitemap.xml** as link sources only, not as limits? Recommendation: yes.

## 10. Phases

| Phase | Content | Done when |
|---|---|---|
| 7 | `web` engagement section and validation, profiles' `web` field, crawler (`sussus/web/`, `WebContext`), store schema 3 (`web_pages`), page checks of level 1, report section, lab web application (below), docs | Lab demo: every planted level-1 issue found, twins silent; the trap URLs are never requested (access log); nginx and app logs show only GET with the engagement User-Agent; app state unchanged; resume of a stopped crawl |
| 8 | Level 2: markers, context analyser, `web-xss-reflected`, `web-open-redirect`, `web-crlf-injection`, `web-sqli-error`, stored indicator, budgets | Lab demo: each reflection context found with the right confidence; encoded twins silent; budget respected; only GET; app state unchanged |
| 9 | Level 3 (after the rule 3 amendment): submission permit, `GuardedFormSubmitter`, level-3 checks, session cookie, data-left-behind report | Lab demo: only allowed forms submitted; password, file and denied forms never posted; the app's database difference equals the reported list; `production` refused |

### Lab application

A small application of our own (Python, standard library or a minimal framework,
`lab/compose.d/webapp.yml`, fixed IPv4 and IPv6 outside the dynamic range) with a planted
case and a safe twin for each check: reflections in text, both attribute quotes, unquoted
attribute, `href`, script string and `<textarea>`, each also in an encoded twin; POST forms
with and without a token; an open redirect and a checked twin; a header reflection; a SQLite
query with and without parameters; a guestbook (stored XSS, level 3); a DOM sink page; a CSP
and framing matrix. It holds **trap URLs** (`/admin/delete-all?confirm=1`, `/logout`, a link
excluded in the lab engagement) that act as canaries: a request to any of them fails the
test. The app logs every request and exposes its database checksum for the state snapshot.

## 11. Code map (planned)

```
src/sussus/web/
  model.py        WebTarget, Page, Link, Form, Field (pure data)
  urls.py         normalisation, origin lock, deny list
  html.py         bounded parser on html.parser.HTMLParser
  crawl.py        frontier and policy (no I/O; asks WebContext to fetch)
  context.py      WebContext: fetch() for one origin through GuardedHttpClient
  reflect.py      markers, context analysis, breakability table
  pagechecks/     level 1 checks (pure functions)
  probes/         level 2 checks
  submit.py       level 3 checks (the only importer of GuardedFormSubmitter)
src/sussus/net/forms.py   GuardedFormSubmitter (level 3)
```

Tests: unit tests for URL normalisation, the deny list (including percent-encoded and
mixed-case names), the parser on hostile HTML (deep nesting, huge attributes, unclosed
tags), the context table (one case per context and character); `tests/scope/` FakeBackend
tests for the origin lock, redirects out of origin, out-of-scope links, the deny list, the
submission permit (forged, wrong path, wrong form, level not `full`); replay fixtures per
check in `tests/fixtures/web/<id>/`.
