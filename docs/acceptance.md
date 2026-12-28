# Acceptance criteria and where they are shown

Each done criterion of the project, with the tests that demonstrate it. Unit
and scope tests run in the CI job `quality` (Python 3.12 and 3.13); lab tests
in `tests/integration` run in the CI job `lab` against the Docker lab.

## The scanner refuses to run without a valid engagement file

- `tests/scope/test_dry_run.py::TestCliErrors::test_unusable_engagement_file`:
  every command that takes an engagement file (`scope validate`,
  `scan --dry-run`, `scan`, `scan --resume`, `report`, `diff`) refuses each of
  15 kinds of unusable file
  (missing, not YAML, missing or blank authorisation fields, no agreement
  reference, unordered window, public address without `allow_public`, ...)
  with exit 2, and provably sends nothing and writes no audit log.
- `tests/unit/test_engagement.py`: required fields by name, blank
  authorisation fields, unknown keys, duplicate keys, window rules.
- `tests/unit/test_cli_scan.py`: no confirmation, wrong confirmation, before
  and after the time window, a changed file on resume.

## No traffic outside scope

- `tests/scope/test_architecture.py`: only `sussus.net` may open sockets,
  resolve names or start processes (an import allow-list over the package).
- `tests/scope/test_network_enforcement.py`, `test_guard.py`,
  `test_check_primitives_scope.py`, `test_nmap_scope.py`,
  `test_connect_scope.py`: every address is checked right before sending,
  including after DNS answers and at every redirect hop.
- Lab: `test_canaries_see_a_deliberate_connection` (positive control, per
  canary), then every scan, the redirect test and the resume test assert that
  the out-of-scope canary and the excluded canary saw no new packet.

## A lab scan finds the planted weaknesses and leaves targets unchanged

- Lab: `test_scan_finds_the_lab_services_and_stays_in_scope` (Nmap and connect
  engines), `test_checks_find_the_planted_weaknesses_and_spare_the_twins` (every
  planted weakness found, no false positive on the hardened twins),
  `test_ctrl_c_mid_scan_then_resume_finishes_the_work` (a real SIGINT mid-scan,
  exit 5, resume to completed, the planted weaknesses in range found).
- Lab: `test_privileged_nmap_scan_finds_the_weaknesses_and_stays_in_scope`: the
  same as root (SYN scan, UDP scan, ICMP echo requested) against a range that
  holds the excluded canary.
- Lab: `test_web_target_saw_only_marked_read_only_paced_requests`: during the
  connect scan nginx's own access log shows only GET/HEAD/OPTIONS, the
  engagement User-Agent with the contact address, and at most `per_host_rps`
  requests a second. Nmap's version detection (with its `version` scripts and
  Nmap's User-Agent) is accepted by the owner; see ARCHITECTURE.md section 17.
- Lab: `test_zz_targets_are_unchanged_after_every_scan_and_check`: no container
  restarted, planted data and configuration hash the same as before.
- Lab: `test_audit_log_of_the_scans_verifies`: the audit chain ends exactly at
  the head the scan printed.
- Lab: `test_debug_checks_read_the_lists_and_open_no_endpoint`: the debug family
  (.140-.146) logs every request; after both scans each weak service saw the
  check's fixed requests (positive control) and no service of the family was
  ever asked for an Actuator endpoint, a heap dump, a Symfony profile or toolbar,
  or `trace.axd` with a query.
- Lab: `test_elmah_check_reads_the_lists_and_nothing_else`: each ELMAH service
  (.161-.165) saw the check's GET (positive control) and no other ELMAH request
  (no `/test`, detail, API, query or other method); where `/elmah.axd` answered,
  `/elmah` was not asked.

## Web application testing stays within its level

Design: [web-app-testing.md](web-app-testing.md). Unit tests per module are in
`tests/unit/test_web_*.py`.

- Scope (`FakeBackend`): `tests/scope/test_web_crawl_scope.py` (origin lock,
  redirects out of origin, deny list, excluded paths, out-of-scope links),
  `test_web_probe_scope.py` and `test_web_intrusive_scope.py` (GET only, budgets,
  callback values only for our listener), `test_web_callback_scope.py` (the
  listener on 127.0.0.1), `test_web_dom_scope.py` and
  `test_browser_containment.py` (a real Chromium: an escape page reaches nothing
  but the target, after an uncontained positive control; the session cookie),
  `test_web_submit_scope.py` (the submission permit: no POST below level `full`,
  for an unlisted path, after the window, forged, for another form; the
  transport refuses POST without one), `test_web_forms_scope.py` (only allowed
  forms submitted; data left behind = POSTs = `web_submit` records; the form
  budget), `test_web_session_scope.py` (the session only to the target, never
  in the audit log; CSRF; the crawl stops when the session ends).
- Milestone 8 review, each finding a test that failed before its fix:
  `test_web_submit_scope.py` (an allowed prefix cannot be escaped by `..;`, a
  longer name or an encoded separator; a percent-encoded action is sent; every
  spelling of a method override is refused; the transport binds scheme and
  Host), `tests/unit/test_web_submit.py` and `test_web_html.py` (fields go to
  the form a browser gives them), `test_web_forms_scope.py` and
  `tests/unit/test_runner_web.py` (submissions sent before an error or a stop
  stay listed, also across resume), `test_web_callback_scope.py` (per-source
  and open-connection caps, refusals audited, resets audited, a late callback
  audited, NAT refused), `test_web_intrusive_scope.py` and
  `tests/unit/test_report_diff.py` (refused callbacks reported; an SSRF
  finding is never closed by a diff), `test_browser_containment.py` and
  `tests/unit/test_browser_flags.py` (a spinning page cannot hang a visit, the
  page cannot hand back more than 64 KiB, Playwright's disabled features are
  kept, the per-visit budget, clean-up after a second cancellation).
- Links that create something or log in by GET are never requested:
  `tests/unit/test_web_urls.py` (each known path, its spellings, and near misses that are
  fetched), `test_web_crawl.py` (`new` and the page above it),
  `tests/scope/test_web_deny_scope.py` (level `full` against a host that notes every
  effect: links, a redirect, GET and POST forms, and a page's own script in Chromium).
- Debug endpoints are never requested by the web stage: `tests/unit/test_web_urls.py`
  (`debug_endpoint`, spellings included), `test_web_crawl_scope.py` (links and
  robots.txt lines to a heap dump, a profile or the trace log are refused and
  audited), `test_browser_containment.py` (a page's script cannot make the
  browser fetch `/_wdt/<token>` or `/actuator/heapdump`; the token is masked in
  the audit log). Lab: `test_web_stage_never_requests_the_debug_endpoints` (level
  2 against pages that link to them; the Symfony toolbar's own requests refused).
- Confirmation: `tests/unit/test_web_config.py` and `tests/unit/test_cli_scan.py`
  (production targets need `--confirm-production`; a session target needs the
  session file and the reverse), `tests/unit/test_ui_app.py` (the web UI's
  production checkbox, enforced on the server).
- Lab (`lab/webapp`, a weak app on .130 and its hardened twin on .131):
  `test_web_crawl_finds_the_planted_page_weaknesses_and_spares_the_twin`
  (level 1: trap URLs never requested, GET only),
  `test_browser_escape_page_reaches_nothing_but_the_target`,
  `test_web_probes_find_each_planted_case_and_spare_the_encoded_twin` (level 2),
  `test_intrusive_probes_find_each_planted_case_and_spare_the_safe_twin` (a delay
  runs once, not per row; the shells ran only `echo`, `sleep` and `ping`),
  `test_level_full_submits_only_allowed_forms_and_reports_what_it_left` (level 3:
  refused without the production confirmation; the application's stored rows
  are exactly the reported data left behind; password, delete, upload and
  unlisted forms never posted). Every one asserts canary silence and the
  application's state.

## Every finding has evidence, source and confidence

- `tests/unit/test_findings.py::test_every_finding_has_evidence_and_a_source`:
  the model rejects an empty or blank evidence summary or severity source.
- `tests/unit/test_plugin_framework.py::test_every_builtin_check_cites_a_source`.
- Lab: `test_every_finding_has_evidence_source_and_confidence` checks the JSON
  report of a real lab scan field by field, and that the CSV has one row per
  finding.

## A new plugin can be added without core changes

- `tests/unit/test_external_plugin.py`: a YAML and a Python check in their own
  directory run in a live scan, appear in the report in Norwegian (HTML, JSON,
  CSV), and the Python one only loads with `--trust-plugin-code`; the audit log
  records each file's SHA-256.
- `tests/unit/test_plugin_recordings.py`: every built-in check has a positive
  and a negative lab recording, replayed offline.
- `tests/unit/test_program_recordings.py`: the same for the 93 checks of one web
  program, weak and closed, recorded from the programs (`ollama-no-login` has no
  closed state, so no such recording).

## Tests, Ruff and mypy are green in CI

`.github/workflows/ci.yml`: `quality` (Ruff lint and format, mypy strict,
pytest), `lab` (the integration tests above) and `package` (the built wheel,
installed on its own outside the checkout, lists 150 checks and runs a dry run).
