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

## Tests, Ruff and mypy are green in CI

`.github/workflows/ci.yml`: `quality` (Ruff lint and format, mypy strict,
pytest), `lab` (the integration tests above) and `package` (the built wheel,
installed on its own outside the checkout, lists 42 checks and runs a dry run).
