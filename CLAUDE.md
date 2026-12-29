# Sussus

Vulnerability scanner for authorised security testing (detection only). Python 3.12+, asyncio.
Design and rationale: `ARCHITECTURE.md` (section 17 is the running decision log).

## Status (2026-12-04)

- Phases 0-6 done. Phase 1 was reviewed adversarially and hardened (see decision log).
- Phase 2: `sussus scan` runs live (Nmap engine, connect-scanner fallback), with operator
  confirmation, resume and clean stop. Docker lab in `lab/` with canaries; integration tests
  in `tests/integration` pass on WSL2.
- Phase 3 done: `sussus db sync` / `db status`, adapters in `vulndb/sources/`, matching in
  `matching/`, findings and priority after `scan`. Source facts: `docs/data-sources.md`.
  A synced database for the lab lives at `lab/work/vulndb/vulndb.sqlite` (git-ignored,
  1.5 GB); `tests/integration/test_vulndb_real.py` runs only when it exists.
- Phase 4 done (2026-12-03, CI green): plugin framework (`sussus/plugins/`), 39 built-in
  checks in `sussus/plugins_builtin/` (reference checks, five families, JS libraries and app
  versions matched against OSV/NVD locally), recordings in `tests/fixtures/plugins/<id>/`,
  lab services per family in `lab/compose.d/<family>.yml` (hosts table in `lab/README.md`),
  state-unchanged snapshot in `tests/integration/test_lab.py::lab_state`.
- Phase 5 done (2026-12-03): store schema 2 (`scan_info`, `check_runs`), `sussus report`
  (HTML/JSON/CSV, nb/en, `report/`, format in `docs/report-format.md`) and `sussus diff`
  (coverage rules in the `report/diff.py` docstring). Norwegian check text lives in each
  check's `PluginMeta.translations`. Lab diff demo: target .15 (`lab/compose.d/report.yml`,
  states via `lab/report/diff-demo-state.sh`); demo reports land in `lab/work/report-demo-*.html`.
- Phase 6 done (2026-12-03): plugin import check red-teamed (`plugins/safety.py`, an
  allow-list); external Python plugins need `--trust-plugin-code`; resume fixes; refusal
  matrix; lab resume/report/access-log tests; README rewritten; CI job `package` and a
  Python 3.12/3.13 matrix. Criteria -> tests: `docs/acceptance.md`.
- After phase 6 (2026-12-03, branch `claude/tender-clarke-nylxng`): scan profiles
  (`scan/profiles.py`, `scan --profile`, `profiles list/show`), `engagement.basis:
  own_system`, engagement builder (`engagement/builder.py`), `sussus new` wizard
  (`cli/wizard.py`), local web UI `sussus ui` (`ui/`, listener `net/ui_server.py`), shared
  services in `service/` (`service.scan` is a second composition root). Docs: `docs/ui.md`.
  Not yet run in the lab or on Windows/WSL.
- Devops check family (2026-12-03, branch `claude/sussus-plugin-ideas-1659dc`): `docker-registry-open`,
  `jenkins-anonymous-read`, `kubernetes-anonymous-access` (42 checks), lab hosts .120-.125
  (`lab/compose.d/devops.yml`).
- Debug endpoints (2026-12-03, same branch as the web work): `spring-boot-actuator-exposed`,
  `symfony-profiler-exposed`, `aspnet-trace-exposed` (45 checks), lab .140-.146
  (`lab/compose.d/debug.yml`; Symfony from Ubuntu's packages, ASP.NET on Mono). The web
  stage never requests debug endpoints (`debug_endpoint` in `web/urls.py`, also in the
  browser, robots.txt sitemaps and `WebContext.fetch`). Reviewed adversarially (decision
  log).
- Infra checks (2026-12-04, same branch): `couchdb-no-auth`, `solr-no-auth`,
  `consul-anonymous-access`, `etcd-no-auth`, `prometheus-no-auth` (50 checks), lab
  .150-.160 and .170 (`lab/compose.d/infra.yml`, sources in `lab/infra/<product>/`; .170 is
  Prometheus under a route prefix). Researched, challenged and reviewed adversarially
  (decision log); `pprof` is a debug segment now. Verified afterwards (decision log "Infra
  checks verified"): Nmap 7.94 -sV (`apt-get update && apt-get install nmap` works in the
  cloud sessions), CouchDB 6984 and Consul 8501 over TLS under Nmap, Solr 8.0.0, 8.5.2,
  8.6.3 and 8.11.4. `prometheus-no-auth` finds a route prefix from the root redirect. Their
  findings carry a `cpe` component (`apache:couchdb`, `apache:solr`, `hashicorp:consul`
  with `+ent` as edition, `etcd:etcd`, `prometheus:prometheus`); the matcher honours NVD's
  sw_edition, reads the Apache CNA's spelling for `apache:*`, and ignores a CNA "all
  versions" row against another source's versions. The CI lab job passed with them
  (.170 included).
- ELMAH (2026-12-04, same branch): `elmah-log-exposed` (51 checks): classic ELMAH
  (`/elmah.axd`), Elmah.MVC and ElmahCore 1.x/2.x (`/elmah`); markers only from the page
  chrome before the error table. Lab .161-.165 (`lab/compose.d/elmah.yml`, images in
  `lab/elmah/`); ELMAH logs every 404 a scan causes (decision log). The CI lab job passed
  with it. An open list is always High (the empty-log Medium was dropped). Run on IIS 10
  and .NET Framework 4.8 in Windows containers on a GitHub runner (decision log).
- Web application testing, milestones 0-8 done (2026-12-03, branch
  `claude/bold-feynman-3qep6j`, PR #2; plan and design in `docs/web-app-testing.md`):
  `web:` in the engagement (levels passive/active/full, `intrusive`), crawler and page
  checks, probes (`web/probes.py`, `web/intrusive.py`), callback listener
  (`net/callback.py`), contained Chromium (`net/browser.py`, `sussus[browser]`,
  `SUSSUS_CHROMIUM`), form POST only via `net/forms.py` with a `SubmissionPermit`,
  `--web-session-file`, `--confirm-production`. Lab webapp on .130/.131
  (`lab/compose.d/webapp.yml`). Milestone 8 review: decision log entry in ARCHITECTURE.
  Not run on Windows/WSL. The web UI takes the session file's path since 2026-12-08
  (`_web_session` in `ui/app.py`); the New-scan form marks `session: cookie` targets
  (`web_session_targets`, each one of the form's web targets). Walked through in headless
  Chromium (start, 0644 refused, Stop/Resume), also against the lab webapp .130/.131 in a
  cloud scratch lab (cookie only at .130; decision log entry of that name). The form also
  writes `exclude`: shared paths (`web_exclude`) plus per-target lines
  (`web_target_exclude`, "<url> <path> ..."); `sussus new` asks both, and per
  target for `session: cookie`, then for the session file when it starts the scan
  (`cli/wizard.py`, `cli.main._ask_session_file`). Both run on GitHub's Windows runners
  (2026-12-09: pytest on windows-2025/2022, a `sussus new` console smoke test).
- Connect-engine TLS (2026-12-04, branch `claude/stoic-mendel-va9u4c`): a plain-HTTP port
  whose HEAD answer is a known "wants TLS" 400 (or a bare 400 plus a completed handshake)
  gets `tls=True` (`banners.plain_http_refusal`, `ConnectScanner._detect_tls`); a silent
  port in `TLS_HTTP_PORTS` (named `https`: 443, 8443, 6443, 8501, 6984 ...) gets one TLS
  handshake. Other ports and non-HTTP TLS are still not recognised; see decision log.
- Nmap servicefp (2026-12-04, PR #6, branch `claude/busy-franklin-8dyoja`): a TCP port
  with no `-sV` match whose fingerprint starts an answer with an HTTP/1.x status line is
  named `http` (Nmap's name kept in `extra_info`): Solr 8983, Consul 8500, basic-auth
  Prometheus 9090 and etcd 2379 (the connect engine still names 2379 `etcd-client`).
- PR #5 and #6 merged into this branch (b159ff3, CI green). Then (2026-12-04, decision log
  "ELMAH verdict, CNA comparator text, Nmap on Windows"): the matcher reads CNA range text
  in `versions[].version` (`versions.comparators`) and the etcd-io spelling; Nmap gets
  `--unprivileged` unless run as root (Windows would use Npcap); a port that rejects
  every request no longer costs its host's findings (`engine.SILENT_PORT_LIMIT` plus one
  `context.port_answers` probe, TLS alert = answer, partial results kept; reviewed
  adversarially). Windows verified on GitHub runners: pytest on
  windows-2025/2022 (3.12.10 and 3.13), WSL2 Debian 13 boots there; two fixes came of it
  (`web/html.py` RCDATA, Playwright driver failure = no browser). Not verified: the
  owner's Windows 11 with Npcap (Nmap 7.92 ran there without it), a live
  Consul Enterprise agent, a real `db sync` (blocked from cloud sessions).
- Lab in the owner's WSL2 (2026-12-04): `tests/integration` green, 23 passed, every family
  included; `test_vulndb_real.py` passed too, against the main checkout's database. Two
  lab services needed a pinned `nofile` first (gotcha below).
- First real-network scan (2026-12-05, a real LAN; decision log "First
  real-network scan"): real `db sync` works; a SYN scan as root under WSL2 mirrored
  networking hides open ports and runs into the host timeout (`-sT` in the same WSL finds
  them); under WSL a root scan now uses `-sT` and no UDP (`NmapInfo.wsl`), verified by a
  full real-network scan (7 hosts, all complete, 565 s). Report fixes: `open|filtered` marked, incomplete hosts listed
  as coverage gaps.
- Triage (2026-12-05, branch `claude/sussus-useful-features-c9d9e2`): `sussus triage
  accept|false-positive|clear|list`, store schema 4 (`triage`, keyed by finding id),
  honoured by `report` (own "suppressed" section, JSON `suppressed`, CSV columns) and
  `diff` (marks only). Decision log "Triage".
- Authenticated SSH scanning (2026-12-06, branch `claude/ssh-auth-scanning-c2d3cc-rvbsrk`;
  design `docs/ssh-auth-scanning.md`, approved): S1 built (engagement `ssh:`,
  `--ssh-credentials`, `net/ssh.py` on asyncssh, `ssh/` stage and parsers, store schema 5,
  report section, `sussus ssh fingerprints`). Lab .180-.185 (`lab/compose.d/sshauth.yml`,
  `lab/sshauth/`), tests `test_ssh_*` in `test_lab.py`: passed against a scratch IPv4 lab in
  a cloud session and in the CI lab job (PR #10: 25 passed, job 42 of its 60 minutes);
  not yet in the owner's WSL (decision log "Authenticated SSH, S1 lab").
- SSH S2 (2026-12-06, same branch): vulndb schema 2 (`distro_fix`, `distro_open`), sources
  `debian`/`alpine` (OSV export zips) and `ubuntu` (Canonical's `osv-all.tar.xz`) in
  `vulndb/sources/distro.py`, comparators `matching/pkgversion.py` (checked against dpkg,
  `rpm.vercmp`, apk-tools), `matching/distro.py` (`ssh-package-update`, `os-eol`,
  `kernel-reboot-pending`), report column and `matching` record, diff rules S1-S5 for
  `ssh:` findings. Lab test `test_ssh_findings_from_distribution_advisories_and_their_diff`
  builds a frozen DB from `tests/fixtures/vulndb/distro/*-slice.*`; passed in a cloud
  scratch lab and in CI's lab job (788f469), not yet in WSL. A real `db sync` of the new sources has not
  run (decision log "Authenticated SSH, S2").
- SSH S3 (2026-12-06, same branch): level `config`: `ssh/sshd_config.py` (sshd's rules,
  checked with `sshd -T`), `ssh/config.py` (record), `ssh/checks.py` (findings
  `sshd-permit-root-login`, `sshd-password-auth`, `sshd-empty-passwords`,
  `world-writable-system-path`, stored by the runner without a database), diff rule SC,
  report column. Commands `sshd-config-d` (names unreadable files) and `world-writable`
  (`-print0`) changed. Fixtures `tests/fixtures/ssh/lab18x`, `ubuntu2404`. Lab test
  `test_ssh_level_config_finds_every_planted_case` passed in a cloud scratch lab and in
  CI's lab job (320ee0a: 27 passed, pytest 48 minutes, job 50 of its 60), not yet in WSL
  (decision log "Authenticated SSH, S3"). The lab job prints its 15 slowest tests. PR #10
  (S1-S3) merged.
- SSH S4 (2026-12-06, same branch, PR #11; design `docs/ssh-sudo.md`, approved):
  `ssh.sudo: true` (needs level config) runs `sudo -n /usr/sbin/sshd -T` and
  `sudo -n /usr/bin/cvtsudoers -f json /etc/sudoers` (table entries marked `sudo`; a sudo
  refusal is the flag `sudo_refused`). `ssh/sudo.py`: sshd -T values (sshd findings then
  confirmed) and `sudo-nopasswd-all` (Medium), checked against sudo itself over 88 cases
  (`tests/fixtures/ssh/sudoers`). Lab images got sudo (.180 rule plus planted `deploy`,
  .181/.183 rule, .182 none; Alpine's 0750 `sudoers.d` makes .182's find partial). Lab
  test `test_ssh_sudo_reads_as_root_only_where_the_rule_allows` passed in a cloud scratch
  lab and in CI's lab job (77b4786: 28 passed, 4 skipped, pytest 35 minutes, job 37 of its
  60; the sudo test 23 s); not yet in WSL (decision log "Authenticated SSH, S4"). PR #11
  merged (cf8b8cf).
- Scan-account guide (2026-12-07): `docs/ssh-scan-account.md` (account, `restrict,from=` key,
  sudoers rule, host keys, credentials file, removal). Checked on Ubuntu 24.04 (OpenSSH 9.6,
  sudo 1.9.15p5) with Sussus's command texts; `restrict,from=` also on the Debian, Alpine, Rocky
  and Alma lab images (2026-12-08, scratch lab).
- Windows/SMB (2026-12-07, branch `claude/nice-pasteur-n3z7rq`; decision log "Windows/SMB:
  MS17-010, silent SMB checks, NoResult"): `smb-ms17-010` (52 checks; native, anonymous null
  session only, rule 3 exception), `NoResult` in the plugin API (coverage gap; a per-host
  check moves to the next port), SMB checks read Nmap 7.94's `2:0:2` dialects (signing was
  silently missed), `smbv1-enabled` negotiates itself on 445 when the script is silent.
  Verified against Samba in a cloud namespace and on a Windows Server 2012 R2 test DC
  (2026-12-07: EternalBlue confirmed); not in the lab job.
- Windows version (2026-12-07, same branch; decision log "Windows version, end of life and
  KEV per release"): `windows-version` (53 checks) reads the NTLM challenge (SMB2, no
  AUTHENTICATE sent); `matching/windows.py` gives `windows-eol` and one Possible
  `windows-kev` per KEV CVE naming the release. Fixtures `tests/fixtures/vulndb/windows/`.
  Run on the test DC with a fully synced database (2026-12-07: 6.3.9600, Server 2012 R2).
- Host assessment and MS15-034 (2026-12-07, same branch; decision log "Host assessment,
  MS15-034, direct tests over version guesses"): `findings/verdict.py` suggests a level per
  host, the operator overrides per scan (store schema 6 `host_verdicts`, `sussus verdict`,
  scan page in the UI), reports show both. `http-ms15-034` (54 checks). `windows.correlate`
  drops `windows-kev` guesses a direct test answered; BlueKeep follows `rdp-no-nla`.
- Print Spooler (2026-12-07, same branch; decision log "Print Spooler over the endpoint
  mapper"): `print-spooler-running` (55 checks) asks the endpoint mapper on 135
  anonymously (no login) for MS-RPRN/MS-PAR; High on a domain controller
  (`windows.correlate`), and it annotates the PrintNightmare `windows-kev` guess. Verified
  against Samba's samba-dcerpcd in a cloud namespace and on the test DC (High, a DC).
- SSH in the web UI, part 1 (2026-12-07, PR #15; design `docs/ssh-ui.md`, approved): an
  engagement with `ssh:` (imported, rescan, resume) runs from `sussus ui`; the confirmation
  form takes the credentials file's path (remembered in `operator.json`) and asks for
  passphrases and `password: prompt` values on the page (`SecretsNeeded` in
  `ssh/credentials.py`). Tested in-process against asyncssh on 127.0.0.1; not run against the
  lab or in a browser. Part 2 (the New-scan form writes `ssh:`) needs its own note first.
- SSH in the web UI, part 2 (2026-12-07, same branch; design `docs/ssh-ui-new-scan.md`,
  approved, root gets a checkbox): the New-scan form writes `ssh:` (login rows, level, sudo,
  known_hosts); **Fetch host keys** (`service.scan.fetch_host_keys`, also behind `ssh
  fingerprints`) runs against the form's engagement without its ssh section, after a typed
  confirmation, and offers keys unticked. Lab test `test_ssh_scan_set_up_in_the_web_ui_logs_in_once`
  (`tests/integration/lab_ui_ssh.py`, .180); walked through in headless Chromium.
- Port count on the scan page (2026-12-07, same PR): the port stage shows ports
  checked/to check (`PortProgress` in `discovery/base.py`, `ui/jobs._port_stage`); Nmap
  port scans carry `--stats-every 2s`, read from stdout as it streams. Nmap 7.94 writes
  progress only with a controlling terminal (decision log "Port count on the scan page").
- KEV for check findings (2026-12-07, after a Kali scan of the test DC ranked a
  confirmed EternalBlue below 15 `possible` KEV guesses): `matcher.exploit_data` gives every
  finding with CVEs its KEV flag and EPSS in `finalize_findings`; the KEV range is split,
  `95 + 5·C` confirmed and `90 + 5·C` otherwise (`docs/priority.md`, decision log "KEV for
  check findings, confirmed before guesses"). Verified on the test DC the same day: EternalBlue first
  (99.9, KEV, EPSS 1.00), the Zerologon and SIGRed guesses next (95.0).
- Windows KEV guesses the host does not show (2026-12-07, owner's choice): set aside into
  `windows-kev-other`: "allows local users" (CVE-2015-2360), WSUS (CVE-2025-59287) only
  when an explicit port list scanned 80, 443, 8530 and 8531, none is open and no IIS is
  seen (a top-N scan keeps the guess), and CVE-2025-33073 only when
  `smb-signing-not-required` found signing required (an authenticated remote attack
  otherwise). `diff` reason `set_aside`. Reviewed adversarially (7 fixes); verified on the test DC (20 findings, summary 154). A no_result,
  error or not_run direct test now notes the guess. Decision log entry of that name.
- Port-scan budget (2026-12-07, same branch, after the owner's `full` scan of one host found
  nothing: 62.5 pps for 65535 ports hit the 900 s host timeout): `ScanPlan.port_rate` splits
  `port_scan_pps` over `min(max_hosts_parallel, planned addresses)`; `ScanPlan.warnings`
  when a host needs >= 80 % of the host timeout; the scan page marks incomplete hosts
  (decision log "Port-scan budget, host timeout and incomplete hosts").
- Port-scan budget over live hosts (2026-12-26): after discovery `Scanner.share_port_budget`
  splits `port_scan_pps` over the hosts that are up, not the planned addresses (audit record
  `port_budget`; `ScanPlan.port_rate` is now the rate with every address up). Checked in a
  network namespace with both engines and in the lab job on `wsl-lab` (f004932: 30 passed,
  4 skipped, pytest 33 minutes), not on a real network (decision log "Port-scan budget
  shared by the hosts that are up"). PR #35 merged (72c2b8a).
- Port sweep apart from service detection (2026-12-26): Nmap's TCP scan is two runs, mode
  `sweep` (8 outstanding probes, no `-sV`) and `ports` (`-sV` on the open ports, at
  `per_host_concurrency`); a failed second run keeps the open ports. Firewalled host 107 s ->
  32 s for top-1000. Same PR and lab run; not on a real network (decision log "Port sweep
  and service detection are two Nmap runs").
- SSH coverage gaps (2026-12-26): a host listed for SSH whose login did not happen or whose run
  did not finish is a coverage gap in the report and never "most likely not vulnerable"
  (`ssh.inventory.ssh_gaps`, reasons `ssh_no_login` and `ssh_incomplete`). Lab job green on
  `wsl-lab` (423fc2e), but its tests do not look at the new reasons (decision log "A missing SSH
  login is a coverage gap").
- Names per address (2026-12-26): a host keeps every in-scope name that resolves to it
  (`resolved_names` in `scan_info`; SNI and Host use the first, the one listed last in
  `scope.include`), so an SSH login no longer depends on the order of the names, and two entries
  through two names are `ambiguous_target`. One task per address, also on resume. Checked in a
  network namespace with the connect engine; not in the lab (decision log "Every in-scope name of
  an address is kept").
- Resume after DNS has changed (2026-12-27): an answer from DNS replaces a name's stored addresses,
  so a name that moved no longer authorises its old address (the old code logged in there); no
  answer keeps them. SSH, check and web tasks that match nothing any more are closed with a
  reason, so the scan can complete. Checked in a network namespace with real processes; not in the
  lab (decision log "A resume after DNS has changed").
- Hosts in scope only by name (2026-12-26): their address is refused unless the listed name goes
  with it. Nmap called them down and the checks were skipped; now `run_nmap(hostnames=)` and
  `GuardedHttpClient.request(scope_name=)` carry the name (for authorisation only, never sent).
  New code that contacts `host.address` must pass `guard.listed_name(host.hostnames)`. Checked in a
  network namespace with both engines; not in the lab (decision log "A host in scope only through a
  name is scanned like any other").
- SSH off by profile (2026-12-26): Coverage gaps says when the profile turned off the SSH login
  the engagement asks for (`ReportData.ssh_not_run`, JSON `scan.ssh_not_run`); the assessment
  does not count it (owner's choice). Unit tests only (decision log "SSH turned off by the scan
  profile is stated in the report").
- Web testing off or lowered by profile (2026-12-26): Coverage gaps says so too, also when only
  the intrusive probes were turned off (`ReportData.web_reduced`, JSON `scan.web_reduced`; the
  assessment does not count it). Unit tests only (decision log "Web testing turned off or lowered
  by the scan profile is stated in the report").
- Packages compared with nothing (2026-12-26): a whole SSH login whose `matching` record is
  missing or has `data` other than true is the gap `ssh_not_matched` (`ssh.inventory.not_matched`:
  `no_database`, `matching_not_run`, `no_advisory_source`, `no_advisory_data`), so a distribution
  without a source (Fedora) is always at least "somewhat vulnerable" (owner's choice). Fake
  logins in tests need `matching`: `tests/helpers.py` has `MATCHED` and `match_packages`. Unit
  tests only (decision log "Packages compared with nothing are a coverage gap").
- Unfinished checks (2026-12-26): a host with open services whose checks, or web applications,
  did not run to the end is a coverage gap (`scan_stage_gaps` in `report/verdict.py`, reasons
  `checks_incomplete`, `web_incomplete`), also when the scan died before it queued them. With the
  checks turned off, `checks_off` unless an SSH login read the host. Lab job green on
  `wsl-lab` (39b102d), but its tests do not look at the new reasons (decision log "Checks that did
  not finish are a coverage gap").
- Silent SMB (2026-12-26): `smbv1-enabled` sends its own request on 445 whenever Nmap's list does not
  show SMBv1, and gives no finding only for a refusal or a connection the server ended (a reset too:
  that is how Windows does it); silence and unreadable answers are `no_result`. `Session.timed_out`
  tells a timed-out read from a closed connection. A per-host check's answer also settles the ports
  before it (139 when 445 answered). `smb-ms17-010` judges the reply to its first request the same
  way, so silence no longer removes the MS17-010 guesses. Scanned in network namespaces; lab job
  green on `wsl-lab` (75de5e9), but no lab host is silent (decision log "A silent SMB server has not
  refused SMBv1").
- RDP without an answer (2026-12-26): `rdp-no-nla` gives no finding only when the answer shows NLA
  (the script's table, or failure code 5 to its own request); anything else is `no_result`, and the
  BlueKeep note then says NLA is unknown. Checked with Nmap 7.94 against stand-ins and the three RDP
  lab images in a scratch network. Lab job green on GitHub's runner (25808f3), but no RDP host in the
  lab is silent (decision log "A silent RDP server is no proof of NLA").
- GET links that create something or log in (2026-12-27, joined with PR #42's `DENY_SEQUENCES` on
  2026-12-28): the web stage also refuses `new` below a page titled HedgeDoc/CodiMD (the crawler
  reads `X/` before `X/new`), next to `/new` directly below the base path. New code that chooses a
  URL for a target must ask `CrawlTarget.refusal`. Checked against real HedgeDoc, Jellyfin and
  FreshRSS containers before the two were joined; the lab has none of them (decision log entry of
  that name).
- RHEL family (2026-12-07, branch `claude/ssh-auth-scanning-c2d3cc-rvbsrk`, PR #20; design
  `docs/ssh-rpm.md`, approved: stream matching for modules, every kernel package): sources
  `redhat`, `rocky`, `almalinux` (OSV exports, `vulndb/sources/distro.py`), release keys
  `rhel:N`/`rocky:N`/`almalinux:N`, rpm matching in `matching/distro.py` (binaries grouped
  by source RPM, module rows by stream, kernels at the running version), command
  `rpm-modules` (only when a `.module` build is installed), diff rule SM. Recorded Rocky 9.9
  and Alma 8.10 hosts equal `dnf updateinfo list --security`. Lab host .186 (AlmaLinux 8,
  `nodejs:20`; `lab/sshauth/alma.Dockerfile`), SSH lab tests passed in a cloud scratch lab
  and in the lab job on `wsl-lab` (c7fbaaf: 29 passed, 4 skipped, pytest 26 minutes);
  no real `db sync` of the three (decision log "Authenticated SSH for the RHEL family").
- Real-world check (2026-12-09, PR #30; decision log "Real-world check on GitHub runners"):
  real `db sync` (all distro sources 2.3 minutes, 377 MB), SSH scans of an Ubuntu 24.04
  runner and booted Rocky/Alma 9.4 VMs compared with apt/dnf. Rocky's records name source
  RPMs and carry one-digit epochs (`bind` 2 for 32): both handled in `matching/distro.py`
  (Rocky 71 -> 84 of dnf's 87). Alma equal to dnf; Ubuntu gaps are Canonical tracker lag.
- Weekly real-world check (2026-12-09; `docs/realworld-check.md`): workflow `realworld.yml`
  (Mondays and by hand) boots 8 pinned cloud images (Debian 12/13, Ubuntu 22.04/24.04,
  Rocky 8/9, Alma 8/9) under QEMU on GitHub runners, scans them over SSH and compares with
  apt/dnf (`lab/realworld/compare.py`: fails only on a fix the data has and Sussus missed,
  or a missing `kernel-reboot-pending` after a kernel update). All 8 green (run 48420222079).
  The world-writable count says "at least" when find's list was cut (`count_at_least`).
- Red Hat fallback for Rocky/Alma (2026-12-10; design `docs/ssh-rhel-fallback.md`, approved;
  decision log entry of that name): `ssh-package-upstream-fix` (Possible) from RHSA rows the
  rebuild's own data lacks; diff rule SU; replayed on the real-world inventories (7 findings,
  dnf lists 2). Not yet in a real-world workflow run.
- Package summary per host in the report (2026-12-10; design `docs/report-package-summary.md`,
  approved): `report/packages.py`, one summary per SSH host (count, KEV, EPSS >= 0.1, one
  command, reboot), plain package findings folded into `<details>` (printed via
  `::details-content`), JSON `ssh_hosts[].package_summary`.
- LDAP (2026-12-08, branch `claude/nice-pasteur-n3z7rq`; decision log "LDAP anonymous access"):
  `ldap-anonymous-access` (56 checks): an anonymous simple bind (rule 3 exception), root DSE,
  on AD `(objectCategory=person)` first (High), else `(objectClass=*)` (Medium); at most 3
  names read, stored as a count and a hash; every naming context (at most 4), on AD only the
  default. Lab .190-.194 and .198 (`lab/compose.d/ldap.yml`, OpenLDAP);
  Samba AD recorded in privileged scratch containers (.195-.197, not lab hosts). Passed
  against a scratch IPv4 lab, an adversarial review (7 rounds) and the lab job on `wsl-lab`
  (09c8092: 29 passed, 4 skipped, pytest 25 minutes); not on a Windows DC.

- Windows checks in the lab (2026-12-08, branch `claude/windows-lab`; design
  `docs/lab-windows.md`, approved): .105-.108 Samba 4.19 (anonymous IPC$, spooler on/off,
  AD DC), .109 SYNTHETIC replay of an unpatched Windows (`lab/netsvc/winreplay/`,
  conversations retargeted to the lab address by `make_conversations.py`), test
  `test_windows_checks_on_samba_and_the_replay`. Lab job green on `wsl-lab` at ae22cde
  (30 passed, 4 skipped, pytest 30 minutes; the Windows test 130 s).
- Samba without SMB1 (2026-12-08, branch `claude/samba-version`; decision log "Samba
  without SMB1"): Nmap's "Samba smbd 4.6.2" (7.94) and "4" (current probe file) mean
  "SMBv1 refused", not a release; `discovery/nmap_xml.py` drops that version and the CPE's,
  so no false `cve-version-match` (Zerologon) on Samba 4.11+. Verified on a scratch network
  with Samba 4.19.5.

- SUSE/openSUSE (2026-12-08, branch `claude/ssh-suse`; design `docs/ssh-suse.md`,
  approved): source `suse` (two OSV exports), vulndb schema 3 (`distro_advisory_cve`),
  release keys per SLES module and LTSS (`sles:15.6/basesystem`, `sles:15.6/ltss`), modules
  and LTSS read from the host's release packages, SUSE kernel flavours. Recorded hosts equal
  zypper; lab host .187 (Leap 15.6) in the SSH lab tests: passed on a scratch network and in
  the lab job on GitHub's runner (03a82bf: 30 passed, 4 skipped, pytest 46 minutes).
  Merged with main's source-RPM lookup (`_rpm_fixes` per SLES stream).

- Scheduled scans (2026-12-08, branch `claude/scheduled-scans`; design
  `docs/scheduled-scans.md`, approved): `sussus schedule add|list|show|remove|run|install`,
  `sussus notices`, `engagement.info.recurring`; `schedule/` (model, notice),
  `service/schedule.py`, `net/desktop.py` (toast, schtasks; composition roots only).
  Tested against 127.0.0.1; nothing verified on Windows (toast, schtasks, Task Scheduler).
- No answer is not "nothing found" (2026-12-27, branch `claude/cool-hopper-ho0b08`): a check returns
  `[]` only on an answer that says no; silence, half an answer or a full server is `no_result`
  (`Plugin.no_answer`, `NoResult(why, found)` keeps what was found), and the engine does the same for
  HTTP 429, 502, 503 and 504 (`NOT_SERVED`). `tests/unit/test_plugins_silence.py` holds every check to
  it, the 93 of one web program each on a recording (such a status is never `safe`; `own_statuses` in
  the row for Vault and OpenBao). MongoDB secondaries and binary-only Memcached are read; NFS asks
  rpcbind for mountd. Checked against real servers and 63 lab hosts in a cloud session (612 check runs unchanged); lab job green on
  `wsl-lab` (359c18d: 30 passed, 4 skipped), but no lab host is silent (decision log entry of that
  name).
- An answer to another question is not a no (2026-12-27, same branch): `NotRun` (nothing to ask
  with), `NothingFound(detail)` (clean, but leaves something open), `landing`/`own_path` (redirects on
  the same service), `path_refusal` before asking for a path an answer chose (it knows the
  engagement's `exclude`). `diff` closes a finding only for the same name, product, database sources and
  version depth, UDP only when scanned, and web findings only when the application itself answered
  (`report/diff.py` docstring; a new check that uses the host's name goes in `_ABOUT_A_NAME`,
  `_FOLLOWS_A_NAME` or `_BY_EVERY_NAME`; one about a certificate also in `_CERTIFICATE_CHECKS`). Quoted
  answer headers never show a cookie's value, and a value at all only for the headers the row asks about
  (`yaml_plugin._shown_header`). Merged with `main` on 2026-12-28 (what the merge decided: end of that
  decision log entry). Decision log "More checks that called something else a no".
- A server that sends everyone to its own name (2026-12-27, branch `claude/site-by-its-name`, on top of
  the two entries above): every HTTP check runs again by a name the server points to
  (`CheckEngine._ask_by_name`, `ctx.site`, `request(address=)`; at most `MAX_SITES` per host), at the same
  address. One `CheckRun` per name (`site`, `moved_to`: path -> site), `Finding.sites`, store schema 10
  (`site_runs`); `diff` follows `moved_to` for the paths in a finding's `evidence.request` (compared as
  `api.plain_path` writes them), `sites_not_asked` in the report. A check that got 400, 401, 403, 421 or
  silence from a port with nothing of its own is sent where `engine._shut_out` works out. A check that
  leaves an excluded page out itself ends with `NoResult(excluded_gap([path]), found)`. Not `web-product` and
  the checks of one program: they ask by every name themselves, with one run (the merge with them on 2026-12-28
  and its three reviews, 24, 7 and 4 findings, one of them a limit now: end of the decision log entry). `sites` is empty for a finding by address
  only (compare with `f.sites or ("",)`), and always for `web-product`'s (`ProgramSeen` has its names). An
  exclusion holds for one name: `path_refusal(ctx, path, name)`. Reviewed adversarially six times, and the merge
  with the Windows updates (PR #56) once: the notices of scheduled scans know at which name a finding is new
  (`Judged`, `told_before`). Checked with real nginx in
  network namespaces, before and after; no lab host redirects to a name. TLS checks still use the first name
  (decision log entry of that name).
- Windows over SSH (2026-12-26; design `docs/ssh-windows.md`, approved, all eight questions as
  recommended; decision log "Windows hosts over SSH"). Built: phase W1. A server named
  `OpenSSH_for_Windows_` gets the login and eight `reg.exe` commands (`platform` in `net/ssh.py`'s
  table), any other SSH server on Windows is stopped after `uname` (`*_NT`). `ssh/windows.py` (parser),
  `matching/windows_host.py` (end of life for the edition, channel releases; replaces the network's
  `windows-eol`), diff rule SW, account guide `docs/ssh-scan-account-windows.md`. Run on
  GitHub's Server 2022, Server 2025 and Windows 11 25H2 machines with the guide's own blocks (2026-12-26;
  recordings in `tests/fixtures/ssh/windows`); not on Windows 10, Server 2016/2019, a domain member, or
  in the lab. sshd never unloads the account's profile: removing the account needs a restart.
  Phase W2 (decision log "Windows hosts over SSH: missing updates"): source `msrc` (vulndb schema 4),
  rule `matching/windows_update.py` (ordinary, hotpatched), findings `windows-update-missing`,
  `windows-dotnet-missing` (`matching/windows_missing.py`) and `windows-openssh-outdated` (no login
  needed), guesses answered by the login (`matching.answered`), diff rule WU.
  A scheduled scan holds a finding back only where a login was due (`_login_due`). Run on the same three
  machines 2026-12-27 with a real `db sync`: no update of Windows or .NET Framework was missing, and
  Microsoft's update agent agreed on Server 2025 and Windows 11. On Server 2022 it offered the month's update
  again, because OpenSSH had been added after it, and Sussus reported `windows-openssh-outdated`: an update
  installed while that server runs needs a restart of the host. Not on a host that lacks updates, nor a
  hotpatched one.
  `sussus watch` judges the updates too (`matching/stored.py`): one that came out after the login is only listed
  (`Doubt.LATER_UPDATE`), and what was told goes by `thing` in `watch/steps.py`, because the ids change with KEV.
  Phase W3 (decision log "a synthetic lab host and a weekly check"): lab host .188, SYNTHETIC
  (`lab/sshauth/winssh/`, states `behind` and `updated`; its answers are keyed by the exact command
  texts, so rerun `make_answers.py` after changing one), and the job `windows` in `realworld.yml`
  (`lab/realworld/windows_*`): the guide's own blocks, a scan, Microsoft's update agent, and older
  container images as the positive control. First run 2026-12-29, both jobs green: nothing missing on the
  machines, everything found in the four images (which are read without a login). Lab job green on
  `wsl-lab` with .188 (fd888a4: 34 passed, 4 skipped, pytest 21 minutes).
  Phase W4 (level `config` for Windows; `docs/ssh-windows-config.md`, section 10 as built; decision log
  "Settings on Windows hosts: ten values, three findings"): ten named values, findings `windows-smb1-on`,
  `windows-nla-off`, `windows-lsa-protection-off` (`ssh/windows_settings.py` reads and judges,
  `matching/windows_settings.py` compares with `smbv1-enabled` and `rdp-no-nla`), diff rule SW1. Left out until
  the owner answers questions 1 to 3 explicitly: `sshd_config` on Windows, all of part B, the PrintNightmare rule.
  After a change to what the confirmation of an SSH login lists, raise `LOGIN_LIST` in `schedule/model.py`.
  Weekly check green on Server 2022 and 2025 (2026-12-29); its machines cannot get the SMBv1 server, so
  `windows-smb1-on` was never seen on a real one. Reviewed adversarially (38 fixes), and the fixes once more (12).
  Facts: `docs/data-sources.md`,
  "MSRC (Windows updates)", "Windows over SSH", "Windows settings" and "Windows editions and channel
  releases".
- Installed programs on Windows (2026-12-29; design `docs/ssh-windows-programs.md`; the owner has said yes to reading names
  and versions, and on 2026-12-29 to phase 2's two extra commands, `PatchLevel` for SQL Server, whose instance names are
  never stored, and `OfficePackageVersion`). Phase 1 (35 programs from other vendors)
  and phase 2 (below) are built. Step 1a: next entry. Step 1b, the table and the comparison: `matching/windows_programs.py`,
  `program_flaws.py`, `program_verdict.py`, `program_advice.py` (section 5.4 of the note), cases with their records in
  `tests/cases/windows_programs/`. Step 1c (section 7.1): four more `reg.exe` commands at level `inventory`, last in the
  login; `ssh/windows_programs.py` keeps the table's own programs, their versions and a count, **never a name or other
  text from the host** (a new field in that record must keep to it); findings `windows-program-outdated`,
  `windows-program-no-update`, `windows-program-eol` (`matching/program_findings.py`), report `report/installed.py`, diff
  rule WP, `LOGIN_LIST` 2, a typed-in list on lab host .188, and a comparison with the program files in the job `windows`
  of `realworld.yml` (`lab/realworld/windows_programs.*`; first run green on Server 2022 and 2025, 2026-12-29).
  Reviewed adversarially (22 corrections). `tests/installed.py` makes lists and a small database. A finding's
  id changes with its exploited flaws: go by host, program and line (`program_of`). Decision log: the two entries
  "Installed programs on Windows: the table and the comparison" and "...: the login, the findings and the rest". Facts:
  `docs/data-sources.md`, "Installed programs on Windows".
  Phase 2 (2026-12-29; section 9.1 of the note, decision log "...: Microsoft's own programs"): SQL Server, Office LTSC,
  Edge, WebView2, .NET, Visual Studio 2022/2026 and PowerShell 7 from the source `msrc` (its reader number 2, vulndb
  schema 6: `program_fix`, `program_cve`), one judge per program in `matching/microsoft/`, two more commands
  (`win-sql-builds`, `win-office-build`), `LOGIN_LIST` 3, so 14 commands at level `inventory`. `msrc` is not in
  `READERS`: without its rows only these programs are `no_msrc`. A .NET is one program with `parts`. Exchange and
  SharePoint wait for a real entry. Merged as PR #67 (2026-12-29): lab job green on `wsl-lab` (02000f2: 34 passed, 4 skipped,
  pytest 21 minutes) and the weekly job `windows` on Server 2022 and 2025, where Edge, WebView2, .NET, Visual Studio and
  PowerShell equal their own files. SQL Server and Office LTSC were never read on a real host. Reviewed adversarially
  (39 findings), and the corrections three times more (11, 15 and 6). `_keep_lost` in `vulndb/sources/msrc.py` goes by
  version line and flaw, never by a count of rows; the record's `behind` says which lists must be read before a program
  counts as updated, and `watch` remembers those that no login has read since (`owed` in `watch/compare.py`).
- Version matches repaired (2026-12-29, step 1a of the note above; decision log "Version matches: what the vendors'
  rows mean"): `matching/rows.py` reads the CVE List's rows as their vendors mean them (PostgreSQL's `rpm` rows, the fix in
  the own line, "A to B" texts), and NVD decides where it names a fix the version has. vulndb schema 5
  (`affected.platforms`, a start of "0"); after a change to how NVD or the CVE List is read, raise its number in
  `READERS` (`vulndb/db.py`): the source is read again in full, and until then versions are compared the old way
  (`outdated_sources`). `diff` rule V (`compared_anew`, `data_changed`): what was known before goes by the day a source
  last changed the CVE (`cve.modified`, `Finding.changed`), never by the day it was published. A CVE whose sources name
  no version stays listed after an upgrade (`matches_without_version`). Weekly check of it: `lab/realworld/matches.py`,
  in the job `names` (first run green 2026-12-29). Reviewed adversarially (34 findings), and the corrections once more
  (11). Metabase's two editions have a rule of their own (`rows.of_edition`).
- Web products, P1 (2026-12-26, branch `claude/blissful-sagan-gnr6uj`, PR #42; design
  `docs/web-products.md`, approved): `web-product` (57 checks) names the program behind a web
  port from `/` and its icon. Library `recognition/library.jsonl`, made by
  `tools/import_nuclei.py` (never edit it by hand; what is no program goes in
  `tools/nuclei_left_out.txt`), own rows in `recognition/products.py`. Recorded against 58
  programs; not on real appliances.
- Web products, P2 (2026-12-26, same branch; section 12 of the note): versions from the start
  page or a fixed path in the program's row, asked by address and by each name in scope, CVE
  matches (`possible`), store schema 7 (`components`), diff rule "no version read", report
  table per program (`report/programs.py`). Lab .200-.205 (`lab/compose.d/products.yml`):
  passed in a cloud scratch lab and in the lab job. Weekly job `programs` in `realworld.yml` compares the newest
  image of 33 programs (`lab/realworld/programs.py`; run by hand in a cloud session, 30 right,
  none wrong). Reviewed adversarially (section 12). P4 (new CVEs without a scan) needs its own note.
- Web products, P3a (2026-12-27, same branch; design `docs/web-weaknesses.md`, approved with every
  recommendation, section 14 as built): 33 weakness checks for 24 home programs (90 checks), one YAML
  row each in `plugins_builtin/programs/` with both `weak` and `safe`, run by `plugins/programs.py`
  after `web-product`; recordings in `tests/fixtures/programs/`; store schema 8 (`web_programs`),
  access per program in the report, diff rule `login_covers_all`, `--record-secrets`. A triage decision
  on such a finding holds for the names it had (`triage_sites`, `decision_on`); a new name is new in `diff`. Lab .206-.210
  (`lab/compose.d/programs.yml`): passed in the lab job on GitHub's runner (62ea259: 33 passed, 4
  skipped, pytest 35 minutes). The weekly job runs the checks too
  (43 programs, 16 weak). Fixed first: the web stage followed GET links that change data
  (HedgeDoc `/new`), also at `passive` (`DENY_SEQUENCES`, `_changes_by_get` in `web/urls.py`).
- Web products, P3b and P3c (2026-12-28, same branch; `docs/web-weaknesses.md`, section 15): 60 more rows (150
  checks, 93 of them for 54 programs), registration and public pages as Info except TeamCity and File Browser. The
  engine keeps the limit of two more pages for each program and name (`MAX_ASKED`; three needs the owner's yes). A row
  whose login covers every path says how the program itself refuses (`own_401`). Rows and limits:
  `docs/web-weaknesses-rows.md`. Weekly job: 57 images of 56 programs, 36 weak.
- New vulnerabilities without a scan, P4 (2026-12-28, same branch; design `docs/new-cves.md`, approved, section 13 as
  built): `sussus watch` (`watch/`, `matching/stored.py`, `service/watch.py`), `db sync --watch`, `watch --install`,
  store schema 9, report section "Found after the scan" (`report/since.py`). Reviewed adversarially twice, the
  second time with P3b and P3c (45 and 63 findings; decision log "The review of P3b, P3c and P4"), and the fixes once more (10). The desktop notice and Task Scheduler were never run on Windows. The lab job passed with all of
  P1-P4 on GitHub's runner (52b155f: 33 passed, 4 skipped, pytest 35 minutes).
- Ports (2026-12-28): the default profile scans `top-1000+checks`, the ports of the checks included (31 were missing,
  Redis and MongoDB among them). `diff` goes by the numbers a scan stored (`port_numbers`), and a resume with other
  checks is refused (`check_ports`). Weekly job `names` (`lab/realworld/names.py`) looks for programs NVD has renamed.
- List of what to do (2026-12-29; note `docs/report-action-list.md`, built as recommended, its four questions not answered):
  `report/actions.py` sorts every open finding into one action, a question or "asks for nothing"; the section "What to do",
  JSON `action_list`, CSV column `action` and the file `-actions.csv`. A new check needs nothing, but a new kind of
  finding that is not a check gets its subject in `_SUBJECTS`, and a new reason in `diff` goes in `FIXED` or `_NOT_FIXED`
  (tests fail until then). Hosts in lists are sorted by `gaps.by_address`. New in the login's `matching` record:
  `named_sources`, and `last_of_line`, `old_processors`, `advice.then` for programs. The weekly check runs the printed
  apt command, restarts and scans again (`lab/realworld/update_check.py`). What goes through findings for each host uses
  `ReportData.found_on` and `runs_on`. "Done" is said only when nothing exploited can be left (`_Earlier.past`): a new
  rule there needs a random comparison with the code before it. Reviewed adversarially in three rounds (67 findings). Merged as PR #69: lab job green on
  `wsl-lab` (63abaa0: 34 passed, 4 skipped, pytest 23 minutes) and the weekly check's eight Linux machines, the printed
  command and the restart included.
- Lab compose: always pass `-f docker-compose.yml` plus every `compose.d/*.yml`.
- Remote: github.com/SondreFroyland/Sussus (`origin`), **public** (MIT licence since 2026-12-10), so nothing about
  the owner's network goes in the repository (runner risks: `docs/self-hosted-runner.md`, section 0). CI: workflow `ci.yml` with job `quality` (ruff,
  mypy, pytest; 3.12 and 3.13) and `package`, skipped for docs-only changes; workflow `lab.yml`
  (since 2026-12-07: only on PRs touching src/, lab/, tests/integration|fixtures, pyproject, uv.lock,
  or by hand; runner from the repo variable `LAB_RUNNER`, default ubuntu-latest; WSL runner guide
  `docs/self-hosted-runner.md`; runner `wsl-lab` set up 2026-12-07 on the owner's laptop, WSL Ubuntu 26.04 with
  `docker.io` + `docker-compose-v2` + `docker-buildx`, `LAB_RUNNER=sussus-lab`; second runner `wsl-desktop` with the same label since 2026-12-29 (the owner's desktop PC, in its own WSL distribution; lab green there at d950b16: 34 passed, 4 skipped, pytest 25 minutes); since 2026-12-26 `ci.yml`'s
  `quality` and `package` run on GitHub's runners unless `CI_RUNNER` names another; before, they followed `LAB_RUNNER` (Chromium's libraries installed once by hand; without them the browser tests hang until the job timeout; green there at a849b7a, PR #18); lab green there at 8820a38 (PR #14: 28 passed, 4 skipped, pytest 25 minutes,
  job 25, lab start-up 110 s; every SSH test S1-S4 included); the Actions
  quota ran out on 2026-12-07 at about 3000 minutes) with job `lab` (integration tests, timeout 90 minutes since 2026-12-09, before 60; 37 minutes
  at 77b4786, after 50 at 320ee0a and 40 at 788f469; run times vary between runs; the infra, ELMAH and sshauth families start in a second wave, LDAP and the Windows hosts .105-.109 in a third), job `package` (wheel installed outside the checkout).
- The owner has an NVD API key (`SUSSUS_NVD_API_KEY`), but the NVD adapter reads the bulk
  feeds and does not use it.

## Commands

Windows (uv is a Python module here):

```sh
python -m uv sync
python -m uv run pytest -n 8 --dist worksteal  # never -n for tests/integration: one shared lab
python -m uv run ruff check . && python -m uv run ruff format --check .
python -m uv run mypy
python -m uv run sussus scan examples/engagement.example.yaml --dry-run
python -m uv run sussus report <engagement.yaml> [--scan ID] [--baseline ID] [--lang en]
python -m uv run sussus diff <engagement.yaml> [OLD NEW] [--json]
```

Linux (WSL2 Debian 13: Python 3.13, Nmap 7.95, Docker 26). Keep the venv off `/mnt/d`:

```sh
wsl -d Debian -e bash -lc 'export PATH="$HOME/.local/bin:$PATH" \
  UV_PROJECT_ENVIRONMENT="$HOME/.venvs/sussus" UV_LINK_MODE=copy; \
  cd "/mnt/d/Sårbarhetsscanner" && uv run --locked pytest -n 8 --dist worksteal -p no:cacheprovider'
# lab + integration tests (pytest 26 minutes on GitHub's 4-CPU runner, 2026-12-27);
# SUSSUS_LAB_KEEP=1 leaves the lab running, and uses one that runs; without it a leftover lab is taken down first
... && SUSSUS_LAB=1 uv run --locked pytest tests/integration -p no:cacheprovider
```

## Conventions

- Code, comments, commits, README in English. Talk to the owner in Norwegian.
- The rules in ARCHITECTURE.md section 2 override everything else.
- Only `sussus.net` may open sockets, resolve names or spawn processes. The architecture
  test (`tests/scope/test_architecture.py`) is an import allow-list: a new import outside
  `sussus.net` needs a deliberate line there. Only `sussus.cli.main` may name a backend.
- Everything else goes through `GuardedNet` / `GuardedHttpClient`. `ScopeGuard.authorize`
  takes IP addresses only; only hostnames listed in scope are resolved
  (`authorize_lookup`). Never let a library follow redirects or resolve DNS.
- Sussus's own HTTP client is limited to GET/HEAD/OPTIONS (Nmap's -sV version scripts are
  accepted as they are: decision log, phase 6). No state-changing requests, no credential
  guessing (this is why UDP/161 is not scanned), no evasion techniques. The one login is
  authenticated SSH scanning (`docs/ssh-auth-scanning.md`): one operator-supplied identity
  per listed host, once per scan, commands only from `net/ssh.py`'s table.
- Audit records take JSON-native values only (str/int/float/bool/None/list/dict).
- Unit tests never touch the network except 127.0.0.1. New network code gets a
  `FakeBackend` test in `tests/scope/`. Lab tests assert canary silence only after a
  positive control.
- Never implement data-source endpoints/fields from memory: verify the docs first.
- Do not claim something works without running it; state what was not verified.
- Small commits. Phases end with green tests and a lab demo.

## Gotchas

- Scratch scripts: never leave a file named like a standard-library module (`inspect.py`)
  in the scratchpad; it shadows the real one for every script run from there.
- Background workflows stop when the session hits a usage limit. Resume them with the
  same script and run id; finished agents come from cache, files on disk are kept.
- Dev machine is Windows 11, repo at `D:\Sårbarhetsscanner`; target runtime is Linux.
- Bash heredocs with quotes or Python escapes get mangled by the tool wrapper: write a
  script file (scratchpad) and run it, or use the Write/Edit tools.
- vsftpd's standalone listener segfaults on GitHub runners (kernel 7.0, Docker 29), never
  locally: the lab runs it in inetd mode under `tcpserver`. To debug a CI-only lab failure,
  push a throwaway branch with its own small workflow (`on: push: branches: [x]`) instead
  of 16-minute full runs; delete the branch afterwards.
- Containers inherit the daemon's open-file limit, about 2^30 under Debian's `docker.io`
  (WSL2). Two lab services died of it, never on CI: Erlang sizes its port table from the
  limit, so CouchDB started with 2.2 GB resident and `mem_limit` killed it, and `lsof`
  never answers, so `solr start`'s port wait timed out. Both anchors in
  `lab/compose.d/infra.yml` now pin `nofile`, as `ftp` and Elasticsearch already did.
- Ubuntu 26.04's `docker.io` gives containers and build steps a `nofile` limit of 2^31: old apt
  (Debian 8 in `lab/ssh/legacy`) spins closing descriptors, so that build step sets `ulimit -n 1024`.
- Docker 29 has no `.NetworkSettings.IPAddress`; use `{{range .NetworkSettings.Networks}}`.
- WSL shuts the distro down when idle, which stops the lab containers. Start the lab and use
  it in the same `wsl` invocation, or run `docker compose up -d` again first.
- WSL distributions share one network namespace. On the desktop PC Docker belongs to the runner's
  distribution (`sussus-runner`), and Debian's no longer starts by itself: before a lab run by hand in
  Debian, stop the runner's distribution (`docs/self-hosted-runner.md`, section 7).
- Refused connections on Windows loopback take about 2 s; on Linux they are instant.
- `.gitattributes` forces LF line endings.
- Lab IPv6: most services have only a fixed IPv4 address; dynamic IPv6 comes from `fd00:28::1:0/112`.
  Give new fixed IPv6 addresses outside that range.
- Plugin modules are cached per file for the life of the process (`loader._python`).
