# Report formats: JSON and CSV

`sussus report` writes HTML, JSON and CSV from the same data (`ReportData`,
built by `src/sussus/report/model.py`). This page describes the
machine-readable forms, written by `src/sussus/report/exports.py`: JSON, a CSV
file with the findings, and a CSV file with the actions. The HTML
report is for people; use JSON for anything a program reads.

Files are named `<engagement id>-<scan id>-<language>.<format>`, and the actions
`…-<language>-actions.csv`. They are written
with owner-only permissions, by default under `reports/<engagement id>/`.

Text that came from a target (titles, evidence, banners, hostnames) is data in
both formats: it is never evaluated or used as a format string.

## JSON

UTF-8, indented, non-ASCII characters written as is (no `\u` escapes). Every
value is JSON-native: string, number, boolean, null, list or object. Times are
ISO 8601 with a UTC offset.

### Versioning

| Key | Value |
|---|---|
| `format` | always `"sussus-report"` |
| `format_version` | `1`; raised only on a breaking change (a key removed, renamed or given another type) |

Adding a key is not a breaking change. Readers must ignore keys they do not
know.

Triage (`sussus triage`) added `suppressed`, `summary.suppressed`,
`summary.suppressed_by_severity` and `triage` on each finding without raising
the version. A report of a store with no decisions is unchanged. With
decisions, `findings` holds the open findings only: a reader that wants
everything the scan found reads `findings` and `suppressed` together.

The host assessment (`sussus verdict`) added `verdict` on each host, also
without raising the version. The reason keys `ssh_no_login`,
`ssh_incomplete`, `ssh_not_matched`, `checks_incomplete`, `checks_off` and
`web_incomplete` came later (2026-12-26), the same way: readers must accept a
reason key they do not know. `scan.ssh_not_run` and `scan.web_reduced` were
added the same day, also without raising the version.

Checks that ask a server by its own name (2026-12-27) added `site` and `moved_to` on each
check run, `sites` on each finding (also the last CSV column) and `scan.sites_not_asked`,
without raising the version. A reader that counts check runs per host and port now sees one
more per check for each name asked.

The summary per program added `programs`, and `component` and `matched` on each finding,
also without raising the version. Since 2026-12-27 `programs` holds every recognised web
program, also one without a match or without a version, so its `product`, `version`, `matches`,
`kev` and `epss_at_least_0_1` can be null; `access`, `access_suppressed`, `sites`, `access_sites`,
`weakness_finding_ids`, `matches_at_least` and `suppressed_matches` were added, and
`matches_without_version` on 2026-12-29.

`since_scan`, the reason key `since_scan` and `diff.entries[].told_at` came the same day
([`new-cves.md`](new-cves.md)), also without raising the version.

The list of what to do (2026-12-29) added `action_list`, the last CSV column `action` and
the file `-actions.csv`, also without raising the version.

### Top level

| Key | Content |
|---|---|
| `generated_at` | when the report was made |
| `sussus_version` | version of Sussus that made the report (the scan's own is `scan.scan_sussus_version`) |
| `language` | `"nb"` or `"en"`: the language of `report_text` in each finding |
| `engagement` | the engagement the scan ran under, see below |
| `scan` | the scan, see below |
| `summary` | counts, see below |
| `hosts` | every host the scan recorded |
| `action_list` | what to do with the open findings, see below |
| `findings` | every open finding, highest priority first |
| `suppressed` | findings a triage decision held on when the report was made, same shape as `findings`, highest priority first |
| `programs` | one object per recognised web program, and per other program whose version matches known vulnerabilities, see below |
| `since_scan` | what became known after the scan (`sussus watch`), see below; null when the scan has not been compared afterwards |
| `check_runs` | every check against every service and its outcome |
| `incomplete_tasks` | scan tasks that did not finish |
| `web_targets` | one object per web application the scan crawled, see below |
| `ssh_hosts` | one object per host the authenticated SSH stage handled, see below |
| `diff` | only with `--baseline`: changes since the baseline scan (written by `report/diff.py`) |

### `hosts[].verdict`

The assessment of the host (rules in `findings/verdict.py`).

| Key | Content |
|---|---|
| `level` | the level that holds: `likely_vulnerable`, `somewhat_vulnerable` or `likely_not_vulnerable`; the operator's where set, else the suggestion |
| `suggested` | `{level, reasons}`: Sussus's suggestion. Each reason is `{key, count, examples}`; keys: `serious_firm` (critical or high, confirmed or probable), `kev_firm` (in KEV, confirmed or probable), `serious_possible` (critical or high, possible), `notable` (medium or unrated), `host_incomplete`, `check_gaps` (checks with `no_result` or `error`, and what was not judged on a Windows host: its updates, .NET Framework, installed programs or OpenSSH server; examples are `"<check> (<port>)"`, without the port for a check of the whole host, such as `windows-update-missing`; `windows-program-outdated` stands for the installed programs, and the HTML report writes "installed programs"), `checks_incomplete` (the host has open services and its checks did not run to the end; the example is `pending` when the scan ended first, also when it ended before the checks were queued and `incomplete_tasks` has nothing for them, `"failed: <error type>"` or `"skipped: <why>"`), `checks_off` (the scan ran without checks, and no SSH login looked at the host either; no examples), `web_incomplete` (web applications on the host that were not tested to the end; examples are their labels), `ssh_no_login` (the engagement lists the host for SSH and the login did not happen; the example is the `status` in `ssh_hosts`), `ssh_incomplete` (the run on the host did not finish; the example is `"<command>: <error>"` for the command it stopped at, `package_list` when the package list was not read or only in part, `module_streams` when the host's module streams were not read, so its module packages were not checked, `windows_inventory` when a Windows host did not say which Windows it is or which updates it has, or `no_result` when the host has no object in `ssh_hosts`), `ssh_not_matched` (a Linux host was read to the end, but its packages were compared with nothing; the example is `no_database` when the scan had no vulnerability database, `matching_not_run` when the comparison did not run or failed, `no_advisory_source` when Sussus has no source for the distribution or version, or `no_advisory_data` when the database has nothing for the release), `since_scan` (of the findings that the reasons before it count, those made after the scan; the example is the day of the newest comparison, `YYYY-MM-DD`). An address or name listed for SSH that none of the scan's hosts has is named only in the HTML report |
| `override` | `null`, or `{level, reason, operator, decided_at}`: the level the operator set for this host in this scan |

### `since_scan`

`sussus watch` and `sussus db sync --watch` compare a stored scan with newer vulnerability data. The scan's
`findings` never change; what came later is here.

| Key | Content |
|---|---|
| `compared_at` | the newest comparison that used this scan |
| `newer_scan` | the addresses that a newer scan has read: what became known after that stands with the newer scan |
| `older_scans` | `[{scan_id, programs}]`: how many more programs on these hosts stand with an older scan, because this one did not ask there (a scan of a few ports) |
| `programs` | one object per program or package and host, most urgent first; empty when nothing was found. Not those under a triage decision, but an accepted risk that was exploited after the decision is here |
| `accepted` | those accepted since (`sussus triage`): objects as in `programs`, each with `triage`, `{state, reason, until, operator, decided_at}`. They count in `suggested`, as an accepted finding of the scan does. False positives are left out |
| `findings` | the findings behind them, in the shape of `findings` without `priority`, `report_text`, `first_seen_any_scan` and `triage`. An id can be in `findings` too: then this is the later copy, for example with `kev` true. For `windows-update-missing`, `windows-dotnet-missing` and `windows-openssh-outdated` the later copy can have another id, because the id names the exploited flaws: match those by `host`, `proto`, `port` and `plugin_id`. The same holds for `windows-program-outdated` and `windows-program-no-update`: match those by `component` too |

Each object in `programs`, of which one program can have two: what a newer Sussus reads more of it (`reads_more`)
stands apart from what is new.

| Key | Content |
|---|---|
| `step` | `exploited` (in KEV), `serious` (Critical, High, or EPSS 0.1 and up) or `listed` |
| `name`, `places` | the program with its version, and the addresses it was seen at |
| `read`, `found_at` | when the scan read the host, and when the most urgent of the vulnerabilities was found |
| `fix` | what to do, in English |
| `finding_ids` | ids in `since_scan.findings` |
| `vulnerabilities` | `[{cve, step, why, found_at, doubt, kev_since}]`, most urgent first. `cve` is empty for an end-of-life date or an update that names none. `why`: `new`, `exploited` (it entered KEV), `rated` (it got a higher rating), `update`, `end_of_life`, `reads_more` (it was known before, and a newer Sussus reads more) or `first` (the scan was made without a vulnerability database, and this is what it would have found). `doubt`: null, or why it may not hold: `other_part`, `edition`, `packaged`, `patch_level`, `version_unread`, `rebuild`, `self_updating`, `later_update` (Microsoft's update came out after the login, and Windows may have installed it since) or `not_seen`. `kev_since`: the day it entered KEV, or null |

### `engagement`

When the scan stored a copy of the engagement file that still parses:

| Key | Content |
|---|---|
| `id`, `client`, `agreement_ref`, `operator_contact` | from the engagement file |
| `authorized_by` | `{name, role, contact}` |
| `window` | `{start, end}` |
| `scope` | `{include, exclude, allow_public}`; the entries as written in the file |
| `sha256` | SHA-256 of the engagement file the scan ran with |
| `note` | empty string |

Otherwise (a scan from before the copy was stored) only `sha256` and `note`
are present, and `note` says why the rest is missing.

### `scan`

| Key | Content |
|---|---|
| `id`, `status`, `operator`, `started_at`, `finished_at` | the scan record; `status` is `completed` only for a finished scan |
| `engine` | description of the discovery engine, such as `"Nmap 7.95"` |
| `ports` | the port specification as given, such as `"top-1000+checks"`, `"top-1000"` or `"22,80"` |
| `scan_sussus_version` | version of Sussus that ran the scan |
| `checks_enabled` | whether active checks ran |
| `checks` | `[{id, name}]` of the checks that were enabled. A check of one web program also has `program`, and `note_only: true` when its finding is only a note: what it could not tell is listed as a gap, but does not count in `suggested` |
| `profile` | the scan profile as recorded (`{id, name, ports, checks, ...}`), or null for scans made before profiles existed |
| `vulndb` | `[{source, last_success, records}]`, or null when there was no vulnerability database |
| `vulndb_stale` | names of the sources that were out of date |
| `vulndb_outdated` | names of the sources that an older version of Sussus had read when the versions were compared (`nvd`, `cvelist`). `sussus db sync` reads them again in full. Until then some programs are compared as that version did. `watch --json` has the same as `outdated` |
| `notes` | notes the scan recorded |
| `scope_changed_on_resume` | SHA-256 of the earlier engagement file when the scope changed before a resume; otherwise null |
| `ssh_not_run` | set when the engagement asks for SSH login and the scan profile turned it off: `{reason, level, hosts}` with `reason` `level_off_in_profile`, `level` the engagement's (`inventory` or `config`) and `hosts` the scan's hosts that an `ssh.targets` entry names (may be empty). Null otherwise, also when the scan has no stored engagement copy or profile to tell from. The host assessment does not count it |
| `web_reduced` | set when the scan profile turned off or lowered the web application testing the engagement asks for: `{reason, level, scan_level, intrusive_off, targets}`. `reason` is `level_off_in_profile`, `level_lowered_in_profile` or, when only the intrusive probes were turned off, `intrusive_off_in_profile`; `level` is the engagement's and `scan_level` the one the scan ran at (`off`, `passive`, `active` or `full`); `intrusive_off` is true when the engagement allows intrusive probes and the scan ran without them, at any `reason`; `targets` holds the labels of the engagement's `web.targets` (may be empty). Null otherwise, also when the scan has no stored engagement copy, profile or web plan to tell from. The host assessment does not count it |
| `sites_not_asked` | `[{host, port, url}]`: a port sent checks to a site by name (`url`, such as `https://www.example.org:443`) that this scan did not ask at this address. The scanned server chose the names. The host assessment does not count them |

Older scans may lack any of these; the key is then present with the value
null. The full engagement file is deliberately not included.

### `summary`

| Key | Content |
|---|---|
| `findings` | number of open findings |
| `by_severity` | open findings per severity: `critical`, `high`, `medium`, `low`, `info`, `unrated` |
| `kev` | number of open findings in CISA KEV; 0 also when CISA's catalogue was not in the database (the HTML report then shows "–") |
| `hosts_scanned` | number of hosts recorded |
| `hosts_with_findings` | number of hosts with at least one open finding |
| `suppressed` | number of suppressed findings |
| `suppressed_by_severity` | suppressed findings per severity, same keys as `by_severity` |

### `hosts`

Each host as stored (`address`, `hostnames`, `services`, `engine`,
`up_reason`, `complete`, `note`, `udp_ports`), plus `finding_ids`: the ids of the findings on
that host, open ones in priority order, then suppressed ones. `complete` is false when the scan of the host
stopped early. `hostnames` holds every in-scope name that resolved to the address; the first is the
one used for SNI and Host, and the `hostname` of findings. A name that led to another address when
the scan was resumed is listed there instead. Scans an earlier version made kept one.
`udp_ports` lists the UDP ports that were probed, open or not; it is empty when UDP was not scanned.

### `action_list`

What to do, on which hosts, and what comes first
([`report-action-list.md`](report-action-list.md)). Every id in `findings` stands in one place
only: in one group of one action, among the questions, or in one of the two lists of ids of those
that ask for nothing.

| Key | Content |
|---|---|
| `actions` | the actions, most urgent first, see below |
| `questions` | choices that can be right ("Anyone can make an account in Gitea"): `[{plugin_id, name, places}]` |
| `only_seen_finding_ids` | findings that only say what was seen |
| `kept_by_distribution_finding_ids` | matches on the version of a package that its Linux distribution keeps up to date: it fixes flaws without a new version number, and the SSH login compared the package itself |
| `done` | with `--baseline`: `[{key, name, severity, exploited, hosts, of_hosts, baseline_finding_ids}]`, the hosts where the earlier scan asked for the action and it was put right, of how many. For a `check:` action `name` is mostly what was wrong ("SMB server accepts SMBv1") |
| `not_retested` | the same for the hosts where the earlier scan asked for the action and this one did not look: the host, the port or the login gave no answer. Still open as far as anybody knows |
| `found_after_scan` | `{in_actions, only_listed}`: how many of the findings in `since_scan` are in the actions, and how many are not |
| `gap_hosts` | hosts that may miss something in the list, because the scan did not get to the end there or could not judge all it read |
| `not_scanned` | addresses that the scan did not get to, or did not finish, and that are not in `hosts`: the list says nothing of them |

Each action:

| Key | Content |
|---|---|
| `key` | the same from scan to scan: `packages`, `packages-open`, `windows-updates`, `os`, `ssh-algorithms`, `self-updating`, `program:<name>` or `check:<plugin id>` |
| `name` | in the report's language |
| `groups` | hosts that are told the same and have the same mark: `kind` (`update`; `move`, the project that comes after the fix; `follow`, there is nothing to install: no fix is out yet, or the update is there and Microsoft asks for a setting too; `find`, find out the version first), `advice`, `command` (null when there is none), `notes`, `severity` (the highest among the group's findings, where `unrated` stands between `high` and `medium`), `exploited`, `check_first` (nothing in it is more than possible) and `hosts` |

Each host in a group has `host`, `hostname`, `about` (its release, its packages or its programs,
where the action does not say it), `line` (the program's version line in Windows' list of installed
programs, `17` or `2019 GDR`, else null), `state` and `places`. `state` compares with the baseline: `new`
is a host where the earlier scan looked and had nothing for this action, `not_in_scan` a host
the earlier scan did not have, `no_login` one where it had no SSH login, and `not_looked_at` one where it
did not look for this (another port range, a check that did not run or got no answer). It is null for a
host that had something there before, when only the data or the way of comparing changed, and in a report
without `--baseline`.
A place has `label` (`10.0.0.9:6379`, the web application, or the host's address), `port`, `proto`,
`web_target`, `finding_ids` (most urgent first),
`later_finding_ids` (ids in `since_scan`) and `found_after_scan` (the day the newest of those was
found). `port` is null for what is done to the whole host.

### `findings`

Each finding has every field of the finding model (`id`, `host`, `hostname`,
`port`, `proto`, `plugin_id`, `title`, `severity`, `severity_source`, `cvss`,
`cve`, `cwe`, `kev`, `epss`, `confidence`, `evidence`, `description`,
`remediation`, `references`, `via`, `component`, `matched`, `condition`, `changed`, `exploited_versions`,
`web_target`, `location`, `parameter`, `sites`, `first_seen`, `last_seen`), plus:

| Key | Content |
|---|---|
| `priority` | 0 to 100, or null for an unrated finding (see `docs/priority.md`) |
| `first_seen_any_scan` | when this finding id was first seen in any scan in the engagement store; for a certificate finding, a scan that found it for another name does not count |
| `report_text` | `{language, name, description, remediation, translated}`: the check's text in the report language; `translated` is false when the Norwegian text is missing and the English text is used instead |
| `triage` | null for an open finding; in `suppressed`: `{finding_id, state, reason, until, operator, decided_at, sites}`, see "Triage" below |

The finding id is stable: the same issue on the same service has the same id in
every scan. Three are named after what the data says too, the build or version and the
exploited flaws: `windows-update-missing`, `windows-dotnet-missing` and
`windows-openssh-outdated`. The ids of `windows-program-outdated` and `windows-program-no-update`
hold the program, its version line and the exploited flaws, but not the version. `first_seen`/`last_seen` describe this scan's record of it.

`component` is the product a finding is about, as `vendor:product` in NVD, `npm:<package>`, or
`installed:<program>/<version line>` for a program in the list of a Windows host
(`installed:postgresql/13`); empty for a finding about something else, and in scans made before 2026-12-26. `matched` is
null except on version matches (`cve-version-match`): `{name, version, clean_version}`, the same
on every match of one program (`clean_version` as in `programs`, but "" when none is named, and
on a match whose sources name no version).

`condition` is set on a version match that every source lists on a condition Sussus could not
check: `platform` (only together with another component) or `edition` (one edition of the
product, and which one runs is not known); "" otherwise. `exploited_versions` names the
vulnerabilities in KEV of a program whose version nobody read, on the finding that names the
program. Both were added on 2026-12-27; an older scan has "" and an empty list.

`changed` is the day a source last changed what it says of the CVE (`2026-04-14`), on version
matches only; "" when no source says, and in scans made before 2026-12-29.

In `diff.entries[]` a version match can have two reasons since 2026-12-29. `compared_anew`: the version is the
same in both scans, and Sussus compares in a new way (on a closed one the data may have changed too).
On a `new` one it means that no source has changed what it says of the CVE since the older scan's data was
fetched, so the flaw was there then.
`data_changed`, only on a `closed` one: Sussus compares as before, and the data no longer lists the flaw.
Neither means that something was fixed.

`web_target` and `location` are set for web findings only: the web application
(origin and base path, such as `https://app.example/shop/`) and the page or form
the finding is about, with query values masked (`?id=<5>`). They are empty
strings otherwise. `parameter` is set for the findings of level 2 and intrusive probes only:
the query parameter that was probed (`id`).

`sites` lists the names by which the service showed the finding, with an empty string for
its address. It is empty when only the address did, as in scans an earlier version made; a
weakness of a web program (`docs/web-weaknesses.md`) always lists them, also when it is the
address alone. It is always empty for the findings of `web-product` and for the version and
end-of-life matches of a version it read (`via`): `programs[].sites` has their names.

### `programs`

One object per program that `web-product` recognised on a service, and per other program with
open version matches (`report/programs.py`): first the weak ones, then by their highest-ranked
match. The matches themselves are in `findings`. The same program in
two versions on one port (two sites, two copies of a library) is two objects; a CVE that is listed
for both versions is one finding, and counts for one of them.

| Key | Content |
|---|---|
| `host`, `proto`, `port`, `product` | where it runs, and `component` of its findings; null when the program has no name in the vulnerability data |
| `name`, `version` | the name for people and the version that was read; null when it was not |
| `matches`, `kev`, `epss_at_least_0_1` | the number of matches, those of them in CISA KEV, and those with an EPSS of at least 0.1; null when nothing was looked up (no version read, no entry for the program in the vulnerability data, or a scan without a database), and for a version next to another one of the same program on the port that has matches. `kev` is also null when none is known to be exploited and CISA's catalogue was not in the database |
| `matches_at_least` | true when another version of the program on the port has matches too: `matches` then does not count those that are listed for both |
| `suppressed_matches` | the number of matches a triage decision holds on; they are not in `matches` |
| `access` | what the checks of the program say, seen from where the scan ran: `open` (can be used without a login), `setup` (its set-up was never finished), `cannot_tell`, `sign_up` (a visitor can make an account, or ask for one), `public` (a part of it can be read or used without a login), `closed` (nothing open found; not a promise that it has a login), `not_checked` (no check for it, or none applied), or null (known from a version match only) |
| `access_suppressed` | true when a triage decision holds on every finding behind `access` |
| `sites`, `access_sites` | the names it was seen under, and those of them `access` holds for; "" is by address. For the five programs whose access an older check reads (CouchDB, Solr, Consul, Jenkins, Prometheus) `access` is what that check got at the same names, and `not_checked` when it did not ask there. When it found an open one at a name that showed no program, `access` is `open` and `access_sites` is empty |
| `weakness_finding_ids` | the findings behind `open`, `setup`, `sign_up` or `public`, suppressed ones too |
| `highest_severity` | the highest rating among them, null when none is rated |
| `clean_version` | the lowest later version that none of the matches is listed for; `"> 2.63.1"` when the sources only name the last affected version; null when they name neither, or when a named version cannot be compared with every affected range. Matches whose sources name no version at all are left out here (since 2026-12-29): every release is listed for them, this one too. A patch level belongs to its version: `"> 9.2"` is after 9.2p1 as well. A newer release can have vulnerabilities of its own |
| `matches_without_version` | how many of the matches those are: they stay after an upgrade to `clean_version`. 0 when that is null |
| `top_finding_ids` | the five highest-ranked matches |

### `check_runs` and `incomplete_tasks`

`check_runs`: `{host, port, proto, plugin_id, status, detail, site, moved_to}`, where
`status` is `ran`, `no_result`, `error` or `not_run`. Only `ran` means that a missing
finding is evidence of absence. `site` is the name the service was asked by, and empty when
it was asked by its address: a check that a redirect sent to a name of the host has one run
for each. `moved_to` is an object, empty when no answer sent the check anywhere: from a path
the check asked for to the site it was sent to, such as
`{"/login": "https://www.example.org:443"}`. The key `*` stands for every path not named. A
site followed by a path (`{"/.env": "https://www.example.org:443/app/.env"}`) is a page
there that no check asks for. Paths are without query and without path parameters.
`status` and `detail` are this service's own answer and hold for the paths that were not
sent on. For the others the run with that name and port tells, and if there is none, nobody
asked.

`incomplete_tasks`: `{target, stage, key, status, detail}` for every task whose
status is not `done`. An empty list means the scan did all its work.

### `ssh_hosts`

One object per host an engagement `ssh.targets` entry names and the scan reached
(store table `ssh_hosts`, schema 5; empty for older scans). Raw command output is
never stored; this is the parsed result:

| Key | Content |
|---|---|
| `host`, `port`, `user`, `credential` | the address, SSH port, account and credential *name* |
| `status` | `ok` (logged in), a login failure (`auth_failed`, `host_key_mismatch`, `host_key_unknown`, `connect_failed`, `timeout`, `protocol_error`, `credential_unavailable`, `refused`, `account_refused` (an OpenSSH server on Windows ended the connection during the login: probably the account itself), `windows_not_supported` (records from before 2026-12-27 only)), `ssh_port_closed` or `ambiguous_target` (two entries name the host: no login) |
| `identity` | key type and SHA-256 fingerprint, or `password`; never the secret |
| `host_key` | fingerprint of the host key the server proved (or offered, on a mismatch) |
| `os` | `{id, version_id, codename, id_like, pretty_name, name}` from os-release (`name` is `NAME`, absent in records before 2026-12-08), or null |
| `platform` | `windows` when the server named itself OpenSSH for Windows, else `posix`; null when no login began (absent before 2026-12-27) |
| `windows` | a Windows host's answers (null otherwise; `docs/ssh-windows.md`): `build` (20348), `revision` (the update revision, 6019), `installation_type` (`Client`, `Server`, `Server Core`), `edition` (`ServerStandard`), `packages` (names of the update packages) and `openssh_packages`, `dotnet_release` (533509), `restart_pending` (true, or null: not seen, which does not mean "no"). A value that could not be read is null. `os` then holds `{id: "windows", version_id: "20348.6019", pretty_name: "Windows Server 2022 Standard, build 20348.6019"}`, `packages` is `[]` and `kernel` null |
| `kernel` | `{name, release, machine}` from `uname -s -r -m`, or null |
| `package_format` | `dpkg`, `rpm`, `apk`, or null (OS not known: no package command ran) |
| `inventory_complete` | true when the package command ran to the end with exit 0 and was not cut at `max_output`; on Windows when revision, type, edition and update packages were read and no command broke off (timeout, lost connection) |
| `packages` | `[name, version, arch, source, source_version]` per installed package; RPM versions are `epoch:version-release` |
| `modules` | RPM module packages and their stream, `{binary: "module:stream"}` (`{"nodejs": "nodejs:20"}`), from the `rpm-modules` command, which runs only when a module build is installed; `{}` otherwise |
| `programs` | only on a Windows host whose login was to read the list of installed programs (absent in records from before 2026-12-29), see below |
| `commands` | `{id, exit_status, bytes, truncated, error, seconds}` per command run (ids from `sussus.net.ssh.COMMANDS`); `sudo_refused: true` is added when sudo itself refused a sudo command |
| `notes` | why something was not read |
| `matching` | what matching against the distribution's advisories did (absent when the scan had no vulnerability database, or the comparison did not run): `release` (`debian:12`, `ubuntu:24.04`, `alpine:3.20`, `rhel:9`, `rocky:9`, `almalinux:8`, or null for a distribution without advisory data), `data` (the local database had advisories for that release), `packages_matched`, `packages_missing_updates`, `no_fix_cves` (CVEs the release's tracker lists without a fix: counted, not findings), `kernel` (the running kernel's image package and version, "" when not found), `kernel_source` and `kernel_sources` (the kernel source matched, and those set aside; none set aside on rpm hosts), `module_packages`, `modules_not_checked` and `unchecked_sources` (RPM module packages judged in their stream, those whose stream was not known, and their source RPMs; `docs/ssh-rpm.md`), `named_sources` (the source packages that the distribution's advisories say anything about: one that is missing here can be from another repository; absent in a record from before 2026-12-29), `upstream_fixes` (Rocky and AlmaLinux: source packages with a Red Hat fallback finding, `ssh-package-upstream-fix`; null when Red Hat's advisories were not read, `docs/ssh-rhel-fallback.md`), `eol_checked` (whether the end of support could be judged; on Windows `notes` says why not, elsewhere false means that the local database did not have the release's dates; null in a Linux record from before 2026-12-26), `notes`. On Windows `release` is a name like `windows:server-2022`, or null when the release could not be told (`notes` says why), and `data` is true when Microsoft's update data covers the release. Windows hosts also have `updates`, `dotnet`, `programs`, `esu` and `answered`, see below |
| `package_summary` | only for a host with open `ssh-package-update` findings (`docs/report-package-summary.md`): `packages` (their count), `kev_packages` (package names with a CVE in KEV), `epss_at_least_0_1`, `highest_severity` (null when none is rated), `upstream_fixes` (Red Hat fallback findings, not counted in `packages`), `command` and `security_only` (one command that installs the updates, and whether it installs security updates only), `reboot`, `restart_only` (the updates are installed, and only the restart is left; `command` is then of no use), `top_finding_ids` (the five highest-ranked package findings). A package whose status is unknown is not counted |
| `config` | level config only (null otherwise): `sshd` (`checked`, `reason`; when checked, `values` with the general value of `permitrootlogin`, `passwordauthentication` and `permitemptypasswords`, each `{value, file, line, match, default, unread_before}` (`unread_before`: a file that sshd reads before the value and Sussus could not, or ""), `narrowed` (the same keyword set inside a specific Match block), `unread_includes`, `unreadable`, `notes`) and `world_writable` (`checked`, `reason`, `paths` (at most 200), `count`, `count_at_least` (true when `count` is a lower bound: the output was cut at `max_output` or 10,000 paths were read), `partial`); with `ssh.sudo` also `sudo`: `sshd` (`checked`, `reason`, `values`: the three keywords as `sshd -T` printed them) and `sudoers` (`checked`, `reason`, `grants` (at most 50) of `{users, excluded, hosts, runas, why, certain, notes}`, `count`, `notes`). A Windows host has `settings` instead, see below |

On a Windows host at level config `config.settings` holds one entry per command, by its id
(`docs/ssh-windows-config.md` 3.1; ten, from `win-smb1-driver` to `win-lsa-policy`). `state` is one of:

| `state` | With | Meaning |
|---|---|---|
| `set` | `value` (a number) | the value as read |
| `absent` | `missing`: `value` or `key` | the value, or the whole key, is not there |
| `not_read` | `reason`: `refused` (the account may not read it), `unclear` (the answer cannot be told apart), `cut`, `not_run` (the login ended before it), or a failure of the login such as `timeout` | nothing is known |

Records of Windows hosts from before 2026-12-29 have `sshd` and `world_writable` there, both not checked.

A Windows host has two lists of installed programs, and `programs` one object for each: `"64"` and
`"32"` (`docs/ssh-windows-programs.md`). Only programs in Sussus's own table are there, by the table's
names. Nothing else that the host's list says is stored.

| Field | Content |
|---|---|
| `reason` | "" when the list was read whole. Else nothing below is there, and the reason is `not_run` (the login ended before it), `no_answer`, `cut`, `count` (the answer does not have as many entries as it says itself), or a failure of the login such as `timeout` |
| `entries` | the number of entries; one program can have many |
| `installed` | `[program, version]` per entry of a known program. A third value is `"esr"` for an ESR release, or for .NET the part and the kind of processor: `"runtime x64"`, `"aspnetcore x64"`, `"desktop x86"` |
| `not_compared` | known programs that cannot be compared, `{name: why}`: `test_version`, `not_read` (the version), `other_generation`, `too_many` (more versions of it than Sussus compares), `elsewhere` (the list does not show the version: SQL Server and Office LTSC, when their own command below did not either) or `no_builds` (Microsoft does not say which versions have a fix, as for Microsoft 365 Apps) |
| `resembling` | known programs that an entry resembles, in a form that Sussus does not know |
| `unknown` | the number of entries of other programs |

`programs` also has `"sql"` and `"office"` (absent in records from before phase 2 of that note), in the same form: the
versions that SQL Server and Office have written down, one entry per value. `reason` `no_answer` is the ordinary case
there: the host has none. The names of SQL Server's instances are not stored.

On a Windows host (`docs/ssh-windows.md`) `matching` also has:

| Field | Content |
|---|---|
| `updates` | `checked`, and `reason` when it is false: `no_data` (source `msrc` never synced), `not_read` (no revision, or a client without a readable package list), `release_unknown`, `release_not_covered`. When checked: `data_month` (the newest month Microsoft's data has for this release and processor, `2026-12`), `source_month` (the newest month of the whole of Microsoft's data; a diff uses it to see which scan had the older data), `data_ends` (true when that month is two or more behind the rest of the data and no end of support explains it: later fixes are not known), `month` (of the last monthly update or hotpatch the host has; "" when it is older than the data, or when the package list does not show which of the two the build is), `kind` (`ordinary`, `hotpatch`, or `unknown` when the package list does not show it, or the host runs a hotpatch whose baseline is not in Microsoft's data), `baseline` (the revision a hotpatched host builds on), `missing` and `exploited` (counts; `exploited` is null when CISA's catalogue was not in the database), `undecided` (`{cve, why, kbs}`, with `why` one of `separate` (a hotpatched host: the fix is in an update shipped beside the monthly one), `not_in_hotpatch` (a hotpatched host: the fix is in the month's ordinary update and not named for the hotpatch), `hotpatch_only` (a host not known to be on a baseline with hotpatches: Microsoft names only a hotpatch), `elsewhere` (an update that does not change the host's revision: the recovery environment, the Secure Boot list, the servicing stack), `no_build` (Microsoft names no build for the update) or `kind_unknown` (it is not certain which monthly update the host builds on, and the answer depends on it)), `undecided_exploited` (how many of those are in CISA's catalogue, null as for `exploited`), `waiting` (the revision of an installed update that waits for a restart, or null), `older_not_counted` (the host is older than the first build in the data) |
| `dotnet` | .NET Framework: `checked`, `reason` (as above, with `not_read` also when the registry did not give the version on Server 2016 or Windows 10 1507 or 1607, or `not_on_this_release`, `in_windows` (Server 2016 and Windows 10 1507 and 1607 with .NET 4.7.2 or older, which Windows' own update carries), `no_package`, `version_unknown`), `missing_in_windows` (only with `in_windows`: the CVEs of .NET Framework among those that `windows-update-missing` names), `version`, `revision` (of the newest update in the package list), `older_revision` (an older update of the same version in the list while a restart is pending, or when nothing answered whether one is; else null: either of the two can be the one that runs), `missing`, `exploited`, `undecided` (`{cve, why, kbs}` with `why` `restart`: fixed in `revision`, not in `older_revision`), `undecided_exploited` (as for `updates`) |
| `programs` | the installed programs (absent when the login was not to read the list): `checked`, `reason` when it is false: `not_read` (neither list), `no_data` (NVD was never synced) or `old_data` (an older Sussus read the data from NVD or the CVE List); `unread` (the lists that were not read, `{"32": "cut"}`; with `sql` or `office` when that program's own command failed for another reason than `no_answer`). When checked: `cvelist` and `eol` (whether the CVE List and the end-of-life data were in the database: without the first, recent flaws are missing), `exploited` (the exploited flaws in all of the programs, null when CISA's catalogue was not in the database), `not_compared` (as in the host's `programs`, and `too_high`: a version far above all that the data knows, and `no_msrc`: one of Microsoft's, and the database has nothing from Microsoft about its programs), `resembling`, and `judged`, one object per program and version line, see below |
| `other_build` | only when the network showed a build that cannot be the machine the login reached: that build. The two may be different machines, and nothing is dropped or closed across them |
| `esu` | only for a host past its end of support: whether it gets Extended Security Updates (it has a monthly update from after that day). Absent when nothing read shows it |
| `answered` | CVEs of the network's guesses (`windows-kev`, `windows-kev-other`) that the login answered, `{cve: "fixed" / "missing" / "other_release"}`. Those guesses are not among the findings. When a resumed scan is matched against newer data, a CVE can also be `undecided`: the first round answered it and dropped the guess, the newer data no longer decides it |

Each object in `judged`:

| Field | Content |
|---|---|
| `program`, `line`, `name` | the program's key (`postgresql`), its version line (`13`) and its name; `component` of its findings is `installed:<program>/<line>` |
| `versions`, `shown` | the installed versions, as they are compared and as they are written; the lowest is judged |
| `parts` | for .NET the version of each part, `{"runtime": "8.0.34", "aspnetcore": "8.0.20"}`, the lowest one when it is there for several kinds of processor; `{}` for the others |
| `views` | the lists that show the program in this line, also with a newer version than the one judged: `64`, `32` or both; for SQL Server `sql` and for Office `office`, the program's own key |
| `behind` | for a .NET, whose parts are updated one by one, those of them that show a part with one of the flaws. The same as `views` for the other programs, and for a .NET without flaws. A finding closes as updated only by a login that read them all. A record without it is from an older Sussus: `views` counts there |
| `newest` | whether the installed version is known to be the newest release of its line |
| `support` | `supported`, `ended`, `paid` (ended, and the vendor sells longer support) or `unknown` (no data) |
| `affected`, `possible` | the number of flaws the version has, and of those it may have |
| `at_least` | whether there can be more, because the data leaves some out (Visual Studio) |
| `exploited` | how many of the flaws in its finding are exploited: those in `affected`, or in `possible` when none in `affected` is |
| `only_possible` | true when `exploited` counts flaws in `possible` although there are some in `affected`: the finding is then led by flaws that the version only may have |
| `only_support` | true when nothing compared its flaws, because Sussus does not read Microsoft's rows about versions that old (SQL Server 2014 and older): `affected`, `possible` and `not_settled` say nothing then |
| `not_settled`, `not_settled_exploited` | the number of flaws where the data does not say whether the version has them, and the CVEs of the exploited ones |
| `outdated` | whether there is a `windows-program-outdated` finding |
| `ports` | the ports where the network scan saw the program with an exact version, `{"5432": {version, listed}}`; `listed` is false when no entry has that version |
| `possible_exploited` | the CVEs of the exploited flaws that it may have |
| `last_of_line` | for a .NET line that is out of support, its last release when an older one is installed, else "" |
| `last_of_line_exploited` | how many of the exploited flaws the data does not say that that release is without |
| `last_of_line_processors` | the kinds of processor whose version is older than `last_of_line`, as in `old_processors` |
| `old_processors` | the kinds of processor whose version is older than the one in `advice`, when the kinds have different versions: `["x86"]`, else `[]` |
| `advice` | `{version, otherwise, service_pack, later_than, left, exploited, then}`: the release to update to (for SQL Server with its KB), or with `later_than` the one to look beyond, how many known flaws are left in it, and how many of the exploited ones in the finding it does not have; null when there is none. `otherwise` is "", or the release for those who do not follow the long-term channel (Visual Studio 2026). `service_pack` is null, or the service pack that must be installed first (SQL Server 2016). `then` is null, or `{version, without, exploited}`: a release of a later line, how many it does not have of the flaws that are left, and how many of the exploited ones among them |
| `later` | for a program that has flaws and is not outdated: `{version, without, exploited}`, the newest release of a later line, how many it does not have of the flaws in `affected` (in `possible` when there are none), and how many of the exploited ones in the finding; null when no later line lacks any. A flaw that the later release may have is not counted |

Authenticated findings are host-level (`port` null) and carry `via` `ssh:<command id>`:
`ssh-package-update` (one per source package, discriminator `pkg:<source>`; `cve` lists the
CVEs the installed version lacks a fix for, the evidence names the advisories),
`os-eol` (`via` `ssh:os-release`) and `kernel-reboot-pending`; at level config
`sshd-permit-root-login`, `sshd-password-auth`, `sshd-empty-passwords` (`via`
`ssh:sshd-config`, confidence probable) and `world-writable-system-path` (`via`
`ssh:world-writable`); with `ssh.sudo` the three sshd checks come from `sshd -T`
(`via` `ssh:sshd-effective`, confidence confirmed) and `sudo-nopasswd-all` (`via`
`ssh:sudoers`, Medium) is added. On Windows `windows-eol` (`via` `ssh:win-build`) is judged for
the host's edition and replaces the network's `windows-eol` when the two builds can be one machine
(over the network Windows 10 22H2, build 19045, presumably shows 19041); a diff treats the two as one
finding. `windows-update-missing` (`via` `ssh:win-build`) and `windows-dotnet-missing` (`via`
`ssh:win-packages`) are one finding per host each, with every missing CVE in `cve`, the exploited
ones first and then by EPSS. `windows-program-outdated`, `windows-program-no-update` (exploited flaws in
the newest release) and `windows-program-eol` (`via` `ssh:win-programs`, probable or possible) are one
finding per program and version line each. `cve` has all the flaws of the first in the same order, only the
exploited ones of the second, and none of the third. The HTML report names the exploited ones and ten more,
and folds the outdated programs of a host that are neither exploited nor likely to be, as it does for
packages. `windows-openssh-outdated` stands on the server's port and needs no login.
At level config `windows-smb1-on`, `windows-nla-off` (Medium) and `windows-lsa-protection-off` (Low)
have `via` `ssh:settings` and confidence probable. The first two are left out when `smbv1-enabled` or
`rdp-no-nla` found the same weakness from the network (its evidence then names the setting too), and when
the server refused it there. A diff treats the two of each pair as one finding.

The diff decides them by the SSH rules S1-S5, SM, SU, SC, SW, SW1, WU, WP and SE in
`report/diff.py` (reasons `ssh_not_run`, `login_failed`, `host_key_unverified`,
`command_failed`, `no_database`, `support_not_judged`, `kernel_not_matched`, `module_not_checked`,
`upstream_not_checked`, `superseded_by_distribution`, `config_not_checked`, `updates_not_judged`,
`setting_not_read` (with the values as detail), `setting_unclear` (the values contradict each other),
`setting_not_judged` (still weak, but the new scan ended before its findings were made),
`setting_other_machine` (the new login reached another machine),
`setting_two_machines` (still weak, and the old scan showed two machines at the address, so that the
network's answer may be from the other),
`setting_not_set` (the value is no longer there), `server_refuses` (the setting is as weak as before, and
the server refused the network check), `replaced`). Under SC an
sshd finding closes when the files or `sshd -T` were checked, and `sudo-nopasswd-all` only
when cvtsudoers ran. Each entry in `commands` also has `seconds` (since S3).
A guess from the network (`windows-kev`, `windows-kev-other`) that the newer login answered closes with
`login_showed_fix`, `other_release` or `replaced` (the CVE is in the host's own finding). A
`windows-kev` guess whose flaw a direct test found, such as `smb-ms17-010`, is not re-tested, with
`found_directly`.
One that is new because the newer login failed or did not read enough has the reason `answered_before`. So has a
`windows-eol` that is new because the newer login did not see the Extended Security Updates that the
older one saw.

A package finding (`ssh-package-*`) closes with `check_ran` when the package has another version, was removed
or, for a kernel, another one runs. With the same version it is `data_changed`: only the advisories changed.
An `os-eol` or `windows-eol` of the same release, and a `software-eol` of the same version, close with
`data_changed` too. So does a `windows-kev` guess when the network shows the same build of Windows again, unless
a direct test answered it, and a `windows-update-missing` when the login read the same Windows, with the same
updates and packages. An end of life that a login shows not to hold closes with `login_showed_support`: the host
gets paid updates (ESU), or has an edition with longer support (LTSC). `ssh-package-no-update` closes with `replaced` when the vulnerability got an update, which
the package's `ssh-package-update` tells of (rule SN).

Findings on installed programs follow rule WP. Closed: `program_updated` (every entry has a later version, shown
as detail), `updated_out_of_support` (the same, and the line is out of support), `part_not_listed` (a part of .NET is gone, and the others are the same), `line_not_listed` (that version line is gone and the program is there in another, shown as detail),
`program_not_listed`, `line_supported`, `replaced`, and with the same version `data_changed`, `compared_anew` or
`no_update_now` (it still has flaws, and the data no longer names an update that fixes them). Not
re-tested: `no_database`, and `programs_not_judged` with a code as detail (`no_list`, `not_read`, `not_compared`,
`too_high`, `older_version`, `another_machine`, `no_database`, `no_data`, `old_data`, `no_msrc`, `no_kev`, `no_eol`,
`undecided`, `not_judged`). The id of such a finding names the exploited flaws. One that is new only for that says so:
`more_exploited`, with the flaws as detail, `fewer_exploited`, or `exploited_unknown` when one of the scans had no
catalogue from CISA. One on a program that the older scan's Sussus did not know has the reason `program_was_unknown`.

### `web_targets`

One object per web application the scan finished crawling (listed in the
engagement's `web.targets`, or found as an HTTP service), from the store's
`web_targets` table:

| Key | Content |
|---|---|
| `label`, `origin`, `base_path` | the target: `label` is origin plus base path |
| `environment` | `production`, `staging` or `test`; `unknown` for a found service |
| `auto` | true for a found service (crawled at level `passive` with a smaller budget) |
| `pages`, `requests`, `errors` | pages stored, requests sent, requests without an HTTP answer |
| `stopped` | `""`, `page_limit`, `budget` or `session_ended` (a 401 or a redirect to a login page with `session: cookie`): why the crawl stopped early |
| `not_fetched` | URLs queued but not fetched when it stopped |
| `skip_counts` | links not requested, by reason (`deny_list`, `excluded`, `other_origin`, `outside_base`, `too_deep`, `variants`, `extension`, `invalid`) |
| `skipped` | the first 200 of those, `{url, reason}`, values masked |
| `other_origins` | hosts of links to other origins and how often (never requested) |
| `checks` | page check id -> `ran`, `error: ...`, `not_run: ...` or, for `web-xss-dom`, `no_result: ...` when the browser loaded no page to the end |
| `finding_ids` | ids of this target's findings |
| `probes`, `intrusive` | level `active` and up: the query parameter probes (`params`, `probed`, `not_probed`, `requests`, `errors`, `stopped`, `refetched`, `not_refetched`, `unanswered`, and in `probes` also `probed_on`: the page, values masked, on which each parameter was probed). `unanswered` counts parameters where a probe got no answer from the application (a lost connection, a 429, 502, 503 or 504, or the session ended); they are part of `not_probed`. `not_refetched` counts pages that could not be fetched again after the probes |
| `dom` | the browser's visits (`visits`, `visited`, `not_loaded`, `requests`, `errors`, `stopped`); a page is in `visited` only when it loaded to the end, its scripts and what they asked for were served, and so was every other page with the same masked URL |
| `forms_intrusive` | level `full` with `intrusive: true`: the intrusive probes of form fields, same keys |
| `forms` | level `full` only: the form phase, below |

`forms` (web level `full`) has the probe counts above for the form fields, and:

| Key | Content |
|---|---|
| `forms` | the POST forms that were submitted (action URLs, values masked) |
| `refused` | forms not submitted, by reason (`password_field`, `file_field`, `deny_list`, `method_override`, `not_in_forms_allow`, `outside_target`, `not_urlencoded`, `no_usable_action`, `too_many_forms`) |
| `submitted`, `budget` | submissions sent, and the target's `form_submissions_per_target` |
| `session` | true when the operator's session (`--web-session-file`) went with them; the cookie itself is never in the store or the report |
| `stopped` | `""`, `budget`, `host_degraded` or `server_errors` |
| `stored_confirmed`, `csrf_tested` | stored XSS confirmations, forms tested for CSRF |
| `stored_unconfirmed` | fields whose stored XSS confirmation got no usable answer |
| `stored_looked_for` | true when that confirmation was made for every stored marker, also when the budget ran out in the CSRF test after it |
| `csrf_answered` | the forms where the normal submission was accepted and the forged one answered, so that no finding means no CSRF |
| `submissions` | the data left behind: one `{path, field, markers, check, status}` per submission; every value written holds one of `markers` (each starts with `sus`) |

The HTML report shows `submissions` in the section "Data left behind by this
scan" (nb: "Data lagt igjen av denne skanningen"), per web application, with
the refused forms below it, so the owner can search for the markers and
remove what the scan stored.

### Triage

`sussus triage accept|false-positive ENGAGEMENT FINDING_ID --reason TEXT
[--until YYYY-MM-DD]` stores a decision in the engagement store (schema 4,
table `triage`) and in the audit log; `triage clear` removes it, `triage list`
shows them all. A decision follows the finding id, so it carries over to later
scans of the same service.

| Key | Content |
|---|---|
| `state` | `accepted_risk` (real, and the owner lives with it) or `false_positive` |
| `reason` | the operator's reason, as given |
| `until` | last day the decision holds, inclusive, as a UTC date (`YYYY-MM-DD`); null: no end |
| `operator` | who decided |
| `decided_at` | when |
| `sites` | the names the finding had when it was decided (its `sites`), "" for by address; empty for a finding that had none |

A decision holds only for those names, when it has any. When the finding is later seen at
another name, it is open again: two servers of one program can share a finding, and accepting
one must not hide the other. A decision without names, on a finding that only the address
showed, holds for the finding wherever it is seen.

Decisions are read when the report is made, not when the scan ran: rebuilding
an old scan's report applies the decisions that hold today. A decision whose
`until` has passed changes nothing: its finding is open again and its
`triage` is null. A suppressed finding is never left out; the HTML report
lists it under "Suppressed findings" with the reason and counts it on the
cover, apart from the open findings.

`sussus diff` does not change what it calls new, closed or unchanged because
of a decision. The text marks each entry under a decision that holds, and
`--json` gives each entry a `triage` key in the same shape (null when none).
A `finding_id` can occur in two entries, once `new` and once `not_retested`: a
certificate finding for another name than in the older scan (a mismatch, or
another certificate). A decision on that id holds for both. The `detail` of a new
certificate finding is the name it is for.

## CSV

One row per finding, in the same order as the HTML report and the JSON
`findings` list: by priority, highest first; suppressed findings follow, in
the order of the JSON `suppressed` list. Unrated findings have no
priority; they sort just below a High finding with CVSS 7.0 and no EPSS (and
inside the KEV range when they are in KEV), so a Medium can sort above them
and a Critical with a low EPSS below them. Confidence breaks ties. Sorting the
sheet on the `priority` column loses that placement.

The file is UTF-8 with a byte order mark (so Excel reads the characters
correctly), comma-separated, with CRLF line endings and RFC 4180 quoting.

### Columns

| Column | Content |
|---|---|
| `priority` | 0 to 100; empty for an unrated finding |
| `severity` | `critical`, `high`, `medium`, `low`, `info` or `unrated` |
| `confidence` | `confirmed`, `probable` or `possible` |
| `kev` | `true` or `false`; `false` also when CISA's catalogue was not in the database |
| `epss` | 0 to 1; empty when unknown |
| `host`, `hostname`, `port`, `proto` | where; `hostname` and `port` may be empty |
| `plugin_id`, `finding_id` | which check, and the stable finding id |
| `name` | the check's name in the report language |
| `title` | the finding's own title |
| `cve`, `cwe` | space-separated lists. More than 1,000 CVEs are cut there, and the cell ends in ` (+N more)`; the JSON report has them all |
| `cvss_score`, `cvss_vector` | the highest CVSS 3.1/4.0 base score and its vector; empty when there is none |
| `severity_source` | where the severity came from |
| `evidence_summary` | short evidence text |
| `remediation` | the check's remediation in the report language |
| `first_seen` | when this finding id was first seen in any scan in the engagement store |
| `last_seen` | when this scan last saw it |
| `location` | web findings: the page or form, query values masked; empty otherwise |
| `parameter` | web probe findings: the query parameter probed; empty otherwise |
| `triage` | `accepted_risk` or `false_positive` for a suppressed finding; empty for an open one |
| `triage_reason` | the reason, then who decided and the last day it holds, as `reason (operator, through YYYY-MM-DD)`; empty for an open one |
| `sites` | the names by which the service showed the finding, comma-separated, the address among them if it did too; empty when only the address did, and for what rests on `web-product` (see `sites` above) |
| `action` | the key of the action that takes care of it; empty for a suppressed finding, a question, and a finding that asks for nothing |

### The actions in a file of their own

`…-actions.csv` has one row per action, host and place, in the order of the list, for a ticket
system or a spreadsheet. It is written the same way as the findings' file. The engagement, the
client and the scan stand on every row, so files from several customers can be put together. A row
is recognised from month to month by `engagement`, `action`, `host`, `place`, `line` and `kind`. A
row that is not there any more says nothing by itself: with `--baseline` the file ends with one row
per action and host that the earlier scan had and this one does not, with `state` `done` or
`not_retested`.

| Column | Content |
|---|---|
| `engagement`, `client`, `scan_id`, `scan_started_at` | which scan |
| `action`, `name` | the action's key, and its name in the report's language |
| `kind`, `severity`, `exploited`, `check_first`, `state` | as in `action_list` above. `state` can also be `done` (put right since the earlier scan) or `not_retested` (this scan did not look there, so it is still open as far as anybody knows): then `severity` and `exploited` are the earlier scan's |
| `advice`, `command` | what to do, command and notes included, and the command to run on the host alone |
| `host`, `hostname`, `about` | the host, and what the action's name does not say of it |
| `line` | the program's version line in Windows' list of installed programs, which tells two SQL Servers on one host apart |
| `place`, `port`, `proto` | `10.0.0.9:6379`, `10.0.0.9:443 (wiki.example.com)` for what is there under some names only, the web application, or the host's address for what is done to the whole host |
| `finding_ids` | space-separated, the scan's own. At most 1,000, as for `cve` above. With `state` `done` or `not_retested` the earlier scan's |
| `later_finding_ids` | the same for those that `sussus watch` found after the scan (`since_scan`) |
| `found_after_scan` | the day the newest of those was found; empty when the scan itself found all of them |

### Formula guard

A spreadsheet runs a cell that starts with `=`, `+`, `-` or `@` as a formula
(OWASP "CSV Injection"), and target-controlled text can end up in a cell. Text
cells are therefore changed before they are written:

- A cell that starts with a formula character, also after leading whitespace,
  or with a tab, CR or LF, gets a `'` in front.
- Inside a cell, every formula character that follows `;`, CR or LF (with
  optional whitespace or `"` in between) gets a `'` in front of it. Excel opens
  a double-clicked `.csv` with the locale's list separator, which is `;` in
  Norwegian Windows: it then starts a new cell at every `;` and a new row at
  every line break, even inside a quoted field.
- The fullwidth forms (U+FF1D, U+FF0B, U+FF0D, U+FF20) are treated the same,
  since some spreadsheets fold them to ASCII.

Number cells (`priority`, `epss`, `port`, `cvss_score`) are written as
numbers and never changed. The guard changes the text: a reader that needs the
exact target text should use the JSON report.
