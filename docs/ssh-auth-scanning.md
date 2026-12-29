# Authenticated SSH scanning: design

Status: **approved by the owner on 2026-12-06**, with every recommendation of section 11
(decision log, "Authenticated SSH scanning"). Implementation follows section 10; this
document is updated as each phase lands. It changes rule 3 of `ARCHITECTURE.md` section 2
and the "no credentials" bullet of section 5 (exact text in section 3 below), so it follows the path web application testing
took (`docs/web-app-testing.md`): design, owner's decisions, then phases with "done when"
criteria and a lab demo for each.

Later additions have their own notes: `docs/ssh-sudo.md` (S4), `docs/ssh-ui.md` and
`docs/ssh-ui-new-scan.md` (web UI), `docs/ssh-rpm.md` (RHEL-family advisories: Red Hat,
Rocky Linux, AlmaLinux).

Today Sussus never logs in. Everything it knows about a host comes from what the host
shows a stranger: banners, protocol answers, web pages. That leaves three blind spots that
only a login can close:

1. **Installed software.** A banner shows one product per port; the host runs a thousand
   packages that listen on nothing (OpenSSL, glibc, sudo, polkit, the kernel). Their
   versions are invisible from outside.
2. **Back-ports.** Where a banner does show a version (`OpenSSH_9.2p1 Debian-2+deb12u3`),
   the matcher compares it with upstream ranges and has to call every hit `possible`,
   because Debian, Ubuntu and Red Hat fix CVEs without changing the upstream version
   (`matching/matcher.py`, `_VERSION_ONLY`). The installed package version, compared with
   the distribution's own advisory for that release, answers the question directly.
3. **Configuration that is not on the wire**: whether `sshd` permits root or password
   logins, world-writable files in system directories.

Authenticated scanning adds one opt-in stage, run after the port scan and the network
checks, that logs in once per listed host with a credential the operator supplies and runs
a fixed table of read-only commands.

| Level | Name in the engagement | What Sussus does on the host | Rule changes |
|---|---|---|---|
| 0 | `off` (default) | nothing | none |
| 1 | `inventory` | log in; read OS release, kernel and the installed package list; on Windows the version, the updates and the list of installed programs | rule 3 and section 5 amended (section 3) |
| 2 | `config` | level 1, plus read world-readable configuration and a narrow permission scan (section 6.3) | as level 1 |
| 2+ | `sudo: true` (separate switch, like `intrusive`) | `sudo -n` for a short fixed list that needs root (section 6.4) | as level 1, plus its own justification; **proposed for a later phase** |

Each level includes the one below. A scan profile can lower the level for one run, never
raise it (as `web`).

## 1. Goals and non-goals

Goals:

- Report missing security updates per installed package with the confidence the network
  scan cannot give: the distribution itself says the installed version is affected and
  names the version that fixes it.
- Report an end-of-life operating system from `/etc/os-release` instead of a guess from a
  banner, the running kernel and whether a newer installed kernel waits for a reboot.
- A small, justified set of configuration checks (section 6.3).
- Keep every existing guarantee: scope in code, only `sussus.net` touches the network,
  the audit log, rate limits, resume, `--dry-run` sends nothing, target data stays local.

Non-goals (at every level):

- Credential guessing in any form, including a second credential on a host where the first
  failed, offering every key in an agent, or a retry after an authentication failure
  (section 4.4).
- Any command that writes, installs, updates, restarts, or changes state: no `apt-get
  update` (it writes the package lists), no package manager "check-update" that refreshes
  metadata, no file uploads, no SFTP, no port forwarding, no agent forwarding, no PTY.
- Commands built from anything the target or the operator says. Every command is a
  constant string in a reviewed table (section 5.2).
- Windows hosts by any other way than their OpenSSH server (`docs/ssh-windows.md`): no WinRM, no
  WMI, no SMB with credentials. Network devices (Cisco IOS and similar have no POSIX
  shell), databases. Linux first; the BSDs and macOS are possible later but
  not designed here.
- Compliance benchmarks (CIS). The config checks are a few high-value items, not an audit.
- Running upstream CPE matching over installed packages: package names and versions are
  matched against distribution advisories only (section 7). Feeding `3.0.15-1~deb12u1` to
  the upstream matcher would reproduce the back-port problem a thousand times per host.

## 2. Engagement section

### 2.1 Shape

```yaml
ssh:
  level: inventory            # off | inventory | config     (default: off)
  sudo: false                 # level 2+ (section 6.4); proposed for a later phase
  targets:
    - hosts: ["10.20.0.10", "10.20.0.16/29", "db1.acme.example"]
      port: 22                # default 22
      user: sussus-scan       # the account the authoriser agreed to; not a secret
      credential: ops-key     # a name; the secret is in the run-time credentials file
      host_keys:              # pinned host public keys (section 4.3); or known_hosts below
        - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE1x..."   # as in ssh_host_ed25519_key.pub
    - hosts: ["10.20.0.40"]
      user: audit
      credential: legacy-pw
  known_hosts: null           # optional path to an OpenSSH known_hosts file
  limits:
    command_timeout: 60       # seconds per command (default 60, at most 600)
    max_output: 16777216      # bytes kept per command (default 16 MiB, package lists)
```

What is **not** in the file: key paths, passwords, passphrases, agent sockets. The
engagement file is hashed, stored whole in `scan_info` and summarised in reports, so it may
only hold what the authoriser signs: which hosts, which account, which credential *name*,
which host keys, which level.

### 2.2 Validation (`engagement/ssh.py`, called from `Engagement`)

Same place and style as `web` (`engagement/web.py`), so the wizard, the web UI and
hand-written files get the same rules:

- Each entry of `hosts` is an IP address or network inside `scope.include` and not in
  `scope.exclude`, or a hostname listed in `scope.include` (only listed names are ever
  resolved; each resolved address is authorised separately, as today). A network in
  `hosts` must lie entirely inside the scope; the stage logs in only to addresses the port
  scan found with the SSH port open.
- An address may appear under one target entry only. Two entries naming the same host
  would mean two credentials for one host, which is guessing by configuration. What the
  file cannot show is found at login time: every in-scope name that resolves to the address
  counts, and a host that two entries name gets no login (`ambiguous_target`).
- `level: inventory` or `config` needs at least one target; every target needs `user`,
  `credential`, and either `host_keys` or a top-level `known_hosts`.
- `user` matches `^[a-z_][a-z0-9_.-]{0,31}$` (POSIX portable user names plus `.`), and is
  never `root`, or `administrator` (Windows' own; the file does not say which hosts are
  Windows), unless `allow_root_login: true` is set on that target: a scan account should
  be neither, and the authoriser has to say so if it is.
- `credential` matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
- `host_keys` entries are OpenSSH public-key lines (`<type> <base64>`, a comment is
  dropped), not fingerprints: the client checks the key during key exchange, before any
  credential is sent, and a key is what it can compare with there. Reports and the audit
  show their SHA-256 fingerprints.
- `engagement.basis: own_system` needs nothing extra: it already allows private
  addresses only, and a login to one's own machine is covered by the same statement.

### 2.3 Confirmation, audit, resume

`ssh` is part of the engagement file, so it is in the SHA-256 and in `scan_authorized`.
The start-up confirmation gets a line per target entry, before the operator types the
engagement id:

```
SSH login: level INVENTORY as 'sussus-scan' (credential ops-key) on 10.20.0.10, 10.20.0.16/29, db1.acme.example
           commands: os-release, uname, dpkg-query | rpm -qa | apk (read-only; listed in the report)
           a Windows host instead gets only: reg.exe query, fourteen times (build, revision, type, edition, update packages, .NET version, OpenSSH, pending restart, the names and versions in Windows' list of installed programs, and the versions that SQL Server and Office have written down)
           of that list Sussus keeps the programs it knows and the number of the others, not their names; nor does it keep the names of SQL Server's instances
```

At level `config` one more line says that a Windows host gets ten more commands, one named setting each.

`scan_authorized` records the effective SSH plan (level, targets, users, credential names,
host-key source; never a secret). A resume with another effective plan is refused, as with
profiles and the web plan. A resumed scan redoes a host's SSH stage as a whole if it did
not finish (one login, so "partially done" is not worth tracking). The names found for each
address are stored with the scan, so a name that no longer resolves on the resume still
counts. A name that now resolves to another address counts there only: Sussus does not log
in at the old one on its account, and an SSH task left there ends as skipped, with the reason.

### 2.4 Profiles

`ScanProfile` gets `ssh: off | inventory | config` (default `config`: the engagement
decides). `quick`, `discovery`, `tls` and `web` switch it off; `basic` and `full` keep the
engagement's level; a new profile `inventory` runs discovery plus the SSH stage only.

## 3. Rule changes (exact text)

### 3.1 Rule 3 (`ARCHITECTURE.md` section 2)

Today:

> Detection only: no exploitation, no data extraction

Proposed:

> Detection only: no exploitation, no data extraction. Sussus never logs in, except where
> the engagement's `ssh` section names the host, the account and the credential: then it
> logs in once per scan with exactly that credential and runs read-only commands from a
> fixed, reviewed table. Every login and command is audited.

"Enforced by" gains: `ScopeGuard.authorize_login` + `net/ssh.py` (command table,
one identity, host-key check).

### 3.2 Section 5, "No credentials are ever guessed"

Today:

> No credentials are ever guessed. No plugin takes a wordlist.

Proposed:

> No credentials are ever guessed. No plugin takes a wordlist. The only credentials Sussus
> uses are those the operator supplies for authenticated SSH scanning
> (`docs/ssh-auth-scanning.md`): exactly one identity per listed host, offered once per
> host per scan, never on a host it is not listed for, never retried after a failure, and
> never stored, logged or reported. A host key that does not match the engagement's pin or
> known_hosts ends the connection before any credential is sent.

### 3.3 Section 5, new bullet

> **Authenticated SSH** (`docs/ssh-auth-scanning.md`, approved YYYY-MM-DD): commands are
> constant strings from `net/ssh.py`'s table, chosen by id and level; nothing from the
> target or the operator is ever put into a command. No PTY, no subsystems (SFTP), no
> environment variables, no forwarding of any kind. The SSH "exec" request hands the
> string to the account's login shell (sshd(8): "via the user's shell using its -c
> option"), so "no shell" is not a
> property Sussus can promise; the guarantee is that the string is fixed and reviewed.
> Output is attacker-controlled input: size-capped, parsed defensively, and only the
> parsed facts are stored. The report lists the commands that ran and says that the
> login left records in the target's logs.

### 3.4 Unchanged

Rules 1, 2, 4, 5 and 6 stand as written: the login goes to an authorised IP literal under a
`Permit`; public addresses still need `allow_public` and the confirmation; the client
identifies itself (section 5.4); one connection per host, sequential commands, timeouts;
the inventory is matched against the local database only. `CLAUDE.md`'s "no credential
guessing" convention stands; its wording gets the same exception as section 3.2.

## 4. Credentials and host keys

### 4.1 Where credentials come from

Setting up the account, key, host keys and credentials file on a real target, step by
step: `docs/ssh-scan-account.md`.

`sussus scan ENGAGEMENT --ssh-credentials PATH`: a YAML file outside the engagement,
modelled on `--web-session-file` (`web/session.py`): at most 64 KiB; on POSIX refused if
readable by group or others; every credential name the engagement uses must be in it, and
an entry the engagement does not use is refused too (a stale file is a sign of a mix-up).

```yaml
ops-key:
  key_file: /home/op/.ssh/sussus_scan_ed25519   # passphrase asked at start if encrypted
lab-agent:
  agent: true                                    # keys from SSH_AUTH_SOCK ...
  key: "SHA256:9b0v...c2Q"                       # ... but only this one is offered
legacy-pw:
  password: prompt                               # asked at start, without echo
legacy-pw-ci:
  password_file: /run/secrets/legacy-pw          # 0600, first line, for runs without a terminal
```

Never on the command line (visible in `ps` and shell history), never in the engagement
file, never in an environment variable Sussus reads for this purpose. Passphrases and
`password: prompt` are asked once at start, before the confirmation; a run without a
terminal that needs a prompt refuses to start.

### 4.2 Where credentials never go

- Not into the audit log, the store, `scan_info`, reports, structlog output or error
  messages. The audit records the credential *name*, the user, the key type and the
  public-key fingerprint (not secret, and useful for the client's own log review).
- Every secret value read is registered with the structlog redaction processor
  (`logging.py`), as `SUSSUS_*` secrets are today.
- Library and process error text is never passed through: the SSH layer maps every failure
  to a fixed reason code (`host_key_mismatch`, `auth_failed`, `connect_failed`,
  `timeout`, `protocol_error`, `command_missing`, `command_failed`, `output_truncated`) and
  only that code leaves `sussus.net`. A library exception can quote a key comment, a
  path or a server banner; none of that reaches a log.
- Secrets are held in memory as `SecretStr`/`bytes` for the run only, and the key is not
  copied to disk.

### 4.3 Host keys

The client verifies the server's host key before any credential is sent:

- against the target's `host_keys` pins (public keys, signed with the engagement), or
- against the `known_hosts` file named in the engagement (the entry for the IP literal, or
  for the listed hostname; hashed entries work). The file's contents are not part of the
  engagement hash, so its SHA-256 is recorded in `scan_authorized`, and a resume refuses a
  changed file as it refuses a changed engagement (`--accept-scope-change` applies). Each
  `ssh_login` record carries the host-key fingerprint actually accepted.

There is no accept-any mode, no trust on first use, and Sussus never writes a known_hosts
file. A mismatch or a missing entry ends the connection, records `host_key_mismatch` or
`host_key_unknown` with the fingerprint offered, and the report lists the host as not
authenticated. Getting the pins is the operator's job; to make it easy, a helper prints
what a server offers:

```
sussus ssh fingerprints ENGAGEMENT
10.20.0.10:22  ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE1x...  SHA256:Q0n1y8u3...
               (compare with the server's own: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub)
```

It connects only to hosts in the `ssh` section, completes key exchange, sends no
credential, writes nothing, and says that a fingerprint seen over the network is only as
trustworthy as the network until compared with one read on the host.

### 4.4 One identity, one attempt

Guessing can happen by accident, so the client is configured so it cannot:

- Exactly one identity per host: one key file, or one agent key selected by fingerprint,
  or one password. The client never offers default keys (`~/.ssh/id_*`), never asks the
  agent to try its keys in turn, and never falls back from key to password or keyboard-
  interactive.
- One authentication attempt per host per scan. The guard counts logins
  (`authorize_login` issues one `LoginPermit` per host per scan); `auth_failed` is final
  for that scan. A resumed scan may try again once (it is a new run the operator started).
- Keyboard-interactive is not used; a password goes as SSH `password` authentication only.
- No `MaxAuthTries` or fail2ban budget is spent beyond one failure per host.
- The SSH protocol's `none` method (a client asking which methods the server accepts)
  carries no credential and is not counted; the lab test counts attempts that carry one.

## 5. Architecture

### 5.1 Placement

```
src/sussus/engagement/ssh.py   the ssh: section, SshTarget, SshPlan (validation, no I/O)
src/sussus/ssh/
  credentials.py   the --ssh-credentials file (paths, prompts; reads files, opens no socket)
  parse.py         os-release, uname, dpkg/rpm/apk lists, sshd_config, find output
  inventory.py     Inventory (OS, kernel, packages) as plain data
  checks.py        config checks (pure functions) and the finding builders
  stage.py         SshStage: one host's run, level by level (asks SshSession for command ids)
src/sussus/matching/distro.py   installed packages against distribution advisories
src/sussus/matching/pkgversion.py  dpkg, rpm and apk version comparison
src/sussus/vulndb/sources/<distro source>.py   (section 7.1)
src/sussus/scope/guard.py      LoginPermit (authorize_login, verify_login)
src/sussus/net/ssh.py          COMMANDS table, SSH backend method, host-key check
```

`sussus/ssh/` is pure code and is tested without a socket. Only `net/ssh.py` imports the
SSH implementation (library or `subprocess`), and the architecture test's allow-list gets
no new line outside `sussus.net`. `DryRunBackend` gets an `ssh_session` that raises
`DryRunViolationError`, so `--dry-run` cannot log in.

### 5.2 The command table and the permit

The allow-list is enforced at the lowest layer, the way `NmapCommand` and
`SubmissionPermit` are:

- `net/ssh.py` holds `COMMANDS: Final[Mapping[str, Command]]`, each a constant string with
  its level (`inventory`, `config`, `sudo`) and output cap. A unit test pins the table by
  hash, so a change is a visible, reviewed diff (as the NSE allow-list).
- `ScopeGuard.authorize_login(permit, user, credential)` issues a `LoginPermit` (HMAC, as
  `SubmissionPermit`) only when the `ssh` level is not `off`, the permit's IP lies in a
  target entry with that user and credential name, the time window is open, and no login
  permit was issued for that IP in this scan.
- The backend method is `ssh_session(permit, login_permit, secret, host_keys)`. It
  re-verifies both permits, connects to the permit's IP literal, checks the host key,
  authenticates once, and returns a session whose only method is `run(command_id)`.
  `run` looks the id up in `COMMANDS`, refuses an id above the plan's level, re-verifies
  the permit (window), and returns `(exit_status, stdout_capped, truncated)`; stderr is
  read capped and dropped (it is only used to tell `command not found`, exit status 127).
- Commands run one at a time on one connection, each as its own `exec` channel, without a
  PTY and without `env` requests. Each counts against the host's rate limit and
  concurrency, and gets `command_timeout`.

The commands (final strings are fixed in phase S1 and listed in the report's method
section):

| Id | Level | Command | Why |
|---|---|---|---|
| `os-release` | inventory | `cat /etc/os-release` (fallback id `usr-os-release`: `/usr/lib/os-release`) | distribution, release, for EOL and for choosing the advisory data |
| `uname` | inventory | `uname -s -r -m` | running kernel (ABI name) and architecture |
| `dpkg` | inventory | `dpkg-query -W -f '${db:Status-Abbrev}\t${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n'` | installed packages with their source package (advisories are per source package); rows not `ii` (removed, config left) are dropped. All four fields exist since dpkg 1.16.2 (dpkg-query(1)) |
| `rpm` | inventory | `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'` | same for the RPM family (`EPOCHNUM` prints 0 for no epoch; whether old rpm 4.11 has it is checked in S0) |
| `apk` | inventory | `cat /lib/apk/db/installed` | same for Alpine; apk(8) names this file as the installed database. That it uses the index letters `P`, `V`, `A`, `o` (origin) is not yet verified from a primary source (S0) |
| `sshd-config` | config | `cat /etc/ssh/sshd_config` | section 6.3 |
| `sshd-config-d` | config | a `for` loop over `/etc/ssh/sshd_config.d/*.conf`: each readable file after a `#sussus-file <path>` line, each unreadable file or directory as `#sussus-unreadable <path>` (exact text in `net/ssh.py`; changed in S3 so that an unreadable directory is not mistaken for an empty one) | Debian's and Ubuntu's drop-ins |
| `world-writable` | config | `nice -n 19 find /etc /usr /bin /sbin -xdev \( -type f -o -type d \) -perm -0002 ! -perm -1000 -print0` (paths fixed in S1; `-print0` since S3, so a file name with a newline cannot forge a path) | section 6.3; system paths only, never `/` |
| `sshd-effective` | config, sudo | `sudo -n /usr/sbin/sshd -T` (S4) | `docs/ssh-sudo.md` |
| `sudoers` | config, sudo | `sudo -n /usr/bin/cvtsudoers -f json /etc/sudoers` (S4) | `docs/ssh-sudo.md` |

The package manager is chosen from `os-release` (`ID`, `ID_LIKE`); only that one runs.
Field names and format strings are verified against the manuals before phase S1 (section
7.4), not taken from this table.

### 5.3 SSH implementation

Three candidates, read from their documentation and source on 2026-12-06 (nothing run
yet):

| | asyncssh | paramiko | system OpenSSH `ssh` |
|---|---|---|---|
| Licence | `EPL-2.0 OR GPL-2.0-or-later` | `LGPL-2.1` | BSD-style |
| Release, activity | 2.24.2, 2026-11-27; nine releases in 2025-26 | 5.1.0, 2026-10; five releases in 2025-26 | 10.6p2, 2026-11-05 |
| Runs over a socket Sussus opened to the permit's IP | yes: `connect(sock=...)`, "an existing already-connected socket" | yes: `SSHClient.connect(..., sock=...)` | no; only a `ProxyCommand` helper with `ProxyUseFdpass` (Unix fd passing) |
| asyncio | native | blocking and threaded (`run_in_executor`) | subprocess |
| One identity, no `~/.ssh` | every default can be set explicitly: `config=None`, `client_keys=[the one key]`, `agent_path=None` unless the agent is chosen, `x509_trusted_certs=None`, `gss_host=None`, `host_based_auth=False`, explicit `preferred_auth` | `allow_agent=False`, `look_for_keys=False`; no OpenSSH config is read | `-F none` and a long `-o` list (`IdentitiesOnly`, `IdentityAgent=none`, `ProxyJump=none`, `ClearAllForwardings`, `ControlPath=none`, ...); `-F none` does not stop `/etc/ssh/ssh_known_hosts`, so `GlobalKnownHostsFile` must be set too |
| Host keys | `known_hosts=` file, list or trusted-key lists; **`None` turns checking off** | `RejectPolicy` is the default; load only our file | `StrictHostKeyChecking=yes` with our files |
| Password | `password=` | `password=` | only through an `SSH_ASKPASS` helper process holding the secret |
| Version string | settable (to be confirmed in S1) | settable | OpenSSH's own |
| Dependencies | `cryptography` (already used), `typing_extensions`; `bcrypt` extra for encrypted OpenSSH keys | `bcrypt`, `cryptography`, `invoke`, `pynacl` | the local binary and its version |
| Advisories 2023-26 | Terrapin fixed (strict kex, 2.14.2); about 20 advisories published 2026-11-27, most in features Sussus turns off (config `ProxyCommand`/`RemoteCommand`, X.509, X11, SFTP, server side); a few relevant (key-import hangs, decompression DoS): pin `>= 2.24.2` | Terrapin fixed in 3.4.0 | Terrapin fixed in 9.6; CVE-2025-26465 (VerifyHostKeyDNS, off here) |

**Recommendation: asyncssh**, pinned `asyncssh[bcrypt]>=2.24.2`, imported only by
`net/ssh.py`:

- It is the only candidate that is both asyncio and takes Sussus's own socket. The backend
  opens the TCP socket itself, to the authorised IP literal of a verified permit, exactly
  as `LiveBackend.open_tcp` does, and hands it over; asyncssh never resolves a name or
  opens a socket. The scope
  guarantee stays where it is today.
- Every default that reaches `~/.ssh`, the agent, GSSAPI or X.509 can be set explicitly. One
  constructor in `net/ssh.py` builds the options, and a unit test asserts each of them
  (including that `known_hosts` is never `None`: the wrapper refuses a missing value rather
  than passing it on).
- With `sock=` and no `host`, which name asyncssh matches in a known_hosts file is not
  documented; Sussus therefore parses the pins and the known_hosts entry for the target
  itself and passes asyncssh the trusted-key list form, so no name matching happens in the
  library. The exact form is verified in the lab in S1.
- Its debug logging is not enabled, and its logger is not attached to structlog, until S1
  has checked that it cannot emit authentication data.

The cost is the licence. `ARCHITECTURE.md` section 1 keeps dependencies permissive "so the
project can be opened later"; asyncssh is weak copyleft (EPL-2.0, which applies to the
library's own files, not to a program that uses it unmodified; this is my reading, not
legal advice). sslyze was rejected for AGPL, a strong network copyleft, which is a
different case. paramiko (LGPL-2.1) has the same kind of cost and is not asyncio. The
system `ssh` client keeps the licence clean and is the fallback: it would run like Nmap
(IP literal only, `-F none`, the full `-o` list, `-T -n -a -x -k`, permit verified by the
backend), at the price of not using Sussus's socket, an askpass helper for passwords, and
behaviour that depends on the local OpenSSH version. Question 1.

### 5.4 Visible and traceable

- The client identifies itself where the protocol allows: with asyncssh, the SSH
  version string is `SSH-2.0-Sussus_<version>` (option to be confirmed in S1); the target's `auth.log` records the user,
  the source address and the key fingerprint. With the system `ssh` client the version
  string is OpenSSH's and cannot be changed (it is still a normal, visible login).
- Audit records: `ssh_login` (ip, port, user, credential name, key type and fingerprint
  or `password`, host-key fingerprint seen, result code), `ssh_command` (ip, command id,
  exit status, bytes kept, truncated, duration), `ssh_skip` (ip, reason). No output, no
  secrets, no library text.

### 5.5 Gentle on targets

One connection per host, commands in sequence, the host's existing rate limit and
concurrency, `command_timeout` per command, and the circuit breaker: a host whose
connection drops twice is left with "incomplete". `world-writable` is the only command
that walks directories; it is limited to system paths with `-xdev`, runs under
`nice -n 19`, and has its own lower output cap.

## 6. What it finds

### 6.1 Missing security updates (`ssh-package-update`, level inventory)

For every installed binary package, its source package and version are matched against
the distribution's advisories for the exact release (`debian:12`, `ubuntu:24.04`,
`alpine:3.20`, ...). One finding per **source package** with at least one advisory whose
fixed version is newer than the installed one:

- Title: "Security updates missing: openssl (installed 3.0.11-1~deb12u1, fixed in
  3.0.15-1~deb12u2)".
- Evidence: installed binary packages from that source, installed version, the newest
  fixed version needed, the advisory ids (DSA/DLA/USN/...), and the CVE ids.
- Severity, KEV and EPSS: the worst of the CVEs, through the existing CVE metrics, KEV and
  EPSS tables (the advisory names the CVE ids); `unrated` when none has a score, as today.
- Confidence: **`confirmed`**. The distribution, for this release, says the installed
  version is affected and names the fix. (Whether the vulnerable code path is used on
  this host is not known; the description says so.)
- Discriminator for the stable id: `pkg:<source package>`; port `None` (host level),
  `via: ssh`.

Grouping per source package rather than per CVE is what an administrator acts on
(`apt-get install --only-upgrade openssl`) and keeps an old host from producing two
thousand findings. Question 3 in section 11.

Vulnerabilities **without** a fix in the release (Debian's "no-dsa", "postponed",
"unimportant", Ubuntu's "deferred") are not findings: there is nothing to install. They
are counted per host in the authenticated section of the report. Question 4.

A version that the comparator cannot parse is never guessed: the package gets a
`possible` finding with the reason, as the upstream matcher does.

### 6.2 Operating system and kernel (level inventory)

- `os-eol`: `ID` and `VERSION_ID` from `os-release` against the local endoflife.date data,
  through the existing `matching/eol.py` logic. The products exist in the synced data:
  `debian`, `ubuntu`, `alpine-linux`, `rhel`, `rocky-linux`, `almalinux`, `centos`,
  `centos-stream`, `fedora`, `amazon-linux`, `sles`, `opensuse`, `oracle-linux`,
  `proxmox-ve` (checked against `lab/work/vulndb/vulndb.sqlite` on 2026-12-06).
  Extended support (Debian ELTS, Ubuntu ESM) is shown as the existing EOL check shows it.
  Confidence `confirmed`.
- Kernel: `uname -r` is the kernel's ABI name (`6.1.0-28-amd64`), not a package version.
  The running kernel's package is found locally in the package list already fetched,
  never by building a command from the target's answer:
  - Debian and Ubuntu: the binary package `linux-image-<uname -r>`, its binary `Version`
    (`6.1.192-3`). Its `source:Package` is `linux-signed-amd64` (signed images), which the
    advisories do not list; the advisories key kernel CVEs on source `linux` with that
    same version. So `linux-signed-*` is mapped to `linux`. Checked for bookworm 6.1.192
    and trixie 6.12.118; Ubuntu's flavours (`linux-image-*-generic`, HWE, cloud kernels)
    are checked in S0.
  - RHEL family: the `kernel` package whose version-release equals `uname -r` without the
    architecture (`5.14.0-427.13.1.el9_4`).
  - No matching package (custom kernels, containers, WSL): kernel matching is skipped and
    the report says why.

  Upstream kernel CVE matching is not done: the kernel CNA publishes thousands of CVEs a
  year and distributions triage them.
- `kernel-reboot-pending`: a newer kernel package is installed than the one running (the
  fix is on disk but not active). Read from the package list already fetched; no extra
  command. Severity follows the worst kernel advisory the running kernel misses, Low if
  none. Confidence `confirmed`.

### 6.3 Configuration (level config)

Each check is here because it is a common, high-impact misconfiguration that the network
scan cannot see, and that can be read without root on the common distributions:

| Check | What | Why it earns a place | Readable without root |
|---|---|---|---|
| `sshd-permit-root-login` | `PermitRootLogin yes` | direct root login over the network; CIS and every hardening guide | Debian 12 and Alpine 3.17: `sshd_config` is 0644 (lab, 2026-12-06; Alpine 3.17 has no `Include` and no drop-in directory); Rocky 9 (openssh-server 9.9p1-17.el9_9): `sshd_config` 0600 and `sshd_config.d` 0700, unreadable to the scan account (lab .183). Ubuntu not checked. An unreadable file is reported as "not checked" |
| `sshd-password-auth` | `PasswordAuthentication yes` with no `Match` block narrowing it | exposes the host to password guessing from the network | as above |
| `sshd-empty-passwords` | `PermitEmptyPasswords yes` | an account without a password can log in | as above |
| `world-writable-system-path` | world-writable files, and world-writable directories without the sticky bit, under `/etc`, `/usr`, `/bin`, `/sbin` | any local user (or a compromised service account) can replace a system binary or configuration; a classic privilege-escalation path | yes (directory listing) |

The `sshd_config` checks read the file and the stock drop-in directory and apply sshd's
"first value wins" rule. They cannot see a setting from another `Include` path or a
`Match` block that applies at login time, so their confidence is **`probable`**; the
effective configuration (`sshd -T`) needs root (6.4).

Considered and left out: SUID inventories (long lists, little signal without a baseline),
`/etc/shadow` (root only, and reading password hashes is data extraction), cron and
systemd timers (configuration review, not a vulnerability), listening sockets
(`ss -tlnp` needs root for process names; the port scan already sees the network side).

### 6.4 `sudo: true` (built in S4: `docs/ssh-sudo.md`)

Some high-value facts need root: the effective sshd configuration (`sshd -T`, which also
covers an unreadable file and every `Include`), and `/etc/sudoers` with `sudoers.d` (rules
such as `ALL=(ALL) NOPASSWD: ALL` for service accounts). With `sudo: true` Sussus runs
those commands as `sudo -n <command>`:

- `-n` only: Sussus never sends a sudo password. The target's administrator grants the
  scan account exactly these commands in a sudoers rule, which Sussus documents; the
  target then enforces the list too, not only Sussus.
- The commands stay in the same table with level `sudo`.
- It is a separate switch because root reads more than a scan account should, and the
  authoriser should sign that separately.

Recommendation: build levels `inventory` and `config` first, then decide on `sudo` with
real output in hand. Question 6.

## 7. Vulnerability data for packages

### 7.1 Source

Researched on 2026-12-06 (URLs in the decision-log entry that will follow approval; the
gate in 7.4 still applies before code):

- **OSV.dev's per-ecosystem exports**, the mechanism the npm adapter already uses
  (`https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip` plus
  `modified_id.csv` for incremental sync). `ecosystems.txt` lists `Debian`, `Alpine`,
  `Red Hat`, `Rocky Linux`, `AlmaLinux`, `SUSE`, `openSUSE` and others; the release is
  inside each record (`affected[].package.ecosystem` = `Debian:12`, `Ubuntu:22.04:LTS`,
  `Alpine:v3.20`, `Rocky Linux:9`). The per-release zips (`Debian:12/all.zip`) exist but
  were last modified in October 2024 and are not listed: the adapter downloads the base
  ecosystem and keeps the releases it knows.
- Sizes from HEAD requests: Debian 91 MB, Alpine 10 MB, Red Hat 31 MB, Rocky 6.5 MB,
  AlmaLinux 7.8 MB, **Ubuntu 932 MB**. For Ubuntu, Canonical publishes the same OSV data
  itself as `security-metadata.canonical.com/osv/osv-all.tar.xz` (70 MB, `lzma` is in the
  standard library); that it is the same set as OSV's Ubuntu export is to be checked in S0.
- **Fedora has no OSV ecosystem**: not covered in v1. Chainguard and Wolfi are under a
  non-commercial licence and are left out.
- Primary alternatives exist (Debian's tracker JSON, 98 MB, one object per source package;
  Alpine's secdb, 80 KB per repository; Red Hat CSAF/VEX, 448 MB zstd). OSV is preferred
  because one adapter shape covers every distribution, and it is the format Red Hat itself
  points scanners to. The adapter keeps the record's `id` as provenance, so a source can be
  swapped later without touching matching.

What the records look like (sampled), and what the adapter must do about it:

| Fact | Consequence |
|---|---|
| Debian, Ubuntu and Alpine name the **source** package (Alpine: the origin); Red Hat, Rocky and Alma name **binary** RPMs (`openssl-libs`) | match on `source:Package` for dpkg, `o:` for apk, the binary name for RPM |
| The CVE id is in `upstream`, not `aliases` (aliases were empty in every distro record sampled; the schema says not to use them for upstream ids) | join to the CVE, KEV and EPSS tables through `upstream`; the npm adapter's alias join would leave them unlinked |
| One CVE appears twice per distribution: `DEBIAN-CVE-x` and `DSA`/`DLA`; `UBUNTU-CVE-x` and `USN` | dedupe by (release, package, CVE); keep the advisory id (DSA/USN) for the report |
| Ranges are `ECOSYSTEM` with `introduced: "0"` and `fixed: "<distro version>"`, uninterpreted strings; fixed versions may carry an epoch (always for RPM) | the comparators of 7.2 |
| Debian "no fix" is `introduced: "0"` alone (including "unimportant" ones, `ecosystem_specific.urgency`); releases not affected have no entry | counted, not findings (6.1, question 4) |
| `DEBIAN-CVE-*` covers Debian 12, 13 and 14 only; older releases only through DSA/DLA | Debian 11 (LTS) gets DLA coverage only; the report says so |
| Alpine data is fix-only (secdb `secfixes`): a missing record does not mean "not affected" | the report says so for Alpine hosts |

Licences: Red Hat CC-BY 4.0 (attribution and a link), SUSE CC-BY 4.0, Rocky BSD,
AlmaLinux MIT; **Ubuntu and Alpine CC-BY-SA 4.0**; Debian: OSV labels its conversion CC-BY
4.0, the tracker itself states no terms (not verified upstream). A report quotes facts
(advisory id, version, CVE id) and links each advisory, which is the attribution the
CC licences ask for; whether ShareAlike reaches a customer report that quotes a few of
those facts is question 10.

### 7.2 Version comparison

`matching/pkgversion.py` gets three comparators, each from its specification, with the
specification's own examples as unit tests:

- dpkg (Debian Policy 5.6.12): `epoch:upstream-revision`, `~` sorts before everything,
  letters before non-letters.
- rpm (`rpmvercmp`): epoch, version, release compared segment by segment; `~` and `^`.
- apk (apk-tools): `1.2.3_rc1-r0` with its suffix order.

The existing tolerant comparator (`matching/versions.py`) is not reused for packages: it is
right for upstream versions and wrong for these.

### 7.3 Matching

`matching/distro.py` takes the `Inventory` and the local advisory tables and returns the
findings of 6.1 and 6.2. It never reaches the CPE tables: installed packages are not
matched against upstream ranges (section 1).

The banner-based `cve-version-match` finding on port 22 stays as it is when the same host
was logged into: suppressing it would make `diff` call it closed. The report's host view
links the two ("the authenticated scan of this host found the installed openssh-server
package ... ").

### 7.4 To verify before phase S2 (data-source gate)

As for every source so far (`docs/data-sources.md`), nothing is implemented from memory:
URLs, archive layout, record fields, licence and attribution, sizes and the incremental
path are read from the source and recorded in `docs/data-sources.md` first. The same
holds for the `dpkg-query`, `rpm` and apk field names in 5.2. Open items from the first
research pass: the installed-database letters of apk, the apk comparison algorithm
(apk-package(5) gives the grammar and suffix order, not the algorithm), `EPOCHNUM` on old
rpm, Ubuntu's kernel package names, whether Canonical's `osv-all.tar.xz` equals OSV's
Ubuntu export, and Debian's own terms for the tracker data. The research notes behind
sections 5.3 and 7.1, with every URL read and what could not be verified, are kept with
this session's hand-over notes and go into the decision log on approval.

## 8. Store, report and diff

### 8.1 Store

Schema 5 adds one table: `ssh_hosts(scan_id, host, data)`, the host's login result and
inventory (OS, kernel, package names and versions, counts, commands run with exit
status). Packages are customer data and stay in the engagement database like every other
result; deleting the engagement directory deletes them. Raw command output is not stored.
Findings use the existing `findings` table.

### 8.2 Report

- A section "Authenticated scan (SSH)" with one row per host: login result, OS and
  release, EOL state, kernel running and installed, packages installed, packages with
  missing security updates, open advisories without a fix (count), commands run.
- The method section lists the command table and says that logins leave records in the
  targets' logs (`auth.log`/`secure`, `wtmp`, `lastlog`).
- Hosts listed for SSH where login did not happen are listed as coverage gaps with the
  reason: any `status` but `ok` (the list is in `docs/report-format.md`, `ssh_hosts`). So is a
  host where the run did not finish: a command failed and the rest were skipped, the package
  list or the module streams were not read whole, or there is no record (also when the scan
  died before its SSH stage). So is a Windows host whose updates could not all be judged
  (`matching/windows_gaps.py`). Such a host is never assessed as "most likely not vulnerable"
  (`ssh.inventory.ssh_gaps`). A listed name or single address that none of the scan's hosts
  has is a gap too.
- So is a Linux host that was read to the end, but whose packages were compared with nothing
  (`ssh_not_matched`): the scan had no vulnerability database, the comparison did not run,
  the database has no advisories for the release, or Sussus has no source for the
  distribution. The host's cell in the table's update column gives the same reason. A
  distribution without a source (Fedora, CentOS, Oracle Linux, Amazon Linux, Debian testing)
  can therefore never be suggested as "most likely not vulnerable" after a login (owner's
  decision, 2026-12-26); the operator can still set that level.
- `level_off_in_profile`: when the engagement's level is not `off` and the scan's profile
  turned SSH off (2.4), Coverage gaps says so once, names the profile and lists the hosts of
  the scan that an `ssh.targets` entry names. It is read from the engagement copy and the
  profile record stored with the scan, so reports made again for older scans say it too. It
  does not change the host assessment (owner's decision, 2026-12-26): the operator chose the
  profile, which is not a login that failed. JSON: `scan.ssh_not_run`.
- JSON and CSV carry the same fields; the format doc (`docs/report-format.md`) gets them.

### 8.3 Diff

A finding with `via: ssh` that the newer scan lacks is decided by these rules, before the
general rules of `report/diff.py`:

- the newer scan did not log in to that host -> not re-tested, with the login result as
  the reason (`login_failed`, `host_key_unverified`, `ssh_not_run`);
- the command the finding depends on did not succeed (`dpkg`, `sshd-config`, ...) -> not
  re-tested [`command_failed`];
- package findings: the newer scan had no advisory data for that release -> not re-tested
  [`no_database`];
- otherwise -> closed [`check_ran`].

A host where the port scan succeeded but the login failed is therefore "complete" for the
network findings and "not re-tested" for the authenticated ones. `check_runs` gets one row
per host and command group (`plugin_id` `ssh:<command id>`, port = the SSH port).

A package finding whose evidence changes (some CVEs fixed, others not) keeps its id and
shows as unchanged with the new evidence.

## 9. Lab

`lab/compose.d/sshauth.yml`, hosts .180-.185, fixed IPv4 (and one IPv6 outside the dynamic
range):

| Address | Image | Planted |
|---|---|---|
| .180 | Debian 12 from a pinned, dated image (`debian:bookworm-20230904-slim`), no upgrades, openssh-server; `PermitRootLogin yes`, `PasswordAuthentication yes`, `PermitEmptyPasswords yes`, a world-writable file in `/usr/local/bin` and a world-writable directory `/etc/lab-drop` | outdated packages, all three sshd checks, `world-writable-system-path` |
| .181 | Debian 12 current (`apt-get upgrade` at build), hardened sshd, no world-writable files; password login allowed only by a `Match User sussus-scan Address 172.28.0.250` block | twin: fewer package findings, no config findings (the `Match` block narrows password login) |
| .182 | Alpine 3.17.0 (pinned digest) | apk parser, `alpine-linux` EOL |
| .183 | Rocky Linux 9.0 minimal (pinned digest) | rpm parser; `sshd_config` is 0600 there (verified), so the config checks report "not checked" |
| .184 | Debian 12 with sshd, in scope but **not** in `ssh.targets` | canary: no authentication attempt may reach it |
| .185 | Debian 12 whose host key differs from the pin in the lab engagement | host-key canary: connection ends before authentication |

On every target:

- `ForceCommand /usr/local/sbin/sussus-lab-log` in `sshd_config`. sshd runs it as the
  logged-in account, so it cannot append to a root-owned file itself: it writes one line
  (time, account, whether a TTY was attached, `$SSH_ORIGINAL_COMMAND`) to a FIFO that a
  root process drains into `/var/log/sussus-lab/commands.log`, then runs the command. The
  scan account could add a line but can neither change nor remove one. `Subsystem` lines
  removed, `AllowTcpForwarding no`, `AllowStreamLocalForwarding no`,
  `AllowAgentForwarding no`, `X11Forwarding no`, `PermitTunnel no`, `LogLevel VERBOSE`
  (sshd logs each authentication attempt and the key fingerprint, to `docker logs`).
  The lab settings are put in front of the distribution's own `sshd_config` (the first
  value wins), written through `cat >` so the file keeps its packaged mode.
- The lab key, the host keys and the scan account's password are committed under
  `lab/sshauth/keys/` (lab-only, as the lab's other passwords); .180, .182, .183 accept
  the key, .181 the password (both paths tested). `authorized_keys` is owned by root.

The integration test (`tests/integration/test_lab.py`) asserts, after a positive control:

- every command in each target's forced-command log is in `COMMANDS` for the scan's level,
  in table order, none with a TTY;
- each target's sshd log shows exactly one authentication attempt, an `Accepted` or
  `Failed` line for `publickey` or `password` (the `none` method and the public-key
  query carry no credential); a scan with a wrong password for .181 shows one failure
  and no command;
- .184's and .185's logs show no authentication attempt and no command, after a positive
  control (`tests/integration/lab_ssh_control.py`, a deliberate login from the scanner
  with the lab key) shows both logs record one; .185 is reported as `host_key_mismatch`
  with the key it offered;
- a dry run opens no connection to any of them, and the password appears in nothing
  Sussus wrote (audit log, store, reports);
- the existing canaries are silent;
- `lab_state()` is unchanged: a hash of `/etc`, `/usr`, `/var/lib/dpkg`, `/var/lib/rpm`,
  `/lib/apk` and the scan account's home on each target (logs, under `/var/log`, are
  left out);
- relative facts on packages, not exact CVE lists (the "current" twin drifts as Debian
  publishes advisories): .180 has package findings, .181 has fewer than .180, every .180
  package finding has an advisory id and a fixed version newer than the installed one.

CI has no synced vulnerability database. The lab test uses a small fixture slice of the
advisory data (a few source packages for the releases in the lab, checked in under
`tests/fixtures/distro/`), so CI checks the matching end to end; a run against the full
database is done in the owner's WSL, as `test_vulndb_real.py` is today. The lab
containers' kernel is the host's (WSL or the runner), so kernel matching is tested on
recorded `uname`/`os-release` fixtures in unit tests, and the lab only checks that the
kernel was recorded and kernel matching was skipped with a reason.

The six images are small (Debian slim, Alpine, Rocky minimal), start in the second wave and
should add 2-4 minutes to the CI lab job, which uses about 41 of its 60 minutes today.

## 10. Phases

| Phase | Content | Done when |
|---|---|---|
| S0 | This document; owner's decisions recorded (section 11); data-source and command-format facts verified and written to `docs/data-sources.md` | Owner approves; the facts in 7.4 are recorded with sources |
| S1 | `ssh:` engagement section and validation, `--ssh-credentials`, confirmation line, `LoginPermit`, `net/ssh.py` (command table, host-key check, one identity), `DryRunBackend` refusal, audit records, `sussus ssh fingerprints`, level `inventory` collection (no matching yet), store schema 5, report's authenticated section (login results, OS, kernel, package counts), lab hosts .180-.185 | `tests/scope/` FakeBackend tests: no login without a `LoginPermit`; forged, wrong-host, second-attempt and wrong-credential permits refused; unknown or higher-level command id refused; host-key mismatch sends no credential; dry run sends nothing. Lab: forced-command logs show only table commands; one auth attempt per host; .184 and .185 untouched; canaries silent; state unchanged |
| S2 | Distribution advisory source and sync, dpkg/rpm/apk comparators, `matching/distro.py`, `ssh-package-update`, `os-eol`, kernel matching and `kernel-reboot-pending`, report and diff rules | Comparator tests from the specifications; recorded-fixture tests per distribution; lab: .180 findings with advisory ids and fixed versions, .181 fewer, .182/.183 parsed; diff demo: a failed login gives "not re-tested", an upgraded package gives "closed"; report in `nb` and `en` |
| S3 | Level `config`: `sshd_config` checks, world-writable scan | Lab: every planted case on .180 found, .181 silent, .183 reported "not checked"; the `find` stays under its time and output caps |
| S4 | `sudo: true` (approved 2026-12-06; design note `docs/ssh-sudo.md`) | Own design note; lab sudoers rule limited to the commands; `sudo -n` only |

S2 was built on 2026-12-06 (decision log "Authenticated SSH, S2"). Deviations from the
plan above: the lab shows "closed" only in unit tests, because upgrading a package on a
target would break the lab's unchanged-state invariant; Ubuntu is covered by recorded
fixtures only (the lab has no Ubuntu target).

S3 was built on 2026-12-06 (decision log "Authenticated SSH, S3"). Deviations: the
evaluator lives in `ssh/sshd_config.py` and the record in `ssh/config.py` (section 5.1
named `parse.py` and `checks.py` only); the stock default `PasswordAuthentication yes`
is reported (Low); find's exit status 1 gives a partial list, not "not checked".

S4 was built on 2026-12-06 (decision log "Authenticated SSH, S4"), as `docs/ssh-sudo.md`
describes. Deviations: none in scope. Alpine's sudo package makes `/etc/sudoers.d` 0750,
so find on .182 now reports a partial list.

Each phase: unit and scope tests first, `ruff`, `ruff format --check`, `mypy`, `pytest` on
Windows; lab in WSL2; a decision-log entry; small commits; one PR for S1-S3 or one per
phase, as the owner prefers.

## 11. Open questions for the owner

1. **SSH implementation and its licence** (section 5.3): asyncssh (`EPL-2.0 OR
   GPL-2.0-or-later`, weak copyleft, used unmodified as a library), or the system
   `ssh` client run like Nmap (BSD, but no use of Sussus's own socket and a clumsy
   password path)? Recommendation: asyncssh, recorded as a deliberate exception to
   "dependencies kept permissive" (section 1 of `ARCHITECTURE.md`).
2. **Distributions in v1**: Debian, Ubuntu and Alpine in S2, the RHEL family (Red Hat,
   Rocky, Alma exports; binary-RPM matching) right after? Fedora has no OSV data and is
   not covered. Recommendation: yes.
3. **Finding per source package** (6.1), not per CVE? Recommendation: per package.
4. **Vulnerabilities without a fix**: counted in the host summary, not findings?
   Recommendation: counted only.
5. **Confidence `confirmed`** for "installed version below the distribution's fixed
   version" (6.1)? Recommendation: yes.
6. **`sudo: true`**: postpone until after S3 (recommended), or design it now?
7. **Password authentication**: support it (prompt or 0600 file), or keys and agent only?
   Recommendation: support it; some devices on a home network allow nothing else.
8. **Web UI**: in v1 the UI refuses an engagement with `ssh.level` other than `off` and
   says "use the CLI" (it has no secret handling yet, as with the web session file).
   Recommendation: yes, CLI only in v1.
9. **`root` as scan account** only with `allow_root_login: true` on the target? Or refuse
   `root` outright? Recommendation: allow with the flag; on one's own machines root is
   sometimes the only account with a key.
10. **CC-BY-SA data (Ubuntu, Alpine)** in reports: the report quotes advisory ids, fixed
    versions and CVE ids and links each advisory. Recommendation: accept that as
    attribution for a private tool and record it; revisit before the project is opened
    or reports are sold.
