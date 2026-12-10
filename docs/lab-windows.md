# Windows checks in the lab (design note)

Status: **approved by the owner on 2026-12-08**: every question in section 6 as recommended
(`.109` replay, marked SYNTHETIC; `.108` Samba AD DC as a negative only; no Windows-runner
workflow for now).

`smb-ms17-010`, `windows-version` and `print-spooler-running` are verified against Samba
in a cloud network namespace and against the owner's domain controller (.152), but the CI
lab job runs none of them with an assertion. Lab rule (CLAUDE.md): a test asserts silence
only after a positive control. This note proposes lab services and tests so the lab job
exercises the three checks, with what can be real and what cannot.

## 1. What a Linux lab can and cannot show

The lab is Linux containers. A real Windows answer needs a Windows machine; the
positive cases of two checks need an **unpatched** one.

| Check | Real positive in the lab | Real negative in the lab |
|---|---|---|
| `print-spooler-running` | Samba's `samba-dcerpcd` with `rpcd_spoolss` | the same without `rpcd_spoolss` |
| `smb-ms17-010` | none: no Linux server answers the transaction as an unpatched Windows does | Samba NT1 with anonymous `IPC$` (patched answer); Samba with anonymous refused (`no_result`); Samba SMB2-only (dialect refused) |
| `windows-version` | none: Samba's NTLM challenge carries 6.1.0 build 0, which Sussus reports as nothing | Samba (any) |
| DC rating of the spooler (High when 88 and LDAP are open) | none with Samba as a DC (section 2: its DC registers no spooler) | Samba AD DC |

## 2. Checked on 2026-12-08 (cloud session, Docker 29, Nmap 7.94, Samba 4.19.5 from Ubuntu 24.04)

Containers without privileges on a bridge network, then `sussus scan`, profile
`infrastructure`, ports 88,135,139,389,445,636,3268,3269, `--record-dir`:

| Host | Samba setup | Result |
|---|---|---|
| A | `smbd`, `server min protocol = NT1`, `restrict anonymous = 0`, `map to guest = never` | `smb-ms17-010` ran, no finding: the transaction got 0xC0000008 (STATUS_INVALID_HANDLE), the patched answer. `smbv1-enabled` and `smb-signing-not-required` found it. `windows-version` ran, no finding. |
| B | `smbd` + `samba-dcerpcd --libexec-rpcds` (every helper, `rpcd_spoolss` among them), `rpc start on demand helpers = false` | `print-spooler-running` **Medium, confirmed**. `smb-ms17-010` ran (SMB2 only, dialect refused). |
| C | as B, but `samba-dcerpcd rpcd_epmapper rpcd_classic` (no `rpcd_spoolss`) | `print-spooler-running` ran, no finding. |
| D | Samba AD DC (`samba-tool domain provision`, realm `LAB.TEST`, `samba -i`) | Listens on 53, 88, 135, 139, 389, 445, 464, 636, 3268, 3269. `print-spooler-running` ran, no finding (the AD DC's endpoint mapper has no spoolss). `smb-ms17-010` and `windows-version` ran, no finding. |

What that took:

- Port 135 failed to open ("Address family not supported") until the configuration said
  `interfaces = eth0` and `bind interfaces only = yes` (no IPv6 in the container).
- `disable spoolss = yes` does **not** stop `samba-dcerpcd --libexec-rpcds` from
  registering MS-RPRN: C's first version (with that line) still reported the spooler.
  Naming the helpers is what turns it off.
- The AD DC needs `security.*` xattrs for its ACLs, which an unprivileged container
  cannot write (`setntacl` failed). Provisioning with `vfs objects = dfs_samba4 acl_xattr
  xattr_tdb` stores them in a tdb instead, and the DC then starts without privileges.
  Provisioning took under 40 seconds.
- Nmap names Samba's 445 `netbios-ssn`; the three checks apply by port (445, 135) and ran.

## 3. Proposed lab services

Range `.105`-`.109` of the netsvc family (free today), image `ubuntu:24.04` by digest
with Samba 4.19.5 (the version checked above; the existing `.100`/`.101` stay on
Debian 12):

| Host | Service | Expected |
|---|---|---|
| .105 `netsvc-smb-anon` | A: NT1, anonymous `IPC$` | `smb-ms17-010` **ran, no finding** (negative control with a real patched answer); `smbv1-enabled` found |
| .106 `netsvc-spooler` | B: spoolss registered | `print-spooler-running` **Medium, confirmed** (positive control) |
| .107 `netsvc-spooler-off` | C: no spoolss | `print-spooler-running` ran, no finding (twin) |
| .108 `netsvc-dc` | D: Samba AD DC, provisioned at image build | 88 and LDAP open; spooler ran, no finding, so no DC rating (question 2) |
| .109 `netsvc-win-replay` | **SYNTHETIC** Windows answers (question 1) | `smb-ms17-010` **Critical**; `windows-version` 6.1.7601 (as recorded: Windows 7 SP1 or Server 2008 R2 SP1, both past end of life) with `windows-eol` and `windows-kev` from the lab database |

The existing hosts get assertions they lack today: `.100` (`restrict anonymous = 2`)
`smb-ms17-010` **no_result** ("anonymous connection to IPC$ refused"), `.101` ran with no
finding.

**.109, the replay responder** (only if question 1 is yes). A small asyncio server in
`lab/netsvc/winreplay/` that knows two conversations on port 445, taken from the existing
recordings: `tests/fixtures/plugins/smb-ms17-010/10.99.0.2_445-synthetic.json` (the live
Samba exchange with the transaction status set to 0xC0000205) and
`tests/fixtures/plugins/windows-version/10.99.0.2_445-synthetic.json` (the Samba exchange
with Version 6.1.7601). It compares every request byte for byte with
the recording and sends the recorded answer; on the first byte that differs it closes the
connection. It therefore answers Sussus's checks and nothing else (Nmap's probes get a
closed connection). Whether the checks still apply when Nmap calls such a port
`tcpwrapped` was not tried; if not, the responder also answers Nmap's SMB probe from a
recording. The lab README lists .109 as SYNTHETIC, as the decision log does the recordings.

What it proves: the wire path, applicability, the finding, the database part
(`windows-eol`, `windows-kev` from the frozen lab database, built with the
`tests/fixtures/vulndb/windows/` records), `windows.correlate` (the KEV guesses for
CVE-2017-0143/0144 are dropped because the direct test answered), the report and the
diff. What it cannot prove: that a real unpatched Windows answers as recorded (the owner's
.152 did, on 2026-12-07).

## 4. Tests

In `tests/integration/test_lab.py`:

- `EXPECTED` gains `.105 smbv1-enabled`, `.106 print-spooler-running`, and (question 1)
  `.109 smb-ms17-010`, `.109 windows-version`; `TWINS` gains `.107`.
- A new `test_windows_checks_on_samba_and_replay`: per host, the check-run status of the
  three checks (`ran` / `no_result`, with the detail for `.100`), the findings above,
  and, only after the positive controls passed, that `.105`, `.107` and `.108` have no
  `smb-ms17-010`, `print-spooler-running`, `windows-eol` or `windows-kev` finding.
- `.109`'s KEV and EOL findings come from the lab database; the test asserts the
  MS17-010 guesses were removed by `windows.correlate` and the direct finding ranks
  above the remaining guesses (the KEV bands of `docs/priority.md`).
- `lab_state`: the Samba state directories of `.105`-`.108` (as for `.100`).

Time: Samba starts in seconds; the AD DC is provisioned at build, so start-up adds
little. Not measured in the lab job.

## 5. Optional: a real Windows run on a GitHub runner

The only real Windows within reach of CI is a GitHub-hosted Windows runner (the ELMAH
work used one). A separate workflow, `windows-checks.yml`, started by hand only, could
scan the runner itself (its private address listed explicitly in a throwaway
engagement, connect engine): `windows-version` would read a real NTLM challenge (Server
2025, not end of life: a real negative for `windows-eol`), `smb-ms17-010` a real Windows
with SMBv1 off, and `print-spooler-running` the bindings a real Windows spooler
registers (unknown today). Nothing of this was tried: whether the runner's SMB server and
endpoint mapper answer on its own address, and whether the spooler runs on that image.
Windows minutes count double against the Actions quota, which ran out on 2026-12-07.

## 6. Questions for the owner (answered 2026-12-08: each as recommended)

1. **Synthetic positives.** Add `.109`, a strict replay of the recorded Windows answers,
   as the positive control for `smb-ms17-010` and `windows-version` in the lab job? Without
   it the lab can assert only that the two checks run and stay silent on Samba, which the
   lab rule does not allow as proof of silence. Recommended: yes, marked SYNTHETIC.
2. **The domain controller rating.** (a) `.108` Samba AD DC as a real DC with no
   spooler (negative only); (b) also a "DC-shaped" host: spoolss Samba plus MIT Kerberos
   (88) and OpenLDAP (389) in one container, which exercises the High rating over the wire
   but is not a DC (not tried); (c) neither: the rating stays covered by unit tests.
   Recommended: (a).
3. **Windows runner workflow** (section 5): build it, started by hand only, or not now?
   Recommended: not now, because of the Actions quota; revisit when minutes are
   available.

## 7. Built (2026-12-08)

As above, with one change found while building: `smb-ms17-010` names the target address
in its TREE_CONNECT_ANDX path (`\\<address>\IPC$`), so a byte-for-byte replay of the
10.99.0.2 recording fails at that request (the first scratch run gave `no_result`).
`lab/netsvc/winreplay/make_conversations.py` therefore runs each check against its
recording's answers with the lab address `172.28.0.109` as the target and keeps what the
check sends; it refuses to write anything unless the check reaches its finding.
`tests/unit/test_lab_winreplay.py` checks that the committed `conversations.json` equals
that output, that the path names `172.28.0.109`, and that the responder answers only the
recorded requests (one changed byte, an extra byte or Nmap's SMB probe closes the
connection).

Files: `lab/netsvc/samba-rpc/` (.105-.107: `start.sh` starts the samba-dcerpcd helpers
named in `RPCDS`), `lab/netsvc/samba-dc/` (.108, provisioned at image build),
`lab/netsvc/winreplay/` (.109), `lab/compose.d/netsvc.yml`, the lab README's hosts
table, `test_windows_checks_on_samba_and_the_replay` and `lab_state` (the Samba state
of .105-.107; the DC rewrites its own databases and is left out) in
`tests/integration/test_lab.py`.

Run in a cloud session with the lab's images and addresses on a scratch network (not
the full lab; Docker 29, Nmap 7.94), ports 88,135,139,389,445, the frozen Windows
database:

- .109: `smb-ms17-010` Critical, confirmed, listed first (99.9); `windows-version`
  6.1.7601; `windows-eol` (Server 2008 R2 SP1, probable); `windows-kev` CVE-2019-0708,
  CVE-2020-1472, CVE-2025-33073, and no guess for CVE-2017-0143/0144 (`correlate`).
- .106 `print-spooler-running` Medium, confirmed; .107 and .108 ran, no finding.
- .105 `smb-ms17-010` ran, no finding; .100 `no_result` ("anonymous connection to IPC$
  refused (status 0xc0000022)"); .101 ran, no finding. `windows-version` ran without a
  finding on every Samba host.
- `/var/lib/samba` on .100, .101 and .105-.107 was the same before and after the scan.

Seen on the way, not part of this work: every Samba 4.19 host that Nmap labels "Samba
smbd 4.6.2" gets a Possible `cve-version-match` for CVE-2020-1472 (Zerologon also names
Samba), from Nmap's generic version guess. The lab test does not assert on it. Fixed
afterwards: Nmap's "4.6.2" (and "4") for Samba is no version (decision log "Samba without
SMB1").

The lab job on `wsl-lab` passed with them at ae22cde (PR #26, 2026-12-08: 30 passed, 4
skipped, pytest 29 minutes 42 s; `test_windows_checks_on_samba_and_the_replay` 130 s).
Not verified: the connect engine against .105-.109.
