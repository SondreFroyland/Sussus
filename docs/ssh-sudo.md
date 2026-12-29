# Authenticated SSH, S4: `sudo: true` (design note)

Status: **approved by the owner on 2026-12-06**, with `sudo-nopasswd-all` at Medium. Question 3 stays as recommended (no third command).

Builds on `docs/ssh-auth-scanning.md`: section 6.4 gives the idea and section 10 the S4 row
("own design note; lab sudoers rule limited to the commands; `sudo -n` only"). Every fact
below was checked in the lab images on 2026-12-06 (`docs/data-sources.md`, "sudo, `sshd -T`
and `cvtsudoers`").

## 1. What S4 adds, and why

The config checks in S3 can read neither Rocky/RHEL's `sshd_config` (0600) nor the sudoers
rules. They also see no `Include` outside the stock drop-in directory. With root, two
read-only commands close those gaps:

| Command id | Text (exact) | Gives |
|---|---|---|
| `sshd-effective` | `sudo -n /usr/sbin/sshd -T` | sshd's own effective values, with every file, Include and compiled default applied, plus `Match all`. That is the same "general" value S3 computes, but from sshd itself |
| `sudoers` | `sudo -n /usr/bin/cvtsudoers -f json /etc/sudoers` | every sudoers rule as JSON, including the include directory (`@includedir` and Rocky's `#includedir`) and files only root can read |

Nothing else. No `sudo -l`: it is refused without a rule anyway, and with one it only
repeats the rule. No `/etc/shadow`. No shell and no other arguments.

## 2. The rule the target's administrator installs

Sussus documents the rule; the target's administrator installs it (step by step, with the
scan account itself: `docs/ssh-scan-account.md`):

```
# /etc/sudoers.d/sussus-scan   (0440, check with: visudo -cf /etc/sudoers.d/sussus-scan)
Cmnd_Alias SUSSUS_SCAN = /usr/sbin/sshd -T, /usr/bin/cvtsudoers -f json /etc/sudoers
sussus-scan ALL=(root) NOPASSWD: SUSSUS_SCAN
```

The target then enforces the list itself. In the lab images, a different argument
(`sshd -T -f /etc/shadow`, `cvtsudoers ... -o /tmp/x`) or no argument was refused with
exit 1. The same applies to sudo 1.9.12p2, 1.9.13p3 and 1.9.17p2. Arguments with `,` or `=`
would need escaping, so the two commands were chosen without them. That is one reason for
`sshd -T` without `-C`.

## 3. How a run goes

- `sudo: true` needs `level: config`. The engagement is refused otherwise: sudo is a level
  above config, not a replacement for it. A profile that lowers the level to `inventory`
  also switches sudo off.
- The two commands run after the S3 commands, in the same session, as `sudo -n`. `-n`
  means Sussus never sends a password and sudo never prompts.
- **Refused**: exit 1 with stderr starting with `sudo: ` (seen: "a password is
  required"). The record says "sudo refused the command (no rule for it)". S3's results
  stay as they are. No retry.
- **sudo missing**: exit 127. The record says "not checked: sudo is not installed". This
  is the lab's Debian and Alpine images without the package.
- **The target sees every run**: sudo logs each allowed run to syslog `authpriv`, and on
  Debian also each refusal. None of the three sent mail for a refusal. That is the
  "visible and traceable" rule of section 5.4, and the report says so.
- The confirmation line gets `sudo -n: sshd -T, cvtsudoers -f json /etc/sudoers`. The
  plan in `scan_authorized` gets `sudo: true`, and a resume with a different value is
  refused, as for the level.

## 4. What it finds

### 4.1 sshd from `sshd -T`

- The same three checks as S3 (`sshd-permit-root-login`, `sshd-password-auth`,
  `sshd-empty-passwords`) take their value from `sshd -T` when it ran. Confidence then
  becomes **confirmed**: sshd has said it, not Sussus's reading of the files.
- The evidence keeps the file and line from S3 when the file was readable (Debian,
  Alpine). On Rocky it says "effective value from `sshd -T` (as root); the file is not
  readable as the scan account".
- If S3's reading and `sshd -T` disagree, `sshd -T` wins. The record notes the
  disagreement, for example an Include Sussus could not read.
- No new sshd checks in S4.

### 4.2 sudoers from `cvtsudoers`

Proposal, one check:

| Check | Fires when | Severity (Sussus policy) | Confidence |
|---|---|---|---|
| `sudo-nopasswd-all` | a user or group other than root may run `ALL` as root (runas `ALL` or `root`) without a password (`"authenticate": false`) | Medium | confirmed |

Details:

- Aliases are resolved (`User_Alias`, `Runas_Alias`, `Cmnd_Alias`).
- A negated command (`!`) in the same spec is left out of `ALL` only when it removes the
  rule entirely. Anything less is still `ALL`, because a blocklist after `ALL` is known
  not to hold.
- `Defaults !authenticate` (globally or for a user) counts as `NOPASSWD` on that user's
  rules.
- One finding per host. It lists who has the rule (user or group name; the JSON in the lab output names no source file) and is capped like the world-writable list.
- The scan account's own rule is not `ALL` and never matches.
- What is stored: the finding and a compact record (who, runas, which spec), never the
  whole sudoers file.

Left out, and why:

- **NOPASSWD on single commands with known shell escapes** (`vi`, `less`, `find` ...).
  That needs a verified list, not one from memory. It is a possible later check.
- **`ALL` with a password** (`%sudo ALL=(ALL:ALL) ALL`). That is the normal admin rule.
- **Rules from LDAP/SSSD** (`sudoers: sss` in nsswitch). `cvtsudoers` reads the file, not
  SSSD. The record says "sudoers file only".

## 5. Store, report, diff

- `SshHostResult.config` gets `sudo`: `{checked, reason, sshd: {...}, sudoers: {...}}`.
  No new table, so no new store schema beyond the JSON in the host record.
- In the report, the config column also shows "sudo: used / refused / not installed". The
  findings appear as before.
- Diff, as rule SC: a sudo-based finding closes only when its command ran in the newer
  scan. Otherwise it is "not re-tested" (`config_not_checked`) with the reason.
  `sshd-*` findings close when either source checked them. For the files that also means
  that no file sshd reads before the value was left unread (since 2026-12-27). Without sudo on a Rocky host,
  that means "not re-tested", as today.
- The command table grows by two entries with level `sudo`, and the pinned digest
  changes.

## 6. Lab

| Host | Image | sudo | Purpose |
|---|---|---|---|
| .180 | Debian (weak) | installed, the documented rule, plus `deploy ALL=(ALL) NOPASSWD: ALL` in `sudoers.d` | `sudo-nopasswd-all` fires; the sshd findings become confirmed |
| .181 | Debian (hardened twin) | installed, the documented rule only | silent: `sudo-nopasswd-all` absent, the narrowed Match block still narrowed |
| .182 | Alpine | installed, **no rule** | "sudo refused"; S3's results unchanged (Alpine's sudo wrote no `logfile` line for a refusal, so the lab does not check for one here) |
| .183 | Rocky (0600 config) | installed, the documented rule | `sshd -T` gives values S3 could not read: "not checked" becomes checked |

- The images gain the sudo package and a `sudoers.d` file at build time. The planted rule
  user `deploy` has a locked password and no shell.
- `lab_state` adds a hash of `/etc/sudoers` and `/etc/sudoers.d`.
- The canaries must stay silent. sudo's timestamp directory under `/run` changes, which
  is expected and not part of the state hash.

## 7. Rule text

Design section 3 already covers "commands only from `net/ssh.py`'s table". S4 adds one
sentence to the bullet in ARCHITECTURE section 5:

> With `ssh.sudo: true`, the two `sudo`-level commands of the table run as `sudo -n`;
> Sussus never sends a sudo password, and the target's own sudoers rule
> (`docs/ssh-sudo.md`) limits the account to exactly those commands.

## 8. Not verified, and open questions for the owner

Not verified:

- sudo older than 1.9.12, or other distributions' package paths. The rule names
  `/usr/sbin/sshd` and `/usr/bin/cvtsudoers` as on Debian 12, Alpine 3.17 and Rocky 9.
- Syslog lines for refusals on Alpine and Rocky; the containers have no syslog.
- How long `cvtsudoers` takes on a large sudoers. It was 3-6 KB in the lab.

Questions:

1. Are the two commands and the rule text in section 2 approved?
2. Should `sudo-nopasswd-all` be **Medium**, or High?
3. Should PermitRootLogin also be checked exactly as root would get it? That means a third
   command, `sshd -T -C user\=root\,host\=sussus.invalid\,addr\=192.0.2.1`, which catches
   a `Match User root` block that allows root. Recommendation: not now. Keep the two
   commands; a `Match User root` block stays "narrowed", as in S3.
4. Lab layout as in section 6, with .182 as "installed, no rule"?
