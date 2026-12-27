# Setting up a scan account for authenticated SSH scanning

**For a Windows host** the administrator follows `docs/ssh-scan-account-windows.md` instead; the
operator's steps below (2, 5, 6 and 7) are the same.

This is a how-to for the administrator of a target host and for the Sussus operator. The design
and its rules are in `docs/ssh-auth-scanning.md` (levels, credentials, host keys) and
`docs/ssh-sudo.md` (`ssh.sudo`). Read those first if you are deciding *whether* to log in.

The rules this guide follows:

- one dedicated, unprivileged account per host, used only by Sussus;
- key authentication with a key that is used for nothing else;
- root's help only through the exact two-command sudoers rule, and only if you want `sudo: true`;
- the administrator of the target sets all of this up. Sussus never creates accounts or
  changes a target.

Below, `sussus-scan` is the account name and `192.0.2.50` is the address of the machine that
runs Sussus. Replace both.

## 1. Who does what

| Step | Who | Where |
|---|---|---|
| 2. Make the key pair | operator | scanner machine |
| 3. Create the account and install the public key | target administrator | each target |
| 4. Optional: install the sudoers rule | target administrator | each target with `sudo: true` |
| 5. Collect and check the host keys | both | target, then scanner |
| 6. Engagement `ssh:` section and credentials file | operator | scanner machine |
| 7. Try it, then scan | operator | scanner machine |
| 8. Remove access afterwards | target administrator | each target |

## 2. The key pair (operator)

```sh
ssh-keygen -t ed25519 -f ~/.ssh/sussus_scan_ed25519 -C "sussus-scan $(date +%Y-%m-%d)"
chmod 600 ~/.ssh/sussus_scan_ed25519
```

- Use this key for Sussus only. Never reuse a personal or deploy key.
- A passphrase is fine. Sussus asks for it once at start, before the confirmation. A run
  without a terminal cannot answer that prompt, so such a run needs a key without a
  passphrase, kept 0600.
- An agent key also works (`agent: true` plus `key: "SHA256:..."` in the credentials file,
  section 6.2). Sussus then offers only that one key.
- Send the administrator the **public** key only: `~/.ssh/sussus_scan_ed25519.pub`.

## 3. The account (target administrator)

### 3.1 Create it

Debian and Ubuntu (`useradd` is also on the RHEL family):

```sh
sudo useradd --create-home --shell /bin/sh sussus-scan
```

Alpine:

```sh
sudo adduser -D -s /bin/sh sussus-scan
```

The account **must have a working POSIX shell** (`/bin/sh` or `/bin/bash`). sshd runs every
command through the login shell. With `/usr/sbin/nologin`, every command failed (exit 1,
checked on Ubuntu 24.04).

Do not add the account to any group (`sudo`, `wheel`, `adm`, `docker` ...). It reads only
world-readable files, plus the two root commands of section 4 if you want them.

### 3.2 Password state

- **Debian and Ubuntu**: leave the password locked (`useradd` creates it locked). With
  `UsePAM yes` (the default), a key login to a locked account works. This was checked on
  Ubuntu 24.04 with OpenSSH 9.6.
- **Alpine and the RHEL family (Rocky, Alma, RHEL)**: sshd refuses a key login to a locked
  account. Set a long random password that nobody keeps; this unlocks the account (the lab
  images do the same):

  ```sh
  printf 'sussus-scan:%s\n' "$(head -c 32 /dev/urandom | base64)" | sudo chpasswd
  ```

  Then keep password logins away from the account, as in section 3.4.

### 3.3 The public key, read-only for the account

Root owns `~/.ssh`, so the account cannot change its own keys:

```sh
sudo install -d -o root -g root -m 0755 /home/sussus-scan/.ssh
echo 'restrict,from="192.0.2.50" ssh-ed25519 AAAA...the-operator-key... sussus-scan' \
  | sudo tee /home/sussus-scan/.ssh/authorized_keys >/dev/null
sudo chown root:root /home/sussus-scan/.ssh/authorized_keys
sudo chmod 0644 /home/sussus-scan/.ssh/authorized_keys
```

- `restrict` switches off port, agent and X11 forwarding and the terminal. Sussus uses none of
  these, and its commands still run: every command of a `config` + `sudo` run ran under
  `restrict` (Ubuntu 24.04, and the Debian 12, Alpine 3.17, Rocky 9 and AlmaLinux 8 lab images).
- `from="192.0.2.50"` accepts the key only from the scanner's address. A login from another
  address is refused (checked). Use a pattern list for several scanners:
  `from="192.0.2.50,192.0.2.51"`.
- Root ownership with mode 0644 passes sshd's `StrictModes` check, as in the lab images.

### 3.4 sshd

Nothing is needed if sshd already accepts key logins. Check these:

- **`AllowUsers` or `AllowGroups`**: if either is set, add `sussus-scan` (or its group).
  Otherwise sshd refuses the login, and the report shows `auth_failed`.
- **Password logins** (Alpine and the RHEL family, after section 3.2): if
  `PasswordAuthentication` is on for other users, switch it off for this account. Put this at
  the **end** of `sshd_config`:

  ```
  Match User sussus-scan
      PasswordAuthentication no
  ```

  Check it with `sudo sshd -t`, then
  `sudo sshd -T -C user=sussus-scan,host=x,addr=192.0.2.50 | grep -i passwordauth`, which
  should print `no`. Then reload sshd.
- **fail2ban and `MaxAuthTries`**: Sussus makes exactly one authentication attempt per host and
  scan, so it never trips them. If it shows up as `auth_failed`, look at the key or
  `AllowUsers` before raising any limit.

## 4. Optional: the sudoers rule for `sudo: true` (target administrator)

Only for hosts the engagement scans with `ssh.level: config` and `ssh.sudo: true`. Without it,
level `config` still works; it just cannot read 0600 files (`sshd_config` on the RHEL family;
0640 on openSUSE Leap 15.6) or the sudoers rules.

Install this **exact** text as `/etc/sudoers.d/sussus-scan`:

```
Cmnd_Alias SUSSUS_SCAN = /usr/sbin/sshd -T, /usr/bin/cvtsudoers -f json /etc/sudoers
sussus-scan ALL=(root) NOPASSWD: SUSSUS_SCAN
```

Check the file before installing it. A broken sudoers file can lock you out of sudo:

```sh
sudo visudo -cf /tmp/sussus-scan            # the new file on its own
sudo install -m 0440 -o root -g root /tmp/sussus-scan /etc/sudoers.d/sussus-scan
sudo visudo -c                              # everything together
```

Before you start:

- **The include directory must be active.** On Debian 12 and Alpine 3.17 `/etc/sudoers` has
  `@includedir /etc/sudoers.d`; Rocky 9 spells it `#includedir`, which is *not* a comment.
  Check with `sudo grep -n includedir /etc/sudoers`.
- **The paths must exist**: `ls -l /usr/sbin/sshd /usr/bin/cvtsudoers`. They are right on
  Debian 12, Alpine 3.17, Rocky 9, Ubuntu 24.04 and openSUSE Leap 15.6. Another distribution may put them
  elsewhere. Then change the paths in the rule, and know that Sussus runs exactly the paths
  above: a different path means no sudo results for that host.
- **Do not add arguments or wildcards.** sudo refuses any argument the rule does not list. With
  the rule installed, `sudo -n /usr/sbin/sshd -T -f /etc/shadow` and
  `sudo -n /usr/bin/cvtsudoers -f json /etc/sudoers -o /tmp/x` were refused (exit 1, "a
  password is required") on every lab image and on Ubuntu 24.04.

Test as the scan account, from an admin shell:

```sh
sudo -u sussus-scan sudo -n /usr/sbin/sshd -T | head -3        # prints sshd settings
sudo -u sussus-scan sudo -n /usr/bin/cvtsudoers -f json /etc/sudoers | head -3   # prints JSON
sudo -u sussus-scan sudo -n /usr/bin/id                         # must be refused
```

The account can also run `sudo -n -l`, which lists its own rule and nothing more.

The target sees every run: sudo logs each allowed command to syslog `authpriv`. On Debian it
also logs each refusal. That is intended.

## 5. Host keys (both)

Sussus sends nothing until the host key matches a pinned key or a `known_hosts` entry. There is
no "trust on first use".

1. **On the target**, the administrator reads the key from the file:

   ```sh
   cat /etc/ssh/ssh_host_ed25519_key.pub
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub     # its fingerprint
   ```

   They send the `.pub` line to the operator by a channel other than the network being
   scanned, or they read the fingerprint to the operator.
2. **On the scanner**, once the engagement has its `ssh:` section (section 6), print what each
   server offers:

   ```sh
   sussus ssh fingerprints engagement.yaml
   ```

   This completes the key exchange only: no credential is sent and nothing is written. Compare
   each fingerprint with the one from step 1. A fingerprint seen over the network is only as
   trustworthy as the network until it has been compared.
3. Put the public-key line (`ssh-ed25519 AAAA...`, not the fingerprint) under `host_keys`.
   You can also name an OpenSSH `known_hosts` file in `ssh.known_hosts`.

## 6. Engagement and credentials file (operator)

### 6.1 The engagement's `ssh:` section

Add it to an engagement that already has the rest, from `sussus new` or
`examples/engagement.example.yaml`. For your own machines, use `engagement.basis: own_system`
(private addresses only). Every host must be inside `scope.include`.

```yaml
ssh:
  level: config            # inventory: packages, OS, kernel; config: also sshd and file checks
  sudo: true               # needs level config and the rule of section 4 on the hosts
  targets:
    - hosts: ["192.168.1.20"]
      user: sussus-scan
      credential: scan-key
      host_keys: ["ssh-ed25519 AAAAC3Nza...from-section-5..."]
    - hosts: ["192.168.1.21"]
      user: sussus-scan
      credential: scan-key
      host_keys: ["ssh-ed25519 AAAAC3Nza...another-host..."]
```

- An address may appear under one target entry only. Several entries can share one
  credential name.
- `sudo` applies to every target of the engagement. A host without the rule is recorded as
  "sudo refused the command (no sudoers rule for it)", and its other results stay as they
  are. That is harmless but shows in the target's logs; if only some hosts have the rule,
  consider a second engagement without `sudo`.
- Never put a key path, password or passphrase in this file. It is hashed, stored whole and
  summarised in the report.

### 6.2 The credentials file

Keep it outside the engagement and outside git, readable by you only:

```yaml
# ~/sussus/credentials.yaml   (chmod 600)
scan-key:
  key_file: /home/op/.ssh/sussus_scan_ed25519
```

Alternatives: `agent: true` with `key: "SHA256:..."` (one agent key), or `password: prompt` or
`password_file:` for an account without a key. Sussus refuses the file if group or others can
read it, if a credential the engagement uses is missing, or if the file has an entry the
engagement does not use.

## 7. Try it, then scan (operator)

```sh
sussus scan engagement.yaml --dry-run
sussus scan engagement.yaml --ssh-credentials ~/sussus/credentials.yaml
```

The confirmation lists each SSH target, the level and, with `sudo`, the line
`sudo -n: sshd -T, cvtsudoers -f json /etc/sudoers`. Check that before typing the engagement id.

From the web UI (`sussus ui`), import the engagement file or open it, or fill in the *New
scan* form's "SSH login" fieldset, where **Fetch host keys** does step 2 of section 5 (tick a
key only after comparing it). Choose a profile with SSH login (for example `basic`), and
give the credentials file's path in the preview. A
passphrase or a `password: prompt` value is asked for on the page when you press Start
(`docs/ui.md`, "Authenticated SSH").

In the report, each host's SSH line shows the outcome:

| Shown (English report) | Likely cause | Fix |
|---|---|---|
| "no trusted host key" / "host key does not match" | the key is not pinned, or the wrong key is pinned | section 5 |
| "authentication failed" | wrong key, `from=` does not match the scanner's address, `AllowUsers`, or (Alpine/RHEL) a locked account | sections 3.2-3.4 |
| "SSH port not open" | the port scan did not see the SSH port open | check `port:` and the firewall |
| logged in, but every command fails (exit 1) | the account's shell is `nologin` | section 3.1 |
| sudo parts "not checked: sudo refused the command (no sudoers rule for it)" | no rule, a wrong path, or an inactive include directory | section 4 |

## 8. Afterwards (target administrator)

When the engagement is over:

```sh
sudo rm -f /etc/sudoers.d/sussus-scan && sudo visudo -c
sudo userdel -r sussus-scan
```

Remove any `Match User sussus-scan` block or `AllowUsers` entry you added. On the scanner,
delete the key pair if it will not be used again. If you scan regularly, keeping the account
is fine. The key's `from=` limit and the sudoers rule then still restrict what it can do, and
rotating the key once a year costs little.

## 9. What was checked, and what was not

Checked on 2026-12-07 on Ubuntu 24.04 (OpenSSH 9.6p1, sudo 1.9.15p5), with Sussus's own command
texts and its client settings (no terminal, one key):

- `restrict,from=...` with a locked account and `/bin/sh`: all eight commands of a
  `config` + `sudo` run ran, including both sudo commands;
- a non-matching `from=` refused the login;
- `nologin` as the shell made every command fail;
- the rule passed `visudo -cf`; other arguments and `/usr/bin/id` were refused, and the
  test commands of section 4 gave the output shown;
- the `Match User` block above gave `passwordauthentication no` for the account only.

The lab images (Debian 12, Alpine 3.17, Rocky 9, AlmaLinux 8) use the same account layout and
the same rule (`lab/sshauth/common/setup.sh`). On 2026-12-08 their key was given
`restrict,from="<scanner>"` in a scratch lab in a cloud session, and the sudo lab test
(level `config` with `sudo: true`) passed: one login and every command on .180 (Debian, OpenSSH
9.2), .182 (Alpine, OpenSSH 9.1), .183 (Rocky, OpenSSH 9.9) and .186 (AlmaLinux, OpenSSH 8.0),
both sudo commands included. With another address in `from=`, each of the four refused the key
(`auth_failed`) and ran nothing. The committed lab images keep the plain key line; .181 logs in
with a password and was not tried.

Not checked: other distributions' paths for
`sshd` and `cvtsudoers`, and SELinux policies that restrict `sshd -T` when run through sudo.
