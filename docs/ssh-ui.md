# Authenticated SSH in the web UI (design note)

Status: **approved by the owner on 2026-12-07** (all three recommendations). Part 1 built
the same day; see "Built" at the end.

Builds on `docs/ssh-auth-scanning.md` (the login, the credentials file in 4.1, the
confirmation in 2.3) and `docs/ui.md` (loopback listener, token cookie, CSRF, previews).
Today `ui/app.py` `_preview` refuses every scan whose SSH plan is on, with the text
`ssh_needs_cli`. The service layer already runs SSH scans: `ScanRequest.ssh_credentials`,
`_check_ssh` and the resume checks in `service/scan.py` are the same for the CLI and the UI.

The owner chose (2026-12-07):

- **Part 1 first:** an engagement that already has an `ssh:` section (imported, existing,
  rescan, resume) can run from the UI.
- **Part 2 afterwards:** the "New scan" form can create the `ssh:` section (section 6).
- On which credentials the UI accepts, the owner asked which choice finds the most. Answer:
  once logged in, a scan finds the same things whichever way the credential arrived. The
  difference is how many hosts it can log in to. With the file path alone, a key with a
  passphrase (which `docs/ssh-scan-account.md` allows) and `password: prompt` would be
  refused. Typing those secrets in the browser lets every credential form the CLI accepts
  work. That is the proposal below (question 1).

## 1. What the operator sees

### Preview (new scan, rescan, imported engagement)

When the SSH plan is on, the preview gets a section "SSH login" with:

1. The lines `ssh_confirmation_lines` prints in the CLI: level, user, credential name and
   host for each target, and the read-only commands (with the two `sudo -n` commands when
   `sudo: true`).
2. Host-key pinning: for each target, the number of pinned `host_keys`, and
   `ssh.known_hosts` with its file name. (A target with neither cannot occur: the engagement
   model refuses it, `engagement/ssh.py`.)
3. A field **Credentials file**: the path of the operator's credentials file (the same YAML
   as `--ssh-credentials`). It is pre-filled with the path used last time. The path is
   remembered in `~/.sussus/operator.json` (a path, not a secret). The file itself stays
   where it is, 0600, and is read on the scan machine by the `sussus ui` process.

Nothing is read or sent at preview time. The preview is a dry run, as today.

### Start

On **Start scan**, the UI reads the credentials file with `load_credentials`, then calls
`confirm` and `open_scan` exactly as the CLI does. Two outcomes:

- Every identity loads (a key without a passphrase, `agent: true`, `password_file`): the
  scan starts.
- A credential needs a secret (an encrypted key, or `password: prompt`): nothing is sent.
  The preview comes back with one password field per such credential, labelled
  "Passphrase for SSH credential `ops-key`" or "Password for SSH credential `legacy-pw`".
  The operator types them and presses Start again. The values are not put back into the
  page, so a mistyped one must be typed again.

Errors from the file (wrong permissions, an unused or missing name, a wrong passphrase) are
the CLI's own texts. They name the credential and never hold a value.

### Resume

The resume form on the scan page gets the same field and, when needed, the same password
fields. Resume already refuses changed SSH settings and a changed `known_hosts` file
(`service/scan.py`). It does not compare identities, as in the CLI.

## 2. How the secrets are handled

The UI's existing protections apply: it listens on 127.0.0.1 only, the Host header is
checked, the session cookie comes from the printed token link, and every POST carries the
CSRF token.

In addition:

- Secrets travel in the POST body of `/start` or `/resume` only. They are never in a URL,
  never in a page sent back, and never in `Pending`. A preview holds no secret.
- The secrets go to `load_credentials` through its `prompt` callback, which looks the value
  up by credential name in the form. A missing field ends the attempt with "needs a
  passphrase", as `prompt=None` does today. The prompt text is not parsed: `load_credentials`
  gets a small change so the callback is told the credential name and whether it wants a
  passphrase or a password.
- Every secret read is passed to `add_secrets`, as in the CLI, so it is redacted from every
  later log line. In the long-lived `sussus ui` process the redaction list keeps them until
  the process ends. That is the same memory the secret already sits in, and no new place.
  The CLI's warning about secrets too short to redact is a warning in the `sussus ui`
  terminal log (`ssh_secret_too_short_to_redact`, with the length only).
- The UI does not log request bodies (`ui/http.py`), and no error text holds a value.
- The fields are `type="password"` with `autocomplete="off"`. Browsers may still offer to
  save a password field. The operator should decline. This cannot be prevented from the
  page, and it has not been checked which browsers ask.
- The `Credentials` object lives in the `ScanRequest` and the running scan, as in the CLI,
  and is dropped when the scan ends.

What is recorded does not change: credential names and key fingerprints
(`Credentials.record()`), in the audit log, `scan_info` and the report.

## 3. What does not change

- The one-login rule: one operator-supplied identity per listed host, once per scan,
  commands only from `net/ssh.py`'s table.
- No credential guessing: a wrong passphrase or password is one failed load or one failed
  login, reported as such, never retried with another value.
- Credentials are never written to the engagement file, the data folder or the settings
  file, and the UI has no way to upload a key or create a credentials file.
- The CLI path stays as it is.

## 4. Code

| Where | Change |
|---|---|
| `ssh/credentials.py` | the prompt callback gets the credential name and kind (passphrase or password); the CLI wraps `getpass` around it |
| `ssh/credentials.py` | `SecretsNeeded` (names and kinds), raised once every other identity loaded, so the UI can ask without parsing errors |
| `ui/app.py` | drop the `ssh_needs_cli` refusal; SSH section in the preview; load credentials in `_start` and `_resume`; remember the path |
| `ui/templates/preview.html.j2`, `scan.html.j2` | the SSH section, the path field, the password fields |
| `engagement/builder.py` settings | `ssh_credentials_path` in `operator.json` |
| `ui/i18n.py` | texts; `ssh_needs_cli` goes |
| `docs/ui.md`, `docs/ssh-scan-account.md` | how to run an SSH scan from the UI |

## 5. Tests and verification

- Unit tests (`tests/unit`, the UI's existing app tests):
  - a preview with an SSH plan shows the confirmation lines and the path field;
  - Start with a key file without a passphrase builds a `ScanRequest` with those
    credentials;
  - an encrypted key and `password: prompt` give the password fields, and nothing starts;
  - a secret never appears in any response body, in `Pending`, or in the log output (also
    on a failed load);
  - a POST without the CSRF token is refused, as for every form;
  - resume asks for the same secrets.
- Lab: an SSH scan started from the UI (`UiApp` driven in-process, as the UI tests do)
  against the sshauth hosts .180-.185, with an encrypted key for one target. The findings
  must equal those of the CLI run in `test_lab.py`. Planned for a cloud scratch lab and the
  `wsl-lab` runner.
- Not verifiable here: how each browser treats the password fields.

## 6. Part 2, after part 1 (outline only)

The "New scan" form gets an optional "SSH login" step: hosts (from the targets), user,
credential name, level (`inventory` or `config`), `sudo`, and host keys. A button "Fetch
host keys" runs `ssh_fingerprints` (key exchange only, on the audit log, inside the time
window and after the same confirmation) and shows the offered keys. The operator compares
them with the fingerprints from the servers (`docs/ssh-scan-account.md`) and ticks the ones
to pin. The engagement builder writes the `ssh:` section. That part gets its own short note
before it is built.

## Questions for the owner

1. **Secrets in the browser:** typing passphrases and `password: prompt` values in the page,
   as in section 2. The alternative is a file path only: encrypted keys and
   `password: prompt` are then refused in the UI and stay CLI-only. Recommendation: the
   browser fields, because more hosts can then be logged in to (see above).
2. **Remembering the path** in `operator.json`. Recommendation: yes. It is a path, not a
   secret.
3. **A target with no pinned key** (neither `host_keys` nor `known_hosts`): only a warning
   in the preview, or refuse to start? Recommendation: the warning, the same as the CLI.
   (Found while building: the engagement model already refuses such a target, so the case
   cannot reach the UI and no warning was added.)

## Built (2026-12-07)

- `ssh/credentials.py`: the prompt callback is `(name, kind) -> str | None`; None collects
  the secret into `SecretsNeeded`. The CLI wraps `getpass` with the same prompt text.
- `ui/app.py`: no `ssh_needs_cli` refusal; `_ssh_view` (preview and resume fields),
  `_ssh_credentials` (load, `add_secrets`, remember the path); `_start` and `_resume` load
  the credentials before `confirm`, as the CLI does. Field names: `ssh_credentials`,
  `ssh_ask` (`name:kind`, checked against the credential-name pattern) and
  `ssh_secret.<name>`.
- Templates `_ssh_credentials.html.j2`, `preview.html.j2`, `scan.html.j2`.
- Tests: `tests/unit/test_ssh_credentials.py` (`SecretsNeeded`), `tests/unit/test_ui_app.py`
  (an asyncssh server on 127.0.0.1: path missing, password asked on the page, a wrong
  confirmation asks again with an empty field, one login, the password in no response,
  file or log output, the path remembered; file errors; forged `ssh_ask` values ignored).
- Not run: the lab's SSH hosts through the UI, a browser, Windows.
