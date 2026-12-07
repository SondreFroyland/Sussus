# Authenticated SSH in the web UI, part 2: the New-scan form (design note)

Status: **approved by the owner on 2026-12-07**: questions 1, 2 and 4 as recommended; on
question 3 the owner chose a root checkbox (section 2).

Part 1 (`docs/ssh-ui.md`, built and merged in PR #15) runs an engagement that already has
an `ssh:` section from the UI. Part 2 lets the **New scan** form write that section, so an
SSH scan can be set up from the UI without hand-editing YAML. Rules and terms come from
`docs/ssh-auth-scanning.md` (levels 2.1, validation 2.2, host keys 4.3) and
`docs/ssh-scan-account.md` (the account, the key, the host keys).

## 1. What the operator sees

### The form

The New-scan form (`new.html.j2`) gets a fieldset **SSH login (optional)** after "Web
application testing":

- **Level:** off (default) / inventory / config, with one line of help for each, as in
  `docs/ssh-auth-scanning.md` 2.1. A checkbox **sudo** (only with config) explains that the
  host needs the sudoers rule from `docs/ssh-scan-account.md` section 4.
- **Logins**, one row per target entry:
  - hosts (a text field: addresses, networks or listed names, as for targets);
  - user;
  - credential name (the name in the operator's credentials file, not the key);
  - port (22 by default);
  - host keys (a text area: one public-key line per line, as in
    `/etc/ssh/ssh_host_ed25519_key.pub`);
  - a checkbox **allow root login** (unticked), which writes `allow_root_login: true`.

  The form starts with one row, and a button **Add a login** shows one more (up to the
  model's 50). Most scans need one row: one scan account on every host.
- **known_hosts file (optional):** a path on the scan machine, instead of or as well as
  pasted keys. It is written as an absolute path, because the engagement file lives in
  Sussus's data folder and a relative path would be read from there.
- A line pointing to `docs/ssh-scan-account.md` for setting up the account, the key and
  the credentials file.

Errors come from the engagement model, as for every other field (`DraftError`): a host
outside the scope, overlapping hosts in two rows, a row without host keys and no
known_hosts file, a malformed key line, user `root` without the checkbox, sudo without
config. Each
row's message names the row's hosts.

The scan profile still caps the level, as it does for a hand-written file. If the chosen
profile has `ssh: off` (Discovery, Quick, Web, TLS), the preview says so, so that the
operator does not miss that nothing will log in.

### Fetch host keys

Next to the host-key area there is a button **Fetch host keys**. It does what
`sussus ssh fingerprints` does: key exchange only, no credential sent, every connection
on the audit log, only to single addresses and listed names in the rows (a network is
reported, not swept).

Because it contacts the hosts, it has its own confirmation page, as a scan does:

1. **Fetch host keys** checks the form and builds the engagement as it would be without
   pins (scope, window, the rows' hosts). It then shows the hosts that will be contacted,
   on which port. The operator types the engagement id, the same check as the preview.
   The time window must be open.
2. The result page lists, per host, the offered key line and its SHA-256 fingerprint, with
   the text from `docs/ssh-scan-account.md`: compare with
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server. A fingerprint seen over
   the network is only as trustworthy as the network until it has been compared.
3. Each key has a checkbox, **unticked**. **Use the ticked keys** returns to the form with
   those lines added to their row's host-key area. Nothing is pinned unless the operator
   ticks it (no trust on first use, `docs/ssh-auth-scanning.md` 4.3).

The engagement id is generated at the first fetch and kept in the form from then on. That
way the fetch's audit record, the preview and the scan all name the same engagement, in
the same audit file.

### Preview and start

These stay as in part 1. The preview shows the SSH confirmation lines and the credentials
file path, and asks for passphrases on Start. One addition: the pins are listed with
their fingerprints, not only counted, so they can be compared once more before
confirming. Start writes the engagement file with its `ssh:` section, as it writes the
rest of the file today.

## 2. Rules kept

- The `ssh:` section is part of what is signed. For "Own system" the operator confirms
  ownership, as today. For "Agreement", the help text says the logins (hosts, account,
  level, sudo) must be covered by the agreement. The UI writes what the operator typed and
  adds nothing.
- No secret in the form or the file: only credential *names*. The credentials file and
  the passphrases stay part 1's (Start, `_ssh_credentials`).
- **user `root`** needs the row's **allow root login** checkbox (the owner's choice,
  question 3); without it the model's own text refuses it. The checkbox's help says that
  the authoriser must have agreed to a root login and that `docs/ssh-scan-account.md`
  sets up a non-root account. The preview's SSH lines name the user, so root is visible
  before Start.
- No trust on first use: fetched keys are offered, never pinned on their own.
- The fetch is network contact. It is confirmed, within the window and in scope, through
  `GuardedNet`, and written to the audit log (`ssh_fingerprints`, now with `"via":
  "web-ui"` and the hosts contacted).

## 3. Code

| Where | Change |
|---|---|
| `engagement/builder.py` | `EngagementDraft.ssh_level`, `ssh_sudo`, `ssh_known_hosts`, `ssh_targets` (a small `SshDraftTarget`: hosts, user, credential, port, host_keys); `_ssh_data` writes the section; the model validates it |
| `service/scan.py` | `ssh_fingerprints` split: `fetch_host_keys(loaded, entries, ...)` takes the hosts and ports to ask, so it also works for a draft whose rows have no pins yet; the CLI command keeps calling `ssh_fingerprints` |
| `ui/app.py` | `_draft_from` reads the SSH fieldset (rows `ssh_hosts.N`, `ssh_user.N`, ...); `add_ssh_row`; the fetch confirmation and result pages; returning the ticked keys to the form |
| `ui/templates` | `new.html.j2` fieldset; `ssh_keys.html.j2` (confirm + result); the preview lists fingerprints |
| `ui/i18n.py` | texts |
| `docs/ui.md`, `docs/ssh-scan-account.md` | the UI path next to the CLI path |

`sussus new` (the terminal wizard) is not changed in part 2.

## 4. Tests and verification

- Builder: a draft with SSH rows renders YAML that `parse_engagement` reads back. Every
  model error reaches `DraftError`. No section is written for level off. known_hosts is
  written as an absolute path.
- UI (`tests/unit/test_ui_app.py`, with the asyncssh server on 127.0.0.1 from part 1):
  - the form keeps its rows and "Add a login" adds one;
  - a fetch without the typed id contacts nothing;
  - a confirmed fetch writes `ssh_fingerprints` and `ssh_host_key` records and sends no
    credential;
  - an unticked key is not pinned and a ticked one is;
  - Start writes the file with the `ssh:` section and logs in once;
  - the engagement id stays the same from fetch to scan;
  - forged row and key fields are refused by the model, never written raw.
- Scope (`tests/scope/`): `fetch_host_keys` with `FakeBackend` contacts only in-scope
  single addresses and listed names, and nothing outside the window.
- Lab (question 4): one test in `test_lab.py` that drives `UiApp` in-process. It builds a
  New-scan form for .180, fetches and ticks its key, starts, and expects the same SSH
  findings as the CLI test for .180. This also runs part 1's UI path against the lab,
  which has not been done yet.
- Not verifiable here: a real browser, Windows.

## Questions for the owner

1. **Fetch host keys in the UI**, with its own confirmation (section 1)? The alternative is
   pasted keys and a known_hosts path only, with `sussus ssh fingerprints` in the terminal
   for fetching. Recommendation: build it. Without it, the operator has to leave the UI
   for every new host.
2. **Fetched keys unticked by default**? Recommendation: yes. Ticking is the step where
   the operator says "I compared this". Pre-ticked keys would be trust on first use in
   practice.
3. **No `root` in the UI** (hand-written file only)? Recommendation: yes. The scan account
   guide sets up a non-root account, and `allow_root_login` is meant to be an exception
   the authoriser chose.
4. **A lab test through the UI** in the CI lab job (on `wsl-lab`, about a minute more)?
   Recommendation: yes. It also covers part 1's untested lab path.

## Built (2026-12-07)

- `engagement/builder.py`: `SshDraftTarget` and `EngagementDraft.ssh_*`; `_ssh_data` writes
  the section (key comments dropped, port 22 left out, known_hosts absolute, empty rows
  skipped). `tests/unit/test_builder.py`.
- `service/scan.py`: `KeyRequest` and `fetch_host_keys`; `ssh_fingerprints` calls it. The
  audit record `ssh_fingerprints` now names the hosts asked (`hosts`) and, from the UI,
  `via: web-ui`. `tests/unit/test_fetch_host_keys.py` (scope: out-of-scope address,
  network, unlisted name, bad entry; window; confirmation).
- `ui/app.py`: form fields `ssh_level`, `ssh_sudo`, `ssh_known_hosts`, `ssh_rows` and per
  row `ssh_hosts.N`, `ssh_user.N`, `ssh_credential.N`, `ssh_port.N`, `ssh_keys.N`,
  `ssh_root.N`. One form, steered by `action`: `add_ssh_row`, `fetch_keys` (the
  confirmation page), `fetch_confirm`, `use_keys`, `edit`, `preview`. The host-key pages
  carry the form in hidden text areas. A ticked key comes back as `row|line` and is taken
  only if the row exists and the line parses (`parse_host_key`). A hidden first submit
  button makes Enter mean Preview (or the key page's own action), not Add or Back.
- Templates `new.html.j2` (fieldset), `ssh_keys.html.j2`, `preview.html.j2` (pins with
  fingerprints, a warning when the profile does not log in).
- `tests/unit/test_ui_app.py`: rows kept and added, Enter's button, root needs its
  checkbox, the profile warning, and the whole path against asyncssh on 127.0.0.1 (no
  contact before the typed id, nothing pinned unticked, forged picks ignored, one login,
  the file's `ssh:` section, one engagement id from fetch to scan).
- Lab: `test_ssh_scan_set_up_in_the_web_ui_logs_in_once` runs
  `tests/integration/lab_ui_ssh.py` in the scanner for .180. Smoke-run here against the unit
  tests' asyncssh server (a wrong expected fingerprint is not ticked); the lab run is the
  CI lab job's.
- Walked through in Chromium (Playwright, headless) against `sussus ui` and an asyncssh
  server on 127.0.0.1: Enter in a login field previews (the unpinned row refused), Add a
  login keeps the typed values, the confirmation page sends nothing, the offered key is
  unticked, the ticked one lands in its row, the id stays, the preview lists the
  fingerprint, and the scan logs in once and runs its 3 commands. Not run: other browsers,
  Windows.
