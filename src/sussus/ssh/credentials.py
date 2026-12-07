"""The operator's SSH credentials file (docs/ssh-auth-scanning.md section 4.1).

``--ssh-credentials PATH`` names a YAML mapping from credential name to one
identity::

    ops-key:
      key_file: /home/op/.ssh/sussus_scan_ed25519   # passphrase asked if encrypted
    lab-agent:
      agent: true
      key: "SHA256:9b0v..."                          # the only agent key offered
    legacy-pw:
      password: prompt                               # asked at start, without echo
    legacy-pw-ci:
      password_file: /run/secrets/legacy-pw          # 0600, first line

The file is read once at the start of a scan, before the confirmation. Every
name the scan's SSH plan uses must be in it, and a name the plan does not use
is refused too: a stale file is a sign of a mix-up. Relative paths are read
from the file's own directory; ``~`` is expanded.

Secrets never leave this module except inside :class:`SshAuth`: error
messages name the credential and say what is wrong, never a value, and every
secret read is returned in :attr:`Credentials.secrets` for the log redactor.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import yaml

from sussus.net.ssh import (
    SshAuth,
    SshCredentialError,
    agent_credential,
    load_key_file,
    password_credential,
)

MAX_FILE = 64 * 1024
MAX_PASSWORD_FILE = 4 * 1024
MAX_PASSWORD = 1024
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_FINGERPRINT = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
_FORMS = (
    "key_file: PATH, agent: true with key: SHA256:..., password: prompt, or password_file: PATH"
)

# Asks the operator for one secret: called with the credential name and the
# kind of secret ("passphrase" for an encrypted key, "password" for
# ``password: prompt``). It returns the value, or None when the operator has
# not given it yet (the web UI then asks on the page: :class:`SecretsNeeded`).
type SecretKind = Literal["passphrase", "password"]
type Prompt = Callable[[str, SecretKind], str | None]


def prompt_text(name: str, kind: SecretKind) -> str:
    """How the CLI asks for a secret at the terminal."""
    return f"{kind.capitalize()} for SSH credential {name}: "


class CredentialsFileError(ValueError):
    """The credentials file cannot be used. The message never holds a secret."""


class SecretsNeeded(CredentialsFileError):
    """Every other identity loaded, but these need a secret the prompt did not give."""

    def __init__(self, needed: list[tuple[str, SecretKind]]) -> None:
        self.needed = needed
        names = ", ".join(f"{name} ({kind})" for name, kind in needed)
        super().__init__(f"these SSH credentials need a secret: {names}")


@dataclass(frozen=True, slots=True)
class Credentials:
    """The identities of one scan, by credential name."""

    by_name: Mapping[str, SshAuth]
    secrets: frozenset[str] = field(default=frozenset(), repr=False)

    def record(self) -> dict[str, object]:
        """What may be recorded: names and identity labels (fingerprints)."""
        return {name: auth.label for name, auth in sorted(self.by_name.items())}


def _private_file(path: Path, what: str) -> None:
    """Refuse a file others can read (POSIX), as OpenSSH does for private keys."""
    try:
        info = path.stat()
    except OSError as exc:
        raise CredentialsFileError(f"cannot read the {what}: {exc.strerror or 'error'}") from None
    if not path.is_file():
        raise CredentialsFileError(f"the {what} is not a regular file")
    if os.name == "posix" and info.st_mode & 0o077:
        raise CredentialsFileError(
            f"the {what} must be readable by its owner only (chmod 600): it holds a credential"
        )


def _path(value: object, base: Path, name: str, key: str) -> Path:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise CredentialsFileError(f"credential {name}: {key} must be a file path")
    path = Path(value).expanduser()
    return path if path.is_absolute() else base / path


@dataclass(frozen=True, slots=True)
class _Entry:
    name: str
    kind: str  # key_file | agent | prompt | password_file
    path: Path | None = None
    fingerprint: str = ""


def _entry(name: str, raw: object, base: Path) -> _Entry:
    if not isinstance(raw, dict) or not all(isinstance(k, str) for k in raw):
        raise CredentialsFileError(f"credential {name}: expected a mapping with one of {_FORMS}")
    keys = set(raw)
    if keys == {"key_file"}:
        return _Entry(name, "key_file", _path(raw["key_file"], base, name, "key_file"))
    if keys == {"agent", "key"}:
        if raw["agent"] is not True:
            raise CredentialsFileError(f"credential {name}: agent must be true")
        key = raw["key"]
        if not isinstance(key, str) or not _FINGERPRINT.fullmatch(key):
            raise CredentialsFileError(
                f"credential {name}: key must be the agent key's SHA-256 fingerprint "
                "(SHA256:..., as ssh-add -l prints it): only that key is offered"
            )
        return _Entry(name, "agent", fingerprint=key)
    if keys == {"agent"}:
        raise CredentialsFileError(
            f"credential {name}: agent: true needs key: SHA256:... (Sussus offers one agent "
            "key, never each key in turn)"
        )
    if keys == {"password"}:
        if raw["password"] != "prompt":  # noqa: S105 - the keyword, not a password
            raise CredentialsFileError(
                f"credential {name}: password must be 'prompt' (a password is never written "
                "in this file; use password_file for runs without a terminal)"
            )
        return _Entry(name, "prompt")
    if keys == {"password_file"}:
        return _Entry(
            name, "password_file", _path(raw["password_file"], base, name, "password_file")
        )
    raise CredentialsFileError(f"credential {name}: give exactly one of {_FORMS}")


def read_credentials_file(path: Path, needed: Collection[str]) -> list[_Entry]:
    """Parse and check the file against the names the plan uses. Reads no secret."""
    _private_file(path, "SSH credentials file")
    if path.stat().st_size > MAX_FILE:
        raise CredentialsFileError(f"the SSH credentials file is larger than {MAX_FILE} bytes")
    try:
        data = yaml.safe_load(path.read_text("utf-8"))
    except (OSError, UnicodeDecodeError):
        raise CredentialsFileError("the SSH credentials file is not readable UTF-8") from None
    except yaml.YAMLError:
        # The parser's message quotes the offending line, which may hold a secret.
        raise CredentialsFileError("the SSH credentials file is not valid YAML") from None
    if not isinstance(data, dict) or not data:
        raise CredentialsFileError("the SSH credentials file must map credential names to entries")
    base = path.resolve().parent
    entries: list[_Entry] = []
    for name, raw in data.items():
        if not isinstance(name, str) or not _NAME.fullmatch(name):
            raise CredentialsFileError(
                "credential names are letters, digits and ._- (as in the engagement file)"
            )
        entries.append(_entry(name, raw, base))
    found = {e.name for e in entries}
    missing = sorted(set(needed) - found)
    if missing:
        raise CredentialsFileError(
            f"the SSH credentials file has no entry for {', '.join(missing)} "
            "(named by the engagement's ssh targets)"
        )
    unused = sorted(found - set(needed))
    if unused:
        raise CredentialsFileError(
            f"the SSH credentials file has entries the scan does not use: {', '.join(unused)} "
            "(remove them; a stale file is a sign of a mix-up)"
        )
    return entries


def _password_file(entry: _Entry) -> str:
    assert entry.path is not None
    _private_file(entry.path, f"password file of credential {entry.name}")
    try:
        if entry.path.stat().st_size > MAX_PASSWORD_FILE:
            raise CredentialsFileError(f"credential {entry.name}: the password file is too large")
        text = entry.path.read_text("utf-8")
    except (OSError, UnicodeDecodeError):
        raise CredentialsFileError(
            f"credential {entry.name}: the password file is not readable UTF-8"
        ) from None
    password = text.splitlines()[0] if text else ""
    return _checked_password(entry.name, password)


def _checked_password(name: str, password: str) -> str:
    if not password:
        raise CredentialsFileError(f"credential {name}: the password is empty")
    if len(password) > MAX_PASSWORD:
        raise CredentialsFileError(f"credential {name}: the password is too long")
    return password


def _key_file(
    entry: _Entry, prompt: Prompt | None, secrets: set[str], missing: list[tuple[str, SecretKind]]
) -> SshAuth | None:
    assert entry.path is not None
    _private_file(entry.path, f"key file of credential {entry.name}")
    try:
        return load_key_file(entry.name, entry.path, None)
    except SshCredentialError as exc:
        if not getattr(exc, "needs_passphrase", False):
            raise CredentialsFileError(str(exc)) from None
    if prompt is None:
        raise CredentialsFileError(
            f"credential {entry.name}: the key is encrypted and there is no terminal to ask "
            "for its passphrase"
        )
    passphrase = prompt(entry.name, "passphrase")
    if passphrase is None:
        missing.append((entry.name, "passphrase"))
        return None
    if passphrase:
        secrets.add(passphrase)
    try:
        return load_key_file(entry.name, entry.path, passphrase)
    except SshCredentialError as exc:
        raise CredentialsFileError(str(exc)) from None


def load_credentials(path: Path, needed: Collection[str], prompt: Prompt | None) -> Credentials:
    """Read the file and every identity in it. ``prompt`` asks without echo
    (None: no terminal; a credential that needs a prompt is then refused).

    When ``prompt`` returns None for some secrets, the rest is still loaded and
    checked, then :class:`SecretsNeeded` names every secret still wanted."""
    entries = read_credentials_file(path, needed)
    if prompt is None:
        asking = [e.name for e in entries if e.kind == "prompt"]
        if asking:
            raise CredentialsFileError(
                f"credential {', '.join(asking)}: password: prompt needs a terminal; use "
                "password_file for runs without one"
            )
    secrets: set[str] = set()
    missing: list[tuple[str, SecretKind]] = []
    found: dict[str, SshAuth] = {}
    for entry in entries:
        if entry.kind == "key_file":
            auth = _key_file(entry, prompt, secrets, missing)
            if auth is not None:
                found[entry.name] = auth
        elif entry.kind == "agent":
            found[entry.name] = agent_credential(entry.name, entry.fingerprint)
        else:
            if entry.kind == "prompt":
                assert prompt is not None
                typed = prompt(entry.name, "password")
                if typed is None:
                    missing.append((entry.name, "password"))
                    continue
                password = _checked_password(entry.name, typed)
            else:
                password = _password_file(entry)
            secrets.add(password)
            found[entry.name] = password_credential(entry.name, password)
    if missing:
        raise SecretsNeeded(missing)
    return Credentials(found, frozenset(secrets))
