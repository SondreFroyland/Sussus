"""The ``--ssh-credentials`` file (docs/ssh-auth-scanning.md section 4.1)."""

from __future__ import annotations

import sys
from pathlib import Path

import asyncssh
import pytest

from sussus.logging import add_secrets, redact
from sussus.ssh.credentials import (
    CredentialsFileError,
    SecretsNeeded,
    load_credentials,
    prompt_text,
)

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
PASSWORD = "correct horse battery staple"
PASSPHRASE = "a long key passphrase"


def write(path: Path, text: str | bytes, mode: int = 0o600) -> Path:
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, "utf-8")
    path.chmod(mode)
    return path


def key_file(tmp_path: Path, passphrase: str | None = None) -> tuple[Path, str]:
    key = asyncssh.generate_private_key("ssh-ed25519")
    # The key derivation's cost is not what is tested: asyncssh's 128 rounds take a second.
    data = key.export_private_key("openssh", passphrase, rounds=16, ignore_few_rounds=True)
    return write(tmp_path / "id_scan", data), key.get_fingerprint("sha256")


def never(_name: str, _kind: str) -> str:
    raise AssertionError("no prompt expected")


def test_key_file_is_loaded_relative_to_the_file(tmp_path: Path) -> None:
    _, fp = key_file(tmp_path)
    creds_path = write(tmp_path / "creds.yaml", "ops-key:\n  key_file: id_scan\n")
    creds = load_credentials(creds_path, {"ops-key"}, never)
    auth = creds.by_name["ops-key"]
    assert auth.kind == "key"
    assert auth.label == f"ssh-ed25519 {fp}"
    assert creds.record() == {"ops-key": f"ssh-ed25519 {fp}"}
    assert creds.secrets == frozenset()


def test_encrypted_key_asks_once_for_the_passphrase(tmp_path: Path) -> None:
    key_file(tmp_path, PASSPHRASE)
    creds_path = write(tmp_path / "creds.yaml", "ops-key:\n  key_file: id_scan\n")
    asked: list[str] = []

    def prompt(name: str, kind: str) -> str:
        asked.append(prompt_text(name, kind))  # type: ignore[arg-type]
        return PASSPHRASE

    creds = load_credentials(creds_path, ["ops-key"], prompt)
    assert creds.by_name["ops-key"].kind == "key"
    assert asked == ["Passphrase for SSH credential ops-key: "]
    assert PASSPHRASE in creds.secrets


def test_wrong_passphrase_and_no_terminal(tmp_path: Path) -> None:
    key_file(tmp_path, PASSPHRASE)
    creds_path = write(tmp_path / "creds.yaml", "ops-key:\n  key_file: id_scan\n")
    with pytest.raises(CredentialsFileError, match="wrong or missing passphrase") as info:
        load_credentials(creds_path, ["ops-key"], lambda _n, _k: "not it at all")
    assert "not it at all" not in str(info.value)
    with pytest.raises(CredentialsFileError, match="no terminal"):
        load_credentials(creds_path, ["ops-key"], None)


def test_password_prompt_and_password_file(tmp_path: Path) -> None:
    write(tmp_path / "pw", PASSWORD + "\nignored second line\n")
    creds_path = write(
        tmp_path / "creds.yaml",
        "legacy-pw:\n  password: prompt\nlegacy-pw-ci:\n  password_file: pw\n",
    )
    creds = load_credentials(
        creds_path, ["legacy-pw", "legacy-pw-ci"], lambda _n, _k: "typed-secret"
    )
    assert creds.by_name["legacy-pw"].password == "typed-secret"
    assert creds.by_name["legacy-pw-ci"].password == PASSWORD
    assert creds.secrets == {"typed-secret", PASSWORD}
    # The record and the repr hold no secret.
    assert PASSWORD not in str(creds) + str(creds.record())
    assert PASSWORD not in repr(creds.by_name["legacy-pw-ci"])
    with pytest.raises(CredentialsFileError, match="needs a terminal"):
        load_credentials(creds_path, ["legacy-pw", "legacy-pw-ci"], None)


def test_agent_entry_names_one_key(tmp_path: Path) -> None:
    fp = "SHA256:" + "A" * 43
    creds_path = write(tmp_path / "creds.yaml", f"lab-agent:\n  agent: true\n  key: '{fp}'\n")
    auth = load_credentials(creds_path, ["lab-agent"], never).by_name["lab-agent"]
    assert (auth.kind, auth.agent_fingerprint) == ("agent", fp)


@pytest.mark.parametrize(
    ("text", "needed", "message"),
    [
        ("ops-key:\n  key_file: id\n", ["ops-key", "other"], "no entry for other"),
        ("ops-key:\n  key_file: id\nold:\n  key_file: id\n", ["ops-key"], "does not use: old"),
        ("ops-key:\n  password: hunter22\n", ["ops-key"], "must be 'prompt'"),
        ("ops-key:\n  agent: true\n", ["ops-key"], "needs key"),
        ("ops-key:\n  agent: true\n  key: abc\n", ["ops-key"], "fingerprint"),
        ("ops-key:\n  key_file: a\n  password: prompt\n", ["ops-key"], "exactly one"),
        ("ops-key: [1, 2]\n", ["ops-key"], "mapping"),
        ("- a\n", ["ops-key"], "map credential names"),
        ("../x:\n  key_file: a\n", ["../x"], "credential names"),
        ("ops-key: {password: 'secret-value\n", ["ops-key"], "not valid YAML"),
    ],
)
def test_refusals(tmp_path: Path, text: str, needed: list[str], message: str) -> None:
    creds_path = write(tmp_path / "creds.yaml", text)
    with pytest.raises(CredentialsFileError, match=message) as info:
        load_credentials(creds_path, needed, never)
    assert "hunter22" not in str(info.value) and "secret-value" not in str(info.value)


def test_missing_and_unreadable_key_file(tmp_path: Path) -> None:
    creds_path = write(tmp_path / "creds.yaml", "ops-key:\n  key_file: nope\n")
    with pytest.raises(CredentialsFileError, match="cannot read the key file"):
        load_credentials(creds_path, ["ops-key"], never)
    write(tmp_path / "nope", "not a key")
    with pytest.raises(CredentialsFileError, match="not a private key"):
        load_credentials(creds_path, ["ops-key"], never)


@posix_only
def test_files_readable_by_others_are_refused(tmp_path: Path) -> None:
    key_file(tmp_path)
    creds_path = write(tmp_path / "creds.yaml", "ops-key:\n  key_file: id_scan\n", 0o644)
    with pytest.raises(CredentialsFileError, match="chmod 600"):
        load_credentials(creds_path, ["ops-key"], never)
    creds_path.chmod(0o600)
    (tmp_path / "id_scan").chmod(0o640)
    with pytest.raises(CredentialsFileError, match="key file of credential ops-key"):
        load_credentials(creds_path, ["ops-key"], never)


def test_runtime_secrets_are_redacted() -> None:
    from sussus import logging as sussus_logging

    assert add_secrets(["abc"]) == [3]
    add_secrets([PASSWORD])
    try:
        secrets = frozenset(sussus_logging._RUNTIME_SECRETS)
        assert redact({"event": f"x {PASSWORD} y"}, secrets)["event"] == "x [REDACTED] y"
    finally:
        sussus_logging._RUNTIME_SECRETS.discard(PASSWORD)


def test_a_prompt_without_the_secret_names_every_one_still_needed(tmp_path: Path) -> None:
    key_file(tmp_path, PASSPHRASE)
    write(tmp_path / "pw", PASSWORD + "\n")
    creds_path = write(
        tmp_path / "creds.yaml",
        "ops-key:\n  key_file: id_scan\nlegacy-pw:\n  password: prompt\n"
        "legacy-pw-ci:\n  password_file: pw\n",
    )
    needed = ["ops-key", "legacy-pw", "legacy-pw-ci"]
    with pytest.raises(SecretsNeeded) as info:
        load_credentials(creds_path, needed, lambda _n, _k: None)
    assert info.value.needed == [("ops-key", "passphrase"), ("legacy-pw", "password")]
    assert PASSWORD not in str(info.value)
    given = {"ops-key": PASSPHRASE}
    with pytest.raises(SecretsNeeded) as info:
        load_credentials(creds_path, needed, lambda n, _k: given.get(n))
    assert info.value.needed == [("legacy-pw", "password")]
    given["legacy-pw"] = "typed-secret"
    creds = load_credentials(creds_path, needed, lambda n, _k: given.get(n))
    assert set(creds.by_name) == set(needed)
