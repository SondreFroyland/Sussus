"""Findings of level ``config`` (docs/ssh-auth-scanning.md 6.3), from the host
record's ``config`` part (``ssh/config.py``). Pure: no I/O.

The ``sshd_config`` checks are ``probable``: they read the main file and the
stock drop-ins and apply sshd's rules (``ssh/sshd_config.py``), but cannot see
other ``Include`` paths or know which ``Match`` blocks apply to a login; the
effective configuration (``sshd -T``) needs root. A Match block that sets a
value for some connections only is not a finding (it narrows the setting).
``world-writable-system-path`` is ``confirmed``: find listed the paths.

Severities are Sussus policy, stated in ``severity_source``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sussus.findings.models import Confidence, Evidence, Finding, Reference, Severity
from sussus.ssh.inventory import SshHostResult
from sussus.ssh.sshd_config import NAMES

ROOT_LOGIN_PLUGIN_ID = "sshd-permit-root-login"
PASSWORD_AUTH_PLUGIN_ID = "sshd-password-auth"  # noqa: S105 (a check id)
EMPTY_PASSWORDS_PLUGIN_ID = "sshd-empty-passwords"
WORLD_WRITABLE_PLUGIN_ID = "world-writable-system-path"
SSHD_PLUGIN_IDS = (ROOT_LOGIN_PLUGIN_ID, PASSWORD_AUTH_PLUGIN_ID, EMPTY_PASSWORDS_PLUGIN_ID)
CONFIG_PLUGIN_IDS = (*SSHD_PLUGIN_IDS, WORLD_WRITABLE_PLUGIN_ID)
SHOWN_PATHS = 50
MAN_PAGE = "https://man.openbsd.org/sshd_config"


def _policy(text: str) -> str:
    return f"sussus policy: {text}"


# keyword -> (plugin id, the value that is a finding, severity, title, why, fix)
_SSHD_CHECKS: tuple[tuple[str, str, str, Severity, str, str, str], ...] = (
    (
        "permitrootlogin",
        ROOT_LOGIN_PLUGIN_ID,
        "yes",
        Severity.MEDIUM,
        "SSH server permits root login (PermitRootLogin yes)",
        "sshd accepts a login as root with any authentication method, including a password."
        " An attacker needs only the root password, and logins are not tied to a person.",
        "Set PermitRootLogin no (or prohibit-password if root must log in with a key) and log"
        " in as a named user who then uses sudo.",
    ),
    (
        "passwordauthentication",
        PASSWORD_AUTH_PLUGIN_ID,
        "yes",
        Severity.LOW,
        "SSH server accepts password logins (PasswordAuthentication yes)",
        "sshd accepts passwords from any address for every account that has one, which"
        " exposes the host to password guessing from the network.",
        "Set PasswordAuthentication no and use keys; where passwords are needed, allow them"
        " in a Match block for the users or addresses that need them.",
    ),
    (
        "permitemptypasswords",
        EMPTY_PASSWORDS_PLUGIN_ID,
        "yes",
        Severity.HIGH,
        "SSH server permits empty passwords (PermitEmptyPasswords yes)",
        "sshd lets an account whose password is empty log in with password authentication,"
        " with no secret at all.",
        "Set PermitEmptyPasswords no, and lock or set a password on accounts that have none.",
    ),
)


def _new(
    result: SshHostResult,
    plugin_id: str,
    via: str,
    *,
    title: str,
    severity: Severity,
    severity_source: str,
    confidence: Confidence,
    summary: str,
    description: str,
    remediation: str,
    references: tuple[Reference, ...],
    now: datetime,
) -> Finding:
    return Finding(
        id=Finding.new_id(result.host, "tcp", None, plugin_id, ""),
        host=result.host,
        port=None,
        plugin_id=plugin_id,
        via=via,
        title=title,
        severity=severity,
        severity_source=severity_source,
        confidence=confidence,
        evidence=Evidence(summary=summary),
        description=description,
        remediation=remediation,
        references=references,
        first_seen=now,
        last_seen=now,
    )


def _source_text(keyword: str, value: dict[str, Any]) -> str:
    name = NAMES[keyword]
    if value.get("default"):
        return (
            f"{name} is not set outside a Match block in /etc/ssh/sshd_config or its drop-ins;"
            f" OpenSSH's default is {value.get('value')}."
        )
    where = f"{value.get('file')} line {value.get('line')}"
    scope = " (in a Match all block)" if value.get("match") == "all" else ""
    return f"{where}: {name} {value.get('value')}{scope}, the first value outside a Match block."


def _caveats(sshd: dict[str, Any]) -> str:
    parts = []
    unread = [str(p) for p in sshd.get("unread_includes") or []]
    if unread:
        parts.append(f" Not read (a value there may come first): Include {', '.join(unread[:5])}.")
    unreadable = [str(p) for p in sshd.get("unreadable") or []]
    if unreadable:
        parts.append(f" Not readable as the scan account: {', '.join(unreadable[:5])}.")
    for note in sshd.get("notes") or []:
        parts.append(f" {note}.")
    return "".join(parts)


def _sshd_findings(result: SshHostResult, sshd: dict[str, Any], now: datetime) -> list[Finding]:
    found = []
    values = sshd.get("values") or {}
    for keyword, plugin_id, bad, severity, title, why, fix in _SSHD_CHECKS:
        value = values.get(keyword)
        if not isinstance(value, dict) or value.get("value") != bad:
            continue
        summary = _source_text(keyword, value) + _caveats(sshd)
        if keyword == "permitemptypasswords":
            password = values.get("passwordauthentication") or {}
            summary += f" PasswordAuthentication is {password.get('value', '?')} in the same scope."
        found.append(
            _new(
                result,
                plugin_id,
                "ssh:sshd-config",
                title=title,
                severity=severity,
                severity_source=_policy(f"{NAMES[keyword]} {bad} in sshd's global configuration"),
                confidence=Confidence.PROBABLE,
                summary=summary,
                description=why
                + " Read from the configuration files as the scan account; another Include"
                " path or a Match block can change what a given login gets.",
                remediation=fix + " Check the effective value with sshd -T as root.",
                references=(
                    Reference(
                        url=f"{MAN_PAGE}#{NAMES[keyword]}",
                        title=f"sshd_config(5): {NAMES[keyword]}",
                    ),
                ),
                now=now,
            )
        )
    return found


def _world_writable_finding(
    result: SshHostResult, record: dict[str, Any], now: datetime
) -> Finding | None:
    paths = [str(p) for p in record.get("paths") or []]
    if not paths:
        return None
    count = int(record.get("count") or len(paths))
    shown = ", ".join(paths[:SHOWN_PATHS]) + (
        f" and {count - SHOWN_PATHS} more" if count > SHOWN_PATHS else ""
    )
    summary = (
        f"find as the scan account listed {count} world-writable file(s) or directories without"
        f" the sticky bit under /etc, /usr, /bin and /sbin: {shown}."
    )
    if record.get("partial"):
        summary += f" The list may be incomplete: {record['partial']}."
    return _new(
        result,
        WORLD_WRITABLE_PLUGIN_ID,
        "ssh:world-writable",
        title=f"World-writable system paths ({count})",
        severity=Severity.HIGH,
        severity_source=_policy("any local account can change system files"),
        confidence=Confidence.CONFIRMED,
        summary=summary,
        description=(
            "Every account on the host, including a compromised service, can change or replace"
            " these files, or add and rename files in these directories. Under /etc, /usr, /bin"
            " and /sbin that is a path to running code as another user, often root."
        ),
        remediation=(
            "Remove the write permission for others (chmod o-w), or set the sticky bit on a"
            " directory that must stay shared (chmod +t), and find out what made them"
            " world-writable."
        ),
        references=(),
        now=now,
    )


def config_findings(result: SshHostResult, now: datetime) -> list[Finding]:
    """The config checks' findings for one host; none when the level or a
    command did not let a check run (the record says why)."""
    config = result.config
    if not result.logged_in or not isinstance(config, dict):
        return []
    found: list[Finding] = []
    sshd = config.get("sshd")
    if isinstance(sshd, dict) and sshd.get("checked"):
        found += _sshd_findings(result, sshd, now)
    writable = config.get("world_writable")
    if isinstance(writable, dict) and writable.get("checked"):
        finding = _world_writable_finding(result, writable, now)
        if finding is not None:
            found.append(finding)
    return found


def check_state(record: dict[str, Any], plugin_id: str) -> tuple[bool, str]:
    """For the diff: whether ``plugin_id`` ran on the host in this scan (a
    missing finding then means it was fixed), and if not, why."""
    config = record.get("config")
    if not isinstance(config, dict):
        return False, "level config not run"
    part = config.get("world_writable" if plugin_id == WORLD_WRITABLE_PLUGIN_ID else "sshd")
    if not isinstance(part, dict):
        return False, "not run"
    if not part.get("checked"):
        return False, str(part.get("reason") or "not checked")
    return True, ""
