"""Findings of level ``config`` (docs/ssh-auth-scanning.md 6.3), from the host
record's ``config`` part (``ssh/config.py``). Pure: no I/O.

The ``sshd_config`` checks are ``probable``: they read the main file and the
stock drop-ins and apply sshd's rules (``ssh/sshd_config.py``), but cannot see
other ``Include`` paths or know which ``Match`` blocks apply to a login; the
effective configuration (``sshd -T``) needs root. A Match block that sets a
value for some connections only is not a finding (it narrows the setting).
``world-writable-system-path`` is ``confirmed``: find listed the paths.

With ``ssh.sudo`` (docs/ssh-sudo.md) the three sshd checks take sshd's own
answer (``sudo -n sshd -T``) when it came, and are then ``confirmed``;
``sudo-nopasswd-all`` reads the sudoers rules (``ssh/sudo.py``).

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
SUDO_NOPASSWD_PLUGIN_ID = "sudo-nopasswd-all"
SSHD_PLUGIN_IDS = (ROOT_LOGIN_PLUGIN_ID, PASSWORD_AUTH_PLUGIN_ID, EMPTY_PASSWORDS_PLUGIN_ID)
CONFIG_PLUGIN_IDS = (*SSHD_PLUGIN_IDS, WORLD_WRITABLE_PLUGIN_ID, SUDO_NOPASSWD_PLUGIN_ID)
SUDOERS_MAN_PAGE = "https://www.sudo.ws/docs/man/sudoers.man/"
SHOWN_PATHS = 50
MAN_PAGE = "https://man.openbsd.org/sshd_config"
ONLY_LINUX = "a Windows host: this check is for Linux"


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


def _effective_text(keyword: str, effective: dict[str, str], sshd: dict[str, Any]) -> str:
    name = NAMES[keyword]
    summary = f"sshd -T as root (through sudo): {keyword} {effective[keyword]}."
    value = (sshd.get("values") or {}).get(keyword) if sshd.get("checked") else None
    if isinstance(value, dict):
        if value.get("value") == effective[keyword] and not value.get("default"):
            summary += f" Set at {value.get('file')} line {value.get('line')}."
        elif value.get("value") == effective[keyword]:
            summary += f" {name} is not set in the files Sussus read; this is the default."
        else:
            summary += (
                f" The files Sussus read give {value.get('value')}: the effective value comes"
                " from a file or Include they do not cover."
            )
    else:
        summary += " The configuration files are not readable as the scan account."
    return summary


def _sshd_findings(
    result: SshHostResult,
    sshd: dict[str, Any],
    now: datetime,
    effective: dict[str, str] | None = None,
) -> list[Finding]:
    found = []
    values = sshd.get("values") or {}
    for keyword, plugin_id, bad, severity, title, why, fix in _SSHD_CHECKS:
        if effective is not None:
            if effective.get(keyword) != bad:
                continue
            summary = _effective_text(keyword, effective, sshd)
            if keyword == "permitemptypasswords":
                summary += f" passwordauthentication is {effective['passwordauthentication']}."
            found.append(
                _new(
                    result,
                    plugin_id,
                    "ssh:sshd-effective",
                    title=title,
                    severity=severity,
                    severity_source=_policy(
                        f"{NAMES[keyword]} {bad} in sshd's effective configuration"
                    ),
                    confidence=Confidence.CONFIRMED,
                    summary=summary,
                    description=why
                    + " sshd -T printed this as the value for a connection that no specific"
                    " Match block selects.",
                    remediation=fix,
                    references=(
                        Reference(
                            url=f"{MAN_PAGE}#{NAMES[keyword]}",
                            title=f"sshd_config(5): {NAMES[keyword]}",
                        ),
                    ),
                    now=now,
                )
            )
            continue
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
    number = f"at least {count}" if record.get("count_at_least") else str(count)
    shown = ", ".join(paths[:SHOWN_PATHS]) + (
        f" and {count - SHOWN_PATHS} more" if count > SHOWN_PATHS else ""
    )
    summary = (
        f"find as the scan account listed {number} world-writable file(s) or directories without"
        f" the sticky bit under /etc, /usr, /bin and /sbin: {shown}."
    )
    if record.get("partial"):
        summary += f" The list may be incomplete: {record['partial']}."
    return _new(
        result,
        WORLD_WRITABLE_PLUGIN_ID,
        "ssh:world-writable",
        title=f"World-writable system paths ({number})",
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


def _who(grant: dict[str, Any]) -> str:
    users = ", ".join(str(u) for u in grant.get("users") or [])
    text = "every user" if users == "ALL" else users
    excluded = [str(u) for u in grant.get("excluded") or []]
    if excluded:
        text += f" except {', '.join(excluded)}"
    detail = [str(grant.get("why") or "")] + [str(n) for n in grant.get("notes") or []]
    return f"{text} (as {grant.get('runas')}; {'; '.join(d for d in detail if d)})"


def _sudo_finding(result: SshHostResult, record: dict[str, Any], now: datetime) -> Finding | None:
    grants = [g for g in record.get("grants") or [] if isinstance(g, dict)]
    if not grants:
        return None
    count = int(record.get("count") or len(grants))
    shown = "; ".join(_who(g) for g in grants[:SHOWN_PATHS])
    if count > SHOWN_PATHS:
        shown += f"; and {count - SHOWN_PATHS} more"
    certain = any(g.get("certain") for g in grants)
    summary = (
        f"cvtsudoers as root (through sudo) shows {count} rule(s) that let a user other than"
        f" root run any command as root without a password: {shown}."
    )
    if not certain:
        summary += (
            " Each depends on something Sussus cannot see (the host's name, group membership,"
            " or a Defaults line whose binding cvtsudoers does not state)."
        )
    return _new(
        result,
        SUDO_NOPASSWD_PLUGIN_ID,
        "ssh:sudoers",
        title=f"sudo gives root without a password ({count})",
        severity=Severity.MEDIUM,
        severity_source=_policy("passwordless root through sudo"),
        confidence=Confidence.CONFIRMED if certain else Confidence.PROBABLE,
        summary=summary,
        description=(
            "Whoever controls one of these accounts, a compromised service or a stolen key"
            " included, is root at once: sudo asks for no password that would stop them."
        ),
        remediation=(
            "Limit each rule to the commands the account needs, or drop NOPASSWD (and"
            " !authenticate) so that sudo asks for the user's password."
        ),
        references=(Reference(url=SUDOERS_MAN_PAGE, title="sudoers(5)"),),
        now=now,
    )


def _sudo_part(config: dict[str, Any], part: str) -> dict[str, Any] | None:
    sudo = config.get("sudo")
    value = sudo.get(part) if isinstance(sudo, dict) else None
    return value if isinstance(value, dict) else None


def config_findings(result: SshHostResult, now: datetime) -> list[Finding]:
    """The config checks' findings for one host; none when the level or a
    command did not let a check run (the record says why)."""
    config = result.config
    if not result.logged_in or not isinstance(config, dict):
        return []
    found: list[Finding] = []
    sshd = config.get("sshd")
    effective = _sudo_part(config, "sshd")
    if effective is not None and effective.get("checked"):
        found += _sshd_findings(
            result, sshd if isinstance(sshd, dict) else {}, now, effective["values"]
        )
    elif isinstance(sshd, dict) and sshd.get("checked"):
        found += _sshd_findings(result, sshd, now)
    writable = config.get("world_writable")
    if isinstance(writable, dict) and writable.get("checked"):
        finding = _world_writable_finding(result, writable, now)
        if finding is not None:
            found.append(finding)
    sudoers = _sudo_part(config, "sudoers")
    if sudoers is not None and sudoers.get("checked"):
        finding = _sudo_finding(result, sudoers, now)
        if finding is not None:
            found.append(finding)
    return found


def check_state(record: dict[str, Any], plugin_id: str) -> tuple[bool, str]:
    """For the diff: whether ``plugin_id`` ran on the host in this scan (a
    missing finding then means it was fixed), and if not, why."""
    if record.get("platform") == "windows":
        return False, ONLY_LINUX
    config = record.get("config")
    if not isinstance(config, dict):
        return False, "level config not run"
    if plugin_id == SUDO_NOPASSWD_PLUGIN_ID:
        sudoers = _sudo_part(config, "sudoers")
        if sudoers is None:
            return False, "ssh.sudo not set"
        if not sudoers.get("checked"):
            return False, str(sudoers.get("reason") or "not checked")
        return True, ""
    effective = _sudo_part(config, "sshd")
    if plugin_id in SSHD_PLUGIN_IDS and effective is not None and effective.get("checked"):
        return True, ""
    part = config.get("world_writable" if plugin_id == WORLD_WRITABLE_PLUGIN_ID else "sshd")
    if not isinstance(part, dict):
        return False, "not run"
    if not part.get("checked"):
        return False, str(part.get("reason") or "not checked")
    keyword = next((k for k, checked_by, *_ in _SSHD_CHECKS if checked_by == plugin_id), None)
    value = (part.get("values") or {}).get(keyword)
    if isinstance(value, dict) and value.get("unread_before"):
        # sshd uses the first value it reads, and this file comes before the one found.
        return False, f"{value['unread_before']} not read, and a value there comes first"
    return True, ""
