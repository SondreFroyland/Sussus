"""``ssh.sudo: true`` (docs/ssh-sudo.md): what ``sshd -T`` and ``cvtsudoers``
showed, as the host record keeps it, and who may run anything as root
without a password. Pure: no I/O.

Kept under ``SshHostResult.config["sudo"]``:

* ``sshd``: ``checked``/``reason``; the effective values of the checked
  keywords as ``sshd -T`` printed them (global values plus ``Match all``,
  the same "general" value the file reading computes).
* ``sudoers``: ``checked``/``reason``; the passwordless root grants
  (:func:`nopasswd_all`), their count and notes. Never the sudoers file.

How sudo decides was checked against sudo itself, not the manual alone
(docs/data-sources.md, "sudo, sshd -T and cvtsudoers"): users were given
rules and ``sudo -n -u root id`` showed whether root came without a
password, on sudo 1.9.12p2, 1.9.13p3 and 1.9.17p2 alike. The cases are the
fixtures under ``tests/fixtures/ssh/sudoers``. What it showed:

* a ``NOPASSWD:``/``PASSWD:`` tag (``"authenticate"`` in the spec's options)
  overrides every ``Defaults``;
* otherwise a user binding (``Defaults:user``) beats a runas binding
  (``Defaults>root``), which beats the global value, in either file order;
  the last value of one binding wins;
* ``Defaults:root`` does not apply to running *as* root;
* ``(ALL, !root)`` does not give root; ``ALL, !/usr/bin/passwd`` still
  gives everything else.

cvtsudoers' JSON writes ``Defaults:name`` and ``Defaults>name`` the same
way (``{"Binding": [{"username": name}]}``, all three versions). For one
user's rule only one reading can matter: a binding named after the user can
change that rule only as a user binding, and one named root only as a
runas binding. A grant that rests on such a binding is ``probable``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from sussus.ssh.inventory import CommandRun

SSHD_KEYWORDS = ("permitrootlogin", "passwordauthentication", "permitemptypasswords")
MAX_KEPT_GRANTS = 50
REFUSED = "sudo refused the command (no sudoers rule for it)"
_ALL = "ALL"


def _failed(run: CommandRun, what: str) -> str | None:
    """Why a sudo command's output cannot be used, or None."""
    if run.error is not None:
        return f"{what} did not finish ({run.error})"
    if run.sudo_refused:
        return REFUSED
    if run.exit_status == 127:
        return "sudo is not installed (exit status 127)"
    if run.truncated:
        return f"the output of {what} was cut at {run.bytes} bytes"
    if run.exit_status != 0:
        return f"{what} failed (exit status {run.exit_status})"
    return None


# -- sshd -T ----------------------------------------------------------------------------


def parse_sshd_t(text: str) -> dict[str, str]:
    """The checked keywords from ``sshd -T`` (lower-case ``keyword value`` lines)."""
    values: dict[str, str] = {}
    for line in text.splitlines():
        keyword, _, value = line.strip().partition(" ")
        if keyword in SSHD_KEYWORDS and keyword not in values:
            values[keyword] = value.strip().lower()[:64]
    return values


def sshd_effective_record(run: CommandRun, output: bytes) -> dict[str, Any]:
    failed = _failed(run, "sshd -T")
    if failed is not None:
        return {"checked": False, "reason": failed}
    values = parse_sshd_t(output.decode("utf-8", "replace"))
    if set(values) != set(SSHD_KEYWORDS):
        missing = ", ".join(k for k in SSHD_KEYWORDS if k not in values)
        return {"checked": False, "reason": f"sshd -T printed no value for {missing}"}
    return {"checked": True, "reason": "", "values": values}


# -- sudoers ----------------------------------------------------------------------------


@dataclass(slots=True)
class Grant:
    """One rule's users who may run any command as root without a password."""

    users: list[str]  # "alice", "%wheel", "ALL"
    excluded: list[str]  # negated users of the rule ("!kim")
    hosts: list[str]  # the rule's host list; ["ALL"] for every host
    runas: str  # "ALL" or "root"
    why: str  # "NOPASSWD tag", "Defaults:alice !authenticate", ...
    certain: bool
    notes: list[str] = field(default_factory=list)

    def record(self) -> dict[str, Any]:
        return {
            "users": self.users,
            "excluded": self.excluded,
            "hosts": self.hosts,
            "runas": self.runas,
            "why": self.why,
            "certain": self.certain,
            "notes": self.notes,
        }


def _member(entry: dict[str, Any]) -> tuple[str, str] | None:
    """(kind, name) of a list member; kind is user, group, uid, gid, alias or other."""
    for key, kind in (
        ("username", "user"),
        ("usergroup", "group"),
        ("userid", "uid"),
        ("groupid", "gid"),
        ("useralias", "alias"),
        ("runasalias", "alias"),
        ("hostalias", "alias"),
        ("cmndalias", "alias"),
        ("hostname", "host"),
        ("command", "command"),
        ("netgroup", "netgroup"),
        ("nonunixgroup", "group"),
    ):
        if key in entry:
            return kind, str(entry[key])
    return None


class _Aliases:
    def __init__(self, doc: dict[str, Any]) -> None:
        self._tables = {
            key: doc.get(key) or {}
            for key in ("User_Aliases", "Runas_Aliases", "Host_Aliases", "Command_Aliases")
        }

    def expand(
        self, members: list[Any], table: str, negated: bool = False, depth: int = 0
    ) -> list[tuple[str, str, bool]]:
        """(kind, name, negated) for each member, aliases resolved (a negated
        alias negates what it holds)."""
        out: list[tuple[str, str, bool]] = []
        for entry in members if isinstance(members, list) else []:
            if not isinstance(entry, dict):
                continue
            found = _member(entry)
            if found is None:
                continue
            kind, name = found
            neg = negated != bool(entry.get("negated"))
            inner = self._tables[table].get(name) if kind == "alias" else None
            if isinstance(inner, list) and depth < 8:
                out += self.expand(inner, table, neg, depth + 1)
            else:
                out.append((kind, name, neg))
        return out


def _is_root(kind: str, name: str) -> bool:
    return (kind, name) in {("user", "root"), ("uid", "0"), ("user", "#0")}


def _authenticate(options: Any) -> bool | None:
    for option in options if isinstance(options, list) else []:
        if isinstance(option, dict) and isinstance(option.get("authenticate"), bool):
            value: bool = option["authenticate"]
            return value
    return None


@dataclass(slots=True)
class _Defaults:
    """The ``authenticate`` values of the Defaults lines, by binding."""

    global_value: bool = True
    by_name: dict[tuple[str, str], bool] = field(default_factory=dict)  # (kind, name)
    host_bound: list[tuple[str, bool]] = field(default_factory=list)
    runas_default: str | None = None

    @classmethod
    def read(cls, doc: dict[str, Any], aliases: _Aliases) -> _Defaults:
        found = cls()
        for entry in doc.get("Defaults") or []:
            if not isinstance(entry, dict):
                continue
            options = entry.get("Options")
            value = _authenticate(options)
            for option in options if isinstance(options, list) else []:
                if isinstance(option, dict) and isinstance(option.get("runas_default"), str):
                    found.runas_default = option["runas_default"]
            if value is None:
                continue
            binding = entry.get("Binding")
            if not binding:
                found.global_value = value
                continue
            for kind, name, negated in aliases.expand(binding, "User_Aliases"):
                if negated:
                    continue
                if kind == "host":
                    found.host_bound.append((name, value))
                elif kind != "command":  # a command binding never covers ALL
                    found.by_name[(kind, name)] = value
        return found


def _decide(
    defaults: _Defaults, users: list[tuple[str, str]], tag: bool | None
) -> tuple[bool, str, bool]:
    """(passwordless, why, certain) for a rule of ``users`` run as root."""
    if tag is not None:
        return (not tag, "NOPASSWD tag" if not tag else "PASSWD tag", True)

    def text(binding: str, value: bool) -> str:
        return f"Defaults{binding} {'' if value else '!'}authenticate"

    # A binding named after one of the rule's users: a user binding for them
    # (a runas binding of that name would not touch a rule run as root).
    for kind, name in users:
        if (kind, name) in defaults.by_name:
            value = defaults.by_name[(kind, name)]
            binding = ":" + ("%" if kind == "group" else "") + name
            return (not value, text(binding, value), kind != "user")
    # Below the user level: a binding named root (for a non-root user only a
    # runas binding of that name can matter), else the global value.
    value, why, certain = defaults.global_value, "Defaults !authenticate", True
    for key in (("user", "root"), ("uid", "0")):
        if key in defaults.by_name:
            value, why, certain = defaults.by_name[key], "", False
            why = text(">root", value)
    # What Sussus cannot place: group bindings for groups the rule does not
    # name (membership is not read) and host bindings (the host's name is
    # not read). One that would change the answer makes it uncertain; one
    # that would make it passwordless is reported as "probable".
    others = [
        (f":%{name}", v, f"if a user of the rule is in group {name}")
        for (kind, name), v in defaults.by_name.items()
        if kind == "group" and (kind, name) not in users and v != value
    ] + [
        (f"@{host}", v, f"if this host is {host}") for host, v in defaults.host_bound if v != value
    ]
    if others:
        if value:  # a password by default: one of these may waive it
            for binding, v, condition in others:
                if not v:
                    return (True, f"{text(binding, v)} ({condition})", False)
        certain = False
    return (not value, why if not value else "", certain)


def nopasswd_all(doc: dict[str, Any]) -> tuple[list[Grant], list[str]]:
    """Rules that let a user other than root run any command as root without a
    password; and notes on what the evaluation could not see."""
    aliases = _Aliases(doc)
    defaults = _Defaults.read(doc, aliases)
    notes: list[str] = []
    grants: list[Grant] = []
    default_runas_is_root = defaults.runas_default in (None, "root", "#0")
    for spec in doc.get("User_Specs") or []:
        if not isinstance(spec, dict):
            continue
        members = aliases.expand(spec.get("User_List") or [], "User_Aliases")
        users = [(k, n) for k, n, neg in members if not neg and not _is_root(k, n)]
        excluded = [n for k, n, neg in members if neg]
        if not users:
            continue
        hosts = aliases.expand(spec.get("Host_List") or [], "Host_Aliases")
        host_names = [("!" if neg else "") + n for _, n, neg in hosts]
        every_host = host_names == [_ALL]
        for cmnd in spec.get("Cmnd_Specs") or []:
            if not isinstance(cmnd, dict):
                continue
            commands = aliases.expand(cmnd.get("Commands") or [], "Command_Aliases")
            if not any(k == "command" and n == _ALL and not neg for k, n, neg in commands):
                continue
            if any(k == "command" and n == _ALL and neg for k, n, neg in commands):
                continue
            runas_users = cmnd.get("runasusers")
            if runas_users is None:
                if cmnd.get("runasgroups") is not None or not default_runas_is_root:
                    continue  # only the user's own account, with another group
                runas = "root"
            else:
                listed = aliases.expand(runas_users, "Runas_Aliases")
                positive = {(k, n) for k, n, neg in listed if not neg}
                if any(neg and (_is_root(k, n) or n == _ALL) for k, n, neg in listed):
                    continue
                if ("user", _ALL) in positive:
                    runas = _ALL
                elif any(_is_root(k, n) for k, n in positive):
                    runas = "root"
                else:
                    continue
            passwordless, why, certain = _decide(
                defaults, users, _authenticate(cmnd.get("Options"))
            )
            if not passwordless:
                continue
            grant_notes = []
            if not every_host:
                certain = False
                grant_notes.append(f"only on host(s) {', '.join(host_names)}")
            grants.append(
                Grant(
                    users=[("%" if k == "group" else "") + n for k, n in users],
                    excluded=excluded,
                    hosts=host_names,
                    runas=runas,
                    why=why,
                    certain=certain,
                    notes=grant_notes,
                )
            )
    return grants, notes


def sudoers_record(run: CommandRun, output: bytes) -> dict[str, Any]:
    failed = _failed(run, "cvtsudoers")
    if failed is not None:
        return {"checked": False, "reason": failed}
    try:
        doc = json.loads(output.decode("utf-8", "replace"))
    except ValueError:
        return {"checked": False, "reason": "cvtsudoers printed no JSON"}
    if not isinstance(doc, dict):
        return {"checked": False, "reason": "cvtsudoers printed no JSON object"}
    grants, notes = nopasswd_all(doc)
    notes.append("rules from the sudoers file only (not LDAP or SSSD)")
    return {
        "checked": True,
        "reason": "",
        "grants": [g.record() for g in grants[:MAX_KEPT_GRANTS]],
        "count": len(grants),
        "notes": notes,
    }
